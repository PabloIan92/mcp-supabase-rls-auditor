#!/usr/bin/env python3
"""Apify Standby MCP server for Supabase RLS/RPC/Secret auditing."""

from __future__ import annotations

import asyncio
import json
import os
import sys
from http.server import BaseHTTPRequestHandler, HTTPServer
from typing import Any
from urllib.parse import urlparse

from apify import Actor
from mcp.server import MCPServer
from mcp.server.streamable_http import StreamableHTTPServerTransport
from mcp.server.mcpserver.exceptions import ToolError
from mcp.types import TextContent, Tool

from .logic import audit_supabase


class SupabaseMCPServer(MCPServer):
    """MCP server that raises ValueError for unknown tools (keeps call_tool contract)."""

    async def call_tool(self, name: str, arguments: dict[str, Any], context=None):
        try:
            return await super().call_tool(name, arguments, context)
        except ToolError as e:
            raise ValueError(str(e)) from e


# MCP Tool Schemas
audit_schema = {
    "type": "object",
    "properties": {
        "sql_files": {
            "type": "object",
            "description": "SQL migration file contents keyed by filename",
        },
        "client_files": {
            "type": "object",
            "description": "Client code file contents keyed by filename",
        },
        "env_example": {
            "type": "string",
            "description": ".env.example file contents",
        },
        "fail_on": {
            "type": "string",
            "enum": ["critical", "high", "none"],
            "default": "none",
            "description": "Exit code behavior: return non-zero if findings at or above this severity",
        },
    },
    "required": ["sql_files"],
}

AUDIT_TOOL = Tool(
    name="supabase_rls_audit",
    description=(
        "Static security audit for Supabase SQL migrations and client code. "
        "Checks: RLS enablement on public tables (RLS-001), policy scope with true clauses (RLS-002), "
        "SECURITY DEFINER function search_path and auth guards (RPC-001), orphaned .rpc() calls (RPC-002), "
        "and exposed service-role secrets/JWTs in client bundles (SEC-001). "
        "Returns findings with actionable fixes. Costs $0.05 per successful audit."
    ),
    input_schema=audit_schema,
    output_schema={
        "type": "object",
        "properties": {
            "summary": {"type": "object"},
            "findings": {"type": "array"},
            "billed": {"type": "boolean"},
        },
        "required": ["summary", "findings", "billed"],
    },
)


async def bill_and_return(event_name: str, result: dict[str, Any]) -> dict[str, Any]:
    """Charge for the event on Apify, return result with billed flag."""
    if os.environ.get("APIFY_IS_AT_HOME") == "1" or os.environ.get("ACTOR_TEST_PAY_PER_EVENT") == "true":
        charge = await Actor.charge({"eventName": event_name})
        if charge.chargedCount != 1:
            raise RuntimeError("Pay-per-event budget exhausted; no result returned.")
    result["billed"] = True
    return result


def create_mcp_server() -> SupabaseMCPServer:
    """Create and configure the MCP server with the Supabase audit tool."""
    server = SupabaseMCPServer(name="mcp-supabase-rls-auditor", version="1.0.0")

    @server.tool(name="supabase_rls_audit", description=AUDIT_TOOL.description)
    async def supabase_rls_audit(
        sql_files: list[str] | dict[str, str],
        client_files: dict[str, str] | None = None,
        env_example: str = "",
        fail_on: str = "none",
    ) -> str:
        files = dict(client_files or {})
        if env_example:
            files[".env.example"] = env_example
        result = audit_supabase(sql_files, files)
        return json.dumps(await bill_and_return("supabase-rls-audit", result), ensure_ascii=False)

    return server


# ---------------------------------------------------------------------------
# HTTP server for Standby mode (production). Kept minimal; /health is real,
# /mcp speaks Streamable HTTP via the MCP transport.
# ---------------------------------------------------------------------------

class MCPHandler(BaseHTTPRequestHandler):
    """HTTP handler for MCP Streamable HTTP and health endpoints."""

    server_version = "SupabaseRLSAuditor/1.0"

    def __init__(self, *args, mcp_server: SupabaseMCPServer, **kwargs):
        self.mcp_server = mcp_server
        super().__init__(*args, **kwargs)

    def do_GET(self):
        parsed = urlparse(self.path)
        if parsed.path == "/health":
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.end_headers()
            self.wfile.write(b'{"status":"ok"}')
            return
        self.send_response(404)
        self.end_headers()

    def do_POST(self):
        parsed = urlparse(self.path)
        if parsed.path != "/mcp":
            self.send_response(404)
            self.end_headers()
            return
        content_length = int(self.headers.get("Content-Length", "0"))
        if content_length > 128000:
            self.send_response(413)
            self.end_headers()
            return
        body = self.rfile.read(content_length)
        if not body:
            self.send_response(400)
            self.end_headers()
            return
        asyncio.run(self._handle_mcp(body))

    async def _handle_mcp(self, body: bytes):
        try:
            transport = StreamableHTTPServerTransport(
                is_json_response_enabled=True,
            )
            await self.mcp_server.session_manager  # noqa: B018 (ensures init)
            # Build a minimal ASGI scope around the raw HTTP exchange.
            scope = {
                "type": "http",
                "asgi": {"version": "3.0"},
                "http_version": "1.1",
                "method": "POST",
                "scheme": "http",
                "path": "/mcp",
                "raw_path": b"/mcp",
                "query_string": b"",
                "root_path": "",
                "headers": [
                    (k.lower().encode(), v.encode())
                    for k, v in self.headers.items()
                ],
                "client": ("0.0.0.0", 0),
                "server": ("0.0.0.0", 0),
            }

            sent: list[dict[str, Any]] = []

            async def receive():
                return {"type": "http.request", "body": body, "more_body": False}

            async def send(message: dict[str, Any]):
                sent.append(message)

            await transport.handle_request(scope, receive, send)

            # Relay the first http.response.start/body messages back.
            for message in sent:
                if message.get("type") == "http.response.start":
                    self.send_response(message.get("status", 200))
                    for name, value in message.get("headers", []):
                        self.send_header(name.decode() if isinstance(name, bytes) else name,
                                         value.decode() if isinstance(value, bytes) else value)
                    self.end_headers()
                elif message.get("type") == "http.response.body":
                    self.wfile.write(message.get("body", b""))
        except Exception as error:  # noqa: BLE001
            print(f"MCP request failed: {error}", file=sys.stderr)
            if not self.wfile.closed and not getattr(self, "_headers_sent", False):
                try:
                    self.send_response(500)
                    self.send_header("Content-Type", "application/json")
                    self.end_headers()
                    self.wfile.write(b'{"error":"Internal server error"}')
                except Exception:  # noqa: BLE001
                    pass


async def start_server() -> HTTPServer:
    """Initialize Actor and start HTTP server."""
    await Actor.init()

    port = int(os.environ.get("ACTOR_WEB_SERVER_PORT", "3000"))
    if not 1 <= port <= 65535:
        raise ValueError("Invalid ACTOR_WEB_SERVER_PORT")

    mcp_server = create_mcp_server()

    def handler_factory(*args, **kwargs):
        return MCPHandler(*args, mcp_server=mcp_server, **kwargs)

    httpd = HTTPServer(("0.0.0.0", port), handler_factory)
    httpd.timeout = 30

    print(f"Supabase RLS Auditor listening on port {port}", flush=True)

    server_task = asyncio.create_task(asyncio.to_thread(httpd.serve_forever))

    async def shutdown():
        httpd.shutdown()
        await server_task
        await Actor.exit()

    loop = asyncio.get_running_loop()
    for sig in ("SIGTERM", "SIGINT"):
        try:
            loop.add_signal_handler(getattr(__import__("signal"), sig), lambda: asyncio.create_task(shutdown()))
        except NotImplementedError:  # pragma: no cover - Windows
            pass

    return httpd


def main() -> int:
    """Entry point."""
    try:
        httpd = asyncio.run(start_server())
        httpd.serve_forever()
    except KeyboardInterrupt:
        pass
    except Exception as e:
        print(f"Server error: {e}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
