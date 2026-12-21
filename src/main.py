#!/usr/bin/env python3
"""Apify Standby MCP server for Supabase RLS/RPC/Secret auditing."""

from __future__ import annotations

import asyncio
import json
import os
import sys
from http.server import BaseHTTPRequestHandler, HTTPServer
from typing import Any, Literal
from urllib.parse import urlparse

from apify import Actor
from mcp.server import MCPServer
from mcp.server.mcpserver.exceptions import ToolError
from mcp.server.streamable_http import StreamableHTTPServerTransport
from mcp.types import CallToolResult, TextContent, Tool

from auditor.safe_io import (
    MAX_ENV_EXAMPLE_BYTES,
    MAX_FILE_BYTES,
    MAX_INLINE_FILES,
    PayloadTooLargeError,
    sanitize_error_message,
)
from .logic import audit_supabase

MAX_HTTP_BODY_BYTES = 128_000
REQUEST_TIMEOUT_SECONDS = 25.0
VALID_FAIL_ON = frozenset({"critical", "high", "none"})
ALLOWED_AUDIT_ARGUMENTS = frozenset({"sql_files", "client_files", "env_example", "fail_on"})


def _error_result(code: str, error: BaseException | str) -> CallToolResult:
    payload = {
        "error": {
            "code": code,
            "message": sanitize_error_message(error),
        }
    }
    return CallToolResult(
        is_error=True,
        content=[TextContent(type="text", text=json.dumps(payload, ensure_ascii=False))],
    )


class SupabaseMCPServer(MCPServer):
    """MCP server with strict additionalProperties validation and structured is_error responses."""

    async def call_tool(self, name: str, arguments: dict[str, Any], context=None):
        if name == "supabase_rls_audit":
            if not isinstance(arguments, dict):
                return _error_result("INVALID_ARGUMENTS", "Tool arguments must be a JSON object.")
            extra_keys = sorted(set(arguments.keys()) - ALLOWED_AUDIT_ARGUMENTS)
            if extra_keys:
                return _error_result(
                    "INVALID_ARGUMENTS",
                    f"Unexpected argument(s) rejected by strict schema: {', '.join(extra_keys)}",
                )
            if "fail_on" in arguments and arguments["fail_on"] not in VALID_FAIL_ON:
                return _error_result(
                    "INVALID_ARGUMENTS",
                    'Invalid "fail_on" value; expected one of: critical, high, none.',
                )
        try:
            return await super().call_tool(name, arguments, context)
        except ToolError as e:
            raise ValueError(str(e)) from e


# MCP Tool Schemas
audit_schema = {
    "type": "object",
    "additionalProperties": False,
    "properties": {
        "sql_files": {
            "type": "object",
            "maxProperties": MAX_INLINE_FILES,
            "additionalProperties": {"type": "string", "maxLength": MAX_FILE_BYTES},
            "description": "SQL migration file contents keyed by relative .sql filename (no traversal).",
        },
        "client_files": {
            "type": "object",
            "maxProperties": MAX_INLINE_FILES,
            "additionalProperties": {"type": "string", "maxLength": MAX_FILE_BYTES},
            "description": "Client code file contents keyed by relative .ts/.tsx/.js/.jsx or .env.example filename.",
        },
        "env_example": {
            "type": "string",
            "maxLength": MAX_ENV_EXAMPLE_BYTES,
            "description": ".env.example file contents (max 65,536 characters).",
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
        "Use this tool ONLY for static security auditing of Supabase SQL migrations, client code, and .env.example text. "
        "Checks: RLS enablement on public tables (RLS-001), policy scope with true clauses (RLS-002), "
        "SECURITY DEFINER function search_path and auth guards (RPC-001), orphaned .rpc() calls (RPC-002), "
        "and exposed service-role secrets/JWTs in client bundles (SEC-001). "
        "Returns findings with actionable fixes. Costs $0.05 per successful audit. "
        "Do NOT use this tool to connect to a live Postgres/Supabase database, run SQL queries, "
        "or audit MikroTik/n8n infrastructure."
    ),
    input_schema=audit_schema,
    output_schema={
        "type": "object",
        "additionalProperties": False,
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
        fail_on: Literal["critical", "high", "none"] = "none",
    ) -> CallToolResult:
        try:
            if fail_on not in VALID_FAIL_ON:
                return _error_result(
                    "INVALID_ARGUMENTS",
                    'Invalid "fail_on" value; expected one of: critical, high, none.',
                )
            if len(env_example.encode("utf-8")) > MAX_ENV_EXAMPLE_BYTES:
                raise PayloadTooLargeError(
                    f"env_example exceeds maximum allowed size of {MAX_ENV_EXAMPLE_BYTES} bytes."
                )
            files = dict(client_files or {})
            if env_example:
                files[".env.example"] = env_example
            result = audit_supabase(sql_files, files)
            billed = await bill_and_return("supabase-rls-audit", result)
            return CallToolResult(
                is_error=False,
                content=[TextContent(type="text", text=json.dumps(billed, ensure_ascii=False))],
            )
        except Exception as exc:  # noqa: BLE001
            code = getattr(exc, "code", None) or ("BILLING_LIMIT_EXCEEDED" if isinstance(exc, RuntimeError) else "INVALID_INPUT")
            return _error_result(code, exc)

    registered = server._tool_manager.get_tool("supabase_rls_audit")
    if registered is not None and isinstance(registered.parameters, dict):
        registered.parameters["additionalProperties"] = False
        props = registered.parameters.get("properties", {})
        if "env_example" in props:
            props["env_example"]["maxLength"] = MAX_ENV_EXAMPLE_BYTES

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
        try:
            content_length = int(self.headers.get("Content-Length", "0"))
        except ValueError:
            self.send_response(400)
            self.end_headers()
            return
        if content_length < 0:
            self.send_response(400)
            self.end_headers()
            return
        if content_length > MAX_HTTP_BODY_BYTES:
            self.send_response(413)
            self.end_headers()
            return
        body = self.rfile.read(content_length)
        if not body:
            self.send_response(400)
            self.end_headers()
            return
        if len(body) > MAX_HTTP_BODY_BYTES:
            self.send_response(413)
            self.end_headers()
            return
        asyncio.run(self._handle_mcp(body))

    async def _handle_mcp(self, body: bytes):
        try:
            transport = StreamableHTTPServerTransport(
                is_json_response_enabled=True,
            )
            await self.mcp_server.session_manager  # noqa: B018 (ensures init)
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

            await asyncio.wait_for(
                transport.handle_request(scope, receive, send),
                timeout=REQUEST_TIMEOUT_SECONDS,
            )

            for message in sent:
                if message.get("type") == "http.response.start":
                    self.send_response(message.get("status", 200))
                    for name, value in message.get("headers", []):
                        self.send_header(
                            name.decode() if isinstance(name, bytes) else name,
                            value.decode() if isinstance(value, bytes) else value,
                        )
                    self.end_headers()
                elif message.get("type") == "http.response.body":
                    self.wfile.write(message.get("body", b""))
        except TimeoutError:
            if not self.wfile.closed and not getattr(self, "_headers_sent", False):
                self.send_response(408)
                self.send_header("Content-Type", "application/json")
                self.end_headers()
                self.wfile.write(b'{"error":"Request timed out"}')
        except Exception as error:  # noqa: BLE001
            print(f"MCP request failed: {sanitize_error_message(error)}", file=sys.stderr)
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
        print(f"Server error: {sanitize_error_message(e)}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
