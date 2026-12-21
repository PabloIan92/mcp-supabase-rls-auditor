"""Unit tests for the MCP server and audit tool."""

from __future__ import annotations

import json
import tempfile
from pathlib import Path

import pytest
from mcp.types import Tool

from src.main import AUDIT_TOOL, create_mcp_server


def test_audit_tool_definition():
    """Verify the audit tool is correctly defined."""
    assert isinstance(AUDIT_TOOL, Tool)
    assert AUDIT_TOOL.name == "supabase_rls_audit"
    assert "RLS-001" in AUDIT_TOOL.description
    assert "RLS-002" in AUDIT_TOOL.description
    assert "RPC-001" in AUDIT_TOOL.description
    assert "RPC-002" in AUDIT_TOOL.description
    assert "SEC-001" in AUDIT_TOOL.description

    schema = AUDIT_TOOL.input_schema
    assert schema["type"] == "object"
    assert "sql_files" in schema["required"]
    assert "sql_files" in schema["properties"]
    assert "client_files" in schema["properties"]
    assert "env_example" in schema["properties"]
    assert "fail_on" in schema["properties"]


@pytest.mark.asyncio
async def test_mcp_server_creation():
    """Test that the MCP server creates successfully."""
    server = create_mcp_server()
    assert server.name == "mcp-supabase-rls-auditor"
    assert server.version == "1.0.0"

    tools = await server.list_tools()
    assert len(tools) == 1
    assert tools[0].name == "supabase_rls_audit"


@pytest.mark.asyncio
async def test_audit_tool_no_sql_files_raises():
    """Test that calling the tool without sql_files raises an error."""
    server = create_mcp_server()

    with pytest.raises(Exception) as exc_info:
        await server.call_tool("supabase_rls_audit", {"client_files": {}})

    # The validation should fail because sql_files is required
    assert "sql_files" in str(exc_info.value).lower() or "required" in str(exc_info.value).lower()


@pytest.mark.asyncio
async def test_audit_tool_rls_001_missing_rls():
    """Test RLS-001 detection: public table without RLS enabled."""
    server = create_mcp_server()

    result = await server.call_tool(
        "supabase_rls_audit",
        {
            "sql_files": {
                "migrations/001.sql": "CREATE TABLE public.notes (id int);\nCREATE TABLE public.tasks (id int);",
                "migrations/002.sql": "ALTER TABLE IF EXISTS public.notes ENABLE ROW LEVEL SECURITY;",
            }
        },
    )

    data = json.loads(result.content[0].text)
    assert data["summary"]["total"] == 1
    assert data["summary"]["critical"] == 1
    assert data["summary"]["high"] == 0

    finding = data["findings"][0]
    assert finding["rule_id"] == "RLS-001"
    assert finding["severity"] == "CRITICAL"
    assert finding["file"] == "migrations/001.sql"
    assert finding["line"] == 2
    assert "ALTER TABLE public.tasks ENABLE ROW LEVEL SECURITY" in finding["fix"]


@pytest.mark.asyncio
async def test_audit_tool_rls_002_unrestricted_policy():
    """Test RLS-002 detection: policy with USING (true)."""
    server = create_mcp_server()

    result = await server.call_tool(
        "supabase_rls_audit",
        {
            "sql_files": {
                "migrations/001.sql": """
CREATE POLICY open_read ON public.notes FOR SELECT TO anon USING (true);
CREATE POLICY open_write ON public.notes FOR INSERT WITH CHECK (true);
CREATE POLICY own_read ON public.notes FOR SELECT TO authenticated USING (user_id = auth.uid());
"""
            }
        },
    )

    data = json.loads(result.content[0].text)
    rls002_findings = [f for f in data["findings"] if f["rule_id"] == "RLS-002"]
    assert len(rls002_findings) == 2
    assert all("TO authenticated" in f["fix"] and "auth.uid()" in f["fix"] for f in rls002_findings)


@pytest.mark.asyncio
async def test_audit_tool_rpc_001_definer_missing_guard():
    """Test RPC-001 detection: SECURITY DEFINER function without search_path and guard."""
    server = create_mcp_server()

    result = await server.call_tool(
        "supabase_rls_audit",
        {
            "sql_files": {
                "migrations/001.sql": """
CREATE FUNCTION public.unsafe() RETURNS void LANGUAGE plpgsql SECURITY DEFINER AS $$
BEGIN PERFORM 1; END;
$$;
CREATE FUNCTION public.safe() RETURNS void LANGUAGE plpgsql SECURITY DEFINER
SET search_path = public, pg_temp AS $$
BEGIN IF auth.uid() IS NULL THEN RAISE EXCEPTION 'Unauthorized'; END IF; END;
$$;
"""
            }
        },
    )

    data = json.loads(result.content[0].text)
    rpc001_findings = [f for f in data["findings"] if f["rule_id"] == "RPC-001"]
    assert len(rpc001_findings) == 1
    assert rpc001_findings[0]["line"] == 2
    assert "search_path" in rpc001_findings[0]["fix"]


@pytest.mark.asyncio
async def test_audit_tool_rpc_002_orphaned_rpc_call():
    """Test RPC-002 detection: frontend calls missing RPC function."""
    server = create_mcp_server()

    result = await server.call_tool(
        "supabase_rls_audit",
        {
            "sql_files": {
                "migrations/001_create.sql": "CREATE FUNCTION public.live() RETURNS void LANGUAGE sql AS $$ SELECT 1 $$;\nCREATE FUNCTION public.gone() RETURNS void LANGUAGE sql AS $$ SELECT 1 $$;",
                "migrations/002_drop.sql": "DROP FUNCTION public.live();\nDROP FUNCTION public.gone();",
                "migrations/003_recreate.sql": "CREATE FUNCTION public.live() RETURNS void LANGUAGE sql AS $$ SELECT 1 $$;",
            },
            "client_files": {
                "src/api.ts": "db.rpc('live')\ndb.rpc('gone')\ndb.rpc('never_created')",
            },
        },
    )

    data = json.loads(result.content[0].text)
    rpc002_findings = [f for f in data["findings"] if f["rule_id"] == "RPC-002"]
    assert len(rpc002_findings) == 2

    # Check 'gone' finding
    gone = next(f for f in rpc002_findings if "gone" in f["fix"])
    assert gone["line"] == 2
    assert gone["fix"].count("gone") == 2

    # Check 'never_created' finding
    never = next(f for f in rpc002_findings if "never_created" in f["fix"])
    assert never["line"] == 3
    assert never["fix"].count("never_created") == 2


@pytest.mark.asyncio
async def test_audit_tool_sec_001_secret_detection():
    """Test SEC-001 detection: secrets in client code and .env.example."""
    server = create_mcp_server()

    result = await server.call_tool(
        "supabase_rls_audit",
        {
            "sql_files": {
                "migrations/001.sql": "CREATE TABLE public.notes (id int);\nALTER TABLE public.notes ENABLE ROW LEVEL SECURITY;",
            },
            "client_files": {
                "src/client.ts": "const SUPABASE_SERVICE_ROLE_KEY = 'real-secret-value';\nconst role = 'service_role';\nconst token = 'eyJhbGciOiJIUzI1NiJ9.abc.def';",
            },
            "env_example": "VITE_API_SECRET=<your-secret>\nVITE_SERVICE_ROLE_KEY=actual-key\n",
        },
    )

    data = json.loads(result.content[0].text)
    sec001_findings = [f for f in data["findings"] if f["rule_id"] == "SEC-001"]
    assert len(sec001_findings) == 4

    # Verify redaction in output
    report_text = json.dumps(data)
    assert "real-secret-value" not in report_text
    assert "eyJhbGciOi" not in report_text
    assert "actual-key" not in report_text


@pytest.mark.asyncio
async def test_audit_tool_clean_project():
    """Test that a clean project returns no findings."""
    server = create_mcp_server()

    result = await server.call_tool(
        "supabase_rls_audit",
        {
            "sql_files": {
                "migrations/001.sql": "CREATE TABLE public.notes (id int);\nALTER TABLE public.notes ENABLE ROW LEVEL SECURITY;\nCREATE FUNCTION public.list_notes() RETURNS int LANGUAGE sql AS $$ SELECT 1 $$;",
            },
            "client_files": {
                "src/api.ts": "db.rpc('list_notes')",
            },
        },
    )

    data = json.loads(result.content[0].text)
    assert data["summary"]["total"] == 0
    assert data["summary"]["critical"] == 0
    assert data["summary"]["high"] == 0
    assert data["findings"] == []


@pytest.mark.asyncio
async def test_audit_tool_unknown_tool_raises():
    """Test that calling an unknown tool raises an error."""
    server = create_mcp_server()

    with pytest.raises(ValueError) as exc_info:
        await server.call_tool("unknown_tool", {})

    assert "Unknown tool" in str(exc_info.value)


# Integration-style test using the actual scanner module directly
def test_scanner_integration_with_temp_files():
    """Integration test using the scanner directly with temp files."""
    from auditor import scan_project
    from auditor.reporter import report_data

    with tempfile.TemporaryDirectory() as tmpdir:
        tmp_path = Path(tmpdir)

        # Write test files
        (tmp_path / "migrations").mkdir()
        (tmp_path / "migrations" / "001.sql").write_text(
            "CREATE TABLE public.users (id int);\n"
            "CREATE POLICY open ON public.users FOR SELECT TO anon USING (true);\n"
            "CREATE FUNCTION public.get_user() RETURNS void LANGUAGE plpgsql SECURITY DEFINER AS $$ BEGIN NULL; END; $$;"
        )
        (tmp_path / "src").mkdir()
        (tmp_path / "src" / "api.ts").write_text("supabase.rpc('get_user')\nsupabase.rpc('missing_fn')")

        findings = scan_project(tmp_path)
        data = report_data(findings)

        assert data["summary"]["total"] == 4
        assert data["summary"]["critical"] == 1  # RLS-001
        assert data["summary"]["high"] == 3  # RLS-002 + RPC-001 + RPC-002 (missing_fn)

        rule_ids = {f["rule_id"] for f in data["findings"]}
        assert "RLS-001" in rule_ids
        assert "RLS-002" in rule_ids
        assert "RPC-001" in rule_ids
        # RPC-002 should also fire for 'missing_fn' but 'get_user' exists
        rpc002 = [f for f in data["findings"] if f["rule_id"] == "RPC-002"]
        assert len(rpc002) == 1
        assert "missing_fn" in rpc002[0]["fix"]


def test_safe_read_blocks_traversal_symlinks_extensions_and_oversize():
    """Verify safe_read enforces strict MCP Roots boundary, allowlist, and size cap."""
    from auditor.safe_io import (
        ExtensionNotAllowedError,
        PathGuardError,
        PayloadTooLargeError,
        safe_read,
    )

    with tempfile.TemporaryDirectory() as tmpdir:
        base = Path(tmpdir)
        root = base / "root"
        (root / "migrations").mkdir(parents=True)
        outside = base / "outside.sql"
        outside.write_text("CREATE TABLE public.leak (id int);", encoding="utf-8")
        (root / "migrations" / "001.sql").write_text("CREATE TABLE public.ok (id int);", encoding="utf-8")
        (root / ".env.example").write_text("VITE_API_SECRET=<your-secret>\n", encoding="utf-8")
        (root / "migrations" / "evil.sh").write_text("echo nope\n", encoding="utf-8")
        (root / "migrations" / "huge.sql").write_text("a" * 2048, encoding="utf-8")
        (root / "migrations" / "escape.sql").symlink_to(outside)

        assert "public.ok" in safe_read(root, "migrations/001.sql")
        assert "VITE_API_SECRET" in safe_read(root, ".env.example")

        with pytest.raises(PathGuardError):
            safe_read(root, "../outside.sql")
        with pytest.raises(PathGuardError):
            safe_read(root, str(outside))
        with pytest.raises(PathGuardError):
            safe_read(root, "migrations/escape.sql")
        with pytest.raises(ExtensionNotAllowedError):
            safe_read(root, "migrations/evil.sh")
        with pytest.raises(PayloadTooLargeError):
            safe_read(root, "migrations/huge.sql", max_bytes=1024)


def test_scan_project_enforces_allowed_roots_and_symlink_containment():
    """Verify scan_project blocks out-of-root targets and symlink escapes."""
    from auditor import PathGuardError, scan_project

    with tempfile.TemporaryDirectory() as tmpdir:
        base = Path(tmpdir)
        allowed = base / "allowed"
        forbidden = base / "forbidden"
        (allowed / "migrations").mkdir(parents=True)
        (forbidden / "migrations").mkdir(parents=True)
        (allowed / "migrations" / "001.sql").write_text("CREATE TABLE public.ok (id int);", encoding="utf-8")
        (forbidden / "migrations" / "001.sql").write_text("CREATE TABLE public.secret (id int);", encoding="utf-8")

        with pytest.raises(PathGuardError):
            scan_project(forbidden, allowed_roots=[allowed])

        ok_findings = scan_project(allowed, allowed_roots=[allowed])
        assert len(ok_findings) == 1

        (allowed / "migrations" / "002_escape.sql").symlink_to(forbidden / "migrations" / "001.sql")
        with pytest.raises(PathGuardError):
            scan_project(allowed, allowed_roots=[allowed])


@pytest.mark.asyncio
async def test_mcp_strict_schema_and_is_error_responses():
    """Verify additionalProperties: false, mutually exclusive description, and is_error: true on invalid inputs."""
    from auditor.safe_io import MAX_FILE_BYTES, sanitize_error_message

    assert AUDIT_TOOL.input_schema.get("additionalProperties") is False
    assert "Do NOT use this tool" in AUDIT_TOOL.description

    server = create_mcp_server()
    tools = await server.list_tools()
    assert tools[0].input_schema.get("additionalProperties") is False

    # Reject unknown extra property with is_error=True
    extra_res = await server.call_tool(
        "supabase_rls_audit",
        {
            "sql_files": {"migrations/001.sql": "CREATE TABLE public.notes (id int);"},
            "unexpected_param": True,
        },
    )
    assert extra_res.is_error is True
    extra_payload = json.loads(extra_res.content[0].text)
    assert extra_payload["error"]["code"] == "INVALID_ARGUMENTS"

    # Reject path traversal virtual key with is_error=True
    traversal_res = await server.call_tool(
        "supabase_rls_audit",
        {"sql_files": {"../etc/passwd.sql": "CREATE TABLE public.notes (id int);"}},
    )
    assert traversal_res.is_error is True
    assert json.loads(traversal_res.content[0].text)["error"]["code"] == "PATH_OUTSIDE_ROOT"

    # Reject disallowed extension with is_error=True
    bad_ext_res = await server.call_tool(
        "supabase_rls_audit",
        {"sql_files": {"migrations/evil.sh": "echo pwn"}},
    )
    assert bad_ext_res.is_error is True
    assert json.loads(bad_ext_res.content[0].text)["error"]["code"] == "EXTENSION_NOT_ALLOWED"

    # Reject oversize SQL payload with is_error=True
    oversize_res = await server.call_tool(
        "supabase_rls_audit",
        {"sql_files": {"migrations/huge.sql": "a" * (MAX_FILE_BYTES + 10)}},
    )
    assert oversize_res.is_error is True
    assert json.loads(oversize_res.content[0].text)["error"]["code"] == "PAYLOAD_TOO_LARGE"

    # Reject invalid fail_on with is_error=True
    bad_fail_on = await server.call_tool(
        "supabase_rls_audit",
        {
            "sql_files": {"migrations/001.sql": "CREATE TABLE public.notes (id int);"},
            "fail_on": "invalid_level",
        },
    )
    assert bad_fail_on.is_error is True

    # Verify secret/stacktrace sanitization
    redacted = sanitize_error_message("Fail SUPABASE_SERVICE_ROLE_KEY=super_secret_12345\nTraceback line 1")
    assert "super_secret_12345" not in redacted
    assert "Traceback" not in redacted


if __name__ == "__main__":
    pytest.main([__file__, "-v"])