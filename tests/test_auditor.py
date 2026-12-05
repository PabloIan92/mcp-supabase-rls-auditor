"""Behavioral checks for the five audit rules and MCP integration."""

import json
import pytest

from src.logic import audit_supabase


def test_rls_001_missing_and_enabled_anywhere():
    sql = [
        "CREATE TABLE public.notes (id int);\nCREATE TABLE public.tasks (id int);",
        "ALTER TABLE IF EXISTS public.notes ENABLE ROW LEVEL SECURITY;",
    ]
    result = audit_supabase(sql, [])
    findings = result["findings"]
    assert [(f["rule_id"], f["file"], f["line"]) for f in findings] == [("RLS-001", "migration_1.sql", 2)]
    assert "ALTER TABLE public.tasks ENABLE ROW LEVEL SECURITY;" in findings[0]["fix"]


def test_rls_002_public_true_policy_and_scoped_policy():
    sql = ["""
CREATE POLICY open_read ON public.notes FOR SELECT TO anon USING (true);
CREATE POLICY open_write ON public.notes FOR INSERT WITH CHECK (true);
CREATE POLICY own_read ON public.notes FOR SELECT TO authenticated USING (user_id = auth.uid());
"""]
    result = audit_supabase(sql, [])
    findings = [f for f in result["findings"] if f["rule_id"] == "RLS-002"]
    assert len(findings) == 2
    assert all("TO authenticated" in f["fix"] and "auth.uid()" in f["fix"] for f in findings)


def test_rpc_001_definer_requires_path_and_guard():
    sql = ["""
CREATE FUNCTION public.unsafe() RETURNS void LANGUAGE plpgsql SECURITY DEFINER AS $$
BEGIN PERFORM 1; END;
$$;
CREATE FUNCTION public.safe() RETURNS void LANGUAGE plpgsql SECURITY DEFINER
SET search_path = public, pg_temp AS $$
BEGIN IF auth.uid() IS NULL THEN RAISE EXCEPTION 'Unauthorized'; END IF; END;
$$;
"""]
    result = audit_supabase(sql, [])
    findings = [f for f in result["findings"] if f["rule_id"] == "RPC-001"]
    assert len(findings) == 1
    assert findings[0]["line"] == 2
    assert "search_path" in findings[0]["fix"]


def test_rpc_002_chronological_drop_then_recreate():
    sql = [
        "CREATE FUNCTION public.live() RETURNS void LANGUAGE sql AS $$ SELECT 1 $$;\nCREATE FUNCTION public.gone() RETURNS void LANGUAGE sql AS $$ SELECT 1 $$;",
        "DROP FUNCTION public.live();\nDROP FUNCTION public.gone();",
        "CREATE FUNCTION public.live() RETURNS void LANGUAGE sql AS $$ SELECT 1 $$;",
    ]
    client = ["db.rpc('live')\ndb.rpc('gone')\ndb.rpc('never_created')"]
    result = audit_supabase(sql, client)
    findings = [f for f in result["findings"] if f["rule_id"] == "RPC-002"]
    assert len(findings) == 2
    assert findings[0]["fix"].count("gone") == 2
    assert findings[1]["fix"].count("never_created") == 2


def test_sec_001_redacts_secrets_and_checks_env_example():
    sql = []
    client = {
        "src/client.ts": "const SUPABASE_SERVICE_ROLE_KEY = 'real-secret-value';\nconst role = 'service_role';\nconst token = 'eyJhbGciOiJIUzI1NiJ9.abc.def';",
        ".env.example": "VITE_API_SECRET=<your-secret>\nVITE_SERVICE_ROLE_KEY=actual-key\n",
    }
    result = audit_supabase(sql, client)
    findings = [f for f in result["findings"] if f["rule_id"] == "SEC-001"]
    assert len(findings) == 4
    report = json.dumps([f for f in findings])
    assert "real-secret-value" not in report
    assert "eyJhbGciOi" not in report
    assert "actual-key" not in report


def test_clean_project_and_skipped_directories():
    sql = [
        "CREATE TABLE public.notes (id int);\nALTER TABLE public.notes ENABLE ROW LEVEL SECURITY;\nCREATE FUNCTION public.list_notes() RETURNS int LANGUAGE sql AS $$ SELECT 1 $$;",
    ]
    client = ["db.rpc('list_notes')"]
    result = audit_supabase(sql, client)
    assert result["findings"] == []


def test_json_structure_and_summary():
    sql = ["CREATE TABLE public.notes (id int);"]
    result = audit_supabase(sql, [])
    assert result["summary"] == {"total": 1, "critical": 1, "high": 0}
    assert result["findings"][0]["file"] == "migration_1.sql"
    assert "billed" not in result  # billed added by MCP layer


@pytest.mark.asyncio
async def test_mcp_tool_registration():
    from src.main import create_mcp_server

    server = create_mcp_server()
    tools = await server.list_tools()
    assert len(tools) == 1
    assert tools[0].name == "supabase_rls_audit"
    assert "RLS-001" in tools[0].description or "RLS" in tools[0].description