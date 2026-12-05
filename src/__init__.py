"""Supabase RLS/RPC/Secret Auditor MCP Server."""

from .logic import audit_supabase
from .main import create_mcp_server

__all__ = ["audit_supabase", "create_mcp_server"]
__version__ = "1.0.0"