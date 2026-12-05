"""Rule metadata and actionable repairs."""

from dataclasses import dataclass


@dataclass(frozen=True)
class Rule:
    severity: str
    title: str
    fix: str


RULES = {
    "RLS-001": Rule(
        "CRITICAL",
        "Public table has RLS disabled",
        "ALTER TABLE public.{name} ENABLE ROW LEVEL SECURITY;",
    ),
    "RLS-002": Rule(
        "HIGH",
        "Policy grants unrestricted access",
        "Replace the policy with a scoped role and row predicate, for example: "
        "CREATE POLICY {name} ON {table} FOR SELECT TO authenticated "
        "USING (user_id = auth.uid()); For writes, use WITH CHECK (user_id = auth.uid()).",
    ),
    "RPC-001": Rule(
        "HIGH",
        "SECURITY DEFINER function lacks a search path or authorization guard",
        "In the function definition, add SET search_path = public, pg_temp and reject "
        "unauthorized callers, for example: IF auth.uid() IS NULL THEN "
        "RAISE EXCEPTION 'Unauthorized'; END IF; Restrict EXECUTE to intended roles.",
    ),
    "RPC-002": Rule(
        "HIGH",
        "Frontend calls a missing RPC function",
        "Create or recreate public.{name} in a later migration, or change the "
        "frontend .rpc('{name}', ...) call to an existing function name.",
    ),
    "SEC-001": Rule(
        "CRITICAL",
        "Potential secret exposed in client material",
        "Remove the credential from client code and .env.example. Keep the service "
        "role key in a server-only environment variable, never a VITE_ variable. "
        "Rotate any credential that was committed.",
    ),
}
