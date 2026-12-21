"""Core auditing logic for Supabase RLS, RPC, and secret scanning."""

from __future__ import annotations

import os
import re
from dataclasses import dataclass
from pathlib import Path
from typing import Iterable

from auditor.safe_io import (
    ALLOWED_FILENAMES,
    CLIENT_EXTENSIONS as SAFE_CLIENT_EXTENSIONS,
    MAX_FILE_BYTES,
    MAX_INLINE_FILES,
    MAX_INLINE_TOTAL_BYTES,
    PayloadTooLargeError,
    SQL_EXTENSIONS,
    validate_virtual_path,
)

SKIP_DIRS = {"node_modules", ".git", "dist", "build"}
CLIENT_EXTENSIONS = set(SAFE_CLIENT_EXTENSIONS)
IDENT = r'(?:(?:"[^"]+"|[A-Za-z_][\w$]*)\.)?(?:"[^"]+"|[A-Za-z_][\w$]*)'
TABLE_CREATE = re.compile(r'\bCREATE\s+(?:UNLOGGED\s+)?TABLE\s+(?:IF\s+NOT\s+EXISTS\s+)?(public\.(?:"[^"]+"|[\w]+))(?=\s|\()', re.I)
TABLE_ENABLE = re.compile(r'\bALTER\s+TABLE\s+(?:IF\s+EXISTS\s+)?(public\.(?:"[^"]+"|[\w]+))\s+ENABLE\s+ROW\s+LEVEL\s+SECURITY\b', re.I)
POLICY_CREATE = re.compile(r'\bCREATE\s+POLICY\s+("[^"]+"|[\w]+)\s+ON\s+(' + IDENT + r')\b', re.I)
TRUE_CLAUSE = re.compile(r'\b(?:USING|WITH\s+CHECK)\s*\(\s*true\s*\)', re.I)
FUNCTION_CREATE = re.compile(r'\bCREATE\s+(?:OR\s+REPLACE\s+)?FUNCTION\s+(' + IDENT + r')\s*\(', re.I)
FUNCTION_DROP = re.compile(r'\bDROP\s+FUNCTION\s+(?:IF\s+EXISTS\s+)?(' + IDENT + r')(?=\s|\(|;|$)', re.I)
RPC_CALL = re.compile(r'\.rpc\s*\(\s*[\'\"]([A-Za-z_][\w$]*)[\'\"]', re.I)
SECRET_NAME = re.compile(r'\b(?:SUPABASE_SERVICE_ROLE_KEY|VITE_[A-Z0-9_]*(?:SECRET|SERVICE_ROLE)[A-Z0-9_]*)\b', re.I)
JWT = re.compile(r'eyJhbGciOi[A-Za-z0-9_\-]+(?:\.[A-Za-z0-9_\-]+){1,2}')
SERVICE_ROLE = re.compile(r'\bservice_role\b', re.I)
PLACEHOLDER = re.compile(r'^(?:[<\{\[]|(?:your|example|sample|placeholder|changeme|xxx|replace|dummy)\b)', re.I)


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


@dataclass(frozen=True)
class Finding:
    rule_id: str
    severity: str
    title: str
    file: str
    line: int
    snippet: str
    fix: str

    def as_dict(self) -> dict[str, str | int]:
        return vars(self).copy()


def _name(value: str) -> str:
    return value.replace('"', "").lower()


def _base_name(value: str) -> str:
    return _name(value).rsplit(".", 1)[-1]


def _line(text: str, offset: int) -> int:
    return text.count("\n", 0, offset) + 1


def _snippet(text: str, offset: int) -> str:
    line = text.splitlines()[_line(text, offset) - 1].strip()
    line = JWT.sub("<redacted JWT>", line)
    line = re.sub(
        r'((?:SUPABASE_SERVICE_ROLE_KEY|VITE_[A-Z0-9_]*(?:SECRET|SERVICE_ROLE)[A-Z0-9_]*)\s*[:=]\s*)([^\s,;]+)',
        r'\1<redacted>', line, flags=re.I,
    )
    return line[:240]


def _finding(rule_id: str, path: str, text: str, offset: int, **fix_fields: str) -> Finding:
    rule = RULES[rule_id]
    return Finding(rule_id, rule.severity, rule.title, path, _line(text, offset), _snippet(text, offset), rule.fix.format(**fix_fields))


def _sql_statements(text: str) -> list[tuple[int, str]]:
    """Split at SQL semicolons outside comments, quotes, and dollar bodies."""
    chars = list(text)
    starts = [0]
    i = 0
    state = "normal"
    tag = ""
    while i < len(text):
        pair = text[i:i + 2]
        if state == "line":
            if text[i] == "\n":
                state = "normal"
            else:
                chars[i] = " "
        elif state == "block":
            if pair == "*/":
                chars[i:i + 2] = "  "
                i += 2
                state = "normal"
                continue
            if text[i] != "\n":
                chars[i] = " "
        elif state == "single":
            if text[i] == "'":
                if text[i:i + 2] == "''":
                    i += 2
                    continue
                state = "normal"
        elif state == "double":
            if text[i] == '"':
                if text[i:i + 2] == '""':
                    i += 2
                    continue
                state = "normal"
        elif state == "dollar":
            if text.startswith(tag, i):
                i += len(tag)
                state = "normal"
                continue
        elif pair == "--":
            chars[i:i + 2] = "  "
            i += 2
            state = "line"
            continue
        elif pair == "/*":
            chars[i:i + 2] = "  "
            i += 2
            state = "block"
            continue
        elif text[i] == "'":
            state = "single"
        elif text[i] == '"':
            state = "double"
        elif text[i] == "$":
            match = re.match(r'\$[A-Za-z_][\w]*\$|\$\$', text[i:])
            if match:
                tag = match.group()
                i += len(tag)
                state = "dollar"
                continue
        elif text[i] == ";":
            starts.append(i + 1)
        i += 1
    clean = "".join(chars)
    return [(start, clean[start:end]) for start, end in zip(starts, starts[1:] + [len(clean)]) if clean[start:end].strip()]


def _secret_offsets(text: str, env_example: bool) -> list[int]:
    offsets: list[int] = []
    for match in re.finditer(r'[^\n]*', text):
        line = match.group()
        if not line.strip() or line.lstrip().startswith(("#", "//", "/*", "*")):
            continue
        jwt = JWT.search(line)
        if jwt:
            offsets.append(match.start() + jwt.start())
            continue
        secret = SECRET_NAME.search(line)
        role = SERVICE_ROLE.search(line)
        if env_example:
            if secret:
                assignment = re.search(r'=\s*[\'\"]?([^\'\"\s#]+)', line[secret.end():])
                if assignment and not PLACEHOLDER.match(assignment.group(1)):
                    offsets.append(match.start() + secret.start())
        elif secret or role:
            offsets.append(match.start() + (secret or role).start())
    return offsets


def _normalize_files(
    files,
    prefix: str,
    extension: str = "",
    *,
    allowed_extensions: frozenset[str],
    allowed_filenames: frozenset[str] = frozenset(),
) -> list[tuple[str, str]]:
    """Normalize and validate file input to (filename, content) pairs.

    Accepts a list of contents (auto-named {prefix}_N{extension}) or a dict of
    {filename: content} (keys validated against path traversal and extension allowlist).
    """
    if isinstance(files, dict):
        pairs: list[tuple[str, str]] = []
        for rel_path, text in files.items():
            safe_name = validate_virtual_path(
                rel_path,
                allowed_extensions=allowed_extensions,
                allowed_filenames=allowed_filenames,
            )
            if not isinstance(text, str):
                raise ValueError(f'File content for "{safe_name}" must be a string.')
            pairs.append((safe_name, text))
        return pairs
    if isinstance(files, list):
        pairs = []
        for i, text in enumerate(files):
            if not isinstance(text, str):
                raise ValueError(f'File content at index {i} must be a string.')
            pairs.append((f"{prefix}_{i + 1}{extension}", text))
        return pairs
    raise ValueError(f"{prefix} files must be a list of strings or a dict mapping relative paths to strings.")


def audit_supabase(
    sql_files: list[str] | dict[str, str],
    client_files: list[str] | dict[str, str],
    *,
    max_files: int = MAX_INLINE_FILES,
    max_file_bytes: int = MAX_FILE_BYTES,
    max_total_bytes: int = MAX_INLINE_TOTAL_BYTES,
) -> dict:
    """
    Audit Supabase SQL migrations and client code.

    Args:
        sql_files: List of SQL migration contents, or dict of {filename: content}.
        client_files: List of client code contents, or dict of {filename: content}.

    Returns:
        Dict with summary and findings.
    """
    sql_pairs = _normalize_files(
        sql_files,
        "migration",
        ".sql",
        allowed_extensions=SQL_EXTENSIONS,
        allowed_filenames=frozenset(),
    )
    client_pairs = _normalize_files(
        client_files,
        "client",
        ".ts",
        allowed_extensions=SAFE_CLIENT_EXTENSIONS,
        allowed_filenames=ALLOWED_FILENAMES,
    )

    if len(sql_pairs) + len(client_pairs) > max_files:
        raise PayloadTooLargeError(f"Audit input exceeds maximum allowed {max_files} files.")

    total_bytes = 0
    for file_name, text in (*sql_pairs, *client_pairs):
        size = len(text.encode("utf-8"))
        if size > max_file_bytes:
            raise PayloadTooLargeError(f'File "{file_name}" exceeds maximum allowed size of {max_file_bytes} bytes.')
        total_bytes += size
        if total_bytes > max_total_bytes:
            raise PayloadTooLargeError(f"Audit payload exceeds total {max_total_bytes} bytes limit.")

    findings: list[Finding] = []
    tables: list[tuple[str, str, int, str]] = []
    enabled: set[str] = set()
    functions: set[str] = set()

    # Process SQL files
    for file_name, text in sql_pairs:
        for start, statement in _sql_statements(text):
            for match in TABLE_CREATE.finditer(statement):
                tables.append((file_name, text, start + match.start(), _name(match.group(1))))
            for match in TABLE_ENABLE.finditer(statement):
                enabled.add(_name(match.group(1)))
            policy = POLICY_CREATE.search(statement)
            if policy and TRUE_CLAUSE.search(statement):
                to_roles = re.search(r'\bTO\s+([^\n]+?)(?=\bUSING\b|\bWITH\s+CHECK\b|;|$)', statement, re.I | re.S)
                roles = {r.strip().lower() for r in re.split(r'[\s,]+', to_roles.group(1)) if r.strip()} if to_roles else set()
                if "authenticated" not in roles or bool(roles & {"anon", "public"}):
                    findings.append(_finding("RLS-002", file_name, text, start + policy.start(),
                                             name=policy.group(1), table=policy.group(2)))
            created = FUNCTION_CREATE.search(statement)
            dropped = FUNCTION_DROP.search(statement)
            if created:
                name = _base_name(created.group(1))
                functions.add(name)
                if re.search(r'\bSECURITY\s+DEFINER\b', statement, re.I):
                    has_path = bool(re.search(r'\bSET\s+search_path\s*(?:=|TO)\s*[^;\n]+', statement, re.I))
                    has_guard = bool(re.search(r'auth\.uid\s*\(|current_user_role\b|auth\.role\s*\(|current_setting\s*\(\s*[\'\"]request\.jwt', statement, re.I))
                    if not (has_path and has_guard):
                        findings.append(_finding("RPC-001", file_name, text, start + created.start()))
            elif dropped:
                functions.discard(_base_name(dropped.group(1)))

    # Check for tables without RLS enabled
    for file_name, text, offset, name in tables:
        if name not in enabled:
            findings.append(_finding("RLS-001", file_name, text, offset, name=name.rsplit(".", 1)[-1]))

    # Process client files
    for file_name, text in client_pairs:
        is_env_example = file_name == ".env.example"

        for offset in _secret_offsets(text, is_env_example):
            findings.append(_finding("SEC-001", file_name, text, offset))

        if not is_env_example:
            for match in RPC_CALL.finditer(text):
                name = match.group(1).lower()
                if name not in functions:
                    findings.append(_finding("RPC-002", file_name, text, match.start(), name=name))

    findings.sort(key=lambda f: (f.rule_id, f.file, f.line, f.snippet))

    counts = {"CRITICAL": 0, "HIGH": 0}
    for f in findings:
        counts[f.severity] += 1

    return {
        "summary": {"total": len(findings), "critical": counts["CRITICAL"], "high": counts["HIGH"]},
        "findings": [f.as_dict() for f in findings],
    }