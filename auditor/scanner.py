"""Static project scanner using only the Python standard library."""

from __future__ import annotations

import os
import re
from dataclasses import dataclass
from pathlib import Path

from .rules import RULES
from .safe_io import (
    ALLOWED_FILENAMES,
    CLIENT_EXTENSIONS,
    MAX_FILE_BYTES,
    MAX_FILES,
    MAX_TOTAL_BYTES,
    PayloadTooLargeError,
    SQL_EXTENSIONS,
    assert_within_allowed_roots,
    safe_read,
)

SKIP_DIRS = {"node_modules", ".git", "dist", "build"}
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


def _finding(rule_id: str, path: Path, root: Path, text: str, offset: int, **fix_fields: str) -> Finding:
    rule = RULES[rule_id]
    return Finding(rule_id, rule.severity, rule.title, path.relative_to(root).as_posix(),
                   _line(text, offset), _snippet(text, offset), rule.fix.format(**fix_fields))


def _sql_statements(text: str) -> list[tuple[int, str]]:
    """Split at SQL semicolons outside comments, quotes, and dollar bodies.

    Comments are replaced with spaces so offsets and line numbers remain stable.
    """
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


def _files(root: Path, max_files: int = MAX_FILES) -> tuple[list[Path], list[Path]]:
    sql: list[Path] = []
    client: list[Path] = []
    for directory, dirs, names in os.walk(root):
        dirs[:] = sorted(d for d in dirs if d not in SKIP_DIRS)
        for filename in sorted(names):
            if len(sql) + len(client) >= max_files:
                raise PayloadTooLargeError(f"Project exceeds maximum allowed {max_files} scannable files.")
            path = Path(directory) / filename
            if path.suffix.lower() in SQL_EXTENSIONS:
                sql.append(path)
            elif path.parent == root and filename in ALLOWED_FILENAMES:
                client.append(path)
            elif path.suffix.lower() in CLIENT_EXTENSIONS and "src" in path.relative_to(root).parts[:-1]:
                client.append(path)
    return sorted(sql, key=lambda p: (p.name.lower(), p.as_posix().lower())), sorted(client)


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


def scan_project(
    target: str | Path,
    *,
    allowed_roots: list[str | Path] | None = None,
    max_file_bytes: int = MAX_FILE_BYTES,
    max_total_bytes: int = MAX_TOTAL_BYTES,
    max_files: int = MAX_FILES,
) -> list[Finding]:
    """Return findings for a project, ordered by rule and source location."""
    root = assert_within_allowed_roots(target, allowed_roots=allowed_roots)
    sql_files, client_files = _files(root, max_files=max_files)
    findings: list[Finding] = []
    tables: list[tuple[Path, str, int, str]] = []
    enabled: set[str] = set()
    functions: set[str] = set()
    total_bytes = 0

    for path in sql_files:
        rel_path = path.relative_to(root)
        text = safe_read(
            root,
            rel_path,
            allowed_extensions=SQL_EXTENSIONS,
            allowed_filenames=frozenset(),
            max_bytes=max_file_bytes,
        )
        total_bytes += len(text.encode("utf-8"))
        if total_bytes > max_total_bytes:
            raise PayloadTooLargeError(f"Total scanned content exceeds {max_total_bytes} bytes limit.")
        for start, statement in _sql_statements(text):
            for match in TABLE_CREATE.finditer(statement):
                tables.append((path, text, start + match.start(), _name(match.group(1))))
            for match in TABLE_ENABLE.finditer(statement):
                enabled.add(_name(match.group(1)))
            policy = POLICY_CREATE.search(statement)
            if policy and TRUE_CLAUSE.search(statement):
                to_roles = re.search(r'\bTO\s+([^\n]+?)(?=\bUSING\b|\bWITH\s+CHECK\b|;|$)', statement, re.I | re.S)
                roles = {r.strip().lower() for r in re.split(r'[\s,]+', to_roles.group(1)) if r.strip()} if to_roles else set()
                if "authenticated" not in roles or bool(roles & {"anon", "public"}):
                    findings.append(_finding("RLS-002", path, root, text, start + policy.start(),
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
                        findings.append(_finding("RPC-001", path, root, text, start + created.start()))
            elif dropped:
                functions.discard(_base_name(dropped.group(1)))

    for path, text, offset, name in tables:
        if name not in enabled:
            findings.append(_finding("RLS-001", path, root, text, offset, name=name.rsplit(".", 1)[-1]))

    for path in client_files:
        rel_path = path.relative_to(root)
        text = safe_read(
            root,
            rel_path,
            allowed_extensions=CLIENT_EXTENSIONS,
            allowed_filenames=ALLOWED_FILENAMES,
            max_bytes=max_file_bytes,
        )
        total_bytes += len(text.encode("utf-8"))
        if total_bytes > max_total_bytes:
            raise PayloadTooLargeError(f"Total scanned content exceeds {max_total_bytes} bytes limit.")
        for offset in _secret_offsets(text, path.name == ".env.example"):
            findings.append(_finding("SEC-001", path, root, text, offset))
        if path.name != ".env.example":
            for match in RPC_CALL.finditer(text):
                name = match.group(1).lower()
                if name not in functions:
                    findings.append(_finding("RPC-002", path, root, text, match.start(), name=name))

    return sorted(findings, key=lambda f: (f.rule_id, f.file, f.line, f.snippet))
