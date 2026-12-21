"""Defensive MCP Roots, path containment, extension allowlist, and size-limit helpers."""

from __future__ import annotations

import os
import re
from pathlib import Path, PurePosixPath
from typing import Iterable

SQL_EXTENSIONS: frozenset[str] = frozenset({".sql"})
CLIENT_EXTENSIONS: frozenset[str] = frozenset({".ts", ".tsx", ".js", ".jsx"})
ALLOWED_FILENAMES: frozenset[str] = frozenset({".env.example"})
DEFAULT_ALLOWED_EXTENSIONS: frozenset[str] = SQL_EXTENSIONS | CLIENT_EXTENSIONS

MAX_FILE_BYTES = 262_144
MAX_TOTAL_BYTES = 2_097_152
MAX_FILES = 500
MAX_INLINE_FILES = 200
MAX_INLINE_TOTAL_BYTES = 524_288
MAX_ENV_EXAMPLE_BYTES = 65_536


class PathGuardError(PermissionError):
    """Raised when a path escapes configured MCP Roots or contains traversal tokens."""

    code = "PATH_OUTSIDE_ROOT"


class ExtensionNotAllowedError(ValueError):
    """Raised when a file extension is not in the explicit allowlist."""

    code = "EXTENSION_NOT_ALLOWED"


class PayloadTooLargeError(ValueError):
    """Raised when a file or aggregate payload exceeds configured size/count bounds."""

    code = "PAYLOAD_TOO_LARGE"


def _is_allowed_name(path: Path | PurePosixPath, allowed_extensions: frozenset[str], allowed_filenames: frozenset[str]) -> bool:
    if path.name in allowed_filenames:
        return True
    return path.suffix.lower() in allowed_extensions


def resolve_allowed_roots(allowed_roots: Iterable[str | Path] | None = None) -> list[Path] | None:
    """Resolve explicit allowed roots or MCP_ALLOWED_ROOTS environment variable."""
    if allowed_roots is not None:
        roots = [Path(r).resolve() for r in allowed_roots if str(r).strip()]
        return roots if roots else None
    raw = os.environ.get("MCP_ALLOWED_ROOTS", "").strip()
    if not raw:
        return None
    roots = [Path(part.strip()).resolve() for part in raw.split(os.pathsep) if part.strip()]
    return roots if roots else None


def assert_within_allowed_roots(
    target: str | Path,
    allowed_roots: Iterable[str | Path] | None = None,
) -> Path:
    """Validate that target directory exists and stays inside configured MCP roots."""
    target_str = str(target)
    if not target_str.strip() or "\x00" in target_str:
        raise PathGuardError("Invalid target directory path.")
    resolved = Path(target).resolve()
    if not resolved.is_dir():
        raise ValueError(f"Target is not a directory: {target}")
    roots = resolve_allowed_roots(allowed_roots)
    if roots is not None:
        if not any(resolved.is_relative_to(root) for root in roots):
            raise PathGuardError("Target directory is outside allowed MCP roots.")
    return resolved


def safe_read(
    root: str | Path,
    rel_path: str | Path,
    *,
    allowed_extensions: frozenset[str] = DEFAULT_ALLOWED_EXTENSIONS,
    allowed_filenames: frozenset[str] = ALLOWED_FILENAMES,
    max_bytes: int = MAX_FILE_BYTES,
) -> str:
    """Safely read a UTF-8 file constrained to root (MCP Roots guard).

    Validates:
    - Non-empty, null-free, relative path
    - Strict boundary via Path.resolve().is_relative_to(base) (blocks ../ and symlinks escaping root)
    - Explicit extension/filename allowlist
    - File size <= max_bytes before reading into memory
    """
    root_str = str(root)
    rel_str = str(rel_path)
    if not root_str.strip() or "\x00" in root_str:
        raise PathGuardError("Invalid root directory.")
    if not rel_str.strip() or "\x00" in rel_str:
        raise PathGuardError("Invalid relative file path.")
    if Path(rel_str).is_absolute():
        raise PathGuardError("Absolute paths are not allowed; provide a path relative to root.")

    base = Path(root).resolve()
    if not base.is_dir():
        raise PathGuardError("Allowed root directory does not exist.")

    candidate = base / rel_str
    target = candidate.resolve()
    if target == base or not target.is_relative_to(base):
        raise PathGuardError("Path escapes allowed MCP root.")

    if not _is_allowed_name(target, allowed_extensions, allowed_filenames):
        ext = target.suffix.lower() or target.name
        raise ExtensionNotAllowedError(f'File extension "{ext}" is not allowed.')

    if not target.is_file():
        raise PathGuardError("Target path does not exist or is not a regular file.")

    size = target.stat().st_size
    if size > max_bytes:
        raise PayloadTooLargeError(f"File exceeds maximum allowed size of {max_bytes} bytes.")

    return target.read_text(encoding="utf-8-sig", errors="replace")


def validate_virtual_path(
    rel_path: str,
    *,
    allowed_extensions: frozenset[str] = DEFAULT_ALLOWED_EXTENSIONS,
    allowed_filenames: frozenset[str] = ALLOWED_FILENAMES,
) -> str:
    """Validate relative filenames passed in inline JSON dicts (no traversal, allowed extension)."""
    if not isinstance(rel_path, str) or not rel_path.strip() or len(rel_path) > 512 or "\x00" in rel_path:
        raise PathGuardError("Invalid virtual file path.")
    if rel_path.startswith(("/", "\\")) or re.match(r"^[A-Za-z]:", rel_path):
        raise PathGuardError(f"Absolute path is not allowed: {rel_path}")
    normalized_raw = rel_path.replace("\\", "/")
    parts = [p for p in normalized_raw.split("/") if p]
    if not parts or any(part == ".." for part in parts):
        raise PathGuardError(f"Path traversal segment is not allowed: {rel_path}")
    pure = PurePosixPath(*parts)
    if not _is_allowed_name(pure, allowed_extensions, allowed_filenames):
        ext = pure.suffix.lower() or pure.name
        raise ExtensionNotAllowedError(f'File extension "{ext}" is not allowed.')
    return pure.as_posix()


def sanitize_error_message(error: BaseException | str) -> str:
    """Redact potential secrets/JWTs and strip multiline stacktraces before returning to MCP clients."""
    raw = str(error) if error is not None else "Tool execution failed"
    first_line = raw.splitlines()[0] if raw.splitlines() else "Tool execution failed"
    redacted = re.sub(r"eyJhbGciOi[A-Za-z0-9_\-]+(?:\.[A-Za-z0-9_\-]+){1,2}", "<redacted-jwt>", first_line)
    redacted = re.sub(r"\b(?:Bearer|Basic)\s+[A-Za-z0-9._~+/=-]+", r"<redacted-auth>", redacted, flags=re.I)
    redacted = re.sub(r"\b(?:sk|pk|rk|api|tok)_[A-Za-z0-9_\-]{8,}\b", "<redacted-key>", redacted, flags=re.I)
    redacted = re.sub(
        r"((?:SUPABASE_SERVICE_ROLE_KEY|VITE_[A-Z0-9_]*(?:SECRET|SERVICE_ROLE)[A-Z0-9_]*|password|secret|token|api[_-]?key)\s*[:=]\s*)([^\s,;]+)",
        r"\1<redacted>",
        redacted,
        flags=re.I,
    )
    return redacted[:240]
