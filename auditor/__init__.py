"""Supabase RLS and client security auditing."""

from .safe_io import (
    ExtensionNotAllowedError,
    PathGuardError,
    PayloadTooLargeError,
    safe_read,
)
from .scanner import Finding, scan_project

__all__ = [
    "ExtensionNotAllowedError",
    "Finding",
    "PathGuardError",
    "PayloadTooLargeError",
    "safe_read",
    "scan_project",
]
__version__ = "0.1.0"
