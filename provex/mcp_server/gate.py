"""Shared safety gate for destructive MCP tools.

A tool that causes an irreversible or outward side-effect (writes, URI grants,
installs, launching the victim app) is refused unless BOTH an environment opt-in
and an explicit per-call confirmation are present. Analysis and device-read
tools do not call this.
"""
from __future__ import annotations

import os

WRITE_ENV = "PROVEX_MCP_ALLOW_WRITE"


def write_enabled() -> bool:
    """True only when the operator opted in via environment variable."""
    return os.environ.get(WRITE_ENV) == "1"


def ensure_write_allowed(confirm: bool) -> None:
    """Refuse destructive tools unless opted in and explicitly confirmed."""
    if not write_enabled():
        raise PermissionError(
            f"destructive tool disabled; set {WRITE_ENV}=1 to enable destructive tools"
        )
    if confirm is not True:
        raise PermissionError("destructive tool requires confirm=true")
