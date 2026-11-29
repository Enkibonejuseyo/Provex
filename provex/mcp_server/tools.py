"""Provex MCP tools — one flat module. No tiers.

The only rule that has teeth: a tool that causes an irreversible or outward
side-effect (writes, URI grants, installs, launching the victim app) calls
``ensure_write_allowed(confirm)``; everything else is ungated. Device vs. no
device is just a prerequisite, not a gate. Per-tool ``annotations`` are advisory
hints for the client, not enforcement.

Tools wrap the stable provex.cp_analysis / exploit API directly (no CLI). They
return the API's JSON-serializable documents and never decide a vulnerability
verdict except ``evaluate_contracts`` (deterministic contract matching).
"""
from __future__ import annotations

import json
import os
import tempfile
from pathlib import Path
from typing import Any, List, Optional

from provex.cp_analysis import (
    collect_metadata,
    validate_metadata,
    build_detection_targets,
    build_handoff,
    build_sqli_scenarios,
    evaluate_scenario_contracts,
    probe_access,
)
from provex.exploit.sqli.adb_requester import AdbRequester
from provex.exploit.sqli.boolean_case import run_boolean_case
from provex.exploit.sqli.union_observation import compare_marker_responses
from provex.exploit.sqli.auto_loop import run_auto_loop

# Optional: present on branches that ship the unauthorized-query scanner.
try:
    from provex.exploit.unauthorized_query import run_unauthorized_query
except ImportError:
    run_unauthorized_query = None

from .gate import ensure_write_allowed

READ = {"readOnlyHint": True, "destructiveHint": False, "openWorldHint": True}
MUTATE = {"readOnlyHint": False, "destructiveHint": True, "openWorldHint": True}


def _adb(adb):
    """Resolve the adb path: explicit arg > PROVEX_MCP_ADB env > 'adb'."""
    return adb or os.environ.get("PROVEX_MCP_ADB") or "adb"


def _serial(serial):
    """Resolve the device serial: explicit arg > PROVEX_MCP_SERIAL env > None."""
    return serial or os.environ.get("PROVEX_MCP_SERIAL") or None


# Reuse AdbRequester instances across calls so the per-requester device/UID
# handshake (AdbRequester.prepare(): get-state + id -u) runs once, not on every
# tool call. Keyed by the full connection config. Assumes sequential use (stdio
# serves one client at a time); it is not guarded for concurrent calls.
_REQUESTERS: dict = {}


def _get_requester(serial, adb, user_id, timeout, max_output, allow_write=False) -> AdbRequester:
    serial, adb = _serial(serial), _adb(adb)
    key = (serial, adb, user_id, timeout, max_output, allow_write)
    requester = _REQUESTERS.get(key)
    if requester is None:
        requester = AdbRequester(serial=serial, user_id=user_id, timeout=timeout,
                                 max_output_bytes=max_output, adb_path=adb, allow_write=allow_write)
        _REQUESTERS[key] = requester
    return requester


def _summary(meta: dict, path: str) -> dict:
    """Compact view of collector metadata so large docs never blow the token
    limit. The full document is written to ``path``; pass it to downstream tools
    via ``metadata_path``."""
    return {
        "package_name": meta.get("package_name"),
        "collection_status": meta.get("collection_status"),
        "provider_count": len(meta.get("providers", [])),
        "providers": [
            {"authority": p.get("authority"), "exported": p.get("exported"),
             "grant_uri_permissions": p.get("grant_uri_permissions"),
             "injection_points": len(p.get("injection_points", []))}
            for p in meta.get("providers", [])
        ],
        "metadata_path": path,
        "note": "Full metadata saved to metadata_path; pass metadata_path to "
                "build_targets/build_handoff_doc/build_scenarios/probe.",
    }


def _load_metadata(metadata: Optional[dict], metadata_path: Optional[str]) -> dict:
    """Accept inline metadata or a path written by ``collect``."""
    if metadata_path:
        return json.loads(Path(metadata_path).read_text(encoding="utf-8-sig"))
    if metadata is None:
        raise ValueError("provide metadata or metadata_path")
    return metadata


def register(mcp) -> None:
    # --- analysis: no device, no side-effects, ungated -----------------------
    @mcp.tool()
    def collect(source: str, save_to: Optional[str] = None, full: bool = False) -> dict:
        """Extract Content Provider metadata from an APK/package/manifest path.

        Metadata can be very large (DEX analysis), so by default the full
        document is written to a file and only a compact summary (+metadata_path)
        is returned; pass that path to downstream tools via ``metadata_path``.
        Set ``full=true`` to return the whole document inline (small apps only).
        ``save_to`` overrides the output path.
        """
        meta = collect_metadata(source)
        if full:
            return meta
        path = save_to or tempfile.NamedTemporaryFile(
            prefix="provex-metadata-", suffix=".json", delete=False).name
        Path(path).write_text(json.dumps(meta, ensure_ascii=False), encoding="utf-8")
        return _summary(meta, path)

    @mcp.tool()
    def validate(metadata: dict) -> dict:
        """Validate a collector metadata document; {valid: true} on success."""
        validate_metadata(metadata)
        return {"valid": True}

    @mcp.tool()
    def build_targets(metadata: Optional[dict] = None, metadata_path: Optional[str] = None,
                      baseline_options: Optional[dict] = None,
                      fixture_recipes: Optional[Any] = None) -> dict:
        """Build detection targets (provider/URI/input routes) from metadata.

        Pass inline ``metadata`` or the ``metadata_path`` returned by ``collect``.
        """
        meta = _load_metadata(metadata, metadata_path)
        return build_detection_targets(meta, baseline_options=baseline_options,
                                       fixture_recipes=fixture_recipes)

    @mcp.tool()
    def build_handoff_doc(metadata: Optional[dict] = None, metadata_path: Optional[str] = None,
                          baseline_options: Optional[dict] = None,
                          fixture_recipes: Optional[Any] = None) -> dict:
        """Build the downstream handoff document from metadata (inline or path)."""
        meta = _load_metadata(metadata, metadata_path)
        return build_handoff(meta, baseline_options=baseline_options,
                             fixture_recipes=fixture_recipes)

    @mcp.tool()
    def build_scenarios(targets: dict, metadata: Optional[dict] = None,
                        metadata_path: Optional[str] = None,
                        fixture_recipes: Optional[Any] = None) -> dict:
        """Build deduplicated SQLi insert/update/query/delete scenario plans.

        Pass inline ``metadata`` or the ``metadata_path`` returned by ``collect``.
        """
        meta = _load_metadata(metadata, metadata_path)
        return build_sqli_scenarios(meta, targets, fixture_recipes=fixture_recipes)

    @mcp.tool()
    def evaluate_contracts(targets: dict, contracts: dict) -> dict:
        """Deterministically compare detection targets with CVE contracts.

        The only judgment tool: freeze payloads discovered in the loop here so
        findings reproduce without an LLM.
        """
        return evaluate_scenario_contracts(targets, contracts)

    # --- device reads: touch a device, no mutation, ungated ------------------
    @mcp.tool(annotations=READ)
    def probe(metadata: Optional[dict] = None, metadata_path: Optional[str] = None,
              serial: Optional[str] = None, adb: Optional[str] = None,
              user_id: int = 0, operations: Optional[List[str]] = None,
              timeout: float = 10.0, max_output: int = 65536) -> dict:
        """Probe which collected URIs respond on the installed app (shell UID).

        Pass inline ``metadata`` or the ``metadata_path`` from ``collect``.
        Never installs apps, changes permissions, or writes provider data.
        """
        meta = _load_metadata(metadata, metadata_path)
        return probe_access(meta, serial=_serial(serial), adb_path=_adb(adb), user_id=user_id,
                            operations=tuple(operations) if operations else ("query", "read"),
                            timeout=timeout, max_output=max_output)

    @mcp.tool(annotations=READ)
    def send_query(uri: str, projection: Optional[List[str]] = None,
                   where: Optional[str] = None, sort: Optional[str] = None,
                   serial: Optional[str] = None, adb: Optional[str] = None, user_id: int = 0,
                   timeout: float = 10.0, max_output: int = 65536) -> dict:
        """Loop primitive: send one query candidate, return the raw observation.

        No mutation and no verdict. Use the returned response profile to craft
        the next payload, then call again.
        """
        requester = _get_requester(serial, adb, user_id, timeout, max_output)
        return requester.execute(uri, "query", projection=projection, where=where, sort=sort)

    @mcp.tool(annotations=READ)
    def boolean_case(uri: str, segment_index: int, true_payload: str, false_payload: str,
                     mode: str, location: str = "path", output_profile: str = "opaque",
                     max_requests: int = 8, serial: Optional[str] = None, adb: Optional[str] = None,
                     user_id: int = 0, timeout: float = 10.0, max_output: int = 65536) -> dict:
        """Boolean-blind observation: baseline/true/false deltas, no SQLi verdict.

        Runs at most ``max_requests`` (<=8) read queries and returns the raw
        per-request observations plus the deterministic comparison. Deciding
        whether this indicates SQLi is the caller's job.
        """
        requester = _get_requester(serial, adb, user_id, timeout, max_output)
        return run_boolean_case(requester, uri, segment_index, true_payload, false_payload,
                                mode=mode, max_requests=max_requests, location=location,
                                output_profile=output_profile)

    @mcp.tool(annotations=READ)
    def auto_sqli(uri: str, segment_index: int, mode: str = "replace", location: str = "path",
                  output_profile: str = "opaque", max_iterations: int = 6, max_requests: int = 8,
                  serial: Optional[str] = None, adb: Optional[str] = None, user_id: int = 0,
                  timeout: float = 10.0, max_output: int = 65536) -> dict:
        """Headless boolean-blind SQLi loop (Direction B): auto-advances payloads
        until a stable response difference or the iteration budget ends.

        Read-only (query probes, no writes). Uses a built-in payload catalog — no
        LLM calls; the underlying engine (auto_loop) also accepts an LLM proposer
        in code. Returns per-iteration observations and the winning pair, if any.
        """
        requester = _get_requester(serial, adb, user_id, timeout, max_output)
        return run_auto_loop(requester, uri, segment_index, mode=mode, location=location,
                             output_profile=output_profile, max_iterations=max_iterations,
                             max_requests=max_requests)

    if run_unauthorized_query is not None:
        @mcp.tool(annotations=READ)
        def unauthorized_query(candidate: dict, context: dict) -> dict:
            """Check whether a provider answers an unauthorized read query."""
            return run_unauthorized_query(candidate, context)

    @mcp.tool(annotations=READ)
    def union_observe(baseline: dict, probe: dict, marker: str,
                      profile: str = "opaque") -> dict:
        """Compare two query responses for reflection of a union marker.

        Pure comparison (no device, no verdict). Pass two ``send_query`` results
        and the injected marker string; returns whether the marker surfaced.
        """
        return compare_marker_responses(baseline, probe, marker, profile=profile)

    # --- destructive: side-effects on a device/app, GATED --------------------
    @mcp.tool(annotations=MUTATE)
    def send_write(uri: str, values: Optional[dict] = None, operation: str = "update",
                   where: Optional[str] = None, serial: Optional[str] = None,
                   adb: Optional[str] = None, user_id: int = 0, timeout: float = 10.0,
                   max_output: int = 65536, confirm: bool = False) -> dict:
        """Gated write-injection loop primitive: one update/delete, raw observation.

        MAY MUTATE DATA. The LLM reads the returned stderr (e.g. a leaked
        SQLiteException) to advance the next values-key/where payload. For
        ``update`` pass ``values`` ({col: {"type": "s"|"i", "value": ...}}); for
        ``delete`` omit it. Requires PROVEX_MCP_ALLOW_WRITE=1 and confirm=true.
        """
        ensure_write_allowed(confirm)
        if operation not in ("update", "delete"):
            raise ValueError("operation must be 'update' or 'delete'")
        requester = _get_requester(serial, adb, user_id, timeout, max_output, allow_write=True)
        return requester.execute(uri, operation, where=where, values=values)

    @mcp.tool(annotations=MUTATE)
    def run_exploit(targets_documents: List[dict], serial: Optional[str] = None,
                    adb: Optional[str] = None, selected: Optional[str] = None,
                    output_root: str = "output", sqli_level: Optional[int] = None,
                    sqli_risk: Optional[int] = None, sqli_max_queries: Optional[int] = None,
                    sqlmap_path: str = "sqlmap", confirm: bool = False) -> dict:
        """Run prepared detection targets against the device. MAY MUTATE DATA.

        Dispatches every scanner via ``selected`` (sqli, path_traversal,
        unauthorized_query, consumer_file_write, intent_grant, encoded_uri_query);
        None runs all. Requires PROVEX_MCP_ALLOW_WRITE=1 and confirm=true.
        """
        ensure_write_allowed(confirm)
        # Imported lazily so the server still builds where the exploit runner
        # is absent (e.g. branches without the full exploit modules).
        from provex.exploit.runner import SCANNERS, run_exploit as _run
        from provex.exploit.cli import _device, _installed

        if selected is not None and selected not in SCANNERS:
            raise ValueError(f"unknown_scanner; choose one of {sorted(SCANNERS)}")
        if not isinstance(targets_documents, list) or not targets_documents:
            raise ValueError("targets_documents must be a non-empty list")
        adb_path = _adb(adb)
        resolved = _device(adb_path, _serial(serial))
        documents = [(f"mcp:{i}", doc) for i, doc in enumerate(targets_documents)]
        return _run(documents, selected=selected, serial=resolved, adb_path=adb_path,
                    output_root=output_root,
                    package_checker=lambda package: _installed(adb_path, resolved, package),
                    sqli_level=sqli_level, sqli_risk=sqli_risk,
                    sqli_max_queries=sqli_max_queries, sqlmap_path=sqlmap_path)
