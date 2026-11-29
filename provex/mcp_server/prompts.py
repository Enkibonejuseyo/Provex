"""MCP prompts and resources.

Exposes the payload-advancement methodology so the LLM drives the loop
consistently instead of re-deriving it each session, and surfaces reference
material (methodology, scanner list) as resources the client can pull in.
"""
from __future__ import annotations

METHODOLOGY = """# Provex payload-advancement loop

Roles — keep them separate:
- **LLM proposes & interprets.** You craft payloads and read observations.
- **Provex executes & observes, deterministically.** Tools return raw results
  and fingerprints; they never decide a verdict.
- **Judgment is deterministic.** `boolean_case` fingerprints and
  `evaluate_contracts` contract-matching decide reproducibility — not the LLM.

## Read loop (query-location SQLi: path / where / projection / sort)
1. `send_query` a baseline, then candidate payloads; or run `boolean_case`
   (true vs false payload) directly.
2. `boolean_case` returns `baseline_matches_true` / `baseline_matches_false`.
   `true` matching baseline while `false` differs = `stable_response_difference`
   = boolean-blind SQLi signal. (You interpret; the tool stays `not_evaluated`.)
3. Refine payloads from the deltas and repeat.

## Write loop (values-key / where SQLi via update/delete) — GATED
1. `send_write` (needs `PROVEX_MCP_ALLOW_WRITE=1` + `confirm=true`).
2. Read the returned **stderr**: a leaked `SQLiteException` (e.g.
   `... UPDATE t SET col'=? ...`) shows the column name/where reaches SQL.
3. Advance the values-key or where payload and repeat.

## Freeze (make it reproducible without an LLM)
When a payload reliably distinguishes, capture it:
`build_scenarios` → `evaluate_contracts` against CVE contracts. A `passed`
regression report reproduces the finding with no LLM and no device.

## Safety
Read tools are ungated. Write tools (`run_exploit`, `send_write`) are gated and
mutate device/app data with no rollback — use isolated, authorized test devices.
"""


def register(mcp) -> None:
    @mcp.prompt(
        name="payload_loop",
        description="Guide for driving the Provex SQLi payload-advancement loop",
    )
    def payload_loop(target_uri: str = "", location: str = "path") -> str:
        head = f"Drive the Provex SQLi loop against {target_uri!r} (location={location})." \
            if target_uri else "Drive the Provex SQLi payload-advancement loop."
        return head + "\n\n" + METHODOLOGY

    @mcp.resource(
        "provex://methodology",
        name="methodology",
        description="Provex MCP payload-advancement methodology",
        mime_type="text/markdown",
    )
    def methodology() -> str:
        return METHODOLOGY

    @mcp.resource(
        "provex://scanners",
        name="scanners",
        description="run_exploit scanners available on this branch",
        mime_type="text/markdown",
    )
    def scanners() -> str:
        try:
            from provex.exploit.runner import SCANNERS
        except Exception as exc:  # exploit runner may be absent on some branches
            return f"scanners unavailable: {exc}"
        lines = [f"- `{name}` — operations {sorted(ops)}" for name, ops in sorted(SCANNERS.items())]
        return "# run_exploit scanners (selected=)\n\n" + "\n".join(lines)
