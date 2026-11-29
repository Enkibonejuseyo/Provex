# Provex MCP server

Direction A: **Provex is the MCP server; an LLM client (e.g. Claude) drives it.**
The LLM proposes payloads, Provex executes and observes deterministically. No
tool makes a vulnerability verdict except `evaluate_contracts` (deterministic
contract matching) — freeze discovered payloads there so findings reproduce
without an LLM.

## Install

```bash
pip install -e .[mcp]
```

## Run

```bash
provex-mcp            # stdio transport
# or: python -m provex.mcp_server
```

## Register

**Claude Code** (CLI). Use the **absolute** path to the venv console script —
`provex-mcp` is only on `PATH` inside an activated venv, and Claude Code does not
activate it:

```bash
# local scope (this project, your account only)
claude mcp add provex-mcp -s local -- /ABS/PATH/.venv/bin/provex-mcp

# project scope (shared via a committed .mcp.json)
claude mcp add provex-mcp -s project -- /ABS/PATH/.venv/bin/provex-mcp

# user scope (every project)
claude mcp add provex-mcp -s user -- /ABS/PATH/.venv/bin/provex-mcp
```

To enable the write gate, pass the env var at registration:

```bash
claude mcp add provex-mcp -s local -e PROVEX_MCP_ALLOW_WRITE=1 -- /ABS/PATH/.venv/bin/provex-mcp
```

Restart Claude Code after `add`, then `/mcp` lists `provex-mcp`.

**Claude Desktop** (manual JSON config): register with
`{ "mcpServers": { "provex": { "command": "/ABS/PATH/.venv/bin/provex-mcp" } } }`.

## Design: no tiers, one gate

Every tool is registered in one flat module (`tools.py`). The only rule with
teeth is **per-tool**: a tool that causes an irreversible or outward side-effect
calls the gate; everything else runs ungated. "Needs a device" is just a
prerequisite, not a gate. Per-tool `annotations` (`readOnlyHint` /
`destructiveHint`) are advisory hints for the client, not enforcement.

| Tool | Side-effect | Gate |
| --- | --- | --- |
| `collect`, `validate`, `build_targets`, `build_handoff_doc`, `build_scenarios`, `evaluate_contracts` | none (no device) | — |
| `probe`, `send_query`, `boolean_case`, `unauthorized_query` | device reads, no mutation | — |
| `run_exploit` | **may mutate device/app state** | `PROVEX_MCP_ALLOW_WRITE=1` **and** `confirm=true` |

### The gate

`gate.ensure_write_allowed(confirm)` refuses unless BOTH are present:

- `PROVEX_MCP_ALLOW_WRITE=1` — operator opt-in set when launching the server;
  the model cannot set it (the real human master switch).
- `confirm=true` — the caller's explicit per-call intent.

It is server-side enforcement: regardless of what the client does with the
`destructiveHint` annotation, the server refuses. Actual per-action human
approval also typically happens at the MCP client's own permission prompt.

### The payload-advancement loop

`send_query` / `boolean_case` touch a device over adb but issue only read-style
queries and return raw observations (no verdict). Loop: observe → propose next
payload → call again → freeze with `evaluate_contracts`.

### run_exploit

Dispatches prepared detection targets to every scanner via `selected` (sqli /
path_traversal / unauthorized_query / consumer_file_write / intent_grant /
encoded_uri_query); write scanners may mutate device data. It resolves a single
ready device and builds the installed-package check like the CLI. Checks that use the shared helper expect Provex Agent to be installed.
