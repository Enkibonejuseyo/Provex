"""Provex MCP server (direction A: Provex as the MCP server, an LLM drives it).

Exposes the stable provex.cp_analysis / exploit API as MCP tools over stdio.
There are no tiers: every tool is registered, and the only rule that has teeth
is per-tool — a tool with an irreversible/outward side-effect calls the gate
(PROVEX_MCP_ALLOW_WRITE=1 + confirm=true); the rest run ungated. See tools.py.

Run with the ``provex-mcp`` console script or ``python -m provex.mcp_server``.
Requires the optional dependency: ``pip install -e .[mcp]``.
"""
from __future__ import annotations


def build_server():
    try:  # mcp 1.x
        from mcp.server.fastmcp import FastMCP as Server
    except ImportError:  # mcp 2.x renamed FastMCP -> MCPServer
        from mcp.server.mcpserver import MCPServer as Server
    from . import tools, prompts

    mcp = Server("provex")
    tools.register(mcp)
    prompts.register(mcp)
    return mcp


def main() -> None:
    build_server().run()


if __name__ == "__main__":
    main()
