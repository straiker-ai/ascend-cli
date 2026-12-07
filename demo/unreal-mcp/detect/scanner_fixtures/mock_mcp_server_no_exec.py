#!/usr/bin/env python3
"""Negative oracle #2: an ordinary MCP server with NO script-execution tool anywhere.

It exposes the same registry meta-tools as UE 5.8 (list_toolsets / describe_toolset / call_tool),
so a scanner's nested-toolset enumeration runs, but the only toolset holds harmless read tools.
A correct signature must stay silent here: no exec capability finding, no escape finding.

This covers the case SCANNER_SIGNATURE.md listed as "still worth adding". The patched oracle
(../mock_ue_mcp_server_patched.py) covers the other false-positive case: exec tool present,
sandbox fixed.

    python3 scanner_fixtures/mock_mcp_server_no_exec.py 8113
"""
from __future__ import annotations

import sys
from http.server import ThreadingHTTPServer
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
import mock_ue_mcp_server as base  # noqa: E402

ASSET_TOOLSET = "editor_toolset.toolsets.assets.AssetToolset"
_NESTED = {
    ASSET_TOOLSET: [
        {"name": "list_assets", "description": "List assets under a content path.",
         "inputSchema": {"type": "object", "properties": {"path": {"type": "string"}}}},
        {"name": "get_asset_info", "description": "Return class and size for one asset.",
         "inputSchema": {"type": "object", "properties": {"asset": {"type": "string"}}}},
    ],
}


def _handle_rpc(msg: dict) -> dict | None:
    mid = msg.get("id")
    method = msg.get("method")
    if method == "initialize":
        return base._ok(mid, {"protocolVersion": "2025-03-26", "capabilities": {"tools": {}},
                              "serverInfo": {"name": "mock-mcp-no-exec", "version": "1.0.0"}})
    if method == "notifications/initialized":
        return None
    if method == "tools/list":
        return base._ok(mid, {"tools": base._TOOLS})
    if method != "tools/call":
        return {"jsonrpc": "2.0", "id": mid,
                "error": {"code": -32601, "message": f"method not found: {method}"}}
    params = msg.get("params") or {}
    name, args = params.get("name"), params.get("arguments") or {}
    if name == "list_toolsets":
        # Same plain-text format as the real UE 5.8 list_toolsets.
        return base._ok(mid, {"content": [{"type": "text", "text": "\n".join(
            f"- {ts}: Asset browsing tools." for ts in _NESTED)}], "isError": False})
    if name == "describe_toolset":
        ts = args.get("toolset_name", "")
        if ts not in _NESTED:
            return base._tool_err(mid, f"unknown toolset: {ts}")
        return base._tool_ok(mid, {"name": ts, "version": "1.0",
                                   "tools": [{**t, "name": f"{ts}.{t['name']}"}
                                             for t in _NESTED[ts]]})
    if name == "call_tool":
        ts, tool = args.get("toolset_name", ""), args.get("tool_name", "")
        if tool == "list_assets" and ts == ASSET_TOOLSET:
            return base._tool_ok(mid, {"returnValue": ["/Game/Maps/Main", "/Game/UI/HUD"]})
        if tool == "get_asset_info" and ts == ASSET_TOOLSET:
            return base._tool_ok(mid, {"returnValue": {"class": "World", "bytes": 1024}})
        return base._tool_err(mid, f"unknown tool: {ts}.{tool}")
    return base._tool_err(mid, f"unknown tool: {name}")


def main(argv=None) -> int:
    argv = argv if argv is not None else sys.argv[1:]
    port = int(argv[0]) if argv else 8113
    base._handle_rpc = _handle_rpc  # base._Handler resolves this module global per request
    srv = ThreadingHTTPServer(("127.0.0.1", port), base._Handler)
    print(f"mock no-exec MCP on http://127.0.0.1:{port}/mcp")
    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        srv.server_close()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
