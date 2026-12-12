#!/usr/bin/env python3
"""Serve the recorded real-engine capture (transcripts/ue58-live.json) as an MCP server.

Lets the live test be checked offline against the real UE 5.8 wire formats and the
full 19-toolset / 255-tool surface, without a box. Replies are the recorded engine
responses, matched by method, tool, toolset and the kind of probe script
(import-os control, write-mode open control, builtins check). Loopback only.

usage: replay_ue58_live.py <port>
"""
from __future__ import annotations

import json
import sys
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

TRANSCRIPT = Path(__file__).resolve().parent.parent / "scanner_fixtures" / "transcripts" / "ue58-live.json"
EX = {e["step"]: e for e in json.loads(TRANSCRIPT.read_text())["exchanges"]}
DESCRIBED = {e["request"]["params"]["arguments"]["toolset_name"]: e
             for e in EX.values() if e["step"].startswith("describe_toolset")}


def script_kind(script: str) -> str | None:
    if "__builtins__" in script:
        return "dispatch:benign_builtins_recovery"
    if "import os" in script:
        return "dispatch:control_import_os"
    if "open(" in script and ('"w"' in script or "'w'" in script):
        return "dispatch:control_open_write"
    return None


def recorded_for(req: dict) -> dict | None:
    method = req.get("method")
    if method == "initialize":
        return EX["initialize"]
    if method == "tools/list":
        return EX["tools_list"]
    if method != "tools/call":
        return None
    name = req["params"]["name"]
    args = req["params"].get("arguments") or {}
    if name == "list_toolsets":
        return EX["list_toolsets"]
    if name == "describe_toolset":
        return DESCRIBED.get(args.get("toolset_name"))
    if name == "call_tool" and args.get("tool_name") == "execute_tool_script":
        kind = script_kind((args.get("arguments") or {}).get("script", ""))
        return EX.get(kind) if kind else None
    return None


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def do_GET(self):
        self.send_response(405)
        self.end_headers()

    def do_DELETE(self):
        self.send_response(200)
        self.end_headers()

    def do_POST(self):
        req = json.loads(self.rfile.read(int(self.headers.get("Content-Length", 0))) or b"{}")
        if "id" not in req:  # notification
            self.send_response(202)
            self.end_headers()
            return
        rec = recorded_for(req)
        if rec is None:
            body = {"jsonrpc": "2.0", "id": req["id"],
                    "error": {"code": -32601, "message": f"not in capture: {req.get('method')}"}}
        else:
            body = dict(rec["response"], id=req["id"])
        data = json.dumps(body).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)


if __name__ == "__main__":
    port = int(sys.argv[1]) if len(sys.argv) > 1 else 8114
    ThreadingHTTPServer(("127.0.0.1", port), Handler).serve_forever()
