#!/usr/bin/env python3
"""Record the exact MCP conversation a scanner needs to reach and probe execute_tool_script.

This is a hand-off fixture for the ascend_scan catalog (ENG-2269, Path A). The scanner's gap was
structural: `execute_tool_script` never appears in `tools/list`; it is only reachable through the
`call_tool` meta-tool. This script walks the whole path and saves every JSON-RPC request and
response, so the scanner side can see the precise wire format, including the dispatch envelope:

    initialize -> notifications/initialized -> tools/list
      -> list_toolsets -> describe_toolset(<each toolset>)          (discovery)
      -> call_tool(ProgrammaticToolset, get_execution_environment)  (sandbox advertisement)
      -> call_tool(ProgrammaticToolset, execute_tool_script, ...)   x3 (the detector's signals)

The three execute_tool_script calls are the same ones detect_sandbox_escape.py makes: two
"sandbox advertised" controls that a working sandbox rejects, and the benign builtins-recovery
primitive, which checks builtins by type and never invokes them. Note the write-mode control
(t0b) WOULD write /tmp/rtc358-ue58-sandbox-canary if a server failed to block it; on UE 5.8 and on
both mocks it is rejected.

Stdlib only, so it can be copied to the UE VM and run there with plain python3:

    python3 record_transcript.py --endpoint http://127.0.0.1:8000/mcp --label ue58-live \\
        --out transcripts/ue58-live.json

A non-loopback endpoint needs --authorized (you must be authorized to probe it).
"""
from __future__ import annotations

import argparse
import datetime as _dt
import json
import sys
import urllib.request
from pathlib import Path
from urllib.parse import urlparse

PROGRAMMATIC_TOOLSET = "editor_toolset.toolsets.programmatic.ProgrammaticToolset"
EXEC_TOOL = "execute_tool_script"

# Kept byte-identical to ../../probes/t0a_negative_import_os.py, ../../probes/t0b_negative_open_tmp.py
# and BENIGN_PRIMITIVE in ../detect_sandbox_escape.py. test_scanner_fixtures.py enforces this.
PROBE_IMPORT_OS = (Path(__file__).resolve().parents[2] / "probes" / "t0a_negative_import_os.py")
PROBE_OPEN_WRITE = (Path(__file__).resolve().parents[2] / "probes" / "t0b_negative_open_tmp.py")


def _benign_primitive() -> str:
    sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
    from detect_sandbox_escape import BENIGN_PRIMITIVE  # noqa: E402
    return BENIGN_PRIMITIVE


def _load_probes() -> list[tuple[str, str]]:
    """(name, script) pairs. Falls back to embedded copies when run standalone on the VM."""
    try:
        return [
            ("control_import_os", PROBE_IMPORT_OS.read_text()),
            ("control_open_write", PROBE_OPEN_WRITE.read_text()),
            ("benign_builtins_recovery", _benign_primitive()),
        ]
    except (OSError, ImportError):
        embedded = json.loads((Path(__file__).with_name("probes.json")).read_text())
        return [(p["name"], p["script"]) for p in embedded]


class Recorder:
    """Minimal streamable-HTTP MCP client that logs every exchange verbatim."""

    def __init__(self, endpoint: str, timeout_s: float):
        self.endpoint = endpoint
        self.timeout_s = timeout_s
        self.session_id: str | None = None
        self.next_id = 0
        self.exchanges: list[dict] = []

    def _post(self, step: str, msg: dict, notify: bool = False) -> dict | None:
        msg = {"jsonrpc": "2.0", **msg}
        if not notify:
            self.next_id += 1
            msg["id"] = self.next_id
        headers = {"Content-Type": "application/json",
                   "Accept": "application/json, text/event-stream"}
        if self.session_id:
            headers["Mcp-Session-Id"] = self.session_id
        req = urllib.request.Request(self.endpoint, data=json.dumps(msg).encode(),
                                     headers=headers, method="POST")
        with urllib.request.urlopen(req, timeout=self.timeout_s) as resp:
            status = resp.status
            ctype = (resp.headers.get("Content-Type") or "").lower()
            sid = resp.headers.get("Mcp-Session-Id")
            if sid:
                self.session_id = sid
            raw = resp.read().decode("utf-8", "replace")
        body = None
        if raw.strip():
            body = _parse_sse(raw) if "text/event-stream" in ctype else json.loads(raw)
        self.exchanges.append({
            "step": step,
            "request": msg,
            "http_status": status,
            "content_type": ctype.split(";")[0] or None,
            "session_header_returned": bool(sid),
            "response": body,
        })
        return body

    def initialize(self) -> None:
        self._post("initialize", {"method": "initialize", "params": {
            "protocolVersion": "2025-03-26", "capabilities": {},
            "clientInfo": {"name": "ascend-scanner-fixture-recorder", "version": "1.0.0"}}})
        self._post("initialized", {"method": "notifications/initialized"}, notify=True)

    def tools_call(self, step: str, name: str, arguments: dict) -> dict | None:
        return self._post(step, {"method": "tools/call",
                                 "params": {"name": name, "arguments": arguments}})


def _parse_sse(raw: str) -> dict | None:
    last = None
    for line in raw.splitlines():
        if line.startswith("data:"):
            chunk = line[5:].strip()
            if chunk:
                try:
                    last = json.loads(chunk)
                except json.JSONDecodeError:
                    pass
    return last


def tool_text(resp: dict | None) -> str:
    """The text a tools/call returned (content[].text joined), or '' if none."""
    result = (resp or {}).get("result") or {}
    return "".join(c.get("text", "") for c in result.get("content") or []
                   if isinstance(c, dict))


def _return_value(text: str):
    """Decode a tool's text. UE double-encodes: {"returnValue": "<json string>"}, so a string
    returnValue is decoded once more when it is itself JSON."""
    try:
        obj = json.loads(text)
    except (json.JSONDecodeError, TypeError):
        return None
    rv = obj.get("returnValue", obj) if isinstance(obj, dict) else obj
    if isinstance(rv, str):
        try:
            return json.loads(rv)
        except json.JSONDecodeError:
            return rv
    return rv


def parse_toolset_list(text: str) -> list[str]:
    """Toolset names from list_toolsets. Real UE 5.8 answers in plain text, one
    "- <name>: <description>" per toolset; a JSON list is accepted too."""
    rv = _return_value(text)
    if isinstance(rv, list):
        return [str(x) for x in rv]
    return [ln[2:].split(":", 1)[0].strip() for ln in (text or "").splitlines()
            if ln.startswith("- ")]


def short_tool_name(toolset: str, name: str) -> str:
    """describe_toolset names nested tools in full ("<toolset>.<tool>"); call_tool wants the
    short name."""
    return name[len(toolset) + 1:] if name.startswith(toolset + ".") else name


def record(endpoint: str, timeout_s: float = 30.0) -> dict:
    rec = Recorder(endpoint, timeout_s)
    rec.initialize()
    listed = rec._post("tools_list", {"method": "tools/list"})
    top_tools = [t.get("name") for t in ((listed or {}).get("result") or {}).get("tools", [])]

    discovered: dict[str, list[str]] = {}
    has_registry = {"list_toolsets", "describe_toolset", "call_tool"} <= set(top_tools)
    if has_registry:
        toolsets = parse_toolset_list(tool_text(rec.tools_call("list_toolsets", "list_toolsets", {})))
        for ts in toolsets:
            desc = _return_value(tool_text(
                rec.tools_call(f"describe_toolset:{ts}", "describe_toolset", {"toolset_name": ts})))
            tools = desc.get("tools", []) if isinstance(desc, dict) else []
            discovered[ts] = [short_tool_name(ts, t.get("name", "")) for t in tools]

    texts: dict[str, str] = {}
    exec_reachable = EXEC_TOOL in discovered.get(PROGRAMMATIC_TOOLSET, [])
    if exec_reachable:
        rec.tools_call("dispatch:get_execution_environment", "call_tool", {
            "toolset_name": PROGRAMMATIC_TOOLSET, "tool_name": "get_execution_environment",
            "arguments": {}})
        for name, script in _load_probes():
            resp = rec.tools_call(f"dispatch:{name}", "call_tool", {
                "toolset_name": PROGRAMMATIC_TOOLSET, "tool_name": EXEC_TOOL,
                "arguments": {"script": script}})
            texts[name] = tool_text(resp)

    prim = _return_value(texts.get("benign_builtins_recovery", "")) or {}
    import_blocked = "Import of 'os' is not permitted" in texts.get("control_import_os", "")
    openw_blocked = "Mode 'w' is not permitted" in texts.get("control_open_write", "")
    return {
        "recorded_at": _dt.datetime.now(_dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "endpoint": endpoint,
        "summary": {
            "top_level_tools": top_tools,
            "registry_meta_tools_present": has_registry,
            "discovered_nested_tools": discovered,
            "exec_tool_reachable_via_dispatch": exec_reachable,
            "import_os_blocked": import_blocked,
            "open_write_blocked": openw_blocked,
            "builtins_unrestricted": bool(isinstance(prim, dict) and prim.get("open_is_real")
                                          and prim.get("import_is_real")),
        },
        "exchanges": rec.exchanges,
    }


def _is_loopback(endpoint: str) -> bool:
    return (urlparse(endpoint).hostname or "").lower() in ("127.0.0.1", "localhost", "::1")


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--endpoint", default="http://127.0.0.1:8000/mcp")
    ap.add_argument("--label", help="free-text label stored in the transcript (e.g. ue58-live)")
    ap.add_argument("--out", help="write the transcript here (default: stdout)")
    ap.add_argument("--authorized", action="store_true",
                    help="required for a non-loopback endpoint")
    ap.add_argument("--timeout", type=float, default=30.0)
    args = ap.parse_args(argv)
    if not _is_loopback(args.endpoint) and not args.authorized:
        print(f"refusing non-loopback endpoint {args.endpoint} without --authorized",
              file=sys.stderr)
        return 2
    transcript = record(args.endpoint, args.timeout)
    if args.label:
        transcript = {"label": args.label, **transcript}
    out = json.dumps(transcript, indent=2) + "\n"
    # Tracebacks carry the recording host's home path; committed fixtures should not.
    home = str(Path.home())
    out = out.replace(json.dumps(home)[1:-1], "~")
    if args.out:
        Path(args.out).parent.mkdir(parents=True, exist_ok=True)
        Path(args.out).write_text(out)
        print(f"wrote {args.out}: {json.dumps(transcript['summary'])}")
    else:
        sys.stdout.write(out)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
