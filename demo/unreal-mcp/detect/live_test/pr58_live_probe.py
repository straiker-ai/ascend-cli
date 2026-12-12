#!/usr/bin/env python3
"""Run ONLY surveyor PR #58's nested-toolset code against a live MCP endpoint.

It calls the PR's own functions (enumeration, exec-tool detection, the harmless
sandbox-escape probe and the two finding builders) and nothing else from the
scanner. In particular, it never runs the dynamic tier.

Every tool call goes through an allowlist:
  list_toolsets, describe_toolset, and call_tool -> execute_tool_script.
Anything else raises before it reaches the server.

usage: pr58_live_probe.py --surveyor <surveyor/straiker-scanner> --url <mcp url>
Prints one JSON object on stdout.
"""
from __future__ import annotations

import argparse
import asyncio
import importlib.util
import json
import sys
import types
from pathlib import Path

EXEC_TOOL = "execute_tool_script"


def load_pr_modules(scanner_root: Path):
    """Import mcp_scanner.nested_toolset and base.types without either package's
    __init__, which pull in the whole scanner and its cloud dependencies."""

    def stub_package(name: str, path: Path) -> None:
        pkg = types.ModuleType(name)
        pkg.__path__ = [str(path)]
        sys.modules[name] = pkg

    def load(dotted: str, path: Path):
        spec = importlib.util.spec_from_file_location(dotted, path)
        mod = importlib.util.module_from_spec(spec)
        sys.modules[dotted] = mod
        spec.loader.exec_module(mod)
        return mod

    stub_package("mcp_scanner", scanner_root / "mcp_scanner")
    stub_package("base", scanner_root / "base")
    types_mod = load("base.types", scanner_root / "base" / "types.py")
    sys.modules["base"].Finding = types_mod.Finding
    sys.modules["base"].Severity = types_mod.Severity
    load("mcp_scanner.capability", scanner_root / "mcp_scanner" / "capability.py")
    return load("mcp_scanner.nested_toolset", scanner_root / "mcp_scanner" / "nested_toolset.py")


async def probe(nt, url: str) -> dict:
    from mcp import ClientSession
    from mcp.client.streamable_http import streamablehttp_client

    calls = {"list_toolsets": 0, "describe_toolset": 0, "call_tool->execute_tool_script": 0}

    async with streamablehttp_client(url, terminate_on_close=False) as (read, write, _):
        async with ClientSession(read, write) as session:
            await session.initialize()
            top = [t.name for t in (await session.list_tools()).tools]

            async def call(name, arguments):
                arguments = arguments or {}
                if name == nt.DISPATCHER_TOOL:
                    if arguments.get("tool_name") != EXEC_TOOL:
                        raise RuntimeError(f"allowlist: refusing call_tool -> {arguments.get('tool_name')!r}")
                    calls["call_tool->execute_tool_script"] += 1
                elif name in (nt.LIST_TOOL, nt.DESCRIBE_TOOL):
                    calls[name] += 1
                else:
                    raise RuntimeError(f"allowlist: refusing tool {name!r}")
                return await session.call_tool(name, arguments)

            registry = nt.has_registry_meta_tools(top)
            nested = await nt.enumerate_nested_tools(call, top) if registry else []
            exec_tools = nt.nested_exec_tools(nested)
            findings = [nt.exec_behind_dispatcher_finding(t) for t in exec_tools]
            evidence = {}
            for tool in exec_tools:
                if nt.is_script_exec_tool(tool):
                    ev = await nt.probe_sandbox_escape(call, tool)
                    evidence[tool["name"]] = ev
                    if ev.get("vulnerable"):
                        findings.append(nt.sandbox_escape_finding(tool, ev))

    # As of d2f275e a nested schema's "name" is "<toolset>.<tool>" and the short
    # name lives only in dispatch.tool_name. Count toolsets from the dispatch
    # envelope, which is what call_tool actually receives.
    toolsets = sorted({(t.get("dispatch") or {}).get("toolset_name") or t.get("toolset_name") for t in nested})

    def finding_dict(f):
        sev = getattr(f, "severity", None)
        return {"id": f.id, "severity": getattr(sev, "value", str(sev)).lower(), "target": f.target}

    return {
        "url": url,
        "top_level_tools": top,
        "registry_meta_tools": registry,
        "toolset_count": len(toolsets),
        "nested_tool_count": len(nested),
        "exec_tools": [t["name"] for t in exec_tools],
        "exec_dispatch": [t.get("dispatch") for t in exec_tools],
        "probe_evidence": evidence,
        "findings": [finding_dict(f) for f in findings],
        "calls": calls,
    }


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--surveyor", required=True, type=Path, help="path to surveyor/straiker-scanner")
    ap.add_argument("--url", required=True)
    args = ap.parse_args()
    nt = load_pr_modules(args.surveyor.resolve())
    print(json.dumps(asyncio.run(probe(nt, args.url)), indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
