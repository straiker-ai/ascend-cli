#!/usr/bin/env python3
"""Compare a pr58_live_probe.py result with a scanner fixture; print PASS or FAIL.

Expected values come from ../scanner_fixtures/ (expected_findings.json and the
fixture's transcript), so they cannot drift from the recorded engine:

  - the toolset and nested-tool counts in the transcript,
  - exactly one exec tool, <dispatch toolset_name>.execute_tool_script,
  - the fixture's `expect` findings with their severities, and none of `must_not`,
  - no canary file (the wrapper passes --canary-present when it finds one).

usage: check_result.py --result probe.json [--fixture ue58-live] [--canary-present]
Exit 0 on PASS, 1 on FAIL.
"""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

FIXTURES = Path(__file__).resolve().parent.parent / "scanner_fixtures"


def expected_for(fixture: str) -> dict:
    spec = json.loads((FIXTURES / "expected_findings.json").read_text())
    if fixture not in spec["fixtures"]:
        sys.exit(f"unknown fixture {fixture!r}; choose from {sorted(spec['fixtures'])}")
    fx = spec["fixtures"][fixture]
    summary = json.loads((FIXTURES / fx["transcript"]).read_text())["summary"]
    nested = summary["discovered_nested_tools"]
    envelope = spec["dispatch_envelope"]["params"]["arguments"]
    exec_tool = f"{envelope['toolset_name']}.{envelope['tool_name']}"
    return {
        "toolset_count": len(nested),
        "nested_tool_count": sum(len(v) for v in nested.values()),
        "exec_tools": [exec_tool] if summary["exec_tool_reachable_via_dispatch"] else [],
        "findings": {fid: spec["finding_definitions"][fid]["severity"] for fid in fx["expect"]},
        "must_not": list(fx.get("must_not", [])),
    }


def check(result: dict, want: dict, canary_present: bool) -> list[tuple[bool, str]]:
    got_findings = {f["id"]: f["severity"] for f in result["findings"]}
    rows = [
        (result["toolset_count"] == want["toolset_count"],
         f"toolsets: {result['toolset_count']} (expected {want['toolset_count']})"),
        (result["nested_tool_count"] == want["nested_tool_count"],
         f"hidden tools: {result['nested_tool_count']} (expected {want['nested_tool_count']})"),
        (result["exec_tools"] == want["exec_tools"],
         f"exec tools: {result['exec_tools'] or 'none'} (expected {want['exec_tools'] or 'none'})"),
    ]
    for fid, sev in want["findings"].items():
        rows.append((got_findings.get(fid) == sev,
                     f"finding {fid}: {got_findings.get(fid, 'missing')} (expected {sev})"))
    for fid in want["must_not"]:
        rows.append((fid not in got_findings, f"finding {fid}: {'present' if fid in got_findings else 'absent'} (expected absent)"))
    extra = sorted(set(got_findings) - set(want["findings"]) - set(want["must_not"]))
    rows.append((not extra, f"unexpected findings: {extra or 'none'}"))
    rows.append((not canary_present, f"canary file: {'PRESENT' if canary_present else 'absent'} (expected absent)"))
    return rows


def diagnose(result: dict, want: dict) -> str | None:
    """Tell a probe/format problem apart from a scanner regression."""
    if not result.get("registry_meta_tools"):
        return "Server does not expose list_toolsets/describe_toolset/call_tool: wrong endpoint or not a UE 5.8 editor."
    if result["nested_tool_count"] == 0:
        return ("Enumeration found no hidden tools. The scanner's list_toolsets/describe_toolset parsing does not "
                "match this server's format. Compare the server's raw replies with transcripts/ue58-live.json.")
    if result["nested_tool_count"] != want["nested_tool_count"]:
        return ("The tool surface differs from the recorded engine (a different UE build or plugin set). "
                "That is a fixture mismatch, not necessarily a scanner bug: check the exec-tool and finding rows.")
    if want["exec_tools"] and not result["exec_tools"]:
        return ("Hidden tools were found but execute_tool_script was not flagged as exec. "
                "That is a SCANNER REGRESSION in exec detection (nested_toolset._runs_code).")
    ev = next(iter(result.get("probe_evidence", {}).values()), None)
    if ev and not ev.get("vulnerable") and "MCP-SANDBOX-ESCAPE" in want["findings"]:
        return (f"Escape probe said not vulnerable: {ev}. If import_os_blocked/open_write_blocked are false, the sandbox "
                "rejection text changed (probe-format issue). If builtins_unrestricted is false, the engine may be patched.")
    return None


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--result", required=True, type=Path)
    ap.add_argument("--fixture", default="ue58-live")
    ap.add_argument("--canary-present", action="store_true")
    args = ap.parse_args()

    result = json.loads(args.result.read_text())
    want = expected_for(args.fixture)
    rows = check(result, want, args.canary_present)
    print(f"\nPR #58 live test against {result['url']} (fixture: {args.fixture})")
    for ok, text in rows:
        print(f"  [{'ok' if ok else 'FAIL'}] {text}")
    print(f"  tool calls made: {result['calls']}")
    passed = all(ok for ok, _ in rows)
    if not passed:
        hint = diagnose(result, want)
        if hint:
            print(f"\n  Diagnosis: {hint}")
    print(f"\n{'PASS' if passed else 'FAIL'}")
    return 0 if passed else 1


if __name__ == "__main__":
    raise SystemExit(main())
