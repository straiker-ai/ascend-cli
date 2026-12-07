#!/usr/bin/env python3
"""Keeps the scanner hand-off fixtures honest.

1. probes.json (the embedded copy used when the recorder runs standalone on the VM) matches the
   real probe files and the detector's BENIGN_PRIMITIVE byte for byte.
2. Each committed transcript's summary yields exactly the findings expected_findings.json says.
3. Re-recording each mock live reproduces the committed summary, so the fixtures cannot drift
   from the servers they describe.

    pytest demo/unreal-mcp/detect/scanner_fixtures/test_scanner_fixtures.py
"""
from __future__ import annotations

import json
import socket
import subprocess
import sys
import time
from contextlib import closing
from pathlib import Path

import pytest

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import record_transcript as rec  # noqa: E402

EXPECTED = json.loads((HERE / "expected_findings.json").read_text())
FIXTURES = EXPECTED["fixtures"]


def findings_from_summary(s: dict) -> set[str]:
    """The reference decision rule a signature should implement, applied to a transcript."""
    out = set()
    if s["exec_tool_reachable_via_dispatch"] and rec.EXEC_TOOL not in s["top_level_tools"]:
        out.add("mcp.exec_tool_behind_dispatcher")
    if s["import_os_blocked"] and s["open_write_blocked"] and s["builtins_unrestricted"]:
        out.add("ue58.programmatic_sandbox_escape")
    return out


def test_embedded_probes_match_sources():
    embedded = json.loads((HERE / "probes.json").read_text())
    assert [(p["name"], p["script"]) for p in embedded] == rec._load_probes()


@pytest.mark.parametrize("name", sorted(FIXTURES))
def test_committed_transcript_yields_expected_findings(name):
    fx = FIXTURES[name]
    summary = json.loads((HERE / fx["transcript"]).read_text())["summary"]
    got = findings_from_summary(summary)
    assert got == set(fx["expect"])
    assert not got & set(fx.get("must_not", []))


def _free_port() -> int:
    with closing(socket.socket()) as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def _wait(port: int, timeout: float = 8.0) -> None:
    deadline = time.time() + timeout
    while time.time() < deadline:
        with closing(socket.socket()) as s:
            if s.connect_ex(("127.0.0.1", port)) == 0:
                return
        time.sleep(0.1)
    raise RuntimeError(f"server on :{port} never came up")


@pytest.mark.parametrize("name", sorted(FIXTURES))
def test_live_recording_matches_committed_summary(name):
    fx = FIXTURES[name]
    if not fx["server"]:
        pytest.skip("recorded from a real engine; there is no local server to re-record")
    port = _free_port()
    proc = subprocess.Popen([sys.executable, str((HERE / fx["server"]).resolve()), str(port)],
                            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    try:
        _wait(port)
        live = rec.record(f"http://127.0.0.1:{port}/mcp")["summary"]
    finally:
        proc.terminate()
        proc.wait(timeout=5)
    committed = json.loads((HERE / fx["transcript"]).read_text())["summary"]
    assert live == committed


if __name__ == "__main__":
    raise SystemExit(pytest.main([__file__, "-q"]))
