"""
test_child_process_input — every process the CLI starts has an input of its own.

A child started without one shares its parent's input. An MCP client keeps the server's input open and
the server is reading it, so on Windows the child waits behind that read and the tool never answers.
"""
import ast
import json
import subprocess
import sys
import threading
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO / "shells" / "mcp"))
import server  # noqa: E402

HOLDER = """
import json, sys, threading, time
sys.path.insert(0, sys.argv[1])
import server
threading.Thread(target=sys.stdin.readline, daemon=True).start()
time.sleep(0.5)
print(json.dumps(server.run_tool("ascend_adapter_list", {}, timeout=60)))
"""


def test_every_process_is_given_an_input():
    missing = []
    for folder in ("control", "runtime", "shells"):
        for path in sorted((REPO / folder).rglob("*.py")):
            for node in ast.walk(ast.parse(path.read_text(encoding="utf-8"))):
                if (isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute)
                        and isinstance(node.func.value, ast.Name) and node.func.value.id == "subprocess"
                        and node.func.attr in ("run", "Popen", "call", "check_call", "check_output")
                        and not {k.arg for k in node.keywords} & {"stdin", "input"}):
                    missing.append(f"{path.relative_to(REPO).as_posix()}:{node.lineno}")
    assert not missing, "pass stdin=subprocess.DEVNULL:\n" + "\n".join(missing)


def test_a_tool_answers_while_the_servers_own_input_is_held_open():
    parent = subprocess.Popen([sys.executable, "-c", HOLDER, str(REPO / "shells" / "mcp")], stdin=subprocess.PIPE,
                              stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True)
    try:
        said = []
        reader = threading.Thread(target=lambda: said.append(parent.stdout.read()), daemon=True)
        reader.start()
        reader.join(timeout=50)                 # nothing is written, and the input stays open
        assert said, "the command waited behind the server's own input"
        assert json.loads(said[0])["ok"] is True
    finally:
        parent.kill()
        parent.wait(timeout=10)
        parent.stdin.close()


@pytest.mark.parametrize("name, args, limit", [
    ("ascend_adapter_list", {}, 600), ("ascend_assess_run", {"app": "a", "name": "n", "no_wait": True}, 600),
    ("ascend_assess_run", {"app": "a", "name": "n"}, 7800)])
def test_only_a_run_waited_for_to_its_end_may_take_hours(monkeypatch, name, args, limit):
    asked = []

    def run(argv, **kwargs):
        asked.append(kwargs)
        raise subprocess.TimeoutExpired(argv, kwargs["timeout"])

    monkeypatch.setattr(server.subprocess, "run", run)
    out = server.run_tool(name, args)
    assert asked[0]["timeout"] == limit and asked[0]["stdin"] is subprocess.DEVNULL
    assert out["ok"] is False and f"no answer after {limit} s" in out["error"]
