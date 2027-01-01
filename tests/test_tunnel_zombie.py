"""A tunnel or bridge that was killed where nothing reaps orphans (a container with no init) stays a zombie.

MEASURED 2027-01-01 (Linux gate, container with no init): a killed ascend-tunnel stayed a zombie. Signal 0 still
reached it, so its pid file made the next start refuse with "a tunnel is already running for org 123 (prod)", and the
run stayed paused until a person resumed it. A zombie is not running: the start clears its pid file and goes on.
"""
import os
import subprocess
import sys
import time
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parents[1]
for _p in ("control", "runtime", "shells/cli"):
    if str(REPO / _p) not in sys.path:
        sys.path.insert(0, str(REPO / _p))
import supervisor  # noqa: E402
import tunnel as T  # noqa: E402


@pytest.fixture
def zombie():
    """A child that has exited and that nobody has reaped yet: on Linux, a real zombie."""
    child = subprocess.Popen([sys.executable, "-c", "pass"])
    until = time.monotonic() + 20
    while time.monotonic() < until:
        try:
            if Path(f"/proc/{child.pid}/stat").read_text().rpartition(")")[2].split()[0] == "Z":
                break
        except OSError:
            break
        time.sleep(0.05)
    yield child.pid
    child.wait()


@pytest.mark.skipif(not sys.platform.startswith("linux"), reason="a zombie is read from /proc on Linux")
def test_a_zombie_is_not_alive(zombie):
    os.kill(zombie, 0)                                  # signal 0 still reaches it, which is what kept it "running"
    assert supervisor.pid_alive(zombie) is False
    assert supervisor.pid_alive(os.getpid()) is True


def test_a_process_whose_state_says_it_ended_is_not_alive(monkeypatch):
    monkeypatch.setattr(supervisor.sys, "platform", "linux")
    monkeypatch.setattr(supervisor.os, "kill", lambda pid, sig: None)
    states = {}
    real = Path.read_text

    def read_text(self, *a, **kw):
        if str(self).startswith("/proc/") and str(self).endswith("/stat"):
            return states[str(self)]
        return real(self, *a, **kw)
    monkeypatch.setattr(Path, "read_text", read_text)
    for state, alive in (("Z", False), ("X", False), ("S", True), ("R", True)):
        states["/proc/4242/stat"] = f"4242 (ascend-tunnel) {state} 1 4242 4242 0 -1 4194560"
        assert supervisor.pid_alive(4242) is alive, state


def test_a_zombie_tunnel_does_not_block_the_next_start(tmp_path, monkeypatch):
    monkeypatch.setattr(T, "tunnel_dir", lambda: tmp_path)
    T._write_pid("123-prod", 4242)
    monkeypatch.setattr(supervisor, "_ended", lambda pid: True)          # what /proc says of a zombie
    monkeypatch.setattr(supervisor.sys, "platform", "linux")
    monkeypatch.setattr(supervisor.os, "kill", lambda pid, sig: None)    # signal 0 still reaches it
    assert T.is_running("123-prod") is False
    assert not (tmp_path / "123-prod.pid").exists(), "its pid file is cleared before the next start"
