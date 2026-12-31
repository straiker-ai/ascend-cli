"""
test_stop_only_its_own_process — a bridge's or a tunnel's number can belong to another program.

A bridge that was killed, or was running when the machine restarted, leaves its pid file behind and
the system hands the number out again. `stop` went by the number alone: it sent SIGTERM and then
SIGKILL to whatever held it, and `start` refused because "a bridge is already running". Every test
here uses real processes; nothing about the other program is mocked.
"""
import json
import os
import subprocess
import sys
import threading
import time
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parents[1]
for p in ("control", "runtime", "shells/cli"):
    sys.path.insert(0, str(REPO / p))
import supervisor as S  # noqa: E402
import tunnel as T  # noqa: E402

SLEEPER = [sys.executable, "-c", "import time; time.sleep(600)"]
KINDS = ["bridge", "tunnel"]


@pytest.fixture
def spawn():
    started = []

    def go(argv=SLEEPER):
        p = subprocess.Popen(argv, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        started.append(p)
        return p
    yield go
    for p in started:
        p.kill()
        p.wait()


@pytest.fixture(params=KINDS)
def kept(request, tmp_path, monkeypatch):
    """The record one kind keeps, and the functions that go by it."""
    monkeypatch.setattr(S, "relays_dir", lambda: tmp_path)
    monkeypatch.setattr(T, "tunnel_dir", lambda: tmp_path)
    module = {"bridge": S, "tunnel": T}[request.param]
    name = "aapp_kept"

    def record(pid, *, ago=0.0):
        rec = {"app_id": name, "id": name, "pid": pid, "state": "serving", "started_at": time.time() - ago - 60,
               "ts": time.time() - ago, "stats": {}}
        files = module.paths_for(name)
        files["pid"].write_text(str(pid))
        files["log"].write_text("")
        files["status"].write_text(json.dumps(rec))
        for path in files.values():
            os.utime(path, (time.time() - ago,) * 2)
        return files
    record.module, record.name = module, name
    return record


def test_stop_leaves_an_unrelated_process_running(kept, spawn):
    other = spawn()
    files = kept(other.pid, ago=3600)                  # last written an hour before this process started
    out = kept.module.stop(kept.name, grace_s=0.5)
    time.sleep(0.3)
    assert other.poll() is None, "stop ended a program that is not ours"
    assert out["stopped"] is False and "was not running" in out["reason"]
    assert not files["pid"].exists(), "the pid file still names another program"


def test_an_unrelated_process_does_not_count_as_running(kept, spawn):
    other = spawn()
    files = kept(other.pid, ago=3600)
    [row] = kept.module.ls() if kept.module is T else [r for r in kept.module.ls() if r["app_id"] == kept.name]
    assert row["alive"] is False and row["state"] == "dead"
    if kept.module is S:
        assert S.is_serving(kept.name) is False
    assert kept.module.is_running(kept.name) is False
    assert not files["pid"].exists()
    assert other.poll() is None


def test_a_number_reused_within_minutes_is_not_a_serving_bridge(spawn, tmp_path, monkeypatch):
    """The heartbeat is still recent enough to count, so only the start time tells the two apart."""
    monkeypatch.setattr(S, "relays_dir", lambda: tmp_path)
    other = spawn()
    files = S.paths_for("aapp_a")
    files["pid"].write_text(str(other.pid))
    files["status"].write_text(json.dumps({"pid": other.pid, "state": "serving", "ts": time.time() - 60}))
    for key in ("pid", "status"):
        os.utime(files[key], (time.time() - 60,) * 2)
    assert S.is_serving("aapp_a") is False


def test_its_own_process_is_still_stopped(kept, spawn):
    own = spawn()
    files = kept(own.pid)
    assert kept.module.is_running(kept.name) is True
    if kept.module is S:
        threading.Thread(target=own.wait, daemon=True).start()      # a real bridge is not this process's child
    out = kept.module.stop(kept.name, grace_s=5)
    assert out == {**out, "stopped": True, "pid": own.pid, "how": "SIGTERM"}
    assert own.wait(5) is not None and not files["pid"].exists()


def test_a_process_that_ignores_sigterm_is_still_ended(kept, spawn):
    own = spawn([sys.executable, "-c", "import signal,time,sys; signal.signal(signal.SIGTERM, signal.SIG_IGN);"
                 "open(sys.argv[1],'w').close(); time.sleep(600)", str(kept.module.paths_for("x")["log"]) + ".up"])
    up = Path(str(kept.module.paths_for("x")["log"]) + ".up")
    while not up.exists():
        time.sleep(0.05)
    kept(own.pid)
    assert kept.module.stop(kept.name, grace_s=0.6)["how"].startswith("SIGKILL")
    assert own.wait(5) == -9


def test_a_number_handed_on_during_the_grace_period_is_not_killed(kept, spawn, monkeypatch):
    other = spawn([sys.executable, "-c", "import signal,time; signal.signal(signal.SIGTERM, signal.SIG_IGN); time.sleep(600)"])
    time.sleep(0.5)
    kept(other.pid)
    real, asked = S.pid_started, []

    def started(pid):                                  # ours when asked first, a later process after that
        asked.append(pid)
        return real(pid) if len(asked) == 1 else time.time() + 60
    monkeypatch.setattr(S, "pid_started", started)
    kept.module.stop(kept.name, grace_s=2)
    time.sleep(0.3)
    assert len(asked) > 1 and other.poll() is None


def test_a_system_that_does_not_say_when_it_started_keeps_the_old_rule(kept, spawn, monkeypatch):
    own = spawn()
    kept(own.pid, ago=3600)
    monkeypatch.setattr(S, "pid_started", lambda pid: None)
    assert kept.module.is_running(kept.name) is True


def test_one_sign_of_life_after_the_start_is_enough(kept, spawn):
    """The pid file is old but the process has written its log since: a clock set forward must not disown it."""
    own = spawn()
    files = kept(own.pid, ago=3600)
    os.utime(files["log"])
    assert kept.module.is_running(kept.name) is True


def test_a_bridge_starts_when_its_old_number_belongs_to_another_program(spawn, tmp_path, monkeypatch):
    monkeypatch.setattr(S, "relays_dir", lambda: tmp_path)
    monkeypatch.setenv("ASCEND_STARTUP_GRACE_S", "0")
    other, own = spawn(), spawn()
    config = tmp_path / "c.config"
    config.write_text(json.dumps({"adapter": "direct_api", "endpoint": "http://127.0.0.1:9/chat"}))
    for path in (S.paths_for("aapp_a")["pid"], S.paths_for("aapp_a")["status"]):
        path.write_text(str(other.pid) if path.suffix == ".pid" else json.dumps({"pid": other.pid, "ts": 1}))
        os.utime(path, (time.time() - 3600,) * 2)
    popen = subprocess.Popen
    monkeypatch.setattr(S.subprocess, "Popen", lambda argv, **k: popen(argv, **k) if argv[0] == "ps" else own)
    out = S.start("aapp_a", config=str(config), adapter=None, api_key="tc-x", self_reconcile=False)
    assert "error" not in out and out["pid"] == own.pid
    assert other.poll() is None


def test_old_records_that_name_another_program_are_pruned(spawn, tmp_path, monkeypatch):
    monkeypatch.setattr(S, "relays_dir", lambda: tmp_path)
    other = spawn()
    old = S.STALE_REAP_S + 60
    files = S.paths_for("aapp_a")
    files["pid"].write_text(str(other.pid))
    files["status"].write_text(json.dumps({"pid": other.pid, "ts": time.time() - old}))
    for key in ("pid", "status"):
        os.utime(files[key], (time.time() - old,) * 2)
    assert S.prune() == ["aapp_a"] and other.poll() is None


def test_start_time_is_the_real_one(spawn):
    before = time.time()
    p = spawn()
    time.sleep(2.2)
    assert before - 1.5 <= S.pid_started(p.pid) <= before + 1.5
    p.kill()
    p.wait()
    assert S.pid_started(p.pid) is None
    assert S.pid_started("nonsense") is None
