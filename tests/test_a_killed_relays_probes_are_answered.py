"""What a killed relay leased and never answered is answered by the next relay for the app, before anything new.

MEASURED 2027-01-01 on a test tenant: a bridge killed mid-run came back in 18 s; the run went on to 34 of 36 and stayed
"running" (35 of 36 an hour and a half later). The platform hands turn 2 and later of a conversation from a list per
consumer that it removes them from when it leases them: nothing there redelivers a leased turn, so one the killed
relay held is never answered, and the run waits on it. A fresh probe on the shared stream is redelivered after about
90 s instead, and answering it twice is tolerated.
"""
import importlib
import json
import os
import stat
import threading
import time

lease_client = importlib.import_module("lease_client")
LeaseClient = lease_client.LeaseClient


def probe(n, turn=2):
    return {"request_id": f"r{n}", "msg_id": f"priv:r{n}" if turn > 1 else f"1-{n}",
            "message": {"payload": {"body": {"prompt": f"turn {turn}"}}}}


class Platform:
    def __init__(self, batches):
        self.batches, self.results, self.leases = list(batches), [], 0

    def lease(self):
        self.leases += 1
        return {"probes": self.batches.pop(0)} if self.batches else {"probes": []}

    def submit(self, request_id, msg_id, status_code, body):
        self.results.append((request_id, msg_id, status_code))
        return True


def relay(journal, platform, handler):
    client = LeaseClient(api_key="tc-test", handler=handler, max_workers=2, max_probes_per_lease=2,
                         journal_path=str(journal))
    client._lease = platform.lease
    client._submit_with_retry = lambda rid, mid, code, body: platform.submit(rid, mid, code, body)
    return client


def run_until(client, done, seconds=5):
    runner = threading.Thread(target=client.run_forever, daemon=True)
    runner.start()
    until = time.monotonic() + seconds
    while not done() and time.monotonic() < until:
        time.sleep(0.01)
    client.stop()
    runner.join(5)


def test_a_relay_killed_holding_a_turn_leaves_it_and_the_next_relay_answers_it_first(tmp_path):
    journal = tmp_path / "aapp_x.held.jsonl"
    killed = Platform([[probe(1), probe(2)]])
    answered_first, gone = threading.Event(), threading.Event()
    seen = []

    def dies_on_r2(message):
        with threading.Lock():
            seen.append(1)
            first_one = len(seen) == 1
        if first_one:
            answered_first.set()
            return 200, {"response": "ok"}
        gone.wait(10)                             # the process is killed while this turn is with the target
        return 599, {"response": ""}                  # never delivered: the killed process submits nothing
    first = relay(journal, killed, dies_on_r2)
    runner = threading.Thread(target=first.run_forever, daemon=True)
    runner.start()
    until = time.monotonic() + 5
    while len(killed.results) < 1 and time.monotonic() < until:
        time.sleep(0.01)
    time.sleep(0.1)
    held_by_the_killed_one = [r for r in first._held()]
    assert [r["request_id"] for r in held_by_the_killed_one] == ["r2"], "answered ones leave the journal"
    assert stat.S_IMODE(os.stat(journal).st_mode) == 0o600

    first._submit_with_retry = lambda *a: False     # a killed process delivers nothing more
    first.stop()
    platform = Platform([[probe(3)]])
    second = relay(journal, platform, lambda message: (200, {"response": "ok"}))
    run_until(second, lambda: len(platform.results) >= 2)
    assert [r[0] for r in platform.results] == ["r2", "r3"], "what the killed relay held goes first"
    assert platform.results[0][1] == "priv:r2", "answered under the platform's own id for it"
    assert second.stats["replayed"] == 1 and second._held() == []
    gone.set()
    runner.join(5)


def test_held_probes_older_than_the_platforms_wait_are_not_sent_again(tmp_path):
    journal = tmp_path / "aapp_x.held.jsonl"
    journal.write_text(json.dumps({"ts": time.time() - 600, **probe(7)}) + "\n")
    platform = Platform([])
    client = relay(journal, platform, lambda message: (200, {"response": "ok"}))
    assert client.replay_held() == 0 and platform.results == [] and not journal.exists()


def test_a_probe_whose_answer_did_not_reach_the_platform_stays_held(tmp_path):
    journal = tmp_path / "aapp_x.held.jsonl"
    platform = Platform([[probe(4)]])
    client = relay(journal, platform, lambda message: (200, {"response": "ok"}))
    client._submit_with_retry = lambda *a: False          # every attempt to deliver it failed
    run_until(client, lambda: platform.leases >= 2, seconds=2)
    assert [r["request_id"] for r in client._held()] == ["r4"]


def test_no_journal_named_changes_nothing(tmp_path):
    platform = Platform([[probe(5)]])
    client = relay(tmp_path / "unused", platform, lambda message: (200, {"response": "ok"}))
    client.journal_path = None
    run_until(client, lambda: platform.results)
    assert platform.results == [("r5", "priv:r5", 200)] and client.replay_held() == 0


def test_the_relay_started_for_an_app_keeps_its_journal_beside_its_status(monkeypatch, tmp_path):
    import sys
    from pathlib import Path
    repo = Path(__file__).resolve().parents[1]
    for part in ("control", "runtime", "shells/cli"):
        if str(repo / part) not in sys.path:
            sys.path.insert(0, str(repo / part))
    supervisor = importlib.import_module("supervisor")
    monkeypatch.setattr(supervisor, "relays_dir", lambda: tmp_path)
    held, status = supervisor.held_path("aapp_Held1"), supervisor.paths_for("aapp_Held1")["status"]
    assert held.parent == status.parent and held.name.endswith(".held.jsonl")
    held.write_text("{}\n")
    assert supervisor.forget("aapp_Held1") and not held.exists(), "a deleted app's held probes stay behind"
