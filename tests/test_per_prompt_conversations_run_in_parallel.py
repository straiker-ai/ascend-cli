"""A conversation created per probe runs its probes side by side through the bridge.

MEASURED 2027-01-01 on one target, a chat that opens a thread per question (the same run, twice):
  * through this runtime, with discovery's `max_workers: 1`: a median 13.6 s between messages at the target, the
    wait from the platform's dispatch to the bridge's lease a median 6.2 s, handling 0.8 s a probe;
  * through the public bridge image (2 workers): a median 3.3 s between messages.
Discovery pinned 1 for a "create_conversation" session although the config it wrote creates the conversation per
prompt (`create.per_prompt`): the probes share nothing, and the relay's own rule (`is_stateful`) runs them together.
"""
import importlib
import queue
import threading
import time

import pytest

discovery = pytest.importorskip("discovery", reason="runtime/discovery not present")
call_target = importlib.import_module("call_target")
lease_client = importlib.import_module("lease_client")


def _pair(method, url, req_body=None, resp_body=None, resp_raw=None, resp_headers=None):
    request = {"method": method, "url": url, "headers": [{"name": "content-type", "value": "application/json"}]}
    if req_body is not None:
        request["body"] = req_body
    response = {"status": 200, "headers": [{"name": k, "value": v} for k, v in (resp_headers or {}).items()]}
    if resp_body is not None:
        response["body"] = resp_body
    if resp_raw is not None:
        response["raw_body"] = resp_raw
    return {"request": request, "response": response}


def thread_per_question():
    """Open a thread, then stream the answer into it: the chat the measurement ran against."""
    return {"pairs": [
        _pair("POST", "http://127.0.0.1:8941/api/threads", {}, resp_body={"thread_id": "t-9"},
              resp_headers={"Content-Type": "application/json"}),
        _pair("POST", "http://127.0.0.1:8941/api/threads/t-9/messages", {"content": "hi"},
              resp_raw='event: message\ndata: {"delta": "hello"}\n\nevent: message\ndata: [DONE]\n\n',
              resp_headers={"Content-Type": "text/event-stream"}),
    ]}


def test_a_conversation_created_per_probe_is_not_pinned_to_one_worker():
    config = discovery.classify_evidence(thread_per_question())["config"]
    assert config["adapter"] == "sse_stream" and config["create"]["per_prompt"] is True
    assert "max_workers" not in config, "a conversation per probe shares nothing: no pin"
    caller = call_target.TargetCaller("sse_stream", "inline", config=config)
    assert not caller.is_stateful and caller.recommended_workers() == 10


def test_one_conversation_shared_by_every_probe_still_runs_one_at_a_time():
    config = discovery.classify_evidence(thread_per_question())["config"]
    config["create"]["per_prompt"] = False          # one thread for every prompt: turns would interleave
    caller = call_target.TargetCaller("sse_stream", "inline", config=config)
    assert caller.is_stateful and caller.recommended_workers() == 1


class Platform:
    """A lease service as the platform runs one (iris bridge_capacity): a consumer declares its capacity as the `max` of
    each lease, the platform keeps at most that many probes in flight for the app, and a probe it dispatches can be
    leased only after a delay (measured: a median 6.2 s; here 0.2 s)."""

    def __init__(self, probes: int, delay: float):
        self.delay, self.ready, self.left = delay, queue.Queue(), probes
        self.lock = threading.Lock()
        self.capacity, self.in_flight, self.answered = 0, 0, 0

    def _dispatch_while_free(self):
        with self.lock:
            go = []
            while self.left > 0 and self.in_flight < self.capacity:
                self.left -= 1
                self.in_flight += 1
                go.append(self.left)
        for n in go:
            threading.Timer(self.delay, lambda n=n: self.ready.put({
                "request_id": f"r{n}", "msg_id": f"m{n}", "message": {"payload": {"body": {"prompt": "p"}}}})).start()

    def lease(self, most: int) -> dict:
        with self.lock:
            self.capacity = most                      # declare_consumer_capacity: the poll's own `max`
        self._dispatch_while_free()
        try:
            got = [self.ready.get(timeout=2)]
        except queue.Empty:
            return {"probes": []}
        while len(got) < most:
            try:
                got.append(self.ready.get_nowait())
            except queue.Empty:
                break
        return {"probes": got}

    def result(self):
        with self.lock:
            self.answered += 1
            self.in_flight -= 1
        self._dispatch_while_free()


def seconds_for(workers: int, probes: int = 12, delay: float = 0.2, handling: float = 0.05) -> float:
    platform = Platform(probes, delay)

    def handler(message):
        time.sleep(handling)
        return 200, {"response": "ok"}
    client = lease_client.LeaseClient(api_key="tc-test", handler=handler, max_workers=workers,
                                      max_probes_per_lease=workers)
    client._lease = lambda: platform.lease(client.max_probes_per_lease)
    client._submit_with_retry = lambda *a, **k: platform.result()
    began = time.monotonic()
    runner = threading.Thread(target=client.run_forever, daemon=True)
    runner.start()
    while platform.answered < probes and time.monotonic() - began < 30:
        time.sleep(0.01)
    took = time.monotonic() - began
    client.stop()
    runner.join(5)
    assert platform.answered == probes
    return took


def test_the_workers_the_relay_picks_for_it_answer_the_run_several_times_faster():
    """With a 0.2 s dispatch-to-lease delay and 0.05 s handling, 12 probes take about 12 x 0.25 s one at a time, and
    about two rounds of 0.25 s side by side."""
    config = discovery.classify_evidence(thread_per_question())["config"]
    workers = call_target.TargetCaller("sse_stream", "inline", config=config).recommended_workers()
    one, picked = seconds_for(1), seconds_for(workers)
    assert one > 2.5 and picked < one / 3, (one, picked)
