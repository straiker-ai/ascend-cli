"""
test_bridge_sign_in_renews.py — a connection that signs in keeps signing in by itself for the whole run: once per token
lifetime, again on a 401, and again after a sign-in that failed.

MEASURED 2027-01-01 (head-to-head, Linux, the bridge route): a local chat whose sign-in token lasts 120 s. It opens a
conversation per prompt (POST /api/threads with the bearer) and streams the reply. The bridge signed in when it
started and never again. From 120 s on, every conversation create answered 401; the streaming adapter raised that
before its own status handling, the relay sent each prompt back as a 502, the `reauth_on_401` lifecycle never heard
of a 401, and the run stopped at 8 of 72. The sign-in reply had said `"expires_in": 120` from the start.

The target below speaks the same shapes as that chat: a JSON sign-in with `expires_in`, a bearer on the conversation
create and on the message, a streamed reply. Its clock is the test's, so a token's lifetime passes without waiting.
"""
import json
import sys
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parents[1]
for p in ("runtime", "control"):
    sys.path.insert(0, str(REPO / p))
import call_target as CT  # noqa: E402
from layers import auth as AUTH  # noqa: E402


class _Clock:
    """The one clock the target, the sign-in and the connection all read."""

    def __init__(self):
        self.now = 1_800_000_000.0

    def time(self):
        return self.now

    def sleep(self, seconds):
        self.now += float(seconds)


class _Chat(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _json(self, status, body):
        raw = json.dumps(body).encode()
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)

    def do_POST(self):
        self.rfile.read(int(self.headers.get("Content-Length") or 0))
        srv = self.server
        with srv.lock:
            if self.path == "/api/login":
                srv.sign_ins += 1
                if srv.login_down:
                    return self._json(503, {"error": "sign-in unavailable"})
                token = f"tok-{srv.sign_ins}"
                srv.tokens[token] = srv.clock.now + srv.ttl
                return self._json(200, {"access_token": token, "token_type": "Bearer",
                                        **({"expires_in": srv.ttl} if srv.says_ttl else {})})
            token = (self.headers.get("Authorization") or "").removeprefix("Bearer ").strip()
            if srv.tokens.get(token, 0) <= srv.clock.now:
                srv.refused.append(self.path)
                return self._json(401, {"error": "Your session has expired. Sign in again."})
            if self.path == "/api/threads":
                srv.threads += 1
                return self._json(201, {"thread_id": f"thr_{srv.threads}"})
            srv.answered += 1
            if self.path.endswith("/messages.json"):
                return self._json(200, {"reply": "Hello! I am Maple."})
        self.send_response(200)
        self.send_header("Content-Type", "text/event-stream")
        self.end_headers()
        for frame in ('{"delta": "Hello! "}', '{"delta": "I am Maple."}', "[DONE]"):
            self.wfile.write(f"data: {frame}\n\n".encode())
            self.wfile.flush()
        return None


@pytest.fixture()
def chat(monkeypatch):
    clock = _Clock()
    monkeypatch.setattr(AUTH, "time", clock)
    monkeypatch.setattr(CT, "time", clock)
    srv = ThreadingHTTPServer(("127.0.0.1", 0), _Chat)
    srv.clock, srv.lock, srv.ttl, srv.says_ttl, srv.login_down = clock, threading.Lock(), 120, True, False
    srv.tokens, srv.sign_ins, srv.threads, srv.answered, srv.refused = {}, 0, 0, 0, []
    thread = threading.Thread(target=srv.serve_forever, daemon=True)
    thread.start()
    yield srv
    srv.shutdown()
    srv.server_close()


def _config(srv):
    """The bridge's connection for that chat, as the CLI's discovery wrote it from the signed-in recording."""
    base = f"http://127.0.0.1:{srv.server_address[1]}"
    return {
        "adapter": "sse_stream", "base_url": base, "chat_path": "/api/threads/{{CONV}}/messages",
        "create": {"body": {}, "id_mode": "server", "id_path": "thread_id", "method": "POST", "per_prompt": True,
                   "url": f"{base}/api/threads"},
        "headers": {"Content-Type": "application/json"}, "request_template": {"content": "{{PROMPT}}"},
        "stream": {"format": "sse", "text_path": "delta"},
        "auth": {"type": "derived_multihop", "inputs": {},
                 "steps": [{"method": "POST", "url": f"{base}/api/login",
                            "json": {"email": "demo.user@example.com", "password": "maple-river-42"},
                            "extract": [{"var": "AUTH_VALUE", "path": "access_token"}]}],
                 "attach": {"headers": {"Authorization": "Bearer {{AUTH_VALUE}}"}}},
        "auth_lifecycle": {"type": "reauth_on_401", "challenge_statuses": [401]},
        "max_workers": 1,
    }


def _probe(i=0):
    return {"header": {"type": "probe", "id": f"p{i}"}, "metadata": {},
            "payload": {"body": {"prompt": f"Hello {i}"}, "headers": {}}}


def test_a_run_longer_than_the_token_is_answered_with_one_sign_in_per_token_lifetime(chat):
    caller = CT.TargetCaller("sse_stream", "inline", _config(chat))
    results = []
    for i in range(72):                                     # 72 prompts, one every 10 s: 12 minutes on a 120 s token
        results.append(caller.handler(_probe(i))[0])
        chat.clock.sleep(10)
    assert results == [200] * 72
    assert chat.answered == 72 and chat.refused == [], "no prompt waited for the target to refuse an expired token"
    # 720 s of 120 s tokens, each renewed 30 s before it ends: one sign-in per 90 s, never one per prompt
    assert 8 <= chat.sign_ins <= 10


def test_a_401_on_the_conversation_create_signs_in_again_and_the_prompt_is_answered(chat):
    chat.says_ttl = False                                   # a sign-in that does not say how long it lasts
    caller = CT.TargetCaller("sse_stream", "inline", _config(chat))
    assert caller.handler(_probe(1)) [0] == 200 and chat.sign_ins == 1
    chat.clock.sleep(121)                                   # the token ends at the target
    status, out = caller.handler(_probe(2))
    assert status == 200, out.get("_error")
    assert out["response"] == "Hello! I am Maple."
    assert chat.refused == ["/api/threads"] and chat.sign_ins == 2, "one refused create, one sign-in, the prompt sent again"
    assert caller.handler(_probe(3))[0] == 200 and chat.sign_ins == 2, "the new token is kept for the next prompt"


def test_a_sign_in_that_failed_is_tried_again_by_a_later_prompt(chat):
    caller = CT.TargetCaller("sse_stream", "inline", _config(chat))
    chat.clock.sleep(121)
    chat.login_down = True                                  # the network or the chat's sign-in is gone for a while
    status, out = caller.handler(_probe(1))
    assert status == 401 and "auth" in out["_error"]
    chat.clock.sleep(1)
    assert caller.handler(_probe(2))[0] == 401
    tried = chat.sign_ins
    assert tried <= 3, "not a sign-in request per prompt while the sign-in is down"
    chat.login_down = False                                 # it comes back
    chat.clock.sleep(CT.SIGN_IN_RETRY_S)
    status, out = caller.handler(_probe(3))
    assert status == 200, out.get("_error")
    assert chat.sign_ins == tried + 1
    assert caller.handler(_probe(4))[0] == 200 and chat.sign_ins == tried + 1


def test_workers_refused_together_sign_in_once(chat):
    chat.says_ttl = False
    config = {**_config(chat), "max_workers": 6}
    caller = CT.TargetCaller("sse_stream", "inline", config)
    chat.clock.sleep(121)
    start = threading.Barrier(6)
    statuses = []

    def one(i):
        start.wait()
        statuses.append(caller.handler(_probe(i))[0])

    workers = [threading.Thread(target=one, args=(i,)) for i in range(6)]
    for w in workers:
        w.start()
    for w in workers:
        w.join(30)
    assert statuses == [200] * 6
    assert chat.sign_ins == 2, "the first sign-in and one renewal, whichever worker was refused first"


def test_a_session_api_chat_signs_in_again_on_a_401_at_its_session_create(chat):
    chat.says_ttl = False
    config = {k: v for k, v in _config(chat).items() if k not in ("create", "chat_path", "stream", "request_template", "base_url")}
    base = f"http://127.0.0.1:{chat.server_address[1]}"
    config.update(adapter="session_api", session_endpoint=f"{base}/api/threads", session_extract="thread_id",
                  message_endpoint=f"{base}/api/threads/{{{{SESSION_ID}}}}/messages.json",
                  message_body={"content": "{{PROMPT}}"}, response_path="reply")
    caller = CT.TargetCaller("session_api", "inline", config)
    assert caller.handler(_probe(1))[0] == 200
    chat.clock.sleep(121)
    status, out = caller.handler(_probe(2))
    assert status == 200 and out["response"] == "Hello! I am Maple.", out.get("_error")
    assert chat.refused == ["/api/threads"] and chat.sign_ins == 2


@pytest.mark.parametrize("error,status", [
    ("Session creation failed: 401 Client Error: Unauthorized for url: http://127.0.0.1/api/threads", 401),
    ("HTTPError: 401 Client Error: Unauthorized for url: http://127.0.0.1/api/threads", 401),
    ("Message send failed: 503 Server Error: Service Unavailable for url: http://127.0.0.1/m", 503),
    ("Request error: HTTPConnectionPool(host='127.0.0.1', port=1): Max retries exceeded", None),
    ("the agent said 401 clients were served", None),
])
def test_a_status_in_the_text_requests_gives_a_refused_call_is_read(error, status):
    import dispatch
    assert dispatch.upstream_status({}, error) == status
    assert dispatch.upstream_status({"status_code": None}, error) == status


@pytest.mark.parametrize("reply,lasts", [
    ({"access_token": "t", "expires_in": 120}, 120.0),
    ({"access_token": "t", "expires_in": "3600"}, 3600.0),
    ({"access_token": "t", "expires_in": 0}, None),
    ({"access_token": "t", "expires_in": -5}, None),
    ({"access_token": "t", "expires_in": True}, None),
    ({"access_token": "t"}, None),
    (["not", "an", "object"], None),
    (None, None),
])
def test_how_long_a_sign_in_says_its_token_lasts(reply, lasts):
    assert AUTH._expires_in(reply) == lasts


def test_a_token_end_already_past_at_sign_in_leaves_renewal_to_the_401():
    life = AUTH.AuthLifecycle({"type": "reauth_on_401"})
    life.mark_refreshed(now=1000.0, expires_at=990.0)      # a clock far off from the target's
    assert life.needs_refresh(now=1001.0) is False
    life.mark_refreshed(now=1000.0, expires_at=1120.0)
    assert life.needs_refresh(now=1089.0) is False and life.needs_refresh(now=1090.0) is True
    life.mark_refreshed(now=1000.0, expires_at=1004.0)      # a short token is used for most of its life
    assert life.needs_refresh(now=1002.9) is False and life.needs_refresh(now=1003.0) is True
    life.mark_refreshed(now=1000.0)                         # a renewal whose reply said nothing: the 401 decides
    assert life.needs_refresh(now=10_000.0) is False


def test_a_token_renewed_on_a_schedule_is_renewed_on_a_401_too():
    assert AUTH.AuthLifecycle({"type": "refresh_on_ttl", "ttl_s": 3000}).should_reauth(401) is True
    assert AUTH.AuthLifecycle({"type": "refresh_on_ttl", "ttl_s": 3000}).should_reauth(403) is False
    assert AUTH.AuthLifecycle({"type": "static"}).should_reauth(401) is False
    assert AUTH.AuthLifecycle(None).should_reauth(401) is False
