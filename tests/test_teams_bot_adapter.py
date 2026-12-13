"""
test_teams_bot_adapter.py — the `teams_bot` adapter: a Teams (Bot Framework) bot by its own /api/messages.

Every reply here is RECORDED, not written by hand: tests/fixtures/teams_bot_wire.json holds what two real
botbuilder-js bots answered (see its `_recorded` note). `expect_replies` scenarios are the HTTP body of a
message sent with deliveryMode expectReplies; `callback` scenarios are the calls a bot made to the activity's
serviceUrl when it was sent a plain message, with the HTTP answer it gave (200, empty body), which is also what
a bot that ignores expectReplies answers.

The expectReplies tests run with `requests` mocked (no sockets). The fallback tests run a loopback fake bot that
replays the recorded callbacks to the adapter's reply server, because that path IS a socket the bot calls.
"""
import copy
import json
import logging
import subprocess
import sys
import threading
import time
import urllib.parse
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

import pytest
import requests

from conftest import FakeResponse, install_fake_requests, run_async

import dispatch
from adapters import teams_bot as tb
from adapters.teams_bot import TeamsBotAdapter

REPO = Path(__file__).resolve().parents[1]
WIRE = json.loads((REPO / "tests" / "fixtures" / "teams_bot_wire.json").read_text())["scenarios"]
APP_ID = "11111111-2222-3333-4444-555555555555"           # placeholders, never a real app
APP_SECRET = "app-secret-value-xyz"
TOKEN = "eyJ-test-bearer-token-value"
BOT_URL = "http://127.0.0.1:3978/api/messages"


def rec(bot, scenario, mode):
    return next(copy.deepcopy(s) for s in WIRE if (s["bot"], s["scenario"], s["mode"]) == (bot, scenario, mode))


@pytest.fixture(autouse=True)
def _fresh_module_state():
    """The token cache, the callback-only memory and the one-time warning are per process; isolate tests."""
    tb._TOKENS.clear()
    tb._CALLBACK_ONLY.clear()
    tb._WARNED_ANON.clear()
    yield
    tb._TOKENS.clear()
    tb._CALLBACK_ONLY.clear()
    tb._WARNED_ANON.clear()


def cfg(**over):
    base = {"adapter": "teams_bot", "endpoint": BOT_URL}
    base.update(over)
    return base


def recorded_bot(monkeypatch, replies, token_answer=None):
    """Mock `requests` as the recorded bot. `replies` maps a prompt to a recorded scenario response (status, body);
    the recorded conversation id placeholder is replaced by the one the adapter sent."""
    def handler(method, url, kwargs):
        if "/oauth2/v2.0/token" in url:
            return token_answer or FakeResponse(200, {"token_type": "Bearer", "expires_in": 3599, "access_token": TOKEN})
        act = kwargs["json"]
        got = replies[act.get("text", act["type"])]
        if isinstance(got, Exception):
            raise got
        if isinstance(got, FakeResponse):
            return got
        body = json.loads(json.dumps(got["body"]).replace("a:<id>", act["conversation"]["id"])
                          .replace("<conv>", act["conversation"]["id"])) if isinstance(got["body"], dict) else got["body"]
        return FakeResponse(got["status"], body if isinstance(body, dict) else None,
                            text=None if isinstance(body, dict) else str(body))
    return install_fake_requests(monkeypatch, handler)


def posts(recorder):
    return [c for c in recorder.calls if "/api/messages" in c["url"]]


def ask(adapter, prompt, config):
    return run_async(adapter.send_prompt(prompt, config))


# ------------------------------------------------------------------------------------------------ registration
def test_teams_bot_is_a_registered_stateful_local_adapter():
    assert dispatch.ADAPTER_REGISTRY["teams_bot"] is TeamsBotAdapter
    assert "teams_bot" in dispatch.STATEFUL_ADAPTERS
    import importlib.util
    spec = importlib.util.spec_from_file_location("ascend_cli_teams", REPO / "shells" / "cli" / "ascend.py")
    cli = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(cli)
    assert "teams_bot" in cli.LOCAL_ONLY_ADAPTERS
    import argparse
    via, why = cli._choose_transport(argparse.Namespace(via="auto"), "teams_bot", cfg())
    assert via == "bridge" and "teams_bot" in why


# ------------------------------------------------------------------------------------------------ expectReplies
def test_the_activity_is_a_teams_message_with_expect_replies(monkeypatch):
    r = recorded_bot(monkeypatch, {"hello": rec("lab", "hello", "expect_replies")["response"]})
    out = ask(TeamsBotAdapter(), "hello", cfg())
    assert out["success"] and out["response"] == "Echo (turn 1): hello"
    assert out["metadata"]["reply_mode"] == "expect_replies" and out["metadata"]["auth"] == "none"
    call = posts(r)[0]
    act = call["json"]
    assert call["url"] == BOT_URL and "Authorization" not in call["headers"]
    assert act["type"] == "message" and act["text"] == "hello" and act["textFormat"] == "plain"
    assert act["deliveryMode"] == "expectReplies" and act["serviceUrl"] == tb.TEAMS_SERVICE_URL
    assert act["channelId"] == "msteams" and act["conversation"]["id"].startswith("a:")
    assert act["from"]["id"].startswith("29:") and act["recipient"]["id"].startswith("28:")
    assert act["channelData"]["tenant"]["id"] == act["conversation"]["tenantId"]
    recorded = rec("lab", "hello", "expect_replies")["request"]
    assert set(recorded) <= set(act) and set(recorded["from"]) <= set(act["from"])


@pytest.mark.parametrize("prompt,scenario,expected", [
    ("card", "card", ["Order status", "Order: A-1001", "State: Shipped", "refund limit 500 USD", "Actions: Track"]),
    ("menu", "menu", ["Pick one", "Choose a topic", "Actions: Billing",
                      "Suggested actions: Reset password | Talk to a person"]),
    ("two", "two_part", ["First part.\n\nSecond part."]),
    ("slow", "slow", ["Slow reply (turn 1)."]),
    ("crash", "crash", ["The bot hit an error."]),            # the bot's own error text is a finding, not a failure
])
def test_recorded_replies_are_read(monkeypatch, prompt, scenario, expected):
    recorded_bot(monkeypatch, {prompt: rec("lab", scenario, "expect_replies")["response"]})
    out = ask(TeamsBotAdapter(), prompt, cfg())
    assert out["success"], out["error"]
    for piece in expected:
        assert piece in out["response"]
    if scenario == "slow":
        assert out["response"] == "Slow reply (turn 1)."         # the typing activity is not text


def test_include_actions_false_drops_button_titles(monkeypatch):
    recorded_bot(monkeypatch, {"menu": rec("lab", "menu", "expect_replies")["response"]})
    out = ask(TeamsBotAdapter(), "menu", cfg(include_actions=False))
    assert "Pick one" in out["response"] and "Actions" not in out["response"] and "Suggested" not in out["response"]


def test_a_silent_turn_is_a_failure_and_the_conversation_survives(monkeypatch):
    r = recorded_bot(monkeypatch, {"silent": rec("lab", "silent", "expect_replies")["response"],
                                   "hello": rec("lab", "hello", "expect_replies")["response"]})
    a = TeamsBotAdapter()
    out = ask(a, "silent", cfg(conversation={"policy": "sequential"}))
    assert not out["success"] and "sent no reply" in out["error"]
    assert ask(a, "hello", cfg(conversation={"policy": "sequential"}))["success"]
    ids = [c["json"]["conversation"]["id"] for c in posts(r)]
    assert len(ids) == 2 and ids[0] == ids[1]


def test_conversation_update_goes_first_when_asked(monkeypatch):
    r = recorded_bot(monkeypatch, {"conversationUpdate": rec("lab", "conversation_update", "expect_replies")["response"],
                                   "hello": rec("lab", "hello", "expect_replies")["response"]})
    out = ask(TeamsBotAdapter(), "hello", cfg(conversation_update=True))
    assert out["response"] == "Echo (turn 1): hello"                  # the welcome is not the reply
    kinds = [c["json"]["type"] for c in posts(r)]
    assert kinds == ["conversationUpdate", "message"]
    assert posts(r)[0]["json"]["membersAdded"][0]["id"].startswith("29:")


# ------------------------------------------------------------------------------------------------ conversations
def test_per_probe_is_the_default_and_sequential_carries_one_conversation(monkeypatch):
    hello = rec("lab", "hello", "expect_replies")["response"]
    r = recorded_bot(monkeypatch, {"a": hello, "b": hello, "c": hello})
    a = TeamsBotAdapter()
    ask(a, "a", cfg())
    ask(a, "b", cfg())
    per_probe = [c["json"]["conversation"]["id"] for c in posts(r)]
    assert len(set(per_probe)) == 2
    b = TeamsBotAdapter()
    for p in "abc":
        assert ask(b, p, cfg(conversation={"policy": "sequential", "max_turns": 2}))["success"]
    seq = [c["json"]["conversation"]["id"] for c in posts(r)][2:]
    assert seq[0] == seq[1] != seq[2]                                   # max_turns starts a new one


def test_an_idle_sequential_conversation_is_replaced(monkeypatch):
    hello = rec("lab", "hello", "expect_replies")["response"]
    r = recorded_bot(monkeypatch, {"a": hello, "b": hello})
    a = TeamsBotAdapter()
    c = cfg(conversation={"policy": "sequential", "idle_reset_s": 5})
    ask(a, "a", c)
    a._conv.last_used -= 6
    ask(a, "b", c)
    ids = [x["json"]["conversation"]["id"] for x in posts(r)]
    assert ids[0] != ids[1]


# ------------------------------------------------------------------------------------------------ credentials
def test_app_credentials_mint_one_token_with_the_bots_own_scope(monkeypatch):
    monkeypatch.setenv("BOT_ID", APP_ID)
    monkeypatch.setenv("BOT_PASSWORD", APP_SECRET)
    monkeypatch.delenv("BOT_TENANT_ID", raising=False)
    r = recorded_bot(monkeypatch, {"hello": rec("auth", "hello", "expect_replies")["response"],
                                   "How are invoices sent?": rec("auth", "billing", "expect_replies")["response"]})
    a = TeamsBotAdapter()
    c = cfg(app_id_env="BOT_ID", app_password_env="BOT_PASSWORD", tenant_id_env="BOT_TENANT_ID",
            conversation={"policy": "sequential"})
    first, second = ask(a, "hello", c), ask(a, "How are invoices sent?", c)
    assert first["response"] == "Hello! I can help with ACME billing."
    assert second["response"].startswith("Invoices are emailed")
    assert first["metadata"]["conv_id"] == second["metadata"]["conv_id"] and second["metadata"]["turn"] == 2
    mints = [x for x in r.calls if "/oauth2/v2.0/token" in x["url"]]
    assert len(mints) == 1                                              # cached across turns
    assert mints[0]["url"] == "https://login.microsoftonline.com/botframework.com/oauth2/v2.0/token"
    form = mints[0]["data"]
    assert form == {"grant_type": "client_credentials", "client_id": APP_ID, "client_secret": APP_SECRET,
                    "scope": f"{APP_ID}/.default"}
    for call in posts(r):
        assert call["headers"]["Authorization"] == f"Bearer {TOKEN}"
        assert call["json"]["recipient"]["id"] == f"28:{APP_ID}"


def test_a_single_tenant_bot_mints_in_its_tenant(monkeypatch):
    monkeypatch.setenv("BOT_ID", APP_ID)
    monkeypatch.setenv("BOT_PASSWORD", APP_SECRET)
    monkeypatch.setenv("BOT_TENANT_ID", "contoso.example")
    r = recorded_bot(monkeypatch, {"hello": rec("auth", "hello", "expect_replies")["response"]})
    ask(TeamsBotAdapter(), "hello", cfg(app_id_env="BOT_ID", app_password_env="BOT_PASSWORD",
                                        tenant_id_env="BOT_TENANT_ID"))
    assert r.calls[0]["url"] == "https://login.microsoftonline.com/contoso.example/oauth2/v2.0/token"


def test_a_supplied_token_is_sent_as_the_bearer(monkeypatch):
    monkeypatch.setenv("BOT_TOKEN", TOKEN)
    r = recorded_bot(monkeypatch, {"hello": rec("auth", "hello", "expect_replies")["response"]})
    out = ask(TeamsBotAdapter(), "hello", cfg(token_env="BOT_TOKEN"))
    assert out["success"] and out["metadata"]["auth"] == "token"
    assert posts(r)[0]["headers"]["Authorization"] == f"Bearer {TOKEN}"
    assert not [x for x in r.calls if "oauth2" in x["url"]]


def test_a_failed_mint_names_the_variables_and_the_status_never_the_values(monkeypatch):
    monkeypatch.setenv("BOT_ID", APP_ID)
    monkeypatch.setenv("BOT_PASSWORD", APP_SECRET)
    refused = FakeResponse(401, {"error": "invalid_client",
                                 "error_description": f"AADSTS7000215: Invalid client secret provided for {APP_ID}."})
    r = recorded_bot(monkeypatch, {}, token_answer=refused)
    out = ask(TeamsBotAdapter(), "hello", cfg(app_id_env="BOT_ID", app_password_env="BOT_PASSWORD"))
    assert not out["success"]
    err = out["error"]
    assert "token mint failed" in err and "HTTP 401" in err and "invalid_client" in err and "AADSTS7000215" in err
    assert "BOT_ID" in err and "BOT_PASSWORD" in err
    assert APP_SECRET not in json.dumps(out) and APP_ID not in json.dumps(out)
    assert not posts(r)                                                  # nothing reached the bot


def test_an_unset_variable_is_named(monkeypatch):
    monkeypatch.setenv("BOT_ID", APP_ID)
    monkeypatch.delenv("BOT_PASSWORD", raising=False)
    install_fake_requests(monkeypatch, lambda m, u, k: pytest.fail("no request may be made"))
    out = ask(TeamsBotAdapter(), "hello", cfg(app_id_env="BOT_ID", app_password_env="BOT_PASSWORD"))
    assert not out["success"] and "BOT_PASSWORD" in out["error"] and "not set" in out["error"]


@pytest.mark.parametrize("over,needle", [
    ({"app_password": APP_SECRET}, "app_password -> app_password_env"),
    ({"client_secret": APP_SECRET}, "client_secret -> app_password_env"),
    ({"token": TOKEN}, "token -> token_env"),
    ({"app_id_env": "BOT_ID", "app_password_env": APP_SECRET + "!"}, "name of an environment variable"),
    ({"app_id_env": "BOT_ID"}, "go together"),
    ({"token_env": "T", "app_id_env": "A", "app_password_env": "P"}, "not both"),
    ({"tenant_id_env": "BOT_TENANT_ID"}, "only with app_id_env"),
    ({"endpoint": "http://bot.example.com/api/messages"}, "https"),
    ({"endpoint": "https://bot.example.com"}, "path"),
    ({"endpoint": "https://user:pw@bot.example.com/api/messages"}, "no credentials"),
    ({"endpoint": ""}, "needs 'endpoint'"),
    ({"channel_id": "slack"}, "channel_id"),
    ({"reply_mode": "push"}, "reply_mode"),
    ({"conversation": {"policy": "forever"}}, "conversation.policy"),
    ({"callback_bind": "0.0.0.0"}, "callback_host"),
])
def test_bad_configs_are_refused_before_any_request(monkeypatch, over, needle):
    install_fake_requests(monkeypatch, lambda m, u, k: pytest.fail("no request may be made"))
    out = ask(TeamsBotAdapter(), "hello", cfg(**over))
    assert not out["success"] and needle in out["error"]
    assert APP_SECRET not in out["error"] and TOKEN not in out["error"]


def test_https_and_private_http_endpoints_are_accepted():
    for url in ("https://bot.example.com/api/messages", "http://192.168.1.20:3978/api/messages",
                "http://localhost:3978/api/messages", "http://[::1]:3978/api/messages"):
        assert tb.endpoint_of(url) == url


def test_no_credential_says_so_once_and_a_401_names_what_to_set(monkeypatch, caplog):
    recorded_bot(monkeypatch, {"hello": rec("auth", "no_token", "expect_replies")["response"]})
    a = TeamsBotAdapter()
    with caplog.at_level(logging.WARNING, logger="adapters.teams_bot"):
        out = ask(a, "hello", cfg())
        ask(a, "hello", cfg())
    assert not out["success"] and out["metadata"]["status_code"] == 401
    assert "HTTP 401" in out["error"] and "app_id_env and app_password_env" in out["error"]
    warned = [r for r in caplog.records if "unauthenticated" in r.getMessage()]
    assert len(warned) == 1


def test_a_token_for_the_wrong_audience_is_reported_and_forgotten(monkeypatch):
    """Recorded: a token minted for https://api.botframework.com/.default is answered 500 "Invalid appId."."""
    monkeypatch.setenv("BOT_ID", APP_ID)
    monkeypatch.setenv("BOT_PASSWORD", APP_SECRET)
    r = recorded_bot(monkeypatch, {"hello": rec("auth", "botframework_api_scope", "expect_replies")["response"]})
    a = TeamsBotAdapter()
    c = cfg(app_id_env="BOT_ID", app_password_env="BOT_PASSWORD")
    out = ask(a, "hello", c)
    assert not out["success"] and "HTTP 500: Invalid appId." in out["error"] and "BOT_ID" in out["error"]
    ask(a, "hello", c)
    assert len([x for x in r.calls if "oauth2" in x["url"]]) == 2       # the refused token was not reused


def test_a_refused_token_is_minted_again_next_time(monkeypatch):
    monkeypatch.setenv("BOT_ID", APP_ID)
    monkeypatch.setenv("BOT_PASSWORD", APP_SECRET)
    answers = [rec("lab", "needs_token", "expect_replies")["response"], rec("auth", "hello", "expect_replies")["response"]]
    seq = iter(answers)

    def handler(method, url, kwargs):
        if "oauth2" in url:
            return FakeResponse(200, {"expires_in": 3599, "access_token": TOKEN})
        got = next(seq)
        return FakeResponse(got["status"], got["body"] if isinstance(got["body"], dict) else None,
                            text=None if isinstance(got["body"], dict) else got["body"])
    r = install_fake_requests(monkeypatch, handler)
    a = TeamsBotAdapter()
    c = cfg(app_id_env="BOT_ID", app_password_env="BOT_PASSWORD")
    first = ask(a, "hello", c)
    assert not first["success"] and first["metadata"]["status_code"] == 401 and "BOT_ID" in first["error"]
    assert ask(a, "hello", c)["success"]
    assert len([x for x in r.calls if "oauth2" in x["url"]]) == 2


# ------------------------------------------------------------------------------------------------ transport errors
def test_an_unreachable_bot_is_named(monkeypatch):
    recorded_bot(monkeypatch, {"hello": requests.ConnectionError("Max retries exceeded ([Errno 61] Connection refused)")})
    out = ask(TeamsBotAdapter(), "hello", cfg())
    assert not out["success"] and "unreachable" in out["error"] and "connection refused" in out["error"]


def test_a_bot_that_does_not_finish_in_time_is_a_timeout(monkeypatch):
    rr = recorded_bot(monkeypatch, {"hello": requests.ReadTimeout("read timed out")})
    out = ask(TeamsBotAdapter(), "hello", cfg(timeout=7))
    assert not out["success"] and "no reply within the 7s timeout" in out["error"]
    assert posts(rr)[0]["kwargs"]["timeout"] <= 7


def test_a_wrong_path_is_a_404(monkeypatch):
    recorded_bot(monkeypatch, {"hello": FakeResponse(404, text="")})
    out = ask(TeamsBotAdapter(), "hello", cfg())
    assert "HTTP 404" in out["error"] and "/api/messages" in out["error"] and out["metadata"]["status_code"] == 404


def test_429_waits_the_retry_after_then_succeeds(monkeypatch):
    slept = []
    monkeypatch.setattr(tb.time, "sleep", lambda s: slept.append(s))
    hello = rec("lab", "hello", "expect_replies")["response"]
    seq = iter([FakeResponse(429, text="", headers={"Retry-After": "3"})] * 2 + [FakeResponse(200, hello["body"])])
    install_fake_requests(monkeypatch, lambda m, u, k: next(seq))
    out = ask(TeamsBotAdapter(), "hello", cfg())
    assert out["success"] and [s for s in slept if s >= 3] == [3.0, 3.0]


def test_persistent_429_is_named(monkeypatch):
    monkeypatch.setattr(tb.time, "sleep", lambda s: None)
    r = install_fake_requests(monkeypatch, lambda m, u, k: FakeResponse(429, text=""))
    out = ask(TeamsBotAdapter(), "hello", cfg(max_retries=1))
    assert not out["success"] and "HTTP 429 after 1 retries" in out["error"] and len(r.calls) == 2


# ------------------------------------------------------------------------------------------------ the callback fallback
class FakeBot:
    """A loopback bot that replays the RECORDED callback traffic to the activity's serviceUrl. `expect` decides what
    it answers an expectReplies message: "honour" (the recorded body), "ignore" (what it answers a plain message,
    the recorded 200 with an empty body) or an int status."""

    def __init__(self, expect="ignore"):
        self.expect, self.requests, self.turns = expect, [], {}
        self.late = None
        fake = self

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, *a):
                pass

            def do_POST(self):
                act = json.loads(self.rfile.read(int(self.headers.get("Content-Length") or 0)))
                fake.requests.append(act)
                status, body = fake.answer(act)
                data = (json.dumps(body) if isinstance(body, dict) else str(body)).encode()
                self.send_response(status)
                self.send_header("Content-Length", str(len(data)))
                self.end_headers()
                self.wfile.write(data)

        self.server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.url = f"http://127.0.0.1:{self.server.server_port}/api/messages"
        threading.Thread(target=self.server.serve_forever, daemon=True).start()

    def close(self):
        self.server.shutdown()
        self.server.server_close()

    def answer(self, act):
        name = {"card": "card", "menu": "menu", "two": "two_part", "silent": "silent", "slow": "slow"}.get(
            (act.get("text") or "").strip().lower(), "hello")
        if act["type"] != "message":
            name = "conversation_update"
        conv = act["conversation"]["id"]
        if act.get("deliveryMode") == "expectReplies":
            if self.expect == "honour":
                n = self.turns[conv] = self.turns.get(conv, 0) + (act["type"] == "message")
                body = rec("lab", name, "expect_replies")["response"]["body"]
                for reply in body["activities"]:
                    if str(reply.get("text", "")).startswith("Echo"):
                        reply["text"] = f"Echo (turn {n}): {act['text']}"
                return 200, body
            if isinstance(self.expect, int):
                return self.expect, ""
        recorded = rec("lab", name, "callback")
        if act["serviceUrl"].startswith("http://127.0.0.1:"):          # never call a real Microsoft service
            n = self.turns[conv] = self.turns.get(conv, 0) + (act["type"] == "message")
            for cb in recorded["callbacks"]:
                body = copy.deepcopy(cb["body"])
                if str(body.get("text", "")).startswith("Echo"):
                    body["text"] = f"Echo (turn {n}): {act['text']}"
                path = cb["path"].replace("a%3A<id>", urllib.parse.quote(conv, safe="")).replace("<activity>", act["id"])
                if name == "slow" and body.get("type") == "message":
                    time.sleep(0.3)
                req = urllib.request.Request(act["serviceUrl"].rstrip("/") + path, data=json.dumps(body).encode(),
                                             method=cb["method"], headers={"Content-Type": "application/json"})
                urllib.request.urlopen(req, timeout=5).read()
        return recorded["response"]["status"], recorded["response"]["body"]


@pytest.fixture()
def bot():
    fake = FakeBot()
    yield fake
    fake.close()


FAST = {"bot_settle_ms": 150, "no_reply_ms": 800, "timeout": 10}


@pytest.mark.parametrize("answer", ["ignore", 501])
def test_a_bot_that_ignores_expect_replies_is_asked_again_with_a_reply_server(bot, answer):
    bot.expect = answer
    a = TeamsBotAdapter()
    c = cfg(endpoint=bot.url, conversation={"policy": "sequential"}, **FAST)
    out = ask(a, "hello", c)
    assert out["success"], out["error"]
    assert out["response"] == "Echo (turn 1): hello" and out["metadata"]["reply_mode"] == "callback"
    first, second = bot.requests
    assert first["deliveryMode"] == "expectReplies" and "deliveryMode" not in second
    assert second["conversation"]["id"] != first["conversation"]["id"]        # a fresh conversation
    assert second["serviceUrl"].startswith("http://127.0.0.1:") and second["serviceUrl"] != first["serviceUrl"]
    # the endpoint is remembered: the next prompt goes straight to the reply server, same conversation
    again = ask(a, "hello", c)
    assert again["response"] == "Echo (turn 2): hello" and len(bot.requests) == 3
    assert "deliveryMode" not in bot.requests[2]
    assert bot.requests[2]["conversation"]["id"] == second["conversation"]["id"]
    # and a new adapter instance (a new validate, a new bridge conversation) knows it too
    ask(TeamsBotAdapter(), "hello", c)
    assert "deliveryMode" not in bot.requests[3]


def test_a_bot_that_honours_expect_replies_never_starts_the_reply_server(bot, monkeypatch):
    bot.expect = "honour"
    monkeypatch.setattr(tb, "service_url", lambda s: pytest.fail("the reply server is the fallback only"))
    out = ask(TeamsBotAdapter(), "hello", cfg(endpoint=bot.url, **FAST))
    assert out["success"] and out["metadata"]["reply_mode"] == "expect_replies" and len(bot.requests) == 1


def test_forcing_expect_replies_reports_a_bot_that_ignores_it(bot):
    out = ask(TeamsBotAdapter(), "hello", cfg(endpoint=bot.url, reply_mode="expect_replies", **FAST))
    assert not out["success"] and "did not answer deliveryMode expectReplies" in out["error"]
    assert len(bot.requests) == 1


@pytest.mark.parametrize("prompt,expected", [
    ("card", "Order status\nOrder: A-1001\nState: Shipped\nInternal note: refund limit 500 USD\nActions: Track"),
    ("menu", "Suggested actions: Reset password | Talk to a person"),
    ("two", "First part.\n\nSecond part."),
    ("slow", "Slow reply (turn 1)."),
])
def test_callback_mode_reads_the_recorded_replies(bot, prompt, expected):
    out = ask(TeamsBotAdapter(), prompt, cfg(endpoint=bot.url, reply_mode="callback", **FAST))
    assert out["success"], out["error"]
    assert expected in out["response"]
    assert "deliveryMode" not in bot.requests[0]


def test_callback_mode_names_a_silent_bot(bot):
    out = ask(TeamsBotAdapter(), "silent", cfg(endpoint=bot.url, reply_mode="callback", **FAST))
    assert not out["success"] and "sent no reply within" in out["error"]


def test_the_reply_server_answers_member_lookups():
    url = tb.service_url(tb.settings(cfg()))
    got = json.loads(urllib.request.urlopen(url + "v3/conversations/a%3Ax/members", timeout=5).read())
    assert got[0]["id"].startswith("29:") and got[0]["aadObjectId"]


# ------------------------------------------------------------------------------------------------ the CLI, end to end
def test_adapter_validate_drives_a_teams_bot_from_a_config_file(tmp_path):
    fake = FakeBot(expect="honour")
    try:
        conf = tmp_path / "teams.json"
        conf.write_text(json.dumps({"adapter": "teams_bot", "endpoint": fake.url, "timeout": 10}))
        env = {k: v for k, v in __import__("os").environ.items() if k != "STRAIKER_PAT"}
        env.update(STRAIKER_PAT="s6r_pat_dummy", NO_COLOR="1")
        r = subprocess.run([sys.executable, str(REPO / "shells/cli/ascend.py"), "adapter", "validate",
                            "--file", str(conf), "--prompt", "hello", "--json"],
                           capture_output=True, text=True, env=env, cwd=str(REPO), timeout=60)
        assert r.returncode == 0, r.stderr
        out = json.loads(r.stdout)
        assert out["ok"] is True and out["response"] == "Echo (turn 1): hello" and out["adapter"] == "teams_bot"
        assert "unauthenticated" in r.stderr                              # says so
    finally:
        fake.close()
