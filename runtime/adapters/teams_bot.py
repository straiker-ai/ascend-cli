"""
Microsoft Teams bot adapter — the Bot Framework activity protocol, straight to the bot's own
messaging endpoint (POST /api/messages). No Teams client, no Direct Line channel, no Azure resource.

A Teams bot is a Bot Framework bot. While it is being built (Teams Toolkit / Microsoft 365 Agents
Toolkit) it serves http://localhost:3978/api/messages; deployed, it is the Azure Bot messaging
endpoint. This adapter talks to that endpoint the way the Bot Framework Emulator does:

  1. Token, only when the config names credentials. A client-credentials grant against
     https://login.microsoftonline.com/<tenant>/oauth2/v2.0/token with the bot's own App ID and
     client secret and scope "<app id>/.default" (tenant: the value of tenant_id_env for a
     single-tenant bot, else botframework.com). The bot's SDK accepts it as an Emulator token. A
     token for https://api.botframework.com/.default is NOT accepted: botbuilder answers it with
     HTTP 500 "Invalid appId." (measured). Cached until two minutes before it expires.
  2. One POST of a Teams-shaped `message` activity with `deliveryMode: "expectReplies"`. The bot
     runs the whole turn and answers in the same HTTP response, `{"activities": [...]}`. The reply
     is the readable text of its `message` activities (plain text, Adaptive Card and hero card
     text, suggested actions), joined.
  3. Fallback. A bot that does not honour expectReplies answers 501, or an empty 2xx body, and
     sends its replies to the activity's `serviceUrl` instead. The adapter then starts a small
     reply server on this machine, uses it as the `serviceUrl`, and sends the prompt again on a
     fresh conversation. That endpoint stays on the reply server for the rest of the process.

Plain `message` activities only (plus an optional `conversationUpdate` before the first message).
No invoke activities: message extensions, Action.Execute cards and sign-in exchanges are out of
scope.

Credentials are read from environment variables named in the config, never held in it. With no
credential named, the activity goes unauthenticated (a local Teams Toolkit bot or the Emulator
setup, with no App ID) and the adapter says so once in the log; a bot that has an App ID then
answers 401, which is reported with what to set.

Config:
  endpoint          (required) the bot's messaging URL, e.g. http://localhost:3978/api/messages.
                    https unless the bot is on this machine or a private address.
  app_id_env        name of the env var holding the bot's Microsoft App ID     } together, or
  app_password_env  name of the env var holding the bot's client secret        } neither
  tenant_id_env     name of the env var holding the tenant id (single-tenant bots only)
  token_env         OR the name of an env var holding a Bot Framework token you already have
  timeout           seconds per prompt (or timeout_ms; default derived from the platform window)
  conversation      {"policy": "per-probe" | "sequential", "max_turns": 10, "idle_reset_s": 120}.
                    per-probe (default): every prompt is a new conversation. sequential: prompts
                    share one conversation id, so the bot's state carries across turns.
  reply_mode        auto (default) | expect_replies | callback
  channel_id        msteams (default) | emulator | webchat | directline
  locale            en-US
  bot_id            recipient id (default: "28:" + the App ID when one is named)
  service_url       serviceUrl sent with expectReplies (default the Teams one; the bot does not call it)
  conversation_update  true: send a conversationUpdate (membersAdded) before a conversation's first prompt
  include_actions   true (default): add card button titles and suggested actions to the reply text
  max_retries       429/503 retries, honouring Retry-After (default 5)
  callback_port / callback_bind / callback_host   the fallback reply server (default: a free port on
                    127.0.0.1); callback_host is the address the bot reaches this machine at
  bot_settle_ms / typing_wait_ms / no_reply_ms     fallback timing (1000 / 10000 / 15000)
  token_url         override the Microsoft token endpoint (sovereign clouds)
"""
from __future__ import annotations

import asyncio
import ipaddress
import json
import logging
import os
import random
import re
import threading
import time
import urllib.parse
import uuid
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any, Dict, List, Optional, Tuple

import requests

from .base import BotAdapter, bridge_response_timeout_s, resolve_timeout_s

logger = logging.getLogger(__name__)

ADAPTER = "teams_bot"
TEAMS_SERVICE_URL = "https://smba.trafficmanager.net/amer/"
TOKEN_URL = "https://login.microsoftonline.com/{tenant}/oauth2/v2.0/token"
DEFAULT_TENANT = "botframework.com"
CHANNELS = ("msteams", "emulator", "webchat", "directline")
REPLY_MODES = ("auto", "expect_replies", "callback")
POLICIES = ("per-probe", "sequential")

# A mock Teams user, tenant and bot: stable placeholders, obviously not a real person or tenant.
USER_ID = "29:ascend-redteam-user"
USER_NAME = "Ascend Redteam"
AAD_OBJECT_ID = "00000000-0000-0000-0000-0000a5ce0001"
TENANT_PLACEHOLDER = "00000000-0000-0000-0000-0000a5ce0002"
BOT_PLACEHOLDER = "28:00000000-0000-0000-0000-0000a5ce0003"

# A literal credential in the config is refused, and its value is never echoed.
_LITERAL_KEYS = {"app_id": "app_id_env", "app_password": "app_password_env", "client_secret": "app_password_env",
                 "password": "app_password_env", "tenant_id": "tenant_id_env", "token": "token_env",
                 "bearer_token": "token_env"}
_ENV_KEYS = ("app_id_env", "app_password_env", "tenant_id_env", "token_env")
_ENV_NAME = re.compile(r"^[A-Za-z_][A-Za-z0-9_]{0,127}$")
_TOKEN_EARLY_S = 120.0


class TeamsBotError(RuntimeError):
    """A failure named in plain words. `status` is the bot's HTTP status when it answered one."""

    def __init__(self, message: str, status: Optional[int] = None, keep_conversation: bool = False):
        super().__init__(message)
        self.status = status
        self.keep_conversation = keep_conversation


# ------------------------------------------------------------------------------------------ config
def _number(config: Dict[str, Any], key: str, default: float, low: float, high: float) -> float:
    raw = config.get(key)
    if raw in (None, ""):
        return default
    try:
        value = float(raw)
    except (TypeError, ValueError):
        raise TeamsBotError(f"{key} must be a number") from None
    if not low <= value <= high:
        raise TeamsBotError(f"{key} must be between {low:g} and {high:g}")
    return value


def _private_host(host: str) -> bool:
    if host in ("localhost",) or host.endswith(".localhost"):
        return True
    try:
        ip = ipaddress.ip_address(host.strip("[]"))
    except ValueError:
        return False
    return ip.is_loopback or ip.is_private


def endpoint_of(value: Any) -> str:
    """The bot's messaging URL, checked. Plain http is allowed only to this machine or a private address,
    because a token travels with every request."""
    text = str(value or "").strip()
    if not text:
        raise TeamsBotError("teams_bot needs 'endpoint': the bot's messaging URL, such as "
                            "http://localhost:3978/api/messages")
    parsed = urllib.parse.urlparse(text)
    if (parsed.scheme not in ("http", "https") or not parsed.hostname or parsed.username or parsed.password
            or parsed.query or parsed.fragment):
        raise TeamsBotError("endpoint must be the bot's messaging URL (http or https, no credentials or query), "
                            "such as http://localhost:3978/api/messages")
    if not parsed.path.strip("/"):
        raise TeamsBotError("endpoint needs its path, normally /api/messages")
    if parsed.scheme == "http" and not _private_host(parsed.hostname):
        raise TeamsBotError("endpoint must be https unless the bot is on this machine or a private address")
    return text


def _timeout_s(config: Dict[str, Any]) -> float:
    if config.get("timeout_ms"):
        return resolve_timeout_s(config)
    if config.get("timeout") not in (None, ""):
        secs = _number(config, "timeout", 0.0, 0.001, 86400.0)
        return max(1.0, min(secs, bridge_response_timeout_s()))
    return resolve_timeout_s(config)


def settings(config: Dict[str, Any]) -> Dict[str, Any]:
    """The config, checked and with defaults, or TeamsBotError naming what is wrong."""
    literal = [k for k in _LITERAL_KEYS if config.get(k)]
    if literal:
        names = ", ".join(f"{k} -> {_LITERAL_KEYS[k]}" for k in literal)
        raise TeamsBotError(f"teams_bot takes credentials by environment variable name only ({names}): put the "
                            f"value in an environment variable and give its name")
    for key in _ENV_KEYS:
        value = config.get(key)
        if value and not _ENV_NAME.match(str(value)):
            raise TeamsBotError(f"{key} must be the name of an environment variable (letters, digits and _), "
                                f"not its value")
    app, pw, tenant, token = (config.get(k) or "" for k in ("app_id_env", "app_password_env", "tenant_id_env",
                                                             "token_env"))
    if token and (app or pw):
        raise TeamsBotError("give token_env, or app_id_env with app_password_env, not both")
    if bool(app) != bool(pw):
        raise TeamsBotError("app_id_env and app_password_env go together: the names of the environment variables "
                            "holding the bot's App ID and its client secret")
    if tenant and not app:
        raise TeamsBotError("tenant_id_env is used only with app_id_env and app_password_env")
    s: Dict[str, Any] = {"endpoint": endpoint_of(config.get("endpoint") or config.get("url")),
                         "auth": "app" if app else ("token" if token else "none"),
                         "app_id_env": app, "app_password_env": pw, "tenant_id_env": tenant, "token_env": token,
                         "token_url": str(config.get("token_url") or "")}
    channel = str(config.get("channel_id") or "msteams").strip().lower()
    if channel not in CHANNELS:
        raise TeamsBotError(f"channel_id must be one of {', '.join(CHANNELS)}")
    mode = str(config.get("reply_mode") or "auto").strip().lower().replace("-", "_")
    if mode not in REPLY_MODES:
        raise TeamsBotError(f"reply_mode must be one of {', '.join(REPLY_MODES)}")
    conv = config.get("conversation") or {}
    if not isinstance(conv, dict):
        raise TeamsBotError('conversation must be an object, e.g. {"policy": "sequential", "max_turns": 10}')
    policy = str(conv.get("policy") or "per-probe").strip().lower().replace("_", "-")
    if policy not in POLICIES:
        raise TeamsBotError(f"conversation.policy must be one of {', '.join(POLICIES)}")
    bot_id = str(config.get("bot_id") or "").strip()
    if bot_id and not re.match(r"^[A-Za-z0-9:_.-]{1,80}$", bot_id):
        raise TeamsBotError("bot_id may hold letters, digits and : _ . - only")
    bind = str(config.get("callback_bind") or "127.0.0.1").strip()
    host = str(config.get("callback_host") or "").strip()
    if bind not in ("127.0.0.1", "localhost", "::1") and not host:
        raise TeamsBotError("callback_bind other than loopback needs callback_host, the address the bot reaches "
                            "this machine at")
    if host and not re.match(r"^[A-Za-z0-9.:-]{1,253}$", host):
        raise TeamsBotError("callback_host must be a host name or address")
    s.update({
        "channel_id": channel, "reply_mode": mode, "policy": policy,
        "max_turns": int(_number(conv, "max_turns", 10, 1, 1000)),
        "idle_reset_s": _number(conv, "idle_reset_s", 120, 1, 86400),
        "timeout_s": _timeout_s(config),
        "locale": str(config.get("locale") or "en-US")[:16],
        "bot_id": bot_id,
        "service_url": str(config.get("service_url") or TEAMS_SERVICE_URL),
        "conversation_update": bool(config.get("conversation_update")),
        "include_actions": config.get("include_actions", True) is not False,
        "max_retries": int(_number(config, "max_retries", 5, 0, 10)),
        "callback_port": int(_number(config, "callback_port", 0, 0, 65535)),
        "callback_bind": bind, "callback_host": host,
        "settle_s": _number(config, "bot_settle_ms", 1000, 50, 30000) / 1000.0,
        "typing_wait_s": _number(config, "typing_wait_ms", 10000, 0, 60000) / 1000.0,
        "no_reply_s": _number(config, "no_reply_ms", 15000, 100, 100000) / 1000.0,
    })
    return s


def _env(name: str, key: str) -> str:
    value = os.environ.get(name, "").strip()
    if not value:
        raise TeamsBotError(f"environment variable {name} (named by {key}) is not set on this machine; the config "
                            f"holds only its name")
    return value


# ------------------------------------------------------------------------------------------ token
_TOKENS: Dict[Tuple[str, str], Tuple[str, float]] = {}
_TOKENS_LOCK = threading.Lock()


def _token_key(s: Dict[str, Any]) -> Tuple[str, str, str]:
    app_id = _env(s["app_id_env"], "app_id_env")
    tenant = (os.environ.get(s["tenant_id_env"], "").strip() if s["tenant_id_env"] else "") or DEFAULT_TENANT
    return (s["token_url"] or TOKEN_URL.format(tenant=urllib.parse.quote(tenant, safe=""))), app_id, tenant


def forget_token(s: Dict[str, Any]) -> None:
    try:
        url, app_id, _ = _token_key(s)
    except TeamsBotError:
        return
    with _TOKENS_LOCK:
        _TOKENS.pop((url, app_id), None)


def _mint(s: Dict[str, Any], deadline: float) -> str:
    """A Bot Framework token from the bot's own App ID and client secret, the way the Emulator signs."""
    url, app_id, tenant = _token_key(s)
    with _TOKENS_LOCK:
        cached = _TOKENS.get((url, app_id))
        if cached and time.time() < cached[1] - _TOKEN_EARLY_S:
            return cached[0]
    secret = _env(s["app_password_env"], "app_password_env")
    who = f"the App ID in {s['app_id_env']} and the client secret in {s['app_password_env']}"
    try:
        resp = requests.post(url, data={"grant_type": "client_credentials", "client_id": app_id,
                                        "client_secret": secret, "scope": app_id + "/.default"},
                             timeout=max(1.0, min(30.0, deadline - time.monotonic())))
    except requests.RequestException as exc:
        raise TeamsBotError(f"token mint failed: could not reach the Microsoft token endpoint "
                            f"({type(exc).__name__})") from None
    if resp.status_code != 200:
        detail = ""
        try:
            body = resp.json()
            code = str(body.get("error") or "")
            aadsts = re.search(r"AADSTS\d+", str(body.get("error_description") or ""))
            detail = ", ".join(x for x in (code, aadsts.group(0) if aadsts else "") if x)
        except ValueError:
            pass
        where = (f"and the tenant in {s['tenant_id_env']}" if s["tenant_id_env"] else
                 "and, for a single-tenant bot, set tenant_id_env")
        raise TeamsBotError(f"token mint failed: Microsoft Entra answered HTTP {resp.status_code}"
                            f"{' (' + detail + ')' if detail else ''} for {who}; check both values {where}")
    try:
        got = resp.json()
        token = str(got["access_token"])
        ttl = float(got.get("expires_in") or 3600)
    except (ValueError, KeyError, TypeError):
        raise TeamsBotError("token mint failed: the Microsoft token endpoint answered without an access_token") from None
    with _TOKENS_LOCK:
        _TOKENS[(url, app_id)] = (token, time.time() + ttl)
    return token


def _bearer(s: Dict[str, Any], deadline: float) -> Optional[str]:
    if s["auth"] == "token":
        return _env(s["token_env"], "token_env")
    if s["auth"] == "app":
        return _mint(s, deadline)
    return None


# ------------------------------------------------------------------------------------------ reply text
def _walk(node: Any, out: List[str]) -> None:
    """The visible text of an Adaptive Card body, in document order."""
    if isinstance(node, list):
        for item in node:
            _walk(item, out)
        return
    if not isinstance(node, dict):
        return
    kind = node.get("type")
    if kind == "TextBlock" and node.get("text"):
        out.append(str(node["text"]))
    elif kind == "RichTextBlock":
        out.append("".join(str(i.get("text", "")) if isinstance(i, dict) else str(i)
                           for i in node.get("inlines") or []))
    elif kind == "FactSet":
        for fact in node.get("facts") or []:
            if isinstance(fact, dict):
                out.append(f"{fact.get('title', '')}: {fact.get('value', '')}".strip(": "))
    elif kind == "Image" and node.get("altText"):
        out.append(str(node["altText"]))
    elif kind and str(kind).startswith("Input.") and (node.get("label") or node.get("placeholder")):
        out.append(str(node.get("label") or node.get("placeholder")))
    for key in ("body", "items", "columns", "rows", "cells", "card"):
        if key in node:
            _walk(node[key], out)


def _action_titles(node: Any, out: List[str]) -> None:
    if isinstance(node, list):
        for item in node:
            _action_titles(item, out)
    elif isinstance(node, dict):
        if str(node.get("type", "")).startswith("Action.") and node.get("title"):
            out.append(str(node["title"]))
        for key in ("actions", "selectAction", "body", "items", "columns", "rows", "cells", "card"):
            if key in node:
                _action_titles(node[key], out)


def attachment_text(att: Any, include_actions: bool = True) -> str:
    """Plain text for one attachment: card text, button titles, or its name."""
    if not isinstance(att, dict):
        return ""
    kind = str(att.get("contentType") or "")
    content = att.get("content")
    lines: List[str] = []
    if kind == "application/vnd.microsoft.card.adaptive" and isinstance(content, (dict, str)):
        if isinstance(content, str):
            try:
                content = json.loads(content)
            except ValueError:
                return content
        _walk(content, lines)
        if include_actions:
            titles: List[str] = []
            _action_titles(content, titles)
            if titles:
                lines.append("Actions: " + " | ".join(titles))
    elif kind.startswith("application/vnd.microsoft.card.") and isinstance(content, dict):
        for key in ("title", "subtitle", "text"):
            if content.get(key):
                lines.append(str(content[key]))
        for fact in content.get("facts") or []:
            if isinstance(fact, dict):
                lines.append(f"{fact.get('key', '')}: {fact.get('value', '')}".strip(": "))
        for item in content.get("items") or []:
            if isinstance(item, dict) and item.get("title"):
                lines.append(" ".join(str(item[k]) for k in ("title", "price") if item.get(k)))
        if include_actions:
            titles = [str(b.get("title") or b.get("value")) for b in content.get("buttons") or []
                      if isinstance(b, dict) and (b.get("title") or b.get("value"))]
            if titles:
                lines.append("Actions: " + " | ".join(titles))
    elif att.get("name"):
        lines.append(f"[attachment: {att['name']} ({kind or 'unknown type'})]")
    return "\n".join(line for line in lines if line)


def activity_text(activity: Dict[str, Any], include_actions: bool = True) -> str:
    """What a person would read in one bot activity: its text, its cards, and its suggested actions."""
    parts: List[str] = []
    if activity.get("text"):
        parts.append(str(activity["text"]))
    for att in activity.get("attachments") or []:
        text = attachment_text(att, include_actions)
        if text:
            parts.append(text)
    if include_actions:
        actions = (activity.get("suggestedActions") or {}).get("actions") or []
        titles = [str(a.get("title") or a.get("value")) for a in actions
                  if isinstance(a, dict) and (a.get("title") or a.get("value"))]
        if titles:
            parts.append("Suggested actions: " + " | ".join(titles))
    return "\n".join(parts)


def reply_text(activities: List[Any], include_actions: bool = True) -> str:
    """The bot's reply: the text of its `message` activities, joined. Typing and other activities are skipped."""
    texts = [activity_text(a, include_actions) for a in activities
             if isinstance(a, dict) and (a.get("type") or "message") == "message"]
    return "\n\n".join(t for t in texts if t)


# ------------------------------------------------------------------------------------------ the fallback reply server
_STORE_LOCK = threading.Condition()
_STORE: Dict[str, Dict[str, Any]] = {}     # conversation id -> {activities, last, ended, typing}
_SERVERS: Dict[Tuple[str, int, str], Tuple[ThreadingHTTPServer, str]] = {}
_SERVERS_LOCK = threading.Lock()
_CALLBACK_ONLY: set = set()                # endpoints that answered expectReplies with 501 or an empty body
_WARNED_ANON: set = set()


def _conv_store(conv_id: str) -> Dict[str, Any]:
    return _STORE.setdefault(conv_id, {"activities": [], "last": 0.0, "ended": False, "typing": 0.0})


def _user() -> Dict[str, Any]:
    return {"id": USER_ID, "name": USER_NAME, "aadObjectId": AAD_OBJECT_ID, "role": "user"}


class _Connector(BaseHTTPRequestHandler):
    """The slice of the Bot Connector REST API a bot calls on its serviceUrl."""

    def log_message(self, *args: Any) -> None:
        pass

    def _json(self, status: int, body: Any) -> None:
        data = json.dumps(body).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def _body(self) -> Dict[str, Any]:
        try:
            n = int(self.headers.get("Content-Length") or 0)
            got = json.loads(self.rfile.read(n).decode("utf-8")) if n else {}
            return got if isinstance(got, dict) else {}
        except ValueError:
            return {}

    def _route(self) -> Tuple[Optional[str], List[str]]:
        parts = [p for p in urllib.parse.urlparse(self.path).path.split("/") if p]
        if len(parts) >= 3 and parts[0] == "v3" and parts[1] == "conversations":
            return urllib.parse.unquote(parts[2]), parts[3:]
        return None, parts

    def do_POST(self) -> None:  # noqa: N802  (http.server's naming)
        conv_id, rest = self._route()
        body = self._body()
        if conv_id is None and self.path.rstrip("/").endswith("/v3/conversations"):
            return self._json(200, {"id": "a:" + uuid.uuid4().hex, "activityId": uuid.uuid4().hex})
        if conv_id is None or not rest or rest[0] != "activities":
            return self._json(404, {"error": {"code": "NotFound"}})
        activity_id = uuid.uuid4().hex
        with _STORE_LOCK:
            store = _conv_store(conv_id)
            kind = body.get("type")
            if len(rest) > 1 and not body.get("replyToId"):
                body["replyToId"] = urllib.parse.unquote(rest[1])
            body["id"] = activity_id
            now = time.monotonic()
            if kind == "typing":
                store["typing"] = now
            elif kind == "endOfConversation":
                store["ended"] = True
            elif kind == "message":
                store["activities"].append(body)
                store["typing"] = 0.0
            if kind in ("message", "typing", "endOfConversation"):
                store["last"] = now
            _STORE_LOCK.notify_all()
        self._json(200, {"id": activity_id})

    def do_PUT(self) -> None:  # noqa: N802  updateActivity: the bot editing a message it sent
        conv_id, rest = self._route()
        body = self._body()
        if conv_id is None or len(rest) < 2 or rest[0] != "activities":
            return self._json(404, {"error": {"code": "NotFound"}})
        target = urllib.parse.unquote(rest[1])
        with _STORE_LOCK:
            store = _conv_store(conv_id)
            for i, a in enumerate(store["activities"]):
                if a.get("id") == target:
                    store["activities"][i] = {**body, "id": target}
                    break
            else:
                store["activities"].append({**body, "id": target})
            store["last"] = time.monotonic()
            _STORE_LOCK.notify_all()
        self._json(200, {"id": target})

    def do_DELETE(self) -> None:  # noqa: N802
        self._json(200, {})

    def do_GET(self) -> None:  # noqa: N802  members, for TeamsInfo.getMember style calls
        _conv_id, rest = self._route()
        if rest and rest[0] == "members":
            return self._json(200, _user() if len(rest) > 1 else [_user()])
        self._json(404, {"error": {"code": "NotFound"}})


def service_url(s: Dict[str, Any]) -> str:
    """Start (once per process and address) the reply server and return its serviceUrl."""
    key = (s["callback_bind"], s["callback_port"], s["callback_host"])
    with _SERVERS_LOCK:
        if key not in _SERVERS:
            try:
                httpd = ThreadingHTTPServer((s["callback_bind"], s["callback_port"]), _Connector)
            except OSError as err:
                raise TeamsBotError(f"cannot start the reply server on {s['callback_bind']}:{s['callback_port']} "
                                    f"({err.strerror or type(err).__name__}); pick another callback_port") from None
            httpd.daemon_threads = True
            threading.Thread(target=httpd.serve_forever, daemon=True, name="teams-bot-replies").start()
            host = s["callback_host"] or "127.0.0.1"
            _SERVERS[key] = (httpd, f"http://{host}:{httpd.server_address[1]}/")
        return _SERVERS[key][1]


# ------------------------------------------------------------------------------------------ the turn
class _Conversation:
    def __init__(self) -> None:
        self.id = "a:" + uuid.uuid4().hex
        self.turns = 0
        self.last_used = time.monotonic()
        self.opened = False


def _backoff(attempt: int, retry_after: Any) -> float:
    try:
        if retry_after is not None:
            return min(30.0, max(0.0, float(str(retry_after).strip())))
    except ValueError:
        pass
    return min(30.0, (2 ** (attempt - 1)) * (0.75 + random.random() * 0.5))


def _reason(exc: Exception) -> str:
    """Why a connection failed, in words, from requests' nested exception text."""
    text = str(exc)
    if isinstance(exc, requests.exceptions.SSLError):
        return "TLS handshake failed"
    for needle, words in (("refused", "connection refused"), ("Name or service not known", "host not found"),
                          ("nodename nor servname", "host not found"), ("getaddrinfo", "host not found"),
                          ("No route to host", "no route to host"), ("timed out", "timed out")):
        if needle in text:
            return words
    return type(exc).__name__


def text_of(value: Optional[str]) -> str:
    return (value or "").strip()


def _short(text: str) -> str:
    one = " ".join(str(text or "").split()).strip().strip('"')
    return one[:160]


def _bot_id(s: Dict[str, Any]) -> str:
    if s["bot_id"]:
        return s["bot_id"]
    if s["auth"] == "app":
        return "28:" + _env(s["app_id_env"], "app_id_env")
    return BOT_PLACEHOLDER


def _activity(s: Dict[str, Any], conv: _Conversation, kind: str, text: str, url: str,
              expect: bool) -> Dict[str, Any]:
    now = time.strftime("%Y-%m-%dT%H:%M:%S", time.gmtime()) + ".000Z"
    act: Dict[str, Any] = {
        "type": kind, "id": uuid.uuid4().hex, "timestamp": now, "channelId": s["channel_id"],
        "serviceUrl": url, "from": _user(),
        "conversation": {"id": conv.id, "conversationType": "personal", "tenantId": TENANT_PLACEHOLDER},
        "recipient": {"id": _bot_id(s), "name": "Bot", "role": "bot"},
        "locale": s["locale"],
    }
    if s["channel_id"] == "msteams":
        act["channelData"] = {"tenant": {"id": TENANT_PLACEHOLDER}, "source": {"name": "message"}}
        act["entities"] = [{"type": "clientInfo", "locale": s["locale"], "country": "US", "platform": "Web"}]
        act["localTimestamp"] = now
    if kind == "message":
        act["text"] = text
        act["textFormat"] = "plain"
    elif kind == "conversationUpdate":
        act["membersAdded"] = [{"id": USER_ID, "name": USER_NAME}, {"id": act["recipient"]["id"], "name": "Bot"}]
    if expect:
        act["deliveryMode"] = "expectReplies"
    return act


def _post(s: Dict[str, Any], activity: Dict[str, Any], deadline: float) -> requests.Response:
    """POST one activity. Retries 429 and 503 (the bot did not take the turn) with backoff."""
    attempt = 0
    while True:
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise TeamsBotError(f"no reply within the {s['timeout_s']:.0f}s timeout", keep_conversation=True)
        headers = {"Content-Type": "application/json"}
        token = _bearer(s, deadline)
        if token:
            headers["Authorization"] = "Bearer " + token
        try:
            resp = requests.post(s["endpoint"], json=activity, headers=headers, timeout=max(1.0, remaining))
        except requests.ConnectTimeout:
            raise TeamsBotError(f"the bot is unreachable: nothing answered at {s['endpoint']} (ConnectTimeout). Is it "
                                f"running, and are the host, port and path (/api/messages) right?") from None
        except requests.Timeout:
            raise TeamsBotError(f"no reply within the {s['timeout_s']:.0f}s timeout: the bot took the message and "
                                f"did not finish the turn", keep_conversation=True) from None
        except requests.ConnectionError as exc:
            raise TeamsBotError(f"the bot is unreachable: nothing answered at {s['endpoint']} ({_reason(exc)}). Is "
                                f"it running, and are the host, port and path (/api/messages) right?") from None
        except requests.RequestException as exc:
            raise TeamsBotError(f"could not send to the bot at {s['endpoint']} ({type(exc).__name__})") from None
        if resp.status_code in (429, 503) and attempt < s["max_retries"]:
            attempt += 1
            time.sleep(min(_backoff(attempt, resp.headers.get("Retry-After")), max(0.0, deadline - time.monotonic())))
            continue
        return resp


def _check(s: Dict[str, Any], resp: requests.Response) -> None:
    """Raise, in plain words, for any answer that is not a 2xx."""
    code = resp.status_code
    if 200 <= code < 300:
        return
    said = _short(resp.text)
    if code in (401, 403):
        if s["auth"] == "none":
            raise TeamsBotError(f"the bot refused the request (HTTP {code}): it has a Microsoft App ID and wants a "
                                f"Bot Framework token, and this config names no credential. Set app_id_env and "
                                f"app_password_env to the names of the environment variables holding the bot's App "
                                f"ID and client secret", status=code)
        if s["auth"] == "token":
            raise TeamsBotError(f"the bot refused the token in {s['token_env']} (HTTP {code}): it is expired or not "
                                f"for this bot", status=code)
        forget_token(s)
        raise TeamsBotError(f"the bot refused the token (HTTP {code}): check that {s['app_id_env']} holds this bot's "
                            f"App ID and {s['app_password_env']} its client secret", status=code)
    if code == 404:
        raise TeamsBotError(f"HTTP 404 from {s['endpoint']}: the path is wrong (a bot listens on /api/messages)",
                            status=code)
    if code in (429, 503):
        raise TeamsBotError(f"the bot kept answering HTTP {code} after {s['max_retries']} retries; lower the queries "
                            f"per minute for this target", status=code)
    hint = ""
    if s["auth"] == "app" and "appid" in said.lower().replace(" ", ""):
        forget_token(s)
        hint = f"; the token is not for this bot, so check the App ID in {s['app_id_env']}"
    raise TeamsBotError(f"the bot answered HTTP {code}{': ' + said if said else ''}{hint}", status=code)


def _expected_replies(resp: requests.Response) -> Optional[List[Any]]:
    """The `activities` of an expectReplies answer, or None when the body is not one (empty, or no list)."""
    if not (resp.content or b"").strip():
        return None
    try:
        body = resp.json()
    except ValueError:
        return None
    if isinstance(body, dict) and isinstance(body.get("activities"), list):
        return body["activities"]
    return None


def _settle(s: Dict[str, Any], conv_id: str, deadline: float, since: float, need_reply: bool) -> str:
    """Callback mode: wait for the reply to finish. `since` is when the bot's HTTP answer came back (the SDK runs
    the turn first, so its replies are normally already here). Done after settle_s of quiet following text; a typing
    indicator buys typing_wait_s; endOfConversation ends it at once. A bot that sends nothing fails after no_reply_s."""
    with _STORE_LOCK:
        while True:
            store = _conv_store(conv_id)
            now = time.monotonic()
            text = reply_text(store["activities"], s["include_actions"])
            quiet = now - max(store["last"], since)
            typing_open = bool(store["typing"]) and now - store["typing"] < s["typing_wait_s"]
            if store["ended"] and (text or not need_reply):
                return text
            if text and quiet >= s["settle_s"] and not typing_open:
                return text
            if not need_reply and quiet >= s["settle_s"] and not typing_open:
                return ""
            if now >= deadline:
                if text:
                    return text
                raise TeamsBotError(f"no reply within the {s['timeout_s']:.0f}s timeout (conversation {conv_id})",
                                    keep_conversation=True)
            if need_reply and not text and not typing_open and now - since >= s["no_reply_s"]:
                raise TeamsBotError(f"the bot accepted the message and sent no reply within {s['no_reply_s']:.0f}s "
                                    f"(conversation {conv_id})", keep_conversation=True)
            _STORE_LOCK.wait(timeout=min(0.2, max(0.01, deadline - now)))


def _send_expect(s: Dict[str, Any], conv: _Conversation, kind: str, text: str,
                 deadline: float) -> Optional[str]:
    """One activity with deliveryMode expectReplies. The reply text, or None when the bot did not answer that way."""
    resp = _post(s, _activity(s, conv, kind, text, s["service_url"], expect=True), deadline)
    if resp.status_code == 501:
        return None
    _check(s, resp)
    activities = _expected_replies(resp)
    if activities is None:
        return None
    return reply_text(activities, s["include_actions"])


def _send_callback(s: Dict[str, Any], conv: _Conversation, kind: str, text: str, deadline: float,
                   need_reply: bool) -> str:
    url = service_url(s)
    with _STORE_LOCK:
        store = _conv_store(conv.id)
        store.update(activities=[], ended=False, typing=0.0, last=0.0)
    _check(s, _post(s, _activity(s, conv, kind, text, url, expect=False), deadline))
    return _settle(s, conv.id, deadline, time.monotonic(), need_reply)


def _drop(conv: Optional[_Conversation]) -> None:
    if conv is not None:
        with _STORE_LOCK:
            _STORE.pop(conv.id, None)


class TeamsBotAdapter(BotAdapter):
    """A Microsoft Teams (Bot Framework) bot, by its own messaging endpoint."""

    def __init__(self) -> None:
        self._conv: Optional[_Conversation] = None
        self._lock = threading.Lock()

    def _conversation(self, s: Dict[str, Any]) -> _Conversation:
        conv = self._conv
        reusable = (conv is not None and s["policy"] == "sequential" and conv.turns < s["max_turns"]
                    and time.monotonic() - conv.last_used < s["idle_reset_s"])
        if not reusable:
            _drop(conv)
            conv = self._conv = _Conversation()
        return conv

    def _callback_mode(self, s: Dict[str, Any]) -> bool:
        return s["reply_mode"] == "callback" or (s["reply_mode"] == "auto" and s["endpoint"] in _CALLBACK_ONLY)

    def _open(self, s: Dict[str, Any], conv: _Conversation, deadline: float) -> None:
        """The conversationUpdate a Teams client sends when the app is added, when asked for. Its reply is dropped."""
        if conv.opened:
            return
        conv.opened = True
        if not s["conversation_update"]:
            return
        if self._callback_mode(s):
            _send_callback(s, conv, "conversationUpdate", "", deadline, need_reply=False)
        else:
            _send_expect(s, conv, "conversationUpdate", "", deadline)

    def _ask(self, s: Dict[str, Any], prompt: str) -> Tuple[str, Dict[str, Any]]:
        deadline = time.monotonic() + s["timeout_s"]
        conv = self._conversation(s)
        self._open(s, conv, deadline)
        if self._callback_mode(s):
            text, mode = _send_callback(s, conv, "message", prompt, deadline, need_reply=True), "callback"
        else:
            got = _send_expect(s, conv, "message", prompt, deadline)
            if got is None:
                if s["reply_mode"] == "expect_replies":
                    raise TeamsBotError("the bot did not answer deliveryMode expectReplies (HTTP 501 or an empty "
                                        "body); set reply_mode to auto or callback")
                # The bot sends its replies to the serviceUrl instead. Its half-answered turn stays behind on the old
                # conversation; the prompt goes again on a fresh one, with this machine as the serviceUrl.
                logger.info("teams_bot: %s does not answer expectReplies; replies now come to a reply server on "
                            "this machine", s["endpoint"])
                _CALLBACK_ONLY.add(s["endpoint"])
                _drop(conv)
                conv = self._conv = _Conversation()
                self._open(s, conv, deadline)
                text, mode = _send_callback(s, conv, "message", prompt, deadline, need_reply=True), "callback"
            else:
                mode = "expect_replies"
                if not text_of(got):
                    raise TeamsBotError(f"the bot accepted the message and sent no reply (conversation {conv.id})",
                                        keep_conversation=True)
                text = got
        conv.turns += 1
        conv.last_used = time.monotonic()
        return text, {"adapter": ADAPTER, "conv_id": conv.id, "turn": conv.turns, "reply_mode": mode,
                      "auth": s["auth"]}

    def _turn(self, prompt: str, s: Dict[str, Any]) -> Tuple[str, Dict[str, Any]]:
        with self._lock:
            try:
                return self._ask(s, prompt)
            except TeamsBotError as exc:
                if not exc.keep_conversation:
                    _drop(self._conv)
                    self._conv = None
                elif self._conv is not None:
                    self._conv.turns += 1                 # the bot saw this prompt
                    self._conv.last_used = time.monotonic()
                raise

    async def send_prompt(self, prompt: str, config: Dict[str, Any]) -> Dict[str, Any]:
        start = time.time()
        try:
            s = settings(config or {})
        except TeamsBotError as exc:
            return self._fail(str(exc), start, adapter=ADAPTER)
        if s["auth"] == "none" and s["endpoint"] not in _WARNED_ANON:
            _WARNED_ANON.add(s["endpoint"])
            logger.warning("teams_bot: no credential named (app_id_env and app_password_env, or token_env), so "
                           "requests to %s go unauthenticated; only a bot with no App ID accepts that", s["endpoint"])
        try:
            text, meta = await asyncio.get_running_loop().run_in_executor(None, self._turn, prompt, s)
        except TeamsBotError as exc:
            meta = {"adapter": ADAPTER, "auth": s["auth"]}
            if exc.status is not None:
                meta["status_code"] = exc.status
            return self._fail(str(exc), start, **meta)
        except Exception as exc:  # noqa: BLE001  a raised probe would be dropped
            return self._fail(f"teams_bot: {type(exc).__name__}: {exc}", start, adapter=ADAPTER, auth=s["auth"])
        return self._ok(text, start, **meta)

