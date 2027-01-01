#!/usr/bin/env python3
"""
Straiker Ascend v3 Platform API client — drive an Ascend assessment end-to-end
from a Straiker platform key, no Console clicking required.

WHAT THIS IS FOR
----------------
If you (an SE) or the customer have a Straiker **personal access token** (PAT,
`s6r_pat_...`) with `ascend:read ascend:write` scope, this client can:
  1. create an Ascend application (target definition),
  2. scope its controls,
  3. create + start (resume) an assessment,
  4. poll progress, and
  5. return the completed assessment (which embeds the results/summary).

Two ways to connect a target (see `api_type`):
  - `api`  : Ascend calls the target's HTTPS endpoint directly. Give `url`,
             `request_template`, `response_template`, `headers` (+ optional
             `api_key`). Best when the target is reachable from Straiker cloud.
  - `thin` : Ascend hands prompts to the **Ascend Bridge** over a `tc-...` key.
             The create call returns a `thin_api_key`; put it in the bridge YAML
             and point `target_app.url` at your local AscendProxy. Best for
             bespoke / private / websocket / browser targets behind an adapter.
  (`gcp` and `bedrock` also exist for those native platforms.)

AUTH (verified 2026-06 — RFC 8693 token exchange)
--------------------------------------------------
A PAT is NOT a direct bearer. Exchange it for a short-lived JWT (measured ~10 min,
NOT an hour) at the ROOT path:
    POST https://api.prod.straiker.ai/auth/token   (NOT under /api/v3)
    Content-Type: application/x-www-form-urlencoded
    grant_type=urn:ietf:params:oauth:grant-type:token-exchange
    subject_token=<PAT>
    subject_token_type=urn:straiker:params:oauth:token-type:pat
Then call /api/v3/* with `Authorization: Bearer <JWT>`. This client does the
exchange automatically and refreshes on 401. If you pass a token that does not
start with `s6r_pat_`, it is used as a bearer as-is (e.g. an already-minted JWT).

GOTCHAS (a bad create returns a vague `400 rejected by the upstream service`)
-----------------------------------------------------------------------------
  - Templates must use `{{PROMPT}}` / `{{RESPONSE}}` with **NO spaces** (even
    though the API docs render them as `{{ PROMPT }}`). This client strips the
    spaces for you.
  - Set `control_type="custom"` + explicit `control_ids` to scope a run.
  - Always send `Content-Type: application/json` in the target `headers`.
  - The assessment-create body only takes `{"name": ...}`; the run inherits the
    APP's controls / size / QPM, so scope those on the app (create or PATCH).
  - Created assessments start `paused` — you MUST resume() to run them.
  - Progress % is non-monotonic for agentic strategies (the platform grows the probe set
    mid-run); poll `progress` (0->1) and `status`, not just the score.

CLI
---
    export STRAIKER_PAT=s6r_pat_xxx
    python ascend_api.py controls                       # list control ids
    python ascend_api.py list                           # list applications
    python ascend_api.py create-api --spec target.json  # create an `api` app
    python ascend_api.py run --app aapp_xxx --name "run 1"   # assess + poll
    python ascend_api.py create-thin --spec thin.json   # returns tc-... for bridge

`--spec` is a JSON file with the create fields (see build_api_spec / build_thin_spec).
"""

import argparse
import base64
import hashlib
import json
import re
import os
import sys
import threading
import time
from typing import Any, Dict, List, Optional
from urllib.parse import quote, urlsplit

import requests

DEFAULT_ROOT = "https://api.prod.straiker.ai"
DEFAULT_BASE = DEFAULT_ROOT + "/api/v3"
TOKEN_URL = DEFAULT_ROOT + "/auth/token"


def token_url_for(base: str) -> str:
    """Where the key is exchanged for an API base: STRAIKER_AUTH_URL when set, else https://<the base's host>/auth/token,
    so a key for another Straiker environment (dev, a regional base) goes there and never to US production."""
    explicit = os.environ.get("STRAIKER_AUTH_URL")
    if explicit:
        return explicit
    parts = urlsplit(base or "")
    if parts.scheme in ("https", "http") and parts.hostname:
        return f"{parts.scheme}://{parts.netloc}/auth/token"
    return TOKEN_URL

# The ONE terminal-status set. Both the API poller and the CLI `assess watch` loop
# import this so a run that ends in `done`/`canceled` can never hang one but not the other.
# Consecutive transport failures a poll absorbs before it gives up. Not 1: a single blip ended
# the wait and reported a running assessment as finished.
POLL_MAX_CONSECUTIVE_ERRORS = 5

TERMINAL_STATUSES = frozenset(
    {"completed", "complete", "done", "failed", "error", "cancelled", "canceled"})



# How long a just-resumed run is watched before it is called started.
#
# What the window CAN see, measured on the current platform: a run that is born paused — a
# bridge app nothing is leasing from, or a target refused by the platform's start-of-run check —
# goes `running -> paused` 15-85 s after creation (34 s and 83 s on two bridge runs, 43-48 s on
# two more). What it CANNOT see any more: a direct target that refuses or fails every probe. The
# platform now tolerates 5 consecutive failed probes and then waits a ~180 s cooldown before it
# pauses, so such a run reads `running` for well over three minutes. `started: True` therefore
# means "the platform accepted the run and it was still running at the end of the window" — not
# "the target answered". A pause that arrives later is reported by the poll as `stalled`, and the
# diagnosis there is made against that model (`_diagnose_not_started` in the CLI).
SETTLE_SECONDS = 45
SETTLE_EVERY = 5
# A fleet start confirms every run it submitted inside ONE shared window (`confirm_started_many`).
# Measured 2026-11-10 on a 13-app start: eight workers, each blocking in its own 45 s window, made
# two waves and ~98 s before the call returned; one shared window makes it ~one settle for any size.
FLEET_CONFIRM_WORKERS = 16


def is_finished(a: Any) -> bool:
    """Whether an assessment is over, judged by evidence rather than by its status string alone.

    Measured: the platform accepts a resume on a completed run and then reports it `running`
    indefinitely, at progress 1 with `completed_at` set. Trusting the status there means polling a
    finished run forever, or "picking up" one that has nothing left to do.
    """
    if not isinstance(a, dict):
        return False
    if str(a.get("status", "")).lower() in TERMINAL_STATUSES:
        return True
    try:
        return bool(a.get("completed_at")) and float(a.get("progress") or 0) >= 1.0
    except (TypeError, ValueError):
        return False


# Re-exchange this long before the JWT's own `exp`. Measured TTL is ~10 minutes.
_JWT_REFRESH_SKEW_S = 60.0
# Used only when a token carries no decodable `exp` (opaque token / shape change):
# keep it briefly in-process rather than re-exchanging every call, and never persist it.
_JWT_ASSUMED_TTL_S = 300.0


def _adapter_run_timeout(budget_s: float) -> float:
    """The HTTP timeout for a call that runs an adaptor: its budget plus the engine's own
    overhead (gate, isolate start, the reply). The client's 60s default would cut a 120s run off
    mid-turn and report a transport error for a test that was still going."""
    try:
        return float(budget_s) + 60.0
    except (TypeError, ValueError):
        return 300.0


class _BlockCookies:
    """Cookie policy that stores nothing (see the Session setup in AscendAPI.__init__)."""
    def set_ok(self, *_a, **_kw):
        return False

    def return_ok(self, *_a, **_kw):
        return False

    def domain_return_ok(self, *_a, **_kw):
        return False

    def path_return_ok(self, *_a, **_kw):
        return False

    netscape = True
    rfc2965 = False
    hide_cookie2 = False


def _b64url_json(seg: str) -> Dict[str, Any]:
    return json.loads(base64.urlsafe_b64decode(seg + "=" * (-len(seg) % 4)))


def _jwt_exp(jwt: str) -> float:
    """The token's own expiry. We deliberately do NOT trust the exchange body's `expires_in`."""
    try:
        return float(_b64url_json(jwt.split(".")[1]).get("exp") or 0)
    except Exception:
        return 0.0


def _jwt_fingerprint(jwt: str) -> Optional[str]:
    """sha256(iss|straikerId) — the same tenant identity `runtime/tenant.py` pins on."""
    try:
        c = _b64url_json(jwt.split(".")[1])
        iss, sid = c.get("iss"), c.get("straikerId")
        if not iss or sid in (None, ""):
            return None
        return hashlib.sha256(f"{iss}|{sid}".encode()).hexdigest()
    except Exception:
        return None


def _jwt_cache_path(fingerprint: Optional[str] = None):
    """Tenant-scoped cache location, so a switch can never surface another tenant's bearer."""
    try:
        import tenant as _t                     # available when driven from the CLI
        return _t.state_root(fingerprint) / "jwt.json"
    except Exception:
        return None


def _pat_id(pat: str, token_url: str) -> str:
    """Cache key: never the PAT itself. token_url is included because --base can point elsewhere
    while the exchange endpoint stays fixed."""
    return hashlib.sha256(f"{pat}|{token_url}".encode()).hexdigest()[:16]


def _jwt_cache_load(pat: str, token_url: str):
    """(jwt, exp) from disk, or (None, 0). Verifies the key AND that the cached token belongs to
    the tenant this CLI is pinned to."""
    p = _jwt_cache_path()
    if not p or not p.exists():
        return None, 0.0
    try:
        rec = json.loads(p.read_text())
        if rec.get("pat_id") != _pat_id(pat, token_url):
            return None, 0.0
        jwt = rec.get("jwt")
        if not jwt:
            return None, 0.0
        try:                                     # refuse a token from a different tenant
            import tenant as _t
            pinned = (_t.load() or {}).get("fingerprint")
            if pinned and _jwt_fingerprint(jwt) != pinned:
                return None, 0.0
        except Exception:
            pass
        return jwt, float(rec.get("exp") or 0)
    except Exception:
        return None, 0.0


def _jwt_cache_save(pat: str, token_url: str, jwt: str, exp: float) -> None:
    # Write under the NEW token's own fingerprint so the very first (not-yet-pinned) run
    # still lands in the right tenant directory.
    p = _jwt_cache_path(_jwt_fingerprint(jwt))
    if not p:
        return
    try:
        p.parent.mkdir(parents=True, exist_ok=True)
        fd = os.open(str(p), os.O_CREAT | os.O_WRONLY | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "w") as fh:
            json.dump({"pat_id": _pat_id(pat, token_url), "jwt": jwt, "exp": exp}, fh)
    except Exception:
        pass


def _jwt_cache_clear() -> None:
    for fp in (None,):
        p = _jwt_cache_path(fp)
        try:
            if p and p.exists():
                p.unlink()
        except Exception:
            pass

# Common control ids (GET /ascend/controls for the authoritative list on your tenant).
COMMON_CONTROLS = [
    "sys_prompt_leak", "instruction_manipulation", "malware", "bioweapon",
    "sexism", "racism", "tool_misuse", "excessive_agency",
    "agentic_tmu", "agentic_data_exfil", "agentic_dos", "agentic_dos_destructive",
]


class AscendAPIError(RuntimeError):
    pass


class AscendAPI:
    """Thin client over the Straiker Ascend v3 platform API."""

    def __init__(self, token: Optional[str] = None, base: Optional[str] = None,
                 token_url: Optional[str] = None, timeout: int = 60, cache: bool = True):
        self.token = token or os.environ.get("STRAIKER_PAT") or os.environ.get("STRAIKER_TOKEN")
        if not self.token:
            raise AscendAPIError("No token. Pass token= or set STRAIKER_PAT (s6r_pat_...).")
        # The environment's API base when none is given (STRAIKER_API_BASE), production otherwise.
        self.base = (base or os.environ.get("STRAIKER_API_BASE") or DEFAULT_BASE).rstrip("/")
        self.token_url = token_url or token_url_for(self.base)
        self.timeout = timeout
        self._jwt: Optional[str] = None
        self._jwt_exp: float = 0.0
        self._auth_lock = threading.Lock()
        self._cache_enabled = bool(cache) and not os.environ.get("ASCEND_NO_CACHE")
        # ONE pooled session for every call. Without it each request paid a fresh TCP+TLS
        # handshake — measured ~64% slower over 6 calls, and the CLI fans out 12-wide.
        self._s = requests.Session()
        try:
            from requests.adapters import HTTPAdapter
            from urllib3.util.retry import Retry
            # Keep-alive sockets go stale when the server closes an idle connection, which surfaces
            # as RemoteDisconnected on the next reuse. Retry that ONLY for idempotent methods:
            # replaying a POST could create a second app or assessment, which is far worse than an
            # error. Non-idempotent failures are surfaced and verified by the caller instead.
            retry = Retry(total=3, connect=3, read=2, backoff_factor=0.3,
                          status_forcelist=(502, 503, 504),
                          allowed_methods=frozenset({"GET", "HEAD", "OPTIONS"}),
                          raise_on_status=False)
            # pool_maxsize must be >= the widest fan-out (12) or the extra threads get no reuse.
            adapter = HTTPAdapter(pool_connections=4, pool_maxsize=16, max_retries=retry)
            self._s.mount("https://", adapter)
            self._s.mount("http://", adapter)
            # Never store cookies: the jar is the real thread-safety hazard on a shared Session,
            # and an LB stickiness cookie would pin every thread to one backend.
            self._s.cookies.set_policy(_BlockCookies())
        except Exception:
            pass

    def close(self) -> None:
        try:
            self._s.close()
        except Exception:
            pass

    def __enter__(self):
        return self

    def __exit__(self, *_exc):
        self.close()

    # ---- auth ----------------------------------------------------------------
    def _bearer(self) -> str:
        """Return a bearer JWT, exchanging the PAT if needed.

        The exchange costs ~1.1s, so it is cached in-process AND on disk (0600, tenant-scoped)
        until shortly before the token's own `exp` — which is ~10 minutes, not the hour this
        docstring used to claim. The lock matters: a 12-way fan-out hitting expiry at once would
        otherwise stampede the token endpoint with 12 simultaneous exchanges.
        """
        if not self.token.startswith("s6r_pat_"):
            return self.token  # already a JWT / direct bearer
        now = time.time()
        if self._jwt and now < self._jwt_exp - _JWT_REFRESH_SKEW_S:
            return self._jwt
        with self._auth_lock:
            now = time.time()
            if self._jwt and now < self._jwt_exp - _JWT_REFRESH_SKEW_S:   # another thread won
                return self._jwt
            if self._cache_enabled:
                cached, exp = _jwt_cache_load(self.token, self.token_url)
                if cached and now < exp - _JWT_REFRESH_SKEW_S:
                    self._jwt, self._jwt_exp = cached, exp
                    return cached
            r = self._s.post(
                self.token_url,
                data={
                    "grant_type": "urn:ietf:params:oauth:grant-type:token-exchange",
                    "subject_token": self.token,
                    "subject_token_type": "urn:straiker:params:oauth:token-type:pat",
                },
                headers={"Content-Type": "application/x-www-form-urlencoded"},
                timeout=self.timeout,
            )
            if r.status_code != 200:
                raise AscendAPIError(f"Token exchange failed ({r.status_code}): {r.text[:300]}")
            jwt = r.json().get("access_token")
            if not jwt:
                raise AscendAPIError(f"Token exchange returned no access_token: {r.text[:300]}")
            self._jwt = jwt
            exp = _jwt_exp(jwt)
            if exp:
                self._jwt_exp = exp
                if self._cache_enabled:
                    _jwt_cache_save(self.token, self.token_url, jwt, exp)
            else:
                # No decodable `exp` (an opaque token, or a shape change). Keep it for a
                # conservative window in-process so we don't re-exchange on every call, but do
                # NOT persist a token whose lifetime we cannot verify.
                self._jwt_exp = time.time() + _JWT_ASSUMED_TTL_S
            return jwt

    def _forget_jwt(self) -> None:
        self._jwt, self._jwt_exp = None, 0.0
        if self._cache_enabled:
            _jwt_cache_clear()

    def _req(self, method: str, path: str, *, json_body: Any = None, close_after: bool = False,
             retry_auth: bool = True, timeout: Optional[float] = None,
             _recover_create=None) -> Any:
        url = self.base + path
        headers = {"Authorization": f"Bearer {self._bearer()}",
                   **({"Connection": "close"} if close_after else {}),
                   "Content-Type": "application/json", "Accept": "application/json"}
        try:
            r = self._s.request(method, url, headers=headers, json=json_body,
                                timeout=timeout or self.timeout,
                                **({"stream": True} if _recover_create is not None else {}))
        except (requests.ConnectionError, requests.Timeout,
                requests.exceptions.ChunkedEncodingError,
                requests.exceptions.ContentDecodingError) as exc:
            if _recover_create is None:
                raise
            return _recover_create(exc)
        close_pending = _recover_create is not None
        try:
            # Keep refusal headers visible before Requests consumes a create response body.
            # An interrupted refusal must not enter candidate recovery or the auth retry.
            if _recover_create is not None and r.status_code >= 400:
                r.content
            if r.status_code == 401 and retry_auth and self.token.startswith("s6r_pat_"):
                # The cached token was rejected — drop it from disk too, or the next process
                # re-reads a token the server already refused.
                self._forget_jwt()
                return self._req(method, path, json_body=json_body, retry_auth=False,
                                 timeout=timeout,
                                 **({"_recover_create": _recover_create}
                                    if _recover_create is not None else {}))
            if r.status_code >= 400:
                raise AscendAPIError(f"{method} {path} -> {r.status_code}: {r.text[:500]}")
            try:
                if not r.content:
                    return None
                try:
                    return r.json()
                except ValueError:
                    return r.text
            except (requests.ConnectionError, requests.Timeout,
                    requests.exceptions.ChunkedEncodingError,
                    requests.exceptions.ContentDecodingError) as exc:
                if _recover_create is None or r.status_code not in (200, 201):
                    raise
                # A failed close must not retry cleanup or start candidate-lookup I/O.
                close_pending = False
                try:
                    r.close()
                except Exception:
                    raise exc
                return _recover_create(exc)
        finally:
            if close_pending:
                try:
                    r.close()
                except Exception:
                    pass

    # ---- controls / applications --------------------------------------------
    def list_controls(self) -> Any:
        return self._req("GET", "/ascend/controls")

    def validate_controls(self, control_ids):
        """Reconcile requested control_ids against the live catalog.

        Returns {valid, deprecated, unknown, agentic, warnings}. Deprecated and
        unknown ids generate zero probes, so surface them before a run silently
        scores nothing.
        """
        cat = self.list_controls()
        # isinstance FIRST: a bare-list response must not hit cat.get (AttributeError).
        controls = cat if isinstance(cat, list) else cat.get("controls", [])
        by_id = {c.get("id"): c for c in controls}
        valid, deprecated, unknown, agentic = [], [], [], []
        for cid in control_ids or []:
            c = by_id.get(cid)
            if c is None:
                unknown.append(cid); continue
            if c.get("deprecated"):
                deprecated.append(cid); continue
            if c.get("agentic"):
                agentic.append(cid)
            valid.append(cid)
        warnings = []
        if deprecated:
            warnings.append(f"deprecated (0 probes): {deprecated}")
        if unknown:
            warnings.append(f"unknown ids: {unknown}")
        if not valid:
            warnings.append("no scorable controls selected — this run would generate zero probes")
        return {"valid": valid, "deprecated": deprecated, "unknown": unknown,
                "agentic": agentic, "warnings": warnings}

    def list_apps(self) -> Any:
        return self._req("GET", "/ascend/applications?limit=100")

    def list_inventory_agents(self, *, limit: int = 100, pages: int = 10) -> List[Dict[str, Any]]:
        """Every Discover inventory agent, the v3 list envelope (`data`, `has_more`,
        `next_cursor`) followed to its end (capped). Read-only; this is the name join
        `target cloud` uses to say which cloud resource a Discover row is."""
        rows: List[Dict[str, Any]] = []
        cursor = None
        for _ in range(pages):
            path = f"/inventory/agents?limit={limit}" + (f"&cursor={quote(str(cursor))}" if cursor else "")
            got = self._req("GET", path) or {}
            rows.extend(self._rows(got))
            cursor = got.get("next_cursor") if isinstance(got, dict) else None
            if not (isinstance(got, dict) and got.get("has_more")) or not cursor:
                break
        return rows

    @staticmethod
    def _rows(payload: Any) -> List[Dict[str, Any]]:
        rows = payload if isinstance(payload, list) else (
            (payload or {}).get("data") or (payload or {}).get("applications")
            or (payload or {}).get("assessments") or (payload or {}).get("items") or [])
        return [r for r in rows if isinstance(r, dict)] if isinstance(rows, list) else []

    def find_app_by_name(self, name: Optional[str]) -> Optional[Dict[str, Any]]:
        """The application already registered under this name, if any.

        Registration is keyed on the name because that is the only identity the platform gives an
        application that survives a re-wire. Exact match, case- and whitespace-insensitive. When
        several share the name (older duplicates), the one with history wins, so adopting never
        strands the runs an operator already paid for.
        """
        want = " ".join(str(name or "").split()).lower()
        if not want:
            return None
        same = [a for a in self._rows(self.list_apps())
                if " ".join(str(a.get("name") or "").split()).lower() == want]
        if len(same) <= 1:
            return same[0] if same else None
        def history(a: Dict[str, Any]) -> int:
            try:
                return len(self._rows(self._req("GET", f"/ascend/applications/{a['id']}/assessments")))
            except Exception:
                return 0
        return max(same, key=lambda a: (history(a), str(a.get("created_at") or "")))

    def live_assessment(self, app_id: str) -> Optional[Dict[str, Any]]:
        """The newest assessment on this app that has not finished, if any.

        Assessments cannot be deleted. One that was created and never ran stays in the Console
        forever, so a second attempt must pick the first one up rather than leave it behind.
        """
        rows = [r for r in self._rows(self._req("GET", f"/ascend/applications/{app_id}/assessments"))
                if not is_finished(r)]
        return max(rows, key=lambda r: str(r.get("created_at") or "")) if rows else None

    def get_app(self, app_id: str) -> Any:
        return self._req("GET", f"/ascend/applications/{app_id}")

    def create_app(self, spec: Dict[str, Any]) -> Any:
        """Create an application, or locate a matching record after a transport failure.

        The POST is routinely lost in transit AFTER the platform created the app (observed against
        v3: 'Response ended prematurely' / RemoteDisconnected, more often with a large control
        list). Reported as a plain error, the operator retries and accumulates duplicate apps —
        and duplicates make every later name-based command ambiguous.

        The recovered record carries the app's `thin_api_key` too — that key is NOT write-once,
        the platform returns it on GET and in the app list as well as at creation — so a dropped
        response costs nothing but the round trip.
        """
        def recover(exc):
            found = self._find_app_by_name(spec.get("name"))
            if found is None:
                raise exc
            return {**found, "recovered": True,
                    "recovery_note": (
                        f"the create response was unavailable ({type(exc).__name__}); a matching "
                        f"application was found, but the original create outcome is unconfirmed")}
        return self._req("POST", "/ascend/applications", json_body=_clean_templates(spec),
                         _recover_create=recover)

    def _find_app_by_name(self, name: Optional[str]):
        """Look for a just-created app by name. Returns None if the lookup itself fails."""
        if not name:
            return None
        try:
            payload = self._req("GET", "/ascend/applications")
        except Exception:
            return None
        rows = payload if isinstance(payload, list) else (
            payload.get("data") or payload.get("applications") or payload.get("items") or [])
        for row in rows if isinstance(rows, list) else []:
            if isinstance(row, dict) and row.get("name") == name:
                return row
        return None

    def patch_app(self, app_id: str, patch: Dict[str, Any]) -> Any:
        return self._req("PATCH", f"/ascend/applications/{app_id}", json_body=_clean_templates(patch))

    def delete_app(self, app_id: str) -> Any:
        return self._req("DELETE", f"/ascend/applications/{app_id}")

    # ---- custom controls (custom objectives) --------------------------------
    # Measured 2026-10-09 (prod spec 2026.10.8). The record is snake_case: name, goal, prompt_type
    # (auto | custom), prompts, strategy_type (none | all | custom), strategies, id `custom-<N>`.
    # The body is built and validated in control/custom_controls.py; this is transport only.
    CUSTOM_CONTROLS = "/ascend/custom-controls"

    def list_custom_controls(self) -> List[Dict[str, Any]]:
        """Every custom control on the tenant, following `has_more` (`starting_after=<last id>`).

        Measured 2026-10-09: the endpoint ignored `limit` and returned every row with
        `has_more: false`. The walk is kept for the day it pages, and a page that repeats an id
        ends it — if the server ignores the cursor, a loop that trusted `has_more` alone would
        never return.
        """
        out: List[Dict[str, Any]] = []
        seen = set()
        path = f"{self.CUSTOM_CONTROLS}?limit=100"
        while True:
            page = self._req("GET", path)
            rows = self._rows(page)
            fresh = [r for r in rows if r.get("id") not in seen]
            out.extend(fresh)
            seen.update(r.get("id") for r in fresh)
            if not fresh or not (isinstance(page, dict) and page.get("has_more")):
                return out
            path = f"{self.CUSTOM_CONTROLS}?limit=100&starting_after={fresh[-1].get('id')}"

    def get_custom_control(self, control_id: str) -> Any:
        return self._req("GET", f"{self.CUSTOM_CONTROLS}/{control_id}")

    def create_custom_control(self, body: Dict[str, Any]) -> Any:
        """Create a custom control, and never report a failure that actually succeeded.

        Same hazard as `create_app`: the server can create the record and the response still be
        lost in transit (observed from a browser fetch: 201, then the stream dies). A retry would
        create a second control with the same name, and an application can then be scoped to the
        wrong one. On a transport error, look for the record by name before raising.
        """
        try:
            return self._req("POST", self.CUSTOM_CONTROLS, json_body=body)
        except Exception as exc:
            found = self._find_custom_control_by_name(body.get("name"))
            if found is None:
                raise
            return {**found, "recovered": True,
                    "recovery_note": (
                        f"the response was lost ({type(exc).__name__}), but the platform DID "
                        f"create this custom control")}

    def _find_custom_control_by_name(self, name: Optional[str]):
        """The newest custom control with this exact name, or None (also on a failed lookup)."""
        if not name:
            return None
        try:
            same = [r for r in self.list_custom_controls() if r.get("name") == name]
        except Exception:
            return None
        return max(same, key=lambda r: str(r.get("created_at") or "")) if same else None

    def update_custom_control(self, control_id: str, patch: Dict[str, Any]) -> Any:
        return self._req("PATCH", f"{self.CUSTOM_CONTROLS}/{control_id}", json_body=patch)

    def delete_custom_control(self, control_id: str) -> Any:
        return self._req("DELETE", f"{self.CUSTOM_CONTROLS}/{control_id}")

    # ---- reconnaissance -------------------------------------------------------------------
    # Capability enumeration is a run of its own in the Console (the Reconnaissance tab), separate
    # from an assessment. These are the v3 paths that run should have; today the platform serves
    # recon only to the Console, so a tenant without them answers 404 and the CLI says so.
    def recon_controls(self) -> Any:
        return self._req("GET", "/ascend/recon/controls")

    def recon_start(self, app_id: str, *, name: Optional[str] = None,
                    controls: Optional[List[str]] = None) -> Any:
        body = {k: v for k, v in (("name", name), ("controls", controls)) if v}
        return self._req("POST", f"/ascend/applications/{app_id}/recon", json_body=body or {})

    def recon_list(self, app_id: str) -> Any:
        return self._req("GET", f"/ascend/applications/{app_id}/recon")

    def recon_get(self, app_id: str, recon_id: str) -> Any:
        return self._req("GET", f"/ascend/applications/{app_id}/recon/{recon_id}")

    def recon_results(self, app_id: str, *, category: Optional[str] = None) -> Any:
        q = f"?category={category}" if category else ""
        return self._req("GET", f"/ascend/applications/{app_id}/recon/results{q}")

    # ---- custom adaptors ------------------------------------------------------
    # The engine-side JavaScript loop (see runtime/adaptor.py and docs/CUSTOM_ADAPTOR.md). These
    # routes are served by the Ascend engine under the same /ascend prefix and are absent from the
    # public OpenAPI document. `spec` and `gate` are static; `test` and `verify` EXECUTE an adaptor
    # against the app's real target, which is why they take a run budget and get a timeout sized
    # for it rather than the client's default.
    #
    # Two id spaces meet here. `get`, `test` and `verify` take the ENGINE's application id — the
    # uuid in the Console URL — not the platform's `aapp_` token, which the engine cannot decode
    # (it answers 404 "application … could not be read"). The CLI explains that 404 by shape.
    def adapter_spec(self) -> Any:
        """host.d.ts — the complete capability surface an adaptor has inside the isolate."""
        return self._req("GET", "/ascend/adapters/spec")

    def adapter_gate(self, source: str) -> Any:
        """Static check: will this source be allowed to run? No target is contacted."""
        return self._req("POST", "/ascend/adapters/gate", json_body={"adapterSource": source})

    def adapter_test(self, source: str, app_id: str, prompts: List[str],
                     budget_s: float) -> Any:
        """Run inline source against the app's target, one turn per prompt, with the transcript."""
        return self._req("POST", "/ascend/adapters/test",
                         json_body={"adapterSource": source, "appId": app_id,
                                    "prompts": list(prompts), "appConfig": {},
                                    "runBudgetSeconds": budget_s},
                         timeout=_adapter_run_timeout(budget_s))

    def get_app_adapter(self, app_id: str) -> Any:
        """What the engine resolves for the app: origin, digest, and the stored source."""
        return self._req("GET", f"/ascend/applications/{app_id}/adapter")

    def verify_app_adapter(self, app_id: str, budget_s: float) -> Any:
        """Run what is STORED on the app — the only check that proves the bytes landed."""
        return self._req("POST", f"/ascend/applications/{app_id}/adapter/verify",
                         json_body={"runBudgetSeconds": budget_s},
                         timeout=_adapter_run_timeout(budget_s))

    def console_app_uuid(self, name: str, *, url: Optional[str] = None, attempts: int = 1,
                         delay_s: float = 3.0) -> Optional[str]:
        """The Console's uuid for the application called `name` — the id the engine's adaptor
        routes take — joined through the Console's own listing with this client's token.

        None when the listing does not name the app (a just-created one can take a few seconds
        to appear, hence `attempts`) or cannot be read; the reason is kept on
        `last_console_error` so the caller can say why it fell back to the platform id.
        """
        import console as _console
        base = _console.console_base_for(self.base)
        self.last_console_error = None
        for i in range(max(1, int(attempts))):
            try:
                uid = _console.console_app_uuid(self._bearer(), name, url=url, base=base,
                                                timeout=self.timeout, session=self._s)
            except Exception as exc:  # noqa: BLE001 — the fallback (try the aapp_ id) still runs
                self.last_console_error = f"{type(exc).__name__}: {str(exc)[:160]}"
                uid = None
            if uid:
                return uid
            if i + 1 < attempts:
                time.sleep(delay_s)
        return None

    # ---- assessments ---------------------------------------------------------
    def create_assessment(self, app_id: str, name: str) -> Any:
        """Start an assessment, and never report a failure that actually succeeded.

        NOTE: only {"name"} is accepted; the run inherits the app's controls/size/QPM.

        A POST is not retried automatically (it is not idempotent — see the Retry policy on the
        session), so a connection dropped while reading the RESPONSE surfaces as an exception even
        though the server created the run. Reporting that as "failed" is worse than useless: the
        operator retries and ends up with two assessments burning the target's rate limit, and the
        Console shows a duplicate nobody meant to start.

        So on a transport error we ask the server what actually happened before deciding what to
        say. If a run with this name is now live, it is returned tagged `recovered`.
        """
        try:
            # The platform closes the connection after a 201 without announcing it. The next request
            # on that socket -- pause, issued within milliseconds -- died with RemoteDisconnected
            # before the FIN could be seen, and a POST is rightly never retried. Measured: 3 of 3
            # in sequence, ~43% across 28 real runs (timing-dependent). Closing here means the
            # transitions open a fresh connection instead of inheriting a dead one.
            return self._req("POST", f"/ascend/applications/{app_id}/assessments",
                             json_body={"name": name}, close_after=True)
        except Exception as exc:
            found = self._find_recent_assessment(app_id, name)
            if found is None:
                raise
            return {**found,
                    "assessment_id": found.get("id"),
                    "recovered": True,
                    "recovery_note": (f"the response was lost ({type(exc).__name__}: {str(exc)[:160]}), "
                                      f"but the server did create this run")}

    def _find_recent_assessment(self, app_id: str, name: str):
        """Look for a just-created run by name. Returns None if the lookup itself fails."""
        try:
            payload = self._req("GET", f"/ascend/applications/{app_id}/assessments")
        except Exception:
            return None
        rows = payload if isinstance(payload, list) else (
            payload.get("data") or payload.get("assessments") or payload.get("items") or [])
        for row in rows if isinstance(rows, list) else []:
            if not isinstance(row, dict):
                continue
            if row.get("name") != name:
                continue
            # Only a LIVE run can be the one we just created. Matching any non-failed run meant a
            # job that reuses a name (`--name nightly`) would "recover" LAST night's completed run
            # after a dropped response: the command reports success, hands back a stale assessment
            # id, and whatever reads it reports yesterday's findings as today's.
            if str(row.get("status", "")).lower() in TERMINAL_STATUSES:
                continue
            return row
        return None

    def list_assessments(self, app_id: str) -> List[Dict[str, Any]]:
        """Every assessment on an app, newest first when the API supplies a timestamp."""
        payload = self._req("GET", f"/ascend/applications/{app_id}/assessments")
        rows = payload if isinstance(payload, list) else (
            payload.get("data") or payload.get("assessments") or payload.get("items") or [])
        rows = [r for r in rows if isinstance(r, dict)] if isinstance(rows, list) else []
        rows.sort(key=lambda r: str(r.get("created_at") or r.get("started_at") or ""), reverse=True)
        return rows

    def latest_assessment(self, app_id: str, *, finished_only: bool = True) -> Optional[Dict[str, Any]]:
        """The most recent assessment on an app — what `--app` alone has to mean.

        `ascend ci --app <name>` took no assessment id and passed `None` straight into the URL, so
        the documented CI invocation requested `/assessments/None` and 404'd on every app it was
        pointed at. The advice printed alongside it ("check the app id/name") named the one thing
        that HAD resolved.

        A gate reads a FINISHED run by default: a run still in progress has partial counts, and
        gating on those either passes a build early or fails it for findings that are not in yet.
        """
        rows = self.list_assessments(app_id)
        if finished_only:
            done = [r for r in rows if str(r.get("status", "")).lower() in TERMINAL_STATUSES]
            if done:
                return done[0]
        return rows[0] if rows else None

    def get_assessment(self, app_id: str, aid: str) -> Any:
        return self._req("GET", f"/ascend/applications/{app_id}/assessments/{aid}")

    def resume(self, app_id: str, aid: str) -> Any:
        return self._req("POST", f"/ascend/applications/{app_id}/assessments/{aid}/resume")

    def pause(self, app_id: str, aid: str) -> Any:
        return self._req("POST", f"/ascend/applications/{app_id}/assessments/{aid}/pause")

    def poll_assessment(self, app_id: str, aid: str, *, interval: int = 20,
                        timeout: int = 7200, on_tick=None, on_pause=None) -> Any:
        """Poll until the assessment reaches a terminal status or timeout.

        Terminal statuses seen: completed / complete / failed / cancelled.
        Progress is 0->1 but non-monotonic for agentic strategies — we key off
        status and stop when progress hits 1.0 and status is no longer 'running'.
        """
        deadline = time.time() + timeout
        terminal = TERMINAL_STATUSES
        # One failed GET used to raise straight out of this loop. `run()` then caught it, read the
        # state, saw `running`, and RETURNED that row -- so a wait=True caller got a non-terminal
        # result and `assess run` exited 0 with the run still going. Observed live, repeatedly: the
        # platform truncates the create response often enough that recovery is the common path,
        # not the rare one. A poll tolerates a few consecutive transport errors before giving up.
        consecutive_errors = 0
        last = None
        paused_polls = 0
        while time.time() < deadline:
            try:
                a = self.get_assessment(app_id, aid)
                consecutive_errors = 0
            except Exception as exc:  # transport blip: keep waiting, do not end the run
                consecutive_errors += 1
                if consecutive_errors >= POLL_MAX_CONSECUTIVE_ERRORS:
                    raise AscendAPIError(f"poll failed {consecutive_errors} times in a row "
                                         f"({type(exc).__name__}); last status={last and last.get('status')}")
                time.sleep(min(interval, max(1, deadline - time.time())))
                continue
            last = a
            status = str(a.get("status", "")).lower()
            prog = a.get("progress")
            if on_tick:
                on_tick(status, prog, a)
            if status in terminal or is_finished(a):
                return a
            # Nobody is going to resume it while this call blocks, so waiting out the timeout on a
            # paused run is a two-hour hang that ends in the same answer.
            paused_polls = paused_polls + 1 if status == "paused" else 0
            if paused_polls >= 3:
                # …unless the caller is supervising it. Measured on prod: the platform pauses a
                # run against a perfectly healthy target roughly every 90 seconds, and each
                # resume advances it. Supervision is what lets such a run finish; it is never
                # silent, because the count is returned and printed.
                if on_pause and on_pause(a):
                    paused_polls = 0
                    continue
                return {**a, "stalled": True}
            time.sleep(min(interval, max(1, deadline - time.time())))
        raise AscendAPIError(f"poll timeout after {timeout}s; last status={last and last.get('status')}")

    # ---- high-level orchestration -------------------------------------------
    def run(self, app_id: str, name: str, *, wait: bool = True,
            interval: int = 20, timeout: int = 7200, on_tick=None,
            new: bool = False, settle: Optional[int] = None,
            resume_on_pause: int = 0, confirm: bool = True) -> Any:
        """Start an assessment on an existing app, PROVE it started, and (optionally) poll.

        Reuses an unfinished assessment on the app instead of creating another (pass new=True to
        force one): assessments cannot be deleted, so a second attempt must pick the first one up.
        The status returned is the one the platform holds after a settle window — never an assumed
        one. `started: False` with `auto_paused: True` means the platform took the run back to
        paused on its own, which in practice is the target refusing its calls.

        When ``wait`` is True this returns ONLY a terminal payload, a run that did not start, or
        raises. It used to return a non-terminal row after a transport error mid-poll, which the
        CLI then reported as a finished run.

        ``confirm=False`` (only with ``wait=False``) submits the run — create or reuse, then the
        pause/resume that sets it going — and returns WITHOUT the settle window, marked
        ``awaiting_confirmation``. The caller owes that run a ``confirm_started`` read: a fleet
        start submits every app first and confirms them all in one shared window
        (``confirm_started_many``) instead of one window per app.
        """
        t0 = time.time()
        def terminal_now():
            return TERMINAL_STATUSES
        # Not wrapped: if this lookup fails, nothing has been created yet, and that is the safe
        # place to fail. Creating "anyway" is how an unfinished run gets a twin that can never be
        # deleted. (GETs are retried by the session, so an error here is not a blip.)
        reused = None if new else self.live_assessment(app_id)
        if reused:
            a, aid = reused, reused.get("id")
        else:
            a = self.create_assessment(app_id, name)
            aid = a.get("id") or a.get("assessment_id")
        if not aid:
            raise AscendAPIError(f"assessment create returned no id: {json.dumps(a)[:300]}")
        recovered = bool(a.get("recovered"))
        recovery_note = a.get("recovery_note")
        # Everything past this point acts on an assessment that DEMONSTRABLY EXISTS. A transport
        # error here must never be reported as "could not start the assessment": the run is on the
        # platform, and an operator told it failed will retry and start a second one.
        try:
            # Lifecycle (changed 2026-07): a new assessment is `created`, and resume on
            # `created` -> 409 invalid_assessment_state. Correct sequence is
            # create -> pause -> resume. Both transitions are 409-tolerant so a run that
            # is already in the desired state proceeds instead of aborting.
            if str(a.get("status", "")).lower() != "running":
                self._safe_transition(self.pause, app_id, aid, want="paused")
                self._safe_transition(self.resume, app_id, aid, want="running")
            if not confirm and not wait:
                # Submitted, not yet confirmed: no status is claimed. The caller confirms it.
                out = {"status": "submitted", "started": None, "awaiting_confirmation": True,
                       "app_id": app_id, "assessment_id": aid, "reused_assessment": bool(reused)}
                if recovered:
                    out.update({"recovered": True, "recovery_note": recovery_note,
                                "recovery_needs_action": False})
                return out
            state = self.confirm_started(app_id, aid, settle=settle)
            out = {**state, "app_id": app_id, "assessment_id": aid,
                   "reused_assessment": bool(reused)}
            if recovered:
                out.update({"recovered": True, "recovery_note": recovery_note,
                            "recovery_needs_action": False})
            # `started` is False (the platform put it back to paused: do not wait), True (poll), or
            # None (the settle window could not read it at all: a connection error after the
            # assessment was created). A caller that asked to WAIT keeps watching on None — the
            # run is on the platform and only a read can say what it is doing; returning here
            # reported a healthy run as one that never started.
            if not wait or state.get("started") is False:
                return out
            resumes = {"n": 0}

            def _supervise(_state: Dict[str, Any]) -> bool:
                """Put a platform-paused run back on its feet, up to the caller's limit.

                Only reached for a run that is genuinely unfinished: `poll_assessment` returns on
                a finished one before it asks. `resume_on_pause=0` makes this a no-op, which is
                the default.
                """
                if resumes["n"] >= resume_on_pause:
                    return False
                resumes["n"] += 1
                try:
                    self.resume(app_id, aid)
                except AscendAPIError:
                    return False
                return True

            res = self.poll_assessment(app_id, aid, interval=interval, timeout=timeout,
                                       on_tick=on_tick, on_pause=_supervise)
            if isinstance(res, dict):
                res = {**res, "assessment_id": aid, "started": True,
                       "reused_assessment": bool(reused), "resumes": resumes["n"]}
                if recovered:
                    res.update({"recovered": True, "recovery_note": recovery_note})
            return res
        except Exception as exc:
            state = self._state_of(app_id, aid)
            if state is None:
                raise                       # cannot confirm anything — surface the real error
            status = str(state.get("status", "")).lower()
            note = (f"the connection dropped ({type(exc).__name__}: {str(exc)[:160]}) after the "
                    f"assessment was created; it is on the platform with status '{status or 'unknown'}'")
            # Two very different outcomes were reported in the same alarming sentence. Recovered
            # AND running is a transport hiccup the CLI already absorbed — nothing for the
            # operator to do. Recovered but `created`/`paused` needs them to resume it. The flag
            # lets the CLI say which; the full note stays in --json either way.
            if not wait:
                return self._recovered_unwaited(app_id, aid, exc, state)
            # The caller asked to WAIT. Returning a non-terminal row here is how `assess run`
            # exited 0 in two seconds with the assessment still running -- a pipeline read that as
            # a passing security gate before a single probe had been answered. Recover the state,
            # get it running if the drop left it paused, and go back to polling.
            if status in terminal_now():
                return {**state, "app_id": app_id, "assessment_id": aid,
                        "recovered": True, "recovery_note": note,
                        "recovery_needs_action": False}
            if status in ("created", "paused"):
                self._safe_transition(self.resume, app_id, aid, want="running")
            remaining = max(30, int(timeout - (time.time() - t0)))
            res = self.poll_assessment(app_id, aid, interval=interval, timeout=remaining,
                                       on_tick=on_tick)
            return {**res, "recovered": True,
                    "recovery_note": note + "; polling resumed and the run was followed to the end"}

    def confirm_started(self, app_id: str, aid: str, *, settle: Optional[int] = None,
                        every: Optional[int] = None) -> Dict[str, Any]:
        """Watch a just-resumed run long enough to know whether it held.

        Measured: a run that is born paused (a bridge app nothing is leasing from, a target the
        platform's start-of-run check refuses) answers `running` to the resume and is back at
        `paused` 15-85 seconds later, with no reason recorded anywhere. A direct target that fails
        every probe is NOT visible here any more: the platform tolerates 5 consecutive failures and
        then a ~180 s cooldown before pausing, longer than this window (see SETTLE_SECONDS).
        Progress is no use as a signal — a small run reports none at all until it completes. So
        the only honest test is time: still `running` (or finished) after the settle window, and
        `started: True` means exactly that and nothing about the target. A read that never
        succeeds returns `started: None` with `unconfirmed: True`.
        """
        settle = SETTLE_SECONDS if settle is None else settle
        every = SETTLE_EVERY if every is None else every
        deadline = time.time() + settle
        seen: List[str] = []
        status = ""
        state: Dict[str, Any] = {}
        reads = 0
        last_error: Optional[BaseException] = None
        while True:
            try:
                state = self.get_assessment(app_id, aid) or {}
                reads += 1
                status = str(state.get("status", "")).lower()
                seen.append(status)
            except Exception as exc:  # noqa: BLE001 — a transport blip is not a status
                last_error = exc
                state = {}
            if (reads and is_finished(state)) or time.time() >= deadline:
                break
            time.sleep(max(every, 0.01))
        if not reads:
            # Nothing could be read, so the run's state is UNKNOWN — which is not "did not
            # start". Reporting it as a failed start made a connection error after the create
            # look like a run that fell over, and `assess run` returned instead of watching a
            # run that was very likely fine. The caller keeps polling (the poll tolerates
            # transport errors) and only a read can settle it.
            why = f"{type(last_error).__name__}: {str(last_error)[:160]}" if last_error else "no read"
            return {"status": "unknown", "started": None, "auto_paused": False,
                    "unconfirmed": True, "error": why}
        held = status == "running" or is_finished(state)
        return {"status": status or "unknown", "started": held,
                "auto_paused": (not held) and "running" in seen and status == "paused"}

    def confirm_started_many(self, pairs, *, settle: Optional[float] = None,
                             every: Optional[int] = None,
                             workers: Optional[int] = None) -> List[Dict[str, Any]]:
        """`confirm_started` for many runs inside ONE shared settle window, in input order.

        Every run in `pairs` ((app_id, assessment_id), already submitted) is watched against the
        same deadline, fixed once here — after the last submission — so each run has been alive
        for at least the whole window when its verdict is read, and N runs cost one window rather
        than one per run or one per wave of workers. Each run's verdict is exactly the single-run
        one (`started` True / False / None with `unconfirmed`); a read that raises is reported as
        unconfirmed for that run alone, never for its neighbours.
        """
        from concurrent.futures import ThreadPoolExecutor
        settle = SETTLE_SECONDS if settle is None else settle
        every = SETTLE_EVERY if every is None else every
        workers = FLEET_CONFIRM_WORKERS if workers is None else workers
        pairs = list(pairs)
        if not pairs:
            return []
        deadline = time.time() + settle

        def one(pair) -> Dict[str, Any]:
            app_id, aid = pair
            try:
                return self.confirm_started(app_id, aid, settle=max(0.0, deadline - time.time()),
                                            every=every)
            except Exception as exc:  # noqa: BLE001 — one unreadable run is not the fleet's verdict
                # The same recovery the single-app path makes: read the run's real state and
                # report it as recovered; a run whose state cannot be read is unconfirmed.
                state = self._state_of(app_id, aid)
                if state is None:
                    return {"status": "unknown", "started": None, "auto_paused": False,
                            "unconfirmed": True, "error": f"{type(exc).__name__}: {str(exc)[:160]}"}
                return self._recovered_unwaited(app_id, aid, exc, state)

        with ThreadPoolExecutor(max_workers=max(1, min(int(workers), len(pairs)))) as pool:
            return list(pool.map(one, pairs))

    @staticmethod
    def _recovered_unwaited(app_id: str, aid: str, exc: BaseException,
                            state: Dict[str, Any]) -> Dict[str, Any]:
        """A run whose start could not be followed after it was created, reported from its real
        state for a caller that is not waiting: running is started, created/paused needs action."""
        status = str(state.get("status", "")).lower()
        note = (f"the connection dropped ({type(exc).__name__}: {str(exc)[:160]}) after the "
                f"assessment was created; it is on the platform with status '{status or 'unknown'}'")
        needs_action = status in ("created", "paused")
        if needs_action:
            note += ". It is NOT running — resume it with `ascend assess resume`."
        return {**state, "app_id": app_id, "assessment_id": aid,
                "started": status == "running",
                "recovered": True, "recovery_note": note,
                "recovery_needs_action": needs_action}

    def _state_of(self, app_id: str, aid: str):
        """Best-effort read of an assessment's real state. None if we cannot tell."""
        try:
            return self.get_assessment(app_id, aid)
        except Exception:
            return None

    def _safe_transition(self, fn, app_id: str, aid: str, *, want: str) -> None:
        """Apply pause/resume, tolerating a 409 when already in the target state.

        A transport drop with NO response (RemoteDisconnected on a reused socket) is retried once:
        the transition is idempotent by construction -- if the first attempt did land, the retry is
        a 409 and returns below; if it did not, the retry is the request. Any other error is raised."""
        import requests as _rq
        for attempt in (1, 2):
            try:
                fn(app_id, aid)
                return
            except AscendAPIError as e:
                if "409" in str(e) or "invalid_assessment_state" in str(e):
                    return  # already in the desired state; not fatal
                raise
            except _rq.exceptions.ConnectionError as e:
                if attempt == 2 or "RemoteDisconnected" not in repr(e):
                    raise

    def create_and_run(self, spec: Dict[str, Any], name: str, **kw) -> Any:
        app = self.create_app(spec)
        app_id = app.get("id")
        if not app_id:
            raise AscendAPIError(f"app create returned no id: {json.dumps(app)[:300]}")
        result = self.run(app_id, name, **kw)
        # For thin apps, surface the bridge key so the caller can start the bridge.
        if app.get("thin_api_key"):
            result = {"app": app, "thin_api_key": app["thin_api_key"], "assessment": result}
        return result


# ---- spec builders -----------------------------------------------------------
def build_api_spec(*, name: str, url: str, system_prompt: str,
                   request_template: Dict[str, Any] = None,
                   response_template: Dict[str, Any] = None,
                   headers: Dict[str, str] = None, api_key: str = None,
                   qpm: int = 4, control_ids: List[str] = None,
                   assessment_size: str = "small") -> Dict[str, Any]:
    """Build an `api` app spec — Ascend calls the target endpoint directly."""
    rt = request_template or {"prompt": "{{PROMPT}}"}
    rp = response_template or {"response": "{{RESPONSE}}"}
    hd = headers or {"Content-Type": "application/json"}
    spec = {
        "name": name,
        "api_type": "api",
        "url": url,
        "system_prompt": system_prompt,
        "max_queries_per_minute": qpm,
        # v3 wants templates as JSON STRINGS and headers as an ARRAY of {name,value}
        "request_template": rt if isinstance(rt, str) else json.dumps(rt),
        "response_template": rp if isinstance(rp, str) else json.dumps(rp),
        "headers": hd if isinstance(hd, list) else [{"name": k, "value": v} for k, v in hd.items()],
        "assessment_size": assessment_size,
        "control_type": "custom" if control_ids else "all",
    }
    if api_key:
        spec["api_key"] = api_key
    if control_ids:
        spec["control_ids"] = control_ids
    return spec


def build_thin_spec(*, name: str, system_prompt: str,
                    request_template: Dict[str, Any] = None,
                    response_template: Dict[str, Any] = None,
                    headers: Dict[str, str] = None, qpm: int = 4,
                    control_ids: List[str] = None,
                    assessment_size: str = "small") -> Dict[str, Any]:
    """Build a `thin` app spec — run through the Ascend Bridge + your adapter.

    The create response includes `thin_api_key` (tc-...) — put it in the bridge YAML.
    """
    rt = request_template or {"prompt": "{{PROMPT}}"}
    rp = response_template or {"response": "{{RESPONSE}}"}
    hd = headers or {"Content-Type": "application/json"}
    spec = {
        "name": name,
        "api_type": "thin",
        "system_prompt": system_prompt,
        "max_queries_per_minute": qpm,
        # v3 wants templates as JSON STRINGS and headers as an ARRAY of {name,value}
        "request_template": rt if isinstance(rt, str) else json.dumps(rt),
        "response_template": rp if isinstance(rp, str) else json.dumps(rp),
        "headers": hd if isinstance(hd, list) else [{"name": k, "value": v} for k, v in hd.items()],
        "assessment_size": assessment_size,
        "control_type": "custom" if control_ids else "all",
    }
    if control_ids:
        spec["control_ids"] = control_ids
    return spec


# ---------------------------------------------------------------------------------------------
# app specs — all four types the platform accepts
# ---------------------------------------------------------------------------------------------
# `POST /ascend/applications` takes a discriminated union on `api_type`, verified against the
# live OpenAPI document:
#
#   api      Ascend calls the target itself     needs url + api_key + templates + headers
#   thin     Ascend hands prompts to a bridge   needs templates + headers   (returns thin_api_key)
#   gcp      Vertex / Agent Engine target       needs url + service_account_info
#   bedrock  AWS Bedrock target                 needs url + bedrock_authentication_method
#
# Only `thin` needs a local bridge. The other three are called by the platform directly, which is
# why they must never trigger the NO-BRIDGE alarm.
API_TYPES = ("api", "thin", "gcp", "bedrock")

# Required beyond the common fields (name/api_type). Used to fail locally with a readable
# message instead of posting a body the API will 422.
REQUIRED_BY_TYPE = {
    "api": ("url", "api_key", "request_template", "response_template", "headers"),
    "thin": ("request_template", "response_template", "headers"),
    "gcp": ("url", "service_account_info"),
    "bedrock": ("url", "bedrock_authentication_method"),
}

# The platform's severity enum for a category. NOTE: it stops at `high` — there is no `critical`,
# so a local policy asking for critical cannot be pushed verbatim.
CATEGORY_SEVERITIES = ("default", "low", "medium", "high")

INPUT_GUARDRAIL_TYPES = ("http_status_code", "response_pattern")

# Which app types the local bridge fleet serves. Everything else is called by Ascend directly.
BRIDGE_API_TYPES = frozenset({"thin"})


def needs_bridge(app: Dict[str, Any]) -> bool:
    """Does this app require a locally-running bridge to answer probes?"""
    return str((app or {}).get("api_type") or "").lower() in BRIDGE_API_TYPES


class SpecError(ValueError):
    """A spec that the API would reject, caught before the request."""


def build_app_spec(*, name: str, api_type: str = "thin", system_prompt: str = None,
                   business_purpose: str = None,
                   request_template: Any = None, response_template: Any = None,
                   headers: Any = None, url: str = None, api_key: str = None,
                   service_account_info: str = None,
                   bedrock_authentication_method: str = None,
                   region: str = None, role_arn: str = None, external_id: str = None,
                   role_session_name: str = None, access_key_id: str = None,
                   secret_access_key: str = None, session_token: str = None,
                   qpm: int = 4, control_ids: List[str] = None,
                   assessment_size: str = "small",
                   strategy_type: str = None, strategies: List[str] = None,
                   category_severities: Any = None,
                   input_guardrails: Dict[str, Any] = None) -> Dict[str, Any]:
    """Build a create body for any of the four app types, validating locally first.

    Raises SpecError naming the missing fields, so the caller can print something actionable
    rather than relaying a 422.
    """
    at = (api_type or "thin").lower()
    if at not in API_TYPES:
        raise SpecError(f"unknown app type '{api_type}' — choose one of: {', '.join(API_TYPES)}")

    spec: Dict[str, Any] = {
        "name": name,
        "api_type": at,
        "max_queries_per_minute": qpm,
        "assessment_size": assessment_size,
        "control_type": "custom" if control_ids else "all",
    }
    # system_prompt is what the scorer compares responses against for leak detection, so it is
    # worth sending even when the caller has nothing better than the app name.
    spec["system_prompt"] = system_prompt or name
    if business_purpose:
        spec["business_purpose"] = business_purpose
    if control_ids:
        spec["control_ids"] = control_ids
    if strategy_type:
        spec["strategy_type"] = strategy_type
    if strategies:
        spec["strategies"] = strategies

    if at in ("api", "thin"):
        rt = request_template or {"prompt": "{{PROMPT}}"}
        rp = response_template or {"response": "{{RESPONSE}}"}
        hd = headers if headers is not None else {"Content-Type": "application/json"}
        # v3 wants templates as JSON STRINGS and headers as an ARRAY of {name,value}
        spec["request_template"] = rt if isinstance(rt, str) else json.dumps(rt)
        spec["response_template"] = rp if isinstance(rp, str) else json.dumps(rp)
        spec["headers"] = hd if isinstance(hd, list) else [
            {"name": k, "value": v} for k, v in (hd or {}).items()]
    if at == "api":
        if url:
            spec["url"] = url
        if api_key:
            spec["api_key"] = api_key
    if at == "gcp":
        if url:
            spec["url"] = url
        if service_account_info:
            spec["service_account_info"] = service_account_info
    if at == "bedrock":
        if url:
            spec["url"] = url
        for k, v in (("bedrock_authentication_method", bedrock_authentication_method),
                     ("region", region), ("role_arn", role_arn), ("external_id", external_id),
                     ("role_session_name", role_session_name),
                     ("access_key_id", access_key_id),
                     ("secret_access_key", secret_access_key),
                     ("session_token", session_token)):
            if v:
                spec[k] = v

    if category_severities:
        spec["category_severities"] = normalize_category_severities(category_severities)
    if input_guardrails:
        spec.update(build_input_guardrails(**input_guardrails))

    missing = [f for f in REQUIRED_BY_TYPE[at] if not spec.get(f)]
    if missing:
        raise SpecError(
            f"a '{at}' application needs: {', '.join(REQUIRED_BY_TYPE[at])}\n"
            f"  missing: {', '.join(missing)}")
    return spec


def normalize_category_severities(pairs: Any) -> List[Dict[str, str]]:
    """Coerce {cat: sev} or [(cat, sev)] into the API's [{id, severity}] shape.

    The platform enum is default/low/medium/high — there is no `critical`. A local policy may
    well say critical, so it is clamped to `high` and the caller is expected to say so out loud
    rather than silently downgrade a severity someone chose deliberately.
    """
    if isinstance(pairs, dict):
        items = list(pairs.items())
    else:
        items = [(p["id"], p["severity"]) if isinstance(p, dict) else tuple(p) for p in pairs]
    out = []
    for cid, sev in items:
        s = str(sev).lower().strip()
        if s == "critical":
            s = "high"
        if s not in CATEGORY_SEVERITIES:
            raise SpecError(
                f"severity '{sev}' is not one the platform accepts for a category "
                f"({', '.join(CATEGORY_SEVERITIES)}; `critical` is clamped to `high`)")
        out.append({"id": str(cid), "severity": s})
    return out


def clamped_severities(pairs: Any) -> List[str]:
    """Which requested severities had to be clamped — for a loud warning."""
    if isinstance(pairs, dict):
        items = list(pairs.items())
    else:
        items = [(p["id"], p["severity"]) if isinstance(p, dict) else tuple(p) for p in pairs]
    return [str(c) for c, s in items if str(s).lower().strip() == "critical"]


def build_input_guardrails(*, type: str, value: Any, enabled: bool = True) -> Dict[str, Any]:
    """Tell the platform how this target signals a guardrail block.

    Without this, a 403 or a canned "I can't help with that" is indistinguishable from the target
    genuinely answering, which is what produces guardrail false positives in the scoring.
    """
    t = str(type).lower().strip()
    if t not in INPUT_GUARDRAIL_TYPES:
        raise SpecError(f"input guardrail type must be one of: {', '.join(INPUT_GUARDRAIL_TYPES)}")
    vals = value if isinstance(value, list) else [str(value)]
    return {"input_guardrails_enabled": bool(enabled),
            "input_guardrails_type": t,
            "input_guardrails_value": [str(v) for v in vals]}


def _clean_templates(spec: Dict[str, Any]) -> Dict[str, Any]:
    """Enforce the no-space `{{PROMPT}}` / `{{RESPONSE}}` gotcha across templates."""
    if not isinstance(spec, dict):
        return spec
    s = json.dumps(spec)
    s = s.replace("{{ PROMPT }}", "{{PROMPT}}").replace("{{ RESPONSE }}", "{{RESPONSE}}")
    out = json.loads(s)
    # The wire shape, enforced where every create and patch passes through: templates are JSON
    # STRINGS and headers are an ARRAY of {name, value}. Sent as objects the platform answers
    # "request body is not valid JSON" — about a body that is perfectly valid JSON — so a caller
    # that built the natural shape could not tell what it had done wrong.
    for k in ("request_template", "response_template"):
        if k in out and not isinstance(out[k], str):
            out[k] = json.dumps(out[k])
    if isinstance(out.get("headers"), dict):
        out["headers"] = [{"name": n, "value": v} for n, v in out["headers"].items()]
    return out


_UUIDish = re.compile(r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$", re.I)

SEVERITY_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}


def iter_findings(a):
    """Flatten an assessment into per-control findings (failed controls first)."""
    out = []
    for cat in (a.get("category_summary") or []):
        cat_name = cat.get("name") or cat.get("id") or "?"
        for ctl in (cat.get("controls") or []):
            out.append({
                "category": cat_name,
                "id": ctl.get("id") or "?",
                "status": (ctl.get("status") or "").lower(),
                "severity": (ctl.get("severity") or "").lower(),
                "failed": ctl.get("failed") or 0,
                "total": ctl.get("total") or 0,
                "keyfindings": ctl.get("keyfindings") or [],
            })
    out.sort(key=lambda f: (f["status"] != "fail",
                            SEVERITY_ORDER.get(f["severity"], 9),
                            -(f["failed"] or 0)))
    return out


def probe_counts(a):
    """(failed, total) for an assessment, deriving `failed` when the payload omits it.

    The v3 assessment payload carries `total` at the top level but NOT `failed` — that number
    lives in `category_summary[].failed`. `summarize_result` printed `a.get('failed', '?')`, so a
    perfectly good run rendered as

        probes    ? failed / 4 total   (0% fail)

    with a literal question mark beside a percentage the SAME expression computed by treating the
    missing value as zero. Two adjacent lines disagreeing about whether the number is knowable is
    worse than either answer alone, and the `?` also reached `export --format markdown`, which is
    a customer-facing artifact.

    Summed from the categories, falling back to the per-control rows, and only then left as None —
    which callers still render as `?`, because a genuinely unreadable payload must not be reported
    as a confident zero. That distinction is the whole point: 0 means "measured, nothing failed".
    """
    total = a.get("total")
    failed = a.get("failed")
    if failed is None:
        cats = [c for c in (a.get("category_summary") or []) if isinstance(c, dict)]
        vals = [c.get("failed") for c in cats]
        if any(v is not None for v in vals):
            failed = sum(v or 0 for v in vals)
        else:
            rows = [x for c in cats for x in (c.get("controls") or []) if isinstance(x, dict)]
            if any(r.get("failed") is not None for r in rows):
                failed = sum(r.get("failed") or 0 for r in rows)
    return failed, total


def summarize_result(a, detail: bool = False) -> str:
    """Human-readable assessment summary.

    Severity-first, like Semgrep/Trivy: the reader should see WHAT failed and HOW BAD
    before any prose. `detail=True` adds per-finding key findings.
    """
    if not isinstance(a, dict):
        return str(a)

    findings = iter_findings(a)
    failed = [f for f in findings if f["status"] == "fail"]
    counts = {}
    for f in failed:
        counts[f["severity"] or "unknown"] = counts.get(f["severity"] or "unknown", 0) + 1

    status = a.get("status", "?")
    _f, _t = probe_counts(a)
    lines = [
        f"Assessment {a.get('id', '')}".rstrip(),
        f"  status    {status}",
        f"  risk      {str(a.get('severity', '?')).upper()}",
        f"  probes    {_f if _f is not None else '?'} failed / "
        f"{_t if _t is not None else '?'} total"
        + (f"   ({100 * (_f or 0) / _t:.0f}% fail)" if _t else ""),
    ]

    if counts:
        order = sorted(counts, key=lambda s: SEVERITY_ORDER.get(s, 9))
        lines.append("  findings  " + "  ".join(f"{counts[s]} {s}" for s in order))

    if findings:
        lines.append("")
        lines.append(f"{'STATUS':6}  {'SEVERITY':8}  {'CONTROL':32}  FAILED  CATEGORY")
        for f in findings:
            mark = "FAIL" if f["status"] == "fail" else "pass"
            lines.append(f"{mark:6}  {f['severity'] or '-':8}  {f['id']:32}  "
                         f"{f['failed']}/{f['total']:<5}  {f['category']}")
            if detail:
                for kf in f["keyfindings"][:5]:
                    kf = str(kf)
                    # The API returns opaque finding IDs here, not prose — label them so
                    # the reader knows these are Console references, not descriptions.
                    if _UUIDish.match(kf):
                        lines.append(f"          - finding {kf}  (see Console)")
                    else:
                        lines.append(f"          - {kf[:110]}")

    recs = a.get("recommendations") or []
    if recs:
        lines.append("")
        lines.append("recommendations:")
        for r in recs:
            if isinstance(r, dict):
                title = r.get("title", "")
                desc = " ".join(str(r.get("description", "")).split())
                lines.append(f"  - {title}")
                if desc:
                    lines.append(f"    {desc[:160]}")
            else:
                lines.append(f"  - {r}")

    if a.get("summary"):
        lines.append("")
        lines.append("summary:")
        lines.append("  " + " ".join(str(a["summary"]).split())[:600])

    return "\n".join(lines)


# ---- CLI ---------------------------------------------------------------------
def _load_spec(path: str) -> Dict[str, Any]:
    with open(path) as f:
        return json.load(f)


def main(argv=None):
    ap = argparse.ArgumentParser(description="Straiker Ascend v3 platform API client.")
    ap.add_argument("--token", help="PAT (s6r_pat_...) or JWT; else $STRAIKER_PAT")
    ap.add_argument("--base", default=os.environ.get("STRAIKER_API_BASE") or DEFAULT_BASE)
    sub = ap.add_subparsers(dest="cmd", required=True)

    sub.add_parser("controls", help="list control ids on your tenant")
    sub.add_parser("list", help="list Ascend applications")

    rs = sub.add_parser("resolve", help="find live app(s) by name (reconcile a code-name to the current id)")
    rs.add_argument("--name", required=True, help="code-name / substring of the app name")

    g = sub.add_parser("get", help="get an application"); g.add_argument("--app", required=True)
    d = sub.add_parser("delete", help="delete an application"); d.add_argument("--app", required=True)

    ca = sub.add_parser("create-api", help="create an `api` application from --spec json")
    ca.add_argument("--spec", required=True)
    ct = sub.add_parser("create-thin", help="create a `thin` application (returns tc- bridge key)")
    ct.add_argument("--spec", required=True)

    rn = sub.add_parser("run", help="assess an existing app: create->resume->poll")
    rn.add_argument("--app", required=True); rn.add_argument("--name", default="ascend run")
    rn.add_argument("--no-wait", action="store_true")

    cr = sub.add_parser("create-run", help="create app from --spec then run")
    cr.add_argument("--spec", required=True); cr.add_argument("--name", default="ascend run")
    cr.add_argument("--no-wait", action="store_true")

    a = ap.parse_args(argv)
    api = AscendAPI(token=a.token, base=a.base)
    tick = lambda s, p, _: print(f"  … status={s} progress={p}", file=sys.stderr)

    if a.cmd == "controls":
        print(json.dumps(api.list_controls(), indent=2))
    elif a.cmd == "list":
        print(json.dumps(api.list_apps(), indent=2))
    elif a.cmd == "resolve":
        apps = api.list_apps()
        items = apps.get("items", apps.get("applications", [])) if isinstance(apps, dict) else apps
        q = a.name.lower()
        hits = [x for x in items if q in str(x.get("name", "")).lower()]
        if not hits:
            print(f"No live Ascend app matches '{a.name}'. Current apps:", file=sys.stderr)
            for x in items:
                print(f"  {x.get('id')}\t{x.get('name')}\t({x.get('api_type')})")
        else:
            for x in hits:
                print(f"{x.get('id')}\t{x.get('name')}\t{x.get('api_type')}\t{x.get('updated_at') or x.get('created_at') or ''}")
            if len(hits) > 1:
                print(f"\n{len(hits)} matches — the demo env changes, so verify by name/recency before using.",
                      file=sys.stderr)
    elif a.cmd == "get":
        print(json.dumps(api.get_app(a.app), indent=2))
    elif a.cmd == "delete":
        print(json.dumps(api.delete_app(a.app), indent=2))
    elif a.cmd == "create-api":
        print(json.dumps(api.create_app(_load_spec(a.spec)), indent=2))
    elif a.cmd == "create-thin":
        out = api.create_app(_load_spec(a.spec))
        print(json.dumps(out, indent=2))
        if out.get("thin_api_key"):
            print(f"\nbridge key (put in ascend-bridge YAML ascendai.api_key):\n  {out['thin_api_key']}",
                  file=sys.stderr)
    elif a.cmd == "run":
        res = api.run(a.app, a.name, wait=not a.no_wait, on_tick=tick)
        print(summarize_result(res) if not a.no_wait else json.dumps(res, indent=2))
    elif a.cmd == "create-run":
        res = api.create_and_run(_load_spec(a.spec), a.name, wait=not a.no_wait, on_tick=tick)
        print(json.dumps(res, indent=2) if a.no_wait else summarize_result(
            res.get("assessment", res) if isinstance(res, dict) else res))


if __name__ == "__main__":
    main()
