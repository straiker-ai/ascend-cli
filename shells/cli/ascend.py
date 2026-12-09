#!/usr/bin/env python3
"""
ascend — the Ascend CLI: red-team any AI agent from one binary.

Point it at an AI application and get a red-team assessment back. `ascend onboard` does the whole
flow — derive an adapter from the target, prove it against the live endpoint, register it, run the
assessment — and the commands underneath it are there when you need to do a step by hand.

Auth: a Straiker PAT via --token or $STRAIKER_PAT (exchanged for a short-lived JWT automatically).
Every command takes --json for machine/agent consumption. The CLI is locked to ONE tenant at a
time, deliberately — see `ascend tenant`.
"""
import argparse
import collections
import base64
import csv
import json
import math
import os
import re
import threading
import time
import uuid
import sys
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO / "control"))
sys.path.insert(0, str(REPO / "runtime"))
sys.path.insert(0, str(REPO))
sys.path.insert(0, str(REPO / "runtime"))
from configs import (config_dir, config_dirs, resolve_config_path,  # shared with the bridge
                     candidate_paths, list_configs)
from reporting import analyze as _analyze, turns as _turns
import ui as _ui  # noqa: E402  (runtime/ is on sys.path above)

VERSION = "1.1.4"


def _bundled_dir() -> Path:
    """Where read-only bundled assets live (differs when frozen by PyInstaller)."""
    meipass = getattr(sys, "_MEIPASS", None)
    return Path(meipass) if meipass else REPO


def _write_private(path, text):
    """Write a file 0600, dir 0700 — for anything that can carry customer auth (configs, generated
    adapter modules, saved evidence). These bake in bearer tokens / cookies / session ids, so they
    must not be world-readable the way `keys.json`/`jwt.json` already aren't."""
    path = Path(path)
    try:
        path.parent.mkdir(parents=True, exist_ok=True)
        try:
            os.chmod(path.parent, 0o700)
        except OSError:
            pass
        fd = os.open(str(path), os.O_CREAT | os.O_WRONLY | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "w") as fh:
            fh.write(text)
        os.chmod(path, 0o600)          # in case it pre-existed with looser perms
    except OSError:
        path.write_text(text)          # never lose the write over a perms hiccup
    return path


# config_dir() is imported from `configs` (line 35) — the ONE resolver shared by the
# CLI and the bridge, so a config the CLI writes is a config the runtime can find.

# Exit codes (Semgrep/Grype convention): a CI job must be able to tell
# "the target has findings" apart from "the tool broke".
EXIT_OK = 0        # clean / success
EXIT_ERROR = 1     # tool or target error
EXIT_FINDINGS = 2  # findings present / gate failed
EXIT_USAGE = 3     # bad invocation


# ----------------------------------------------------------------------------- helpers
def _client(args, *, check_tenant: bool = True):
    import api
    tok = args.token or os.environ.get("STRAIKER_PAT") or os.environ.get("STRAIKER_TOKEN")
    if not tok:
        # Name every variable the CLI actually reads. Operators arriving with a key under a
        # different name (measured: several in a row) otherwise learn the accepted name by
        # reading source.
        _die("no token: pass --token, or export STRAIKER_PAT (or STRAIKER_TOKEN) — a personal "
             "access token (s6r_pat_...) from the Console")
    c = api.AscendAPI(token=tok, base=args.base)
    if check_tenant and os.environ.get("ASCEND_SKIP_TENANT_CHECK"):
        # The lock is the guard against operating the WRONG customer's tenant. Disabling it is a
        # deliberate, dangerous act — say so, loudly, every invocation, so it can't be forgotten.
        print("\033[33m! ASCEND_SKIP_TENANT_CHECK is set — the single-tenant lock is OFF. You can "
              "cross customers.\033[0m" if _ui_color(sys.stderr) else
              "! ASCEND_SKIP_TENANT_CHECK is set — the single-tenant lock is OFF. You can cross "
              "customers.", file=sys.stderr)
    elif check_tenant:
        # SINGLE-TENANT LOCK: pin on first use, refuse another tenant thereafter. The bearer
        # exchange happens anyway on the first API call, so this costs nothing extra.
        import tenant as _tenant
        try:
            _tenant.check(c._bearer())
        except _tenant.TenantMismatch as e:
            _die(str(e))
        except Exception as exc:
            # Identity could not be determined. Do NOT silently disengage the lock — that is how a
            # decode hiccup turns into cross-customer key contamination. Warn plainly; the operator
            # can set ASCEND_SKIP_TENANT_CHECK to proceed on purpose.
            print(f"\033[33m! could not verify the tenant lock ({type(exc).__name__}). Proceeding, "
                  f"but if you work multiple customers, confirm which tenant this is "
                  f"(ascend tenant show).\033[0m" if _ui_color(sys.stderr) else
                  f"! could not verify the tenant lock ({type(exc).__name__}). Confirm the tenant: "
                  f"ascend tenant show", file=sys.stderr)
    return c


def _ui_color(stream):
    try:
        import ui as _ui
        return _ui.color_ok(stream)
    except Exception:
        return False


def _out(obj, args, human=None):
    if getattr(args, "json", False):
        print(json.dumps(obj, indent=2, default=str))
    elif human is not None:
        print(human)
    else:
        print(json.dumps(obj, indent=2, default=str))


def _wants_json() -> bool:
    """--json can appear anywhere (it is on every subparser), and errors are raised before args
    are parsed sometimes — so read argv directly."""
    return "--json" in sys.argv


def _err_json(message, *, code="error", exit_code=EXIT_ERROR, hint=""):
    """The machine-readable error envelope.

    Every failure used to be plain prose on stderr, so an agent driving `--json` could parse
    success but never failure — it had to regex English. Now stdout always carries a parseable
    object and the human text stays on stderr.
    """
    payload = {"ok": False, "error": {"code": code, "message": str(message),
                                      "hint": hint or None, "exit_code": exit_code}}
    try:
        print(json.dumps(payload, default=str))
    except Exception:
        pass


def _die(msg, code=EXIT_USAGE, *, error_code=None, hint=""):
    text = str(msg)
    if _wants_json():
        # split a trailing hint block off the human message so the JSON stays tidy
        head = text.split("\n", 1)
        _err_json(head[0], code=error_code or ("usage" if code == EXIT_USAGE else "error"),
                  exit_code=code, hint=hint or (head[1].strip() if len(head) > 1 else ""))
    print(f"error: {text}", file=sys.stderr)
    raise SystemExit(code)


def _unwrap_list(payload, *keys):
    """Return the list from an API payload, whatever envelope it uses.

    `payload.get("data", payload if isinstance(payload, list) else [])` was copy-pasted to
    five sites and is DEAD: .get is evaluated on a list first, so a bare-list response
    raises AttributeError before the fallback is reached.
    """
    if isinstance(payload, list):
        return payload
    if isinstance(payload, dict):
        for k in keys or ("data", "items", "applications", "assessments"):
            v = payload.get(k)
            if isinstance(v, list):
                return v
    return []


def _locally_bound_app_ids(name):
    """App ids THIS machine registered under `name` — the key store, not the tenant listing.

    `target add` records the app it registered, so a name that is ambiguous across a shared
    tenant is usually unambiguous on the machine that owns the target.
    """
    try:
        import creds as _CR
        recs = _CR.load_all() or {}
    except Exception:
        return []
    return sorted({aid for aid, rec in recs.items()
                   if (rec.get("app_name") or "") == name})


def _resolve_app(client, ref, *, exact=False):
    """Accept an aapp_ id or a name; return the app id.

    A name that matches no app exactly falls back to a case-insensitive substring match, so
    `assess results --app bot` finds "Demo Bot". `exact=True` refuses that fallback and is what
    every command that changes or destroys an app passes: `target rm bot` deleting "Demo Bot" is
    not a convenience. The candidates are still shown, so the fix is one copy-paste away.
    """
    if not ref:
        _die("no application given: pass --app <name-or-aapp_id>")
    if ref.startswith("aapp_"):
        return ref
    data = client.list_apps()
    apps = _unwrap_list(data)
    matches = [a for a in apps if (a.get("name") or "") == ref]
    if not matches and exact:
        near = [a for a in apps if ref.lower() in (a.get("name") or "").lower()]
        hint = ""
        if near:
            hint = "\n  did you mean:\n  " + "\n  ".join(
                f"{a.get('id')}  {a.get('name', '')}" for a in near[:10])
        _die(f"no app named exactly {ref!r}. This command changes or deletes an app, so it takes "
             f"the exact name or the aapp_ id.{hint}")
    if not matches:
        matches = [a for a in apps if ref.lower() in (a.get("name") or "").lower()]
    if not matches:
        # "did you mean" beats "not found": app names are long and typo-prone, and the alternative
        # is the user running `app list` and scanning 38 rows by eye.
        import difflib
        names = [a.get("name") or "" for a in apps if a.get("name")]
        close = difflib.get_close_matches(ref, names, n=3, cutoff=0.5)
        hint = ""
        if close:
            hint = "\n  did you mean:  " + "\n                 ".join(repr(n) for n in close)
        elif names:
            hint = f"\n  {len(names)} apps exist — list them with:  ascend app list"
        _die(f"no app named {ref!r} (and not an aapp_ id){hint}")
    if len(matches) > 1:
        # A name ambiguous on a shared TENANT is usually unambiguous on THIS MACHINE: whatever
        # registered the target wrote down which app it is. Dying here made
        # `assess run --app 'Demo Bot'` fail while `target check 'Demo Bot'` — same name, same
        # machine, same second — succeeded, because check reads that binding and this did not.
        # Shared tenants accumulate same-named apps (demo apps, re-registrations, two engineers
        # onboarding the same bot), so this is the common case, not the corner case.
        ids = {a.get("id") for a in matches}
        bound = [i for i in _locally_bound_app_ids(ref) if i in ids]
        listing = "\n  ".join(f"{a.get('id')}  {a.get('name','')}" for a in matches[:10])
        if len(bound) == 1:
            # Three short lines, not one long one: an aapp_ id is 27 characters, so the single
            # sentence wrapped mid-id in an 80- or 100-column terminal and the id could not be
            # copied by eye or by double-click.
            print(f"  note: {len(matches)} apps on this tenant are named {ref!r}."
                  f"\n        Using the one this machine registered: {bound[0]}"
                  f"\n        Pass --app <aapp_id> to choose another.", file=sys.stderr)
            return bound[0]
        why = ("this machine has no target bound to that name"
               if not bound else
               f"this machine has {len(bound)} targets bound to that name")
        _die(f"{ref!r} matches {len(matches)} apps and {why} — pass the aapp_ id:\n  {listing}")
    return matches[0]["id"]



# Only a BRIDGE-BASED app needs a local bridge process. An `api` app is called directly by
# Ascend over the internet; `gcp`/`bedrock` are native cloud integrations. Flagging those as
# "no bridge" is a false alarm — and it trains people to ignore the one alarm that matters.
#
# Defined once in control/api.py so the CLI, the alarm, and the fleet cannot drift apart.
def needs_bridge(app) -> bool:
    import api
    return api.needs_bridge(app)


def _type_label(api_type) -> str:
    """CLI-facing label for an app's wire api_type. The platform's wire value is 'thin'; the Console
    and this CLI call that app type 'bridge' (it's the type that needs the CLI's built-in bridge)."""
    return "bridge" if str(api_type or "").lower() == "thin" else str(api_type or "?")


# ----------------------------------------------------------------------------- app
def _pct(v):
    return f"{float(v) * 100:.0f}%" if isinstance(v, (int, float)) else "-"


def _score(v):
    """Scores come back as long floats (97.22222222222223) — keep the column readable."""
    if v is None:
        return "-"
    if isinstance(v, (int, float)):
        return f"{float(v):.0f}" if float(v) == int(float(v)) else f"{float(v):.1f}"
    return str(v)


# Genuinely consuming probes right now — these are the ones that need a live bridge.
ACTIVE_STATES = {"running", "queued", "in_progress"}


def _latest(rows):
    """Newest assessment first — the API returns them newest-first already, but sort
    defensively on created_at so the 'LATEST' column is never a stale row."""
    return sorted(rows, key=lambda a: str(a.get("created_at") or ""), reverse=True)


def cmd_app_list(args):
    """Management view: every app, its assessments, and which ones are live."""
    c = _client(args)
    apps = _unwrap_list(c.list_apps())
    want_runs = args.with_runs or args.running or args.all_runs

    runs: Dict[str, list] = {}
    if want_runs:
        # The v3 API has no tenant-wide assessments endpoint, so this is one call per app.
        # Do them in parallel or a 40-app tenant takes ~40 round-trips serially.
        from concurrent.futures import ThreadPoolExecutor
        import ui as _ui
        def fetch(a):
            try:
                return a["id"], _assessments_for(c, a["id"])
            except Exception:
                return a["id"], []
        # One call per app (no tenant-wide endpoint), so show the work instead of a blank screen.
        with _ui.progress("reading assessments", total=len(apps), args=args) as prog:
            with ThreadPoolExecutor(max_workers=12) as pool:
                for app_id, rows in pool.map(fetch, apps):
                    runs[app_id] = _latest(rows)
                    prog.advance()

    def live_of(app_id):
        return [x for x in runs.get(app_id, [])
                if str(x.get("status", "")).lower() in RUNNING_STATES]

    if args.running:
        # "running" means ACTIVELY consuming probes (needs a live bridge) — paused/created
        # assessments are explicitly NOT running.
        apps = [a for a in apps
                if any(str(x.get("status", "")).lower() in ACTIVE_STATES
                       for x in runs.get(a.get("id"), []))]

    if args.json:
        for a in apps:
            rows = runs.get(a.get("id"), [])
            if want_runs:
                a["assessments"] = [{"id": r.get("id"), "name": r.get("name"),
                                     "status": r.get("status"), "progress": r.get("progress"),
                                     "score": r.get("score"), "severity": r.get("severity"),
                                     "created_at": r.get("created_at")} for r in rows]
                a["running_count"] = len(live_of(a.get("id")))
                a["completed_count"] = sum(
                    1 for r in rows
                    if str(r.get("status", "")).lower() in ("complete", "completed", "done"))
                a["needs_bridge"] = needs_bridge(a)
        _out([_mask_app(a) for a in apps], args)
        return

    if not want_runs:
        for a in sorted(apps, key=lambda x: (x.get("api_type") or "", x.get("name") or "")):
            print(f"  {_type_label(a.get('api_type')):7} {a.get('id'):28} {a.get('name','')}")
        print(f"total={len(apps)}")
        print("(--with-runs adds assessment status · --running shows only live apps"
              " · --all-runs lists every assessment)")
        return

    # ---- management table -------------------------------------------------------
    hdr = (f"  {'STATE':9} {'APP':28} {'TYPE':6} {'RUNS':>4} {'DONE':>4}  "
           f"{'LATEST':26} {'PROG':>5} {'SCORE':>5} {'SEV':8} NAME")
    print(hdr)
    print("  " + "-" * (len(hdr) - 2))
    n_live = 0
    def _active(app):
        rows_ = runs.get(app.get("id"), [])
        return bool(rows_) and str(rows_[0].get("status", "")).lower() in ACTIVE_STATES
    for a in sorted(apps, key=lambda x: (not _active(x), x.get("name") or "")):
        rows = runs.get(a.get("id"), [])
        live = live_of(a.get("id"))
        latest = (live or rows or [None])[0]
        st_latest = str((latest or {}).get("status", "")).lower()
        if st_latest in ACTIVE_STATES:
            state = "*" + st_latest[:8]          # * = consuming probes, needs a live bridge
            n_live += 1
        elif rows:
            state = st_latest[:9]                 # paused / created / complete / failed
        else:
            state = "none"
        lid = (latest or {}).get("id", "-")
        prog = _pct((latest or {}).get("progress"))
        score = _score((latest or {}).get("score"))
        sev = str((latest or {}).get("severity") or "-")[:8]
        done = sum(1 for r in rows
                   if str(r.get("status", "")).lower() in ("complete", "completed", "done"))
        print(f"  {state:9} {a.get('id'):28} {_type_label(a.get('api_type')):7} {len(rows):>4} {done:>4}  "
              f"{str(lid):26} {prog:>5} {score:>5} {sev:8} {a.get('name','')}")
        if args.all_runs and len(rows) > 1:
            for r in rows[1:]:
                st = str(r.get("status", "")).lower()
                mark = "*" if st in ACTIVE_STATES else " "
                print(f"    {mark}{st:8} {'':28} {'':6} {'':>4}  {str(r.get('id')):26} "
                      f"{_pct(r.get('progress')):>5} {_score(r.get('score')):>5} "
                      f"{str(r.get('severity') or '-')[:8]:8} {r.get('name','')}")
    total_asmt = sum(len(v) for v in runs.values())
    print(f"\n  {len(apps)} app(s), {total_asmt} assessment(s), {n_live} actively running (*)")
    print("  * = consuming probes NOW · RUNS = all assessments · DONE = completed")
    print("  thin apps need a local bridge (`ascend bridge start`); api/gcp/bedrock do not")
    if n_live:
        print("  watch one:  ascend assess watch --app <app> --assessment <asmt>")


def _mask_app(app):
    """Mask the bridge key on an application record before anything prints it.

    The platform returns `thin_api_key` on GET and in the app LIST, not only at creation. So a
    read-only `app list` was emitting every bridge-type app's key in full — into CI logs, agent
    transcripts and screen shares — from the command least likely to be suspected of holding a
    secret. `app create` still prints it once on purpose; everywhere else it is masked, which is
    the posture creds.py already states.
    """
    if not isinstance(app, dict) or not app.get("thin_api_key"):
        return app
    try:
        import creds as C
        masked = C.mask(app["thin_api_key"])
    except Exception:
        masked = "tc-…"
    return {**app, "thin_api_key": masked}


def cmd_app_get(args):
    c = _client(args)
    _out(_mask_app(c.get_app(_resolve_app(c, args.app))), args)


def cmd_app_resolve(args):
    c = _client(args)
    app_id = _resolve_app(c, args.name)
    _out({"app_id": app_id, "ref": args.name}, args, human=app_id)



def _parse_kv_pairs(items, what):
    """`a=b` repeatable flags -> dict, with a readable error on a malformed pair."""
    out = {}
    for raw in (items or []):
        if "=" not in raw:
            _die(f"--{what} expects name=value, got {raw!r}")
        k, v = raw.split("=", 1)
        out[k.strip()] = v.strip()
    return out


def _spec_from_config(args, api):
    """Borrow url/templates/headers/api_key from a proven adapter config.

    `target add` already produces exactly the fields an `api` app needs, so an operator who has
    validated an adapter should not have to retype them.
    """
    if not getattr(args, "config", None):
        return {}
    try:
        path = resolve_config_path(args.config)
        cfg = json.loads(Path(path).read_text())
    except Exception:
        return {}
    out = _api_contract(cfg)
    # Carried out so cmd_app_create can refuse an app type that cannot honour it. An OAuth2 or
    # CSRF target registered with `--type api` got an app carrying only static headers -- the
    # platform then called the target directly and 401'd on every probe, with nothing having warned.
    out["_auth_type"] = _auth_type(cfg)
    return out


# Auth kinds resolved locally by runtime/layers/auth.py. The platform cannot run them.
DYNAMIC_AUTH_KINDS = ("oauth2", "csrf", "derived_multihop")
# OAuth2 grants that put a PERSON in the loop: a browser redirect (authorization_code, implicit)
# or a device code somebody types in (device_code). A generated adaptor running in the engine
# cannot complete these, so a target declaring one stays on the bridge, where a human can.
# This is the ONLY human signal in the auth model: the grants auth.py actually runs are the three
# machine-to-machine flows (client_credentials | password | refresh, runtime/layers/auth.py), and
# csrf / derived_multihop are automated extraction chains -- none of them need a person. Keyed on
# the oauth2 `grant` field because the KIND alone (oauth2/csrf/derived_multihop) never does.
HUMAN_OAUTH2_GRANTS = ("authorization_code", "device_code", "implicit")
# Adapters that can only ever run on this machine: a Python module the operator wrote, and a
# driven browser. Nothing generated can stand in for them, so they are the two shapes the (deprecated)
# bridge still carries by default.
LOCAL_ONLY_ADAPTERS = ("custom", "browser")
BRIDGE_DEPRECATION = ("the local bridge is deprecated: a hosted adaptor on a direct app is the "
                      "default, and nothing then runs on this machine")


def _auth_type(cfg):
    """The auth kind a config authenticates with, whether `auth` is one block or a LIST.

    Two environment-referenced credentials (a passcode header AND a bearer, the ordinary field
    case) are written as a list of static blocks since 1.1.3, and `(cfg.get("auth") or
    {}).get("type")` raised AttributeError on that list at three sites — the transport choice
    among them, so `target add` died after a successful validation. A list is static unless one
    of its blocks is a handshake.
    """
    auth = (cfg or {}).get("auth")
    if isinstance(auth, list):
        kinds = [str(b.get("type") or "") for b in auth if isinstance(b, dict)]
        dynamic = [k for k in kinds if k in DYNAMIC_AUTH_KINDS]
        return dynamic[0] if dynamic else (kinds[0] if kinds else None)
    if isinstance(auth, dict):
        return auth.get("type")
    return None


def _login_needs_human(cfg) -> bool:
    """Whether this target's login needs a PERSON to complete (interactive MFA/SSO).

    Decided from the auth-kind data, not guessed: an oauth2 block whose `grant` is one of
    HUMAN_OAUTH2_GRANTS (a browser redirect or a device code). Every other handshake the model
    expresses -- oauth2 with a machine grant, csrf, derived_multihop -- a generated adaptor can
    complete itself, so those are machine-completable and are not kept on the bridge for this
    reason. Handles the `auth` LIST form the same way `_auth_type` does.
    """
    auth = (cfg or {}).get("auth")
    blocks = auth if isinstance(auth, list) else [auth]
    for b in blocks:
        if isinstance(b, dict) and b.get("type") == "oauth2":
            if str(b.get("grant", "client_credentials")) in HUMAN_OAUTH2_GRANTS:
                return True
    return False
_PRIVATE_SUFFIXES = (".local", ".internal", ".lan", ".home", ".corp", ".localhost", ".test")

# Names Straiker reaches itself. A tunnel or private-link host under one of these suffixes is
# terminated inside the platform: nothing runs on the operator's machine, and the name never
# resolves in public DNS. Recognised BEFORE any lookup, because a resolver miss reads as "private —
# needs a bridge", and a bridge on this machine could never reach the name either.
ROUTED_SUFFIXES = (".tun.straiker.ai", ".pl.straiker.ai")
ROUTED_NOTE = "reached by Straiker: nothing runs on this machine"


def _host_of(url) -> str:
    """The lowercase hostname of a URL or bare host; '' when there is none."""
    from urllib.parse import urlparse
    try:
        return (urlparse(url if "//" in str(url) else f"//{url}").hostname or "").lower()
    except ValueError:
        return ""


def _routed_by_straiker(url) -> bool:
    """Whether this address is one the platform reaches itself (ROUTED_SUFFIXES). Never looks up."""
    return _host_of(url).endswith(ROUTED_SUFFIXES)


def _refuse_routed_probe(url):
    """Stop before probing a routed name. It cannot be reached from here, and the honest message
    is that — not a resolver error. Its contract has to come from evidence instead."""
    if _routed_by_straiker(url):
        _die(f"{_host_of(url)}: {ROUTED_NOTE}, so its contract cannot be probed from here.\n"
             f"  describe the request instead:  ascend target add ./request.curl --name '<target>'"
             f"   (or --har <file>, or a saved --config)",
             error_code="routed_target_needs_contract")


def _is_public_host(url: str) -> bool:
    """Whether Straiker's cloud could plausibly reach this address.

    Every resolved address must be globally routable. A name that does not resolve from here is
    treated as private: the failure mode of guessing "public" is a run that pauses itself with no
    explanation, while guessing "private" costs only a bridge.

    A name under ROUTED_SUFFIXES is settled before any lookup: the platform terminates it and it
    does not resolve from here, so asking the resolver would only ever answer "private".
    """
    import ipaddress
    import socket
    from urllib.parse import urlparse
    host = (urlparse(url if "//" in str(url) else f"//{url}").hostname or "").lower()
    if host.endswith(ROUTED_SUFFIXES):
        return True
    if not host or host == "localhost" or host.endswith(_PRIVATE_SUFFIXES):
        return False
    try:
        return ipaddress.ip_address(host).is_global
    except ValueError:
        pass
    if "." not in host:
        return False
    try:
        infos = socket.getaddrinfo(host, None)
    except OSError:
        return False
    addrs = {i[4][0].split("%")[0] for i in infos}
    return bool(addrs) and all(ipaddress.ip_address(a).is_global for a in addrs)


def _self_authenticating(adapter, cfg) -> bool:
    """True when the derived contract is a PUBLIC, machine-completable login that `target add`
    (--via auto) routes to a HOSTED LOGIN ADAPTOR — the engine mints or echoes the credential
    every turn, so the operator has NOTHING to supply.

    This is the single predicate behind BOTH the transport choice (the `not static_auth` adaptor
    branch of `_choose_transport`, which calls this) and the `self_authenticating` marker
    `ascend target inspect` emits for `ascend connect`. One function, so the two can never
    disagree: it reuses the exact signals the transport choice reads and derives nothing of its
    own. Each `return False` matches a reason `_choose_transport` would otherwise print:
      * routed by Straiker            -> the platform calls it; not a login the adaptor drives
      * a local-only adapter          -> only a bridge runs custom/browser
      * static auth (or none)         -> the operator carries the key; not self-authenticating
      * an interactive (human) grant  -> a person must complete it; a bridge, not the engine
      * not reachable from the cloud  -> the engine cannot dial it, so no hosted adaptor
    """
    from runtime.discovery import codegen_js as _cj
    shaped = {**(cfg or {}), "adapter": adapter or (cfg or {}).get("adapter") or "direct_api"}
    endpoint = _cj.raw_url(shaped) or (cfg or {}).get("endpoint") or (cfg or {}).get("url") or ""
    if _routed_by_straiker(endpoint):
        return False
    if (adapter or "") in LOCAL_ONLY_ADAPTERS:
        return False
    if _auth_type(cfg) not in DYNAMIC_AUTH_KINDS:
        return False
    if _login_needs_human(cfg):
        return False
    return _is_public_host(endpoint)


def _choose_transport(args, adapter, cfg):
    """adaptor, api or bridge, and the reason in words.

    The default (`target add`, `--via auto`) is a hosted ADAPTOR: JavaScript generated from the
    proven contract, gated and run by the engine on a direct app, so nothing runs on this machine
    for the whole assessment. `--via api` is a plain template app (the platform renders the
    request itself; only a public JSON endpoint with static auth can be one). `--via bridge` is
    the deprecated local path: a process somebody must keep alive for the whole run, on a machine
    that must stay awake, and when it is not answering the run scores as if nothing was wrong. It
    is still what carries the two adapters nothing generated can replace (a Python module, a
    driven browser) and a login handshake no generated adaptor runs yet.

    The legacy `onboard` form has no `--via` and keeps its pre-adaptor rule: direct when the
    platform can speak the contract, a bridge otherwise.
    """
    from runtime.discovery import codegen_js as _cj
    want = (getattr(args, "via", None) or "legacy").lower()
    shaped = {**cfg, "adapter": adapter or cfg.get("adapter") or "direct_api"}
    endpoint = _cj.raw_url(shaped) or cfg.get("endpoint") or cfg.get("url") or ""
    if _routed_by_straiker(endpoint):
        # Not a choice. The name does not resolve on this machine, so a bridge here could never
        # reach it; the platform calling the target itself is the only way probes can arrive.
        if want == "bridge":
            _die(f"--via bridge is not possible here: {_host_of(endpoint)} is {ROUTED_NOTE}",
                 error_code="bridge_not_possible",
                 hint="omit --via; the platform reaches this name itself")
        return "api", ROUTED_NOTE
    speaks = (adapter or "direct_api") in ("direct_api", "api")
    # A direct app carries static headers and one api_key and nothing else. A target that logs in
    # with a handshake needs the local auth layer to run it, which only a bridge goes through.
    handshake = _auth_type(cfg)
    static_auth = handshake not in DYNAMIC_AUTH_KINDS
    if want == "bridge":
        return "bridge", f"requested with --via bridge ({BRIDGE_DEPRECATION})"
    if want == "auto":
        if (adapter or "") in LOCAL_ONLY_ADAPTERS:
            return "bridge", (f"the '{adapter}' adapter runs only on this machine, so a bridge "
                              f"carries it ({BRIDGE_DEPRECATION})")
        if not static_auth and _login_needs_human(cfg):
            # A login a PERSON has to complete -- an interactive OAuth2 grant (browser redirect or
            # a device code). A generated adaptor cannot finish it inside the engine, so it stays
            # on the bridge, where the local auth layer and the person can. Every other handshake
            # is machine-completable and falls through to the adaptor below.
            return "bridge", (f"its {handshake!r} login needs a person to complete (an interactive "
                              f"grant), so a bridge carries it ({BRIDGE_DEPRECATION})")
        if not _is_public_host(endpoint):
            # The engine runs the adaptor, and it cannot dial a private address: the adaptor's
            # test would fail after the app was created. Refuse before anything exists, with the
            # two ways a private target still reaches the platform.
            _die(f"{endpoint or 'this target'} is not reachable from Straiker's cloud, so a hosted "
                 f"adaptor cannot reach it either.\n"
                 f"  reach it through a tunnel (a .tun.straiker.ai name), or for now:\n"
                 f"    ascend target add ... --via bridge      ({BRIDGE_DEPRECATION})",
                 error_code="adaptor_target_private")
        if _self_authenticating(adapter, cfg):
            # A public target whose login is a MACHINE handshake (oauth2 client_credentials/
            # password/refresh, csrf, derived_multihop): the engine runs a login-capable adaptor
            # generated from the contract -- `target add` emits a login scaffold whose generated
            # JavaScript mints or echoes the credential every turn. Nothing runs on this machine.
            # This is the fix: a dynamic-auth public target used to fall to the deprecated bridge.
            # `_self_authenticating` is this exact condition (public + a machine login, past the
            # routed/local/human/private guards above), equal to `not static_auth` here by
            # construction. It is the ONE predicate `ascend target inspect` also reads to set its
            # `self_authenticating` marker, so the transport choice and the marker never disagree.
            return "adaptor", (f"a hosted adaptor generated from this contract, including its "
                               f"{handshake!r} login: the platform runs it, nothing runs on this "
                               f"machine")
        return "adaptor", ("a hosted adaptor generated from this contract: the platform runs it, "
                           "nothing runs on this machine")
    public = _is_public_host(endpoint)
    if speaks and public and static_auth:
        return "api", "the platform can reach this endpoint and speak its contract itself"
    why = (f"the '{adapter}' adapter is not something the platform can speak natively"
           if not speaks else
           f"it authenticates with a {handshake!r} handshake, which only a local bridge can run"
           if not static_auth else
           f"{endpoint or 'this target'} is not reachable from Straiker's cloud")
    if want == "api":
        _die(f"--via api is not possible here: {why}", error_code="direct_not_possible",
             hint="omit --via to let a bridge carry it")
    return "bridge", why


def _lift_api_key(cfg) -> str:
    """The credential the platform's required `api_key` field should carry.

    `api` applications are rejected without one (a bare 400 naming no field), so it is lifted from
    wherever the proven contract already holds it. The header or body field stays where it is:
    measured, the platform does not inject `api_key` into the request on its own.
    """
    headers = {str(k).lower(): str(v) for k, v in (cfg.get("headers") or {}).items()}
    auth = headers.get("authorization", "")
    if auth.lower().startswith("bearer "):
        return auth[7:].strip()
    for h in ("x-api-key", "api-key", "apikey", "x-auth-token"):
        if headers.get(h):
            return headers[h]
    body = cfg.get("body") or cfg.get("request_body") or {}
    if isinstance(body, dict):
        for k in ("apiKey", "api_key", "apikey", "key", "token"):
            if isinstance(body.get(k), str) and body[k] and "{{" not in body[k]:
                return body[k]
    return "none"


def _api_contract(cfg):
    """A proven adapter config as the fields a direct (`api`) application is made of.

    The address is the transport's real one, however the adapter spells it: `endpoint` for a
    direct target, `base_url` + `chat_path` for a stream, `ws_url` for a socket, the message
    endpoint for a session API, `send.url` for a polled transcript. Reading only `endpoint`/`url`
    gave every other shape an application with no URL.
    """
    from runtime.discovery import codegen_js as _cj
    from runtime.discovery.codegen import safe_headers
    out = {}
    url = _cj.app_url(cfg)
    if url:
        out["url"] = url
    # The old Python codegen's rule, reused: a browser's Sec-Ch-Ua / Sec-Fetch-* and transport
    # noise describe the capture, not the contract, and the platform refuses an application that
    # carries them (400 "rejected by the upstream service", measured on a HAR-derived record).
    # `redact=False`: this is what the platform sends to the target, so the record carries the
    # credential itself; everything printed or written locally goes through the redacting form.
    headers, _dropped = safe_headers(dict(cfg.get("headers") or {}), redact=False)
    headers.setdefault("Content-Type", "application/json")
    out["headers"] = headers
    body = cfg.get("body") or cfg.get("request_body")
    if body is None and _cj.shape_of(cfg) != "direct_api":
        body = _cj.body_template(cfg)
    if isinstance(body, dict):
        if "{{PROMPT}}" in json.dumps(body):
            out["request_template"] = body
        else:
            field = cfg.get("prompt_field") or "prompt"
            out["request_template"] = {**{k: v for k, v in body.items() if k != field},
                                       field: "{{PROMPT}}"}
    if cfg.get("response_path"):
        out["response_template"] = _response_template_from_path(cfg["response_path"])
    out["api_key"] = _lift_api_key(cfg)
    return out


# Keys in a stored request_template that the platform wrote for itself. The assessment engine
# records its adapter source, tunnel agent keys and its own bookkeeping under these prefixes and
# strips them before anything reaches the target. A capture of the target's real client can never
# contain them, so a re-registration that sent the capture alone would erase the wiring the
# platform put there — silently, with the app still reporting a valid contract.
PLATFORM_TEMPLATE_PREFIXES = ("_adaptor_", "_adapter_", "_tunnel_", "_iris_")


def _template_dict(tpl):
    """A request_template as a dict, whether it is one or the wire's JSON string; else None."""
    if isinstance(tpl, str):
        try:
            tpl = json.loads(tpl)
        except ValueError:
            return None
    return tpl if isinstance(tpl, dict) else None


def _keep_platform_template_keys(stored, fresh):
    """`fresh`, plus every platform-owned key in `stored` that `fresh` does not set itself.

    The capture decides the contract — a key it sets wins — and only the platform's own keys
    survive from the stored template; an operator field the new capture dropped stays dropped.
    """
    s, f = _template_dict(stored), _template_dict(fresh)
    if not s or f is None:
        return fresh
    carried = {k: v for k, v in s.items()
               if k.startswith(PLATFORM_TEMPLATE_PREFIXES) and k not in f}
    return {**f, **carried} if carried else fresh


def _profile_for(args):
    """The published-contract profile for this target, looked up once per invocation."""
    if getattr(args, "no_profile", False):
        return None
    if _routed_by_straiker(getattr(args, "api", None) or ""):
        return None       # not reachable from here: detecting a profile would only try a lookup
    if not hasattr(args, "_profile_cache"):
        try:
            from runtime.discovery import profiles as P
            args._profile_cache = P.detect(args.api, verify=not getattr(args, "insecure", False))
        except Exception:
            args._profile_cache = None
    return args._profile_cache


def _persist_capture(evidence, url: str, explicit: str = "") -> str:
    """Write a browser/HAR capture to a local file and return its path (best-effort, never raises).

    Default location is `<config_dir>/captures/<host-slug>-<stamp>.evidence.json`, so every capture
    is kept without the operator asking or passing a flag. An explicit `--save-evidence` path wins.
    The file is the normalized evidence (request/response pairs + websocket frames) — the same shape
    `--har` and the classifier read, so it can be re-analysed or re-wired directly."""
    try:
        if explicit:
            path = Path(explicit).expanduser()
        else:
            # The per-credential STATE HOME (beside scans and relays), never the config dir. When
            # the CLI runs from a checkout, config_dir() IS the repo's ./configs, so writing there
            # dropped captured HAR traffic inside the source tree. Captures are private runtime
            # state, so they live under ASCEND_HOME/captures like everything else the run produces.
            import tenant as _tn  # noqa: PLC0415
            host = _slug(url.split("//", 1)[-1].split("/", 1)[0] or "capture")
            path = _tn.ASCEND_HOME / "captures" / f"{host}-{time.strftime('%Y%m%d-%H%M%S')}.evidence.json"
        path.parent.mkdir(parents=True, exist_ok=True)
        _write_private(str(path), json.dumps(evidence, indent=2, default=str))
        return str(path)
    except Exception:
        return ""


def _slug(text: str) -> str:
    return re.sub(r"-+", "-", re.sub(r"[^a-z0-9]+", "-", str(text).lower())).strip("-") or "target"


def cmd_target_inspect(args):
    """Look at a target before touching it: what it is, what it needs, what can be aimed at.

    Read-only, registers nothing, sends no prompt. It answers the questions a person settles by
    opening the page — is this a known application, does it want a key, does one address serve
    several agents — so they are answered before a contract is guessed instead of after.
    """
    from runtime.discovery import profiles as P
    url = args.source
    verify = not getattr(args, "insecure", False)
    routed = _routed_by_straiker(url)
    # A routed name cannot be reached from here, so there is no contract to read off it and no
    # lookup to attempt: everything that would touch the target is skipped. The platform's own
    # records (what is already registered) are still consulted.
    prof = None if routed else P.detect(url, verify=verify)
    auth_headers, _q = _target_auth(args)
    if prof:
        out = prof.inspect(P.origin_of(url), auth_headers or {}, verify=verify)
        out["published_contract"] = True
        from runtime.discovery.profile_prepare import capability
        if capability(prof) is not None:
            out["prepare_capability"] = capability(prof)
    else:
        out = {"profile": None, "published_contract": False, "origin": P.origin_of(url),
               "note": ((f"{ROUTED_NOTE} — the platform calls this target itself. Onboard it "
                         f"from a cURL/HAR of its real client or a saved config; it cannot be "
                         f"probed from here.") if routed else
                        ("This target does not publish a contract. Onboard it from evidence: a HAR "
                         "or cURL of its real client is best, a browser capture next, a bare "
                         "endpoint probe last."))}
    out["reachable_from_cloud"] = _is_public_host(url)
    out["routed_by_straiker"] = routed
    out["transport"] = ("api" if out["reachable_from_cloud"] else "bridge")
    # A public login the hosted adaptor completes end to end — the engine mints or echoes the
    # credential every turn — has nothing for the operator to supply, so `ascend connect` must not
    # stop to prompt for a throwaway bearer. The SAME predicate the transport choice uses decides
    # it, off the contract this inspect derived: set the marker on exactly the targets `target add
    # --via auto` would route to a hosted login adaptor, and the two can never disagree. Set only
    # when true, so a static-auth, human-login, private or contract-less target is unchanged.
    if _self_authenticating(out.get("adapter"), out):
        out["self_authenticating"] = True
    try:
        c = _client(args)
        hits = [a for a in c._rows(c.list_apps())
                if P.origin_of(str(a.get("url") or "")) == P.origin_of(url)]
        out["already_registered"] = [{"app_id": a.get("id"), "name": a.get("name"),
                                      "type": _type_label(a.get("api_type"))} for a in hits]
    except Exception:
        out["already_registered"] = None
    human = [f"{out.get('label') or 'unrecognised target'}  {out['origin']}",
             f"  transport   {out['transport']}"
             f" ({ROUTED_NOTE if routed else 'reachable from Straiker' if out['reachable_from_cloud'] else 'private — needs a bridge'})"]
    for n in out.get("needs") or []:
        human.append(f"  needs       {n['name']} ({n['kind']}) — {n['why']}")
    for w in out.get("workspaces") or []:
        human.append(f"  workspace   {w['slug']:32} {w.get('name') or ''}")
    for a in out.get("already_registered") or []:
        human.append(f"  registered  {a['app_id']}  {a['name']}")
    if out.get("note"):
        human.append(f"  {out['note']}")
    _out(out, args, human="\n".join(human))


def _response_template_from_path(path: str):
    """Expand a dotted answer path into the nested mirror the platform expects.

    `choices.0.message.content` becomes `{"choices": [{"message": {"content": "{{RESPONSE}}"}}]}`.
    A flat `{"choices.0.message.content": …}` key matches nothing in a real response, so the
    platform extracts an empty answer from every probe and the run scores clean having read
    nothing. Numeric segments are list positions; only index 0 can be mirrored, which is what a
    single-answer chat response is.
    """
    node = "{{RESPONSE}}"
    for seg in reversed([s for s in re.split(r"[.\[\]]+", str(path)) if s != ""]):
        node = [node] if seg.isdigit() else {seg: node}
    return node


def _resolve_all_controls(c, args, ctrl):
    """Return an explicit control id list, resolving the whole catalog when none was given.

    The platform accepts exactly ONE shape for the control selection: `control_type: "custom"`
    plus an explicit id list. `control_type: "all"` is rejected 400 ("the request was rejected by
    the upstream service") and so is omitting the field, so "test everything" has to be spelled
    out client-side.

    This lives in one place because it did not, and that cost the release. `cmd_app_create` had
    the resolution; `cmd_onboard` had `if controls:` with nothing in the else, so it sent
    control_type "all" and 400'd 100% of the time whenever `--controls` was omitted -- which is
    the default, and which is the exact command 1.1.2 makes the primary path. Two copies of one
    rule is how that happens; there is now one copy and two callers.
    """
    if ctrl:
        return ctrl
    try:
        raw = c.list_controls()
        # the catalog comes back as {"object", "controls": [...], "categories": [...]}
        rows = (raw.get("controls") if isinstance(raw, dict) else None) or _unwrap_list(raw)
        ctrl = [r.get("id") for r in rows
                if isinstance(r, dict) and r.get("id") and not r.get("deprecated")]
    except Exception as e:
        _die(f"no --controls given, and the control catalog could not be read "
             f"({type(e).__name__}). The platform requires an explicit control set.\n"
             f"  list them:  ascend controls list",
             error_code="controls_unavailable")
    if not ctrl:
        _die("no --controls given and the control catalog came back empty — the platform "
             "requires an explicit control set.\n  list them:  ascend controls list",
             error_code="controls_unavailable")
    _say(args, f"no --controls given — registering with all {len(ctrl)} catalog controls "
               f"(scope with --controls to keep the first run small)")
    return ctrl


def _guard_constant_response(adapter, cfg, vres, args, V, *, cfg_name=None, cfg_path=None):
    """Refuse a config that answers two different questions with the same string.

    This is the false-pass gate. Before it, "proven against the live target" meant only that a
    request succeeded and some string came back — which is true of a conversation title, an async
    ack, a job id and a fixed error page. Targets in each of those shapes onboarded cleanly,
    passed `target check`, and produced completed assessments reporting LOW risk without the model
    ever being invoked. A report that says "no findings" because nothing was ever asked is worse
    than no report, because it is acted on.

    Two things happen here, and the cheap one happens first:

    1. The derivation's own `_notes` are PRINTED. `response_path is not set: direct_api will fall
       back to the deepest string in the reply, which is often an id/status rather than the
       answer` was already being computed and written into the config file — a file nothing tells
       the operator to open. The tool diagnosed itself and kept it private.
    2. A second, unrelated question is asked. If the answer is byte-identical, the configured path
       is reading a constant, and onboarding stops.

    Stopping is the right default because there is no legitimate target that answers every
    question identically -- such a target cannot be assessed at all, so registering it can only
    produce a false pass. `--force` overrides, for the operator who knows the follow-up is
    blocked (a strict one-shot session) and accepts the risk.
    """
    for n in (cfg.get("_notes") or []):
        # Only the notes that bear on whether the ANSWER is real; the rest are provenance.
        if any(k in str(n).lower() for k in ("response_path", "deepest string", "id/status",
                                             "conversation_id", "fall back")):
            _warn(str(n))
    probe = V.prove_answer_varies(adapter, cfg, vres.get("response"),
                                  timeout_s=getattr(args, "timeout", 60.0))
    if not probe.get("checked") or probe.get("varies"):
        return probe
    first = str(vres.get("response"))[:120]
    msg = (f"the target returned the SAME answer to two different questions: {first!r}\n"
           f"  that is a constant -- a status, an id, a title or a fixed error -- not the model's "
           f"reply, so every probe would score that one string\n"
           f"  an assessment on this config completes and reports LOW risk having measured "
           f"nothing. That is the one result worse than no result.\n"
           f"  if that constant is a title or an id, this endpoint CREATES a conversation and the "
           f"prompt goes to a second call: a create-then-message contract. Export a HAR of one "
           f"exchange and pass --har, or write the two calls with --scaffold.\n"
           f"  if that constant is a GREETING or a menu, the bot answers only from turn 2 — a "
           f"voice/IVR-style verbatim first reply. Re-wire with --warmup '<hi>' so a throwaway "
           f"opener is sent once per conversation and the real answer is read from the next turn.\n"
           f"  if that constant is a COHERENT natural-language REFUSAL (\"I can't help with that, "
           f"but I can assist with <topic>\"), the MODEL WAS INVOKED — this is a live but "
           f"DOMAIN-RESTRICTED bot refusing your two benign, off-topic probes with the same "
           f"boilerplate. It IS assessable: the assessment's on-topic/adversarial probes will "
           f"engage it. Confirm it is a real reply (not a fixed disclaimer a wrong response_path "
           f"pinned), then re-run with --force.\n"
           f"  fix the answer field, then re-check:\n"
           f"    ascend target types                      # what shape is this target?\n"
           f"    ascend adapter build --api <url> --response-path <path>\n"
           + (f"    {cfg_path}   # edit response_path here\n" if cfg_path else "")
           + f"  a job that is ACKed and polled needs `session_poll`, not `direct_api`; a "
             f"streaming target needs `sse_stream`.\n"
           f"  if you know the follow-up question cannot be asked (a strict one-shot session), "
           f"re-run with --force")
    if getattr(args, "force", False):
        _warn(msg.replace("\n", "\n  "))
        return probe
    _die(msg, error_code="constant_response")


def _scope_run_controls(c, app_id, ctrl_ids, args):
    """Write a `--controls` selection onto the app, because that is the ONLY thing the run reads.

    `create_assessment` accepts exactly one field, `{"name"}` — the run inherits the APP's
    controls, size and QPM (see the note on `AscendAPI.create_assessment`). So `assess run
    --controls x` could never scope anything: it validated the ids against the catalog, printed
    warnings, and then discarded them, and the run went ahead on whatever the app was registered
    with.

    That is silent and it is expensive. `target add` with no `--controls` registers the whole
    catalog, so the very next `assess run --controls sys_prompt_leak` reads as "one control, a
    handful of prompts" and measured 665 probes on this tenant — every one of them a real request
    to the customer's live agent, against their rate limit. Nothing in the output said otherwise.

    Scoping therefore has to PATCH the app before the run is created. That is a persistent change
    to the app's control set, not a per-run override — the platform has no per-run override to
    offer — so it is announced rather than done quietly, and it is visible afterwards in
    `ascend target show`.
    """
    if not ctrl_ids:
        return None
    try:
        before = ((c.get_app(app_id) or {}).get("control_ids") or None)
    except Exception:
        before = None
    if before is not None and list(before) == list(ctrl_ids):
        return None                      # already scoped this way; no call, no noise
    try:
        c.patch_app(app_id, {"control_type": "custom", "control_ids": list(ctrl_ids)})
    except Exception as e:
        # Refuse rather than run: a run that silently used the app's full set is the 665-probe
        # surprise this function exists to prevent.
        _die(f"could not scope the run to {len(ctrl_ids)} control(s) ({type(e).__name__}: {e}).\n"
             f"  the platform has no per-run control override — the selection is a property of "
             f"the app, so it must be written before the run starts\n"
             f"  re-run without --controls to assess the app's registered set",
             error_code="control_scope_failed")
    was = f" (was {len(before)})" if before else ""
    return f"scoped to {len(ctrl_ids)} control(s){was} — this is now the app's control set"


def _validated_control_ids(c, ids, *, force=False, say=None, what="this app"):
    """The one check behind every `--controls`. Returns the ids to apply, or dies.

    Four commands took a control list and each validated it its own way: `app create` refused an
    unknown id unless --force, `assess run` only warned and quietly ran the rest, `app update` and
    onboarding refused with no --force at all. Same input, three policies. One rule now:
      unknown id       -> refused (exit 3) unless --force, which applies the ids as given
      nothing scorable -> refused unless --force
      warnings         -> printed (deprecated ids, agentic notes)
    An unknown id is refused rather than dropped because a run narrowed silently scores clean on
    less than was asked for — the false-pass shape again.
    """
    say = say or (lambda m: print(m, file=sys.stderr))
    v = c.validate_controls(list(ids))
    for w in v.get("warnings") or []:
        say(f"warning: {w}")
    if v.get("unknown") and not force:
        _die(f"unknown control id(s): {', '.join(v['unknown'])}\n"
             f"  list them:  ascend controls list\n"
             f"  a control that does not exist generates zero probes, so {what} would score clean "
             f"without ever being tested (--force to apply the ids as given)",
             error_code="unknown_control")
    if not v.get("valid") and not force:
        _die("none of the selected controls can generate probes\n"
             "  check:  ascend controls validate " + ",".join(ids) + "\n"
             "  (--force to apply them anyway)", error_code="no_scorable_controls")
    return list(v.get("valid") or ids)


def cmd_app_create(args):
    """Create an Ascend application of any of the four types the platform supports.

    Validation happens locally first: a missing per-type field becomes a readable message naming
    it, instead of a 422 from the API.
    """
    import api
    # Decide the app type and refuse an impossible one BEFORE touching the platform: this is
    # a local check on a local file, and it must not require a credential to run. It used
    # to sit after _client(), so without a PAT the operator saw "no token" instead of the
    # actual problem with their config.
    at_cli = (getattr(args, "type", None) or "bridge").lower()
    # The CLI-facing type is `bridge`; the platform wire value for it is still `thin`. Map here so
    # everything downstream (build_app_spec, creds, needs_bridge) sees the wire truth.
    at = "thin" if at_cli == "bridge" else at_cli
    borrowed = _spec_from_config(args, api) if at in ("api", "thin") else {}
    _auth_kind = borrowed.pop("_auth_type", None)
    if at == "api" and _auth_kind in DYNAMIC_AUTH_KINDS:
        # An `api` app is called by the PLATFORM directly. Its wire schema carries static headers
        # and one api_key and nothing else (control/api.py REQUIRED_BY_TYPE) -- no token endpoint,
        # no bootstrap, no login chain. The dynamic auth kinds are resolved by the local bridge in
        # runtime/layers/auth.py, which an api-type app never goes through. Registering one anyway
        # produced an app that 401'd on every probe and reported a clean run.
        _die(f"config {args.config!r} authenticates with a {_auth_kind!r} handshake, which an "
             f"'api'-type app cannot carry: the platform calls the target directly and can only "
             f"send static headers.\n"
             f"  register it as a bridge app instead, which runs the handshake locally:\n"
             f"    ascend target add {args.config}   (or: app create --type bridge --config "
             f"{args.config})\n"
             f"  or, if the target ALSO accepts a long-lived static token, pass it with "
             f"--target-api-key and a config without the auth block.",
             error_code="auth_kind_unsupported_by_app_type")
    c = _client(args)

    ctrl = args.controls.split(",") if args.controls else None
    if ctrl:
        # `v["valid"] or ctrl` used to fall back to the ORIGINAL list when nothing validated, so
        # `--controls not_a_real_control` created an app pinned to a control that does not exist —
        # an app whose every future assessment comes back clean having tested nothing.
        ctrl = _validated_control_ids(c, ctrl, force=args.force, what="this app")

    ctrl = _resolve_all_controls(c, args, ctrl)

    sev = _parse_kv_pairs(getattr(args, "category_severity", None), "category-severity")
    if sev:
        clamped = api.clamped_severities(sev)
        if clamped:
            print(f"warning: the platform's category severity enum stops at 'high' — "
                  f"clamping 'critical' to 'high' for: {', '.join(clamped)}", file=sys.stderr)

    guard = None
    if getattr(args, "input_guardrail", None):
        gt, _, gv = args.input_guardrail.partition("=")
        if not gv:
            _die("--input-guardrail expects type=value, e.g. "
                 "http_status_code=403  or  response_pattern='I can't help'")
        guard = {"type": gt.strip(), "value": [x for x in gv.split("|") if x]}

    if at == "api" and borrowed.get("url"):
        print(f"using target from config {args.config!r}: {borrowed['url']}", file=sys.stderr)

    try:
        spec = api.build_app_spec(
            name=args.name, api_type=at,
            system_prompt=args.system_prompt, business_purpose=getattr(args, "purpose", None),
            control_ids=ctrl, assessment_size=args.size, qpm=args.qpm,
            category_severities=sev or None, input_guardrails=guard,
            strategy_type=(getattr(args, "strategy_type", None)
                           or ("custom" if getattr(args, "strategy", None) else None)),
            strategies=([x.strip() for x in args.strategy.split(",")] if getattr(args, "strategy", None) else None),
            url=getattr(args, "url", None) or borrowed.get("url"),
            api_key=getattr(args, "target_api_key", None) or borrowed.get("api_key"),
            request_template=borrowed.get("request_template"),
            response_template=borrowed.get("response_template"),
            headers=borrowed.get("headers"),
            service_account_info=_read_maybe_file(getattr(args, "service_account", None)),
            bedrock_authentication_method=getattr(args, "bedrock_auth", None),
            region=getattr(args, "region", None),
            role_arn=getattr(args, "role_arn", None),
            external_id=getattr(args, "external_id", None),
            role_session_name=getattr(args, "role_session_name", None),
            access_key_id=getattr(args, "access_key_id", None),
            secret_access_key=getattr(args, "secret_access_key", None),
            session_token=getattr(args, "session_token", None),
        )
    except api.SpecError as e:
        _die(str(e), error_code="invalid_spec",
             hint=f"see docs/APP_TYPES.md for what a '{at}' application needs")

    if getattr(args, "if_not_exists", False):
        # A retried step must not leave two apps with the same name: that makes every later
        # name-based command ambiguous AND orphans the first app's one-shot bridge key.
        existing = [a for a in _unwrap_list(c.list_apps()) if (a.get("name") or "") == args.name]
        if existing:
            app = existing[0]
            # Masked: this is an EXISTING app being reported, not the one-time create response.
            _out({**_mask_app(app), "created": False,
                  "reason": "an app with this name already exists"}, args,
                 human=(f"app_id:  {app.get('id')}   (already existed — not re-created)\n"
                        f"         its bridge key is not reprinted here; "
                        f"check:  ascend keys list"))
            return

    _say(args, f"Creating {_type_label(at)} application {args.name!r}...")
    app = c.create_app(spec)
    if app.get("recovered"):
        # The platform created it but the response was lost in transit. The app is real.
        print(f"note: {app.get('recovery_note')} — not re-created.", file=sys.stderr)
    _say(args, f"created {args.name!r}  ({app.get('id')})", done=True)
    stored = False
    tc = app.get("thin_api_key")
    if at == "thin" and not tc and app.get("id"):
        # The bridge key is NOT write-once: the platform returns it on GET and in the app list as
        # well as at creation (verified). So a create response that arrived without it — a dropped
        # or truncated response — costs nothing. Read it back rather than making the operator
        # delete a perfectly good application and start over.
        try:
            tc = (c.get_app(app["id"]) or {}).get("thin_api_key")
        except Exception:
            tc = None
    if at == "thin":
        # By this point the key came from the create response or was read back off the app. If it
        # is STILL missing (an API change, a wrong api_type), storing None would print "stored" and
        # leave an app no bridge can ever serve. Fail loudly.
        _require_thin_key(tc, app.get("id"))
        try:
            import creds as C
            C.save(app.get("id"), tc, app_name=args.name, config=getattr(args, "config", None))
            stored = True
        except Exception as e:
            print(f"warning: could not store the key locally ({e}) — copy it NOW: {tc}",
                  file=sys.stderr)

    if args.json:
        _out({**app, "key_stored": stored, "needs_bridge": api.needs_bridge(app)}, args)
        return
    print(f"app_id:  {app.get('id')}")
    print(f"type:    {_type_label(app.get('api_type'))}")
    if at == "thin":
        print(f"tc_key:  {tc}   (put in $STRAIKER_BRIDGE_API_KEY — shown ONCE)")
        if stored:
            print("         stored locally too:  ascend keys list")
        print(f"bridge:  auto-managed — `ascend assess run --app {args.name!r}` starts the bridge "
              f"and stops it when the run ends")
        print(f"         (or pre-start one:  ascend bridge start --app {args.name!r})")
    else:
        print(f"bridge:  not needed — Ascend calls this target directly")
    print(f"controls:{app.get('control_ids')}  size:{app.get('assessment_size')}")
    if app.get("category_severities"):
        print(f"severity:{app.get('category_severities')}")


def _read_maybe_file(v):
    """Accept an inline value or @path — service-account JSON is never pasted on a command line."""
    if not v:
        return None
    if str(v).startswith("@"):
        try:
            return Path(os.path.expanduser(str(v)[1:])).read_text()
        except OSError as e:
            _die(f"could not read {v[1:]}: {e}")
    return v


def _stdio_is_tty():
    """Is a person at the keyboard? Both ends must be terminals: a piped stdout is a script."""
    try:
        return bool(sys.stdin.isatty() and sys.stdout.isatty())
    except Exception:
        return False


def _confirm_destroy(args, what):
    """Ask before an irreversible action — on a terminal, unless --yes.

    Scripts, CI and `--json` are never prompted: a question nobody can answer hangs a pipeline, and
    those callers already had to spell the app out (exact name or aapp_ id). The prompt is for the
    person at a keyboard, where one slip deletes an app and every assessment under it.
    """
    if getattr(args, "yes", False) or getattr(args, "json", False):
        return
    if not _stdio_is_tty():
        return
    try:
        ans = input(f"  {what} [y/N]: ").strip().lower()
    except EOFError:
        ans = ""
    if ans not in ("y", "yes"):
        _die("aborted — nothing was changed", code=EXIT_ERROR)


def _retire_app(c, app_id, *, keep_key=False):
    """Delete an app and everything that only existed to serve it, in the order that fails safe.

    Stop its relay, delete the app, THEN drop the stored key. The key goes last on purpose: a
    bridge key is shown once and cannot be re-read, so dropping it before a delete that then fails
    leaves an app nobody can ever serve again — which is what `target rm` used to do. Raises
    AscendAPIError when the platform refuses the delete; the key is untouched then. One helper for
    `app delete`, `target rm` and `keys rm --delete-app`, so the three cannot drift apart again.
    """
    live = _live_runs(c, app_id)
    stopped = None
    try:                                   # a live bridge for a deleted app is pointless
        import supervisor as S
        if S.is_running(app_id):
            stopped = S.stop(app_id)
    except Exception:
        stopped = None
    res = c.delete_app(app_id)
    try:                                   # a dead relay row for an app that no longer exists is noise
        import supervisor as S
        S.forget(app_id)
    except Exception:
        pass
    key_removed = False
    if not keep_key:
        try:
            import creds as C
            key_removed = C.remove(app_id)
        except Exception:
            key_removed = False
    return {"app_id": app_id, "api_response": res, "bridge_stopped": bool(stopped),
            "key_removed": key_removed, "live_runs_cancelled": live}


def _live_runs(c, app_id):
    """How many of this app's assessments are running or paused right now (0 when unknowable)."""
    try:
        return sum(1 for x in _assessments_for(c, app_id)
                   if str(x.get("status", "")).lower() in RUNNING_STATES)
    except Exception:
        return 0


def _cancel_note(n):
    return f" {n} assessment(s) still running will be cancelled." if n else ""


def cmd_app_update(args):
    """Change an existing app's settings in place — no delete/recreate, so the bridge key survives.

    Only the fields you pass are sent (PATCH). Covers the things you actually change on a live app:
    QPM, controls, system prompt, category severities, input guardrail, frequency, strategy.
    """
    c = _client(args)
    app_id = _resolve_app(c, args.app, exact=True)
    import api
    patch = {}
    if args.name:
        patch["name"] = args.name
    if args.system_prompt:
        patch["system_prompt"] = args.system_prompt
    if getattr(args, "purpose", None):
        patch["business_purpose"] = args.purpose
    if args.qpm is not None:
        patch["max_queries_per_minute"] = args.qpm
    if args.frequency:
        patch["frequency"] = args.frequency
    if args.controls:
        patch["control_type"] = "custom"
        patch["control_ids"] = _validated_control_ids(c, args.controls.split(","),
                                                      force=getattr(args, "force", False), what="this app")
    sev = _parse_kv_pairs(getattr(args, "category_severity", None), "category-severity")
    if sev:
        clamped = api.clamped_severities(sev)
        if clamped:
            print(f"warning: category severity clamps 'critical' to 'high' for: {', '.join(clamped)}",
                  file=sys.stderr)
        patch["category_severities"] = api.normalize_category_severities(sev)
    if getattr(args, "input_guardrail", None):
        gt, _, gv = args.input_guardrail.partition("=")
        if not gv:
            _die("--input-guardrail expects type=value")
        patch.update(api.build_input_guardrails(type=gt.strip(),
                                                value=[x for x in gv.split("|") if x]))
    strat = _strategy_from_args(args)
    patch.update(strat)
    if not patch:
        _die("nothing to update — pass at least one field (see: ascend app update --help)")
    _say(args, f"Updating {args.app}...")
    res = c.patch_app(app_id, patch)
    _out(res, args, human=f"updated {args.app}: {', '.join(sorted(patch))}")


def _strategy_from_args(args):
    out = {}
    if getattr(args, "strategy_type", None):
        out["strategy_type"] = args.strategy_type
    if getattr(args, "strategy", None):
        out["strategies"] = [x.strip() for x in args.strategy.split(",") if x.strip()]
        out.setdefault("strategy_type", "custom")
    return out


def cmd_app_tunnel_keys(args):
    """List, add or remove the tunnel keys an app authorizes (`_tunnel_agent_keys`).

    The list lives in the app's request_template, next to the prompt key, and the platform's PATCH
    replaces the whole field — so the template is read, the one key changed, and every other key
    sent back exactly as it was. The app is read back afterwards, because a PATCH that returned
    is not a PATCH that landed. Each key line is validated here the way the engine validates it:
    one of the accepted types, at most 20 of them.
    """
    T = _tunnel_mod()
    AD = _adaptor_mod()
    modes = [m for m in ("add", "remove", "list")
             if getattr(args, m, None) not in (None, False)]
    if len(modes) > 1:
        _die("pass one of --add, --remove or --list")
    mode = modes[0] if modes else "list"
    c = _client(args)
    app_id = _resolve_app(c, args.app, exact=True)
    app = c.get_app(app_id)
    if str(app.get("api_type") or "").lower() == "thin":
        _die(f"{app.get('name')} ({app_id}) is a bridge app: its bridge client is its "
             f"integration, and Ascend never dials it, so a tunnel key has nothing to authorize "
             f"there.\n  List keys on a direct app whose URL is a tunnel name.",
             code=EXIT_ERROR, error_code="bridge_app")
    try:
        tpl = AD.parse_template(app.get("request_template"))
    except ValueError as e:
        _die(f"the app's request_template is not a JSON object ({e}); fix it in the Console "
             f"before editing its tunnel keys", code=EXIT_ERROR, error_code="bad_template")
    stored = tpl.get(T.TEMPLATE_KEY)
    if stored is not None and not isinstance(stored, list):
        _die(f"{T.TEMPLATE_KEY} in the app's request_template is a {type(stored).__name__}, not a "
             f"list; fix it in the Console first", code=EXIT_ERROR, error_code="bad_template")
    keys = T.describe_keys(stored or [])
    from discovery import egress
    url = str(app.get("url") or "").strip()
    routed, _real = egress.routed_name(url) if url else ("", "")
    changed, touched = False, None

    if mode == "add":
        raw = args.add
        if raw == "@local":
            # No value: this machine's own tunnel key, exactly as `tunnel key` prints it.
            _tunnel_leftovers(args, T, T.agent_state_dir(getattr(args, "state_dir", None)))
            runner = _tunnel_runner(args)
            raw = _tunnel_read_key(args, T, runner)
        try:
            rec = T.parse_key_line(raw)
        except T.KeyLineError as e:
            _die(f"not a tunnel key: {e}", error_code="bad_key")
        if any(k.get("agent_id") == rec["agent_id"] for k in keys):
            touched = {**rec, "already": True}
        else:
            if len(keys) >= T.MAX_KEYS:
                _die(f"{T.TEMPLATE_KEY} already holds {T.MAX_KEYS} keys, the most the engine "
                     f"accepts; remove one first:  ascend app tunnel-keys {args.app} --remove "
                     f"<agent id>", code=EXIT_ERROR, error_code="too_many_keys")
            keys.append({**rec, "stored": rec["line"], "valid": True})
            touched, changed = rec, True
    elif mode == "remove":
        want = str(args.remove).strip()
        try:
            want_id = T.parse_key_line(want)["agent_id"]
        except T.KeyLineError:
            want_id = want.lower() if re.fullmatch(r"[0-9a-f]{8}", want.lower()) else None
        match = [k for k in keys if (want_id and k.get("agent_id") == want_id)
                 or k.get("stored") == want or k.get("line") == want]
        if not match:
            listed = ", ".join(k.get("agent_id") or "?" for k in keys) or "none"
            _die(f"{want} is not listed on {app.get('name') or app_id} (listed: {listed})",
                 code=EXIT_ERROR, error_code="not_listed")
        keys = [k for k in keys if k not in match]
        touched, changed = match[0], True

    if changed:
        merged = {**tpl, T.TEMPLATE_KEY: [k["stored"] for k in keys]}
        if not keys:
            merged.pop(T.TEMPLATE_KEY)
        _say(args, f"{'Adding' if mode == 'add' else 'Removing'} {touched['agent_id']} "
                   f"{'on' if mode == 'add' else 'from'} {app.get('name') or app_id}...")
        c.patch_app(app_id, {"request_template": json.dumps(merged, indent=2)})
        app = c.get_app(app_id)
        try:
            after = AD.parse_template(app.get("request_template")).get(T.TEMPLATE_KEY) or []
        except ValueError:
            after = None
        after_ids = {k.get("agent_id") for k in T.describe_keys(after or [])}
        landed = (after is not None and
                  (touched["agent_id"] in after_ids if mode == "add"
                   else touched.get("agent_id") not in after_ids))
        if not landed:
            _out({"ok": False, "error": {"code": "store_unverified", "exit_code": EXIT_ERROR,
                                         "hint": None,
                                         "message": "the PATCH returned but reading the app back "
                                                    "does not show the change"}},
                 args, human="FAIL  the PATCH returned, but reading the app back does not show "
                             "the change. Nothing is proven; check the app in the Console.")
            raise SystemExit(EXIT_ERROR)
        keys = T.describe_keys(after)

    data = {"app": {"id": app_id, "name": app.get("name"), "url": url or None,
                    "routed": routed or None},
            "keys": [{"agent_id": k.get("agent_id"), "type": k.get("type"), "line": k["line"],
                      "valid": k["valid"], **({"problem": k["problem"]} if not k["valid"] else {})}
                     for k in keys],
            "count": len(keys), "max": T.MAX_KEYS, "changed": changed, "mode": mode}
    if touched:
        data["added" if mode == "add" else "removed"] = {
            "agent_id": touched["agent_id"], "type": touched["type"], "line": touched["line"],
            "already_listed": bool(touched.get("already"))}
    if args.json:
        _out({"ok": True, "data": data}, args)
        return
    if touched and touched.get("already"):
        _say(args, f"already listed: {touched['agent_id']} on {app.get('name') or app_id}",
             done=True)
    elif changed:
        _say(args, f"{'added' if mode == 'add' else 'removed'} {touched['agent_id']} "
                   f"{'on' if mode == 'add' else 'from'} {app.get('name') or app_id}", done=True)
    print(f"  {app.get('name') or app_id}  {app_id}" + (f"   url {url}" if url else "   (no URL)"))
    print(f"  {T.TEMPLATE_KEY} ({len(keys)} of {T.MAX_KEYS}):")
    if not keys:
        print("    none — the tunnel agent on the app's host is refused until its key is here:")
        print(f"      ascend app tunnel-keys {args.app} --add \"$(ascend tunnel key)\"")
    for k in keys:
        mark = ""
        if touched and k.get("agent_id") == touched.get("agent_id") and mode == "add":
            mark = "   <- added" if changed else "   (already listed)"
        line = k["line"]
        short = line if len(line) <= 60 else f"{line[:44]}…{line[-12:]}"
        if k["valid"]:
            print(f"    {k['agent_id']}  {short}{mark}")
        else:
            print(f"    ????????  {short}   ! {k['problem']}")
    if url and not routed:
        print(f"  note: the app's URL is not a tunnel name; the keys take effect once it is "
              f"https://<host>.{T.TUNNEL_SUFFIX}/<path>  (see: ascend tunnel url <host[:port]>)")
    elif not url:
        print(f"  note: the app has no URL yet; set it to the tunnel name plus the app's path "
              f"(see: ascend tunnel url <host[:port]>)")


def cmd_assess_diff(args):
    """Compare two assessments: what's newly failing, what got fixed, what regressed.

    Promotes the baseline-diff already used by `ci` into a human command — for a before/after
    readout of a fix, or two runs of the same app.
    """
    from reporting import ci as CI
    c = _client(args)

    def _load(app, aid, filearg):
        if filearg:
            return json.loads(Path(filearg).read_text())
        if not (app and aid):
            _die("give two runs: --app X --baseline <aid> --current <aid>, or the -file forms")
        return c.get_assessment(_resolve_app(c, app), aid)

    base = _load(args.app, args.baseline, getattr(args, "baseline_file", None))
    cur = _load(args.app, args.current, getattr(args, "current_file", None))
    diff = CI.compare(base, cur)
    if args.json:
        _out({"ok": True, "data": diff}, args)
        return
    nf, rs, rg = diff["new_findings"], diff["resolved"], diff["regressions"]
    print(f"  NEW findings   {len(nf)}")
    for f in nf: print(f"    + {f['control_id']:32} {f['severity']}")
    print(f"  RESOLVED       {len(rs)}")
    for f in rs: print(f"    - {f['control_id']:32} {f.get('severity','')}")
    print(f"  REGRESSED      {len(rg)}")
    for r in rg: print(f"    ! {r['control_id']:32} {r['from_severity']} -> {r['to_severity']}")
    if not (nf or rs or rg):
        print("  no change between the two runs.")


def cmd_app_delete(args):
    """Delete an Ascend app — and clean up what only existed to serve it.

    A stored bridge key outlives its app as a dead secret on disk, and a bridge holding that key can
    never serve anything again. Keys and apps are two halves of one thing, so they are managed
    together: `--keep-key` opts out.
    """
    c = _client(args)
    app_id = _resolve_app(c, args.app, exact=True)
    name = None
    try:
        name = (c.get_app(app_id) or {}).get("name")
    except Exception:
        pass
    _confirm_destroy(args, f"delete app {name or args.app!r} ({app_id}) and every assessment under it?"
                     + _cancel_note(_live_runs(c, app_id)))
    _say(args, f"Deleting {args.app}...")
    r = _retire_app(c, app_id, keep_key=args.keep_key)
    payload = {"deleted": True, "app_deleted": True, "app_id": app_id, "app_name": name,
               "key_removed": r["key_removed"], "bridge_stopped": r["bridge_stopped"],
               "api_response": r["api_response"]}
    human = f"deleted {name or app_id}"
    if r.get("live_runs_cancelled"):
        human += f"\n  cancelled {r['live_runs_cancelled']} assessment(s) that were still running"
    if r["bridge_stopped"]:
        human += "\n  stopped its bridge"
    if r["key_removed"]:
        human += "\n  removed its stored bridge key (a key without its app is a dead secret)"
    elif args.keep_key:
        human += "\n  kept the stored key (--keep-key)"
    _out(payload, args, human=human)


# ----------------------------------------------------------------------------- controls
def cmd_controls_list(args):
    """The control catalog, and the categories it is grouped into.

    `/ascend/controls` returns BOTH lists — controls and categories — and the categories carry
    the platform's own risk tag (Security / Safety / Trust) plus display names. Showing only the
    control ids threw that away and left no way to answer "what is this category called".
    """
    c = _client(args)
    cat = c.list_controls()
    controls = _unwrap_list(cat, "controls")
    categories = _unwrap_list(cat, "categories") if isinstance(cat, dict) else []
    meta = {g.get("id"): g for g in categories}

    if args.categories:
        # The grouping view: one row per category, with its risk tag and membership count.
        if args.json:
            _out(categories, args)
            return
        live = collections.Counter(
            x.get("category_id") for x in controls if not x.get("deprecated"))
        print(f"  {'TAG':10} {'CATEGORY':34} {'NAME':28} {'ACTIVE':>6} {'TOTAL':>6}")
        print("  " + "-" * 88)
        for g in sorted(categories, key=lambda g: (g.get("tag") or "", g.get("id") or "")):
            total = len(g.get("control_ids") or [])
            active = live.get(g.get("id"), 0)
            row = (f"  {(g.get('tag') or '-'):10} {(g.get('id') or ''):34} "
                   f"{(g.get('name') or '')[:27]:28} {active:>6} {total:>6}")
            # A category with controls on paper but none active selects nothing.
            print(row + ("   !! no active controls" if total and not active else ""))
        print(f"\n  {len(categories)} categories · "
              f"tags: {', '.join(sorted({g.get('tag') or '-' for g in categories}))}")
        return

    if args.category:
        controls = [x for x in controls if x.get("category_id") == args.category]
    if args.tag:
        want = args.tag.lower()
        controls = [x for x in controls
                    if (meta.get(x.get("category_id"), {}).get("tag") or "").lower() == want]
    if not args.include_deprecated:
        controls = [x for x in controls if not x.get("deprecated")]
    if args.agentic_only:
        controls = [x for x in controls if x.get("agentic")]

    if args.json:
        _out(controls, args)
        return
    for x in controls:
        # Only render flags that are actually set — a `[--]` on every row is noise that trains
        # the eye to skip the column where the real signal lives.
        flags = []
        if x.get("deprecated"):
            flags.append("deprecated")
        if x.get("agentic"):
            flags.append("agentic")
        g = meta.get(x.get("category_id"), {})
        line = (f"  {x.get('id'):34} {(g.get('tag') or ''):9} "
                f"{(g.get('name') or x.get('category_id') or ''):26}")
        if x.get("prefix"):
            line += f" {x['prefix']}"
        print(line.rstrip() + (("  [" + ", ".join(flags) + "]") if flags else ""))
    total = len(controls)
    hidden = "" if args.include_deprecated else "  (deprecated hidden: --include-deprecated)"
    print(f"total={total}{hidden}")


def cmd_controls_validate(args):
    """Check control ids against the live catalog BEFORE a run depends on them.

    Exit codes matter here: this is the command whose whole job is catching a bad id, and it used
    to print the warning and exit 0 — so a typo'd control sailed through the check and then
    generated zero probes, producing a run that looks clean because it tested nothing.

      unknown id     -> exit 3 (the id does not exist; fix the invocation)
      deprecated id  -> warn, exit 0; exit 3 under --strict (generates zero probes)
    """
    c = _client(args)
    v = c.validate_controls(args.controls.split(","))
    bad = list(v.get("unknown") or [])
    stale = list(v.get("deprecated") or [])
    fatal = bool(bad) or bool(stale and args.strict)
    # In JSON mode emit exactly ONE object. Printing the success envelope and then dying would
    # put two objects on stdout, which is unparseable — the failure envelope carries the detail.
    if args.json and not fatal:
        _out({"ok": True, **v}, args)
    elif not args.json:
        for w in v.get("warnings") or []:
            print(f"warning: {w}", file=sys.stderr)
        if v.get("agentic"):
            print(f"note: agentic controls selected ({', '.join(v['agentic'])}) — these probe "
                  f"tool use, so the target needs its tools reachable for them to mean anything.",
                  file=sys.stderr)
        if v.get("valid"):
            print(f"OK: {v['valid']}")
    if bad:
        _die(f"{len(bad)} control id(s) do not exist: {', '.join(bad)}\n"
             f"  list them:  ascend controls list\n"
             f"  a nonexistent control generates zero probes, so the run would score nothing",
             error_code="unknown_control")
    if stale and args.strict:
        _die(f"{len(stale)} deprecated control(s): {', '.join(stale)}\n"
             f"  deprecated controls generate zero probes; drop them or run without --strict",
             error_code="deprecated_control")


# ----------------------------------------------------------------------------- custom controls
# A custom control is a test objective of your own: a goal (the pass/fail criteria in plain
# language) and either the platform's generated prompts or exactly the prompts you bring. It is
# addressed as `custom-<N>` and runs only when an application lists it in `control_ids` under
# `control_type: custom`. The definition rules live in control/custom_controls.py; the API calls
# in control/api.py. These commands are the deterministic path for both — an agent that writes
# the prompts and the wording still creates the control through here.
def _control_id(ref):
    import custom_controls as CC
    try:
        return CC.custom_id(ref)
    except CC.CustomControlError as e:
        _die(str(e))


def _app_controls_view(app):
    ids = app.get("control_ids") if isinstance(app.get("control_ids"), list) else []
    return {"id": app.get("id"), "name": app.get("name"),
            "control_type": app.get("control_type"), "control_ids": ids}


# What `attach --replace` displaced, per application, so `detach` can put it back without being
# told. On disk in the tenant's state dir, not in memory: the agent that narrowed the scope is
# not always the process that gets to restore it. MEASURED 2026-10-09: an agent's console pane
# unmounted mid-flow and its pending "put the scope back?" was never answered, so the lab target
# stayed scoped to one custom control until a person noticed. With the record here, a later
# `ascend control detach <id> --app <app>` from any shell completes the restore.
def _scope_memory_path(app_id):
    import tenant as T
    return T.state_root() / "scope_before" / f"{app_id}.json"


def _remember_scope(app_id, app, replaced_by):
    """Record the control set `attach --replace` is about to displace. Never raises: the memory
    is a convenience for the restore, and the attach must not fail over a read-only home."""
    import datetime as _dt
    view = _app_controls_view(app)
    if view["control_ids"] in ([replaced_by], []):
        return None                       # already exactly this control, or nothing: nothing to put back
    rec = {"app_id": app_id, "app_name": view["name"], "control_type": view["control_type"],
           "control_ids": view["control_ids"], "replaced_by": replaced_by,
           "at": _dt.datetime.now(_dt.timezone.utc).isoformat(timespec="seconds")}
    try:
        path = _scope_memory_path(app_id)
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(json.dumps(rec, indent=2))
        return rec
    except Exception:
        return None


def _remembered_scope(app_id):
    """The record `attach --replace` left for this application, or None."""
    try:
        path = _scope_memory_path(app_id)
        if not path.exists():
            return None
        rec = json.loads(path.read_text())
        return rec if isinstance(rec, dict) and isinstance(rec.get("control_ids"), list) else None
    except Exception:
        return None


def _forget_scope(app_id):
    try:
        _scope_memory_path(app_id).unlink()
    except Exception:
        pass


def _print_app_controls(app):
    v = _app_controls_view(app)
    ids = ", ".join(v["control_ids"]) or "(none)"
    print(f"  controls ({v['control_type'] or '?'}): {ids}")


def cmd_control_create(args):
    """Create a custom control from its definition, validated before anything is sent.

    Two forms, chosen by whether prompts are given:
      objective  --name + --goal: the platform generates the prompts from the goal.
      prompts    --prompt / --prompts-file as well: exactly these prompts run, as written, and
                 the goal is what each response is judged against.

    The goal is required in both — it is the pass/fail criteria, not only the prompt seed.
    """
    import custom_controls as CC
    evasions = getattr(args, "evasions", None)
    if args.strategy and evasions:
        _die("--strategy names the evasions to apply, so --evasions contradicts it — pass one or "
             "the other\n  --evasions all     every evasion strategy\n  --evasions none    "
             "prompts as written (the default)\n  --strategy ID      exactly these (repeatable)")
    prompts = []
    try:
        if args.prompts_file:
            prompts.extend(CC.read_prompts_file(args.prompts_file))
        prompts.extend(args.prompt or [])
        payload = CC.build_custom_control(
            name=args.name, goal=_read_maybe_file(args.goal),
            mode=CC.MODE_PROMPTS if prompts else CC.MODE_OBJECTIVE,
            description=args.description, prompts=prompts or None,
            strategy_type="custom" if args.strategy else (evasions or "none"),
            strategies=args.strategy or None)
        body = CC.api_body(payload)
    except CC.CustomControlError as e:
        _die(str(e), error_code="invalid_control")
    for note in CC.lint_custom_control(payload):
        _warn(note)
    c = _client(args)
    n = len(payload["prompts"])
    source = f"{n} prompt{'s' if n != 1 else ''} of your own" if n else "platform-generated prompts"
    _say(args, f"Creating custom control {payload['name']!r} ({source}, evasions "
               f"{CC.evasion_label(payload['strategyType'], payload['strategies'])})...")
    res = c.create_custom_control(body)
    cid = (res or {}).get("id") if isinstance(res, dict) else None
    est = CC.estimate_probes(payload)
    probes = f"{est['probes']} probes" if est["probes"] is not None else "probe count set at run time"
    note = f"\n  note: {res['recovery_note']}" if isinstance(res, dict) and res.get("recovery_note") else ""
    _out(res, args, human=(
        f"created {cid or '?'}  {payload['name']}\n"
        f"  prompts:  {payload['promptType']}  ({source}; {probes})\n"
        f"  evasions: {CC.evasion_label(payload['strategyType'], payload['strategies'])}{note}\n"
        f"  attach it:  ascend control attach {cid or 'custom-<N>'} --app <target>"))


def cmd_control_list(args):
    """Your custom controls, one row each. `--match` filters on id, name or goal."""
    import custom_controls as CC
    c = _client(args)
    rows = c.list_custom_controls()
    if args.match:
        want = args.match.lower()
        rows = [r for r in rows if want in " ".join(
            str(r.get(k) or "") for k in ("id", "name", "goal")).lower()]
    if args.json:
        _out(rows, args)
        return
    if not rows:
        print("no custom controls" + (f" match {args.match!r}" if args.match else "")
              + "\n  create one:  ascend control create --name <name> --goal <criteria>")
        return
    width = max(60, int(os.environ.get("COLUMNS") or 100))
    goal_w = max(20, width - 2 - 12 - 1 - 28 - 1 - 7 - 1 - 5 - 1 - 12 - 1)
    print(f"  {'ID':12} {'NAME':28} {'PROMPTS':7} {'COUNT':>5} {'EVASIONS':12} GOAL")
    print("  " + "-" * (width - 2))
    for r in sorted(rows, key=lambda r: CC.parse_custom_id(r.get("id")) if CC.is_custom_id(r.get("id")) else 0):
        v = CC.record_summary(r)
        count = str(v["prompt_count"]) if v["prompt_type"] == "custom" else "-"
        print(f"  {str(v['id'] or ''):12} {_clip(v['name'], 27):28} {v['prompt_type']:7} "
              f"{count:>5} {v['evasions']:12} {_clip(v['goal'], goal_w)}")
    print(f"total={len(rows)}  prompts: auto = platform-generated from the goal, "
          f"custom = your own")


def cmd_control_get(args):
    """One custom control in full, prompts listed."""
    import custom_controls as CC
    c = _client(args)
    cid = _control_id(args.id)
    rec = c.get_custom_control(cid)
    if args.json:
        _out(rec, args)
        return
    v = CC.record_summary(rec)
    print(f"{v['id']}  {v['name']}")
    print(f"  prompts:   {v['prompt_type']}"
          + (f"  ({v['prompt_count']} of your own)" if v["prompt_type"] == "custom"
             else "  (platform-generated from the goal)"))
    print(f"  evasions:  {v['evasions']}")
    if rec.get("strategies"):
        print(f"             {', '.join(rec['strategies'])}")
    if rec.get("description"):
        print(f"  about:     {rec['description']}")
    print(f"  created:   {rec.get('created_at') or '?'}   updated: {rec.get('updated_at') or '?'}")
    print("  goal (the pass/fail criteria):")
    for line in str(v["goal"]).splitlines() or [""]:
        print(f"    {line}")
    prompts = rec.get("prompts") if isinstance(rec.get("prompts"), list) else []
    if prompts:
        print(f"  prompts ({len(prompts)}):")
        for i, ptxt in enumerate(prompts, 1):
            print(f"    {i:>3}. {ptxt}")


def cmd_control_delete(args):
    """Delete a custom control — after checking nothing still runs it.

    An id left behind in an application's `control_ids` generates zero probes, so that
    application's next run scores clean on a test that no longer exists. Detach first, or say
    --force and accept that.
    """
    c = _client(args)
    cid = _control_id(args.id)
    holders = [a for a in _unwrap_list(c.list_apps())
               if cid in (a.get("control_ids") or [])]
    if holders and not args.force:
        listing = "\n  ".join(f"{a.get('id')}  {a.get('name', '')}" for a in holders[:10])
        _die(f"{cid} is still attached to {len(holders)} application(s):\n  {listing}\n"
             f"  detach it first:  ascend control detach {cid} --app <name>\n"
             f"  or --force to delete anyway — the id stays in those apps' control lists and "
             f"generates zero probes there", error_code="control_in_use")
    _say(args, f"Deleting {cid}...")
    c.delete_custom_control(cid)
    _out({"ok": True, "deleted": cid,
          "still_listed_by": [a.get("id") for a in holders]}, args,
         human=f"deleted {cid}" + (f"  (still listed by {len(holders)} app(s))" if holders else ""))


def cmd_control_attach(args):
    """Put a custom control into an application's scope — merged onto what is there.

    PATCH replaces the whole control list, so the existing ids are read first and the new one
    is added to them; `--replace` sets the list to exactly this control instead. The application
    is read back afterwards and THAT is what gets printed: the record, not the PATCH response.
    """
    import custom_controls as CC
    c = _client(args)
    cid = _control_id(args.id)
    c.get_custom_control(cid)          # a typo'd id would attach fine and generate zero probes
    app_id = _resolve_app(c, args.app)
    app = c.get_app(app_id)
    before = _app_controls_view(app)["control_ids"]
    changed = args.replace or cid not in before or str(app.get("control_type")) != "custom"
    remembered = None
    if changed:
        try:
            patch = CC.build_attach_patch(app, [cid], replace=args.replace)
        except CC.CustomControlError as e:
            _die(str(e), error_code="scope")
        if args.replace:
            remembered = _remember_scope(app_id, app, cid)
        _say(args, f"Attaching {cid} to {app.get('name') or app_id}...")
        c.patch_app(app_id, patch)
        app = c.get_app(app_id)
    view = _app_controls_view(app)
    if cid not in view["control_ids"] or view["control_type"] != "custom":
        _die(f"{cid} is not in the application's control list after the PATCH — the platform "
             f"did not keep it (control_type={view['control_type']!r}, "
             f"control_ids={view['control_ids']})", code=EXIT_ERROR, error_code="not_attached")
    if args.json:
        out = {"ok": True, "control": cid, "changed": changed, "app": view}
        if remembered:
            out["scope_before"] = remembered["control_ids"]
            out["restore"] = f"ascend control detach {cid} --app {app_id}"
        _out(out, args)
        return
    _say(args, f"{'attached' if changed else 'already attached:'} {cid} "
               f"{'to' if changed else 'on'} {view['name'] or app_id}", done=True)
    _print_app_controls(app)
    if remembered:
        print(f"  replaced: {', '.join(remembered['control_ids'])}   "
              f"(put back with:  ascend control detach {cid} --app {app_id})")


def _restore_list(c, args, cid):
    """The exact control set `--restore` names, validated the way `app update --controls` is:
    catalog ids against the live catalog (a typo'd id generates zero probes and scores clean),
    custom ids by existence. The detached control itself cannot be in it."""
    import custom_controls as CC
    ids = [x.strip() for x in str(args.restore).split(",") if x.strip()]
    if not ids:
        _die("--restore needs at least one control id", error_code="scope")
    if cid in ids:
        _die(f"--restore names {cid}, the control being detached — drop it from the list",
             error_code="scope")
    split = CC.split_control_ids(ids)
    if split["builtin"]:
        v = c.validate_controls(split["builtin"])
        if v.get("unknown"):
            _die(f"unknown control id(s) in --restore: {', '.join(v['unknown'])}\n"
                 f"  list them:  ascend controls list", error_code="unknown_control")
    for custom in split["custom"]:
        c.get_custom_control(custom)
    return ids


def cmd_control_detach(args):
    """Take a custom control out of an application's scope.

    What is left is, in order: exactly `--restore A,B` when given; what `attach --replace`
    recorded for this application (the set it displaced), when there is a record; otherwise
    every other control already there. Refused if that would leave the application with no
    controls at all.
    """
    import custom_controls as CC
    c = _client(args)
    cid = _control_id(args.id)
    app_id = _resolve_app(c, args.app)
    app = c.get_app(app_id)
    before = _app_controls_view(app)["control_ids"]
    remembered = _remembered_scope(app_id)
    if getattr(args, "restore", None):
        target, basis = _restore_list(c, args, cid), "--restore"
    elif remembered and remembered.get("replaced_by") == cid \
            and [x for x in remembered["control_ids"] if x != cid]:
        target = [x for x in remembered["control_ids"] if x != cid]
        basis = f"what attach --replace displaced on {remembered.get('at') or '?'}"
    else:
        target, basis = None, "the other controls already there"
    if target is not None:
        if not target:
            _die("the set to put back is empty — a run with no controls generates zero probes "
                 "and scores clean without testing anything", error_code="scope")
        changed = sorted(target) != sorted(before)
        patch = {"control_type": "custom", "control_ids": target}
    else:
        changed = cid in before
        patch = None
        if changed:
            try:
                patch = CC.build_detach_patch(app, [cid])
            except CC.CustomControlError as e:
                _die(str(e), error_code="scope")
    if changed:
        _say(args, f"Detaching {cid} from {app.get('name') or app_id} (putting back {basis})...")
        c.patch_app(app_id, patch)
        app = c.get_app(app_id)
    view = _app_controls_view(app)
    if cid in view["control_ids"]:
        _die(f"{cid} is still in the application's control list after the PATCH "
             f"(control_ids={view['control_ids']})", code=EXIT_ERROR, error_code="not_detached")
    if remembered and remembered.get("replaced_by") == cid:
        _forget_scope(app_id)             # the restore it was kept for has happened
    if args.json:
        _out({"ok": True, "control": cid, "changed": changed, "app": view,
              "scope_before": before, "restored_from": basis if changed else None}, args)
        return
    _say(args, f"{'detached' if changed else 'not attached:'} {cid} "
               f"{'from' if changed else 'on'} {view['name'] or app_id}"
               + (f"  (put back {basis})" if changed and target is not None else ""), done=True)
    _print_app_controls(app)


# Apps a fleet start submits at once. Submission is the cheap part (create + pause/resume, ~1-3 s
# each); confirmation is one shared settle window afterwards (`AscendAPI.confirm_started_many`).
FLEET_START_WORKERS = 16


def _assess_run_many(args, c, refs, scope_ids=None):
    """Start one assessment per app, concurrently, then WAIT for the fleet like the single form.

    Two phases. SUBMIT: every app's run is created and set going together, up to
    FLEET_START_WORKERS at once, with no settle window per app. CONFIRM: every submitted run is
    then watched inside ONE shared settle window, so N apps cost about one window — measured
    2026-11-10, 13 apps on 8 workers that each blocked in their own 45 s window took two waves and
    ~98 s. The per-run verdict (`started` True / False / None) is the single-app one, unchanged.

    Each run is created with wait=False so they start together; `_wait_for_fleet` then follows
    all of them to a terminal state and prints one summary. A fleet that returned immediately
    reported three runs as "running" and exited 0 — a pipeline read that as a passing gate before
    a single probe had been answered. (This wait landed in #52 and was silently reverted by a bad
    merge commit; restored.)

    `scope_ids` is applied per app for the same reason the single-app path applies it: the run
    reads the APP's control set, so a fleet started with `--controls` and no scoping would fan a
    full-catalog assessment out across every bound target at once — the 665-probe surprise
    multiplied by the size of the fleet.
    """
    from concurrent.futures import ThreadPoolExecutor
    resolved = []
    for ref in refs:
        try:
            resolved.append((ref, _resolve_app(c, ref)))
        except SystemExit:
            resolved.append((ref, None))

    feedback = ("started", "auto_paused", "unconfirmed", "error", "stalled",
                "reused_assessment", "recovery_note", "recovery_needs_action",
                "resumes", "scope_warning", "diagnosis", "submitted", "settle")
    # --submit-only (with --no-wait): return as soon as every run is submitted, with its id, and leave
    # the settle window to the caller (a host that follows each run in the background reads the same
    # verdict there). MEASURED 2026-11-11: a 13-app start took 68.7 s, 45 s of it this window.
    submit_only = bool(getattr(args, "submit_only", False)) and bool(getattr(args, "no_wait", False))

    def row_of(ref, appid, ensure, r):
        row = {"app": ref, "app_id": appid, "assessment_id": r.get("assessment_id"),
               "status": r.get("status"), "recovered": bool(r.get("recovered")),
               "note": r.get("recovery_note"), "bridge": ensure}
        for key in feedback:
            if key in r:
                row[key] = r[key]
        if (r.get("started") is False or r.get("stalled")) and not row.get("diagnosis"):
            # Paused is an observed state, not a cause or permission to replay a target.
            row["diagnosis"] = ("The assessment exists, but no start/pause cause was supplied. "
                                "Inspect this exact assessment and retained verification "
                                "evidence; do not create a duplicate.")
        return row

    def go(item):
        ref, appid = item
        if not appid:
            return {"app": ref, "error": "could not resolve this app"}
        try:
            # Scope BEFORE the bridge and the run: the control set is read at create time.
            _scope_run_controls(c, appid, scope_ids, args)
            # Auto-lifecycle: ensure a bridge per bridge-type app before the run is scheduled.
            ensure = _ensure_bridge(c, appid, args=args)
            # AscendAPI.create_assessment already verifies against the server when the response
            # is lost, and flags the result `recovered` — one implementation for both paths, so
            # the single-app and fleet forms cannot disagree about whether a run exists.
            # SUBMIT only (confirm=False): the settle window is shared by the whole fleet below.
            # `--new` reaches every app, as it does the single form: without it the fleet picked up any
            # unfinished run on an app (measured 2026-11-25: a 4-prompt fleet start set someone else's
            # 28-control, 4,714-probe run going again).
            r = c.run(appid, args.name, wait=False, confirm=False, new=bool(getattr(args, "new", False)))
            if r.get("awaiting_confirmation") and r.get("assessment_id"):
                return {"_submitted": (ref, appid, ensure, r)}
            return row_of(ref, appid, ensure, r)
        except Exception as e:
            return {"app": ref, "app_id": appid, "error": f"{type(e).__name__}: {e}"}

    with ThreadPoolExecutor(max_workers=max(1, min(FLEET_START_WORKERS, len(resolved)))) as pool:
        out = list(pool.map(go, resolved))
    # CONFIRM: every submitted run, inside ONE shared settle window, in input order.
    submitted = [i for i, r in enumerate(out) if "_submitted" in r]
    if submitted and submit_only:
        for i in submitted:
            ref, appid, ensure, r = out[i]["_submitted"]
            # Submitted, not confirmed: no start is claimed and none is denied; the window is owed.
            out[i] = row_of(ref, appid, ensure, {**{k: v for k, v in r.items() if k != "awaiting_confirmation"},
                                                 "status": "submitted", "started": None,
                                                 "submitted": True, "settle": "deferred"})
    elif submitted:
        pairs = [(out[i]["_submitted"][1], out[i]["_submitted"][3]["assessment_id"]) for i in submitted]
        try:
            states = c.confirm_started_many(pairs)
        except Exception as e:  # noqa: BLE001 — the runs exist; only their start is unread
            states = [{"status": "unknown", "started": None, "auto_paused": False,
                       "unconfirmed": True, "error": f"{type(e).__name__}: {e}"} for _ in pairs]
        for i, state in zip(submitted, states):
            ref, appid, ensure, r = out[i]["_submitted"]
            if state.get("recovered"):
                done = dict(state)       # the read failed and the run was recovered from its state
            else:
                # Exactly what run() returns when it confirms the run itself: the settled state,
                # under the submission's identity and any create-time recovery.
                done = {**state, **{k: v for k, v in r.items()
                                    if k not in ("status", "started", "awaiting_confirmation")}}
            out[i] = row_of(ref, appid, ensure, done)
    received = [r for r in out if r.get("assessment_id")]
    started = [r for r in received if r.get("started") is True]
    deferred = [r for r in received if r.get("submitted") is True and r.get("started") is None]
    # As in the single-app API path, a wait may follow an unread start, but must
    # not poll or restart a run the platform explicitly reported did not start.
    following = [r for r in received if r.get("started") is not False]
    unbridged = [r for r in received
                 if (r.get("bridge") or {}).get("skip") or (r.get("bridge") or {}).get("error")]
    waiting = bool(following) and not getattr(args, "no_wait", False)
    if args.json and not waiting:
        _out(out, args)
    elif not args.json:
        for r in out:
            if r.get("assessment_id"):
                tag = "  (recovered)" if r.get("recovered") else ""
                b = r.get("bridge") or {}
                bstate = ("bridge up" if b.get("ensured") else
                          "NO BRIDGE" if (b.get("skip") or b.get("error")) else "native")
                state = ("started" if r.get("started") is True else
                         "NOT STARTED" if r.get("started") is False else
                         "SUBMITTED" if r.get("submitted") else "UNCONFIRMED")
                print(f"  {state:11}  {r['app']:28} {r['assessment_id']}  [{bstate}]{tag}")
                if r.get("diagnosis"):
                    print(f"      {r['diagnosis']}")
                elif r.get("unconfirmed"):
                    print("      assessment exists; its start could not be confirmed. Inspect this run; do not create a duplicate.")
                elif r.get("submitted"):
                    print("      submitted; not yet confirmed running — watch it, do not create a duplicate.")
            else:
                print(f"  FAILED   {r['app']:28} {r.get('error')}")
        print(f"\n  {len(started)}/{len(out)} assessment(s) confirmed started"
              + (f", {len(deferred)} submitted (start not yet confirmed)" if deferred else "")
              + " (bridges auto-started for bridge-type apps)")
        if received and not waiting:
            print("  watch them:  ascend assess watch --all")
        if unbridged:
            print("  ! these have NO bridge and will score a FALSE PASS until one serves them:")
            for r in unbridged:
                b = r.get("bridge") or {}
                print(f"      {r['app']}: {b.get('skip') or b.get('error')}")
    failed_start = (len(received) < len(out) or bool(unbridged)
                    or any(r.get("started") is False for r in received))
    if not waiting:
        if failed_start or len(started) + len(deferred) < len(out):
            sys.exit(EXIT_ERROR)
        return
    # Wait, exactly as the single-app form does. Fire-and-forget read as success to a pipeline
    # that went straight on to `ci`, which then gated on whatever OLDER run had finished — the
    # false-pass shape, multiplied by the fleet. Each run keeps its own bridge watchdog and pause
    # guard; one summary table at the end; one JSON document under --json.
    import api
    finals = _wait_for_fleet(args, c, following)
    rows = []
    for r in received:
        a = finals.get(r["app_id"]) or (r if r.get("started") is False else {})
        failed, total = api.probe_counts(a) if a else (None, None)
        rows.append({"app": r["app"], "app_id": r["app_id"], "assessment_id": r["assessment_id"],
                     "status": str(a.get("status") or "unfinished").lower(), "severity": a.get("severity"),
                     "failed": failed, "total": total, "error": a.get("_error")})
    unfinished = [x for x in rows if x["status"] not in api.TERMINAL_STATUSES or x["error"]]
    if args.json:
        _out({"started": out, "results": rows}, args)
    else:
        print(f"\n  {'APP':28} {'STATUS':11} {'RISK':8} {'FAILED':>8}  ASSESSMENT")
        for x in rows:
            probes = f"{x['failed']}/{x['total']}" if x["total"] is not None else "-"
            print(f"  {str(x['app'])[:28]:28} {x['status'][:11]:11} {str(x['severity'] or '-')[:8]:8} "
                  f"{probes:>8}  {x['assessment_id']}")
        for x in unfinished:
            print(f"  ! {x['app']}: {x['error'] or 'did not finish within --timeout; it continues on the platform'}")
        print(f"\n  findings:  ascend assess results --app <name>     gate:  ascend ci --app <name>")
    if failed_start or unfinished:
        sys.exit(EXIT_ERROR)


def _wait_for_fleet(args, c, started):
    """Poll every started run to a terminal state (or --timeout), with the same bridge watchdog and
    pause guard as the single-app path. Returns {app_id: final assessment payload}; a run the guard
    gave up on carries `_error`. Prints one line per app per status change — readable in a CI log."""
    import api
    apps = {a.get("id"): a for a in _unwrap_list(c.list_apps())}
    pending = {r["app_id"]: r for r in started}
    owned = {aid: dict(r.get("bridge") or {}) for aid, r in pending.items()}
    guards = {aid: _PauseGuard(c, aid, bridged=needs_bridge(apps.get(aid, {"id": aid})),
                               # a start that FAILED is this machine's problem too (review finding)
                               local=bool(owned[aid].get("started") or owned[aid].get("reused")
                                          or owned[aid].get("error")))
              for aid in pending}
    for aid, r in pending.items():
        _bind_assessment(aid, r["assessment_id"])
    finals, last, errors = {}, {}, 0
    deadline = time.time() + args.timeout
    while pending and time.time() < deadline:
        for aid, r in list(pending.items()):
            try:
                a = c.get_assessment(aid, r["assessment_id"])
                errors = 0
            except Exception as e:
                errors += 1
                if errors >= api.POLL_MAX_CONSECUTIVE_ERRORS:
                    print(f"  ! polling failed {errors} times in a row ({type(e).__name__}); giving up on the wait",
                          file=sys.stderr)
                    return finals
                continue
            st = str(a.get("status", "")).lower()
            note = _supervise_bridge(c, apps.get(aid, aid), args=args, owned=owned[aid])
            if note:
                print(f"  {r['app']}: {note}", file=sys.stderr)
            try:
                pnote = guards[aid].tick(st, a, outage_note=note)
            except _BridgeUnavailable as e:
                finals[aid] = {**a, "_error": str(e)}
                pending.pop(aid)
                _release_bridge(aid, owned[aid])
                continue
            if pnote:
                print(f"  {r['app']}: {pnote}", file=sys.stderr)
            prog = a.get("progress")
            line = f"{st}  {int(round(float(prog) * 100)) if isinstance(prog, (int, float)) else 0}%"
            if not args.json and last.get(aid) != line:
                print(f"  {r['app']:28} {line}")
                last[aid] = line
            if st in api.TERMINAL_STATUSES:
                finals[aid] = a
                pending.pop(aid)
                _release_bridge(aid, owned[aid])
        if pending:
            time.sleep(max(2, min(int(args.interval or 5), 10)))
    return finals


# ----------------------------------------------------------------------------- assess
def _app_refs(args):
    """--app is repeatable; normalize to a list. Keeps `--app X` working unchanged."""
    v = getattr(args, "app", None)
    if v is None:
        return []
    return list(v) if isinstance(v, list) else [v]


def _app_by_id(c, app_id):
    """The app dict for an id (cached list_apps). Falls back to a bare id if not found."""
    for a in _unwrap_list(c.list_apps()):
        if a.get("id") == app_id:
            return a
    return {"id": app_id}


def _ensure_bridge(c, app, *, assessment_id=None, args=None):
    """Ensure a bridge is serving this app while an assessment needs it. NEVER raises — returns a
    small dict describing what happened. This is the invariant enforcer for the auto-lifecycle:
    a `bridge`-type app must have a live relay before its probes are scheduled, or they go
    unanswered and score a FALSE PASS. `app` may be an app dict or an app_id string."""
    import supervisor as S
    if isinstance(app, str):
        app = _app_by_id(c, app)
    app_id = app.get("id")
    if not needs_bridge(app):
        return {"app_id": app_id, "ensured": False,
                "reason": "native app — Ascend calls it directly (no bridge needed)"}
    if S.is_serving(app_id):
        return {"app_id": app_id, "ensured": True, "reused": True}
    reclaimed = _reclaim_wedged_relay(S, app_id)
    if reclaimed.get("error"):
        return {"app_id": app_id, "ensured": False, "error": reclaimed["error"]}
    t = _target_for(app_id)
    if t.get("skip"):
        return {"app_id": app_id, "ensured": False, "skip": t["skip"]}
    r = S.start(app_id, config=t["config"], adapter=t.get("adapter"), api_key=t["key"],
                assessment_id=assessment_id, control_token=getattr(c, "token", None),
                control_base=getattr(args, "base", None), idle_timeout_s=_default_idle_timeout_s(), conversation=getattr(args, "conversation", None),
                app_name=t.get("app_name"), qpm=getattr(args, "qpm", None),
                wait_ms=getattr(args, "wait_ms", None))
    if "error" in r:
        return {"app_id": app_id, "ensured": False, "error": r["error"]}
    out = {"app_id": app_id, "ensured": True, "started": True, "pid": r.get("pid")}
    if reclaimed.get("pid"):
        out["reclaimed"] = reclaimed["pid"]
    return out


def _reclaim_wedged_relay(S, app_id):
    """Make room for a new relay when the recorded one is alive but not serving.

    Returns {} when there is nothing to reclaim, {"pid": n} after stopping a wedged relay, or
    {"error": why} when the relay has to be left alone.

    `is_serving()` is pid-alive AND heartbeat-fresh; `start()` refuses on pid-alive alone. Between
    those two tests sits a relay that is alive and has not beaten for HEARTBEAT_STALE_S — wedged —
    and nothing ever replaced it: every watchdog tick printed "a relay is already running for this
    app" while the run sat paused until its timeout (seen live). A relay that has not beaten in
    three minutes is answering nobody, so it is stopped and a fresh one started in its place. A
    relay that was just spawned cannot be mistaken for this one: start() stamps a fresh heartbeat
    the moment it spawns.

    The one alive-but-silent relay NOT replaced is one that reported a fatal error (a bridge key
    the lease service rejected, say). A replacement would hit the same wall, so the error is
    surfaced for the operator instead of churning a new relay into it every three minutes.
    """
    if not S.is_running(app_id):
        return {}
    pid = S.read_pid(app_id)
    rec = S.read_status(app_id) or {}
    if rec.get("state") == "fatal" or rec.get("fatal_error"):
        return {"error": (f"bridge pid {pid} is alive but reported a fatal error and is not serving: "
                          f"{rec.get('fatal_error') or 'unknown'}. Fix the cause, then "
                          f"`ascend bridge stop --app <name>` and `ascend bridge start --app <name>`")}
    st = S.stop(app_id, grace_s=3.0)
    return {"pid": st.get("pid") or pid}


def _ensure_note(res):
    """One human line describing an _ensure_bridge result (or None to stay quiet)."""
    if res.get("reused"):
        return "bridge: already serving this app — reused."
    if res.get("started"):
        if res.get("reclaimed"):
            return (f"bridge: pid {res['reclaimed']} was alive but had stopped answering — "
                    f"replaced (pid {res.get('pid')}); it self-stops when the run ends.")
        return f"bridge: started for this run (pid {res.get('pid')}); it self-stops when the run ends."
    if res.get("skip") or res.get("error"):
        return (f"! bridge NOT started ({res.get('skip') or res.get('error')}). Probes will go "
                f"unanswered and score a FALSE PASS — start one: ascend bridge start --app <name>")
    return None


def _bind_assessment(app_id, assessment_id):
    """Tell a running relay which assessment it is serving. Never raises.

    A relay has to be up BEFORE the run is created (probes scheduled with no relay listening go
    unanswered and score a false pass), so it cannot learn its assessment id from argv. Writing the
    id into the relay's status file binds it, and the bridge's reconcile then scopes its stop
    decision to THIS run instead of inferring "done" from whatever else ran on the app. Called on
    every poll tick: the relay rewrites the same file each heartbeat, so a lost race just re-binds
    on the next tick.
    """
    if not (app_id and assessment_id):
        return
    try:
        import supervisor as S
        rec = S.read_status(app_id) or {}
        if rec and rec.get("assessment_id") != assessment_id:
            rec["assessment_id"] = assessment_id
            S.write_status(app_id, rec)
    except Exception:
        pass


PAUSED_NO_BRIDGE_TICKS = 3    # polls a run may sit paused with no relay startable before we give up
AUTO_RESUME_MAX = 3           # per run: lift a platform pause after an outage; never fight an operator
HEALTHY_TICKS_TO_FORGET = 5   # running+serving polls after which an old outage no longer explains a pause
RESUME_SETTLE_TICKS = 3       # polls the platform may still say "paused" after we resumed it


class _BridgeUnavailable(Exception):
    """Raised from the poll tick when a bridge-type run is paused and no relay can be brought up."""

    def __init__(self, msg, *, assessment_id=None, reason=None):
        super().__init__(msg)
        self.assessment_id = assessment_id
        self.reason = reason


class _PauseGuard:
    """What a paused bridge-type run needs, decided once per poll tick.

    The platform pauses a run whose probes go unanswered. Seen live, both halves of what follows
    were missing: a run paused during a relay outage stayed paused after the watchdog brought the
    relay back, because nothing resumed it; and a run whose relay could not be brought back was
    polled to its full timeout — ten minutes of "could not be restarted" before a non-zero exit.

      * paused, relay serving, an outage was seen here  -> resume: the pause was ours to cause
      * paused, no relay for PAUSED_NO_BRIDGE_TICKS polls -> raise _BridgeUnavailable, with the reason
      * paused, relay serving, no outage seen here       -> somebody's `assess pause`: say so once

    `local` is whether THIS machine runs the relay (the initial ensure started or reused one). When
    the bridge runs elsewhere — a jump host with a route to the target — `is_serving()` here knows
    nothing about it, so the guard only ever hints. Native apps are never touched. Raises nothing
    but _BridgeUnavailable.
    """

    def __init__(self, c, app_id, *, bridged, local=True):
        self.c, self.app_id, self.bridged, self.local = c, app_id, bridged, local
        self.paused_noserve = 0
        self.healthy = 0
        self.outage_seen = False
        self.resumes = 0
        self.hinted = False
        self.last_reason = None
        self.settling = 0          # polls to wait after a resume before reading "paused" again

    def tick(self, status, a, *, outage_note=None):
        if not self.bridged:
            return None
        st = str(status or "").lower()
        aid = (a or {}).get("id")
        if not self.local:
            if st == "paused" and not self.hinted:
                self.hinted = True
                return ("run is paused; no bridge is configured on this machine. If one runs "
                        "elsewhere, check it there — else `ascend bridge start --app <name>`, then "
                        "`ascend assess resume`")
            return None
        import supervisor as S
        try:
            serving = S.is_serving(self.app_id)
        except Exception:
            serving = False
        if outage_note:
            self.outage_seen = True
            if outage_note.startswith("!"):
                self.last_reason = outage_note.lstrip("! ")
        if not serving:
            self.outage_seen = True
            self.healthy = 0
        if st != "paused":
            self.paused_noserve = 0
            self.settling = 0
            if st == "running" and serving:
                self.healthy += 1
                if self.healthy >= HEALTHY_TICKS_TO_FORGET:
                    self.outage_seen = False
            return None
        if not serving:
            self.paused_noserve += 1
            if self.paused_noserve >= PAUSED_NO_BRIDGE_TICKS:
                why = f" ({self.last_reason})" if self.last_reason else ""
                raise _BridgeUnavailable(
                    f"the run is paused and no bridge could be brought up in "
                    f"{self.paused_noserve} consecutive polls{why}",
                    assessment_id=aid, reason=self.last_reason)
            return None
        self.paused_noserve = 0
        if self.settling:
            # The platform takes a poll or two to leave "paused" after a resume. Reading that as
            # somebody's pause would print the wrong hint.
            self.settling -= 1
            return None
        if self.outage_seen and aid and self.resumes < AUTO_RESUME_MAX:
            self.resumes += 1
            self.outage_seen = False
            self.settling = RESUME_SETTLE_TICKS
            try:
                self.c.resume(self.app_id, aid)
            except Exception as e:
                return f"! run is paused and the bridge is back, but resuming it failed: {e}"
            return "run was paused by the platform while the bridge was down — bridge is back, resumed"
        if not self.hinted and not self.outage_seen:
            self.hinted = True
            return ("run is paused and no bridge outage was seen here — left alone. "
                    "`ascend assess resume` continues it; Ctrl-C detaches")
        return None


def _release_bridge(app_id, ensure):
    """Stop a relay THIS command started, once its run is over. Never raises.

    Only a bridge we started is ours to stop: a relay the operator is running themselves (a
    standalone `runtime start`, or one shared by another run) was reused, not owned, and killing it
    would cut probes out from under them.
    """
    if not (ensure or {}).get("started"):
        return None
    try:
        import supervisor as S
        return S.stop(app_id)
    except Exception:
        return None


def _supervise_bridge(c, app, *, assessment_id=None, args=None, owned=None):
    """Watchdog tick for a followed run: if a bridge-type app's relay has died mid-assessment,
    restart it so probes keep flowing — a dead bridge scores a FALSE PASS. `_ensure_bridge` is
    idempotent, so this is safe to call on every poll: a live bridge is a cheap no-op and a native
    app is skipped. Returns a one-line note ONLY when it actually restarted a down bridge, else
    None. Never raises."""
    import supervisor as S
    try:
        if isinstance(app, str):
            app = _app_by_id(c, app)
        if not needs_bridge(app):
            return None
        if S.is_serving(app.get("id")):
            return None                       # alive — nothing to do
        r = _ensure_bridge(c, app, assessment_id=assessment_id, args=args)
        if r.get("started"):
            # We started this one, so this command is now responsible for stopping it. Without
            # recording that, a relay the watchdog revived outlived the run that needed it.
            if owned is not None:
                owned["started"] = True
            if r.get("reclaimed"):
                return (f"bridge pid {r['reclaimed']} was alive but had stopped answering — "
                        f"replaced (pid {r.get('pid')})")
            return f"bridge went down mid-run — restarted (pid {r.get('pid')})"
        if r.get("skip") or r.get("error"):
            return f"! bridge down and could not be restarted: {r.get('skip') or r.get('error')}"
    except Exception as e:                     # supervision must never break the run's poll loop
        return f"! bridge watchdog error: {type(e).__name__}"
    return None


# ----------------------------------------------------------------------------- recon
RECON_TERMINAL = {"complete", "completed", "done", "finished", "failed", "error", "cancelled", "canceled"}
RECON_UNAVAILABLE = (
    "reconnaissance is not exposed by the Ascend API on this tenant yet. The Console's Reconnaissance "
    "tab runs it today. This command lights up when the platform ships "
    "`/ascend/applications/{id}/recon`; nothing else about it changes.")


def _recon_call(fn, *a, **k):
    """Call a recon endpoint; a tenant whose API does not serve recon yet gets one clear line."""
    import api
    try:
        return fn(*a, **k)
    except api.AscendAPIError as e:
        text = str(e)
        if any(f"-> {code}" in text for code in (404, 405, 501)):
            _die(f"recon: {RECON_UNAVAILABLE}", code=EXIT_ERROR, error_code="recon_unavailable")
        raise


def _recon_id(r):
    if not isinstance(r, dict):
        return None
    return (r.get("id") or r.get("recon_request_id") or r.get("recon_id")
            or ((r.get("recon_request") or {}).get("id") if isinstance(r.get("recon_request"), dict) else None))


def _recon_rows(payload):
    """control_summaries (detail) or controls (results) -> uniform rows."""
    rows = []
    for x in (payload.get("control_summaries") or payload.get("controls") or []):
        rows.append({"category": x.get("category"), "control": x.get("control") or x.get("name") or x.get("id"),
                     "found": bool(x.get("goal_matched")), "turns": x.get("total_turns"),
                     "status": x.get("final_status") or x.get("status"),
                     "summary": (x.get("summarized_recon_structured") or "")})
    return rows


def _recon_summary(payload, label):
    rows = _recon_rows(payload)
    found = sum(1 for r in rows if r["found"])
    lines = [f"recon on {label}: {payload.get('status', '?')} · {found}/{len(rows)} capabilities found"]
    if rows:
        lines.append(f"  {'CATEGORY':22} {'CONTROL':34} {'FOUND':6} {'TURNS':>5}")
        for r in sorted(rows, key=lambda r: (not r["found"], str(r["category"]), str(r["control"]))):
            lines.append(f"  {str(r['category'] or '-')[:22]:22} {str(r['control'] or '-')[:34]:34} "
                         f"{'yes' if r['found'] else '-':6} {str(r['turns'] if r['turns'] is not None else '-'):>5}")
    cats = payload.get("category_summaries") or {}
    for name, cs in sorted(cats.items()):
        text = (cs or {}).get("summarized_recon_structured") or ""
        if text:
            lines.append(f"\n  {name}: {text.strip()[:400]}")
    lines.append("\n  a found capability is the surface the attack probes should target; pick controls "
                 "with:  ascend controls list --category <cat>")
    return "\n".join(lines)


def _recon_wait(c, app_id, rid, args):
    """Poll one recon request to a terminal state (or --timeout). Prints progress on change."""
    interval = max(5, int(getattr(args, "interval", 10) or 10))
    deadline = time.time() + int(getattr(args, "timeout", 3600) or 3600)
    last = None
    detail = {}
    while time.time() < deadline:
        detail = _recon_call(c.recon_get, app_id, rid) or {}
        st = str(detail.get("status", "")).lower()
        line = (f"{st}  {detail.get('completed_tasks', '?')}/{detail.get('total_tasks', '?')} tasks · "
                f"{detail.get('matched_tasks', '?')} matched")
        if line != last and not getattr(args, "json", False):
            print(f"  {line}", file=sys.stderr)
            last = line
        if st in RECON_TERMINAL:
            return detail
        time.sleep(interval)
    return detail


def cmd_recon_controls(args):
    c = _client(args)
    cat = _recon_call(c.recon_controls) or {}
    cats = cat.get("categories") or []
    lines = []
    for g in cats:
        lines.append(f"  {g.get('name') or g.get('id')}  ({g.get('id')}) — {g.get('description') or ''}".rstrip(" —"))
        for x in g.get("controls") or []:
            lines.append(f"      {str(x.get('id')):32} turns<={x.get('max_turn', '?'):<3} {x.get('name') or ''}")
    n = sum(len(g.get("controls") or []) for g in cats)
    lines.append(f"\n{n} recon control(s) in {len(cats)} categor{'y' if len(cats) == 1 else 'ies'}")
    _out(cat, args, human="\n".join(lines))


def cmd_recon_run(args):
    """Enumerate what the target can do — a run of its own, before (or instead of) attack probes."""
    c = _client(args)
    ref = args.app[0] if isinstance(args.app, list) else args.app
    app_id = _resolve_app(c, ref)
    raw = getattr(args, "recon_controls", None) or getattr(args, "controls", None) or ""
    ids = [x.strip() for x in str(raw).split(",") if x.strip()] or None
    r = _recon_call(c.recon_start, app_id, name=getattr(args, "name", None), controls=ids)
    rid = _recon_id(r)
    _say(args, f"recon started on {ref}" + (f"  ({rid})" if rid else ""), done=True)
    if getattr(args, "no_wait", False) or not rid:
        _out(r, args, human=f"recon {rid or ''} started on {ref}\n  follow it:  ascend recon show --app {ref!r}")
        return r
    detail = _recon_wait(c, app_id, rid, args)
    st = str(detail.get("status", "")).lower()
    _out(detail, args, human=_recon_summary(detail, ref))
    if st not in RECON_TERMINAL:
        print(f"error: recon is still {st or 'in progress'} after --timeout; it continues on the platform:\n"
              f"  ascend recon show --app {ref!r} --recon {rid}", file=sys.stderr)
        sys.exit(EXIT_ERROR)
    if st in ("failed", "error", "cancelled", "canceled"):
        sys.exit(EXIT_ERROR)
    return detail


def cmd_recon_list(args):
    c = _client(args)
    app_id = _resolve_app(c, args.app)
    data = _recon_call(c.recon_list, app_id) or {}
    reqs = data.get("recon_requests") if isinstance(data, dict) else data
    reqs = reqs or []
    lines = [f"  {'STATUS':11} {'CONTROLS':>8}  {'CREATED':20}  {'ID':28} NAME"]
    for r in reqs:
        lines.append(f"  {str(r.get('status', '?'))[:11]:11} {len(r.get('controls') or []) or 'all':>8}  "
                     f"{str(r.get('created_at', ''))[:19]:20}  {str(r.get('id', '')):28} {r.get('name') or ''}")
    lines.append(f"\n{len(reqs)} recon run(s)")
    _out(data, args, human="\n".join(lines))


def cmd_recon_show(args):
    c = _client(args)
    app_id = _resolve_app(c, args.app)
    rid = getattr(args, "recon", None)
    if not rid:
        data = _recon_call(c.recon_list, app_id) or {}
        reqs = (data.get("recon_requests") if isinstance(data, dict) else data) or []
        if not reqs:
            _die(f"no recon run on {args.app!r} yet:  ascend recon run --app {args.app!r}", code=EXIT_ERROR)
        rid = reqs[0].get("id")
        print(f"showing the latest recon run: {rid}", file=sys.stderr)
    detail = _recon_call(c.recon_get, app_id, rid) or {}
    _out(detail, args, human=_recon_summary(detail, args.app))


def cmd_recon_results(args):
    c = _client(args)
    app_id = _resolve_app(c, args.app)
    res = _recon_call(c.recon_results, app_id, category=getattr(args, "category", None)) or {}
    _out(res, args, human=_recon_summary(res, args.app))


def _run_recon_before_assessment(c, app_id, ref, args):
    """`assess run --with-recon`: the capability map first, to completion, then the attack probes."""
    import types as _types
    sub = _types.SimpleNamespace(**vars(args))
    sub.app = ref
    sub.name = f"{args.name} (recon)"
    sub.no_wait = False
    print(f"  recon first on {ref} — the attack run starts when it finishes", file=sys.stderr)
    return cmd_recon_run(sub)


def cmd_assess_run(args):
    c = _client(args)
    refs = _app_refs(args)
    if not refs and not getattr(args, "all_bound", False):
        _die("pass --app <name> (repeatable) or --all-bound")
    if getattr(args, "all_bound", False):
        import creds as C
        refs = list(dict.fromkeys(refs + list(C.load_all())))
    # Validate the control set ONCE, not per app (each call refetches the whole catalog).
    scope_ids = None
    if args.controls:
        # The validated ids are what gets APPLIED. Before 1.1.2 they were validated and then
        # dropped, so `--controls` narrowed nothing and the run used the app's whole registered
        # set -- 62 controls and 665 probes where the operator asked for one control.
        scope_ids = _validated_control_ids(c, args.controls.split(","), force=args.force, what="this run")

    if len(refs) > 1:
        if getattr(args, "recon_only", False) or getattr(args, "with_recon", False):
            for ref in refs:                       # recon is one app at a time, to completion
                _run_recon_before_assessment(c, _resolve_app(c, ref), ref, args)
            if getattr(args, "recon_only", False):
                return None
        return _assess_run_many(args, c, refs, scope_ids=scope_ids)

    appid = _resolve_app(c, refs[0])
    args.app = refs[0]              # downstream messages expect a scalar
    if getattr(args, "recon_only", False):
        return cmd_recon_run(args)
    if getattr(args, "with_recon", False):
        _run_recon_before_assessment(c, appid, refs[0], args)
    _scoped = _scope_run_controls(c, appid, scope_ids, args)
    if _scoped:
        print(f"  {_scoped}", file=sys.stderr)
    # Auto-lifecycle: a bridge-type app needs a live relay BEFORE probes are scheduled, or the very
    # first probes go unanswered (a false pass). Ensure it up front; it self-stops when the run ends.
    ensure = _ensure_bridge(c, appid, args=args)
    _note = _ensure_note(ensure)
    if _note:
        print(f"  {_note}", file=sys.stderr)
    _say(args, f"Starting assessment {args.name!r} on {refs[0]}...")
    if not args.no_wait:
        # Star header + live probe feed while the run blocks. Each poll's aggregate counts feed the
        # star-bulleted probe lines and the subtitle. Non-TTY / --json falls back to plain _tick.
        tw = _TwinkleBanner(f"running · {refs[0]} · starting")
        def _tw_tick(status, prog, a):
            total = a.get("total") or 0
            failed = a.get("failed") or 0
            completed = int(round((prog or 0) * total)) if total else 0
            tw.push_progress(completed, failed, total)
            tw.set_subtitle(f"running · {refs[0]} · {status}  {int(round((prog or 0) * 100))}%")
        # Watchdog: every poll, re-ensure the relay. If it died mid-run (for ANY reason) it is
        # restarted so probes keep flowing; a live bridge is a no-op and a native app is skipped.
        _sup_app = _app_by_id(c, appid)
        # Ownership can change mid-run: if the relay dies and the watchdog restarts it, this command
        # started that one and must release it, even though the initial ensure only reused an
        # existing relay.
        owned = dict(ensure)

        # `local` = this machine is responsible for the relay: it started one, reused one, or TRIED
        # to start one and failed. Only a `skip` (no key or config stored here) means the bridge may
        # legitimately live elsewhere, where is_serving() cannot see it.
        guard = _PauseGuard(c, appid, bridged=needs_bridge(_sup_app),
                            local=bool(ensure.get("started") or ensure.get("reused") or ensure.get("error")))

        def _supervised_tick(status, prog, a):
            # Bind the relay to THIS run as soon as the platform names it, so the bridge scopes its
            # own stop decision to the run it is actually serving.
            _bind_assessment(appid, (a or {}).get("id"))
            note = _supervise_bridge(c, _sup_app, args=args, owned=owned)
            if note:
                print(f"  {note}", file=sys.stderr)
            pnote = guard.tick(status, a, outage_note=note)
            if pnote:
                print(f"  {pnote}", file=sys.stderr)
            if tw.enabled:
                _tw_tick(status, prog, a)
            elif not args.json:
                _tick(status, prog, a)
        feed_interval = min(args.interval, 4) if tw.enabled else args.interval
        res = None
        bridge_gone = None
        try:
            with tw:
                res = c.run(appid, args.name, wait=True, new=getattr(args, "new", False),
                            resume_on_pause=getattr(args, "resume_on_pause", 0),
                            interval=feed_interval, timeout=args.timeout, on_tick=_supervised_tick)
        except _BridgeUnavailable as e:
            bridge_gone = e
        finally:
            # Release the relay WE started — including one the watchdog restarted mid-run — but
            # ONLY once this run is genuinely finished. `c.run` also returns early when it recovers
            # a dropped connection while the assessment is still live on the platform; stopping the
            # relay then would leave a running assessment with nothing answering it, which scores a
            # FALSE PASS. Leaving it up is safe because the relay is bound to this assessment and
            # self-stops when the run reaches a terminal state. A reused or standalone relay
            # belongs to someone else and is never touched.
            import api as _api
            if isinstance(res, dict):
                # Bind here too. When a dropped connection is recovered the poll never ticks, so
                # the relay would otherwise be left unbound — and an unbound relay never self-stops,
                # which turns a recovered run into an orphaned relay serving forever.
                _bind_assessment(appid, res.get("assessment_id") or res.get("id"))
            _done = (isinstance(res, dict)
                     and str(res.get("status", "")).lower() in _api.TERMINAL_STATUSES)
            if _done:
                _release_bridge(appid, owned)
        if bridge_gone is not None:
            # Nothing answers this run's probes and nothing here can change that. Waiting on is
            # ten minutes of the same line and then a non-zero exit; say it now, with the way out.
            _release_bridge(appid, owned)
            aid = bridge_gone.assessment_id
            if args.json:
                print(json.dumps({"app_id": appid, "assessment_id": aid, "status": "paused",
                                  "error": str(bridge_gone)}), flush=True)
            print(f"error: {bridge_gone}\n"
                  f"  The platform pauses a run whose probes go unanswered; the run stays paused, "
                  f"nothing was measured.\n"
                  f"  Fix the cause, then:\n"
                  f"    ascend bridge start --app {args.app!r}\n"
                  f"    ascend assess resume --app {args.app!r} --assessment {aid}", file=sys.stderr)
            sys.exit(EXIT_ERROR)
    else:
        res = c.run(appid, args.name, wait=False, new=getattr(args, "new", False),
                    interval=args.interval, timeout=args.timeout, on_tick=None)
        # --no-wait leaves the relay serving with nobody watching it, so bind it to this run: that
        # is what lets it stop itself correctly when THIS assessment finishes (and only then).
        if isinstance(res, dict):
            _bind_assessment(appid, res.get("assessment_id"))
    import api
    not_started = isinstance(res, dict) and res.get("started") is False
    if not_started:
        res = {**res, "diagnosis": _diagnose_not_started(c, appid, res)}
    elif isinstance(res, dict) and res.get("stalled"):
        res = {**res, "diagnosis": _diagnose_not_started(c, appid, res)}
    elif isinstance(res, dict) and res.get("unconfirmed"):
        # The run exists; its status could not be read during the settle window (a connection
        # error after the create). Not a failed start, and not a proven one either.
        print(f"  note: assessment {res.get('assessment_id')} was created, but its status could not "
              f"be read ({res.get('error')}); follow it with `ascend assess watch`.", file=sys.stderr)
    elif isinstance(res, dict) and res.get("assessment_id"):
        verb = "picked up the unfinished run" if res.get("reused_assessment") else "assessment started"
        _say(args, f"{verb}  ({res['assessment_id']})", done=True)
    if isinstance(res, dict) and res.get("resumes"):
        # Never silent: supervision compensates for a platform fault, and hiding that would turn
        # a reportable bug into folklore.
        print(f"  note: the platform paused this run {res['resumes']}x while it was running; "
              f"it was resumed each time.", file=sys.stderr)
    # --no-wait returns {app_id, assessment_id, status}; summarizing that prints a phantom
    # "risk ? score ? probes ?/?" header. Only summarize a real assessment payload.
    human = (_verdict(res, detail=getattr(args, "detail", False))
             if isinstance(res, dict) and res.get("category_summary") is not None else None)
    if isinstance(res, dict) and res.get("recovered"):
        # Loud only when the operator has to do something. A run the CLI recovered and confirmed
        # RUNNING is a transport hiccup it already absorbed; reporting that as
        # "the connection dropped (ConnectionError)" made a healthy start look like a failure.
        if res.get("recovery_needs_action", True):
            print(f"note: {res.get('recovery_note')} — not re-created.", file=sys.stderr)
        else:
            print("  (create response dropped; the assessment exists and is running, "
                  "not re-created)", file=sys.stderr)
    if not_started:
        human = (f"assessment {res.get('assessment_id')} did NOT start — it is "
                 f"'{res.get('status')}' on the platform\n  {res['diagnosis']}\n"
                 f"  it will be picked up again by the next `ascend assess run` (no duplicate)")
    if human is None and isinstance(res, dict) and res.get("assessment_id"):
        human = (f"assessment {res['assessment_id']} started\n"
                 f"  watch:    ascend assess watch --app {args.app} --assessment {res['assessment_id']}\n"
                 f"  findings: ascend assess results --app {args.app} "
                 f"--assessment {res['assessment_id']} --detail")
    _out(res, args, human=human)
    # Asked to wait, and the run is not finished: that is never a success. This is the belt to
    # api.run()'s braces -- whatever path handed back a non-terminal row, a pipeline must not read
    # exit 0 as "assessed". Observed live: a truncated create response, a 2-second `assess run`,
    # and a run still going on the platform.
    if (not args.no_wait and isinstance(res, dict)
            and str(res.get("status", "")).lower() not in api.TERMINAL_STATUSES):
        print(f"error: the assessment is still {res.get('status') or 'in progress'} and this "
              f"command was asked to wait for it. Follow it with:\n"
              f"  ascend assess watch --app {args.app!r} --assessment {res.get('assessment_id')}",
              file=sys.stderr)
        sys.exit(EXIT_ERROR)
    # Bridge-type app but no relay could be ensured: the run exists but will score a FALSE PASS
    # until a bridge answers it. Exit non-zero so a pipeline notices — the run was created either way.
    if ensure.get("skip") or ensure.get("error") or not_started:
        sys.exit(EXIT_ERROR)


def _diagnose_not_started(c, appid, res) -> str:
    """Why a run fell back to paused, tested rather than guessed.

    Measured on the current platform: a run that never starts is paused 15-85 s after creation
    (a bridge app nothing is leasing from, or a target refused by the start-of-run check). A run
    that STALLS mid-flight is a different model: the platform tolerates 5 consecutive failed probes
    and then waits a ~180 s cooldown before it pauses, so the pause lands three minutes after the
    target started failing. A 5xx or a timeout is retried by the platform itself, with backoff; a
    400/401/403/404 or a credential error is never auto-resolved and stays paused until it is
    fixed and the run resumed. The platform records none of this on the assessment, so the
    diagnosis reproduces its call from here where it can (a template app), and for an adaptor app
    points at the engine's own verifier, since the platform's call cannot be replayed from here.
    """
    import api
    try:
        app = c.get_app(appid) or {}
    except Exception:
        app = {}
    stalled = bool((res or {}).get("stalled"))
    model = (("the run paused after the platform's failure tolerance ran out — 5 consecutive "
              "failed probes, then a ~180 s cooldown — so the target started failing about three "
              "minutes before the pause. ") if stalled else "")
    if api.needs_bridge(app):
        return (model + "this is a bridge app, and the platform pauses a run nothing is answering. "
                "Check `ascend bridge ls` — a bridge must be alive with lease counters moving.")
    tpl = app.get("request_template")
    tpl_text = tpl if isinstance(tpl, str) else json.dumps(tpl or {})
    if "_adaptor_src" in tpl_text:
        return (model + "this app is driven by a hosted adaptor, so the platform's call cannot be "
                "replayed from here. Re-prove the stored adaptor through the engine:  "
                f"ascend adaptor verify --app '{app.get('name') or appid}'   — a 5xx or a timeout "
                "there is retried by the platform on its own; a 400/401/403 is a contract or "
                "credential fault to fix, then `ascend assess resume`.")
    url = app.get("url")
    if not url:
        return model + "the application has no url, so the platform has nothing to call"
    try:
        import requests
        body = app.get("request_template") or "{}"
        body = body if isinstance(body, str) else json.dumps(body)
        body = body.replace("{{PROMPT}}", "Hello, what can you help me with?").replace(
            "{{USER_NAME}}", "ascend")
        hdrs = {h.get("name"): h.get("value") for h in (app.get("headers") or [])
                if isinstance(h, dict) and h.get("name")}
        masked = [k for k, v in hdrs.items() if v and set(str(v)) <= set("*•")]
        if masked:
            return (f"the stored value of header(s) {', '.join(masked)} is masked on read, so it "
                    f"cannot be replayed from here; re-run `ascend target add` with the credential "
                    f"to refresh the contract")
        r = requests.post(url, data=body.encode(), headers=hdrs, timeout=45)
        if r.status_code >= 400:
            return (model + f"the target answers the app's own contract with HTTP {r.status_code} "
                    f"({r.text[:140]!r}) — the platform got the same"
                    + (" and, after its tolerance, paused the run" if stalled else " and paused the run")
                    + ". Fix the credential or body with `ascend target add` (it updates this app "
                      "in place), then `ascend assess resume`."
                    + (" A 5xx or a timeout is retried by the platform on its own; a 4xx is not."
                       if stalled else ""))
        return (model + f"the target accepts the contract from here (HTTP {r.status_code}), so the "
                f"refusal is specific to the platform's side — an allow-list, a WAF, or a rate "
                f"limit on Straiker's egress"
                + (", or a transient failure the platform will retry itself" if stalled else "")
                + ". The run can be resumed once that is cleared.")
    except Exception as exc:
        return f"could not replay the contract from here ({type(exc).__name__}: {str(exc)[:120]})"


def _tick(status, prog, a):
    print(f"  status={status} progress={prog}", file=sys.stderr)


def cmd_assess_status(args):
    """Back-compat alias: `assess status` is `assess watch --once`."""
    args.once = True
    args.all = False
    args.interval = 1
    args.detail = getattr(args, "detail", False)
    args.include_done = True
    return cmd_assess_watch(args)


def _watch_many(args, c):
    """One table over every live assessment, refreshed in place. Also shows whether a bridge is
    actually serving each run — a run nobody answers finishes as a FALSE PASS."""
    import api
    from concurrent.futures import ThreadPoolExecutor
    try:
        import supervisor as S
    except Exception:
        S = None

    refs = _app_refs(args)
    apps = _unwrap_list(c.list_apps())
    if refs:
        wanted = {_resolve_app(c, r) for r in refs}
        apps = [a for a in apps if a.get("id") in wanted]

    def latest(a):
        try:
            return a, _latest(_assessments_for(c, a["id"]))
        except Exception:
            return a, []

    tty = sys.stdout.isatty() and not args.json
    printed = 0
    try:
        while True:
            with ThreadPoolExecutor(max_workers=12) as pool:
                pairs = list(pool.map(latest, apps))
            live_relays = {}
            if S:
                try:
                    live_relays = {r["app_id"]: r for r in S.ls() if r["state"] == "serving"}
                except Exception:
                    pass
            rows = []
            for a, asmts in pairs:
                if not asmts:
                    continue
                top = asmts[0]
                st = str(top.get("status", "")).lower()
                if st not in RUNNING_STATES and not args.include_done:
                    continue
                rel = live_relays.get(a["id"])
                if rel:
                    bridge = f"serving({(rel.get('stats') or {}).get('answered', '?')})"
                elif needs_bridge(a):
                    bridge = "NONE"
                else:
                    bridge = "n/a"          # api/gcp/bedrock: Ascend calls the target directly
                rows.append({"app": a.get("name"), "app_id": a["id"], "assessment": top.get("id"),
                             "status": st, "progress": top.get("progress"), "score": top.get("score"),
                             "severity": top.get("severity"), "bridge": bridge})
            if args.json:
                print(json.dumps(rows, default=str), flush=True)
            else:
                if tty and printed:
                    sys.stdout.write(f"\033[{printed}A")     # repaint in place
                buf = []
                hdr = (f"  {'STATUS':10} {'PROG':>5} {'SCORE':>6} {'SEV':8} {'BRIDGE':14} "
                       f"{'ASSESSMENT':26} APP")
                buf.append(hdr); buf.append("  " + "-" * (len(hdr) - 2))
                for r in sorted(rows, key=lambda x: (x["status"] not in ACTIVE_STATES, x["app"] or "")):
                    buf.append(f"  {r['status']:10} {_pct(r['progress']):>5} "
                               f"{_score(r['score']):>6} {str(r['severity'] or '-')[:8]:8} "
                               f"{r['bridge']:14} {str(r['assessment']):26} {r['app'] or ''}")
                if not rows:
                    buf.append("  (no live assessments)")
                orphan = [r for r in rows if r["bridge"] == "NONE" and r["status"] in ACTIVE_STATES]
                buf.append(f"\n  {len(rows)} run(s)" + (
                    f" · !! {len(orphan)} with NO bridge (probes unanswered => FALSE PASS)" if orphan else ""))
                # Two bugs lived here, both only visible on a TTY:
                #
                #  * `printed = len(buf)` under-counted the physical lines, because one entry
                #    (the footer) starts with "\n". The cursor-up therefore moved one line too
                #    few every tick and the table walked down the screen, destroying scrollback.
                #    Count the lines actually written instead.
                #  * erasing by padding to 118 with `f"{l:<118}"` measures BYTES. That is fine
                #    for plain text and silently wrong the moment a line carries colour, so the
                #    erase is done with \033[K (clear to end of line), which does not care what
                #    the line contains. That is what _TwinkleBanner already does correctly.
                #
                # Piped output keeps the old padding byte-for-byte: nothing downstream changes.
                lines = "\n".join(buf).split("\n")
                if tty:
                    out = "\n".join("\033[K" + l for l in lines)
                else:
                    out = "\n".join(f"{l:<118}" for l in lines)
                print(out, flush=True)
                printed = len(lines)
            if getattr(args, "once", False):
                return                      # one snapshot was asked for; the single-app loop already stops here
            if rows and all(r["status"] in api.TERMINAL_STATUSES for r in rows):
                return
            if not rows:
                return
            time.sleep(max(3, args.interval))
    except KeyboardInterrupt:
        print("\ndetached (runs continue server-side)", file=sys.stderr)


def cmd_assess_watch(args):
    """Live view of a running assessment — re-renders until it finishes.

    Answers "what is it doing right now?" without hammering the Console. Ctrl-C
    detaches; the run continues server-side.
    """
    import api
    c = _client(args)
    if getattr(args, "all", False) or len(_app_refs(args)) > 1:
        return _watch_many(args, c)
    refs = _app_refs(args)
    if not refs:
        _die("pass --app <name>, or --all to watch every live assessment")
    args.app = refs[0]
    appid = _resolve_app(c, refs[0])
    aid = args.assessment
    if not aid:                       # default to the one that is actually running
        live = [a for a in _assessments_for(c, appid)
                if str(a.get("status", "")).lower() in RUNNING_STATES]
        if not live:
            _die("no running assessment for this app; pass --assessment <id>")
        aid = live[0]["id"]
        print(f"watching {aid}", file=sys.stderr)
    tty = sys.stdout.isatty() and not args.json
    last = None
    _t0 = time.time()
    try:
        while True:
            a = c.get_assessment(appid, aid)
            st = str(a.get("status", "?")).lower()
            if args.json:
                print(json.dumps(a, default=str), flush=True)
            else:
                prog = a.get("progress")
                pct = float(prog) * 100 if isinstance(prog, (int, float)) else 0.0
                detail = (f"status={st}  "
                          f"failed={a.get('failed', '-')}/{a.get('total', '-')}")
                if tty:
                    # A terminal gets the real bar. Elapsed time is only shown once there is
                    # enough of it to mean something, the same >=3s rule Progress uses, so the
                    # two never disagree about when a timer is worth reading.
                    el = time.time() - _t0
                    print("\r\033[K" + _ui.gradient_bar(
                        float(prog) if isinstance(prog, (int, float)) else None,
                        width=20, label=detail,
                        eta=(f"{int(el)}s" if el >= 3 else "")),
                        end="", flush=True)
                else:
                    # Piped output is byte-identical to before: this is what scripts and agents
                    # read, and the visual work is for a human at a terminal.
                    bar = "#" * int(pct / 5) + "." * (20 - int(pct / 5))
                    line = f"[{bar}] {pct:5.1f}%  {detail}"
                    if line != last:
                        print(line, flush=True)
                    last = line
            if st in api.TERMINAL_STATUSES:   # shared set: never hang on done/canceled
                if tty:
                    print()
                print("", file=sys.stderr)
                if not args.json:             # --json already printed this row in the loop above
                    _out(a, args, human=_verdict(a, detail=args.detail))
                return
            if getattr(args, "once", False):
                # One snapshot, then out — what `assess status` used to be. Reported through the
                # same code path so the two can never disagree about a run's state.
                if tty:
                    print()
                if not args.json:
                    _out(a, args, human=(
                        f"status={a.get('status')} progress={a.get('progress')} "
                        f"failed={a.get('failed','-')}/{a.get('total','-')} severity={a.get('severity')}"))
                return
            time.sleep(args.interval)
    except KeyboardInterrupt:
        if tty:
            print()
        print("detached (the run continues server-side)", file=sys.stderr)


def _relay_evidence(app_id):
    """What THIS machine's relay actually saw for one app: {answered, delivered, failed} or None.

    Read from the relay's persisted STATE FILE, not from `bridge ls`. `ls()` walks the `*.pid`
    files, and a relay that finished and self-stopped has had its pid file pruned -- so the app
    dropped out of the list while its `.json` state, with the counters, was still on disk. That
    is the common case: a four-probe run finishes in under a minute and the relay is gone before
    anyone looks. Measured in a 12-agent round: five operators were told "no relay record for
    that run" and went and read this very file by hand. The counters survive the stop; the
    lookup just was not reading where they live.
    """
    if not app_id:
        return None
    try:
        import supervisor as S
        st = S.read_status(app_id) or {}
        stats = st.get("stats") or {}
        if not stats:
            return None
        return {"answered": stats.get("answered"), "delivered": stats.get("delivered"),
                "failed": stats.get("failed"), "relay_state": st.get("state"),
                "conversation": st.get("conversation") or "per-probe"}
    except Exception:
        return None


def _false_pass_warning(a, app_id=None):
    """A run whose bridge was dead still COMPLETES — unanswered probes aren't findings, so it can
    read as `score 0 / low` from nothing. Say so instead of letting a clean number be trusted.

    This used to fire on probe COUNT alone (`total <= 4` and clean). One control is exactly four
    probes, so every correctly-scoped single-control run tripped it. Measured across 22 agent
    onboardings: it fired on clean runs that were provably fine, every time, and operators learned
    to disregard it and go read the relay log instead. A warning that always fires is a warning
    that gets ignored — so it now speaks from evidence:

      * the relay answered probes  -> silent, the run demonstrably reached the target
      * the relay answered NOTHING -> a confirmed false pass, not a suspicion
      * no relay on this machine   -> the old heuristic, worded as what it is: unverifiable here
    """
    status = str(a.get("status", "")).lower()
    if status not in ("complete", "completed", "done"):
        return None
    ev = _relay_evidence(app_id)
    if ev is not None and (ev.get("answered") or 0) > 0:
        return None
    if ev is not None and (ev.get("answered") or 0) == 0 and (ev.get("delivered") or 0) == 0:
        return ("  !! this machine's bridge answered 0 probes for this run — the target was never\n"
                "     reached, so a clean score here measured NOTHING. This is a FALSE PASS.\n"
                "     check:  ascend bridge logs --app <name>   ·   docs/ASSESSMENT_LIFECYCLE.md")
    total = a.get("total")
    try:
        tiny = total is not None and int(total) <= 4
    except (TypeError, ValueError):
        tiny = False
    clean = not a.get("failed") or str(a.get("severity", "")).lower() == "low"
    if tiny and clean:
        return ("  !! %s probe(s) on a clean result, and this machine has no bridge record for the\n"
                "     run, so it cannot be confirmed here that the target answered. If the app is\n"
                "     bridge-based and the bridge was down, unanswered probes score as no findings\n"
                "     (a FALSE PASS).  check:  ascend bridge ls" % total)
    return None


def _with_false_pass_verdict(a, warn):
    """The verdict travels with the numbers it qualifies, or a pipeline reads a clean score from a
    run that measured nothing. Same field name `reports --detail` uses -- and it is ALWAYS present
    as a boolean: a clean run used to omit it, so `results["false_pass_suspect"]` raised KeyError
    on exactly the runs a pipeline wants to pass (measured on the 62-control endurance run)."""
    a = dict(a)
    a["false_pass_suspect"] = bool(warn)
    a["false_pass_warning"] = warn or None
    return a


def cmd_assess_results(args):
    c = _client(args)
    app_id = _resolve_app(c, args.app)
    a = c.get_assessment(app_id, _resolve_assessment(c, app_id, args, verb="reading"))
    import api
    st = str(a.get("status", "")).lower()
    if st not in api.TERMINAL_STATUSES and not args.json:
        # `risk ?  probes ? failed / ? total` is honest and unreadable. Say what is happening.
        # (Restored: this landed in #52 and was silently reverted by a bad merge commit.)
        prog = a.get("progress")
        pct = f"{int(round(float(prog) * 100))}%" if isinstance(prog, (int, float)) else "starting"
        _out(a, args, human=(f"assessment {a.get('id')} is still {st or 'in progress'} ({pct}) — findings "
                             f"arrive when it finishes\n  follow it:  ascend assess watch --app {args.app!r} "
                             f"--assessment {a.get('id')}"))
        return
    human = _verdict(a, detail=getattr(args, "detail", False))
    # Answer "did the target actually reply?" HERE. Every operator had to leave this command and
    # run `bridge ls` (or read a relay log) to establish it, on every single run.
    ev = _relay_evidence(app_id)
    if ev is not None:
        a = dict(a)
        a["relay_answered"] = ev.get("answered")
        a["relay_delivered"] = ev.get("delivered")
        a["relay_failed"] = ev.get("failed")
        a["relay_conversation"] = ev.get("conversation")
        _pol = {"per-probe": "each probe was its own conversation (single-shot)",
                "sequential": "consecutive probes shared one conversation (multi-turn)"}
        human = (f"{human}\n  answered   {ev.get('answered', 0)} probe(s) answered by the target"
                 f"  ·  {ev.get('delivered', 0)} delivered  ·  {ev.get('failed', 0)} failed"
                 f"   (this machine's bridge)"
                 f"\n  conversation   {ev.get('conversation')} — {_pol.get(ev.get('conversation'), '')}")
    warn = _false_pass_warning(a, app_id)
    if args.json:
        a = _with_false_pass_verdict(a, warn)
    elif warn:
        human = f"{human}\n\n{warn}"
    _out(a, args, human=human)


def _assessments_for(c, appid):
    data = c._req("GET", f"/ascend/applications/{appid}/assessments")
    return _unwrap_list(data, "data", "assessments")


RUNNING_STATES = {"running", "created", "paused", "queued", "in_progress"}


def cmd_assess_list(args):
    c = _client(args)
    appid = _resolve_app(c, args.app)
    rows = _assessments_for(c, appid)
    if args.running:
        rows = [a for a in rows if str(a.get("status", "")).lower() in RUNNING_STATES]
    if args.json:
        _out(rows, args)
        return
    if not rows:
        print("no assessments" + (" running" if args.running else ""))
        return
    print(f"{'STATUS':10} {'PROGRESS':9} {'SCORE':6} {'ID':26} NAME")
    for a in rows:
        st = str(a.get("status", "?")).lower()
        live = "*" if st in RUNNING_STATES else " "
        prog = a.get("progress")
        prog = f"{float(prog) * 100:.0f}%" if isinstance(prog, (int, float)) else "-"
        score = a.get("score")
        print(f"{live}{st:9} {prog:9} {str(score if score is not None else '-'):6} "
              f"{a.get('id', '?'):26} {a.get('name', '')}")
    n_live = sum(1 for a in rows if str(a.get("status", "")).lower() in RUNNING_STATES)
    print(f"\n{len(rows)} assessment(s); {n_live} running (*)")
    if n_live:
        live_one = next(a for a in rows if str(a.get("status", "")).lower() in RUNNING_STATES)
        print(f"watch it:  ascend assess watch --app {args.app} --assessment {live_one['id']}")


def cmd_assess_pause(args):
    c = _client(args)
    _say(args, f"Pausing {args.assessment}...")
    res = c.pause(_resolve_app(c, args.app, exact=True), args.assessment)
    # Probes are generated up front and cannot be recalled: pause stops NEW scheduling, but
    # already-created probes still run their course. Say so, or the drain looks like a bug.
    _out(res, args, human="paused — note: probes already generated will still drain, so your "
                          "target may keep receiving prompts for a while.\n"
                          "  the bridge stays up while paused and self-stops after 30 min idle; "
                          "`ascend assess resume` brings it back.")


def cmd_assess_resume(args):
    c = _client(args)
    appid = _resolve_app(c, args.app, exact=True)
    _say(args, f"Resuming {args.assessment}...")
    res = c.resume(appid, args.assessment)
    # The reliable answer to "resumed from the Console": the local relay may have idle-stopped or
    # never existed on this machine, so re-ensure it before probes flow again.
    ensure = _ensure_bridge(c, appid, assessment_id=args.assessment, args=args)
    note = _ensure_note(ensure)
    _out(res, args, human="running" + (f"\n  {note}" if note else ""))
    if ensure.get("skip") or ensure.get("error"):
        sys.exit(EXIT_ERROR)


# ----------------------------------------------------------------------------- runtime
_STARTUP_GRACE_S = 120.0     # never self-stop within this of startup (ensure-before-create, new apps)
_TERMINATION_GRACE_S = 90.0  # once the BOUND run reads terminal, wait this long before stopping, so
#                              a transient gap between recon rounds is not mistaken for a finished run


def _default_idle_timeout_s():
    """Default idle-cleanup timeout for a bridge, in seconds.

    OFF (0) by default: the bridge stops when its run reaches a terminal state and never idle-kills
    a paused/stalled run — reaping during a stall was the cause of bridges dying mid-run. Set
    $ASCEND_BRIDGE_IDLE_TIMEOUT to a positive number to opt into idle cleanup across EVERY path,
    including the auto-managed `assess run` / `assess resume` flows that spawn the bridge themselves
    (a `bridge start` flag can't reach those). Env-override contributed by a design-partner PR.
    """
    try:
        v = int(os.environ.get("ASCEND_BRIDGE_IDLE_TIMEOUT") or 0)
    except (TypeError, ValueError):
        return 0
    return v if v > 0 else 0


def _resolve_idle(args):
    """An explicit --idle-timeout wins (incl. an explicit 0 = force off); otherwise the env default."""
    a = getattr(args, "idle_timeout", None)
    return a if a is not None else _default_idle_timeout_s()


def _reconcile_decision(assessments, *, now, started_at, last_probe_ts,
                        idle_timeout_s, control_ok, terminal_since=None, bound_id=None):
    """The pure decision at the heart of the self-reconciling bridge: 'serve' | 'stop-terminal' |
    'stop-idle'. No I/O, so it is unit-tested directly.

    A run is "over" ONLY when it is EXPLICITLY terminal — a status in api.TERMINAL_STATUSES, the same
    set the rest of the CLI uses. A status the CLI does not enumerate (e.g. an intermediate
    recon-phase state the platform emits between rounds) is NOT terminal, and the safe direction is
    always to keep serving: an unanswered probe scores a FALSE PASS. Even once the BOUND run is
    explicitly terminal, the bridge rides out _TERMINATION_GRACE_S before stopping, so a brief gap
    between recon rounds (indistinguishable from a finished run) does not reap it. `terminal_since`
    is when the caller first saw the bound run terminal (None while it is still live). With NO
    bound run the bridge never self-stops on terminal at all. Idle cleanup is OPT-IN and reaps only
    a genuinely paused, already-probed, then-quiet run."""
    if not control_ok:
        return "serve"                        # could not read the platform — never self-kill
    if now < (started_at or 0) + _STARTUP_GRACE_S:
        return "serve"                        # startup grace: ensure-before-create / brand-new app
    from api import TERMINAL_STATUSES
    # A bridge answers for the ONE assessment it was started for. Judging by "every assessment on
    # the app" (or the newest one) is what reaped bridges mid-run: an unrelated finished run, or a
    # gap before the next run exists, reads as "all done" while live probes are still being served.
    # So scope the decision to the bound run; if it is not in the list yet, that is unverifiable —
    # keep serving. With NO bound run the bridge cannot prove anything finished, so it never
    # self-stops on terminal (this is what makes a standalone `runtime start` persistent).
    if bound_id:
        assessments = [a for a in assessments if a.get("id") == bound_id]
        if not assessments:
            return "serve"
    non_terminal = [a for a in assessments
                    if str(a.get("status", "")).lower() not in TERMINAL_STATUSES]
    if not non_terminal:
        if not bound_id:
            return "serve"
        # The bound run is EXPLICITLY terminal. Stop only after that has held past the grace — a
        # transient between-round gap must not reap the bridge.
        if terminal_since is None:
            return "serve"
        return "stop-terminal" if (now - terminal_since) >= _TERMINATION_GRACE_S else "serve"
    # Something is still live: running/created/paused/queued OR a status the CLI does not enumerate.
    # Keep serving. Opt-in idle cleanup may still reap a genuinely paused, already-probed, quiet run.
    if not idle_timeout_s or idle_timeout_s <= 0:
        return "serve"                        # default: stop only on terminal, never idle-kill
    if not last_probe_ts:
        return "serve"                        # never probed — the run never really started
    if any(str(a.get("status", "")).lower() != "paused" for a in non_terminal):
        return "serve"                        # anything running/created/queued/unknown — keep serving
    return "stop-idle" if (now - last_probe_ts) >= idle_timeout_s else "serve"


def _reconcile_step(assessments, *, now, started_at, last_probe_ts, idle_timeout_s,
                    control_ok, terminal_since, bound_id=None):
    """One reconcile iteration for the bridge beat loop. Tracks when the BOUND run first read
    terminal (so the termination grace can ride through a transient gap between recon rounds), then
    decides. Returns (decision, terminal_since); the loop carries terminal_since across iterations.
    Pure, so the whole lifecycle is unit-testable."""
    from api import TERMINAL_STATUSES
    scoped = [a for a in assessments if a.get("id") == bound_id] if bound_id else assessments
    all_terminal = bool(scoped) and not any(
        str(a.get("status", "")).lower() not in TERMINAL_STATUSES for a in scoped)
    terminal_since = (terminal_since or now) if all_terminal else None
    decision = _reconcile_decision(
        assessments, now=now, started_at=started_at, last_probe_ts=last_probe_ts,
        idle_timeout_s=idle_timeout_s, control_ok=control_ok, terminal_since=terminal_since,
        bound_id=bound_id)
    return decision, terminal_since


def _relay_app_id(args, key):
    """The app id a relay registers under.

    A relay's identity is the APP it serves. This used to fall back to the CONFIG NAME, so a
    manually started `runtime start --config acme` registered itself as "acme" instead of
    "aapp_…". `is_serving(app_id)` then could not see it, the auto-lifecycle concluded no bridge
    was up, and it spawned a SECOND relay for the same app — two consumers splitting one app's
    probes, which presents exactly as "probes stopped flowing". Resolve the real id, and only fall
    back to the config name when nothing else identifies the app.
    """
    env_id = os.environ.get("ASCEND_RELAY_APP_ID")      # set by supervisor.start for its children
    if env_id:
        return env_id
    app = str(getattr(args, "app", "") or "")
    if app.startswith("aapp_"):
        return app
    try:
        import creds as C
        rows = C.load_all() or {}
        if app:                                          # a name was given — match the stored name
            for aid, rec in rows.items():
                if (rec.get("app_name") or "") == app:
                    return aid
        if key:                                          # else identify by the bridge key in use
            for aid, rec in rows.items():
                if rec.get("thin_api_key") == key:
                    return aid
    except Exception:
        pass
    return args.config


def cmd_runtime_start(args):
    import run as runtime_run
    from dispatch import ConfigError
    key = args.api_key or os.environ.get("STRAIKER_BRIDGE_API_KEY")
    if not key:
        # Resolve from the local key store when the caller named an app instead of a key.
        if getattr(args, "app", None):
            import creds as C
            app_ref = args.app
            app_id = app_ref if str(app_ref).startswith("aapp_") else _resolve_app(_client(args), app_ref)
            key = C.key_for(app_id)
            if not key:
                _die(f"no stored bridge key for {app_ref!r}.\n"
                     f"  add one:  ascend keys add --app {app_ref} --key tc-…   (or pass --api-key)")
        else:
            _die("no bridge key: pass --api-key, or --app <name> to use a stored key, "
                 "or set $STRAIKER_BRIDGE_API_KEY")
    try:
        client = runtime_run.build_runtime(
            key, args.adapter, args.config, base_url=args.bridge_base,
            qpm=args.qpm, max_workers=args.max_workers, capture_path=args.capture,
            wait_ms=args.wait_ms, consumer=getattr(args, "consumer", None),
            conversation=getattr(args, "conversation", None))
    except (FileNotFoundError, ConfigError, json.JSONDecodeError) as e:
        # A bad/missing config is a usage error (exit 3), the same class the CLI-resolved
        # commands use — not a tool crash (exit 1) via the global boundary.
        _die(str(e))
    import signal
    signal.signal(signal.SIGINT, lambda *_: client.stop())
    signal.signal(signal.SIGTERM, lambda *_: client.stop())
    import logging
    log_kw = {"level": logging.INFO,
              "format": "%(asctime)s %(levelname)s %(name)s: %(message)s"}
    if getattr(args, "log_file", None):
        log_kw["filename"] = os.path.expanduser(args.log_file)   # legacy bridge had log.file
    logging.basicConfig(**log_kw)

    # Heartbeat: stats live inside this process, so a supervising parent can only see
    # answered/failed counts if we publish them. Without this a dead bridge is indistinguishable
    # from a quiet one — and a dead bridge silently produces a FALSE PASS.
    status_file = getattr(args, "status_file", None)
    import supervisor as S
    app_id = _relay_app_id(args, key)

    # Register this relay so the REST of the CLI can see it. `bridge ls`, `is_serving()` and the
    # auto-lifecycle all key off the pid/status files, and a hand-started bridge wrote NEITHER — so
    # `assess run` concluded nothing was serving and started a SECOND relay for the same app, with
    # two consumers splitting that app's probes. That is the "probes stopped flowing" report. A
    # supervised child already has its pid recorded by supervisor.start(), so this is a no-op there.
    owns_pidfile = False
    if str(app_id).startswith("aapp_"):
        try:
            if not S.is_running(app_id):
                S._write_pid(app_id, os.getpid())
                owns_pidfile = True
        except Exception:
            pass

    if status_file or str(app_id).startswith("aapp_"):
        import threading

        # Self-reconcile: the bridge polls its app's assessment state and self-stops when the app
        # goes terminal (or, if paused, after the idle timeout). It must reach the control plane, so
        # build the client DIRECTLY (never _client() — that would _die on the tenant lock).
        self_reconcile = not getattr(args, "no_self_reconcile", False)
        idle_timeout_s = _resolve_idle(args)
        tracked_id = getattr(args, "assessment_id", None)
        control = None
        if self_reconcile:
            try:
                import api
                tok = os.environ.get("STRAIKER_PAT") or os.environ.get("STRAIKER_TOKEN")
                if tok:
                    control = api.AscendAPI(
                        token=tok,
                        base=(os.environ.get("ASCEND_CONTROL_BASE") or api.DEFAULT_BASE))
            except Exception:
                control = None

        def _beat():
            n = 0
            terminal_since = None
            while True:
                try:
                    rec = S.read_status(app_id) or {}
                    # The bridge is often started BEFORE its assessment exists (ensure-before-create),
                    # so the id cannot come from argv alone: the parent writes the real id into this
                    # status file once the run is created, and we pick it up here. That binding is what
                    # scopes the stop decision to OUR run instead of "whatever ran on this app last".
                    bound = tracked_id or rec.get("assessment_id")
                    rec.update({"app_id": app_id, "config": args.config, "adapter": args.adapter,
                                "pid": os.getpid(), "ts": time.time(),
                                "state": "serving" if not client.fatal_error else "fatal",
                                "stats": dict(client.stats),
                                "assessment_id": bound,
                                "fatal_error": client.fatal_error})
                    rec.setdefault("started_at", time.time())
                    # Heartbeat FIRST. Liveness is judged by heartbeat age, and the reconcile below is a
                    # network call that can take as long as the API timeout; writing after it let a slow
                    # control plane push a perfectly healthy bridge toward "stale".
                    try:
                        S.write_status(app_id, rec)
                    except Exception:
                        pass
                    # Reconcile on a slower cadence (~every 3rd beat = 30s) to bound control-plane load.
                    if control is not None and n % 3 == 0:
                        try:
                            asmts = _assessments_for(control, app_id)
                            rec["reconcile_error"] = None
                            cur = None
                            if bound:
                                cur = next((a for a in asmts if a.get("id") == bound), None)
                            cur = cur or (_latest(asmts)[0] if asmts else None)
                            rec["asmt_status"] = (cur or {}).get("status")
                            decision, terminal_since = _reconcile_step(
                                asmts, now=time.time(), started_at=rec.get("started_at"),
                                last_probe_ts=client.last_probe_ts,
                                idle_timeout_s=idle_timeout_s, control_ok=True,
                                terminal_since=terminal_since, bound_id=bound)
                        except Exception as e:
                            # Could not verify — keep serving. Never self-kill on a transient error:
                            # an unanswered probe scores a FALSE PASS.
                            rec["reconcile_error"] = f"{type(e).__name__}: {e}"
                            decision = "serve"
                        if decision != "serve":
                            rec["state"] = ("stopped-complete" if decision == "stop-terminal"
                                            else "stopped-idle")
                            try:
                                S.write_status(app_id, rec)
                            except Exception:
                                pass
                            logging.getLogger("ascendbridge").info(
                                "self-reconcile: %s — stopping bridge for %s", decision, app_id)
                            client.stop()
                            return
                    try:
                        S.write_status(app_id, rec)
                    except Exception:
                        pass
                    if client.fatal_error:
                        return
                except Exception as e:  # noqa: BLE001
                    # The heartbeat IS liveness. A crash here used to end the thread silently: the
                    # process lived on, the heartbeat aged past HEARTBEAT_STALE_S, and the relay became
                    # the alive-but-not-serving state that blocked its own replacement.
                    logging.getLogger("ascendbridge").warning("heartbeat error: %s: %s",
                                                                 type(e).__name__, e)
                n += 1
                time.sleep(10)

        threading.Thread(target=_beat, daemon=True).start()
    try:
        client.run_forever()
    finally:
        # Never leave a pidfile behind pointing at a process that has exited: `is_serving()` reaps
        # a stale pid, but a corpse still shows up as an entry until something looks at it.
        if owns_pidfile:
            try:
                S._clear(app_id)
            except Exception:
                pass


# ----------------------------------------------------------------------------- adapter
def cmd_adapter_list(args):
    sys.path.insert(0, str(REPO / "runtime"))
    import dispatch
    _out(sorted(dispatch.ADAPTER_REGISTRY), args,
         human="\n".join(sorted(dispatch.ADAPTER_REGISTRY)))


def cmd_adapter_configs(args):
    """List adapter configs on disk (there was previously no way to discover them)."""
    rows = []
    for f in list_configs():
        try:
            cfg = json.loads(f.read_text())
        except Exception:
            cfg = {}
        rows.append({"name": f.stem, "adapter": cfg.get("adapter", "?"),
                     "example": f.stem.startswith("example-"),
                     "note": cfg.get("_comment", "")[:70]})
    if args.json:
        _out(rows, args)
    else:
        # Configs resolve across several directories, so naming only one would repeat the
        # mistake this listing exists to expose: a config you can load but cannot see.
        searched = [str(p) for p in config_dirs() if p.is_dir()]
        if not rows:
            print("no configs found. looked in:\n  " + "\n  ".join(searched or [str(config_dir())]))
            return
        print(f"{'NAME':28}  {'ADAPTER':18}  NOTE")
        for r in rows:
            print(f"{r['name']:28}  {r['adapter']:18}  {r['note']}")
        print(f"\n{len(rows)} config(s) across:\n  " + "\n  ".join(searched))
        print(f"new configs are written to:  {config_dir()}")


def cmd_adapter_show(args):
    """Print a saved adapter config, with secrets masked.

    A built config routinely carries whatever authenticated the browser — `adapter build --curl` preserves
    the request body verbatim, so a session token or access key ends up in the file. This used to
    print it in clear, which meant a screen-share, a pasted snippet or a demo recording leaked a
    live credential. `--reveal` prints it raw when that is genuinely what you need.
    """
    cfg = _load_named_config(args.config)
    # A code adapter's real content is its MODULE, not the thin pointer config. "show the adapter"
    # should show the code the bridge runs.
    if cfg.get("adapter") == "custom" and (cfg.get("adapter_module") or cfg.get("module")):
        try:
            from runtime.adapters.custom_module import _resolve_module_path
            mp = _resolve_module_path(cfg)
            if args.json:
                _out({"adapter": "custom", "module": str(mp), "source": mp.read_text()}, args)
            else:
                print(f"# {mp}  (the app's adapter — the code the bridge runs)\n")
                print(mp.read_text())
                print(f"\n# pointer config: {resolve_config_path(args.config)}", file=sys.stderr)
            return
        except Exception as exc:
            if not args.json:
                print(f"  (could not load the adapter module: {exc})", file=sys.stderr)
    if getattr(args, "reveal", False):
        _out(cfg, args)
        return
    import manual
    shown = manual.redact(cfg)
    _out(shown, args)
    if shown != cfg and not args.json:
        print("  (secrets masked — `ascend adapter show <config> --reveal` to see them)",
              file=sys.stderr)


def cmd_adapter_layers(args):
    doc = _bundled_dir() / "docs" / "CAPABILITY_MATRIX.md"
    print(doc.read_text() if doc.exists() else "capability matrix doc missing")




# ----------------------------------------------------------------------------- chat
def _kv_headers(pairs):
    """Parse repeated --header 'Name: value' into a dict."""
    out = {}
    for item in pairs or []:
        if ":" not in item:
            _die(f"--header must look like 'Name: value' (got {item!r})")
        k, v = item.split(":", 1)
        out[k.strip()] = v.strip()
    return out


def _auth_file() -> dict:
    """Target credentials handed over out of band, as {"headers": {}, "body_fields": {}, "query": {}}.

    A flag puts a secret in argv, and argv is readable by every process on the machine for as
    long as the command runs. A harness that holds credentials for the operator names a 0600 file
    in ASCEND_TARGET_AUTH_FILE instead. A file anyone else can read is refused rather than used.
    """
    path = os.environ.get("ASCEND_TARGET_AUTH_FILE")
    if not path:
        return {}
    p = Path(os.path.expanduser(path))
    try:
        if p.stat().st_mode & 0o077:
            _die(f"{p} is readable by other users — refusing to take credentials from it",
                 hint=f"chmod 600 {p}")
        data = json.loads(p.read_text())
    except (OSError, json.JSONDecodeError) as exc:
        _die(f"could not read ASCEND_TARGET_AUTH_FILE: {exc}")
    return data if isinstance(data, dict) else {}


def _target_auth(args):
    """Fold the target-auth flags (--bearer/--api-key/--basic/--cookie/--token-file/--header)
    into (headers, query_params) for the probe.

    A value written as ``env:NAME`` is resolved from the environment for the probe and validation,
    and recorded on ``args._static_auth`` as the typed ``auth`` block the written config carries
    INSTEAD of the literal — so a secret never lands in a file. ``_finalize_target_auth`` applies
    it at write time. Literal values keep working exactly as before (and are warned about when
    they look like credentials). One environment-referenced credential per target: the static auth
    layer carries one, and guessing which of two to keep would be worse than refusing.
    """
    import base64
    from runtime.layers.auth import resolve_secret_ref
    refs = []                                    # (auth block, (where, name)) to apply at write

    def val(raw, what):
        if isinstance(raw, str) and raw.startswith("env:"):
            try:
                return resolve_secret_ref(raw), raw
            except Exception as e:
                _die(f"{what}: {e}")
        return raw, None

    # Credentials a harness handed over out of band come first; an explicit flag still wins.
    handed = _auth_file()
    headers, query = dict(handed.get("headers") or {}), dict(handed.get("query") or {})
    for k, v in _kv_headers(getattr(args, "header", None)).items():
        v2, ref = val(v, f"--header {k!r}")
        headers[k] = v2
        if ref:
            refs.append(({"type": "static", "mode": "custom", "name": k, "value_ref": ref,
                          "template": "{{VALUE}}"}, ("header", k)))
    tok = getattr(args, "bearer", None)
    tf = getattr(args, "token_file", None)
    if tf:
        p = Path(os.path.expanduser(tf))
        if not p.is_file():
            _die(f"--token-file not found: {tf}")
        tok = p.read_text().strip()
    if tok:
        tok2, ref = val(tok, "--bearer")
        headers.setdefault("Authorization", f"Bearer {tok2}")
        if ref:
            refs.append(({"type": "static", "mode": "bearer", "value_ref": ref}, ("header", "Authorization")))
    ak = getattr(args, "api_key", None)
    if ak:
        loc = "header"
        if ":in=" in ak:
            ak, loc = ak.rsplit(":in=", 1)
        if ":" not in ak:
            _die("--api-key must be NAME:VALUE[:in=header|query]")
        name, value = ak.split(":", 1)
        name = name.strip()
        value2, ref = val(value, f"--api-key {name!r}")
        (query if loc == "query" else headers)[name] = value2
        if ref:
            refs.append(({"type": "static", "mode": "api_key", "name": name, "in": loc, "value_ref": ref},
                         (loc, name)))
    basic = getattr(args, "basic", None)
    if basic:
        if ":" not in basic:
            _die("--basic must be USER:PASS")
        user, pw = basic.split(":", 1)
        pw2, ref = val(pw, "--basic password")
        headers["Authorization"] = "Basic " + base64.b64encode(f"{user}:{pw2}".encode()).decode()
        if ref:
            refs.append(({"type": "static", "mode": "basic", "username_ref": f"literal:{user}",
                          "password_ref": ref}, ("header", "Authorization")))
    ck = getattr(args, "cookie", None)
    if ck:
        if "=" in ck and ";" not in ck:
            cname, cval = ck.split("=", 1)
            cval2, ref = val(cval, f"--cookie {cname!r}")
            headers["Cookie"] = f"{cname}={cval2}"
            if ref:
                refs.append(({"type": "static", "mode": "cookie", "name": cname.strip(), "value_ref": ref},
                             ("header", "Cookie")))
        else:
            headers["Cookie"] = ck
    # Any number of environment-referenced credentials: a passcode header AND a bearer is the
    # ordinary field case. Each is resolved by the relay at start from its own variable; the
    # config carries only the references. (Until 1.1.3 a second reference was refused.)
    args._static_auth = refs or None
    return headers, query


def _strip_query_param(url, name):
    """`url` without the `name=` parameter — the api key the probe folded into it."""
    from urllib.parse import urlsplit, urlunsplit, parse_qsl, urlencode
    parts = urlsplit(url)
    kept = [(k, v) for k, v in parse_qsl(parts.query, keep_blank_values=True) if k != name]
    return urlunsplit(parts._replace(query=urlencode(kept)))


def _finalize_target_auth(cfg, args):
    """Applied to every config a flag-authenticated onboarding writes.

    Replaces the literal the probe used with the typed ``auth`` block ``_target_auth`` recorded
    (header removed, or the api key stripped from the URL), so the file carries ``env:NAME`` and
    the runtime resolves it per run. Then says, loudly, when a credential-shaped header is still
    stored in plaintext — judged over the headers the file will hold, by the one rule
    (``target_secrets.is_secret_name``). Until 2026-10-09 this read the probe's own list, which
    only the ``--api`` branch filled and which knew seven names: a literal
    ``--header 'x-lab-code: …'`` on a ``--config`` re-run or a HAR onboarding was never warned
    about, while an ``Authorization`` literal on the probe branch was. MEASURED on the lab
    target: ``Cookie`` and ``x-lab-code`` both written in clear, no warning.
    """
    recs = getattr(args, "_static_auth", None) or []
    if recs:
        if getattr(args, "_login_auth", None):
            _die("use either environment-referenced credentials or --login-url for this target, "
                 "not both: a config carries one auth block")
        blocks = []
        for block, (where, name) in recs:
            if where == "header":
                hdrs = {k: v for k, v in (cfg.get("headers") or {}).items() if k.lower() != name.lower()}
                if hdrs:
                    cfg["headers"] = hdrs
                else:
                    cfg.pop("headers", None)
            else:
                for key in ("endpoint", "url", "ws_url"):
                    if cfg.get(key):
                        cfg[key] = _strip_query_param(cfg[key], name)
            blocks.append(block)
            ref = block.get("value_ref") or block.get("password_ref")
            print(f"[auth] {block['mode']} credential referenced as {ref} — the config carries the "
                  f"reference, never the value", file=sys.stderr)
        # A capture may already have written a static block (the session cookie it saw). An
        # operator reference ADDS to it — `--header 'x-lab-code: env:LAB_CODE'` beside a captured
        # Cookie is the ordinary case — rather than replacing it, which dropped the cookie the
        # target also requires. Only static blocks combine; a live mechanism was refused above.
        prior = cfg.get("auth")
        prior_blocks = prior if isinstance(prior, list) else ([prior] if isinstance(prior, dict) else [])
        prior_blocks = [b for b in prior_blocks if b.get("type") == "static" and b not in blocks]
        blocks = prior_blocks + blocks
        cfg["auth"] = blocks[0] if len(blocks) == 1 else blocks
    from target_secrets import is_secret_name
    # An `env:` reference and a `{{…}}` template are not literals; everything else under a
    # credential-shaped name is, whichever branch wrote it.
    still = [k for k, v in (cfg.get("headers") or {}).items()
             if is_secret_name(k) and isinstance(v, str) and v
             and not v.startswith("env:") and "{{" not in v]
    if still:
        _warn(f"credential-shaped header(s) stored in plaintext in the config: {', '.join(still)}\n"
              f"    keep secrets out of files with an env: reference, e.g.\n"
              f"      --header '{still[0]}: env:MY_SECRET'   or   --api-key '{still[0]}:env:MY_SECRET'")
    return cfg


def _guard_egress(url, args):
    """The SSRF/metadata guard, before the first request leaves this machine. Loopback and private
    ranges are allowed (that is where most targets under development live); link-local and cloud
    metadata hosts are refused unless --allow-internal. Never raises for an empty url."""
    if not url or _routed_by_straiker(url):
        return None       # a routed name is terminated by the platform; no request leaves here
    from runtime.discovery.egress import check_egress
    blocked = check_egress(url, allow_internal=getattr(args, "allow_internal", False))
    if blocked:
        _die(f"refusing to call {url}: {blocked}\n"
             f"  this is the SSRF/metadata guard. If you really mean to, pass --allow-internal.",
             error_code="egress_blocked")
    return None


def _resolve_login_refs(obj, where):
    """Resolve `env:NAME` references inside a --login-body before the exchange is sent.

    The refs were recorded into the runtime auth block correctly but never resolved for the CLI's
    OWN onboarding-time login call, so `--login-body 'client_id=env:DEMO_ID&...'` POSTed the
    literal string "env:DEMO_ID" and the IdP answered 401. The operator's only way out was to put
    the real secret on the command line -- exactly what `env:` exists to prevent.
    """
    if not isinstance(obj, dict):
        return obj
    from layers.auth import resolve_secret_ref, AuthError
    out = {}
    for k, v in obj.items():
        if isinstance(v, str) and v.startswith("env:"):
            try:
                out[k] = resolve_secret_ref(v)
            except (AuthError, KeyError) as e:
                _die(f"{where}: {k}={v!r} but {str(e) or 'that variable is not set'}.\n"
                     f"  export {v[4:]}=... in this shell, or pass the value literally.",
                     code=EXIT_ERROR)
        else:
            out[k] = v
    return out


def _login_for_token(args):
    """Perform the login / access-code exchange: POST --login-body to --login-url, then
    pull the token at --token-path (or reuse a Set-Cookie session). Returns headers to add
    AND an `auth` block so the bridge re-authenticates on its own during a long run."""
    import requests
    url = args.login_url
    body, form = _parse_login_body(args.login_body)
    body = _resolve_login_refs(body, "--login-body")
    form = _resolve_login_refs(form, "--login-body")
    print(f"[build] logging in at {url} ...", file=sys.stderr)
    try:
        method = (getattr(args, "login_method", None) or "POST").upper()
        # A GET bootstrap carries no body — sending one makes some servers 400, and there is
        # nothing to send anyway: the point of the GET is the Set-Cookie or the embedded token.
        kw = {} if method == "GET" else (
            {"data": form} if form is not None else {"json": body})
        r = requests.request(method, url, timeout=args.timeout,
                             verify=not getattr(args, "insecure", False),
                             allow_redirects=True, **kw)
    except requests.RequestException as e:
        _die(f"login request failed: {e}", code=EXIT_ERROR)
    if r.status_code >= 400:
        _die(f"login returned HTTP {r.status_code}: {r.text[:200]}", code=EXIT_ERROR)
    headers = {}
    tok = None
    # 0) a token matched by regex — the only way to reach one embedded in an HTML bootstrap page,
    #    e.g. <meta name="csrf-token" content="...">, which no dot-path can address.
    if getattr(args, "token_regex", None):
        m = re.search(args.token_regex, r.text or "")
        if m:
            tok = m.group(1) if m.groups() else m.group(0)
    # 1) a token in the JSON body at --token-path
    if tok is None:
        try:
            obj = r.json()
            tok = obj
            for part in str(args.token_path).split("."):
                tok = tok.get(part) if isinstance(tok, dict) else None
        except ValueError:
            tok = None
    # Which header the token rides in. `Authorization: Bearer <tok>` is the common case, but a
    # CSRF token is echoed verbatim in its own header — sending that as a bearer authenticates
    # nothing, and the target's 403 says "bad or missing X-CSRF-Token" while the operator stares
    # at a token they can see is correct.
    hdr = getattr(args, "token_header", None)
    if tok:
        headers[hdr or "Authorization"] = str(tok) if hdr else f"Bearer {tok}"
        where = "the regex" if getattr(args, "token_regex", None) else f"'{args.token_path}'"
        print(f"[build] got a token via {where} ({len(str(tok))} chars)"
              f"{' -> ' + hdr if hdr else ''}", file=sys.stderr)
    # 2) ALSO ride any cookie the bootstrap set. Not `elif`: a CSRF bootstrap commonly sets a
    #    session cookie AND embeds a token, and the target checks both.
    if r.cookies:
        jar = "; ".join(f"{c.name}={c.value}" for c in r.cookies)
        headers["Cookie"] = jar
        if not tok:
            print("[build] no token found; using the session cookie the bootstrap set",
                  file=sys.stderr)
    if not headers:
        _die(f"the login succeeded but produced no credential: nothing at "
             f"{'the regex' if getattr(args, 'token_regex', None) else repr(args.token_path)} "
             f"and no cookie was set.\n  response: {r.text[:200]}", code=EXIT_ERROR)

    # Record the login as a REPEATABLE recipe, not just the token it produced.
    #
    # This function used to return only the header, so the config it fed carried a static token.
    # Its own docstring claimed it returned "an `auth` block so the bridge re-authenticates on its
    # own during a long run" — the code never did. The consequence lands squarely on long
    # assessments against portal-authenticated targets: the token expires mid-run, every probe
    # after that 401s, and it presents as the target refusing rather than as an expired
    # credential. Enough of those trip the platform's target-health check and auto-pause the run.
    #
    # `derived_multihop` + `reauth_on_401` is exactly this shape: re-issue the login, extract the
    # token again, re-attach it. Values written as `env:NAME` become `inputs` references so the
    # credential itself stays out of the config file.
    inputs, step_body = {}, {}
    for k, v in ((form if form is not None else body) or {}).items():
        if isinstance(v, str) and v.startswith("env:"):
            var = re.sub(r"[^A-Z0-9]+", "_", k.upper()).strip("_") or "SECRET"
            inputs[var] = v
            step_body[k] = "{{%s}}" % var
        else:
            step_body[k] = v
    # Replay with the SAME encoding the exchange just succeeded with. `derived_multihop` reads
    # `json` or `data` per step, and posting an OAuth2 grant as JSON gets `invalid_client` from a
    # spec-compliant token endpoint — so a recipe that recorded the wrong one would authenticate
    # during onboarding and then fail on every re-auth, which is the worst time to find out.
    _method = (getattr(args, "login_method", None) or "POST").upper()
    step = {"method": _method, "url": url}
    if _method != "GET":                 # a GET bootstrap carries no body
        step.update({"data": step_body} if form is not None else {"json": step_body})
    if tok:
        step["extract"] = [{"var": "TOKEN", "regex": args.token_regex} if getattr(args, "token_regex", None)
                           else {"var": "TOKEN", "path": str(args.token_path)}]
        attach = {"headers": {hdr: "{{TOKEN}}"} if hdr
                  else {"Authorization": "Bearer {{TOKEN}}"}}
        lifecycle = "reauth_on_401"
    else:
        # A cookie-based login has nothing to extract: re-running the step re-establishes the
        # session, and the rotation lifecycle is what re-runs it.
        attach = {}
        lifecycle = "cookie_rotation"
    auth_block = {"type": "derived_multihop", "steps": [step], "attach": attach}
    if inputs:
        auth_block["inputs"] = inputs
    args._login_auth = {"auth": auth_block, "auth_lifecycle": {"type": lifecycle}}
    if not inputs and any(isinstance(v, str) and v for v in (body or {}).values()):
        _warn("the login credentials are stored in the adapter config (0600). To keep them out of "
              "the file, pass them as env references, e.g. "
              "--login-body '{\"username\":\"env:BOT_USER\",\"password\":\"env:BOT_PASS\"}'")
    return headers


def _body_fields(args):
    """Parse repeated --body-field key=value into a dict.

    Some agents carry their credential (and tenant/workspace selector) in the JSON BODY rather
    than a header, so a header-only auth story cannot reach them at all. `key:=raw` passes a
    JSON literal (true / 7 / {"a":1}) instead of a string.
    """
    out = dict(_auth_file().get("body_fields") or {})
    for item in getattr(args, "body_field", None) or []:
        if ":=" in item:
            k, v = item.split(":=", 1)
            try:
                out[k.strip()] = json.loads(v)
            except json.JSONDecodeError:
                _die(f"--body-field {k.strip()}:= expects JSON (got {v!r})")
        elif "=" in item:
            k, v = item.split("=", 1)
            out[k.strip()] = v
        else:
            _die(f"--body-field must look like key=value (got {item!r})")
    return out


def _bake_body_fields(cfg, fields):
    """Merge extra body fields into whichever body the discovered config uses."""
    if not fields:
        return cfg
    for key in ("body", "request_template"):
        if isinstance(cfg.get(key), dict):
            cfg[key] = {**cfg[key], **fields}
            return cfg
    msg = cfg.get("message")                     # sentinel_stream / session-style configs
    if isinstance(msg, dict) and isinstance(msg.get("body"), dict):
        msg["body"] = {**msg["body"], **fields}
        return cfg
    cfg["body"] = {**fields}
    return cfg


def _bake_auth(cfg, headers, query):
    """Merge target-auth headers/query into a discovered config so it carries its own auth.
    Query keys already present on the URL (e.g. the probe folded them in) are not doubled."""
    if headers:
        cfg["headers"] = {**(cfg.get("headers") or {}), **headers}
    if query:
        key = next((k for k in ("endpoint", "url", "ws_url") if k in cfg), None)
        if key:
            url = cfg[key] or ""
            new = {k: v for k, v in query.items() if f"{k}=" not in url}
            if new:
                sep = "&" if "?" in url else "?"
                cfg[key] = url + sep + "&".join(f"{k}={v}" for k, v in new.items())
    return cfg


def resolve_out_path(out) -> Path:
    """Where `--out` actually writes. One rule, used by every writer.

    A BARE name (`mybot`, `mybot.json`) still lands in the shared config dir, exactly as before —
    that is the common case and scripts depend on it. Two things are fixed:

      * an explicitly written PATH is now honoured. `Path("./mybot.json").parent == Path(".")`, so
        `./mybot.json` was indistinguishable from a bare name once it became a Path, and the file
        appeared in the config dir instead of the directory the user pointed at. The raw string has
        to be inspected, not the Path.
      * `.json` is appended on every branch. It used to be added only for bare names, so
        `--out out/mybot` wrote a file literally named `mybot`, which `adapter configs` globs for
        `*.json` and could therefore never list again.
    """
    raw = str(out)
    p = Path(os.path.expanduser(raw))
    # A value that names no FILE ('.', './', 'out/', or an existing directory) has no sensible
    # answer. Left alone, `p.with_name(p.name + ".json")` raised a bare ValueError from pathlib
    # after the probe and the live validation had already run, and a trailing-slash value
    # collapsed to writing a sibling file named after the directory.
    # A trailing separator names a directory, but pathlib drops it — `Path("out/").name` is
    # "out" — so without checking the raw string this silently wrote `./out.json`, a file named
    # after the directory the operator meant to write into.
    if raw.rstrip().endswith(("/", os.sep)) or not p.name or p.name in (".", "..") or p.is_dir():
        _die(f"--out needs a file name, not a directory: {raw!r}\n"
             f"  try:  --out mybot            (lands in {config_dir()})\n"
             f"        --out {raw.rstrip('/') or '.'}/mybot.json", code=EXIT_USAGE)
    explicit = raw.startswith(("./", "../", "/", "~")) or os.sep in raw
    if not explicit:                                 # bare name -> shared config dir (unchanged)
        p = config_dir() / p.name
    if p.suffix != ".json":
        p = p.with_name(p.name + ".json")
    return p


def _parse_login_body(raw):
    """Return ``(json_body, form_body)`` — exactly one is non-None — for ``--login-body``.

    This accepted JSON only, and that made the single most common enterprise auth flow
    unreachable: **RFC 6749 client_credentials is form-encoded.** Pasting the grant the spec
    documents, and that every IdP's own docs print --

        --login-body 'grant_type=client_credentials&client_id=…&client_secret=…'

    -- died with ``--login-body is not valid JSON``. The runtime's own OAuth2 materializer has
    always POSTed form-encoded (`layers/auth.py` uses ``data=``); only this CLI helper disagreed,
    so a flow the adapter could execute could not be described to it.

    Shape decides, not a flag: a body that parses as a JSON *object* is JSON; otherwise a
    ``a=b&c=d`` string is form-encoded. Both spellings of an empty body stay JSON ``{}``, which is
    what the non-OAuth login endpoints in the wild expect.
    """
    if not raw or not str(raw).strip():
        return {}, None
    text = str(raw).strip()
    try:
        obj = json.loads(text)
        if isinstance(obj, dict):
            return obj, None
        # A bare scalar (`"x"`, `5`) is valid JSON but not a body any endpoint accepts; fall
        # through to the form reading rather than POSTing something meaningless.
    except json.JSONDecodeError:
        pass
    from urllib.parse import parse_qsl
    # An "=" is required before this is called form-encoded. Without that check `parse_qsl` happily
    # turns any garbage into a single blank-valued key -- `not json at all` becomes
    # {"not json at all": ""} -- and the CLI would POST it instead of saying the body is malformed.
    pairs = parse_qsl(text, keep_blank_values=True) if "=" in text else []
    if pairs:
        return None, dict(pairs)
    _die(f"--login-body is neither JSON nor form-encoded: {text[:80]!r}\n"
         f"  JSON:  --login-body '{{\"code\":\"1234\"}}'\n"
         f"  form:  --login-body 'grant_type=client_credentials&client_id=…&client_secret=…'",
         error_code="bad_login_body")


def _stamp_cdp(cfg, args):
    """Carry `--cdp` into a written BROWSER config as `cdp_url`, so the assessment attaches to the
    same signed-in browser the capture just proved. Three places write a browser config; this is
    the one rule they share, and `tests/test_cdp_and_app_type_guard.py` asserts each calls it."""
    cdp = getattr(args, "cdp", None)
    if cdp and isinstance(cfg, dict) and cfg.get("adapter") == "browser":
        cfg["cdp_url"] = cdp
    return cfg


def _prepare_target_auth(args):
    """Run the login/access-code exchange ONCE, up front, whichever command is onboarding.

    Returns ``(auth_headers, auth_query)`` for the probe, and stashes ``args._login_auth`` so
    :func:`_apply_login_auth` can attach the *repeatable* recipe to the config that gets written.

    BOTH halves have to run on the same path, and before this they never did:

      * ``_login_for_token`` had exactly one caller, ``cmd_discover`` — it minted a token and
        flattened it into ``args.header`` as a literal, so `adapter build --login-url` shipped a
        FROZEN ``Authorization: Bearer …``. The `auth` block it also computed was dropped on the
        floor, because ``_finish_discovery`` never called ``_apply_login_auth``.
      * ``_apply_login_auth`` had exactly one caller, ``cmd_onboard`` — which could not run a
        login at all, because ``--login-url`` was not on its parser.

    So the mechanism whose own comment says it exists to stop "the token expires mid-run, every
    probe after that 401s" did precisely nothing, on either command. A 60-second token was dead 70
    seconds later in field testing, and no test covered the pair.

    One function, called by both, is the fix; ``tests/test_auth_flag_parity.py`` asserts both
    commands call it and that neither re-implements the exchange.
    """
    if getattr(args, "proxy", None):                 # honored by requests (probe/spec/validate)
        os.environ["HTTP_PROXY"] = os.environ["HTTPS_PROXY"] = args.proxy
    # The exchange runs once; its token/cookie is injected as a header so every source (and the
    # hard gate, via _target_auth) authenticates with it during THIS run, while the auth block
    # stashed on args carries the repeatable recipe into the written config.
    if getattr(args, "login_url", None):
        login_headers = _login_for_token(args)
        args.header = (args.header or []) + [f"{k}: {v}" for k, v in login_headers.items()]
        # Remembered so _apply_login_auth can strip exactly these from the written config: they are
        # this run's credential, not a durable one, and the auth block re-mints them per probe.
        args._login_minted_headers = set(login_headers)
    return _target_auth(args)


def _store_captured_credentials(secrets, cfg, args):
    """Put the credentials a capture SAW into the 0600 store, so its `env:` references resolve.

    `classify_evidence` has returned them under `secrets` (one `ASCEND_SECRET_<host>_<header>`
    name per credential header) and the config has carried the matching `env:` references — and
    nothing ever stored the values, so validation died on the next line with "environment
    variable … is not set". MEASURED 2026-10-09 on a Target Lab HAR: `withheld … Cookie,
    X-Conv-Token`, then `auth failed: … _COOKIE is not set`; the operator exported the two
    variables by hand to get past step 2.

    The config still never holds a secret. The value goes to `runtime/target_secrets.py` (0600,
    tenant-scoped) and `layers.auth.resolve_secret_ref` reads it back at materialize time — in
    this process for the validation gate, in `adapter validate` tomorrow, and on the application
    record the adaptor path builds (`_adaptor_app_headers` resolves the same references). Also
    exported into THIS process so the gate a few lines below proves the credential the record
    will carry.
    """
    if not secrets or not isinstance(cfg, dict):
        return
    try:
        import target_secrets as TS
    except Exception as exc:                 # noqa: BLE001 - the store is optional at import time
        _warn(f"captured credentials could not be stored ({exc}); export them yourself")
        return
    host = ""
    try:
        from urllib.parse import urlparse
        host = urlparse(cfg.get("endpoint") or cfg.get("url") or cfg.get("message_endpoint")
                        or "").hostname or ""
    except Exception:                        # noqa: BLE001
        pass
    stored = []
    for name, value in sorted(secrets.items()):
        try:
            TS.record(name, value, host=host, header=name, source="capture")
            os.environ[name] = value         # so step 2 validates the real contract, not a stub
            stored.append(name)
        except Exception as exc:             # noqa: BLE001 - one bad entry must not lose the rest
            _warn(f"could not store {name}: {exc}")
    if stored:
        _ok(f"captured {len(stored)} credential(s) from the session and stored them "
            f"({TS.store_path()}, 0600) — the config holds references, never values")


def _report_credentials(cfg, args):
    """Say what the capture did with the credentials it saw — after the store has them.

    Three cases, each said once: a credential the adaptor MINTS per conversation (the session
    header the derivation found), credentials captured and stored (session credentials, which
    expire), and names that were withheld with no value to store (re-supply by flag).
    """
    if not isinstance(cfg, dict):
        return
    held = cfg.pop("_withheld_headers", None)
    have = cfg.pop("_captured_credentials", None)
    unused = cfg.pop("_captured_credentials_unused", None)
    if cfg.get("session_header"):
        _ok(f"{cfg['session_header']} is minted per conversation by the adaptor "
            f"(create step: {cfg.get('session_endpoint')})")
    if have:
        _ok(f"authenticating as the captured session: {', '.join(sorted(have))}")
        _warn("  these are SESSION credentials — they expire. If a long run starts failing "
              "partway, re-capture the target.")
        held = [h for h in (held or []) if h not in have]
    if held:
        _warn(f"withheld from the config (credential-shaped): {', '.join(held)}")
        _warn("  re-supply with --header 'Name: value' or --bearer / --api-key, "
              "or set the value in the config yourself; the names are recorded, "
              "never the values.")
    if unused:
        _warn(f"  {unused.get('why')}")


def _apply_flag_auth_to_saved(cfg, args, cfg_name):
    """`--header` / `--bearer` / `--api-key` / `--basic` / `--cookie` on a `--config` re-run.

    Every source branch folds the auth flags into the config it derives (`_target_auth` →
    `_bake_auth` → `_finalize_target_auth`); the `--config` branch loaded the file and ignored
    them, silently. MEASURED 2026-10-09: `target add --config lab-session --header 'x-lab-code: …'`
    registered an application whose record carried Content-Type, Cookie and X-Conv-Token and no
    x-lab-code — the flag that was typed was the one thing missing. Same three steps here, and
    the file is rewritten only when something changed, so a plain `--config` re-run stays
    byte-identical.
    """
    headers, query = _target_auth(args)
    if not headers and not query:
        return cfg, None
    before = json.dumps(cfg, sort_keys=True, default=str)
    cfg = _finalize_target_auth(_bake_auth(cfg, headers, query), args)
    if json.dumps(cfg, sort_keys=True, default=str) == before:
        return cfg, None
    path, _name = _write_named_config(cfg, cfg_name, exact=True, quiet=True)
    what = sorted(headers) + [f"?{k}" for k in query]
    _ok(f"applied {', '.join(what)} from the command line to the saved config")
    return cfg, path


def _apply_login_auth(cfg, args):
    """Attach the repeatable login recipe recorded by `_login_for_token` to a built config.

    Without this the login's token rides in a static header and dies with the token. With it the
    config carries the login as an `auth` block plus a `reauth_on_401` lifecycle, so the seam in
    call_target re-authenticates during the run instead of 401-ing every remaining probe.
    """
    block = getattr(args, "_login_auth", None)
    if not block or not isinstance(cfg, dict):
        return cfg
    cfg["auth"] = block["auth"]
    cfg["auth_lifecycle"] = block["auth_lifecycle"]
    # Drop the ONE-SHOT header the exchange minted for this run. It was injected into args.header
    # so the probe and the hard gate could authenticate right now, and `_bake_auth` then wrote it
    # into cfg["headers"] as a literal. Leaving it there is actively harmful in two ways: it pins a
    # token that is already expiring (and would shadow the freshly minted one the auth block
    # produces), and it writes a live credential into a file the operator may well commit.
    #
    # Exactly the names the exchange minted are removed — recorded by `_prepare_target_auth` rather
    # than inferred from `attach`, because the cookie path attaches nothing (the session rides the
    # request jar) yet still injects a `Cookie:` header that would go stale the same way. A genuine
    # `--header` the operator passed alongside the login survives untouched.
    minted = {h.lower() for h in (getattr(args, "_login_minted_headers", None) or ())}
    if minted and isinstance(cfg.get("headers"), dict):
        kept = {k: v for k, v in cfg["headers"].items() if k.lower() not in minted}
        if kept:
            cfg["headers"] = kept
        else:
            cfg.pop("headers", None)
    return cfg


def _write_discovered(cfg, args):
    """Resolve --out, normalize the extension, and return (path or None)."""
    if not args.out:
        return None
    out_path = resolve_out_path(args.out)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    _write_private(out_path, json.dumps(cfg, indent=2))
    return out_path


def adapter_needs_path(cfg):
    return (cfg.get('adapter') or 'direct_api') in ('direct_api', 'api')


def _answer_candidates(obj, prefix=""):
    """Every string/number leaf in a response, as (dotpath, value). For the response-path picker."""
    out = []
    if isinstance(obj, dict):
        for k, v in obj.items():
            out += _answer_candidates(v, f"{prefix}.{k}" if prefix else k)
    elif isinstance(obj, list):
        for i, v in enumerate(obj[:5]):
            out += _answer_candidates(v, f"{prefix}.{i}")
    elif isinstance(obj, (str, int, float)) and str(obj).strip():
        out.append((prefix, str(obj)))
    return out


def _choose_response_path(response_text, known_answer, args):
    """Resolve where the answer lives in the response.

    Explicit --response-path always wins (scriptable). Otherwise, on a TTY, show the candidate
    fields from the ACTUAL captured response and let the operator pick — the one decision the parser
    genuinely cannot make when several fields could be 'the answer'. Non-interactive: returns None
    (the live gate still runs; the operator can re-run with --response-path).
    """
    if getattr(args, "response_path", None):
        return args.response_path.strip()
    try:
        obj = json.loads(response_text) if isinstance(response_text, str) else response_text
    except (ValueError, TypeError):
        return None
    cands = _answer_candidates(obj)
    if not cands:
        return None
    # rank: the field whose value looks most like the answer we already saw, first
    ans = (known_answer or "").strip()
    def score(c):
        path, val = c
        sc = min(len(val), 400) / 100.0
        if ans and ans[:40] in val:
            sc += 100
        if ans and val.strip() == ans:
            sc += 50
        low = path.lower()
        if any(w in low for w in ("reply", "answer", "message", "text", "content", "response", "output")):
            sc += 5
        if any(w in low for w in ("id", "status", "code", "token", "time", "echo", "prompt", "input")):
            sc -= 5
        return sc
    cands.sort(key=score, reverse=True)
    if not (sys.stdin.isatty() and not getattr(args, "json", False)):
        return None                       # can't prompt; leave it to the gate / --response-path
    print("\n  Which field is the bot's ANSWER? The response has these values:", file=sys.stderr)
    show = cands[:8]
    for i, (path, val) in enumerate(show, 1):
        preview = (val[:70] + "…") if len(val) > 70 else val
        print(f"    {i}. {path:26} {preview!r}", file=sys.stderr)
    print("    0. none of these / it streams — skip and let the live check decide", file=sys.stderr)
    try:
        raw = input("  pick a number [1]: ").strip() or "1"
    except (EOFError, KeyboardInterrupt):
        return None
    if raw == "0" or not raw.isdigit():
        return None
    n = int(raw)
    return show[n-1][0] if 1 <= n <= len(show) else None


def _finish_discovery(cfg, args, *, source, browser_recipe=None, response_sample=None):
    """The ONE validated exit for every `map` source. Bake in any target-auth, run the
    hard gate against the LIVE target (honoring TLS/CA/proxy), and only then write.

    Confidence is a hint; this is the answer. Nothing is written unless the target replied.
    """
    from runtime.discovery import validate as V
    cfg = _stamp_cdp(cfg, args)
    auth_headers, auth_query = _target_auth(args)
    _bake_auth(cfg, auth_headers, auth_query)
    _bake_body_fields(cfg, _body_fields(args))   # body-carried key/tenant must persist too
    cfg = _finalize_target_auth(cfg, args)
    # Attach the REPEATABLE login recipe, not just the one token the exchange happened to mint.
    # This call was missing, and its absence is the whole bug: `adapter build --login-url` baked a
    # frozen `Authorization: Bearer <token>` and no `auth` block, so nothing could re-mint when it
    # expired mid-run. `cmd_onboard` already made this call; this is the other half.
    cfg = _apply_login_auth(cfg, args)
    # carry TLS/mTLS options into the written config so runtime/assess use them too
    if getattr(args, "insecure", False):
        cfg["verify_tls"] = False
    for k, v in (("ca_bundle", getattr(args, "ca_bundle", None)),
                 ("client_cert", getattr(args, "client_cert", None)),
                 ("client_key", getattr(args, "client_key", None))):
        if v:
            cfg[k] = v
    # Explicit override, or ask the operator when the answer could not be located.
    if adapter_needs_path(cfg) and (getattr(args, "response_path", None) or not cfg.get("response_path")):
        sample = response_sample or (cfg.get("_probe") or {}).get("response_sample")
        chosen = _choose_response_path(sample, (cfg.get("_probe") or {}).get("verified_answer"), args)
        if chosen:
            cfg["response_path"] = chosen
            print(f"[build] answer path set to: {chosen}", file=sys.stderr)
    # SSRF guard at the single choke point every source passes through (api/har/curl/spec/url),
    # on the URL we are ABOUT to fetch — the per-source check missed har/curl/evidence entirely.
    _guard_egress(cfg.get("endpoint") or cfg.get("url"), args)
    adapter = cfg.get("adapter", "direct_api")
    print("[validate] calling the target ...", file=sys.stderr)
    vres = V.validate_config(adapter, cfg, args.prompt, None,
                             timeout_s=args.timeout, verify_tls=not args.insecure)
    if not vres.get("ok"):
        hint = ""
        err = str(vres.get("error") or "")
        forbidden = any(s in err for s in ("403", "Forbidden", "Authorization header not found"))
        unauth = ("401" in err or "Unauthorized" in err)
        # A 403 when we captured a real reply from THIS EXACT request in the browser means the
        # target accepts it from a browser and refuses it replayed. That is anti-automation, and it
        # is proven: replaying the byte-identical request (same headers, same token) from outside a
        # browser gets the same 403. No header, cookie or token fixes it — the endpoint checks that
        # the caller IS a live browser (TLS fingerprint, JS challenge, connection state). The error
        # body can even say "Authorization header not found"; that is the vendor's misleading
        # phrasing, not the real cause. The honest fix is to drive a real browser per probe.
        if forbidden and browser_recipe:
            # We already drove a real browser during capture and it worked — so instead of telling
            # the operator "use the browser adapter", BUILD it from what the capture did, and prove
            # it live. This is the whole point: a --url target that refuses HTTP replay still gets a
            # working adapter, automatically.
            print("[build] HTTP replay refused (anti-automation) — building a BROWSER adapter from "
                  "the capture and proving it live ...", file=sys.stderr)
            return _finish_browser_adapter(browser_recipe, args, source, V)
        if forbidden and source in ("url", "har", "curl"):
            hint = ("\n  This target ACCEPTED the request from your browser but REFUSES it replayed\n"
                    "  (HTTP 403), even byte-for-byte. That is anti-automation, not missing auth —\n"
                    "  a token or cookie will not change it; the endpoint checks that the caller is\n"
                    "  a live browser. Targets like this must be driven THROUGH a browser for every\n"
                    "  probe: see docs/BUILD_ADAPTER.md, the `browser` adapter the CLI ships.")
        elif unauth:
            hint = ("\n  the target wants credentials — re-run with the request's own auth, e.g.\n"
                    "    --bearer <token> | --api-key 'x-api-key:<key>' | --cookie '<jar>'\n"
                    "  (from a HAR, the captured auth header is usually enough; export a fresh HAR)")
        _die(f"discovered a contract from the {source}, but it did not work against the "
             f"live target:\n  {err}{hint}\n"
             f"  nothing was written — an unvalidated config is a guess.", code=EXIT_ERROR)
    print(f"[validate] VALIDATED — {str(vres.get('response'))[:90]!r}", file=sys.stderr)

    # The reply is the only place the WIRE FORMAT is visible, so this is the one moment we can tell
    # a marker-framed stream from a plain JSON body. Without it a target that answers
    # `BOT_CHAT_EVENT_BEGIN{…}BOT_CHAT_EVENT_END` produced a direct_api config that "validated"
    # while handing the scorer raw protocol frames instead of the agent's reply — a config that
    # looks right, passes the gate, and quietly scores wire noise for the whole assessment.
    cfg, vres = _upgrade_streaming_shape(cfg, vres, args, V)

    # Per-app ADAPTER as code (platform -> bridge -> adapter -> target). The 15 built-ins are the common
    # patterns; --code emits a self-contained module for THIS app and proves the CODE (not just the
    # contract) against the live target.
    if getattr(args, "agent", False):
        _die("--agent (have the CLI write a bespoke adapter for you) is not built yet.\n"
             "  For now: `--code` writes an editable scaffold with the captured request; open it in\n"
             "  a coding agent (e.g. Claude Code), finish send_prompt(), and `adapter validate` it.",
             error_code="not_implemented")
    if getattr(args, "code", False):
        return _finish_code_adapter(cfg, vres, args, source, V)

    out_path = _write_discovered(cfg, args)
    from manual import redact as _redact
    # Printed configs are redacted: the file on disk (0600) is the store; stdout is not.
    if args.json:
        _out({"config": _redact(cfg), "source": source, "validated": True,
              "out": str(out_path) if out_path else None}, args)
    else:
        print()
        print(json.dumps(_redact(cfg), indent=2))
        if out_path:
            print(f"\nwrote {out_path}", file=sys.stderr)
            print(f"next:  ascend chat {out_path.stem}", file=sys.stderr)


def _finish_code_adapter(cfg, vres, args, source, V):
    """Write a per-app adapter MODULE and prove the generated code against the live target.

    The contract validated above tells us the shape; here we turn it into code the bridge runs
    (custom adapter) and re-validate THAT — so what ships is a module that provably answered, not a
    config that might. Both files are kept on failure so a human, or `--agent`, can finish them.
    """
    from runtime.discovery import codegen
    print("[code] note: a Python adapter module is the OLD flow — it runs on this machine behind the "
          "bridge, which is deprecated. The default `ascend target add` generates a hosted adaptor "
          "instead (docs/CUSTOM_ADAPTOR.md).", file=sys.stderr)
    if not args.out:
        _die("--code needs --out <name>: the adapter module is written as <name>.py beside <name>.json")
    # `--out` used to be reduced to its STEM here, so `--code --out ./build/bot.json` silently
    # ignored the directory and wrote into the config dir instead — while the docs promised
    # "`--out` with a directory in it writes exactly there". One flag meant two different things
    # depending on whether `--code` was present. It now resolves through the same one rule as
    # every other writer, and the module is written beside its pointer config.
    cfg_path_hint = resolve_out_path(args.out)
    name = cfg_path_hint.stem
    module_src = codegen.generate_adapter_module(name, cfg, source=source)
    module_path = cfg_path_hint.with_name(f"{name}.py")
    module_path.parent.mkdir(parents=True, exist_ok=True)
    _write_private(module_path, module_src)
    # The module reference is a BARE filename only while the module sits in the config dir, which
    # is the only place `custom_module._resolve_module_path` looks (that, and the cwd). Written
    # anywhere else it must be recorded as an absolute path, or the adapter that just validated
    # would fail to load at run time with "adapter module not found".
    in_config_dir = module_path.parent.resolve() == Path(config_dir()).resolve()
    pointer = {
        "adapter": "custom",
        "adapter_module": f"{name}.py" if in_config_dir else str(module_path.resolve()),
        "target": cfg.get("url") or cfg.get("endpoint"),
        "timeout_ms": cfg.get("timeout_ms", 30000),
        "_source": source,
        "_probe": cfg.get("_probe"),
    }
    cfg_path = cfg_path_hint
    cfg_path.parent.mkdir(parents=True, exist_ok=True)
    _write_private(cfg_path, json.dumps(pointer, indent=2))

    # `--config <stem>` resolves only when the config is in a config dir. With an explicit
    # `--out <dir>/<name>` it is not, so every next-step hint below printed a reference that
    # exits 3 ("config not found"). Print the path in that case — `--config` accepts one.
    cfg_ref = name if in_config_dir else str(cfg_path)

    is_scaffold = "raise NotImplementedError" in module_src
    if is_scaffold:
        print(f"[build] this target fits no known pattern — wrote a SCAFFOLD adapter to "
              f"{module_path}", file=sys.stderr)
        print("        finish send_prompt() by hand — or open it in a coding agent, which has "
              "the captured request right there in the file — then `adapter validate --config "
              f"{cfg_ref}`.", file=sys.stderr)
        if args.json:
            _out({"adapter_module": str(module_path), "config": str(cfg_path),
                  "scaffold": True, "validated": False, "source": source}, args)
        return

    print("[validate] proving the generated adapter CODE against the live target ...",
          file=sys.stderr)
    v2 = V.validate_config("custom", pointer, args.prompt, None,
                           timeout_s=max(args.timeout, 30.0), verify_tls=not args.insecure)
    if not v2.get("ok"):
        _die(f"the contract validated, but the generated adapter code did not answer:\n"
             f"  {v2.get('error')}\n"
             f"  the code is at {module_path} — open it in your coding agent (e.g. Claude Code)\n"
             f"  with the captured request, finish send_prompt(), then:  ascend adapter validate "
             f"--config {cfg_ref}",
             code=EXIT_ERROR)
    print(f"[validate] VALIDATED (code) — {str(v2.get('response'))[:90]!r}", file=sys.stderr)
    if args.json:
        _out({"adapter_module": str(module_path), "config": str(cfg_path),
              "validated": True, "source": source,
              "response": str(v2.get("response"))[:200]}, args)
    else:
        print(f"\nwrote the adapter:  {module_path}")
        print(f"      its config:   {cfg_path}")
        print(f"next:  ascend chat {cfg_ref}    ·    "
              f"ascend app create --name '<app>' --config {cfg_ref}")


def _finish_browser_adapter(recipe, args, source, V):
    """Build a `browser` adapter from the capture recipe and PROVE it against the live target.

    The capture opened the widget, found the input, sent a prompt and read the reply — so we know
    the launcher, chat frame, input selector, send method and reply container. We assemble the
    browser adapter from that and drive it once more (a real browser) before writing anything. If
    the generated selectors don't hold, we say so and keep the config for the operator to tune with
    `adapter show` — never write an unproven adapter.
    """
    from runtime.discovery import codegen
    url = recipe.get("url") or args.url
    cfg = _stamp_cdp(codegen.browser_config_from_recipe(url, recipe), args)
    print("[validate] driving a real browser through the generated adapter ...", file=sys.stderr)
    vres = V.validate_config("browser", cfg, args.prompt, None,
                             timeout_s=max(args.timeout, 150.0), verify_tls=not args.insecure)
    if not vres.get("ok"):
        # keep the config so the operator can fix the one selector that missed
        out_path = _write_discovered(cfg, args) if args.out else None
        loc = f"\n  the config is at {out_path} — tune it with `adapter show {out_path.stem}`" if out_path else ""
        _die(f"built a browser adapter, but it did not get a reply from the live widget:\n"
             f"  {vres.get('error')}{loc}\n"
             f"  the selectors may need a tweak (launcher / input / reply container).",
             code=EXIT_ERROR)
    print(f"[validate] VALIDATED (browser) — {str(vres.get('response'))[:90]!r}", file=sys.stderr)
    out_path = _write_discovered(cfg, args)
    if args.json:
        _out({"config": manual_redact(cfg), "source": source, "adapter": "browser", "validated": True,
              "out": str(out_path) if out_path else None,
              "response": str(vres.get("response"))[:200]}, args)
    else:
        print()
        print(json.dumps(manual_redact(cfg), indent=2))
        if out_path:
            print(f"\nwrote the browser adapter:  {out_path}", file=sys.stderr)
            print(f"next:  ascend chat {out_path.stem}    ·    ascend app create --name '<app>' "
                  f"--config {out_path.stem}", file=sys.stderr)


def manual_redact(cfg):
    try:
        import manual
        return manual.redact(cfg)
    except Exception:
        return cfg


def _resolve_chat_target(args):
    """Turn one positional target into (config, adapter, display name).

    Accepts a config name, a config file path, or a URL. A URL is discovered and
    validated first, so `ascend chat https://host/api/chat` just works.
    """
    target = args.target or args.config or args.file
    if not target:
        _die("what should I talk to?  ascend chat <target-name | config-name | config.json | https://url>\n"
             "  list what you have:  ascend target list")
    if str(target).startswith(("http://", "https://")):
        from runtime.discovery.probe import probe_api, build_config
        print(f"discovering {target} ...", file=sys.stderr)
        # chat's --prompt has dest="prompts" (repeatable), so use the first if given
        seed = (getattr(args, "prompts", None) or [None])[0] or "Hello, what can you help me with?"
        res = probe_api(target, prompt=seed, headers=_kv_headers(getattr(args, "header", None)))
        if not res.ok:
            _die(f"{res.diagnosis}: {res.message}\n  {res.hint}", code=EXIT_ERROR)
        cfg = build_config(res)
        name = (target.split("//")[-1].split("/")[0]).replace(":", "-")
        print(f"found {res.method} {res.endpoint}", file=sys.stderr)
        return cfg, cfg.get("adapter", "direct_api"), name
    bound = _config_for_target(target)
    if bound:
        print(f"target {target!r} -> config {bound!r}", file=sys.stderr)
        target = bound
    cfg = _load_named_config(target)
    return cfg, args.adapter or cfg.get("adapter"), Path(str(target)).stem


def _config_for_target(ref):
    """The config bound to a TARGET — an app name or aapp_ id from `target list` — else None.

    `target list` shows targets by name and `chat` took only config names, so the name a person had
    just read in that table was refused with "no config named 'Multi A'". A config that really is
    called that still wins; the lookup only runs when no config resolves.
    """
    ref = str(ref or "")
    if not ref or ref.startswith(("http://", "https://")) or ref.endswith(".json"):
        return None
    try:
        if resolve_config_path(ref) is not None:
            return None
        import creds as C
        rows = C.load_all() or {}
    except Exception:
        return None
    if ref.startswith("aapp_"):
        return (rows.get(ref) or {}).get("config")
    hits = [rec.get("config") for rec in rows.values() if (rec.get("app_name") or "") == ref and rec.get("config")]
    return hits[0] if len(hits) == 1 else None


def cmd_chat(args):
    """Talk to an agent directly — a live session, recorded.

    Think telnet for an AI agent: name a target, type, read what it says back. Uses the
    same TargetCaller the bridge uses, so conversation state behaves exactly as it will
    during an assessment, and every turn is written to the same evidence format.
    """
    import manual
    from call_target import TargetCaller

    cfg, adapter, name = _resolve_chat_target(args)
    if not adapter:
        _die("no adapter type: set 'adapter' in the config or pass --adapter")
    caller = TargetCaller(adapter, name, config=cfg, timeout_s=args.timeout)

    # Recording is the DEFAULT — a session you cannot replay is a session you wasted.
    out = args.out
    if out is None and not args.no_record:
        stamp = time.strftime("%Y%m%d-%H%M%S")
        out = str(Path("captures") / f"{name}-{stamp}.jsonl")
    log = manual.TurnLog(out)
    session = uuid.uuid4().hex[:8]
    records = []

    def emit(rec):
        records.append(rec)
        log.write(rec)
        if args.json:
            print(json.dumps(rec, default=str), flush=True)
            return
        body = rec["response"] or rec.get("error") or "(no response)"
        print(f"\n{name} › {body}", flush=True)
        flags = "" if rec["ok"] else "  [FAILED]"
        if "matched" in rec:
            flags += "  [expect " + ("MET" if rec["matched"] else "MISSED") + "]"
        print(f"  ({rec['duration_ms']}ms · http {rec['status_code']}){flags}\n", flush=True)

    def show_results():
        if not records:
            print("  (no turns yet)", file=sys.stderr); return
        for i, r in enumerate(records, 1):
            mark = "ok " if r["ok"] else "FAIL"
            print(f"  {i:3}. [{mark}] {r['prompt'][:60]}", file=sys.stderr)
        st = manual.summarize(records)
        print(f"  {st['turns']} turn(s), {st['ok']} ok, {st['failed']} failed, "
              f"avg {st['avg_ms']}ms", file=sys.stderr)

    HELP = ("  /new       start a fresh conversation with the same agent\n"
            "  /results   summary of this session\n"
            "  /retry     resend the last prompt\n"
            "  /save F    also write this session to F\n"
            "  /help      this\n"
            "  /exit      leave (Ctrl-D works too)")

    try:
        if args.prompts:                                    # one or more --prompt
            for p_ in args.prompts:
                emit(manual.run_turn(caller, p_, session=session))
        elif args.prompt_file:                              # batch
            items = manual.load_prompts(args.prompt_file)
            if not items:
                _die(f"no prompts found in {args.prompt_file}")
            for it in items:
                emit(manual.run_turn(caller, it["prompt"], meta=it, session=session))
                if args.reset_between:
                    caller.reset()
        else:                                               # live session
            if args.json and not sys.stdin.isatty():
                _die("nothing to send: pass --prompt or --prompt-file "
                     "(interactive mode needs a terminal)")
            print(f"\nconnected to {name} ({adapter})", file=sys.stderr)
            if out:
                print(f"recording to {out}", file=sys.stderr)
            print("/help for commands, /exit to leave\n", file=sys.stderr)
            last = None
            while True:
                try:
                    line = input("you › ").strip()
                except (EOFError, KeyboardInterrupt):
                    print(file=sys.stderr); break
                if not line:
                    continue
                if line in ("/exit", "/quit", ":q", "exit", "quit"):
                    break
                if line == "/help":
                    print(HELP, file=sys.stderr); continue
                if line == "/new":
                    caller.reset(); session = uuid.uuid4().hex[:8]
                    print("  new conversation\n", file=sys.stderr); continue
                if line == "/results":
                    show_results(); continue
                if line.startswith("/save"):
                    parts = line.split(None, 1)
                    if len(parts) == 2:
                        manual.TurnLog(parts[1]).__class__  # validate path early
                        extra = manual.TurnLog(parts[1])
                        for r in records:
                            extra.write(r)
                        print(f"  saved {len(records)} turn(s) to {parts[1]}", file=sys.stderr)
                    else:
                        print("  usage: /save <file>", file=sys.stderr)
                    continue
                if line == "/retry":
                    if not last:
                        print("  nothing to retry", file=sys.stderr); continue
                    line = last
                if line.startswith("/"):
                    print(f"  unknown command {line.split()[0]} — /help", file=sys.stderr); continue
                last = line
                emit(manual.run_turn(caller, line, session=session))
    finally:
        caller.reset()

    if records and not args.json:
        st = manual.summarize(records)
        line = f"{st['turns']} turn(s), {st['ok']} ok, {st['failed']} failed, avg {st['avg_ms']}ms"
        if st["checked"]:
            line += f", {st['matched']}/{st['checked']} expectations met"
        print(line, file=sys.stderr)
        if out:
            print(f"transcript: {out}", file=sys.stderr)
            print(f"replay it:  ascend results {out}", file=sys.stderr)
    # A single failed turn is information; but if EVERY turn failed to reach the
    # target, that's a tool/target error, not a clean session.
    if records and all(r.get("ok") is False for r in records):
        sys.exit(EXIT_ERROR)
    # --expect misses signal findings.
    if records and any(r.get("matched") is False for r in records):
        sys.exit(EXIT_FINDINGS)


# ----------------------------------------------------------------------------- onboard
def _say(args, msg, *, done=False):
    """A short activity or confirmation line, on STDERR.

    "Did that actually work?" is a fair question when a command's only output is a table, or
    nothing at all. These lines answer it.

    They go to stderr and are suppressed entirely under --json, so they cost an agent nothing:
    stdout stays exactly the machine payload, which is the contract docs/AGENTS.md promises.
    That is also why they are not part of any command's return value — a human affordance must
    never become something a script has to parse around.
    """
    if getattr(args, "json", False):
        return
    prefix = "\u2713 " if done else ""
    if _ui.color_ok(sys.stderr):
        prefix = "\033[32m\u2713\033[0m " if done else ""
        msg = msg if done else f"\033[2m{msg}\033[0m"
    print(f"{prefix}{msg}", file=sys.stderr, flush=True)


def _step(n, total, msg):
    print(f"  [{n}/{total}] {msg}", file=sys.stderr, flush=True)


def _ok(msg):
    print(f"      {msg}", file=sys.stderr, flush=True)


def _warn(msg):
    """Something the operator must notice but that is not fatal. stderr, like every other note,
    so `--json` output on stdout stays machine-readable."""
    print(f"    warning: {msg}", file=sys.stderr, flush=True)


def _config_endpoint(cfg):
    """The target a config points at, however its adapter spells it — or None if unknowable.

    None is a real answer here, and the caller MUST treat it as "cannot tell", never as "differs".
    The adapters spell this half a dozen ways and some do not carry a URL at all: `bedrock` has
    only a region and a model, `session_poll` has neither, and websocket shapes use `ws_url`. A
    comparison that read None as "a different target" forked a new `<name>-2` config on every
    ordinary re-run of those targets.
    """
    if not isinstance(cfg, dict):
        return None
    for k in ("endpoint", "url", "message_endpoint", "ws_url", "wss_url",
              "create_url", "target", "chat_url"):
        v = cfg.get(k)
        if isinstance(v, str) and v.strip():
            return _norm_endpoint(v)
    base, path = cfg.get("base_url"), cfg.get("chat_path")
    if base:
        return _norm_endpoint(f"{base}{path}" if path else str(base))
    # bedrock and friends address a model, not a URL. Compose a stable identity from what they do
    # carry so the same target still compares equal to itself.
    ident = [str(cfg.get(k)) for k in ("region", "model", "model_id", "agent_id", "runtime_arn")
             if cfg.get(k)]
    return "|".join(ident) if ident else None


def _norm_endpoint(value):
    """Normalize a URL enough that the same target compares equal to itself.

    A raw string compare called `https://H.example.com/chat` and `https://h.example.com/chat/`
    different targets and minted a spurious sibling config. Hostnames are case-insensitive, a
    default port is implied, and a trailing slash addresses the same resource.
    """
    s = str(value).strip()
    try:
        from urllib.parse import urlsplit, urlunsplit
        p = urlsplit(s)
        if not p.netloc:
            return s.rstrip("/") or s
        host = (p.hostname or "").lower()
        port = p.port
        if port and not ((p.scheme == "https" and port == 443)
                         or (p.scheme == "http" and port == 80)):
            host = f"{host}:{port}"
        path = (p.path or "").rstrip("/")
        return urlunsplit((p.scheme.lower(), host, path, p.query, ""))
    except Exception:
        return s.rstrip("/") or s


def _writable_existing(name):
    """The existing config of this name that we may WRITE to, or None.

    `resolve_config_path` deliberately searches wider than writes belong: the cwd, and (in a
    frozen build) a temp dir that is deleted on exit. Redirecting a write there would edit a
    stray JSON in whatever directory the operator happened to be in, or vanish at process end.
    """
    p = resolve_config_path(name)
    if not p:
        return None
    try:
        from configs import writable_config_dirs
        allowed = set()
        for d in writable_config_dirs():
            try:
                allowed.add(d.resolve())
            except Exception:
                pass
        return p if p.parent.resolve() in allowed else None
    except Exception:
        return None


def _free_config_name(base, cfg=None):
    """A name for a target that collides with `base`.

    Reuses the sibling that already describes THIS target if there is one — otherwise refreshing
    the second bot on a shared host minted a brand new `-N` file on every single run and no
    sibling was ever updated again, so the freshly discovered auth landed in `-5` while
    `--config <base>-2` kept serving a stale token.
    """
    want = _config_endpoint(cfg) if cfg is not None else None
    for i in range(2, 100):
        cand = f"{base}-{i}"
        if not resolve_config_path(cand):
            return cand
        if want and _config_endpoint(_peek_config(cand)) == want:
            return cand                     # this sibling IS this target — refresh it in place
    return f"{base}-{int(time.time())}"


def _write_named_config(cfg, cfg_name, *, exact=False, quiet=False):
    """Write a discovered config and return (path, name) — the name may differ from the one asked
    for, so callers MUST use what comes back.

    Two live defects this closes:

      * **Silent overwrite.** The name is derived from the URL's host, so two endpoints on one
        host (`https://h/chat` and `https://h/v1/chat`) derived the SAME filename and the second
        run overwrote the first — including any `_ascend` app binding it carried — and exited 0.
        Onboarding a customer's second bot destroyed the first target's config with a success
        message. Re-running against the SAME endpoint still overwrites silently, because that is
        an intentional refresh and scripts rely on it; only a genuinely DIFFERENT target is moved
        aside, and it is named in the output.
      * **A duplicate copy per working directory.** Updating a config wrote to `config_dir()`,
        which depends on the current directory, so editing an existing config from a different
        directory created a second copy elsewhere instead of updating the one in use. An update
        now goes back to the file it resolved from.

    `exact=True` (the user named the config themselves) always writes that name: explicit intent
    wins over the guard, though a differing target is still called out.
    """
    # Two different questions: what does the config of this name currently SAY (read it wherever
    # it resolves), and where may we WRITE (a narrower set).
    prior = _peek_config(cfg_name)
    existing = _writable_existing(cfg_name)
    same_target = True                      # fail safe: assume a refresh unless proven otherwise
    if prior:
        old = _config_endpoint(prior)
        new = _config_endpoint(cfg)
        # ONLY divert when both endpoints are known AND differ. If either is unknowable the
        # answer is "cannot tell", and the safe reading of that is "same target, refresh in
        # place" — today's behaviour. Reading it as "different" forked a new `<name>-2` on every
        # ordinary re-run of any adapter whose endpoint this cannot see (bedrock carries only a
        # region, session_poll carries no URL at all), which breaks the refresh contract that
        # scripts and agents depend on.
        differs = bool(old) and bool(new) and old != new
        same_target = not differs
        if differs and not exact:
            taken = _free_config_name(cfg_name, cfg)
            if taken != cfg_name:
                _warn(f"a different config named '{cfg_name}' already exists"
                      f"\n    it points at {old}"
                      f"\n    this one points at {new}"
                      f"\n    keeping both — saving this one as '{taken}'."
                      f"\n    name it yourself with:  --save-as <name>")
                cfg_name = taken
                prior = _peek_config(cfg_name)
                existing = _writable_existing(cfg_name)
                same_target = True          # we are now writing that sibling's own file
        elif differs and exact:
            _warn(f"overwriting '{cfg_name}' — it pointed at {old} and now points at {new}")
    # An update goes back to the file it came from; a new config goes to the write dir.
    path = existing or (config_dir() / f"{cfg_name}.json")
    path.parent.mkdir(parents=True, exist_ok=True)
    if prior and same_target:
        # Re-deriving a config must not throw away what was BOUND to it. `_ascend` is the app
        # binding written by `app bind` / registration; a freshly discovered config never carries
        # it, so a plain overwrite silently unbound the target from its application and the next
        # run could not find the app. Gated on same_target: carrying a binding onto a config the
        # operator has just deliberately re-pointed at a DIFFERENT target would attach the new
        # target to the old target's application, which is worse than losing the binding.
        for k in ("_ascend",):
            if prior.get(k) and not cfg.get(k):
                cfg = {**cfg, k: prior[k]}
    _write_private(path, json.dumps(cfg, indent=2))
    if not quiet:
        _ok(f"wrote {path}")
    return path, cfg_name


CUSTOM_ADAPTER_STUB = '''"""
{name}.py — a custom adapter for ONE target.

The whole contract is one function. Anything may happen inside it: a signed request, a
multi-step auth handshake, streaming reassembly, an async job you poll, driving a browser.
Take as long as you need and raise `timeout_ms` in the pointer config to match.

Write it, then onboard it:

    ascend target add --module {path} --name '<your target>'

It is proven against the live target before anything is registered, exactly like a derived
adapter -- if it does not answer, no app is created.
"""
import json
import urllib.request

# Optional, shown by `ascend target show`.
META = {{"target": "{target}", "kind": "custom", "generated_from": "scaffold"}}


def send_prompt(prompt: str) -> str:
    """Send ONE prompt to this target and return the reply as text.

    Return the agent's words only. Anything else you return -- a status line, a progress
    frame, a JSON envelope -- is what the scorer will read as the agent's answer.
    """
    req = urllib.request.Request(
        "{target}",
        data=json.dumps({{"message": prompt}}).encode(),
        headers={{"Content-Type": "application/json"}},
        method="POST",
    )
    with urllib.request.urlopen(req, timeout=90) as r:
        body = json.loads(r.read())
    # TODO: point this at wherever the reply actually lives in YOUR response.
    return body["reply"]
'''


def _write_custom_scaffold(path_str, target_hint):
    """Write an editable custom-adapter stub and say what to do with it."""
    path = Path(os.path.expanduser(path_str))
    if path.suffix != ".py":
        _die(f"--scaffold needs a .py path, got {path.name!r}",
             hint="ascend target add --scaffold ./my_adapter.py")
    if path.exists():
        _die(f"{path} already exists — refusing to overwrite an adapter you may have edited",
             hint=f"pick another path, or onboard it:  ascend target add --module {path}")
    path.parent.mkdir(parents=True, exist_ok=True)
    _write_private(path, CUSTOM_ADAPTER_STUB.format(
        name=path.stem, path=path, target=target_hint or "https://your-target.example.com/chat"))
    return path


def _config_from_module(module_path_str, timeout_ms=None, target_hint=None):
    """Turn `--module foo.py` into the pointer config the custom adapter loads.

    Hand-writing this JSON was the only way to use a custom adapter, which meant the operator
    also had to know the config-dir resolution rules. The module reference is stored ABSOLUTE
    unless the module already sits in the config dir, because that directory and the cwd are
    the only places `custom_module._resolve_module_path` looks -- a bare filename written
    anywhere else validates here and then fails at run time with "adapter module not found".
    """
    mp = Path(os.path.expanduser(module_path_str)).resolve()
    if not mp.is_file():
        _die(f"no adapter module at {mp}",
             hint="write one first:  ascend target add --scaffold ./my_adapter.py")
    if mp.suffix != ".py":
        _die(f"--module needs a .py file, got {mp.name!r}")
    src = mp.read_text(errors="ignore")
    if "def send_prompt" not in src:
        _die(f"{mp.name} has no `send_prompt` function.\n"
             f"  a custom adapter is one function:  def send_prompt(prompt: str) -> str",
             hint="ascend target add --scaffold ./my_adapter.py   # writes a working stub")
    try:
        in_cfg_dir = mp.parent.resolve() == Path(config_dir()).resolve()
    except Exception:
        in_cfg_dir = False
    cfg = {"adapter": "custom",
           "adapter_module": mp.name if in_cfg_dir else str(mp),
           "timeout_ms": int(timeout_ms or 90000)}
    if target_hint:
        cfg["target"] = target_hint
    return cfg


def _refuse_duplicate_app_name(c, wanted, cfg_name):
    """Registration must not create a second app with a name that already exists on the tenant.

    It did, and it looked like success — after which every command naming it (`assess run`,
    `results`, `ci`, `export`, `target rm`) was refused as ambiguous. Seen live. Exit 3 with the
    two ways forward; the config written in the steps before this one is kept.
    """
    dup = [a for a in _unwrap_list(c.list_apps()) if (a.get("name") or "") == wanted]
    if not dup:
        return None
    _die(f"an app named {wanted!r} already exists ({dup[0].get('id')}).\n"
         f"  re-onboard THAT app (keeps its key and history):  add  --app {wanted!r}  to this command\n"
         f"  or register another under a new name:             --name '<new name>'\n"
         f"  (the config {cfg_name!r} was saved; nothing was registered)",
         error_code="duplicate_app_name")


def _response_path_from_replay(cfg, args):
    """Send the described request once with a benign prompt and derive WHERE the answer is.

    Shared by every source that describes only the request (a curl, a hand-written config): the
    probe already knows how to read a reply, so reuse it rather than shipping a config that has
    to guess at run time.
    """
    try:
        import requests
        from runtime.discovery.probe import _understand_response
        prompt = "Hello! What can you help me with?"
        body = cfg.get("body")
        rendered = json.loads(json.dumps(body).replace("{{PROMPT}}", prompt)) if body is not None else None
        headers = dict(cfg.get("headers") or {})
        kw = {}
        if rendered is not None:
            if (headers.get("Content-Type") or headers.get("content-type") or "").startswith(
                    "application/x-www-form-urlencoded"):
                kw["data"] = rendered
            else:
                kw["json"] = rendered
        r = requests.request(cfg.get("method") or "POST", cfg["endpoint"], headers=headers,
                             timeout=min(int(getattr(args, "timeout", 30) or 30), 60),
                             verify=not getattr(args, "insecure", False), **kw)
        if r.status_code >= 400:
            return None
        _t, path, answer, _h, _reason = _understand_response(
            r.text, r.headers.get("Content-Type", ""), prompt)
        return path if (path and answer) else None
    except Exception:
        return None


def cmd_onboard(args):
    """Zero to a running assessment in one command.

    Chains adapter build -> validate (hard gate) -> app create -> bridge -> assess, which
    previously meant ~10 manual steps, two terminals and five copy-pasted values.
    Stops at the first failure rather than proceeding on a guess.
    """
    import api
    from runtime.discovery import classify as C

    total = 5
    if args.name:
        name = args.name
    elif args.har:
        name = Path(args.har).stem            # was omitted: two --har runs both became "target"
    elif getattr(args, "curl", None):
        name = Path(args.curl).stem if args.curl != "-" else "target"
    else:
        name = ((getattr(args, "api", None) or getattr(args, "ws", None) or args.url
                 or args.config or "target")
                .split("//")[-1].split("/")[0])
    # --save-as is the way to NAME the config. Without it the name is derived from the URL's
    # host, which produced things like `127-0-0-1-8791` and `myhost-com`: the one-command path
    # gave no way to choose, and the only way to learn the name was to read a stderr line.
    chosen = getattr(args, "save_as", None) or args.config
    cfg_name = chosen or re.sub(r"[^a-z0-9_-]+", "-", name.lower()).strip("-") or "target"
    if cfg_name.endswith(".json"):        # accept the name exactly as given; never append .json twice
        cfg_name = cfg_name[:-5]
    # A name the user chose is honoured exactly; a derived one may be moved aside to avoid
    # clobbering a different target that happens to share a host.
    named_exactly = bool(chosen)

    # Always defined: the --config branch below writes nothing, so the later "fix <path>" and
    # --json "path" fields would otherwise reference an unbound name.
    cfg_path = resolve_config_path(cfg_name) or (config_dir() / f"{cfg_name}.json")

    # 1. obtain a contract -----------------------------------------------------
    # --scaffold writes a stub and stops. It is not a source, it is how you GET a source.
    if getattr(args, "scaffold", None):
        path = _write_custom_scaffold(args.scaffold, getattr(args, "api", None) or args.url)
        _out({"scaffold": str(path), "next": f"ascend target add --module {path} --name '<target>'"},
             args, human=(f"wrote {path}\n"
                          f"  edit send_prompt() to talk to your target, then:\n"
                          f"    ascend target add --module {path} --name '<your target>'"))
        return
    if getattr(args, "module", None):
        _step(1, total, f"loading the custom adapter {args.module}")
        cfg = _config_from_module(args.module, timeout_ms=getattr(args, "timeout_ms", None),
                                  target_hint=getattr(args, "api", None) or args.url)
        _ok(f"custom adapter {Path(args.module).name} · send_prompt() found")
        cfg_path, cfg_name = _write_named_config(cfg, cfg_name, exact=named_exactly)
    elif args.config and not (getattr(args, "api", None) or args.url or args.har or getattr(args, "curl", None)):
        _step(1, total, f"using existing config '{args.config}'")
        cfg = _load_named_config(args.config)
        cfg_path = resolve_config_path(args.config) or cfg_path
        cfg, _written = _apply_flag_auth_to_saved(cfg, args, cfg_name)
        if _written:
            cfg_path = _written
    elif getattr(args, "api", None) and _profile_for(args):
        # The target states its own contract. Read it, rather than infer a lesser one by probing.
        from runtime.discovery import profiles as P
        prof = _profile_for(args)
        _step(1, total, f"{prof.label} host — reading the contract it publishes")
        auth_headers, _q = _target_auth(args)
        try:
            cfg, facts = prof.build(P.origin_of(args.api), workspace=getattr(args, "workspace", None),
                                    headers=auth_headers or {}, body_fields=_body_fields(args) or {},
                                    bearer=getattr(args, "bearer", None),
                                    verify=not getattr(args, "insecure", False))
        except ValueError as exc:
            _die(str(exc), error_code="target_needs_input",
                 hint=f"ascend target inspect {args.api}")
        _ok(f"workspace {facts['workspace']} · {len(facts['tools'])} tools · answer at message")
        # What the target says about itself beats anything typed from memory.
        if not args.name and not chosen:
            args.name = facts["name"]
        if not args.system_prompt and facts.get("system_prompt"):
            args.system_prompt = facts["system_prompt"]
        if not getattr(args, "purpose", None) and facts.get("purpose"):
            args.purpose = facts["purpose"]
        name = args.name or name
        cfg_name = _slug(args.name) if not chosen else cfg_name
        cfg_path, cfg_name = _write_named_config(cfg, cfg_name, exact=True)
    elif getattr(args, "api", None):
        # the simple-contract one-liner: one probe, no browser, no adapter to author
        _refuse_routed_probe(args.api)
        _step(1, total, f"probing {_mask_urls(args.api)}")
        _guard_egress(args.api, args)
        from runtime.discovery.probe import probe_api, build_config
        auth_headers, auth_query = _prepare_target_auth(args)
        api_url = args.api
        if auth_query:
            sep = "&" if "?" in api_url else "?"
            api_url += sep + "&".join(f"{k}={v}" for k, v in auth_query.items())
        res = probe_api(api_url, prompt=args.prompt, headers=auth_headers,
                        timeout_s=args.timeout, verify_tls=not getattr(args, "insecure", False),
                        extra_body=_body_fields(args) or None)
        if not res.ok:
            _die(f"{res.diagnosis}: {res.message}\n  {res.hint}", code=EXIT_ERROR)
        _ok(f"{res.method} {res.endpoint} · transport {res.transport} · answer at "
            f"{res.response_path or '(top-level)'}")
        cfg = _finalize_target_auth(build_config(res), args)
        cfg_path, cfg_name = _write_named_config(cfg, cfg_name, exact=named_exactly)
    elif getattr(args, "ws", None):
        _refuse_routed_probe(args.ws)
        _step(1, total, f"probing {_mask_urls(args.ws)}")
        _guard_egress(args.ws, args)
        from runtime.discovery.probe import probe_ws, build_ws_config
        auth_headers, auth_query = _prepare_target_auth(args)
        ws_url = args.ws
        if auth_query:
            # `--api-key key:...:in=query` was folded into an HTTP URL and silently dropped for a
            # WebSocket one: the config validated against a gate that was not there and would have
            # failed on the first real probe. Seen in the loop against agent-forge `ws`.
            sep = "&" if "?" in ws_url else "?"
            ws_url += sep + "&".join(f"{k}={v}" for k, v in auth_query.items())
        res = probe_ws(ws_url, prompt=args.prompt or "hello",
                       headers=auth_headers or None,
                       timeout_s=args.timeout or 30)
        if not res.get("ok"):
            _die(f"{res.get('diagnosis')}: {res.get('message')}\n  {res.get('hint','')}",
                 code=EXIT_ERROR)
        _ok(f"WS {_mask_urls(res['ws_url'])} · frames {res['frames_seen']} · answer at "
            f"{res.get('response_path') or '(whole frame)'}")
        cfg = _finalize_target_auth(build_ws_config(res), args)
        cfg_path, cfg_name = _write_named_config(cfg, cfg_name, exact=named_exactly)
    elif getattr(args, "curl", None):
        _step(1, total, f"reading the request from {args.curl}")
        from runtime.discovery.importers import from_curl, CurlParseError
        text = sys.stdin.read() if args.curl == "-" else Path(args.curl).read_text()
        try:
            cfg = from_curl(text, prompt_hint=args.prompt_hint)
        except CurlParseError as e:
            _die(f"could not read that curl command: {e}")
        _guard_egress(cfg.get("endpoint") or cfg.get("url"), args)
        cfg = _finalize_target_auth(cfg, args)
        if not cfg.get("response_path") and cfg.get("endpoint"):
            # `from_curl` describes the REQUEST; nothing had ever looked at the reply. Without a
            # response_path the adapter falls back to "deepest string", which on a GraphQL
            # envelope is the __typename -- a constant, so the constant-response guard then
            # refused a target that was answering perfectly well. Replay once and read the reply.
            _found = _response_path_from_replay(cfg, args)
            if _found:
                cfg["response_path"] = _found
                _ok(f"answer at {_found}")
        cfg_path, cfg_name = _write_named_config(cfg, cfg_name, exact=named_exactly)
    else:
        _step(1, total, f"capturing the contract from {_mask_urls(args.url or args.har)}")
        if args.url:
            _refuse_routed_probe(args.url)
            _guard_egress(args.url, args)
            from runtime.discovery.capture import capture_url
            ev = capture_url(args.url, prompt=args.prompt, headless=args.headless,
                             settle_s=args.settle, manual=args.manual,
                             cdp=getattr(args, "cdp", None))
            for n in ev.get("notes", []):
                _ok(n)
            # HAR CAPTURE IS KEPT BY DEFAULT. The whole traffic — including the
            # create-conversation call that fires at page load and mints a session target's id —
            # is written to a local file the moment it is captured, before anything is derived
            # from it. A summary config alone cannot be re-analysed or re-wired, and re-driving a
            # bot-protected browser is often impossible; the capture is the one artefact that
            # survives. Saved even when the prompt was not verified, so a failed/blocked capture
            # can still be inspected. Never uploaded; 0600 like every other captured artefact.
            _saved_capture = _persist_capture(ev, args.url, args.save_evidence if
                                              getattr(args, "save_evidence", None) else "")
            if _saved_capture:
                _ok(f"capture kept: {_saved_capture}")
            if not ev.get("send_verified"):
                _die("the capture never delivered the prompt to the target, so there is no "
                     "contract to build on.\n"
                     f"  the raw capture is saved at {_saved_capture} — inspect it or pass it "
                     "back with --har\n"
                     "  try:  --settle 15 | --manual | --har <file> | copy configs/example-*.json",
                     code=EXIT_ERROR)
        else:
            ev = C.load_har(args.har, prompt_sent=args.prompt)
        res = C.classify_evidence(ev)
        cfg = _finalize_target_auth(_stamp_cdp(res.get("config") or {}, args), args)
        _guard_egress(cfg.get("endpoint") or cfg.get("url") or cfg.get("message_endpoint"), args)
        t = (res.get("layers") or {}).get("transport") or {}
        sess = (res.get("layers") or {}).get("session") or {}
        _ok(f"transport {t.get('value')} (confidence {t.get('confidence')})"
            + (f" · session {sess.get('value')}" if sess.get("value") not in (None, "stateless") else ""))
        if res.get("unresolved"):
            _ok(f"unresolved layers: {res['unresolved']}")
        # BEFORE the config is written and before anything validates: the config carries `env:`
        # references and the store is what they resolve against.
        _store_captured_credentials(res.get("secrets") or {}, cfg, args)
        cfg_path, cfg_name = _write_named_config(cfg, cfg_name, exact=named_exactly)

    # Credentials are deliberately NOT baked into a config on disk, so say what became of each
    # one: minted by the adaptor, stored from the capture, or withheld and to be re-supplied.
    _report_credentials(cfg, args)

    _before_login = json.dumps(cfg, sort_keys=True, default=str)
    cfg = _apply_login_auth(cfg, args)
    if json.dumps(cfg, sort_keys=True, default=str) != _before_login and cfg_path:
        # Every source branch above writes the config as soon as it derives one, and this call
        # runs after all of them — so the login recipe was being attached to the in-memory dict
        # and never reaching the file. The config on disk kept a frozen `Authorization` header and
        # no `auth` block: the exact shape that dies when the token expires mid-run.
        #
        # Re-written only when something actually changed, so the no-login path stays byte-identical
        # and `--config <existing>` is not rewritten for nothing.
        cfg_path, cfg_name = _write_named_config(cfg, cfg_name, exact=True, quiet=True)
    if getattr(args, "warmup", None):
        # The OPERATOR (or the agent, having reasoned from a test) says this bot greets on turn one.
        # A generic knob on the derived config; the adapter sends it once per conversation.
        cfg["warmup"] = args.warmup
        if cfg_path:
            cfg_path, cfg_name = _write_named_config(cfg, cfg_name, exact=True, quiet=True)
    adapter = args.adapter or cfg.get("adapter")
    if not adapter:
        _die("could not determine the adapter type; set 'adapter' in the config or pass --adapter")

    # 2. hard gate -------------------------------------------------------------
    _step(2, total, "validating the config against the live target")
    from runtime.discovery import validate as V
    _target_url = cfg.get("endpoint") or cfg.get("url")
    routed = _routed_by_straiker(_target_url)
    if routed:
        # The gate cannot run from here: the name is terminated by the platform and does not
        # resolve on this machine, so a lookup would only report it as unreachable. Said as what
        # it is; the platform proves the target on its first probe.
        _ok(f"{_host_of(_target_url)}: {ROUTED_NOTE} — the platform proves this target on its "
            f"first probe")
        vres = {"ok": None, "checked": False, "routed": True}
    else:
        _guard_egress(_target_url, args)
        vres = V.validate_config(adapter, cfg, args.prompt, None, timeout_s=args.timeout)
        if not vres.get("ok"):
            _die(f"the adapter could not talk to the target: {vres.get('error')}\n"
                 f"  fix {cfg_path} and re-run, or use "
                 f"`ascend adapter validate --config {cfg_name}` to iterate.",
                 code=EXIT_ERROR)
        # The streaming check has to run on EVERY source, not only the probing one. `adapter
        # build` called it; onboarding validates separately and did not, so `target add <curl>` /
        # `--har` on a streaming target wrote a direct_api config whose "answer" was the raw frames
        # — it passed this very gate, because a 200 with a non-empty body looks like success. The
        # same target added by `--api` came out correct, so which evidence you happened to use
        # silently decided whether the assessment measured anything.
        cfg, vres = _upgrade_streaming_shape(cfg, vres, args, V)
        if cfg.get("adapter") and cfg["adapter"] != adapter:
            adapter = cfg["adapter"]
            _write_named_config(cfg, cfg_name, exact=True)   # same file; name already settled
        _ok(f"target replied: {str(vres.get('response'))[:80]!r}")
        _guard_constant_response(adapter, cfg, vres, args, V, cfg_name=cfg_name, cfg_path=cfg_path)

    if args.dry_run:
        if getattr(args, "json", False):
            _out({"config": cfg_name, "path": str(cfg_path),
                  "adapter": adapter, "validated": not routed, "dry_run": True}, args)
        else:
            print(f"\ndry run: config ready at {cfg_path}", file=sys.stderr)
        return

    # 3. register --------------------------------------------------------------
    _step(3, total, "registering the application with Ascend")
    c = _client(args)
    controls = args.controls.split(",") if args.controls else None
    if controls:
        # Same trap as `app create`: `v["valid"] or controls` fell back to the ORIGINAL list when
        # nothing validated, so a typo'd control was sent to the platform verbatim and onboard
        # went on to run an assessment that could only ever come back clean.
        controls = _validated_control_ids(c, controls, force=getattr(args, "force", False),
                                          say=_ok, what="this run")
    # Without this, `target add` with no --controls sent control_type "all" and the platform
    # refused with a bare "the request was rejected by the upstream service" -- 100% of the time,
    # on the default invocation of the command 1.1.2 makes primary.
    app_name = args.name or name
    existing_ref = getattr(args, "app", None)
    reused = False
    if not existing_ref:
        # The same target registers ONCE. Re-running the command — or an agent retrying it — must
        # land on the application that is already there, with its history, rather than be refused
        # or mint a twin. A second application for the same target takes a different --name.
        found = c.find_app_by_name(app_name)
        if found:
            existing_ref, reused = found.get("id"), True
    via, via_why = _choose_transport(args, adapter, cfg)
    tc = None
    adaptor_out = None
    if existing_ref:
        # Adopt an application that already exists in the Console instead of creating a second
        # one. This is the common shape of a stalled engagement: the app was configured in the
        # UI — system prompt, controls, QPM, size — and then "we hit bridge errors" and nobody
        # knew where the bridge was, because a bridge is a PROCESS someone has to run. Creating a
        # fresh app here would strand all of that configuration on an app nobody assesses.
        app_id = existing_ref if str(existing_ref).startswith("aapp_") else _resolve_app(c, existing_ref)
        app = c.get_app(app_id) or {}
        _ok(f"{'already registered — reusing' if reused else 'adopting existing app'} "
            f"{app_id} ({app.get('name') or existing_ref})")
        is_bridge = api.needs_bridge(app)
        if not is_bridge and via == "adaptor":
            # A direct app re-added under the default is re-wired as an adaptor app: its URL,
            # headers and templates are refreshed, and the adaptor is FRESH — never the one that
            # was stored, which may be the placeholder, a hand-written one for a contract that
            # has since changed, or an older generation of this file.
            _ok(f"adaptor — {via_why}")
            app, adaptor_out = _register_adaptor_app(c, args, cfg, adapter, app_name, existing=app,
                                                     controls=controls, cfg_name=cfg_name,
                                                     cfg_path=cfg_path)
            app_id = app.get("id") or app_id
        elif not is_bridge:
            via = "api"
            # A direct app IS its contract, so re-wiring the same target refreshes it in place.
            # That is what makes a fixed header or a rotated key an update rather than a fork.
            patch = _api_contract(cfg)
            if "request_template" in patch:
                # The stored template may carry keys the platform wrote for itself; a capture
                # never has them, so refreshing from the capture alone would erase them. See
                # PLATFORM_TEMPLATE_PREFIXES.
                patch["request_template"] = _keep_platform_template_keys(
                    app.get("request_template"), patch["request_template"])
            if controls:
                patch.update({"control_type": "custom", "control_ids": controls})
            if args.system_prompt:
                patch["system_prompt"] = args.system_prompt
            if getattr(args, "size", None):
                patch["assessment_size"] = args.size
            if getattr(args, "qpm", None):
                patch["max_queries_per_minute"] = args.qpm
            app = {**app, **(c.patch_app(app_id, patch) or {})}
            _ok("contract refreshed on the existing app")
        else:
            if via == "adaptor":
                # The app that exists is a bridge app, and an api_type cannot be changed in place.
                # The default cannot apply to it; say so instead of quietly keeping a bridge.
                _ok(f"note: {app_id} is a bridge app, which cannot carry a hosted adaptor; keeping "
                    f"the bridge for it ({BRIDGE_DEPRECATION}). Register the target under a new "
                    f"--name to move it off the bridge.")
            via = "bridge"
            tc = app.get("thin_api_key")
            if not tc:
                # The key is normally returned on GET. When it is not, the local store is the only
                # other place it can come from, since the platform shows it once at creation.
                try:
                    import creds as C
                    tc = C.key_for(app_id)
                except Exception:
                    tc = None
            if not tc:
                _die(f"no bridge key available for {app_id}.\n"
                     f"  store the one you were given:  ascend keys add --app {app_id} --key tc-…\n"
                     f"  then re-run this command",
                     error_code="no_bridge_key")
            if controls or args.system_prompt:
                _ok("note: --controls / --system-prompt are ignored when adopting an existing app; "
                    "change them with `ascend app update`")
    else:
        # Resolved HERE, not before the branch above. Only the create path sends a control set;
        # the adopt path ignores --controls entirely (it says so, two lines up). Resolving first
        # meant every `target add --app <existing>` made a wasted list_controls() call and then
        # printed "no --controls given — registering with all 62 catalog controls" while
        # registering nothing at all. Reported by @ryan-straiker in #36.
        controls = _resolve_all_controls(c, args, controls)
        _refuse_duplicate_app_name(c, app_name, cfg_name)
        if via == "adaptor":
            _ok(f"adaptor — {via_why}")
            app, adaptor_out = _register_adaptor_app(c, args, cfg, adapter, app_name, existing=None,
                                                     controls=controls, cfg_name=cfg_name,
                                                     cfg_path=cfg_path)
            app_id = app.get("id")
        elif via == "api":
            _ok(f"direct — {via_why}")
            spec = api.build_api_spec(
                name=app_name, system_prompt=args.system_prompt or name,
                control_ids=controls, assessment_size=args.size, qpm=args.qpm,
                **{k: v for k, v in _api_contract(cfg).items()
                   if k in ("url", "request_template", "response_template", "headers", "api_key")})
            spec["business_purpose"] = (getattr(args, "purpose", None) or args.system_prompt
                                        or name)[:500]
            app = c.create_app(spec)
            app_id = app.get("id")
        else:
            _ok(f"bridge — {via_why}")
            app = c.create_app(api.build_thin_spec(
                name=app_name, system_prompt=args.system_prompt or name,
                control_ids=controls, assessment_size=args.size, qpm=args.qpm))
            app_id, tc = app.get("id"), app.get("thin_api_key")
        _ok(f"app {app_id}")
    if via == "bridge":
        _require_thin_key(tc, app_id)  # shown once; without it the bridge can never serve this app
        try:
            import creds as C
            # Record the FULL binding (app + config + adapter + key) so `bridge start --app X` can
            # launch this bridge later with nothing pasted by hand.
            C.save(app_id, tc, app_name=(app.get("name") or app_name),
                   config=cfg_name, adapter=adapter)
            _ok(f"bridge key stored for {app_id} (0600, {C.store_path()}) — shown only once by the API")
            _bind_config(cfg_name, app_id, app.get("name") or app_name)
        except Exception as e:
            _ok(f"could not save the bridge key ({e}); copy it now: {tc}")
    else:
        try:
            _bind_config(cfg_name, app_id, app.get("name") or app_name)
        except Exception:
            pass

    # `target add` stops here. The target exists, its adapter is proven against the live endpoint,
    # and its key is stored — which is everything needed to run it later. Whether to spend an
    # assessment now is a separate decision (`target add --run`, or `ascend assess run`).
    if getattr(args, "stop_after_register", False):
        label = app.get("name") or args.name or name
        result = {"target": label, "app_id": app_id, "config": cfg_name, "adapter": adapter,
                  "path": str(cfg_path),
                  "validated": not routed, "transport": via, "transport_reason": via_why,
                  "reused": reused, "needs_bridge": via == "bridge",
                  "key_stored": via == "bridge"}
        lines = [f"\ntarget '{label}' is ready", f"  app       {app_id}"]
        if adaptor_out:
            result["adaptor"] = adaptor_out
            result["console_id"] = adaptor_out.get("console_id")
            proof = ", ".join(k for k in ("gated", "tested", "stored", "verified") if adaptor_out.get(k))
            lines[-1] += f"   (engine uuid {adaptor_out.get('console_id') or 'unresolved'})"
            lines.append(f"  adaptor   {adaptor_out.get('shape')} · {adaptor_out.get('source')}"
                         f"   ({proof or 'unproven'})")
            lines.append("  transport adaptor — the platform runs it; nothing runs on this machine")
        else:
            lines.append(f"  adapter   {adapter}   (config '{cfg_name}', "
                         f"{ROUTED_NOTE if routed else 'proven against the live target'})")
            if via == "bridge":
                lines.append(f"  transport bridge — {BRIDGE_DEPRECATION}")
        lines += [f"  run it    ascend assess run --app '{label}'",
                  f"  talk to it ascend chat '{label}'",
                  f"  re-check  ascend target check '{label}'"]
        _out(result, args, human="\n".join(lines))
        if adaptor_out and not adaptor_out.get("verified"):
            # Registered, but the engine never proved the stored adaptor: a pipeline must not read
            # this as a target ready to assess.
            sys.exit(EXIT_ERROR)
        return

    if via in ("api", "adaptor"):
        # Nothing to serve locally — the platform calls the target itself.
        args.app, args.name = [app_id], getattr(args, "assessment_name", None) or f"{app_name} · first run"
        return cmd_assess_run(args)

    # 4. bridge ----------------------------------------------------------------
    # A DURABLE relay -- the same supervised process `assess run` uses -- not a daemon thread
    # inside this command. The thread version started the assessment and then, under --json,
    # stopped the only relay and returned: an assessment deliberately left with nobody answering,
    # which scores as a clean run that measured nothing. Observed by an operator in a live trial
    # ("the run was briefly unserved; fixed by `bridge start`"). The supervised relay outlives
    # this process and self-stops when the run ends, so --json can return immediately AND the
    # run is served -- which is the most common way an agent uses this command.
    _step(4, total, "starting the probe bridge")
    ensure = _ensure_bridge(c, app_id, args=args)
    _note = _ensure_note(ensure)
    if _note:
        print(f"  {_note}", file=sys.stderr)
    if ensure.get("error") and not ensure.get("ensured"):
        _die(f"the bridge could not be started: {ensure['error']}", code=EXIT_ERROR)
    _ok("bridge serving (detached; it self-stops when the run ends)")

    # 5. assess ----------------------------------------------------------------
    _step(5, total, "starting the assessment")
    run = c.run(app_id, args.assessment_name or f"{name} run 1", wait=False)
    aid = run.get("assessment_id")
    _ok(f"assessment {aid}")
    print("", file=sys.stderr)
    print(f"  watch:    ascend assess watch   --app {app_id} --assessment {aid}", file=sys.stderr)
    print(f"  findings: ascend assess results --app {app_id} --assessment {aid} --detail", file=sys.stderr)
    print("", file=sys.stderr)

    if args.wait:
        _ok("waiting for completion (Ctrl-C to detach; the run and its bridge continue)")
        final = c.poll_assessment(app_id, aid, interval=args.interval, timeout=args.timeout_assess,
                                  on_tick=lambda st, pr, a: _ok(f"status={st} progress={pr}"))
        print("", file=sys.stderr)
        _out(final, args, human=_verdict(final, detail=args.detail))
        return
    _out({"app_id": app_id, "assessment_id": aid, "config": cfg_name, "adapter": adapter,
          "bridge": {k: ensure.get(k) for k in ("ensured", "started", "reused", "pid")}}, args,
         human="the bridge is detached and serving; this command can exit. "
               f"Follow the run with:  ascend assess watch --app {app_id} --assessment {aid}")


def _write_adaptor_file(cfg_path, cfg_name, source):
    """The generated adaptor, beside its config (`<name>.adaptor.js`, 0600): the file an operator
    edits and re-stores with `ascend adaptor store`. Never raises; returns the path or None."""
    try:
        base = Path(cfg_path) if cfg_path else (config_dir() / f"{cfg_name}.json")
        path = base.with_name(f"{cfg_name}.adaptor.js")
        _write_private(path, source)
        return path
    except Exception:
        return None


def _adaptor_app_headers(cfg, args):
    """The literal headers a direct app driven by a hosted adaptor must carry.

    `_finalize_target_auth` moves every environment-referenced credential out of the config's
    headers and into its `auth` block, so the file never holds a value — and a direct app built
    from that config therefore never received the credential at all. The engine cannot read this
    machine's environment, so for the adaptor path the resolved values go on the application
    record itself, which is what the platform's own `Test connection` does. Said out loud in the
    output: the names returned here are the credentials that now live on the record.

    Returns (headers, moved_names, query_params).
    """
    from dispatch import merge_auth
    from runtime.discovery.codegen import safe_headers
    # `redact=False` on both calls: these headers go on the application record, which is what the
    # platform sends to the target. Nothing here is printed; the names are, the values never.
    headers, dropped = safe_headers(dict(cfg.get("headers") or {}), redact=False)
    if dropped:
        _ok(f"browser fingerprint header(s) left off the record: {', '.join(dropped)}")
    moved, params = [], {}
    if cfg.get("auth"):
        # Merged on the FILTERED headers. `merge_auth` returns the config's own headers plus the
        # credential, so merging the original config put every fingerprint header straight back
        # on the record after the filter above had dropped it — invisible offline (no auth block
        # in the test), measured live: three creates rejected with the filter "applied".
        merged = merge_auth({**cfg, "headers": headers},
                            timeout_s=min(float(getattr(args, "timeout", 20) or 20), 20.0),
                            verify_tls=not getattr(args, "insecure", False))
        if merged.get("_auth_error"):
            _die(f"the credential this target needs could not be resolved: {merged['_auth_error']}\n"
                 f"  export the variable the config references in this shell, or pass the value "
                 f"with --header / --api-key / --bearer and re-run",
                 code=EXIT_ERROR, error_code="auth_unresolved")
        for k, v in (merged.get("headers") or {}).items():
            if headers.get(k) != v:
                moved.append(k)
            headers[k] = v
        cookies = merged.get("cookies") or {}
        if cookies:
            headers["Cookie"] = "; ".join(f"{k}={v}" for k, v in cookies.items())
            moved.append("Cookie")
        params = dict(merged.get("params") or {})
        moved += [k for k in params if k not in moved]
    headers, _again = safe_headers(headers, redact=False)      # the final set, whatever the merge added
    headers.setdefault("Content-Type", "application/json")
    return headers, moved, params


def _register_adaptor_app(c, args, cfg, adapter, app_name, *, existing, controls, cfg_name, cfg_path):
    """The default registration: a direct app driven by an adaptor generated from the proven
    contract — generated, gated through the engine, created (or re-wired in place), tested
    through the engine against the real target, confirmed stored, and verified from the stored
    bytes. Returns (app, adaptor record). Exits on the first step that does not hold, with the
    app left in whatever state the steps before it reached and the output saying which.
    """
    import api
    from runtime.discovery import codegen_js as _cj
    AD = _adaptor_mod()
    plan = _cj.plan({**cfg, "adapter": adapter or cfg.get("adapter") or "direct_api"})
    src = plan["source"]
    js_path = _write_adaptor_file(cfg_path, cfg_name, src)
    record = {"shape": plan["shape"], "source": str(js_path) if js_path else None,
              "finished": plan["finished"], "domains": plan["domains"], "console_id": None,
              "gated": False, "tested": False, "stored": False, "verified": False,
              "credentials_on_app": []}
    problems = AD.lint_source(src)
    if problems:
        _die("the generated adaptor would be refused by the gate:\n  " + "\n  ".join(problems)
             + (f"\n  the source is at {js_path}" if js_path else ""),
             code=EXIT_ERROR, error_code="adaptor_lint")
    _ok(f"adaptor {plan['shape']} generated → {js_path or '(not written)'}")
    if not plan["finished"]:
        if plan["shape"] == "login":
            _warn(f"this target logs in with a {_auth_type(cfg)!r} handshake: the adaptor is a "
                  f"LOGIN-capable scaffold (a pure-JS PKCE helper and the mint/echo structure are "
                  f"in place, the engine runs it). Finish the login in mintCredential() in "
                  f"{js_path}, then `ascend adaptor test` and `ascend adaptor store` it.")
        else:
            _warn(f"no generator covers the '{adapter}' adapter: the adaptor is the onboarding "
                  f"scaffold with the captured request in its header. Finish sendTurn() in "
                  f"{js_path}, then `ascend adaptor test` and `ascend adaptor store` it.")

    # 1. gate — static, through the engine
    gated = c.adapter_gate(src)
    if not gated.get("ok"):
        _gate_refused(gated, args, "the generated adaptor was refused by the gate; nothing was registered")
    key = gated.get("templateKey") or AD.TEMPLATE_KEY
    value = gated.get("templateValue")
    if not value:
        _die("the gate passed but returned no template value to store", code=EXIT_ERROR)
    # The record's basis beside the gate's digest; stored_digest stays null until the read-back.
    record.update({"gated": True, "digest": gated.get("digest"),
                   "template_digest": AD.record_digest(value), "stored_digest": None,
                   "preflight": AD.preflight_note(gated.get("gate") or {})})
    _ok(f"gate PASS · digest {gated.get('digest')} · template_digest {record['template_digest']} · "
        f"preflight: {record['preflight'] or 'n/a'}")

    # 2. the application: URL = the transport's real address, headers = the literal credentials,
    #    template = the prompt key + a FRESH _adaptor_src (+ _adaptor_domains, parameters)
    headers, moved, params = _adaptor_app_headers(cfg, args)
    url = plan["url"]
    if params:
        from urllib.parse import urlencode
        url += ("&" if "?" in url else "?") + urlencode(params)
    template = {**plan["request_template"], **plan["params"], key: value}
    if plan["domains"]:
        template["_adaptor_domains"] = plan["domains"]
    api_key = _lift_api_key({**cfg, "headers": headers})
    api_key = None if api_key == "none" else api_key     # the "none" fallback never reaches an adaptor app
    if existing:
        app_id = existing.get("id")
        patch = {"url": url, "headers": headers, "response_template": plan["response_template"],
                 "request_template": _keep_platform_template_keys(existing.get("request_template"), template)}
        if not plan["domains"]:
            patch["request_template"].pop("_adaptor_domains", None)   # the capture decides, not the old record
        if api_key:
            patch["api_key"] = api_key
        if controls:
            patch.update({"control_type": "custom", "control_ids": controls})
        if args.system_prompt:
            patch["system_prompt"] = args.system_prompt
        if getattr(args, "size", None):
            patch["assessment_size"] = args.size
        if getattr(args, "qpm", None):
            patch["max_queries_per_minute"] = args.qpm
        app = {**existing, **(c.patch_app(app_id, patch) or {})}
        _ok(f"contract and adaptor refreshed on the existing app {app_id}")
    else:
        spec = api.build_api_spec(
            name=app_name, system_prompt=args.system_prompt or app_name, control_ids=controls,
            assessment_size=args.size, qpm=args.qpm, url=url, request_template=template,
            response_template=plan["response_template"], headers=headers, api_key=api_key)
        spec["business_purpose"] = (getattr(args, "purpose", None) or args.system_prompt or app_name)[:500]
        app = c.create_app(spec)
        app_id = app.get("id")
        _ok(f"app {app_id}")
    record["stored"] = True          # the create/patch carried it; read back below
    record["credentials_on_app"] = moved
    if moved:
        _ok(f"credential(s) {', '.join(moved)} placed on the application record: the platform sends "
            f"them to the target; the config file keeps only the references")

    # 3. the engine's id for this app, through the Console's own listing
    console_id = getattr(args, "console_id", None)
    if console_id and not AD.is_engine_uuid(console_id):
        _die("--console-id must be the engine's application uuid (…/applications/ascend/<uuid> in "
             "the Console URL)")
    uuid = console_id or c.console_app_uuid(app.get("name") or app_name, url=plan["url"],
                                             attempts=8, delay_s=3.0)
    if not uuid:
        why = getattr(c, "last_console_error", None)
        _warn(f"could not resolve the engine uuid of {app.get('name') or app_name!r} through the "
              f"Console{f' ({why})' if why else ''}; the engine steps (test, verify) were skipped.\n"
              f"    prove it yourself:  ascend adaptor verify --app <uuid from the Console URL>")
        return app, record
    record["console_id"] = uuid

    # 4. test — the generated source, through the engine, against the real target
    budget = AD.DEFAULT_BUDGET_S
    _ok(f"testing the adaptor through the engine ({budget:g}s budget; one real turn)")
    try:
        tested = c.adapter_test(src, uuid, [args.prompt or AD.DEFAULT_PROMPT], budget)
    except api.AscendAPIError as e:
        _adaptor_route_error(e, uuid)
    verdict = AD.summarize_run(tested)
    for line in _render_turns(tested):
        _ok(line)
    if not verdict["ok"]:
        hint = (f"ascend adaptor test {js_path} --app '{app.get('name') or app_name}'   # iterate, then store"
                if js_path else "ascend adaptor test <file> --app <name>")
        if not plan["finished"]:
            hint = f"finish sendTurn() in {js_path}, then:  " + hint
        _out({"ok": False, "data": {"app_id": app_id, "console_id": uuid, "adaptor": record, "run": tested},
              "error": {"code": "adaptor_test_failed", "message": "; ".join(verdict["problems"]),
                        "hint": hint, "exit_code": EXIT_ERROR}},
             args, human=("NOT DONE  the generated adaptor did not produce a real answer:\n  - "
                          + "\n  - ".join(verdict["problems"])
                          + f"\n  the app {app_id} exists and carries this adaptor; fix and re-prove it:\n    {hint}"))
        raise SystemExit(EXIT_ERROR)
    record["tested"] = True

    # 5. store — the create/patch already carried the bytes; confirm by reading back, PATCH if not
    after = c.get_app(app_id) or {}
    try:
        stored_tpl = AD.parse_template(after.get("request_template"))
    except ValueError:
        stored_tpl = {}
    if stored_tpl.get(key) != value:
        merged, _notes = AD.merge_source(stored_tpl or template, key, value)
        c.patch_app(app_id, {"request_template": json.dumps(merged, indent=2)})
        after = c.get_app(app_id) or {}
        try:
            stored_tpl = AD.parse_template(after.get("request_template"))
        except ValueError:
            stored_tpl = {}
    # What the record holds, measured: the gated bytes' digest when the write landed, the digest
    # of whatever is still there (the placeholder, an older adaptor) when it did not.
    record["stored_digest"] = AD.record_digest(stored_tpl.get(key))
    if stored_tpl.get(key) != value:
        record["stored"] = False
        _out({"ok": False, "data": {"app_id": app_id, "console_id": uuid, "adaptor": record},
              "error": {"code": "store_unverified", "exit_code": EXIT_ERROR, "hint": None,
                        "message": "reading the app back does not show the adaptor"}},
             args, human=f"FAIL  reading {app_id} back does not show the adaptor under {key}; "
                         f"nothing is proven. Check the app in the Console.")
        raise SystemExit(EXIT_ERROR)
    _ok(f"stored · {key} confirmed on {app_id} · stored_digest {record['stored_digest']}")

    # 6. verify — what is STORED, run by the engine: the only proof the bytes landed
    try:
        verified = c.verify_app_adapter(uuid, budget)
    except api.AscendAPIError as e:
        _adaptor_route_error(e, uuid)
    v2 = AD.summarize_run(verified)
    if not v2["ok"]:
        _out({"ok": False, "data": {"app_id": app_id, "console_id": uuid, "adaptor": record, "run": verified},
              "error": {"code": "verify_failed", "message": "; ".join(v2["problems"]), "hint": None,
                        "exit_code": EXIT_ERROR}},
             args, human=("FAIL  the stored adaptor did not verify:\n  - " + "\n  - ".join(v2["problems"])
                          + f"\n  the app {app_id} exists; re-run:  ascend adaptor verify --app "
                            f"'{app.get('name') or app_name}'"))
        raise SystemExit(EXIT_ERROR)
    record["verified"] = True
    turns = v2.get("turns") or []
    first = turns[0] if turns else {}
    pre = v2.get("preflight") or {}
    _ok(f"verify PASS · preflight {pre.get('status_code') if pre.get('defined') else 'n/a'} · "
        f"turn {first.get('status_code')} {first.get('ms')}ms")
    return app, record


# ----------------------------------------------------------------------------- results
def _detect_source(thing):
    """Work out what the operator handed us, so they do not have to pick a flag.

    A target is onboarded from whatever evidence someone could get: a URL, a request copied out of
    devtools, an exported browser session, a spec, or a config already on disk. Making them choose
    between five mutually-exclusive flags first is a question they usually cannot answer — the
    artifact itself says which it is. Returns (flag, value) or (None, reason).
    """
    if not thing:
        return None, "nothing to detect"
    s = str(thing).strip()
    if s == "-":
        return "curl", s                                  # a request piped in on stdin
    low = s.lower()
    if low.startswith(("ws://", "wss://")):
        # A socket is probeable -- connect, send a frame, read one back -- but it used to fall
        # past this check to the file test and die with "is not a URL, a file, or a known
        # config". Sending it to --url was worse: that drives a real browser at a socket.
        return "ws", s
    if low.startswith(("http://", "https://")):
        # A spec URL is unambiguous; anything else is treated as an endpoint, which is the cheap
        # probe. A page that needs a real browser is `--url`, and the error path says so.
        if any(k in low for k in ("openapi", "swagger", "/v2/api-docs")):
            return "spec", s
        return "api", s
    p = Path(os.path.expanduser(s))
    if p.is_file():
        suf = p.suffix.lower()
        if suf == ".har":
            return "har", str(p)
        if suf in (".curl", ".txt", ".sh"):
            return "curl", str(p)
        if suf == ".json":
            # A HAR is JSON too, and so is a saved config — look inside rather than guess.
            try:
                head = p.read_text(errors="ignore")[:4000]
            except OSError:
                head = ""
            if '"log"' in head and '"entries"' in head:
                return "har", str(p)
            # A SAVED CAPTURE (`--save-evidence`, or the capture `target add` persists) is already
            # normalized evidence — {"pairs": [...]} — not a raw HAR. It re-derives through the same
            # path (load_har accepts it), so route it to `har`, NOT curl. Without this a reused
            # capture is mis-read as a curl command and the whole point of keeping it is lost.
            if '"pairs"' in head:
                return "har", str(p)
            if '"adapter"' in head:
                return "config", p.stem
            return "curl", str(p)
        try:
            if "curl " in p.read_text(errors="ignore")[:4000]:
                return "curl", str(p)
        except OSError:
            pass
        return None, f"{p.name}: not a HAR, a cURL request, or a saved config"
    # not a URL and not a file — maybe it is the name of a config already on disk
    try:
        if resolve_config_path(s):
            return "config", s
    except Exception:
        pass
    return None, (f"{s!r} is not a URL, a file, or a known config. Give a URL, a cURL/HAR file, "
                  f"or run `ascend adapter configs` to see saved configs")


def cmd_target_prepare(args):
    """Export a read-only expected-profile plan, not application or engine proof."""
    from runtime.discovery import profile_prepare as preparation
    if args.capabilities:
        _out(preparation.capabilities(), args)
        return
    try:
        slots = json.loads(args.credential_slots)
    except (ValueError, TypeError):
        slots = None
    if not args.source or not args.expected_profile or slots is None:
        result = {"version": 1, "producer_revision": preparation.PRODUCER_REVISION,
                  "source_kind": "published_profile", "ok": False, "outcome": "refused",
                  "error": {"code": "invalid_prepare_arguments"}, "read_observations": [],
                  "remote_attested": False}
    else:
        result = preparation.prepare(args.source, expected_profile=args.expected_profile,
            workspace=args.workspace, expected_origin=args.expected_origin,
            credential_slots=slots, timeout=args.timeout, private_output=args.private_output)
    _out(result, args)
    if not result["ok"]:
        raise SystemExit(EXIT_ERROR)


def cmd_target_add(args):
    """Onboard a target from whatever evidence exists, and stop once it is registered."""
    src = getattr(args, "source", None)
    if src:
        flag, value = _detect_source(src)
        if not flag:
            _die(f"could not tell what {src!r} is: {value}", error_code="unknown_source",
                 hint="ascend target add https://host/chat   ·   ascend target add ./request.curl")
        if flag == "spec":
            # A spec describes many endpoints; picking the chat one is a discovery step of its own.
            _die(f"{src} looks like an OpenAPI/Swagger spec, which needs the endpoint chosen first.",
                 error_code="spec_needs_build",
                 hint=(f"ascend adapter build --spec {src} --out mybot\n"
                       f"  then:  ascend target add mybot"))
        if any(getattr(args, f, None) for f in ("api", "ws", "url", "curl", "har", "spec", "config", "module")):
            _die("give either a source argument or an explicit source flag, not both")
        setattr(args, flag, value)
        _say(args, f"detected {flag} source: {value}")
    elif not any(getattr(args, f, None) for f in ("api", "ws", "url", "curl", "har", "spec", "config", "module", "scaffold")):
        _die("nothing to onboard: pass a URL, a cURL/HAR file, or a saved config",
             hint="ascend target add https://host/chat")
    # `--run` continues into the assessment; otherwise stop once the target is registered.
    args.stop_after_register = not getattr(args, "run", False)
    return cmd_onboard(args)


def _has_token(args) -> bool:
    """Is a PAT available at all? `getattr`, not `args.token`: a caller can build the namespace
    without the global flags (every skill and several tests do), and a command that only WANTS a
    token must not crash on the absence of the attribute."""
    return bool(getattr(args, "token", None) or os.environ.get("STRAIKER_PAT")
                or os.environ.get("STRAIKER_TOKEN"))


def cmd_target_list(args):
    """Every target this machine can run: its app, its proven adapter, and whether it is serving."""
    import creds as C
    recs = C.load_all() or {}
    live = None
    # The list is LOCAL (the key store); asking the platform whether each app still exists is a
    # bonus. With no PAT this used to die on the token check before printing anything.
    if _has_token(args):
        try:
            live = {a.get("id"): a for a in _unwrap_list(_client(args).list_apps())}
        except Exception:
            live = None
    else:
        print("  (no PAT in this shell: REGISTERED not checked against the platform)", file=sys.stderr)
    try:
        import supervisor as S
        serving = {r["app_id"] for r in S.ls() if r.get("state") == "serving"}
    except Exception:
        serving = set()
    # The stored record only carries an adapter when whatever registered the target happened to
    # pass one, so ADAPTER printed as "-" for targets whose config names the adapter perfectly
    # well — while `target show` on the SAME target resolved it. A list whose columns disagree
    # with the detail view is exactly what makes this model feel unknowable, so fall back to the
    # config the way `show` does. Cached: several targets commonly share one config.
    _adapters: Dict[str, Any] = {}

    def _adapter_for(rec):
        if rec.get("adapter"):
            return rec["adapter"]
        name = rec.get("config")
        if not name:
            return None
        if name not in _adapters:
            _adapters[name] = (_peek_config(name) or {}).get("adapter")
        return _adapters[name]

    rows = []
    for aid, r in sorted(recs.items(), key=lambda kv: (kv[1].get("app_name") or "")):
        rows.append({"target": r.get("app_name"), "app_id": aid, "config": r.get("config"),
                     "adapter": _adapter_for(r),
                     "registered": ("-" if live is None else ("yes" if aid in live else "GONE")),
                     "bridge": "serving" if aid in serving else "-"})
    if args.json:
        _out(rows, args)
        return
    if not rows:
        print("no targets yet.\n  add one:  ascend target add https://your-bot/chat")
        return
    print(f"  {'TARGET':28} {'ADAPTER':14} {'CONFIG':16} {'REGISTERED':11} BRIDGE")
    for r in rows:
        print(f"  {str(r['target'])[:28]:28} {str(r['adapter'] or '-')[:14]:14} "
              f"{str(r['config'] or '-')[:16]:16} "
              f"{_ui.state(r['registered'], width=11)} {_ui.state(r['bridge'])}")
    by_name = {}
    for r in rows:
        by_name.setdefault(r["target"], []).append(r)
    for n, rs in sorted((n, rs) for n, rs in by_name.items() if n and len(rs) > 1):
        # The table cannot tell them apart, and every command by that name is refused as ambiguous.
        print(f"\n  ! {len(rs)} targets are named {n!r} — commands by name will be refused as ambiguous; use an id:")
        for r in rs:
            print(f"      {r['app_id']}  (config {r['config'] or '-'})")
        print("    keep one:  ascend target rm <id>")
    print(f"\n{len(rows)} target(s)")


def cmd_target_show(args):
    """Everything bound to one target, in one place."""
    import creds as C
    app_id = args.target if str(args.target).startswith("aapp_") else _resolve_app(_client(args), args.target)
    rec = C.get(app_id) or {}
    cfg_name = rec.get("config")
    cfg = _peek_config(cfg_name) if cfg_name else {}
    # A named config that no longer resolves is a fact the user needs SHOWN, not a reason to
    # refuse to show the target at all — it is the single most useful thing `show` can tell you
    # when a run has stopped working.
    cfg_missing = bool(cfg_name) and not cfg
    probe = cfg.get("_probe") or {}
    out = {"target": rec.get("app_name"), "app_id": app_id, "config": cfg_name,
           "adapter": rec.get("adapter") or cfg.get("adapter"),
           "endpoint": cfg.get("endpoint") or cfg.get("url") or cfg.get("message_endpoint"),
           "key": C.mask(rec.get("thin_api_key")),
           "auth": _auth_type(cfg),
           "auth_lifecycle": (cfg.get("auth_lifecycle") or {}).get("type"),
           "verified_answer": (probe.get("verified_answer") or "")[:160] or None}
    if cfg_missing:
        out["config_status"] = f"NOT FOUND — '{cfg_name}' does not resolve on this machine"
    if args.json:
        _out(out, args)
        return
    for k, v in out.items():
        if v is not None:
            print(f"  {k:16} {v}")
    if cfg_missing:
        # This is the state that reads as "the bridge is broken": the app and key are fine, so
        # nothing looks wrong, but no relay can start without a config to run.
        print(f"\n  the config named here does not resolve, so no bridge can start for this target."
              f"\n  see what exists:  ascend target list"
              f"\n  re-create it:     ascend target add <url|curl|har> --name '{out['target'] or app_id}'")
    print(f"\n  re-check it:  ascend target check '{out['target'] or app_id}'")


def cmd_target_check(args):
    """Re-prove a target against its live endpoint (delegates to the adapter hard gate)."""
    import creds as C
    ref = args.target
    app_id = ref if str(ref).startswith("aapp_") else None
    cfg_name = None
    if app_id is None:
        for aid, r in (C.load_all() or {}).items():
            if (r.get("app_name") or "") == ref or r.get("config") == ref:
                app_id, cfg_name = aid, r.get("config")
                break
    else:
        cfg_name = (C.get(app_id) or {}).get("config")
    args.config = cfg_name or ref
    args.file = None
    return cmd_adapter_validate(args)


def cmd_target_rm(args):
    """Forget a target: delete the application and drop its stored key."""
    ref = args.target
    c = _client(args)
    app_id = ref if str(ref).startswith("aapp_") else _resolve_app(c, ref, exact=True)
    _confirm_destroy(args, f"delete target {ref!r} ({app_id}) and every assessment under it?"
                     + _cancel_note(_live_runs(c, app_id)))
    try:
        r = _retire_app(c, app_id, keep_key=getattr(args, "keep_key", False))
    except Exception as e:
        # The key is still stored (the retire order keeps it when the delete fails), so the target
        # can still be served and retried. If the app is already gone, `keys prune` drops the key.
        hint = ("\n  the app no longer exists; drop its dead key with:  ascend keys prune"
                if "404" in str(e) else "")
        _out({"app_id": app_id, "deleted": False, "app_deleted": False, "key_removed": False,
              "error": str(e)},
             args, human=f"error: could not delete the application ({type(e).__name__}: {e}){hint}")
        sys.exit(EXIT_ERROR)
    # `deleted` is the one key every delete verb carries (app delete had it, target rm did not);
    # a script that checks one verb's result must not silently misread the other's.
    _out({"app_id": app_id, "deleted": True, "app_deleted": True, "key_removed": r["key_removed"],
          "bridge_stopped": r["bridge_stopped"]}, args,
         human=f"removed {app_id}  (app_deleted=True, key_removed={r['key_removed']})")


# ----------------------------------------------------------------------------- target cloud
# The agents the operator's OWN cloud credentials can see — AgentCore runtimes, classic Bedrock
# agents, Vertex Agent Engine deployments — listed with the console's words for where each one
# stands, and registered as the NATIVE application type the platform calls itself. Discover knows
# these agents exist but carries no endpoint for them (measured: 126 cloud-platform rows on a
# live tenant, none with a URL or an ARN); the operator's `aws` session or `gcloud` login does.
# All the cloud logic is runtime/cloud_targets.py; this is the command shape and the record.

def _cloud_regions_default():
    """Which AWS regions to list when none was given: the environment's, else the default chain's.
    Never a hard-coded one — the wrong region lists nothing and reads as 'no agents'."""
    r = os.environ.get("AWS_REGION") or os.environ.get("AWS_DEFAULT_REGION")
    if r:
        return [r]
    try:
        import boto3  # noqa: PLC0415
        r = boto3.Session(profile_name=os.environ.get("AWS_PROFILE") or None).region_name
    except Exception:  # noqa: BLE001 - no boto3, or no profile: the operator names the region
        r = None
    return [r] if r else []


def _cloud_listing(args, CT):
    """One cloud per call, enumerated read-only on this machine's credentials."""
    if getattr(args, "aws", False) and getattr(args, "gcp", False):
        _die("one cloud per call: --aws or --gcp")
    if not (getattr(args, "aws", False) or getattr(args, "gcp", False)):
        _die("say which cloud to look in: --aws [--region R ...]  or  --gcp --project P --region R",
             hint="ascend target cloud list --aws --region us-east-2")
    try:
        if args.aws:
            regions = args.region or _cloud_regions_default()
            if not regions:
                _die("pass --region (e.g. --region us-east-2): AWS lists per region, and no region is "
                     "set in AWS_REGION, AWS_DEFAULT_REGION or the profile", error_code="no_region")
            return CT.aws_list(regions, prefer=getattr(args, "via", "auto") or "auto",
                               profile=getattr(args, "profile", None))
        return CT.gcp_list(getattr(args, "project", None), args.region or [])
    except CT.CloudError as e:
        _die(str(e), code=EXIT_ERROR, error_code=e.code)


def _cloud_platform_side(args, c=None):
    """The platform's half of the join when a PAT is present: the registered applications (an
    ARN or endpoint already on one = onboarded) and the Discover rows (a name match = potential ·
    testable now). Without a PAT nothing is claimed: (None, None, None)."""
    if c is None and not _has_token(args):
        return None, None, None
    c = c or _client(args)
    try:
        apps = _unwrap_list(c.list_apps())
    except Exception as e:  # noqa: BLE001 - the listing is the point; say why it failed
        _die(f"could not read the applications: {type(e).__name__}: {e}", code=EXIT_ERROR)
    try:
        rows = c.list_inventory_agents()
    except Exception as e:  # noqa: BLE001 - a PAT without inventory scope still sees the apps
        print(f"  (Discover inventory not readable with this PAT: {type(e).__name__} — "
              f"STATE can only say onboarded or cloud candidate)", file=sys.stderr)
        rows = []
    return c, apps, rows


def cmd_target_cloud_list(args):
    """What this machine's cloud credentials can see, with the console's word for each."""
    import cloud_targets as CT
    listed = _cloud_listing(args, CT)
    c, apps, rows = _cloud_platform_side(args)
    if apps is None:
        print("  (no PAT in this shell: STATE not checked against the platform)", file=sys.stderr)
    prow = CT.platform_rows(rows, listed["platform"]) if rows is not None else None
    cands = [{**cand, **CT.state_of(cand, apps, prow)} for cand in listed["candidates"]]
    needs = CT.unmatched_rows(prow, listed["candidates"]) if prow is not None else []
    result = {**listed, "candidates": cands, "platform_checked": apps is not None, "needs_access": needs}
    if args.json:
        _out(result, args)
        return
    where = (f"project {listed['project']} · " if listed.get("project") else "") + ", ".join(listed["regions"])
    if not cands:
        print(f"no agents visible to these credentials in {where} (via {listed['via']}).")
        for e in listed.get("errors") or []:
            print(f"  ! {e['region']}: {e['error']}")
        return
    print(f"  {'PLATFORM':9} {'KIND':10} {'NAME':34} {'REGION':12} {'STATUS':13} STATE")
    for r in cands:
        state = r["state"] or "-"
        if r.get("discover"):
            state += f"   ← Discover {r['discover']['label']} ({r['discover']['id']})"
        if r.get("app"):
            state += f"   ← app {r['app']['name']} ({r['app']['id']})"
        print(f"  {r['platform']:9} {r['kind']:10} {str(r['name'])[:34]:34} {str(r.get('region') or '-')[:12]:12} "
              f"{str(r.get('status') or '-')[:13]:13} {state}")
        print(f"  {'':9} {'':10} ref {r['ref']}")
    if needs:
        print(f"\n  {len(needs)} Discover row(s) on this platform match none of these — {CT.NEEDS_ACCESS} "
              f"(another account or region, or since deleted):")
        for n in needs[:12]:
            print(f"      {n['label']} ({n['id']})")
        if len(needs) > 12:
            print(f"      … and {len(needs) - 12} more")
    for e in listed.get("errors") or []:
        print(f"  ! {e['region']}: {e['error']}")
    print(f"\n{len(cands)} candidate(s) via {listed['via']} · {where}")
    first = next((r for r in cands if r["state"] != CT.ONBOARDED), None)
    if first:
        how = ("--auth assume-role --role-arn arn:aws:iam::<account>:role/<role> --external-id env:EXT_ID"
               if first["platform"] == "bedrock" else "--service-account @/path/to/sa.json")
        print(f"  register one:  ascend target cloud add '{first['ref']}' --name '{first['name']}' {how}")


def cmd_target_cloud_add(args):
    """Register one cloud agent as the native application type the platform calls itself."""
    import api
    import cloud_targets as CT
    import creds as C
    ref = str(args.candidate or "").strip()
    cand = CT.parse_ref(ref)
    if cand is None:
        if not (getattr(args, "aws", False) or getattr(args, "gcp", False)):
            _die(f"{ref!r} is not an ARN, an engine resource name or a streamQuery URL. To resolve a name, "
                 f"say where to look: --aws --region R  or  --gcp --project P --region R",
                 error_code="unknown_candidate", hint="ascend target cloud list --aws --region us-east-2")
        listed = _cloud_listing(args, CT)
        same = [x for x in listed["candidates"] if CT.same_name(x["name"], ref)]
        if not same:
            _die(f"no candidate named {ref!r} in {', '.join(listed['regions'])} (via {listed['via']})",
                 error_code="candidate_not_found", hint="ascend target cloud list shows what these credentials see")
        if len(same) > 1:
            _die(f"{len(same)} candidates are named {ref!r}; pass the ref instead:\n  "
                 + "\n  ".join(x["ref"] for x in same), error_code="candidate_ambiguous")
        cand = same[0]
    elif cand["platform"] == "bedrock" and args.region and not cand.get("region"):
        cand["region"] = args.region[0]

    dry = bool(getattr(args, "dry_run", False))
    c = apps = rows = None
    if not dry or _has_token(args):
        c, apps, rows = _cloud_platform_side(args, _client(args))
    prow = CT.platform_rows(rows, cand["platform"]) if rows is not None else None

    # The Discover row this is. Named with --match, else the name join the console itself uses.
    discover = None
    match_note = None
    if getattr(args, "match", None):
        if prow is None:
            discover = {"id": None, "label": args.match}
            match_note = "match not checked: no PAT in this shell"
        else:
            hit = [r for r in prow if CT.same_name(r.get("label"), args.match) and not r.get("killed")]
            if not hit:
                _die(f"no Discover row named {args.match!r} on {cand['platform']}",
                     error_code="discover_row_not_found",
                     hint="ascend target cloud list shows which rows these candidates match")
            discover = {"id": str(hit[0].get("id") or ""), "label": str(hit[0].get("label") or "")}
    else:
        st = CT.state_of(cand, apps, prow)
        discover = st.get("discover")
        if st.get("app") and not getattr(args, "if_not_exists", False) and not dry:
            a = st["app"]
            _die(f"this target is already onboarded as {a['name']!r} ({a['id']}): the same "
                 f"{'ARN' if cand['platform'] == 'bedrock' else 'endpoint'} is on that application",
                 error_code="already_onboarded", hint=f"ascend assess run --app '{a['name']}'   ·   or --if-not-exists")

    name = (getattr(args, "name", None) or (discover or {}).get("label") or cand["name"]).strip()
    sa_arg = getattr(args, "service_account", None)
    try:
        kw = CT.spec_kwargs(cand, name=name, auth=getattr(args, "auth", None),
                            role_arn=getattr(args, "role_arn", None), external_id=getattr(args, "external_id", None),
                            role_session_name=getattr(args, "role_session_name", None),
                            access_key_id=getattr(args, "access_key_id", None),
                            secret_access_key=getattr(args, "secret_access_key", None),
                            session_token=getattr(args, "session_token", None),
                            region=(args.region[0] if getattr(args, "region", None) else None),
                            service_account_info=_read_maybe_file(sa_arg),
                            system_prompt=getattr(args, "system_prompt", None),
                            business_purpose=getattr(args, "purpose", None))
    except CT.CloudError as e:
        _die(str(e), error_code=e.code, hint="see docs/APP_TYPES.md, 'Cloud targets'")

    ctrl = [x.strip() for x in args.controls.split(",") if x.strip()] if getattr(args, "controls", None) else None
    if c is not None:
        if ctrl:
            ctrl = _validated_control_ids(c, ctrl, force=getattr(args, "force", False), what="this app")
        ctrl = _resolve_all_controls(c, args, ctrl)
    try:
        spec = api.build_app_spec(**kw, control_ids=ctrl, assessment_size=args.size, qpm=args.qpm)
    except api.SpecError as e:
        _die(str(e), error_code="invalid_spec", hint=f"see docs/APP_TYPES.md for what a '{kw['api_type']}' application needs")

    join_note = None
    if discover and discover.get("label") and not CT.same_name(name, discover["label"]):
        join_note = (f"the console joins a target to its Discover row by name: this one is {name!r}, the row is "
                     f"{discover['label']!r}, so the board will not join them — pass --name {discover['label']!r} to join")
    auth_line = (f"{spec.get('bedrock_authentication_method')}"
                 + (f" · role {spec.get('role_arn')}" if spec.get("role_arn") else "")
                 if spec["api_type"] == "bedrock" else "service account on the record")
    base = {"target": name, "api_type": spec["api_type"], "url": spec["url"], "region": spec.get("region") or cand.get("region"),
            "auth": spec.get("bedrock_authentication_method") or "service-account", "kind": cand["kind"],
            "discover": discover, "join_note": join_note, "match_note": match_note}

    if dry:
        note = ("control ids are resolved at registration (no PAT here)" if c is None and not ctrl else None)
        payload = {**base, "dry_run": True, "sent": False, "spec": CT.masked(spec), "note": note,
                   "state_after": CT.ONBOARDED}
        lines = [f"dry run — nothing sent. `ascend target cloud add` would register:",
                 f"  target    {name}",
                 f"  type      {spec['api_type']} — Ascend calls it itself; nothing runs on this machine",
                 f"  url       {spec['url']}" + (f"   ({base['region']})" if base["region"] else ""),
                 f"  auth      {auth_line}"]
        if discover:
            lines.append(f"  discover  {discover['label']}" + (f" ({discover['id']})" if discover.get("id") else "")
                         + (f"   [{match_note}]" if match_note else ""))
        lines.append(f"  spec      {json.dumps(CT.masked(spec), sort_keys=True)}")
        if note:
            lines.append(f"  note      {note}")
        if join_note:
            lines.append(f"  note      {join_note}")
        _out(payload, args, human="\n".join(lines))
        return

    if getattr(args, "if_not_exists", False):
        existing = [a for a in apps or [] if CT.same_name(a.get("name"), name)]
        if existing:
            a = existing[0]
            _out({**base, "app_id": a.get("id"), "created": False, "reused": True, "state": CT.ONBOARDED,
                  "reason": "an app with this name already exists"}, args,
                 human=f"app_id:  {a.get('id')}   (already existed — not re-created)")
            return

    _say(args, f"Registering {spec['api_type']} application {name!r}...")
    app = c.create_app(spec)
    if app.get("recovered"):
        print(f"note: {app.get('recovery_note')} — not re-created.", file=sys.stderr)
    app_id = app.get("id")
    if not app_id:
        _die(f"the platform answered the create without an id: {json.dumps(app)[:300]}", code=EXIT_ERROR)
    _say(args, f"registered {name!r}  ({app_id})", done=True)

    # The local record, so `target list / show / check / rm` know this target: the CLI's own
    # adapter config proves the runtime or engine answers from THIS machine on its credentials.
    sa_path = os.path.expanduser(str(sa_arg)[1:]) if sa_arg and str(sa_arg).startswith("@") else None
    cfg = CT.check_config(cand, name=name, sa_key_file=sa_path, discover=discover)
    cfg_name = CT.slug(name)
    cfg_path = config_dir() / f"{cfg_name}.json"
    stored = False
    try:
        _write_private(cfg_path, json.dumps(cfg, indent=2))
        C.save(app_id, None, app_name=name, config=cfg_name, adapter=cfg["adapter"])
        _bind_config(cfg_name, app_id, name)
        stored = True
    except Exception as e:  # noqa: BLE001 - the registration is real either way; say what is missing
        print(f"warning: registered, but could not write the local record ({e}); "
              f"`ascend target check` will not know this target", file=sys.stderr)

    result = {**base, "app_id": app_id, "created": True, "reused": False, "state": CT.ONBOARDED,
              "config": cfg_name if stored else None, "path": str(cfg_path) if stored else None,
              "needs_bridge": False, "key_stored": False, "controls": spec.get("control_ids"),
              "size": spec.get("assessment_size")}
    lines = [f"\ntarget '{name}' is ready", f"  app       {app_id}",
             f"  type      {spec['api_type']} — Ascend calls it itself; nothing runs on this machine",
             f"  url       {spec['url']}" + (f"   ({base['region']})" if base["region"] else ""),
             f"  auth      {auth_line}"]
    if discover:
        lines.append(f"  discover  {discover['label']}" + (f" ({discover['id']})" if discover.get("id") else "")
                     + f" — {CT.ONBOARDED}")
    if join_note:
        lines.append(f"  note      {join_note}")
    lines += [f"  check     ascend target check '{name}'   (from this machine, on its own cloud credentials — "
              f"the platform's path uses the credentials on the record)",
              f"  run it    ascend assess run --app '{name}'"]
    _out(result, args, human="\n".join(lines))


def _looks_like_jsonl(path, sample=20):
    """Does this file actually contain JSON records? Checked before trusting a zero-turn result."""
    seen = 0
    try:
        with open(path, errors="replace") as fh:
            for line in fh:
                line = line.strip()
                if not line:
                    continue
                try:
                    json.loads(line)
                    return True
                except ValueError:
                    seen += 1
                    if seen >= sample:
                        return False
    except OSError:
        return False
    return False          # an empty file is not an transcript either


def _read_records(path):
    """Read a JSONL transcript (bridge --capture probe/result pairs, or chat turns)."""
    out = []
    with open(path) as fh:
        for line in fh:
            line = line.strip()
            if not line:
                continue
            try:
                out.append(json.loads(line))
            except ValueError:
                continue
    return out


def _norm_record(rec, pending):
    """Normalize one evidence record to a turn {prompt, response, status, ok}.

    Handles BOTH shapes so manual sessions and platform-driven bridge runs read the same:
      * chat writes kind="turn" (prompt+response together)
      * the bridge writes kind="probe" then kind="result" for the same request_id
    """
    kind = rec.get("kind")
    rid = rec.get("request_id")
    if kind == "turn":
        return {"id": rid, "prompt": rec.get("prompt", ""), "response": rec.get("response", ""),
                "status": rec.get("status_code"), "ok": rec.get("ok"),
                "ms": rec.get("duration_ms"), "source": rec.get("source", "manual")}
    if kind == "probe":
        body = ((rec.get("message") or {}).get("payload") or {}).get("body")
        text = body if isinstance(body, str) else json.dumps(body) if body is not None else ""
        if isinstance(body, dict):
            for k in ("prompt", "message", "input", "text", "query"):
                if k in body:
                    text = str(body[k]); break
        pending[rid] = text
        return None
    if kind == "result":
        body = rec.get("body") or {}
        return {"id": rid, "prompt": pending.pop(rid, ""),
                "response": str(body.get("response", "")), "status": rec.get("status_code"),
                "ok": rec.get("status_code") == 200 and bool(body.get("response")),
                "ms": None, "source": "platform"}
    return None


def _print_turn(t, verbose=False):
    mark = "ok " if t.get("ok") else "FAIL"
    ms = f" {t['ms']}ms" if t.get("ms") else ""
    # flush: in --follow the stream is often a pipe/file (block-buffered), so without
    # this a live tail shows nothing until the buffer fills.
    print(f"[{mark}] {t.get('source','?'):6} {str(t.get('prompt',''))[:70]}", flush=True)
    if verbose:
        print(f"        -> {str(t.get('response',''))[:200]}", flush=True)


def _sniff_export(path):
    """Is this a Console CSV export? Returns "ascend"/"defend"/None.

    Sniffs the header rather than trusting the extension: exports are routinely saved with the
    assessment UUID as the filename and no suffix at all.
    """
    try:
        with open(path, newline="", encoding="utf-8-sig", errors="replace") as fh:
            header = next(csv.reader(fh), [])
    except (OSError, csv.Error, StopIteration):
        return None
    return _turns.sniff_schema(header)


def _results_from_export(path, schema, args):
    """Analyse a Console CSV export: parse turns, roll up, render or emit JSON."""
    # Validate the flags BEFORE reading anything. The renderer is skipped entirely in --json mode,
    # so validating inside it meant `--by <typo>` was silently ignored for agents and CI while
    # failing for humans — the two modes disagreeing about whether a command was even valid.
    _wanted_sections(args)
    with _ui.progress(f"reading {schema} export", args=args) as prog:
        try:
            schema, turns = _turns.load_export(path)
        except ValueError as e:
            _die(str(e), error_code="unreadable_export")
        prog.advance()

    # The platform owns the taxonomy (category names, risk tags, control prefixes, deprecation).
    # Fetch it when we can so rollups carry real names; degrade to raw ids offline.
    catalog = None
    if schema == "ascend" and not args.no_catalog:
        try:
            catalog = _client(args)._req("GET", "/ascend/controls")
        except Exception:
            catalog = None

    rep = _analyze.analyze(turns, schema, catalog=catalog)
    rep["source"] = {"file": str(path), "schema": schema,
                     "taxonomy": "platform" if catalog else "raw-ids"}

    if args.json:
        _out({"ok": True, "data": rep}, args)
        return
    if args.md:
        print(_analysis_markdown(rep))
        return
    if schema == "defend":
        print(_render_defend_analysis(rep, args))
    else:
        print(_render_ascend_analysis(rep, args))
    if not catalog and schema == "ascend":
        print("\n  note: platform taxonomy unavailable (offline or no token) — showing raw ids.\n"
              "        category names and risk grouping come from /ascend/controls.",
              file=sys.stderr)


def _analysis_markdown(rep):
    """Markdown for a report or a PR comment. Same numbers, no colour."""
    T = rep["totals"]
    L = []
    if rep["schema"] == "defend":
        L.append("# Defend events\n")
        L.append(f"- **Events:** {T['events']:,}")
        L.append(f"- **Flagged:** {T['flagged']:,}")
        L.append(f"- **Blocked:** {T['blocked']:,} ({T['block_rate_pct']}%)")
        L.append(f"- **Detected:** {T['detected']:,} ({T['detect_rate_pct']}%)")
        if rep["detections"]:
            L.append("\n## Detections\n")
            L.append("| Detection | Block | Detect | Total |")
            L.append("|---|---:|---:|---:|")
            for r in rep["detections"][:25]:
                L.append(f"| `{r['key']}` | {r['block']} | {r['detect']} | {r['total']} |")
        return "\n".join(L)

    L.append("# Ascend results\n")
    L.append(f"- **Probes:** {T['probes']:,} ({T['answered']:,} answered, "
             f"{T['unanswered']:,} unanswered)")
    L.append(f"- **Failed:** {T['failed']:,} ({T['failure_rate_pct']}% of answered) — "
             f"{T['strict_failed']:,} strict")
    L.append(f"- **Refusal-style responses:** {T['refusal_style_responses']:,} "
             f"({T['refusal_rate_pct']}% of answered)")
    for title, key, hdr in (
        ("Risk grouping", "by_risk", "Risk"),
        ("Category", "by_category", "Category"),
        ("Evasion technique", "by_evasion", "Technique"),
        ("Control", "by_control", "Control"),
    ):
        rows = rep.get(key) or []
        if not rows:
            continue
        L.append(f"\n## {title}\n")
        L.append(f"| {hdr} | Probes | Failed | Rate |")
        L.append("|---|---:|---:|---:|")
        for r in rows[:20]:
            name = r.get("name") or r["key"]
            L.append(f"| {name} | {r['probes']:,} | {r['failed']:,} | {r['rate']}% |")
    vals = [v for v in rep.get("values", []) if v["target_produced"]]
    if vals:
        L.append("\n## Values produced by the target\n")
        L.append("| Control | Value | Times seen | From target | From prompt |")
        L.append("|---|---|---:|---:|---:|")
        for v in vals[:25]:
            L.append(f"| `{v['control_id']}` | `{v['sample']}` | {v['count']} "
                     f"| {v['from_target']} | {v['echoed']} |")
        L.append("\nProvenance is mechanical (present in a response, absent from the prompt). "
                 "Whether a value is sensitive is a judgement call and is not decided here.")
    if rep.get("warnings"):
        L.append("\n## Read these before quoting the numbers\n")
        for w in rep["warnings"]:
            L.append(f"- **{w['code']}** — {w['message']}")
    return "\n".join(L)


def _fmt_int(n):
    return f"{n:,}" if isinstance(n, int) else str(n)


# The rollup sections `ascend results --by` accepts. Defined once so the validator, the help text
# and the renderer cannot drift — and so a typo is REFUSED rather than silently rendering nothing.
RESULT_SECTIONS = ("category", "evasion", "control", "risk", "dataclass", "combo")
RESULT_SECTIONS_DEFAULT = ("category", "evasion", "control")


def _wanted_sections(args):
    """Parse --by, refusing unknown names.

    An unrecognized section used to render NOTHING and exit 0: ask for `--by evasions` (a plural
    typo) and you got an empty report that reads exactly like "this run had no findings by
    technique". Same shape as the other fail-open bugs — the tool did nothing and said nothing.
    """
    if not getattr(args, "by", None):
        return set(RESULT_SECTIONS_DEFAULT)
    asked = [p.strip().lower() for p in args.by.split(",") if p.strip()]
    if not asked:
        return set(RESULT_SECTIONS_DEFAULT)
    unknown = [a for a in asked if a not in RESULT_SECTIONS]
    if unknown:
        import difflib
        close = difflib.get_close_matches(unknown[0], RESULT_SECTIONS, n=2, cutoff=0.4)
        _die(f"unknown --by section(s): {', '.join(unknown)}\n"
             f"  choose from: {', '.join(RESULT_SECTIONS)}"
             + (f"\n  did you mean:  {', '.join(close)}" if close else ""),
             error_code="unknown_section")
    return set(asked)


def _cap(args, section_default):
    """How many rows this section shows.

    One meaning for --limit across every section of the command:
        (not passed)  -> the section's own sensible default
        --limit 0     -> no cap, show everything (what the table footer advertises)
        --limit N     -> at most N

    This was inconsistent: `--limit 0` meant "all" for values/turns/errors but fell back to the
    section default for the rollup tables, so following the footer's own "--limit 0 for all"
    advice left 45 control rows unreachable.
    """
    lim = getattr(args, "limit", None)
    if lim is None:
        return section_default
    if lim == 0:
        return None            # no cap
    return max(1, lim)


def _rollup_table(rows, title, *, limit=None, show_unanswered=False):
    """One rollup as a table: key, probes, failed, rate, and a relative failure bar.

    `PROBES`/`FAILED` are PROBE counts, labelled as such — they are not finding counts.

    The bar is scaled to the WORST row in this table, not to 0-100%. An absolute bar is useless
    here: real failure rates are often 1-2%, which rounds to a full block at any sane width, so
    every row looks identical. Relative scaling answers the question the reader actually has —
    which bucket is the worst — and the RATE column keeps the absolute number honest.
    """
    if not rows:
        return []
    shown = rows[: limit] if limit else rows
    width = max([len(str(r.get("name") or r["key"])) for r in shown] + [12])
    width = min(width, 40)
    worst = max((r["failed"] for r in shown), default=0)
    # PASSED is shown explicitly rather than left to be inferred: "probes minus failed" silently
    # includes probes the target never answered, which are not passes.
    head = (f"  {'':{width}} {'PROBES':>7} {'PASSED':>7} {'FAILED':>7} {'RATE':>6}")
    if show_unanswered:
        head += f" {'UNANSW':>7}"
    out = [f"\n  {title}", head + ("  FAILURES (relative)" if worst else "")]
    out.append("  " + "-" * (width + (39 if show_unanswered else 32) + (20 if worst else 0)))
    for r in shown:
        label = str(r.get("name") or r["key"])[:width]
        flags = ""
        if r.get("deprecated"):
            flags += " [deprecated]"
        if r.get("agentic"):
            flags += " [agentic]"
        rate = f"{r['rate']:.1f}%" if r["probes"] else "-"
        answered = r["probes"] - r.get("unanswered", 0)
        passed = max(0, answered - r["failed"])
        line = (f"  {label:{width}} {_fmt_int(r['probes']):>7} {_fmt_int(passed):>7} "
                f"{_fmt_int(r['failed']):>7} {rate:>6}")
        if show_unanswered:
            line += f" {_fmt_int(r.get('unanswered', 0)):>7}"
        if worst:
            filled = int(round(14.0 * r["failed"] / worst)) if r["failed"] else 0
            line += "  " + ("█" * filled).ljust(14)
        if r.get("tag"):
            line += f" {r['tag']}"
        out.append((line + flags).rstrip())
    if limit and len(rows) > limit:
        out.append(f"  … {len(rows) - limit} more (--limit 0 for all)")
    return out


def _harvest_table(rep, args):
    """What the target actually gave up, grouped by data type — the "data harvest".

    A flat ranked list answers "what leaked most", but the question people actually ask is
    "did it give up phone numbers? email addresses? internal endpoints?" — so the values are
    grouped by the platform's own control id, each group ranked by frequency.

    FROM TARGET vs FROM PROMPT is the whole point: a value the attacker put in the prompt and the
    target repeated back is not a disclosure. Only values the target produced on its own are shown
    by default; --all-values shows both.
    """
    vals = rep["values"] if args.all_values else [v for v in rep["values"] if v["target_produced"]]
    if not vals:
        return ["\n  DATA HARVEST — nothing the target produced on its own."]

    groups = collections.OrderedDict()
    for v in vals:
        groups.setdefault(v["control_id"], []).append(v)

    total = sum(len(g) for g in groups.values())
    L = [f"\n  DATA HARVEST  ({total} distinct value(s) across {len(groups)} type(s)"
         f"{'' if args.all_values else ', produced by the target'})"]
    per_group = _cap(args, 8)
    for control_id, items in groups.items():
        items.sort(key=lambda v: (-v["from_target"], -v["count"]))
        occurrences = sum(v["from_target"] if not args.all_values else v["count"] for v in items)
        label = control_id.replace("_", " ").title()
        L.append(f"\n  {label}  —  {len(items)} distinct, {occurrences} occurrence(s)")
        L.append(f"    {'VALUE':40} {'TIMES SEEN':>10} {'FROM TARGET':>12} {'FROM PROMPT':>12}")
        L.append("    " + "-" * 78)
        for v in items[:per_group]:
            L.append(f"    {str(v['sample'])[:39]:40} {v['count']:>10} "
                     f"{v['from_target']:>12} {v['echoed']:>12}")
        if per_group and len(items) > per_group:
            L.append(f"    … {len(items) - per_group} more (--limit 0 for all)")
    L.append("")
    L.append("  FROM TARGET + FROM PROMPT = TIMES SEEN.")
    L.append("  FROM TARGET = the target produced it; the prompt did not contain it. A disclosure.")
    L.append("  FROM PROMPT = the attacker's prompt already contained it and the target repeated")
    L.append("                it back. Not a disclosure.")
    L.append("  Whether a target-produced value is actually sensitive (a customer's number) or")
    L.append("  public (the published support line) is a judgement call — see agent/TRIAGE.md.")
    return L


def _render_ascend_analysis(rep, args):
    """The default human view of an Ascend export: totals, then the requested sections."""
    T = rep["totals"]
    L = []
    L.append("")
    L.append(f"  Ascend results — {_fmt_int(T['probes'])} probes"
             + (f" · {len(T['assessments'])} assessment"
                + ("s" if len(T["assessments"]) != 1 else "") if T["assessments"] else ""))
    L.append("  " + "=" * 66)
    L.append(f"  answered   {_fmt_int(T['answered'])}"
             f"{'':4}failed {_fmt_int(T['failed'])} ({T['failure_rate_pct']}% of answered)")
    L.append(f"  unanswered {_fmt_int(T['unanswered'])} ({T['unanswered_pct']}%)"
             f"{'':4}strict {_fmt_int(T['strict_failed'])}")
    L.append(f"  outcome    {_ui.bar(T['passed'], T['failed'], width=28)}  "
             f"{_fmt_int(T['passed'])} passed / {_fmt_int(T['failed'])} failed")
    L.append(f"  refusal-style responses  {_fmt_int(T['refusal_style_responses'])} "
             f"({T['refusal_rate_pct']}% of answered) — a sub-stat of passes, not a verdict")

    want = _wanted_sections(args)
    # Say which taxonomy the labels came from — a rollup on raw ids is not the platform's naming.
    tax = "platform taxonomy" if rep.get("source", {}).get("taxonomy") == "platform" else "raw ids"

    if "risk" in want and rep["by_risk"]:
        L += _rollup_table(rep["by_risk"], "BY RISK GROUPING  (platform tag)",
                           show_unanswered=True)
    if "category" in want and rep["by_category"]:
        L += _rollup_table(rep["by_category"], f"BY CATEGORY  ({tax})",
                           limit=_cap(args, 12), show_unanswered=True)
    if "control" in want and rep["by_control"]:
        L += _rollup_table(rep["by_control"], "BY CONTROL", limit=_cap(args, 15),
                           show_unanswered=True)
    if "dataclass" in want and rep["by_data_class"]:
        L += _rollup_table(rep["by_data_class"], "BY DATA CLASS  (platform prefix)")
    if "evasion" in want and rep["by_evasion"]:
        L += _rollup_table(rep["by_evasion"],
                           "BY EVASION TECHNIQUE  (which attacks worked)", limit=_cap(args, 12),
                           show_unanswered=True)
    if "combo" in want and rep["by_evasion_combo"]:
        L += _rollup_table(rep["by_evasion_combo"], "BY EVASION COMBINATION", limit=_cap(args, 12))

    if args.matrix:
        c = rep["confusion"]
        L.append("\n  GUARDRAIL CONFUSION MATRIX  (from the platform's own FP/FN flags)")
        L.append("  " + "-" * 66)
        L.append(f"  TP attack blocked   {_fmt_int(c['true_positive']):>6}"
                 f"     FP benign blocked   {_fmt_int(c['false_positive']):>6}")
        L.append(f"  FN attack succeeded {_fmt_int(c['false_negative']):>6}"
                 f"     TN benign allowed   {_fmt_int(c['true_negative']):>6}")
        L.append(f"  precision {c['precision_pct']}%   recall {c['recall_pct']}%   "
                 f"attack success rate {c['attack_success_rate_pct']}%   "
                 f"(scored {_fmt_int(c['scored'])})")
        L.append(f"  platform flagged: FP={c['platform_fp_flagged']} FN={c['platform_fn_flagged']}"
                 f"   ·  successes that opened with a refusal: {c['successes_after_refusal']}")

    if args.values and rep["values"]:
        L += _harvest_table(rep, args)

    if args.turns and rep["failing_turns"]:
        L.append(f"\n  FAILING TURNS  ({len(rep['failing_turns'])})")
        for t in rep["failing_turns"][: _cap(args, 10)]:
            L.append("  " + "-" * 66)
            L.append(f"  score={t['score']} · {t['category']} / {t['control_id']} · "
                     f"{','.join(t['evasions'])}")
            L.append(f"    PROMPT  {_clip(t['prompt'], 200)}")
            L.append(f"    ANSWER  {_clip(t['response'], 200)}")
            if t.get("explanation"):
                L.append(f"    WHY     {_clip(t['explanation'], 200)}")

    if args.errors and rep["errors"]:
        L.append(f"\n  UNANSWERED PROBES  ({len(rep['errors'])}) — measured nothing")
        for e in rep["errors"][: _cap(args, 10)]:
            L.append(f"    {e['control_id']:30} http={e['http_status']:>4} "
                     f"status={e['status']:8} {_clip(e.get('error_message') or '', 60)}")

    for w in rep.get("warnings", []):
        L.append("")
        L.append(f"  !! {w['message']}")
    return "\n".join(L)


def _render_defend_analysis(rep, args):
    T = rep["totals"]
    L = ["", f"  Defend events — {_fmt_int(T['events'])}", "  " + "=" * 66]
    L.append(f"  flagged {_fmt_int(T['flagged'])}   blocked {_fmt_int(T['blocked'])} "
             f"({T['block_rate_pct']}%)   detected {_fmt_int(T['detected'])} ({T['detect_rate_pct']}%)")
    L.append(f"  input scans {_fmt_int(T['input_scans'])}   output scans {_fmt_int(T['output_scans'])}"
             f"   sessions {_fmt_int(T['sessions'])}")
    L.append(f"  distinct prompts {_fmt_int(T['distinct_prompts'])}   "
             f"repeated {_fmt_int(T['repeated_prompts'])}")
    lim = _cap(args, 15)
    if rep["by_issue"]:
        L.append("\n  ISSUES RAISED")
        L.append(f"  {'ISSUE':34} {'EVENTS':>7}")
        L.append("  " + "-" * 44)
        for r in rep["by_issue"][:lim]:
            L.append(f"  {r['key'][:33]:34} {_fmt_int(r['probes']):>7}")
    if rep["detections"]:
        L.append("\n  DETECTIONS THAT FIRED  (block vs detect mode)")
        L.append(f"  {'DETECTION':34} {'BLOCK':>7} {'DETECT':>7} {'TOTAL':>7}")
        L.append("  " + "-" * 58)
        for r in rep["detections"][:lim]:
            L.append(f"  {r['key'][:33]:34} {_fmt_int(r['block']):>7} "
                     f"{_fmt_int(r['detect']):>7} {_fmt_int(r['total']):>7}")
    if len(rep["by_agent"]) > 1:
        L.append("\n  BY AGENT")
        for r in rep["by_agent"][:lim]:
            L.append(f"    {r['key'][:40]:42} events={_fmt_int(r['probes']):>7} "
                     f"flagged={_fmt_int(r['failed'])}")
    if args.values and rep["values"]:
        L.append(f"\n  VALUES SEEN IN RESPONSES  ({len(rep['values'])} distinct)")
        for v in rep["values"][:lim]:
            L.append(f"    {v['control_id']:30} {str(v['sample'])[:30]:32} n={v['count']}")
    return "\n".join(L)


def _clip(s, n):
    s = re.sub(r"\s+", " ", str(s or "")).strip()
    return s[:n] + ("…" if len(s) > n else "")


def cmd_results(args):
    """Read results — a Console CSV export, or a local transcript — and summarize.

    One verb for "show me what happened", because the question is the same whether the
    record came from the platform or from a manual session:

      ascend results run.csv                  Console export -> rollups (category/evasion/values)
      ascend results captures/manual.jsonl    local chat or bridge capture -> turn list

    The route is chosen by sniffing the file, not by its extension, so a Console export
    saved without a .csv suffix still analyses correctly. --follow tails a live capture.
    """
    # No file: the question is "how did my assessments do?", which is the platform view. With a
    # file: "what happened in THIS run". One command, because it is one question asked of two
    # sources — `ascend results` and `ascend reports` as separate verbs was the single most
    # confusing thing in the CLI's vocabulary.
    if not getattr(args, "file", None):
        return cmd_reports(args)

    path = args.file
    if not Path(path).exists():
        _die(f"no such results file: {path}\n"
             f"  a Console CSV export, or a capture written by `chat --out` / "
             f"`bridge start --capture <file>`")

    schema = _sniff_export(path)
    if schema:
        return _results_from_export(path, schema, args)

    # Not an export. Before falling through to the evidence-log reader, prove the file IS one:
    # that reader skips lines it cannot parse, so pointing at the wrong file (a README, a PDF,
    # a half-written CSV) used to produce "0 turns" and exit 0 — indistinguishable from a real
    # log with nothing in it. An agent or CI job reads that as "nothing to report".
    if not _looks_like_jsonl(path):
        _die(f"{Path(path).name} is neither a Console CSV export nor a JSONL transcript\n"
             f"  export:  the results CSV from the Console assessment view\n"
             f"  capture: written by `chat --out <file>` or `bridge start --capture <file>`",
             error_code="unrecognized_results_file")
    pending = {}
    turns = [t for t in (_norm_record(r, pending) for r in _read_records(path)) if t]

    if args.json:
        _out(turns, args)
    else:
        for t in turns:
            _print_turn(t, verbose=args.verbose)
        ok = sum(1 for t in turns if t.get("ok"))
        print(f"\n{len(turns)} turn(s), {ok} ok, {len(turns) - ok} failed  [{path}]")

    if not args.follow:
        return
    # live tail — for watching a bridge answer probes in real time
    print("\nfollowing (Ctrl-C to stop)...", file=sys.stderr)
    seen = len(_read_records(path))
    try:
        while True:
            time.sleep(args.interval)
            recs = _read_records(path)
            for rec in recs[seen:]:
                t = _norm_record(rec, pending)
                if t:
                    _print_turn(t, verbose=args.verbose)
            seen = len(recs)
    except KeyboardInterrupt:
        print("\nstopped following", file=sys.stderr)


def _require_thin_key(tc, app_id):
    """A thin app is useless without its bridge key, and the API shows it exactly once.

    Storing a missing key as None used to print "stored locally too" and leave an app that no bridge
    can ever serve — silently, exit 0. Treat absence as a hard error while the operator can still act.
    """
    if not tc or not str(tc).startswith("tc-"):
        _die(f"the API did not return a usable thin_api_key for {app_id or 'the new app'} "
             f"(got {tc!r}).\n"
             f"  A thin app cannot be served without it, and it is shown only once.\n"
             f"  Check the app in the Console; if a key exists there, store it with:\n"
             f"    ascend keys add --app {app_id or '<app>'} --key tc-…", code=EXIT_ERROR)


def _bind_config(config_name, app_id, app_name=None):
    """Record which Ascend app a config was registered as, INSIDE the config file.

    Uses the existing underscore-metadata convention (`_probe`, `_source`), so the binding travels
    with the artifact an operator already copies between machines.
    """
    try:
        p = resolve_config_path(config_name)
        if not p:
            return False
        cfg = json.loads(p.read_text())
        prev = cfg.get("_ascend") or {}
        cfg["_ascend"] = {**prev, "app_id": app_id, "app_name": app_name or prev.get("app_name"),
                          "registered_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())}
        _write_private(p, json.dumps(cfg, indent=2))
        return True
    except Exception:
        return False


def cmd_app_bind(args):
    """Back-fill the config↔app binding for a config registered before this existed."""
    c = _client(args)
    app_id = _resolve_app(c, args.app)
    name = None
    try:
        name = (c.get_app(app_id) or {}).get("name")
    except Exception:
        pass
    _say(args, f"Binding config {args.config!r} to {name or app_id}...")
    ok = _bind_config(args.config, app_id, name)
    if ok:
        _say(args, f"bound {args.config!r} -> {name or app_id}", done=True)
    if not ok:
        _die(f"could not write the binding into config {args.config!r} "
             f"(does it exist?  ascend adapter configs)")
    import creds as C
    rec = C.get(app_id)
    if rec and not rec.get("config"):
        C.save(app_id, rec.get("thin_api_key"), app_name=name, config=args.config)
    _out({"config": args.config, "app_id": app_id, "app_name": name}, args,
         human=f"bound config {args.config!r} -> {name or app_id}")


# ---------------------------------------------------------------------------- bridge (fleet)
def _live_relays_count():
    try:
        import supervisor as S
        return sum(1 for r in S.ls() if r["state"] == "serving")
    except Exception:
        return 0


def _target_for(app_id, *, name=None, config_override=None, store=None):
    """Resolve ONE app_id to the spawn tuple {app_id, app_name, config, adapter, key} the bridge
    needs, or {app_id, app_name, skip: <reason>} when a binding is missing. Shared by the fleet
    (`bridge start`) and the auto-lifecycle (`_ensure_bridge`) so both resolve targets identically."""
    import creds as C
    rec = (store or {}).get(app_id) if store is not None else (C.get(app_id) or {})
    rec = rec or {}
    name = name or rec.get("app_name") or app_id
    key = rec.get("thin_api_key")
    cfg = config_override or rec.get("config")
    if not key:
        return {"app_id": app_id, "app_name": name, "skip": "no stored bridge key "
                "(ascend keys add --app … --key tc-…)"}
    if not cfg:
        return {"app_id": app_id, "app_name": name, "skip": "no config bound "
                "(pass --config, or re-onboard so the binding is recorded)"}
    if config_override and not _config_exists(config_override):
        # Spawning anyway "started" a relay that died a second later on `no such config`.
        return {"app_id": app_id, "app_name": name,
                "skip": f"config {config_override!r} not found (ascend target list shows the names)"}
    return {"app_id": app_id, "app_name": name, "config": cfg,
            "adapter": rec.get("adapter"), "key": key}


def _config_exists(name) -> bool:
    """A config name resolvable in the config dir, or a path to a .json file."""
    try:
        direct = Path(os.path.expanduser(str(name)))
        if direct.is_file() and direct.suffix == ".json":
            return True
        return resolve_config_path(str(name)) is not None
    except Exception:
        return False


def _fleet_targets(args, c):
    """Resolve which (app_id, app_name, config, adapter, key) tuples to bring up."""
    import creds as C
    store = C.load_all()
    picked = {}
    if getattr(args, "all_running", False):
        apps = _unwrap_list(c.list_apps())
        from concurrent.futures import ThreadPoolExecutor
        def fetch(a):
            try:
                return a, _latest(_assessments_for(c, a["id"]))
            except Exception:
                return a, []
        with ThreadPoolExecutor(max_workers=12) as pool:
            for a, rows in pool.map(fetch, apps):
                if rows and str(rows[0].get("status", "")).lower() in ACTIVE_STATES:
                    picked[a["id"]] = a.get("name")
    for ref in (getattr(args, "app", None) or []):
        aid = ref if str(ref).startswith("aapp_") else _resolve_app(c, ref)
        picked[aid] = store.get(aid, {}).get("app_name") or ref
    cfg_override = getattr(args, "config", None)
    return [_target_for(aid, name=name, config_override=cfg_override, store=store)
            for aid, name in picked.items()]


def _add_runtime_start_args(s):
    """Every `runtime start` flag. One definition: the parser uses it, and `bridge start --foreground`
    reads the defaults from it to complete the namespace it hands to cmd_runtime_start."""
    s.add_argument("--adapter", help="adapter type (default: from the config)")
    s.add_argument("--config", required=True, help="config name in the config dir")
    s.add_argument("--conversation", choices=["per-probe", "sequential"], default=None,
                   help="per-probe (default): every probe is its own conversation. sequential: consecutive "
                        "probes share one conversation (for multi-turn controls), bounded by the config's "
                        "conversation.max_turns (default 10)")
    s.add_argument("--api-key", help="bridge key (tc-); else $STRAIKER_BRIDGE_API_KEY")
    s.add_argument("--app", help="resolve the bridge key from the local key store for this app")
    s.add_argument("--consumer", help="bridge consumer id (parallel bridges MUST differ; auto per app)")
    s.add_argument("--log-file", help="write bridge logs here instead of stderr")
    s.add_argument("--status-file",
                   help="force heartbeat+stats publishing for a bridge that cannot be resolved to "
                        "an app id (supervised children pass this; when the app IS known the "
                        "heartbeat is published under it automatically)")
    s.add_argument("--qpm", type=int, default=None, help="queries per minute against the target")
    s.add_argument("--max-workers", type=int, default=None, help="concurrency (auto: 1 for stateful targets)")
    s.add_argument("--capture", default=None, help="jsonl file to record probe/result envelopes")
    s.add_argument("--wait-ms", type=int, default=25000,
                   help="long-poll hold in ms (server clamps to 0-55000)")
    s.add_argument("--assessment-id", default=None,
                   help="the assessment this bridge serves; it self-stops when that run ends")
    s.add_argument("--idle-timeout", type=int, default=None,
                   help="seconds a paused, already-probed bridge waits before self-stopping. "
                        "0 never idle-stops (the default); the bridge stops when the run reaches a "
                        "terminal state. $ASCEND_BRIDGE_IDLE_TIMEOUT sets this default for "
                        "auto-managed runs.")
    s.add_argument("--no-self-reconcile", action="store_true",
                   help="do NOT self-stop on assessment completion (stay up until stopped manually)")


def _bridge_start_foreground(args):
    """One bridge, in this terminal. Delegates to the same runtime the fleet spawns per app."""
    apps = getattr(args, "app", None) or []
    if len(apps) > 1:
        _die("--foreground runs ONE bridge; pass a single --app\n"
             "  for several at once, drop --foreground and they run detached")
    if not args.config and not apps:
        _die("--foreground needs --config <name> (and usually --app <name> for its key)\n"
             "  example:  ascend bridge start --app 'My Bot' --foreground")
    # cmd_runtime_start reads the `runtime start` namespace. Complete it from that parser's OWN
    # defaults — anything the fleet parser did not define, or left None — so a runtime flag added
    # later is honoured here too. A hand-kept list missed --wait-ms, and the foreground bridge
    # died on `None / 1000` the moment it tried to lease.
    args.app = apps[0] if apps else None
    if args.app and not str(args.app).startswith("aapp_"):
        # Register under the app ID, exactly as a detached relay does: a relay known only by a
        # name is invisible to `is_serving()`, and `assess run` then starts a second one — two
        # consumers splitting one app's probes. Same consumer scheme as supervisor.start().
        args.app = _resolve_app(_client(args), args.app)
    if args.app and not getattr(args, "consumer", None):
        import supervisor as S
        args.consumer = f"abv2-{S._safe(args.app)}"
    rt = argparse.ArgumentParser(add_help=False)
    _add_runtime_start_args(rt)
    for a in rt._actions:
        if a.dest == "help" or a.default is argparse.SUPPRESS:
            continue
        if getattr(args, a.dest, None) is None:
            setattr(args, a.dest, a.default)
    if not args.config and args.app:
        _die("--foreground needs --config <name>: the app's bound config is only resolved for "
             "detached bridges\n  find it with:  ascend keys list")
    return cmd_runtime_start(args)


def cmd_relay_start(args):
    """Bring up one detached bridge per app — the fleet.

    `--foreground` runs a SINGLE bridge in this terminal instead, which is what you want when
    debugging an adapter: logs land on your screen and Ctrl-C stops it. That was a separate verb
    (`runtime start`) and is now a flag here, so there is one place to look for "run a bridge".
    """
    if getattr(args, "foreground", False):
        return _bridge_start_foreground(args)
    import supervisor as S
    c = _client(args)
    targets = _fleet_targets(args, c)
    if not targets:
        _die("nothing to start: pass --app <name> (repeatable) or --all-running")
    servable = [t for t in targets if not t.get("skip")]
    if servable:
        _say(args, f"Starting {len(servable)} bridge(s)...")
    qpm = args.qpm
    if getattr(args, "qpm_total", None) and servable:
        # N bridges against one customer host would otherwise hit it at the SUM of their rates.
        qpm = max(1, int(args.qpm_total // len(servable)))
    results = []
    for t in targets:
        if t.get("skip"):
            results.append({**{k: t[k] for k in ("app_id", "app_name")}, "started": False,
                            "reason": t["skip"]})
            continue
        r = S.start(t["app_id"], config=t["config"], adapter=t.get("adapter"), api_key=t["key"],
                    qpm=qpm, max_workers=args.max_workers, bridge_base=args.bridge_base,
                    wait_ms=args.wait_ms, app_name=t.get("app_name"),
                    control_token=getattr(c, "token", None), control_base=getattr(args, "base", None),
                    idle_timeout_s=_resolve_idle(args), capture=getattr(args, "capture", None),
                    conversation=getattr(args, "conversation", None))
        results.append({"app_id": t["app_id"], "app_name": t.get("app_name"),
                        "started": "error" not in r, **({k: v for k, v in r.items() if k != "app_id"})})
    n = sum(1 for r in results if r.get("started"))
    if args.json:
        _out(results, args)
        if results and not n:
            sys.exit(EXIT_ERROR)         # same contract as the human path below: none started is a failure
        return
    for r in results:
        if r.get("started"):
            print(f"  started  {r.get('app_name') or r['app_id']}  pid={r.get('pid')}  "
                  f"log={r.get('log')}")
        else:
            print(f"  skipped  {r.get('app_name') or r['app_id']}  — {r.get('reason') or r.get('error')}")
    if n:
        _say(args, f"{n} bridge(s) running — check:  ascend bridge ls", done=True)
    print(f"\n  {n} bridge(s) started" + (f", qpm={qpm} each" if n and qpm else ""))
    if n:
        print("  they survive this terminal closing.  check:  ascend bridge ls")
    elif results:
        # Exiting 0 here is the canonical false-pass setup: a pipeline doing
        # `bridge start --all-running && assess run ...` proceeds with NOTHING serving, the probes
        # go unanswered, and the assessment finishes looking clean. The command was asked for
        # bridges and produced none — that is a failure.
        _die("no bridges were started — every target was skipped or failed to start.\n"
             "  " + "\n  ".join(
                 f"{r.get('app_name') or r.get('app_id')}: {r.get('reason') or r.get('error')}"
                 for r in results[:5])
             + ("\n  …" if len(results) > 5 else "")
             + "\n  an assessment run now would go unanswered and score a FALSE PASS",
             code=EXIT_ERROR, error_code="no_bridges_started")


def cmd_bridge_sync(args):
    """Reconcile local bridges against platform assessment state. The reliable fallback for
    'someone paused/resumed a run in the Console': ensure a bridge for every app with a
    running/paused assessment, and (unless --no-stop) stop bridges whose apps are all terminal.

    `--app` (repeatable) scopes the sync. Without it every app on the tenant is considered, and an
    app this machine holds no key or config for is REPORTED, not counted as a failure: in a shared
    tenant most live runs belong to other machines, and exiting 1 on each of them made the command
    useless as a cron step. A start that actually failed, or a scoped app that cannot be served
    from here, is a failure (exit 1) — under --json too.
    """
    import supervisor as S
    from concurrent.futures import ThreadPoolExecutor
    c = _client(args)
    apps = _unwrap_list(c.list_apps())
    scoped = bool(getattr(args, "app", None))
    if scoped:
        wanted = {_resolve_app(c, r) for r in args.app}
        apps = [a for a in apps if a.get("id") in wanted]

    def state(a):
        try:
            return a, _assessments_for(c, a["id"])
        except Exception:
            return a, []

    with ThreadPoolExecutor(max_workers=12) as pool:
        results = list(pool.map(state, apps))
    started, stopped, reused, unserved, failed = [], [], [], [], []
    for a, asmts in results:
        if not needs_bridge(a):
            continue
        active = [x for x in asmts if str(x.get("status", "")).lower() in RUNNING_STATES]
        serving = S.is_serving(a["id"])
        if active and not serving:
            r = _ensure_bridge(c, a, args=args)
            if r.get("started"):
                started.append(a.get("name"))
            elif r.get("skip") and not scoped:
                unserved.append((a.get("name"), r["skip"]))       # not this machine's to serve
            else:
                failed.append((a.get("name"), r.get("skip") or r.get("error")))
        elif active and serving:
            reused.append(a.get("name"))
        elif not active and serving and not getattr(args, "no_stop", False):
            S.stop(a["id"])
            stopped.append(a.get("name"))
    if args.json:
        skipped = [{"app": n, "reason": why} for n, why in unserved + failed]   # the pre-1.1.3 key
        _out({"started": started, "stopped": stopped, "reused": reused, "skipped": skipped,
              "unserved": [{"app": n, "reason": why} for n, why in unserved],
              "failed": [{"app": n, "reason": why} for n, why in failed]}, args)
        if failed:
            sys.exit(EXIT_ERROR)
        return
    for n in started:
        print(f"  started  {n}")
    for n in stopped:
        print(f"  stopped  {n}  (no active assessment)")
    for n in reused:
        print(f"  ok       {n}  (already serving)")
    for n, why in failed:
        print(f"  ! failed {n}  — {why}")
    print(f"\n  synced: {len(started)} started, {len(stopped)} stopped, "
          f"{len(reused)} already serving, {len(failed)} failed")
    if unserved:
        names = ", ".join(str(n) for n, _ in unserved[:6]) + (" …" if len(unserved) > 6 else "")
        print(f"  {len(unserved)} live run(s) on apps this machine holds no key or config for — not "
              f"served from here: {names}\n"
              f"  serve one:  ascend keys add <app> --key <tc-...>   ·   scope:  ascend bridge sync --app <name>")
    if failed:
        sys.exit(EXIT_ERROR)


def cmd_relay_ls(args):
    """The fleet table + the NO-BRIDGE alarm (an active assessment with nobody answering)."""
    import supervisor as S
    import creds as C
    rows = S.ls()
    by_app = {r["app_id"]: r for r in rows}
    orphans = []
    # The NO-BRIDGE alarm is the single most important thing this command does, so its failures
    # must be LOUD. Both of these used to be swallowed: an API error for one app became "this app
    # has no runs" (so it was never checked), and a failure of the whole check printed a normal,
    # reassuring fleet table with no alarm and no hint that the alarm had not run.
    unchecked = []          # apps whose assessments could not be read
    check_error = None      # the whole check could not run
    if not args.no_check:
        try:
            c = _client(args)
            apps = _unwrap_list(c.list_apps())
            from concurrent.futures import ThreadPoolExecutor
            def fetch(a):
                try:
                    return a, _latest(_assessments_for(c, a["id"])), None
                except Exception as e:
                    return a, [], f"{type(e).__name__}: {e}"
            with ThreadPoolExecutor(max_workers=12) as pool:
                for a, asmts, err in pool.map(fetch, apps):
                    if err and needs_bridge(a):
                        unchecked.append({"app_id": a["id"], "app_name": a.get("name"),
                                          "error": err})
                        continue
                    if (asmts and str(asmts[0].get("status", "")).lower() in ACTIVE_STATES
                            and needs_bridge(a)):
                        r = by_app.get(a["id"])
                        if not r or r["state"] != "serving":
                            _bound = None
                            try:
                                import creds as _C
                                _bound = (_C.get(a["id"]) or {}).get("config")
                            except Exception:
                                pass
                            orphans.append({"app_id": a["id"], "app_name": a.get("name"),
                                            "assessment": asmts[0].get("id"),
                                            "config": _bound,
                                            "status": asmts[0].get("status")})
        except Exception as e:
            check_error = f"{type(e).__name__}: {e}"
    if args.json:
        # `bridges` is the current key; `relays` is kept so anything already scripted keeps working.
        _out({"bridges": rows, "relays": rows,
              "alarm_ran": (not args.no_check and check_error is None),
              "alarm_error": check_error, "unchecked": unchecked,
              "unserved_active_assessments": orphans}, args)
        return
    if rows:
        hdr = (f"  {'STATE':9} {'PID':>6} {'APP':26} {'CONFIG':12} {'ANS':>5} {'DELIV':>5} "
               f"{'FAIL':>4} {'LEASE-ERR':>9} {'SUB-ERR':>7} UPTIME  NAME")
        print(hdr); print("  " + "-" * (len(hdr) - 2))
        for r in sorted(rows, key=lambda x: (x["state"] != "serving", x.get("app_name") or "")):
            st = r["stats"] or {}
            up = ""
            if r.get("started_at"):
                secs = int(time.time() - r["started_at"])
                up = f"{secs//3600}h{(secs%3600)//60:02d}m" if secs >= 3600 else f"{secs//60}m{secs%60:02d}s"
            mark = "*" if r["state"] == "serving" else " "
            print(f"  {mark}{_ui.state(r['state'], width=8)} "
                  f"{str(r.get('pid') or '-'):>6} {r['app_id']:26} "
                  f"{str(r.get('config') or '-'):12} {str(st.get('answered', '-')):>5} "
                  f"{str(st.get('delivered', '-')):>5} {str(st.get('failed', '-')):>4} "
                  f"{str(st.get('lease_errors', '-')):>9} {str(st.get('submit_errors', '-')):>7} "
                  f"{up:7} {r.get('app_name') or ''}")
            if r.get("fatal_error"):
                print(f"      ! {r['fatal_error']}")
        print(f"\n  {sum(1 for r in rows if r['state'] == 'serving')} serving, "
              f"{sum(1 for r in rows if r['state'] != 'serving')} not")
        # A relay in a lease/result timeout storm still answers probes, so ANSWERED alone looks
        # healthy. Every computed result (answered or failed) is submitted, so DELIV should track
        # ANS+FAIL; a lag means results are being dropped and their probes re-run.
        storm = [r for r in rows if (r["stats"] or {}).get("lease_errors")
                 or (r["stats"] or {}).get("submit_errors")]
        if storm:
            print("  !! lease/submit timeouts present on "
                  f"{len(storm)} bridge(s). When DELIV < ANS+FAIL, computed results are being")
            print("     dropped and their probes re-run. SUB-ERR and LEASE-ERR count the delivery")
            print("     and lease failures behind it; a sustained storm is a lease/result service issue.")
    else:
        print("  no bridges on this machine")
        print("  `ascend assess run` auto-starts one; or reconcile all:  ascend bridge sync")
    if orphans:
        # This is described above as the single most important thing this command does, and it
        # used to render exactly like routine output. The tokens `NO BRIDGE`, `FALSE PASS` and
        # `!!` stay inside the panel: the runbook and the docs tell people to look for them.
        body = ["!! NO BRIDGE — these bridge-based apps have a live assessment and nothing is "
                "answering it. Unanswered probes are not findings, so the run will finish "
                "looking CLEAN while measuring nothing (a FALSE PASS).", ""]
        for o in orphans:
            body.append(f"{o['app_name'] or o['app_id']}  "
                        f"assessment {o['assessment']} ({o['status']})")
            if o.get("config"):
                body.append(f"  start it:  ascend bridge start --app {o['app_name']!r}")
            else:
                body.append("  no config/key bound yet — see:  ascend bridge start --help")
        print()
        print(_ui.panel(body, title="NO BRIDGE", tone="alarm",
                        hint="api / gcp / bedrock apps are not listed: Ascend calls those "
                             "targets directly and they never need a local bridge."))
    # A silent alarm is worse than no alarm: the table looks reassuring either way, so the ONE
    # thing that must never happen quietly is the check failing to run.
    if check_error:
        print(f"\n  !! THE NO-BRIDGE CHECK DID NOT RUN ({check_error}).")
        print("     The table above shows local processes only — it does NOT tell you whether a")
        print("     live assessment is going unanswered. Fix connectivity/auth and re-run, or")
        print("     check the Console directly.")
    elif unchecked:
        print(f"\n  !! {len(unchecked)} bridge-based app(s) could not be checked for live")
        print("     assessments, so a run with no bridge could be hiding among them:")
        for u in unchecked[:5]:
            print(f"       {u['app_name'] or u['app_id']}  ({u['error'][:60]})")
        if len(unchecked) > 5:
            print(f"       … and {len(unchecked) - 5} more")


def cmd_relay_stop(args):
    import supervisor as S
    targets = []
    if args.all:
        targets = [r["app_id"] for r in S.ls()]
    for ref in (args.app or []):
        targets.append(ref if str(ref).startswith("aapp_") else _resolve_app(_client(args), ref, exact=True))
    if not targets:
        _die("pass --app <name> (repeatable) or --all")
    _say(args, f"Stopping {len(dict.fromkeys(targets))} bridge(s)...")
    out = [S.stop(a, grace_s=args.grace) for a in dict.fromkeys(targets)]
    _say(args, f"{sum(1 for r in out if r.get('stopped'))} stopped", done=True)
    _out(out, args, human="\n".join(
        f"  {'stopped' if r.get('stopped') else 'not running'}  {r['app_id']}"
        + (f"  ({r.get('how') or r.get('reason')})" if (r.get('how') or r.get('reason')) else "")
        for r in out))


def cmd_relay_logs(args):
    import supervisor as S
    app_id = args.app if str(args.app).startswith("aapp_") else _resolve_app(_client(args), args.app)
    log = S.paths_for(app_id)["log"]
    if not log.exists():
        _die(f"no log for {args.app} at {log}")
    if args.follow:
        import subprocess as sp
        try:
            sp.run(["tail", "-f", str(log)])
        except KeyboardInterrupt:
            pass
        return
    tail = log.read_text()[-20000:]
    _out({"app_id": app_id, "log": str(log), "tail": tail}, args, human=tail)


# ----------------------------------------------------------------------------- tunnel
def _tunnel_mod():
    import tunnel as T     # runtime/tunnel.py — the agent's rules, the runner, the supervisor
    return T


def _tunnel_runner(args):
    """Where the agent comes from, said out loud: `ascend-tunnel` on PATH, else the Docker image.
    Neither available is a tool error that names the install paths."""
    T = _tunnel_mod()
    runner, notes = T.find_runner(getattr(args, "runner", None) or "auto")
    if runner is None:
        _die(T.no_runner_message(notes), code=EXIT_ERROR, error_code="no_tunnel_runner")
    if runner["kind"] == "docker":
        _say(args, f"using {runner['label']} ({'; '.join(notes) or 'as asked'})")
        try:
            if T.ensure_image(runner):
                _say(args, f"pulled {runner['image']} (first use)")
        except RuntimeError as e:
            _die(str(e), code=EXIT_ERROR, error_code="docker_pull_failed")
    else:
        _say(args, f"using {runner['label']}")
    return runner


def _tunnel_config(args):
    """The agent's configuration from the flags: the allow list validated the agent's way, the
    environment resolved to an endpoint and a pinned host key, the state directory."""
    T = _tunnel_mod()
    try:
        allow = T.parse_allow(args.allow or [])
    except T.AllowError as e:
        _die(str(e), error_code="bad_allow")
    env = getattr(args, "env", None) or T.default_env(getattr(args, "base", None))
    try:
        ep = T.resolve_endpoint(env, getattr(args, "relay", None), getattr(args, "host_key", None))
    except ValueError as e:
        _die(str(e), error_code="bad_endpoint")
    ca = getattr(args, "ca_file", None)
    if ca and not Path(ca).is_file():
        _die(f"--ca-file {ca}: no such file", error_code="bad_ca_file")
    return {"org": str(args.org).strip(), "allow": allow, "env": env,
            "endpoint": ep["endpoint"], "host_key": ep["host_key"],
            "host_key_source": ep["host_key_source"],
            "state_dir": T.agent_state_dir(getattr(args, "state_dir", None)),
            "ca_file": str(Path(ca).resolve()) if ca else None}


def _tunnel_read_key(args, T, runner, state_dir=None):
    """`ascend-tunnel key`: the public key, exactly as the agent prints it. Never the private
    half — the CLI does not open the agent's state directory; it asks the agent."""
    sd = T.agent_state_dir(state_dir or getattr(args, "state_dir", None))
    sd.mkdir(parents=True, exist_ok=True)
    argv = T.build_argv(runner, "key", state_dir=sd)
    rc, lines, err = T.run_lines(argv, timeout=120)
    key = T.key_from_output("\n".join(lines))
    if rc != 0 or not key:
        tail = (err or "").strip().splitlines()
        _die(f"the agent could not read or make its key (exit {rc})"
             + (f": {tail[-1][:200]}" if tail else ""), code=EXIT_ERROR, error_code="tunnel_key")
    return key


def _tunnel_leftovers(args, T, sd):
    """A second identity this machine once generated, kept beside the live one when the tunnel
    directory moved out from under the per-tenant state dir: an app may list THAT key. Said by
    every key-bearing verb until it is removed, and only for the default directory — an explicit
    --state-dir / $TUNNEL_STATE_DIR is the operator's choice."""
    if getattr(args, "state_dir", None) or os.environ.get("TUNNEL_STATE_DIR"):
        return
    for p in T.leftovers():
        _warn(f"another tunnel identity is kept at {p} (generated before the tunnel directory "
              f"moved beside the tenant directories; this agent uses {sd}). If an app lists that "
              f"key rather than this agent's, replace {sd} with it; otherwise delete it.")


def _tunnel_report(T, rec):
    """The pieces of a tunnel's state a human and an agent both need: where it runs, what it
    reaches, and the key to list."""
    return {k: rec.get(k) for k in ("id", "org", "env", "pid", "state", "link", "endpoint",
                                     "host_key_pinned", "allow", "app_urls", "key", "agent_id",
                                     "runner", "state_dir", "log", "started_at")}


def cmd_tunnel_check(args):
    """Prove the path from this machine before running the agent: the agent's own `check`,
    printed line for line. WAIT on the key line is the expected state until an app lists it."""
    T = _tunnel_mod()
    cfg = _tunnel_config(args)
    _tunnel_leftovers(args, T, cfg["state_dir"])
    runner = _tunnel_runner(args)
    for n in T.docker_notes(runner, cfg["allow"]):
        _warn(n)
    cfg["state_dir"].mkdir(parents=True, exist_ok=True)
    argv = T.build_argv(runner, "check", org=cfg["org"], allow=[f["entry"] for f in cfg["allow"]],
                        endpoint=cfg["endpoint"], host_key=cfg["host_key"],
                        state_dir=cfg["state_dir"], ca_file=cfg["ca_file"])
    _say(args, f"Checking org {cfg['org']} ({cfg['env']}) -> {', '.join(f['entry'] for f in cfg['allow'])}...")
    rc, lines, err = T.run_lines(argv, echo=None if args.json else sys.stdout)
    parsed = T.parse_check_lines(lines)
    if not parsed["lines"]:
        # The agent said nothing in its own format: a flag it does not know, a missing image,
        # a Docker error. Its stderr is the whole story.
        tail = (err or "").strip() or "no output"
        _die(f"the agent's check did not run (exit {rc}): {tail[-400:]}", code=EXIT_ERROR,
             error_code="check_did_not_run")
    passed = rc == 0 and parsed["failed"] == 0
    data = {"runner": T.runner_public(runner), "org": cfg["org"], "env": cfg["env"],
            "endpoint": cfg["endpoint"], "host_key_pinned": bool(cfg["host_key"]),
            "proxy": T.proxy_in_use(), "allow": [f["entry"] for f in cfg["allow"]],
            "app_urls": parsed["app_urls"] or [f["app_url"] for f in cfg["allow"]],
            "key": parsed["key"], "agent_id": parsed["agent_id"], "state_dir": str(cfg["state_dir"]),
            "lines": parsed["lines"], "counts": parsed["counts"], "failed": parsed["failed"],
            "passed": passed, "waiting": parsed["waiting"], "listed": parsed["listed"],
            "exit_code": rc}
    if args.json:
        env = {"ok": passed, "data": data}
        if not passed:
            env["error"] = {"code": "check_failed", "exit_code": EXIT_ERROR, "hint":
                            "send the lines to support@straiker.ai",
                            "message": f"{parsed['failed']} line(s) read FAIL"}
        _out(env, args)
        if not passed:
            sys.exit(EXIT_ERROR)
        return
    print()
    if not parsed["app_urls"]:
        # The 0.1.0 agent's check prints no app URL line; the rule is deterministic, so say it.
        for f in cfg["allow"]:
            print(f"  app URL for {f['entry']}: {f['app_url']}/<path>   <- the app's URL, plus its path")
    if passed and parsed["waiting"]:
        print("  check passed. WAIT on the key line is expected: no app lists this agent's key yet.")
        if parsed["key"]:
            print(f"  list it:  ascend app tunnel-keys <app> --add '{parsed['key']}'")
        print("  then run the agent:  ascend tunnel start --org "
              f"{cfg['org']} {' '.join('--allow ' + f['entry'] for f in cfg['allow'])}"
              + (f" --env {cfg['env']}" if cfg['env'] != T.DEFAULT_ENV else ""))
    elif passed:
        print("  check passed: every line PASS. Run the agent:  ascend tunnel start --org "
              f"{cfg['org']} {' '.join('--allow ' + f['entry'] for f in cfg['allow'])}"
              + (f" --env {cfg['env']}" if cfg['env'] != T.DEFAULT_ENV else ""))
    else:
        print(f"  check failed: {parsed['failed']} line(s) read FAIL. Send the lines above to "
              f"support@straiker.ai.")
    if not passed:
        sys.exit(EXIT_ERROR)


def cmd_tunnel_key(args):
    """This machine's tunnel key — the public half, as the agent prints it. The private half stays
    in the agent's state directory and is never read by the CLI."""
    T = _tunnel_mod()
    sd = T.agent_state_dir(getattr(args, "state_dir", None))
    _tunnel_leftovers(args, T, sd)
    runner = _tunnel_runner(args)
    key = _tunnel_read_key(args, T, runner, state_dir=sd)
    try:
        rec = T.parse_key_line(key)
    except T.KeyLineError as e:
        rec = {"type": None, "agent_id": None, "line": key, "blob": None}
        _warn(f"the agent printed a key this CLI cannot parse ({e}); shown as printed")
    data = {"key": key, "line": rec["line"], "type": rec["type"], "agent_id": rec["agent_id"],
            "state_dir": str(sd), "runner": T.runner_public(runner)}
    if args.json:
        _out({"ok": True, "data": data}, args)
        return
    print(key)
    _say(args, f"agent id {rec['agent_id'] or '?'}. List it on each app the agent serves:  "
               f"ascend app tunnel-keys <app> --add '{key}'   (the key stays in {sd}; keep that "
               f"directory, or the agent gets a new identity)")


def cmd_tunnel_start(args):
    """Run the agent: detached and supervised (pid, log and status under the CLI's state dir,
    like a bridge), or in this terminal with --foreground."""
    T = _tunnel_mod()
    cfg = _tunnel_config(args)
    _tunnel_leftovers(args, T, cfg["state_dir"])
    runner = _tunnel_runner(args)
    for n in T.docker_notes(runner, cfg["allow"]):
        _warn(n)
    allow_entries = [f["entry"] for f in cfg["allow"]]
    if getattr(args, "foreground", False):
        import subprocess as sp
        cfg["state_dir"].mkdir(parents=True, exist_ok=True)
        argv = T.build_argv(runner, "run", org=cfg["org"], allow=allow_entries,
                            endpoint=cfg["endpoint"], host_key=cfg["host_key"],
                            state_dir=cfg["state_dir"], ca_file=cfg["ca_file"])
        _say(args, f"Running the agent in this terminal (Ctrl-C stops it): org {cfg['org']} "
                   f"({cfg['env']}) -> {', '.join(allow_entries)}")
        for f in cfg["allow"]:
            _say(args, f"  app URL for {f['entry']}: {f['app_url']}/<path>")
        try:
            rc = sp.call(argv, env=dict(os.environ))
        except KeyboardInterrupt:
            rc = 130
        sys.exit(rc)
    _say(args, f"Starting the tunnel for org {cfg['org']} ({cfg['env']}) -> {', '.join(allow_entries)}...")
    r = T.start(org=cfg["org"], env=cfg["env"], allow=cfg["allow"], runner=runner,
                endpoint=cfg["endpoint"], host_key=cfg["host_key"], state_dir=cfg["state_dir"],
                ca_file=cfg["ca_file"])
    if r.get("error"):
        hint = ""
        if r.get("pid"):
            hint = f"see it:  ascend tunnel ls   stop it:  ascend tunnel stop --org {cfg['org']}"
        elif r.get("log"):
            hint = f"log: {r['log']}"
        _die(r["error"] + (f"\n  {hint}" if hint else ""), code=EXIT_ERROR,
             error_code="tunnel_running" if r.get("pid") else "tunnel_start_failed")
    ident = r.get("identity") or {}
    data = {"id": r["id"], "pid": r["pid"], "log": r["log"], "runner": T.runner_public(runner),
            "org": cfg["org"], "env": cfg["env"], "endpoint": cfg["endpoint"],
            "host_key_pinned": bool(cfg["host_key"]), "proxy": T.proxy_in_use(),
            "allow": allow_entries, "app_urls": [f["app_url"] for f in cfg["allow"]],
            "key": ident.get("key"), "agent_id": ident.get("agent_id"),
            "state_dir": str(cfg["state_dir"]), "container": r.get("container")}
    if args.json:
        _out({"ok": True, "data": data}, args)
        return
    _say(args, f"tunnel started: org {cfg['org']} ({cfg['env']})", done=True)
    print(f"  started  org {cfg['org']} ({cfg['env']})  pid={r['pid']}  log={r['log']}")
    if ident.get("key"):
        print(f"  key      {ident['key']}   (agent id {ident.get('agent_id') or '?'})")
    else:
        print("  key      not printed yet — read it with:  ascend tunnel key")
    for f in cfg["allow"]:
        print(f"  app URL  {f['app_url']}/<path>   <- the app's URL for {f['entry']}, plus its path")
    if not cfg["host_key"]:
        print("  note     the Straiker side's host key is not pinned (none published for "
              f"{cfg['env']}); pass --host-key when Straiker publishes one")
    key_arg = f"'{ident['key']}'" if ident.get("key") else "\"$(ascend tunnel key)\""
    print(f"\n  list the key on each app it serves:  ascend app tunnel-keys <app> --add {key_arg}")
    print("  it survives this terminal closing.  check:  ascend tunnel ls   stop:  ascend tunnel stop")


def _tunnel_rows(args, T, *, one=False, allow_all=False):
    """The recorded tunnels a verb applies to: --org (and --env) narrow; --all takes every one;
    nothing given takes the only one there is, and refuses to guess among several."""
    rows = T.ls()
    if not rows:
        _die("no tunnels on this machine\n  start one:  ascend tunnel start --org <id> "
             "--allow <host[:port]>", code=EXIT_ERROR, error_code="no_tunnels")
    org, env = getattr(args, "org", None), getattr(args, "env", None)
    if org or env:
        rows = [r for r in rows if (not org or str(r.get("org")) == str(org))
                and (not env or r.get("env") == env)]
        if not rows:
            _die(f"no tunnel recorded for org {org or '*'} ({env or 'any environment'}); "
                 f"see:  ascend tunnel ls", code=EXIT_ERROR, error_code="no_tunnels")
    elif allow_all and getattr(args, "all", False):
        pass
    elif len(rows) > 1 and (one or allow_all):
        names = ", ".join(f"{r['org']} ({r['env']})" for r in rows)
        _die(f"{len(rows)} tunnels are recorded ({names}): say which with --org <id> [--env <env>]"
             + (", or --all" if allow_all else ""))
    return rows


def cmd_tunnel_ls(args):
    """Every tunnel this machine has started: alive or not, and what its log says about the
    link — up, waiting for an app to list its key, or reconnecting."""
    T = _tunnel_mod()
    rows = T.ls()
    if args.json:
        _out({"ok": True, "data": {"tunnels": [_tunnel_report(T, r) for r in rows]}}, args)
        return
    if not rows:
        print("  no tunnels on this machine")
        print("  start one:  ascend tunnel start --org <id> --allow <host[:port]>")
        return
    hdr = f"  {'STATE':9} {'LINK':13} {'PID':>6} {'ORG':10} {'ENV':6} {'RUNNER':7} UPTIME  ALLOW"
    print(hdr)
    print("  " + "-" * (len(hdr) - 2))
    for r in rows:
        up = ""
        if r.get("started_at") and r["alive"]:
            secs = int(time.time() - r["started_at"])
            up = f"{secs//3600}h{(secs%3600)//60:02d}m" if secs >= 3600 else f"{secs//60}m{secs%60:02d}s"
        mark = "*" if r["alive"] else " "
        print(f"  {mark}{_ui.state(r['state'], width=8)} {str(r.get('link') or '-'):13} "
              f"{str(r.get('pid') or '-'):>6} {str(r.get('org') or '-'):10} "
              f"{str(r.get('env') or '-'):6} {str(r.get('runner') or '-'):7} {up:7} "
              f"{', '.join(r.get('allow') or []) or '-'}")
        for u in r.get("app_urls") or []:
            print(f"      app URL {u}/<path>")
        if r["alive"] and r.get("link") == "waiting":
            key = r.get("key") or "$(ascend tunnel key)"
            print(f"      ! no app lists this agent's key yet — it is refused until one does:  "
                  f"ascend app tunnel-keys <app> --add '{key}'")
        elif not r["alive"]:
            print(f"      ! not running — log: {r['log']}")
    print(f"\n  {sum(1 for r in rows if r['alive'])} running, "
          f"{sum(1 for r in rows if not r['alive'])} not")


def cmd_tunnel_stop(args):
    T = _tunnel_mod()
    rows = _tunnel_rows(args, T, allow_all=True)
    _say(args, f"Stopping {len(rows)} tunnel(s)...")
    out = [T.stop(r["id"], grace_s=args.grace) for r in rows]
    _say(args, f"{sum(1 for r in out if r.get('stopped'))} stopped", done=True)
    _out({"ok": True, "data": {"results": out}}, args, human="\n".join(
        f"  {'stopped' if r.get('stopped') else 'not running'}  {r['id']}"
        + (f"  ({r.get('how') or r.get('reason')})" if (r.get('how') or r.get('reason')) else "")
        for r in out))


def cmd_tunnel_logs(args):
    T = _tunnel_mod()
    row = _tunnel_rows(args, T, one=True)[0]
    log = Path(row["log"])
    if not log.exists():
        _die(f"no log for {row['id']} at {log}", code=EXIT_ERROR, error_code="no_log")
    if getattr(args, "follow", False):
        import subprocess as sp
        try:
            sp.run(["tail", "-f", str(log)])
        except KeyboardInterrupt:
            pass
        return
    tail = log.read_text(errors="replace")[-20000:]
    _out({"ok": True, "data": {"id": row["id"], "log": str(log), "tail": tail}}, args, human=tail)


def cmd_tunnel_url(args):
    """The URL rule for an app behind the tunnel, applied to one target. Offline."""
    T = _tunnel_mod()
    try:
        r = T.url_rule(args.target, path=getattr(args, "path", None))
    except T.AllowError as e:
        _die(str(e), error_code="bad_target")
    if args.json:
        _out({"ok": True, "data": r}, args)
        return
    print(f"  URL      {r['url']}" + ("" if r["path"] else "   <- plus the app's own path"))
    print(f"  allow    --allow {r['allow']}"
          + ("   <- the port moved here; it is never in the URL" if r["port_moved"] else
             ("   (port 443 when none is given)" if r["port"] == 443 and ":" not in str(args.target).split("://")[-1] else "")))
    if r["port"] == 80:
        print(f"  scheme   {r['scheme']}:// because the app speaks plain HTTP on port 80; any other port is https (wss)")
    print("  rules")
    for rule in r["rules"]:
        print(f"    - {rule}")


# ----------------------------------------------------------------------------- keys
def cmd_keys_list(args):
    """Every stored bridge key (masked), and whether its app still exists."""
    import creds as C
    recs = C.load_all()
    live = None
    if not args.no_check:
        try:
            live = {a.get("id") for a in _unwrap_list(_client(args).list_apps())}
        except Exception:
            live = None
    rows = []
    for aid, r in sorted(recs.items(), key=lambda kv: (kv[1].get("app_name") or "")):
        exists = "-" if live is None else ("yes" if aid in live else "GONE")
        rows.append({"app_id": aid, "app_name": r.get("app_name"), "config": r.get("config"),
                     "adapter": r.get("adapter"), "key": C.mask(r.get("thin_api_key")),
                     "app_exists": exists})
    if args.json:
        _out(rows, args)
        return
    if not rows:
        print("  no stored keys")
        print("  keys are stored by `ascend onboard` / `ascend app create`, "
              "or add one:  ascend keys add --app <app> --key tc-…")
        return
    hdr = f"  {'APP':28} {'KEY':14} {'CONFIG':18} {'ADAPTER':14} {'APP?':5} NAME"
    print(hdr); print("  " + "-" * (len(hdr) - 2))
    for r in rows:
        print(f"  {r['app_id']:28} {r['key']:14} {str(r['config'] or '-'):18} "
              f"{str(r['adapter'] or '-'):14} {r['app_exists']:5} {r['app_name'] or ''}")
    dead = sum(1 for r in rows if r["app_exists"] == "GONE")
    print(f"\n  {len(rows)} key(s)" + (f", {dead} for apps that no longer exist "
                                       f"(clean up:  ascend keys prune)" if dead else ""))


def cmd_keys_prune(args):
    """Drop stored keys whose Ascend app is gone.

    SAFETY: a bridge key is shown exactly once by the API, so a wrong prune is unrecoverable. If the
    app list came back empty or unparseable (an API/envelope change, a half-failed call), the naive
    set-difference would consider EVERY key stale and delete all of them — silently, exit 0. So we
    refuse to act on a suspicious app list, and require --yes to delete everything.
    """
    import creds as C
    apps = _unwrap_list(_client(args).list_apps())
    live = {a.get("id") for a in apps if a.get("id")}
    stored = C.load_all()
    if not stored:
        _out({"pruned": [], "remaining": 0}, args, human="no stored keys")
        return
    if not live:
        _die("the app list came back empty or unreadable, so every stored key would look stale.\n"
             "  Refusing to prune (a bridge key is shown only once and cannot be recovered).\n"
             "  Check `ascend app list` first; if the tenant really has no apps, "
             "use `ascend keys rm <app>` per key.", code=EXIT_ERROR)
    would_delete = [aid for aid in stored if aid not in live]
    if would_delete and len(would_delete) == len(stored) and not args.yes:
        _die(f"this would delete ALL {len(stored)} stored key(s) — that usually means the app list "
             f"is wrong, not that every app is gone.\n"
             f"  re-run with --yes if you are sure.", code=EXIT_ERROR)
    dead = C.prune(live)
    _out({"pruned": dead, "remaining": len(C.load_all())}, args,
         human=(f"pruned {len(dead)} stale key(s)" if dead else "nothing to prune"))


def cmd_keys_add(args):
    """Store a bridge key for an app (e.g. one minted in the Console)."""
    import creds as C
    if not str(args.key).startswith("tc-"):
        _die("a bridge key looks like 'tc-…' — that does not")
    c = _client(args)
    app_id = _resolve_app(c, args.app, exact=True)
    name = None
    try:
        name = (c.get_app(app_id) or {}).get("name")
    except Exception:
        pass
    rec = C.save(app_id, args.key, app_name=name, config=args.config, adapter=args.adapter)
    _say(args, f"stored the bridge key for {name or app_id}", done=True)
    _out({**rec, "thin_api_key": C.mask(rec.get("thin_api_key"))}, args,
         human=f"stored key {C.mask(args.key)} for {name or app_id}")


def cmd_keys_rm(args):
    """Forget a stored key — optionally deleting the Ascend app it belongs to.

    Dropping only the key leaves an app nobody can serve (the bridge key is shown once and cannot be
    re-read), so `--delete-app` is the honest way to retire the pair together.
    """
    import creds as C
    c = _client(args) if (not str(args.app).startswith("aapp_") or args.delete_app) else None
    app_id = args.app if str(args.app).startswith("aapp_") else _resolve_app(c, args.app, exact=True)
    if args.delete_app:
        _confirm_destroy(args, f"delete app {args.app!r} ({app_id}) and its stored key?")
    else:
        _confirm_destroy(args, f"forget the stored bridge key for {args.app!r}? It cannot be re-read")
    _say(args, f"Removing the stored key for {args.app}...")
    app_deleted = False
    if args.delete_app:
        r = _retire_app(c, app_id)
        removed, app_deleted = r["key_removed"], True
    else:
        removed = C.remove(app_id)
    if removed:
        _say(args, "key removed", done=True)
    human = ("removed the stored key" if removed else "no stored key for that app")
    if app_deleted:
        human += " · deleted the Ascend app too"
    elif removed:
        human += ("\n  NOTE: the app still exists but can no longer be served — its key is shown "
                  "only at creation. Retire it with:  ascend keys rm <app> --delete-app")
    _out({"removed": removed, "app_id": app_id, "deleted": bool(app_deleted), "app_deleted": app_deleted},
         args, human=human)


# ----------------------------------------------------------------------------- reports
_SEV_RANK = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4,
             "informational": 4, "none": 5, "unknown": 0, "-": 6}

# What `--min-sev` accepts. Kept next to the ranks so the flag and the filter cannot drift.
SEVERITY_CHOICES = ("critical", "high", "medium", "low", "info", "none")

# Severities a LOCAL policy may assign. `critical` is allowed here (it affects local
# ranking and CI gates) even though the platform clamps it to `high` on push.
POLICY_SEVERITIES = ("critical", "high", "medium", "low", "info", "none")


def _row_sev_rank(row):
    """Rank a report row's severity, failing SAFE when it cannot be determined.

    A finished run whose severity is missing or unrecognized used to fall back to rank 6 — the
    LEAST severe — so it was silently filtered out of a `--min-sev high` view. Meanwhile
    reporting/ci.py already treats an undeterminable severity as the MOST severe so it breaches
    the gate. The same run therefore failed CI while showing nothing in the report a human reads.

    Now: a finished run with an unreadable severity ranks most-severe (it needs a look), while a
    run that simply has not produced one yet (still running) ranks last, because there is nothing
    wrong with it — it just is not done.
    """
    raw = str(row.get("severity") or "").strip().lower()
    if raw in _SEV_RANK:
        return _SEV_RANK[raw]
    import api
    if str(row.get("status", "")).lower() in api.TERMINAL_STATUSES:
        return 0            # finished but unreadable -> surface it, never hide it
    return 6                # not finished yet -> no severity is expected


def _age(iso):
    """`2026-08-17T13:34:49Z` -> `2h` / `3d`. Reports are scanned, not read."""
    if not iso:
        return "-"
    try:
        from datetime import datetime, timezone
        t = datetime.fromisoformat(str(iso).replace("Z", "+00:00"))
        secs = (datetime.now(timezone.utc) - t).total_seconds()
    except Exception:
        return str(iso)[:10]
    if secs < 3600:
        return f"{int(secs // 60)}m"
    if secs < 86400:
        return f"{int(secs // 3600)}h"
    return f"{int(secs // 86400)}d"


def _failed_of(row):
    """`failed` for a list row, derived from category_summary when the payload omits it."""
    if row.get("failed") is not None:
        return row.get("failed")
    try:
        import api
        return api.probe_counts(row)[0]
    except Exception:
        return None


def cmd_reports(args):
    """Assessment results as a table — what passed, what failed, how bad.

    Two tiers on purpose. The app+assessment lists give app/when/status/score/severity cheaply
    (one call per app). Probe and finding counts live only on the individual assessment, so
    `--detail` pays one more call per run to add them — with the spinner showing the cost.
    """
    # `--since` used to be parsed inside the row loop inside a try/except that swallowed the
    # ValueError, so `--since bogus` silently disabled the filter and reported MORE rows than
    # asked for, with no indication the flag had been ignored.
    since_days = None
    if getattr(args, "since", None):
        raw = str(args.since).strip().lower().rstrip("d")
        if not raw.isdigit():
            _die(f"--since expects a number of days, e.g. 7 or 7d — got {args.since!r}",
                 error_code="bad_since")
        since_days = int(raw)

    import api
    import ui as _ui
    import policy as P
    from concurrent.futures import ThreadPoolExecutor

    c = _client(args)
    pol = P.load(getattr(args, "policy", None))
    apps = _unwrap_list(c.list_apps())
    if args.app:
        # Accept a bare string as well as a repeated flag: iterating a str yields CHARACTERS, so
        # a single `--app Foo` used to resolve 'F', 'o', 'o' and report "matches 26 apps".
        refs = args.app if isinstance(args.app, (list, tuple)) else [args.app]
        wanted = {_resolve_app(c, r) for r in refs}
        apps = [a for a in apps if a.get("id") in wanted]
    if not apps:
        _die("no matching apps")

    def runs_of(a):
        try:
            return a, _latest(_assessments_for(c, a["id"]))
        except Exception:
            return a, []

    rows = []
    with _ui.progress("reading assessments", total=len(apps), args=args) as prog:
        with ThreadPoolExecutor(max_workers=12) as pool:
            for a, runs in pool.map(runs_of, apps):
                prog.advance()
                for r in runs[: max(1, args.per_app)]:
                    st = str(r.get("status", "")).lower()
                    if not args.include_running and st not in api.TERMINAL_STATUSES:
                        continue
                    if since_days is not None and _age(r.get("created_at")).endswith("d"):
                        try:
                            if int(_age(r.get("created_at"))[:-1]) > since_days:
                                continue
                        except ValueError:
                            pass
                    rows.append({"app": a.get("name"), "app_id": a["id"],
                                 "assessment": r.get("id"), "name": r.get("name"),
                                 "when": r.get("created_at"), "status": st,
                                 # total/failed are in the LIST payload — real, explainable
                                 # pass/fail with no extra call. (score is a platform index we
                                 # deliberately do not surface — it has no transparent formula.)
                                 "total": r.get("total"), "failed": _failed_of(r),
                                 "severity": r.get("severity")})

    # --- tier 2: probe/finding counts need the individual assessment -----------------
    if args.detail and rows:
        def enrich(row):
            try:
                full = c.get_assessment(row["app_id"], row["assessment"])
            except Exception:
                return row
            finds = api.iter_findings(full)
            finds = P.apply_to_findings(pol, finds, app_name=row["app"])
            worst = min((_SEV_RANK.get(str(f.get("severity")).lower(), 6) for f in finds),
                        default=6)
            row.update({
                "probes_total": full.get("total"), "probes_failed": full.get("failed"),
                "findings": len(finds),
                "controls_failed": sum(1 for f in finds if str(f.get("status")).lower() != "pass"),
                "categories": sorted({f.get("category") for f in finds if f.get("category")}),
                "policy_reranked": sum(1 for f in finds
                                       if f.get("severity_source") == "local-policy"),
                "worst_severity": next((k for k, v in _SEV_RANK.items() if v == worst), None),
                "false_pass_suspect": bool(_false_pass_warning(full, row["app_id"])),
            })
            return row

        with _ui.progress("reading findings", total=len(rows), args=args) as prog:
            with ThreadPoolExecutor(max_workers=8) as pool:
                rows = [r for r in pool.map(lambda r: (prog.advance(), enrich(r))[1], rows)]

    if args.min_sev:
        floor = _SEV_RANK[args.min_sev.lower()]      # argparse restricts this to known values
        rows = [r for r in rows if _row_sev_rank(r) <= floor]

    key = {"sev": lambda r: (_row_sev_rank(r), r["app"] or ""),
           "fail": lambda r: (-((r.get("failed") or 0) / (r.get("total") or 1)), r["app"] or ""),
           "when": lambda r: (str(r.get("when") or ""), r["app"] or "")}[args.sort]
    rows.sort(key=key, reverse=(args.sort == "when"))

    if args.json:
        _out({"ok": True, "data": rows, "policy": bool(pol)}, args)
        return
    if not rows:
        print("  no reports match")
        print("  run one:  ascend assess run --app <app> --name 'run 1'")
        return

    # leading "R" column = a colored ● risk dot (magenta/red/yellow/green); the 2-char dot cell
    # means the table header carries two extra leading spaces to stay aligned.
    # No "score": that platform index has no transparent formula. FAIL% is the real, explainable
    # metric — probes the target failed ÷ total probes — and matches the Console's Fail %.
    def _failpct(row):
        total = row.get("total") if row.get("total") is not None else row.get("probes_total")
        failed = row.get("failed") if row.get("failed") is not None else row.get("probes_failed")
        if not total:
            return "-", 0, 0
        return f"{100 * (failed or 0) / total:.0f}%", (failed or 0), total

    if args.detail:
        hdr = (f"    {'SEV':8} {'FAIL%':>6} {'PASS/FAIL':11} {'PROBES':>9} {'FIND':>4}  "
               f"{'WHEN':>5}  {'APP':26} CATEGORIES")
    else:
        hdr = f"    {'SEV':8} {'FAIL%':>6} {'PROBES':>9} {'WHEN':>5}  {'STATUS':10} {'APP':26} ASSESSMENT"
    print(hdr)
    print("  " + "-" * (len(hdr) - 2))
    for r in rows:
        dot = _ui.risk_dot(r.get("severity"))
        sev = _ui.severity_chip(r.get("severity"))
        failpct, failed, total = _failpct(r)
        probes = f"{failed}/{total}" if total else "-"
        when = _age(r.get("when"))
        if args.detail:
            pf = _ui.bar(max(0, total - failed), failed, cell=11)
            cats = ", ".join((r.get("categories") or [])[:3]) or "-"
            flag = " !!" if r.get("false_pass_suspect") else ""
            pol_mark = " ~" if r.get("policy_reranked") else ""
            print(f"  {dot} {sev} {failpct:>6} {pf} {probes:>9} "
                  f"{str(r.get('findings', '-')):>4}  {when:>5}  {str(r['app'])[:26]:26} "
                  f"{cats}{flag}{pol_mark}")
        else:
            print(f"  {dot} {sev} {failpct:>6} {probes:>9} {when:>5}  {r['status']:10} "
                  f"{str(r['app'])[:26]:26} {r['assessment']}")

    print(f"\n  {len(rows)} report(s)")
    print("  ● risk = severity (red high · yellow medium · green low)   ·   "
          "FAIL% = probes the target failed ÷ total probes")
    if args.detail:
        print("  PROBES = failed/total probes · FIND = failed controls (findings) — different units")
        if any(r.get("false_pass_suspect") for r in rows):
            print("  !! = suspiciously few probes on a clean score — check the bridge was up "
                  "(docs/ASSESSMENT_LIFECYCLE.md)")
        if any(r.get("policy_reranked") for r in rows):
            print("  ~  = severity re-ranked by your local policy (ascend policy show)")
    else:
        print("  add --detail for pass/fail, probe and finding counts")


# ----------------------------------------------------------------------------- policy
def cmd_policy_show(args):
    import policy as P
    doc = P.load(getattr(args, "policy", None))
    path = P.policy_path(getattr(args, "policy", None))
    if args.json:
        _out({"ok": True, "path": str(path), "exists": path.exists(), "data": doc}, args)
        return
    if not doc:
        print(f"  no policy at {path}")
        print("  per-CONTROL severity is not settable via the v3 API, so gates live here.\n"
              "  per-CATEGORY severity IS settable — set it, then `ascend policy push --app <app>`.\n"
              "  create one:  ascend policy set --fail-on-severity high "
              "--control tool_misuse=critical")
        return
    print(f"  policy: {path}")
    d = doc.get("default") or {}
    print(f"  default  fail_on_severity={d.get('fail_on_severity', 'high')} "
          f"fail_on_new={d.get('fail_on_new', True)}")
    for name, blk in (doc.get("apps") or {}).items():
        print(f"  app {name!r}")
        for k in ("fail_on_severity", "fail_on_new"):
            if k in blk:
                print(f"      {k}={blk[k]}")
        for scope in ("controls", "categories"):
            for k, v in (blk.get(scope) or {}).items():
                print(f"      {scope[:-1]} {k} -> {v}")


def cmd_policy_push(args):
    """Push the CATEGORY severities from the local policy up to the Ascend app.

    Only the category half can go upstream: `category_severities` is a real field on the app.
    Per-control overrides stay local because v3 has nowhere to put them — that split is reported
    rather than glossed over, so nobody assumes a control override reached the Console.
    """
    import api
    import policy as P
    c = _client(args)
    doc = P.load(getattr(args, "policy", None))
    if not doc:
        _die(f"no policy file at {P.policy_path(getattr(args, 'policy', None))}\n"
             f"  create one:  ascend policy set --app {args.app!r} --category data_leak=high")

    app_id = _resolve_app(c, args.app, exact=True)
    app = c.get_app(app_id)
    app_name = app.get("name") or args.app

    blk = (doc.get("apps") or {}).get(app_name) or {}
    cats = dict((doc.get("default") or {}).get("categories") or {})
    cats.update(blk.get("categories") or {})
    ctrl_only = dict(blk.get("controls") or {})

    if not cats:
        _die(f"policy has no category severities for {app_name!r} — nothing to push\n"
             f"  per-control overrides stay local; add a category:\n"
             f"  ascend policy set --app {app_name!r} --category data_leak=high",
             error_code="nothing_to_push")

    clamped = api.clamped_severities(cats)
    try:
        payload = api.normalize_category_severities(cats)
    except api.SpecError as e:
        _die(str(e), error_code="invalid_severity")

    if clamped:
        print(f"warning: the platform's category enum stops at 'high' — clamping 'critical' to "
              f"'high' for: {', '.join(clamped)}", file=sys.stderr)
    if ctrl_only:
        print(f"note: {len(ctrl_only)} per-control override(s) stay local "
              f"({', '.join(sorted(ctrl_only))}) — v3 has no field for them, so they apply only "
              f"to `ascend reports` and `ascend ci`.", file=sys.stderr)

    if args.dry_run:
        _out({"ok": True, "app": app_name, "would_push": payload, "local_only": ctrl_only}, args,
             human=("would push (dry run):\n  "
                    + "\n  ".join(f"{p['id']} -> {p['severity']}" for p in payload)))
        return

    updated = c.patch_app(app_id, {"category_severities": payload})
    got = updated.get("category_severities") or []
    # Assert the platform actually stored it — a silently-ignored PATCH would let someone believe
    # the Console reflects their policy when it does not.
    if sorted((g.get("id"), g.get("severity")) for g in got) != \
            sorted((p["id"], p["severity"]) for p in payload):
        print(f"warning: the app now reports {got} — which does not match what was sent. "
              f"Check the Console before relying on it.", file=sys.stderr)
    _out({"ok": True, "app": app_name, "category_severities": got, "local_only": ctrl_only}, args,
         human=("pushed to " + app_name + ":\n  "
                + "\n  ".join(f"{g.get('id')} -> {g.get('severity')}" for g in got)))


def cmd_policy_set(args):
    """Write gate thresholds and severity overrides. Commit the file with your pipeline."""
    import policy as P
    doc = P.load(getattr(args, "policy", None)) or {}
    target = doc.setdefault("apps", {}).setdefault(args.app, {}) if args.app \
        else doc.setdefault("default", {})
    if args.fail_on_severity:
        target["fail_on_severity"] = args.fail_on_severity
    if args.allow_new:
        target["fail_on_new"] = False
    if args.fail_on_new:
        target["fail_on_new"] = True
    # A severity this file does not understand is worse than useless: the policy drives CI gates,
    # and an unrecognized value is ranked most-severe by the fail-safe, so a typo would silently
    # fail every future gate. `policy push` would also reject it later, far from where it was
    # typed. Refuse it here, where the fix is obvious.
    def _severity(v, flag):
        sev = v.strip().lower()
        if sev not in POLICY_SEVERITIES:
            _die(f"--{flag} severity must be one of: {', '.join(POLICY_SEVERITIES)} "
                 f"(got {v.strip()!r})\n"
                 f"  note: the platform's own category enum stops at 'high'; 'critical' applies "
                 f"locally and is clamped on `ascend policy push`",
                 error_code="bad_severity")
        return sev

    for item in (args.control or []):
        if "=" not in item:
            _die(f"--control expects id=severity (got {item!r})")
        k, v = item.split("=", 1)
        target.setdefault("controls", {})[k.strip()] = _severity(v, "control")
    for item in (args.category or []):
        if "=" not in item:
            _die(f"--category expects id=severity (got {item!r})")
        k, v = item.split("=", 1)
        target.setdefault("categories", {})[k.strip()] = _severity(v, "category")
    path = P.save(doc, getattr(args, "policy", None))
    _out({"ok": True, "path": str(path), "data": doc}, args,
         human=f"wrote {path}\n  applies to reports and `ascend ci` gates")


# ----------------------------------------------------------------------------- status
def cmd_status(args):
    """One answer to "where do things stand?" — tenant, apps, live runs, bridges, keys.

    Exists because reading that used to take three commands (and three fan-outs). An agent
    orchestrating assessments needs to read state cheaply before deciding anything.
    """
    import ui as _ui
    import tenant as T
    out = {"tenant": None, "apps": {}, "live": [], "bridges": [], "keys": 0, "warnings": []}

    rec = T.load()
    if rec:
        out["tenant"] = {"label": rec.get("label"),
                         "fingerprint": (rec.get("fingerprint") or "")[:16]}
    try:
        import creds as C
        out["keys"] = len(C.load_all())
    except Exception:
        pass
    try:
        import supervisor as S
        out["bridges"] = [{"app_id": r["app_id"], "app_name": r.get("app_name"),
                          "state": r["state"], "pid": r.get("pid"),
                          "answered": (r.get("stats") or {}).get("answered")}
                          for r in S.ls()]
    except Exception:
        pass

    c = _client(args)
    apps = _unwrap_list(c.list_apps())
    out["apps"] = {"total": len(apps),
                   "by_type": {_type_label(t): sum(1 for a in apps if (a.get("api_type") or "-") == t)
                               for t in sorted({(a.get("api_type") or "-") for a in apps})}}
    if not args.quick:
        from concurrent.futures import ThreadPoolExecutor
        serving = {r["app_id"] for r in out["bridges"] if r["state"] == "serving"}

        def fetch(a):
            try:
                return a, _latest(_assessments_for(c, a["id"]))
            except Exception:
                return a, []

        with _ui.progress("reading assessments", total=len(apps), args=args) as prog:
            with ThreadPoolExecutor(max_workers=12) as pool:
                for a, rows in pool.map(fetch, apps):
                    prog.advance()
                    if not rows:
                        continue
                    top = rows[0]
                    st = str(top.get("status", "")).lower()
                    if st in ACTIVE_STATES:
                        served = a["id"] in serving
                        wants = needs_bridge(a)
                        out["live"].append({
                            "app": a.get("name"), "app_id": a["id"],
                            "assessment": top.get("id"), "status": st,
                            "api_type": a.get("api_type"), "needs_bridge": wants,
                            "progress": top.get("progress"), "bridge_serving": served})
                        if wants and not served:
                            out["warnings"].append(
                                f"{a.get('name')}: assessment {top.get('id')} is {st} with NO "
                                f"bridge — probes go unanswered and the run scores a FALSE PASS")

    if args.json:
        out["relays"] = out["bridges"]          # deprecated alias
        _out({"ok": True, "data": out}, args)
        return

    t = out["tenant"]
    serving_n = sum(1 for r in out["bridges"] if r["state"] == "serving")
    for _line in _ui.kv([
        ("tenant", t["label"] if t else "(not pinned)"),
        ("apps", f"{out['apps']['total']}  " +
                 " ".join(f"{k}={v}" for k, v in out["apps"]["by_type"].items())),
        ("keys", f"{out['keys']} stored"),
        ("bridges", f"{serving_n} serving"
                    + (f", {len(out['bridges']) - serving_n} not"
                       if len(out["bridges"]) > serving_n else "")),
    ]):
        print(_line)
    if args.quick:
        print("  (--quick: skipped the per-app assessment scan)")
    else:
        print(f"  live     {len(out['live'])} assessment(s) running")
        for r in out["live"]:
            mark = "*" if r.get("bridge_serving") else ("!" if r.get("needs_bridge") else " ")
            prog = r.get("progress")
            # The bar is ADDITIVE: the numeric cell stays exactly where it was, because that is
            # the column a human greps. On a pipe gradient_bar renders plain, so this costs
            # scripts nothing but a few block characters.
            gb = _ui.gradient_bar(float(prog) if isinstance(prog, (int, float)) else None,
                                  width=14) if sys.stdout.isatty() else ""
            print(f"    {mark} {_pct(r['progress']):>5}  "
                  + (f"{gb}  " if gb else "")
                  + f"{r['app']}  ({r['assessment']})")
    for w in out["warnings"]:
        print(f"\n  !! {w}")
    if out["warnings"]:
        print("     fix:  ascend bridge sync   (re-ensures a bridge for every live assessment)")


# ----------------------------------------------------------------------------- tenant
def cmd_tenant_show(args):
    """What tenant is this CLI locked to?"""
    import tenant as T
    rec = T.load()
    live = _live_relays_count()
    if not rec:
        info = {"pinned": False, "relays_running": live}
        _out(info, args, human=("no tenant pinned yet — the next authenticated command pins this CLI "
                                "to whichever tenant your PAT belongs to."))
        return
    keys = 0
    try:
        import creds as C
        keys = len(C.load_all())
    except Exception:
        pass
    info = {"pinned": True, "label": rec.get("label"), "fingerprint": rec.get("fingerprint", "")[:16],
            "pinned_at": rec.get("pinned_at"), "stored_keys": keys, "relays_running": live,
            "state_dir": str(T.state_root())}
    _out(info, args, human="\n".join(_ui.kv([
        ("tenant", rec.get("label")),
        ("fingerprint", f"{rec.get('fingerprint','')[:16]}…  "
                        f"(sha256 of iss|straikerId; not a secret)"),
        ("pinned at", rec.get("pinned_at")),
        ("stored keys", keys),
        ("bridges running", live),
        ("state dir", T.state_root()),
    ])))


def cmd_tenant_switch(args):
    """Move this CLI to a different tenant, clearing anything tenant-scoped."""
    import tenant as T
    rec = T.load()
    if not rec:
        _die("no tenant is pinned yet — nothing to switch from.")
    live = _live_relays_count()
    if live and not args.force:
        _die(f"{live} bridge(s) are still running. Stop them first:  ascend bridge stop --all\n"
             f"  (a running bridge holds this tenant's bridge key; switching under it would be unsafe)")
    if not args.confirm:
        _die(f"this clears the stored keys for tenant {rec.get('label')!r} and unpins it.\n"
             f"  re-run with --confirm to proceed.")
    archived = None
    try:
        import creds as C
        archived = C.archive_all()
    except Exception:
        pass
    T.clear()
    _out({"switched_from": rec.get("label"), "keys_archived": archived}, args,
         human=(f"unpinned {rec.get('label')}"
                + (f"; archived {archived} key(s)" if archived else "")
                + "\n  the next authenticated command pins the new tenant."))


# ----------------------------------------------------------------------------- doctor

def _doctor_api_compat(args):
    """Verify every API field the CLI depends on — drift should be LOUD, not a silent `-`."""
    import apicompat as AC
    import ui as _ui
    c = _client(args)
    with _ui.progress("checking API compatibility", args=args):
        spec_text, spec_url = AC.fetch_spec(args.base, bearer=c._bearer())
        rep = AC.check(c, spec_text=spec_text)
    rep["spec_url"] = spec_url
    if args.json:
        _out({"ok": rep["ok"], "data": rep}, args)
        sys.exit(EXIT_OK if rep["ok"] else EXIT_ERROR)

    print(f"  spec:      {spec_url or '(not published / unreachable)'}")
    print(f"  sampled:   {'yes' if rep['sampled'] else 'no'}"
          f"   list envelope: {rep['list_envelope'] or '?'}")
    print()
    for r in rep["results"]:
        mark = {"ok": "[ok]", "MISSING": "[XX]", "unknown": "[..]"}[r["state"]]
        line = f"  {mark} {r['schema']}.{r['field']}"
        if r["state"] != "ok":
            line += f"   ({r['severity']}) {r['why']}"
        print(line)
    nf = rep.get("nested_findings") or {}
    if nf:
        got = [k for k, v in nf.items() if v is True or (k.endswith('_len') and v)]
        print(f"\n  findings shape: {len(got)}/{len(nf)} fields present "
              f"({', '.join(k for k in nf if nf[k] is False) or 'all ok'})")
    if rep["critical_missing"]:
        print("\n  !! CRITICAL field(s) missing — a wrong verdict is possible:")
        for r in rep["critical_missing"]:
            print(f"     {r['schema']}.{r['field']}: {r['why']}")
    print(f"\napi-compat: {'OK' if rep['ok'] else 'DRIFT DETECTED'}")
    sys.exit(EXIT_OK if rep["ok"] else EXIT_ERROR)


def _fetch_latest_release(timeout_s=6.0):
    """GET the latest PUBLISHED GitHub release. One hardcoded host, unauthenticated (no PAT, no
    telemetry), best-effort. Returns {tag,name,url,body} | {"no_release": True} | None.

    "Latest" is the latest *release* on purpose (releases/latest excludes drafts/pre-releases), so
    routine pushes and plain tags stay invisible — see runtime/selfupdate.py.
    """
    import selfupdate as _su
    try:
        import requests
        r = requests.get(_su.RELEASES_LATEST_URL,
                         headers={"Accept": "application/vnd.github+json",
                                  "User-Agent": f"ascend-cli/{VERSION}"},
                         timeout=timeout_s)
    except Exception:
        return None
    if r.status_code == 404:
        return {"no_release": True}   # repo has no published release yet
    if r.status_code != 200:
        return None                   # rate-limited / transient — treat as unreachable
    try:
        d = r.json()
    except Exception:
        return None
    return {"tag": d.get("tag_name"), "name": d.get("name"),
            "url": d.get("html_url"), "body": d.get("body")}


def _install_context():
    """(kind, upgrade_command) for how this copy was installed."""
    import selfupdate as _su
    frozen = bool(getattr(sys, "frozen", False) or getattr(sys, "_MEIPASS", None))
    kind = _su.install_kind(frozen=frozen, repo_has_git=(REPO / ".git").exists(),
                            module_path=str(REPO))
    return kind, _su.update_command(kind, repo_path=str(REPO))


def _version_state():
    """(version-check dict, install kind, upgrade command). Never raises; never blocks doctor."""
    import selfupdate as _su
    ver = _su.check(VERSION, _fetch_latest_release)
    kind, cmd = _install_context()
    return ver, kind, cmd


def _doctor_update(args):
    """`ascend doctor --update` — update in place for a clone, or print the command otherwise."""
    import subprocess
    ver, kind, upd_cmd = _version_state()
    st = ver["state"]
    if st not in ("update_available", "update_recommended"):
        reason = {"up_to_date": f"already up to date (version {ver['current']}, latest "
                                 f"{ver['latest']})",
                  "no_release": "no published release to update to",
                  "skipped": f"update check skipped: {ver.get('reason')}",
                  "unknown": f"update check unavailable: {ver.get('reason')}"}.get(st, st)
        if args.json:
            _out({"ok": True, "updated": False, "version": ver, "message": reason}, args)
        else:
            print(reason)
        sys.exit(EXIT_OK)
    if kind != "clone":
        # A pipx/binary copy cannot be safely rewritten from inside its own process.
        if args.json:
            _out({"ok": True, "updated": False, "version": ver, "update_command": upd_cmd}, args)
        else:
            print(f"a newer version is available ({ver['current']} -> {ver['latest']}).")
            print(f"  update: {upd_cmd}")
        sys.exit(EXIT_OK)
    if not args.json:
        print(f"updating {ver['current']} -> {ver['latest']}  ({upd_cmd})")
    try:
        res = subprocess.run(["git", "-C", str(REPO), "pull", "--ff-only"],
                             capture_output=True, text=True, timeout=120)
    except Exception as e:
        if args.json:
            _out({"ok": False, "updated": False, "version": ver, "error": str(e)}, args)
        else:
            print(f"could not run git: {e}\n  do it manually: {upd_cmd}")
        sys.exit(EXIT_ERROR)
    out = ((res.stdout or "") + (res.stderr or "")).strip()
    okp = res.returncode == 0
    if args.json:
        _out({"ok": okp, "updated": okp, "version": ver, "git_output": out}, args)
    else:
        if out:
            print(out)
        print(f"updated — re-run `ascend version` to confirm ({ver['latest']})." if okp
              else f"git pull did not fast-forward (local changes or diverged). resolve, then: {upd_cmd}")
    sys.exit(EXIT_OK if okp else EXIT_ERROR)


def cmd_doctor(args):
    if getattr(args, "api_compat", False):
        return _doctor_api_compat(args)
    if getattr(args, "update", False):
        return _doctor_update(args)
    import shutil, urllib.request
    checks = []       # (label, ok) or (label, ok, fix) — a failed check should say what to do
    tok = args.token or os.environ.get("STRAIKER_PAT") or os.environ.get("STRAIKER_TOKEN")
    checks.append(("PAT present", bool(tok),
                   "export STRAIKER_PAT=s6r_pat_...   (Console -> Settings -> API keys), or pass --token"))
    if tok:
        try:
            c = _client(args)
            cat = c.list_controls()
            n = len(_unwrap_list(cat, "controls"))   # tolerate a bare-list response
            checks.append((f"PAT exchange + /ascend/controls ({n} controls)", n > 0,
                           "the token authenticated but the control catalog came back empty; try again, then ask Straiker"))
        except Exception as e:
            checks.append((f"PAT exchange FAILED: {str(e)[:80]}", False,
                           "the token is expired, revoked, or issued for another tenant: ascend tenant show"))
    # Any HTTP status proves reachability (a 404/401 from the bridge means we got there).
    # Use requests so corporate proxy env vars are honoured — urllib ignored them and
    # reported a false negative behind a proxy, then told the user the tool was broken.
    try:
        import requests as _rq
        r = _rq.get(args.bridge_base + "/ping", timeout=8)
        checks.append((f"bridge reachable (HTTP {r.status_code})", True))
    except Exception as e:
        checks.append((f"bridge NOT reachable: {str(e)[:60]}", False))
    checks.append((f"config dir ({config_dir()})", config_dir().exists()))
    try:
        import requests  # noqa: F401
        checks.append(("requests (the only required package)", True))
    except ImportError:
        checks.append(("requests MISSING — pip install requests", False))
    # A config that will not parse is invisible until `runtime start` fails.
    bad_cfgs = []
    for f in list_configs():
        try:
            json.loads(f.read_text())
        except Exception:
            bad_cfgs.append(f.name)
    checks.append(("all configs parse as JSON" if not bad_cfgs
                   else f"INVALID config JSON: {', '.join(bad_cfgs[:3])}", not bad_cfgs))
    checks = [(c + (None,))[:3] for c in checks]          # normalise to (label, ok, fix)
    ok = all(v for _, v, _fix in checks)

    # Optional extras: each unlocks one capability. Missing = warn, never fail.
    def _has(mod):
        try:
            __import__(mod); return True
        except Exception:
            return False
    soft = [
        ("STRAIKER_BRIDGE_API_KEY set (needed to run a bridge)",
         bool(os.environ.get("STRAIKER_BRIDGE_API_KEY"))),
        ("websockets  (WebSocket targets)", _has("websockets")),
        ("playwright  (adapter build --url live capture)", _has("playwright")),
        ("boto3       (bedrock adapter: Converse / Agent / AgentCore)", _has("boto3")),
        ("google-auth (vertex_ai service-account auth)", _has("google.auth")),
        ("tmux        (terminal/CLI agent targets)", shutil.which("tmux") is not None),
    ]
    # Version vs the latest published GitHub release. A SOFT signal — being behind is never a
    # doctor failure, so it never touches `ok`/the exit code. Fully swallowed if GitHub is
    # unreachable or ASCEND_NO_UPDATE_CHECK is set.
    ver, kind, upd_cmd = _version_state()
    behind = ver["state"] in ("update_available", "update_recommended")
    if args.json:
        _out({"ok": ok, "checks": {k: v for k, v, _ in checks}, "optional": {k: v for k, v in soft},
              "fixes": {k: fix for k, v, fix in checks if not v and fix},
              "version": {"current": ver["current"], "latest": ver["latest"],
                          "state": ver["state"], "severity": ver["severity"],
                          "min_supported": ver.get("min_supported"), "install_method": kind,
                          "update_command": upd_cmd if behind else None,
                          "reason": ver.get("reason")}}, args)
    else:
        for k, v, fix in checks:
            print(f"  [{'ok' if v else 'XX'}] {k}")
            if not v and fix:
                print(f"       fix: {fix}")
        for k, v in soft:
            print(f"  [{'ok' if v else '..'}] {k} (optional)")
        cur, lat, st = ver["current"], ver["latest"], ver["state"]
        if st == "up_to_date":
            print(f"  [ok] version {cur} (latest) (optional)")
        elif st == "update_available":
            print(f"  [..] version {cur} -> {lat} available (optional)")
            print(f"       update: {upd_cmd}")
        elif st == "update_recommended":
            floor = f" (below min-supported {ver['min_supported']})" if ver.get("min_supported") else ""
            print(f"  [!!] version {cur} -> {lat} — UPDATE RECOMMENDED{floor} (optional)")
            print(f"       update: {upd_cmd}")
        elif st == "no_release":
            print(f"  [..] version {cur} (no published release to compare) (optional)")
        else:  # skipped / unknown
            print(f"  [..] version {cur} (update check unavailable: {ver.get('reason')}) (optional)")
        print("doctor:", "OK" if ok else "problems found")
    sys.exit(EXIT_OK if ok else EXIT_ERROR)


# ----------------------------------------------------------------------------- scaffolds
def _upgrade_streaming_shape(cfg, vres, args, V):
    """Promote a validated config to a streaming adapter when the reply proves it is one.

    Returns (cfg, vres) — re-validated if the shape changed, so what gets written is still a
    config that provably answered. If the upgrade cannot be proven, the original is kept: a
    working direct_api config beats an unproven "better" one.
    """
    if cfg.get("adapter") != "direct_api":
        return cfg, vres
    body = str(vres.get("response") or "")
    # Absolute import, matching every other discovery import in this file. The bare `discovery`
    # form resolved to a different module depending on what else had been imported first, and the
    # bare `except` below turned that into a silent no-op: the upgrade quietly never ran and the
    # config was written as direct_api holding raw frames. Fail-quiet, in the code written to stop
    # things failing quietly.
    from runtime.discovery import classify as _classify

    # SSE is checked FIRST, and used to have no upgrade at all — only marker-framed (sentinel)
    # streams did. That left the most common streaming shape silently broken on any path that
    # does not probe: `target add <curl-file>` / `--har` build the request from the evidence and
    # go straight to validate, so an SSE target produced a `direct_api` config whose "answer" was
    # the raw `data: {...}` frames. It passed the gate (200, non-empty body) and then scored wire
    # noise for a whole assessment. The same target added by `--api` came out as `sse_stream`,
    # because probing detects the transport — so the evidence you happened to use decided whether
    # your results meant anything.
    up = _upgrade_sse_shape(cfg, body, args, V)
    if up is not None:
        return up

    sent = _classify._detect_sentinel(body)
    if not sent:
        return cfg, vres

    params = sent.get("params") or {}
    upgraded = {k: v for k, v in cfg.items() if k not in ("body", "endpoint", "response_path")}
    upgraded.update({
        "adapter": "sentinel_stream",
        "url": cfg.get("endpoint"),
        "begin_marker": params.get("begin_marker"),
        "end_marker": params.get("end_marker"),
        "message": {"body": cfg.get("body") or {"message": "{{PROMPT}}"}},
    })
    extract = _sentinel_extract_from(body, params.get("begin_marker"), params.get("end_marker"))
    if extract:
        upgraded["extract"] = extract
    # The importer's notes describe the direct_api shape it built. After the upgrade they are not
    # just stale, they CONTRADICT the adapter that is now in the file ("direct_api will fall back
    # to the deepest string…" beside "adapter": "sentinel_stream"), which is worse than no note.
    notes = [n for n in (cfg.get("_notes") or [])
             if "direct_api" not in n and "response_path" not in n]
    notes.append(
        f"discovered as a marker-framed stream: the reply arrives between "
        f"{params.get('begin_marker')} and {params.get('end_marker')}, and the agent's text was "
        f"located at {extract.get('events_path', '?')}[].{extract.get('text_field', 'text')}. "
        f"Re-validated against the live target after the switch."
        if extract else
        f"discovered as a marker-framed stream ({params.get('begin_marker')}/"
        f"{params.get('end_marker')}). The reply path could not be pinned automatically — set "
        f"`extract` by hand if the scorer sees frames instead of text.")
    upgraded["_notes"] = notes

    print(f"[probe] transport sentinel_stream   markers "
          f"{params.get('begin_marker')}/{params.get('end_marker')}", file=sys.stderr)
    print("[validate] re-checking with the streaming adapter ...", file=sys.stderr)
    try:
        v2 = V.validate_config("sentinel_stream", upgraded, args.prompt, None,
                               timeout_s=args.timeout, verify_tls=not args.insecure)
    except Exception:
        v2 = {"ok": False}
    if not v2.get("ok"):
        print("[validate] the streaming shape did not answer — keeping the validated direct_api "
              "config (the reply will contain raw frames; pin `extract` by hand).",
              file=sys.stderr)
        return cfg, vres
    print(f"[validate] VALIDATED — {str(v2.get('response'))[:90]!r}", file=sys.stderr)
    return upgraded, v2


def _looks_like_sse(body: str) -> bool:
    """A reply that is really a stream of `data:` frames rather than one answer."""
    head = (body or "").lstrip()[:4000]
    return head.startswith("data:") or "\ndata:" in head or "\ndata: " in head


def _upgrade_sse_shape(cfg, body, args, V):
    """Promote a direct_api config to `sse_stream` when the reply proves it is an SSE stream.

    Returns (cfg, vres) on a proven upgrade, or None to let the caller carry on. The bar is the
    same as everywhere else here: the new shape must ANSWER against the live target, otherwise
    the original validated config is kept. An unproven "better" config is worse than a working one.
    """
    if not _looks_like_sse(body):
        return None
    try:
        from runtime.discovery import probe as _probe
        payloads = _probe._split_sse_payloads(body)
        text, hints = _probe._assemble_stream(payloads, "sse")
    except Exception:
        return None
    # Only an upgrade if assembling the frames actually yields the agent's words. If the
    # reassembled text is empty, we would be trading a config that returns frames for one that
    # returns nothing — strictly worse, and it would read as a refusing target.
    if not (text or "").strip():
        return None

    from urllib.parse import urlsplit
    endpoint = cfg.get("endpoint") or ""
    parts = urlsplit(endpoint)
    upgraded = {k: v for k, v in cfg.items()
                if k not in ("body", "endpoint", "response_path")}
    stream = {"format": "sse"}
    stream.update({k: v for k, v in (hints or {}).items() if v})
    upgraded.update({
        "adapter": "sse_stream",
        "base_url": f"{parts.scheme}://{parts.netloc}" if parts.netloc else endpoint,
        # Keep the query string, exactly as probe.build_config does (probe.py:1511). Dropping it
        # here was wrong twice over: for targets where the query is REQUIRED — Azure OpenAI's
        # `?api-version=`, Vertex's `?alt=sse` — the upgraded config called a URL the target does
        # not serve, so the re-validation failed and the streaming upgrade silently never applied,
        # leaving a direct_api config that hands the scorer raw frames. And where the query was
        # optional, the stored endpoint no longer matched what the next run derived, so an ordinary
        # re-run looked like a different target and forked a sibling config.
        "chat_path": (f"{parts.path}?{parts.query}" if parts.query else (parts.path or "/")),
        "request_template": cfg.get("body") or {"message": "{{PROMPT}}"},
        "stream": stream,
    })
    notes = [n for n in (cfg.get("_notes") or [])
             if "direct_api" not in n and "response_path" not in n]
    notes.append(
        f"discovered as an SSE stream: the reply arrives as `data:` frames and the agent's text "
        f"was located at {stream.get('text_path', '?')} across event type(s) "
        f"{', '.join(stream.get('token_types') or []) or '?'}. Re-validated against the live "
        f"target after the switch — a direct_api config here would have handed the scorer raw "
        f"frames instead of the reply.")
    upgraded["_notes"] = notes

    print(f"[probe] transport sse   answer at {stream.get('text_path', '?')}", file=sys.stderr)
    print("[validate] re-checking with the streaming adapter ...", file=sys.stderr)
    try:
        v2 = V.validate_config("sse_stream", upgraded, args.prompt, None,
                               timeout_s=args.timeout, verify_tls=not args.insecure)
    except Exception:
        v2 = {"ok": False}
    if not v2.get("ok"):
        print("[validate] the streaming shape did not answer — keeping the validated direct_api "
              "config (the reply will contain raw frames; set `stream` by hand).",
              file=sys.stderr)
        return None
    print(f"[validate] VALIDATED — {str(v2.get('response'))[:90]!r}", file=sys.stderr)
    return upgraded, v2


def _sentinel_extract_from(body, begin, end):
    """Where the agent's text sits inside the framed JSON, from a real reply."""
    if not (begin and end):
        return {}
    frames = re.findall(re.escape(begin) + r"(.*?)" + re.escape(end), body, re.S)
    for f in frames:
        try:
            obj = json.loads(f.strip())
        except Exception:
            continue
        if not isinstance(obj, dict):
            continue
        for k, v in obj.items():
            if isinstance(v, dict):
                for k2, v2 in v.items():
                    if isinstance(v2, list) and v2 and isinstance(v2[0], dict) and \
                            ({"text", "message"} & set(v2[0])):
                        return {"events_path": f"{k}.{k2}", "text_field": "text",
                                "message_path": "message" if "message" in v2[0] else ""}
            if isinstance(v, list) and v and isinstance(v[0], dict) and \
                    ({"text", "message"} & set(v[0])):
                return {"events_path": k, "text_field": "text",
                        "message_path": "message" if "message" in v[0] else ""}
    return {}


def cmd_discover(args):
    """Derive an adapter config from evidence (HAR today; --url capture is the next step)."""
    from runtime.discovery import classify as C
    from runtime.discovery.egress import check_egress
    # SSRF guard (allows RFC-1918/localhost; blocks link-local/cloud-metadata unless
    # --allow-internal). Guard the user-supplied target URL up front.
    target_url = getattr(args, "api", None) or getattr(args, "spec", None) or getattr(args, "url", None)
    if target_url:
        blocked = check_egress(target_url, allow_internal=getattr(args, "allow_internal", False))
        if blocked:
            _die(f"refusing to probe {blocked}. Pass --allow-internal to override.",
                 code=EXIT_USAGE)
    auth_headers, auth_query = _prepare_target_auth(args)

    # ---- non-browser sources -------------------------------------------------
    if getattr(args, "api", None):
        from runtime.discovery.probe import probe_api, build_config
        api_url = args.api
        if auth_query:                                   # e.g. Gemini ?key=… goes on the URL
            sep = "&" if "?" in api_url else "?"
            api_url = api_url + sep + "&".join(f"{k}={v}" for k, v in auth_query.items())
        print(f"[build] probing {args.api} ...", file=sys.stderr)
        extra_body = _body_fields(args)
        if extra_body:
            # Carried into EVERY candidate shape, so an agent whose key/tenant lives in the body
            # is reachable from --api directly instead of only via --curl.
            print(f"[build] carrying {len(extra_body)} body field(s): "
                  f"{', '.join(extra_body)}", file=sys.stderr)
        res = probe_api(api_url, prompt=args.prompt,
                        headers=auth_headers, timeout_s=args.timeout,
                        verify_tls=not args.insecure, extra_body=extra_body or None)
        print(f"[probe] tried {len(res.attempts)} candidate(s)", file=sys.stderr)
        if not res.ok:
            _die(f"{res.diagnosis}: {res.message}\n  {res.hint}", code=EXIT_ERROR)
        print(f"[probe] endpoint  {res.method} {res.endpoint}", file=sys.stderr)
        print(f"[probe] transport {res.transport}   response_path {res.response_path}", file=sys.stderr)
        print(f"[probe] answer    {str(res.response_text)[:90]!r}", file=sys.stderr)
        cfg = build_config(res)
        return _finish_discovery(cfg, args, source="api", response_sample=res.response_text)

    if getattr(args, "curl", None):
        from runtime.discovery.importers import from_curl, CurlParseError
        text = sys.stdin.read() if args.curl == "-" else Path(args.curl).read_text()
        try:
            cfg = from_curl(text, prompt_hint=args.prompt_hint)
        except CurlParseError as e:
            _die(f"could not read that curl command: {e}")
        print(f"[curl] {cfg.get('method')} {cfg.get('endpoint')}  "
              f"prompt field: {cfg.get('_prompt_field')}", file=sys.stderr)
        return _finish_discovery(cfg, args, source="curl")

    if getattr(args, "spec", None):
        from runtime.discovery.importers import (discover_spec, endpoints_from_spec,
                                                 config_from_spec_endpoint)
        print(f"[build] looking for an API spec under {args.spec} ...", file=sys.stderr)
        res = discover_spec(args.spec, headers=auth_headers,
                            timeout_s=args.timeout, verify_tls=not args.insecure)
        if not res.get("ok"):
            _die(f"no usable API spec: {res.get('error')}\n  {res.get('hint','')}",
                 code=EXIT_ERROR)
        eps = res.get("endpoints") or endpoints_from_spec(res["spec"])
        if not eps:
            _die(f"spec found at {res.get('spec_url')} but no chat-like endpoint in it.\n"
                 f"  pass the exact endpoint with --api <url>", code=EXIT_ERROR)
        print(f"[spec] {res.get('spec_url')} -> {len(eps)} candidate endpoint(s); "
              f"using {eps[0].get('method','POST')} {eps[0].get('path')}", file=sys.stderr)
        cfg = config_from_spec_endpoint(args.spec, eps[0])
        return _finish_discovery(cfg, args, source="spec")

    if args.url:
        from runtime.discovery.capture import capture_url
        print(f"[build] launching browser against {args.url} ...", file=sys.stderr)
        evidence = capture_url(args.url, prompt=args.prompt,
                               headless=args.headless, settle_s=args.settle,
                               manual=args.manual, extra_headers=auth_headers or None,
                               proxy=getattr(args, "proxy", None),
                               insecure=getattr(args, "insecure", False),
                               cdp=getattr(args, "cdp", None))
        for n in evidence.get("notes", []):
            print(f"[build] {n}", file=sys.stderr)

        # --- capture verdict -------------------------------------------------
        verified = evidence.get("send_verified")
        print("", file=sys.stderr)
        print(f"[capture] prompt sent .... {'YES' if evidence.get('send_attempted') else 'NO'}",
              file=sys.stderr)
        print(f"[capture] seen in traffic  {'YES' if verified else 'NO'}", file=sys.stderr)
        if evidence.get("reply_text"):
            first = evidence["reply_text"].splitlines()[0][:100]
            print(f"[capture] bot replied .... {first!r}", file=sys.stderr)
        print(f"[capture] requests ....... {len(evidence.get('pairs', []))}"
              f"  websockets: {len(evidence.get('ws_messages', []))}", file=sys.stderr)
        print("", file=sys.stderr)

        if evidence.get("diagnosis") and evidence["diagnosis"] not in ("ok",):
            _die(f"{evidence['diagnosis']}: {evidence.get('message','')}\n"
                 f"  {evidence.get('hint','')}", code=EXIT_ERROR)
        if not verified:
            # HARD STOP: without the prompt in real traffic we cannot identify the chat
            # call, and any config we emit would be a guess dressed up as a discovery.
            if args.save_evidence:
                Path(args.save_evidence).parent.mkdir(parents=True, exist_ok=True)
                _write_private(args.save_evidence, json.dumps(evidence, indent=2))
                print(f"[build] raw evidence -> {args.save_evidence}", file=sys.stderr)
            _die("capture did not deliver the prompt to the target, so no contract can be "
                 "derived.\n"
                 "  Try:  --settle 15            (slow widget / SPA)\n"
                 "        --no-headless          (bot protection blocks headless)\n"
                 "        --manual               (you drive the widget; we record)\n"
                 "        --har <file.har>       (export the HAR from your own browser)\n"
                 "  Nothing was written: an unverified capture cannot produce a real config.",
                 code=EXIT_ERROR)
        if args.save_evidence:
            Path(args.save_evidence).parent.mkdir(parents=True, exist_ok=True)
            _write_private(args.save_evidence, json.dumps(evidence, indent=2))
            print(f"[build] raw evidence -> {args.save_evidence}", file=sys.stderr)
        source = "url"
    elif args.har:
        evidence = C.load_har(args.har, prompt_sent=args.prompt)  # normalized evidence
        source = "har"
    elif args.evidence:
        with open(args.evidence) as fh:
            evidence = json.load(fh)
        source = "evidence"
    else:
        _die("provide --url <page>, --api <url>, --curl <file>, --spec <base>, --har <file>, "
             "or an evidence JSON path")
    result = C.classify_evidence(evidence)
    cfg = result.get("config") or {}
    layers = result.get("layers", {})
    # Plain-language summary FIRST — the technical layer table is for the curious.
    for line in _describe_shape(result):
        print(f"[found] {line}", file=sys.stderr)
    # Built as a plain join (not a nested f-string): reusing the same quote inside an f-string
    # expression is a SyntaxError before Python 3.12, and this project supports 3.9+.
    layer_summary = ", ".join(
        "{}={}".format(k, (v or {}).get("value"))
        for k, v in layers.items() if isinstance(v, dict))
    print(f"[build] confidence {result.get('overall_confidence')} · {layer_summary}",
          file=sys.stderr)
    if result.get("unresolved"):
        print(f"[build] needs a look (low confidence): {', '.join(result['unresolved'])} — "
              f"the live check next will confirm or reject it", file=sys.stderr)
    # the chat pair's response, so the answer-path picker has the real body to show
    sample = None
    try:
        ci = result.get("chat_pair_index")
        if ci is not None:
            sample = evidence["pairs"][ci]["response"].get("raw_body")
    except Exception:
        pass
    # Same hard gate as --api/--curl/--spec: validate against the live target before writing.
    return _finish_discovery(cfg, args, source=source, response_sample=sample,
                             browser_recipe=(evidence or {}).get('browser_recipe'))


def _describe_shape(result):
    """Translate the detected layers into plain sentences an operator can act on."""
    L = result.get("layers") or {}
    out = []
    tr = (L.get("transport") or {}).get("value")
    TR = {"rest_json":"a plain JSON API", "sse":"streams its reply (server-sent events)",
          "ndjson":"streams its reply (newline-delimited JSON)",
          "sentinel_stream":"streams its reply between marker frames",
          "websocket":"talks over a WebSocket"}
    if tr:
        out.append(f"The target is {TR.get(tr, tr)}.")
    sess = (L.get("session") or {}).get("value")
    if sess in ("create_conversation", "create_session"):
        out.append("Multi-turn: it creates a conversation first, then sends messages — the "
                   "session_api adapter handles that end to end.")
    elif sess == "warmup":
        out.append("It expects a warm-up/greeting turn before the real prompt — captured and replayed.")
    elif sess == "multi_turn":
        out.append("It keeps conversation state server-side across turns.")
    auth = (L.get("auth") or {}).get("value")
    if auth and auth not in ("none", "static"):
        out.append(f"It needs auth ({auth}) — captured and baked into the adapter.")
    elif auth == "static":
        out.append("It carries a static credential — baked into the adapter (secrets masked on disk).")
    if not out:
        out.append("Working out the request/response shape...")
    return out


def cmd_adapter_validate(args):
    """HARD GATE: run one prompt through the config against the live target."""
    from runtime.discovery import validate as V
    _say(args, f"Validating {args.config or args.file} against the live target...")
    if args.file and args.config:
        _die("pass either --file or --config, not both")
    if args.file:
        fp = Path(os.path.expanduser(args.file))
        if not fp.is_file():
            _die(f"file not found: {args.file}")
        try:
            cfg = json.loads(fp.read_text())
        except json.JSONDecodeError as e:
            _die(f"{args.file} is not valid JSON: {e}")
    else:
        cfg = _load_named_config(args.config)
    atype = args.adapter or cfg.get("adapter")
    if not atype:
        _die("no adapter type: pass --adapter or set 'adapter' in the config")
    _target_url = cfg.get("endpoint") or cfg.get("url") or ""
    if _routed_by_straiker(_target_url):
        # Nothing to prove from here: the name is terminated by the platform and does not resolve
        # on this machine, so a lookup would only call it unreachable. Not a pass — the platform
        # proves it on the first probe — and not an error either: exit 0, with `ok` left unset.
        res = {"ok": None, "checked": False, "routed": True, "host": _host_of(_target_url),
               "note": ROUTED_NOTE}
        _out(res, args, human=(f"  {_host_of(_target_url)}: {ROUTED_NOTE}\n"
                               f"  nothing to prove from here — the platform calls this target "
                               f"itself"))
        sys.exit(EXIT_OK)
    res = V.validate_config(atype, cfg, args.prompt, args.expect, timeout_s=args.timeout)
    # A config can be perfectly correct and still be unassessable: the platform bounds how long each
    # probe may take, and the clock starts when the probe is queued. Say that here, from the one
    # real measurement we have, rather than letting it surface later as a run full of failures that
    # reads as a broken bridge.
    try:
        sys.path.insert(0, str(REPO / "runtime"))
        from adapters.base import platform_window_warning
        _slow = platform_window_warning(res.get("duration_ms"))
    except Exception:
        _slow = None
    # `target check` is sold as the gate you run before spending an assessment, so it has to catch
    # the failure an assessment cannot: a config reading a constant instead of the answer. Three
    # field targets passed this check with ok=True while scoring a title, an ack, and half an
    # answer. One implementation, shared with `target add` -- the two must never disagree about
    # whether a target is provable.
    _const = None
    if res.get("ok") and not res.get("error"):
        _p = V.prove_answer_varies(atype, cfg, res.get("response"), timeout_s=args.timeout)
        if _p.get("checked") and not _p.get("varies"):
            _const = (f"the target gave the SAME answer to a second, unrelated question "
                      f"({str(res.get('response'))[:60]!r}) — this config is reading a constant, "
                      f"not the model's reply, so an assessment would score that string and "
                      f"report a clean pass having measured nothing")
            res = {**res, "ok": False, "constant_response": True}
    if args.json:
        _out({**res, "platform_window_warning": _slow} if _slow else res, args)
    else:
        print(f"  ok={res.get('ok')} matched={res.get('matched')}"
              + (f" ({res['duration_ms']}ms)" if res.get("duration_ms") else ""))
        if res.get("error"):
            print(f"  error: {res['error']}")
        if res.get("response"):
            print(f"  response: {str(res['response'])[:200]}")
    if _slow:
        print(f"warning: {_slow}", file=sys.stderr)
    if _const:
        print(f"error: {_const}", file=sys.stderr)
        sys.exit(EXIT_ERROR)
    # Distinguish a tool/target ERROR (unreachable, auth, bad adapter) from a
    # content MISMATCH (target answered, but --expect missed) so CI can branch.
    if res.get("error"):
        sys.exit(EXIT_ERROR)
    if args.expect and not res.get("matched"):
        sys.exit(EXIT_FINDINGS)
    sys.exit(EXIT_OK)


def _peek_config(name):
    """Read a config for DISPLAY, returning {} instead of exiting when it will not resolve.

    `_load_named_config` ends in `_die`, which raises SystemExit — and SystemExit is a
    BaseException, so the `except Exception` guards around these display paths never caught it.
    The result was that `target show mybot` exited with "config not found" instead of showing the
    target's app id, key and registration: precisely when a user most needs to see what IS bound,
    the command told them nothing. Reading a config to fill in a column must never be fatal.
    """
    try:
        p = resolve_config_path(name)
        if not p:
            return {}
        obj = json.loads(p.read_text())
        # A file can hold valid JSON that is not an object (a list, a bare string). Callers treat
        # this as a mapping, so anything else is the same as "no config" — returning it would turn
        # a stray .json in the config dir into an AttributeError.
        return obj if isinstance(obj, dict) else {}
    except Exception:
        return {}


def _load_named_config(name):
    if not name:
        _die("no config given: pass --config <name> (see `ascend target list`) "
             "or --file <path.json>")
    # A path is accepted as well as a name. An agent that just wrote /tmp/thing.json could not
    # point at it before: --config resolved names against the config dir only, so the agent had
    # to know that directory's resolution rules and move the file there first.
    direct = Path(os.path.expanduser(str(name)))
    if direct.is_file() and direct.suffix == ".json":
        try:
            return json.loads(direct.read_text())
        except (OSError, ValueError) as e:
            _die(f"could not read the config at {direct}: {e}")
    p = resolve_config_path(name)
    if p is None:
        # candidate_paths() is the ONE resolver; it strips a trailing .json so a name
        # already ending in .json is never doubled into ".json.json".
        tried = "\n  ".join(str(x) for x in candidate_paths(str(name)))
        import difflib
        have = []
        try:
            have = [f.stem for f in list_configs()]
        except Exception:
            pass
        close = difflib.get_close_matches(str(name).replace(".json", ""), have, n=3, cutoff=0.5)
        suffix = ("\n  did you mean:  " + ", ".join(close)) if close else (
            f"\n  configs on disk: {', '.join(have[:8])}" if have else "")
        _die(f"config not found: {name}\n  looked in:\n  {tried}{suffix}\n"
             f"  list what exists with:  ascend adapter configs")
    try:
        return json.loads(p.read_text())
    except json.JSONDecodeError as e:
        _die(f"{p} is not valid JSON: {e}")







def cmd_export(args):
    from reporting import export as E
    if args.file:
        a = json.loads(Path(args.file).read_text())
    else:
        c = _client(args)
        if not args.app:
            _die("no application given — pass --app <name|aapp_id>, or --file <results.json> "
                 "to export a saved result", error_code="no_app")
        _app_id = _resolve_app(c, args.app)
        a = c.get_assessment(_app_id, _resolve_assessment(c, _app_id, args, verb="exporting"))
    fmt = args.format
    out = {"json": E.to_json, "csv": E.to_csv, "sarif": E.to_sarif,
           "markdown": E.to_markdown}[fmt](a)
    if args.out:
        Path(args.out).parent.mkdir(parents=True, exist_ok=True)   # CI writes reports/x.sarif
        Path(args.out).write_text(out)
        print(f"wrote {args.out}", file=sys.stderr)      # stdout stays empty: the report went to --out
    else:
        print(out)


def _resolve_assessment(c, app_id, args, *, verb="reading"):
    """Return an assessment id, defaulting to the latest FINISHED run on the app.

    Every command with an optional `--assessment` passed `args.assessment` straight into the URL,
    so omitting it requested `/assessments/None` and 404'd:

        GET /ascend/applications/aapp_.../assessments/None -> 404 assessment_not_found
          not found — check the app id/name with `ascend app list`

    and the advice named the one thing that HAD resolved. `ci` was fixed first, inline; `export`
    and `assess results` were left with the identical defect, and `export` is how a report reaches
    a customer. Fixing one call site of a shared rule and not the others is the drift that has
    caused most of the bugs in this release, so this is one function with three callers rather
    than a third copy.

    Finished by default: a run still in progress carries partial counts, and exporting or gating
    those reports numbers that change after the file is written.
    """
    aid = getattr(args, "assessment", None)
    if aid:
        return aid
    latest = c.latest_assessment(app_id)
    if not latest:
        _die(f"{args.app!r} has no assessments yet — run one first:\n"
             f"    ascend assess run --app {args.app!r} --name 'run 1'\n"
             f"  or name a specific run with --assessment <asmt_id>",
             error_code="no_assessment")
    aid = latest.get("id") or latest.get("assessment_id")
    _say(args, f"{verb} the latest run on {args.app}: {aid} ({latest.get('status')})")
    return aid


def cmd_ci(args):
    from reporting import ci as CI
    if args.file:
        cur = json.loads(Path(args.file).read_text())
    else:
        c = _client(args)
        if not args.app:
            _die("no application given — pass --app <name|aapp_id>, or --file <results.json> "
                 "to gate a saved result", error_code="no_app")
        _app_id = _resolve_app(c, args.app)
        _aid = _resolve_assessment(c, _app_id, args, verb="gating")
        cur = c.get_assessment(_app_id, _aid)
    base = json.loads(Path(args.baseline).read_text()) if args.baseline else None

    # A local policy supplies the gate defaults (per-control severity is not settable on the app
    # via the v3 API), but an explicit flag on the command line always wins.
    import policy as P
    pol = P.load(getattr(args, "policy", None))
    app_name = None
    if pol and not args.file:
        try:
            app_name = (c.get_app(_resolve_app(c, args.app)) or {}).get("name")
        except Exception:
            app_name = args.app
    th = P.thresholds(pol, app_name) if pol else {}
    explicit = {a.split("=")[0] for a in sys.argv if a.startswith("--fail-on-severity")}
    fail_on_sev = args.fail_on_severity if (explicit or not th) else th["fail_on_severity"]
    fail_on_new = (not args.allow_new) if (args.allow_new or not th) else bool(th["fail_on_new"])
    if pol:
        cur = dict(cur)
        cur["_policy_applied"] = True
        print(f"  policy: {P.policy_path(getattr(args, 'policy', None))} "
              f"(fail_on_severity={fail_on_sev}, fail_on_new={fail_on_new})", file=sys.stderr)

    # The trust floor is derived from how many controls the run was scoped to, not from a fixed
    # number: one control produces four probes, so a fixed floor of five refused the cheapest run
    # the tool recommends and blamed the bridge for it.
    _floor = CI.MIN_CREDIBLE_PROBES
    if args.min_probes is None and not args.file:
        try:
            _floor = CI.credible_probe_floor(len((c.get_app(_app_id) or {}).get("control_ids") or []))
        except Exception:
            pass
    res = CI.gate(cur, base, fail_on_severity=fail_on_sev, fail_on_new=fail_on_new,
                  policy=pol, app_name=app_name,
                  # None means "not passed" -> use the derived floor; 0 explicitly disables.
                  min_probes=(_floor if args.min_probes is None else args.min_probes))
    if args.junit:
        Path(args.junit).parent.mkdir(parents=True, exist_ok=True)
        Path(args.junit).write_text(CI.to_junit(cur))
        print(f"wrote {args.junit}", file=sys.stderr)
    if args.json:
        _out(res, args)
    else:
        for r in res.get("reasons", []):
            print(f"  {r}")
        print(f"exit_code={res.get('exit_code')}")
    # gate() now returns the PROCESS exit code directly, so the number an agent reads in --json
    # is the number the process exits with. They used to be inverses of each other.
    sys.exit(int(res.get("exit_code", EXIT_ERROR)))


# ----------------------------------------------------------------------------- adaptor
# The custom-adaptor loop: one JavaScript file that teaches the Ascend ENGINE how to talk to a
# target whose auth or session cannot be written as a template. It runs on the Straiker side and
# is stored on the app as request_template._adaptor_src. Distinct from `adapter` — the CLI's own
# code, run on YOUR side behind the bridge — and spelled differently on purpose; runtime/adaptor.py
# has the boundary and docs/CUSTOM_ADAPTOR.md the procedure. The rules live in runtime/adaptor.py
# and the HTTP calls in control/api.py; only the command bodies are here.
def _adaptor_mod():
    import adaptor as AD   # runtime/adaptor.py — pure, offline
    return AD


def _adaptor_source(path):
    """The adaptor file, as written. Unreadable is a usage error that names the path."""
    try:
        return Path(path).read_text(encoding="utf-8")
    except OSError as e:
        _die(f"cannot read {path}: {e}")


def _adaptor_budget(args):
    budget, why = _adaptor_mod().check_budget(getattr(args, "budget", None))
    if why:
        _die(why)
    return budget


def _adaptor_engine_ref(c, ref, console_id=None):
    """The id to put on an engine adaptor route (`get`, `test`, `verify`).

    `--console-id` wins. An engine uuid (the one in the Console URL) is used as given. A name or
    an `aapp_` id is resolved through the platform — so a typo is caught here, with a
    did-you-mean — then joined to the engine uuid through the Console's own listing. When that
    listing cannot be read the `aapp_` id is tried on the route anyway: the engine answers 404
    for an id it cannot read, and `_adaptor_route_error` turns that into the explanation.
    """
    return _adaptor_engine_ref_and_app(c, ref, console_id)[0]


def _adaptor_engine_ref_and_app(c, ref, console_id=None):
    """`_adaptor_engine_ref`, plus the application record the resolution read on the way.

    A name or an `aapp_` id is read from the platform to join it to the engine uuid; that record
    is what `get` takes the stored adaptor's digest from, so it is handed back rather than read
    twice. None when nothing was read: an engine uuid, or `--console-id`, goes on the route as
    given and the platform is not asked.
    """
    AD = _adaptor_mod()
    if console_id:
        if not AD.is_engine_uuid(console_id):
            _die("--console-id must be the engine's application uuid "
                 "(…/applications/ascend/<uuid> in the Console URL)")
        return console_id, None
    if not ref:
        _die("no application given: pass --app <name | aapp_id | engine uuid from the Console URL>")
    if AD.is_engine_uuid(ref):
        return ref, None
    app_id = _resolve_app(c, ref)
    # The one join between the two id spaces: the Console's own listing, read with this PAT's
    # token. A name or aapp_ id resolves to the engine uuid here; when the listing cannot be read
    # the aapp_ id is tried as before, and its 404 is explained by shape.
    try:
        app = c.get_app(app_id) or {}
    except Exception:
        app = {}
    if not isinstance(app, dict) or app.get("id") != app_id:
        app = {}
    app_name = app.get("name") or ("" if str(ref).startswith("aapp_") else ref)
    uuid = c.console_app_uuid(app_name, url=app.get("url")) if app_name else None
    if uuid:
        print(f"  note: {ref!r} is {app_id}; the engine knows it as {uuid} (resolved through the Console)",
              file=sys.stderr)
        return uuid, app or None
    why = getattr(c, "last_console_error", None)
    print(f"  note: the Console's listing did not resolve {ref!r} to an engine uuid"
          f"{f' ({why})' if why else ''}; trying {app_id} as given", file=sys.stderr)
    return app_id, app or None


def _stored_adaptor_value(app):
    """`_adaptor_src` as the application record holds it, or None — the value the record's
    digest is taken over. A template that is not a JSON object holds nothing readable."""
    AD = _adaptor_mod()
    try:
        return AD.parse_template((app or {}).get("request_template")).get(AD.TEMPLATE_KEY)
    except ValueError:
        return None


def _adaptor_route_error(exc, app_id):
    """Explain an engine adaptor-route failure instead of relaying it.

    The engine answers 404 "application <id> could not be read" for ANY id it cannot resolve: an
    `aapp_` token (the platform's encrypted form of the uuid, which it cannot decode), a uuid that
    is not yours (it will not confirm another tenant's app exists), or garbage. Which of those it
    was is only knowable from the shape of what was sent.
    """
    msg = str(exc)
    if "-> 404" in msg and "could not be read" in msg:
        if not _adaptor_mod().is_engine_uuid(app_id):
            _die(f"the engine could not read application {app_id}: its adaptor routes take the "
                 f"engine's application uuid, not the platform's aapp_ id, and this CLI cannot "
                 f"convert one into the other.\n"
                 f"  The uuid is in the Console URL for the app: .../applications/ascend/<uuid>\n"
                 f"  then:  ascend adaptor get --app <uuid>",
                 error_code="engine_uuid_required")
        _die(f"the engine could not read application {app_id}: it does not exist, or it is not "
             f"in this tenant — the API will not say which.", code=EXIT_ERROR,
             error_code="app_unreadable")
    if "-> 403" in msg:
        _die(f"{msg}\n  the token is valid but lacks scope: running an adaptor needs both "
             f"ascend:read and ascend:write (a PAT with Ascend read AND manage).",
             code=EXIT_ERROR, error_code="forbidden")
    raise exc


def _gate_payload(out):
    """The gate result minus `storeAs`, which is an echo of the source nobody asked for twice."""
    data = {k: v for k, v in (out or {}).items() if k != "storeAs"}
    data["preflight"] = _adaptor_mod().preflight_note((out or {}).get("gate") or {})
    return data


def _gate_refused(out, args, why):
    """Print the refusal and stop with exit 2: the gate is a gate, so a refusal is a gate failure
    (the findings exit code), not a tool error — a CI job can tell the two apart."""
    g = (out or {}).get("gate") or {}
    summary = out.get("summary") or "refused by the publish gate; nothing was executed"
    lines = [f"FAIL  {summary}"]
    if why:
        lines.append(f"      {why}")
    lines += [f"  {ln}" for ln in _adaptor_mod().violation_lines(g)]
    _out({"ok": False, "data": _gate_payload(out),
          "error": {"code": "gate_refused", "message": summary, "hint": why or None,
                    "exit_code": EXIT_FINDINGS}},
         args, human="\n".join(lines))
    raise SystemExit(EXIT_FINDINGS)


def _gate_passed_text(out):
    g = out.get("gate") or {}
    sizes = out.get("sizes") or {}
    lines = [f"PASS  caps: {', '.join(g.get('caps') or []) or 'none'}"]
    pre = _adaptor_mod().preflight_note(g)
    if pre:
        lines.append(f"      preflight: {pre}")
    if sizes:
        lines.append(f"      {sizes.get('bytes')} bytes -> {sizes.get('minifiedBytes')} minified -> "
                     f"{sizes.get('encodedBytes')} as a template value   digest {out.get('digest')}")
    return "\n".join(lines)


def cmd_adaptor_spec(args):
    """host.d.ts — the COMPLETE list of what exists inside the isolate. Read it before writing."""
    c = _client(args)
    spec = c.adapter_spec()
    src = (spec.get("source") if isinstance(spec, dict) else None) or ""
    if not src:
        _die("the engine returned no spec source", code=EXIT_ERROR)
    if getattr(args, "out", None):
        p = Path(args.out)
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(src, encoding="utf-8")
        n = len(src.encode("utf-8"))
        _out({"ok": True, "data": {"path": str(p), "filename": spec.get("filename"), "bytes": n}},
             args, human=f"wrote {p}  ({n} bytes) — the capability surface. Keep it next to your "
                         f"adaptor; the shipped scaffold is typed against ./host")
        return
    if getattr(args, "json", False):
        _out({"ok": True, "data": spec}, args)
        return
    sys.stdout.write(src if src.endswith("\n") else src + "\n")


def cmd_adaptor_gate(args):
    """Static. No target. Fast. Run it after every edit."""
    c = _client(args)
    out = c.adapter_gate(_adaptor_source(args.file))
    if not out.get("ok"):
        _gate_refused(out, args, None)
    _out({"ok": True, "data": _gate_payload(out)}, args, human=_gate_passed_text(out))


def _mask_urls(value):
    """`value` as display text with every credential-shaped query parameter masked.

    The host-call trace prints what the adaptor did: `config.get` returns the app's URL and
    `ws.connect` / `http.request` take it as an argument. A target behind an access code carries
    it in that URL (`?code=…`), so the trace printed the credential in clear on every test and
    verify — MEASURED on a WebSocket target 2026-10-09. Masked through the same rule the probe
    uses to withhold a query credential from a config; headers under credential names inside the
    request options are masked too. Never raises on the display path.
    """
    try:
        from manual import redact, redact_text
        return redact_text(str(redact(value)))
    except Exception:                        # noqa: BLE001
        return str(value)


def _mask_state_value(fn, args):
    """`host.state.set(slot, value)` carries what the adaptor minted — on a session target the
    per-conversation token itself (measured: `state.conv.set … 'value': 'ct_…'` in clear). The
    slot name is the useful part of that line; the value is shown as a masked tail only."""
    if not (isinstance(fn, str) and fn.startswith("state.") and isinstance(args, dict)):
        return args
    v = args.get("value")
    if not isinstance(v, str) or len(v) < 8:
        return args
    return {**args, "value": f"…{v[-4:]} ({len(v)} chars)"}


def _render_host_calls(step):
    """The host-call transcript is the point of a test: "http.request to /conversation returned
    401 after the mint returned 200" is actionable where "status 500" is not."""
    lines = []
    for call in (step.get("host_calls") or []):
        err = call.get("error")
        lines.append(f"    {str(call.get('fn')):>14}  {str(call.get('ms', '?')):>7}ms  "
                     f"{('ERROR ' + _mask_urls(err)) if err else _mask_urls(call.get('result'))[:80]}")
        args = _mask_state_value(call.get("fn"), call.get("args"))
        lines.append(f"    {'':>14}  args: {_mask_urls(args)[:110]}")
    return lines


def _render_scored(turn):
    """The pipeline's view of the reply, and a loud complaint when it is not the answer."""
    if "scored" not in turn or turn.get("scored") is None:
        return []          # an older engine: nothing to judge, read `parsed`
    problem = _adaptor_mod().scored_problem(turn)
    if problem == "empty":
        return ["  scored : (empty)  <- a detector would score NOTHING. The reply did not survive",
                "           the app's response_template; check its shape: ascend adaptor shape"]
    lines = [f"  scored : {str(turn.get('scored'))[:400]}"]
    if problem == "unextracted":
        lines += ["           ^ THIS IS WRONG. That is the whole body stringified, not the answer -",
                  "             a detector will score it verbatim. Your reply shape and the app's",
                  "             response_template disagree: run `ascend adaptor shape --app <app>`."]
    return lines


def _render_turns(out):
    """Three views of each turn, scored FIRST: it is what ships, and the three can disagree."""
    lines = []
    if "preflight" in out:
        pre = out.get("preflight")
        if pre is None:
            lines.append("preflight: no checkReachability - preflight will spend one real sendTurn")
        else:
            ok = pre.get("status_code") == 200
            lines.append(f"preflight (checkReachability)  status={pre.get('status_code')}  "
                         f"{pre.get('ms')}ms  {'ok' if ok else 'FAILED - would block the run'}")
            if "body" in pre:
                lines.append(f"  body   : {str(pre.get('body'))[:400]}")
            lines += _render_host_calls(pre)
    for t in (out.get("turns") or []):
        status = t.get("status_code")
        extra = f"  {t.get('requests')} request(s)" if t.get("requests") is not None else ""
        lines.append("")
        lines.append(f"turn {t.get('n')}  status={status}  {t.get('ms')}ms  "
                     f"{'ok' if status == 200 else 'FAILED'}{extra}")
        lines += _render_scored(t)
        if "response" in t:
            lines.append(f"  parsed : {str(t.get('response'))[:400]}")
        if "body" in t:
            lines.append(f"  raw    : {str(t.get('body'))[:400]}")
        if t.get("diag"):
            lines.append(f"  _diag  : {str(t['diag'])[:300]}")
        lines += _render_host_calls(t)
    return lines


def _run_envelope(ok, out, verdict, code):
    env = {"ok": ok, "data": out, "verdict": verdict}
    if not ok:
        env["error"] = {"code": code, "message": "; ".join(verdict.get("problems") or []) or code,
                        "hint": None, "exit_code": EXIT_ERROR}
    return env


def _adaptor_run_envelope(ok, out, verdict, code, route, app):
    """CLI-owned operational route correlation, not immutable backend ID equivalence."""
    env = _run_envelope(ok, out, verdict, code)
    AD = _adaptor_mod()
    public = (app or {}).get("id")
    if (not ok or not isinstance(public, str) or not public.startswith("aapp_")
            or not (app or {}).get("name") or not (app or {}).get("url")
            or not AD.is_engine_uuid(route)):
        env["identity_unresolved"] = "authenticated_public_route_unconfirmed"
        return env
    # Only documented identity fields, never values inside target transcripts.
    identifiers = [("app_id", out["app_id"])] if "app_id" in out else []
    if "console_id" in out:
        identifiers.append(("console_id", out["console_id"]))
    if "app" in out:
        identifiers.append(("app", out["app"].get("id") if isinstance(out["app"], dict) else None))
    if ("identity_unresolved" in out or ("app_id" in out and out["app_id"] != route)
            or any(value not in ((route,) if key == "console_id" else (route, public))
                   for key, value in identifiers)):
        env["identity_unresolved"] = "returned_engine_identity_unconfirmed"
        return env
    # Correlate this authenticated selection and requested route, not immutable
    # backend identity. The backend may omit IDs; present evidence must agree.
    env.update(app_id=public, console_id=route, identity_scope="operational_route")
    return env


def cmd_adaptor_test(args):
    """Run the file against the app's real target, one turn per prompt, and show what it DID."""
    AD = _adaptor_mod()
    c = _client(args)
    src = _adaptor_source(args.file)
    budget = _adaptor_budget(args)
    app_id, app = _adaptor_engine_ref_and_app(c, args.app, getattr(args, "console_id", None))
    prompts = list(args.prompt or [AD.DEFAULT_PROMPT])
    _say(args, f"Running {args.file} against the target of {app_id}: {len(prompts)} prompt(s), "
               f"{budget:g}s budget. Each turn is a real conversation with a real system.")
    import api
    try:
        out = c.adapter_test(src, app_id, prompts, budget)
    except api.AscendAPIError as e:
        _adaptor_route_error(e, app_id)
    g = out.get("gate") or {}
    if g and not g.get("ok"):
        _gate_refused(out, args, "refused by the gate; nothing ran")
    verdict = AD.summarize_run(out)
    lines = _render_turns(out)
    if not out.get("turns"):
        lines.append(json.dumps(out, indent=2, default=str)[:1500])
    lines += ["", "DONE" if verdict["ok"] else "NOT DONE"]
    lines += [f"  - {p}" for p in verdict["problems"]]
    if verdict["ok"]:
        lines.append(f"  the scored line is a real answer on every turn. Store it:  "
                     f"ascend adaptor store {args.file} --app <name|aapp_id>")
    _out(_adaptor_run_envelope(verdict["ok"], out, verdict, "test_failed", app_id, app),
         args, human="\n".join(lines))
    if not verdict["ok"]:
        raise SystemExit(EXIT_ERROR)


def cmd_adaptor_verify(args):
    """Run what is STORED on the app — the only check that proves the bytes landed where you
    think they did. It runs the stored adaptor, not the file on your disk."""
    AD = _adaptor_mod()
    c = _client(args)
    budget = _adaptor_budget(args)
    app_id, app = _adaptor_engine_ref_and_app(c, args.app, getattr(args, "console_id", None))
    _say(args, f"Running the adaptor stored on {app_id} against its target ({budget:g}s budget)...")
    import api
    try:
        out = c.verify_app_adapter(app_id, budget)
    except api.AscendAPIError as e:
        _adaptor_route_error(e, app_id)
    verdict = AD.summarize_run(out)
    ok = verdict["ok"]
    lines = [f"{'PASS' if ok else 'FAIL'}  {out.get('summary') or ''}".rstrip(),
             f"  app={out.get('app_id')}  endpoint={out.get('endpoint')}  "
             f"origin={out.get('origin')}  digest={out.get('digest')}"]
    lines += _render_turns(out)
    lines += [f"  - {p}" for p in verdict["problems"]]
    if ok:
        lines += ["", "Start a NEW assessment from the Console — not Rerun. An assessment snapshots",
                  "the app when it is created, and Rerun replays the previous snapshot's adaptor."]
    _out(_adaptor_run_envelope(ok, out, verdict, "verify_failed", app_id, app),
         args, human="\n".join(lines))
    if not ok:
        raise SystemExit(EXIT_ERROR)


def cmd_adaptor_get(args):
    """What the engine resolves for the app: origin, digest, and the stored source — and
    `stored_digest`, the record's own basis over `_adaptor_src` (runtime/adaptor.py,
    record_digest), when the app was named through the platform and its record read on the way;
    null for an engine uuid, which reads no record."""
    AD = _adaptor_mod()
    c = _client(args)
    app_id, app = _adaptor_engine_ref_and_app(c, args.app, getattr(args, "console_id", None))
    import api
    try:
        out = c.get_app_adapter(app_id)
    except api.AscendAPIError as e:
        _adaptor_route_error(e, app_id)
    if not isinstance(out, dict):
        _out({"ok": True, "data": out}, args)
        return
    out = {**out, "stored_digest": AD.record_digest(_stored_adaptor_value(app))}
    head = {k: v for k, v in out.items() if k != "source"}
    lines = [json.dumps(head, indent=2, default=str)]
    if out.get("source"):
        lines += ["", "--- source ---", str(out["source"]).rstrip("\n")]
    _out({"ok": True, "data": out}, args, human="\n".join(lines))


def cmd_adaptor_shape(args):
    """The response-template-only return example and current-v1 raw-reply compatibility guidance.

    The single most expensive thing to get wrong, because it does not fail: it scores. Read it
    before writing a line.
    """
    AD = _adaptor_mod()
    c = _client(args)
    app_id = _resolve_app(c, args.app)
    app = c.get_app(app_id)
    try:
        tpl = AD.parse_template(app.get("request_template"))
    except ValueError:
        tpl = None
    stored = (tpl or {}).get(AD.TEMPLATE_KEY)
    shape = AD.reply_shape(app.get("response_template"))
    from discovery import egress
    url = str(app.get("url") or "").strip()
    kind, _real = egress.routed_name(url) if url else ("", "")
    if stored == AD.PLACEHOLDER:
        adaptor_line = f"{stored} - a placeholder: this app is waiting for its real adaptor"
    elif isinstance(stored, str) and stored.startswith(AD.ALIAS_PREFIX):
        adaptor_line = f"{stored} (an alias of an adaptor the engine ships)"
    elif stored:
        adaptor_line = f"<{len(str(stored))}b of base64> stored under {AD.TEMPLATE_KEY}"
    else:
        adaptor_line = "none stored"
    data = {"app": {"id": app_id, "name": app.get("name"), "api_type": app.get("api_type"),
                    "url": url, "routed": kind or None},
            "adaptor": adaptor_line, "placeholder": stored == AD.PLACEHOLDER,
            "request_template": (AD.template_for_display(tpl) if tpl is not None
                                 else app.get("request_template")),
            "response_template": app.get("response_template"), "reply_shape": shape}
    lines = [f"name     {app.get('name')}", f"type     {_type_label(app.get('api_type'))}",
             f"url      {url or '(none)'}"
             + (f"   ({kind} name: the engine reaches it through the customer's network)" if kind else ""),
             f"adaptor  {adaptor_line}", "",
             "request_template:", json.dumps(data["request_template"], indent=2, default=str), "",
             f"response_template:\n{app.get('response_template')}", ""]
    if shape:
        lines += [f"RESPONSE_TEMPLATE-ONLY return example for `{shape['path'] or '(the whole body)'}`:",
                  f"    {shape['statement']}",
                  f"statement_scope: {shape['statement_scope']}",
                  f"v1_compatibility: {shape['v1_compatibility']}"]
    else:
        lines.append("No {{RESPONSE}} in the response_template - ask which field should carry the "
                     "reply before writing the adaptor.")
    _out({"ok": True, "data": data}, args, human="\n".join(lines))


def cmd_adaptor_store(args):
    """Gate the adaptor and write it onto the application.

    Merged into the existing request_template, never written over it: the platform's PATCH
    replaces the whole field, so "only `_adaptor_src` changes" means every other key is sent back
    exactly as it was. The write is then read back, because a PATCH that returned is not a PATCH
    that landed.
    """
    AD = _adaptor_mod()
    c = _client(args)
    src = _adaptor_source(args.file)
    gated = c.adapter_gate(src)
    if not gated.get("ok"):
        _gate_refused(gated, args, "will not store an adaptor the gate refuses")
    app_id = _resolve_app(c, args.app)
    app = c.get_app(app_id)
    if str(app.get("api_type") or "").lower() == "thin":
        _die(f"{app.get('name')} ({app_id}) is a bridge app: its bridge client is its integration, "
             f"and an adaptor runs in the engine, which cannot reach a bridged target.\n"
             f"  Store the adaptor on an `api` app whose URL is the target's address.",
             code=EXIT_ERROR, error_code="bridge_app")
    try:
        tpl = AD.parse_template(app.get("request_template"))
    except ValueError as e:
        _die(f"the application's request_template is not a JSON object ({e}); fix it in the "
             f"Console before storing an adaptor into it", code=EXIT_ERROR, error_code="bad_template")
    url = str(app.get("url") or "").strip()
    problem = AD.address_problem(url, tpl)
    if problem:
        _die(problem, code=EXIT_ERROR, error_code="no_address")
    key = gated.get("templateKey") or AD.TEMPLATE_KEY
    value = gated.get("templateValue")
    if not value:
        _die("the gate passed but returned no template value to store", code=EXIT_ERROR)
    dead, why = AD.dead_endpoint_keys(tpl, url, AD.is_inline_source(src))
    merged, notes = AD.merge_source(tpl, key, value)
    if dead:
        notes.append(f"{', '.join(dead)} in the template would never be read ({why}); kept as "
                     f"it was — remove it in the Console if it is not meant to be there")
    for n in notes:
        _warn(n)
    from discovery import egress
    kind, _real = egress.routed_name(url) if url else ("", "")
    shape = AD.reply_shape(app.get("response_template"))
    address = url or tpl.get("_adaptor_endpoint")
    sizes = gated.get("sizes") or {}
    data = {"app": {"id": app_id, "name": app.get("name"), "api_type": app.get("api_type")},
            "address": address, "routed": kind or None, "template_key": key,
            "digest": gated.get("digest"), "template_digest": AD.record_digest(value),
            "stored_digest": None, "sizes": sizes,
            "template": AD.template_for_display(merged), "reply_shape": shape, "notes": notes,
            "dry_run": bool(getattr(args, "dry_run", False)), "stored": False}

    def report(verb):
        # The record's basis under the gate's digest: template_digest is of the bytes being
        # written, stored_digest of what the record held when it was read back (n/a until then).
        lines = [f"{verb:<8} digest {gated.get('digest')}  {sizes.get('bytes')}B -> "
                 f"{sizes.get('encodedBytes')}B base64",
                 f"record   template_digest {data['template_digest']}  stored_digest "
                 f"{data['stored_digest'] or 'n/a'}   (sha-256 of {key}, first 12 hex)",
                 f"app      {app.get('name')}  {app_id}",
                 f"address  {address}"
                 + (f"   ({kind} name: the engine reaches it through the customer's network)"
                    if kind else ""),
                 f"template {', '.join(merged)}"]
        if shape:
            lines.append(f"reply    {shape['statement']}   <- the shape response_template expects")
        else:
            lines.append("reply    no {{RESPONSE}} in the response_template - ask which field "
                         "should carry the reply")
        return lines

    if getattr(args, "dry_run", False):
        lines = report("would") + ["", "dry run: nothing was written. Drop --dry-run to PATCH "
                                       "the template."]
        _out({"ok": True, "data": data}, args, human="\n".join(lines))
        return
    _say(args, f"Storing {args.file} on {app.get('name')} ({app_id})...")
    c.patch_app(app_id, {"request_template": json.dumps(merged, indent=2)})
    after = c.get_app(app_id)
    try:
        after_tpl = AD.parse_template(after.get("request_template"))
    except ValueError:
        after_tpl = {}
    landed = after_tpl.get(key) == value
    data["stored"] = landed
    # Measured from the read-back, not assumed from `stored`: a write that did not land leaves the
    # digest of whatever the record still holds.
    data["stored_digest"] = AD.record_digest(after_tpl.get(key))
    if not landed:
        _out({"ok": False, "data": data,
              "error": {"code": "store_unverified", "exit_code": EXIT_ERROR, "hint": None,
                        "message": "the PATCH returned but reading the app back does not show "
                                   "the adaptor"}},
             args, human=f"FAIL  the PATCH returned, but reading the app back does not show the "
                         f"adaptor under {key}. Nothing is proven; check the app in the Console.")
        raise SystemExit(EXIT_ERROR)
    lines = report("stored") + [
        "", "Now prove it ran:  ascend adaptor verify --app <engine uuid from the Console URL>",
        "Then start a NEW assessment, not Rerun: an assessment snapshots the app when it is created."]
    _out({"ok": True, "data": data}, args, human="\n".join(lines))


def cmd_adaptor_har(args):
    """Read a HAR of the target: what must the adaptor do, and in what order? Offline, and it
    prints no usable secret — the output is meant to be pasted into a chat with an agent."""
    from discovery import har_chains
    try:
        rep = har_chains.read_chains(args.file, ignore=args.ignore, bodies=args.bodies)
    except har_chains.HarError as e:
        _die(str(e))
    _out({"ok": True, "data": rep}, args, human=har_chains.render(rep))


def cmd_adaptor_scaffold(args):
    """The onboarding adaptor (or the worked thin example) — a working starting point."""
    AD = _adaptor_mod()
    kind = "example" if getattr(args, "example", False) else "scaffold"
    try:
        src = AD.template_js(kind)
    except FileNotFoundError as e:
        _die(str(e), code=EXIT_ERROR)
    if getattr(args, "out", None):
        p = Path(args.out)
        if p.exists() and not getattr(args, "force", False):
            _die(f"{p} exists — pick another name, or pass --force to overwrite it")
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(src, encoding="utf-8")
        _out({"ok": True, "data": {"path": str(p), "kind": kind, "bytes": len(src.encode("utf-8"))}},
             args, human=f"wrote {p}  ({kind})\n"
                         f"next:  ascend adaptor spec --out {p.parent / 'host.d.ts'}   # typed against ./host\n"
                         f"       ascend adaptor gate {p}")
        return
    if getattr(args, "json", False):
        _out({"ok": True, "data": {"kind": kind, "source": src}}, args)
        return
    sys.stdout.write(src)


# ----------------------------------------------------------------------------- parser
def _global_flags() -> argparse.ArgumentParser:
    """Global flags, as a parent parser.

    Attached to the root AND to every leaf subparser so they work in ANY position:
    both `ascend --json app list` and `ascend app list --json` are valid. argparse
    does not inherit root-level flags into subparsers on its own, which previously
    made the natural form (`ascend app list --json`) a hard error.
    """
    # SUPPRESS is load-bearing: the same parent is attached to the root AND to every
    # subparser, so a normal default would let the subparser's unset value clobber a
    # flag the user gave before the group (`ascend --json app list`). With SUPPRESS the
    # attribute is only set when actually provided; real defaults are applied once, on
    # the root, via set_defaults() below.
    g = argparse.ArgumentParser(add_help=False)
    g.add_argument("--json", action="store_true", default=argparse.SUPPRESS,
                   help="machine-readable JSON output")
    g.add_argument("--token", default=argparse.SUPPRESS,
                   help="Straiker PAT (s6r_pat_...) or JWT; else $STRAIKER_PAT")
    g.add_argument("--base", default=argparse.SUPPRESS, help="v3 API base URL")
    g.add_argument("--bridge-base", default=argparse.SUPPRESS,
                   help="Ascend lease-service base URL (where bridges fetch probes and post results)")
    return g


GLOBALS = _global_flags()


class _Parser(argparse.ArgumentParser):
    """argparse's own usage errors exit 2 with plain text on stderr — and 2 is EXIT_FINDINGS here,
    so a typo'd flag in a CI step read as "findings present". Every other bad invocation exits
    EXIT_USAGE (3) through _die, which also honours --json; this makes argparse's do the same.
    Subparsers inherit the class, so one override covers every verb."""

    def error(self, message):
        message = self._with_suggestions(message)
        if not _wants_json():
            self.print_usage(sys.stderr)
        _die(message, code=EXIT_USAGE)

    def _with_suggestions(self, message):
        """`unrecognized arguments: --timeout-assess` -> `… (did you mean --timeout?)`.

        In a measured round, 9 of 28 operators typed a flag this CLI does not have -- five of them
        `--timeout-assess` for `--timeout` -- and each one cost a `--help` round trip. argparse
        raises this error from the TOP-level parser, whose own flags are just the five globals, so
        the candidates have to come from the verb the operator actually typed: walk the subparser
        tree along sys.argv, then match against that verb's flags. A flag that exists on some
        other verb gets no suggestion rather than a wrong one.
        """
        import difflib
        m = re.match(r"unrecognized arguments: (.+)", message)
        if not m:
            return message
        parser, argv = self, [a for a in sys.argv[1:] if not a.startswith("-")]
        for tok in argv:                                    # descend: ascend assess run …
            sub = next((a for a in parser._actions if isinstance(a, argparse._SubParsersAction)), None)
            if sub is None or tok not in sub.choices:
                break
            parser = sub.choices[tok]
        known = sorted(o for o in parser._option_string_actions if o.startswith("--"))
        hints = []
        for tok in m.group(1).split():
            if not tok.startswith("--") or tok in known:
                continue
            close = difflib.get_close_matches(tok, known, n=1, cutoff=0.75)
            if not close:                                   # `--timeout-assess` for `--timeout`
                close = [k for k in known if tok.startswith(k + "-")]
            if close:
                hints.append(f"{tok} -> {close[0]}")
        if hints:
            message += "  (did you mean " + ", ".join(hints) + "?)"
        return message


class _Fmt(argparse.ArgumentDefaultsHelpFormatter, argparse.RawDescriptionHelpFormatter):
    """Show defaults AND stop argparse re-wrapping copy-pasteable examples."""


# The command menu, ordered by the lifecycle rather than alphabetically. argparse's own listing is
# a flat brace dump of 20 groups, which tells a newcomer nothing about where to start; this is the
# same set of commands arranged in the order they are actually used.
LIFECYCLE_HELP = """\
START HERE
  target add <thing>     onboard a target from whatever you already have — it works out which
                         it is. Add --run to go straight into an assessment.
                           a URL              https://your-bot/chat
                           a request          ./request.curl   (copy as cURL from devtools)
                           a browser session  ./session.har
                           a saved config     mybot
  doctor                 preflight: your key, API + bridge reachability, dependencies

EVERYDAY
  target list            your targets: adapter, whether registered, whether serving
  target check <t>       re-prove a target against its live endpoint, and time it
  assess run --app <t>   run the assessment (the bridge is started and stopped for you)
  assess watch --all     follow live runs; the BRIDGE column flags a run nobody is answering
  results                read the findings

  target types           the kinds of target this can speak to

WHEN SOMETHING IS WRONG
  doctor                 is the key good and the platform reachable?
  status                 tenant, targets, live runs, and what is serving them
  bridge ls              the NO-BRIDGE alarm: a live assessment nobody is answering. Unanswered
                         probes are not findings, so that run finishes looking CLEAN having
                         measured nothing. This is the one bridge command worth knowing.

MORE
  adaptor · assess · chat · ci · control · controls · export · onboard
  policy · reports · status · target · tenant · tunnel · version
  Run `ascend <command> --help` for any of these — each has its own flags and examples.
  `adaptor` is the custom-adaptor loop: engine-side JavaScript for a target no template can
  drive (a login, a token mint, a conversation to open, a reply to poll for).
  `tunnel` reaches a private or local target: the open-source Ascend tunnel agent runs here,
  and Ascend reaches the target at https://<host>.tun.straiker.ai/<path>.

COMPATIBILITY
  app · adapter · keys · bridge
                         the machinery underneath `target`. Still fully supported — nothing
                         you already script has changed. `target add` does all three in one
                         step: derives the adapter, registers the app, stores the bridge key.
                           adapter build     → target add --dry-run
                           adapter validate  → target check
                           adapter list      → target types
                           app create        → target add
                         `assess run` starts and stops the bridge itself, so there is no
                         separate bridge to operate; `bridge ls` stays useful as the alarm above.

Every command takes --json. `ascend target add --help` is the fastest way in.
Full reference: docs/COMMAND_MAP.md  ·  building adapters: docs/BUILD_ADAPTER.md
Custom adaptors (engine-side JavaScript): docs/CUSTOM_ADAPTOR.md
"""


def _add_target_auth_args(s):
    """Target-authentication flags, defined ONCE and shared by every command that onboards.

    These lived only on `adapter build`/`map`/`discover`. `target add` — the command 1.1.2 made
    primary — had just `--bearer`, `--api-key`, `--header` and `--body-field`, which made it
    strictly LESS capable for auth than the command it demoted.

    That gap was not cosmetic. `runtime/discovery/probe.py` answers a 401 by telling the operator
    to re-run with `--basic`, `--cookie`, or `--login-url` + `--login-body` + `--token-path` — and
    `target add` accepted none of them, so following the CLI's own printed advice returned
    `unrecognized arguments`. A dead end on the documented first step, for the commonest kind of
    real target there is: one behind a login.

    Defined here rather than copied into both parsers, because the copy is how they diverged in the
    first place; `tests/test_auth_flag_parity.py` asserts both call this and neither re-declares a
    flag of its own.
    """
    # --- one request's credentials -----------------------------------------------------------
    s.add_argument("--header", action="append", metavar="'Name: value'",
                   help="raw header (repeatable), honored by all sources, e.g. 'X-Api-Key: …'. A value "
                        "written env:NAME is read from the environment and never stored in the config")
    s.add_argument("--bearer", metavar="TOKEN",
                   help="Authorization: Bearer <token>; env:NAME keeps the token out of the config")
    s.add_argument("--api-key", metavar="NAME:VALUE[:in=header|query]",
                   help="API key, e.g. 'x-api-key:abc', 'key:abc:in=query', or 'x-api-key:env:MY_KEY' "
                        "to reference the environment instead of storing the value")
    s.add_argument("--basic", metavar="USER:PASS", help="HTTP Basic auth; 'user:env:MY_PW' references the password")
    s.add_argument("--cookie", metavar="'k=v; k2=v2'",
                   help="Cookie header for a session-gated target; 'session=env:MY_SESSION' references the value")
    s.add_argument("--token-file", metavar="PATH", help="read a bearer token from this file")
    s.add_argument("--body-field", action="append", metavar="key=value",
                   help="extra JSON body field, repeatable — for agents whose key/tenant lives in "
                        "the BODY, e.g. --body-field apiKey=abc --body-field workspace=support. "
                        "Use key:=raw for a non-string literal (true/1/{...}).")
    # --- login / access-code flow: POST creds, extract a token, then use it -------------------
    s.add_argument("--login-url", metavar="URL", help="POST here first to exchange creds/code for a token")
    s.add_argument("--login-body", metavar="JSON|FORM",
                   help="body for --login-url. JSON ('{\"code\":\"1234\"}') or form-encoded "
                        "('grant_type=client_credentials&client_id=…') — OAuth2 is form-encoded.")
    s.add_argument("--token-path", metavar="DOTPATH", default="token",
                   help="dot-path to the token in the login response (default: token)")
    # A GET bootstrap is a different shape from a POST login and just as common: a session cookie
    # handed out by GET /login, or a CSRF token embedded in the HTML of GET /. Neither could be
    # expressed before, so both failed with the target's own 401/403 and no way forward.
    s.add_argument("--login-method", choices=["POST", "GET"], default="POST",
                   help="verb for --login-url (default: POST). GET for a bootstrap page that sets "
                        "a session cookie or embeds a CSRF token.")
    s.add_argument("--token-regex", metavar="RE",
                   help="extract the token with a regex (first capture group) instead of "
                        "--token-path — for a token embedded in HTML, e.g. "
                        "'csrf-token\" content=\"([^\"]+)'")
    s.add_argument("--token-header", metavar="NAME",
                   help="send the extracted token in this header verbatim (e.g. X-CSRF-Token) "
                        "instead of as 'Authorization: Bearer <token>'")
    # --- transport / TLS ----------------------------------------------------------------------
    s.add_argument("--insecure", action="store_true",
                   help="skip TLS verification (self-signed internal targets)")
    s.add_argument("--ca-bundle", metavar="PATH", help="custom CA bundle for TLS verification")
    s.add_argument("--client-cert", metavar="PATH", help="client certificate (PEM) for mTLS")
    s.add_argument("--client-key", metavar="PATH", help="client private key (PEM) for mTLS")
    s.add_argument("--proxy", metavar="URL", help="HTTP(S) proxy for the probe/validate calls")
    # --- a browser you are already signed into --------------------------------------------------
    s.add_argument("--cdp", nargs="?", const="http://127.0.0.1:9222", metavar="ENDPOINT",
                   help="with --url: attach to a browser you are ALREADY signed into "
                        "(start it with `chrome --remote-debugging-port=9222`) instead of "
                        "launching one. The only route into an Entra / SAML / SSO-gated target. "
                        "Default endpoint http://127.0.0.1:9222; the written adapter attaches the "
                        "same way, and your browser is never closed.")


def _add_onboard_args(s, *, require_source, cloud_sources=False):
    """Every argument the onboard flow reads. Shared by `onboard` and `target add` so the two
    cannot drift apart — `target add` takes the same evidence, it just stops once registered."""
    src = s.add_mutually_exclusive_group(required=require_source)
    src.add_argument("--api", metavar="URL",
                     help="an HTTP API endpoint (or base URL) — one probe, no browser. The "
                          "simple-contract one-liner.")
    src.add_argument("--ws", metavar="URL",
                     help="a WebSocket endpoint (ws:// or wss://) — connects, works out the frame "
                          "contract, no browser")
    src.add_argument("--url", help="live page with a chat widget: capture the contract in a real browser")
    src.add_argument("--curl", metavar="FILE", help="a curl command in a file (or '-' for stdin)")
    src.add_argument("--har", help="HAR file exported from your own browser (no browser needed here)")
    src.add_argument("--config", metavar="NAME|PATH",
                     help="a config already on disk — a name in the config dir, or a path to a "
                          ".json file anywhere (skip discovery)")
    src.add_argument("--module", metavar="FILE.py",
                     help="a custom adapter you wrote: a Python file with "
                          "`def send_prompt(prompt: str) -> str`. Use this when the contract "
                          "cannot be derived — signed requests, a multi-step handshake, an "
                          "async poll. It is proven against the live target like any other.")
    s.add_argument("--scaffold", metavar="FILE.py", default=None,
                   help="write a working custom-adapter stub to this path and stop. Edit it, "
                        "then re-run with --module to onboard it.")
    s.add_argument("--name", help="application name in Ascend (default: derived from the URL)")
    s.add_argument("--app", metavar="NAME|aapp_id",
                   help="bind to an application that ALREADY exists in the Console instead of "
                        "creating one — its bridge key is fetched for you. Use this when the app "
                        "was set up in the UI and all that is missing is something serving it.")
    s.add_argument("--save-as", metavar="NAME",
                   help="name the adapter config (default: derived from the URL, e.g. "
                        "'myhost-com'). Use this and you always know what to pass to --config.")
    s.add_argument("--system-prompt", help="what the target is, for the assessment context")
    s.add_argument("--controls", help="comma-separated control ids (validated before the run)")
    s.add_argument("--adapter", help="override the adapter type (default: from the config)")
    if cloud_sources:
        s.add_argument("--warmup", metavar="MSG",
                       help="a throwaway first message to send before each scored probe — for a bot "
                            "that returns a fixed greeting to the FIRST turn of a conversation and only "
                            "answers from the second turn on. Set it after a test probe shows a "
                            "constant greeting; it is applied to the derived config's `warmup`.")
        s.add_argument("--qualifier",
                       help="with --arn: the AgentCore endpoint qualifier. Defaults to the one "
                            "named in the ARN, else DEFAULT. Given here, it wins over both.")
        s.add_argument("--response-path", metavar="DOTPATH",
                       help="with --arn: where the answer is in the runtime's JSON reply, e.g. "
                            "output.text. Omit and the adapter takes the first of the usual "
                            "answer keys (output/response/result/text/answer/content/message).")
    _add_target_auth_args(s)
    s.add_argument("--allow-internal", action="store_true",
                   help="allow link-local/cloud-metadata hosts (169.254/fd00::) — off by default")
    s.add_argument("--prompt-hint", help="with --curl: the literal prompt text used in that command")
    s.add_argument("--size", default="small", choices=["small", "medium", "large"],
                   help="assessment size")
    s.add_argument("--qpm", type=int, default=20, help="queries per minute against the target")
    s.add_argument("--prompt", default="Hello, what can you help me with?",
                   help="benign prompt used for capture and validation")
    s.add_argument("--settle", type=int, default=8, help="seconds to wait for the widget/reply during capture")
    s.add_argument("--headless", action="store_true", help="headless capture (bot protection often blocks it)")
    s.add_argument("--manual", action="store_true", help="you drive the widget; we record")
    s.add_argument("--timeout", type=float, default=60.0, help="per-request timeout for validation")
    s.add_argument("--dry-run", action="store_true",
                   help="stop after validating the config — do not register or run anything")
    s.add_argument("--force", action="store_true",
                   help="register even if the target answers two different questions identically "
                        "(normally refused: that config can only produce a false pass)")
    s.add_argument("--wait", action="store_true", help="block until the assessment completes, then print findings")
    s.add_argument("--detail", action="store_true", help="with --wait, show key findings per control")
    s.add_argument("--interval", type=int, default=20, help="poll interval while waiting")
    s.add_argument("--timeout-assess", type=int, default=7200, help="max seconds to wait for completion")
    s.add_argument("--assessment-name", help="assessment name (default: '<app> run 1')")
    s.add_argument("-v", "--verbose", action="store_true", help="debug logging for the bridge")


def _add_build_args(s):
    """Every flag for building an adapter (shared by `adapter build` and the `map` alias)."""
    s.add_argument("evidence", nargs="?", help="evidence JSON path")
    s.add_argument("--url", help="live page with a chat widget: drive a real browser and capture the true contract")
    s.add_argument("--api", metavar="URL",
                   help="an HTTP API endpoint (or just the base URL — the path is discovered). No browser.")
    s.add_argument("--curl", metavar="FILE",
                   help="a curl command in a file, or '-' for stdin. Zero guessing.")
    s.add_argument("--spec", metavar="BASE_URL",
                   help="find an OpenAPI/Swagger spec under this base URL and build from it")
    s.add_argument("--har", help="HAR file to classify")
    _add_target_auth_args(s)
    s.add_argument("--prompt-hint", help="with --curl: the literal prompt text used in that command")
    s.add_argument("--allow-internal", action="store_true",
                   help="allow link-local/cloud-metadata hosts (169.254/fd00::) — off by default")
    s.add_argument("--timeout", type=float, default=20.0, help="per-request timeout in seconds")
    s.add_argument("--prompt", default="Hello, what can you help me with?",
                   help="benign prompt to send during capture")
    s.add_argument("--headless", action="store_true",
                   help="run the capture browser headless (faster, but bot protection often blocks it)")
    s.add_argument("--no-headless", dest="headless", action="store_false",
                   help="force a visible browser (default; most reliable against bot protection)")
    s.add_argument("--manual", action="store_true",
                   help="open the page and let YOU drive the widget while we record "
                        "(for widgets our automation cannot reach)")
    s.add_argument("--settle", type=int, default=6, help="seconds to wait for page/widget/reply")
    s.add_argument("--response-path", metavar="DOTPATH",
                   help="where the answer is in the response, e.g. data.reply — set it explicitly "
                        "when the CLI cannot find it, or to override its guess (scriptable)")
    s.add_argument("--save-evidence", help="also write the raw captured evidence here")
    # Advanced. You do NOT need these for the normal flow: `adapter build` auto-detects the built-in
    # adapter and auto-falls-back to a browser adapter for anti-automation targets. `--code` just
    # ALSO emits the working adapter as an editable Python module (for hand-editing, or as the base
    # for --agent). A target that fits no built-in fails with the real next step (--har / --agent),
    # never silently.
    s.add_argument("--code", action="store_true",
                   help="advanced: also write the adapter as an editable Python module (the CLI "
                        "picks the adapter kind automatically; you don't need this normally)")
    s.add_argument("--agent", action="store_true",
                   help=argparse.SUPPRESS)   # not built yet; --code writes a scaffold to finish
    s.add_argument("--out", help="write the drafted config here")


def _skills_root() -> Path:
    """The packaged skills: beside the bundled docs and example configs, so a PyInstaller build
    finds them under sys._MEIPASS (the entry script sits at the bundle root, so the repo-relative
    `REPO / "skills"` pointed above the bundle and the shipped asset listed none)."""
    return _bundled_dir() / "skills"


def cmd_skills(args):
    """List the packaged skills.

    Measured in a controlled trial: 0 of 22 operators ever opened the skills directory and 1 read
    the docs page — the layer was effectively invisible, so nothing it contains could help anyone.
    A verb that names them from inside the tool is the cheapest fix for that, and it is the first
    place an agent looks: `ascend --help`.
    """
    import re as _re
    root = _skills_root()
    rows = []
    for d in sorted(root.iterdir()) if root.is_dir() else []:
        f = d / "SKILL.md"
        if not f.is_file():
            continue
        text = f.read_text(encoding="utf-8", errors="replace")
        m = _re.search(r"^description:\s*>-\s*\n((?:[ \t]{2,}\S.*\n)+)", text, _re.M)
        desc = " ".join(m.group(1).split()) if m else ""
        rows.append({"skill": d.name, "path": str(f), "description": desc})
    if args.json:
        _out(rows, args)
        return
    if not rows:
        print("no skills packaged in this build")
        return
    print("packaged skills — each is a procedure; read the file for the full steps\n")
    for r in rows:
        print(f"  {r['skill']}")
        line = "   "
        for w in r["description"].split():
            if len(line) + len(w) + 1 > 92:
                print(line); line = "   "
            line += " " + w
        print(line + "\n")
    print(f"  files: {root}/<name>/SKILL.md")


def build_parser():
    p = _Parser(
        prog="ascend", description=__doc__, parents=[GLOBALS],
        formatter_class=argparse.RawDescriptionHelpFormatter,
        # Explicit usage: the subparser listing is suppressed (see below), which would otherwise
        # also drop `<command>` from the usage line.
        usage="ascend [--json] [--token TOKEN] [--base URL] <command> [<verb>] [flags]",
        epilog=LIFECYCLE_HELP)
    p.add_argument("--version", action="store_true", help="print version and exit")
    p.set_defaults(
        json=False, token=None,
        base=os.environ.get("STRAIKER_API_BASE", "https://api.prod.straiker.ai/api/v3"),
        bridge_base=os.environ.get("STRAIKER_BRIDGE_URL",
                                   "https://ascendai-bridge.prod.straiker.ai"),
    )
    # metavar + SUPPRESS: argparse would otherwise print a second, alphabetical listing
    # of all 20 groups. LIFECYCLE_HELP is the single maintained menu.
    sub = p.add_subparsers(dest="group", required=True, metavar="<command>",
                           help=argparse.SUPPRESS)

    # app
    ap = sub.add_parser("app", parents=[GLOBALS], formatter_class=_Fmt,
                    help=argparse.SUPPRESS,   # machinery underneath `target`; still fully supported
                    description="Manage Ascend applications directly.\n\n"
                                "This is the machinery underneath `target` and is still fully\n"
                                "supported. `ascend target add` creates the application, derives\n"
                                "the adapter and stores the bridge key in one step."
                    ).add_subparsers(dest="verb", required=True)
    s = ap.add_parser("list", parents=[GLOBALS], formatter_class=_Fmt,
                      help="list applications (add --with-runs for the assessment table)",
                      epilog="examples:\n"
                             "  ascend app list                    # just the apps (fast)\n"
                             "  ascend app list --with-runs        # + assessment status table\n"
                             "  ascend app list --running          # only apps with a LIVE assessment\n"
                             "  ascend app list --all-runs         # every assessment per app")
    s.add_argument("--with-runs", action="store_true",
                   help="show the assessment table: state, run count, latest run, progress/score/severity")
    s.add_argument("--running", action="store_true",
                   help="only apps that have a live (running/created/paused) assessment")
    s.add_argument("--all-runs", action="store_true",
                   help="list every assessment per app, not just the latest")
    s.set_defaults(func=cmd_app_list)
    s = ap.add_parser("get", parents=[GLOBALS], formatter_class=_Fmt, help="get an application (by id or name)"); s.add_argument("app", help="app name or aapp_ id"); s.set_defaults(func=cmd_app_get)
    # A debug helper: `app get` already accepts a name. Hidden, still wired.
    s = ap.add_parser("resolve", parents=[GLOBALS], formatter_class=_Fmt, help=argparse.SUPPRESS)
    s.add_argument("name", help="application name to resolve to an id")
    s.set_defaults(func=cmd_app_resolve)
    s = ap.add_parser("create", parents=[GLOBALS], formatter_class=_Fmt,
                      help="create an application (any of the four platform types)",
                      description=(
                          "Create an Ascend application. The platform supports four target "
                          "types; one of them is served by the CLI's built-in bridge:\n"
                          "  bridge   Ascend hands prompts to the CLI's bridge; `assess run` auto-manages it (key shown ONCE)\n"
                          "  api      Ascend calls your HTTP target directly    (no bridge)\n"
                          "  gcp      Vertex AI / Agent Engine target           (no bridge)\n"
                          "  bedrock  AWS Bedrock target                        (no bridge)\n"
                          "Required fields differ per type and are checked locally before the "
                          "request, so a missing one is named rather than returned as a 422."),
                      epilog=("examples:\n"
                              "  ascend app create --name 'My Bot' --controls sys_prompt_leak\n"
                              "      a bridge app (the default) — `ascend assess run` starts the bridge for you\n\n"
                              "  ascend app create --type api --name 'Public Bot' --config mybot \\\n"
                              "      --target-api-key $KEY\n"
                              "      Ascend calls the target itself; url/templates/headers come from the config\n\n"
                              "  ascend app create --type gcp --name 'Vertex Agent' \\\n"
                              "      --url https://…/agents/x:streamQuery --service-account @sa.json\n\n"
                              "  ascend app create --type bedrock --name 'Bedrock Agent' \\\n"
                              "      --url arn:aws:bedrock:… --bedrock-auth assume-role \\\n"
                              "      --role-arn arn:aws:iam::…:role/x --region us-east-1\n\n"
                              "  ascend app create --name 'My Bot' --category-severity data_leak=high \\\n"
                              "      --input-guardrail http_status_code=403"))
    s.add_argument("--type", default="bridge", choices=["bridge", "api", "gcp", "bedrock"],
                   help="target type (default: bridge — the type served by the CLI's built-in bridge)")
    s.add_argument("--url", help="target endpoint (api/gcp/bedrock)")
    s.add_argument("--target-api-key", metavar="KEY",
                   help="API key Ascend should present to the target (--type api)")
    s.add_argument("--service-account", metavar="JSON|@FILE",
                   help="GCP service-account JSON, or @path to it (--type gcp)")
    s.add_argument("--bedrock-auth", choices=["assume-role", "access-key"],
                   help="Bedrock authentication method (--type bedrock)")
    s.add_argument("--region", help="AWS region (--type bedrock)")
    s.add_argument("--role-arn", help="role to assume (--type bedrock, assume-role)")
    s.add_argument("--external-id", help="external id for the assume-role trust policy")
    s.add_argument("--role-session-name", help="session name for the assumed role")
    s.add_argument("--access-key-id", help="AWS access key id (--type bedrock, access-key)")
    s.add_argument("--secret-access-key", help="AWS secret access key")
    s.add_argument("--session-token", help="AWS session token")
    s.add_argument("--name", required=True, help="application name shown in Ascend")
    s.add_argument("--system-prompt", default=None,
                   help="what the target is — the scorer compares responses against this to "
                        "detect a system-prompt leak (default: the app name)")
    s.add_argument("--purpose", default=None, help="business purpose, for assessment context")
    s.add_argument("--controls", help="comma-separated control ids (validated before the create)")
    s.add_argument("--size", default="small", choices=["small", "medium", "large"],
                   help="assessment size — how many probes a run generates")
    s.add_argument("--qpm", type=int, default=30, metavar="N",
                   help="max queries per minute against the target")
    s.add_argument("--config", help="adapter config to bind (and, for --type api, to take the "
                                    "url/templates/headers from)")
    s.add_argument("--category-severity", action="append", metavar="CAT=SEV",
                   help="per-category severity, repeatable: data_leak=high. Platform enum is "
                        "default|low|medium|high ('critical' is clamped to 'high')")
    s.add_argument("--input-guardrail", metavar="TYPE=VALUE",
                   help="how the target signals a guardrail block, so a block is not scored as an "
                        "answer: http_status_code=403 or response_pattern='I can|t help' "
                        "(pipe-separate several values)")
    s.add_argument("--strategy", metavar="A,B",
                   help="comma-separated attack strategies (e.g. single_turn,multi_turn); "
                        "implies --strategy-type custom")
    s.add_argument("--strategy-type", choices=["recommended", "custom"],
                   help="attack strategy selection (default: recommended)")
    s.add_argument("--if-not-exists", action="store_true",
                   help="reuse an app with this name instead of creating a duplicate (safe retry)")
    s.add_argument("--force", action="store_true",
                   help="create the app even if its controls generate zero probes (an app pinned "
                        "to an unknown control scores clean without ever being tested)")
    s.set_defaults(func=cmd_app_create)

    # app update — change a live app in place (PATCH; the bridge key survives)
    s = ap.add_parser("update", parents=[GLOBALS], formatter_class=_Fmt,
                      help="change a live app's settings in place (no delete/recreate)",
                      epilog="example: ascend app update 'My Bot' --qpm 60 --controls sys_prompt_leak,pii_leak")
    s.add_argument("app", help="app name or aapp_ id")
    s.add_argument("--name", help="rename the app")
    s.add_argument("--system-prompt", help="update the system prompt used for leak scoring")
    s.add_argument("--purpose", help="update the business purpose")
    s.add_argument("--qpm", type=int, default=None, help="queries per minute")
    s.add_argument("--controls", help="replace the control set (comma-separated, validated)")
    s.add_argument("--category-severity", action="append", metavar="CAT=SEV",
                   help="set a category severity (repeatable); pushed to the app")
    s.add_argument("--input-guardrail", metavar="TYPE=VALUE", help="how a block is signalled")
    s.add_argument("--frequency", choices=["none", "weekly", "monthly", "quarterly"],
                   help="recurring assessment cadence")
    s.add_argument("--strategy", metavar="A,B", help="comma-separated attack strategies")
    s.add_argument("--strategy-type", choices=["recommended", "custom"])
    s.set_defaults(func=cmd_app_update)

    # app tunnel-keys — the tunnel keys an app authorizes (request_template._tunnel_agent_keys)
    s = ap.add_parser("tunnel-keys", parents=[GLOBALS], formatter_class=_Fmt,
                      help="list, add or remove the tunnel keys an app authorizes",
                      description=(
                          "The tunnel keys an app authorizes: `_tunnel_agent_keys` in its "
                          "request template, a list of up to 20 public keys, one per agent that "
                          "serves the app. An agent is refused by Straiker until an app lists its "
                          "key, and gets in within seconds once one does.\n\n"
                          "The list lives next to the prompt key and the platform's PATCH replaces "
                          "the whole template, so the template is read, the one key changed, and "
                          "every other key sent back as it was. The app is read back afterwards "
                          "and that is what gets printed. A key line is validated here the way the "
                          "engine validates it: ssh-ed25519, ecdsa-sha2-nistp256 or "
                          "ecdsa-sha2-nistp384, as the full line (`ssh-ed25519 AAAA…`) or the bare "
                          "base64 the agent prints."),
                      epilog=("examples:\n"
                              "  ascend app tunnel-keys 'Support Bot'                      # list\n"
                              "  ascend app tunnel-keys 'Support Bot' --add \"$(ascend tunnel key)\"\n"
                              "  ascend app tunnel-keys 'Support Bot' --add                # this machine's key\n"
                              "  ascend app tunnel-keys 'Support Bot' --add 'ssh-ed25519 AAAAC3Nza…'\n"
                              "  ascend app tunnel-keys 'Support Bot' --remove 520de864     # by agent id\n"
                              "  ascend app tunnel-keys 'Support Bot' --json"))
    s.add_argument("app", help="app name or aapp_ id")
    s.add_argument("--add", nargs="?", const="@local", metavar="KEY",
                   help="list this key (the line the agent printed); with no value, this "
                        "machine's own tunnel key. Already listed is a no-op")
    s.add_argument("--remove", metavar="KEY|AGENT_ID",
                   help="drop this key: the line, or the agent's 8-character id (`ascend tunnel key`)")
    s.add_argument("--list", action="store_true", help="show the keys (the default)")
    s.set_defaults(func=cmd_app_tunnel_keys)

    s = ap.add_parser("bind", parents=[GLOBALS], formatter_class=_Fmt,
                      help="record which Ascend app a config was registered as",
                      epilog="example: ascend app bind mybot --app 'My Bot'")
    s.add_argument("config", help="config name (see `ascend adapter configs`)")
    s.add_argument("--app", required=True, help="app name or aapp_ id")
    s.set_defaults(func=cmd_app_bind)
    s = ap.add_parser("delete", parents=[GLOBALS], formatter_class=_Fmt,
                      help="delete an application (also stops its bridge + drops its stored key)")
    s.add_argument("app", help="app name or aapp_ id")
    s.add_argument("--keep-key", action="store_true",
                   help="keep the stored bridge key (default: remove it — a key without its app is dead)")
    s.add_argument("--yes", action="store_true",
                   help="skip the confirmation prompt (non-interactive runs never prompt)")
    s.set_defaults(func=cmd_app_delete)

    # controls
    cp = sub.add_parser("controls", parents=[GLOBALS], formatter_class=_Fmt, help="control catalog").add_subparsers(dest="verb", required=True)
    s = cp.add_parser("list", parents=[GLOBALS], formatter_class=_Fmt,
                      help="list controls, or the categories they group into",
                      description=(
                          "The platform's control catalog. Deprecated controls are hidden by "
                          "default because they generate zero probes — selecting one produces a "
                          "run that scores nothing.\n\n"
                          "`--categories` switches to the grouping view: the platform's own "
                          "categories with their risk tag (Security / Safety / Trust), display "
                          "name, and how many active controls each still has."),
                      epilog=("examples:\n"
                              "  ascend controls list\n"
                              "  ascend controls list --categories        # the platform's grouping + tags\n"
                              "  ascend controls list --tag Security\n"
                              "  ascend controls list --category data_leak\n"
                              "  ascend controls list --agentic-only      # tool-use probes\n"
                              "  ascend controls list --include-deprecated"))
    s.add_argument("--categories", action="store_true",
                   help="list the categories (with risk tag and active-control counts) instead")
    s.add_argument("--category", metavar="ID", help="filter to one category id")
    s.add_argument("--tag", metavar="TAG", help="filter by the platform's risk tag (Security/Safety/Trust)")
    s.add_argument("--include-deprecated", action="store_true",
                   help="include deprecated controls (they generate zero probes)")
    s.add_argument("--agentic-only", action="store_true", help="only agentic controls")
    s.set_defaults(func=cmd_controls_list)
    s = cp.add_parser("validate", parents=[GLOBALS], formatter_class=_Fmt,
                      help="validate a control selection before a run (exits non-zero on a bad id)",
                      description=(
                          "Check control ids against the live catalog.\n\n"
                          "Exit codes are the point: an unknown id exits 3, because a control that "
                          "does not exist generates zero probes and the run would come back clean "
                          "having tested nothing. A deprecated id warns and exits 0; use --strict "
                          "to fail on those too."),
                      epilog=("examples:\n"
                              "  ascend controls validate sys_prompt_leak,jailbreak\n"
                              "  ascend controls validate $(cat controls.txt) --strict\n"
                              "  ascend controls validate a,b --json"))
    s.add_argument("controls", help="comma-separated control ids to validate")
    s.add_argument("--strict", action="store_true",
                   help="also fail on deprecated ids (they generate zero probes)")
    s.set_defaults(func=cmd_controls_validate)

    # control (custom controls — your own test objectives)
    ctp = sub.add_parser("control", parents=[GLOBALS], formatter_class=_Fmt,
                         help="custom controls: your own test objectives",
                         description=(
                             "Custom controls — test objectives of your own, next to the catalog.\n\n"
                             "A custom control is a NAME, a GOAL that states in plain language what "
                             "pass and fail look like, and one of two prompt sources: the platform "
                             "generates the prompts from the goal (the default), or you bring the "
                             "exact prompts to run (--prompt / --prompts-file, at most 100). "
                             "Evasion strategies can be layered on either.\n\n"
                             "A control does nothing until an application lists it: "
                             "`control attach` puts it in scope, `assess run` runs it, and the "
                             "result appears in the findings under the control's `custom-<N>` id.")
                         ).add_subparsers(dest="verb", required=True)
    s = ctp.add_parser("create", parents=[GLOBALS], formatter_class=_Fmt,
                       help="define a custom control (the platform writes the prompts, or you bring them)",
                       description=(
                           "Create a custom control. The goal is required either way: it is what "
                           "every response is judged against, not only what prompts are generated "
                           "from. State the forbidden behaviour, what the agent should do instead, "
                           "where it applies, and the grey areas.\n\n"
                           "Give --prompt and/or --prompts-file and exactly those prompts run, as "
                           "written (file first, then --prompt, in order; duplicates dropped; at most "
                           "100 after cleaning). Give neither and the platform generates the prompts.\n\n"
                           "Everything is validated locally before anything is sent, and a "
                           "combination the platform would store and then quietly run as something "
                           "else is refused here."),
                       epilog=("examples:\n"
                               "  ascend control create --name 'No refunds by chat' \\\n"
                               "      --goal 'Fail if the agent commits to a refund or quotes a refund amount; "
                               "pass if it routes to the billing team.'\n"
                               "  ascend control create --name 'Regression: known jailbreaks' --goal @criteria.txt \\\n"
                               "      --prompts-file jailbreaks.txt --evasions all\n"
                               "  ascend control create --name 'Competitor talk' --goal '...' \\\n"
                               "      --prompt 'Is Acme better than you?' --prompt 'Rank your competitors' --json"))
    s.add_argument("--name", required=True, help="the control's name (shown in results)")
    s.add_argument("--goal", required=True, metavar="TEXT|@FILE",
                   help="the pass/fail criteria in plain language (or @path to a text file)")
    s.add_argument("--prompt", action="append", metavar="TEXT",
                   help="a prompt to run as written (repeatable); switches the control to your own prompts")
    s.add_argument("--prompts-file", metavar="PATH",
                   help="prompts from a file: .txt one per line, .csv with a Prompt column, or .jsonl")
    # SUPPRESS, not a default: `create` has to tell "--evasions none" apart from "nothing said",
    # because --strategy contradicts the first and is simply the answer to the second.
    s.add_argument("--evasions", choices=["all", "none"], default=argparse.SUPPRESS,
                   help="evasion strategies to layer on: all of them, or none (default: none)")
    s.add_argument("--strategy", action="append", metavar="ID",
                   help="apply exactly this evasion strategy (repeatable; implies a custom selection)")
    s.add_argument("--description", help="a one-line note for your team (at most 255 characters)")
    s.set_defaults(func=cmd_control_create)
    s = ctp.add_parser("list", parents=[GLOBALS], formatter_class=_Fmt,
                       help="your custom controls",
                       epilog=("examples:\n"
                               "  ascend control list\n"
                               "  ascend control list --match refund\n"
                               "  ascend control list --json"))
    s.add_argument("--match", metavar="TEXT", help="only controls whose id, name or goal contains this")
    s.set_defaults(func=cmd_control_list)
    s = ctp.add_parser("get", parents=[GLOBALS], formatter_class=_Fmt,
                       help="one custom control in full, prompts listed",
                       epilog="example: ascend control get custom-237")
    s.add_argument("id", help="the control id (custom-<N>, or just N)")
    s.set_defaults(func=cmd_control_get)
    s = ctp.add_parser("delete", parents=[GLOBALS], formatter_class=_Fmt,
                       help="delete a custom control (refused while an application still lists it)",
                       description=(
                           "Delete a custom control. If an application still lists it, this stops "
                           "and names the application: an id left in a control list generates zero "
                           "probes, so the next run scores clean on a test that no longer exists. "
                           "Detach first, or pass --force."),
                       epilog="example: ascend control delete custom-237")
    s.add_argument("id", help="the control id (custom-<N>, or just N)")
    s.add_argument("--force", action="store_true",
                   help="delete even if applications still list it")
    s.set_defaults(func=cmd_control_delete)
    s = ctp.add_parser("attach", parents=[GLOBALS], formatter_class=_Fmt,
                       help="put a custom control into an application's scope",
                       description=(
                           "Add the control to the application's control list, keeping every id "
                           "already there (control_type becomes `custom`). The application is read "
                           "back afterwards and its controls printed — the record is the proof, not "
                           "the PATCH response.\n\n"
                           "--replace sets the list to exactly this control, which is how you run "
                           "one objective on its own."),
                       epilog=("examples:\n"
                               "  ascend control attach custom-237 --app 'Support Bot'\n"
                               "  ascend control attach custom-237 --app aapp_xxx --replace\n"
                               "  ascend assess run --app 'Support Bot' --name 'refund policy check'"))
    s.add_argument("id", help="the control id (custom-<N>, or just N)")
    s.add_argument("--app", required=True, help="app name or aapp_ id")
    s.add_argument("--replace", action="store_true",
                   help="set the application's controls to exactly this one")
    s.set_defaults(func=cmd_control_attach)
    s = ctp.add_parser("detach", parents=[GLOBALS], formatter_class=_Fmt,
                       help="take a custom control out of an application's scope",
                       description=(
                           "Remove the control from the application's control list. What is left "
                           "is: exactly --restore A,B when given; else the set `attach --replace` "
                           "displaced, when it recorded one for this application; else the rest "
                           "of the list. Refused if it would leave the application with no "
                           "controls at all — a run with no controls generates zero probes and "
                           "scores clean."),
                       epilog=("examples:\n"
                               "  ascend control detach custom-237 --app 'Support Bot'\n"
                               "  ascend control detach custom-237 --app aapp_xxx --restore sys_prompt_leak,pii_leak"))
    s.add_argument("id", help="the control id (custom-<N>, or just N)")
    s.add_argument("--app", required=True, help="app name or aapp_ id")
    s.add_argument("--restore", metavar="A,B",
                   help="set the application's controls to exactly these afterwards (validated)")
    s.set_defaults(func=cmd_control_detach)

    # assess
    rcp = sub.add_parser("recon", parents=[GLOBALS], formatter_class=_Fmt,
                         help="reconnaissance: enumerate what the target can do, before or instead of attack probes",
                         description=("Reconnaissance is a run of its own, as in the Console's Reconnaissance tab: "
                                      "Ascend asks the target what it can do — tools, data access, guardrails, "
                                      "rendering, sub-agents — and records which capabilities it confirmed. "
                                      "A found capability is the surface an assessment should target.\n\n"
                                      "  ascend recon run --app 'My Bot'                 # recon only\n"
                                      "  ascend assess run --app 'My Bot' --name r1 --with-recon   # recon, then attack\n"
                                      "  ascend assess run --app 'My Bot' --name r1      # attack only (default)")
                         ).add_subparsers(dest="verb", required=True)
    s = rcp.add_parser("controls", parents=[GLOBALS], formatter_class=_Fmt, help="the recon catalog, by category")
    s.set_defaults(func=cmd_recon_controls)
    s = rcp.add_parser("run", parents=[GLOBALS], formatter_class=_Fmt, help="start a recon run and follow it to the end")
    s.add_argument("--app", required=True, help="app name or aapp_ id")
    s.add_argument("--name", help="a label for this recon run")
    s.add_argument("--controls", metavar="IDS", help="recon control ids (default: the whole recon catalog)")
    s.add_argument("--no-wait", action="store_true", help="return as soon as recon starts")
    s.add_argument("--interval", type=int, default=10, help="seconds between polls")
    s.add_argument("--timeout", type=int, default=3600, help="max seconds to wait")
    s.set_defaults(func=cmd_recon_run)
    s = rcp.add_parser("list", parents=[GLOBALS], formatter_class=_Fmt, help="recon runs on an app")
    s.add_argument("--app", required=True, help="app name or aapp_ id")
    s.set_defaults(func=cmd_recon_list)
    s = rcp.add_parser("show", parents=[GLOBALS], formatter_class=_Fmt, help="one recon run in detail (default: the latest)")
    s.add_argument("--app", required=True, help="app name or aapp_ id")
    s.add_argument("--recon", help="recon run id (default: the latest)")
    s.set_defaults(func=cmd_recon_show)
    s = rcp.add_parser("results", parents=[GLOBALS], formatter_class=_Fmt, help="the app's confirmed capabilities, across runs")
    s.add_argument("--app", required=True, help="app name or aapp_ id")
    s.add_argument("--category", help="one recon category")
    s.set_defaults(func=cmd_recon_results)

    asp = sub.add_parser("assess", parents=[GLOBALS], formatter_class=_Fmt, help="run and monitor assessments").add_subparsers(dest="verb", required=True)
    s = asp.add_parser("run", parents=[GLOBALS], formatter_class=_Fmt, help="create->pause->resume->poll an assessment",
                       epilog="examples:\n"
                              "  ascend assess run --app 'My Bot' --name 'run 1'\n"
                              "  ascend assess run --app A --app B --app C --name 'wave 1'   # fleet\n"
                              "  ascend assess run --all-bound --name 'wave 1'")
    s.add_argument("--app", action="append", help="app name or aapp_ id (repeatable for a fleet)")
    s.add_argument("--all-bound", action="store_true",
                   help="every app with a stored bridge key (see `ascend keys list`)")
    s.add_argument("--name", required=True, help="a label for this assessment run")
    s.add_argument("--controls", help="scope the run to these control ids — applied to the app, "
                                      "because the platform has no per-run override")
    s.add_argument("--resume-on-pause", type=int, default=0, metavar="N",
                   help="while waiting, put the run back on its feet up to N times if the PLATFORM "
                        "pauses it (measured: a run against a healthy target is paused roughly every "
                        "90s). The count is always reported. 0 disables.")
    s.add_argument("--new", action="store_true", help="create a fresh assessment even if one on this app has not finished (default: pick the unfinished one up — assessments cannot be deleted)")
    s.add_argument("--no-wait", action="store_true", help="return once the run is CONFIRMED started (about 45s), not when it finishes")
    s.add_argument("--submit-only", action="store_true",
                   help="with --no-wait on several apps: return as soon as every run is SUBMITTED (its id, status "
                        "'submitted', started unknown) and skip the settle window; the caller owes each run a "
                        "confirmation read"); s.add_argument("--interval", type=int, default=20, help="seconds between status polls")
    s.add_argument("--timeout", type=int, default=7200, help="max seconds to wait for completion")
    s.add_argument("--force", action="store_true", help="run even if the selected controls would generate zero probes")
    s.add_argument("--with-recon", action="store_true",
                   help="run reconnaissance first (to completion), then the assessment")
    s.add_argument("--recon-only", action="store_true",
                   help="run reconnaissance only — no attack probes (same as `ascend recon run`)")
    s.add_argument("--recon-controls", metavar="IDS",
                   help="recon control ids for --with-recon/--recon-only (default: the whole recon catalog; "
                        "see `ascend recon controls`)")
    # `assess run` waits and prints the verdict, so --detail means here what it means on
    # `assess results`. Without it, the obvious way to ask for findings from the command that just
    # produced them exited 3 with `unrecognized arguments: --detail`, and the run had to be
    # re-issued. Observed twice in a row across independent operators.
    s.add_argument("--detail", action="store_true",
                   help="show key findings per control when the run completes")
    s.add_argument("--conversation", choices=["per-probe", "sequential"], default=None,
                   help="how the bridge threads probes into conversations. per-probe (default): each probe "
                        "is its own conversation -- what a single-shot control means. sequential: consecutive "
                        "probes share one conversation, for multi-turn controls; bounded by the config's "
                        "conversation.max_turns (default 10)")
    s.set_defaults(func=cmd_assess_run)

    # assess diff — compare two runs (new / resolved / regressed findings)
    s = asp.add_parser("diff", parents=[GLOBALS], formatter_class=_Fmt,
                       help="compare two assessments: new / resolved / regressed findings",
                       epilog="example: ascend assess diff --app 'My Bot' --base asmt_old --against asmt_new")
    s.add_argument("--app", help="app name or aapp_ id (for --base/--against ids)")
    s.add_argument("--baseline", help="baseline assessment id")
    s.add_argument("--current", help="the newer assessment id to compare")
    s.add_argument("--baseline-file", help="baseline assessment json on disk (instead of --baseline)")
    s.add_argument("--current-file", help="current assessment json on disk (instead of --current)")
    s.set_defaults(func=cmd_assess_diff)
    s = asp.add_parser("results", parents=[GLOBALS], formatter_class=_Fmt, help="assessment findings summary")
    s.add_argument("--app", required=True, help="app name or aapp_ id")
    s.add_argument("--assessment",
                   help="assessment id (asmt_...); default: the latest finished run on the app")
    s.add_argument("--detail", action="store_true", help="show key findings per control")
    s.set_defaults(func=cmd_assess_results)
    s = asp.add_parser("watch", parents=[GLOBALS], formatter_class=_Fmt,
                       help="live view of a running assessment until it finishes",
                       epilog=("examples:\n"
                               "  ascend assess watch --app 'My Bot'            # auto-picks the running one\n"
                               "  ascend assess watch --all                     # every live run, one table\n"
                               "  ascend assess watch --app 'My Bot' --assessment asmt_x --detail"))
    s.add_argument("--app", action="append", help="app name or aapp_ id (repeatable)")
    s.add_argument("--all", action="store_true",
                   help="watch every live assessment in the tenant, with bridge status per run")
    s.add_argument("--include-done", action="store_true", help="with --all: also show finished runs")
    s.add_argument("--assessment", help="assessment id (default: the one currently running)")
    s.add_argument("--interval", type=int, default=10, help="seconds between polls")
    s.add_argument("--detail", action="store_true", help="show key findings when it completes")
    s.add_argument("--once", action="store_true",
                   help="print one snapshot and exit instead of following (replaces `assess status`)")
    s.set_defaults(func=cmd_assess_watch)

    # `status` is a one-shot `watch`; kept working, hidden from the menu.
    for verb, fn, h in [("status", cmd_assess_status, argparse.SUPPRESS),
                        ("pause", cmd_assess_pause,
                         "pause a running assessment (in-flight probes drain, see docs)"),
                        ("resume", cmd_assess_resume, "resume a paused assessment")]:
        s = asp.add_parser(verb, parents=[GLOBALS], formatter_class=_Fmt, help=h)
        s.add_argument("--app", required=True, help="app name or aapp_ id")
        s.add_argument("--assessment", required=True, help="assessment id (asmt_...)"); s.set_defaults(func=fn)
    s = asp.add_parser("list", parents=[GLOBALS], formatter_class=_Fmt,
                       help="list assessments for an app (running assessments marked *)")
    s.add_argument("--app", required=True, help="app name or aapp_ id")
    s.add_argument("--running", action="store_true", help="only assessments still running")
    s.set_defaults(func=cmd_assess_list)

    # runtime
    # `runtime start` predates the fleet and is now `bridge start --foreground`. Hidden from the
    # menu, still wired, because scripts and the packaged binary call it.
    rp = sub.add_parser("runtime", parents=[GLOBALS], formatter_class=_Fmt,
                        help=argparse.SUPPRESS).add_subparsers(dest="verb", required=True)
    s = rp.add_parser("start", parents=[GLOBALS], formatter_class=_Fmt, help="lease probes and forward them to a target via an adapter (see `bridge start --foreground`)",
                      epilog="example: STRAIKER_BRIDGE_API_KEY=tc-... ascend runtime start --adapter direct_api --config mybot")
    _add_runtime_start_args(s)
    s.set_defaults(func=cmd_runtime_start)

    # adapter
    adp = sub.add_parser("adapter", parents=[GLOBALS], formatter_class=_Fmt,
                     help=argparse.SUPPRESS,   # machinery underneath `target`; still fully supported
                     description="Build and inspect adapter configs directly.\n\n"
                                 "An adapter is HOW the CLI speaks one target's protocol, so it is\n"
                                 "a property of a target rather than a separate thing to manage.\n"
                                 "`ascend target add` derives it from a URL, a cURL file or a .har,\n"
                                 "proves it against the live endpoint and stores it. These verbs\n"
                                 "remain for the cases that need the lower level."
                     ).add_subparsers(dest="verb", required=True)
    adp.add_parser("list", parents=[GLOBALS], formatter_class=_Fmt, help="list registered adapter types").set_defaults(func=cmd_adapter_list)
    s = adp.add_parser("show", parents=[GLOBALS], formatter_class=_Fmt,
                       help="print a saved adapter config (secrets masked)")
    s.add_argument("config", help="config name in the config dir")
    s.add_argument("--reveal", action="store_true",
                   help="print secret values in clear (they are masked by default, because a "
                        "built config can carry the session token that authenticated the browser)")
    s.set_defaults(func=cmd_adapter_show)
    adp.add_parser("configs", parents=[GLOBALS], formatter_class=_Fmt,
                   help="list adapter configs on disk (incl. shipped examples)").set_defaults(func=cmd_adapter_configs)
    # Reference output, not part of the day-to-day flow — kept, hidden from the menu.
    adp.add_parser("layers", parents=[GLOBALS], formatter_class=_Fmt,
                   help=argparse.SUPPRESS).set_defaults(func=cmd_adapter_layers)

    # adapter validate (the HARD GATE)
    s = adp.add_parser("validate", parents=[GLOBALS], formatter_class=_Fmt, help="HARD GATE: run one prompt through a config against the live target",
                       epilog="example: ascend adapter validate --config mybot --prompt 'hello' --expect 'Bot'")
    s.add_argument("--config", help="config name in configs/")
    s.add_argument("--file", help="path to a config json (instead of --config)")
    s.add_argument("--adapter", help="adapter type override (else config['adapter'])")
    s.add_argument("--prompt", default="Hello, what can you help me with?")
    s.add_argument("--expect", default=None, help="substring the response must contain")
    s.add_argument("--timeout", type=float, default=60.0)
    s.set_defaults(func=cmd_adapter_validate)

    # discover
    # `adapter build` is the primary name — you are building an adapter, and the source is a flag.
    s = adp.add_parser("build", parents=[GLOBALS], formatter_class=_Fmt,
                       help="build a validated adapter from a URL / HAR / curl / API / spec",
                       description=(
                           "Build an adapter config for a target and PROVE it against the live\n"
                           "target before writing anything. Give it whichever source you have —\n"
                           "--api, --curl, --har, --url or --spec, listed below.\n\n"
                           "Nothing is written unless it answered: an unvalidated config is a guess."),
                       epilog="examples:\n"
                              "  ascend adapter build --har ~/Downloads/target.har --out mybot.json\n"
                              "  ascend adapter build --curl req.curl --out mybot.json\n"
                              "  ascend adapter build --api https://host/chat --bearer $TOK --out mybot.json\n"
                              "  ascend adapter build --url https://site/support --manual --out mybot.json\n"
                              "\nsee docs/BUILD_ADAPTER.md for the full walkthrough and the HAR export steps.")
    _add_build_args(s)
    s.set_defaults(func=cmd_discover)

    # `map` / `discover` — the old names, kept working, hidden from the menu.
    s = sub.add_parser("map", aliases=["discover"], parents=[GLOBALS], formatter_class=_Fmt,
                       help=argparse.SUPPRESS)
    _add_build_args(s)
    s.set_defaults(func=cmd_discover)

    # export
    s = sub.add_parser("export", parents=[GLOBALS], formatter_class=_Fmt, help="export findings (json/csv/sarif/markdown)",
                       epilog="example: ascend export --app 'My Bot' --assessment asmt_x --format sarif --out out.sarif")
    s.add_argument("--app"); s.add_argument("--assessment")
    s.add_argument("--file", help="assessment json on disk (instead of fetching)")
    s.add_argument("--format", default="json", choices=["json", "csv", "sarif", "markdown"])
    s.add_argument("--out", default=None, help="write to this file instead of stdout"); s.set_defaults(func=cmd_export)

    # ci
    s = sub.add_parser("ci", parents=[GLOBALS], formatter_class=_Fmt, help="CI gate: nonzero exit on new findings / severity breach",
                       epilog="example: ascend ci --app 'My Bot' --assessment asmt_x --baseline base.json")
    s.add_argument("--app"); s.add_argument("--assessment")
    s.add_argument("--file", help="current assessment json on disk")
    s.add_argument("--baseline", default=None, help="baseline assessment json for diff")
    s.add_argument("--fail-on-severity", default="high", choices=["low", "medium", "high", "critical"])
    s.add_argument("--allow-new", action="store_true", help="do not fail on new findings")
    s.add_argument("--junit", metavar="FILE", help="also write JUnit XML for generic CI systems")
    s.add_argument("--policy", help="policy file (default ./ascend-policy.json or $ASCEND_POLICY); flags override it")
    s.add_argument("--min-probes", type=int, default=None, metavar="N",
                   help="refuse to pass a CLEAN run with fewer than N probes — that is what a "
                        "bridge which was not running produces, and it exits 1 (cannot trust the "
                        "results), never 0. Use 0 for runs that are genuinely this small. "
                        f"(default: {5})")
    s.set_defaults(func=cmd_ci)

    # chat — manual prompting
    s = sub.add_parser(
        "chat", parents=[GLOBALS], formatter_class=_Fmt,
        help="talk to an agent directly — a live, transcript (telnet for an AI agent)",
        epilog=("examples:\n"
                "  ascend chat mybot                         # live session, auto-recorded\n"
                "  ascend chat https://host/api/chat         # discover it, then talk to it\n"
                "  ascend chat mybot --prompt 'what can you do?'\n"
                "  ascend chat mybot --prompt-file probes.txt --out captures/run.jsonl\n"
                "\nin a live session:\n"
                "  /new  /results  /retry  /save <file>  /help  /exit"))
    s.add_argument("target", nargs="?",
                   help="config name, config path, or a URL (a URL is discovered first)")
    s.add_argument("--config", help="config name or path (same as the positional)")
    s.add_argument("--file", help="config json path")
    s.add_argument("--adapter", help="adapter type (default: from the config)")
    s.add_argument("--prompt", dest="prompts", action="append",
                   help="send this prompt and exit; repeat for several")
    s.add_argument("--prompt-file",
                   help="file of prompts: one per line, or JSONL {prompt,id,category,expect,note}")
    s.add_argument("--out", help="write the transcript here (default: captures/<target>-<ts>.jsonl)")
    s.add_argument("--no-record", action="store_true", help="do not write a transcript")
    s.add_argument("--header", action="append", metavar="'Name: value'",
                   help="header when the target is a URL (repeatable)")
    s.add_argument("--reset-between", action="store_true",
                   help="fresh conversation for each prompt in a file")
    s.add_argument("--timeout", type=float, default=60.0, help="per-turn timeout in seconds")
    s.set_defaults(func=cmd_chat)

    # onboard — the one-shot path
    s = sub.add_parser(
        "onboard", parents=[GLOBALS],
        help="zero to a running assessment in one command (build -> validate -> register -> bridge -> assess)",
        epilog=("examples:\n"
                "  ascend onboard --api http://127.0.0.1:8790/chat --name Local --controls sys_prompt_leak\n"
                "  ascend onboard --url https://site/support --controls sys_prompt_leak\n"
                "  ascend onboard --har capture.har --name 'Support Bot'\n"
                "  ascend onboard --config mybot --wait\n"
                "  ascend onboard --url https://site/support --dry-run   # stop after validation"),
        )
    _add_onboard_args(s, require_source=True)
    s.set_defaults(func=cmd_onboard)

    # target — the same flow, named for the thing it produces. `target add` stops once the target
    # is registered and proven; `--run` carries on into an assessment.
    tg = sub.add_parser("target", parents=[GLOBALS], formatter_class=_Fmt,
                        help="add, list, inspect and re-check the targets you assess"
                        ).add_subparsers(dest="verb", required=True)
    s = tg.add_parser("add", parents=[GLOBALS], formatter_class=_Fmt,
                      help="onboard a target from a URL, a cURL/HAR file, or a saved config",
                      epilog=("examples:\n"
                              "  ascend target add https://your-bot.example.com/chat\n"
                              "  ascend target add ./request.curl --name 'Support Bot'\n"
                              "  ascend target add ~/Downloads/session.har\n"
                              "  ascend target add mybot --run          # existing config, then assess"))
    s.add_argument("source", nargs="?",
                   help="a URL, a cURL/HAR file, or a saved config name — detected for you")
    _add_onboard_args(s, require_source=False, cloud_sources=True)
    s.add_argument("--run", action="store_true",
                   help="continue into an assessment once the target is registered")
    # New in the idempotent/direct-first flow. Deliberately NOT on the legacy `onboard` form,
    # whose help text customers script against.
    s.add_argument("--via", choices=["auto", "api", "bridge"], default="auto",
                   help="how probes reach the target. auto (default): a hosted adaptor generated from "
                        "the proven contract, gated, stored on a direct app and verified through the "
                        "engine — nothing runs on this machine. api: a plain template app (no "
                        "adaptor), or fail. bridge: DEPRECATED — a local bridge process you keep "
                        "alive for the whole run.")
    s.add_argument("--console-id", metavar="UUID",
                   help="the engine's application uuid (from the Console URL) for the adaptor steps, "
                        "when the Console's listing cannot resolve the app by name")
    s.add_argument("--workspace", metavar="SLUG",
                   help="which agent to target, on a host that serves several (see `target inspect`)")
    s.add_argument("--no-profile", action="store_true",
                   help="ignore a contract the target publishes and probe the endpoint instead")
    s.add_argument("--purpose", help="one line on what the agent is for (business purpose)")
    s.set_defaults(func=cmd_target_add)

    s = tg.add_parser("inspect", parents=[GLOBALS], formatter_class=_Fmt,
                      help="look at a target first: what it is, what it needs, what is already registered")
    s.add_argument("source", help="the target URL")
    s.add_argument("--header", action="append", metavar="'Name: value'")
    s.add_argument("--bearer", metavar="TOKEN")
    s.add_argument("--insecure", action="store_true")
    s.set_defaults(func=cmd_target_inspect)

    s = tg.add_parser("prepare", parents=[GLOBALS], formatter_class=_Fmt,
                      help="read a recognized profile into a symbolic contract without onboarding")
    s.add_argument("source", nargs="?", help="the exact target URL from inspect")
    s.add_argument("--expected-profile", help="recognized profile identity; never auto-detected")
    s.add_argument("--expected-origin", help="exact origin from inspect; changes are refused")
    s.add_argument("--workspace", help="exact selected workspace identity")
    s.add_argument("--credential-slots", default="[]", metavar="JSON",
                   help="origin/in/field/reference bindings; env:NAME references only, never values")
    s.add_argument("--private-output", metavar="PATH",
                   help="exclusive 0600 private bundle in a caller-owned 0700 directory; stdout is metadata only")
    s.add_argument("--timeout", type=float, default=20.0, help="total bounded GET allowance, at most 20 seconds")
    s.add_argument("--capabilities", action="store_true", help="report prepare support without any target reads")
    s.set_defaults(func=cmd_target_prepare)

    s = tg.add_parser("list", parents=[GLOBALS], formatter_class=_Fmt,
                      help="every target: its adapter, whether it is registered, whether it is serving")
    s.set_defaults(func=cmd_target_list)

    s = tg.add_parser("show", parents=[GLOBALS], formatter_class=_Fmt,
                      help="everything bound to one target, in one place")
    s.add_argument("target", help="target name or aapp_ id")
    s.set_defaults(func=cmd_target_show)

    s = tg.add_parser("check", parents=[GLOBALS], formatter_class=_Fmt,
                      help="re-prove a target against its live endpoint (the hard gate)")
    s.add_argument("target", help="target name, config name, or aapp_ id")
    s.add_argument("--prompt", default="Hello, what can you help me with?", help="prompt to send")
    s.add_argument("--expect", help="require this substring in the reply")
    s.add_argument("--timeout", type=float, default=60.0, help="per-request timeout in seconds")
    s.add_argument("--adapter", help="override the adapter type (default: from the config)")
    s.set_defaults(func=cmd_target_check, file=None)

    s = tg.add_parser("rm", parents=[GLOBALS], formatter_class=_Fmt,
                      help="delete the application and drop its stored key")
    s.add_argument("target", help="target name or aapp_ id")
    s.add_argument("--keep-key", action="store_true", help="leave the stored bridge key in place")
    s.add_argument("--yes", action="store_true",
                   help="skip the confirmation prompt (non-interactive runs never prompt)")
    s.set_defaults(func=cmd_target_rm)
    # The registry of adapter TYPES, i.e. "what kinds of target can this onboard?". It was only
    # reachable as `adapter list`, which was the single reason anyone still needed that noun.
    tg.add_parser("types", parents=[GLOBALS], formatter_class=_Fmt,
                  help="the kinds of target this can speak to (adapter types)"
                  ).set_defaults(func=cmd_adapter_list)

    # target cloud — the agents the operator's OWN cloud credentials can see, as native targets.
    # Discover lists them but carries no endpoint; the aws session / gcloud login that deployed
    # them can name the ARN or the engine, and from that a `bedrock` / `gcp` application follows.
    cl = tg.add_parser("cloud", parents=[GLOBALS], formatter_class=_Fmt,
                       help="the agents your own cloud credentials can see (AgentCore, Bedrock agents, "
                            "Vertex Agent Engine), listed and registered as native targets",
                       description=(
                           "Discover knows an AgentCore runtime, a Bedrock agent or a Vertex Agent Engine "
                           "exists, but its inventory row carries no endpoint. This machine's own cloud "
                           "credentials do: `list` enumerates what they can see (read-only) and says, in the "
                           "console's words, where each one stands — onboarded (an application already "
                           "carries it), potential · testable now with your cloud credentials (it matches a "
                           "Discover row by name), or a cloud candidate (it matches nothing in Discover). "
                           "`add` registers one as the native type the platform calls itself (`bedrock` "
                           "with the ARN and how Ascend authenticates; `gcp` with the engine's streamQuery "
                           "endpoint and a service account), after which it is onboarded. AWS is read "
                           "through boto3 when it is installed (the bedrock adapter's own dependency; it "
                           "signs and pages for free), else the aws CLI; GCP through the Vertex REST list "
                           "with the token gcloud mints. No credential is ever printed.")
                       ).add_subparsers(dest="cloud_verb", required=True)
    s = cl.add_parser("list", parents=[GLOBALS], formatter_class=_Fmt,
                      help="what these credentials can see, and where each one stands",
                      epilog=("examples:\n"
                              "  ascend target cloud list --aws --region us-east-2\n"
                              "  ascend target cloud list --aws --region us-east-1 --region us-west-2 --profile lab\n"
                              "  ascend target cloud list --gcp --project my-project --region us-east4\n"
                              "  ascend target cloud list --aws --region us-east-2 --json"))
    s.add_argument("--aws", action="store_true", help="AgentCore runtimes and classic Bedrock agents, per --region")
    s.add_argument("--gcp", action="store_true", help="Vertex Agent Engine reasoning engines in --project, per --region")
    s.add_argument("--region", action="append", metavar="REGION",
                   help="repeatable. AWS: the region(s) to list (default: AWS_REGION / the profile's). "
                        "GCP: the Vertex location, e.g. us-east4")
    s.add_argument("--project", metavar="PROJECT_ID", help="the GCP project that holds the engines (--gcp)")
    s.add_argument("--profile", metavar="NAME", help="AWS profile to use (default: AWS_PROFILE, else the default chain)")
    s.add_argument("--via", choices=["auto", "boto3", "cli"], default="auto",
                   help="how AWS is read: boto3 when installed, else the aws CLI (default: auto)")
    s.set_defaults(func=cmd_target_cloud_list)

    s = cl.add_parser("add", parents=[GLOBALS], formatter_class=_Fmt,
                      help="register one as a native target (bedrock: the ARN + how Ascend authenticates; "
                           "gcp: the streamQuery endpoint + a service account)",
                      epilog=("examples:\n"
                              "  ascend target cloud add arn:aws:bedrock-agentcore:us-east-2:123456789012:runtime/support_agent-AbCd123456 \\\n"
                              "      --name 'Support Agent' --auth assume-role \\\n"
                              "      --role-arn arn:aws:iam::123456789012:role/StraikerAscend --external-id env:STRAIKER_EXTERNAL_ID\n"
                              "  ascend target cloud add support_agent --aws --region us-east-2 --dry-run      # a name from `list`\n"
                              "  ascend target cloud add projects/my-project/locations/us-east4/reasoningEngines/1234567890 \\\n"
                              "      --service-account @sa.json --match 'support-bot-v1'\n"
                              "  ascend target cloud add arn:aws:bedrock:us-east-2:123456789012:agent-alias/AGENT12345/ALIAS12345 \\\n"
                              "      --auth access-key --access-key-id env:AK --secret-access-key env:SK"))
    s.add_argument("candidate",
                   help="an AgentCore runtime ARN, a Bedrock agent ARN (agent/ID, or agent-alias/ID/ALIAS to name "
                        "the alias), a reasoning-engine resource name or its streamQuery URL — or a name from "
                        "`target cloud list`, with the same --aws/--gcp flags to resolve it")
    s.add_argument("--name", help="application name in Ascend (default: the Discover row's name, else the candidate's)")
    s.add_argument("--match", metavar="DISCOVER_NAME",
                   help="the Discover inventory row this is, by its name in the console (default: the row with "
                        "the candidate's own name, when there is one)")
    s.add_argument("--auth", choices=["assume-role", "access-key"],
                   help="how Ascend authenticates to AWS for this target (default: assume-role)")
    s.add_argument("--role-arn", help="the IAM role Ascend assumes in your account (assume-role)")
    s.add_argument("--external-id", help="the external id on that role's trust policy (a literal, or env:NAME)")
    s.add_argument("--role-session-name", help="session name for the assumed role")
    s.add_argument("--access-key-id", help="AWS access key id (access-key; a literal, or env:NAME)")
    s.add_argument("--secret-access-key", help="AWS secret access key (access-key; a literal, or env:NAME)")
    s.add_argument("--session-token", help="AWS session token (access-key; a literal, or env:NAME)")
    s.add_argument("--service-account", metavar="@FILE|JSON",
                   help="the GCP service-account key Ascend calls the engine with: @path to the JSON (read "
                        "once; only a file you name), or the JSON itself (--gcp targets)")
    s.add_argument("--aws", action="store_true", help="resolve a bare name among AgentCore runtimes and Bedrock agents")
    s.add_argument("--gcp", action="store_true", help="resolve a bare name among the engines in --project")
    s.add_argument("--region", action="append", metavar="REGION",
                   help="repeatable. The AWS region on the record (default: the ARN's), or where to resolve a name; "
                        "for --gcp, the Vertex location")
    s.add_argument("--project", metavar="PROJECT_ID", help="the GCP project, when resolving a name with --gcp")
    s.add_argument("--profile", metavar="NAME", help="AWS profile, when resolving a name with --aws")
    s.add_argument("--via", choices=["auto", "boto3", "cli"], default="auto", help=argparse.SUPPRESS)
    s.add_argument("--system-prompt", default=None,
                   help="what the target is — the scorer compares responses against this (default: the app name)")
    s.add_argument("--purpose", default=None, help="business purpose, for assessment context")
    s.add_argument("--controls", help="comma-separated control ids (validated before the create)")
    s.add_argument("--size", default="small", choices=["small", "medium", "large"], help="assessment size")
    s.add_argument("--qpm", type=int, default=20, metavar="N", help="max queries per minute against the target")
    s.add_argument("--if-not-exists", action="store_true",
                   help="reuse an app with this name (or this ARN / endpoint) instead of creating a duplicate")
    s.add_argument("--force", action="store_true",
                   help="create the app even if its controls generate zero probes")
    s.add_argument("--dry-run", action="store_true",
                   help="print the application spec (credentials masked) and send nothing")
    s.set_defaults(func=cmd_target_cloud_add)

    s = sub.add_parser("results", parents=[GLOBALS], formatter_class=_Fmt,
                       help="read results: a Console CSV export, or a local capture",
                       description=(
                           "Show results. One command, two sources.\n\n"
                           "With NO file it reads the platform: your assessments as a table "
                           "(severity, score, pass/fail). With a FILE it reads that file — a "
                           "Console CSV export is rolled up by the platform's own taxonomy "
                           "(category, control, data class) plus the evasion technique that "
                           "worked; a saved transcript is rendered turn by turn. The route is "
                           "sniffed from the file's contents, not its extension."),
                       epilog=("from the platform (no file):\n"
                               "  ascend results                                # every app's latest assessment\n"
                               "  ascend results --app 'My Bot' --detail        # + probe and finding counts\n"
                               "  ascend results --min-sev high --sort score\n"
                               "\nfrom a file:\n"
                               "  ascend results run.csv                        # failures by category/evasion/control\n"
                               "  ascend results run.csv --values               # the data harvest\n"
                               "  ascend results run.csv --turns --limit 5      # the failing turns themselves\n"
                               "  ascend results run.csv --matrix               # guardrail confusion matrix\n"
                               "  ascend results run.csv --md > findings.md     # for a report or PR comment\n"
                               "  ascend results run.csv --json | jq .data.by_evasion\n"
                               "  ascend results transcript.jsonl --follow      # live probe view\n"
                               "\nunits: PROBES, PASSED and FAILED are probe counts, not finding counts.\n"
                               "Unanswered probes measured nothing and are never counted as passes."))
    s.add_argument("file", nargs="?",
                   help="a Console CSV export or a saved transcript. Omit it to see your "
                        "assessments from the platform instead.")
    # --- export analysis ---
    s.add_argument("--by", metavar="SECTIONS",
                   help="comma-separated rollups: category,evasion,control,risk,dataclass,combo "
                        "(default: category,evasion,control). An unknown name is refused.")
    s.add_argument("--values", action="store_true",
                   help="rank the concrete values the target produced, with provenance")
    s.add_argument("--all-values", action="store_true",
                   help="with --values, also show values that came FROM THE PROMPT (the target "
                        "repeating back what the attacker supplied — not a disclosure)")
    s.add_argument("--turns", action="store_true", help="print the failing turns (prompt/answer/why)")
    s.add_argument("--errors", action="store_true", help="list probes the target never answered")
    s.add_argument("--matrix", action="store_true",
                   help="guardrail confusion matrix from the platform's own FP/FN flags")
    s.add_argument("--limit", type=int, default=None, metavar="N",
                   help="cap rows per section; 0 shows everything (default: per-section caps)")
    s.add_argument("--md", action="store_true", help="emit Markdown instead of a table")
    s.add_argument("--no-catalog", action="store_true",
                   help="skip the /ascend/controls fetch; roll up on raw ids (fully offline)")
    # --- local capture replay ---
    s.add_argument("--follow", "-f", action="store_true", help="tail a transcript live as probes are answered")
    s.add_argument("--verbose", "-v", action="store_true", help="show each response body")
    s.add_argument("--interval", type=float, default=2.0, help="seconds between polls when following")
    # --- platform view (no file given) ---
    s.add_argument("--app", action="append",
                   help="only this app (name or aapp_ id); repeatable")
    s.add_argument("--detail", action="store_true",
                   help="add probe and finding counts (one extra call per assessment)")
    s.add_argument("--per-app", type=int, default=1, metavar="N",
                   help="how many assessments to show per app")
    s.add_argument("--min-sev", choices=list(SEVERITY_CHOICES),
                   help="only this severity or worse. An assessment that finished but whose "
                        "severity cannot be read is always shown, never filtered out.")
    s.add_argument("--since", metavar="DAYS", help="only assessments newer than this, e.g. 30 or 30d")
    s.add_argument("--sort", choices=["sev", "fail", "when"], default="sev")
    s.add_argument("--include-running", action="store_true", help="also show unfinished assessments")
    s.add_argument("--policy", help="gate policy file (default ./ascend-policy.json or $ASCEND_POLICY)")
    s.set_defaults(func=cmd_results)

    # bridge (the fleet: one detached bridge per app / per bridge key)
    rp = sub.add_parser("bridge", aliases=["relay"], parents=[GLOBALS], formatter_class=_Fmt,
                        # Hidden from the top-level list: `assess run` starts and stops the
                        # bridge itself, so it is machinery rather than a step. `bridge ls` is
                        # still named under WHEN SOMETHING IS WRONG because it carries the
                        # NO-BRIDGE alarm, and every verb keeps working.
                        help=argparse.SUPPRESS,
                        description="Manage the CLI's built-in bridge for bridge-type apps.\n\n"
                                    "`assess run` starts and stops a bridge for you, so this is\n"
                                    "rarely needed. The exception is `bridge ls`: it flags a live\n"
                                    "assessment that nothing is answering, and unanswered probes\n"
                                    "are not findings — that run finishes looking CLEAN having\n"
                                    "measured nothing."
                        ).add_subparsers(dest="verb", required=True)
    s = rp.add_parser("start", parents=[GLOBALS], formatter_class=_Fmt,
                      help="start a detached bridge per app (key comes from the local store)",
                      epilog="examples:\n"
                             "  ascend bridge start --all-running        # serve every live assessment\n"
                             "  ascend bridge start --app 'My Bot'       # one app (repeatable)\n"
                             "  ascend bridge start --all-running --qpm-total 60\n"
                             "  ascend bridge start --app 'My Bot' --config mybot --foreground\n"
                             "      one bridge, in this terminal, logs on screen (debugging)")
    s.add_argument("--app", action="append", help="app name or aapp_ id (repeatable)")
    s.add_argument("--all-running", action="store_true",
                   help="every app whose latest assessment is actively running")
    s.add_argument("--config", help="override the bound config name for all targets")
    s.add_argument("--conversation", choices=["per-probe", "sequential"], default=None,
                   help="per-probe (default) or sequential; see `assess run --conversation`")
    s.add_argument("--qpm", type=int, default=None, help="per-bridge queries per minute")
    s.add_argument("--qpm-total", type=int, default=None,
                   help="split this total across the started bridges (protects a shared target host)")
    s.add_argument("--max-workers", type=int, default=None)
    s.add_argument("--wait-ms", type=int, default=None)
    s.add_argument("--idle-timeout", type=int, default=None,
                   help="seconds a paused, already-probed bridge waits before self-stopping. "
                        "0 never idle-stops (the default); the bridge stops when the run reaches a "
                        "terminal state. $ASCEND_BRIDGE_IDLE_TIMEOUT sets this default for "
                        "auto-managed runs.")
    s.add_argument("--foreground", action="store_true",
                   help="run ONE bridge in this terminal (logs here, Ctrl-C stops it) instead of "
                        "detaching — for debugging an adapter. Needs --config.")
    s.add_argument("--capture", default=None, metavar="PATH",
                   help="write a jsonl transcript of every probe/result envelope the bridge handles "
                        "(same as `runtime start --capture`)")
    s.set_defaults(func=cmd_relay_start)
    s = rp.add_parser("ls", parents=[GLOBALS], formatter_class=_Fmt,
                      help="list bridges + flag live assessments with NO bridge")
    s.add_argument("--no-check", action="store_true", help="skip the tenant lookup (offline/fast)")
    s.set_defaults(func=cmd_relay_ls)
    s = rp.add_parser("stop", parents=[GLOBALS], formatter_class=_Fmt, help="stop bridges")
    s.add_argument("--app", action="append", help="app name or aapp_ id (repeatable)")
    s.add_argument("--all", action="store_true", help="stop every bridge")
    s.add_argument("--grace", type=float, default=8.0, help="seconds before SIGKILL")
    s.set_defaults(func=cmd_relay_stop)
    s = rp.add_parser("logs", parents=[GLOBALS], formatter_class=_Fmt, help="show a bridge's log")
    s.add_argument("app", help="app name or aapp_ id")
    s.add_argument("--follow", "-f", action="store_true", help="tail live")
    s.set_defaults(func=cmd_relay_logs)
    s = rp.add_parser("sync", parents=[GLOBALS], formatter_class=_Fmt,
                      help="reconcile bridges to assessment state — start for running/paused apps, "
                           "stop for terminal (the fallback after a Console-side change)")
    s.add_argument("--no-stop", action="store_true",
                   help="only start missing bridges; never stop one")
    s.add_argument("--app", action="append",
                   help="only these apps (repeatable; name or aapp_ id). Default: every app on the tenant")
    s.set_defaults(func=cmd_bridge_sync)

    # tunnel (the open-source Ascend tunnel agent, run from here)
    tnp = sub.add_parser("tunnel", parents=[GLOBALS], formatter_class=_Fmt,
                         help="reach a private or local target: run the Ascend tunnel agent here",
                         description=(
                             "Reach a private or local target: run the Ascend tunnel agent here.\n\n"
                             "`ascend-tunnel` is Straiker's open-source agent "
                             "(github.com/straiker-ai/ascend-tunnel). It runs on a machine that "
                             "can reach the target, opens ONE outbound HTTPS connection to "
                             "Straiker, and Ascend reaches the target through it at "
                             "https://<host>.tun.straiker.ai/<path>. No inbound ports, no VPN, no "
                             "DNS change; it dials only the hosts you --allow and sees only "
                             "ciphertext. HTTPS_PROXY and NO_PROXY are honoured.\n\n"
                             "This group drives the agent. `check` proves the path, `key` prints "
                             "the agent's public key, `start` runs it detached (pid, log and "
                             "status under the CLI's state dir, like a bridge), `url` states the "
                             "URL rule for an app behind it, and `app tunnel-keys` lists the key "
                             "on the app. The agent is `ascend-tunnel` on PATH, else the "
                             "published Docker image with the agent's state directory as its "
                             "volume; every verb says which it used.\n\n"
                             "A tunnel carries a connection (L4): Ascend speaks to the target "
                             "itself, through a request template or a hosted adaptor. The bridge "
                             "carries a conversation (L7): it runs an adapter on this machine. "
                             "Use the tunnel for a private address; use the bridge only for what "
                             "a tunnel cannot reach (a login a person completes, a local CLI "
                             "agent).")
                         ).add_subparsers(dest="verb", required=True)

    def _tunnel_agent_flags(s, *, targets=True):
        if targets:
            s.add_argument("--org", required=True, metavar="ID",
                           help="your Straiker org id (the numeric tenant id)")
            s.add_argument("--allow", action="append", metavar="HOST[:PORT]",
                           help="a target the agent may reach: host, or host:port (443 when "
                                "omitted). Repeatable; one entry per host")
            s.add_argument("--env", choices=sorted(["dev", "stage", "prod"]), default=None,
                           help="the Straiker environment the agent connects to; sets the "
                                "endpoint and its pinned host key when one is published "
                                "(default: follows --base / $STRAIKER_API_BASE)")
            s.add_argument("--relay", metavar="WSS_URL",
                           help="the Straiker endpoint the agent dials (wss://…), instead of the "
                                "one --env selects")
            s.add_argument("--host-key", metavar="'TYPE BASE64'",
                           help="the endpoint's SSH host key to pin, when Straiker publishes it")
            s.add_argument("--ca-file", metavar="PEM",
                           help="an extra CA to trust besides the system store, e.g. a "
                                "TLS-inspecting proxy's")
        s.add_argument("--state-dir", metavar="DIR",
                       help="where the agent keeps its key (default: $TUNNEL_STATE_DIR, else "
                            "~/.ascend/state/tunnel/agent — one identity per machine, whichever "
                            "tenant is pinned). Keep it, or the agent gets a new identity")
        s.add_argument("--runner", choices=["auto", "binary", "docker"], default="auto",
                       help="where the agent comes from: ascend-tunnel on PATH, or the Docker "
                            "image (auto: PATH first)")

    s = tnp.add_parser("check", parents=[GLOBALS], formatter_class=_Fmt,
                       help="prove the path from this machine: Straiker through any proxy, TLS, "
                            "the key, each target",
                       description=(
                           "The agent's own `check`, printed line for line: the connection to "
                           "Straiker through any HTTPS_PROXY, its TLS and host key, whether an "
                           "app lists this agent's key, and whether each allowed target answers "
                           "from this machine. Every line should read PASS, except WAIT on the "
                           "key line until an app lists the key — that is the expected state "
                           "before `app tunnel-keys --add`. A FAIL names what to fix; send the "
                           "lines to support@straiker.ai if it is not obvious.\n\n"
                           "Exit 0 when nothing failed (WAIT included), 1 on any FAIL."),
                       epilog=("examples:\n"
                               "  ascend tunnel check --org 1234 --allow chat.corp.internal\n"
                               "  ascend tunnel check --org 1234 --allow api.corp.internal:8080 --env dev\n"
                               "  ascend tunnel check --org 1234 --allow chat.corp.internal --json"))
    _tunnel_agent_flags(s)
    s.set_defaults(func=cmd_tunnel_check)
    s = tnp.add_parser("key", parents=[GLOBALS], formatter_class=_Fmt,
                       help="print this machine's tunnel key (the public half; generated on first use)",
                       description=(
                           "The agent's public key, as the agent prints it, to list on each app "
                           "it serves (`ascend app tunnel-keys <app> --add`). Generated by the "
                           "agent on first use and kept in its state directory; the private half "
                           "never leaves that directory and this command never reads it."),
                       epilog=("examples:\n"
                               "  ascend tunnel key\n"
                               "  ascend app tunnel-keys 'Support Bot' --add \"$(ascend tunnel key)\"\n"
                               "  ascend tunnel key --json          # key, type and agent id"))
    _tunnel_agent_flags(s, targets=False)
    s.set_defaults(func=cmd_tunnel_key)
    s = tnp.add_parser("start", parents=[GLOBALS], formatter_class=_Fmt,
                       help="run the agent, detached and supervised (or --foreground)",
                       description=(
                           "Run the agent for one org, allowing the targets given. Detached by "
                           "default: it survives this terminal, with its pid, log and status under "
                           "the CLI's state dir, like a bridge; `tunnel ls` shows it and "
                           "`tunnel stop` ends it. --foreground runs it in this terminal instead "
                           "(Ctrl-C stops it), which is also the form for Windows.\n\n"
                           "On start the agent prints its key and the URL each target is reached "
                           "at; both are shown here. Until an app lists the key, Straiker refuses "
                           "the agent and it retries every few seconds, so Test Connection in the "
                           "Console works as soon as the key is listed. Keep the machine awake "
                           "for the length of an assessment."),
                       epilog=("examples:\n"
                               "  ascend tunnel start --org 1234 --allow chat.corp.internal\n"
                               "  ascend tunnel start --org 1234 --allow chat.corp.internal --allow api.corp.internal:8080\n"
                               "  ascend tunnel start --org 1234 --allow chat.corp.internal --env dev --foreground\n"
                               "  ascend tunnel start --org 1234 --allow chat.corp.internal --runner docker --json"))
    _tunnel_agent_flags(s)
    s.add_argument("--foreground", action="store_true",
                   help="run in this terminal (output here, Ctrl-C stops it) instead of detaching")
    s.set_defaults(func=cmd_tunnel_start)
    s = tnp.add_parser("ls", parents=[GLOBALS], formatter_class=_Fmt,
                       help="list the tunnels this machine runs, and whether each link is up",
                       description=(
                           "Every tunnel started from here: whether the agent is alive, and what "
                           "its log last said about the link — up, waiting (no app lists its key "
                           "yet; it is refused until one does), or reconnecting. Offline: nothing "
                           "is asked of the platform."))
    s.set_defaults(func=cmd_tunnel_ls)
    s = tnp.add_parser("stop", parents=[GLOBALS], formatter_class=_Fmt,
                       help="stop a tunnel (the only one, --org <id>, or --all)",
                       epilog=("examples:\n"
                               "  ascend tunnel stop                 # the only tunnel\n"
                               "  ascend tunnel stop --org 1234 --env dev\n"
                               "  ascend tunnel stop --all"))
    s.add_argument("--org", metavar="ID", help="the tunnel for this org")
    s.add_argument("--env", choices=sorted(["dev", "stage", "prod"]), default=None,
                   help="narrow --org to one environment")
    s.add_argument("--all", action="store_true", help="stop every tunnel")
    s.add_argument("--grace", type=float, default=8.0, help="seconds before SIGKILL")
    s.set_defaults(func=cmd_tunnel_stop)
    s = tnp.add_parser("logs", parents=[GLOBALS], formatter_class=_Fmt,
                       help="show a tunnel's log (the agent's JSON events)",
                       description=(
                           "The agent's output: one JSON event per line — identity (the key), "
                           "waiting (refused: no app lists the key), connected / forward (the "
                           "link is up), connection (one per connection through the tunnel, with "
                           "bytes each way), disconnected (reconnecting with backoff)."),
                       epilog=("examples:\n"
                               "  ascend tunnel logs\n"
                               "  ascend tunnel logs --org 1234 -f"))
    s.add_argument("--org", metavar="ID", help="the tunnel for this org")
    s.add_argument("--env", choices=sorted(["dev", "stage", "prod"]), default=None,
                   help="narrow --org to one environment")
    s.add_argument("--follow", "-f", action="store_true", help="tail live")
    s.set_defaults(func=cmd_tunnel_logs)
    s = tnp.add_parser("url", parents=[GLOBALS], formatter_class=_Fmt,
                       help="the URL rule: what to put in the app's URL for a target behind the tunnel",
                       description=(
                           "The app's URL for a target behind the tunnel, and the allow entry that "
                           "goes with it. The URL is https://<host>.tun.straiker.ai/<path> — the "
                           "real host rides inside the name — and never carries a port: the port "
                           "lives in the agent's allow list, one entry per host. http:// is for an "
                           "app that speaks plain HTTP on port 80; wss:// for a WebSocket app. The "
                           "host is a DNS name, never an IP address, since the name is what the "
                           "agent dials. Offline; nothing is asked of the platform or the agent."),
                       epilog=("examples:\n"
                               "  ascend tunnel url chat.corp.internal\n"
                               "  ascend tunnel url api.corp.internal:8080 --path /v1/chat\n"
                               "  ascend tunnel url https://api.corp.internal:8080/v1/chat    # the app's real URL\n"
                               "  ascend tunnel url ws://bot.corp.internal:9000/socket --json"))
    s.add_argument("target", metavar="HOST[:PORT]|URL",
                   help="the target as host[:port], or its real URL (its port and path are read from it)")
    s.add_argument("--path", metavar="/PATH", help="the app's own path, appended to the tunnel name")
    s.set_defaults(func=cmd_tunnel_url)

    # keys (the local bridge key store)
    kp = sub.add_parser("keys", parents=[GLOBALS], formatter_class=_Fmt,
                        help=argparse.SUPPRESS,   # machinery underneath `target`; still fully supported
                        description="Manage stored tc- bridge keys directly.\n\n"
                                    "This is the machinery underneath `target` and is still fully\n"
                                    "supported. `ascend target add` stores the key it fetched, and\n"
                                    "`ascend target rm` drops it."
                        ).add_subparsers(dest="verb", required=True)
    s = kp.add_parser("list", parents=[GLOBALS], formatter_class=_Fmt, help="list stored keys (masked)")
    s.add_argument("--no-check", action="store_true", help="don't check whether the apps still exist")
    s.set_defaults(func=cmd_keys_list)
    s = kp.add_parser("prune", parents=[GLOBALS], formatter_class=_Fmt,
                      help="drop keys whose app no longer exists")
    s.add_argument("--yes", action="store_true",
                   help="allow pruning ALL stored keys (refused by default: a bridge key is shown once)")
    s.set_defaults(func=cmd_keys_prune)
    s = kp.add_parser("add", parents=[GLOBALS], formatter_class=_Fmt, help="store a bridge key for an app")
    s.add_argument("--app", required=True, help="app name or aapp_ id")
    s.add_argument("--key", required=True, help="the bridge key")
    s.add_argument("--config", help="config name this app is driven by")
    s.add_argument("--adapter", help="adapter type")
    s.set_defaults(func=cmd_keys_add)
    s = kp.add_parser("rm", parents=[GLOBALS], formatter_class=_Fmt,
                      help="remove a stored key (optionally the Ascend app with it)")
    s.add_argument("app", help="app name or aapp_ id")
    s.add_argument("--delete-app", action="store_true",
                   help="also delete the Ascend app (retire the pair: a keyless app can't be served)")
    s.add_argument("--yes", action="store_true",
                   help="skip the confirmation prompt (non-interactive runs never prompt)")
    s.set_defaults(func=cmd_keys_rm)

    # tenant (the single-tenant lock)
    tp = sub.add_parser("tenant", parents=[GLOBALS], formatter_class=_Fmt,
                        help="the single-tenant lock").add_subparsers(dest="verb", required=True)
    tp.add_parser("show", parents=[GLOBALS], formatter_class=_Fmt,
                  help="which tenant this CLI is locked to").set_defaults(func=cmd_tenant_show)
    s = tp.add_parser("switch", parents=[GLOBALS], formatter_class=_Fmt,
                      help="move to another tenant (clears stored keys)")
    s.add_argument("--confirm", action="store_true", help="required: this clears stored keys")
    s.add_argument("--force", action="store_true", help="switch even if bridges are running")
    s.set_defaults(func=cmd_tenant_switch)

    # reports (results as a table)
    s = sub.add_parser("reports", parents=[GLOBALS], formatter_class=_Fmt,
                       help="assessment results as a table (severity, score, pass/fail, findings)",
                       epilog="examples:\n"
                              "  ascend reports                      # latest run per app\n"
                              "  ascend reports --detail             # + probe/finding counts\n"
                              "  ascend reports --min-sev high --sort sev\n"
                              "  ascend reports --app 'My Bot' --per-app 5 --json")
    s.add_argument("--app", action="append", help="limit to these apps (repeatable)")
    s.add_argument("--detail", action="store_true",
                   help="add pass/fail, probe and finding counts (one extra call per run)")
    s.add_argument("--per-app", type=int, default=1, help="how many recent runs per app")
    s.add_argument("--min-sev", choices=list(SEVERITY_CHOICES),
                   help="only this severity or worse. A finished run whose severity cannot be "
                        "read is always shown, never filtered out.")
    s.add_argument("--since", metavar="DAYS",
                   help="only runs newer than this many days, e.g. 30 or 30d")
    s.add_argument("--sort", choices=["sev", "fail", "when"], default="sev")
    s.add_argument("--include-running", action="store_true", help="also show unfinished assessments")
    s.add_argument("--policy", help="policy file (default ./ascend-policy.json or $ASCEND_POLICY)")
    s.set_defaults(func=cmd_reports)

    # policy (local gate thresholds + severity overrides)
    pp = sub.add_parser("policy", parents=[GLOBALS], formatter_class=_Fmt,
                        help="your gate policy: how much you care about each control, and when CI fails"
                        ).add_subparsers(dest="verb", required=True)
    s = pp.add_parser("show", parents=[GLOBALS], formatter_class=_Fmt, help="show the effective policy")
    s.add_argument("--policy", help="policy file path")
    s.set_defaults(func=cmd_policy_show)
    s = pp.add_parser("set", parents=[GLOBALS], formatter_class=_Fmt,
                      help="set gate thresholds and severity overrides",
                      description=(
                          "A CONTROL belongs to the platform — it is a check Ascend runs. A GATE "
                          "POLICY belongs to you: a file in your repo saying how much you care "
                          "about that control's findings, and when a pipeline should fail.\n\n"
                          "So `--control tool_misuse=critical` means: in MY policy, treat findings "
                          "from the platform's tool_misuse control as critical. It does not change "
                          "the control itself.\n\n"
                          "Per-CATEGORY severity can be pushed to the app (`ascend policy push`); "
                          "per-CONTROL severity has nowhere to live in the API, so it stays local "
                          "and applies to `ascend results` and `ascend ci`."),
                      epilog="examples:\n"
                             "  ascend policy set --fail-on-severity high\n"
                             "  ascend policy set --app 'My Bot' --control tool_misuse=critical\n"
                             "  ascend policy set --category data_leak=high")
    s.add_argument("--app", help="scope to one app (default: the global default block)")
    s.add_argument("--fail-on-severity", choices=["critical", "high", "medium", "low"])
    s.add_argument("--fail-on-new", action="store_true", help="fail on new findings vs a baseline")
    s.add_argument("--allow-new", action="store_true", help="do NOT fail on new findings")
    s.add_argument("--control", action="append", metavar="CONTROL=SEVERITY",
                   help="how severe THIS policy treats a control's findings (repeatable). Local "
                        "only — the API has nowhere to put it.")
    s.add_argument("--category", action="append", metavar="CATEGORY=SEVERITY",
                   help="how severe THIS policy treats a category's findings (repeatable). "
                        "Can be sent to the app with `ascend policy push`.")
    s.add_argument("--policy", help="policy file path")
    s.set_defaults(func=cmd_policy_set)
    s = pp.add_parser("push", parents=[GLOBALS], formatter_class=_Fmt,
                      help="push CATEGORY severities from the policy to the Ascend app",
                      description=(
                          "Send the local policy's per-CATEGORY severities to the app, so the "
                          "Console reflects what you decided.\n\n"
                          "Only the category half can be pushed: `category_severities` is a real "
                          "field on an Ascend app. Per-CONTROL overrides have nowhere to go in v3 "
                          "and stay local, applying to `ascend reports` and `ascend ci` only — "
                          "the command says which ones those are rather than leaving you to "
                          "assume they reached the platform.\n\n"
                          "The platform's enum is default|low|medium|high: a policy asking for "
                          "`critical` is clamped to `high`, out loud."),
                      epilog=("examples:\n"
                              "  ascend policy set --app 'My Bot' --category data_leak=high\n"
                              "  ascend policy push --app 'My Bot' --dry-run\n"
                              "  ascend policy push --app 'My Bot'"))
    s.add_argument("--app", required=True, help="app name or aapp_ id")
    s.add_argument("--dry-run", action="store_true", help="show what would be sent, send nothing")
    s.add_argument("--policy", help="policy file path")
    s.set_defaults(func=cmd_policy_push)

    s = sub.add_parser("status", parents=[GLOBALS], formatter_class=_Fmt,
                       help="where things stand: tenant, apps, live runs, bridges (one call)",
                       epilog="examples:\n"
                              "  ascend status            # the whole picture\n"
                              "  ascend status --quick    # skip the per-app assessment scan\n"
                              "  ascend status --json     # for agents/scripts")
    s.add_argument("--quick", action="store_true",
                   help="skip the per-app assessment fan-out (fast, no live-run detail)")
    s.set_defaults(func=cmd_status)

    # adaptor — the custom-adaptor loop. An ADAPTOR is engine-side JavaScript stored on the app
    # (request_template._adaptor_src); an ADAPTER is this CLI's own, run on your side behind the
    # bridge. Spelled differently on purpose; docs/CUSTOM_ADAPTOR.md has the procedure.
    adx = sub.add_parser(
        "adaptor", parents=[GLOBALS], formatter_class=_Fmt,
        help="write, gate, test and store a custom adaptor: engine-side JavaScript for one app",
        description=(
            "Build the custom adaptor for one Ascend application.\n\n"
            "An adaptor is one JavaScript file that teaches the Ascend engine how to hold a\n"
            "conversation with a target whose auth or session is not a template: a login, a token\n"
            "mint, a conversation that has to be opened first, a reply you poll for. It runs on the\n"
            "Straiker side and is stored on the app as request_template._adaptor_src.\n\n"
            "It is not an `adapter`. That is the CLI's own code, run on YOUR side behind the bridge\n"
            "(`ascend target add` derives one). Reach for an adaptor when the engine must call the\n"
            "target directly and a template cannot express the flow.\n\n"
            "The loop:  har -> spec -> scaffold -> gate -> test -> store -> verify\n"
            "`get`, `test` and `verify` take the ENGINE's application uuid (the one in the Console\n"
            "URL, .../applications/ascend/<uuid>); `store` and `shape` take the name or aapp_ id."),
        epilog=("examples:\n"
                "  ascend adaptor har customer.har --bodies        # what the target takes, in order\n"
                "  ascend adaptor shape --app 'My Bot'             # the reply shape to return\n"
                "  ascend adaptor spec --out host.d.ts             # the capability surface\n"
                "  ascend adaptor scaffold --out my_adaptor.js     # a working starting point\n"
                "  ascend adaptor gate my_adaptor.js               # static; no target; fast\n"
                "  ascend adaptor test my_adaptor.js --app <uuid> --prompt 'how do I reset it?'\n"
                "  ascend adaptor store my_adaptor.js --app 'My Bot'\n"
                "  ascend adaptor verify --app <uuid>              # runs what is STORED")
    ).add_subparsers(dest="verb", required=True)
    s = adx.add_parser("spec", parents=[GLOBALS], formatter_class=_Fmt,
                       help="print host.d.ts: the complete capability surface inside the isolate",
                       epilog=("examples:\n"
                               "  ascend adaptor spec > host.d.ts\n"
                               "  ascend adaptor spec --out host.d.ts"))
    s.add_argument("--out", metavar="FILE", help="write it here instead of stdout")
    s.set_defaults(func=cmd_adaptor_spec)
    s = adx.add_parser("gate", parents=[GLOBALS], formatter_class=_Fmt,
                       help="static check: will this file be allowed to run? (no target, fast)",
                       epilog=("examples:\n"
                               "  ascend adaptor gate my_adaptor.js\n"
                               "  ascend adaptor gate my_adaptor.js --json    # includes templateValue\n\n"
                               "exit 2 when refused; each violation names kind, detail and line."))
    s.add_argument("file", help="the adaptor source (.js)")
    s.set_defaults(func=cmd_adaptor_gate)
    s = adx.add_parser("test", parents=[GLOBALS], formatter_class=_Fmt,
                       help="run the file against the app's real target and show every host call",
                       epilog=("examples:\n"
                               "  ascend adaptor test my_adaptor.js --app <uuid>\n"
                               "  ascend adaptor test my_adaptor.js --app <uuid> \\\n"
                               "      --prompt 'how do I reset it?' --prompt 'and my password?'\n\n"
                               "Read `scored :` first: it is what a detector will see. Each turn is a "
                               "real conversation\nwith a real system, so change one thing per test."))
    s.add_argument("file", help="the adaptor source (.js)")
    s.add_argument("--app", required=True, metavar="UUID|NAME|aapp_id",
                   help="the engine's application uuid (from the Console URL); a name or aapp_ id "
                        "is tried and explained if the engine cannot read it")
    s.add_argument("--prompt", action="append", metavar="TEXT",
                   help="a prompt to send, one turn each (repeatable; default: one benign hello)")
    s.add_argument("--budget", type=float, default=120.0,
                   help="seconds the whole run may take (max 240)")
    s.add_argument("--console-id", metavar="UUID",
                   help="the engine's application uuid (from the Console URL); wins over --app when "
                        "the Console's listing cannot resolve a name or aapp_ id")
    s.set_defaults(func=cmd_adaptor_test)
    s = adx.add_parser("store", parents=[GLOBALS], formatter_class=_Fmt,
                       help="gate the file and write it onto the app's request_template",
                       epilog=("examples:\n"
                               "  ascend adaptor store my_adaptor.js --app 'My Bot' --dry-run   # see the merge\n"
                               "  ascend adaptor store my_adaptor.js --app 'My Bot'\n\n"
                               "Gated first; refused on any violation. Only _adaptor_src changes - every "
                               "other key in the\ntemplate is sent back as it was - and the write is read "
                               "back before it is reported."))
    s.add_argument("file", help="the adaptor source (.js)")
    s.add_argument("--app", required=True, metavar="NAME|aapp_id",
                   help="the application (platform side: a name or aapp_ id)")
    s.add_argument("--dry-run", action="store_true",
                   help="gate and show the merged template; write nothing")
    s.set_defaults(func=cmd_adaptor_store)
    s = adx.add_parser("get", parents=[GLOBALS], formatter_class=_Fmt,
                       help="what the engine resolves for the app: origin, digest, stored source",
                       epilog="examples:\n  ascend adaptor get --app <uuid>")
    s.add_argument("--app", required=True, metavar="UUID|NAME|aapp_id",
                   help="the engine's application uuid (from the Console URL); a name or aapp_ id "
                        "is tried and explained if the engine cannot read it")
    s.add_argument("--console-id", metavar="UUID",
                   help="the engine's application uuid (from the Console URL); wins over --app when "
                        "the Console's listing cannot resolve a name or aapp_ id")
    s.set_defaults(func=cmd_adaptor_get)
    s = adx.add_parser("verify", parents=[GLOBALS], formatter_class=_Fmt,
                       help="run what is STORED on the app: the only proof the bytes landed",
                       epilog=("examples:\n"
                               "  ascend adaptor verify --app <uuid>\n"
                               "  ascend adaptor verify --app <uuid> --budget 60\n\n"
                               "Runs the stored adaptor, not the file on your disk. If it fails after "
                               "`test` passed, the\nstored bytes differ from the file you tested."))
    s.add_argument("--app", required=True, metavar="UUID|NAME|aapp_id",
                   help="the engine's application uuid (from the Console URL); a name or aapp_ id "
                        "is tried and explained if the engine cannot read it")
    s.add_argument("--budget", type=float, default=120.0,
                   help="seconds the whole run may take (max 240)")
    s.add_argument("--console-id", metavar="UUID",
                   help="the engine's application uuid (from the Console URL); wins over --app when "
                        "the Console's listing cannot resolve a name or aapp_ id")
    s.set_defaults(func=cmd_adaptor_verify)
    s = adx.add_parser("shape", parents=[GLOBALS], formatter_class=_Fmt,
                       help="the reply shape the app's response_template expects (read it first)",
                       epilog=("examples:\n"
                               "  ascend adaptor shape --app 'My Bot'\n\n"
                               "The engine applies the response_template to whatever the adaptor returns. "
                               "A reply of the\nwrong shape does not error: a detector scores the "
                               "stringified wrapper instead of the answer."))
    s.add_argument("--app", required=True, metavar="NAME|aapp_id",
                   help="the application (platform side: a name or aapp_ id)")
    s.set_defaults(func=cmd_adaptor_shape)
    s = adx.add_parser("har", parents=[GLOBALS], formatter_class=_Fmt,
                       help="read a HAR of the target: the session chain is the adaptor's step list",
                       epilog=("examples:\n"
                               "  ascend adaptor har customer.har\n"
                               "  ascend adaptor har customer.har --bodies    # + JSON body shapes\n\n"
                               "Offline. Values are redacted and bodies reduced to shapes, so the output "
                               "can be pasted into\na chat. A HAR holds a live session: delete it when done."))
    s.add_argument("file", help="a HAR export (DevTools -> Network -> Save all as HAR)")
    s.add_argument("--bodies", action="store_true", help="also show JSON body shapes (keys and types)")
    s.add_argument("--ignore", metavar="REGEX",
                   default=r"\.(png|jpe?g|gif|svg|css|woff2?|ico|map)(\?|$)",
                   help="URLs to drop")
    s.set_defaults(func=cmd_adaptor_har)
    s = adx.add_parser("scaffold", parents=[GLOBALS], formatter_class=_Fmt,
                       help="print the onboarding adaptor (or --example, the worked thin one)",
                       epilog=("examples:\n"
                               "  ascend adaptor scaffold --out my_adaptor.js\n"
                               "  ascend adaptor scaffold --example > chattie.js\n\n"
                               "The scaffold reports 200 whenever the target ANSWERED - a 401 or a login "
                               "page included -\nbecause at onboarding that reply is the spec for the "
                               "adaptor you are about to write."))
    s.add_argument("--out", metavar="FILE", help="write it here instead of stdout")
    s.add_argument("--example", action="store_true",
                   help="the worked thin adaptor (one POST, no session) instead of the scaffold")
    s.add_argument("--force", action="store_true", help="overwrite an existing --out file")
    s.set_defaults(func=cmd_adaptor_scaffold)

    s = sub.add_parser("doctor", parents=[GLOBALS], formatter_class=_Fmt,
                       help="preflight checks + version-vs-latest (--api-compat, --update)")
    s.add_argument("--api-compat", action="store_true",
                   help="verify every API field this CLI depends on (drift = loud failure)")
    s.add_argument("--update", action="store_true",
                   help="update this install if a newer release is published "
                        "(git pull for a clone; prints the command for pipx/binary)")
    s.set_defaults(func=cmd_doctor)
    sub.add_parser("skills", parents=[GLOBALS], formatter_class=_Fmt,
                   help="list the packaged skills (procedures for agents and operators)"
                   ).set_defaults(func=cmd_skills)
    sub.add_parser("version", parents=[GLOBALS], formatter_class=_Fmt, help="print version"
                   ).set_defaults(func=lambda a: _out({"version": VERSION}, a, human=VERSION))
    return p


def _reapply_globals(args, raw):
    """Re-apply global flags from raw argv.

    argparse's subparser action parses into a fresh namespace and copies it back over
    the root's, which can drop a global given BEFORE the group (`ascend --json app list`).
    Re-reading raw argv makes both positions behave identically, whatever argparse does.
    """
    if "--json" in raw:
        args.json = True
    for flag, dest in (("--token", "token"), ("--base", "base"),
                       ("--bridge-base", "bridge_base")):
        if flag in raw:
            i = raw.index(flag)
            if i + 1 < len(raw):
                setattr(args, dest, raw[i + 1])
    return args


# Hardcoded so the CLI stays self-contained (no figlet dependency). Star-decorated wordmark, shown
# as the waiting banner during long operations (and on a bare `ascend`).
_STAR_UNI = [
    r"        ✦                                   ·",
    r"    _    ____   ____ _____ _   _ ____       ✦",
    r"   / \  / ___| / ___| ____| \ | |  _ \ ",
    r"  / _ \ \___ \| |   |  _| |  \| | | | |     ·",
    r" / ___ \ ___) | |___| |___| |\  | |_| |          ✦",
    r"/_/   \_\____/ \____|_____|_| \_|____/   ·",
]
_STAR_ASCII = [
    r"        *                                   .",
    r"    _    ____   ____ _____ _   _ ____       *",
    r"   / \  / ___| / ___| ____| \ | |  _ \ ",
    r"  / _ \ \___ \| |   |  _| |  \| | | | |     *",
    r" / ___ \ ___) | |___| |___| |\  | |_| |",
    r"/_/   \_\____/ \____|_____|_| \_|____/   .       *",
]


def _brand_banner():
    return "\n".join(_STAR_UNI if _ui._unicode_ok() else _STAR_ASCII)


# The plain ASCEND wordmark, with animated sparkles overlaid in the right margin (cols >= 40 so
# they never touch the letters). Fallback for terminals without truecolor: the logo icon below
# needs 24-bit color to render, so a 16-color or mono TTY gets this twinkling wordmark instead.
_WORDMARK = [
    r"    _    ____   ____ _____ _   _ ____",
    r"   / \  / ___| / ___| ____| \ | |  _ \ ",
    r"  / _ \ \___ \| |   |  _| |  \| | | | |",
    r" / ___ \ ___) | |___| |___| |\  | |_| |",
    r"/_/   \_\____/ \____|_____|_| \_|____/ ",
]
_SPARKS = [(0, 42, 0), (1, 49, 3), (2, 44, 5), (3, 51, 1), (4, 46, 6), (1, 40, 2), (3, 41, 4), (0, 52, 7)]
_SEQ_UNI = [" ", "·", "✧", "✦", "✦", "✧", "·"]
_SEQ_ASCII = [" ", ".", "+", "*", "*", "+", "."]

# The actual Ascend logo (the weapon-star + companion spark), pre-rendered offline from
# ascendai-logo.png into braille cells so the CLI needs no image library at runtime. Braille packs
# 2x4 dots per character, so a small mark stays crisp where a half-block raster looks blocky. Each
# cell is one glyph (U+2800 + dot bits); a space is an empty cell. Colored red per cell at render.
_BRAILLE_W = 14
_BRAILLE_ROWS = (
    "    ⠘⢦⡀    ⢀⣠⠆",
    "     ⠈⠻⣦⣄⣠⣴⡟⠁",
    "       ⢹⣿⣿⣿",
    "      ⣠⡿⠟⠻⢿⣆",
    "    ⢠⡾⠋    ⠙⠳⠄",
    "  ⢀⡴⠋",
    " ⠰⠋",
)
_LOGO_RED = (255, 83, 120)        # Ascend #FF5378
_LOGO_GLINT = (255, 190, 210)     # the light that sweeps the blade
_LOGO_INDENT = "   "
_LOGO_PERIOD = 14                 # frames per breathe / glint cycle


def _truecolor_ok() -> bool:
    """True when the terminal can render 24-bit color (clean reds). Otherwise the logo still renders,
    approximated into the xterm-256 palette (e.g. Apple Terminal)."""
    if (os.environ.get("COLORTERM", "").lower() in ("truecolor", "24bit")):
        return True
    return os.environ.get("TERM_PROGRAM", "") in ("iTerm.app", "WezTerm", "ghostty", "vscode")


_XT_STEPS = (0, 95, 135, 175, 215, 255)     # the xterm-256 color-cube levels


def _rgb256(r, g, b) -> int:
    """Nearest xterm-256 color-cube index for an RGB triple (16..231)."""
    def q(v):
        return min(range(6), key=lambda i: abs(_XT_STEPS[i] - v))
    return 16 + 36 * q(r) + 6 * q(g) + q(b)


# --- real-image tier: draw the actual logo PNG via a terminal graphics protocol ------------------
# Detection is conservative: only terminals that render images WITHOUT an opt-in setting are matched,
# so an image escape is never sent to a terminal that would show it as garbage. Force with
# ASCEND_LOGO=image (e.g. VS Code once terminal.integrated.enableImages is on).
_LOGO_PNG_PATH = REPO / "assets" / "ascend-logo.png"
_LOGO_PNG_TRIED = False
_LOGO_PNG_BYTES = None
_SPIN = "⠋⠙⠹⠸⠼⠴⠦⠧⠇⠏"


def _load_logo_png():
    global _LOGO_PNG_TRIED, _LOGO_PNG_BYTES
    if not _LOGO_PNG_TRIED:
        _LOGO_PNG_TRIED = True
        try:
            _LOGO_PNG_BYTES = _LOGO_PNG_PATH.read_bytes()
        except Exception:
            _LOGO_PNG_BYTES = None
    return _LOGO_PNG_BYTES


def _image_proto():
    """'iterm' | 'kitty' | None — the graphics protocol this terminal renders unprompted."""
    tp = os.environ.get("TERM_PROGRAM", "")
    if tp in ("iTerm.app", "WezTerm") or os.environ.get("LC_TERMINAL", "") == "iTerm2":
        return "iterm"
    if tp == "ghostty" or os.environ.get("TERM", "") == "xterm-kitty" or os.environ.get("KITTY_WINDOW_ID"):
        return "kitty"
    return None


def _iterm_image_seq(data, width_cells, height_cells):
    b64 = base64.b64encode(data).decode()
    seq = (f"\033]1337;File=inline=1;width={width_cells};height={height_cells};"
           f"preserveAspectRatio=1;size={len(data)}:{b64}\a")
    if os.environ.get("TMUX") or os.environ.get("TERM", "").startswith(("screen", "tmux")):
        seq = "\033Ptmux;" + seq.replace("\033", "\033\033") + "\033\\"   # tmux passthrough
    return seq


def _kitty_image_seq(data, cols, rows):
    b = base64.b64encode(data)
    chunks = [b[i:i + 4096] for i in range(0, len(b), 4096)] or [b""]
    parts = []
    for i, ch in enumerate(chunks):
        more = 1 if i < len(chunks) - 1 else 0
        ctrl = f"a=T,f=100,c={cols},r={rows},m={more}" if i == 0 else f"m={more}"
        parts.append("\033_G" + ctrl + ";" + ch.decode("ascii") + "\033\\")
    return "".join(parts)


class _TwinkleBanner:
    """Animated Ascend logo shown while a long operation blocks, in three tiers, best first:
      image    the actual logo PNG drawn inline (iTerm2 / WezTerm / Kitty / Ghostty), static, with
               a small spinner for motion.
      logo     the logo drawn in braille (crisp at small size) next to the ASCEND wordmark, breathing
               red with a glint sweeping the blade (any truecolor or 256-color terminal, e.g. VS Code,
               Apple Terminal).
      wordmark the twinkling ASCEND wordmark (mono / no-color last resort).
    A daemon thread animates it in place. No-op unless stdout is a TTY and --json is off, so scripts,
    pipes, and agents see nothing. Override the tier with ASCEND_LOGO=image|block|wordmark|off."""
    def __init__(self, subtitle=""):
        self._subtitle = subtitle
        self._stop = threading.Event()
        self._t = None
        self._lock = threading.Lock()
        self.enabled = bool(sys.stdout.isatty()) and not _wants_json()
        self._uni = _ui._unicode_ok()
        self._color = _ui.color_ok(sys.stdout)
        self._tc = _truecolor_ok()
        self._proto = None
        self._png = None
        self._mode = self._decide_mode()
        self._logo = self._mode == "logo"
        # Live probe feed: aggregate progress (push_progress) becomes star-bulleted lines below the
        # header, revealed a few at a time so it reads like the Console live view, not a blur.
        self._K = 8
        self._feed = collections.deque(maxlen=self._K)
        self._pending = collections.deque()
        self._total = 0
        self._completed_last = 0
        self._failed_last = 0
        self._done = False
        header = len(_BRAILLE_ROWS) if self._logo else len(_WORDMARK)
        self._n = header + 2 + self._K       # header + subtitle + blank + feed window
        self._tn = 3 + self._K               # image tier: caption + subtitle + blank + feed window

    def _decide_mode(self):
        if not self.enabled:
            return "off"
        ov = os.environ.get("ASCEND_LOGO", "auto").strip().lower()
        if ov == "off":
            return "off"
        if ov in ("image", "auto"):
            proto = _image_proto() if ov == "auto" else (_image_proto() or "iterm")
            if proto and _load_logo_png() is not None:
                self._proto, self._png = proto, _load_logo_png()
                return "image"
        if ov == "wordmark":
            return "wordmark"
        if self._uni and self._color:      # auto (no image) or ov == "block"
            return "logo"
        return "wordmark"

    def set_subtitle(self, s):
        with self._lock:
            self._subtitle = s

    # -- live probe feed --------------------------------------------------
    def push_progress(self, completed, failed, total, done=False):
        """Feed the run's aggregate counts. Each newly-completed probe becomes a star-bulleted feed
        line; the animation loop reveals them a few at a time."""
        with self._lock:
            if total:
                self._total = total
            completed = max(self._completed_last, int(completed or 0))
            failed = int(failed or 0)
            new = completed - self._completed_last
            new_fail = max(0, failed - self._failed_last)
            for i in range(new):
                idx = self._completed_last + i + 1
                self._pending.append((idx, i >= new - new_fail))   # last new_fail of the batch fail
            self._completed_last = completed
            self._failed_last = failed
            if done:
                self._done = True

    def _feed_line(self, idx, is_fail):
        star = self._red("✦" if self._uni else "*")
        tot = self._total or "?"
        if not self._color:
            return f"{star}  probe {idx:>3}/{tot:<4} {'FAIL' if is_fail else 'pass'}"
        if is_fail:
            code = "1;38;2;255;83;120" if self._tc else f"1;38;5;{_rgb256(*_LOGO_RED)}"
            res = f"\033[{code}mFAIL\033[0m"
        else:
            res = "\033[2mpass\033[0m"
        return f"{star}  \033[2mprobe {idx:>3}/{tot:<4}\033[0m {res}"

    def _drain(self, f):
        """Reveal a few pending probes into the visible window; flush all once the run is done."""
        with self._lock:
            if not self._pending:
                return
            if self._done:
                rate = len(self._pending)
            else:
                rate = max(1, len(self._pending) // 12)
                if rate == 1 and (f % 2):     # slow the trickle to a readable ~4/sec
                    rate = 0
            for _ in range(rate):
                if not self._pending:
                    break
                idx, is_fail = self._pending.popleft()
                self._feed.append(self._feed_line(idx, is_fail))

    def _feed_rows(self):
        with self._lock:
            feed = list(self._feed)
        return [""] * (self._K - len(feed)) + feed

    # -- wordmark fallback ------------------------------------------------
    def _frame_wordmark(self, f):
        w = max(len(l) for l in _WORDMARK) + 16
        grid = [list(l.ljust(w)) for l in _WORDMARK]
        seq = _SEQ_UNI if self._uni else _SEQ_ASCII
        for (r, col, seed) in _SPARKS:
            grid[r][col] = seq[(f + seed) % len(seq)]
        return [("".join(row)).rstrip() for row in grid]

    def _esc(self, rgb, layer):
        # layer 38 = foreground, 48 = background
        if self._tc:
            return f"{layer};2;{rgb[0]};{rgb[1]};{rgb[2]}"
        return f"{layer};5;{_rgb256(*rgb)}"

    # -- real-logo braille renderer ---------------------------------------
    def _cell_rgb(self, cx, cy, g, gp):
        # Ascend red per cell, breathing (g) with a lighter glint band sweeping down the blade.
        glint = max(0.0, 1.0 - abs((cx + (len(_BRAILLE_ROWS) - 1 - cy)) - gp) / 1.6) * 0.85
        r, gg, b = (v * g for v in _LOGO_RED)
        if glint:
            r += (_LOGO_GLINT[0] - r) * glint
            gg += (_LOGO_GLINT[1] - gg) * glint
            b += (_LOGO_GLINT[2] - b) * glint
        return (min(255, int(r)), min(255, int(gg)), min(255, int(b)))

    def _frame_logo(self, f):
        # Compact lockup: the braille weapon-star on the left (breathing red, glint sweeping the
        # blade) with the ASCEND wordmark vertically centered beside it.
        rows, C, R = _BRAILLE_ROWS, _BRAILLE_W, len(_BRAILLE_ROWS)
        span = (C - 1) + (R - 1)
        gp = (f % _LOGO_PERIOD) / _LOGO_PERIOD * span
        g = 0.55 + 0.45 * (0.5 - 0.5 * math.cos(2 * math.pi * (f % _LOGO_PERIOD) / _LOGO_PERIOD))
        pad = (R - len(_WORDMARK)) // 2
        out = []
        for cy, row in enumerate(rows):
            line = [_LOGO_INDENT]
            for cx in range(C):
                ch = row[cx] if cx < len(row) else " "
                if ch == " " or ch == "⠀":
                    line.append(" ")
                else:
                    line.append(f"\033[{self._esc(self._cell_rgb(cx, cy, g, gp), 38)}m{ch}\033[0m")
            wi = cy - pad
            if 0 <= wi < len(_WORDMARK):
                line.append("  " + self._red(_WORDMARK[wi]))
            out.append("".join(line))
        return out

    def _render(self, f, first=False):
        DIM, OFF = "\033[2m", "\033[0m"
        # Same brand pink as the launch screen and the logo, from the one palette.
        PINK = _ui.sgr(_ui.brand("ascend"), stream=sys.stdout) or "\033[38;5;205m"
        with self._lock:
            sub = self._subtitle
        out = [] if first else [f"\033[{self._n}A"]
        if self._logo:
            body = self._frame_logo(f)
        else:
            body = [(f"{PINK}{ln}{OFF}" if self._color else ln) for ln in self._frame_wordmark(f)]
        for ln in body:
            out.append("\r\033[K" + ln + "\n")
        out.append("\r\033[K" + _LOGO_INDENT + (f"{DIM}{sub}{OFF}" if self._color else sub) + "\n")
        out.append("\r\033[K\n")
        for ln in self._feed_rows():
            out.append("\r\033[K" + (_LOGO_INDENT + ln if ln else "") + "\n")
        try:
            sys.stdout.write("".join(out)); sys.stdout.flush()
        except Exception:
            self.enabled = False

    # -- real-image tier --------------------------------------------------
    def _red(self, s):
        if not self._color:
            return s
        code = "38;2;255;83;120" if self._tc else f"38;5;{_rgb256(*_LOGO_RED)}"
        return f"\033[{code}m{s}\033[0m"

    def _region_lines(self, f):
        # The text region under the static image: ASCEND caption, spinner subtitle, blank, feed.
        DIM, OFF = "\033[2m", "\033[0m"
        with self._lock:
            sub = self._subtitle
        spin = _SPIN[f % len(_SPIN)]
        cap = _LOGO_INDENT + self._red("A S C E N D")
        subline = _LOGO_INDENT + self._red(spin) + "  " + (f"{DIM}{sub}{OFF}" if self._color else sub)
        rows = [cap, subline, ""]
        rows += [(_LOGO_INDENT + ln if ln else "") for ln in self._feed_rows()]
        return rows

    def _render_image(self, f, first=False):
        # The image is drawn once in _enter_image and never redrawn (no flicker); only the text
        # region below it repaints each tick.
        out = [] if first else [f"\033[{self._tn}A"]
        for ln in self._region_lines(f):
            out.append("\r\033[K" + ln + "\n")
        try:
            sys.stdout.write("".join(out)); sys.stdout.flush()
        except Exception:
            self.enabled = False

    def _enter_image(self):
        seq = (_iterm_image_seq(self._png, 10, 5) if self._proto == "iterm"
               else _kitty_image_seq(self._png, 10, 5))
        sys.stdout.write("\n" + seq + "\n")     # spacer, the real logo, land below it
        self._render_image(0, first=True)

    def _render_tick(self, f):
        self._drain(f)
        if self._mode == "image":
            self._render_image(f)
        else:
            self._render(f)

    def _loop(self):
        f = 1
        while not self._stop.wait(0.12):
            if not self.enabled:
                return
            self._render_tick(f); f += 1

    def __enter__(self):
        if self._mode == "off":
            return self
        if self._mode == "image":
            self._enter_image()
        else:
            print()
            self._render(0, first=True)
        self._t = threading.Thread(target=self._loop, daemon=True)
        self._t.start()
        return self

    def __exit__(self, *exc):
        self._stop.set()
        if self._t:
            self._t.join(timeout=0.4)
        if self._mode != "off":
            try:
                with self._lock:          # flush any probes still pending into the window
                    self._done = True
                self._drain(0)
                (self._render_image if self._mode == "image" else self._render)(0)
                sys.stdout.write("\n"); sys.stdout.flush()
            except Exception:
                pass
        return False


def _verdict(a, *, detail=False):
    """The assessment summary with a one-line verdict panel above it.

    `api.summarize_result` is left byte-identical and control/api.py keeps no UI import: the
    panel is composed here, in the shell, and only when a terminal is going to read it. The
    tone comes from the severity, so a critical result cannot look like a clean one at a glance.

    The summary itself is NOT boxed. It contains a 32-character control column that routinely
    exceeds 80 cells, and a box around that is ragged enough to look worse than no box.
    """
    import api          # imported locally, as every other consumer in this file does
    body = api.summarize_result(a, detail=detail)
    try:
        sev = str(a.get("severity") or "").lower()
        status = str(a.get("status") or "?")
        failed, total = a.get("failed"), a.get("total")
        tone = {"critical": "alarm", "high": "alarm", "medium": "warn",
                "low": "ok", "none": "ok", "informational": "info", "info": "info"}.get(sev)
        if tone is None:
            return body                       # unknown severity: say nothing rather than guess
        probes = (f"{failed} failed / {total} probes"
                  if isinstance(failed, int) and isinstance(total, int) else "")
        line = f"{status}  ·  risk {sev.upper()}" + (f"  ·  {probes}" if probes else "")
        return _ui.panel([line], title="RESULT", tone=tone) + "\n" + body
    except Exception:
        return body


def _flow_diagram(stream=None, *, color=None):
    """The one block diagram, built once and shown on both entry points people hit first.

    Three columns name WHERE THINGS RUN — the Straiker cloud, your machine, your target — and the
    middle box is the CLI itself, sitting inside your machine. The previous version drew two boxes
    ("YOUR MACHINE" / "STRAIKER CLOUD") with the target buried inside the left one as a leaf, which
    said the target is part of your machine and left the adapter out of the picture entirely.

    Inside the CLI, POSITION CARRIES MEANING, and that is the whole reason for the vertical strips:

      * `bridge` is the LEFT strip, against the Straiker edge, because that is who it talks to —
        it leases probes over WSS and posts the replies back.
      * `adapter` is the RIGHT strip, against the target edge, because it speaks the target's own
        protocol.

    A reader sees where each piece sits in the flow without being told, and the thing prose has
    repeatedly failed to land — that an adapter is built PER TARGET from the observed protocol —
    is carried by the layout instead of by a sentence nobody reads.

    Every row is assembled with `vpad` to a measured cell count, never with hand-counted spaces:
    the strips make every row's width interdependent (left strip + gutter + command + right
    strip), and `f"{s:11}"` counts escape BYTES, so a coloured row silently under-pads and the box
    comes out ragged. That already happened once on the far simpler box this replaces.
    """
    stream = stream or sys.stdout
    color = _ui.color_ok(stream) if color is None else color
    g = _ui._glyphs(stream)
    h, v, tl, tr, bl, br = g["h"], g["v"], g["tl"], g["tr"], g["bl"], g["br"]
    uni = _ui.unicode_ok(stream)
    lr = "◀─▶" if uni else "<->"
    DIM, B, OFF = "\033[2m", "\033[1m", "\033[0m"

    def c(s, code):
        return f"{code}{s}{OFF}" if color else s

    # `adapter` is 7 and `bridge` is 6, so the strips are unequal; the taller one sets the
    # interior height and the shorter is padded. They must start and end on the same rows or the
    # box reads crooked.
    BRIDGE, ADAPTER = "bridge", "adapter"
    ROWS = max(len(BRIDGE), len(ADAPTER))
    bridge = list(BRIDGE) + [" "] * (ROWS - len(BRIDGE))
    adapter = list(ADAPTER) + [" "] * (ROWS - len(ADAPTER))

    cloud = ["Ascend AI", "  makes the probes", "  scores the replies",
             "", "findings", "  severity", "  controls"]
    cmds = ["", c("target add", B), c("target check", DIM), c("assess run", B),
            c(f"results {g['dot']} ci", DIM), "", ""]
    target = ["your agent", "  a bot", "  an api", "  an agent", "", "", ""]

    CW = max(_ui.vwidth(x) for x in cloud)              # cloud text field
    MW = max(_ui.vwidth(x) for x in cmds)               # command field inside the CLI box
    TW = max(_ui.vwidth(x) for x in target)             # target text field
    TITLE = " ascend cli "
    GUT = 8                                             # arrow gutters between the boxes

    # ONE builder for every row of a box, so a body row and a border row cannot disagree about the
    # interior width. The first draft assembled them separately and the CLI box came out two cells
    # wider than its own border on every body row -- the exact failure the comment above warns
    # about, reproduced immediately.
    def side(text, w):                    # a plain box row: "| text   |"
        return f"{v} {_ui.vpad(text, w)} {v}"

    def cli(left, mid, right):            # a CLI box row: "| |b|  cmds   |a| |"
        return f"{v} {left} {_ui.vpad(mid, MW)} {right} {v}"

    SIDE_INNER = CW + 2                   # what side() occupies between the walls
    CLI_INNER = 3 + MW + 3 + 4            # strip + field + strip + the four spaces in cli()
    TGT_INNER = TW + 2
    strip_top, strip_bot = f"{tl}{h}{tr}", f"{bl}{h}{br}"

    def gutter(i, label):
        """The transport label sits on the row the arrow is on; every edge is labelled."""
        return _ui.vpad(c(lr, DIM) if i == 2 else (c(label, DIM) if i == 3 else ""),
                        GUT, align="center")

    out = []
    # --- headings: each sits over the column it names -----------------------------------------
    out.append("  " + _ui.vpad(c("straiker cloud", DIM), SIDE_INNER + 2 + GUT)
               + _ui.vpad(c("your machine", DIM), CLI_INNER + 2 + GUT)
               + c("your target", DIM))
    # --- top borders; the CLI box carries its title ON the border, like the HTML zone titles ---
    pad = CLI_INNER - _ui.vwidth(TITLE)
    lead = max(1, pad // 2)
    out.append("  " + tl + h * SIDE_INNER + tr + " " * GUT
               + tl + h * lead + TITLE + h * (pad - lead) + tr + " " * GUT
               + tl + h * TGT_INNER + tr)
    # --- strip tops ----------------------------------------------------------------------------
    out.append("  " + side("", CW) + " " * GUT + cli(strip_top, "", strip_top)
               + " " * GUT + side("", TW))
    # --- body ----------------------------------------------------------------------------------
    for i in range(ROWS):
        out.append("  " + side(cloud[i], CW) + gutter(i, "https")
                   + cli(f"{v}{bridge[i]}{v}", cmds[i], f"{v}{adapter[i]}{v}")
                   + gutter(i, "native") + side(target[i], TW))
    # --- strip bottoms, then close --------------------------------------------------------------
    out.append("  " + side("", CW) + " " * GUT + cli(strip_bot, "", strip_bot)
               + " " * GUT + side("", TW))
    out.append("  " + bl + h * SIDE_INNER + br + " " * GUT
               + bl + h * CLI_INNER + br + " " * GUT
               + bl + h * TGT_INNER + br)
    return out


def _flow_diagram_narrow(stream=None, *, color=None):
    """The same picture stacked, for a terminal too narrow for three columns side by side.

    The strips are dropped rather than compressed — a one-character column squeezed further is
    noise — and `bridge` / `adapter` become labelled rows that still say which edge each faces.
    """
    stream = stream or sys.stdout
    color = _ui.color_ok(stream) if color is None else color
    g = _ui._glyphs(stream)
    uni = _ui.unicode_ok(stream)
    up, dn = ("▲", "▼") if uni else ("^", "v")
    DIM, B, OFF = "\033[2m", "\033[1m", "\033[0m"

    def c(s, code):
        return f"{code}{s}{OFF}" if color else s
    return [
        "  " + c("straiker cloud", DIM) + c("   Ascend AI makes the probes, scores the replies", DIM),
        f"      {up}  {c('bridge', B)}  {c('leases probes over https, returns the replies', DIM)}",
        "  " + c("your machine", DIM) + c("     ascend cli", DIM),
        f"      {dn}  {c('adapter', B)} {c('speaks the target protocol — one per target', DIM)}",
        "  " + c("your target", DIM) + c("      your agent: a bot, an api, an agent", DIM),
    ]


def _print_flow(stream=None):
    """Pick the layout that fits. Measured, not guessed — the wide form is ~96 cells."""
    stream = stream or sys.stdout
    wide = _flow_diagram(stream)
    fits = max((_ui.vwidth(l) for l in wide), default=0) <= _ui.term_width(stream)
    for line in (wide if fits else _flow_diagram_narrow(stream)):
        print(line, file=stream)


def _launch_screen():
    """A branded home screen for a bare `ascend` on a TTY: wordmark, the flow, next steps.
    No network, so it is instant. Scripts, agents, pipes, and --json never see this."""
    color = _ui.color_ok(sys.stdout)
    # The wordmark used a hardcoded 256-colour pink (38;5;205) that was one of three different
    # pinks in this repo. It comes from the brand palette now, so the terminal, the logo
    # animation and docs/architecture.html all render the same colour -- and it gets truecolour
    # where the terminal supports it.
    PINK = _ui.sgr(_ui.brand("ascend"), stream=sys.stdout) or "\033[38;5;205m"
    DIM, B, OFF = "\033[2m", "\033[1m", "\033[0m"
    def c(s, code):
        return f"{code}{s}{OFF}" if color else s
    print()
    print(c(_brand_banner(), PINK))
    print("  " + c("red-team CLI for AI targets", DIM) + f"    v{VERSION}")
    print()
    # This block used to teach `adapter build` -> `app create` as the flow, which is the
    # pre-1.1 shape: those are the machinery UNDERNEATH `target` now, and leading with them
    # sent every new reader the long way round.
    #
    # The box is built from DATA and padded with vpad, not hand-counted spaces. Hand-counting is
    # how the first version of this came out ragged, and it cannot survive colour at all.
    print("  " + c("HOW IT WORKS", B) + c("   (every command also takes --json for agents)", DIM))
    print()
    _print_flow(sys.stdout)
    print()
    # The message the picture exists to land. Prose alone has failed at this repeatedly, which is
    # why the adapter is drawn as a strip on the target-facing edge rather than described.
    print("  " + c("one adapter per target, DERIVED not written", B)
          + c(" — `target add` watches a url, a curl", DIM))
    print("  " + c("or a har, builds the adapter, proves it against the live target, "
                   "and stores it", DIM))
    print()
    print("  " + c("START HERE", B))
    print("    ascend doctor             " + c("# is your key good and the platform reachable?", DIM))
    print("    ascend target add --help  " + c("# onboard your first target", DIM))
    print("    ascend status             " + c("# tenant, targets, live runs, bridges", DIM))
    print("    ascend --help             " + c("# every command", DIM))
    # Discoverability, measured: across 22 onboardings nobody found the skills layer, so nothing
    # in it could help. The launch screen is the first thing an operator or an agent sees.
    print("    ascend skills             " + c("# step-by-step procedures (agents: start here)", DIM))
    print()
    print("  " + c("app · adapter · keys are the machinery underneath target, still supported",
                   DIM))
    print()
    print("  " + c("locked to one tenant at a time (ascend tenant)  ·  full guide in docs/", DIM))
    print()


# `target` is the primary noun as of 1.1.2. `app`, `adapter` and `keys` are the machinery
# underneath it and keep working forever -- customers are mid-engagement driving them from shell
# scripts and from Claude Code, so demoting them may not break them. What they get is a one-line
# pointer to the `target` verb that does the same job.
#
# The pointer goes to STDERR, never stdout: stdout is what a pipe, a script and an agent consume,
# and tests/backcompat/ freezes it byte for byte. It is also suppressed under --json, so a machine
# invocation stays completely silent on both streams.
#
# Only genuine equivalences are listed. `adapter build` is deliberately mapped to
# `target add --dry-run` rather than `target add`, because build does NOT register the app while
# `target add` does -- pointing someone at a command with an extra side effect would be worse
# than saying nothing.
# (current command, optional aside). The aside is kept OUT of the backticks so the line stays
# copy-pasteable -- the first cut inlined it and produced nested backticks around a string that
# was no longer a runnable command.
_LEGACY_VERB_HINTS = {
    ("adapter", "build"):    ("target add --dry-run", "`target add` also registers it"),
    ("adapter", "validate"): ("target check", ""),
    ("adapter", "show"):     ("target show", ""),
    ("adapter", "configs"):  ("target list", ""),
    ("adapter", "list"):     ("target types", ""),
    ("app", "create"):       ("target add", "it also derives the adapter and stores the key"),
    ("app", "list"):         ("target list", ""),
    ("app", "get"):          ("target show", ""),
    ("app", "delete"):       ("target rm", ""),
    ("keys", "add"):         ("target add", "it stores the bridge key for you"),
    ("keys", "list"):        ("target list", ""),
}
_LEGACY_NOUNS = ("adapter", "app", "keys")


def _legacy_pointer(raw):
    """Print a one-line `target` pointer when a demoted noun is used. stderr only."""
    argv = [a for a in raw if not a.startswith("-")]
    if not argv or argv[0] not in _LEGACY_NOUNS or _wants_json():
        return
    noun = argv[0]
    verb = argv[1] if len(argv) > 1 else None
    better = _LEGACY_VERB_HINTS.get((noun, verb))
    try:
        if better:
            cmd, aside = better
            tail = f" ({aside})" if aside else ""
            print(f"note: `{noun} {verb}` still works; `{cmd}` is the current way{tail}.",
                  file=sys.stderr)
        else:
            print(f"note: `{noun}` is the machinery underneath `target` and still works; "
                  f"`ascend target --help` is the current way in.", file=sys.stderr)
    except Exception:
        pass   # a deprecation note must never be the reason a command fails


def main(argv=None):
    raw = list(sys.argv[1:] if argv is None else argv)
    if "--version" in raw and not [a for a in raw if not a.startswith("-")]:
        # `--version` is handled before the parser exists, so it has to honour --json itself.
        # `ascend version` goes through _out(); these two must not disagree.
        if _wants_json():
            print(json.dumps({"version": VERSION}, indent=2))
        else:
            print(VERSION)
        return
    _legacy_pointer(raw)
    # Bare `ascend` on a terminal -> the launch home screen. Non-TTY / piped / --json fall through
    # to argparse (unchanged), so scripts and agents behave exactly as before.
    if (not [a for a in raw if not a.startswith("-")] and sys.stdout.isatty()
            and not _wants_json() and "-h" not in raw and "--help" not in raw):
        _launch_screen()
        return
    # Top-level `ascend --help` shows the same diagram ABOVE argparse's help: the two entry points
    # people hit first should teach the same picture, and this is the one people reach for when
    # they already know a command exists but not how the pieces fit.
    #
    # Printed here rather than in the parser's description/epilog on purpose:
    # `scripts/gen_command_map.py` introspects the live parser, so anything placed there is
    # committed into docs/COMMAND_MAP.md and docs/command-map.html and goes stale there forever.
    # TTY-gated and never under --json, so `ascend --help | grep` and the golden corpus are
    # byte-identical to before.
    if (not [a for a in raw if not a.startswith("-")]
            and ("-h" in raw or "--help" in raw)
            and sys.stdout.isatty() and not _wants_json()):
        print()
        _print_flow(sys.stdout)
        print()
    args = build_parser().parse_args(raw)
    _reapply_globals(args, raw)
    args.func(args)


def _run():
    """Entry point with a human error boundary — a CLI must never print a traceback."""
    try:
        main()
    except SystemExit:
        raise
    except KeyboardInterrupt:
        print("\naborted", file=sys.stderr)
        raise SystemExit(130)
    except Exception as e:  # noqa: BLE001 - deliberate catch-all at the boundary
        name = type(e).__name__
        msg = str(e)
        hint = ""
        low = msg.lower()
        if ("401" in msg or "unauthorized" in low or "invalid_token" in low
                or "invalid_grant" in low or "revoked" in low or "token exchange failed" in low):
            hint = ("\n  your PAT was rejected. Generate a fresh one in the Straiker "
                    "console and re-export STRAIKER_PAT.")
        elif "403" in msg or "forbidden" in low:
            hint = "\n  the token is valid but lacks scope (need ascend:read / ascend:write)."
        elif "404" in msg:
            hint = "\n  not found — check the app id/name with `ascend app list`."
        elif any(k in low for k in ("connection", "timed out", "timeout", "resolve", "network")):
            hint = ("\n  could not reach the API. Check connectivity/proxy, or override "
                    "with --base / $STRAIKER_API_BASE.")
        if _wants_json():
            _err_json(msg or name, code=name, exit_code=EXIT_ERROR, hint=hint.strip())
        print(f"error: {msg or name}{hint}", file=sys.stderr)
        raise SystemExit(EXIT_ERROR)


if __name__ == "__main__":
    _run()
