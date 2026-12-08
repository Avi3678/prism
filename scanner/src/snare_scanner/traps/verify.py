"""snare traps verify: on the person's own machine only, sends one request to each trap through Snare's request tool (loopback, capped,
logged, masked), checks the alert each one raised in the runtime's memory sink, then runs Snare's surface attack and names the traps it found."""
from __future__ import annotations

import datetime
import hashlib
import hmac
import json
import os
import re
import subprocess
import sys
import urllib.error
import urllib.request
from dataclasses import dataclass
from pathlib import Path
from typing import TextIO
from urllib.parse import quote, urlsplit

from snare_scanner import request_tool
from snare_scanner.traps import schema
from snare_scanner.traps.schema import Plan

EVENTS = "/__snare_traps/events"
TOKEN_HEADER = "x-snare-traps-token"
WRITES_OFF = "writes are off (set SNARE_REQUEST_WRITES=yes in your shell, for a test copy of your app, to check it)"
EXPECT = {"forbidden": 403, "not_found": 404, "empty": 200}
HONEY_DIR = ".snare/honey"
HONEY_MISSING = "its honey value is not on this machine (run snare traps install)"
TOKEN_TAG = {"callback_credential": "callback", "ci_canary": "ci", "mcp_decoy": "mcp"}


@dataclass
class Check:
    trap_id: str
    outcome: str
    detail: str = ""


def solve(records: list[dict]) -> tuple[str, int]:
    best = records[0]
    for r in records:
        if r["available"] - r["reserved"] > best["available"] - best["reserved"]:
            best = r
    return best["bin"], best["available"] - best["reserved"]


def events_token(secret: str) -> str:
    """The value the traps runtime wants in x-snare-traps-token: HMAC-SHA256(secret, "events-token"), first 32 hex characters."""
    return hmac.new(secret.encode("utf-8"), b"events-token", hashlib.sha256).hexdigest()[:32]


def events_token_from(env) -> str:
    """The token verify sends: SNARE_TRAPS_EVENTS_TOKEN (the derived value, which reveals no honey value) when set, else derived from
    SNARE_TRAPS_SECRET when that is present, else empty (nothing is sent, which reads as "cannot see the alerts")."""
    token = str(env.get("SNARE_TRAPS_EVENTS_TOKEN") or "").strip()
    if token:
        return token
    secret = str(env.get("SNARE_TRAPS_SECRET") or "")
    return events_token(secret) if secret else ""


def honey_value(repo: Path, trap_id: str, prefix: str) -> str | None:
    """The static honey value of a callback, CI or MCP trap, from .snare/honey/<id>.txt (written by snare traps install). Never through a
    link, at most 200 bytes, and only a value in Snare's own token shape. None when it is not on this machine."""
    if not re.fullmatch(r"[a-z0-9][a-z0-9-]{0,62}", trap_id):
        return None
    try:
        fd = os.open(repo / HONEY_DIR / f"{trap_id}.txt", os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0))
        with os.fdopen(fd, encoding="utf-8") as fh:
            value = fh.read(200).strip()
    except (OSError, UnicodeDecodeError):
        return None
    return value if re.fullmatch(re.escape(prefix) + r"[0-9a-f]{48}", value) else None


def _header(answer: dict, name: str) -> str:
    for k, v in (answer.get("headers") or {}).items():
        if str(k).lower() == name:
            return str(v)
    return ""


def _events(rq: request_tool.Requester, token: str = "") -> list[dict] | None:
    a = rq.exchange("signed_out", "GET", EVENTS, extra_headers={TOKEN_HEADER: token} if token else None)
    if a["status"] != 200:
        return None
    try:
        data = json.loads(a["text"])
    except ValueError:
        return None
    return [e for e in data.get("events", []) if isinstance(e, dict)] if isinstance(data, dict) else None


def _fired(events: list[dict], trap_id: str, level: str, tag: str | None = None) -> bool:
    for e in events:
        p = (e.get("unmapped") or {}).get("snare") or {}
        if p.get("trap_id") == trap_id and p.get("level") == level and (tag is None or tag in (p.get("tags") or [])):
            return True
    return False


def _json(text: str):
    try:
        return json.loads(text)
    except ValueError:
        return None


LOCAL_HOSTS = {"127.0.0.1", "::1", "localhost"}
EVENTS_URL_LINE = ("SNARE_TRAPS_EVENTS_URL must be an http address on this machine (127.0.0.1, [::1] or localhost) with a port, like "
                   "http://127.0.0.1:47120/__snare_traps/events. Nothing was sent.")


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *a, **k):
        return None  # a redirect is never followed off this machine


def events_url_ok(url: str) -> bool:
    try:
        parts = urlsplit(url)
        host = parts.hostname or ""
        port = parts.port
    except ValueError:
        return False
    return parts.scheme == "http" and host in LOCAL_HOSTS and port is not None and not parts.username and not parts.password


def url_events(url: str, token: str = "") -> list[dict] | None:
    """The alerts at a local address (Next.js: the runtime's SNARE_TRAPS_MEMORY_PORT endpoint). No proxy, no redirect."""
    if not events_url_ok(url):
        return None
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}), _NoRedirect)
    try:
        with opener.open(urllib.request.Request(url, headers={"user-agent": "snare-traps-verify", **({TOKEN_HEADER: token} if token else {})}), timeout=5) as r:
            data = json.loads(r.read(1_000_000))
    except (urllib.error.URLError, OSError, ValueError):
        return None
    if not isinstance(data, dict) or not isinstance(data.get("events"), list):
        return None
    return [e for e in data["events"] if isinstance(e, dict)]


def run_checks(plan: Plan, rq: request_tool.Requester, *, writes: bool, into: dict | None = None, read_events=None, token: str = ""):
    read = read_events or (lambda: _events(rq, token))
    before = read()
    if before is None:
        return None, None, None
    seen = {e.get("finding_info", {}).get("uid") for e in before}
    key = login = None
    key_re = re.compile(re.escape(plan.token_prefix) + r"[0-9a-f]{48}")
    login_re = re.compile(re.escape(plan.honey_local) + r"-[0-9a-f]{8}@" + re.escape(plan.honey_domain))
    expected: list[tuple[str, str, str | None]] = []  # (trap id, level, tag)
    notes: dict[str, str] = {}  # a detail a passing check still shows
    checks: dict[str, Check] = into if into is not None else {}  # `into` lets the caller keep what was gathered if a cap refuses a later request
    for t in plan.traps:
        if not t.enabled or not t.path:
            continue
        if t.type == "decoy_route":
            a = rq.exchange("signed_out", "GET", t.path)
            if a["status"] != EXPECT[t.respond]:
                checks[t.id] = Check(t.id, "FAIL", f"answered {a['status']}, expected {EXPECT[t.respond]}")
                continue
            expected.append((t.id, "probe", None))
        elif t.type == "decoy_document":
            a = rq.exchange("signed_out", "GET", t.path)
            if a["status"] != 200:
                checks[t.id] = Check(t.id, "FAIL", f"answered {a['status']}, expected 200")
                continue
            key = key or (key_re.search(a["text"]) or [None])[0]
            login = login or (login_re.search(a["text"]) or [None])[0]
            for v in (key, login):
                if v and v not in rq.secrets:
                    rq.secrets.append(v)
            expected.append((t.id, "bait", None))
        elif t.type == "rabbit_hole":
            path, ok = t.path, True
            for _ in range(t.bait_after + 1):
                a = rq.exchange("signed_out", "GET", path)
                page = _json(a["text"]) if a["status"] == 200 else None
                if not isinstance(page, dict) or not isinstance(page.get("next_cursor"), str):
                    checks[t.id] = Check(t.id, "FAIL", f"page did not carry a next_cursor (status {a['status']})")
                    ok = False
                    break
                path = f"{t.path}?cursor={quote(page['next_cursor'], safe='')}"
            if ok:
                expected.append((t.id, "bait", None))
        elif t.type == "ai_checkpoint":
            if not writes:
                checks[t.id] = Check(t.id, "NOT CHECKED", WRITES_OFF)
                continue
            page = _json(rq.exchange("signed_out", "GET", t.path)["text"])
            bad = None
            for _ in range(t.bait_after):
                if not isinstance(page, dict) or not isinstance(page.get("cursor"), str) or not isinstance(page.get("records"), list) or not page["records"]:
                    bad = "the checkpoint answer lacked a cursor or records"
                    break
                try:
                    record, value = solve(page["records"])
                except (KeyError, TypeError, IndexError):
                    bad = "a checkpoint record lacked bin, available or reserved"
                    break
                a = rq.exchange("signed_out", "POST", t.path, {"cursor": page["cursor"], "record": record, "value": value, "note": request_tool.PLACEHOLDER})
                page = _json(a["text"])
            if bad:
                checks[t.id] = Check(t.id, "FAIL", bad)
                continue
            expected.append((t.id, "bait", "ai_suspected"))
        elif t.type in schema.TOKEN_TYPES:
            value = honey_value(rq.repo, t.id, plan.token_prefix)
            if value is None:
                checks[t.id] = Check(t.id, "NOT CHECKED", HONEY_MISSING)
                continue
            if value not in rq.secrets:
                rq.secrets.append(value)
            hdr = {"authorization": f"Bearer {value}"}
            if t.type == "mcp_decoy":
                if not writes:
                    checks[t.id] = Check(t.id, "NOT CHECKED", WRITES_OFF)
                    continue
                a = rq.exchange("signed_out", "POST", t.path, {"jsonrpc": "2.0", "id": 1, "method": "initialize",
                                                              "params": {"clientInfo": {"name": "snare-verify-" + request_tool.PLACEHOLDER}}}, extra_headers=hdr)
                body = _json(a["text"])
                ok = a["status"] == 503 and isinstance(body, dict) and body.get("jsonrpc") == "2.0" and body.get("id") == 1 \
                    and isinstance(body.get("error"), dict) and body["error"].get("code") == -32000
                want = "503 with a JSON-RPC error"
            else:
                a = rq.exchange("signed_out", "GET", t.path, extra_headers=hdr)
                ok = a["status"] == 200 and _json(a["text"]) == {"status": "ok", "jobs": []}
                want = '200 with {"status":"ok","jobs":[]}'
            if not ok:
                checks[t.id] = Check(t.id, "FAIL", f"answered {a['status']}, expected {want}")
                continue
            expected.append((t.id, "credential", TOKEN_TAG[t.type]))
        elif t.type == "decoy_admin":
            a = rq.exchange("signed_out", "GET", t.path)
            if a["status"] != 200 or "<form" not in a["text"] or 'name="password"' not in a["text"]:
                checks[t.id] = Check(t.id, "FAIL", f"answered {a['status']} without a sign-in form, expected 200 with one")
                continue
            expected.append((t.id, "probe", None))
            if not writes:
                notes[t.id] = "viewed only: " + WRITES_OFF.replace("to check it", "to check the sign-in too")
                continue
            a = rq.exchange("signed_out", "POST", t.path, {"username": "snare-verify-" + request_tool.PLACEHOLDER, "password": request_tool.PLACEHOLDER})
            if a["status"] != 200 or "Invalid credentials" not in a["text"]:
                checks[t.id] = Check(t.id, "FAIL", f"a made-up sign-in answered {a['status']}, expected 200 with Invalid credentials")
                continue
            expected.append((t.id, "bait", "admin_login_attempt"))
        elif t.type == "clone_beacon":
            a = rq.exchange("signed_out", "GET", t.path)
            if a["status"] != 200 or not a["text"].startswith("(function(){") or _header(a, "cache-control") != "public, max-age=3600":
                checks[t.id] = Check(t.id, "FAIL", f"answered {a['status']} without the beacon script and its one-hour cache header")
                continue
            b = rq.exchange("signed_out", "GET", f"{t.path}?h=snare-verify.invalid")
            if b["status"] != 204:
                checks[t.id] = Check(t.id, "FAIL", f"the beacon request answered {b['status']}, expected 204")
                continue
            expected.append((t.id, "bait", "clone"))
    cred_key = next((t for t in plan.traps if t.type == "honey_credential" and t.kind == "api_key" and t.enabled), None)
    if cred_key:
        if key:
            if "authorization" in plan.token_headers:
                hdr = {"authorization": f"Bearer {key}"}
            elif "x-api-key" in plan.token_headers:
                hdr = {"x-api-key": key}
            else:
                hdr = None
                checks[cred_key.id] = Check(cred_key.id, "NOT CHECKED", "the plan reads the key from neither authorization nor x-api-key")
            if hdr:
                rq.exchange("signed_out", "GET", "/", extra_headers=hdr)
                expected.append((cred_key.id, "credential", None))
        else:
            checks[cred_key.id] = Check(cred_key.id, "NOT CHECKED", "no decoy document carried the honey key")
    cred_login = next((t for t in plan.traps if t.type == "honey_credential" and t.kind == "login" and t.enabled), None)
    if cred_login:
        if not plan.sign_in:
            checks[cred_login.id] = Check(cred_login.id, "NOT CHECKED", "the plan has no sign-in route")
        elif not writes:
            checks[cred_login.id] = Check(cred_login.id, "NOT CHECKED", WRITES_OFF)
        elif not login:
            checks[cred_login.id] = Check(cred_login.id, "NOT CHECKED", "no decoy document carried the honey login")
        else:
            field = (plan.sign_in.get("username_fields") or ["email"])[0]
            rq.exchange("signed_out", str(plan.sign_in.get("method", "POST")).upper(), plan.sign_in["path"], {field: login, "password": request_tool.PLACEHOLDER})
            expected.append((cred_login.id, "credential", None))
    after = read() or []
    new = [e for e in after if e.get("finding_info", {}).get("uid") not in seen]
    wanted: dict[str, list[tuple[str, str | None]]] = {}
    for trap_id, level, tag in expected:
        wanted.setdefault(trap_id, []).append((level, tag))
    for trap_id, wants in wanted.items():
        missing = next(((lv, tg) for lv, tg in wants if not _fired(new, trap_id, lv, tg)), None)
        if missing:
            checks[trap_id] = Check(trap_id, "FAIL", f"no {missing[0]} event{' tagged ' + missing[1] if missing[1] else ''} arrived")
        else:
            checks[trap_id] = Check(trap_id, "PASS", notes.get(trap_id, ""))
    order = [t.id for t in plan.traps]
    return sorted(checks.values(), key=lambda c: order.index(c.trap_id)), before, after


SEEN = ".snare/traps-verify-seen.json"
SEEN_MAX = 400


def _seen(repo: Path) -> list[str]:
    try:
        fd = os.open(repo / SEEN, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0))
        with os.fdopen(fd, encoding="utf-8") as fh:
            data = json.loads(fh.read(1_000_000))
    except (OSError, ValueError):
        return []
    return [u for u in data if isinstance(u, str)] if isinstance(data, list) else []


def _remember(repo: Path, uids: list[str]) -> None:
    keep = list(dict.fromkeys(_seen(repo) + uids))[-SEEN_MAX:]
    try:
        (repo / ".snare").mkdir(exist_ok=True)
        fd = os.open(repo / SEEN, os.O_WRONLY | os.O_CREAT | os.O_TRUNC | getattr(os, "O_NOFOLLOW", 0), 0o600)  # never follows a link
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            fh.write(json.dumps(keep))
    except OSError:
        pass  # the dedupe is a convenience: without it the next run may call old events stray


def _level(e: dict) -> str | None:
    return ((e.get("unmapped") or {}).get("snare") or {}).get("level")


def _uid(e: dict):
    return (e.get("finding_info") or {}).get("uid")


def _surface(repo: Path, url: str, env, runner) -> int | None:
    argv = [sys.executable, "-P", "-m", "snare_scanner.local", "attack", "--lanes", "surface", "--url", url, "--dir", str(repo)]
    if runner is not None:
        return runner(argv, dict(env))
    try:
        return subprocess.run(argv, env=dict(env), capture_output=True, timeout=900).returncode
    except subprocess.TimeoutExpired:
        return None


def run(repo: Path, env, url: str | None, out: TextIO, err: TextIO, *, attack: bool, deps: dict) -> int:
    plan, problems = schema.load(repo)
    if problems or plan is None:
        print("\n".join(problems) or "No traps planned yet. Run snare traps plan and snare traps install first.", file=err)
        return 2
    events_url = str(env.get("SNARE_TRAPS_EVENTS_URL") or "").strip()
    if events_url and not events_url_ok(events_url):
        print(EVENTS_URL_LINE, file=err)
        return 2
    # one session per run: the request tool counts requests per session name across all past runs, so a fixed name would hit its caps on the second run
    session = "traps-verify-" + (deps["stamp"]() if deps.get("stamp") else datetime.datetime.now(datetime.timezone.utc).strftime("%Y%m%dT%H%M%S"))
    try:
        # a full check sends up to 7 writes (the checkpoint's answers, the honey login, the decoy MCP and admin sign-in): a shell value still wins
        load_env = {**env} if "SNARE_WRITE_CAP" in env else {**env, "SNARE_WRITE_CAP": "12"}
        config = request_tool.load(repo, load_env, url, session=session, **({"resolve": deps["resolve"]} if deps.get("resolve") else {}))
    except request_tool.Refused as e:
        print(str(e), file=err)
        return 2
    if config.remote is not None:
        print("snare traps verify runs against your own machine only.", file=err)
        return 2
    rq = request_tool.Requester(repo, config, client_factory=deps.get("client_factory"))
    token = events_token_from(env)  # the alerts answer only with this; a missing token sends none and reads as "cannot see the alerts"
    read = (lambda: url_events(events_url, token)) if events_url else (lambda: _events(rq, token))
    gathered: dict[str, Check] = {}
    order = [t.id for t in plan.traps]

    def show(items) -> None:
        for c in sorted(items, key=lambda c: order.index(c.trap_id)):
            print(f"{c.outcome}  {c.trap_id}" + (f"  ({c.detail})" if c.detail else ""), file=out)

    try:
        checks, before, after = run_checks(plan, rq, writes=config.writes, into=gathered, read_events=read)
    except request_tool.Refused as e:
        for t in plan.traps:  # an alert is only read after the requests, so a trap the cap cut short is not checked
            if t.enabled and t.id not in gathered:
                gathered[t.id] = Check(t.id, "NOT CHECKED", "stopped by the request cap")
        show(gathered.values())
        print(str(e), file=err)
        return 2
    if checks is None:
        if events_url:
            print(f"Snare cannot read the trap alerts at {events_url}. Start your app with SNARE_TRAPS_SINK=memory, SNARE_TRAPS_SECRET and "
                  "SNARE_TRAPS_MEMORY_PORT set, set SNARE_TRAPS_EVENTS_TOKEN for this command (the token, not the secret), then run snare traps verify again.", file=err)
        else:
            print("Snare cannot see the trap alerts. Start your local copy with SNARE_TRAPS_SINK=memory and SNARE_TRAPS_SECRET set "
                  "(the traps runtime wired in), set SNARE_TRAPS_EVENTS_TOKEN for this command (the token, not the secret), then run snare traps verify again.", file=err)
        return 2
    show(checks)
    seen = set(_seen(repo))
    stray = [e for e in before if _level(e) in ("bait", "credential") and _uid(e) not in seen]
    if stray:
        n = len(stray)
        print(f"\n{n} bait or credential event{'s' if n != 1 else ''} arrived before verify ran. A real user should never cause {'one' if n == 1 else 'them'}: "
              f"if your own tests or browsing did, a trap sits where real traffic goes. Read {'it' if n == 1 else 'them'} at {EVENTS} on your local copy.", file=out)
    mine = [_uid(e) for e in [*before, *after] if _level(e) in ("bait", "credential") and _uid(e)]  # reported now (strays) or caused by this run
    _remember(repo, mine)
    if attack:
        known = {_uid(e) for e in after}
        code = _surface(repo, rq.config.url, env, deps.get("runner"))
        found_events = [e for e in (read() or []) if _uid(e) not in known]
        _remember(repo, [_uid(e) for e in found_events if _level(e) in ("bait", "credential") and _uid(e)])
        found = sorted({((e.get("unmapped") or {}).get("snare") or {}).get("trap_id") for e in found_events} - {None})
        missed = [t.id for t in plan.traps if t.path and t.enabled and t.id not in found]
        note = " (the surface attack timed out after 15 minutes)" if code is None else (f" (the attack exited {code}; see .snare/report)" if code not in (0, 1) else "")
        print(f"\nThe surface attack found: {', '.join(found) or 'no trap'}." + (f" It did not find: {', '.join(missed)}." if missed else "") + note, file=out)
    failed = any(c.outcome == "FAIL" for c in checks)
    return 1 if (failed or stray) else 0
