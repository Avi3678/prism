"""The inject lane: a small, safe, keyless check of GET parameters, with Snare's own requests over plain HTTP (no model, no browser, no account).
For each parameter on a same-origin link or GET form the surface crawl found (at most MAX_PARAMS), two harmless checks:
  1. reflected input: a unique inert marker with < " ' > in it; a hit is the page (text/html) giving it back with those characters unescaped,
     outside a script and outside a comment, confirmed by a second marker. The marker is never run: Snare sends text and reads text.
  2. a SQL error: the original value plus one single quote; a hit is a database error message that the page did not show with the original
     value, confirmed by the doubled quote answering without it. Snare stops at the error: no data is asked for, no sqlmap, nothing that changes data.
What it cannot see, and says so: stored, DOM, blind and time-based injection, POST bodies, JSON APIs, headers and cookies, pages behind a sign-in,
and anything in source code. Bodies are never printed: evidence quotes at most 80 characters around the marker or the error."""
from __future__ import annotations

import re
import secrets as tokens
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Callable
from urllib.parse import parse_qsl, urlencode, urlparse

import httpx

from snare_scanner.crowd_session import open_client
from snare_scanner.engines.common import scrub
from snare_scanner.findings import fingerprint
from snare_scanner.lanes.probes import surface
from snare_scanner.lanes.probes.abuse import Pacer
from snare_scanner.lanes.scope import Caps
from snare_scanner.lanes.shape import LaneFinding, LaneResult, finding_id, hide, plain_path

LANE, LINE, ATTACKER = "inject", "attackers_blocked", "input-prober"
MAX_RATE, MAX_PARAMS, MAX_REQUESTS, EVIDENCE_CHARS = 10, 20, 40, 80
SQL_ERRORS = re.compile(r"syntax error at or near|unterminated quoted string|You have an error in your SQL syntax|SQLITE_ERROR|unrecognized token|"
                        r"Unclosed quotation mark|ORA-0\d", re.I)
DROPPED = re.compile(r"<!--.*?-->|<script\b.*?</script\s*>|<style\b.*?</style\s*>", re.I | re.S)  # where an echoed marker is not an HTML context
POST_LINE = ("NOT CHECKED", "post forms: not tried (Snare sends no payloads in POST bodies)")
REFLECT_FIX = ("Escape the value where the page prints it (HTML-encode < > \" ' & for the place it lands) or use your framework's template escaping, and send a "
               "Content-Security-Policy header as a second layer.")
SQL_FIX = "Pass the value to the database as a bound parameter (a prepared statement or your ORM's query builder), never by joining it into the SQL text."
DEV_NOTE = " On this machine development servers show errors by design, so this is medium and does not hold the merge by default."


def marker(token: str) -> str:
    return f"prsm<\"'>{token}"


@dataclass
class InjectContext:
    url: str
    headers: dict[str, str]
    caps: Caps
    secrets: list[str]
    remote: bool = False
    client_factory: Callable[[], httpx.Client] = open_client
    now: Callable[[], float] = time.monotonic
    sleep: Callable[[float], None] = lambda seconds: time.sleep(seconds)  # looked up when called, so a test can stub the wait
    token: Callable[[], str] = lambda: tokens.token_hex(4)
    deadline: float = float("inf")


@dataclass
class _State:
    checks: list[tuple[str, str]] = field(default_factory=list)
    findings: list[LaneFinding] = field(default_factory=list)
    tried: int = 0
    reflected: int = 0
    broken: int = 0
    capped: bool = False


def _n(count: int, word: str) -> str:
    return f"{count} {word}{'' if count == 1 else 's'}"


def _around(text: str, start: int, end: int) -> str:
    """At most EVIDENCE_CHARS characters of the page around [start, end), with white space squeezed."""
    room = max(0, EVIDENCE_CHARS - (end - start))
    return re.sub(r"\s+", " ", text[max(0, start - room // 2):end + room - room // 2])[:EVIDENCE_CHARS]


def _finding(ctx: InjectContext, key: str, severity: str, title: str, target: str, evidence: str, fix: str, candidate: dict | None = None) -> LaneFinding:
    fp = fingerprint("inject", key)
    s = ctx.secrets
    return LaneFinding(finding_id(LANE, fp), LANE, LINE, severity, hide(title, s), hide(target, s), hide(scrub(evidence, 300), s), "observed", hide(fix, s), fp, attacker=ATTACKER, candidate=candidate,
                       check="reflected input:" if key.startswith("reflect|") else "sql errors:")


def _candidate(klass: str, path: str, param: str) -> dict | None:
    return {"class": klass, "path": path, "param": param} if plain_path(path) and len(param) <= 64 else None  # the name only, never a value


def _targets(seeds: list[str]) -> list[tuple[str, str, list[tuple[str, str]], int]]:
    """(path, parameter, all its parameters, index of this one): one per path and name, never a path the crawl skip rule names or one off this address."""
    out, seen = [], set()
    for seed in seeds:
        u = urlparse(seed)
        if not seed.startswith("/") or seed.startswith("//") or surface.skipped(seed):
            continue
        params = parse_qsl(u.query, keep_blank_values=True)
        for i, (k, _) in enumerate(params):
            if (u.path, k) not in seen:
                seen.add((u.path, k))
                out.append((u.path, k, params, i))
    return out


def _with(path: str, params: list[tuple[str, str]], i: int, value: str) -> str:
    sent = list(params)
    sent[i] = (sent[i][0], value)
    return f"{path}?{urlencode(sent)}"


def reflects(r: httpx.Response | None, marker: str) -> int | None:
    """Where the marker sits in the page text outside scripts, styles and comments, or None."""
    if r is None or "html" not in r.headers.get("content-type", "").lower():
        return None
    body = DROPPED.sub(lambda m: " " * len(m.group(0)), r.text)
    at = body.find(marker)
    return at if at >= 0 else None


def run(ctx: InjectContext, seeds: list[str]) -> LaneResult:
    result = LaneResult(LANE, LINE, "not_checked", tool="snare", kind="probe")
    st = _State()
    targets = _targets(seeds)
    result.checks = [POST_LINE]
    if not targets:
        result.reason = ("No page with a parameter was found signed out, so no input was tried. Snare looks at same-address links with a ?query "
                         "and forms that use GET.")
        result.checks.insert(0, ("NOT CHECKED", "reflected input and sql errors: no page with a parameter was found signed out"))
        return result
    ctx.deadline = ctx.now() + ctx.caps.minutes_per_lane * 60
    pacer = Pacer(min(ctx.caps.rate_per_second, MAX_RATE), ctx.now, ctx.sleep, ctx.deadline)

    def get(path: str) -> httpx.Response | None:
        if pacer.sent >= MAX_REQUESTS or surface.skipped(path):
            st.capped = st.capped or pacer.sent >= MAX_REQUESTS
            return None
        return surface._get(ctx, client, pacer, path)  # the address is the --url origin plus a path, checked again before the send

    with ctx.client_factory() as client:
        for path, key, params, i in targets[:MAX_PARAMS]:
            if pacer.sent >= MAX_REQUESTS:
                break
            original = params[i][1]
            first = marker(ctx.token())
            r = get(_with(path, params, i, first))
            if r is None:
                break
            st.tried += 1
            at = reflects(r, first)
            if at is not None:
                second = marker(ctx.token())
                again = get(_with(path, params, i, second))
                if reflects(again, second) is not None:
                    st.reflected += 1
                    body = DROPPED.sub(lambda m: " " * len(m.group(0)), r.text)
                    st.findings.append(_finding(
                        ctx, f"reflect|{path}|{key}", "medium", f"Input comes back unescaped in the page (reflected XSS risk): ?{key}= on {path}", f"GET {path}?{key}=...",
                        f"GET {path} with ?{key}= set to a harmless marker answered {r.status_code} as a page that repeats it with < and \" unescaped, twice with two markers "
                        f"(Snare sent text and read text; it ran nothing). Around the marker: [{_around(body, at, at + len(first))}]", REFLECT_FIX,
                        _candidate("reflected-input", path, key)))
            quoted = get(_with(path, params, i, original + "'"))
            hit = SQL_ERRORS.search(quoted.text) if quoted is not None else None
            if hit and quoted is not None:
                base, double = get(_with(path, params, i, original)), None
                if base is not None and not SQL_ERRORS.search(base.text):
                    double = get(_with(path, params, i, original + "''"))
                if double is not None and not SQL_ERRORS.search(double.text):
                    st.broken += 1
                    st.findings.append(_finding(
                        ctx, f"sql|{path}|{key}", "high" if ctx.remote else "medium", f"A quote in ?{key}= on {path} breaks the database query (SQL injection risk)",
                        f"GET {path}?{key}=...'",
                        f"GET {path} with one quote added to ?{key}= answered {quoted.status_code} with a database error; the original value and a doubled quote did not. "
                        f"Snare stopped at the error and asked for no data.{'' if ctx.remote else DEV_NOTE} Around it: [{_around(quoted.text, hit.start(), hit.end())}]", SQL_FIX,
                        _candidate("sql-error", path, key)))
    if not st.tried:
        result.reason = f"Snare got no answer to its requests to {ctx.url}, so no input was tried. Is the app still running?"
        result.checks.insert(0, ("NOT CHECKED", "reflected input and sql errors: no answer to the requests"))
        return result
    left = len(targets) - st.tried
    cap = f" ({_n(left, 'more parameter')} not reached: Snare sends at most {MAX_PARAMS} parameters and {MAX_REQUESTS} requests)" if left > 0 else ""
    tried = _n(st.tried, "parameter")
    result.checks.insert(0, ("FAIL", f"reflected input: {st.reflected} of {tried} came back unescaped{cap}") if st.reflected else
                         ("PASS", f"reflected input: {tried} tried, nothing came back unescaped{cap}"))
    result.checks.insert(1, ("FAIL", f"sql errors: a single quote broke the database query on {st.broken} of {tried}{cap}") if st.broken else
                         ("PASS", f"sql errors: {tried} tried, no database error came back for a single quote{cap}"))
    result.findings = st.findings
    result.state = "ran"
    return result


def lane(url: str, headers: dict[str, str], caps: Caps, secrets: list[str], workdir: Path, *, remote: bool = False, seeds: list[str] | None = None,
         client_factory: Callable[[], httpx.Client] | None = None, now: Callable[[], float] | None = None,
         sleep: Callable[[float], None] | None = None, token: Callable[[], str] | None = None) -> LaneResult:
    """What local.py calls. seeds are the surface lane's; with none given (the surface lane did not run) the crawl runs here first, signed out."""
    ctx = InjectContext(url, dict(headers), caps, list(secrets), remote)
    for name, value in (("client_factory", client_factory), ("now", now), ("sleep", sleep), ("token", token)):
        if value is not None:
            setattr(ctx, name, value)
    if seeds is None:
        seeds = surface.discover(url, headers, caps, secrets, client_factory=client_factory, now=now, sleep=sleep)
    return run(ctx, list(seeds))
