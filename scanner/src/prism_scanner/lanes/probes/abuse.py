"""The abuse lane: Prism's own requests, with no model and no outside program. Over plain HTTP to the --url address only:
  1. sign-in limit: wrong sign-ins with made-up addresses on the reserved .invalid domain (the shape of credential stuffing);
  2. account enumeration: does a wrong password for account A's address get another answer than one for an address with no account;
  3. route limits: each route listed under [abuse] in prism.scope.toml, sent as account A.
Every check sends at most `attempts` requests at the capped rate and stops at the first refusal. Account A's password goes only into the one
sign-in that proves the form works, and is never printed. Run last: once the app refuses this machine, later requests may be refused too."""
from __future__ import annotations

import re
import secrets as tokens
import time
from dataclasses import dataclass, field
from html import escape
from typing import Callable
from urllib.parse import quote, urljoin, urlparse

import httpx

from prism_scanner.crowd_session import NO_FORM, elsewhere, find_sign_in_form, open_client
from prism_scanner.attackers import for_abuse_finding
from prism_scanner.engines.common import scrub
from prism_scanner.engines.e2e import origin_of
from prism_scanner.findings import fingerprint
from prism_scanner.lanes.scope import AbuseScope, Caps, Route
from prism_scanner.lanes.shape import LaneFinding, LaneResult, finding_id, hide

LANE, LINE = "abuse", "attackers_blocked"
MAX_RATE = 20
PROBE_DOMAIN = "example.invalid"  # RFC 2606: never a real mailbox, so no real person's account is ever tried
REFUSAL_CODES = (423, 429, 503)
CHALLENGE = re.compile(r"captcha|turnstile|too many (?:attempts|requests|tries)|try again later|temporarily (?:locked|blocked)", re.I)
TAG = re.compile(r"<[^>]+>")
TOKEN = re.compile(r"[A-Za-z0-9_\-]{20,}")
HIDDEN_VALUE = re.compile(r'value="[^"]*"')
NO_ANSWER = "The app stopped answering after {n} {what}, so Prism stopped this check. Is it still running?"
TIME_CAP = "Stopped at the time cap (minutes_per_lane) after {n} {what}, before the check could finish."
SIGN_IN_FIX = ("Limit sign-in attempts per IP address and per account (for example answer 429 with Retry-After after 5 to 10 failures a minute), "
               "and show a challenge after repeated failures.")
PROXY_NOTE = ("Prism saw no sign of a limit anywhere. A limit that reads a proxy header such as X-Forwarded-For cannot fire for requests that come "
              "from this machine, so if yours works that way, try the lane on a staging address instead.")
ENUM_FIX = "Give the same answer, with the same status, for a wrong password and for an address that has no account."


@dataclass
class ProbeContext:
    url: str
    account: dict  # account A: username, password, sign_in_url
    headers: dict[str, str]
    caps: Caps
    abuse: AbuseScope
    secrets: list[str]
    client_factory: Callable[[], httpx.Client] = open_client
    now: Callable[[], float] = time.monotonic
    sleep: Callable[[float], None] = time.sleep
    token: Callable[[int], str] = tokens.token_hex


@dataclass
class Answer:
    status: int  # 0 when there was no answer
    body: str = ""
    retry_after: bool = False
    signed_in: bool = False


@dataclass
class _State:
    checks: list[tuple[str, str]] = field(default_factory=list)
    findings: list[LaneFinding] = field(default_factory=list)
    wrong: int = 0  # wrong sign-ins sent so far, by every check together
    limited: str | None = None  # how the sign-in limit showed itself, once it fired
    refused: bool = False  # a listed route refused a request


class Pacer:
    """At most `rate` requests a second, and none after the deadline."""

    def __init__(self, rate: int, now, sleep, deadline: float):
        self.gap, self.now, self.sleep, self.deadline, self.sent = 1.0 / max(1, rate), now, sleep, deadline, 0

    def next(self) -> bool:
        if self.sent:
            self.sleep(self.gap)
        if self.now() >= self.deadline:
            return False
        self.sent += 1
        return True


def refusal(a: Answer, first_body: str) -> str | None:
    """How the app refused, in a few words, or None. A challenge counts only when the first wrong answer did not show one already."""
    if a.status in REFUSAL_CODES:
        return f"answered {a.status}" + (" with Retry-After" if a.retry_after else "")
    if a.retry_after:
        return f"answered {a.status} with Retry-After"
    if CHALLENGE.search(a.body) and not CHALLENGE.search(first_body):
        return f"answered {a.status} with a challenge or a too-many-attempts message"
    return None


def shape(a: Answer, sent: list[str]) -> tuple[int, str]:
    """The answer with what changes on every try taken out: the address sent (as typed, escaped or encoded), hidden field values and long tokens."""
    text = a.body
    for v in sent:
        for form in (v, escape(v), quote(v, safe="")):
            text = text.replace(form, "")
    text = TOKEN.sub("", HIDDEN_VALUE.sub('value=""', text))
    return a.status, " ".join(text.split())


def visible(body: str, limit: int = 80) -> str:
    return " ".join(TAG.sub(" ", body).split())[:limit]


def _n(count: int, word: str) -> str:
    return f"{count} {word}{'' if count == 1 else 's'}"


def _finding(ctx: ProbeContext, key: str, severity: str, title: str, target: str, evidence: str, fix: str) -> LaneFinding:
    fp = fingerprint("abuse", key, urlparse(ctx.url).path or "/")
    s = ctx.secrets
    return LaneFinding(finding_id(LANE, fp), LANE, LINE, severity, hide(title, s), hide(target, s), hide(scrub(evidence, 200), s), "observed",
                       hide(fix, s), fp, attacker=for_abuse_finding(key.split("|")[0]),
                       check={"enumeration": "account enumeration:", "sign-in-limit": "sign-in limit:"}.get(key, f"{key.removeprefix('route|')}:"))


class _SignIn:
    def __init__(self, ctx: ProbeContext, client: httpx.Client, form: dict, target: str):
        self.ctx, self.client, self.form, self.target = ctx, client, form, target

    def send(self, username: str, password: str) -> Answer:
        data = {**self.form["hidden"], self.form["user"]: username, self.form["password"]: password}
        self.client.cookies.clear()  # every try is a fresh visitor: no session from an earlier try
        try:
            r = self.client.post(self.target, data=data, headers=self.ctx.headers)
        except httpx.HTTPError:
            return Answer(0)
        signed_in = (r.status_code < 400 and bool(self.client.cookies) and find_sign_in_form(r.text) is None
                     and elsewhere(r, self.ctx.url) is None)
        return Answer(r.status_code, r.text[:20_000], "retry-after" in r.headers, signed_in)


def _open_form(ctx: ProbeContext, client: httpx.Client) -> tuple[dict | None, str]:
    page = ctx.account["sign_in_url"]
    try:
        got = client.get(page, headers=ctx.headers)
    except httpx.HTTPError:
        return None, ""
    form = find_sign_in_form(got.text) if got.status_code < 400 else None
    target = urljoin(page, (form or {}).get("action") or page)
    if form is None or origin_of(target) != origin_of(ctx.url):
        return None, ""
    return form, target


def _made_up(ctx: ProbeContext) -> str:
    return f"prism-probe-{ctx.token(4)}@{PROBE_DOMAIN}"


def _wrong_password(ctx: ProbeContext) -> str:
    return f"prism-wrong-{ctx.token(6)}"


def _enumeration(ctx: ProbeContext, signin: _SignIn, pacer: Pacer, st: _State) -> Answer | None:
    """Two wrong passwords for account A's address, then two for made-up addresses. Returns the first wrong answer, for the limit check."""
    me = ctx.account["username"]
    tries = [(me, _wrong_password(ctx)), (me, _wrong_password(ctx)), (_made_up(ctx), _wrong_password(ctx)), (_made_up(ctx), _wrong_password(ctx))]
    got: list[tuple[str, Answer]] = []
    for user, pw in tries:
        if not pacer.next():
            st.checks.append(("NOT CHECKED", "account enumeration: " + TIME_CAP.format(n=st.wrong, what="wrong sign-ins")))
            return got[0][1] if got else None
        a = signin.send(user, pw)
        if a.status == 0:
            st.checks.append(("NOT CHECKED", "account enumeration: " + NO_ANSWER.format(n=st.wrong, what="wrong sign-ins")))
            return got[0][1] if got else None
        why = refusal(a, got[0][1].body if got else "")
        if why:
            st.limited = f"sign-in refused after {_n(st.wrong, 'wrong sign-in')} ({why})"
        st.wrong += 1  # a refused try still counts toward the attempts cap
        if why:
            st.checks.append(("NOT CHECKED", "account enumeration: the sign-in limit fired first, so the answers could not be compared."))
            return got[0][1] if got else a
        got.append((user, a))
    sent = [u for u, _ in got]
    mine = {shape(a, sent) for u, a in got if u == me}
    other = {shape(a, sent) for u, a in got if u != me}
    if len(mine) > 1 or len(other) > 1:
        st.checks.append(("NOT CHECKED", "account enumeration: the same wrong sign-in got different answers on two tries, so Prism could not compare them."))
    elif mine != other:
        a_me, a_other = got[0][1], got[2][1]
        st.findings.append(_finding(
            ctx, "enumeration", "medium", "Sign-in tells an attacker which addresses have an account", f"POST {urlparse(signin.target).path or '/'}",
            f"wrong password for account A's address: {a_me.status} {visible(a_me.body)}; for an address with no account: "
            f"{a_other.status} {visible(a_other.body)}", ENUM_FIX))
        st.checks.append(("FAIL", "account enumeration: a wrong password for account A's address got another answer than one for an address with no account."))
    else:
        st.checks.append(("PASS", "account enumeration: a wrong password for account A's address and for an address with no account got the same answer."))
    return got[0][1]


def _sign_in_limit(ctx: ProbeContext, signin: _SignIn, pacer: Pacer, st: _State, first: Answer | None) -> None:
    started = ctx.now()
    first_body = first.body if first else ""
    while not st.limited and st.wrong < ctx.abuse.attempts:
        if not pacer.next():
            st.checks.append(("NOT CHECKED", "sign-in limit: " + TIME_CAP.format(n=st.wrong, what="wrong sign-ins")))
            return
        a = signin.send(_made_up(ctx), _wrong_password(ctx))
        if a.status == 0:
            st.checks.append(("NOT CHECKED", "sign-in limit: " + NO_ANSWER.format(n=st.wrong, what="wrong sign-ins")))
            return
        if a.signed_in:
            st.checks.append(("NOT CHECKED", "sign-in limit: a made-up address was let in, which Prism did not expect. Check the sign-in by hand."))
            return
        why = refusal(a, first_body)
        if why:
            st.limited = f"sign-in refused after {_n(st.wrong, 'wrong sign-in')} ({why})"
        st.wrong += 1
        first_body = first_body or a.body
    if st.limited:
        st.checks.append(("PASS", f"sign-in limit: {st.limited}."))
        return
    took = max(1, round(ctx.now() - started))
    st.findings.append(_finding(
        ctx, "sign-in-limit", "high", "Sign-in has no limit on wrong attempts", f"POST {urlparse(signin.target).path or '/'}",
        f"{st.wrong} wrong sign-ins, most with a different made-up address, in about {took} s were all answered as ordinary wrong passwords",
        SIGN_IN_FIX))
    st.checks.append(("FAIL", f"sign-in limit: {st.wrong} wrong sign-ins were all answered, none refused (credential stuffing works at full speed)."))


def _route(ctx: ProbeContext, client: httpx.Client, cookies: dict, route: Route, pacer: Pacer, st: _State) -> None:
    url = urljoin(ctx.url, route.path)
    headers = {**ctx.headers, "Cookie": "; ".join(f"{k}={v}" for k, v in sorted(cookies.items()))}
    if route.body is not None:
        headers["Content-Type"] = "application/json"
    served = 0
    first_body = ""
    client.cookies.clear()  # only account A's session, sent in the Cookie header, never a cookie left by a wrong sign-in
    for _ in range(ctx.abuse.attempts):
        if not pacer.next():
            st.checks.append(("NOT CHECKED", f"{route.label}: " + TIME_CAP.format(n=served, what="requests")))
            return
        try:
            r = client.request(route.method, url, headers=headers, content=route.body.encode("utf-8") if route.body is not None else None)
            a = Answer(r.status_code, r.text[:20_000], "retry-after" in r.headers)
        except httpx.HTTPError:
            a = Answer(0)
        if a.status == 0:
            st.checks.append(("NOT CHECKED", f"{route.label}: " + NO_ANSWER.format(n=served, what="requests")))
            return
        why = refusal(a, first_body)
        if why:
            st.refused = True
            st.checks.append(("PASS", f"{route.label}: refused after {_n(served, 'request')} as account A ({why})."))
            return
        if not 200 <= a.status < 300:
            st.checks.append(("NOT CHECKED", f"{route.label}: answered {a.status} after {_n(served, 'request')}, which is neither served nor a limit. "
                                             "Check the method, path and body in prism.scope.toml."))
            return
        served += 1
        first_body = first_body or a.body
    st.findings.append(_finding(
        ctx, f"route|{route.label}", "high", f"No limit on {route.label}", f"{route.label} as account A",
        f"{served} of {served} requests as account A were served, none refused", f"Add a rate limit to {route.path}, per user and per IP address."))
    st.checks.append(("FAIL", f"{route.label}: {served} requests as account A were all served, none refused."))


def run(ctx: ProbeContext) -> LaneResult:
    result = LaneResult(LANE, LINE, "not_checked", tool="prism", kind="probe")
    st = _State()
    pacer = Pacer(min(ctx.caps.rate_per_second, MAX_RATE), ctx.now, ctx.sleep, ctx.now() + ctx.caps.minutes_per_lane * 60)
    with ctx.client_factory() as client:
        form, target = _open_form(ctx, client)
        if form is None:
            result.reason = NO_FORM.format(who="account A")
            return result
        signin = _SignIn(ctx, client, form, target)
        pacer.next()
        mine = signin.send(ctx.account["username"], ctx.account["password"])
        if not mine.signed_in:
            result.reason = NO_FORM.format(who="account A")
            return result
        cookies = {c.name: c.value for c in client.cookies.jar}
        ctx.secrets = [*ctx.secrets, *(v for v in cookies.values() if len(v) >= 8)]
        first = _enumeration(ctx, signin, pacer, st)
        for route in ctx.abuse.routes:
            _route(ctx, client, cookies, route, pacer, st)
        _sign_in_limit(ctx, signin, pacer, st, first)
    result.checks, result.findings = st.checks, st.findings
    stuck = [text for state, text in st.checks if state == "NOT CHECKED"]
    if stuck:
        result.reason = stuck[0]
        return result
    result.state = "ran"
    if not st.limited and not st.refused:
        result.note = PROXY_NOTE
    passed = [text for state, text in st.checks if state == "PASS"]
    if passed and not st.findings:
        result.proof = "Abuse lane: " + "; ".join(passed).replace(".;", ";").rstrip(".") + "."
    return result


def lane(url: str, account: dict, headers: dict[str, str], caps: Caps, abuse: AbuseScope, secrets: list[str],
         client_factory: Callable[[], httpx.Client] | None = None) -> LaneResult:
    """What local.py calls: one run of the abuse lane against --url as account A."""
    ctx = ProbeContext(url, account, headers, caps, abuse, list(secrets))
    if client_factory is not None:
        ctx.client_factory = client_factory
    return run(ctx)
