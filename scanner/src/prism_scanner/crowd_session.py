"""Plain HTTP for prism crowd, with no browser: sign in by filling the same plain form the crawl fills (a user name or email field, a
password field and a button, no captcha, code or second step), and read pages as a session. Only GET requests to --url's origin, never a
write besides the sign-in form itself. Session cookies are secrets: they are returned to the caller and never printed or saved."""
from __future__ import annotations

import re
import time
from dataclasses import dataclass, field
from html.parser import HTMLParser
from typing import Callable
from urllib.parse import urljoin

import httpx

from prism_scanner.engines.e2e import MAX_BODY, origin_of

USER_FIELD = re.compile(r"e-?mail|user|login|account", re.I)
NO_FORM = ("Prism could not sign in as {who} over plain HTTP. This sign-in handles a plain form only: a user name or email field, a password "
           "field and a button, with no captcha, code or second step, and no sign-in that only works with JavaScript. Check the account "
           "details, and set PRISM_SIGN_IN_URL if the form is not at /login.")

NO_TOKEN = ("{who} signed in with a token (PRISM_SIGN_IN_TOKEN or a token saved by prism signin), and this lane sends a session cookie only, "
            "so it was not checked. The request tool, the matrix, the race runner, replays and the generated locks send the token.")


def form_failed(who: str, page: str, status: int | None) -> str:
    """NO_FORM plus the method tried, the status code and the one setting to change (never a value)."""
    from urllib.parse import urlparse

    where = urlparse(page).path or "/"
    code = f"the page answered {status}" if status else "the page could not be read"
    return (NO_FORM.format(who=who) + f" Method tried: plain form at {where} ({code}). Setting to change: PRISM_SIGN_IN_URL, "
            "or PRISM_SIGN_IN_API if your app signs in through a JSON route like /api/login.")


ELSEWHERE = ("Signing in as {who} went to another address ({place}). Prism never sends your test accounts, cookies or PRISM_HEADER anywhere "
             "but your app's own address, so it did not follow it, and this was not checked.")


class _Forms(HTMLParser):
    def __init__(self) -> None:
        super().__init__()
        self.forms: list[dict] = []
        self._open: dict | None = None

    def handle_starttag(self, tag, attrs):
        a = {k: (v or "") for k, v in attrs}
        if tag == "form":
            self._open = {"action": a.get("action", ""), "method": (a.get("method") or "get").lower(), "inputs": []}
            self.forms.append(self._open)
        elif tag == "input" and self._open is not None:
            self._open["inputs"].append({"name": a.get("name", ""), "type": (a.get("type") or "text").lower(), "value": a.get("value", "")})

    def handle_endtag(self, tag):
        if tag == "form":
            self._open = None


def find_sign_in_form(html: str) -> dict | None:
    """The first POST form with a password field: where it goes, the user and password field names, and its hidden fields."""
    parser = _Forms()
    parser.feed(html)
    for f in parser.forms:
        named = [i for i in f["inputs"] if i["name"]]
        password = next((i["name"] for i in named if i["type"] == "password"), None)
        if f["method"] != "post" or not password:
            continue
        user = next((i["name"] for i in named if i["type"] in ("email", "text") and USER_FIELD.search(i["name"])), None)
        user = user or next((i["name"] for i in named if i["type"] in ("email", "text")), None)
        if not user:
            continue
        hidden = {i["name"]: i["value"] for i in named if i["type"] == "hidden"}
        return {"action": f["action"], "user": user, "password": password, "hidden": hidden}
    return None


@dataclass
class Session:
    label: str
    cookies: dict[str, str] = field(default_factory=dict)
    auth: dict[str, str] = field(default_factory=dict)  # a token the account signed in with, as the header it travels in (Authorization: Bearer ...)
    token_values: list[str] = field(default_factory=list)  # the token and the whole header value: secrets, hidden wherever Prism prints

    def header(self) -> str:
        return "; ".join(f"{k}={v}" for k, v in sorted(self.cookies.items()))

    def request_headers(self) -> dict[str, str]:
        """Everything this session adds to a request: the Cookie header (when there are cookies) and the token header (when there is a token)."""
        out = dict(self.auth)
        if self.cookies:
            out["Cookie"] = self.header()
        return out

    def secret_values(self) -> list[str]:
        """Every value that must never be printed: each cookie value, the token and the header it travels in."""
        return [v for v in (*self.cookies.values(), *self.token_values) if v]


def open_client() -> httpx.Client:
    # The app is on this machine (or one the person owns): HTTP_PROXY and friends must not see it.
    return httpx.Client(trust_env=False, timeout=10, follow_redirects=False)


def elsewhere(r: httpx.Response, url: str) -> str | None:
    """The other origin an answer redirects to, or None. Prism follows no redirect, and a sign-in answered with one is not a sign-in."""
    where = r.headers.get("location")
    if not (300 <= r.status_code < 400 and where):
        return None
    try:
        place = origin_of(urljoin(str(r.request.url), where))
        return place if place != origin_of(url) else None
    except ValueError:
        return "an unreadable address"


def sign_in(label: str, account: dict, url: str, headers: dict, client_factory: Callable[[], httpx.Client] = open_client) -> tuple[Session | None, str | None]:
    """One fresh session for the account, or the plain reason it could not sign in. The password goes only into the form post."""
    who = f"account {label}"
    if account.get("session"):  # signed in once by the person (prism signin): reuse that session, never a password
        from prism_scanner import signin

        return signin.resume(label, account, url, headers, client_factory)
    if account.get("api"):  # a sign-in through the app's JSON API (PRISM_SIGN_IN_API), cookies or a token
        from prism_scanner import api_signin

        return api_signin.sign_in(label, account, url, headers, client_factory)
    page = account["sign_in_url"]
    if origin_of(page) != origin_of(url):
        return None, "PRISM_SIGN_IN_URL must be on the same address as --url. Prism never sends your test accounts to another address."
    try:
        with client_factory() as client:
            got = client.get(page, headers=headers)
            if place := elsewhere(got, url):
                return None, ELSEWHERE.format(who=who, place=place)
            form = find_sign_in_form(got.text) if got.status_code < 400 else None
            if not form:
                return None, form_failed(who, page, got.status_code)
            target = urljoin(page, form["action"] or page)
            if origin_of(target) != origin_of(url):
                return None, form_failed(who, page, got.status_code)
            data = {**form["hidden"], form["user"]: account["username"], form["password"]: account["password"]}
            sent = client.post(target, data=data, headers=headers)
            if place := elsewhere(sent, url):
                return None, ELSEWHERE.format(who=who, place=place)
            cookies = {c.name: c.value for c in client.cookies.jar}
            still_form = sent.status_code < 300 and find_sign_in_form(sent.text) is not None
            if sent.status_code >= 400 or not cookies or still_form:
                return None, form_failed(who, target, sent.status_code)
            return Session(label, cookies), None
    except httpx.HTTPError:
        return None, f"Prism could not reach the sign-in page for {who}. Start your app, or check the address."


def fetch(urls: list[str], session: Session | None, headers: dict, *, client_factory: Callable[[], httpx.Client] = open_client,
          rate_per_second: int = 10, now: Callable[[], float] = time.time, sleep: Callable[[float], None] = time.sleep,
          deadline: float | None = None) -> list[dict]:
    """GET each address as the session (None: signed out), at most rate_per_second, stopping at the deadline. One row per address answered:
    url, status (0 when there was no answer) and the body, cut to MAX_BODY. An address not reached before the deadline has no row."""
    gap = 1.0 / max(1, rate_per_second)
    sent = dict(headers)
    if session is not None:
        sent.update(session.request_headers())
    rows: list[dict] = []
    with client_factory() as client:
        for i, u in enumerate(urls):
            if i:
                sleep(gap)
            if deadline is not None and now() >= deadline:
                break
            try:
                r = client.get(u, headers=sent)
                rows.append({"url": u, "status": r.status_code, "body": r.text[:MAX_BODY]})
            except httpx.HTTPError:
                rows.append({"url": u, "status": 0, "body": ""})
    return rows
