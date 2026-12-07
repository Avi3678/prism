"""Sign in through the app's own JSON API (a POST to something like /api/login), and keep either the cookies the answer sets or a token
the answer holds (a JWT sent back as Authorization: Bearer).

The settings (the person's own .prism/local.env, or their shell; never committed with values):
  PRISM_SIGN_IN_API     a path on the app's own address, like /api/login. The request is a POST of a JSON body.
  PRISM_SIGN_IN_BODY    the JSON body as a template. Only {username} and {password} may stand in it, each inside a quoted text value.
                        Default: {"email":"{username}","password":"{password}"}
  PRISM_SIGN_IN_TOKEN   a JSON path to the token in the answer, like $.token or $.data.access_token. When set, every later request carries it
                        as `Authorization: Bearer <token>`; when it is not set, the cookies the answer sets are used instead.
  PRISM_SIGN_IN_HEADER  the header that carries the token (default Authorization).
  PRISM_SIGN_IN_PREFIX  what stands before the token in that header (default "Bearer ").

The request is sent to the same address as the app and nowhere else, follows no redirect, and carries only the test account's own values.
The token is a secret the moment it is read: it joins the values Prism hides, and it is never shown to a model, never written to a report, a
log line, a lock file or an MCP answer. Nothing here sends the token anywhere but to the app it came from."""
from __future__ import annotations

import base64
import json
import re
import time
from typing import Callable, Mapping
from urllib.parse import urljoin, urlparse

import httpx

from prism_scanner.engines.e2e import origin_of

DEFAULT_BODY = '{"email":"{username}","password":"{password}"}'
DEFAULT_HEADER, DEFAULT_PREFIX = "Authorization", "Bearer "
KEYS = ("PRISM_SIGN_IN_API", "PRISM_SIGN_IN_BODY", "PRISM_SIGN_IN_TOKEN", "PRISM_SIGN_IN_HEADER", "PRISM_SIGN_IN_PREFIX")
PLACEHOLDER = re.compile(r"\{(\w+)\}")
ALLOWED = ("username", "password")
TOKEN_PATH = re.compile(r"\$(?:\.[A-Za-z_][\w-]{0,63}|\[\d{1,4}\]){1,8}")
PATH_STEP = re.compile(r"\.([A-Za-z_][\w-]*)|\[(\d+)\]")
HEADER_NAME = re.compile(r"[A-Za-z0-9-]{1,64}")
PREFIX = re.compile(r"[\x20-\x7e]{0,32}")
TOKEN_VALUE = re.compile(r"[\x21-\x7e]{8,8192}")
JWT = re.compile(r"[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]*")
MAX_BODY = 4096
NOT_CHECKED_JWT = "The token the sign-in route gave {who} has already expired (its exp time has passed). This was not checked."


def _escaped(value: str) -> str:
    return json.dumps(value, ensure_ascii=True)[1:-1]


def render(template: str, username: str, password: str) -> bytes:
    """The JSON body with the two values put in, escaped for a JSON string. One pass: a value that holds {password} is not filled in again."""
    values = {"username": username, "password": password}
    return PLACEHOLDER.sub(lambda m: _escaped(values[m.group(1)]) if m.group(1) in values else m.group(0), template).encode("ascii")


def template_problem(template: str) -> str | None:
    """Why the body template cannot be used, or None. Only {username} and {password}, each inside a text value, and the result is a JSON object."""
    for m in PLACEHOLDER.finditer(template):
        if m.group(1) not in ALLOWED:
            return (f"PRISM_SIGN_IN_BODY may hold only {{username}} and {{password}} as placeholders, not {{{m.group(1)}}}. "
                    "Prism puts nothing else of yours into a sign-in request.")
    if len(template) > MAX_BODY:
        return f"PRISM_SIGN_IN_BODY is longer than {MAX_BODY} characters."
    try:
        sample = json.loads(render(template, 'a"b\\c', "d\ne"))
    except ValueError:
        return ("PRISM_SIGN_IN_BODY must be a JSON object, with {username} and {password} inside quoted text, "
                'like {"email":"{username}","password":"{password}"}.')
    if not isinstance(sample, dict):
        return "PRISM_SIGN_IN_BODY must be a JSON object."
    return None


def header_settings(env: Mapping[str, str]) -> tuple[str, str, list[str]]:
    """(the header a token travels in, what stands before it, the problems). Also used for a token saved by prism signin."""
    problems: list[str] = []
    header = (env.get("PRISM_SIGN_IN_HEADER") or DEFAULT_HEADER).strip()
    if not HEADER_NAME.fullmatch(header):
        problems.append("PRISM_SIGN_IN_HEADER must be a header name like Authorization.")
        header = DEFAULT_HEADER
    prefix = env.get("PRISM_SIGN_IN_PREFIX")
    prefix = DEFAULT_PREFIX if prefix is None else prefix
    if not PREFIX.fullmatch(prefix):
        problems.append("PRISM_SIGN_IN_PREFIX must be plain text of at most 32 characters, like Bearer.")
        prefix = DEFAULT_PREFIX
    if re.fullmatch(r"[A-Za-z]+", prefix):
        prefix += " "  # Bearer and Bearer  are the same wish: a word is followed by a space
    return header, prefix, problems


def read(env: Mapping[str, str], url: str) -> tuple[dict | None, list[str]]:
    """(the API sign-in settings, or None when PRISM_SIGN_IN_API is not set) and one plain problem per wrong value. Never a value in a problem."""
    raw = (env.get("PRISM_SIGN_IN_API") or "").strip()
    other = [k for k in ("PRISM_SIGN_IN_BODY", "PRISM_SIGN_IN_TOKEN") if (env.get(k) or "").strip()]
    if not raw:
        return None, ([f"{other[0]} is set, but PRISM_SIGN_IN_API is not, so it does nothing. Set PRISM_SIGN_IN_API to your login route, like /api/login."]
                      if other else [])
    problems: list[str] = []
    target = urljoin(url, raw)
    if urlparse(target).scheme not in ("http", "https") or "#" in raw or any(ord(c) < 0x21 or ord(c) > 0x7e for c in raw):
        return None, ["PRISM_SIGN_IN_API must be a path like /api/login (or an address with the same host and port as your app)."]
    body = env.get("PRISM_SIGN_IN_BODY") or DEFAULT_BODY
    if template_problem(body):
        problems.append(template_problem(body))
    token = (env.get("PRISM_SIGN_IN_TOKEN") or "").strip() or None
    if token and not TOKEN_PATH.fullmatch(token):
        problems.append("PRISM_SIGN_IN_TOKEN must be a path into the answer like $.token or $.data.access_token.")
    header, prefix, bad = header_settings(env)
    problems += bad
    if problems:
        return None, problems
    return {"url": target, "body": body, "token": token, "header": header, "prefix": prefix}, []


def pick(node, path: str):
    """The value at a JSON path like $.data.items[0].token, or None."""
    for m in PATH_STEP.finditer(path[1:]):
        key, index = m.group(1), m.group(2)
        try:
            node = node[key] if key is not None else node[int(index)]
        except (KeyError, IndexError, TypeError):
            return None
    return node


def jwt_exp(token: str) -> float | None:
    """The exp time of a JWT, or None when it is not one or holds none. Read without any check of the signature: it only tells when to stop trying."""
    if not JWT.fullmatch(token or ""):
        return None
    try:
        part = token.split(".")[1]
        data = json.loads(base64.urlsafe_b64decode(part + "=" * (-len(part) % 4)))
        exp = data.get("exp") if isinstance(data, dict) else None
    except (ValueError, UnicodeError):
        return None
    return float(exp) if isinstance(exp, (int, float)) and not isinstance(exp, bool) else None


def jwt_expired(token: str, now: float | None = None) -> bool:
    exp = jwt_exp(token)
    return exp is not None and exp <= (time.time() if now is None else now)


def auth_headers(api_or_none: Mapping | None, token: str) -> dict[str, str]:
    api = api_or_none or {}
    return {api.get("header") or DEFAULT_HEADER: (DEFAULT_PREFIX if api.get("prefix") is None else api["prefix"]) + token}


def secret_forms(token: str, headers: Mapping[str, str]) -> list[str]:
    """Every shape the token can be printed in: the bare token and the whole header value."""
    return [v for v in (token, *headers.values()) if v]


def tokens_of(account: Mapping) -> list[str]:
    """The token of a saved session of this account, if any, as a list (for the lists of values to hide)."""
    s = account.get("session") if isinstance(account, Mapping) else None
    return [s["token"]] if s and s.get("token") else []


def sign_in(label: str, account: dict, url: str, headers: dict, client_factory: Callable[[], httpx.Client]):
    """(Session, None) or (None, the plain reason). The one POST goes to the app's own address only; a redirect is never followed."""
    from prism_scanner import crowd_session

    api = account["api"]
    who = f"account {label}"
    where = urlparse(api["url"]).path or "/"
    if origin_of(api["url"]) != origin_of(url):
        return None, ("PRISM_SIGN_IN_API must be on the same address as the app. Prism never sends your test accounts to another address, so nothing was sent.")
    sent = {**headers, "Content-Type": "application/json", "Accept": "application/json"}
    try:
        with client_factory() as client:
            r = client.post(api["url"], content=render(api["body"], account["username"], account["password"]), headers=sent)
            if place := crowd_session.elsewhere(r, url):
                return None, crowd_session.ELSEWHERE.format(who=who, place=place)
            cookies = {c.name: c.value for c in client.cookies.jar}
            text = r.text[:200_000]
            code = r.status_code
    except httpx.HTTPError:
        return None, f"Prism could not reach the sign-in route {where} for {who}. Start your app, or check PRISM_SIGN_IN_API."
    if code >= 300 and not (code < 400 and cookies and not api["token"]):
        return None, (f"Signing in as {who} by API (POST {where}) was answered {code}. Check the account's user name and password, "
                      "or PRISM_SIGN_IN_BODY if the route expects other fields.")
    if api["token"]:
        try:
            value = pick(json.loads(text), api["token"])
        except ValueError:
            value = None
        if not isinstance(value, str) or not TOKEN_VALUE.fullmatch(value):
            return None, (f"Signing in as {who} by API (POST {where}) was answered {code}, but PRISM_SIGN_IN_TOKEN finds no token in the answer. "
                          "Change it to the token's path, like $.data.token.")
        if jwt_expired(value):
            return None, NOT_CHECKED_JWT.format(who=who)
        extra = auth_headers(api, value)
        return crowd_session.Session(label, cookies, extra, secret_forms(value, extra)), None
    if not cookies:
        return None, (f"Signing in as {who} by API (POST {where}) was answered {code} and set no cookie. "
                      "If the answer holds a token, set PRISM_SIGN_IN_TOKEN to its path, like $.token.")
    return crowd_session.Session(label, cookies), None


def for_browser(accounts: dict, url: str, headers: dict, client_factory: Callable[[], httpx.Client]) -> tuple[dict, list[str]]:
    """The accounts for a run that signs in with a real browser (the crawl, the model-driven attack files). An account that signs in by API with
    cookies becomes a saved session (those cookies, for the app's own host); one that signs in with a token cannot be carried into a browser, so
    it is left out with a plain note. Returns (accounts, notes). Other accounts are unchanged."""
    out, notes = {}, []
    for label, a in accounts.items():
        if not a.get("api") or a.get("session"):
            out[label] = a
            continue
        session, problem = sign_in(label, a, url, headers, client_factory)
        if session is None:
            notes.append(problem or f"Account {label} could not sign in by API.")
            continue
        if session.auth:
            notes.append(f"Account {label} signs in with a token (PRISM_SIGN_IN_TOKEN), which a browser run cannot carry, so it was left out of the "
                         "browser steps. The request tool, the matrix, the race runner and replays use it.")
            continue
        host = (urlparse(url).hostname or "").lower()
        out[label] = {**a, "session": {"role": {"A": "A", "B": "B", "MEMBER": "member", "ADMIN": "admin"}.get(label, label), "cookies": dict(session.cookies),
                                       "landing": "/", "saved_at": int(time.time()), "host": host}}
    return out, notes

