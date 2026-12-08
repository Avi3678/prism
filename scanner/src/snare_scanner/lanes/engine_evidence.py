"""Turns the AI attacker's evidence file for one finding into something Snare can replay itself.

The file is written by the patched reporting tool (SNARE-CHANGES.md in the deep scan, schema v1). It is UNTRUSTED: the target's own pages
steer the agent that decides what it holds. So it is read as JSON only, from a regular file of at most 64 KB, with every key on a fixed
list and any surprise refusing the whole file, and only exchanges on the --url origin are looked at. From an exchange Snare takes a path
and, for two classes, one query parameter name. No header, cookie or body from it is ever sent, no proof-of-concept code is read, and
both values still pass exploit_files.parse and Replay._address before a request leaves. Nothing here marks a finding proven: only
Snare's own replay does."""
from __future__ import annotations

import json
import re
from dataclasses import dataclass
from pathlib import Path
from typing import Iterable
from urllib.parse import parse_qsl, quote, unquote, urlsplit

from snare_scanner.engines.common import holds_secret
from snare_scanner.lanes import ownership
from snare_scanner.lanes.shape import plain_path, same_origin
from snare_scanner.local_target import is_local
from snare_scanner.pr import read_small

FOLDER = "snare-evidence"
SCHEMA = 1
MAX_BYTES, MAX_EXCHANGES, MAX_URL, MAX_EXCERPT, MAX_HEADERS, MAX_NAMES = 65_536, 10, 2_000, 4_096, 10, 20
REPORT_ID = re.compile(r"[A-Za-z0-9_-]{1,40}")
REQUEST_ID = re.compile(r"[0-9]{1,20}")
METHOD = re.compile(r"[A-Z]{1,10}")
ERROR_KIND = re.compile(r"[A-Za-z_]{1,60}")
TOP_KEYS = {"snare_evidence", "report_id", "captured_at", "exchanges", "missing", "truncated", "error"}
EXCHANGE_KEYS = {"id", "method", "url", "status", "request", "response"}
REQUEST_KEYS = {"headers", "auth", "body", "body_bytes", "body_type", "body_truncated"}
RESPONSE_KEYS = {"headers", "sets_cookies", "body_bytes", "excerpt", "excerpt_truncated", "encoding"}

PARAM = re.compile(r"[A-Za-z0-9_.\-\[\]]{1,64}")
MASKED = "[redacted]"
XSS_WORDS = re.compile(r"xss|cross.?site.?scripting|reflect", re.I)
SQL_WORDS = re.compile(r"sql", re.I)

NO_REQUEST = "no captured request on your app's address, so Snare could not replay it"
WRITE = "its request was a {method}; Snare replays GETs only for now"
NOT_ANSWERED = "its request was answered {status}, not with success, so there is nothing for Snare to replay"
BAD_PATH = "its request's path is not one Snare will send"
NEEDS_QUERY = "its request needs a query string, which Snare does not replay for an access check yet"
NO_PARAM = "its request has no query parameter Snare can probe"
NOT_A_CLASS = "it is not a kind of finding Snare can replay yet"

NO_RECORD_ID = "its address names no record, so Snare cannot tell account A's own data from data every user is shown"
NOT_AS_RECORD = ("the record the AI attacker read is not one of account A's: no page of account A that Snare saved lists it, or another "
                 "record like it, for account A only (a snare attack run with two test accounts saves those pages)")
NOT_SWAPPED = ("the record the AI attacker read is not one of account A's, and with --approve Snare sends only a request you were shown, so "
               "it did not try another record")
NOT_REPRODUCED = "Snare replayed it and it did not reproduce ({reason})"
HOLDS_SECRET = "its path holds one of your test passwords, keys or header values, so Snare did not send it"

NO_CAPTURE = "no captured request, so Snare could not replay it"
REFUSED = "its evidence file was not one Snare accepts, so none of it was used"
RECORDING_FAILED = "recording its request failed ({kind}), so Snare could not replay it"


@dataclass(frozen=True)
class Exchange:
    method: str
    status: int
    path: str
    query: str
    excerpt: str | None  # read only to choose between query parameters; never shown, stored or sent


@dataclass(frozen=True)
class Loaded:
    exchanges: tuple[Exchange, ...]
    elsewhere: int = 0  # exchanges that named another address, left out


class _Bad(Exception):
    pass


def home(value: str, url: str) -> str:
    """The attacker's browser runs in its sandbox, where this machine is host.docker.internal: that name is the --url host when --url is
    local."""
    u, here = urlsplit(value), urlsplit(url)
    if (u.hostname or "") == "host.docker.internal" and is_local(here.hostname or ""):
        return u._replace(netloc=f"{here.hostname}:{u.port}" if u.port else (here.hostname or "")).geturl()
    return value


def _need(ok: bool) -> None:
    if not ok:
        raise _Bad


def _object(value, keys: set[str]) -> dict:
    _need(isinstance(value, dict) and set(value) == keys)
    return value


def _text(value, limit: int, optional: bool = False) -> None:
    _need((optional and value is None) or (isinstance(value, str) and len(value.encode("utf-8", errors="replace")) <= limit))


def _count(value) -> None:
    _need(type(value) is int and value >= 0)


def _headers(value) -> None:
    _need(isinstance(value, dict) and len(value) <= MAX_HEADERS)
    for name, text in value.items():
        _text(name, 60)
        _text(text, MAX_URL)


def _names(value, limit: int = MAX_NAMES) -> None:
    _need(isinstance(value, list) and len(value) <= limit)
    for item in value:
        _text(item, 80)


def _check(item) -> dict:
    item = _object(item, EXCHANGE_KEYS)
    _need(isinstance(item["id"], str) and bool(REQUEST_ID.fullmatch(item["id"])))
    _need(isinstance(item["method"], str) and bool(METHOD.fullmatch(item["method"])))
    _need(type(item["status"]) is int and 100 <= item["status"] <= 599)
    _text(item["url"], MAX_URL)
    request, response = _object(item["request"], REQUEST_KEYS), _object(item["response"], RESPONSE_KEYS)
    _headers(request["headers"])
    _names(request["auth"])
    _text(request["body"], MAX_EXCERPT, optional=True)
    _count(request["body_bytes"])
    _text(request["body_type"], 200, optional=True)
    _headers(response["headers"])
    _names(response["sets_cookies"])
    _count(response["body_bytes"])
    _text(response["excerpt"], MAX_EXCERPT, optional=True)
    _text(response["encoding"], 40, optional=True)
    _need(isinstance(request["body_truncated"], bool) and isinstance(response["excerpt_truncated"], bool))
    return item


def _pairs(pairs):
    out = dict(pairs)
    _need(len(out) == len(pairs))
    return out


def _constant(_name):
    raise _Bad


def _here(raw: str, url: str):
    """The split address when it is a plain one on the --url origin, else None."""
    if any(not 0x21 <= ord(c) <= 0x7e for c in raw) or "\\" in raw or not raw.startswith(("http://", "https://")):
        return None
    try:
        if "@" in urlsplit(raw).netloc:
            return None
        mapped = home(raw, url)
        parts = urlsplit(mapped)
        parts.port  # noqa: B018 - a port that is not a number raises here
        return parts if same_origin(mapped, url) else None
    except ValueError:
        return None


def load(run_dir: Path, report_id, url: str) -> Loaded | str:
    """The finding's exchanges on the --url address, or the plain reason none can be used."""
    if not isinstance(report_id, str) or not REPORT_ID.fullmatch(report_id):
        return REFUSED
    folder = run_dir / FOLDER
    path = folder / f"{report_id}.json"
    try:
        if folder.is_symlink() or path.is_symlink():
            return REFUSED
        if not path.exists():
            return NO_CAPTURE
        if not path.resolve().is_relative_to(run_dir.resolve()):
            return REFUSED
    except OSError:
        return REFUSED
    text = read_small(path, MAX_BYTES)
    if text is None:
        return REFUSED
    try:
        data = _object(json.loads(text, object_pairs_hook=_pairs, parse_constant=_constant), TOP_KEYS)
        _need(type(data["snare_evidence"]) is int and data["snare_evidence"] == SCHEMA and data["report_id"] == report_id)
        _text(data["captured_at"], 40)
        _need(isinstance(data["truncated"], bool))
        _names(data["missing"], MAX_EXCHANGES)
        _need(isinstance(data["exchanges"], list) and len(data["exchanges"]) <= MAX_EXCHANGES)
        checked = [_check(item) for item in data["exchanges"]]
        failed = data["error"]
        _need(failed is None or (isinstance(failed, str) and bool(ERROR_KIND.fullmatch(failed))))
    except (_Bad, ValueError, TypeError, RecursionError):
        return REFUSED
    if failed:
        return RECORDING_FAILED.format(kind=failed)
    kept, elsewhere = [], 0
    for item in checked:
        parts = _here(item["url"], url)
        if parts is None:
            elsewhere += 1
            continue
        kept.append(Exchange(item["method"], item["status"], parts.path or "/", parts.query, item["response"]["excerpt"]))
    return Loaded(tuple(kept), elsewhere)


def _param(exchange: Exchange) -> str | None:
    """The query parameter to probe: the one whose value came back in the answer, else the first. Its name only."""
    pairs = [(name, value) for name, value in parse_qsl(exchange.query, keep_blank_values=True)
             if PARAM.fullmatch(name) and "redacted" not in name]
    back = [name for name, value in pairs if value and value != MASKED and value in (exchange.excerpt or "")]
    return next(iter(back or [name for name, _ in pairs]), None)


def _classify(exchange: Exchange, cwe: str, title: str, access: bool) -> tuple[dict | None, str]:
    """(a candidate in exactly the shape exploit_cli.build reads, "") or (None, why this request gives none)."""
    from snare_scanner.lanes.probes import surface

    path = exchange.path
    known = next((e for e in surface.EXPOSED if path.endswith(e.path)), None)
    if known is not None:
        return {"class": "exposed-file", "path": path, "matcher": known.name}, ""
    injected = ("reflected-input" if cwe == "CWE-79" else "sql-error" if cwe == "CWE-89" else None)
    if injected is None and not access:
        injected = "reflected-input" if XSS_WORDS.search(title) else "sql-error" if SQL_WORDS.search(title) else None
    if injected:
        param = _param(exchange)
        return ({"class": injected, "path": path, "param": param}, "") if param else (None, NO_PARAM)
    if not access:
        return None, NOT_A_CLASS
    if exchange.query:
        return None, NEEDS_QUERY
    # Account B and signed out are both tried by the file build() makes; account A is its control.
    return ({"class": "access-read", "method": "GET", "path": path, "as": "B"}, "") if plain_path(path) else (None, BAD_PATH)


def built(candidate):
    """The exploit Snare would write for this candidate, through the same builder and parser snare exploit save uses, or None."""
    from snare_scanner import exploit_cli, exploit_files

    try:
        data, name = exploit_cli.build(candidate, "pentest", None)
    except exploit_cli._No:
        return None
    data["name"] = name
    parsed = exploit_files.parse(f"{exploit_files.DIR}/{name}.json", json.dumps(data))
    return parsed if isinstance(parsed, exploit_files.Exploit) else None


def candidate(exchanges: Iterable[Exchange], *, cwe: str, title: str, access: bool) -> tuple[dict | None, str | None]:
    """(candidate, None) from the first request that qualifies, or (None, the plain reason the finding stays reported)."""
    from snare_scanner import exploit_files

    reasons: list[str] = []
    writes: list[str] = []
    for exchange in exchanges:
        if exchange.method not in ("GET", "HEAD"):
            writes.append(WRITE.format(method=exchange.method))
            continue
        # A database error is usually a 500: Snare sends its own probe, so that one answer also points at a route worth probing.
        broke = exchange.status == 500 and (cwe == "CWE-89" or bool(SQL_WORDS.search(title)))
        if not (200 <= exchange.status < 300 or broke):
            reasons.append(NOT_ANSWERED.format(status=exchange.status))
            continue
        if MASKED in unquote(exchange.path) or exploit_files.path_problem(exchange.path) is not None:
            reasons.append(BAD_PATH)
            continue
        made, why = _classify(exchange, cwe, title, access)
        if made is not None and built(made) is not None:
            return made, None
        reasons.append(why or BAD_PATH)
    return None, next(iter([*reasons, *writes]), NO_REQUEST)


# -- Snare's own replay --------------------------------------------------------------------------------------------------------


@dataclass(frozen=True)
class Reproduced:
    candidate: dict
    exploit: object  # exploit_files.Exploit
    result: object  # exploit_replay.Result, state works


def verify(candidate: dict, ctx, replay, *, may_swap: bool) -> Reproduced | str:
    """Replays a candidate with Snare's own requests. Reproduced only when the replay says the attack works now; else the plain reason.
    For an access read the record must be one of account A's: when the captured one is not, another record of A on the same route is
    tried (never under --approve, where only what the person saw is sent)."""
    from snare_scanner import exploit_cli, exploit_replay

    path = candidate["path"]
    if holds_secret(path, ctx.secrets) or holds_secret(unquote(path), ctx.secrets):
        return HOLDS_SECRET
    exploit = built(candidate)
    if exploit is None:
        return BAD_PATH
    vouched: frozenset[str] = frozenset()
    if candidate["class"] == "access-read":
        i = exploit_cli.record_segment(path)
        if i is None:
            return NO_RECORD_ID
        parts = path.split("/")
        record = unquote(parts[i])
        try:
            replay._allowed(exploit)  # the scope file's hosts and consent, before the first request
            replay._accounts_ready(exploit)
            own = ownership.record_of_a(ctx.repo, ctx.account["username"], replay, record, parts[i - 1])
        except exploit_replay._Stop as e:
            return str(e)
        if own is None:
            return NOT_AS_RECORD
        if own != record:
            if not may_swap:
                return NOT_SWAPPED
            parts[i] = quote(own, safe="")
            candidate = {**candidate, "path": "/".join(parts)}
            exploit = built(candidate)
            if exploit is None:
                return BAD_PATH
        vouched = frozenset({own})
    result = replay.run(exploit, vouched=vouched)
    if result.state != "works":
        return NOT_REPRODUCED.format(reason=result.reason.rstrip("."))
    if candidate["class"] == "access-read" and result.identity == "signed-out":
        candidate = {**candidate, "as": "signed-out"}  # the title must say who really got through
        exploit = built(candidate) or exploit
    return Reproduced(candidate, exploit, result)
