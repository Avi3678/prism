"""Which records are account A's. That account A can OPEN a record proves nothing when the app has the very bug being replayed, so ownership
is read from account A's own lists: a record counts only when a page of account A links to it (or, for a JSON list, names its id) for
account A, and that page does not do so for account B or a signed-out visitor. What the others are shown must be known: no answer, a rate
limit, a server error or a cut-off page says nothing. What this cannot tell apart: a record account A is listed alone but does not own
(one a colleague shared with A only, or a public record that only a page of A's happens to list)."""
from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Callable, Iterable
from urllib.parse import parse_qsl, unquote, urljoin, urlsplit

from prism_scanner.lanes.shape import same_origin

ID = re.compile(r"(?<![\w-])(\d{1,12}|[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}|[A-Za-z0-9_-]{20,})(?![\w-])", re.I)
JSON_LISTS = ("data", "items", "results")


def _is_id(value: str) -> bool:
    return bool(ID.fullmatch(value)) and any(c.isdigit() for c in value)


def record_segment(path: str) -> int | None:
    """Which segment of the path is the record id: the last one that looks like an id and holds a digit."""
    parts = path.split("/")
    for i in range(len(parts) - 1, 0, -1):
        if _is_id(unquote(parts[i])):
            return i
    return None


def record_key(address: str) -> tuple[str, str] | None:
    """(the word the record is listed under, its id) for an address that names a record: /api/invoices/4821 is ("invoices", "4821"), and
    /orders?id=7 is ("orders?id", "7"). None when it names no record."""
    u = urlsplit(address)
    i = record_segment(u.path)
    parts = u.path.split("/")
    if i is not None:
        return parts[i - 1], unquote(parts[i])
    for name, value in parse_qsl(u.query):
        if _is_id(value):
            return f"{parts[-1]}?{name}", value
    return None


def _json_ids(page_url: str, text: str, word: str) -> list[str]:
    """The "id" of each item of a JSON list: the list a page whose address ends in the word answers with, or the one under that key."""
    try:
        data = json.loads(text)
    except (ValueError, RecursionError):
        return []
    named = urlsplit(page_url).path.rstrip("/").rsplit("/", 1)[-1] == word
    lists = [data] if named else []
    if isinstance(data, dict):
        lists += [data.get(k) for k in ((word, *JSON_LISTS) if named else (word,))]
    out = [str(item["id"]) for rows in lists if isinstance(rows, list) for item in rows
           if isinstance(item, dict) and type(item.get("id")) in (int, str)]
    return [x for x in out if _is_id(x)]


def listed_ids(page_url: str, body: str, url: str, before: str) -> list[str]:
    """The record ids this page lists under the same word as in the record's address (so /users/4821 is never taken for invoice 4821):
    its same-origin links, or the ids of its JSON list."""
    from prism_scanner.lanes.probes import surface

    word, _, param = before.partition("?")
    if body.lstrip()[:1] in ("{", "["):
        return list(dict.fromkeys(_json_ids(page_url, body, word)))
    parser = surface.Links()
    try:
        parser.feed(body)
    except Exception:  # a page html.parser cannot read has no links Prism uses
        pass
    found: list[str] = []
    for href in parser.pages:
        try:
            full = urljoin(page_url, href.strip())
            parts = urlsplit(full)
        except ValueError:
            continue
        if not same_origin(full, url):
            continue
        segments = parts.path.split("/")
        if param:
            values = [v for k, v in parse_qsl(parts.query) if k == param and segments[-1] == word]
        else:
            values = [] if parts.query else [unquote(segments[i]) for i in range(1, len(segments)) if segments[i - 1] == word]
        found += [v for v in values if _is_id(v) and v not in found]
    return found


def own_ids(pages: Iterable[str], base: str, url: str, before: str, get: Callable[[str, str], tuple[int, str, bool]]) -> list[str]:
    """The ids that pages list for account A and for neither account B nor a signed-out visitor, in the order A is shown them. `get`
    answers (status, body, cut off) for a page and one of "A", "B", "signed-out"; status 0 means there is no answer."""
    mine: list[str] = []
    shared: set[str] = set()
    for page in pages:
        status, text, _ = get(page, "A")
        listed = listed_ids(base + page, text, url, before) if 200 <= status < 300 else []
        if not listed:
            continue
        others: set[str] = set()
        for identity in ("B", "signed-out"):
            status, text, cut = get(page, identity)
            if status == 0 or status >= 500 or status in (408, 429) or cut:
                break  # what the others are shown here is unknown, so this page says nothing about who owns what
            if 200 <= status < 300:
                others.update(listed_ids(base + page, text, url, before))
        else:
            mine += [x for x in listed if x not in mine]
            shared |= others
    return [x for x in mine if x not in shared]


def owned_in_rows(address: str, a: dict, b: dict, anon: dict, cut: int) -> bool:
    """Whether the record at this address is shown to be account A's by the answers a comparison already has: {address: row} for A, B and
    signed out. A body of `cut` characters or more was cut off. A page whose own address names the record cannot be the list."""
    key = record_key(address)
    if key is None:
        return False
    before, record = key
    maps = {"A": a, "B": b, "signed-out": anon}

    def get(page: str, identity: str) -> tuple[int, str, bool]:
        row = maps[identity].get(page)
        return (0, "", False) if row is None else (row["status"], row["body"], len(row["body"]) >= cut)

    def names_it(page: str) -> bool:
        u = urlsplit(page)
        return record in [unquote(s) for s in u.path.split("/")] or record in [v for _, v in parse_qsl(u.query)]

    return record in own_ids([p for p in a if not names_it(p)], "", address, before, get)


def record_of_a(repo: Path, username: str, replay, record: str, before: str, crawled: str | None = None) -> str | None:
    """A record id of this kind that account A's own saved pages list for account A only: the asked one when it is among them, else
    another one, else None. `replay` is an exploit_replay.Replay (its requests go to the --url origin only); `crawled` is the address the
    pages were saved from, when it differs. May raise exploit_replay._Stop."""
    from prism_scanner import exploit_cli

    def get(page: str, identity: str) -> tuple[int, str, bool]:
        got = replay._send("GET", page, replay._session(identity))
        return got.status, got.text, got.truncated

    # prism exploit save's own search over the saved crawl. It leaves out pages whose address holds a given id; "\0" is in none.
    own = own_ids(exploit_cli._list_pages(repo, crawled or replay.url, username, "\0"), replay.base, replay.url, before, get)
    return record if record in own else next(iter(own), None)
