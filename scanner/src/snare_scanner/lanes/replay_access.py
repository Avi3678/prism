"""Replays one GET another tool reported (a pentesting engine or Schemathesis finding) as account A, account B and signed out, with Snare's own access
check (engines/access.find_leaks, the comparison the crawl uses). A leak is only called one on a record Snare can show is account A's
(lanes/ownership): that account A can open it proves nothing. Plain HTTP only, GET only, the --url origin only, and only a concrete path:
no placeholder and no query string. Passwords go only into the sign-in form; the session cookies are added to the secrets."""
from __future__ import annotations

import re
from pathlib import Path
from urllib.parse import quote, unquote, urljoin, urlparse

from snare_scanner import crowd_session
from snare_scanner.engines import access
from snare_scanner.findings import Finding
from snare_scanner.lanes import ownership
from snare_scanner.lanes.scope import Scope
from snare_scanner.lanes.shape import same_origin

PLACEHOLDER = re.compile(r"[{}<>*]|/:[A-Za-z_]")

NO_RECORD = "Snare could not show this belongs to account A: the address names no record, so it may be data every user is shown"
NOT_OWNED = ("Snare could not show this record belongs to account A: no page Snare saved for account A lists it for account A only "
             "(a snare attack run with two test accounts saves those pages)")
NOT_SWAPPED = NOT_OWNED + ", and Snare did not try another record"
SWAPPED_NOTHING = ("Snare could not show this record belongs to account A, so it tried account A's record {path} instead, and no data of "
                   "account A came back")
SHOWN = ("A page Snare saved for account A lists this record for account A, and no such page lists it for account B or a signed-out "
         "visitor. {who} then received {count} value(s) from account A's answer for it.")


def replayable(url: str, method: str, endpoint: str) -> str | None:
    """The absolute address to replay, or None when the report is not a plain GET of a concrete path on the --url origin."""
    if method.upper() not in ("GET", "HEAD") or not endpoint:
        return None
    full = urljoin(url, endpoint)
    u = urlparse(full)
    if not same_origin(full, url) or u.query or u.fragment or PLACEHOLDER.search(u.path):
        return None
    return full


def replay(url: str, target: str, accounts: dict, headers: dict, check_id: str, secrets: list[str] | None = None,
           client_factory=crowd_session.open_client, *, repo: Path, scope: Scope | None = None, may_swap: bool = True,
           crawled: str | None = None) -> tuple[list[Finding], str | None]:
    """(leaks Snare saw, None), ([], None) when the others were really refused account A's data, or ([], the plain reason it could not
    tell). Fresh sessions for A and B. The record must be one account A's saved pages show is A's: when the reported one is not, another
    record of A on the same route is tried, unless may_swap is false (--approve and rerun send only what was asked). The origin's root is
    fetched too, as the values account B and a signed-out visitor see anyway."""
    from snare_scanner import exploit_cli, exploit_replay
    from snare_scanner.lanes import engine_evidence

    parts = urlparse(target).path.split("/")
    i = exploit_cli.record_segment("/".join(parts))
    if i is None:
        return [], NO_RECORD
    sessions = {}
    for label in ("A", "B"):
        session, problem = crowd_session.sign_in(label, accounts[label], url, headers, client_factory)
        if problem:
            return [], problem
        sessions[label] = session
        if secrets is not None:
            secrets.extend(v for v in session.secret_values() if len(v) >= 8)
    replayer = exploit_replay.Replay(url, accounts, headers, scope or Scope(), secrets if secrets is not None else [],
                                     client_factory=client_factory)
    replayer.sessions = {label: (session, None) for label, session in sessions.items()}  # signed in once
    asked = unquote(parts[i])
    try:
        record = ownership.record_of_a(repo, accounts["A"]["username"], replayer, asked, parts[i - 1], crawled)
    except exploit_replay._Stop as e:
        return [], str(e).rstrip(".")
    if record is None or (record != asked and not may_swap):
        return [], NOT_OWNED if may_swap else NOT_SWAPPED
    if record != asked:
        parts[i] = quote(record, safe="")
        target = urljoin(url, "/".join(parts))
    root = urljoin(url, "/")
    urls = list(dict.fromkeys([target, root]))
    got = {who: crowd_session.fetch(urls, sessions.get(who), headers, client_factory=client_factory) for who in ("A", "B", None)}
    mine = next((r for r in got["A"] if r["url"] == target), None)
    path = urlparse(target).path
    if mine is None or not 200 <= mine["status"] < 300:
        return [], f"account A could not open {path} ({mine['status'] if mine else 'no answer'}), so Snare could not check it"
    leaks = access.find_leaks(got["A"], got["B"], got[None], {"id": check_id, "sentence": ""}, only={target},
                              baseline_urls={root} - {target}, vouched=frozenset({record}))  # shown to be account A's just above
    if leaks:
        return [_shown(leak) for leak in leaks], None
    # No leak is not yet "refused": a rate limit, a server error or a session that was not accepted must never read as fixed. Snare's
    # exploit replay says blocked only when both others got a real refusal and account A could still open the record afterwards.
    exploit = engine_evidence.built({"class": "access-read", "method": "GET", "path": path, "as": "B"})
    if exploit is None:
        return [], engine_evidence.BAD_PATH
    result = replayer.run(exploit, vouched=frozenset({record}))
    if result.state != "blocked":
        return [], (result.reason.rstrip(".") if result.state == "not_checked" else
                    "Snare's two checks of this record disagreed, so it could not tell whether it leaks")
    return [], SWAPPED_NOTHING.format(path=path) if record != asked else None


def _shown(leak: Finding) -> Finding:
    """The leak with an impact that states only what was shown. The proof's summary already holds the number of values."""
    summary = leak.proofs[0].summary
    count = re.search(r"\((\d+) value", summary)
    who = "A signed-out visitor" if leak.proofs[0].detail["as"] == "signed-out-visitor" else "Account B"
    return leak.model_copy(update={"impact": SHOWN.format(who=who, count=count.group(1))})
