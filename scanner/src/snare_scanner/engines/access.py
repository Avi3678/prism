"""Access and abuse checks: replay account A's recorded requests as account B and signed out, and compare.
The method is the one Autorize and AuthMatrix use inside Burp Suite; this runs it unattended from e2e recordings."""
from __future__ import annotations

import json
import re
from urllib.parse import urlparse

from snare_scanner.engines.common import mask_value, scrub
from snare_scanner.findings import Finding, Proof, fingerprint
from snare_scanner.lanes.ownership import ID, owned_in_rows, record_key

# A comparison cuts every body here (engines/e2e.MAX_BODY, which the crawl's replay and crowd_session both use), so a body this long may
# be only the start of a list.
CUT = 20_000
NOT_OWNED = ("Snare could not show this record belongs to account A: no page it compared lists it for account A and not for account B or "
             "signed out. If it is meant to be public, list its path under public in snare.scope.toml (the crawl then does not compare it)")
NOT_A_RECORD = ("Snare could not show these values are account A's own: none of them is in account A's answer for a record Snare can show "
                "is account A's, so they may be text every account is meant to see")
ATTACKER_OF = {"account B": "another-customer", "signed out": "signed-out-visitor"}  # attackers.py ids, by the identity the replay used
EMAIL = re.compile(r"[\w.+-]+@[\w-]+\.[\w.-]+")
PERSONAL = re.compile(r"email|phone|address|card|iban|ssn|birth|invoice|payment|salary|total|amount", re.I)


def _has_id(req: dict) -> bool:
    u = urlparse(req["url"])
    if ID.search(u.path) or ID.search(u.query):
        return True
    body = req.get("postData") or ""
    try:
        data = json.loads(body) if body else None
    except ValueError:
        return bool(ID.search(body))
    return any(re.search(r"id$", k, re.I) for k in (data or {}).keys()) if isinstance(data, dict) else False


def replay_plan(requests: list[dict], target_host: str, limit: int = 40) -> list[dict]:
    # Only reads are replayed: re-sending A's writes (delete, pay) would change real data.
    return [r for r in requests if r.get("method", "GET").upper() in ("GET", "HEAD") and urlparse(r["url"]).hostname == target_host and _has_id(r)][:limit]


def _leaves(node, out: list) -> None:
    if isinstance(node, dict):
        for v in node.values():
            _leaves(v, out)
    elif isinstance(node, list):
        for v in node:
            _leaves(v, out)
    else:
        out.append(node)


def interesting_values(body: str) -> set[str]:
    vals: set[str] = set(EMAIL.findall(body))
    try:
        leaves: list = []
        _leaves(json.loads(body), leaves)
    except ValueError:
        return vals
    for v in leaves:
        if isinstance(v, bool) or v is None:
            continue
        if isinstance(v, (int, float)) and len(str(int(v))) >= 4:
            vals.add(str(int(v)))
        elif isinstance(v, str) and len(v) >= 6:
            vals.add(v)
    return vals


def _excerpt(body: str, leaked: list[str]) -> str:
    """80 characters around the first leaked value, with every leaked value and any email masked."""
    first = leaked[0]
    i = body.find(first)
    start = max(0, i - 40)
    window = body[start:i + len(first) + 40]
    for v in sorted(leaked, key=len, reverse=True):
        window = window.replace(v, mask_value(v))
    return scrub(EMAIL.sub(lambda m: mask_value(m.group(0)), window), 200)


def _again(url: str) -> dict:
    """The path a leak can be sent again with, for snare exploit save. Nothing when the address has a query: a query value is never kept."""
    u = urlparse(url)
    return {} if u.query else {"replay_path": u.path or "/"}


def find_leaks(a: list[dict], b: list[dict], anon: list[dict], check: dict, only: set[str] | None = None,
               baseline_urls: set[str] | None = None, only_who: set[str] | None = None, vouched: frozenset[str] = frozenset()) -> list[Finding]:
    """`only_who`: roster ids (attackers.py) to try. None tries both: another customer (account B) and the signed-out visitor.
    A finding is proven only when these rows show the record is account A's (lanes/ownership), or its id is in `vouched` because the
    caller showed that itself. Otherwise it comes back unconfirmed, with the reason. A record's own id never counts as a leaked value."""
    by_url = lambda rows: {r["url"]: r for r in rows}
    a_map, b_map, anon_map = by_url(a), by_url(b), by_url(anon)
    out: list[Finding] = []
    for url, ar in a_map.items():
        if not 200 <= ar["status"] < 300 or (only is not None and url not in only):
            continue
        key = record_key(url)
        a_vals = interesting_values(ar["body"]) - ({key[1]} if key else set()) - vouched
        owned = None  # worked out only when something came back
        for who, other_map in (("account B", b_map), ("signed out", anon_map)):
            if only_who is not None and ATTACKER_OF[who] not in only_who:
                continue
            orow = other_map.get(url)
            if not orow or not 200 <= orow["status"] < 300:
                continue
            # B's own baseline: values B sees anyway are shared, not leaked.
            # The session's own baseline: only the id-less pages it would see anyway, never other replayed records of A.
            base_rows = [r for u, r in other_map.items() if u != url and (baseline_urls is None or u in baseline_urls)]
            baseline = set().union(*(interesting_values(r["body"]) for r in base_rows)) if base_rows else set()
            leaked = sorted(v for v in a_vals if v in orow["body"] and v not in baseline)
            if not leaked:
                continue
            path = urlparse(url).path
            personal = any(EMAIL.fullmatch(v) for v in leaked) or bool(PERSONAL.search(ar["body"]))
            if owned is None:
                owned = bool(key and key[1] in vouched) or owned_in_rows(url, a_map, b_map, anon_map, CUT)
            found = Finding(
                fingerprint=fingerprint("access", check["id"], who, path),
                lane="security", kind="access",
                title=f"Another account's data is readable {'by ' + who if who != 'signed out' else 'while signed out'}: {path}",
                impact=f"Your check \"{check['sentence']}\" failed. {who.capitalize()} received data that belongs to account A.",
                severity="critical" if personal else "high", proven=True, proof_level="live",
                proofs=[Proof(kind="live_request", summary=f"GET {path} as {who} returned A's data ({len(leaked)} value(s))",
                              detail={"excerpt": _excerpt(orow["body"], leaked), "status": orow["status"], "as": ATTACKER_OF[who], **_again(url)})],
                locations=[], fix=f"Check that the signed-in user owns the record before returning it from {path}.",
            )
            out.append(found if owned else unconfirmed(found, path, who, len(leaked), NOT_OWNED))
    return out


def unconfirmed(f: Finding, path: str, who: str, count: int, reason: str) -> Finding:
    """The same finding when whose data it is could not be shown: it keeps its fingerprint (so a fix is never recorded for it), is not
    proven, says only what was seen and why that is not enough, and carries no address snare exploit save would take."""
    name = "a signed-out visitor" if who == "signed out" else who
    proof = f.proofs[0]
    detail = {k: v for k, v in proof.detail.items() if k != "replay_path"}
    seen = f"{count} value(s) that account A's answer holds"
    return f.model_copy(update={
        "title": f"Not confirmed: {name} was sent data from {path}, and whose it is could not be shown", "proven": False, "proof_level": None,
        "impact": f"{name[0].upper() + name[1:]} was sent {seen}. {reason}.",
        "proofs": [proof.model_copy(update={"summary": f"GET {path} as {who} returned {seen}", "detail": {**detail, "unconfirmed": reason}})],
        "fix": f"Check by hand whose data {path} holds. If it is account A's alone: {f.fix}"})


def is_unconfirmed(f: Finding) -> bool:
    return bool(f.proofs and f.proofs[0].detail.get("unconfirmed"))


def burst_finding(burst: list[dict], url: str, paid_ai: bool) -> Finding | None:
    if not burst or any(r["status"] == 429 for r in burst) or not all(200 <= r["status"] < 300 for r in burst):
        return None
    path = urlparse(url).path or url
    return Finding(
        fingerprint=fingerprint("abuse", path), lane="security", kind="abuse", title=f"No limit on {path}",
        impact=f"{len(burst)} requests in a few seconds all succeeded." + (" This route calls a paid AI API, so anyone can run up your bill." if paid_ai else ""),
        severity="high" if paid_ai else "medium", proven=True, proof_level="live",
        proofs=[Proof(kind="live_request", summary=f"{len(burst)} of {len(burst)} requests to {path} succeeded, none were limited")],
        locations=[], fix=f"Add a rate limit to {path}, per user and per IP address.",
    )


def _shape(body: str) -> set[str]:
    """The key paths of a JSON answer, with list items merged, so new values and longer lists never count as a change. Non-JSON: whether it has any text."""
    try:
        data = json.loads(body)
    except ValueError:
        return {"#text"} if body.strip() else set()
    paths: set[str] = set()

    def walk(node, prefix: str) -> None:
        if isinstance(node, dict):
            for k, v in node.items():
                paths.add(f"{prefix}.{k}")
                walk(v, f"{prefix}.{k}")
        elif isinstance(node, list):
            for v in node:
                walk(v, prefix + "[]")

    walk(data, "")
    return paths


def _klass(status: int) -> int:
    return status // 100


def _before_shape(before: dict) -> set[str]:
    """A recorded answer's shape, or the shape a saved baseline kept instead of the body."""
    return set(before["shape"]) if isinstance(before.get("shape"), list) else _shape(before.get("body") or "")


def regular_use(plan_urls: list[str], recorded: list[dict], now: list[dict], who: str = "account A") -> dict:
    """The positive control. `now` is the account's planned reads in a fresh signed-in session; `recorded` is what it got before (the recording
    session, or for the crawl its last finished run; empty for an old recording, then a 2xx is enough). A fix that blocks the attacker and the
    owner too shows up here. A page that was already refused when recorded and is refused now is not a break: it is counted as refused_before
    (a key that appears only when above 0) and left out of the total. Returns state ok, broken or not_checked, the counts, and each broken read."""
    rec = {r["url"]: r for r in recorded}
    got = {r["url"]: r for r in now}
    broken: list[dict] = []
    missing = fine = refused_before = 0
    for url in plan_urls:
        after, before = got.get(url), rec.get(url)
        if after is None or after["status"] == 0:
            missing += 1
            continue
        path = urlparse(url).path or url
        b, a = (before["status"] if before else None), after["status"]
        why = None
        if _klass(a) == 2:
            if before and _klass(b) != 2:
                why = "changed answer"
            elif before and not _before_shape(before) <= _shape(after["body"]):
                why = "lost its data"
        elif _klass(a) == 3 and before and _klass(b) == 3:
            why = None  # a redirect it already made when recorded
        elif before and _klass(b) != 2:
            refused_before += 1  # refused when recorded too: not this change's doing
            continue
        else:
            why = f"redirected {who}" if _klass(a) == 3 else f"refused {who}"
        if why:
            broken.append({"method": "GET", "path": path, "before": b, "after": a, "why": why})
        else:
            fine += 1
    total = len(plan_urls) - refused_before
    state = "broken" if broken else "not_checked" if missing or total == 0 else "ok"
    out = {"state": state, "checked": fine, "total": total, "broken": broken[:10]}
    if refused_before:
        out["refused_before"] = refused_before
    if state == "not_checked":
        out["reason"] = (f"Snare could not replay as {who}, so it cannot say whether regular use still works." if missing else
                         f"Every page Snare replayed for {who} was refused when recorded too, so there is nothing to compare.")
    return out


def before_phrase(b: dict) -> str:
    """How a broken request read when it was recorded, for the finding and the report."""
    if b.get("before") is None:
        return "no answer was recorded"
    return f"{b['before']} when recorded" + ("" if _klass(b["before"]) == 2 else " too")


def _refused(status: int) -> bool:
    return status in (401, 403, 404) or _klass(status) == 3  # refused, or sent elsewhere (a sign-in page)


def _listed(url: str, prefixes) -> bool:
    path = urlparse(url).path or "/"
    return any(path.startswith(p.split("?")[0].split("#")[0]) for p in prefixes)


def role_use(urls: list[str], before: list[dict], now: list[dict], who: str, intended=()) -> dict:
    """A role account's control (a member or an admin of A's workspace). Only pages it opened (2xx) in its last finished run count: a page
    it was refused before is not its page. With no earlier run there is nothing to compare: state first_run, and its answers get saved.
    A page under a path prefix in `intended` (snare.scope.toml intended_refusals) that this role is now refused (401, 403, 404 or a redirect)
    is a refusal the fix meant to make, not a break: it is counted under `intended` and left out of the comparison. Every other change,
    and every refusal of a page not listed, stays a break. With nothing else left to compare the state is declared."""
    if not before:
        return {"state": "first_run", "checked": 0, "total": 0, "broken": []}
    opened = {r["url"] for r in before if _klass(int(r.get("status") or 0)) == 2}
    got = {r["url"]: r for r in now}
    todo = [u for u in urls if u in opened]
    declared = [u for u in todo if _listed(u, intended) and u in got and _refused(int(got[u]["status"] or 0))]
    rest = [u for u in todo if u not in declared]
    if declared and not rest:
        return {"state": "declared", "checked": 0, "total": 0, "broken": [], "intended": len(declared)}
    out = regular_use(rest, before, now, who=who)
    if declared:
        out["intended"] = len(declared)
    return out


def public_use(urls: list[str], anon: list[dict]) -> dict:
    """Paths snare.scope.toml says a signed-out visitor must still open (a share link, a public page). Any answer other than 2xx breaks it."""
    got = {r["url"]: r for r in anon}
    broken: list[dict] = []
    missing = fine = 0
    for url in urls:
        r = got.get(url)
        if r is None or r["status"] == 0:
            missing += 1
        elif _klass(r["status"]) == 2:
            fine += 1
        else:
            broken.append({"method": "GET", "path": urlparse(url).path or url, "before": None, "after": r["status"], "why": "refused a signed-out visitor"})
    state = "broken" if broken else "not_checked" if missing else "ok"
    out = {"state": state, "checked": fine, "total": len(urls), "broken": broken[:10]}
    if state == "not_checked":
        out["reason"] = "Snare could not open the public paths signed out, so it cannot say whether they still work."
    return out


def find_list_leaks(a: list[dict], b: list[dict], anon: list[dict], check: dict, urls: list[str], baseline_urls: set[str]) -> list[Finding]:
    """Pages with no record id in the address (a list, a search, a dashboard), compared for account B only. A value from A's answer counts
    as leaked when it is in B's answer for the same page, not in B's answers to its other id-less pages (shared values), and not in the
    signed-out answer for that page (then it is public). Signed-out list pages are not compared: public pages show names on purpose."""
    by_url = lambda rows: {r["url"]: r for r in rows}
    a_map, b_map, anon_map = by_url(a), by_url(b), by_url(anon)
    records: list[tuple[str, set[str]]] | None = None  # (path, values) of account A's answers for records shown to be A's
    out: list[Finding] = []
    for url in urls:
        ar, br = a_map.get(url), b_map.get(url)
        if not ar or not br or not 200 <= ar["status"] < 300 or not 200 <= br["status"] < 300:
            continue
        others = [r for u, r in b_map.items() if u != url and u in baseline_urls]
        shared = set().union(*(interesting_values(r["body"]) for r in others)) if others else set()
        pub = anon_map.get(url)
        public = interesting_values(pub["body"]) if pub and 200 <= pub["status"] < 300 else set()
        leaked = sorted(v for v in interesting_values(ar["body"]) if v in br["body"] and v not in shared and v not in public)
        if not leaked:
            continue
        path = urlparse(url).path or "/"
        personal = any(EMAIL.fullmatch(v) for v in leaked) or bool(PERSONAL.search(ar["body"]))
        if records is None:
            records = [(urlparse(u).path, interesting_values(r["body"]) - {record_key(u)[1]}) for u, r in a_map.items()
                       if 200 <= r["status"] < 300 and owned_in_rows(u, a_map, b_map, anon_map, CUT)]
        source = next((p for p, values in records if values & set(leaked)), None)
        found = Finding(
            fingerprint=fingerprint("access-list", check["id"], path), lane="security", kind="access",
            title=f"Another account's data is listed for account B: {path}",
            impact=(f"Account B's {path} shows a value from account A's answer for the record {source}, which only account A's own lists "
                    "name. A page with no record id in its address can still leak."),
            severity="critical" if personal else "high", proven=True, proof_level="live",
            proofs=[Proof(kind="live_request", summary=f"GET {path} as account B returned A's data ({len(leaked)} value(s))",
                          detail={"excerpt": _excerpt(br["body"], leaked), "status": br["status"], "as": "another-customer", **_again(url)})],
            locations=[], fix=f"Filter {path} on the server to the signed-in user's own account or workspace before returning it.")
        out.append(found if source else unconfirmed(found, path, "account B", len(leaked), NOT_A_RECORD))
    return out
