"""What a crowd run means: the regular users' outcome (completed, slow, failed, with a re-check alone so a flaky page is never blamed on the
crowd) and the hostile user's outcome per behaviour (succeeded, blocked, rate limited, not reached), from Snare's own access comparison."""
from __future__ import annotations

from snare_scanner.engines import access
from snare_scanner.engines.k6_points import Summary
from snare_scanner.findings import Finding

CROWD_CHECK = {"id": "crowd", "sentence": "A user in the crowd cannot read another account's records"}
WHO = {"replay-b": "account B", "replay-signed-out": "signed out"}


def user_outcome(summary: Summary, regulars: int, solo: dict, slow_ms: int) -> dict:
    """Per background user (k6 slot): failed if any walk failed a page check, slow if a walk's average page time reached slow_ms, otherwise
    completed. `solo` is access.regular_use for account A's pages fetched alone after the crowd. A page that fails alone is broken regular
    use; a page that fails only under the crowd is a load problem (state under_load), never blamed on regular use."""
    completed = slow = failed = 0
    for u in summary.users.values():
        if u["failed"]:
            failed += 1
        elif u["done"]:
            if u["journey_ms"] and max(u["journey_ms"]) >= slow_ms:
                slow += 1
            else:
                completed += 1
    seen = completed + slow + failed
    if solo.get("state") == "broken":
        state = "broken"
    elif solo.get("state") != "ok" or seen == 0:
        state = "not_checked"
    elif failed:
        state = "under_load"
    else:
        state = "ok"
    return {"state": state, "regulars": regulars, "completed": completed, "slow": slow, "failed": failed,
            "not_checked": max(0, regulars - seen), "solo": solo}


def attack_outcome(behaviour: str, planned: list[str], rows: list[dict], findings: list[Finding]) -> dict:
    """One hostile behaviour: succeeded (a leak was proven), unconfirmed (something came back, but whose it is could not be shown), not_reached (a planned record got no answer, or there was nothing to try),
    rate_limited (no leak, and the app answered 429), or blocked."""
    who = WHO[behaviour]
    mine = [f for f in findings if f.proofs and f.proofs[0].detail.get("as") == access.ATTACKER_OF[who]]
    unsure = [f for f in mine if access.is_unconfirmed(f)]
    mine = [f for f in mine if f not in unsure]
    got = {r["url"]: r for r in rows}
    statuses = [got[u]["status"] for u in planned if u in got]
    if mine:
        return {"behaviour": behaviour, "state": "succeeded", "findings": mine + unsure, "tried": len(planned)}
    if unsure:
        return {"behaviour": behaviour, "state": "unconfirmed", "findings": unsure, "tried": len(planned)}
    if not planned or len(statuses) < len(planned) or 0 in statuses:
        return {"behaviour": behaviour, "state": "not_reached", "findings": [], "tried": len(planned)}
    if 429 in statuses:
        return {"behaviour": behaviour, "state": "rate_limited", "findings": [], "tried": len(planned)}
    return {"behaviour": behaviour, "state": "blocked", "findings": [], "tried": len(planned)}


def hostile_findings(a_rows: list[dict], hostile: dict[str, list[dict]], planned: list[str], cover: list[str]) -> list[Finding]:
    """The same comparison as snare attack: values from account A's answer that reached account B or a signed-out visitor."""
    return access.find_leaks(a_rows, hostile.get("replay-b", []), hostile.get("replay-signed-out", []), CROWD_CHECK,
                             only=set(planned), baseline_urls=set(cover))
