"""prism crowd's report: the crowd block (hostile user, ATTACK, USERS, COLLATERAL), then the same security lines and exit codes as
prism attack plus one more, "The app held while attacked" (0 CLEAR, 1 HOLD, 3 INCOMPLETE). Every line the engine produced is masked with the run's secrets before it is printed."""
from __future__ import annotations

from prism_scanner import crowd
from prism_scanner.crowd import CrowdPlan
from prism_scanner.engines.common import scrub
from prism_scanner.engines.k6_points import Summary
from prism_scanner.findings import Finding
from prism_scanner.lanes import registry
from prism_scanner.lanes.policy import Policy
from prism_scanner.lanes.shape import from_row, hide
from prism_scanner.lanes.verdict import Line, Verdict, _fails, overall, render_verdict, unconfirmed_reason

STATE = {"succeeded": "SUCCEEDED", "unconfirmed": "UNCONFIRMED", "blocked": "BLOCKED", "rate_limited": "RATE-LIMITED", "not_reached": "NOT REACHED"}
NOISE = "On one machine the app, k6 and Prism share the processor, so a few percent either way is noise."
MIN_COMPARE = 20  # fewer requests than this on either side of the hostile window are too few to compare


def _n(count: int, word: str) -> str:
    return f"{count} {word}{'' if count == 1 else 's'}"


def _pct(x: float) -> str:
    return f"{x * 100:.1f}%"


def attack_text(o: dict, lf_ids: dict[str, str]) -> str:
    what = crowd.WORDS[o["behaviour"]]
    if o["state"] in ("succeeded", "unconfirmed"):
        proven = [f for f in o["findings"] if f.proven]
        unsure = [f for f in o["findings"] if not f.proven]
        parts = []
        if proven:
            parts.append(f"read {_n(len(proven), 'record')} of account A's ({', '.join(lf_ids[f.fingerprint] for f in proven)})")
        if unsure:
            parts.append(f"{_n(len(unsure), 'answer')} held data Prism could not show is account A's ({', '.join(lf_ids[f.fingerprint] for f in unsure)})")
        return f"{what}: " + "; ".join(parts)
    if o["state"] == "rate_limited":
        return f"{what}: the app answered 429 (too many requests) and nothing leaked"
    if o["state"] == "not_reached":
        return (f"{what}: no page of account A has a record id in its address, so there was nothing to try" if not o["tried"] else
                f"{what}: not every record was tried before the steady part ended, so this is not proof")
    return f"{what}: {_n(o['tried'], 'record')} tried, nothing of account A's came back"


def users_text(u: dict, pages: int) -> str:
    text = f"{u['completed']} of {u['regulars']} completed account A's walk ({_n(pages, 'page')}); {u['slow']} slow; {u['failed']} failed"
    return text + (f"; {u['not_checked']} never finished a walk" if u["not_checked"] else "")


def collateral_text(s: Summary | None, window_ran: bool) -> str:
    if s is None or not window_ran:
        return "NOT CHECKED  the hostile user did not run while k6 did"
    b, d = s.before, s.during
    if b.requests < MIN_COMPARE or d.requests < MIN_COMPARE:
        return f"NOT CHECKED  too few requests to compare ({b.requests} before the hostile user, {d.requests} while it ran)"
    change = round((d.p95_ms - b.p95_ms) * 100 / b.p95_ms) if b.p95_ms else 0
    return (f"p95 {d.p95_ms} ms while the hostile user ran, {b.p95_ms} ms before ({change:+d}%); "
            f"errors {_pct(b.error_rate)} before, {_pct(d.error_rate)} during")


def held_line(s: Summary | None, u: dict | None, window_ran: bool, p95_ms: int, error_rate_max: float, problem: str | None) -> Line:
    """The app held while attacked: from the collateral measure, the regular users' p95 and errors before the hostile user against
    while it ran. FAIL when the app was at or over the failing limits while attacked, or a user failed a page that loads fine alone."""
    key = "held"
    if problem:
        return Line(key, "NOT CHECKED", problem)
    if s is None or s.all.requests == 0:
        return Line(key, "NOT CHECKED", "k6 recorded no request from the regular users, so nothing was measured.")
    if s.truncated:
        return Line(key, "NOT CHECKED", "k6 wrote more than Prism reads (output_mb in prism.scope.toml), so the numbers would be partial.")
    if not window_ran:
        return Line(key, "NOT CHECKED", "The hostile user did not run while k6 did, so there is nothing to compare.")
    b, d = s.before, s.during
    if b.requests < MIN_COMPARE or d.requests < MIN_COMPARE:
        return Line(key, "NOT CHECKED", f"Too few requests to compare ({b.requests} before the hostile user, {d.requests} while it ran).")
    change = round((d.p95_ms - b.p95_ms) * 100 / b.p95_ms) if b.p95_ms else 0
    measured = (f"p95 {d.p95_ms} ms while the hostile user ran, {b.p95_ms} ms before ({change:+d}%); "
                f"errors {_pct(b.error_rate)} before, {_pct(d.error_rate)} during")
    if d.p95_ms >= p95_ms or d.error_rate >= error_rate_max:
        return Line(key, "FAIL", f"{measured}; the app fell over while attacked (p95 at or over {p95_ms} ms, or {_pct(error_rate_max)} or more errors).")
    if u and u["state"] == "under_load":
        return Line(key, "FAIL", f"{measured}; {u['failed']} of {u['regulars']} users failed a page that loads fine alone.")
    return Line(key, "PASS", measured + ".")


def crowd_verdict(plan: CrowdPlan, attacks: list[dict], findings: list[Finding], u: dict | None, held: Line, policy: Policy,
                  secrets: list[str], replay: str) -> tuple[Verdict, dict[str, str]]:
    """The three lines. Attackers: FAIL on a leak the policy fails on, PASS when every behaviour was blocked or limited, else NOT CHECKED.
    Regular use: from account A's pages alone after the crowd. Held: from k6, the collateral slowdown while the hostile user ran."""
    groups = registry.groups()
    lfs = [from_row("access", "crowd", "crowd", f, secrets) for f in findings]
    ids = {lf.fingerprint: lf.id for lf in lfs}
    failing = [lf for lf in lfs if _fails(lf, policy, groups)]
    unsure = [lf for lf in lfs if lf.confirmed == "unconfirmed"]
    if failing:
        more = f" And {_n(len(failing) - 1, 'more finding')}." if len(failing) > 1 else ""
        att = Line("attackers_blocked", "FAIL", f"{failing[0].title} (replayed; replay the crowd: {replay}).{more}")
    elif unsure:
        att = Line("attackers_blocked", "NOT CHECKED", unconfirmed_reason(unsure))
    elif attacks and all(o["state"] in ("blocked", "rate_limited") for o in attacks):
        tried = max(o["tried"] for o in attacks)
        att = Line("attackers_blocked", "PASS", f"The hostile user tried {_n(tried, 'record')} of account A's as account B and signed out "
                                                "while the crowd ran; nothing leaked.")
    else:
        att = Line("attackers_blocked", "NOT CHECKED", "The hostile user did not try every record (NOT REACHED above).")
    if u is None:
        ru = Line("regular_use", "NOT CHECKED", "The crowd did not run.")
    else:
        solo = u["solo"]
        if u["state"] == "broken":
            first = solo["broken"][0]
            ru = Line("regular_use", "FAIL", f"Account A's page {first['path']} {first['why']} even with no crowd ({first['before']} before, {first['after']} now).")
        elif u["state"] == "not_checked":
            ru = Line("regular_use", "NOT CHECKED", solo.get("reason") or "No background user finished a walk, so regular use was not measured.")
        else:
            ru = Line("regular_use", "PASS", f"Alone after the crowd, account A's pages still load ({solo['checked']} of {solo['total']}); "
                                            f"{u['completed']} of {u['regulars']} background users completed their walk during it.")
    required = set(policy.required) if policy.required is not None else {"attackers_blocked", "regular_use", "held"}
    if unsure:  # no policy turns a possible read Prism could not confirm into a pass
        required.add("attackers_blocked")
    lines = tuple(Line(l.key, l.state, l.reason, l.key in required) for l in
                  (att, ru, held))
    return Verdict(lines, overall(lines)), ids


def finding_lines(f: Finding, fid: str, secrets: list[str], replay: str) -> list[str]:
    lines = [f"      Finding ({f.severity}, {'proven' if f.proven else 'not confirmed'}): {hide(f.title, secrets)}"]
    if not f.proven:
        lines.append(f"        {hide(f.impact, secrets)}")
    for p in f.proofs[:2]:
        lines.append(f"        Proof: {hide(scrub(p.summary, 200), secrets)}")
        excerpt = (p.detail or {}).get("excerpt")
        if excerpt:
            lines.append(f"        Evidence (masked): {hide(scrub(str(excerpt), 200), secrets)}")
    lines += [f"        Fix: {hide(f.fix, secrets)}", f"        Id: {fid}. Replay: {replay}"]
    return lines


def render(plan: CrowdPlan, url: str, where: str, verdict: Verdict, ids: dict[str, str], attacks: list[dict], u: dict | None,
           s: Summary | None, window_ran: bool, pages: int, secrets: list[str]) -> str:
    replay = crowd.replay_command(plan, url)
    lines = [f"Prism crowd on {url}: {crowd.HEADLINE}", "",
             f"Crowd of {plan.users} on {url}, seed {plan.seed} ({replay} replays this plan)",
             f"  Hostile user   {crowd.hostile_line(plan, done=True)}"]
    for i, o in enumerate(attacks):
        head = "  ATTACK         " if i == 0 else "                 "
        lines.append(f"{head}{STATE[o['state']]:<13}{attack_text(o, ids)}")
    lines.append(f"  USERS          {users_text(u, pages) if u else 'NOT CHECKED  the crowd did not run'}")
    lines.append(f"  COLLATERAL     {collateral_text(s, window_ran)}")
    lines.append(f"                 {NOISE}")
    lines += [""] + render_verdict(verdict, where, url)
    for o in attacks:
        for f in o["findings"]:
            lines += [""] + finding_lines(f, ids[f.fingerprint], secrets, replay)
    lines += ["", f"Exit code {verdict.exit_code}."]
    return hide("\n".join(lines), secrets)
