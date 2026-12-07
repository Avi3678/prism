"""The verdict: two security lines (a third, "The app held while attacked", only in prism crowd), each PASS, FAIL or NOT CHECKED with
one reason, and one overall answer. The exit code comes from here: 0 CLEAR, 1 HOLD, 3 INCOMPLETE (2 is decided earlier, when Prism
refuses to start). A scanner finding nothing never makes a line PASS."""
from __future__ import annotations

from dataclasses import dataclass, replace

from prism_scanner.lanes.policy import Policy
from prism_scanner.lanes.shape import RANK, LaneFinding, LaneResult, from_row, row_lane

LABELS = {"attackers_blocked": "Attackers blocked", "regular_use": "The fix did not break your app", "held": "The app held while attacked"}
LABEL_WIDTH = 31
EXIT = {"CLEAR": 0, "HOLD": 1, "INCOMPLETE": 3}
EXPLOITS = "exploits"
SUSPECTS = "suspects"  # the agent's unproven suspicions (suspects.py): never a finding, never a pass
ONLY_EXPLOITS = " Only the saved exploits were replayed: no search for new leaks ran."
SAFE_NOTE = "Clear means no findings on what Prism could reach."
NO_A = "No attack file or journey checked that account A can still use the app."
PROBE_ONLY = ("The {name} lane finished, but no access check ran, so whether one account can read another's data was not checked. "
              "Add the access or crawl lane.")


@dataclass(frozen=True)
class Line:
    key: str
    state: str  # PASS, FAIL or NOT CHECKED
    reason: str
    required: bool = True

    @property
    def label(self) -> str:
        return LABELS[self.key]


@dataclass(frozen=True)
class Verdict:
    lines: tuple[Line, ...]
    overall: str  # CLEAR, HOLD or INCOMPLETE

    @property
    def exit_code(self) -> int:
        return EXIT[self.overall]


def _n(count: int, word: str) -> str:
    return f"{count} {word}{'' if count == 1 else 's'}"


def collect(rows, lanes: list[LaneResult], secrets: list[str]) -> list[LaneFinding]:
    """Every finding of the run in the one shape: the replay rows' findings, then each scanner lane's."""
    out = [from_row(row_lane(r, f), r.path, r.kind, f, secrets) for r in rows for f in r.findings]
    return out + [f for lane in lanes for f in lane.findings]


def _named(f: LaneFinding, policy: Policy, groups: dict[str, str]) -> bool:
    return f.lane in policy.fail_on or groups.get(f.lane, f.lane) in policy.fail_on


UNCONFIRMED = "unconfirmed"  # a possible cross-account read Prism saw but could not confirm (shape.LaneFinding.confirmed)


def unconfirmed_reason(fs: list[LaneFinding]) -> str:
    more = f" And {len(fs) - 1} more." if len(fs) > 1 else ""
    return (f"Prism saw {_n(len(fs), 'possible cross-account read')} it could not confirm, so this line cannot pass: {fs[0].title} "
            f"({fs[0].id}; the reason is with the finding below).{more}")


def _fails(f: LaneFinding, policy: Policy, groups: dict[str, str]) -> bool:
    if f.confirmed == UNCONFIRMED:  # not proof, so it never fails the line; it keeps the line from passing instead
        return False
    if f.lane == EXPLOITS:  # a committed attack that still works is a failing test: no fail_on list or severity floor lets it through
        return True
    return _named(f, policy, groups) and RANK.get(f.severity, 0) >= RANK[policy.severity_at_least]


def _first(fs: list[LaneFinding]) -> str:
    f = fs[0]
    more = f" And {_n(len(fs) - 1, 'more finding')}." if len(fs) > 1 else ""
    return f"{f.title} ({f.confirmed}, {f.rerun}).{more}"


def _crawl_reason(row) -> str:
    c = row.crawl or {}
    listed = int(c.get("listed") or 0)
    lists = f" and {_n(listed, 'page')} with no record id" if listed else ""
    label = c.get("paths")  # where the extra start paths came from: a label, or True from older rows
    paths = f" and {label}" if isinstance(label, str) and label else (" and the paths in prism.scope.toml" if label else "")
    capped = ", and that limit was reached" if c.get("capped") else ""
    return (f"A crawl with no model replayed {_n(int(c.get('replayed') or 0), 'page')} that show account A's records{lists} as account B and "
            f"signed out; nothing leaked. Limits: only pages reached by links{paths}, up to {c.get('max_pages', 30)} pages and "
            f"{c.get('max_depth', 3)} links deep{capped}; your attack sentences were not read.")


def _attackers(rows, file_errors, lanes, findings, policy, groups, not_run: str | None = None) -> tuple[Line, bool]:
    key = "attackers_blocked"
    attack_rows = [r for r in rows if r.kind != "works"]
    scanners = [l for l in lanes if l.line == key]
    if not (attack_rows or file_errors or scanners):
        return Line(key, "NOT CHECKED", "No attack file or scanner lane checks this line."), False
    mine = [f for f in findings if f.line == key]
    failing = [f for f in mine if _fails(f, policy, groups)]
    if failing:
        return Line(key, "FAIL", _first(failing)), True
    unsure = [f for f in mine if f.confirmed == UNCONFIRMED]
    if unsure:
        return Line(key, "NOT CHECKED", unconfirmed_reason(unsure)), True
    crawled = [r for r in attack_rows if r.crawl is not None and r.status in ("pass", "fail")]
    crawl_ok = policy.crawl_counts and bool(crawled)
    ran = [r for r in attack_rows if r.status != "skipped"]
    looked = [r for r in ran if r.status == "needs_look" and not (crawl_ok and getattr(r, "deferred", False))]
    missing = [l for l in scanners if l.state != "ran"]
    replayed = [r for r in ran if r.status in ("pass", "fail")]
    by_model = [r for r in replayed if r.crawl is None]
    # Only saved exploits ran (prism exploit run, or --lanes exploits): the line answers for those files alone, and says so.
    only_exploits = not (attack_rows or file_errors) and bool(scanners) and all(l.name == EXPLOITS for l in scanners)
    if only_exploits and not missing:
        return Line(key, "PASS", "".join(l.proof or "" for l in scanners).strip() + ONLY_EXPLOITS), True
    reason = None
    if file_errors:
        reason = f"{_n(len(file_errors), 'attack file')} could not be read (FILE ERROR below)."
    elif not_run and not replayed and not only_exploits:
        reason = not_run
    elif looked:
        reason = f"{_n(len(looked), 'attack')} could not be checked (NOT CHECKED below)."
    elif missing:
        reason = missing[0].reason if missing[0].name == SUSPECTS else f"The {missing[0].name} lane did not {'finish' if missing[0].kind == 'probe' else 'run'}: {missing[0].reason}"
    elif not replayed and any(l.kind == "probe" and l.state == "ran" for l in scanners):
        reason = PROBE_ONLY.format(name=next(l.name for l in scanners if l.kind == "probe" and l.state == "ran"))
    elif not replayed:
        reason = ("Only scanners ran, and a scanner that finds nothing is not proof. Add an access attack file to attacks/." if scanners
                  else "Nothing was checked: every attack file was skipped.")
    elif not by_model and not crawl_ok:
        reason = ("A crawl found no leak on the pages it reached, but prism.policy.toml sets crawl_counts = false, so a model-driven run is "
                  "needed. Choose a model with prism init.")
    if reason:
        return Line(key, "NOT CHECKED", reason), True
    who = "account B and signed out"
    narrowed = [r for r in by_model if getattr(r, "attackers", None)]
    if narrowed:  # a file's front matter chose its attackers: say only who was sent
        names = {"another-customer": "account B", "signed-out-visitor": "signed out"}
        used = {n for r in by_model for n in (getattr(r, "attackers", None) or ("another-customer", "signed-out-visitor"))}
        who = " and ".join(names[n] for n in ("another-customer", "signed-out-visitor") if n in used)
    text = (f"{_n(len(by_model), 'attack')} replayed as {who}; nothing leaked." if by_model else _crawl_reason(crawled[0]))
    below = [f for f in mine if _named(f, policy, groups)]
    outside = [f for f in mine if f.confirmed == "tool-reported" and not _named(f, policy, groups)]
    seen = [f for f in mine if f.confirmed != "tool-reported" and not _named(f, policy, groups)]
    extra = ([f"{_n(len(below), 'finding')} below {policy.severity_at_least}"] if below else []) + \
            ([f"{_n(len(outside), 'tool-reported finding')} in lanes your policy does not fail on"] if outside else []) + \
            ([f"{_n(len(seen), 'observed finding')} in lanes your policy does not fail on"] if seen else [])
    if extra:
        text += " Not holding the merge: " + "; ".join(extra) + "."
    text += "".join(f" {l.proof}" for l in scanners if l.proof)
    return Line(key, "PASS", text), True


def _regular_use(rows, findings, lanes=()) -> tuple[Line, bool]:
    key = "regular_use"
    with_ru = [r for r in rows if r.regular_use]
    journeys = [r for r in rows if r.kind == "works" and r.status != "skipped"]
    controls = [c for r in rows for c in (getattr(r, "controls", None) or [])]
    probe_ru = [l.regular_use for l in lanes if getattr(l, "regular_use", None)]  # a probe's own fix check (chat_leak's owner questions)
    applicable = bool(with_ru or journeys or controls or probe_ru)
    failing = [f for f in findings if f.line == key]
    if failing:
        return Line(key, "FAIL", _first(failing)), True
    broken = [r for r in with_ru if r.regular_use.get("state") == "broken"] + [r for r in journeys if r.status == "fail"]
    if broken:
        return Line(key, "FAIL", f"{broken[0].path}: account A could not use the app (BREAKS REGULAR USE below)."), True
    if any(p.get("state") == "broken" for p in probe_ru):
        return Line(key, "FAIL", "Account A's own question to the chat got no answer with its own data (BREAKS REGULAR USE below)."), True
    broken_c = [c for c in controls if c.get("state") == "broken"]
    if broken_c:
        return Line(key, "FAIL", f"{broken_c[0]['who']} could not open a page it opened before (BREAKS REGULAR USE below)."), True
    if not applicable:
        return Line(key, "NOT CHECKED", NO_A), False
    unfinished = [r for r in journeys if r.status == "needs_look"] + [r for r in with_ru if r.regular_use.get("state") == "not_checked"]
    if unfinished:
        return Line(key, "NOT CHECKED", f"{_n(len(unfinished), 'check')} of regular use could not be finished (NOT CHECKED below)."), True
    stuck_p = [p for p in probe_ru if p.get("state") == "not_checked"]
    if stuck_p:
        return Line(key, "NOT CHECKED", stuck_p[0].get("reason") or "Account A's questions to the chat were not checked."), True
    stuck = [c for c in controls if c.get("state") == "not_checked"]
    if stuck:
        return Line(key, "NOT CHECKED", f"{stuck[0]['who']} was not checked: {stuck[0].get('reason') or 'Prism could not replay as this account.'}"), True
    ok = [r for r in with_ru if r.regular_use.get("state") == "ok"]
    passed = [r for r in journeys if r.status == "pass"]
    ok_p = [p for p in probe_ru if p.get("state") == "ok"]
    if not ok and not passed and not ok_p:
        return Line(key, "NOT CHECKED", NO_A), True
    parts = []
    if ok_p:
        parts.append(f"account A still gets answers about its own data from the chat ({sum(p['checked'] for p in ok_p)} of {sum(p['total'] for p in ok_p)})")
    if ok:
        parts.append(f"account A's own pages still load ({sum(r.regular_use['checked'] for r in ok)} of {sum(r.regular_use['total'] for r in ok)})")
    if passed:
        parts.append(f"{_n(len(passed), 'journey')} passed as account A")
    for c in controls:
        if c.get("state") == "ok":
            parts.append(f"{c['who']} still opens its pages ({c['checked']} of {c['total']})")
        elif c.get("state") == "first_run":
            parts.append(f"{c['who']}: first run, its pages were saved to compare next time")
    text = "; ".join(parts)
    return Line(key, "PASS", text[0].upper() + text[1:] + "."), True


def decide(rows, file_errors, lanes: list[LaneResult], findings: list[LaneFinding], policy: Policy, groups: dict[str, str] | None = None, *,
           not_run: str | None = None) -> Verdict:
    if groups is None:
        from prism_scanner.lanes import registry
        groups = registry.groups()
    a, a_applies = _attackers(rows, file_errors, lanes, findings, policy, groups, not_run)
    r, r_applies = _regular_use(rows, findings, lanes)
    if policy.required is None:
        required = {k for k, applies in (("attackers_blocked", a_applies), ("regular_use", r_applies)) if applies}
    else:
        required = set(policy.required)
    # A committed exploit that still works, or that was not checked, is decided by no policy: prism.policy.toml can be edited in the same
    # pull request, a fork's included, so it can never take either one out of the verdict.
    # The same for a lane the person turned on themselves (the AI attacker): a run it did not make is never CLEAR.
    # So is a possible cross-account read Prism could not confirm: leaving attackers_blocked out of required cannot make the run CLEAR.
    # So is a suspected flaw the agent recorded and nobody resolved: it is not proof, so it makes the run INCOMPLETE, never CLEAR (it is a must_run lane).
    if (any(f.lane == EXPLOITS or f.confirmed == UNCONFIRMED for f in findings)
            or any(l.name == EXPLOITS and l.state != "ran" for l in lanes) or any(l.must_run and l.state != "ran" for l in lanes)):
        required.add("attackers_blocked")
    lines = (replace(a, required=a.key in required), replace(r, required=r.key in required))
    return Verdict(lines, overall(lines))


def overall(lines) -> str:
    """HOLD when a required line failed, CLEAR when every required line passed, otherwise INCOMPLETE. prism crowd uses it too."""
    need = [l for l in lines if l.required]
    if any(l.state == "FAIL" for l in need):
        return "HOLD"
    if need and all(l.state == "PASS" for l in need):
        return "CLEAR"
    return "INCOMPLETE"


def render_verdict(v: Verdict, where: str, url: str) -> list[str]:
    out = [f"Prism verdict for {where}{f' on {url}' if url else ' (repository lanes only, no app address)'}   {v.overall}"]
    for l in v.lines:
        out.append(f"  {l.label:<{LABEL_WIDTH}}{l.state:<13}{l.reason}{'' if l.required else ' (not required)'}")
    if v.overall == "CLEAR":
        out.append(f"  {SAFE_NOTE}")
    return out
