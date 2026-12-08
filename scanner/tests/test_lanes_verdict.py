from dataclasses import dataclass, field

from snare_scanner.attack_files import AttackFileError
from snare_scanner.findings import Finding, Location, Proof
from snare_scanner.lanes.policy import Policy
from snare_scanner.lanes.shape import LaneResult, from_tool
from snare_scanner.lanes.verdict import SAFE_NOTE, collect, decide, render_verdict

OK = {"state": "ok", "checked": 2, "total": 2, "broken": []}
BROKEN = {"state": "broken", "checked": 1, "total": 2, "broken": [{"method": "GET", "path": "/api/invoices/4821", "before": 200, "after": 403, "why": "refused account A"}]}
CRAWL = {"visited": [{"url": "u", "depth": 0}, {"url": "v", "depth": 1}], "replayed": 3, "listed": 1, "max_pages": 30, "max_depth": 3}


@dataclass
class R:
    path: str
    status: str
    kind: str = "access"
    crawl: dict | None = None
    findings: list = field(default_factory=list)
    regular_use: dict | None = None
    reason: str | None = None
    deferred: bool = False
    controls: list = field(default_factory=list)


def leak(severity="critical"):
    return Finding(fingerprint="f1", lane="security", kind="access", title="Another account's data is readable by account B: /api/invoices/4821",
                   impact="", severity=severity, proven=True, proof_level="live",
                   proofs=[Proof(kind="live_request", summary="GET /api/invoices/4821 as account B returned A's data (2 value(s))")], locations=[], fix="")


def breaks(who="account A's own"):
    return Finding(fingerprint="f2", lane="security", kind="access", title=f"Breaks regular use: {who} /admin/users no longer loads", impact="",
                   severity="high", proven=True, proof_level="live", proofs=[Proof(kind="live_request", summary="GET /admin/users returned 403")],
                   locations=[], fix="")


def tool_finding(lane="deps", severity="critical"):
    f = Finding(fingerprint=f"t-{lane}", lane="basics", kind="secret", title="Possible secret (stripe-access-token) in lib/pay.ts", impact="",
                severity=severity, proven=False, proof_level=None, proofs=[], locations=[Location(file="lib/pay.ts", line=3)], fix="")
    return from_tool(lane, "attackers_blocked", f, [])


def verdict(rows, errors=(), lanes=(), policy=Policy()):
    rows, lanes = list(rows), list(lanes)
    return decide(rows, list(errors), lanes, collect(rows, lanes, []), policy)


def states(v):
    return {l.key: (l.state, l.required) for l in v.lines}


def test_todays_exit_codes_hold_with_no_policy_file():
    ok = R("attacks/a.md", "pass")
    look = R("attacks/b.md", "needs_look", reason="Snare could not sign in with a test account.")
    skip = R("attacks/c.md", "skipped")
    err = AttackFileError(path="attacks/d.md", message="m")
    assert verdict([ok]).exit_code == 0
    assert verdict([ok, skip]).exit_code == 0
    assert verdict([ok, look]).exit_code == 3
    assert verdict([ok], [err]).exit_code == 3
    assert verdict([skip]).exit_code == 3
    assert verdict([], [err]).exit_code == 3
    assert verdict([R("attacks/a.md", "fail", findings=[leak()], regular_use=OK)]).exit_code == 1
    assert verdict([R("attacks/a.md", "fail", findings=[breaks()], regular_use=BROKEN)]).exit_code == 1
    assert verdict([R("attacks/flow.md", "fail", kind="works")]).exit_code == 1
    v = verdict([R("attacks/flow.md", "pass", kind="works")])
    assert v.overall == "CLEAR" and states(v)["attackers_blocked"] == ("NOT CHECKED", False) and states(v)["regular_use"] == ("PASS", True)


def test_a_pass_with_regular_use_intact_is_clear_and_says_why():
    v = verdict([R("attacks/a.md", "pass", regular_use=OK)])
    assert v.overall == "CLEAR" and v.exit_code == 0
    a, r = v.lines
    assert a.reason == "1 attack replayed as account B and signed out; nothing leaked."
    assert r.reason == "Account A's own pages still load (2 of 2)."
    assert (a.state, r.state, a.required, r.required) == ("PASS", "PASS", True, True)


def test_a_leak_fails_the_line_with_its_rerun_command_and_breaks_fail_regular_use():
    v = verdict([R("attacks/a.md", "fail", findings=[leak(), breaks()], regular_use=BROKEN)])
    a, r = v.lines[0], v.lines[1]
    assert a.state == "FAIL" and a.reason.startswith("Another account's data is readable by account B: /api/invoices/4821 (replayed, snare rerun f-")
    assert r.state == "FAIL" and "Breaks regular use" in r.reason and v.overall == "HOLD"


def test_scanners_alone_never_make_attackers_pass():
    clean = LaneResult("secrets", "attackers_blocked", "ran", tool="gitleaks")
    v = verdict([], lanes=[clean])
    assert states(v)["attackers_blocked"] == ("NOT CHECKED", True) and "a scanner that finds nothing is not proof" in v.lines[0].reason
    assert v.exit_code == 3
    missing = LaneResult("deps", "attackers_blocked", "not_checked", reason="osv-scanner is not installed, so this lane did not run.")
    v = verdict([R("attacks/a.md", "pass", regular_use=OK)], lanes=[missing])
    assert v.lines[0].state == "NOT CHECKED" and "The deps lane did not run: osv-scanner is not installed" in v.lines[0].reason and v.exit_code == 3


def test_tool_reported_findings_hold_only_when_the_policy_names_their_lane():
    # deps is not in the default fail_on (secrets is, by founder ruling 2026-11-19), so a deps finding reports without holding the merge.
    found = LaneResult("deps", "attackers_blocked", "ran", findings=[tool_finding()], tool="osv-scanner")
    rows = [R("attacks/a.md", "pass", regular_use=OK)]
    v = verdict(rows, lanes=[found])
    assert v.lines[0].state == "PASS" and "Not holding the merge: 1 tool-reported finding in lanes your policy does not fail on." in v.lines[0].reason
    held = verdict(rows, lanes=[found], policy=Policy(present=True, fail_on=("access", "deps")))
    assert held.lines[0].state == "FAIL" and "(tool-reported, snare rerun f-" in held.lines[0].reason and held.exit_code == 1


def test_a_committed_secret_holds_the_merge_by_default():
    found = LaneResult("secrets", "attackers_blocked", "ran", findings=[tool_finding("secrets")], tool="gitleaks")
    v = verdict([R("attacks/a.md", "pass", regular_use=OK)], lanes=[found])
    assert v.lines[0].state == "FAIL" and v.overall == "HOLD" and v.exit_code == 1


def test_the_severity_threshold_decides_what_fails():
    rows = [R("attacks/a.md", "fail", findings=[leak("high")], regular_use=OK)]
    v = verdict(rows, policy=Policy(present=True, severity_at_least="critical"))
    assert v.lines[0].state == "PASS" and "1 finding below critical" in v.lines[0].reason


def test_the_verdict_has_two_security_lines_and_no_speed_or_experience_line():
    v = verdict([R("attacks/a.md", "pass", regular_use=OK)])
    assert [l.key for l in v.lines] == ["attackers_blocked", "regular_use"]
    assert [l.label for l in v.lines] == ["Attackers blocked", "The fix did not break your app"]
    # a policy that still names the old lines is read, not obeyed: they cannot make a clean run incomplete
    old = verdict([R("attacks/a.md", "pass", regular_use=OK)], policy=Policy(present=True, required=("attackers_blocked", "regular_use", "load")))
    assert old.overall == "CLEAR" and old.exit_code == 0 and len(old.lines) == 2


def test_a_crawl_that_covered_access_passes_with_its_limits_and_the_unread_files_do_not_hold_it():
    crawl = R("Pages reached by following links (no model)", "pass", crawl=CRAWL, regular_use=OK)
    unread = R("attacks/private-data.md", "needs_look", deferred=True, reason="not checked: no model chose its pages")
    v = verdict([crawl, unread])
    assert v.overall == "CLEAR" and v.exit_code == 0
    reason = v.lines[0].reason
    assert reason.startswith("A crawl with no model replayed 3 pages that show account A's records and 1 page with no record id as account B and signed out; nothing leaked.")
    assert "only pages reached by links, up to 30 pages and 3 links deep; your attack sentences were not read." in reason
    strict = verdict([crawl, unread], policy=Policy(present=True, crawl_counts=False))
    assert strict.lines[0].state == "NOT CHECKED" and strict.exit_code == 3
    assert verdict([crawl, R("attacks/p.md", "needs_look")]).exit_code == 3  # a row that is not deferred still holds the line
    assert verdict([R("Pages reached", "needs_look", crawl={}), unread]).exit_code == 3  # a crawl that did not finish covers nothing


def test_role_controls_count_on_the_regular_use_line():
    crawl = R("Pages reached", "pass", crawl=CRAWL, regular_use=OK,
              controls=[{"who": "the admin account (ADMIN)", "state": "ok", "checked": 4, "total": 4, "broken": []},
                        {"who": "the member account (MEMBER)", "state": "first_run", "checked": 0, "total": 0, "broken": []}])
    r = verdict([crawl]).lines[1]
    assert r.state == "PASS" and "the admin account (ADMIN) still opens its pages (4 of 4)" in r.reason
    assert "the member account (MEMBER): first run, its pages were saved to compare next time" in r.reason
    stuck = R("Pages reached", "pass", crawl=CRAWL, regular_use=OK,
              controls=[{"who": "the admin account (ADMIN)", "state": "not_checked", "checked": 0, "total": 0, "broken": [], "reason": "Snare could not sign in as ADMIN."}])
    assert verdict([stuck]).lines[1].state == "NOT CHECKED" and verdict([stuck]).exit_code == 3
    locked = R("Pages reached", "fail", crawl=CRAWL, regular_use=OK, findings=[breaks("the admin account's")],
               controls=[{"who": "the admin account (ADMIN)", "state": "broken", "checked": 3, "total": 4, "broken": []}])
    v = verdict([locked])
    assert v.lines[0].state == "PASS" and v.lines[1].state == "FAIL" and v.overall == "HOLD"


def test_the_block_reads_as_the_spec_shows_it():
    lines = render_verdict(verdict([R("attacks/a.md", "pass", regular_use=OK)]), "a1b2c3d", "http://localhost:3000")
    assert lines[0] == "Snare verdict for a1b2c3d on http://localhost:3000   CLEAR"
    assert lines[1] == "  Attackers blocked" + " " * 14 + "PASS         1 attack replayed as account B and signed out; nothing leaked."
    assert lines[2].startswith("  The fix did not break your app PASS         ")
    assert len(lines) == 4 and "under load" not in "\n".join(lines).lower() and "experience" not in "\n".join(lines).lower()
    assert lines[3] == f"  {SAFE_NOTE}" and SAFE_NOTE == "Clear means no findings on what Snare could reach."
    held = render_verdict(verdict([R("attacks/a.md", "fail", findings=[leak()], regular_use=OK)]), "this folder", "u")
    assert held[0].endswith("   HOLD") and SAFE_NOTE not in "\n".join(held)


def test_overall_is_hold_on_a_required_fail_clear_when_every_required_line_passed_else_incomplete():
    from snare_scanner.lanes.verdict import Line, overall
    assert overall((Line("regular_use", "FAIL", "x"), Line("attackers_blocked", "PASS", "y"))) == "HOLD"
    assert overall((Line("regular_use", "FAIL", "x", required=False), Line("attackers_blocked", "PASS", "y"))) == "CLEAR"
    assert overall((Line("load", "NOT CHECKED", "x"), Line("regular_use", "PASS", "y"))) == "INCOMPLETE"
    assert overall((Line("load", "PASS", "x", required=False),)) == "INCOMPLETE"



def probe(state="ran", findings=(), proof=None, reason=None):
    return LaneResult("abuse", "attackers_blocked", state, reason=reason, findings=list(findings), tool="snare", kind="probe",
                      checks=[("PASS", "sign-in limit: sign-in refused after 5 wrong sign-ins (answered 429 with Retry-After).")], proof=proof)


def test_a_clean_abuse_lane_adds_what_it_saw_to_a_pass_but_cannot_pass_the_line_alone():
    proof = "Abuse lane: sign-in limit: sign-in refused after 5 wrong sign-ins (answered 429 with Retry-After)."
    v = verdict([R("attacks/private-data.md", "pass", regular_use=OK)], lanes=[probe(proof=proof)])
    line = v.lines[0]
    assert v.overall == "CLEAR" and line.state == "PASS" and line.reason.endswith(proof)
    alone = verdict([], lanes=[probe(proof=proof)])
    assert alone.overall == "INCOMPLETE" and alone.lines[0].state == "NOT CHECKED" and "no access check ran" in alone.lines[0].reason


def test_an_abuse_lane_that_did_not_finish_is_not_checked_never_a_quiet_pass():
    v = verdict([R("attacks/private-data.md", "pass", regular_use=OK)], lanes=[probe("not_checked", reason="sign-in limit: Stopped at the time cap.")])
    assert v.overall == "INCOMPLETE" and v.lines[0].reason == "The abuse lane did not finish: sign-in limit: Stopped at the time cap."


def test_an_observed_abuse_finding_holds_by_default_because_abuse_is_in_fail_on():
    from snare_scanner.lanes.shape import LaneFinding
    f = LaneFinding("f-1234567", "abuse", "attackers_blocked", "high", "Sign-in has no limit on wrong attempts", "POST /login", "", "observed", "", "fp")
    v = verdict([R("attacks/private-data.md", "pass", regular_use=OK)], lanes=[probe(findings=[f])])
    assert v.overall == "HOLD" and v.lines[0].reason == "Sign-in has no limit on wrong attempts (observed, snare rerun f-1234567)."


def test_an_observed_finding_in_a_lane_the_policy_does_not_fail_on_is_still_named_under_a_pass():
    f = Finding(fingerprint="o1", lane="security", kind="access", title="Another account's data is readable by account B: /api/x/1 (found by the pentesting engine, replayed by Snare)",
                impact="", severity="critical", proven=True, proof_level="live", proofs=[Proof(kind="live_request", summary="GET /api/x/1 as account B returned A's data")],
                locations=[], fix="")
    lane = LaneResult("pentest", "attackers_blocked", "ran", findings=[from_tool("pentest", "attackers_blocked", f, [], "GET /api/x/1", "observed")], tool="deep-scan")
    v = verdict([R("attacks/a.md", "pass", regular_use=OK)], lanes=[lane], policy=Policy(present=True, fail_on=("access",)))
    assert v.lines[0].state == "PASS" and "1 observed finding in lanes your policy does not fail on" in v.lines[0].reason
    held = verdict([R("attacks/a.md", "pass", regular_use=OK)], lanes=[lane])
    assert held.lines[0].state == "FAIL" and "(observed, snare rerun f-" in held.lines[0].reason and held.exit_code == 1


from snare_scanner.lanes.shape import LaneFinding

NO_ACCOUNTS = "Cross-account checks not run: no test accounts."


def _surface(findings=(), state="ran"):
    return LaneResult("surface", "attackers_blocked", state, tool="snare", kind="probe", findings=list(findings),
                      checks=[("PASS", "pages: read 3 pages and 1 script signed out, up to 2 links deep")])


def _surface_finding(sev):
    return LaneFinding("f-0000001", "surface", "attackers_blocked", sev, "Exposed file anyone can download: /.env", "GET /.env", "", "observed", "", "fp", attacker="signed-out-visitor")


def test_no_accounts_is_never_clear_even_when_every_signed_out_check_passed():
    v = decide([], [], [_surface()], [], Policy(), not_run=NO_ACCOUNTS)
    assert v.overall == "INCOMPLETE" and v.exit_code == 3
    assert v.lines[0].state == "NOT CHECKED" and v.lines[0].reason.startswith(NO_ACCOUNTS)


def test_no_accounts_with_a_high_signed_out_finding_is_hold():
    f = _surface_finding("high")
    v = decide([], [], [_surface([f])], [f], Policy(), not_run=NO_ACCOUNTS)
    assert v.overall == "HOLD" and v.lines[0].state == "FAIL"


def test_the_probe_only_reason_names_the_lane_that_ran():
    v = decide([], [], [_surface()], [], Policy())
    assert "The surface lane finished, but no access check ran" in v.lines[0].reason
