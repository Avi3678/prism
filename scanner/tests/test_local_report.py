import re

from prism_scanner.attack_files import AttackFileError
from prism_scanner.findings import Finding, Proof
from prism_scanner.local_report import Row, decide_for, exit_code, render, render_plan


def leak():
    return Finding(fingerprint="f1", lane="security", kind="access", title="Another account's data is readable by account B: /api/invoices/4821",
                   impact="", severity="critical", proven=True, proof_level="live",
                   proofs=[Proof(kind="live_request", summary="GET /api/invoices/4821 as account B returned A's data (2 value(s))",
                                 detail={"excerpt": '{"email": "ana.****"}', "status": 200})],
                   locations=[], fix="Check that the signed-in user owns the record before returning it from /api/invoices/4821.")


def test_a_proven_finding_prints_its_masked_evidence_and_exits_1():
    rows = [Row("attacks/private-data.md", "A signed-in user cannot open another account's invoices", "fail", cache="missed", findings=[leak()]),
            Row("attacks/signed-out.md", "Someone who is not signed in cannot see a user's account settings", "pass", cache="replayed"),
            Row("attacks/ai-bill.md", "The AI assistant cannot be used to run up the AI bill", "skipped", reason="Abuse attacks are skipped.")]
    text = render("http://localhost:3000", rows, [])
    assert "FAIL        attacks/private-data.md" in text and "PASS        attacks/signed-out.md" in text
    assert "SKIPPED     attacks/ai-bill.md" in text
    assert "Replay: recorded" in text and "Replay: replayed" in text
    assert "Finding (critical, proven)" in text and 'Evidence (masked): {"email": "ana.****"}' in text and "Fix: Check that" in text
    assert exit_code(rows, []) == 1 and text.endswith("Exit code 1.")


def test_exit_codes_for_ci():
    ok = Row("attacks/a.md", "s", "pass", cache="replayed")
    look = Row("attacks/b.md", "s", "needs_look", reason="Prism could not sign in with a test account.")
    skip = Row("attacks/c.md", "s", "skipped", reason="r")
    err = AttackFileError(path="attacks/d.md", message="m")
    assert exit_code([ok], []) == 0
    assert exit_code([ok, skip], []) == 0
    assert exit_code([ok, look], []) == 3
    assert exit_code([ok], [err]) == 3
    assert exit_code([skip], []) == 3
    assert exit_code([], [err]) == 3
    assert "NOT CHECKED attacks/b.md" in render("u", [look], [])
    assert "FILE ERROR  attacks/d.md" in render("u", [], [err])
    assert "Nothing was checked" in render("u", [skip], [])


def test_secrets_are_masked_and_no_text_has_dashes():
    row = Row("attacks/a.md", "s", "needs_look", reason="Error: pw-aaaaaa was rejected")
    text = render("http://localhost:3000", [row], [], hide=["pw-aaaaaa", ""])
    assert "pw-aaaaaa" not in text and "****" in text
    plan = render_plan("http://localhost:3000", [("attacks/a.md", "s", "records with your model key")], [],
                       ["Set PRISM_B_USERNAME and PRISM_B_PASSWORD for test account B."])
    assert "Not ready yet" in plan and "nothing was sent to your app" in plan
    assert "Ready." in render_plan("u", [], [], [])
    handed = render("u", [Row("attacks/a.md", "s", "fail", cache="handed_off", findings=[leak()])], [])
    for t in (text, plan, handed):
        assert not re.search("[–—]", t)


def test_masking_touches_only_what_the_engine_produced_not_file_names_or_fixed_text():
    row = Row("attacks/a.md", "Someone cannot open the attacks page", "needs_look", reason="The page said: attacks was rejected")
    text = render("http://localhost:3000", [row], [], hide=["attacks"])
    assert "NOT CHECKED attacks/a.md" in text and "cannot open the attacks page" in text
    assert "The page said: **** was rejected" in text
    f = leak()
    f.proofs[0].summary = "GET /api/invoices/4821 returned attacks for account B"
    shown = render("u", [Row("attacks/a.md", "s", "fail", findings=[f])], [], hide=["attacks"])
    assert "returned **** for account B" in shown and "attacks/a.md" in shown and "Every attack" not in shown


OK = {"state": "ok", "checked": 2, "total": 2, "broken": []}
BROKEN = {"state": "broken", "checked": 1, "total": 2,
          "broken": [{"method": "GET", "path": "/api/invoices/4821", "before": 200, "after": 403, "why": "refused account A"}]}


def breaks():
    return Finding(fingerprint="f2", lane="security", kind="access", title="Breaks regular use: account A's own /api/invoices/4821 no longer loads",
                   impact="", severity="high", proven=True, proof_level="live",
                   proofs=[Proof(kind="live_request", summary="GET /api/invoices/4821 as account A in a fresh signed-in session returned 403 (200 when recorded): refused account A")],
                   locations=[], fix="Let the signed-in owner read their own record at /api/invoices/4821.")


def test_a_row_with_regular_use_intact_prints_the_one_plain_line_and_the_closing_says_both():
    rows = [Row("attacks/private-data.md", "A signed-in user cannot open another account's invoices", "pass", cache="replayed", regular_use=OK)]
    text = render("http://localhost:3000", rows, [])
    assert "PASS        attacks/private-data.md" in text
    assert "Regular use: account A's own pages still load (2 of 2)." in text
    assert "Attackers blocked, regular use intact." in text and text.endswith("Exit code 0.")


def test_a_fix_that_blocks_the_owner_is_labelled_breaks_regular_use_names_the_request_and_exits_1():
    rows = [Row("attacks/private-data.md", "A signed-in user cannot open another account's invoices", "fail", regular_use=BROKEN, findings=[breaks()])]
    text = render("http://localhost:3000", rows, [])
    assert "BREAKS REGULAR USE attacks/private-data.md" in text and "FAIL        attacks/" not in text
    assert re.search(r"The fix did not break your app\s+FAIL", text) and re.search(r"Attackers blocked\s+PASS", text)
    assert "Regular use: only 1 of 2 of account A's own pages still load." in text
    assert "BREAKS REGULAR USE: GET /api/invoices/4821 returned 403 for account A in a fresh signed-in session (200 when recorded)." in text
    assert "Attackers blocked, regular use intact" not in text
    assert "Attackers were blocked, but regular use is broken: a fix has to block attackers without blocking real users." in text
    assert exit_code(rows, []) == 1 and text.endswith("Exit code 1.")


def test_a_leak_and_an_intact_regular_use_is_a_fail_and_never_says_attackers_blocked():
    rows = [Row("attacks/private-data.md", "s", "fail", regular_use=OK, findings=[leak()])]
    text = render("u", rows, [])
    assert "FAIL        attacks/private-data.md" in text and "Regular use: account A's own pages still load (2 of 2)." in text
    assert "Attackers blocked, regular use intact" not in text and re.search(r"Attackers blocked\s+FAIL", text)


def test_a_control_that_was_not_checked_is_not_checked_and_never_claims_attackers_blocked():
    rows = [Row("attacks/private-data.md", "s", "needs_look", reason="Prism could not replay as account A, so it cannot say whether regular use still works.",
                regular_use={"state": "not_checked", "checked": 1, "total": 2, "broken": []})]
    text = render("u", rows, [])
    assert "NOT CHECKED attacks/private-data.md" in text and "Prism could not replay as account A" in text
    assert "Attackers blocked, regular use intact" not in text and re.search(r"Attackers blocked\s+NOT CHECKED", text) and exit_code(rows, []) == 3


def test_a_pass_row_without_a_control_result_never_claims_regular_use_is_intact():
    text = render("u", [Row("attacks/a.md", "s", "pass", cache="replayed")], [])
    assert "Every attack that ran passed." in text and "regular use intact" not in text


def test_a_clean_crawl_says_both_sides_on_the_pages_it_reached_and_still_exits_3():
    crawl = Row("Pages reached by following links (no model)", "s", "pass", crawl={"visited": [{"url": "u", "depth": 0}]}, regular_use=OK)
    look = Row("attacks/p.md", "s", "needs_look", reason="not checked: no model chose its pages")
    text = render("u", [crawl, look], [])
    assert "NO LEAK" in text and "Regular use: account A's own pages still load (2 of 2)." in text
    assert "On the pages the crawl reached: attackers blocked, regular use intact." in text and text.endswith("Exit code 3.")


def test_a_request_that_was_refused_when_recorded_too_says_so_instead_of_pretending_it_changed():
    ru = {"state": "broken", "checked": 0, "total": 1, "broken": [{"method": "GET", "path": "/api/x/1", "before": 403, "after": 403, "why": "refused account A"}]}
    text = render("u", [Row("attacks/a.md", "s", "fail", regular_use=ru)], [])
    assert "returned 403 for account A in a fresh signed-in session (403 when recorded too)." in text


from prism_scanner.lanes.policy import Policy
from prism_scanner.lanes.shape import LaneResult, from_tool
from prism_scanner.lanes.verdict import SAFE_NOTE


def secret_finding(n=0):
    from prism_scanner.findings import Location
    f = Finding(fingerprint=f"s{n}", lane="basics", kind="secret", title="Possible secret (stripe-access-token) in lib/pay.ts", impact="",
                severity="critical", proven=False, proof_level=None,
                proofs=[Proof(kind="committed_secret", summary="Rule stripe-access-token matched at lib/pay.ts:3. gitleaks ran with --redact, so the value never reached Prism.")],
                locations=[Location(file="lib/pay.ts", line=3)], fix="Rotate it.")
    return from_tool("secrets", "attackers_blocked", f, [])


def test_the_verdict_block_comes_first_and_the_closing_line_stays_last():
    text = render("http://localhost:3000", [Row("attacks/a.md", "s", "pass", cache="replayed", regular_use=OK)], [])
    lines = text.splitlines()
    assert lines[0] == "Prism attack on http://localhost:3000" and lines[1] == ""
    assert lines[2] == "Prism verdict for this folder on http://localhost:3000   CLEAR"
    assert lines[5] == f"  {SAFE_NOTE}" and text.endswith("Exit code 0.")
    held = render("u", [Row("attacks/a.md", "s", "fail", findings=[leak()], regular_use=OK)], [], where="a1b2c3d")
    assert "Prism verdict for a1b2c3d on u   HOLD" in held and SAFE_NOTE not in held


def test_every_finding_gets_an_id_and_a_rerun_command():
    text = render("u", [Row("attacks/a.md", "s", "fail", findings=[leak()], regular_use=OK)], [])
    m = re.search(r"Id: (f-[0-9a-f]{7}) \(replayed\)\. Rerun: prism rerun (f-[0-9a-f]{7})", text)
    assert m and m.group(1) == m.group(2) and "Finding (critical, proven)" in text


def test_scanner_lanes_are_reported_never_passed():
    lanes = [LaneResult("secrets", "attackers_blocked", "ran", findings=[secret_finding()], tool="gitleaks", version="8.30.1", more=3, dropped=2),
             LaneResult("config", "attackers_blocked", "ran", tool="trivy", version="0.76.2"),
             LaneResult("web", "attackers_blocked", "not_checked", tool="nuclei",
                        reason="nuclei is not installed, so this lane did not run. Install it yourself: brew install nuclei. Prism can fetch some tools as pinned, checksum-checked releases after you agree (prism init --tools), and never bundles any.")]
    text = render("u", [Row("attacks/a.md", "s", "pass", regular_use=OK)], [], lanes=lanes)
    assert "REPORTED    lane secrets (gitleaks 8.30.1)" in text and "NONE FOUND  lane config (trivy 0.76.2)" in text
    assert "NOT CHECKED lane web (nuclei)" in text and "brew install nuclei" in text
    assert "Finding (critical, tool-reported): Possible secret (stripe-access-token) in lib/pay.ts" in text and "Where: lib/pay.ts:3" in text
    assert "A scanner that finds nothing is not proof that nothing is there." in text
    assert "And 3 more findings not shown (findings_per_lane in prism.scope.toml)." in text
    assert "2 results outside this repository" in text
    lane_part = text.split("lane secrets", 1)[1].split("Exit code")[0]
    assert "PASS" not in lane_part.replace("Attackers blocked", "")
    # nuclei was selected and did not run. The secret finding would HOLD under the default fail_on (founder ruling: secrets is in it), so
    # a policy that does not fail on secrets isolates the not-run scanner.
    assert exit_code([Row("attacks/a.md", "s", "pass", regular_use=OK)], [], lanes, Policy(present=True, fail_on=("access",))) == 3
    assert exit_code([Row("attacks/a.md", "s", "pass", regular_use=OK)], [], lanes) == 1


def test_a_hold_from_tool_reported_findings_says_prism_did_not_replay_them():
    lanes = [LaneResult("secrets", "attackers_blocked", "ran", findings=[secret_finding()], tool="gitleaks")]
    policy = Policy(present=True, fail_on=("access", "secrets"))
    rows = [Row("attacks/a.md", "s", "pass", regular_use=OK)]
    assert exit_code(rows, [], lanes, policy) == 1
    text = render("u", rows, [], lanes=lanes, verdict=decide_for(rows, [], lanes, [], policy))
    assert "The verdict is HOLD because of tool-reported findings in lanes your policy fails on. Prism did not replay them; check each one." in text
    assert text.endswith("Exit code 1.")


def test_a_clean_covered_crawl_exits_0_and_its_unread_files_stay_marked():
    crawl = Row("Pages reached by following links (no model)", "s", "pass", crawl={"visited": [{"url": "u", "depth": 0}, {"url": "v", "depth": 1}], "replayed": 2},
                regular_use=OK)
    unread = Row("attacks/p.md", "s", "needs_look", reason="not checked: no model chose its pages", deferred=True)
    text = render("u", [crawl, unread], [])
    assert "NOT CHECKED attacks/p.md" in text and re.search(r"Attackers blocked\s+PASS\s+A crawl with no model", text)
    assert "No leak found on the pages the crawl reached, and regular use is intact there." in text and text.endswith("Exit code 0.")


def test_controls_and_earlier_refusals_print_plain_lines():
    ru = {**OK, "refused_before": 2}
    controls = [{"who": "the admin account (ADMIN)", "kind": "role", "state": "broken", "checked": 1, "total": 2,
                 "broken": [{"method": "GET", "path": "/admin/users", "before": 200, "after": 403, "why": "refused the admin account (ADMIN)"}]},
                {"who": "the member account (MEMBER)", "kind": "role", "state": "first_run", "checked": 0, "total": 0, "broken": []},
                {"who": "a signed-out visitor (public paths)", "kind": "public", "state": "ok", "checked": 1, "total": 1, "broken": []}]
    f = breaks().model_copy(update={"title": "Breaks regular use: the admin account (ADMIN) can no longer open /admin/users"})
    text = render("u", [Row("Pages reached", "s", "fail", crawl={"visited": []}, regular_use=ru, controls=controls, findings=[f])], [])
    assert "2 pages linked for account A were refused when recorded too, so they are not counted as breaks." in text
    assert "BREAKS REGULAR USE: GET /admin/users returned 403 for the admin account (ADMIN) (200 in its last finished run)." in text
    assert "Regular use: the member account (MEMBER) has no earlier run to compare with; its pages were saved, and the next run checks them." in text
    assert "Regular use: a signed-out visitor (public paths) still opens its pages (1 of 1)." in text
    assert "BREAKS REGULAR USE  Pages reached" in text or "BREAKS REGULAR USE Pages reached" in text
    assert not re.search("[\u2013\u2014]", text)
