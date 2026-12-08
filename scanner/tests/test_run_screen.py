import re

from snare_scanner import run_screen
from snare_scanner.findings import Finding, Proof
from snare_scanner.lanes.shape import LaneResult
from snare_scanner.local_report import Row, decide_for, render
from snare_scanner.lanes.verdict import render_verdict

URL = "http://127.0.0.1:3000"


def leak(who="another-customer"):
    return Finding(fingerprint="f1", lane="security", kind="access", title="Another account's data is readable by account B: /api/invoices/4821",
                   impact="", severity="critical", proven=True, proof_level="live",
                   proofs=[Proof(kind="live_request", summary="GET /api/invoices/4821 as account B returned A's data (2 value(s))",
                                 detail={"excerpt": '{"email": "ana.****"}', "status": 200, "as": who})],
                   locations=[], fix="Check that the signed-in user owns the record.")


def crawl_row(findings=(), status="fail", calls=0):
    return Row("Pages reached by following links (no model)", "Signed in as account A", status, findings=list(findings), seconds=2.9, model_calls=calls,
               crawl={"visited": [{"url": "/", "depth": 0}, {"url": "/invoices", "depth": 1}, {"url": "/invoices/1", "depth": 2}], "replayed": 1},
               regular_use={"state": "ok", "checked": 2, "total": 2, "broken": []})


def screen(rows, lanes=(), label=None, errors=(), env=None, encoding="utf-8", **kw):
    verdict = decide_for(rows, list(errors), list(lanes))
    return run_screen.render_screen(URL, rows, list(lanes), verdict, list(errors), [], model_label=label, duration=7.2, version="0.1.0",
                                    where="this folder", env=env or {}, encoding=encoding, **kw), verdict


def test_a_crawl_hold_names_the_attacker_counts_zero_calls_and_ends_with_the_verdict_lines():
    rows = [crawl_row([leak()])]
    text, verdict = screen(rows)
    assert "✗ another customer (account B)" in text and "✓ signed-out visitor" in text
    assert "Model      0 calls (no model chosen)" in text
    assert "Attackers  2 tried · 1 got through" in text
    assert "Duration   7.2s" in text and "2.9s" in text
    lines = text.splitlines()
    assert lines[-1].startswith("Exit code 1.")
    assert lines[-3:-1] == render_verdict(verdict, "this folder", URL)[1:3]


def test_an_unreadable_report_is_not_counted_never_zero():
    row = Row("attacks/a.md", "A signed-in user cannot open another account's invoices", "pass", cache="replayed", seconds=3.1, model_calls=None,
              regular_use={"state": "ok", "checked": 1, "total": 1, "broken": []})
    text, _ = screen([row], label="claude-code")
    assert "not counted" in text and "0 calls" not in text and "0 model calls" not in text


def test_a_partly_unreadable_run_says_at_least():
    a = Row("attacks/a.md", "s a", "pass", cache="replayed", model_calls=4, regular_use={"state": "ok", "checked": 1, "total": 1, "broken": []})
    b = Row("attacks/b.md", "s b", "pass", cache="replayed", model_calls=None, regular_use={"state": "ok", "checked": 1, "total": 1, "broken": []})
    text, _ = screen([a, b], label="claude-code")
    assert "at least 4 calls (claude-code) (one report could not be read)" in text


def test_the_model_line_counts_and_never_says_zero_model_calls():
    a = Row("attacks/a.md", "s a", "pass", cache="replayed", model_calls=7, regular_use={"state": "ok", "checked": 1, "total": 1, "broken": []})
    text, _ = screen([a], label="claude-code")
    assert "Model      7 calls (claude-code)" in text and "0 model calls" not in text
    assert "replayed" in text


def test_ascii_mode_has_no_non_ascii_characters():
    text, _ = screen([crawl_row([leak()])], env={"SNARE_ASCII": "1"})
    assert text.isascii() and "FAIL another customer" in text and re.search(r"ok\s+signed-out visitor", text)
    legacy, _ = screen([crawl_row([leak()])], encoding="ascii")
    assert legacy.isascii()


def test_the_verdict_lines_equal_the_long_form():
    rows = [crawl_row([leak()])]
    text, verdict = screen(rows)
    long = render(URL, rows, [], lanes=[], verdict=verdict, where="this folder")
    for line in render_verdict(verdict, "this folder", URL):
        assert line in text.splitlines() and line in long.splitlines()


def test_attackers_follow_the_files_front_matter_and_skips_read_plainly():
    row = Row("attacks/a.md", "A signed-in user cannot open another account's invoices", "pass", cache="replayed", model_calls=1, attackers=["signed-out-visitor"],
              regular_use={"state": "ok", "checked": 1, "total": 1, "broken": []})
    skipped = Row("attacks/ai-bill.md", "The AI assistant cannot be used to run up the AI bill", "skipped", reason="Abuse sentences are not read. Add --lanes abuse.", kind="abuse")
    text, _ = screen([row, skipped], label="claude-code")
    assert "another customer" not in text and "signed-out visitor" in text
    assert "skipped" in text and "1 skipped" in text


def test_abuse_lane_checks_are_labelled_by_attacker():
    lane = LaneResult("abuse", "attackers_blocked", "ran", tool="snare", kind="probe", seconds=4.0,
                      checks=[("PASS", "sign-in limit: refused after 6 wrong sign-ins (429)."),
                              ("NOT CHECKED", "account enumeration: the sign-in limit fired first.")])
    text, _ = screen([crawl_row([], "pass")], lanes=[lane])
    assert "credential stuffer" in text and "account prober" in text and "NOT CHECKED" in text


def _secret_lane():
    from snare_scanner.lanes.shape import LaneFinding
    f = LaneFinding("f-9999999", "secrets", "attackers_blocked", "high", "Possible secret (aws) in lib/pay.ts", "lib/pay.ts:3", "AKIA****", "tool-reported",
                    "Revoke it.", "fp2")
    return LaneResult("secrets", "attackers_blocked", "ran", findings=[f], tool="gitleaks", version="8.30.1")


def test_the_findings_line_counts_proven_and_reported_apart():
    text, _ = screen([crawl_row([leak()])], lanes=[_secret_lane()])
    assert " Findings   1 proven (Snare ran it and saw the answer) · 1 reported by a tool (not run by Snare)" in text
    lines = text.splitlines()
    assert lines.index(next(l for l in lines if l.startswith(" Findings"))) < lines.index(next(l for l in lines if l.startswith(" Attacks")))


def test_the_findings_line_with_nothing_found_and_in_ascii():
    text, _ = screen([crawl_row([], "pass")])
    assert " Findings   0 proven (Snare ran it and saw the answer) · 0 reported by a tool (not run by Snare)" in text
    text, _ = screen([crawl_row([leak()])], lanes=[_secret_lane()], env={"SNARE_ASCII": "1"})
    assert " Findings   1 proven (Snare ran it and saw the answer) | 1 reported by a tool (not run by Snare)" in text
    assert all(ord(c) < 128 for c in text)


def test_the_long_form_starts_each_finding_with_proven_or_reported_and_teaches():
    rows = [Row("attacks/private-data.md", "A signed-in user cannot open another account's invoices", "fail", cache="missed", findings=[leak()])]
    text = render(URL, rows, [], lanes=[_secret_lane()])
    assert "PROVEN" in text and "REPORTED" in text
    assert text.count("How an attacker uses this:") == 2
    proven = text.split("PROVEN", 1)[1].split("Id: ", 1)[0]
    assert "Change the id in the address to a neighbour's id" in proven and "/api/invoices/4821" in proven
    reported = text.split("REPORTED", 1)[1]
    assert "Clone or browse the repository." in reported
    assert "Finding (critical, proven)" in text


def _saved(*states):
    rows = [{"path": f"exploits/e{i}.json", "name": f"e{i}", "state": s, "reason": "r", "id": "", "notes": []} for i, s in enumerate(states)]
    return LaneResult("exploits", "attackers_blocked", "not_checked" if "NOT CHECKED" in states else "ran", reason="r", tool="snare", kind="probe",
                      exploits=rows)


def _file(name, cache, calls):
    return Row(f"attacks/{name}.md", f"sentence {name}", "pass", cache=cache, model_calls=calls,
               regular_use={"state": "ok", "checked": 1, "total": 1, "broken": []})


def _replay_line(text):
    return [line for line in text.splitlines() if line.startswith(" Replay ")]


def test_the_replay_line_counts_exploits_recordings_and_model_calls():
    rows = [_file(f"r{i}", "replayed", 1) for i in range(4)] + [_file("new", "missed", 2)]
    lanes = [_saved("WORKS", "BLOCKED", "BLOCKED")]
    text, _ = screen(rows, lanes=lanes, label="claude-code")
    want = "Exploits 3 replayed (0 Snare model calls). Recordings 4 replayed, 1 recorded. Model calls 6."
    assert _replay_line(text) == [f" Replay     {want}"]
    assert want in render(URL, rows, [], lanes=lanes).splitlines()


def test_an_exploit_that_was_not_checked_is_never_counted_as_replayed():
    text, _ = screen([], lanes=[_saved("BLOCKED", "NOT CHECKED", "NOT CHECKED")])
    assert _replay_line(text) == [" Replay     Exploits 1 replayed (0 Snare model calls), 2 not checked. Model calls 0."]


def test_the_replay_line_never_turns_an_unknown_count_into_a_number():
    one = [_file("a", "handed_off", None)]
    text, _ = screen(one, label="claude-code")
    assert _replay_line(text) == [" Replay     Recordings 0 replayed, 1 recorded. Model calls not counted."]
    text, _ = screen([*one, _file("b", "replayed", 4)], label="claude-code")
    assert _replay_line(text) == [" Replay     Recordings 1 replayed, 1 recorded. Model calls at least 4."]
    pentest = LaneResult("pentest", "attackers_blocked", "ran", tool="deep-scan")
    text, _ = screen([], lanes=[_saved("BLOCKED"), pentest])
    assert _replay_line(text) == [" Replay     Exploits 1 replayed (0 Snare model calls). Model calls 0, not counting the pentest lane."]


def test_a_run_with_no_exploit_and_no_recording_has_no_replay_line():
    text, _ = screen([crawl_row([leak()])], lanes=[_secret_lane()])
    assert _replay_line(text) == []
