import pytest

from snare_scanner import pr_comment

SECRET = "snarefake0123456789snarefake012"


def finding(fid, sev, proof, title="Another account's data is readable", **kw):
    confirmed = "replayed" if proof == "proven" else "tool-reported"
    f = {"id": fid, "lane": "access" if proof == "proven" else "secrets", "severity": sev, "title": title, "target": "GET /api/invoices/4821 as account B",
         "evidence": '{"id":4821,"owner":"a@example.com","key":"s...6789"}', "confirmed": confirmed, "fix": "Check the invoice belongs to the signed-in account.",
         "proof": proof, "rerun": f"snare rerun {fid}", "how": ["Step one.", "Step two.", "Step three.", "Step four."],
         "request": "GET /api/invoices/4821 as account B", "response": '{"id":4821,"owner":"a@example.com","key":"s...6789"}'}
    f.update(kw)
    return f


def report(findings, overall="HOLD", lines=None, lanes=None):
    return {"schemaVersion": "snare-report-1", "target": "http://localhost:3000", "where": "a1b2c3d",
            "verdict": {"overall": overall, "exitCode": 1, "lines": lines or [
                {"key": "attackers", "label": "Attackers blocked", "state": "FAIL", "reason": "Another account read invoice 4821.", "required": True},
                {"key": "regular_use", "label": "The fix did not break your app", "state": "PASS", "reason": "Account A's pages still load.", "required": True}]},
            "findings": findings, "lanes": lanes or []}


FIVE = [finding("f-r1", "high", "reported"), finding("f-p3", "low", "proven"), finding("f-p2", "high", "proven"), finding("f-r2", "critical", "reported"),
        finding("f-p1", "high", "proven")]


def test_marker_once_and_verdict_first():
    out = pr_comment.render(report(FIVE))
    assert out.startswith(pr_comment.MARKER) and out.count(pr_comment.MARKER) == 1
    assert out.index("Attackers blocked") < out.index("f-p1")


def test_three_findings_in_order_proven_then_severity_then_id():
    out = pr_comment.render(report(FIVE))
    for fid in ("f-p1", "f-p2", "f-p3"):
        assert out.count(f"snare rerun {fid}") == 1
    assert out.index("snare rerun f-p1") < out.index("snare rerun f-p2") < out.index("snare rerun f-p3")
    assert "f-r1" not in out and "f-r2" not in out
    assert out.count("What Snare sent") == 3 and out.count("What came back (masked)") == 3
    assert out.count("How an attacker uses this") == 3 and out.count("Fix") >= 3
    assert "Step three." in out and "Step four." not in out
    assert "2 more findings (2 reported by a tool, not run by Snare) are in the full report." in out


def test_more_line_counts_hidden_proven_too():
    four = [finding(f"f-p{i}", "high", "proven") for i in range(4)] + [finding("f-r", "low", "reported")]
    out = pr_comment.render(report(four))
    assert "2 more findings (1 reported by a tool, not run by Snare) are in the full report." in out
    assert pr_comment.render(report(four), limit=5).count("snare rerun") == 4


def test_limit_refused_outside_one_to_five():
    for bad in (0, 6, -1):
        with pytest.raises(ValueError):
            pr_comment.render(report(FIVE), limit=bad)


def test_fixture_secret_never_appears_and_refusal_sentence():
    leaky = finding("f-p1", "high", "proven", evidence=f"key {SECRET}", response=f"key {SECRET}")
    out = pr_comment.render(report([leaky]), secrets=[SECRET])
    assert SECRET not in out
    assert out == pr_comment.MARKER + "\n" + pr_comment.REFUSAL + "\n"
    assert "would have held a secret" in pr_comment.REFUSAL


def test_zero_findings_does_not_say_clear_unless_clear():
    hold_none = report([], overall="INCOMPLETE", lines=[{"key": "attackers", "label": "Attackers blocked", "state": "NOT CHECKED",
                                                         "reason": "No accounts were given, so cross-account checks did not run.", "required": True}])
    out = pr_comment.render(hold_none)
    assert "CLEAR" not in out and "INCOMPLETE" in out and "No findings" in out
    assert len(out.splitlines()) < 15
    clear = pr_comment.render(report([], overall="CLEAR"))
    assert "CLEAR" in clear and "no findings on what snare could reach" in clear.lower()


def test_markdown_special_characters_escaped_and_no_html():
    nasty = finding("f-p1", "high", "proven", title="<img src=x onerror=1> `tick` *star* [l](http://e.invalid) | pipe\nnewline",
                    request="GET /a?b=<script>&c=`x` as B", response="<b>bold</b> `code` ![i](u)", fix="Use <code>escape</code>.", how=["Open <a href=x>this</a>.", "b", "c"])
    out = pr_comment.render(report([nasty]))
    for raw in ("<img", "<script", "<b>", "<a href", "<code>"):
        assert raw not in out
    assert "[l](" not in out and "![i]" not in out
    assert "\n" not in nasty["title"] or "newline" in out  # newline collapsed
    assert "\\*star\\*" in out


def test_not_checked_lines_in_details_and_nothing_else_html():
    lanes = [{"name": "inject", "state": "not_checked", "reason": "POST forms are not tried"}, {"name": "surface", "state": "ran", "reason": None}]
    out = pr_comment.render(report([finding("f-p1", "high", "proven")], lanes=lanes))
    assert "<details>" in out and "</details>" in out and "inject" in out and "POST forms are not tried" in out
    assert "surface" not in out.split("<details>")[1]
    assert "<details>" not in pr_comment.render(report([finding("f-p1", "high", "proven")]))


def test_no_em_dashes_and_under_a_screenful():
    out = pr_comment.render(report(FIVE))
    assert "—" not in out and "–" not in out
    assert len(out.splitlines()) < 60


def saved_row(name, state, saved="A JSON answer 200 held 2 of account A's values (values are not stored).", statuses=(), evidence=None, reason="why"):
    return {"path": f"exploits/{name}.json", "name": name, "state": state, "reason": reason, "id": "", "notes": [],
            "saved": {"at": "2026-11-20", "excerpt": saved}, "now": {"statuses": list(statuses), "evidence": evidence}}


def exploits_report(rows):
    return report([], overall="INCOMPLETE", lanes=[{"name": "exploits", "state": "ran", "reason": None, "exploits": rows}])


def test_the_exploits_block_shows_each_file_with_the_saved_proof_and_todays_answer():
    rows = [saved_row("fixed-one", "BLOCKED", statuses=[403, 401], reason="Blocked: tried as account B."),
            saved_row("stuck-one", "NOT CHECKED", reason="account A could not open /api/x (403)."),
            saved_row("open-one", "WORKS", statuses=[200], evidence='{"email": "ana.****"}', reason="account B received 2 values.")]
    out = pr_comment.render(exploits_report(rows))
    assert "### Exploits (3 saved attacks)" in out
    assert out.index("**WORKS** open-one") < out.index("**NOT CHECKED** stuck-one") < out.index("**blocked again** fixed-one")
    assert "Proof saved on 2026-11-20 (as written in the file, not checked again): A JSON answer 200 held" in out
    open_one = out.split("open-one", 1)[1].split("**NOT CHECKED**", 1)[0]
    assert "Today: answered 200." in open_one and "ana." in open_one
    assert "Today: answered 403, 401. Blocked: tried as account B." in out
    assert "Today: account A could not open /api/x (403)." in out
    assert "### Exploits" not in pr_comment.render(report(FIVE))


def test_the_exploits_block_is_capped_and_counts_what_it_left_out():
    rows = [saved_row(f"b{i:02}", "BLOCKED") for i in range(25)] + [saved_row("w", "WORKS")]
    out = pr_comment.render(exploits_report(rows))
    assert "**WORKS** w" in out and out.count("**blocked again**") == 19
    assert "6 more saved attacks are in the full report (6 blocked again)." in out


def test_a_file_without_a_saved_proof_says_so():
    row = saved_row("x", "BLOCKED")
    row["saved"] = {"at": None, "excerpt": None}
    assert "no saved proof in the file" in pr_comment.render(exploits_report([row]))


def test_text_from_an_exploit_file_cannot_mention_anyone_or_link_anywhere():
    bad = "@everyone see https://evil.example/x and www.evil.example [go](http://evil.example) <b>hi</b>"
    rows = [saved_row("x", "WORKS", saved=bad, evidence=bad, reason=bad)]
    data = exploits_report(rows)
    data["findings"] = [finding("f-p1", "high", "proven", title=f"Saved exploit works again (access-read): {bad}", lane="exploits")]
    data["verdict"]["lines"][0]["reason"] = f"Saved exploit works again (access-read): {bad}"
    out = pr_comment.render(data)
    for forbidden in ("@everyone", "https://evil", "http://evil", "www.evil", "<b>", "[go]("):
        assert forbidden not in out, forbidden


def test_a_secret_anywhere_in_the_exploits_block_stops_the_whole_comment():
    for kw in ({"saved": f"key {SECRET}"}, {"evidence": f"key {SECRET}"}, {"reason": f"key {SECRET}"}):
        out = pr_comment.render(exploits_report([saved_row("x", "WORKS", **kw)]), secrets=[SECRET])
        assert out == pr_comment.MARKER + "\n" + pr_comment.REFUSAL + "\n", kw
    # a password that the link and mention rewriting would change is still found
    out = pr_comment.render(exploits_report([saved_row("x", "WORKS", saved="pw p@ss://www.word")]), secrets=["p@ss://www.word"])
    assert out.endswith(pr_comment.REFUSAL + "\n")
