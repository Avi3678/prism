import json
import os

import pytest

from snare_scanner import html_report
from snare_scanner.html_report import CSP, render, write

SECRET = "snarefake0123456789s"
XSS = "<b>x</b></script><img src=x onerror=alert(1)>"

HOW = ["Sign up for a normal account on the app.", "Change the id in the address to a neighbour's id."]


def finding(fid="f-3c9e1a2", proof="proven", title="Another account's data is readable: GET /api/invoices/4821", **kw):
    return {"id": fid, "lane": "access", "line": "attackers_blocked", "severity": "high", "title": title, "target": "GET /api/invoices/4821 as account B",
            "evidence": '{"id":4821,"owner":"a@x.test"}', "confirmed": "replayed" if proof == "proven" else "tool-reported", "fix": "Check the owner on the server.",
            "fingerprint": "abc", "attack_file": "attacks/invoices.md", "attacker": "another-customer", "rerun": f"snare rerun {fid}",
            "class": "idor", "proof": proof, "how": HOW, "request": "GET /api/invoices/4821 as account B", "response": '{"id":4821,"owner":"a@x.test"}', **kw}


def data(**kw):
    d = {"schemaVersion": "snare-report-1", "tool": {"name": "snare", "version": "0.1"}, "target": "http://127.0.0.1:3000", "where": "abc1234",
         "verdict": {"overall": "HOLD", "exitCode": 1, "lines": [
             {"key": "attackers_blocked", "label": "Attackers blocked", "state": "FAIL", "reason": "1 proven finding", "required": True},
             {"key": "regular_use", "label": "The fix did not break your app", "state": "PASS", "reason": "account A's pages load (3 of 3)", "required": True}]},
         "rows": [{"path": "attacks/invoices.md", "sentence": "read another customer's invoice", "kind": "access", "status": "FAIL", "reason": None,
                   "steps": [{"label": "Opened /api/invoices/4821 as account A", "status": "passed", "events": []},
                             {"label": "Tried it as account B: leaked (200)", "status": "failed", "events": ["body held an owner email"]}],
                   "visited": []},
                  {"path": "Pages reached by following links (no model)", "sentence": "crawl", "kind": "access", "status": "PASS", "reason": None,
                   "steps": [], "visited": [{"url": "http://127.0.0.1:3000/", "depth": 0}, {"url": "http://127.0.0.1:3000/invoices", "depth": 1}]}],
         "lanes": [{"name": "secrets", "line": "attackers_blocked", "kind": "scanner", "state": "not_checked", "label": "NOT CHECKED", "tool": "gitleaks", "version": None,
                    "reason": "gitleaks is not installed", "note": None, "findings": 0, "more": 0, "dropped": 0, "checks": []},
                   {"name": "abuse", "line": "attackers_blocked", "kind": "probe", "state": "ran", "label": "PASS", "tool": None, "version": None, "reason": None,
                    "note": None, "findings": 0, "more": 0, "dropped": 0, "checks": [{"state": "PASS", "text": "sign-in limit: stopped after 5 tries"}]}],
         "findings": [finding(), finding("f-aaaaaaa", "reported", "Reported by the pentesting engine: SQL injection", lane="pentest", attacker="ai-attacker", **{"class": "tool_reported"})],
         "attackers": [{"id": "another-customer", "label": "another customer (account B)", "tried": True, "outcome": "got_through", "findings": ["f-3c9e1a2"]},
                       {"id": "ai-attacker", "label": "AI attacker (the pentesting engine)", "tried": True, "outcome": "reported", "findings": ["f-aaaaaaa"]},
                       {"id": "credential-stuffer", "label": "credential stuffer", "tried": True, "outcome": "blocked", "findings": []},
                       {"id": "flooder", "label": "flooder", "tried": False, "outcome": "not_checked", "findings": []}],
         "model_calls": 0, "model_calls_complete": True, "duration_seconds": 12.5, "fileErrors": [{"path": "attacks/bad.md", "message": "no sentence"}],
         "changedSince": None,
         "plan": {"request": "can another customer read my invoices", "id": "7c1e9a04", "notes": [], "max_model_calls": 0, "budget_minutes": 15, "calls": [0, 0], "seconds": 30,
                  "steps": [{"lane": "crawl", "on": True, "why": "two accounts are set", "calls": [0, 0], "seconds": 20},
                            {"lane": "pentest", "on": False, "why": "only when asked by name (--deep)", "calls": [0, 0], "seconds": 0}]}}
    d.update(kw)
    return d


def history(*rounds):
    return [{"v": 1, "at": f"2026-12-01T10:0{i}:00Z", "plan": "7c1e9a04", "request_digest": "d", "branch": "feat/x", "commit": f"a1b2c3{i}", "overall": o,
             "lines": [{"key": "attackers_blocked", "state": "FAIL" if ids else "PASS"}, {"key": "regular_use", "state": ru}], "findings": ids,
             "calls": 0, "seconds": 10.0, "lanes": {}} for i, (o, ids, ru) in enumerate(rounds, 1)]


def test_a_page_with_the_csp_and_no_script():
    h = render(data(), [])
    assert h.startswith("<!doctype html>") and CSP in h
    assert CSP == '<meta http-equiv="Content-Security-Policy" content="default-src \'none\'; style-src \'unsafe-inline\'">'
    assert "<script" not in h.lower() and "http://" not in h.replace("http://127.0.0.1", "") and "https://" not in h
    assert "<link" not in h and "<img" not in h and "@import" not in h and "url(" not in h


def test_the_sections_come_in_order():
    h = render(data(), history(("HOLD", ["f-3c9e1a2"], "PASS")))
    marks = ["Summary", "Verdict", "Findings", "Fix and recheck", "Not checked", "Run details", "The plan", "Attackers"]  # the buyer's page first, the engineers' detail last
    pos = [h.index(f"<h2>{m}</h2>") for m in marks]
    assert pos == sorted(pos)


def test_proven_and_reported_badges_and_the_teaching_text():
    h = render(data(), [])
    assert ">PROVEN<" in h and ">REPORTED<" in h
    assert "Change the id in the address to a neighbour&#x27;s id." in h
    assert "What Snare sent" in h and "What came back (masked)" in h and "How an attacker uses this" in h and "snare rerun f-3c9e1a2" in h
    assert "Check the owner on the server." in h
    assert "Snare did not run" in h  # the reported finding says so


def test_everything_tool_written_is_escaped():
    d = data()
    d["findings"][0].update(title=XSS, evidence=XSS, response=XSS, request=XSS, target=XSS, fix=XSS, how=[XSS])
    d["rows"][0]["steps"][0]["label"] = XSS
    d["rows"][0]["steps"][1]["events"] = [XSS]
    d["rows"][1]["visited"] = [{"url": "http://127.0.0.1:3000/?q=" + XSS, "depth": 0}]
    d["verdict"]["lines"][0]["reason"] = XSS
    d["lanes"][0]["reason"] = XSS
    d["fileErrors"][0]["message"] = XSS
    d["plan"]["request"] = XSS
    d["plan"]["steps"][0]["why"] = XSS
    d["target"] = XSS
    h = render(d, [{"v": 1, "commit": XSS, "overall": "HOLD", "lines": [], "findings": [XSS], "at": XSS, "branch": XSS}])
    assert "<b>x</b>" not in h and "&lt;b&gt;x&lt;/b&gt;" in h and "</script>" not in h and "<img" not in h and "onerror=alert(1)>" not in h.replace("&lt;img src=x onerror=alert(1)&gt;", "")


def test_it_renders_with_empty_and_missing_history_and_plan():
    d = data()
    del d["plan"]
    h = render(d, [])
    assert "No earlier rounds" in h and "<h2>Fix and recheck</h2>" in h and "<h2>The plan</h2>" in h
    assert render(data(), None).startswith("<!doctype html>")


def test_the_not_checked_reasons_are_shown():
    h = render(data(), [])
    assert "gitleaks is not installed" in h and "only when asked by name (--deep)" in h and "no sentence" in h
    assert "NOT CHECKED" in h


def test_the_attacker_cards_show_the_steps_and_the_crawl_pages():
    h = render(data(), [])
    assert "Opened /api/invoices/4821 as account A" in h and "Tried it as account B: leaked (200)" in h and "body held an owner email" in h
    assert "http://127.0.0.1:3000/invoices" in h and "sign-in limit: stopped after 5 tries" in h
    assert "another customer (account B)" in h and "flooder" in h


def test_a_failing_finding_has_a_red_border_and_nothing_else_is_red_text():
    h = render(data(), [])
    assert "border" in h and "#b00020" in h
    assert "color:#b00020" not in h.replace(" ", "")


def test_the_timeline_reads_found_then_no_longer_reproduces():
    hist = history(("HOLD", ["f-3c9e1a2"], "PASS"), ("CLEAR", [], "PASS"))
    d = data(findings=[], attackers=[])
    h = render(d, hist)
    row = h[h.index("f-3c9e1a2", h.index("<h2>Fix and recheck</h2>")):]
    row = row[:row.index("</tr>")]
    assert "found" in row and "no longer reproduces" in row and row.index("found") < row.index("no longer reproduces")
    assert "Converged after 2 rounds" in h and "Regular use" in h


def test_a_finding_that_keeps_coming_back_says_still_reproduces_and_the_stop_reason():
    hist = history(*[("HOLD", ["f-3c9e1a2"], "PASS")] * 3)
    h = render(data(), hist)
    assert h.count("still reproduces</td>") == 2
    assert "f-3c9e1a2 still reproduces after 3 fixes: a person needs to look." in h and "Converged" not in h


def test_a_raw_secret_from_a_fixture_never_appears_when_masked_data_is_given(tmp_path):
    d = data()
    d["findings"][0]["evidence"] = d["findings"][0]["response"] = f"token={SECRET}"
    h = render(d, [])
    assert SECRET in h  # render does not invent masking: the data is already masked where it was made
    (tmp_path / ".snare").mkdir()
    assert write(tmp_path, h, [SECRET]) is None and not (tmp_path / ".snare" / "report" / "index.html").exists()
    clean = render(data(), [])
    assert SECRET not in clean


def test_write_puts_index_html_in_the_report_folder_and_refuses_links(tmp_path):
    (tmp_path / ".snare").mkdir()
    h = render(data(), [])
    assert write(tmp_path, h, [SECRET]) == ".snare/report/index.html" and (tmp_path / ".snare/report/index.html").read_text() == h
    other = tmp_path / "x"
    other.mkdir()
    (other / ".snare").mkdir()
    (other / ".snare" / "outside").mkdir()
    (other / ".snare" / "report").symlink_to(other / ".snare" / "outside")
    assert write(other, h, []) is None and not (other / ".snare" / "outside" / "index.html").exists()
    third = tmp_path / "y"
    third.mkdir()
    (third / "real").mkdir()
    (third / ".snare").symlink_to(third / "real")
    assert write(third, h, []) is None
    assert write(tmp_path / "none", h, []) is None


def test_generate_reads_report_json_and_history_and_the_opener_gets_a_file_url(tmp_path):
    (tmp_path / ".snare" / "report").mkdir(parents=True)
    (tmp_path / ".snare" / "runs").mkdir()
    (tmp_path / ".snare/report/report.json").write_text(json.dumps(data()))
    (tmp_path / ".snare/runs/history.jsonl").write_text("\n".join(json.dumps(x) for x in history(("HOLD", ["f-3c9e1a2"], "PASS"))) + "\nnot json\n")
    seen = []
    msg, code = html_report.generate(tmp_path, [SECRET], opener=seen.append)
    assert code == 0 and ".snare/report/index.html" in msg
    assert seen == [(tmp_path / ".snare/report/index.html").resolve().as_uri()] and seen[0].startswith("file://")
    assert "f-3c9e1a2" in (tmp_path / ".snare/report/index.html").read_text()


def test_generate_without_a_report_says_so_and_a_secret_stops_the_file(tmp_path):
    msg, code = html_report.generate(tmp_path, [])
    assert code == 2 and "snare attack" in msg
    (tmp_path / ".snare" / "report").mkdir(parents=True)
    d = data()
    d["findings"][0]["evidence"] = d["findings"][0]["response"] = SECRET
    (tmp_path / ".snare/report/report.json").write_text(json.dumps(d))
    msg, code = html_report.generate(tmp_path, [SECRET])
    assert code == 2 and msg == "Snare did not write the HTML report: it would have held a secret." and not (tmp_path / ".snare/report/index.html").exists()
