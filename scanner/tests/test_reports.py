import json

from test_local_lanes import LEAK, run, tools
from test_local_run import PRIVATE, repo_with

from snare_scanner import local_cache
from snare_scanner.lanes.verdict import Line, Verdict
from snare_scanner.local_report import SCHEMA, summary_md, write_reports


def read(repo, name):
    return (repo / ".snare" / "report" / name).read_text()


def test_every_recorded_run_writes_the_three_reports(tmp_path):
    code, _, err = run(tmp_path, env={}, lanes="secrets", url="", tools=tools(json.dumps(LEAK)))
    assert code == 1 and "Reports: .snare/report" in err
    data = json.loads(read(tmp_path, "report.json"))
    assert data["schemaVersion"] == SCHEMA == "snare-report-1" and data["tool"]["name"] == "snare"
    assert data["verdict"]["overall"] == "HOLD" and data["verdict"]["exitCode"] == 1
    assert [l["label"] for l in data["verdict"]["lines"]] == ["Attackers blocked", "The fix did not break your app"]
    f = data["findings"][0]
    assert f["lane"] == "secrets" and f["confirmed"] == "tool-reported" and f["rerun"].startswith("snare rerun f-")
    assert data["lanes"][0]["name"] == "secrets" and data["lanes"][0]["state"] == "ran"
    assert read(tmp_path, "summary.md").startswith("## Snare verdict: HOLD\n")


def test_the_sarif_is_2_1_0_with_files_where_known_and_an_anchor_elsewhere(tmp_path):
    run(tmp_path, env={}, lanes="secrets", url="", tools=tools(json.dumps(LEAK)))
    s = json.loads(read(tmp_path, "findings.sarif"))
    assert s["version"] == "2.1.0" and s["$schema"].endswith("sarif-2.1.0.json")
    r = s["runs"][0]
    assert r["tool"]["driver"]["name"] == "Snare" and [x["id"] for x in r["tool"]["driver"]["rules"]] == ["snare/secrets"]
    res = r["results"][0]
    assert res["ruleId"] == "snare/secrets" and res["level"] == "error" and res["properties"]["security-severity"] == "9.5"
    assert res["locations"][0]["physicalLocation"] == {"artifactLocation": {"uri": "lib/pay.ts"}, "region": {"startLine": 3}}
    assert res["partialFingerprints"]["snareFingerprint/v1"] and res["properties"]["synthetic_location"] is False
    assert any("Attackers blocked: FAIL" in n["message"]["text"] for n in r["invocations"][0]["toolExecutionNotifications"])


def test_a_dry_run_writes_no_report_and_a_secret_stops_the_write(tmp_path):
    run(repo_with(tmp_path, PRIVATE), dry_run=True)
    assert not (tmp_path / ".snare" / "report").exists()
    local_cache.prepare(tmp_path)
    v = Verdict((Line("attackers_blocked", "NOT CHECKED", "pw-leaked-123 was here"), Line("regular_use", "NOT CHECKED", "x")), "INCOMPLETE")
    data = {"schemaVersion": SCHEMA, "tool": {"name": "snare", "version": "0"}, "target": None, "where": "this folder",
            "verdict": {"overall": v.overall, "exitCode": 3, "lines": [{"key": l.key, "label": l.label, "state": l.state, "reason": l.reason, "required": True} for l in v.lines]},
            "rows": [], "lanes": [], "findings": [], "fileErrors": []}
    assert write_reports(tmp_path, data, [], ["pw-leaked-123"]) is None and not (tmp_path / ".snare" / "report").exists()


def test_the_summary_escapes_what_a_tool_wrote():
    data = {"where": "abc1234", "target": "http://localhost:3000", "verdict": {"overall": "HOLD", "exitCode": 1, "lines": [
        {"label": "Attackers blocked", "state": "FAIL", "reason": "x | <img src=x onerror=alert(1)> `y`"}]},
        "findings": [{"severity": "high", "confirmed": "tool-reported", "title": "Reported by the pentesting engine: <b>pwn</b> | z", "target": "GET /a", "rerun": "snare rerun f-1234567"}],
        "lanes": []}
    md = summary_md(data)
    assert "<img" not in md and "<b>" not in md and "x \\| " in md and "`y`" not in md and "`snare rerun f-1234567`" in md


def test_report_json_findings_carry_class_proof_how_request_and_response(tmp_path):
    run(tmp_path, env={}, lanes="secrets", url="", tools=tools(json.dumps(LEAK)))
    f = json.loads(read(tmp_path, "report.json"))["findings"][0]
    assert f["class"] == "committed_secret" and f["proof"] == "reported" and f["confirmed"] == "tool-reported"
    assert f["request"] == f["target"] and f["response"] == f["evidence"]
    assert 1 <= len(f["how"]) <= 5 and all(isinstance(s, str) for s in f["how"])


def test_summary_md_teaches_four_parts_and_marks_proven_or_reported():
    base = {"severity": "high", "title": "Another account's data is readable by account B: /api/invoices/4821", "target": "GET /api/invoices/4821 as account B",
            "evidence": '{"total": "****"}', "fix": "Check the owner.", "rerun": "snare rerun f-1234567"}
    data = {"where": "abc1234", "target": "http://localhost:3000", "verdict": {"overall": "HOLD", "exitCode": 1, "lines": []}, "lanes": [], "findings": [
        {**base, "confirmed": "replayed", "proof": "proven", "how": ["Step one.", "Step two <b>x</b>."]},
        {**base, "confirmed": "tool-reported", "proof": "reported", "title": "Some template", "how": ["A tool reported this."]}]}
    md = summary_md(data)
    assert "1 proven (Snare ran it and saw the answer) · 1 reported by a tool (not run by Snare)" in md
    assert "**PROVEN, high, replayed**" in md and "**REPORTED, high, tool-reported**" in md
    for part in ("What Snare sent:", "What came back (masked):", "How an attacker uses this:", "Fix:"):
        assert md.count(part) == 2, part
    assert "1. Step one." in md and "<b>" not in md


def test_the_sarif_marks_each_result_proven_or_reported(tmp_path):
    run(tmp_path, env={}, lanes="secrets", url="", tools=tools(json.dumps(LEAK)))
    res = json.loads(read(tmp_path, "findings.sarif"))["runs"][0]["results"][0]
    assert res["properties"]["proof"] == "reported" and res["message"]["text"].startswith("REPORTED: ")
    assert "How an attacker uses this:" in res["message"]["text"]


def test_report_rows_carry_the_masked_steps_and_the_crawl_visited_pages_additively():
    from snare_scanner.lanes.verdict import Line, Verdict
    from snare_scanner.local_report import Row, report_data
    steps = [{"label": "Opened /invoices/4821 as account A", "status": "passed", "events": ["token=pw-xyz-123"]}]
    crawl = {"visited": [{"url": "http://127.0.0.1:1/", "depth": 0}, {"url": "http://127.0.0.1:1/invoices", "depth": 1}]}
    rows = [Row("attacks/a.md", "read another invoice", "pass", steps=steps), Row("crawl", "links", "pass", crawl=crawl, steps=steps),
            Row("attacks/b.md", "none", "skipped")]
    v = Verdict((Line("attackers_blocked", "PASS", "x"), Line("regular_use", "PASS", "y")), "CLEAR")
    data = report_data("http://127.0.0.1:1", "here", v, rows, [], [], [], ["pw-xyz-123"])
    assert data["schemaVersion"] == "snare-report-1"
    assert data["rows"][0]["steps"][0]["label"] == "Opened /invoices/4821 as account A"
    assert "pw-xyz-123" not in json.dumps(data) and data["rows"][0]["steps"][0]["events"] == ["token=****"]
    assert data["rows"][1]["visited"] == crawl["visited"] and data["rows"][0]["visited"] == []
    assert data["rows"][2]["steps"] == [] and data["rows"][0]["sentence"] == "read another invoice"
