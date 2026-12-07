"""Suspected flaws the person's own agent recorded (.prism/suspects.json): they make a run INCOMPLETE, show as "suspected, not proven"
on every surface, and are never a finding or a pass. Prism's own failures still win (HOLD)."""
import json
import re

from test_local_crawl import PRIVATE, engines, repo_with
from test_local_crawl import run as run_crawl

from prism_scanner import pr_comment, suspects
from prism_scanner.lanes.verdict import decide
from prism_scanner.lanes.policy import Policy

SUSPECT = {"id": "s-1a2b3c4", "route": "/api/posts", "method": "POST", "who": "any signed-in user", "reason": "No ownership check before publishing.",
           "file": "src/posts.ts", "line": 12, "status": "open", "resolution": "", "label": suspects.LABEL}


def record(repo, *items):
    (repo / ".prism").mkdir(exist_ok=True)
    (repo / ".prism" / "suspects.json").write_text(json.dumps({"schemaVersion": suspects.SCHEMA, "suspects": list(items)}))


def clean(tmp_path, *items, text=None):
    repo = repo_with(tmp_path, PRIVATE)
    if text is not None:
        (repo / ".prism").mkdir(exist_ok=True)
        (repo / ".prism" / "suspects.json").write_text(text)
    elif items:
        record(repo, *items)
    return run_crawl(repo, engines([], leak=False))


def test_with_nothing_recorded_a_clean_run_is_still_clear(tmp_path):
    code, out, err = clean(tmp_path)
    assert code == 0 and "uspect" not in out, out + err


def test_an_open_suspect_makes_a_clean_run_incomplete_and_never_clear(tmp_path):
    code, out, err = clean(tmp_path, SUSPECT)
    assert code == 3 and re.search(r"Prism verdict for .*\bINCOMPLETE\b", out), out + err
    assert re.search(r"Attackers blocked\s+NOT CHECKED\s+Suspected, not proven: 1 flaw is recorded by the agent", out), out
    assert "POST /api/posts at src/posts.ts:12" in out and "CLEAR" not in out.replace("Clear means", "")
    report = json.loads((tmp_path / ".prism" / "report" / "report.json").read_text())
    assert report["verdict"]["overall"] == "INCOMPLETE" and report["verdict"]["exitCode"] == 3
    lane = next(l for l in report["lanes"] if l["name"] == "suspects")
    assert lane["state"] == "not_checked" and lane["suspects"][0]["label"] == suspects.LABEL and report["findings"] == []
    md = (tmp_path / ".prism" / "report" / "summary.md").read_text()
    assert "Suspected by the agent, not proven (1)" in md and "POST /api/posts" in md and "INCOMPLETE" in md


def test_a_resolved_suspect_no_longer_holds_the_run_back(tmp_path):
    code, out, err = clean(tmp_path, {**SUSPECT, "status": "resolved", "resolution": "checked by hand, owner is enforced"})
    assert code == 0 and "uspect" not in out, out + err


def test_a_policy_cannot_take_an_open_suspect_out_of_the_verdict(tmp_path):
    repo = repo_with(tmp_path, PRIVATE)
    record(repo, SUSPECT)
    (repo / "prism.policy.toml").write_text('required = ["regular_use"]\n')
    code, out, err = run_crawl(repo, engines([], leak=False))
    line = next(l for l in out.splitlines() if l.strip().startswith("Attackers blocked"))
    assert code == 3 and "(not required)" not in line, out + err


def test_a_file_that_cannot_be_read_is_not_ignored(tmp_path):
    code, out, err = clean(tmp_path, text="{not json")
    assert code == 3 and "Suspected, not proven" in out and "could not be read" in out, out + err


def test_prisms_own_failure_still_holds(tmp_path):
    repo = repo_with(tmp_path, PRIVATE)
    record(repo, SUSPECT)
    code, out, err = run_crawl(repo, engines([]))  # the crawl really finds a leak
    assert code == 1 and "Finding (critical, proven)" in out, out + err


def test_secrets_in_a_suspect_are_masked_everywhere(tmp_path):
    key = "sk-live-0123456789abcdefghijklmnop"
    code, out, err = clean(tmp_path, {**SUSPECT, "reason": f"Token {key} is logged."})
    text = out + err + "".join(p.read_text() for p in (tmp_path / ".prism" / "report").iterdir() if p.is_file())
    assert code == 3 and key not in text


def test_the_lane_says_it_is_early_and_unproven(tmp_path):
    record_dir = tmp_path
    record(record_dir, SUSPECT, {**SUSPECT, "id": "s-2222222", "route": "/api/x"})
    lane = suspects.lane(tmp_path, [])
    assert lane.must_run and lane.state == "not_checked" and lane.findings == []
    assert "2 flaws are recorded" in lane.reason and "And 1 more." in lane.reason and "not proven" in lane.reason


def test_decide_never_reads_clear_with_the_suspects_lane(tmp_path):
    record(tmp_path, SUSPECT)
    lane = suspects.lane(tmp_path, [])
    verdict = decide([], [], [lane], [], Policy(), {})
    assert verdict.overall == "INCOMPLETE" and verdict.exit_code == 3
    assert verdict.lines[0].state == "NOT CHECKED" and verdict.lines[0].required


def test_the_pull_request_comment_says_suspected_not_proven(tmp_path):
    clean(tmp_path, SUSPECT)
    report = json.loads((tmp_path / ".prism" / "report" / "report.json").read_text())
    text = pr_comment.render(report)
    assert "Suspected, not proven (1 flaw)" in text and "POST /api/posts" in text and "not a clean result" in text
    assert "## Prism verdict: INCOMPLETE" in text and "PROVEN" not in text
