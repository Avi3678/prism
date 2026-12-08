import io
import json
import re

from sample_server import ANA, BEN, SAMPLE_ENV
from test_local_crawl import engines as crawl_engines
from test_local_run import PRIVATE, URL, repo_with

from snare_scanner import history
from snare_scanner.local import main

NO_TOOLS = {"which": lambda name: None}
ASK = ["check", "try to read another customer's orders", "--url", URL, "--yes"]


def run(argv, repo, *, env=SAMPLE_ENV, **options):
    out, err = io.StringIO(), io.StringIO()
    code = main([*argv, "--dir", str(repo)], env=env, out=out, err=err, **options)
    return code, out.getvalue(), err.getvalue()


def check(repo, leak=True):
    return run(ASK, repo, tools=NO_TOOLS, engines=crawl_engines([], leak=leak), reach=lambda u, h: None)


def recheck(repo, leak=False, extra=()):
    return run(["recheck", "--yes", *extra], repo, tools=NO_TOOLS, engines=crawl_engines([], leak=leak), reach=lambda u, h: None)


def finding_id(repo):
    return json.loads((repo / ".snare/runs/latest.json").read_text())["findings"][0]["id"]


def test_recheck_with_no_last_run_says_so_and_exits_2(tmp_path):
    code, out, err = run(["recheck"], tmp_path, tools=NO_TOOLS)
    assert code == 2 and "Nothing to recheck: run snare check first." in err


def test_a_fix_is_shown_per_id_then_the_verdict_then_converged(tmp_path):
    repo = repo_with(tmp_path, PRIVATE)
    code, _, _ = check(repo)
    fid = finding_id(repo)
    assert code == 1
    code, out, err = recheck(repo, leak=False)
    assert code == 0 and f"{fid} no longer reproduces" in out and "Converged after 2 rounds." in out
    assert out.index(f"{fid} no longer reproduces") < out.index("CLEAR") < out.index("Converged after 2 rounds.")
    assert "Plan for \"try to read another customer's orders\"" in err and "snare recheck" in err and "Plan id:" in err
    rows = history.read(repo)
    assert len(rows) == 2 and rows[0]["findings"] == [fid] and rows[1]["findings"] == [] and rows[0]["overall"] == "HOLD" and rows[1]["overall"] == "CLEAR"
    assert rows[0]["request_digest"] == rows[1]["request_digest"] == history.digest("try to read another customer's orders")


def test_recheck_plans_only_the_lanes_of_the_open_findings(tmp_path):
    repo = repo_with(tmp_path, PRIVATE)
    check(repo)
    _, _, err = recheck(repo)
    assert "  ON   crawl" in err and "  ON   surface" not in err and "  ON   secrets" not in err


def test_a_finding_that_still_reproduces_exits_1_and_does_not_converge(tmp_path):
    repo = repo_with(tmp_path, PRIVATE)
    check(repo)
    fid = finding_id(repo)
    code, out, _ = recheck(repo, leak=True)
    assert code == 1 and f"{fid} still reproduces" in out and "Converged" not in out and "needs to look" not in out


def test_the_same_id_after_three_rounds_stops_with_one_honest_line(tmp_path):
    repo = repo_with(tmp_path, PRIVATE)
    check(repo)
    fid = finding_id(repo)
    recheck(repo, leak=True)
    code, out, _ = recheck(repo, leak=True)
    assert code == 1 and f"{fid} still reproduces after 3 fixes: a person needs to look." in out and "Converged" not in out


def test_history_never_holds_a_password_or_a_body(tmp_path):
    repo = repo_with(tmp_path, PRIVATE)
    check(repo)
    recheck(repo)
    text = (repo / ".snare/runs/history.jsonl").read_text()
    assert ANA["password"] not in text and BEN["password"] not in text and "ana.billing" not in text and "Ana Lopez" not in text


def test_the_next_plan_uses_the_last_rounds_measured_seconds(tmp_path):
    repo = repo_with(tmp_path, PRIVATE)
    _, err, _ = run(ASK[:-1] + ["--plan"], repo, tools=NO_TOOLS)
    assert re.search(r"ON   crawl.*~90s", err)  # no history: the default
    check(repo)
    seconds = history.read(repo)[-1]["lanes"]["crawl"]
    _, err, _ = run(ASK[:-1] + ["--plan"], repo, tools=NO_TOOLS)
    assert re.search(rf"ON   crawl.*~{round(seconds)}s", err) and seconds < 60


def test_check_appends_a_history_line_with_lines_and_lane_seconds(tmp_path):
    repo = repo_with(tmp_path, PRIVATE)
    check(repo)
    (line,) = history.read(repo)
    assert line["v"] == 1 and line["overall"] == "HOLD" and re.fullmatch(r"[0-9a-f]{8}", line["plan"]) and line["calls"] == 0
    assert {"key": "regular_use", "state": "PASS"} in line["lines"] and "crawl" in line["lanes"] and line["findings"] == [finding_id(repo)]


def test_a_finding_from_a_replayed_lane_with_no_replay_path_cannot_be_checked_and_exits_3(tmp_path):
    (tmp_path / ".snare" / "runs").mkdir(parents=True)
    (tmp_path / ".snare/runs/latest.json").write_text(json.dumps({"version": 1, "url": URL, "request": "deep", "findings": [
        {"id": "f-1a2b3c4", "lane": "pentest", "fingerprint": "fp", "title": "IDOR on invoices", "attack_file": None}]}))
    code, out, _ = run(["recheck", "--yes"], tmp_path, tools=NO_TOOLS)
    assert code == 3 and "f-1a2b3c4 was reported by the pentesting engine" in out and "cannot be checked on its own" in out


def test_a_remote_address_in_the_last_run_still_needs_allow_remote(tmp_path):
    (tmp_path / ".snare" / "runs").mkdir(parents=True)
    (tmp_path / ".snare/runs/latest.json").write_text(json.dumps({"version": 1, "url": "https://example.com", "findings": [
        {"id": "f-1a2b3c4", "lane": "crawl", "fingerprint": "fp", "title": "t", "attack_file": None}]}))
    code, _, err = run(["recheck", "--yes"], tmp_path, tools=NO_TOOLS)
    assert code == 2 and "--allow-remote" in err
