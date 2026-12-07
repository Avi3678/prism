"""The race lane: registered, joins the default run only with rule files and writes on, holds the verdict on a proven break, never passes on NOT CHECKED."""
import io
import json

from race_fixtures import app
from test_race import RULE, rules_repo

from prism_scanner import local
from prism_scanner.lanes import registry
from prism_scanner.lanes.probes import race as lane_mod


def test_the_lane_is_registered_and_a_proven_break_is_a_finding_that_holds_the_verdict(tmp_path):
    assert "race" in registry.names() and not registry.registry_problems()
    repo = rules_repo(tmp_path)
    with app("racy") as (url, state):
        result, done = lane_mod.lane(repo, url, [], env={})
    assert result.state == "ran" and [f.line for f in result.findings] == ["attackers_blocked"] and result.findings[0].confirmed == "observed"
    assert done.contract()[0]["verdict"] == "proven" and any(c[0] == "FAIL" for c in result.checks)


def test_a_held_rule_is_a_pass_line_with_no_finding_and_never_the_word_safe(tmp_path):
    repo = rules_repo(tmp_path)
    with app("atomic") as (url, state):
        result, _ = lane_mod.lane(repo, url, [], env={})
    assert result.state == "ran" and not result.findings and result.checks[0][0] == "PASS" and "safe" not in result.checks[0][1].lower()


def test_a_rule_that_could_not_be_checked_makes_the_lane_not_checked(tmp_path):
    repo = rules_repo(tmp_path)
    with app("limited") as (url, state):
        result, _ = lane_mod.lane(repo, url, [], env={})
    assert result.state == "not_checked" and "429" in result.reason and result.checks[0][0] == "NOT CHECKED"


def test_a_remote_address_is_not_checked_and_sends_nothing(tmp_path):
    result, done = lane_mod.lane(rules_repo(tmp_path), "http://example.com", [], env={})
    assert result.state == "not_checked" and done is None


def test_the_default_run_adds_the_lane_only_with_rule_files_and_writes_on(tmp_path):
    (tmp_path / "on").mkdir()
    (tmp_path / "off").mkdir()
    on = rules_repo(tmp_path / "on")
    assert local.race_rules_ready(on, {}, "http://127.0.0.1:3000")
    assert not local.race_rules_ready(rules_repo(tmp_path / "off", writes=False, extra=""), {}, "http://127.0.0.1:3000")
    bare = tmp_path / "bare"
    (bare / ".prism").mkdir(parents=True)
    (bare / ".prism" / "local.env").write_text("PRISM_REQUEST_WRITES=yes\n")
    assert not local.race_rules_ready(bare, {}, "http://127.0.0.1:3000")


def test_a_lanes_race_run_holds_and_writes_races_into_report_json(tmp_path):
    repo = rules_repo(tmp_path)
    out, err = io.StringIO(), io.StringIO()
    with app("racy") as (url, state):
        code = local.run_local(repo, url, env={}, out=out, err=err, lanes="race")
    assert code == 1 and "lane race" in out.getvalue()
    data = json.loads((repo / ".prism" / "report" / "report.json").read_text())
    assert [(r["name"], r["verdict"]) for r in data["races"]] == [("coupon-once", "proven")] and set(data["races"][0]) == {"name", "rule", "verdict", "evidence"}
