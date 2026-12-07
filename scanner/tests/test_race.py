"""Race and rule checks (early): a rule the person states, a burst of identical requests, a verdict by the stated rule. No model."""
import io
import json
from types import SimpleNamespace

import pytest
from race_fixtures import app
from test_request_tool import repo_with

from prism_scanner import race, race_cli
from prism_scanner.request_tool import Refused

RULE = """name = "coupon-once"
as = "A"
concurrency = 10
request = { method = "POST", path = "/api/coupons/redeem", json = { code = "SAVE10" } }
expect = { max_success = 1 }
read_back = { method = "GET", path = "/api/me/credits", json_path = "$.credits", max_increase = 10 }
"""
NO_READ_BACK = "\n".join(l for l in RULE.splitlines() if not l.startswith("read_back")) + "\n"
CAP = "PRISM_WRITE_CAP=25"


def rules_repo(tmp_path, text=RULE, name="coupon-once", writes=True, extra=CAP):
    repo = repo_with(tmp_path, writes=writes, extra=extra)
    (repo / ".prism" / "rules").mkdir(parents=True, exist_ok=True)
    (repo / ".prism" / "rules" / f"{name}.toml").write_text(text)
    return repo


def go(repo, url, names=None, **options):
    return race.run_rules(repo, {}, url, names, **options)


# -- the verdicts ---------------------------------------------------------------------------------------------------------------------

def test_a_racy_coupon_is_proven_by_more_successes_and_a_balance_that_moved_past_the_limit(tmp_path):
    repo = rules_repo(tmp_path)
    with app("racy") as (url, state):
        done = go(repo, url)
    [r] = done.results
    assert r.verdict == "proven" and r.name == "coupon-once"
    ev = r.evidence
    assert ev["requests"] == 10 and ev["success"] > 1 and ev["statuses"]["200"] == ev["success"]
    assert ev["read_back"]["before"] == 0 and ev["read_back"]["after"] == 10 * ev["success"] == state.credits
    assert set(ev["timings_ms"]) == {"min", "median", "max"}
    assert "at most 1" in r.rule and "10" in r.rule


def test_the_atomic_twin_holds_and_is_not_called_safe(tmp_path):
    repo = rules_repo(tmp_path)
    with app("atomic") as (url, state):
        done = go(repo, url)
    [r] = done.results
    assert r.verdict == "held" and r.evidence["success"] == 1 and state.credits == 10
    assert r.evidence["read_back"] == {"path": "/api/me/credits", "json_path": "$.credits", "before": 0, "after": 10}
    assert not any(w in json.dumps(r.__dict__, default=str).lower() for w in ("secure", "guaranteed", " safe"))


def test_a_rate_limiter_answering_429_to_everything_is_not_checked(tmp_path):
    repo = rules_repo(tmp_path)
    with app("limited") as (url, state):
        [r] = go(repo, url).results
    assert r.verdict == "not_checked" and "429" in r.reason and r.evidence["statuses"] == {"429": 10}


def test_a_server_error_is_not_checked(tmp_path):
    repo = rules_repo(tmp_path)
    with app("crash") as (url, state):
        [r] = go(repo, url).results
    assert r.verdict == "not_checked" and "500" in r.reason


def test_a_used_up_code_means_nothing_was_exercised_so_it_is_not_checked(tmp_path):
    repo = rules_repo(tmp_path)
    with app("used") as (url, state):
        [r] = go(repo, url).results
    assert r.verdict == "not_checked" and "no request succeeded" in r.reason.lower()


def test_an_app_that_says_200_but_changes_state_once_holds_when_a_read_back_is_given(tmp_path):
    with app("liar") as (url, state):
        [r] = go(rules_repo(tmp_path), url).results
        assert r.verdict == "held" and r.evidence["success"] == 10 and r.evidence["read_back"]["after"] == 10
        assert "state" in r.reason
    other = tmp_path / "second"
    other.mkdir()
    with app("liar") as (url, state):  # with no read-back the count of 2xx answers is the only evidence
        [r] = go(rules_repo(other, NO_READ_BACK), url).results
    assert r.verdict == "proven"


def test_a_read_back_that_is_not_a_number_is_not_checked(tmp_path):
    text = RULE.replace("$.credits", "$.name")
    with app("racy") as (url, state):
        [r] = go(rules_repo(tmp_path, text), url).results
    assert r.verdict == "not_checked" and "number" in r.reason


# -- limits ---------------------------------------------------------------------------------------------------------------------------

def test_writes_off_is_not_checked_and_nothing_is_sent(tmp_path):
    repo = rules_repo(tmp_path, writes=False, extra="")
    with app("racy") as (url, state):
        [r] = go(repo, url).results
        assert state.redeems == 0
    assert r.verdict == "not_checked" and "writes off" in r.reason.lower() and "PRISM_REQUEST_WRITES=yes" in r.reason


def test_the_write_cap_counts_the_burst_and_names_the_switch(tmp_path):
    repo = rules_repo(tmp_path, extra="")  # the default cap is 5 writes
    with app("racy") as (url, state):
        [r] = go(repo, url).results
        assert state.redeems == 0
    assert r.verdict == "not_checked" and "PRISM_WRITE_CAP" in r.reason and "10" in r.reason


def test_the_burst_is_in_the_request_log(tmp_path):
    repo = rules_repo(tmp_path)
    with app("atomic") as (url, state):
        go(repo, url)
    rows = [json.loads(x) for x in (repo / ".prism" / "request-log.jsonl").read_text().splitlines()]
    assert sum(1 for x in rows if x.get("write") and x.get("sent")) == 10 and len({x["session"] for x in rows}) == 1


def test_a_non_loopback_address_is_refused_and_nothing_is_sent(tmp_path):
    repo = rules_repo(tmp_path)
    with pytest.raises(Refused, match="loopback"):
        go(repo, "http://203.0.113.9:3000")
    with pytest.raises(Refused):
        go(repo, "http://example.com")


def test_one_rule_run_at_a_time(tmp_path):
    repo = rules_repo(tmp_path)
    (repo / ".prism" / "race.lock").write_text("busy")
    with app("racy") as (url, state):
        with pytest.raises(Refused, match="already running"):
            go(repo, url)
        assert state.redeems == 0
    (repo / ".prism" / "race.lock").unlink()


def test_the_lock_is_released_after_a_run(tmp_path):
    repo = rules_repo(tmp_path)
    with app("atomic") as (url, state):
        go(repo, url)
        go(repo, url)  # a second run is fine once the first is done
    assert not (repo / ".prism" / "race.lock").exists()


# -- the rule file --------------------------------------------------------------------------------------------------------------------

def bad(text, **kw):
    got = race.parse(".prism/rules/x.toml", text, **kw)
    assert isinstance(got, race.RuleError), got
    return got.message


def test_concurrency_above_20_is_refused():
    assert "at most 20" in bad(RULE.replace("concurrency = 10", "concurrency = 21"))
    assert isinstance(race.parse(".prism/rules/coupon-once.toml", RULE.replace("concurrency = 10", "concurrency = 20")), race.Rule)


def test_the_rule_file_is_validated_strictly():
    assert "unknown key" in bad(RULE + 'token = "x"\n') and "token" in bad(RULE + 'token = "x"\n')
    assert "unknown key" in bad(RULE.replace('method = "POST",', 'method = "POST", headers = {a="b"},'))
    assert "method" in bad(RULE.replace('"POST"', '"DELETE"'))
    assert "method" in bad(RULE.replace('"POST"', '"GET"'))
    assert "name" in bad(RULE.replace("coupon-once", "Bad Name"))
    assert "name" in bad(RULE.replace('name = "coupon-once"', 'name = "other"'), stem="coupon-once")  # must match the file's own name
    assert "max_success" in bad(RULE.replace("max_success = 1", "max_success = 10"))  # a rule a burst of 10 can never break
    assert "path" in bad(RULE.replace("/api/coupons/redeem", "http://elsewhere.test/x"))
    assert "marker" in bad(RULE.replace('code = "SAVE10"', 'code = "{marker}"'))
    assert "as" in bad(RULE.replace('as = "A"', 'as = "root"'))
    assert "json_path" in bad(RULE.replace("$.credits", "credits"))
    assert "GET" in bad(RULE.replace('read_back = { method = "GET"', 'read_back = { method = "POST"'))
    assert "valid TOML" in bad("name = ")


def test_a_secret_in_the_rule_file_is_refused():
    assert "secret" in bad(RULE.replace('code = "SAVE10"', 'password = "hunter2hunter2"'))
    assert "secret" in bad(RULE.replace('code = "SAVE10"', 'code = "sk_live_abcdefghijklmnop1234"'))


def test_load_rules_reads_only_plain_files_in_the_rules_folder(tmp_path):
    repo = rules_repo(tmp_path)
    (repo / ".prism" / "rules" / "broken.toml").write_text("name = ")
    (repo / ".prism" / "rules" / "notes.txt").write_text("ignored")
    rules, problems = race.load_rules(repo)
    assert [r.name for r in rules] == ["coupon-once"] and len(problems) == 1 and "broken.toml" in problems[0]


def test_a_rules_folder_that_is_a_link_is_refused(tmp_path):
    repo = repo_with(tmp_path, writes=True)
    elsewhere = tmp_path / "elsewhere"
    elsewhere.mkdir()
    (repo / ".prism" / "rules").symlink_to(elsewhere)
    rules, problems = race.load_rules(repo)
    assert not rules and "link" in problems[0]


# -- the command ----------------------------------------------------------------------------------------------------------------------

def command(repo, url, *, names=None, list_=False, as_json=False):
    out, err = io.StringIO(), io.StringIO()
    args = SimpleNamespace(name=names or [], list=list_, json=as_json, url=url, dir=str(repo))
    return race_cli.run(args, repo, {}, out, err), out.getvalue(), err.getvalue()


def test_the_command_exits_1_on_proven_and_names_the_evidence(tmp_path):
    repo = rules_repo(tmp_path)
    with app("racy") as (url, state):
        code, out, err = command(repo, url)
    assert code == 1 and "PROVEN" in out and "coupon-once" in out and "credits" in out


def test_the_command_exits_0_on_held_and_3_on_not_checked(tmp_path):
    repo = rules_repo(tmp_path)
    with app("atomic") as (url, state):
        code, out, _ = command(repo, url)
    assert code == 0 and "held" in out and "safe" not in out.lower()
    with app("limited") as (url, state):
        code, out, _ = command(repo, url)
    assert code == 3 and "NOT CHECKED" in out


def test_the_command_refuses_a_remote_address_with_exit_2(tmp_path):
    repo = rules_repo(tmp_path)
    code, out, err = command(repo, "http://example.com")
    assert code == 2 and "Nothing was sent" in err


def test_json_output_has_the_races_key_shape_and_list_sends_nothing(tmp_path):
    repo = rules_repo(tmp_path)
    with app("racy") as (url, state):
        code, out, _ = command(repo, url, as_json=True)
        data = json.loads(out)
        assert [set(x) for x in data["races"]] == [{"name", "rule", "verdict", "evidence"}] and data["races"][0]["verdict"] == "proven"
        before = state.redeems
        code, out, _ = command(repo, url, list_=True)
        assert code == 0 and "coupon-once" in out and state.redeems == before


def test_a_named_rule_that_does_not_exist_is_refused(tmp_path):
    repo = rules_repo(tmp_path)
    code, out, err = command(repo, "http://127.0.0.1:9", names=["nope"])
    assert code == 2 and "No rule is named nope" in err


def test_the_run_is_saved_into_report_json_as_races(tmp_path):
    repo = rules_repo(tmp_path)
    (repo / ".prism" / "report").mkdir()
    (repo / ".prism" / "report" / "report.json").write_text(json.dumps({"verdict": "x"}))
    with app("racy") as (url, state):
        command(repo, url)
    data = json.loads((repo / ".prism" / "report" / "report.json").read_text())
    assert data["verdict"] == "x" and data["races"][0]["verdict"] == "proven"


# -- a proven break is kept as a proof ------------------------------------------------------------------------------------------------

def test_a_proven_rule_is_kept_as_a_proof_and_a_held_one_is_not(tmp_path):
    repo = rules_repo(tmp_path)
    with app("racy") as (url, state):
        done = go(repo, url)
    proof = repo / ".prism" / "race-proofs" / "coupon-once.json"
    assert proof.is_file() and any("prism lock" in n for n in done.notes)
    rule, why = race.load_proof(repo, "coupon-once")
    assert why is None and rule.concurrency == 10 and rule.read_back.json_path == "$.credits"
    held_repo = tmp_path / "held"
    held_repo.mkdir()
    held = rules_repo(held_repo)
    with app("atomic") as (url, state):
        go(held, url)
    assert not (held / ".prism" / "race-proofs").exists()


def test_a_tampered_proof_file_is_refused(tmp_path):
    repo = rules_repo(tmp_path)
    with app("racy") as (url, state):
        go(repo, url)
    path = repo / ".prism" / "race-proofs" / "coupon-once.json"
    data = json.loads(path.read_text())
    data["rule"]["concurrency"] = 500
    path.write_text(json.dumps(data))
    rule, why = race.load_proof(repo, "coupon-once")
    assert rule is None and "at most 20" in why
