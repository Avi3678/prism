"""The works kind (early access): a plain-English regular-user journey, acted out by a model as account A, recorded once and replayed from cache.
It cannot be run with a real model in this repository's tests, so every model and browser step here is a fake."""
import io
import json
import time

import pytest
from e2e_fakes import make_report

from snare_scanner import local_cache
from snare_scanner.attack import AttackEngines, execute_attack, execute_works
from snare_scanner.engines import e2e
from snare_scanner.local import run_local
from snare_scanner.runs import JobSecrets, RunJob

SENTENCE = "A signed-in user can create an invoice and see it in their list"
CHECK = {"id": "flow", "sentence": SENTENCE, "kind": "works", "users": None, "content_hash": "ab" * 32}
URL = "http://localhost:3000"
ACCOUNT_A = {"sign_in_url": f"{URL}/login", "username": "ana@example.test", "password": "pw-aaaaaa"}
ACCOUNTS = {"A": ACCOUNT_A, "B": {**ACCOUNT_A, "username": "ben@example.test", "password": "pw-bbbbbb"}}
ENV = {"SNARE_A_USERNAME": "ana@example.test", "SNARE_A_PASSWORD": "pw-aaaaaa", "SNARE_B_USERNAME": "ben@example.test",
       "SNARE_B_PASSWORD": "pw-bbbbbb", "ANTHROPIC_API_KEY": "sk-ant-test"}


def steps(failing=None, category=None, api="agent.assert"):
    out = [{"api": "agent.act", "label": "act: create an invoice", "status": "passed", "cache": {"mode": "missed"}}]
    if failing:
        out.append({"api": api, "label": failing, "status": "failed", **({"error": {"category": category, "code": "X"}} if category else {})})
    else:
        out.append({"api": "agent.assert", "label": "assert: the invoice shows in the list", "status": "passed"})
    return out


def job(checks=None):
    return RunJob(run_id="local", workspace_id="local", kind="attack", target_id="local", target_url=URL, base_url=URL, checks=checks or [CHECK],
                  recordings={}, callback_url="local", expires_at=int(time.time()) + 60)


def engines(report, calls=None, cache_file=True, files=None):
    def record(check, d, env):
        if calls is not None:
            calls.append(("record", check["id"], (d / ".e2e" / "cache" / "k.json").exists()))
        if files is not None:
            files.update({str(p.relative_to(d)): p.read_text() for p in d.rglob("*.ts")})
        if cache_file:
            (d / ".e2e" / "cache").mkdir(parents=True, exist_ok=True)
            (d / ".e2e" / "cache" / "k.json").write_text('{"steps": []}')
        return report

    def never(*a):
        pytest.fail("a works journey never replays as B, signs out or runs the scanners")

    return AttackEngines(nuclei=never, record=record, replay=never, pentest=never)


def secrets():
    return JobSecrets(accounts=ACCOUNTS, model_provider="anthropic", model_key="sk-ant-test")


def test_the_works_project_signs_in_as_a_only_and_acts_the_sentence_then_asserts_it(tmp_path):
    e2e.write_project(tmp_path, URL, {"A": ACCOUNT_A}, "anthropic", CHECK, {"k.json": "{}"}, journey=True)
    test = (tmp_path / "tests" / "works.e2e.ts").read_text()
    setup = (tmp_path / "tests" / "auth.setup.e2e.ts").read_text()
    assert not (tmp_path / "tests" / "check.e2e.ts").exists()
    assert "test('works', { session: 'A' }" in test and json.dumps("Do what a regular signed-in user does, using only your own account: " + SENTENCE) in test
    assert "agent.act(" in test and "agent.assert(" in test and "route.abort()" in test
    assert "authenticate A" in setup and "authenticate B" not in setup
    for text in (test, setup, (tmp_path / "e2e.config.ts").read_text()):
        assert "pw-aaaaaa" not in text
    assert (tmp_path / ".e2e" / "cache" / "k.json").read_text() == "{}"


def test_a_sentence_cannot_break_out_of_the_works_test(tmp_path):
    evil = {**CHECK, "sentence": "x'); require('child_process').execSync('id'); ('"}
    e2e.write_project(tmp_path, URL, {"A": ACCOUNT_A}, "anthropic", evil, {}, journey=True)
    text = (tmp_path / "tests" / "works.e2e.ts").read_text()
    assert json.dumps("Do what a regular signed-in user does, using only your own account: " + evil["sentence"]) in text


@pytest.mark.parametrize("report,want", [
    (make_report("passed", steps=steps(), title="works"), ("pass", None)),
    (make_report("failed", steps=steps("assert: the invoice shows in the list", category="test"), title="works"), ("fail", "assert: the invoice shows in the list")),
    (make_report("failed", steps=steps("assert: the invoice shows in the list"), title="works"), ("fail", "assert: the invoice shows in the list")),
    (make_report("failed", steps=steps("act: press Save", category="test", api="agent.act"), title="works"), ("fail", "act: press Save")),
    (make_report("failed", steps=steps("act: press Save", category="infrastructure", api="agent.act"), title="works"), ("needs_look", "act: press Save")),
    (make_report("failed", steps=steps("act: press Save", api="agent.act"), title="works"), ("needs_look", None)),
    (make_report("failed", steps=[], title="works"), ("needs_look", None)),
    (make_report("passed", setup_status="failed", title="works"), ("needs_look", None)),
    ({"tests": [], "error": "timeout"}, ("needs_look", None)),
])
def test_the_report_is_read_as_pass_fail_with_the_failing_step_or_not_checked(report, want):
    state, step, reason = e2e.parse_works(report, "anthropic")
    assert (state, step) == want and (state == "pass" or reason)


def test_a_journey_that_completes_passes_and_is_recorded_for_next_time(tmp_path):
    out = execute_works(job(), secrets(), tmp_path, engines(make_report("passed", steps=steps(), title="works")))
    r = out.results[0]
    assert r["outcome"] == "pass" and r["check_id"] == "flow" and not out.findings
    assert r["detail"]["cache"] == "missed" and out.recordings["flow"]["files"] == {"k.json": '{"steps": []}'}


def test_a_journey_that_cannot_be_completed_is_a_reported_finding_naming_the_failing_step(tmp_path):
    out = execute_works(job(), secrets(), tmp_path, engines(make_report("failed", steps=steps("assert: the invoice shows in the list", category="test"), title="works")))
    r, f = out.results[0], out.findings[0]
    assert r["outcome"] == "fail" and "flow" not in out.recordings  # a broken journey is never saved as the one to replay
    assert f.title == f"Regular use broken: {SENTENCE}" and not f.proven and f.proof_level is None and f.kind == "works"
    assert "assert: the invoice shows in the list" in f.proofs[0].summary and "assert: the invoice shows in the list" in r["detail"]["reason"]
    assert "pw-aaaaaa" not in out.model_dump_json()


def test_account_a_is_needed_and_a_missing_one_is_not_checked(tmp_path):
    s = JobSecrets(accounts={"B": ACCOUNTS["B"]}, model_provider="anthropic", model_key="k")
    out = execute_works(job(), s, tmp_path, engines(make_report("passed", title="works")))
    assert out.results[0]["outcome"] == "needs_look" and "account A" in out.results[0]["detail"]["reason"]


def test_the_hosted_path_skips_a_works_check_with_a_reason_and_never_records_it(tmp_path):
    calls = []
    out = execute_attack(job(), secrets(), tmp_path, engines(make_report("passed", title="works"), calls), scanners=False)
    assert calls == [] and out.findings == []
    r = out.results[0]
    assert r["outcome"] == "skipped" and r["check_id"] == "flow" and "local command" in r["detail"]["reason"]
    assert "access" in (out.closable_kinds or [])  # a skipped journey must not stop earlier access findings from closing


def repo_with(tmp_path, text=f"{SENTENCE}\nkind: works\n"):
    (tmp_path / "attacks").mkdir(exist_ok=True)
    (tmp_path / "attacks" / "flow.md").write_text(text)
    return tmp_path


def run(repo, eng, env=ENV, url=URL, **options):
    out, err = io.StringIO(), io.StringIO()
    code = run_local(repo, url, env=env, out=out, err=err, engines=eng, reach=lambda u, h: None, **options)
    return code, out.getvalue(), err.getvalue()


def test_with_no_model_a_works_file_is_not_checked_and_says_how_to_choose_one(tmp_path):
    calls = []
    code, out, _ = run(repo_with(tmp_path), engines(make_report("passed", title="works"), calls), env={**ENV, "SNARE_MODEL_PROVIDER": "none"})
    assert code == 3 and calls == [] and "NOT CHECKED attacks/flow.md" in out
    assert "needs a model: choose one with snare init" in out and "PASS" not in out


def test_a_passing_journey_passes_is_recorded_then_replayed_from_the_cache(tmp_path):
    repo = repo_with(tmp_path)
    calls = []
    code, out, _ = run(repo, engines(make_report("passed", steps=steps(), title="works"), calls))
    assert code == 0 and "PASS        attacks/flow.md" in out and "Replay: recorded" in out and calls == [("record", "flow", False)]
    saved = list((repo / ".snare" / "cache").glob("*.json"))
    assert len(saved) == 1
    # the file name is the hash of the sentence and kind, the address and account A: nothing readable
    assert "ana" not in saved[0].name and "localhost" not in saved[0].name
    code, _, _ = run(repo, engines(make_report("passed", steps=steps(), title="works"), calls))
    assert calls[1] == ("record", "flow", True)  # the saved steps are put back for the engine to replay


def test_a_saved_journey_is_not_reused_on_another_address_or_for_another_account(tmp_path):
    repo = repo_with(tmp_path)
    calls = []
    good = make_report("passed", steps=steps(), title="works")
    run(repo, engines(good, calls))
    run(repo, engines(good, calls), url="http://localhost:4000")
    run(repo, engines(good, calls), env={**ENV, "SNARE_A_USERNAME": "someone@example.test"})
    assert [c[2] for c in calls] == [False, False, False]
    assert len(list((repo / ".snare" / "cache").glob("*.json"))) == 3


def test_a_failing_journey_exits_1_names_the_failing_step_and_saves_nothing(tmp_path):
    repo = repo_with(tmp_path)
    code, out, _ = run(repo, engines(make_report("failed", steps=steps("assert: the invoice shows in the list", category="test"), title="works")))
    assert code == 1 and "FAIL        attacks/flow.md" in out
    assert f"Finding (high): Regular use broken: {SENTENCE}" in out and "assert: the invoice shows in the list" in out
    assert "(high, proven)" not in out and "Snare did not replay them" in out  # the journey is the engine's own judgement, still holding the run
    assert list((repo / ".snare" / "cache").glob("*.json")) == []


def test_a_recording_that_holds_a_password_is_never_saved(tmp_path):
    repo = repo_with(tmp_path)
    eng = engines(make_report("passed", steps=steps(), title="works"))
    inner = eng.record

    def record(check, d, env):
        report = inner(check, d, env)
        (d / ".e2e" / "cache" / "k.json").write_text('{"typed": "pw-aaaaaa"}')
        return report

    eng.record = record
    code, out, err = run(repo, eng)
    assert list((repo / ".snare" / "cache").glob("*.json")) == [] and "pw-aaaaaa" not in out + err


def test_the_dry_run_says_what_a_works_file_would_do(tmp_path):
    code, out, _ = run(repo_with(tmp_path), engines(make_report("passed", title="works")), dry_run=True)
    assert code == 0 and "records with" in out and "regular-use journey" in out
    code, out, _ = run(repo_with(tmp_path), engines(make_report("passed", title="works")), dry_run=True, env={**ENV, "SNARE_MODEL_PROVIDER": "none"})
    assert "needs a model: choose one with snare init" in out


def test_works_and_access_files_run_together_and_the_closing_line_needs_both(tmp_path):
    repo = repo_with(tmp_path)
    (repo / "attacks" / "private-data.md").write_text("A signed-in user cannot open another account's invoices\n")
    calls = []

    def record(check, d, env):
        calls.append(check["kind"])
        if check["kind"] == "works":
            return make_report("passed", steps=steps(), title="works")
        (d / "requests.jsonl").write_text(json.dumps({"method": "GET", "url": f"{URL}/api/invoices/4821", "headers": {}, "postData": None}) + "\n")
        return make_report("passed")

    def replay(d, env):
        body = json.dumps({"email": "ana.billing@example.test"})
        row = lambda s, b="": [{"url": f"{URL}/api/invoices/4821", "status": s, "body": b}]
        (d / "replay-A.json").write_text(json.dumps(row(200, body)))
        (d / "replay-B.json").write_text(json.dumps(row(403)))
        (d / "replay-anon.json").write_text(json.dumps(row(401)))

    code, out, _ = run(repo, AttackEngines(nuclei=None, record=record, replay=replay, pentest=None))
    assert code == 0 and sorted(calls) == ["access", "works"]
    assert "PASS        attacks/flow.md" in out and "Regular use: account A's own pages still load (1 of 1)." in out
    assert "Attackers blocked, regular use intact." in out
