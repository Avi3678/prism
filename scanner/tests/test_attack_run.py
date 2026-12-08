import json
import time
from pathlib import Path

from e2e_fakes import make_report
from list_fakes import list_rows, list_url

from snare_scanner.attack import AttackEngines, execute_attack
from snare_scanner.findings import Finding, Proof
from snare_scanner.runs import JobSecrets, MemoryRunStore, RunJob, RunOutcome

ACCOUNTS = {"A": {"sign_in_url": "https://app.example.com/login", "username": "a", "password": "pw-aaaaaa"},
            "B": {"sign_in_url": "https://app.example.com/login", "username": "b", "password": "pw-bbbbbb"}}
SECRETS = JobSecrets(accounts=ACCOUNTS, model_provider="openrouter", model_key="sk-or-x")


def job(checks):
    return RunJob(run_id="r1", workspace_id="w1", kind="attack", target_id="t1", target_url="https://app.example.com", mode="quick",
                  checks=checks, caps={"minutes": 15, "budgetUsd": 2}, callback_url="u", secrets_url="s", expires_at=int(time.time()) + 60)


def nuclei_finding():
    return Finding(fingerprint="n1", lane="security", kind="live", title="Exposed .env file", impact="", severity="critical", proven=True,
                   proof_level="live", proofs=[Proof(kind="live_request", summary="Found at /.env")], locations=[], fix="")


def fake_engines(calls, record_ok=True):
    def record(check, d: Path, env):
        calls.append(("record", check["id"], env.get("SNARE_A_PASSWORD")))
        (d / "requests.jsonl").write_text("".join(json.dumps({"method": "GET", "url": u, "headers": {}, "postData": None}) + "\n" for u in
                                          ("https://app.example.com/api/invoices/4821", "https://app.example.com/invoices")))
        (d / ".e2e" / "cache").mkdir(parents=True, exist_ok=True)
        (d / ".e2e" / "cache" / "k.json").write_text("{}")
        return make_report("passed" if record_ok else "failed")

    def replay(d: Path, env):
        calls.append(("replay",))
        row = lambda s: [{"url": "https://app.example.com/api/invoices/4821", "status": s, "body": json.dumps({"email": "ana@client.com"})}]
        lists = lambda who: list_rows("https://app.example.com/api/invoices/4821", who)
        (d / "replay-A.json").write_text(json.dumps(row(200) + lists("A")))
        (d / "replay-B.json").write_text(json.dumps(row(200) + lists("B")))
        (d / "replay-anon.json").write_text(json.dumps(row(401) + lists("anon")))

    return AttackEngines(
        nuclei=lambda url, wd: (calls.append(("nuclei", url)), [nuclei_finding()])[1],
        record=record, replay=replay,
        pentest=lambda url, mode, budget, provider, key, wd: (calls.append(("pentest", mode, budget)), [])[1],
    )


def test_an_attack_runs_nuclei_then_checks_then_engine_and_proves_a_leak(tmp_path):
    calls = []
    out = execute_attack(job([{"id": "c1", "sentence": "A user cannot open another account's invoice", "kind": "access", "users": None}]),
                         SECRETS, tmp_path, fake_engines(calls))
    assert [c[0] for c in calls] == ["nuclei", "record", "replay", "pentest"]
    assert calls[1][2] == "pw-aaaaaa"  # the password reaches e2e only through its environment
    assert out.status == "done"
    titles = [f.title for f in out.findings]
    assert "Exposed .env file" in titles and any("account B" in t for t in titles)
    assert out.recordings["c1"]["files"] == {"k.json": "{}"} and out.recordings["c1"]["routes"] == ["/api/invoices/4821", "/invoices"]
    assert "pw-aaaaaa" not in out.model_dump_json() and "sk-or-x" not in out.model_dump_json()


def test_a_check_that_cannot_sign_in_is_needs_a_look_and_the_run_continues(tmp_path):
    calls = []
    out = execute_attack(job([{"id": "c1", "sentence": "x cannot y", "kind": "access", "users": None}]), SECRETS, tmp_path, fake_engines(calls, record_ok=False))
    assert ("pentest", "quick", 2) in calls and out.status == "done"
    assert any(r["outcome"] == "needs_look" for r in out.results)


def test_saving_attack_outcomes_tracks_findings_per_target_and_keeps_recordings():
    s = MemoryRunStore()
    s.runs["r1"] = {"id": "r1", "workspace_id": "w1", "kind": "attack", "target_id": "t1", "database_id": None, "status": "running", "msg_id": 4}
    out = RunOutcome(status="done", findings=[nuclei_finding()], results=[], machine_seconds=9, error=None, summary={},
                     recordings={"c1": {"files": {"k.json": "{}"}, "routes": ["/api/invoices/4821"]}})
    done, msg = s.finish("r1", out)
    assert done and msg == 4
    assert s.target_findings["t1"]["n1"]["status"] == "new" and s.recordings[("c1", "t1")]["files"] == {"k.json": "{}"}


def test_a_check_with_nothing_replayable_is_needs_a_look_not_a_pass(tmp_path):
    calls = []
    eng = fake_engines(calls)

    def record(check, d, env):
        (d / "requests.jsonl").write_text(json.dumps({"method": "GET", "url": "https://app.example.com/api/me", "headers": {}, "postData": None}) + "\n")
        return make_report()

    eng.record = record
    out = execute_attack(job([{"id": "c1", "sentence": "x cannot y", "kind": "access", "users": None}]), SECRETS, tmp_path, eng)
    assert [r["outcome"] for r in out.results if r["engine"] == "e2e"] == ["needs_look"]


def test_findings_from_engines_that_did_not_finish_are_not_closed():
    s = MemoryRunStore()
    s.runs["r1"] = {"id": "r1", "workspace_id": "w1", "kind": "attack", "target_id": "t1", "database_id": None, "status": "running", "msg_id": 1}
    s.finish("r1", RunOutcome(status="done", findings=[nuclei_finding()], results=[], machine_seconds=1, error=None, summary={}))
    s.runs["r1"]["status"] = "running"
    s.finish("r1", RunOutcome(status="done", findings=[], results=[], machine_seconds=1, error=None, summary={}, closable_kinds=["pentest"]))
    assert s.target_findings["t1"]["n1"]["status"] == "new"
    s.runs["r1"]["status"] = "running"
    s.finish("r1", RunOutcome(status="done", findings=[], results=[], machine_seconds=1, error=None, summary={}, closable_kinds=["live", "pentest"]))
    assert s.target_findings["t1"]["n1"]["status"] == "fixed"


def test_a_local_run_skips_nuclei_and_engine_and_runs_only_the_checks(tmp_path):
    calls = []
    out = execute_attack(job([{"id": "c1", "sentence": "A user cannot open another account's invoice", "kind": "access", "users": None}]),
                         SECRETS, tmp_path, fake_engines(calls), scanners=False)
    assert [c[0] for c in calls] == ["record", "replay"]
    assert [r["engine"] for r in out.results] == ["e2e"]
    assert any("account B" in f.title for f in out.findings)



def test_a_subscription_run_gets_its_login_variables_and_nothing_else(tmp_path):
    from snare_scanner.attack import _env
    s = JobSecrets(accounts=ACCOUNTS, model_provider="chatgpt", model_id="gpt-6-luna",
                   model_env={"XDG_CONFIG_HOME": "/tmp/xdg", "E2E_OAUTH_CREDENTIALS": "{}", "SOMETHING_ELSE": "x"})
    env = _env(s)
    assert env["XDG_CONFIG_HOME"] == "/tmp/xdg" and env["E2E_OAUTH_CREDENTIALS"] == "{}" and "SOMETHING_ELSE" not in env
    assert "OPENROUTER_API_KEY" not in env and "ANTHROPIC_API_KEY" not in env
    assert _env(SECRETS)["OPENROUTER_API_KEY"] == "sk-or-x"  # the hosted default is unchanged
    assert _env(JobSecrets(accounts=ACCOUNTS, model_provider="opencode-console", model_env={"OPENCODE_API_KEY": "oc"}))["OPENCODE_API_KEY"] == "oc"


def test_the_model_id_and_endpoint_reach_the_generated_config(tmp_path):
    calls = []
    s = JobSecrets(accounts=ACCOUNTS, model_provider="local", model_id="qwen3:8b", model_endpoint="http://127.0.0.1:11434/v1")
    seen = {}
    eng = fake_engines(calls)
    real_record = eng.record

    def record(check, d, env):
        seen["config"] = (d / "e2e.config.ts").read_text()
        return real_record(check, d, env)

    eng.record = record
    execute_attack(job([{"id": "c1", "sentence": "A user cannot open another account's invoice", "kind": "access", "users": None}]),
                   s, tmp_path, eng, scanners=False)
    assert "qwen3:8b" in seen["config"] and "http://127.0.0.1:11434/v1" in seen["config"]


def test_every_e2e_command_runs_with_telemetry_and_update_checks_off():
    from snare_scanner.attack import _env
    env = _env(SECRETS)
    assert env["E2E_TELEMETRY_DISABLED"] == "1" and env["DO_NOT_TRACK"] == "1"


def test_an_agent_run_gets_passwords_under_secret_names_and_no_keys_logins_or_headers(monkeypatch):
    from snare_scanner.attack import _env
    monkeypatch.setenv("SNARE_HEADER", "X-Token: hunter22")
    monkeypatch.setenv("ANTHROPIC_API_KEY", "sk-ant-shell")
    s = JobSecrets(accounts=ACCOUNTS, model_provider="claude-code", model_key="sk-ignored", headers={"X-Token": "hunter22"},
                   model_env={"XDG_CONFIG_HOME": "/tmp/xdg", "E2E_OAUTH_CREDENTIALS": "{\"openai\":{}}", "OPENCODE_API_KEY": "oc"})
    env = _env(s)
    assert env["E2E_SECRET_SNARE_A_PASSWORD"] == "pw-aaaaaa" and env["E2E_SECRET_SNARE_B_PASSWORD"] == "pw-bbbbbb"
    assert not any(k.startswith("SNARE_") for k in env)
    for name in ("ANTHROPIC_API_KEY", "OPENROUTER_API_KEY", "XDG_CONFIG_HOME", "E2E_OAUTH_CREDENTIALS", "OPENCODE_API_KEY", "SNARE_HEADER"):
        assert name not in env, name
    assert "hunter22" not in "".join(env.values()) and "sk-ant-shell" not in "".join(env.values())
    plain = _env(SECRETS)  # every other provider is unchanged
    assert plain["SNARE_A_PASSWORD"] == "pw-aaaaaa" and "E2E_SECRET_SNARE_A_PASSWORD" not in plain


def test_the_hosted_runner_refuses_claude_code_and_codex_before_starting_anything(monkeypatch):
    import snare_scanner.attack as attack
    from snare_scanner import runner

    def boom(*a, **k):
        raise AssertionError("an engine started")

    monkeypatch.setattr(attack.AttackEngines, "real", staticmethod(boom))
    for provider in ("claude-code", "codex"):
        for kind in ("attack", "load"):
            j = job([{"id": "c1", "sentence": "s", "kind": "access", "users": None}]).model_copy(update={"kind": kind})
            out = runner.execute(j, JobSecrets(accounts=ACCOUNTS, model_provider=provider))
            assert out.status == "failed" and "your own machine" in out.error and out.findings == [] and out.results == []


# The positive control: the same planned reads as account A in a fresh signed-in session.
INVOICE = "https://app.example.com/api/invoices/4821"
BODY = json.dumps({"id": 4821, "customer": "Ana Lopez", "email": "ana@client.com"})
CHECK = {"id": "c1", "sentence": "A user cannot open another account's invoice", "kind": "access", "users": None}


def control_engines(a_status=200, a_body=BODY, b_status=403, recorded=((200, BODY),), a_rows=True, b_body=""):
    """Fake e2e: the recording session read the invoice once, then A (fresh), B and signed out replay it."""
    def record(check, d, env):
        (d / "requests.jsonl").write_text("".join(json.dumps({"method": "GET", "url": u, "headers": {}, "postData": None}) + "\n"
                                                  for u in (INVOICE, list_url(INVOICE))))
        if recorded:
            (d / "recorded-A.json").write_text(json.dumps([{"url": INVOICE, "status": s, "body": b} for s, b in recorded]))
        return make_report()

    def replay(d, env):
        row = lambda s, b="": [{"url": INVOICE, "status": s, "body": b}]
        if a_rows:
            (d / "replay-A.json").write_text(json.dumps(row(a_status, a_body) + list_rows(INVOICE, "A")))
        (d / "replay-B.json").write_text(json.dumps(row(b_status, b_body) + list_rows(INVOICE, "B")))
        (d / "replay-anon.json").write_text(json.dumps(row(401) + list_rows(INVOICE, "anon")))

    return AttackEngines(nuclei=lambda u, w: [], record=record, replay=replay, pentest=lambda *a: [])


def e2e_result(out):
    return next(r for r in out.results if r["engine"] == "e2e")


def test_a_check_that_blocks_attackers_and_leaves_a_working_is_a_pass_with_the_regular_use_count(tmp_path):
    out = execute_attack(job([CHECK]), SECRETS, tmp_path, control_engines(), scanners=False)
    r = e2e_result(out)
    assert r["outcome"] == "pass" and not out.findings
    assert r["detail"]["regular_use"] == {"state": "ok", "checked": 1, "total": 1, "broken": []}


def test_a_fix_that_blocks_a_too_is_a_failing_result_naming_the_request_and_both_statuses(tmp_path):
    out = execute_attack(job([CHECK]), SECRETS, tmp_path, control_engines(a_status=403, a_body='{"error": "Forbidden"}'), scanners=False)
    r = e2e_result(out)
    assert r["outcome"] == "fail" and len(out.findings) == 1
    f = out.findings[0]
    assert f.proven and f.kind == "access" and f.severity == "high"
    assert "Breaks regular use" in f.title and "/api/invoices/4821" in f.title
    assert "200" in f.proofs[0].summary and "403" in f.proofs[0].summary
    assert r["detail"]["regular_use"]["state"] == "broken" and r["detail"]["regular_use"]["broken"][0]["after"] == 403


def test_a_that_could_not_be_replayed_is_not_checked_never_a_pass(tmp_path):
    out = execute_attack(job([CHECK]), SECRETS, tmp_path, control_engines(a_rows=False), scanners=False)
    r = e2e_result(out)
    assert r["outcome"] == "needs_look" and "Snare could not replay as account A" in r["detail"]["reason"]
    assert r["detail"]["regular_use"]["state"] == "not_checked"


def test_a_leak_is_still_found_and_the_control_result_rides_along(tmp_path):
    out = execute_attack(job([CHECK]), SECRETS, tmp_path, control_engines(b_status=200, b_body=BODY), scanners=False)
    assert e2e_result(out)["outcome"] == "fail" and any("account B" in f.title for f in out.findings)
    assert e2e_result(out)["detail"]["regular_use"]["state"] == "ok"  # attackers got in, but regular use is fine: reported separately


def test_an_old_recording_without_recorded_answers_still_checks_that_a_gets_a_2xx(tmp_path):
    out = execute_attack(job([CHECK]), SECRETS, tmp_path, control_engines(recorded=()), scanners=False)
    assert e2e_result(out)["detail"]["regular_use"]["state"] == "ok"


def test_old_result_consumers_still_read_every_field_they_did(tmp_path):
    out = execute_attack(job([CHECK]), SECRETS, tmp_path, control_engines(), scanners=False)
    data = json.loads(out.model_dump_json())
    assert set(data) == {"status", "findings", "results", "machine_seconds", "error", "summary", "recordings", "closable_kinds"}  # no new top-level field
    r = data["results"][0]
    assert {"engine", "outcome", "title", "check_id", "detail"} <= set(r) and {"replayed", "steps", "cache"} <= set(r["detail"])
    assert RunOutcome.model_validate(data).results[0]["detail"]["replayed"] == 1  # an old reader that ignores regular_use still validates


def test_a_engine_run_that_did_not_finish_is_needs_a_look_and_closes_nothing(tmp_path):
    from snare_scanner.engines.pentest_engine import EngineIncomplete

    calls = []
    eng = fake_engines(calls)

    def broken(url, mode, budget, provider, key, wd):
        raise EngineIncomplete("The pentesting engine exited without starting a run (no new folder under deep_scan_runs), so nothing was tested.")

    eng.pentest = broken
    out = execute_attack(job([{"id": "c1", "sentence": "A user cannot open another account's invoice", "kind": "access", "users": None}]),
                         SECRETS, tmp_path, eng)
    pentest = next(r for r in out.results if r["engine"] == "pentest")
    assert pentest["outcome"] == "needs_look" and "nothing was tested" in pentest["detail"]["reason"]
    assert "pentest" not in out.closable_kinds


def _counting_engines(record_calls, replay_calls):
    ev = lambda n: [{"api": "agent.act", "events": [{"kind": "model"}] * n}]
    base = control_engines()

    def record(check, d, env):
        base.record(check, d, env)
        return make_report(steps=ev(record_calls))

    def replay(d, env):
        base.replay(d, env)
        return make_report(steps=ev(replay_calls))

    return AttackEngines(nuclei=lambda u, w: [], record=record, replay=replay, pentest=lambda *a: [])


def test_model_calls_sum_the_record_and_the_replay_reports(tmp_path):
    out = execute_attack(job([CHECK]), SECRETS, tmp_path, _counting_engines(2, 1), scanners=False)
    assert out.summary["model_calls"] == 3


def test_model_calls_are_unknown_when_the_replay_returned_no_report(tmp_path):
    out = execute_attack(job([CHECK]), SECRETS, tmp_path, control_engines(), scanners=False)
    assert out.summary["model_calls"] is None


def test_a_hosted_pentest_result_says_reported_not_replayed(tmp_path):
    from pathlib import Path

    from snare_scanner.engines import pentest_engine

    vulns = json.loads((Path(__file__).parent / "fixtures" / "engine_findings.json").read_text())
    eng = fake_engines([])
    eng.pentest = lambda url, mode, budget, provider, key, wd: pentest_engine.parse(vulns, "app.example.com")
    out = execute_attack(job([]), SECRETS, tmp_path, eng)
    result = next(r for r in out.results if r["engine"] == "pentest")
    assert result["outcome"] == "fail" and result["title"] == "The AI pentest reported 1 issue(s). Snare did not replay them."
    assert [f.proven for f in out.findings if f.kind == "pentest"] == [False]
