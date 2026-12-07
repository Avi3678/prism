import json
import re
import subprocess
from pathlib import Path

from prism_scanner.engines import e2e

ACCOUNTS = {"A": {"sign_in_url": "https://app.example.com/login", "username": "a@test.dev", "password": "pw-aaaaaa"},
            "B": {"sign_in_url": "https://app.example.com/login", "username": "b@test.dev", "password": "pw-bbbbbb"}}
CHECK = {"id": "c1", "sentence": "A free user cannot open another account's invoice", "kind": "access", "users": None}


def test_the_project_signs_in_with_secret_handles_and_never_writes_passwords(tmp_path):
    e2e.write_project(tmp_path, "https://app.example.com", ACCOUNTS, "openrouter", CHECK, {"abc.json": "{}"})
    config = (tmp_path / "e2e.config.ts").read_text()
    setup = (tmp_path / "tests" / "auth.setup.e2e.ts").read_text()
    check = (tmp_path / "tests" / "check.e2e.ts").read_text()
    for text in (config, setup, check):
        assert "pw-aaaaaa" not in text and "pw-bbbbbb" not in text
    assert "process.env.PRISM_A_PASSWORD" in config and "https://app.example.com" in config
    assert "credentials.user('A')" in setup and "session.save('A')" in setup and "session.save('B')" in setup
    assert "open another account" in check and "{ session: 'A' }" in check
    assert "route.abort()" in check and "requests.jsonl" in check and "X-Prism-Test" in check
    assert (tmp_path / ".e2e" / "cache" / "abc.json").read_text() == "{}"


def test_sentences_cannot_break_out_of_the_generated_code(tmp_path):
    evil = {**CHECK, "sentence": "x'); require('child_process').execSync('id'); ('"}
    e2e.write_project(tmp_path, "https://app.example.com", ACCOUNTS, "openrouter", evil, {})
    check = (tmp_path / "tests" / "check.e2e.ts").read_text()
    literal = json.dumps("Do what a normal user does to reach this goal, using only your own account: " + evil["sentence"])
    assert f"agent.act({literal})" in check  # the whole sentence sits inside one JSON-escaped string literal


def test_reports_turn_into_pass_or_needs_a_look():
    from e2e_fakes import make_report
    assert e2e.parse_e2e_report(make_report()) == ("pass", None)
    out, why = e2e.parse_e2e_report(make_report(setup_status="failed"))
    assert out == "needs_look" and "sign in" in why
    assert e2e.parse_e2e_report(make_report(check_status="failed"))[0] == "needs_look"


def test_only_target_requests_are_kept_and_static_files_dropped(tmp_path):
    rows = [{"method": "GET", "url": "https://app.example.com/api/invoices/42", "headers": {}, "postData": None},
            {"method": "GET", "url": "https://cdn.other.com/x.js", "headers": {}, "postData": None},
            {"method": "GET", "url": "https://app.example.com/_next/static/chunk.js", "headers": {}, "postData": None},
            {"method": "GET", "url": "https://app.example.com/logo.png", "headers": {}, "postData": None}]
    (tmp_path / "requests.jsonl").write_text("\n".join(json.dumps(r) for r in rows) + "\nnot json\n")
    assert [r["url"] for r in e2e.read_requests(tmp_path, "https://app.example.com")] == ["https://app.example.com/api/invoices/42"]


def test_run_project_reads_the_json_report_even_when_tests_fail(tmp_path):
    def fake(cmd, **kw):
        assert cmd[0].endswith("npx") and cmd[1:3] == ["e2e", "run"] and "--reporter" in cmd
        from e2e_fakes import make_report
        return subprocess.CompletedProcess(cmd, 1, stdout=json.dumps(make_report(check_status="failed")), stderr="")

    assert e2e.run_project(tmp_path, {}, run_cmd=fake)["run"]["results"][1]["status"] == "failed"


def test_replay_tests_run_in_each_sessions_own_browser(tmp_path):
    reqs = [{"method": "GET", "url": "https://app.example.com/api/invoices/42", "headers": {"accept": "application/json"}, "postData": None}]
    e2e.write_replay(tmp_path, reqs, burst={"method": "POST", "url": "https://app.example.com/api/chat", "headers": {}, "postData": "{}", "times": 20},
                     url="https://app.example.com")
    text = (tmp_path / "tests" / "replay.e2e.ts").read_text()
    assert "{ session: 'A' }" in text and "{ session: 'B' }" in text and "replay-anon.json" in text and "replay-burst.json" in text
    assert "credentials: 'include'" in text
    (tmp_path / "replay-A.json").write_text(json.dumps([{"url": "u", "status": 200, "body": "x" * 30000}]))
    got = e2e.read_replay(tmp_path)
    assert len(got["A"][0]["body"]) == 20000 and got["B"] == []


def test_replays_carry_each_sessions_own_bearer_token(tmp_path):
    e2e.write_replay(tmp_path, [{"method": "GET", "url": "https://app.example.com/api/x/1", "headers": {}, "postData": None}], burst=None,
                     url="https://app.example.com")
    text = (tmp_path / "tests" / "replay.e2e.ts").read_text()
    assert "authorization" in text.lower() and "SESSION_AUTH" in text


def test_cache_files_holding_a_password_are_never_kept(tmp_path):
    cache = tmp_path / ".e2e" / "cache"
    cache.mkdir(parents=True)
    (cache / "ok.json").write_text('{"typed": "<secret:A>"}')
    (cache / "bad.json").write_text('{"typed": "pw-aaaaaa"}')
    assert set(e2e.read_cache(tmp_path, forbidden=["pw-aaaaaa"])) == {"ok.json"}


def test_the_browser_engine_is_started_by_the_full_path_npx_resolves_to(tmp_path, monkeypatch):
    from prism_scanner.engines import e2e
    seen = []
    monkeypatch.setattr(e2e.shutil, "which", lambda name: r"C:\Program Files\nodejs\npx.cmd" if name == "npx" else None)
    e2e.run_project(tmp_path, {}, run_cmd=lambda cmd, **kw: seen.append(cmd) or type("P", (), {"stdout": "{}"})())
    assert seen[0][0] == r"C:\Program Files\nodejs\npx.cmd" and seen[0][1:3] == ["e2e", "run"]
    monkeypatch.setattr(e2e.shutil, "which", lambda name: None)
    e2e.run_project(tmp_path, {}, run_cmd=lambda cmd, **kw: seen.append(cmd) or type("P", (), {"stdout": "{}"})())
    assert seen[1][0] == "npx"


def test_the_password_reaches_the_model_only_as_a_secret_handle_never_inside_the_sentence(tmp_path):
    """who.password is an opaque handle: put in a template literal it becomes "[object Object]", so the sign-in could never work, and
    the engine's own way to give the runner a password to type is a param, which the model sees only by name."""
    e2e.write_project(tmp_path, "https://app.example.com", ACCOUNTS, "openrouter", CHECK, {}, signed_out_start=True)
    for name in ("auth.setup.e2e.ts", "check.e2e.ts"):
        text = (tmp_path / "tests" / name).read_text()
        assert "${who.password}" not in text and "${who.username}" not in text
        assert "agent.act('sign in with the username {username} and the password {password}', " in text
        assert "{ params: { username: who.username, password: who.password } }" in text


def test_every_generated_test_only_reaches_the_apps_origin_and_replays_do_not_follow_redirects(tmp_path):
    e2e.write_project(tmp_path, "https://app.example.com", ACCOUNTS, "openrouter", CHECK, {})
    e2e.write_replay(tmp_path, [{"method": "GET", "url": "https://app.example.com/api/invoices/42", "headers": {}, "postData": None}],
                     burst={"method": "POST", "url": "https://app.example.com/api/chat", "headers": {}, "postData": "{}", "times": 3},
                     url="https://app.example.com")
    for name in ("auth.setup.e2e.ts", "check.e2e.ts", "replay.e2e.ts"):
        text = (tmp_path / "tests" / name).read_text()
        assert 'const ORIGIN = "https://app.example.com";' in text and "u.origin !== ORIGIN" in text and "route.abort()" in text, name
        assert "route.continue" not in text and "ALLOWED" not in text, name  # no request is ever handed back to the browser to follow
        assert text.count("await guardOrigin(browser") == len(re.findall(r"^test(?:\.setup)?\(", text, re.M)), name
    config = (tmp_path / "e2e.config.ts").read_text()
    assert "--proxy-server=" in config and '"<-loopback>;app.example.com:443"' in config
    setup = (tmp_path / "tests" / "auth.setup.e2e.ts").read_text()
    assert "async ({ app, agent, session, browser })" in setup
    replay = (tmp_path / "tests" / "replay.e2e.ts").read_text()
    assert "redirect: 'manual'" in replay and "opaqueredirect" in replay and "credentials: 'include'" in replay


def test_the_hosted_providers_write_the_same_config_as_before(tmp_path):
    e2e.write_project(tmp_path, "https://app.example.com", ACCOUNTS, "openrouter", CHECK, {})
    text = (tmp_path / "e2e.config.ts").read_text()
    assert "import { openrouter } from '@openrouter/ai-sdk-provider';" in text
    assert "agents: { default: { model: openrouter(\"anthropic/claude-sonnet-5.5\") } }," in text
    e2e.write_project(tmp_path, "https://app.example.com", ACCOUNTS, "anthropic", CHECK, {})
    assert "agents: { default: { model: anthropic(\"claude-sonnet-5-5\") } }," in (tmp_path / "e2e.config.ts").read_text()


def test_a_subscription_and_a_local_model_are_written_from_the_provider_table(tmp_path):
    e2e.write_project(tmp_path, "http://localhost:3000", ACCOUNTS, "chatgpt", CHECK, {}, model_id="gpt-6-luna-fast")
    text = (tmp_path / "e2e.config.ts").read_text()
    assert "import { chatgpt } from 'e2e/oauth/chatgpt';" in text and "chatgpt(\"gpt-6-luna-fast\")" in text
    e2e.write_project(tmp_path, "http://localhost:3000", ACCOUNTS, "local", CHECK, {}, model_id="qwen3:8b", endpoint="http://127.0.0.1:11434/v1")
    text = (tmp_path / "e2e.config.ts").read_text()
    assert "createOpenAICompatible" in text and "qwen3:8b" in text and "pw-" not in text


def test_an_agent_provider_reads_passwords_from_the_secret_names_the_agent_process_cannot_see(tmp_path):
    e2e.write_project(tmp_path, "https://app.example.com", ACCOUNTS, "claude-code", CHECK, {})
    config = (tmp_path / "e2e.config.ts").read_text()
    assert "import { claudeCode } from '@e2e-dev/acp';" in config and "agents: { default: { executor: claudeCode({ model: \"sonnet\" }) } }" in config
    assert "process.env.E2E_SECRET_PRISM_A_PASSWORD" in config and "process.env.E2E_SECRET_PRISM_B_PASSWORD" in config
    assert "process.env.PRISM_A_PASSWORD" not in config and "pw-aaaaaa" not in config
    e2e.write_project(tmp_path / "hosted", "https://app.example.com", ACCOUNTS, "openrouter", CHECK, {})  # hosted runs are unchanged
    hosted = (tmp_path / "hosted" / "e2e.config.ts").read_text()
    assert "process.env.PRISM_A_PASSWORD" in hosted and "E2E_SECRET" not in hosted


CRAWL_ACCOUNTS = {"A": {"sign_in_url": "http://localhost:3000/login", "username": "a@test.dev", "password": "pw-aaaaaa"},
                  "B": {"sign_in_url": "http://localhost:3000/login", "username": "b@test.dev", "password": "pw-bbbbbb"}}


def crawl_files(tmp_path, **options):
    e2e.write_crawl_project(tmp_path, "http://localhost:3000", CRAWL_ACCOUNTS, **options)
    return {n: (tmp_path / n).read_text() for n in ("e2e.config.ts", "tests/auth.setup.e2e.ts", "tests/crawl.e2e.ts")}


def test_the_crawl_project_has_no_model_and_no_agent_call_and_no_password(tmp_path):
    files = crawl_files(tmp_path)
    assert "agents" not in files["e2e.config.ts"] and "ai-sdk" not in files["e2e.config.ts"] and "model" not in files["e2e.config.ts"]
    assert "process.env.PRISM_A_PASSWORD" in files["e2e.config.ts"] and "projectId: 'prism'" in files["e2e.config.ts"]
    for text in files.values():
        assert "agent." not in text and "pw-aaaaaa" not in text and "pw-bbbbbb" not in text
    setup = files["tests/auth.setup.e2e.ts"]
    assert "credentials.user('A')" in setup and "session.save('A')" in setup and "session.save('B')" in setup
    assert "input[type=password]" in setup and "getByLabel" in setup and "getByRole('button'" in setup
    assert not (tmp_path / "tests" / "check.e2e.ts").exists()


def test_the_crawl_is_capped_stays_on_the_origin_never_writes_and_skips_dangerous_paths(tmp_path):
    crawl = crawl_files(tmp_path)["tests/crawl.e2e.ts"]
    assert "const MAX_PAGES = 30" in crawl and "const MAX_DEPTH = 3" in crawl and "const CLICK = false" in crawl
    assert 'const ORIGIN = "http://localhost:3000"' in crawl and "u.origin !== ORIGIN" in crawl and "route.abort()" in crawl
    assert "route.continue" not in crawl and "await guardOrigin(browser, () => 'crawl'" in crawl
    assert "r.method === 'GET' || r.method === 'HEAD'" in crawl and "requests.jsonl" in crawl and "X-Prism-Test" in crawl
    for word in ("log-?out", "sign-?out", "delete", "remove", "unsubscribe", "cancel", "pay"):
        assert word in crawl
    assert "{ session: 'A' }" in crawl and "crawl.json" in crawl
    assert ".click(" not in crawl and "tap(" not in crawl  # a link-only crawl has no code that presses anything


def test_the_click_option_adds_the_pressing_code_and_nothing_else_changes(tmp_path):
    crawl = crawl_files(tmp_path, click=True)["tests/crawl.e2e.ts"]
    assert "const CLICK = true" in crawl and "data-prism-click" in crawl and "onDialog('dismiss')" in crawl
    assert "post" in crawl.lower() and "method" in crawl  # only GET forms are submitted
    assert "&& el.form" in crawl  # a button is skipped only when it sits in a form (it could submit it); a bare button is pressed


def test_the_crawl_project_keeps_addresses_and_names_inside_string_literals(tmp_path):
    evil = {"A": {"sign_in_url": "http://localhost:3000/login", "username": "x'); process.exit(1); ('", "password": "pw-aaaaaa"},
            "B": {"sign_in_url": "http://localhost:3000/login", "username": "b@test.dev", "password": "pw-bbbbbb"}}
    e2e.write_crawl_project(tmp_path, "http://localhost:3000/app", evil, identity="prism-x")
    config = (tmp_path / "e2e.config.ts").read_text()
    assert json.dumps(evil["A"]["username"]) in config and "identity" in config
    assert 'const START = "/app"' in (tmp_path / "tests" / "crawl.e2e.ts").read_text()


def test_both_recorders_write_the_answers_account_a_got_so_the_control_has_something_to_compare(tmp_path):
    e2e.write_project(tmp_path, "https://app.example.com", ACCOUNTS, "openrouter", CHECK, {})
    e2e.write_crawl_project(tmp_path / "crawl", "http://localhost:3000", CRAWL_ACCOUNTS)
    for text in ((tmp_path / "tests" / "check.e2e.ts").read_text(), (tmp_path / "crawl" / "tests" / "crawl.e2e.ts").read_text()):
        assert "recorded-A.json" in text and "noteRead(" in text and "writeAnswers(browser)" in text
        assert "redirect: 'manual'" in text and "credentials: 'include'" in text  # the same read as the replay
        assert "pw-aaaaaa" not in text


def test_the_recorded_answers_are_read_back_and_a_missing_file_is_an_empty_list(tmp_path):
    assert e2e.read_recorded(tmp_path) == []
    (tmp_path / "recorded-A.json").write_text(json.dumps([{"url": "http://x/api/a/1", "status": 200, "body": "b" * 30_000}, "junk"]))
    rows = e2e.read_recorded(tmp_path)
    assert len(rows) == 1 and rows[0]["status"] == 200 and len(rows[0]["body"]) == e2e.MAX_BODY
    (tmp_path / "recorded-A.json").write_text("not json")
    assert e2e.read_recorded(tmp_path) == []


def test_a_model_call_cap_is_written_into_the_default_agent_and_clamped(tmp_path):
    e2e.write_project(tmp_path, "https://app.example.com", ACCOUNTS, "anthropic", CHECK, {}, max_model_calls=7)
    assert 'agents: { default: { model: anthropic("claude-sonnet-5-5"), maxModelCalls: 7, maxSteps: 7 } },' in (tmp_path / "e2e.config.ts").read_text()
    e2e.write_project(tmp_path, "https://app.example.com", ACCOUNTS, "claude-code", CHECK, {}, max_model_calls=99)
    assert "maxModelCalls: 25, maxSteps: 25 }" in (tmp_path / "e2e.config.ts").read_text()
    e2e.write_project(tmp_path, "https://app.example.com", ACCOUNTS, "anthropic", CHECK, {}, max_model_calls=0)
    assert "maxModelCalls: 1, maxSteps: 1 }" in (tmp_path / "e2e.config.ts").read_text()


def test_no_cap_leaves_the_agent_line_as_it_was(tmp_path):
    e2e.write_project(tmp_path, "https://app.example.com", ACCOUNTS, "anthropic", CHECK, {})
    text = (tmp_path / "e2e.config.ts").read_text()
    assert "maxModelCalls" not in text and "maxSteps" not in text
