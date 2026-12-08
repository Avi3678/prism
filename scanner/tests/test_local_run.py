import io
import json

import pytest
from e2e_fakes import make_report
from list_fakes import list_rows, list_url

from snare_scanner import local, local_cache
from snare_scanner.attack import AttackEngines
from snare_scanner.attack_files import load_dir
from snare_scanner.local import main, run_local

URL = "http://localhost:3000"
ENV = {"SNARE_A_USERNAME": "ana@example.test", "SNARE_A_PASSWORD": "pw-aaaaaa", "SNARE_B_USERNAME": "ben@example.test",
       "SNARE_B_PASSWORD": "pw-bbbbbb", "ANTHROPIC_API_KEY": "sk-ant-test"}
PRIVATE = {"private-data.md": "A signed-in user cannot open another account's invoices\n"}
ABUSE = {"ai-bill.md": "The AI assistant cannot be used to run up the AI bill\nkind: abuse\n"}


def repo_with(tmp_path, files):
    (tmp_path / "attacks").mkdir()
    for name, text in files.items():
        (tmp_path / "attacks" / name).write_text(text)
    return tmp_path


def engines(calls, leak=True, record_ok=True, configs=None):
    """Fake e2e: records one invoice request as A, then replays it as A, B and signed out."""
    def record(check, d, env):
        had = (d / ".e2e" / "cache" / "k.json").exists()
        calls.append(("record", check["id"], had))
        if configs is not None:
            configs.append((d / "e2e.config.ts").read_text())
        (d / "requests.jsonl").write_text("".join(json.dumps({"method": "GET", "url": u, "headers": {}, "postData": None}) + "\n"
                                                  for u in (f"{URL}/api/invoices/4821", list_url(f"{URL}/api/invoices/4821"))))
        (d / ".e2e" / "cache").mkdir(parents=True, exist_ok=True)
        (d / ".e2e" / "cache" / "k.json").write_text('{"steps": []}')
        step = {"api": "agent.act", "label": "open the invoices", "status": "passed", "cache": {"mode": "self-finalized" if had else "missed"}}
        return make_report("passed" if record_ok else "failed", steps=[step])

    def replay(d, env):
        calls.append(("replay",))
        body = json.dumps({"email": "ana.billing@example.test", "customer": "Ana Lopez"})
        row = lambda status, text: [{"url": f"{URL}/api/invoices/4821", "status": status, "body": text}]
        lists = lambda who: list_rows(f"{URL}/api/invoices/4821", who)
        (d / "replay-A.json").write_text(json.dumps(row(200, body) + lists("A")))
        (d / "replay-B.json").write_text(json.dumps((row(200, body) if leak else row(403, "")) + lists("B")))
        (d / "replay-anon.json").write_text(json.dumps(row(401, "") + lists("anon")))

    def never(*args):
        pytest.fail("the local command must not run Nuclei or the pentesting engine")

    return AttackEngines(nuclei=never, record=record, replay=replay, pentest=never)


def run(repo, eng, env=ENV, url=URL, reach=lambda u, h: None, **options):
    out, err = io.StringIO(), io.StringIO()
    code = run_local(repo, url, env=env, out=out, err=err, engines=eng, reach=reach, **options)
    return code, out.getvalue(), err.getvalue()


def test_a_leak_is_proven_saved_and_replayed_on_the_second_run(tmp_path):
    repo = repo_with(tmp_path, PRIVATE)
    calls = []
    code, out, _ = run(repo, engines(calls))
    assert code == 1
    assert "FAIL        attacks/private-data.md" in out and "Replay: recorded" in out and "Finding (critical, proven)" in out
    assert calls == [("record", "private-data", False), ("replay",)]
    saved = list((repo / ".snare" / "cache").glob("*.json"))
    assert [p.stem for p in saved] == [local_cache.key(load_dir(repo)[0][0].content_hash, URL, ENV['SNARE_A_USERNAME'])]
    assert (repo / ".snare" / ".gitignore").read_text() == "*\n"
    code, out, _ = run(repo, engines(calls))
    assert calls[2] == ("record", "private-data", True)  # the saved recording was handed to the engine
    assert code == 1 and "Replay: replayed" in out


def test_an_edited_sentence_records_again_and_keeps_the_old_recording(tmp_path):
    repo = repo_with(tmp_path, PRIVATE)
    calls = []
    run(repo, engines(calls))
    (repo / "attacks" / "private-data.md").write_text("A signed-in user cannot open another account's orders\n")
    run(repo, engines(calls))
    assert calls[2] == ("record", "private-data", False)
    assert len(list((repo / ".snare" / "cache").glob("*.json"))) == 2


def test_a_pass_exits_0_and_abuse_and_load_files_are_skipped_not_passed(tmp_path):
    repo = repo_with(tmp_path, {**PRIVATE, **ABUSE, "crowd.md": "The checkout holds 25 people at once\n"})
    code, out, _ = run(repo, engines([], leak=False))
    assert code == 0
    assert "PASS        attacks/private-data.md" in out
    assert "SKIPPED     attacks/ai-bill.md" in out and "SKIPPED     attacks/crowd.md" in out


def test_only_skipped_files_means_nothing_was_checked_and_exits_3(tmp_path):
    code, out, _ = run(repo_with(tmp_path, ABUSE), engines([]))
    assert code == 3 and "Nothing was checked" in out


def test_a_flow_that_cannot_be_completed_is_not_checked_exits_3_and_saves_nothing(tmp_path):
    repo = repo_with(tmp_path, PRIVATE)
    code, out, _ = run(repo, engines([], record_ok=False))
    assert code == 3 and "NOT CHECKED attacks/private-data.md" in out
    assert list((repo / ".snare" / "cache").iterdir()) == []


def test_a_remote_address_is_refused_before_anything_is_sent_or_written(tmp_path):
    sent, calls = [], []
    code, _, err = run(repo_with(tmp_path, PRIVATE), engines(calls), url="https://example.com", reach=lambda u, h: sent.append(u))
    assert code == 2 and sent == [] and calls == [] and "--allow-remote" in err
    assert not (tmp_path / ".snare").exists()


def test_an_app_that_is_not_running_stops_before_any_model_call(tmp_path):
    calls = []
    code, _, err = run(repo_with(tmp_path, PRIVATE), engines(calls), reach=lambda u, h: f"Snare could not reach {u}. Start your app, or check the address.")
    assert code == 2 and calls == [] and "could not reach" in err


def test_the_reachability_check_carries_the_test_header_and_the_extra_header(tmp_path):
    seen = []
    run(repo_with(tmp_path, PRIVATE), engines([], leak=False), env={**ENV, "SNARE_HEADER": "x-bypass: abc123"},
        reach=lambda u, h: seen.append(h))
    assert seen[0]["X-Snare-Test"] == "true" and seen[0]["x-bypass"] == "abc123"


def test_missing_settings_are_listed_and_nothing_runs(tmp_path):
    calls = []
    code, _, err = run(repo_with(tmp_path, PRIVATE), engines(calls), env={}, lanes="access")
    assert code == 2 and calls == []
    assert "SNARE_A_USERNAME" in err and "ANTHROPIC_API_KEY or OPENROUTER_API_KEY" in err


def test_settings_come_from_the_env_file_and_the_shell_wins(tmp_path):
    repo = repo_with(tmp_path, PRIVATE)
    (repo / ".snare").mkdir()
    (repo / ".snare" / "local.env").write_text("".join(f"{k}={v}\n" for k, v in ENV.items()))
    configs = []
    code, _, _ = run(repo, engines([], leak=False, configs=configs), env={"SNARE_A_USERNAME": "from-shell"})
    assert code == 0 and '"from-shell"' in configs[0] and '"ben@example.test"' in configs[0]


def test_no_password_or_key_is_printed_or_saved(tmp_path):
    repo = repo_with(tmp_path, PRIVATE)
    code, out, err = run(repo, engines([]))
    disk = "".join(p.read_text() for p in (repo / ".snare").rglob("*") if p.is_file())
    for secret in ("pw-aaaaaa", "pw-bbbbbb", "sk-ant-test"):
        assert secret not in out and secret not in err and secret not in disk


def test_a_dry_run_sends_nothing_and_says_what_would_record_or_replay(tmp_path):
    repo = repo_with(tmp_path, {**PRIVATE, **ABUSE})
    calls, sent = [], []
    code, out, _ = run(repo, engines(calls), dry_run=True, reach=lambda u, h: sent.append(u))
    assert code == 0 and calls == [] and sent == []
    assert "records with Anthropic API key" in out and "skipped: Abuse sentences are not read" in out and "Ready." in out
    run(repo, engines(calls))  # a real run saves the recording
    _, out, _ = run(repo, engines(calls), dry_run=True)
    assert "replays from its recording" in out


def test_a_dry_run_lists_what_is_missing_and_exits_2(tmp_path):
    code, out, _ = run(repo_with(tmp_path, PRIVATE), engines([]), env={}, dry_run=True, lanes="access")
    assert code == 2 and "Not ready yet" in out and "SNARE_B_USERNAME" in out


def test_a_missing_browser_engine_is_named_with_the_command_to_install_it(tmp_path, monkeypatch):
    ok = lambda: "24.8.0"
    monkeypatch.setattr(local.shutil, "which", lambda name: "/usr/bin/npx")
    assert "npm ci" in local.harness_problem(tmp_path, version=ok) and "snare init --yes --install" in local.harness_problem(tmp_path, version=ok)
    (tmp_path / "node_modules" / "e2e").mkdir(parents=True)
    assert local.harness_problem(tmp_path, version=ok) is None
    assert "22.22.3" in local.harness_problem(tmp_path, version=lambda: "22.22.0")
    monkeypatch.setattr(local.shutil, "which", lambda name: None)
    assert "Node.js" in local.harness_problem(tmp_path, version=ok)
    (tmp_path / "repo").mkdir()
    repo = repo_with(tmp_path / "repo", PRIVATE)
    out, err = io.StringIO(), io.StringIO()
    code = run_local(repo, URL, env={**ENV, "SNARE_E2E_DIR": str(tmp_path / "none")}, out=out, err=err, dry_run=True)
    assert code == 2 and "Not ready yet" in out.getvalue()


def test_node_versions_follow_e2e_s_range():
    yes = ["22.22.3", "22.23.0", "22.30.0", "24.8.0", "24.11.1", "24.13.1", "25.0.0"]
    no = ["22.22.0", "22.22.2", "22.5.0", "20.19.0", "23.9.0", "24.7.9", "garbage"]
    assert all(local.node_supported(v) for v in yes) and not any(local.node_supported(v) for v in no)


def test_a_provider_package_that_is_not_installed_is_named(tmp_path, monkeypatch):
    monkeypatch.setattr(local.shutil, "which", lambda name: "/usr/bin/npx")
    (tmp_path / "node_modules" / "e2e").mkdir(parents=True)
    text = local.harness_problem(tmp_path, "grok", version=lambda: "24.8.0")
    assert "@ai-sdk/xai@5.0.43" in text and "snare init --yes --install" in text
    pkg = tmp_path / "node_modules" / "@ai-sdk" / "xai"
    pkg.mkdir(parents=True)
    (pkg / "package.json").write_text('{"version": "5.0.43"}')
    assert local.harness_problem(tmp_path, "grok", version=lambda: "24.8.0") is None


def test_a_subscription_without_a_login_stops_before_anything_runs(tmp_path):
    calls = []
    env = {k: v for k, v in ENV.items() if k != "ANTHROPIC_API_KEY"} | {"SNARE_MODEL_PROVIDER": "chatgpt", "XDG_CONFIG_HOME": str(tmp_path / "xdg")}
    code, _, err = run(repo_with(tmp_path, PRIVATE), engines(calls), env=env)
    assert code == 2 and "snare login openai" in err and calls == []
    (tmp_path / "xdg" / "e2e").mkdir(parents=True)
    (tmp_path / "xdg" / "e2e" / "oauth.json").write_text('{"openai": {"access": "tok-access-1234567"}}')
    code, out, err = run(tmp_path, engines(calls), env=env)
    assert code in (0, 1) and "tok-access-1234567" not in out + err


def test_no_attack_files_says_how_to_add_them(tmp_path):
    code, _, err = run(tmp_path, engines([]))
    assert code == 2 and "snare init" in err


def test_ctrl_c_stops_with_130_and_keeps_the_recordings_that_finished(tmp_path):
    repo = repo_with(tmp_path, {"a-first.md": "A signed-in user cannot open another account's invoices\n",
                                "b-second.md": "A signed-in user cannot open another account's orders\n"})
    eng = engines([], leak=False)
    first = eng.record

    def record(check, d, env):
        if check["id"] == "b-second":
            raise KeyboardInterrupt
        return first(check, d, env)

    eng.record = record
    out, err = io.StringIO(), io.StringIO()
    code = main(["attack", "--url", URL, "--dir", str(repo)], env=ENV, out=out, err=err, engines=eng, reach=lambda u, h: None)
    assert code == 130 and "Stopped" in err.getvalue()
    assert len(list((repo / ".snare" / "cache").glob("*.json"))) == 1


def test_an_unexpected_error_in_one_file_is_a_not_checked_row_without_secrets(tmp_path):
    repo = repo_with(tmp_path, PRIVATE)
    eng = engines([])

    def boom(check, d, env):
        raise RuntimeError(f"failed with {env.get('SNARE_A_PASSWORD')}")

    eng.record = boom
    out, err = io.StringIO(), io.StringIO()
    code = main(["attack", "--url", URL, "--dir", str(repo), "--verbose"], env=ENV, out=out, err=err, engines=eng, reach=lambda u, h: None)
    assert code == 3 and "pw-aaaaaa" not in err.getvalue() + out.getvalue()
    assert "NOT CHECKED attacks/private-data.md" in out.getvalue() and "RuntimeError" in out.getvalue()
    assert main(["attack", "--url", URL, "--dir", str(tmp_path / "missing")], env=ENV, out=out, err=err) == 2


def test_a_sign_in_address_on_another_host_is_refused_before_anything_is_sent(tmp_path):
    repo = repo_with(tmp_path, PRIVATE)
    sent, calls = [], []
    env = {**ENV, "SNARE_SIGN_IN_URL": "https://auth.someone-else.example/login", "SNARE_HEADER": "x-bypass: abc123"}
    code, _, err = run(repo, engines(calls), env=env, reach=lambda u, h: sent.append(u))
    assert code == 2 and sent == [] and calls == []
    assert "SNARE_SIGN_IN_URL" in err and "same host and port as --url" in err and "someone-else" not in err
    code, out, _ = run(repo, engines(calls), env=env, dry_run=True)
    assert code == 2 and "SNARE_SIGN_IN_URL" in out
    # --allow-remote does not widen it: the other host never receives the test accounts or the header.
    code, _, err = run(repo, engines(calls), env=env, allow_remote=True)
    assert code == 2 and "SNARE_SIGN_IN_URL" in err
    other_port = {**ENV, "SNARE_SIGN_IN_URL": "http://localhost:4000/login"}
    assert run(repo, engines(calls), env=other_port)[0] == 2
    same = {**ENV, "SNARE_SIGN_IN_URL": "http://localhost:3000/sign-in"}
    assert run(repo, engines([], leak=False), env=same)[0] == 0


def _without(eng, drop=(), status0=()):
    inner = eng.replay

    def replay(d, env):
        inner(d, env)
        for who in drop:
            (d / f"replay-{who}.json").unlink()
        for who in status0:
            rows = json.loads((d / f"replay-{who}.json").read_text())
            (d / f"replay-{who}.json").write_text(json.dumps([{**r, "status": 0, "body": ""} for r in rows]))

    eng.replay = replay
    return eng


@pytest.mark.parametrize("how,who,text", [
    ({"drop": ["B"]}, "B", "as account B"), ({"drop": ["anon"]}, "anon", "as signed out"),
    ({"status0": ["B"]}, "B", "as account B"), ({"status0": ["anon"]}, "anon", "as signed out")])
def test_a_missing_or_failed_replay_is_not_checked_never_a_pass(tmp_path, how, who, text):
    repo = repo_with(tmp_path, PRIVATE)
    code, out, _ = run(repo, _without(engines([], leak=False), **how))
    assert code == 3 and "NOT CHECKED attacks/private-data.md" in out and f"Snare could not replay {text}" in out
    assert "PASS" not in out


def test_the_gitignore_is_written_as_soon_as_the_address_is_accepted_even_when_the_run_stops_early(tmp_path):
    code, _, err = run(tmp_path, engines([]))  # no attack files: an early stop
    assert code == 2 and (tmp_path / ".snare" / ".gitignore").read_text() == "*\n"
    other = tmp_path / "other"
    other.mkdir()
    repo_with(other, PRIVATE)
    assert run(other, engines([]), env={}, lanes="access")[0] == 2  # missing settings: another early stop
    assert (other / ".snare" / ".gitignore").read_text() == "*\n"


def _git(repo, *args):
    import subprocess
    subprocess.run(["git", "-c", "user.email=t@example.test", "-c", "user.name=t", *args], cwd=repo, check=True, capture_output=True)


def test_a_local_env_that_git_tracks_is_refused_and_one_that_is_not_in_a_repo_or_without_git_is_read(tmp_path, monkeypatch):
    import shutil
    if shutil.which("git") is None:
        pytest.skip("git is not installed")
    repo = repo_with(tmp_path, PRIVATE)
    (repo / ".snare").mkdir()
    (repo / ".snare" / "local.env").write_text("".join(f"{k}={v}\n" for k, v in ENV.items()))
    assert run(repo, engines([], leak=False), env={})[0] == 0  # not a git repository: read quietly
    _git(repo, "init", "-q")
    assert run(repo, engines([], leak=False), env={})[0] == 0  # in a repository but not tracked
    _git(repo, "add", "-f", ".snare/local.env")
    calls = []
    code, _, err = run(repo, engines(calls, leak=False), env={})
    assert code == 2 and calls == [] and ".snare/local.env is tracked by git" in err and "git rm --cached" in err
    assert "pw-aaaaaa" not in err
    from snare_scanner import local_settings
    monkeypatch.setattr(local_settings.shutil, "which", lambda name: None)  # git absent: skip the check quietly
    assert run(repo, engines([], leak=False), env={})[0] == 0


def test_the_no_records_reason_says_a_record_id_in_the_address_is_needed(tmp_path):
    eng = engines([])
    inner = eng.record

    def record(check, d, env):
        report = inner(check, d, env)
        (d / "requests.jsonl").write_text(json.dumps({"method": "GET", "url": f"{URL}/settings", "headers": {}, "postData": None}) + "\n")
        return report

    eng.record = record
    code, out, _ = run(repo_with(tmp_path, PRIVATE), eng)
    assert code == 3 and "record id in its address" in out


def test_a_crash_in_one_file_keeps_the_findings_already_proven_in_the_others(tmp_path):
    repo = repo_with(tmp_path, {"a-first.md": "A signed-in user cannot open another account's invoices\n",
                                "b-second.md": "A signed-in user cannot open another account's orders\n"})
    eng = engines([])
    first = eng.record

    def record(check, d, env):
        if check["id"] == "b-second":
            raise RuntimeError("boom")
        return first(check, d, env)

    eng.record = record
    code, out, _ = run(repo, eng)
    assert code == 1 and "FAIL        attacks/a-first.md" in out and "Finding (critical, proven)" in out
    assert "NOT CHECKED attacks/b-second.md" in out and "RuntimeError" in out


def test_modules_are_copied_when_a_link_cannot_be_made(tmp_path, monkeypatch):
    from pathlib import Path
    from snare_scanner.attack import link_modules
    harness, work = tmp_path / "harness", tmp_path / "work"
    (harness / "node_modules" / "e2e").mkdir(parents=True)
    (harness / "node_modules" / "e2e" / "index.js").write_text("x")
    work.mkdir()

    def no_link(self, target, *a, **k):
        raise OSError("A required privilege is not held by the client")

    monkeypatch.setattr(Path, "symlink_to", no_link)
    link_modules(harness, work)
    assert (work / "node_modules" / "e2e" / "index.js").read_text() == "x"


def test_the_reachability_check_ignores_proxy_settings(monkeypatch):
    import httpx
    seen = {}

    class FakeClient:
        def __init__(self, **kw):
            seen.update(kw)

        def __enter__(self):
            return self

        def __exit__(self, *a):
            return False

        def get(self, url, **kw):
            seen["get"] = kw
            return None

    monkeypatch.setattr(httpx, "Client", FakeClient)
    assert local.reach(URL, {"X-Snare-Test": "true"}) is None
    assert seen["trust_env"] is False and seen["get"]["follow_redirects"] is False


def test_a_recording_is_reused_only_for_the_same_address_and_the_same_account_a(tmp_path):
    repo = repo_with(tmp_path, PRIVATE)
    calls = []
    run(repo, engines(calls))
    run(repo, engines(calls))
    assert calls[2] == ("record", "private-data", True)  # same address, same account: replayed
    run(repo, engines(calls), url="http://localhost:3001")
    assert calls[4] == ("record", "private-data", False)  # another address: recorded again
    run(repo, engines(calls), env={**ENV, "SNARE_A_USERNAME": "someone-else@example.test"})
    assert calls[6] == ("record", "private-data", False)  # another account A: recorded again
    names = " ".join(p.name for p in (repo / ".snare" / "cache").glob("*.json"))
    assert len(list((repo / ".snare" / "cache").glob("*.json"))) == 3
    assert "localhost" not in names and "someone-else" not in names and "ana" not in names


class Asked:
    """Stands in for the tool's own status command. Records what it was run with; returns the exit code it was given."""
    def __init__(self, code=0):
        self.code, self.calls = code, []

    def __call__(self, argv, **kw):
        self.calls.append((argv, kw))
        return type("P", (), {"returncode": self.code, "stdout": "signed in as sentinel-token-123456", "stderr": ""})()


def agent_settings(provider):
    from snare_scanner.local_settings import Settings
    return Settings(model_provider=provider)


def test_claude_code_and_codex_sign_in_is_checked_by_asking_the_tool_itself(tmp_path, monkeypatch):
    home = tmp_path / "home"
    (home / ".claude").mkdir(parents=True)
    (home / ".claude" / ".credentials.json").write_text("sentinel-token-123456")
    (home / ".codex").mkdir()
    (home / ".codex" / "auth.json").write_text("sentinel-token-123456")
    monkeypatch.setattr(local, "stored_logins", lambda env: pytest.fail("an agent provider must not read any login store"))
    env = {"HOME": str(home), "PATH": "/usr/bin", "ANTHROPIC_API_KEY": "sk-ant-x", "E2E_OAUTH_CREDENTIALS": "{}", "SNARE_A_PASSWORD": "pw-aaaaaa"}
    for provider, argv in (("claude-code", ["/bin/claude", "auth", "status"]), ("codex", ["/bin/codex", "login", "status"])):
        ask = Asked(0)
        which = lambda name, p=provider: f"/bin/{name}"
        assert local.login_problem(agent_settings(provider), env, harness=tmp_path / "none", which=which, run=ask) is None
        (called, kw), = ask.calls
        assert called == argv
        assert set(kw["env"]) <= {"PATH", "HOME"} and "ANTHROPIC_API_KEY" not in kw["env"] and "SNARE_A_PASSWORD" not in kw["env"]
        assert kw.get("shell") in (None, False)
    # signed out: the tool said no. The message names the tool's own login command and never repeats the tool's output.
    text = local.login_problem(agent_settings("claude-code"), env, harness=tmp_path / "none", which=lambda n: "/bin/claude", run=Asked(1))
    assert "claude auth login" in text and "sentinel" not in text
    text = local.login_problem(agent_settings("codex"), env, harness=tmp_path / "none", which=lambda n: "/bin/codex", run=Asked(1))
    assert "codex login" in text
    # not installed
    ask = Asked(0)
    text = local.login_problem(agent_settings("codex"), env, harness=tmp_path / "none", which=lambda n: None, run=ask)
    assert "not installed" in text and "snare init --yes --install" in text and ask.calls == []


def test_the_copy_in_the_engine_folder_is_the_one_asked_first(tmp_path):
    bin_dir = tmp_path / "node_modules" / ".bin"
    bin_dir.mkdir(parents=True)
    (bin_dir / "codex").write_text("")
    ask = Asked(0)
    assert local.login_problem(agent_settings("codex"), {}, harness=tmp_path, which=lambda n: "/elsewhere/codex", run=ask) is None
    assert ask.calls[0][0][0] == str(bin_dir / "codex")


def test_a_tool_that_hangs_or_cannot_start_is_a_plain_problem(tmp_path):
    import subprocess

    def hang(argv, **kw):
        raise subprocess.TimeoutExpired(argv, 30)

    def missing(argv, **kw):
        raise OSError("nope")

    for run in (hang, missing):
        text = local.login_problem(agent_settings("claude-code"), {}, harness=tmp_path, which=lambda n: "/bin/claude", run=run)
        assert "claude auth login" in text


def test_a_claude_code_attack_stops_when_the_tool_is_not_signed_in_and_runs_when_it_is(tmp_path, monkeypatch):
    calls = []
    env = {k: v for k, v in ENV.items() if k != "ANTHROPIC_API_KEY"} | {"SNARE_MODEL_PROVIDER": "claude-code"}
    monkeypatch.setattr(local.shutil, "which", lambda name: f"/bin/{name}")
    monkeypatch.setattr(local, "env_file_tracked", lambda repo: False)  # subprocess.run is faked below, git must not be asked through it
    monkeypatch.setattr(local.subprocess, "run", Asked(1))
    code, _, err = run(repo_with(tmp_path, PRIVATE), engines(calls), env=env)
    assert code == 2 and "claude auth login" in err and calls == []
    monkeypatch.setattr(local.subprocess, "run", Asked(0))
    code, out, err = run(tmp_path, engines(calls, configs=(configs := [])), env=env)
    assert code in (0, 1) and "claudeCode" in configs[0] and "E2E_SECRET_SNARE_A_PASSWORD" in configs[0] and "pw-aaaaaa" not in out + err


TAGGED = {"billing.md": "---\ntags: billing\n---\nA signed-in user cannot open another account's invoices\n",
          "orders.md": "---\ntags: orders\n---\nA signed-in user cannot open another account's orders\n"}


def test_tags_run_only_the_tagged_files_and_say_so(tmp_path):
    repo = repo_with(tmp_path, TAGGED)
    calls = []
    code, out, err = run(repo, engines(calls), tags="billing")
    assert [c for c in calls if c[0] == "record"] == [("record", "billing", False)]
    assert "attacks/billing.md" in out and "attacks/orders.md" not in out
    assert "Only attack files tagged billing ran (1 of 2)." in err


def test_a_tag_no_file_has_is_a_plain_stop(tmp_path):
    repo = repo_with(tmp_path, TAGGED)
    calls = []
    code, out, err = run(repo, engines(calls), tags="nothing")
    assert code == 2 and calls == [] and "No attack file is tagged nothing" in err


def test_a_files_attackers_narrow_the_replays(tmp_path):
    repo = repo_with(tmp_path, {"p.md": "---\nattackers: signed-out visitor\n---\nA signed-in user cannot open another account's invoices\n"})
    code, out, _ = run(repo, engines([], leak=True))  # B would read A's data, but this file only sends the signed-out visitor
    assert code == 0 and "replayed as signed out; nothing leaked" in out


def test_the_default_screen_is_compact_and_verbose_prints_the_long_report(tmp_path):
    repo = repo_with(tmp_path, PRIVATE)
    short, long = io.StringIO(), io.StringIO()
    for flag, out in (([], short), (["--verbose"], long)):
        main(["attack", "--url", URL, "--dir", str(repo), *flag], env=ENV, out=out, err=io.StringIO(), engines=engines([]), reach=lambda u, h: None)
    assert short.getvalue().startswith("SNARE ") and "Finding (critical, proven)" not in short.getvalue() and "Model      2 calls" not in short.getvalue()
    assert "Model      0 calls" not in short.getvalue()  # the fake engine's report has no model events but a model was chosen: a count, never "no model chosen"
    assert "Finding (critical, proven)" in long.getvalue() and long.getvalue().startswith("Snare attack on")
    assert short.getvalue().rstrip().splitlines()[-1].startswith("Exit code 1.")
    report = json.loads((repo / ".snare" / "report" / "report.json").read_text())
    assert report["schemaVersion"] == "snare-report-1" and report["duration_seconds"] is not None
    assert {a["id"] for a in report["attackers"]} >= {"another-customer", "signed-out-visitor", "flooder"}
    assert next(a for a in report["attackers"] if a["id"] == "another-customer")["outcome"] == "got_through"
