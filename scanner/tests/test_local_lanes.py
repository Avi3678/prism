import io
import json
import re

from test_local_crawl import engines as crawl_engines
from test_local_run import ENV, PRIVATE, engines, repo_with

from snare_scanner.local import main, run_local
from snare_scanner.lanes.tool import ToolRun

URL = "http://localhost:3000"
LEAK = [{"RuleID": "stripe-access-token", "Description": "Stripe", "StartLine": 3, "File": "lib/pay.ts", "Secret": "REDACTED", "Match": "REDACTED"}]


def tools(text="[]", code=0, calls=None, error=None, installed=True):
    def runner(inv, workdir, timeout_s, max_bytes, which):
        if calls is not None:
            calls.append((inv.argv[0], timeout_s))
        if error:
            raise error
        out = workdir / ("stdout.out" if inv.output == "stdout" else inv.output)
        out.parent.mkdir(parents=True, exist_ok=True)
        out.write_text(text)
        return ToolRun(code, out)
    return {"runner": runner, "which": (lambda n: f"/usr/bin/{n}") if installed else (lambda n: None), "probe": lambda b, a: "8.30.1"}


def run(repo, eng=None, env=ENV, url=URL, reach=lambda u, h: None, **options):
    out, err = io.StringIO(), io.StringIO()
    code = run_local(repo, url, env=env, out=out, err=err, engines=eng or engines([], leak=False), reach=reach, **options)
    return code, out.getvalue(), err.getvalue()


def test_with_no_files_and_no_flag_the_run_is_todays_plus_the_verdict(tmp_path):
    code, out, _ = run(repo_with(tmp_path, PRIVATE))
    assert code == 0 and "Snare verdict for this folder on http://localhost:3000   CLEAR" in out and "lane " not in out


def test_a_scanner_alone_needs_no_attack_files_accounts_or_running_app(tmp_path):
    sent, calls = [], []
    code, out, err = run(tmp_path, env={}, reach=lambda u, h: sent.append(u), lanes="secrets", url="", tools=tools("[]", calls=calls))
    assert code == 3 and sent == [] and calls and calls[0][0] == "gitleaks"
    assert "NONE FOUND  lane secrets (gitleaks 8.30.1)" in out and "Only scanners ran" in out and "Snare attack on this folder\n" in out and "repository lanes only, no app address" in out


def test_a_committed_secret_holds_the_merge_by_default(tmp_path):
    # Ruling 2 (2026-11-19): secrets is in the default fail_on, so a finding there is a HOLD (exit 1) without any policy file.
    code, out, _ = run(tmp_path, env={}, lanes="secrets", url="", tools=tools(json.dumps(LEAK)))
    assert code == 1 and re.search(r"Attackers blocked\s+FAIL", out) and "REPORTED    lane secrets (gitleaks 8.30.1)" in out


def test_url_is_optional_only_when_every_lane_reads_the_folder(tmp_path):
    code, _, err = run(tmp_path, env={}, lanes="secrets,web", url="", tools=tools())
    assert code == 2 and "--url is needed for the lanes web" in err
    code, _, err = run(repo_with(tmp_path, PRIVATE), lanes="access", url="")
    assert code == 2 and "--url is needed for the lanes access" in err
    code, _, err = run(tmp_path, env={}, lanes="secrets,deps,config", url="", tools=tools())
    assert code == 3 and err.count("Running the") == 3


def test_osv_says_plainly_what_it_sends_before_it_runs_and_offline_says_nothing_leaves(tmp_path):
    code, out, err = run(tmp_path, env={}, lanes="deps", url="", tools=tools("{}"))
    assert "names and versions of your dependencies to the OSV service" in err and "Running the deps lane" in err
    (tmp_path / "snare.scope.toml").write_text("offline = true\n")
    code, out, err = run(tmp_path, env={}, lanes="deps", url="", tools=tools("{}"))
    assert "runs offline" in err and "nothing is sent out" in err and "sends the names" not in err


def test_a_scanner_finding_holds_only_when_the_policy_names_its_lane(tmp_path):
    (tmp_path / "snare.policy.toml").write_text('[attackers_blocked]\nfail_on = ["access", "secrets"]\n')
    code, out, _ = run(repo_with(tmp_path, PRIVATE), lanes="access,secrets", tools=tools(json.dumps(LEAK)))
    assert code == 1 and re.search(r"Attackers blocked\s+FAIL\s+Possible secret", out)


def test_a_selected_scanner_that_is_not_installed_makes_the_verdict_incomplete(tmp_path):
    code, out, _ = run(repo_with(tmp_path, PRIVATE), lanes="access,deps", tools=tools(installed=False))
    assert code == 3 and "NOT CHECKED lane deps (osv-scanner)" in out and "brew install osv-scanner" in out
    assert "PASS" not in out.split("lane deps", 1)[1]


def test_a_bad_scope_or_policy_file_stops_before_anything_runs(tmp_path):
    calls, runs = [], []
    repo = repo_with(tmp_path, PRIVATE)
    (repo / "snare.scope.toml").write_text('lane = ["access"]\n')
    code, out, err = run(repo, engines(calls), lanes="access,secrets", tools=tools(calls=runs))
    assert code == 2 and calls == [] and runs == [] and "Did you mean lanes?" in err
    (repo / "snare.scope.toml").unlink()
    (repo / "snare.policy.toml").write_text("[attackers_blocked]\nseverity_at_least = 'severe'\n")
    code, _, err = run(repo, engines(calls))
    assert code == 2 and calls == [] and "severity_at_least must be one of" in err


def test_the_scope_narrows_hosts_and_never_replaces_allow_remote(tmp_path):
    calls, sent = [], []
    repo = repo_with(tmp_path, PRIVATE)
    (repo / "snare.scope.toml").write_text('hosts = ["http://localhost:4000", "https://staging.example.com"]\n')
    code, _, err = run(repo, engines(calls), reach=lambda u, h: sent.append(u))
    assert code == 2 and calls == [] and sent == [] and "is not in hosts in snare.scope.toml" in err
    code, _, err = run(repo, engines(calls), url="https://staging.example.com", reach=lambda u, h: sent.append(u))
    assert code == 2 and calls == [] and sent == [] and "--allow-remote" in err


def test_an_unknown_lane_is_refused_with_the_list(tmp_path):
    code, _, err = run(repo_with(tmp_path, PRIVATE), lanes="access,sqlmap")
    assert code == 2 and "--lanes names sqlmap, which Snare does not have. Lanes: exploits, surface, access, crawl, works, abuse, matrix, spider, race, inject, secrets, deps, config, web, chat_leak, ai_feature, api, pentest, zap." in err


def test_a_dry_run_lists_the_lanes_and_runs_nothing(tmp_path):
    runs = []
    t = tools(calls=runs)
    t["which"] = lambda n: "/usr/bin/gitleaks" if n == "gitleaks" else None
    code, out, _ = run(repo_with(tmp_path, PRIVATE), lanes="access,secrets,web", dry_run=True, tools=t)
    assert code == 0 and runs == []
    assert "lane secrets" in out and "runs gitleaks on this folder" in out
    assert "lane web" in out and "NOT CHECKED when run: nuclei is not installed" in out


def test_a_scanner_crash_is_not_checked_and_keeps_what_the_replays_proved(tmp_path):
    code, out, _ = run(repo_with(tmp_path, PRIVATE), engines([], leak=True), lanes="access,secrets", tools=tools(error=RuntimeError("boom")))
    assert code == 1 and "FAIL        attacks/private-data.md" in out
    assert "Snare stopped this lane because of an unexpected error (RuntimeError)" in out and "boom" not in out


def test_url_lanes_check_the_app_is_running_and_repo_lanes_do_not(tmp_path):
    sent = []
    run(tmp_path, env={}, reach=lambda u, h: sent.append(u), lanes="secrets", tools=tools())
    assert sent == []
    run(tmp_path, env={}, reach=lambda u, h: sent.append(u), lanes="web", tools=tools(""))
    assert sent == [URL]


def test_the_scope_caps_reach_the_lane(tmp_path):
    (tmp_path / "snare.scope.toml").write_text("[caps]\nminutes_per_lane = 2\n")
    runs = []
    run(tmp_path, env={}, lanes="secrets", tools=tools(calls=runs))
    assert runs == [("gitleaks", 120)]


def test_ctrl_c_during_a_scanner_exits_130(tmp_path):
    out, err = io.StringIO(), io.StringIO()
    code = main(["attack", "--url", URL, "--dir", str(tmp_path), "--lanes", "secrets"], env={}, out=out, err=err,
                engines=engines([]), reach=lambda u, h: None, tools=tools(error=KeyboardInterrupt()))
    assert code == 130


def test_scope_paths_and_public_reach_the_crawl(tmp_path):
    files = {}
    repo = repo_with(tmp_path, PRIVATE)
    (repo / "snare.scope.toml").write_text('paths = ["/admin/users"]\npublic = ["/share/4821-test-token"]\n')
    run(repo, crawl_engines([], leak=False, files=files), env={**ENV, "SNARE_MODEL_PROVIDER": "none"})
    assert 'const EXTRA: string[] = ["/admin/users"];' in files["tests/crawl.e2e.ts"]


def test_a_policy_file_that_still_names_load_or_experience_runs_and_says_once_that_budgets_are_not_used(tmp_path):
    (tmp_path / "snare.policy.toml").write_text('required = ["attackers_blocked", "load"]\n[load]\np95_ms = 800\n[experience]\nlcp_ms = 2500\n')
    code, out, err = run(tmp_path, env={}, lanes="secrets", url="", tools=tools("[]"))
    assert code == 3 and err.count("budgets are no longer used") == 1 and "Error" not in err
    assert "Holds under load" not in out and "Experience budgets" not in out


PRICES = {"SNARE_ATTACKER_INPUT_USD_PER_MTOK": "3", "SNARE_ATTACKER_OUTPUT_USD_PER_MTOK": "15"}  # sample prices


def test_the_pentest_lane_gets_the_model_choice_and_never_a_password(tmp_path, monkeypatch):
    import subprocess as sp

    from engine_fakes import FakeDocker, fake_engine

    from snare_scanner.lanes.scanners import pentest

    monkeypatch.setattr(pentest, "CALL", FakeDocker())
    calls = []
    code, out, err = run(tmp_path, env={**ENV, **PRICES}, lanes="pentest", tools=fake_engine(calls=calls))
    inv = calls[0][0]
    assert inv.env["ANTHROPIC_API_KEY"] == "sk-ant-test" and inv.env["DEEP_SCAN_LLM"].startswith("anthropic/")
    assert "pw-aaaaaa" not in " ".join(inv.argv) and "pw-aaaaaa" not in str(inv.env)
    assert code == 3 and "NONE FOUND  lane pentest (deep-scan 1.7.1)" in out and "Only scanners ran" in out
    assert "The pentest lane runs Snare's pentesting engine" in err and "snare-deep-scan" not in err


def test_the_run_folder_that_held_the_ai_attackers_files_is_gone_after_a_timeout_a_crash_or_ctrl_c(tmp_path, monkeypatch):
    import subprocess as sp

    from engine_fakes import FakeDocker, fake_engine, save_config

    from snare_scanner.lanes.scanners import pentest

    monkeypatch.setattr(pentest, "CALL", FakeDocker())
    for i, ending in enumerate((ToolRun(None, None, timed_out=True), RuntimeError("boom"), KeyboardInterrupt())):
        folders, saves = [], []

        def runner(inv, workdir, timeout_s, max_bytes, which, ending=ending):
            folders.append(workdir)
            saves.append(save_config(inv.argv, inv.env))
            (workdir / "deep_scan_runs" / "r1").mkdir(parents=True)
            if isinstance(ending, BaseException):
                raise ending
            return ending

        (tmp_path / str(i)).mkdir()
        try:
            run(tmp_path / str(i), env={**ENV, **PRICES}, lanes="pentest", tools={**fake_engine(), "runner": runner})
        except KeyboardInterrupt:  # main() turns it into exit 130
            assert isinstance(ending, KeyboardInterrupt)
        assert saves[0] is not None and saves[0].parent == folders[0]  # the saved key was inside the run folder
        assert not folders[0].exists() and not folders[0].parent.exists()
