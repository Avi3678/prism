"""The AI attacker in snare attack and snare check: on by default once set up, never without the person's own yes, and never a silent pass.
Docker, the attacker's program and every model are stand-ins."""
import io
import subprocess

import pytest
from engine_fakes import FakeDocker, fake_engine
from test_local_run import ENV, PRIVATE, URL, engines, repo_with

from snare_scanner.engines import pentest_engine
from snare_scanner.local import main
from snare_scanner.lanes.probes import surface
from snare_scanner.lanes.scanners import pentest
from snare_scanner.lanes.shape import LaneResult

PRICES = {"SNARE_ATTACKER_INPUT_USD_PER_MTOK": "3", "SNARE_ATTACKER_OUTPUT_USD_PER_MTOK": "15"}  # sample numbers, not real prices
ON = {**ENV, "SNARE_ATTACKER": "on", **PRICES}
NOT_SET_UP = "AI attacker: not set up, so it does not run. Turn it on: snare attacker setup"


@pytest.fixture(autouse=True)
def fake_docker(monkeypatch):
    # no app is listening in these tests, so the signed-out lane is a stand-in too: nothing here sends a request
    monkeypatch.setattr(surface, "lane", lambda *a, **k: LaneResult("surface", "attackers_blocked", "ran", tool="snare", kind="probe"))
    monkeypatch.setattr(pentest, "CALL", FakeDocker())


def tools(started, ready=True):
    """Every program is found (or, not ready, none of the attacker's), and what would start the attacker is recorded instead."""
    fake = fake_engine(calls=started)
    return fake if ready else {**fake, "which": lambda name: None}


def run(argv, tmp_path, *, env=ENV, ready=True, files=None, **options):
    if not (tmp_path / "attacks").exists():
        repo_with(tmp_path, PRIVATE)
    for name, text in (files or {}).items():
        (tmp_path / name).parent.mkdir(parents=True, exist_ok=True)
        (tmp_path / name).write_text(text)
    out, err, started = io.StringIO(), io.StringIO(), []
    options.setdefault("reach", lambda u, h: None)
    code = main([*argv, "--dir", str(tmp_path)], env=env, out=out, err=err, engines=engines([], leak=False),
                tools=tools(started, ready), **options)
    return code, out.getvalue(), err.getvalue(), [s for s in started if "snare-deep-scan" in s[0].argv]


def cap_of(started):
    argv = started[0][0].argv
    return argv[argv.index("--max-budget-usd") + 1]


ATTACK = ["attack", "--url", URL]


def test_never_turned_on_the_run_and_its_verdict_are_as_before_plus_one_line(tmp_path):
    code, out, _, started = run(ATTACK, tmp_path)
    assert code == 0 and started == [] and out.count(NOT_SET_UP) == 1 and "lane pentest" not in out


def test_turned_on_and_ready_snare_attack_includes_it_with_the_persons_cap_and_a_clean_run_is_no_proof(tmp_path):
    code, out, err, started = run(ATTACK, tmp_path, env=ON)
    assert code == 0 and len(started) == 1 and cap_of(started) == "2"
    assert "AI attacker: ran, with spend capped at $2. Finding nothing is not proof that your app is safe." in out
    assert "up to 30 minutes and $2 of model use" in err and "your app's pages, and no source code" in err  # said before it starts


@pytest.mark.parametrize("scope,mine,cap", [("budget_usd = 50", None, "2"), ("budget_usd = 0.5", None, "0.5"), ("budget_usd = 50", "6", "6"),
                                           ("source = true", None, "2")])
def test_the_committed_scope_file_can_lower_the_cap_and_never_raise_it_or_send_source(tmp_path, scope, mine, cap):
    env = {**ON, **({"SNARE_ATTACKER_BUDGET_USD": mine} if mine else {})}
    code, _, _, started = run(ATTACK, tmp_path, env=env, files={"snare.scope.toml": f"[pentest]\n{scope}\n", "app/page.ts": "x\n"})
    argv = started[0][0].argv
    assert code == 0 and cap_of(started) == cap and argv.count("--target") == 1


@pytest.mark.parametrize("how", [ATTACK, [*ATTACK, "--lanes", "access,pentest"], ["check", "pen test my invoices", "--url", URL, "--yes"]])
def test_asking_by_name_never_lets_a_committed_file_raise_the_cap(tmp_path, how):
    env = {**ENV, "SNARE_MODEL_PROVIDER": "anthropic", **PRICES}
    code, _, _, started = run(how, tmp_path, env=env, files={"snare.scope.toml": "[pentest]\nbudget_usd = 50\n"})
    assert started == [] if how == ATTACK else cap_of(started) == "2"


def test_a_committed_lanes_list_cannot_turn_it_on(tmp_path):
    code, out, _, started = run(ATTACK, tmp_path, files={"snare.scope.toml": 'lanes = ["access", "pentest"]\n'})
    assert code == 3 and started == [] and "a file committed to the repository cannot turn the AI attacker on" in out


def test_a_committed_lanes_list_can_turn_it_off(tmp_path):
    code, out, _, started = run(ATTACK, tmp_path, env=ON, files={"snare.scope.toml": 'lanes = ["access"]\n'})
    assert code == 0 and started == [] and "this repository turned it off" in out


@pytest.mark.parametrize("argv", [ATTACK, ["check", "can another customer open my invoices", "--url", URL, "--yes"]])
def test_turned_on_but_unable_to_run_still_checks_without_a_model_says_why_and_is_never_clear(tmp_path, argv):
    env = ON if argv == ATTACK else {**ON, "SNARE_MODEL_PROVIDER": "anthropic"}
    code, out, err, started = run(argv, tmp_path, env=env, ready=False)
    assert code == 3 and started == [] and "INCOMPLETE" in out and "attacks/private-data.md" in out
    assert "AI attacker: did not run. it is not installed yet. Fix: snare scan --deep --install" in out
    assert "The pentest lane did not run" in out


def test_no_policy_file_can_make_a_run_clear_when_the_attacker_that_was_turned_on_did_not_run(tmp_path):
    code, out, _, _ = run(ATTACK, tmp_path, env=ON, ready=False, files={"snare.policy.toml": 'required = ["regular_use"]\n'})
    assert code == 3 and "INCOMPLETE" in out


def test_a_run_that_stops_early_is_not_clear_whatever_the_policy_says(tmp_path):
    repo_with(tmp_path, PRIVATE)
    (tmp_path / "snare.policy.toml").write_text('required = ["regular_use"]\n')
    out, err = io.StringIO(), io.StringIO()
    code = main([*ATTACK, "--dir", str(tmp_path)], env=ON, out=out, err=err, engines=engines([], leak=False), reach=lambda u, h: None,
                tools={**fake_engine(status="running")})
    assert code == 3 and "AI attacker: did not run or did not finish" in out.getvalue()


@pytest.mark.parametrize("argv", [[*ATTACK, "--no-attacker"], [*ATTACK, "--lanes", "access,pentest", "--no-attacker"],
                                  ["check", "can another customer open my invoices", "--url", URL, "--yes", "--no-attacker"]])
def test_no_attacker_skips_one_run(tmp_path, argv):
    env = ON if argv[0] == "attack" else {**ON, "SNARE_MODEL_PROVIDER": "anthropic"}
    code, out, _, started = run(argv, tmp_path, env=env)
    assert started == [] and "skipped for this run by --no-attacker" in out and code == 0


def test_named_lanes_run_only_what_they_name(tmp_path):
    code, out, _, started = run([*ATTACK, "--lanes", "access"], tmp_path, env=ON)
    assert code == 0 and started == [] and "AI attacker" not in out


def test_replaying_saved_exploits_never_starts_it(tmp_path):
    code, out, _, started = run([*ATTACK, "--lanes", "exploits"], tmp_path, env=ON)
    assert started == [] and "AI attacker" not in out


def test_the_dry_run_shows_the_cap_and_starts_nothing(tmp_path):
    code, out, _, started = run([*ATTACK, "--dry-run"], tmp_path, env=ON)
    assert code == 0 and started == [] and "lane pentest" in out and "up to $2" in out


CHECK = ["check", "check my sign-up page", "--url", URL]


def test_the_check_plan_shows_it_its_cap_and_what_it_sends_and_runs_nothing(tmp_path):
    code, out, _, started = run([*CHECK, "--plan"], tmp_path, env=ON, reach=None)
    assert code == 0 and started == [] and "  ON   pentest     AI attacker, up to $2 of your model" in out
    assert "AI attacker: on, up to $2 of your Anthropic API key model" in out and "your app's pages and answers" in out
    assert "spend capped at $2" in out


def test_the_check_plan_says_why_it_will_not_run(tmp_path):
    code, out, _, _ = run([*CHECK, "--plan"], tmp_path, env=ON, ready=False)
    assert code == 0 and "  OFF  pentest     it is not installed yet" in out and "AI attacker: will not run. it is not installed yet. Fix: snare scan --deep --install" in out


def test_the_check_plan_when_never_turned_on_has_the_one_line(tmp_path):
    code, out, _, _ = run([*CHECK, "--plan"], tmp_path)
    assert code == 0 and out.count(NOT_SET_UP) == 1 and "only when asked by name (--deep)" in out


def test_with_no_terminal_a_check_that_would_spend_the_attackers_money_needs_a_yes(tmp_path, monkeypatch):
    monkeypatch.setattr("sys.stdin", io.StringIO(""))
    code, _, err, started = run(CHECK, tmp_path, env=ON)
    assert code == 2 and started == [] and "no terminal to ask" in err and "the AI attacker (up to $2 of your model)" in err


def test_a_budget_of_no_model_calls_leaves_it_out_even_when_turned_on(tmp_path):
    code, out, err, started = run([*CHECK, "--yes", "--max-model-calls", "0"], tmp_path, env=ON)
    assert started == [] and "--max-model-calls 0" in out + err


def test_a_recheck_never_starts_it(tmp_path):
    run([*ATTACK], tmp_path)
    (tmp_path / ".snare" / "runs" / "latest.json").write_text(
        '{"version": 1, "url": "%s", "request": "pen test everything", "findings": [{"id": "f-1a2b3c4", "lane": "secrets", "fingerprint": "x", "title": "t", "attack_file": null}]}' % URL)
    code, out, err, started = run(["recheck", "--yes"], tmp_path, env=ON)
    assert started == [] and "pentest" not in err.split("Reports")[0].replace("OFF  pentest", "")


def test_status_lists_each_missing_thing_with_its_command_and_starts_nothing(tmp_path, monkeypatch):
    asked = []
    monkeypatch.setattr(pentest, "CALL", lambda argv, **kw: asked.append(argv[1]) or subprocess.CompletedProcess(argv, 1, "", ""))
    env = {"SNARE_ATTACKER": "on", "SNARE_ATTACKER_PROVIDER": "anthropic"}
    code, out, _, started = run(["attacker-status"], tmp_path, env=env, ready=False)
    assert code == 0 and started == []
    assert "AI attacker: on on this machine. Spend cap: $2 a run. Source code: not sent." in out and "Still needed" in out
    assert "it is not installed yet. Next: snare scan --deep --install" in out and "Docker is not installed. Next: install Docker" in out
    assert "ANTHROPIC_API_KEY is not set. Next: snare attacker setup" in out
    code, out, _, _ = run(["attacker-status"], tmp_path, env=env)  # every program there, Docker not answering
    assert "Docker is not running" in out and "snare scan --deep --install (with Docker running, it pulls the pentesting engine's sandbox image" in out
    assert "docker pull" not in out and "snare-deep-scan" not in out.lower() and set(asked) == {"info"}


def test_status_when_ready_and_when_never_turned_on(tmp_path):
    code, out, _, _ = run(["attacker-status"], tmp_path, env=ON)
    assert code == 0 and "Everything it needs is here" in out and ENV["ANTHROPIC_API_KEY"] not in out
    code, out, _, _ = run(["attacker-status"], tmp_path)
    assert code == 0 and "AI attacker: off on this machine." in out and "Turn it on: snare attacker setup" in out


def test_status_without_the_deep_scan_prints_the_install_line_and_never_the_engine_name(tmp_path, monkeypatch):
    for name in ("SNARE_DEEP_SCAN_DIR", "SNARE_DEEP_SCAN_DIR"):
        monkeypatch.delenv(name, raising=False)
    monkeypatch.setenv("SNARE_HOME", str(tmp_path / "empty-cache"))
    env = {"SNARE_ATTACKER": "on", "SNARE_ATTACKER_PROVIDER": "anthropic"}
    code, out, err, started = run(["attacker-status"], tmp_path, env=env, ready=False)
    assert code == 0 and started == []
    assert "the deep scan is not installed. Next: snare scan --deep --install (it asks first)" in out
    assert "snare-deep-scan" not in (out + err).lower() and "sandbox:" not in (out + err)
