"""Whether this run includes the AI attacker, and why not. Docker and the attacker's own program are stand-ins: nothing real is run."""
import subprocess

import pytest

from snare_scanner import attacker
from snare_scanner.engines import pentest_engine
from snare_scanner.lanes.scanners import pentest
from snare_scanner.lanes.scope import parse_scope

URL = "http://127.0.0.1:4321"
KEY = "sk-ant-test-123456"
PRICES = {"SNARE_ATTACKER_INPUT_USD_PER_MTOK": "3", "SNARE_ATTACKER_OUTPUT_USD_PER_MTOK": "15"}  # sample numbers, not real prices
ON = {"SNARE_ATTACKER": "on", "ANTHROPIC_API_KEY": KEY, **PRICES}


def docker(monkeypatch, info=0, image=0, calls=None):
    def call(argv, **kw):
        if calls is not None:
            calls.append(argv)
        assert argv[1] in ("info", "image"), argv  # readiness only looks: it never pulls, builds or runs
        return subprocess.CompletedProcess(argv, info if argv[1] == "info" else image, "", "")
    monkeypatch.setattr(pentest, "CALL", call)


def everything(name):
    return f"/usr/bin/{name}"


def without(*gone):
    return lambda name: None if any(name.endswith(g) for g in gone) else everything(name)


def decide(tmp_path, env=ON, url=URL, scope_text="", which=everything, **options):
    scope, problems = parse_scope(scope_text, ["pentest", "access"])
    assert problems == []
    return attacker.decide(tmp_path, url, env, scope, which=which, **options)


def test_never_turned_on_is_off_looks_at_nothing_and_names_the_command(tmp_path, monkeypatch):
    calls = []
    docker(monkeypatch, calls=calls)
    d = decide(tmp_path, env={"ANTHROPIC_API_KEY": KEY})
    assert d.state == "off" and not d.wanted and calls == []
    assert d.line == "AI attacker: not set up, so it does not run. Turn it on: snare attacker setup"
    assert "off on this machine" in decide(tmp_path, env={"SNARE_ATTACKER": "off"}).line


def test_a_committed_scope_file_with_the_highest_cap_leaves_it_off(tmp_path, monkeypatch):
    calls = []
    docker(monkeypatch, calls=calls)
    d = decide(tmp_path, env={"ANTHROPIC_API_KEY": KEY}, scope_text='lanes = ["pentest"]\n[pentest]\nbudget_usd = 50\nsource = true\n')
    assert d.state == "off" and calls == [] and d.scope.budget_usd == 2.0 and d.scope.source is False


def test_turned_on_and_ready_says_the_cap_and_what_it_sends_and_never_the_key(tmp_path, monkeypatch):
    calls = []
    docker(monkeypatch, calls=calls)
    d = decide(tmp_path)
    assert d.state == "ready" and d.wanted and d.model["provider"] == "anthropic" and d.model["key"] == KEY
    assert "up to $2" in d.line and "your app's pages and answers" in d.line and "not your source" in d.line and "--no-attacker" in d.line
    assert KEY not in d.line and KEY not in " ".join(a for argv in calls for a in argv)
    sourced = decide(tmp_path, env={**ON, "SNARE_ATTACKER_SOURCE": "yes", "SNARE_ATTACKER_BUDGET_USD": "4"})
    assert "up to $4" in sourced.line and "a filtered copy of your source" in sourced.line


@pytest.mark.parametrize("case,why,fix", [
    ("not installed", "it is not installed yet", "snare scan --deep --install"),
    ("no docker", "Docker is not installed", "https://docs.docker.com/get-docker/"),
    ("docker off", "Docker is not running", "Docker"),
    ("no image", "the pentesting engine's sandbox image is not on this machine", "snare scan --deep --install (with Docker running, it pulls"),
    ("no model", "it has no model it can use", "snare attacker setup"),
    ("no key", "ANTHROPIC_API_KEY is not set", "snare attacker setup"),
    ("bad cap", "SNARE_ATTACKER_BUDGET_USD must be a number from 0.5 to 50", "snare attacker setup"),
])
def test_turned_on_but_unable_to_run_names_the_reason_and_one_fix(tmp_path, monkeypatch, case, why, fix):
    docker(monkeypatch, info=1 if case == "docker off" else 0, image=1 if case == "no image" else 0)
    env = {"no model": {"SNARE_ATTACKER": "on", "SNARE_MODEL_PROVIDER": "claude-code"},
           "no key": {"SNARE_ATTACKER": "on", "SNARE_ATTACKER_PROVIDER": "anthropic"},
           "bad cap": {**ON, "SNARE_ATTACKER_BUDGET_USD": "500"}}.get(case, ON)
    which = {"not installed": without("snare-deep-scan"), "no docker": without("docker")}.get(case, everything)
    d = decide(tmp_path, env=env, which=which)
    assert d.state == "blocked" and d.wanted and why in d.why and fix in d.fix
    assert d.line == f"AI attacker: will not run. {d.why}. Fix: {d.fix}"


def test_with_no_copy_of_the_attacker_beside_the_engine_it_says_so(tmp_path, monkeypatch):
    docker(monkeypatch)
    monkeypatch.setattr(pentest_engine, "engine_dir", lambda env=None: None)
    d = decide(tmp_path)
    assert d.state == "blocked" and d.why == "the deep scan is not installed" and "snare scan --deep --install" in d.fix


def test_a_run_with_no_address_cannot_attack_but_a_plan_is_still_judged(tmp_path, monkeypatch):
    docker(monkeypatch)
    d = decide(tmp_path, url="")
    assert d.state == "blocked" and "no app address" in d.why and "--url" in d.fix
    assert decide(tmp_path, url="", planning=True).state == "ready"


def test_skipping_turning_off_and_remote_addresses_never_look_at_docker(tmp_path, monkeypatch):
    calls = []
    docker(monkeypatch, calls=calls)
    assert "--no-attacker" in decide(tmp_path, no_attacker=True).line and decide(tmp_path, no_attacker=True).state == "skipped"
    zero = decide(tmp_path, no_model_calls=True)
    assert zero.state == "skipped" and "--max-model-calls 0" in zero.line
    off = decide(tmp_path, scope_text='lanes = ["access"]\n')
    assert off.state == "disabled" and "snare.scope.toml" in off.line
    far = decide(tmp_path, url="https://staging.example.com", scope_text='[pentest]\nconsent = "staging.example.com"\n')
    assert far.state == "remote" and "only for an app on this machine" in far.line
    assert calls == []
    assert decide(tmp_path, url="https://staging.example.com", asked=True).state == "ready"  # asked by name; consent is checked where it always was


def test_the_attackers_model_is_its_own_choice_then_the_agent_step_model_then_a_key(tmp_path):
    def model(values, provider=""):
        return attacker.model_of(values, attacker.Own(provider=provider))

    both = {"ANTHROPIC_API_KEY": "a" * 12, "OPENROUTER_API_KEY": "o" * 12}
    assert model({**both, "SNARE_MODEL_PROVIDER": "openrouter", "SNARE_MODEL": "x/y"})["model_id"] == "x/y"
    assert model({**both, "SNARE_MODEL_PROVIDER": "openrouter"}, "anthropic")["provider"] == "anthropic"
    assert model({**both, "SNARE_MODEL_PROVIDER": "claude-code", "SNARE_MODEL": "sonnet"}) == {
        "provider": "anthropic", "key": "a" * 12, "model_id": None, "endpoint": None, "local_key": None}  # another provider's model id is not passed
    assert model({"SNARE_MODEL_PROVIDER": "none", "OPENROUTER_API_KEY": "o" * 12})["provider"] == "openrouter"
    local = model({"SNARE_MODEL_PROVIDER": "local", "SNARE_MODEL": "qwen", "SNARE_MODEL_ENDPOINT": "http://127.0.0.1:11434/v1"})
    assert (local["provider"], local["endpoint"]) == ("local", "http://127.0.0.1:11434/v1")
    assert model({})["provider"] is None
