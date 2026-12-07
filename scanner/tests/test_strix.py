import json
import subprocess
from pathlib import Path

import pytest

from strix_fakes import save_config

from prism_scanner.engines import strix

REPO = Path(__file__).resolve().parents[2]

VULNS = json.loads((Path(__file__).parent / "fixtures" / "strix_vulnerabilities.json").read_text())


def write_run(workdir: Path, name="app-1a2b", status="completed", vulns=None):
    run = workdir / "strix_runs" / name
    run.mkdir(parents=True)
    (run / "run.json").write_text(json.dumps({"run_name": name, "status": status}))
    if vulns is not None:
        (run / "vulnerabilities.json").write_text(json.dumps(vulns))
    return run


def test_the_command_has_no_run_name_and_allows_standard():
    cmd = strix.command("https://app.example.com", "quick", 2)
    assert cmd[:2] == ["strix", "-n"] and cmd[cmd.index("--scan-mode") + 1] == "quick"
    assert cmd[cmd.index("--max-budget-usd") + 1] == "2" and cmd[cmd.index("--target") + 1] == "https://app.example.com"
    assert "-r" not in cmd and "--resume" not in cmd  # Strix names runs itself; -r is --resume in 1.7.1 and does not exist in 1.7.0
    assert "Only test https://app.example.com" in cmd[cmd.index("--instruction") + 1]
    assert strix.command("https://x.example.com", "standard", 2)[3] == "standard"
    assert strix.command("https://x.example.com", "anything", 2)[3] == "quick"


def test_the_model_key_goes_in_the_environment_only_and_telemetry_is_off():
    e = strix.env("openrouter", "sk-or-1")
    assert e["STRIX_LLM"].startswith("openrouter/") and e["OPENROUTER_API_KEY"] == "sk-or-1" and e["LLM_API_KEY"] == "sk-or-1"
    assert e["STRIX_TELEMETRY"] == "0" and e["STRIX_NO_UPDATE_CHECK"] == "1" and e["STRIX_IMAGE"] == strix.IMAGE
    assert "sk-or-1" not in " ".join(strix.command("https://app.example.com", "quick", 2))
    assert strix.env("anthropic", "k", model_id="claude-x")["STRIX_LLM"] == "anthropic/claude-x"
    local = strix.env("local", None, model_id="qwen3", endpoint="http://127.0.0.1:11434/v1")
    assert local["STRIX_LLM"] == "openai/qwen3" and local["LLM_API_BASE"] == "http://127.0.0.1:11434/v1" and local["LLM_API_KEY"] == "none"
    assert strix.env("chatgpt", "x") is None and strix.env("anthropic", None) is None


def test_reports_on_the_target_become_masked_findings():
    fs = strix.parse(VULNS, "app.example.com")
    assert len(fs) == 1 and fs[0].severity == "high" and fs[0].title == "IDOR in invoice download"
    assert "eyJhbGciOiJIUzI1NiJ9.abcdefghijk" not in fs[0].model_dump_json()
    assert "Check invoice ownership" in fs[0].fix


def test_a_completed_run_reads_the_folder_strix_named_itself(tmp_path):
    def fake(cmd, **kw):
        write_run(Path(kw["cwd"]), vulns=VULNS)

    fs = strix.run("https://app.example.com", "quick", 2, "openrouter", "sk", tmp_path, run_cmd=fake)
    assert [f.title for f in fs] == ["IDOR in invoice download"]


def test_a_completed_run_with_no_reports_is_an_empty_list(tmp_path):
    # Strix writes vulnerabilities.json only once it has a report; run.json says the run completed.
    fs = strix.run("https://app.example.com", "quick", 2, "openrouter", "sk", tmp_path, run_cmd=lambda cmd, **kw: write_run(Path(kw["cwd"])))
    assert fs == []


def test_no_new_run_folder_is_incomplete_never_nothing_found(tmp_path):
    write_run(tmp_path, name="older-run", vulns=[])  # a folder from an earlier run must not be read as this run
    with pytest.raises(strix.StrixIncomplete) as e:
        strix.run("https://app.example.com", "quick", 2, "openrouter", "sk", tmp_path, run_cmd=lambda cmd, **kw: None)
    assert "nothing was tested" in e.value.reason and e.value.findings == []


def test_a_timeout_keeps_what_strix_reported_but_is_incomplete(tmp_path):
    def slow(cmd, **kw):
        write_run(Path(kw["cwd"]), status="running", vulns=VULNS)
        raise subprocess.TimeoutExpired(cmd, 1)

    with pytest.raises(strix.StrixIncomplete) as e:
        strix.run("https://app.example.com", "quick", 2, "openrouter", "sk", tmp_path, run_cmd=slow)
    assert "did not finish within 15 minutes" in e.value.reason and len(e.value.findings) == 1


def test_a_stopped_run_is_incomplete_and_keeps_its_reports(tmp_path):
    with pytest.raises(strix.StrixIncomplete) as e:
        strix.run("https://app.example.com", "quick", 2, "openrouter", "sk", tmp_path,
                  run_cmd=lambda cmd, **kw: write_run(Path(kw["cwd"]), status="stopped", vulns=VULNS))
    assert "stopped" in e.value.reason and len(e.value.findings) == 1


def test_strix_gets_a_minimal_environment(tmp_path, monkeypatch):
    monkeypatch.setenv("PRISM_CALLBACK_KEY", "cb-secret")
    monkeypatch.setenv("PRISM_JOB", "{}")
    seen = {}

    def fake(cmd, **kw):
        seen.update(kw["env"])
        write_run(Path(kw["cwd"]))

    strix.run("https://app.example.com", "quick", 2, "openrouter", "sk", tmp_path, run_cmd=fake)
    assert "PRISM_CALLBACK_KEY" not in seen and "PRISM_JOB" not in seen and seen["OPENROUTER_API_KEY"] == "sk"
    assert seen["STRIX_TELEMETRY"] == "0"


def test_personal_data_is_masked_in_every_strix_field():
    v = [{"title": "Leak of ana@client.com", "severity": "high", "target": "https://app.example.com", "endpoint": "/u/ana@client.com",
          "impact": "Phone +1 415 555 0134 exposed", "poc_description": "email bob@corp.io", "remediation_steps": "x"}]
    blob = strix.parse(v, "app.example.com")[0].model_dump_json()
    assert "ana@client.com" not in blob and "bob@corp.io" not in blob and "415 555 0134" not in blob


@pytest.mark.parametrize("ending", ["finished", "timed_out", "crashed"])
def test_the_hosted_run_isolates_strix_config_and_mcp_list_and_deletes_the_saved_key(tmp_path, monkeypatch, ending):
    monkeypatch.setenv("STRIX_MCP_CONFIG", "/somewhere/my-own-servers.json")
    seen = {}

    def fake(cmd, **kw):
        config = Path(cmd[cmd.index("--config") + 1])
        mcp = Path(kw["env"]["STRIX_MCP_CONFIG"])
        seen.update(config=config, config_data=json.loads(config.read_text()), mcp=mcp, mcp_data=json.loads(mcp.read_text()))
        assert "sk-or-hosted" in save_config(cmd, kw["env"]).read_text()
        if ending == "timed_out":
            raise subprocess.TimeoutExpired(cmd, 1)
        if ending == "crashed":
            raise OSError("exec format error")
        write_run(Path(kw["cwd"]))

    try:
        strix.run("https://app.example.com", "quick", 2, "openrouter", "sk-or-hosted", tmp_path, run_cmd=fake)
    except strix.StrixIncomplete:
        assert ending != "finished"
    assert seen["config"].parent == tmp_path and seen["config_data"] == {"env": {}}
    assert seen["mcp"].parent == tmp_path and seen["mcp_data"] == []
    assert not seen["config"].exists()
    assert not any("sk-or-hosted" in p.read_text() for p in tmp_path.rglob("*") if p.is_file())


def test_a_hosted_pentest_report_is_reported_never_proven():
    f = strix.parse(VULNS, "app.example.com")[0]
    assert f.proven is False and f.proof_level is None  # nothing Prism did not replay is called proven
    assert f.kind == "pentest" and f.proofs[0].summary and f.severity == "high"  # what was reported is still kept and shown


# -- the vendored copy: where it is, how it is started and what it is told ----------------------------------------------------


def test_the_pin_matches_the_record_beside_the_vendored_copy():
    assert (strix.VERSION, strix.COMMIT) == ("1.7.1", "685bbc8138d35fc9fe378ac37ec0d9198b9c46a3")
    assert strix.IMAGE == "ghcr.io/usestrix/strix-sandbox:1.4.1"
    record = (REPO / "vendor/strix/PRISM-UPSTREAM.md").read_text()
    assert strix.COMMIT in record and strix.IMAGE in record and f"v{strix.VERSION}" in record
    assert f'version = "{strix.VERSION}"' in (REPO / "vendor/strix/pyproject.toml").read_text()
    assert f'default="{strix.IMAGE}"' in (REPO / "vendor/strix/strix/config/settings.py").read_text()


def test_the_hosted_runner_keeps_its_own_pin_until_its_image_carries_the_copy():
    assert (strix.HOSTED_VERSION, strix.HOSTED_IMAGE) == ("1.7.0", "ghcr.io/usestrix/strix-sandbox:1.3.0")
    assert f"strix-agent=={strix.HOSTED_VERSION}" in (REPO / "runner/strix.Dockerfile").read_text()


def test_the_hosted_run_asks_for_the_hosted_image(tmp_path):
    seen = {}

    def fake(cmd, **kw):
        seen.update(kw["env"])
        write_run(Path(kw["cwd"]))

    strix.run("https://app.example.com", "quick", 2, "openrouter", "sk", tmp_path, run_cmd=fake)
    assert seen["STRIX_IMAGE"] == strix.HOSTED_IMAGE


def test_the_copy_is_found_from_the_variable_first_and_else_in_this_repository(tmp_path, monkeypatch):
    monkeypatch.delenv("PRISM_STRIX_DIR", raising=False)
    assert strix.strix_dir() == REPO / "vendor/strix"
    (tmp_path / "pyproject.toml").write_text("[project]\n")
    monkeypatch.setenv("PRISM_STRIX_DIR", str(tmp_path))
    assert strix.strix_dir() == tmp_path
    monkeypatch.setenv("PRISM_STRIX_DIR", str(tmp_path / "nothing"))
    assert strix.strix_dir() is None  # a variable that points nowhere is not silently replaced by another copy


def installed_package(tmp_path, monkeypatch):
    """The layout of an installed package: the engine's code in a per-user environment's site-packages (the CLI installs it
    non-editable), the vendored attacker in the package's engine/vendor/strix, and PRISM_ENGINE_DIR, which the CLI sets."""
    monkeypatch.setattr(strix, "__file__", str(tmp_path / "venv/lib/python3.12/site-packages/prism_scanner/engines/strix.py"))
    monkeypatch.delenv("PRISM_STRIX_DIR", raising=False)
    engine = tmp_path / "node modules/prism-security/engine"
    copy = engine / "vendor" / "strix"
    copy.mkdir(parents=True)
    (copy / "pyproject.toml").write_text("[project]\n")
    monkeypatch.setenv("PRISM_ENGINE_DIR", str(engine))
    return copy


def test_an_installed_package_finds_the_copy_it_carries(tmp_path, monkeypatch):
    copy = installed_package(tmp_path, monkeypatch)
    assert strix.strix_dir() == copy
    line = strix.install_command({"PRISM_HOME": str(tmp_path / "home"), "PRISM_ENGINE_DIR": str(copy.parents[1])})
    assert line.endswith(f"uv sync --frozen --no-dev --project '{copy}'") and line.startswith("env -u UV_NO_EDITABLE UV_PROJECT_ENVIRONMENT=")
    assert not strix.venv_dir({"PRISM_HOME": str(tmp_path / "home")}).is_relative_to(copy.parents[2])  # never inside the package


def test_your_own_variable_wins_over_the_packaged_copy_and_a_wrong_one_is_not_replaced(tmp_path, monkeypatch):
    installed_package(tmp_path, monkeypatch)
    monkeypatch.setenv("PRISM_STRIX_DIR", str(tmp_path / "nothing"))
    assert strix.strix_dir() is None


def test_an_installed_engine_with_no_packaged_copy_finds_none(tmp_path, monkeypatch):
    copy = installed_package(tmp_path, monkeypatch)
    (copy / "pyproject.toml").unlink()
    assert strix.strix_dir() is None
    monkeypatch.delenv("PRISM_ENGINE_DIR")
    assert strix.strix_dir() is None


def test_a_repository_copy_uses_its_own_attacker_whatever_the_package_variable_says(tmp_path, monkeypatch):
    monkeypatch.delenv("PRISM_STRIX_DIR", raising=False)
    (tmp_path / "vendor/strix").mkdir(parents=True)
    (tmp_path / "vendor/strix/pyproject.toml").write_text("[project]\n")
    monkeypatch.setenv("PRISM_ENGINE_DIR", str(tmp_path))
    assert strix.strix_dir() == REPO / "vendor/strix"


def test_a_repository_file_cannot_say_where_the_attacker_is(tmp_path):
    from prism_scanner.local_settings import read_env_file

    (tmp_path / ".prism").mkdir()
    (tmp_path / ".prism/local.env").write_text("PRISM_ENGINE_DIR=/elsewhere\nPRISM_STRIX_DIR=/elsewhere\n")
    assert read_env_file(tmp_path)[0] == {}


def test_the_environment_is_in_the_per_user_folder_one_for_each_vendored_commit(tmp_path):
    name = json.loads((REPO / "plugin/cli/package.json").read_text())["name"]
    got = strix.venv_dir({"PRISM_HOME": str(tmp_path)})
    assert got == tmp_path / name / "strix" / "685bbc8138d3" / "venv"
    assert strix.venv_dir({"XDG_CACHE_HOME": str(tmp_path)}) == got
    assert strix.venv_dir({}, platform="darwin", home=tmp_path) == tmp_path / "Library/Caches" / name / "strix/685bbc8138d3/venv"
    assert strix.venv_dir({}, platform="linux", home=tmp_path) == tmp_path / ".cache" / name / "strix/685bbc8138d3/venv"
    assert not got.is_relative_to(REPO)


def test_a_launch_runs_the_copy_through_uv_and_never_installs_anything(tmp_path):
    argv = strix.launch_argv(tmp_path, ["-n", "--target", "http://localhost:3000"])
    assert argv == ["uv", "run", "--frozen", "--no-sync", "--no-dev", "--quiet", "--project", str(tmp_path), "strix", "-n", "--target",
                    "http://localhost:3000"]


def test_the_launch_environment_switches_off_every_phone_home_and_switches_evidence_on(tmp_path):
    got = strix.launch_env({"PRISM_HOME": str(tmp_path), "UV_NO_EDITABLE": "1", "UV_CACHE_DIR": "/c", "PERPLEXITY_API_KEY": "p",
                            "EXA_API_KEY": "e", "STRIX_RUNTIME_BACKEND": "other"})
    assert got == {"UV_PROJECT_ENVIRONMENT": str(strix.venv_dir({"PRISM_HOME": str(tmp_path)})), "UV_CACHE_DIR": "/c"}
    quiet = strix.env("anthropic", "k")
    for name, value in {"STRIX_TELEMETRY": "0", "STRIX_NO_UPDATE_CHECK": "1", "STRIX_PRISM_EVIDENCE": "1",
                        "LITELLM_LOCAL_MODEL_COST_MAP": "True", "STRIX_IMAGE": "ghcr.io/usestrix/strix-sandbox:1.4.1"}.items():
        assert quiet[name] == value, name
    assert "STRIX_RUNTIME_BACKEND" not in quiet


def test_the_install_command_is_the_one_a_person_types_and_makes_an_editable_install(tmp_path):
    line = strix.install_command({"PRISM_HOME": str(tmp_path / "a b")})
    venv = strix.venv_dir({"PRISM_HOME": str(tmp_path / "a b")})
    assert line.startswith("env -u UV_NO_EDITABLE UV_PROJECT_ENVIRONMENT=") and f"'{venv}'" in line
    assert f"uv sync --frozen --no-dev --project {strix.strix_dir()}" in line
