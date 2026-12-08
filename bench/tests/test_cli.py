from snare_bench import cli


def test_a_real_run_needs_approval_and_says_how_many_runs_first(capsys, monkeypatch):
    monkeypatch.setattr(cli, "preflight", lambda conditions: [])
    started = []
    monkeypatch.setattr(cli, "_run_all", lambda *a, **k: started.append(1) or 0)
    code = cli.main(["run", "--tasks", "notes,invoices", "--conditions", "alone,with_snare", "--runs", "3", "--model", "claude-opus-5-5"])
    out = capsys.readouterr().out
    assert code == 2 and started == [] and "12 headless agent runs" in out and "--approve-spend" in out
    assert cli.main(["run", "--tasks", "notes", "--conditions", "alone", "--runs", "1", "--model", "m", "--approve-spend"]) == 0 and started == [1]


def test_missing_tools_stop_the_run(capsys, monkeypatch):
    monkeypatch.setattr(cli, "preflight", lambda conditions: ["docker", "gitleaks"])
    assert cli.main(["run", "--tasks", "notes", "--conditions", "with_snare", "--runs", "1", "--model", "m", "--approve-spend"]) == 3
    assert "docker, gitleaks" in capsys.readouterr().out


def test_preflight_asks_for_gitleaks_only_for_the_snare_condition(monkeypatch):
    monkeypatch.setattr(cli.shutil, "which", lambda name: None if name == "gitleaks" else "/bin/" + name)
    assert cli.preflight(["alone"]) == []
    assert cli.preflight(["alone", "with_snare"]) == ["gitleaks"]
