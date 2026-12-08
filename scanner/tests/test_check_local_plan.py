import io
import json
import re

import pytest
from e2e_fakes import make_report
from sample_server import SAMPLE_ENV, sample_app
from test_local_run import ENV, PRIVATE, URL, engines, repo_with

from snare_scanner import conductor
from snare_scanner.attack import AttackEngines
from snare_scanner.conductor import Plan, Step
from snare_scanner.local import check_local


def fake_plan(*lanes, files=(), notes=(), limit=40):
    steps = [Step(lane, True, "test") for lane in lanes] + [Step(f, True, "test", (0, 54)) for f in files]
    return Plan("try it", steps, list(notes), limit, 15)


def go(repo, url, plan, env, **options):
    out, err = io.StringIO(), io.StringIO()
    result = check_local(repo, url, env=env, out=out, err=err, plan=plan, **options)
    return result, out.getvalue(), err.getvalue()


def test_a_plan_with_only_surface_runs_only_the_surface_lane(tmp_path, monkeypatch):
    with sample_app(monkeypatch) as url:
        result, out, err = go(tmp_path, url, fake_plan("surface"), SAMPLE_ENV)
    assert "Running the surface lane" in err
    assert not re.search(r"Running the (abuse|secrets|deps|web|crawl) lane", err) and "lane abuse" not in out and "lane secrets" not in out
    assert result.code in (0, 3)


def test_attack_paths_limit_the_model_rows_to_those_files(tmp_path):
    repo = repo_with(tmp_path, {**PRIVATE, "orders.md": "A signed-in user cannot open another account's orders\n"})
    calls = []
    result, out, _ = go(repo, URL, fake_plan(files=["attacks/orders.md"]), ENV, engines=engines(calls), reach=lambda u, h: None, attack_paths=["attacks/orders.md"])
    assert [c[1] for c in calls if c[0] == "record"] == ["orders"] and "attacks/private-data.md" not in out


def test_a_model_cap_of_zero_starts_no_engine_and_every_model_row_is_not_checked(tmp_path):
    repo = repo_with(tmp_path, PRIVATE)
    calls = []
    result, out, _ = go(repo, URL, fake_plan(files=["attacks/private-data.md"]), ENV, engines=engines(calls), reach=lambda u, h: None, model_cap=0)
    assert calls == [] and result.code == 3
    assert "NOT CHECKED" in out and "over the model-call budget (0)" in out


def counting_engines(calls, per_record):
    base = engines(calls)

    def record(check, d, env):
        report = base.record(check, d, env)
        events = [{"kind": "model"} for _ in range(per_record)]
        report["run"]["results"][1]["attempts"][0]["steps"][0]["events"] = events
        return report
    return AttackEngines(nuclei=base.nuclei, record=record, replay=base.replay, pentest=base.pentest)


def test_the_running_total_stops_later_rows_once_the_cap_is_used(tmp_path):
    repo = repo_with(tmp_path, {"a-first.md": "A signed-in user cannot open another account's invoices\n",
                                "b-second.md": "A signed-in user cannot open another account's orders\n"})
    calls = []
    files = ["attacks/a-first.md", "attacks/b-second.md"]
    result, out, _ = go(repo, URL, fake_plan(files=files), ENV, engines=counting_engines(calls, 54), reach=lambda u, h: None, model_cap=60)
    assert [c[1] for c in calls if c[0] == "record"] == ["a-first"]
    assert re.search(r"NOT CHECKED\s+attacks/b-second.md", out) and "over the model-call budget (60)" in out


def test_each_recording_is_held_to_the_cap_that_is_left(tmp_path):
    repo = repo_with(tmp_path, PRIVATE)
    configs = []
    go(repo, URL, fake_plan(files=["attacks/private-data.md"]), ENV, engines=engines([], configs=configs), reach=lambda u, h: None, model_cap=16)
    assert "maxModelCalls: 6, maxSteps: 6" in configs[0]
    configs.clear()
    repo2 = repo_with(tmp_path / "b", PRIVATE) if (tmp_path / "b").mkdir() is None else None
    go(repo2, URL, fake_plan(files=["attacks/private-data.md"]), ENV, engines=engines([], configs=configs), reach=lambda u, h: None, model_cap=400)
    assert "maxModelCalls: 25, maxSteps: 25" in configs[0]


def test_without_a_cap_nothing_is_written_into_the_agent(tmp_path):
    repo = repo_with(tmp_path, PRIVATE)
    configs = []
    go(repo, URL, None, ENV, engines=engines([], configs=configs), reach=lambda u, h: None)
    assert "maxModelCalls" not in configs[0]


def test_plan_notes_print_under_the_header_and_the_plan_goes_into_report_json(tmp_path, monkeypatch):
    p = fake_plan("surface", notes=["Snare did not recognise what to attack in: 'x'. Using the change instead."])
    with sample_app(monkeypatch) as url:
        result, out, _ = go(tmp_path, url, p, SAMPLE_ENV, verbose=False)
    lines = out.splitlines()
    assert lines[0].startswith("SNARE") and lines[1].startswith("Snare did not recognise")
    data = json.loads((tmp_path / ".snare" / "report" / "report.json").read_text())
    assert data["plan"]["id"] == p.plan_id and data["plan"]["request"] == "try it" and data["schemaVersion"] == "snare-report-1"


def test_report_json_has_no_plan_when_snare_attack_ran(tmp_path):
    repo = repo_with(tmp_path, PRIVATE)
    go(repo, URL, None, ENV, engines=engines([]), reach=lambda u, h: None)
    assert "plan" not in json.loads((repo / ".snare" / "report" / "report.json").read_text())


def test_snare_check_deep_gives_the_persons_sentence_to_the_ai_attackers_instructions(tmp_path, monkeypatch):
    import subprocess

    from engine_fakes import FakeDocker, fake_engine

    from snare_scanner.check import run_check
    from snare_scanner.lanes.scanners import pentest

    monkeypatch.setattr(pentest, "CALL", FakeDocker())
    tools, seen = fake_engine(), []
    inner = tools["runner"]

    def runner(inv, workdir, *rest):
        seen.append((workdir / pentest.INSTRUCTIONS).read_text())
        return inner(inv, workdir, *rest)

    env = {"SNARE_MODEL_PROVIDER": "anthropic", "ANTHROPIC_API_KEY": "sk-ant-test-123456",
           "SNARE_ATTACKER_INPUT_USD_PER_MTOK": "3", "SNARE_ATTACKER_OUTPUT_USD_PER_MTOK": "15"}  # sample prices
    out, err = io.StringIO(), io.StringIO()
    sentence = "can account B read account A's invoices"
    with sample_app(monkeypatch) as url:
        run_check(tmp_path, url, sentence, deep=True, yes=True, env=env, out=out, err=err, tools={**tools, "runner": runner})
    assert len(seen) == 1, err.getvalue() + out.getvalue()
    assert f"## What the person asked for\n- {sentence}\n" in seen[0]
