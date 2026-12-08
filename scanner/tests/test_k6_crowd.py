import os
import json
import shutil
import subprocess

import pytest

from crowd_fakes import Sample, accounts, pages
from snare_scanner import crowd, crowd_session
from snare_scanner.engines import k6_crowd, k6_local

NO_K6 = "k6 is not on PATH: install the unmodified k6 binary (on a Mac: brew install k6) to run this test"
URL = "http://localhost:3000"


def test_regular_users_walk_only_safe_saved_pages_of_the_app():
    saved = [{"url": f"{URL}/", "status": 200}, {"url": f"{URL}/invoices/4821", "status": 200}, {"url": f"{URL}/old", "status": 404},
             {"url": f"{URL}/logout", "status": 302}, {"url": f"{URL}/settings/password-reset", "status": 200},
             {"url": "http://other.test/", "status": 200}, {"url": f"{URL}/moved", "status": 302}, {"url": f"{URL}/broken", "status": 0}]
    assert k6_crowd.crowd_pages(saved, URL) == [{"url": f"{URL}/", "status": 200}, {"url": f"{URL}/invoices/4821", "status": 200},
                                                {"url": f"{URL}/moved", "status": 302}]


def test_the_config_ramps_to_the_regular_users_and_passes_the_caps_check():
    plan = crowd.make_plan("7f3a9c01", 20, 2)
    cfg = k6_crowd.crowd_config(plan, 5000, 0.05)
    s = cfg["scenarios"]["regular"]
    assert s["executor"] == "ramping-vus" and s["exec"] == "regular" and s["tags"] == {"actor": "regular"}
    assert s["stages"] == [{"duration": "40s", "target": 19}, {"duration": "70s", "target": 19}, {"duration": "10s", "target": 0}]
    assert cfg["thresholds"]["http_req_failed{actor:regular}"][0] == {"threshold": "rate<0.05", "abortOnFail": True, "delayAbortEval": "10s"}
    assert cfg["thresholds"]["http_req_duration{actor:regular}"][0]["threshold"] == "p(95)<5000"
    k6_local.assert_within_caps(cfg)


def test_the_project_keeps_sessions_in_a_private_file_and_none_in_the_script(tmp_path):
    plan = crowd.make_plan("7f3a9c01", 3, 1)
    k6_crowd.write_project(tmp_path, plan, [{"url": f"{URL}/", "status": 200}], ["session=abcdefgh1", "session=abcdefgh2"],
                           {"X-Snare-Test": "true"}, 5000, 0.05)
    data = json.loads((tmp_path / "crowd-plan.json").read_text())
    assert (tmp_path / "crowd-plan.json").stat().st_mode & 0o777 == 0o600
    assert data["seed"] == int("7f3a9c01", 16) and data["sessions"] == ["session=abcdefgh1", "session=abcdefgh2"]
    script = (tmp_path / "crowd.js").read_text()
    assert "abcdefgh" not in script and "export function regular()" in script and "randomSeed(PLAN.seed" in script
    assert "actor: 'regular'" in script and "redirects: 0" in script
    assert json.loads((tmp_path / "k6.json").read_text())["scenarios"]["regular"]["stages"][1]["target"] == 2


@pytest.mark.skipif(shutil.which("k6") is None, reason=NO_K6)
def test_real_k6_runs_the_crowd_script_against_the_sample_and_tags_every_sample(tmp_path, monkeypatch):
    with Sample(monkeypatch=monkeypatch) as app:
        plan = crowd.CrowdPlan("0000beef", 3, 1, 1, 12, 0, crowd.BEHAVIOURS, 5, 10, 5)
        sessions = [crowd_session.sign_in("A", accounts(app.url)["A"], app.url, {})[0].header() for _ in range(2)]
        k6_crowd.write_project(tmp_path, plan, pages(app.url), sessions, {"X-Snare-Test": "true"}, 5000, 0.05)
        subprocess.run(k6_local.k6_argv(shutil.which("k6"), tmp_path), cwd=tmp_path, timeout=120, check=False,
                       env=k6_local.k6_env({"PATH": os.environ.get("PATH", ""), "HOME": str(tmp_path)}))
    from snare_scanner.engines.k6_points import summarize
    s = summarize(tmp_path / "points.json.gz", None, 50_000_000)
    assert s.all.requests > 0 and s.all.failed == 0 and s.users and all(u["failed"] == 0 for u in s.users.values())
