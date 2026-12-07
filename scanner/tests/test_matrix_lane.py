"""The matrix lane and `prism matrix`: the lane result, the report.json contract key and the exit codes."""
import io
import json
from types import SimpleNamespace

from matrix_fixtures import app
from test_matrix import repo_with, routes

from prism_scanner import matrix_cli
from prism_scanner.lanes.probes import matrix as lane_mod
from prism_scanner.lanes import registry


def test_the_lane_is_registered_and_its_proven_findings_hold_the_verdict(tmp_path):
    assert "matrix" in registry.names() and not registry.registry_problems()
    repo = repo_with(tmp_path, True)
    with app("flawed") as (url, state):
        result, done = lane_mod.lane(repo, url, [], env={}, routes=routes(), sessions=state.sessions_for(), sleep=lambda s: None)
    assert result.state == "ran" and result.findings and all(f.line == "attackers_blocked" for f in result.findings)
    assert set(done.contract()) == {"routes", "public", "public_changed"}


def test_the_fixed_app_lane_has_no_finding(tmp_path):
    repo = repo_with(tmp_path, True)
    with app("fixed") as (url, state):
        result, _ = lane_mod.lane(repo, url, [], env={}, routes=routes(), sessions=state.sessions_for(), sleep=lambda s: None)
    assert [f.title for f in result.findings if "contact" not in f.target] == []


def test_the_command_writes_the_matrix_into_an_existing_report_json(tmp_path):
    repo = repo_with(tmp_path, False)
    (repo / ".prism" / "report").mkdir()
    (repo / ".prism" / "report" / "report.json").write_text(json.dumps({"verdict": "x"}))
    with app("flawed") as (url, state):
        from prism_scanner import matrix as m
        done = m.run_matrix(repo, {}, url, routes=routes(), sessions=state.sessions_for(), sleep=lambda s: None)
    matrix_cli.save(repo, done, [])
    data = json.loads((repo / ".prism" / "report" / "report.json").read_text())
    assert data["verdict"] == "x" and set(data["matrix"]) == {"routes", "public", "public_changed"}
    assert all(set(r) >= {"method", "path", "source", "roles", "finding"} for r in data["matrix"]["routes"])
    assert (repo / ".prism" / "matrix.json").is_file()


def test_the_command_refuses_a_remote_address_and_sends_nothing(tmp_path):
    repo = repo_with(tmp_path, False)
    out, err = io.StringIO(), io.StringIO()
    code = matrix_cli.run(SimpleNamespace(url="http://example.com", json=False, allow_remote=False), repo, {}, out, err)
    assert code == 2 and "Nothing was sent" in err.getvalue()


def test_a_proven_matrix_finding_fails_the_attackers_line_under_the_default_policy():
    from prism_scanner.lanes import registry, verdict
    from prism_scanner.lanes.policy import Policy
    from prism_scanner.lanes.shape import LaneFinding
    f = LaneFinding("f-matrix1", "matrix", "attackers_blocked", "high", "account B can read account A's note", "GET /api/notes/:id",
                    "B got A's note", "observed", "check ownership", "fp1")
    assert verdict._fails(f, Policy(), registry.groups())
