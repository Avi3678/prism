import json
from pathlib import Path

from e2e_fakes import make_report

from prism_scanner.engines import e2e

REPORT = json.loads((Path(__file__).parent / "fixtures" / "e2e_report.json").read_text())


def test_verdicts_come_from_the_real_report_shape():
    assert e2e.parse_e2e_report(REPORT) == ("pass", None)
    out, why = e2e.parse_e2e_report(make_report(setup_status="failed"))
    assert out == "needs_look" and "sign in" in why
    assert e2e.parse_e2e_report(make_report(check_status="failed"))[0] == "needs_look"
    assert e2e.parse_e2e_report({"tests": [{"title": "check", "status": "passed"}]})[0] == "needs_look"
    assert e2e.parse_e2e_report({})[0] == "needs_look"


def test_steps_carry_their_time_in_the_video_and_masked_events():
    steps = e2e.run_steps(REPORT)
    assert [s["at_ms"] for s in steps] == [0, 1000, 29000]
    assert steps[1]["api"] == "agent.act" and steps[1]["status"] == "passed" and steps[1]["duration_ms"] == 28000
    assert 'tap link "Billing"' in steps[1]["events"]
    assert all("ana@client.com" not in e for s in steps for e in s["events"])


def test_the_video_is_found_under_the_output_folder_and_symlinks_are_refused(tmp_path):
    v = tmp_path / ".e2e" / "results" / "web" / "tests_check.e2e.ts__check" / "attempt-0" / "video"
    v.mkdir(parents=True)
    (v / "video.webm").write_bytes(b"webm")
    assert e2e.find_video(tmp_path, REPORT) == v / "video.webm"
    (v / "video.webm").unlink()
    (v / "video.webm").symlink_to("/etc/hosts")
    assert e2e.find_video(tmp_path, REPORT) is None


def test_videos_are_recorded():
    import tempfile
    with tempfile.TemporaryDirectory() as d:
        e2e.write_project(Path(d), "https://app.example.com", {"A": {"sign_in_url": "https://app.example.com/login", "username": "a", "password": "pw-aaaaaa"}},
                          "openrouter", {"id": "c1", "sentence": "x", "kind": "access", "users": None}, {})
        assert "video: 'on'" in (Path(d) / "e2e.config.ts").read_text()


def test_a_password_in_a_step_label_or_event_is_masked():
    rep = make_report(steps=[{"index": 0, "api": "agent.act", "label": "sign in with the username a and the password pw-aaaaaa", "status": "passed",
                              "startedAt": "2026-11-12T10:00:00.000Z", "durationMs": 1, "events": [{"kind": "engine", "detail": "fill pw-aaaaaa"}]}])
    blob = json.dumps(e2e.run_steps(rep, forbidden=["pw-aaaaaa"]))
    assert "pw-aaaaaa" not in blob and "****" in blob


def test_a_failed_sign_in_step_names_the_tool_s_own_login_for_an_agent_provider():
    from e2e_fakes import make_report
    from prism_scanner.engines import e2e
    for provider, login in (("claude-code", "claude auth login"), ("codex", "codex login")):
        out, why = e2e.parse_e2e_report(make_report(setup_status="failed"), provider)
        assert out == "needs_look" and login in why and "test account" in why
    assert "claude" not in e2e.parse_e2e_report(make_report(setup_status="failed"), "openrouter")[1]
    assert "claude" not in e2e.parse_e2e_report(make_report(setup_status="failed"))[1]


def _model_report(*steps):
    return {"run": {"results": [{"kind": "test", "titlePath": ["check"], "attempts": [{"steps": list(steps)}]},
                                {"kind": "setup", "titlePath": ["sign in as A"], "attempts": [{"steps": [{"api": "agent.act", "events": [{"kind": "model"}]}]}]}]}}


def test_model_calls_counts_every_test_and_step():
    r = _model_report({"api": "agent.act", "events": [{"kind": "model"}, {"kind": "model"}, {"kind": "click"}]}, {"api": "expect", "events": []})
    assert e2e.model_calls(r) == 3


def test_model_calls_of_unreadable_report_is_none():
    assert e2e.model_calls({"error": "unreadable report"}) is None
    assert e2e.model_calls({}) == 0
