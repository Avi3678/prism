import io
import json
import os

import pytest

from snare_scanner import local
from snare_scanner.traps import alerts

NOW = 1_800_000_000_000
H = 3_600_000


def event(trap_id="cb-internal", level="bait", kind="callback_credential", t=NOW - H, path="/api/internal/v2/sync", ua="curl/8", ip="203.0.113.7",
          tags=("callback",), uid=None, schema="snare-alert-1", **extra):
    return {"class_uid": 2004, "time": t, "severity": "Medium", "message": "x", "finding_info": {"uid": uid or f"{trap_id}-{t}", "types": [kind]},
            "src_endpoint": {"ip": ip}, "http_request": {"http_method": "GET", "url": {"path": path}, "user_agent": ua},
            "unmapped": {"snare": {"schema": schema, "trap_id": trap_id, "level": level, "tags": list(tags), "app": "notes", "version": 1, **extra}}}


def write(repo, events, name="alerts.jsonl"):
    (repo / ".snare").mkdir(exist_ok=True)
    (repo / ".snare" / name).write_text("\n".join(e if isinstance(e, str) else json.dumps(e) for e in events) + "\n")


def call(repo, *argv, polls=None, sleeper=None):
    out, err = io.StringIO(), io.StringIO()
    deps = {"now": lambda: NOW}
    if polls is not None:
        deps.update(polls=polls, sleep=sleeper or (lambda s: None))
    code = local.main(["traps", "alerts", "--dir", str(repo), *argv], env={}, out=out, err=err, traps=deps)
    return code, out.getvalue(), err.getvalue()


def test_parse_since_units_dates_and_bad_text():
    assert alerts.parse_since("30m", NOW) == NOW - 30 * 60_000
    assert alerts.parse_since("24h", NOW) == NOW - 24 * H
    assert alerts.parse_since("7d", NOW) == NOW - 7 * 24 * H
    assert alerts.parse_since("2026-12-07", NOW) == 1_796_601_600_000
    assert alerts.parse_since("2026-12-07T10:00:00+00:00", NOW) == 1_796_637_600_000
    for bad in ("", "1; rm", "5w", "1000d", "yesterday", "-3h"):
        with pytest.raises(ValueError):
            alerts.parse_since(bad, NOW)


def test_clean_strips_controls_and_caps():
    assert alerts.clean("a\x1b[31mb\x00c d") == "a[31mbcd"
    assert len(alerts.clean("x" * 500)) == 200 and alerts.clean(None) == ""


def test_filters_by_level_and_trap_and_window_newest_first(tmp_path):
    write(tmp_path, [event(t=NOW - 3 * H, level="probe", trap_id="a"), event(t=NOW - 2 * H, level="bait", trap_id="b"), event(t=NOW - H, level="credential", trap_id="b"),
                     event(t=NOW - 30 * H, level="bait", trap_id="old")])
    rows = alerts.read(tmp_path, since_ms=NOW - 24 * H)
    assert [r["trap_id"] for r in rows] == ["b", "b", "a"] and rows[0]["level"] == "credential"
    assert [r["level"] for r in alerts.read(tmp_path, since_ms=0, level="bait")] == ["bait", "bait"]
    assert [r["trap_id"] for r in alerts.read(tmp_path, since_ms=0, trap="a")] == ["a"]


def test_lines_that_are_not_json_or_not_snare_alert_1_are_skipped_and_the_rotated_file_is_read(tmp_path):
    write(tmp_path, ["not json", event(schema="other"), "[1]", event(trap_id="keep")])
    write(tmp_path, [event(trap_id="rotated", t=NOW - 2 * H)], "alerts.jsonl.1")
    assert [r["trap_id"] for r in alerts.read(tmp_path, since_ms=0)] == ["keep", "rotated"]


def test_drill_events_are_included_and_labelled(tmp_path):
    write(tmp_path, [event(trap_id="log-one")])
    (tmp_path / ".snare" / "drill.json").write_text(json.dumps({"events": [event(trap_id="drilled", t=NOW - 2 * H)]}))
    got = {r["trap_id"]: r["source"] for r in alerts.read(tmp_path, since_ms=0)}
    assert got == {"log-one": "log", "drilled": "drill"}


def test_a_control_character_in_the_path_never_reaches_the_output_and_a_long_ua_is_capped(tmp_path):
    write(tmp_path, [event(path="/x\x1b[31mred\x1b[0m", ua="U" * 500, tags=("t\x1b[2J",))])
    code, out, _ = call(tmp_path)
    assert code == 2 and "\x1b" not in out and "/x[31mred[0m" in out
    rows = alerts.read(tmp_path, since_ms=0)
    assert len(rows[0]["ua"]) == 200 and rows[0]["tags"] == ["t[2J"]
    code, out, _ = call(tmp_path, "--json")
    assert "\x1b" not in out and "\\u001b" not in out and len(json.loads(out)["alerts"][0]["ua"]) == 200


def test_file_outside_the_repo_or_a_link_is_refused_with_exit_1(tmp_path):
    repo = tmp_path / "repo"
    repo.mkdir()
    write(repo, [event()])
    (tmp_path / "outside.jsonl").write_text(json.dumps(event()))
    assert call(repo, "--file", "../outside.jsonl")[0] == 1
    (repo / "link.jsonl").symlink_to(repo / ".snare" / "alerts.jsonl")
    code, _, err = call(repo, "--file", "link.jsonl")
    assert code == 1 and "link" in err
    assert call(repo, "--file", ".snare/alerts.jsonl")[0] == 2


def test_exit_codes_zero_for_probe_only_two_for_bait_or_credential_one_for_bad_input(tmp_path):
    write(tmp_path, [event(level="probe", trap_id="p")])
    assert call(tmp_path)[0] == 0
    write(tmp_path, [event(level="probe", trap_id="p"), event(level="bait", trap_id="b")])
    assert call(tmp_path)[0] == 2
    assert call(tmp_path, "--level", "probe")[0] == 0
    assert call(tmp_path, "--since", "1; rm")[0] == 1
    assert call(tmp_path, "--trap", "Bad Id")[0] == 1


def test_a_missing_log_says_how_to_make_one_and_exits_0(tmp_path):
    code, out, _ = call(tmp_path)
    assert code == 0 and out.strip() == ("No alert log found at .snare/alerts.jsonl. Set SNARE_TRAPS_LOG=.snare/alerts.jsonl in your local "
                                         "environment, or run snare drill.")


def test_json_shape_and_plain_lines_per_kind(tmp_path):
    write(tmp_path, [event(), event(trap_id="ci-main", kind="ci_canary", level="credential", tags=("ci",), t=NOW - 2 * H, workflow=".github/workflows/ci.yml"),
                     event(trap_id="beacon", kind="clone_beacon", ip=None, ua="", tags=("clone",), t=NOW - 3 * H, clone_host="clone.example.net")])
    code, out, _ = call(tmp_path, "--json")
    data = json.loads(out)
    assert code == 2 and data["count"] == 3 and data["log"] == ".snare/alerts.jsonl"
    r = data["alerts"][0]
    assert set(r) >= {"time", "level", "kind", "trap_id", "message", "method", "path", "ip", "ua", "tags", "source"} and "uid" not in r
    _, text, _ = call(tmp_path)
    assert "someone used the CI canary from .github/workflows/ci.yml" in text
    assert "from an unknown address" in text and "on clone.example.net" in text and "[callback]" in text


def test_follow_prints_new_alerts_and_stops(tmp_path):
    write(tmp_path, [event(level="probe", trap_id="first")])
    added = []

    def sleeper(_s):
        if not added:
            added.append(1)
            write(tmp_path, [event(level="probe", trap_id="first"), event(level="bait", trap_id="second", t=NOW - 10)])

    code, out, _ = call(tmp_path, "--follow", polls=2, sleeper=sleeper)
    assert code == 2 and out.count("first") == 1 and "second" in out


def test_the_log_file_written_by_the_python_runtime_is_readable(tmp_path):
    import importlib.util
    from pathlib import Path
    spec = importlib.util.spec_from_file_location("rt_alerts", Path(__file__).resolve().parents[2] / "runtime" / "python" / "snare_traps.py")
    rt = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(rt)
    plan = json.loads((Path(__file__).resolve().parents[2] / "runtime" / "fixtures" / "plan-2.json").read_text())
    (tmp_path / ".snare").mkdir()
    log = tmp_path / ".snare" / "alerts.jsonl"
    t = rt.Traps(plan, env={"SNARE_TRAPS_SECRET": "s" * 40, "SNARE_TRAPS_LOG": str(log)}, out=lambda l: None)
    t.inspect("GET", "/api/internal/v2/sync", {"user-agent": "curl/8"}, ip="203.0.113.7")
    rows = alerts.read(tmp_path, since_ms=0)
    assert rows and rows[0]["trap_id"] == "cb-internal" and rows[0]["tags"] == ["callback"] and os.stat(log).st_mode & 0o777 == 0o600
