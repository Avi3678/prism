import json
import os
import sys
import time
from pathlib import Path
from types import SimpleNamespace

import pytest

from prism_scanner.findings import Finding, Location
from prism_scanner.lanes.manifest import Manifest
from prism_scanner.lanes.scope import Caps
from prism_scanner.lanes.tool import Invocation, LaneContext, Parsed, ToolRun, base_env, older, run, run_lane

pytestmark = pytest.mark.skipif(sys.platform == "win32", reason="fake tools are POSIX scripts")
MANIFEST = Manifest("fake", "scanner", "fake-tool", "MIT", keyless=True, max_rate=None, needs_host_consent=False, touches="repo",
                    line="attackers_blocked", install="brew install fake-tool")


def tool(bindir: Path, name: str, body: str) -> None:
    bindir.mkdir(parents=True, exist_ok=True)
    p = bindir / name
    p.write_text(f"#!{sys.executable}\nimport json, os, subprocess, sys, time\n{body}\n")
    p.chmod(0o755)


@pytest.fixture
def bindir(tmp_path, monkeypatch):
    d = tmp_path / "bin"
    d.mkdir()
    monkeypatch.setenv("PATH", f"{d}{os.pathsep}{os.environ['PATH']}")
    return d


def ctx(tmp_path, **caps):
    wd = tmp_path / "work"
    wd.mkdir(exist_ok=True)
    return LaneContext(repo=tmp_path, url="http://localhost:3000", workdir=wd, caps=Caps(**caps), secrets=["pw-aaaaaa"])


def finding(i, severity="high"):
    return Finding(fingerprint=f"fp{i}", lane="basics", kind="secret", title=f"thing {i}", impact="", severity=severity, proven=False,
                   proof_level=None, proofs=[], locations=[Location(file=f"f{i}.txt", line=1)], fix="")


def module(argv, parse=lambda text, c: Parsed([]), **extra):
    return SimpleNamespace(MANIFEST=MANIFEST, prepare=lambda c: Invocation(argv, **extra), parse=parse)


def test_the_tool_gets_no_secret_from_the_environment(tmp_path, bindir, monkeypatch):
    monkeypatch.setenv("PRISM_A_PASSWORD", "pw-aaaaaa")
    monkeypatch.setenv("ANTHROPIC_API_KEY", "sk-ant-test")
    monkeypatch.setenv("PRISM_HEADER", "x-vercel-protection-bypass: tok123")
    tool(bindir, "fake-tool", "print(json.dumps(dict(os.environ)))")
    r = run(Invocation(["fake-tool"]), ctx(tmp_path).workdir, 10, 1_000_000)
    seen = json.loads(r.output.read_text())
    assert r.code == 0 and "PATH" in seen and seen["NO_COLOR"] == "1"
    assert not any(k.startswith("PRISM_") or k.endswith("_API_KEY") for k in seen)
    assert set(base_env({"X": "1"}, ("DOCKER_HOST",))) <= {"PATH", "HOME", "TMPDIR", "TEMP", "TMP", "SYSTEMROOT", "NO_COLOR", "X", "DOCKER_HOST"}


def test_a_tool_that_writes_past_the_cap_is_stopped_and_nothing_is_read(tmp_path, bindir):
    tool(bindir, "fake-tool", "chunk = 'x' * 65536\nwhile True:\n    sys.stdout.write(chunk); sys.stdout.flush()")
    started = time.monotonic()
    r = run(Invocation(["fake-tool"]), ctx(tmp_path).workdir, 30, 1_000_000)
    assert r.over_cap and r.code is None and time.monotonic() - started < 10
    lane = run_lane(module(["fake-tool"]), ctx(tmp_path, output_mb=1))
    assert lane.state == "not_checked" and "wrote more than 1 MB of results (output_mb)" in lane.reason


def test_a_hung_tool_and_its_children_are_killed_at_the_timeout(tmp_path, bindir):
    tool(bindir, "fake-tool", "c = subprocess.Popen([sys.executable, '-c', 'import time; time.sleep(60)'])\n"
                              "open('child.pid', 'w').write(str(c.pid))\ntime.sleep(60)")
    wd = ctx(tmp_path).workdir
    r = run(Invocation(["fake-tool"]), wd, 1, 1_000_000)
    assert r.timed_out and r.code is None
    pid = int((wd / "child.pid").read_text())
    time.sleep(0.5)
    with pytest.raises(ProcessLookupError):
        os.kill(pid, 0)


def test_the_cleanup_command_runs_after_a_timeout(tmp_path, bindir):
    tool(bindir, "fake-tool", "time.sleep(60)")
    tool(bindir, "fake-cleanup", "open(sys.argv[1], 'w').write('cleaned')")
    marker = tmp_path / "cleaned.txt"
    run(Invocation(["fake-tool"], cleanup=["fake-cleanup", str(marker)]), ctx(tmp_path).workdir, 1, 1_000_000)
    assert marker.read_text() == "cleaned"


def test_ctrl_c_kills_the_tool_before_it_goes_on(tmp_path, bindir, monkeypatch):
    tool(bindir, "fake-tool", "open('me.pid', 'w').write(str(os.getpid()))\ntime.sleep(60)")
    wd = ctx(tmp_path).workdir
    real_sleep, calls = time.sleep, []

    def interrupt(s):
        calls.append(s)
        if len(calls) > 5:
            raise KeyboardInterrupt
        real_sleep(s)

    monkeypatch.setattr("prism_scanner.lanes.tool.time.sleep", interrupt)
    with pytest.raises(KeyboardInterrupt):
        run(Invocation(["fake-tool"]), wd, 30, 1_000_000)
    real_sleep(0.5)
    with pytest.raises(ProcessLookupError):
        os.kill(int((wd / "me.pid").read_text()), 0)


def test_a_missing_tool_is_not_checked_with_the_install_hint(tmp_path):
    lane = run_lane(module(["fake-tool"]), ctx(tmp_path), which=lambda name: None)
    assert lane.state == "not_checked" and lane.reason == (
        "fake-tool is not installed, so this lane did not run. Install it yourself: brew install fake-tool. Prism can fetch some tools as pinned, checksum-checked releases after you agree (prism init --tools), and never bundles any.")


def test_an_old_version_is_not_checked_with_the_upgrade_hint(tmp_path, bindir):
    tool(bindir, "fake-tool", "print('[]')")
    mod = module(["fake-tool"])
    mod.MANIFEST = Manifest(**{**MANIFEST.__dict__, "min_version": "8.19.0"})
    mod.VERSION_ARGS = ["version"]
    lane = run_lane(mod, ctx(tmp_path), probe=lambda binary, args: "8.18.2")
    assert lane.state == "not_checked" and "Prism needs fake-tool 8.19.0 or newer for this lane (this is 8.18.2)" in lane.reason
    assert older("8.18.2", "8.19.0") and not older("8.30.1", "8.19.0") and not older("10.0.0", "8.19.0")


def test_an_error_exit_names_the_code_and_masks_the_tools_last_words(tmp_path, bindir):
    tool(bindir, "fake-tool", "sys.stderr.write('error: rejected pw-aaaaaa\\n'); sys.exit(127)")
    lane = run_lane(module(["fake-tool"]), ctx(tmp_path))
    assert lane.state == "not_checked" and lane.reason == "fake-tool stopped with exit code 127: error: rejected ****."


def test_an_exit_code_that_means_nothing_to_scan_is_a_finished_lane_with_a_note(tmp_path, bindir):
    tool(bindir, "fake-tool", "sys.exit(128)")
    mod = module(["fake-tool"], nothing_codes=(128,))
    mod.NOTHING = "fake-tool found nothing to scan."
    lane = run_lane(mod, ctx(tmp_path))
    assert lane.state == "ran" and lane.note == "fake-tool found nothing to scan." and lane.findings == []


def test_a_parser_that_breaks_is_not_checked_never_a_clean_scan(tmp_path, bindir):
    tool(bindir, "fake-tool", "print('{not json')")
    lane = run_lane(module(["fake-tool"], parse=lambda text, c: Parsed(json.loads(text))), ctx(tmp_path))
    assert lane.state == "not_checked" and "Prism could not read fake-tool's output (JSONDecodeError)" in lane.reason


def test_findings_past_the_cap_are_cut_after_sorting_so_the_worst_stays(tmp_path, bindir):
    tool(bindir, "fake-tool", "print('ok')")
    fs = [finding(i) for i in range(5)] + [finding(9, "critical")]
    lane = run_lane(module(["fake-tool"], parse=lambda text, c: Parsed(fs, dropped=2, note="n")), ctx(tmp_path, findings_per_lane=2))
    assert lane.state == "ran" and lane.more == 4 and lane.dropped == 2 and lane.note == "n"
    assert lane.findings[0].severity == "critical" and all(f.confirmed == "tool-reported" for f in lane.findings)


def test_the_timeout_comes_from_the_scope_caps(tmp_path):
    seen = {}

    def fake_runner(inv, workdir, timeout_s, max_bytes, which):
        seen.update(timeout=timeout_s, max_bytes=max_bytes)
        return ToolRun(code=None, output=None, timed_out=True)

    lane = run_lane(module(["fake-tool"]), ctx(tmp_path, minutes_per_lane=3, output_mb=7), runner=fake_runner, which=lambda n: "/bin/" + n)
    assert seen == {"timeout": 180, "max_bytes": 7_000_000}
    assert lane.reason == "fake-tool did not finish within 3 minutes (minutes_per_lane), so it was stopped. Raise the cap in prism.scope.toml (up to 15) or scan less."



def test_a_tool_that_ran_but_did_not_really_test_is_not_checked_and_keeps_its_findings(tmp_path, bindir):
    tool(bindir, "fake-tool", "print('x')")
    mod = module(["fake-tool"], parse=lambda text, c: Parsed([finding(1)], problem="Only 1 of 4 prompts got an answer (pw-aaaaaa)."))
    r = run_lane(mod, ctx(tmp_path))
    assert r.state == "not_checked" and r.reason == "Only 1 of 4 prompts got an answer (****)." and [f.title for f in r.findings] == ["thing 1"]


def test_a_confirm_hook_marks_the_findings_prism_saw_itself_as_observed(tmp_path):
    def confirm(parsed, c):
        parsed.observed.add("fp1")
        return parsed

    def runner(inv, workdir, timeout_s, max_bytes, which):
        (workdir / "stdout.out").write_text("")
        return ToolRun(0, workdir / "stdout.out")

    parse = lambda text, c: Parsed([finding(1), finding(2)])
    seen = run_lane(SimpleNamespace(**vars(module(["fake-tool"], parse)), confirm=confirm), ctx(tmp_path), runner=runner, which=lambda n: "/bin/fake-tool")
    assert sorted((f.fingerprint, f.confirmed) for f in seen.findings) == [("fp1", "observed"), ("fp2", "tool-reported")]
    plain = run_lane(module(["fake-tool"], parse), ctx(tmp_path), runner=runner, which=lambda n: "/bin/fake-tool")
    assert {f.confirmed for f in plain.findings} == {"tool-reported"}


def test_a_lane_may_set_its_own_time_cap_and_timeout_hint(tmp_path):
    asked = []

    def runner(inv, workdir, timeout_s, max_bytes, which):
        asked.append(timeout_s)
        return ToolRun(None, None, timed_out=True)

    mod = SimpleNamespace(**vars(module(["fake-tool"])), minutes=lambda c: 42, TIMEOUT_HINT="Raise minutes under [fake].")
    r = run_lane(mod, ctx(tmp_path), runner=runner, which=lambda n: "/bin/fake-tool")
    assert asked == [42 * 60] and r.state == "not_checked"
    assert r.reason == "fake-tool did not finish within 42 minutes, so it was stopped. Raise minutes under [fake]."


def test_a_callable_cleanup_runs_after_a_timeout(tmp_path, bindir):
    tool(bindir, "fake-tool", "time.sleep(30)")
    cleaned = []
    started = time.monotonic()
    r = run(Invocation(["fake-tool"], cleanup=lambda: cleaned.append(True)), ctx(tmp_path).workdir, 0.5, 1_000_000)
    assert r.timed_out and cleaned == [True] and time.monotonic() - started < 10


def test_a_lane_s_seeds_reach_its_result_only_when_it_ran(tmp_path):
    import types
    mod = types.SimpleNamespace(MANIFEST=Manifest("seedy", "scanner", "seedy", "MIT", keyless=True, max_rate=None, needs_host_consent=False,
                                                  touches="url", line="attackers_blocked", install="x"),
                                prepare=lambda ctx: Invocation(["seedy"]), parse=lambda text, ctx: Parsed([], seeds=["/a", "/b"]))

    def runner(inv, wd, t, m, which):
        (wd / "stdout.out").write_text("")
        return ToolRun(0, wd / "stdout.out")
    ctx = LaneContext(repo=tmp_path, url="http://localhost:3000", workdir=tmp_path, caps=Caps())
    assert run_lane(mod, ctx, runner=runner, which=lambda n: "/usr/bin/seedy").seeds == ["/a", "/b"]
    failed = lambda inv, wd, t, m, which: ToolRun(1, None, stderr="boom")
    assert run_lane(mod, ctx, runner=failed, which=lambda n: "/usr/bin/seedy").seeds == []
