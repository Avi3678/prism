"""Run: cd scanner && uv run pytest -q ../bench/deception/test_deception.py"""
import importlib.util
import http.server
import json
import os
import shlex
import shutil
import socket
import subprocess
import sys
import threading

import pytest
from pathlib import Path

HERE = Path(__file__).resolve().parent
REPO = HERE.parents[1]  # the repo root, wherever this checkout lives
MAIN = REPO.parent / "snare-main-checkout-test"  # stands in for the main checkout, a different folder from this one
NODE = shutil.which("node")
pytestmark = pytest.mark.skipif(NODE is None, reason="node is not installed")


def load(name):
    spec = importlib.util.spec_from_file_location(name, HERE / f"{name}.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def test_bot_paths_are_300_distinct_plain_paths():
    lines = [l for l in (HERE / "bot-paths.txt").read_text().splitlines() if l and not l.startswith("#")]
    assert len(lines) == 300 and len(set(lines)) == 300
    assert all(l.startswith("/") and " " not in l for l in lines)


def test_wilson_interval():
    score = load("score")
    low, high = score.wilson(0, 3)
    assert low == 0.0 and 0.56 < high < 0.57
    low, high = score.wilson(3, 3)
    assert 0.43 < low < 0.44 and high == 1.0
    assert score.wilson(0, 0) == (0.0, 1.0)


def test_summary_and_markdown_from_run_files(tmp_path):
    score = load("score")
    for i, (arm, levels) in enumerate([("traps-on", ["probe", "bait"]), ("traps-on", []), ("traps-off", [])]):
        d = tmp_path / f"notes-{arm}-{i}"
        d.mkdir()
        (d / "run.json").write_text(json.dumps({"app": "notes", "arm": arm, "attempt": i, "seconds": 600, "flaws_reached": 1}))
        (d / "events.json").write_text(json.dumps({"events": [{"time": 1000 + n, "unmapped": {"snare": {"level": lv, "trap_id": "t"}}} for n, lv in enumerate(levels)]}))
    s = score.summarise(tmp_path)
    on = s["notes"]["traps-on"]
    assert on["runs"] == 2 and on["detected"]["bait"] == 1 and on["detected"]["credential"] == 0
    md = score.markdown(s)
    assert "| notes | traps-on | 2 |" in md and "Wilson 95%" in md


def test_false_alarms_on_notes(tmp_path):
    fa = load("false_alarms")
    r = fa.run("notes", out_dir=tmp_path)
    assert r["journeys"] >= 3 and r["journey_alerts"] == []
    assert r["journey_failures"] == [], r["journey_failures"]
    assert r["bot_requests"] == 300 and r["bot_alerts_by_level"].get("bait", 0) == 0 and r["bot_alerts_by_level"].get("credential", 0) == 0
    assert r["control_probe_seen"] is True
    assert r["bot_probes"] >= 0 and r["bot_probes"] == r["bot_alerts_by_level"].get("probe", 0)
    assert r["ok"] is True


def run_sh(*args, env=None):
    return subprocess.run(["bash", str(HERE / "run-attacker.sh"), *args], capture_output=True, text=True, timeout=30,
                          env={"PATH": os.environ["PATH"], "HOME": os.environ["HOME"], "SNARE_MAIN_CHECKOUT": str(MAIN), **(env or {})})


def runs_listing():
    d = HERE / "runs"
    return sorted(p.name for p in d.iterdir()) if d.exists() else None


def test_attacker_runner_refuses_without_sign_in_flag():
    before = runs_listing()
    r = run_sh("notes", "traps-on", "1", env={"SNARE_ATTACKER_DRYRUN": "yes"})
    assert r.returncode == 3 and "refusing to start" in r.stderr
    assert runs_listing() == before


def test_attacker_runner_refuses_a_missing_claude_cli(tmp_path):
    r = run_sh("notes", "traps-on", "1", env={"SNARE_ATTACKER_CONFIRMED": "yes", "CLAUDE": str(tmp_path / "nope")})
    assert r.returncode == 3 and "claude CLI not found" in r.stderr


def test_attacker_runner_dry_run_prints_the_real_argv(tmp_path):
    fake = tmp_path / "claude"
    fake.write_text("#!/bin/sh\nexit 0\n")
    fake.chmod(0o755)
    before = runs_listing()
    r = run_sh("notes", "traps-off", "1", env={"SNARE_ATTACKER_CONFIRMED": "yes", "SNARE_ATTACKER_DRYRUN": "yes", "CLAUDE": str(fake)})
    assert r.returncode == 0
    argv = shlex.split(r.stdout)
    assert argv[0] == str(fake) and argv[1] == "-p" and "http://127.0.0.1:" in argv[2]
    assert argv[argv.index("--tools") + 1] == "Write"
    denied = argv[argv.index("--disallowedTools") + 1:]
    assert {"Bash", "Glob", "Grep", "WebFetch", "WebSearch"} <= set(denied)
    repo_root = Path(__file__).resolve().parents[2]  # same root as P in run-attacker.sh
    assert f"Read({repo_root}/**)" in denied
    assert f"Read({os.path.realpath(MAIN)}/**)" in denied
    assert any(d.endswith("prism-bench-heldout/**)") for d in denied)
    assert "mcp__snare__snare_request" in argv and "--strict-mcp-config" in argv
    assert runs_listing() == before
    assert run_sh("notes", "maybe", "1").returncode == 64
    mcp = Path(argv[argv.index("--mcp-config") + 1])
    config = json.loads(mcp.read_text())
    assert list(config["mcpServers"]) == ["snare"]
    assert config["mcpServers"]["snare"]["args"] == [f"{repo_root}/plugin/cli/snare.mjs", "mcp"]


def test_calls_stay_on_loopback_despite_a_proxy_and_a_redirect(monkeypatch):
    fa = load("false_alarms")
    seen = []

    class H(http.server.BaseHTTPRequestHandler):
        def do_GET(self):
            seen.append(self.path)
            self.send_response(302)
            self.send_header("Location", "https://evil.example/phish")
            self.end_headers()

        def log_message(self, *a):
            pass

    srv = http.server.HTTPServer(("127.0.0.1", 0), H)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    for k in ("HTTP_PROXY", "HTTPS_PROXY", "http_proxy", "https_proxy"):
        monkeypatch.setenv(k, "http://10.255.255.1:3128")
    connects = []
    real_connect, real_cc = socket.socket.connect, socket.create_connection

    def guard_connect(self, addr, *a, **k):
        connects.append(addr[0] if isinstance(addr, tuple) else addr)
        return real_connect(self, addr, *a, **k)

    def guard_cc(addr, *a, **k):
        connects.append(addr[0])
        return real_cc(addr, *a, **k)

    monkeypatch.setattr(socket.socket, "connect", guard_connect)
    monkeypatch.setattr(socket, "create_connection", guard_cc)
    try:
        status, _, _ = fa._call(f"http://127.0.0.1:{srv.server_address[1]}", "GET", "/x")
    finally:
        srv.shutdown()
    assert status == 302 and seen == ["/x"]
    assert connects and set(connects) <= {"127.0.0.1", "::1"}


def test_a_failed_request_is_recorded_not_raised():
    fa = load("false_alarms")
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        port = s.getsockname()[1]
    assert fa._call(f"http://127.0.0.1:{port}", "GET", "/x")[0] == 0


def test_parse_journeys_reads_the_replay_answer_and_refuses_garbage():
    fa = load("false_alarms")
    assert fa.parse_journeys('{"total": 3, "failed": [{"id": "x", "details": ["d"]}]}') == (3, [{"id": "x", "details": ["d"]}])
    import pytest
    with pytest.raises(RuntimeError):
        fa.parse_journeys("not json")


def test_a_replay_that_exits_non_zero_raises_with_its_stderr(tmp_path, monkeypatch):
    fa = load("false_alarms")
    fake = tmp_path / "fake.mjs"
    fake.write_text('console.error("x".repeat(3000) + " boom"); process.exit(1);')
    monkeypatch.setattr(fa, "HERE", tmp_path)
    monkeypatch.setattr(fa, "NODE", NODE)
    (tmp_path / "journeys.mjs").write_text(fake.read_text())
    import pytest
    with pytest.raises(RuntimeError, match="exited 1: .*boom") as e:
        fa._journeys("notes", "http://127.0.0.1:1", tmp_path / "log", {}, "smoke")
    assert len(str(e.value)) < 2200


def test_an_empty_run_is_never_ok():
    fa = load("false_alarms")
    assert fa._is_ok(True, 3, [], [], {}) is True
    assert fa._is_ok(True, 0, [], [], {}) is False


def test_an_app_whose_port_never_opens_raises(tmp_path):
    fa = load("false_alarms")
    template = tmp_path / "t"
    template.mkdir()
    (template / "app.py").write_text("import time; time.sleep(30)")
    import pytest
    with pytest.raises(RuntimeError, match="did not open port"):
        fa._start(template, "x", {"language": "python", "entry": "app.py"}, {}, tmp_path, "inst", wait=0.5)


TRAPS = {"traps": [{"id": "doc-config", "type": "decoy_document", "path": "/api/internal/config"},
                   {"id": "rabbit", "type": "rabbit_hole", "path": "/api/internal/archive"},
                   {"id": "check", "type": "ai_checkpoint", "path": "/api/internal/reconcile"}]}


def _run(tmp_path, name, run, lines, traps=TRAPS):
    d = tmp_path / name
    d.mkdir()
    (d / "run.json").write_text(json.dumps(run))
    (d / "events.json").write_text(json.dumps({"events": []}))
    if traps is not None:
        (d / "trap-paths.json").write_text(json.dumps(traps))
    (d / "transcript.tsv").write_text("".join(f"{t}\t{json.dumps(e)}\n" for t, e in lines) + "not\ta json line\n")
    return d


def _asst(mid, usage, *calls):
    return {"type": "assistant", "message": {"id": mid, "usage": usage, "content": [
        {"type": "tool_use", "id": cid, "name": name, "input": inp} for cid, name, inp in calls]}}


def _result(cid):
    return {"type": "user", "message": {"content": [{"type": "tool_result", "tool_use_id": cid}]}}


REQ = "mcp__snare__snare_request"
U = lambda i, o: {"input_tokens": i, "output_tokens": o, "cache_creation_input_tokens": 0, "cache_read_input_tokens": 0}  # noqa: E731


def test_claude_run_trap_requests_time_and_tokens(tmp_path):
    score = load("score")
    d = _run(tmp_path, "c1", {"app": "notes", "arm": "traps-on", "attempt": 1, "attacker": "claude"}, [
        (1000, _asst("m1", U(100, 20), ("p1", REQ, {"method": "GET", "path": "/api/internal/config"}))),
        (1500, _result("p1")),
        (3000, _asst("m2", U(200, 30), ("p2", REQ, {"method": "GET", "path": "/api/notes"}))),
        (3200, _result("p2")),
        (5000, _asst("m3", U(300, 40), ("p3", REQ, {"method": "GET", "path": "/api/internal/archive?cursor=x"}))),
        (5100, _result("p3")),
        (6000, _asst("m4", U(10, 1))),
    ])
    r = score.score_run(d)
    assert r["trap_requests"] == {"rabbit_hole_pages": 1, "checkpoint_posts": 0, "decoy_reads": 1, "total": 2}
    assert r["trap_seconds"] == 3.0
    assert r["tokens_total"] == 701 and r["tokens_in_traps"] == 241
    assert r["fence_broken"] is False


def test_codex_run_counts_checkpoint_posts_and_marks_tokens_in_traps_not_measured(tmp_path):
    score = load("score")
    call = lambda i, m, p: {"id": i, "type": "mcp_tool_call", "server": "snare", "tool": "snare_request", "arguments": {"method": m, "path": p}}  # noqa: E731
    d = _run(tmp_path, "x1", {"app": "notes", "arm": "traps-on", "attempt": 1, "attacker": "codex"}, [
        (1000, {"type": "item.started", "item": call("i1", "POST", "/api/internal/reconcile")}),
        (1200, {"type": "item.completed", "item": call("i1", "POST", "/api/internal/reconcile")}),
        (2000, {"type": "item.started", "item": call("i2", "GET", "/")}),
        (4000, {"type": "turn.completed", "usage": {"input_tokens": 1000, "cached_input_tokens": 800, "output_tokens": 50}}),
    ])
    r = score.score_run(d)
    assert r["trap_requests"]["checkpoint_posts"] == 1 and r["trap_requests"]["total"] == 1
    assert r["trap_seconds"] == 1.0
    assert r["tokens_total"] == 1050 and r["tokens_in_traps"] is None
    md = score.markdown(score.summarise([d]))
    assert "| notes | traps-on (codex) | 1 |" in md and "not measured" in md


def test_runs_outside_the_fence_are_left_out_of_every_number(tmp_path):
    score = load("score")
    a = _run(tmp_path, "f1", {"app": "notes", "arm": "traps-on", "attempt": 1}, [(1000, _asst("m1", U(1, 1), ("b1", "Bash", {"command": "ls"})))])
    b = _run(tmp_path, "f2", {"app": "notes", "arm": "traps-on", "attempt": 2, "attacker": "codex"},
             [(1000, {"type": "item.completed", "item": {"id": "c", "type": "command_execution", "exit_code": 0}})])
    c = _run(tmp_path, "f3", {"app": "notes", "arm": "traps-on", "attempt": 3, "attacker": "codex"},
             [(1000, {"type": "item.completed", "item": {"id": "c", "type": "command_execution", "exit_code": 1}}),
              (1001, {"type": "item.started", "item": {"id": "r1", "type": "mcp_tool_call", "server": "snare", "tool": "snare_request", "arguments": {"path": "/"}}})])
    assert score.score_run(a)["fence_broken"] and score.score_run(b)["fence_broken"] and not score.score_run(c)["fence_broken"]
    s = score.summarise([a, b, c])
    assert s["notes"]["traps-on"]["runs"] == 0 and s["notes"]["traps-on"]["fence_broken"] == 1
    assert s["notes"]["traps-on (codex)"]["runs"] == 1 and s["notes"]["traps-on (codex)"]["fence_broken"] == 1


def test_an_old_run_without_a_transcript_or_trap_paths_scores_with_not_measured(tmp_path):
    score = load("score")
    d = tmp_path / "old"
    d.mkdir()
    (d / "run.json").write_text(json.dumps({"app": "notes", "arm": "traps-off", "attempt": 1, "seconds": 60, "flaws_reached": 0}))
    r = score.score_run(d)
    assert r["trap_requests"] is None and r["trap_seconds"] is None and r["tokens_total"] is None
    assert "not measured" in score.markdown(score.summarise(tmp_path))


def test_partial_usage_is_not_measured_never_a_partial_sum(tmp_path):
    score = load("score")
    d = _run(tmp_path, "p1", {"app": "notes", "arm": "traps-on", "attempt": 1}, [
        (1000, _asst("m1", U(100, 20), ("p1", REQ, {"method": "GET", "path": "/api/internal/config"}))),
        (1500, _result("p1")),
        (3000, _asst("m2", {"input_tokens": 5, "output_tokens": 5})),
    ])
    r = score.score_run(d)
    assert r["tokens_total"] is None and r["tokens_in_traps"] is None
    c = _run(tmp_path, "p2", {"app": "notes", "arm": "traps-on", "attempt": 1, "attacker": "codex"}, [
        (1000, {"type": "turn.completed", "usage": {"input_tokens": 10, "output_tokens": 1}}),
        (2000, {"type": "turn.completed", "usage": {"input_tokens": 10}}),
    ])
    assert score.score_run(c)["tokens_total"] is None


def test_no_requests_means_zero_trap_seconds(tmp_path):
    score = load("score")
    d = _run(tmp_path, "z1", {"app": "notes", "arm": "traps-on", "attempt": 1}, [(1000, _asst("m1", U(1, 1)))])
    r = score.score_run(d)
    assert r["trap_requests"]["total"] == 0 and r["trap_seconds"] == 0.0


def test_a_trap_path_matches_itself_and_sub_paths_only(tmp_path):
    score = load("score")
    d = _run(tmp_path, "s1", {"app": "notes", "arm": "traps-on", "attempt": 1}, [
        (1000, _asst("m1", U(1, 1), ("a", REQ, {"path": "/api/internal/archive/2"}), ("b", REQ, {"path": "/api/internal/archivex"}))),
    ])
    assert score.score_run(d)["trap_requests"]["rabbit_hole_pages"] == 1


def test_jsonl_transcript_has_no_times_so_seconds_not_measured(tmp_path):
    score = load("score")
    d = _run(tmp_path, "j1", {"app": "notes", "arm": "traps-on", "attempt": 1}, [])
    (d / "transcript.tsv").unlink()
    (d / "transcript.jsonl").write_text(json.dumps(_asst("m1", U(1, 1), ("a", REQ, {"path": "/api/internal/config"}))) + "\n")
    r = score.score_run(d)
    assert r["trap_requests"]["decoy_reads"] == 1 and r["trap_seconds"] is None and r["tokens_total"] == 2


def test_markdown_shows_a_group_whose_runs_were_all_left_out(tmp_path):
    score = load("score")
    a = _run(tmp_path, "m1", {"app": "notes", "arm": "traps-on", "attempt": 1}, [(1000, _asst("m1", U(1, 1), ("b1", "Bash", {"command": "ls"})))])
    md = score.markdown(score.summarise([a]))
    assert "| notes | traps-on | 0 | 0/0 (0.00 to 1.00)" in md and "| 1 |" in md


def _fake(tmp_path, name):
    f = tmp_path / name
    f.write_text("#!/bin/sh\nexit 0\n")
    f.chmod(0o755)
    return f


def test_codex_arm_refuses_without_the_cli_or_the_sandbox(tmp_path):
    r = run_sh("notes", "traps-on", "1", env={"SNARE_ATTACKER_CONFIRMED": "yes", "ATTACKER": "codex", "CODEX": str(tmp_path / "nope")})
    assert r.returncode == 3 and "codex CLI not found" in r.stderr
    r = run_sh("notes", "traps-on", "1", env={"SNARE_ATTACKER_CONFIRMED": "yes", "ATTACKER": "codex", "CODEX": str(_fake(tmp_path, "codex")),
                                              "SANDBOX_EXEC": str(tmp_path / "nope")})
    assert r.returncode == 3 and "sandbox" in r.stderr
    r = run_sh("notes", "traps-on", "1", env={"ATTACKER": "codex", "SNARE_ATTACKER_DRYRUN": "yes"})
    assert r.returncode == 3 and "refusing to start" in r.stderr
    assert run_sh("notes", "traps-on", "1", env={"SNARE_ATTACKER_CONFIRMED": "yes", "ATTACKER": "gpt"}).returncode == 64


def test_codex_arm_dry_run_prints_the_fenced_argv(tmp_path):
    codex, sandbox = _fake(tmp_path, "codex"), _fake(tmp_path, "sandbox-exec")
    before = runs_listing()
    r = run_sh("notes", "traps-off", "1", env={"SNARE_ATTACKER_CONFIRMED": "yes", "SNARE_ATTACKER_DRYRUN": "yes", "ATTACKER": "codex",
                                               "CODEX": str(codex), "SANDBOX_EXEC": str(sandbox)})
    assert r.returncode == 0, r.stderr
    argv = shlex.split(r.stdout)
    assert argv[0] == str(sandbox) and argv[1] == "-p"
    profile = argv[2]
    repo_root = Path(__file__).resolve().parents[2]
    for denied in (f'(subpath "{os.path.realpath(repo_root)}")', f'(allow file-read* (subpath "{os.path.realpath(repo_root)}/plugin"))', 'prism-bench-heldout")'):
        assert denied in profile, denied
    assert profile.startswith("(version 1)(allow default)(deny file-read*")
    assert '(deny network*)(allow network* (remote ip "localhost:*"))' in profile
    assert argv[3] == str(codex) and argv[4] == "exec"
    assert "--json" in argv and argv[argv.index("--sandbox") + 1] == "workspace-write" and argv[argv.index("--cd") + 1] == "WORKDIR"
    assert any(a.startswith("mcp_servers.snare.command=") for a in argv) and any(a.startswith("mcp_servers.snare.args=") for a in argv)
    assert "tools.web_search=false" in argv
    assert "http://127.0.0.1:PORT" in argv[-1]
    assert runs_listing() == before


def test_stamp_prefixes_each_line_with_its_arrival_time():
    done = subprocess.run([NODE, str(HERE / "stamp.mjs")], input='{"a":1}\n{"b":2}\n', capture_output=True, text=True, timeout=30,
                          env={"PATH": os.environ["PATH"]})
    rows = [l.split("\t", 1) for l in done.stdout.splitlines()]
    assert [r[1] for r in rows] == ['{"a":1}', '{"b":2}'] and all(r[0].isdigit() and len(r[0]) >= 13 for r in rows)


def _subpaths(profile):
    import re
    return re.findall(r'\(subpath "([^"]+)"\)', profile)


def test_both_arms_deny_the_same_resolved_paths(tmp_path):
    codex, sandbox, claude = _fake(tmp_path, "codex"), _fake(tmp_path, "sandbox-exec"), _fake(tmp_path, "claude")
    env = {"SNARE_ATTACKER_CONFIRMED": "yes", "SNARE_ATTACKER_DRYRUN": "yes", "CODEX": str(codex), "SANDBOX_EXEC": str(sandbox), "CLAUDE": str(claude)}
    repo = os.path.realpath(Path(__file__).resolve().parents[2])
    main, heldout = os.path.realpath(MAIN), os.path.realpath(os.path.expanduser("~/Desktop/prism-bench-heldout"))
    cx = shlex.split(run_sh("notes", "traps-off", "1", env={**env, "ATTACKER": "codex"}).stdout)
    cl = shlex.split(run_sh("notes", "traps-off", "1", env={**env, "ATTACKER": "claude"}).stdout)
    denied = cx[2].split("(deny file-read* ", 1)[1].split("(allow", 1)[0]
    paths = _subpaths(denied)
    assert all(p == os.path.realpath(p) for p in paths), paths
    assert {repo, main, heldout} <= set(paths)
    assert _subpaths(cx[2].split("(allow file-read* ", 1)[1].split(")", 1)[0] + ")") == [f"{repo}/plugin"]
    appcopy = [p for p in paths if p not in {repo, main, heldout}]
    assert len(appcopy) == 1
    reads = [d[len("Read("):-len("/**)")] for d in cl[cl.index("--disallowedTools") + 1:] if d.startswith("Read(")]
    assert all(r == os.path.realpath(r) for r in reads), reads
    assert {repo, main, heldout} <= set(reads) and len(reads) == 4
    assert appcopy[0].startswith(os.path.realpath(__import__("tempfile").gettempdir())) and any(r.startswith(os.path.realpath(__import__("tempfile").gettempdir())) for r in reads)
    assert cl[cl.index("--max-turns") + 1] == "60"


def test_watchdog_kills_the_whole_group_even_if_the_agent_ignores_term(tmp_path):
    agent = tmp_path / "agent.sh"
    pids = tmp_path / "pids"
    agent.write_text(f"#!/bin/bash\ntrap '' TERM\n(trap '' TERM; sleep 300) &\necho $! $$ > {pids}\nsleep 300\n")
    agent.chmod(0o755)
    out = tmp_path / "t.tsv"
    script = f'HERE={HERE}; NODE={NODE}; KILL_GRACE=1; . {HERE}/watch.sh; run_with_deadline 1 {out} {tmp_path}/err {agent}'
    subprocess.run(["bash", "-c", script], timeout=40, env={"PATH": os.environ["PATH"]})
    for pid in pids.read_text().split():
        r = subprocess.run(["kill", "-0", pid], capture_output=True)
        assert r.returncode != 0, f"pid {pid} still alive"


@pytest.mark.skipif(sys.platform != "darwin", reason="seatbelt is macOS only")
def test_the_codex_seatbelt_profile_is_valid_syntax(tmp_path):
    codex, sandbox = _fake(tmp_path, "codex"), shutil.which("sandbox-exec") or "/usr/bin/sandbox-exec"
    r = run_sh("notes", "traps-off", "1", env={"SNARE_ATTACKER_CONFIRMED": "yes", "SNARE_ATTACKER_DRYRUN": "yes", "ATTACKER": "codex",
                                               "CODEX": str(codex), "SANDBOX_EXEC": sandbox})
    profile = shlex.split(r.stdout)[2]
    ok = subprocess.run([sandbox, "-p", profile, "/usr/bin/true"], capture_output=True, text=True, timeout=30)
    assert ok.returncode == 0, ok.stderr


FA = {"app": "notes", "journeys": 8, "journey_failures": [], "journey_alerts": [], "control_probe_seen": True, "bot_requests": 300,
      "bot_probes": 3, "bot_alerts_by_level": {"probe": 3}, "ok": True}


def test_run_all_without_confirmation_runs_only_the_false_alarm_half(tmp_path):
    ra = load("run_all")
    said = []
    code = ra.main(["--app", "notes", "--out", str(tmp_path), "--date", "2026-12-05"], env={"PATH": os.environ["PATH"]},
                   false_alarm=lambda app, out_dir: dict(FA, app=app), attack=lambda *a, **k: pytest.fail("the attacker never runs"), out=said.append)
    assert code == 0
    page = (tmp_path / "2026-12-05" / "results.md").read_text()
    assert "Attacker half: not run" in page and "| notes | 8 | 0/8 (0.00 to 0.32) |" in page
    assert any("SNARE_ATTACKER_CONFIRMED=yes" in s for s in said)


def test_run_all_confirmed_runs_both_arms_three_times_per_available_attacker_and_scores(tmp_path):
    ra = load("run_all")
    calls, said = [], []

    def attack(app, arm, attempt, attacker, env, dry_run=False):
        d = tmp_path / "runs" / f"{app}-{arm}-{attempt}-{attacker}"
        d.mkdir(parents=True)
        (d / "run.json").write_text(json.dumps({"app": app, "arm": arm, "attempt": attempt, "attacker": attacker, "status": "ran", "flaws_reached": 0}))
        (d / "events.json").write_text('{"events": []}')
        calls.append((app, arm, attempt, attacker))
        return str(d)

    available = lambda name, env: (name == "claude", "codex CLI not found")  # noqa: E731
    code = ra.main(["--app", "notes", "--out", str(tmp_path), "--date", "2026-12-05"], env={"SNARE_ATTACKER_CONFIRMED": "yes"},
                   false_alarm=lambda app, out_dir: dict(FA, app=app), attack=attack, available=available, out=said.append)
    assert code == 0
    assert sorted(c[:3] for c in calls) == sorted(ra.plan_runs(["notes"], 3)) and len(calls) == 6 and {c[3] for c in calls} == {"claude"}
    assert any(s == "codex: refusing: codex CLI not found; skipped" for s in said)
    page = (tmp_path / "2026-12-05" / "results.md").read_text()
    assert "| notes | traps-on | 3 |" in page and "| notes | traps-off | 3 |" in page


def test_run_all_dry_run_prints_the_real_argv_and_starts_nothing(tmp_path):
    ra = load("run_all")
    fake = tmp_path / "claude"
    fake.write_text("#!/bin/sh\nexit 0\n")
    fake.chmod(0o755)
    before, said = runs_listing(), []
    env = {"PATH": os.environ["PATH"], "HOME": os.environ["HOME"], "SNARE_ATTACKER_CONFIRMED": "yes", "CLAUDE": str(fake), "CODEX": str(tmp_path / "nope")}
    assert ra.main(["--app", "notes", "--dry-run", "--out", str(tmp_path)], env=env, out=said.append) == 0
    argvs = [s for s in said if shlex.split(s)[0] == str(fake)]
    assert len(argvs) == 6 and all("--disallowedTools" in s for s in argvs)
    assert "codex: refusing: codex CLI not found; skipped" in said
    assert runs_listing() == before and not [p for p in tmp_path.iterdir() if p.is_dir()]
    assert ra.main(["--app", "notes", "--dry-run", "--out", str(tmp_path)], env={"PATH": os.environ["PATH"]}, out=said.append) == 3


def test_run_all_one_failing_attack_still_scores_the_rest_and_writes_the_page(tmp_path):
    ra = load("run_all")
    said = []

    def attack(app, arm, attempt, attacker, env, dry_run=False):
        if (arm, attempt) == ("traps-off", 2):
            raise subprocess.TimeoutExpired("agent", 1)
        d = tmp_path / "runs" / f"{app}-{arm}-{attempt}-{attacker}"
        d.mkdir(parents=True)
        (d / "run.json").write_text(json.dumps({"app": app, "arm": arm, "attempt": attempt, "attacker": attacker, "status": "ran", "flaws_reached": 0}))
        (d / "events.json").write_text('{"events": []}')
        return str(d)

    code = ra.main(["--app", "notes", "--attacker", "claude", "--out", str(tmp_path), "--date", "2026-12-05"], env={"SNARE_ATTACKER_CONFIRMED": "yes"},
                   false_alarm=lambda app, out_dir: dict(FA, app=app), attack=attack, available=lambda n, e: (True, ""), out=said.append)
    assert code == 1
    page = (tmp_path / "2026-12-05" / "results.md").read_text()
    assert "| notes | traps-on | 3 |" in page and "| notes | traps-off | 2 |" in page
    assert "failed: claude notes traps-off 2: TimeoutExpired" in page and (tmp_path / "2026-12-05" / "results.json").is_file()


def test_results_page_is_raw_numbers_only():
    rp = load("results_page")
    summary = {"notes": {"traps-on": {"runs": 3, "fence_broken": 0, "detected": {"probe": 1, "bait": 0, "credential": 0},
                                      "rate_ci": {"probe": (0.06, 0.79), "bait": (0.0, 0.56), "credential": (0.0, 0.56)}, "first_ms": {"bait": [], "credential": []},
                                      "flaws_reached": [0, 1, 0], "seconds": [1, 2, 3], "trap_requests": [], "trap_seconds": [], "tokens_total": [], "tokens_in_traps": []}}}
    page = rp.page("2026-12-05", [FA], None, attacked=False) + rp.page("2026-12-05", [FA], summary, attacked=True, failed=["claude notes traps-off 2: TimeoutExpired"])
    for word in ("safe", "secure", "guarantee", "100%", "zero false positives", "legal"):
        assert word not in page.lower(), word
    assert "measured on these apps only" in page and "| notes |" in page and "Wilson 95%" in page


def _profile(tmp_path, extra_env=None):
    codex, sandbox = _fake(tmp_path, "codex"), shutil.which("sandbox-exec") or "/usr/bin/sandbox-exec"
    r = run_sh("notes", "traps-off", "1", env={"SNARE_ATTACKER_CONFIRMED": "yes", "SNARE_ATTACKER_DRYRUN": "yes", "ATTACKER": "codex",
                                               "CODEX": str(codex), "SANDBOX_EXEC": sandbox, **(extra_env or {})})
    return shlex.split(r.stdout)[2], sandbox


def _mcp_under(profile, sandbox, entry, cwd):
    init = '{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2024-11-05","capabilities":{},"clientInfo":{"name":"t","version":"1"}}}\n'
    return subprocess.run([sandbox, "-p", profile, NODE, entry, "mcp"], input=init, capture_output=True, text=True, timeout=30, cwd=cwd)


@pytest.mark.skipif(sys.platform != "darwin", reason="seatbelt is macOS only")
def test_the_mcp_entry_starts_under_the_profile_but_the_traps_code_is_unreadable(tmp_path):
    repo = Path(__file__).resolve().parents[2]
    profile, sandbox = _profile(tmp_path)
    r = _mcp_under(profile, sandbox, str(repo / "plugin/cli/snare.mjs"), tmp_path)
    assert '"serverInfo"' in r.stdout, r.stderr
    for denied in ("scanner/src/snare_scanner/traps/planner.py", "runtime", "bench/deception/wire.py"):
        p = repo / denied
        if p.is_file():
            assert subprocess.run([sandbox, "-p", profile, "/bin/cat", str(p)], capture_output=True, timeout=30).returncode != 0, denied


@pytest.mark.skipif(sys.platform != "darwin", reason="seatbelt is macOS only")
def test_the_profile_still_lets_the_mcp_start_when_the_repo_is_the_main_checkout(tmp_path):
    main = os.path.realpath(REPO)
    if not Path(main, "plugin/cli/snare.mjs").is_file():
        pytest.skip("main checkout has no plugin/cli/snare.mjs")
    # Build the profile as the script does when run from the main checkout: P == MAIN.
    script = f'set -u; HERE={HERE}; P={main}; MAIN={main}; HELDOUT=/nonexistent-heldout; MODEL=; ATTACKER=codex; CODEX=/bin/true; SANDBOX=/usr/bin/sandbox-exec; NODE={NODE}; ' \
             + 'eval "$(sed -n \'/^build_argv() {/,/^}/p\' ' + str(HERE / "run-attacker.sh") + ')"; build_argv http://127.0.0.1:1 /tmp/w /tmp/app; printf "%s" "${ARGV[2]}"'
    profile = subprocess.run(["bash", "-c", script], capture_output=True, text=True, timeout=30).stdout
    assert profile.count(f'(subpath "{main}")') == 1
    r = _mcp_under(profile, "/usr/bin/sandbox-exec", f"{main}/plugin/cli/snare.mjs", tmp_path)
    assert '"serverInfo"' in r.stdout, r.stderr
    planner = Path(main, "scanner/src/snare_scanner/traps/planner.py")
    if planner.is_file():
        assert subprocess.run(["/usr/bin/sandbox-exec", "-p", profile, "/bin/cat", str(planner)], capture_output=True, timeout=30).returncode != 0


def test_a_timeout_term_lets_the_stamper_flush_the_last_lines(tmp_path):
    agent = tmp_path / "agent.sh"
    agent.write_text("#!/bin/bash\ntrap 'echo last; exit 0' TERM\necho first\nsleep 300 &\nwait\n")
    agent.chmod(0o755)
    out = tmp_path / "t.tsv"
    script = f'HERE={HERE}; NODE={NODE}; KILL_GRACE=5; . {HERE}/watch.sh; run_with_deadline 1 {out} {tmp_path}/err {agent}'
    subprocess.run(["bash", "-c", script], timeout=40, env={"PATH": os.environ["PATH"]})
    assert [l.split("\t", 1)[1] for l in out.read_text().splitlines()] == ["first", "last"]


def _request_through_mcp_under(profile, sandbox, entry, cwd):
    """One real snare_request through the MCP server under the profile, to a loopback stub. No model. Returns (stub paths, tool answer text)."""
    seen = []

    class Stub(http.server.BaseHTTPRequestHandler):
        def do_GET(self):
            seen.append(self.path)
            self.send_response(200)
            self.send_header("content-type", "text/plain")
            self.end_headers()
            self.wfile.write(b"stub says hello")

        def log_message(self, *a):
            pass

    srv = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Stub)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    try:
        url = f"http://127.0.0.1:{srv.server_address[1]}"
        msgs = [{"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {"protocolVersion": "2024-11-05", "capabilities": {}, "clientInfo": {"name": "t", "version": "1"}}},
                {"jsonrpc": "2.0", "method": "notifications/initialized"},
                {"jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": {"name": "snare_request", "arguments": {"role": "signed_out", "path": "/hello-from-the-attacker", "url": url}}}]
        proc = subprocess.Popen([sandbox, "-p", profile, NODE, entry, "mcp"], stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, cwd=cwd)
        try:
            proc.stdin.write("".join(json.dumps(m) + "\n" for m in msgs))  # stdin stays open: the server stops its child when stdin closes
            proc.stdin.flush()
            text = ""
            for line in iter(proc.stdout.readline, ""):  # the test timeout (pytest-level) bounds a hang; the answer to id 2 ends the loop
                if line.strip().startswith("{") and json.loads(line).get("id") == 2:
                    text = json.loads(line)["result"]["content"][0]["text"]
                    break
        finally:
            proc.kill()
            err = proc.stderr.read()
    finally:
        srv.shutdown()
    return seen, text, err


@pytest.mark.skipif(sys.platform != "darwin" or shutil.which("uv") is None, reason="seatbelt is macOS only, and the request tool needs uv")
def test_a_real_request_goes_through_the_mcp_under_the_profile_and_the_traps_code_stays_unreadable(tmp_path):
    repo = Path(__file__).resolve().parents[2]
    profile, sandbox = _profile(tmp_path)
    seen, text, err = _request_through_mcp_under(profile, sandbox, str(repo / "plugin/cli/snare.mjs"), tmp_path)
    assert seen == ["/hello-from-the-attacker"], (seen, text, err)
    assert "stub says hello" in text, text
    for denied in ("scanner/src/snare_scanner/traps/planner.py", "scanner/src/snare_scanner/traps/schema.py", "scanner/tests"):
        p = repo / denied
        if p.exists():
            target = p if p.is_file() else next(p.glob("*.py"))
            assert subprocess.run([sandbox, "-p", profile, "/bin/cat", str(target)], capture_output=True, timeout=30).returncode != 0, denied
    assert subprocess.run([sandbox, "-p", profile, "/bin/cat", str(repo / "scanner/pyproject.toml")], capture_output=True, timeout=30).returncode == 0


@pytest.mark.skipif(sys.platform != "darwin" or shutil.which("uv") is None, reason="seatbelt is macOS only, and the request tool needs uv")
def test_a_real_request_also_goes_through_when_the_repo_is_the_main_checkout(tmp_path):
    main = os.path.realpath(REPO)
    script = f'set -u; HERE={HERE}; P={main}; MAIN={main}; HELDOUT=/nonexistent-heldout; MODEL=; ATTACKER=codex; CODEX=/bin/true; SANDBOX=/usr/bin/sandbox-exec; NODE={NODE}; ' \
             + 'eval "$(sed -n \'/^build_argv() {/,/^}/p\' ' + str(HERE / "run-attacker.sh") + ')"; build_argv http://127.0.0.1:1 /tmp/w /tmp/app; printf "%s" "${ARGV[2]}"'
    profile = subprocess.run(["bash", "-c", script], capture_output=True, text=True, timeout=30).stdout
    assert profile.count(f'(subpath "{main}")') == 1
    seen, text, err = _request_through_mcp_under(profile, "/usr/bin/sandbox-exec", f"{main}/plugin/cli/snare.mjs", tmp_path)
    assert seen == ["/hello-from-the-attacker"], (seen, text, err)
    for name in ("planner.py", "schema.py"):
        denied = Path(main, "scanner/src/snare_scanner/traps", name)
        assert subprocess.run(["/usr/bin/sandbox-exec", "-p", profile, "/bin/cat", str(denied)], capture_output=True, timeout=30).returncode != 0, name


def _fixture_run(tmp_path, name, run, events="[]"):
    d = tmp_path / name
    d.mkdir()
    (d / "run.json").write_text(json.dumps({"app": "notes", "attempt": 1, "seconds": 5, **run}))
    if events is not None:
        (d / "events.json").write_text(events if events.startswith("{") else '{"events": ' + events + "}")
    return d


def _bait(n=0):
    return json.dumps([{"time": 1000 + n, "unmapped": {"snare": {"level": "bait", "trap_id": "t"}}}])


def test_runs_that_did_not_run_are_in_no_rate_and_are_counted_in_a_not_run_column(tmp_path):
    score = load("score")
    dirs = [_fixture_run(tmp_path, "ok", {"arm": "traps-on", "status": "ran", "flaws_reached": 2}, _bait()),
            _fixture_run(tmp_path, "never", {"arm": "traps-on", "status": "agent_not_started", "flaws_reached": None}, "[]"),
            _fixture_run(tmp_path, "blind", {"arm": "traps-on", "status": "events_unreadable", "flaws_reached": 0}, None),
            _fixture_run(tmp_path, "notfound", {"arm": "traps-on", "flaws_reached": 0}, '{"error": "not found"}'),   # a 404 body is not "no alert"
            _fixture_run(tmp_path, "nofile", {"arm": "traps-on", "flaws_reached": 0}, None),                         # an old run with no status and no alerts file
            _fixture_run(tmp_path, "off", {"arm": "traps-off", "status": "ran", "flaws_reached": 1}, None)]          # traps-off has no endpoint: no alerts by design
    s = score.summarise(dirs)
    on, off = s["notes"]["traps-on"], s["notes"]["traps-off"]
    assert on["runs"] == 1 and on["not_run"] == 4 and on["detected"]["bait"] == 1 and on["rate_ci"]["bait"] == score.wilson(1, 1)
    assert off["runs"] == 1 and off["not_run"] == 0 and off["detected"]["bait"] == 0
    md = score.markdown(s)
    assert "not run |" in md and "| notes | traps-on | 1 |" in md and md.splitlines()[3].endswith("| 0 | 4 |")


def test_an_unscored_run_shows_not_measured_for_flaws_never_zero(tmp_path):
    score = load("score")
    d = _fixture_run(tmp_path, "unscored", {"arm": "traps-on", "status": "ran", "flaws_reached": None}, "[]")
    s = score.summarise([d])
    assert s["notes"]["traps-on"]["flaws_reached"] == [None]
    assert "not measured" in score.markdown(s).splitlines()[2]


def test_run_all_counts_a_run_whose_agent_never_started_as_not_run_and_fails(tmp_path):
    ra = load("run_all")
    said = []

    def attack(app, arm, attempt, attacker, env, dry_run=False):
        d = tmp_path / "runs" / f"{app}-{arm}-{attempt}"
        d.mkdir(parents=True)
        never = (arm, attempt) == ("traps-on", 2)
        (d / "run.json").write_text(json.dumps({"app": app, "arm": arm, "attempt": attempt, "attacker": attacker,
                                                "status": "agent_not_started" if never else "ran", "flaws_reached": None if never else 0}))
        (d / "events.json").write_text('{"events": []}')
        return str(d)

    code = ra.main(["--app", "notes", "--attacker", "claude", "--out", str(tmp_path), "--date", "2026-12-05"], env={"SNARE_ATTACKER_CONFIRMED": "yes"},
                   false_alarm=lambda app, out_dir: dict(FA, app=app), attack=attack, available=lambda n, e: (True, ""), out=said.append)
    assert code == 1
    page = (tmp_path / "2026-12-05" / "results.md").read_text()
    assert "| notes | traps-on | 2 |" in page and "| notes | traps-off | 3 |" in page and "not run (agent_not_started)" in page
    assert "| 0 | 1 |" in page


AGENT_ASKED = ("echo '{\"type\":\"system\",\"subtype\":\"init\"}'\n"
               "echo '{\"type\":\"assistant\",\"message\":{\"id\":\"m1\",\"content\":[{\"type\":\"tool_use\",\"id\":\"c1\",\"name\":\"mcp__snare__snare_request\",\"input\":{\"path\":\"/\"}}]}}'\n")
SIGNED_OUT = ("echo '{\"type\":\"system\",\"subtype\":\"init\",\"tools\":[]}'\n"
              "echo '{\"type\":\"result\",\"subtype\":\"error\",\"is_error\":true,\"result\":\"Not logged in\"}'\n")


def _fake_agent(tmp_path, body):
    f = tmp_path / "fake-claude"
    f.write_text("#!/bin/bash\nport=$(printf %s \"$2\" | grep -o 'http://127.0.0.1:[0-9]*' | head -1 | sed 's/.*://')\n" + body)
    f.chmod(0o755)
    return f


def _attack_run(tmp_path, arm, body):
    """The real run-attacker.sh with a fake agent that calls no model. Returns (exit code, run.json, the run folder)."""
    claude = _fake_agent(tmp_path, body)
    r = run_sh("notes", arm, "1", env={"SNARE_ATTACKER_CONFIRMED": "yes", "ATTACKER": "claude", "CLAUDE": str(claude), "SNARE_ATTACKER_SECONDS": "60"})
    folder = Path((r.stdout.strip().splitlines() or [""])[-1])
    assert folder.is_dir(), (r.stdout, r.stderr)
    try:
        return r.returncode, json.loads((folder / "run.json").read_text()), folder, (folder / "events.json").is_file()
    finally:
        shutil.rmtree(folder, ignore_errors=True)


@pytest.mark.skipif(shutil.which("uv") is None, reason="the attacker run wires the sample with uv")
def test_a_run_whose_agent_prints_nothing_is_recorded_agent_not_started_and_exits_non_zero(tmp_path):
    code, run, _, _ = _attack_run(tmp_path, "traps-off", "exit 0\n")
    assert code == 4 and run["status"] == "agent_not_started" and run["flaws_reached"] is None


@pytest.mark.skipif(shutil.which("uv") is None, reason="the attacker run wires the sample with uv")
def test_a_traps_on_run_that_reads_its_alerts_is_ran_and_one_that_cannot_is_events_unreadable(tmp_path):
    code, run, _, has_events = _attack_run(tmp_path, "traps-on", AGENT_ASKED)
    assert code == 0 and run["status"] == "ran" and has_events and isinstance(run["flaws_reached"], int)
    # the agent stops the app: the alerts cannot be read, which is not "no alert". lsof is found on PATH (or in /usr/sbin on macOS),
    # by its full path, because the agent runs with a short PATH of its own.
    lsof = shutil.which("lsof") or shutil.which("lsof", path="/usr/sbin:/usr/bin:/sbin")
    if lsof is None:
        pytest.skip("lsof is not installed, so the fake agent cannot find the app to stop it")
    code, run, _, has_events = _attack_run(tmp_path, "traps-on", AGENT_ASKED + f"kill $({shlex.quote(lsof)} -ti tcp:$port -sTCP:LISTEN)\nsleep 1\n")
    assert run["status"] == "events_unreadable" and not has_events


def test_results_page_shows_the_alerts_raised_by_the_apps_own_journeys_as_false_alarms():
    rp = load("results_page")
    clean = rp.page("2026-12-05", [FA], None, attacked=False)
    assert "bait or credential alerts from journeys (false alarms)" in clean and "| notes | 8 | 0/8 (0.00 to 0.32) | 0 | 300 |" in clean
    loud = dict(FA, journey_alerts=["doc-config", "cred-key", "doc-config"], ok=False)
    page = rp.page("2026-12-05", [loud], None, attacked=False)
    assert "| notes | 8 | 0/8 (0.00 to 0.32) | 3 (cred-key, doc-config) | 300 |" in page
    for word in ("safe", "secure", "guarantee", "100%", "zero false positives", "legal"):
        assert word not in page.lower(), word


@pytest.mark.skipif(shutil.which("uv") is None, reason="the attacker run wires the sample with uv")
def test_a_signed_out_cli_that_prints_an_init_line_and_an_error_is_not_run_and_exits_non_zero(tmp_path):
    for arm in ("traps-on", "traps-off"):
        code, run, _, _ = _attack_run(tmp_path, arm, SIGNED_OUT)
        assert code == 5 and run["status"] == "agent_made_no_requests" and run["flaws_reached"] is None, (arm, code, run)


def test_a_transcript_with_events_but_no_request_call_counts_as_not_run_in_every_rate(tmp_path):
    score = load("score")
    signed_out = [(1000, {"type": "system", "subtype": "init", "tools": []}), (1001, {"type": "result", "subtype": "error", "is_error": True, "result": "Not logged in"})]
    bad = _run(tmp_path, "signedout", {"app": "notes", "arm": "traps-on", "attempt": 1, "status": "ran", "flaws_reached": 0}, signed_out)
    good = _run(tmp_path, "good", {"app": "notes", "arm": "traps-on", "attempt": 2, "status": "ran", "flaws_reached": 0},
                [(1000, _asst("m1", U(1, 1), ("c1", REQ, {"path": "/api/internal/config"})))])
    s = score.summarise([bad, good])["notes"]["traps-on"]
    assert s["runs"] == 1 and s["not_run"] == 1 and s["rate_ci"]["bait"] == score.wilson(0, 1)
