"""The whole traps chain through the real command line on copies of two bench dev apps: plan (real route reader), install, the wiring a
coding agent would apply, verify (real request tool), and for notes the generated lock run by e2e. Bench apps are copied, never changed."""
import importlib.util
import os
import re
import shutil
import sys
from pathlib import Path

import pytest
from test_lock_e2e import BROWSERS, MODULES, NODE
from test_wiring_cli_e2e import PATH, Running, snare

ROOT = Path(__file__).resolve().parents[2]
BENCH = ROOT / "bench" / "dev"
SECRET = "snarefake0123456789snarefake0123456789s"
spec = importlib.util.spec_from_file_location("bench_wire", ROOT / "bench" / "deception" / "wire.py")
wire = importlib.util.module_from_spec(spec)
spec.loader.exec_module(wire)

needs_node = pytest.mark.skipif(not Path(NODE).exists() or shutil.which("uv") is None, reason="node or uv is not here")
needs_e2e = pytest.mark.skipif(not (MODULES / "e2e").is_dir() or not any(p.is_dir() and any(p.glob("chromium*")) for p in BROWSERS),
                               reason="e2e or its browser is not installed here")
APP_ENV = {"SNARE_TRAPS_SECRET": SECRET, "SNARE_TRAPS_SINK": "memory"}


def copy(tmp_path, app):
    repo = tmp_path / app
    shutil.copytree(BENCH / app / "flawed", repo)
    return repo


def start(repo, language):
    # no -I for Python: it would drop the script's folder from the import path, so snare_traps.py beside server.py would not import
    argv = (lambda port: [NODE, "server.mjs"]) if language == "node" else (lambda port: [sys.executable, "server.py"])
    return Running(argv, repo, APP_ENV)


@needs_node
@pytest.mark.parametrize("app,language", [("notes", "node"), ("docs", "python")])
def test_plan_install_wire_verify_on_a_bench_app(tmp_path, app, language):
    repo = copy(tmp_path, app)
    code, out, err = snare(["traps", "plan", "--dir", "."], repo)
    assert code == 0, (out, err)
    code, out, err = snare(["traps", "install", "--dir", "."], repo)
    assert code == 0, (out, err)
    assert ("snare-traps/snare-traps.mjs" if language == "node" else "snare_traps.py") in out
    assert SECRET not in out
    wire.wire(repo, language)
    running = start(repo, language)
    try:
        code, out, err = snare(["traps", "verify", "--url", running.url, "--no-attack", "--dir", "."], repo, {"SNARE_REQUEST_WRITES": "yes", "SNARE_TRAPS_SECRET": SECRET})
    finally:
        running.stop()
    assert code == 0, (out, err)
    assert out.count("PASS  ") >= 12 and "FAIL" not in out
    assert not re.search(r"key_[0-9a-f]{48}", out + err)


@needs_node
def test_the_app_still_works_with_traps_wired_in(tmp_path):
    import json
    import urllib.request
    repo = copy(tmp_path, "notes")
    snare(["traps", "plan", "--dir", "."], repo)
    snare(["traps", "install", "--dir", "."], repo)
    wire.wire(repo, "node")
    running = start(repo, "node")
    try:
        req = urllib.request.Request(running.url + "/api/login", data=json.dumps({"email": "alice@example.test", "password": "alice-pw-1"}).encode(),
                                     headers={"content-type": "application/json"}, method="POST")
        with urllib.request.urlopen(req, timeout=5) as r:
            assert r.status == 200 and "sid=" in r.headers.get("set-cookie", "")
    finally:
        running.stop()


@needs_node
@needs_e2e
def test_the_generated_lock_passes_with_traps_on_and_fails_without_the_wiring(tmp_path):
    import subprocess
    repo = copy(tmp_path, "notes")
    os.symlink(MODULES, repo / "node_modules")
    (repo / "package.json").write_text('{"name": "notes-copy", "private": true}')
    snare(["traps", "plan", "--dir", "."], repo)
    snare(["traps", "install", "--dir", "."], repo)
    code, out, err = snare(["traps", "lock", "--dir", "."], repo)
    assert code == 0, (out, err)

    def run_lock():
        running = start(repo, "node")
        try:
            env = {"PATH": PATH, "HOME": str(Path.home()), "SNARE_APP_URL": running.url, "SNARE_TRAPS_SECRET": SECRET}
            done = subprocess.run([str(repo / "node_modules" / ".bin" / "e2e"), "run", "--config", "security-tests/e2e.config.ts"], cwd=repo, env=env,
                                  capture_output=True, text=True, timeout=300)
            return done.returncode, done.stdout + done.stderr
        finally:
            running.stop()
    unwired_code, unwired = run_lock()
    assert unwired_code != 0 and "SNARE TRAPS" in unwired, unwired
    wire.wire(repo, "node")
    wired_code, wired = run_lock()
    assert wired_code == 0 and "6 passed" in wired, wired


def test_verify_passes_every_new_kind_on_the_shared_plan_2_fixture(tmp_path):
    """The runtime's own fixture (runtime/fixtures/plan-2.json and static-tokens.json) served by the Python runtime, checked by the real
    `traps verify`: the plan file is built from the same traps, and the honey values sit in .snare/honey/ as snare traps install will write them."""
    import json

    from test_traps_verify import MEMENV, call, start

    from snare_scanner.traps import planner, schema
    fixtures = ROOT / "runtime" / "fixtures"
    fx = json.loads((fixtures / "plan-2.json").read_text())
    tokens = json.loads((fixtures / "static-tokens.json").read_text())
    plan, _ = planner.plan([], app=fx["app"], today="2026-12-07")
    plan.origin = fx["origin"]
    plan.traps = [t for t in plan.traps if t.type == "honey_credential"] + [
        schema.Trap(t["id"], t["type"], path=t.get("path"), file=t.get("file"), workflow=t.get("workflow"), env_names=t.get("env_names", []),
                    allowed_hosts=t.get("allowed_hosts", []), server_name=t.get("server_name"), created="2026-12-07")
        for t in fx["traps"] if t["type"] not in ("honey_credential",)]
    assert schema.validate(plan) == [], schema.validate(plan)
    schema.save(tmp_path, plan)
    (tmp_path / ".snare" / "honey").mkdir(parents=True)
    for trap_id, value in tokens.items():
        (tmp_path / ".snare" / "honey" / f"{trap_id}.txt").write_text(value + "\n")
    server, url, _ = start(plan, MEMENV, {t["id"]: t["token_sha256"] for t in fx["traps"] if t.get("token_sha256")})
    try:
        code, out, err = call(tmp_path, url, "--no-attack", env={"SNARE_REQUEST_WRITES": "yes"})
    finally:
        server.shutdown()
    assert code == 0, (out, err)
    for trap_id in ("cb-internal", "ci-main", "mcp-ops", "admin-legacy", "beacon"):
        assert f"PASS  {trap_id}" in out, out
    assert not any(v in out + err for v in tokens.values())
