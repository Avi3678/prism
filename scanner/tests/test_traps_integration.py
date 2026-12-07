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
from test_wiring_cli_e2e import PATH, Running, prism

ROOT = Path(__file__).resolve().parents[2]
BENCH = ROOT / "bench" / "dev"
SECRET = "integration-secret-0123456789abcdef0123"
spec = importlib.util.spec_from_file_location("bench_wire", ROOT / "bench" / "deception" / "wire.py")
wire = importlib.util.module_from_spec(spec)
spec.loader.exec_module(wire)

needs_node = pytest.mark.skipif(not Path(NODE).exists() or shutil.which("uv") is None, reason="node or uv is not here")
needs_e2e = pytest.mark.skipif(not (MODULES / "e2e").is_dir() or not any(p.is_dir() and any(p.glob("chromium*")) for p in BROWSERS),
                               reason="e2e or its browser is not installed here")
APP_ENV = {"PRISM_TRAPS_SECRET": SECRET, "PRISM_TRAPS_SINK": "memory"}


def copy(tmp_path, app):
    repo = tmp_path / app
    shutil.copytree(BENCH / app / "flawed", repo)
    return repo


def start(repo, language):
    # no -I for Python: it would drop the script's folder from the import path, so prism_traps.py beside server.py would not import
    argv = (lambda port: [NODE, "server.mjs"]) if language == "node" else (lambda port: [sys.executable, "server.py"])
    return Running(argv, repo, APP_ENV)


@needs_node
@pytest.mark.parametrize("app,language", [("notes", "node"), ("docs", "python")])
def test_plan_install_wire_verify_on_a_bench_app(tmp_path, app, language):
    repo = copy(tmp_path, app)
    code, out, err = prism(["traps", "plan", "--dir", "."], repo)
    assert code == 0, (out, err)
    code, out, err = prism(["traps", "install", "--dir", "."], repo)
    assert code == 0, (out, err)
    assert ("prism-traps/prism-traps.mjs" if language == "node" else "prism_traps.py") in out
    assert SECRET not in out
    wire.wire(repo, language)
    running = start(repo, language)
    try:
        code, out, err = prism(["traps", "verify", "--url", running.url, "--no-attack", "--dir", "."], repo, {"PRISM_REQUEST_WRITES": "yes", "PRISM_TRAPS_SECRET": SECRET})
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
    prism(["traps", "plan", "--dir", "."], repo)
    prism(["traps", "install", "--dir", "."], repo)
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
    prism(["traps", "plan", "--dir", "."], repo)
    prism(["traps", "install", "--dir", "."], repo)
    code, out, err = prism(["traps", "lock", "--dir", "."], repo)
    assert code == 0, (out, err)

    def run_lock():
        running = start(repo, "node")
        try:
            env = {"PATH": PATH, "HOME": str(Path.home()), "PRISM_APP_URL": running.url, "PRISM_TRAPS_SECRET": SECRET}
            done = subprocess.run([str(repo / "node_modules" / ".bin" / "e2e"), "run", "--config", "security-tests/e2e.config.ts"], cwd=repo, env=env,
                                  capture_output=True, text=True, timeout=300)
            return done.returncode, done.stdout + done.stderr
        finally:
            running.stop()
    unwired_code, unwired = run_lock()
    assert unwired_code != 0 and "PRISM TRAPS" in unwired, unwired
    wire.wire(repo, "node")
    wired_code, wired = run_lock()
    assert wired_code == 0 and "6 passed" in wired, wired
