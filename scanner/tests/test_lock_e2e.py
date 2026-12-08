"""snare lock, for real: the generated files are run by e2e itself (offline, no model) against a loopback fixture app in three versions.
flawed must FAIL (the attack works), fixed must PASS, over-blocking (the owner is locked out too) must FAIL with a clear message.
Skipped where e2e or its browser is not installed (runner/e2e: npm ci --ignore-scripts, and the browser the e2e engine uses)."""
import json
import os
import shutil
import socket
import subprocess
import time
from pathlib import Path

import pytest
from exploit_fixtures import INVOICE

from snare_scanner import lock

ROOT = Path(__file__).resolve().parents[2]
MODULES = ROOT / "runner" / "e2e" / "node_modules"
APP = Path(__file__).with_name("lock_fixture") / "app.mjs"
NODE = shutil.which("node") or "/usr/local/bin/node"
BROWSERS = [Path.home() / "Library/Caches/ms-playwright", Path.home() / ".cache/ms-playwright"]
WRITE = {"kind": "write", "as": "signed_out", "method": "POST", "path": "/api/posts", "json": {"title": "{marker}"},
         "read_back": {"as": "admin", "path": "/api/posts"}}

RACE = {"name": "coupon-once", "as": "A", "concurrency": 10, "request": {"method": "POST", "path": "/api/coupons/redeem", "json": {"code": "SAVE10"}},
        "expect": {"max_success": 1}, "read_back": {"method": "GET", "path": "/api/me/credits", "json_path": "$.credits", "max_increase": 10, "as": "A"}}

pytestmark = pytest.mark.skipif(not (MODULES / "e2e").is_dir() or not Path(NODE).exists() or not any(p.is_dir() and any(p.glob("chromium*")) for p in BROWSERS),
                                reason="e2e or its browser is not installed here")


def free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


@pytest.fixture(scope="module")
def project(tmp_path_factory):
    repo = tmp_path_factory.mktemp("lockproj")
    os.symlink(MODULES, repo / "node_modules")
    (repo / "package.json").write_text('{"name": "lockproj", "private": true}')
    (repo / "exploits").mkdir()
    (repo / "exploits" / "invoice-read-by-another-account.json").write_text(json.dumps(INVOICE | {"vars": {"invoice": {"capture": {
        "as": "A", "path": "/invoices", "link": "/invoices/{invoice}"}, "pinned": "4821"}}}))
    (repo / ".snare" / "proofs").mkdir(parents=True)
    (repo / ".snare" / "proofs" / "visitor-can-publish.json").write_text(json.dumps({
        "snare_write_proof": 1, "name": "visitor-can-publish", "title": "t", "suspect": None, "candidate": WRITE, "proof": {"saved_at": "2026-12-03", "summary": "x"}}))
    (repo / ".snare" / "race-proofs").mkdir()
    (repo / ".snare" / "race-proofs" / "coupon-once.json").write_text(json.dumps({
        "snare_race_proof": 1, "name": "coupon-once", "rule": RACE, "proof": {"saved_at": "2026-12-04", "summary": "x"}}))
    assert lock.compile_all(repo).written
    return repo


def e2e(repo: Path, mode: str, auth: str = "", extra: dict | None = None) -> tuple[int, str]:
    port = free_port()
    app = subprocess.Popen([NODE, str(APP), str(port), mode], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, env={**os.environ, "FIXTURE_AUTH": auth})
    try:
        for _ in range(50):
            try:
                socket.create_connection(("127.0.0.1", port), timeout=0.2).close()
                break
            except OSError:
                time.sleep(0.1)
        env = {"PATH": f"{Path(NODE).parent}:/usr/bin:/bin", "HOME": str(Path.home()), "SNARE_APP_URL": f"http://127.0.0.1:{port}",
               "SNARE_A_USERNAME": "ana", "SNARE_A_PASSWORD": "fixture-pass-ana", "SNARE_B_USERNAME": "ben", "SNARE_B_PASSWORD": "fixture-pass-ben",
               "SNARE_ADMIN_USERNAME": "root", "SNARE_ADMIN_PASSWORD": "fixture-pass-root", "SNARE_REQUEST_WRITES": "yes",
               "E2E_TELEMETRY_DEBUG": "1", **(extra or {})}  # debug prints what would be sent and sends nothing: the config must leave nothing to print
        done = subprocess.run([str(repo / "node_modules" / ".bin" / "e2e"), "run", "--config", "security-tests/e2e.config.ts"], cwd=repo, env=env, capture_output=True, text=True, timeout=240)
        return done.returncode, done.stdout + done.stderr
    finally:
        app.terminate()
        app.wait(timeout=10)


def test_a_flawed_app_fails_both_locks_and_nothing_is_sent_to_e2e(project):
    code, out = e2e(project, "flawed")
    assert code != 0 and out.count("BLOCK FAILED") >= 3
    assert "account B received" in out and "signed-out visitor" in out
    assert "identical POST /api/coupons/redeem requests" in out and "went from 0 to" in out
    assert "[telemetry]" not in out


def test_a_fixed_app_passes_both_locks(project):
    code, out = e2e(project, "fixed")
    assert code == 0, out
    assert "3 passed" in out


def test_an_over_blocking_fix_fails_with_a_clear_message(project):
    code, out = e2e(project, "overblock")
    assert code != 0 and out.count("CONTROL FAILED") >= 3
    assert "locked down" in out and "block the owner" in out


# -- apps that sign in through a JSON route: no form at all, cookies or a bearer token ----------------------------------------------------

API = {"SNARE_SIGN_IN_API": "/api/login", "SNARE_SIGN_IN_BODY": '{"username":"{username}","password":"{password}"}'}


def token_of(name: str) -> str:
    import hashlib

    return "fixture-token-" + hashlib.sha256(f":{name}".encode()).hexdigest()[:16]


def test_the_locks_sign_in_through_a_json_route_that_sets_a_cookie(project):
    code, out = e2e(project, "flawed", "json-cookie", API)
    assert code != 0 and out.count("BLOCK FAILED") >= 3 and "account B received" in out, out
    code, out = e2e(project, "fixed", "json-cookie", API)
    assert code == 0 and "3 passed" in out, out


def test_the_locks_sign_in_with_a_bearer_token_and_the_token_is_never_written_or_printed(project):
    env = {**API, "SNARE_SIGN_IN_TOKEN": "$.data.token"}
    code, out = e2e(project, "flawed", "json-bearer", env)  # this app accepts ONLY the bearer token: a pass or a fail here proves it was sent
    assert code != 0 and out.count("BLOCK FAILED") >= 3 and "account B received" in out, out
    code2, out2 = e2e(project, "fixed", "json-bearer", env)
    assert code2 == 0 and "3 passed" in out2, out2
    everything = "\n".join(p.read_text(errors="replace") for p in project.rglob("*") if p.is_file() and "node_modules" not in p.parts and ".git" not in p.parts)
    for name in ("ana", "ben", "root"):
        assert token_of(name) not in out + out2 + everything  # not in the e2e output, not in any generated lock or file
    assert "fixture-pass-" not in everything  # and no password


def test_a_wrong_token_path_fails_the_lock_with_the_setting_named_and_no_value(project):
    code, out = e2e(project, "flawed", "json-bearer", {**API, "SNARE_SIGN_IN_TOKEN": "$.nothing"})
    assert code != 0 and "SNARE_SIGN_IN_TOKEN" in out and "Nothing was checked" in out and token_of("ana") not in out


def test_a_sign_in_route_on_another_address_fails_the_lock_and_sends_nothing(project):
    code, out = e2e(project, "flawed", "json-cookie", {**API, "SNARE_SIGN_IN_API": "http://127.0.0.1:1/api/login"})
    assert code != 0 and "same address as your app" in out
