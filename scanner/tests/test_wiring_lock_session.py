"""Locks restore a saved session (prism signin) at run time, for real: sessions are captured by Prism's own browser capture (the signin real-browser
approach: /sso/<user> on the fixture app plays a single sign-on bounce), then `npx e2e run` runs the generated locks with NO password anywhere.
flawed must FAIL, fixed must PASS, and an app that no longer accepts the saved session (or one whose cookie has run out) must FAIL with "sign in again"."""
import io
import json
import os
import shutil
import socket
import stat
import subprocess
import time
import urllib.request
from pathlib import Path

import pytest
from exploit_fixtures import INVOICE

from prism_scanner import lock, local, signin
from test_lock_e2e import BROWSERS, MODULES, NODE, WRITE, APP, free_port

pytestmark = pytest.mark.skipif(not (MODULES / "e2e").is_dir() or not Path(NODE).exists() or not any(p.is_dir() and any(p.glob("chromium*")) for p in BROWSERS),
                                reason="e2e or its browser is not installed here")
USERS = {"A": "ana", "B": "ben", "admin": "root"}


def start(port: int, mode: str, salt: str = ""):
    app = subprocess.Popen([NODE, str(APP), str(port), mode, salt], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    for _ in range(50):
        try:
            socket.create_connection(("127.0.0.1", port), timeout=0.2).close()
            return app
        except OSError:
            time.sleep(0.1)
    app.terminate()
    raise RuntimeError("the fixture app did not start")


def stop(app):
    app.terminate()
    app.wait(timeout=10)


@pytest.fixture(scope="module")
def project(tmp_path_factory):
    repo = tmp_path_factory.mktemp("locksession")
    os.symlink(MODULES, repo / "node_modules")
    (repo / "package.json").write_text('{"name": "locksession", "private": true}')
    (repo / "exploits").mkdir()
    (repo / "exploits" / "invoice-read-by-another-account.json").write_text(json.dumps(INVOICE | {"vars": {"invoice": {"capture": {
        "as": "A", "path": "/invoices", "link": "/invoices/{invoice}"}, "pinned": "4821"}}}))
    (repo / ".prism" / "proofs").mkdir(parents=True)
    (repo / ".prism" / "proofs" / "visitor-can-publish.json").write_text(json.dumps({
        "prism_write_proof": 1, "name": "visitor-can-publish", "title": "t", "suspect": None, "candidate": WRITE, "proof": {"saved_at": "2026-12-03", "summary": "x"}}))
    assert lock.compile_all(repo).written
    port = free_port()  # a session is bound to its origin, so every copy of the app in this module uses this port
    app = start(port, "flawed")
    try:
        url = f"http://127.0.0.1:{port}"
        for role, user in USERS.items():
            before = int(urllib.request.urlopen(f"{url}/__sso-visits").read())  # the browser opens (and the bounce happens) before Enter is awaited

            def person_presses_enter(engine, err, stdin, seconds, before=before):
                end = time.monotonic() + 60
                while time.monotonic() < end:
                    if int(urllib.request.urlopen(f"{url}/__sso-visits").read()) > before:
                        time.sleep(1.0)  # let the browser land on the signed-in page
                        return True
                    time.sleep(0.2)
                return False
            out, err = io.StringIO(), io.StringIO()
            code = signin.capture(repo, role, url, allow_remote=False, env={k: v for k, v in os.environ.items() if k in ("PATH", "HOME")}, out=out, err=err,
                                  sign_in_path=f"/sso/{user}", is_tty=lambda: True, engine=signin.Browser(local.HARNESS, headed=False), wait=person_presses_enter)
            assert code == 0, err.getvalue()
    finally:
        stop(app)
    return repo, port


def run_locks(repo: Path, port: int, mode: str, salt: str = "", extra_env=None) -> tuple[int, str]:
    app = start(port, mode, salt)
    try:
        env = {"PATH": f"{Path(NODE).parent}:/usr/bin:/bin", "HOME": str(Path.home()), "PRISM_APP_URL": f"http://127.0.0.1:{port}",
               "PRISM_REQUEST_WRITES": "yes", **(extra_env or {})}  # no password of any account is set
        done = subprocess.run([str(repo / "node_modules" / ".bin" / "e2e"), "run", "--config", "security-tests/e2e.config.ts"], cwd=repo, env=env, capture_output=True, text=True, timeout=240)
        return done.returncode, done.stdout + done.stderr
    finally:
        stop(app)


def test_the_captured_sessions_are_private_files_and_no_lock_holds_a_cookie(project):
    repo, port = project
    for role in USERS:
        f = repo / ".prism" / "sessions" / f"{role}.json"
        assert stat.S_IMODE(f.stat().st_mode) == 0o600
    sids = [c["value"] for role in USERS for c in json.loads((repo / ".prism" / "sessions" / f"{role}.json").read_text())["cookies"]]
    for p in (repo / "security-tests").rglob("*.ts"):
        assert not any(v in p.read_text() for v in sids)  # read at run time, never copied into a test file


def test_a_flawed_app_fails_both_locks_with_sessions_restored_from_the_saved_files(project):
    repo, port = project
    code, out = run_locks(repo, port, "flawed")
    assert code != 0 and out.count("BLOCK FAILED") >= 2, out
    assert "account B received" in out and "sign in again" not in out and "no test account" not in out


def test_a_fixed_app_passes_both_locks_with_sessions_restored_from_the_saved_files(project):
    repo, port = project
    code, out = run_locks(repo, port, "fixed")
    assert code == 0, out
    assert "2 passed" in out


def test_a_session_the_app_no_longer_accepts_fails_every_lock_with_sign_in_again_never_a_pass(project):
    repo, port = project
    code, out = run_locks(repo, port, "fixed", salt="the-app-forgot-everyone")
    assert code != 0 and "passed" not in out.replace("0 passed", ""), out
    assert out.count("run prism signin") >= 2 and "sign in again" in out.lower()


def test_a_session_whose_cookie_has_run_out_fails_with_sign_in_again_before_anything_is_sent(project):
    repo, port = project
    f = repo / ".prism" / "sessions" / "A.json"
    original = f.read_text()
    try:
        data = json.loads(original)
        for c in data["cookies"]:
            c["expires"] = int(time.time()) - 60
        f.write_text(json.dumps(data))
        f.chmod(0o600)
        code, out = run_locks(repo, port, "fixed")
        assert code != 0 and "run prism signin A again" in out, out
    finally:
        f.write_text(original)
        f.chmod(0o600)


def test_a_session_file_other_users_can_read_is_refused(project):
    repo, port = project
    f = repo / ".prism" / "sessions" / "A.json"
    try:
        f.chmod(0o644)
        code, out = run_locks(repo, port, "fixed")
        assert code != 0 and "can be read by other users" in out, out
    finally:
        f.chmod(0o600)


def test_a_password_wins_over_a_saved_session_unless_the_person_prefers_the_session(project):
    repo, port = project
    creds = {"PRISM_A_USERNAME": "ana", "PRISM_A_PASSWORD": "fixture-pass-ana", "PRISM_B_USERNAME": "ben", "PRISM_B_PASSWORD": "fixture-pass-ben",
             "PRISM_ADMIN_USERNAME": "root", "PRISM_ADMIN_PASSWORD": "fixture-pass-root"}
    # the app has forgotten every saved session, so passing proves the passwords were used
    code, out = run_locks(repo, port, "fixed", salt="forgot", extra_env=creds)
    assert code == 0 and "2 passed" in out, out
    # the same app, with the person's preference for the saved sessions: they are dead, so it fails
    code, out = run_locks(repo, port, "fixed", salt="forgot", extra_env={**creds, "PRISM_PREFER_SESSION": "yes"})
    assert code != 0 and "run prism signin" in out, out
