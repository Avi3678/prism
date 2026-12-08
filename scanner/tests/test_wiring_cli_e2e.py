"""The whole chain through the real command line, no seeded runner and no fake: a bench dev app (flawed and its fixed twin) is started, the seeded
accounts' sessions are saved the way snare signin saves them, and `snare matrix --url ... --json` runs as a person would run it.
Then, on the lock fixture app (the bench apps have no sign-in page, no ids Snare's ownership rule accepts and no write that reads back, and they
are scored, so they are not changed), `snare lock` writes the tests and `npx e2e run --config security-tests/e2e.config.ts` runs them: flawed FAILS, fixed PASSES.
Bench apps are only read here (bench/dev). Needs Node 24 (Snare refuses 22), uv, and for the lock half e2e and its browser."""
import json
import os
import shutil
import socket
import subprocess
import time
import urllib.request
from pathlib import Path

import pytest
from exploit_fixtures import INVOICE
from test_lock_e2e import APP as LOCK_APP, BROWSERS, MODULES, NODE, WRITE

from snare_scanner import signin

ROOT = Path(__file__).resolve().parents[2]
CLI = ROOT / "plugin" / "cli" / "snare.mjs"
BENCH = ROOT / "bench" / "dev"
PATH = f"{Path(NODE).parent}:{os.environ.get('PATH', '')}"

needs_node = pytest.mark.skipif(not Path(NODE).exists() or not (BENCH / "notes").is_dir() or shutil.which("uv") is None, reason="node, uv or the bench apps are not here")
needs_e2e = pytest.mark.skipif(not (MODULES / "e2e").is_dir() or not any(p.is_dir() and any(p.glob("chromium*")) for p in BROWSERS), reason="e2e or its browser is not installed here")


def free_port() -> int:
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


class Running:
    def __init__(self, argv, cwd, env):
        self.port = free_port()
        self.url = f"http://127.0.0.1:{self.port}"
        self.proc = subprocess.Popen(argv(self.port), cwd=cwd, env={"PATH": PATH, "PORT": str(self.port), **env}, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        for _ in range(100):
            try:
                socket.create_connection(("127.0.0.1", self.port), timeout=0.2).close()
                return
            except OSError:
                time.sleep(0.1)
        self.stop()
        raise RuntimeError("the app did not start")

    def stop(self):
        self.proc.terminate()
        self.proc.wait(timeout=10)


def snare(args, cwd, extra_env=None):
    env = {"PATH": PATH, "HOME": str(Path.home()), **(extra_env or {})}
    done = subprocess.run([NODE, str(CLI), *args], cwd=cwd, env=env, capture_output=True, text=True, timeout=300)
    return done.returncode, done.stdout, done.stderr


def cookies_after(request) -> list[dict]:
    class NoRedirect(urllib.request.HTTPRedirectHandler):
        def redirect_request(self, *a, **k):
            return None

    opener = urllib.request.build_opener(NoRedirect)
    try:
        r = opener.open(request, timeout=10)
    except urllib.error.HTTPError as e:
        r = e
    out = []
    for c in r.headers.get_all("Set-Cookie") or []:
        name, _, value = c.split(";")[0].partition("=")
        out.append({"name": name, "value": value, "domain": "127.0.0.1", "path": "/", "expires": None, "secure": False, "httpOnly": True, "sameSite": "Lax"})
    assert out, "the app set no cookie"
    return out


# -- the matrix, through the command line, on a bench dev app -----------------------------------------------------------------------------------

def matrix_run(tmp_path, variant):
    src = BENCH / "notes" / variant
    manifest = json.loads((BENCH / "notes" / "manifest.json").read_text())
    repo = tmp_path / variant
    (repo / ".snare").mkdir(parents=True)
    for f in src.iterdir():
        shutil.copy(f, repo / f.name)
    (repo / ".snare" / ".gitignore").write_text("*\n")
    (repo / ".snare" / "local.env").write_text("SNARE_REQUEST_WRITES=yes\n")
    app = Running(lambda port: [NODE, "server.mjs"], src, {})
    try:
        for role, who in (("A", "A"), ("B", "B"), ("admin", "admin")):
            account = manifest["accounts"][who]
            req = urllib.request.Request(app.url + "/api/login", data=json.dumps({"email": account["email"], "password": account["password"]}).encode(),
                                         headers={"Content-Type": "application/json"}, method="POST")
            signin.save(repo, role, app.url, cookies_after(req), "/api/me")  # as snare signin would have saved it: no password is set anywhere
        assert "PASSWORD" not in (repo / ".snare" / "local.env").read_text()
        snare(["attack", "--lanes", "secrets", "--dir", "."], repo)  # leaves .snare/report/report.json for the matrix to join
        code, out, err = snare(["matrix", "--url", app.url, "--json"], repo)
        return repo, code, json.loads(out), err
    finally:
        app.stop()


@needs_node
def test_snare_matrix_cli_proves_a_lower_role_success_on_the_flawed_bench_app_and_adds_the_matrix_key_to_report_json(tmp_path):
    repo, code, data, err = matrix_run(tmp_path, "flawed")
    assert code == 1, (code, err, data.get("not_checked"))
    assert len(data["proven"]) >= 1, data
    report = json.loads((repo / ".snare" / "report" / "report.json").read_text())
    assert report["matrix"]["routes"] and report["matrix"] == data["matrix"]
    roles = {role for row in report["matrix"]["routes"] for role in row["roles"]}
    assert {"signed_out", "A", "B", "admin"} <= roles  # the saved sessions were used as roles
    lower = [row for row in report["matrix"]["routes"] if row["finding"] and any(row["roles"].get(r) == "allowed" for r in ("signed_out", "B"))]
    assert lower, "no route shows a lower role allowed and carries a finding id"
    assert not (repo / ".snare" / "local.env").read_text().count("PASSWORD")


@needs_node
def test_snare_matrix_cli_proves_nothing_on_the_fixed_twin(tmp_path):
    repo, code, data, err = matrix_run(tmp_path, "fixed")
    assert data["proven"] == [] and code != 1, (code, data["proven"])
    report = json.loads((repo / ".snare" / "report" / "report.json").read_text())
    assert report["matrix"]["routes"] and not any(row["finding"] for row in report["matrix"]["routes"])


# -- snare lock and e2e, through the command line, on the lock fixture app ----------------------------------------------------------------------

def lock_repo(tmp_path):
    repo = tmp_path / "lockrepo"
    repo.mkdir()
    os.symlink(MODULES, repo / "node_modules")
    (repo / "package.json").write_text('{"name": "lockrepo", "private": true}')
    (repo / ".snare" / "proofs").mkdir(parents=True)
    (repo / "exploits").mkdir()
    (repo / "exploits" / "invoice-read-by-another-account.json").write_text(json.dumps(INVOICE | {"vars": {"invoice": {"capture": {
        "as": "A", "path": "/invoices", "link": "/invoices/{invoice}"}, "pinned": "4821"}}}))
    (repo / ".snare" / "proofs" / "visitor-can-publish.json").write_text(json.dumps({
        "snare_write_proof": 1, "name": "visitor-can-publish", "title": "t", "suspect": None, "candidate": WRITE, "proof": {"saved_at": "2026-12-03", "summary": "x"}}))
    (repo / ".snare" / "local.env").write_text("SNARE_REQUEST_WRITES=yes\n")
    return repo


def lock_run(repo, mode):
    app = Running(lambda port: [NODE, str(LOCK_APP), str(port), mode], repo, {})
    try:
        for role, user in (("A", "ana"), ("B", "ben"), ("admin", "root")):
            req = urllib.request.Request(app.url + "/login", data=f"username={user}&password=fixture-pass-{'root' if user == 'root' else user}".encode(), method="POST")
            signin.save(repo, role, app.url, cookies_after(req), "/invoices")
        env = {"PATH": PATH, "HOME": str(Path.home()), "SNARE_APP_URL": app.url, "SNARE_REQUEST_WRITES": "yes"}
        done = subprocess.run([str(repo / "node_modules" / ".bin" / "e2e"), "run", "--config", "security-tests/e2e.config.ts"], cwd=repo, env=env, capture_output=True, text=True, timeout=240)
        return done.returncode, done.stdout + done.stderr
    finally:
        app.stop()


@needs_node
@needs_e2e
def test_snare_lock_cli_writes_the_tests_and_e2e_fails_on_the_flawed_app_and_passes_on_the_fixed_one(tmp_path):
    repo = lock_repo(tmp_path)
    code, out, err = snare(["lock", "--dir", "."], repo)
    assert code == 0, (out, err)
    assert (repo / "security-tests" / "invoice-read-by-another-account.e2e.ts").is_file() and (repo / "security-tests" / "visitor-can-publish.e2e.ts").is_file()
    flawed_code, flawed = lock_run(repo, "flawed")
    assert flawed_code != 0 and flawed.count("BLOCK FAILED") >= 2, flawed
    fixed_code, fixed = lock_run(repo, "fixed")
    assert fixed_code == 0 and "2 passed" in fixed, fixed
    for role in ("A", "B", "admin"):  # a cookie value is in the session files only, never in a generated test
        values = [c["value"] for c in json.loads((repo / ".snare" / "sessions" / f"{role}.json").read_text())["cookies"]]
        for p in (repo / "security-tests").rglob("*.ts"):
            assert not any(v in p.read_text() for v in values)
