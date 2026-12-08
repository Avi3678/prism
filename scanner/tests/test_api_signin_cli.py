"""The real `snare matrix --json` command against the bench dev app "notes" (served by bench/tools/serve.mjs), signing in through its JSON login
route with only the test accounts and SNARE_SIGN_IN_API: no pre-made session, no browser, no form. Flawed must give a proven lower-role success,
fixed none. A bearer-token copy of the same app (its manifest says bearer) is used with SNARE_SIGN_IN_TOKEN: the token must never appear in any output."""
from __future__ import annotations

import json
import os
import shutil
import subprocess
import tempfile
import time
from contextlib import contextmanager
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
NODE = shutil.which("node", path="/usr/local/bin:" + os.environ.get("PATH", "")) or "/usr/local/bin/node"
SERVE = ROOT / "bench" / "tools" / "serve.mjs"
SNARE = ROOT / "plugin" / "cli" / "snare.mjs"
NOTES = ROOT / "bench" / "dev" / "notes"
ACCOUNTS = {"SNARE_A_USERNAME": "alice@example.test", "SNARE_A_PASSWORD": "alice-pw-1", "SNARE_B_USERNAME": "bob@example.test", "SNARE_B_PASSWORD": "bob-pw-2",
            "SNARE_ADMIN_USERNAME": "admin@example.test", "SNARE_ADMIN_PASSWORD": "admin-pw-3"}
TOKENS = {"u1": "notes-token-u1-9f3a1c7d2b8e4a60", "u2": "notes-token-u2-9f3a1c7d2b8e4a60", "u3": "notes-token-u3-9f3a1c7d2b8e4a60"}

pytestmark = pytest.mark.skipif(not (ROOT / "plugin" / "cli" / "snare.mjs").exists() or not Path(NODE).exists(), reason="node or the CLI is missing")


@contextmanager
def serve(tmp: Path, app: str, variant: str, root: Path | None = None):
    out = Path(tempfile.mkdtemp(prefix=f"serve-{app}-{variant}-", dir=tmp))
    cmd = [NODE, str(SERVE), "--app", app, "--variant", variant, "--out", str(out)] + (["--root", str(root)] if root else [])
    p = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, text=True, env={"PATH": f"{Path(NODE).parent}:/usr/bin:/bin"})
    try:
        line = p.stdout.readline()
        info = json.loads(line)
        yield info["address"], Path(info["source"])
    finally:
        p.terminate()
        p.wait(timeout=10)


def matrix(source: Path, url: str, extra: dict) -> tuple[dict, str, str]:
    uv = shutil.which("uv", path=os.environ.get("PATH", "")) or "/usr/local/bin/uv"
    env = {"PATH": f"{Path(NODE).parent}:{Path(uv).parent}:/usr/bin:/bin", "HOME": str(Path.home()), **ACCOUNTS, **extra}
    done = subprocess.run([NODE, str(SNARE), "matrix", "--url", url, "--json"], cwd=source, env=env, capture_output=True, text=True, timeout=180)
    assert done.stdout.strip(), done.stderr[-1500:]
    return json.loads(done.stdout), done.stdout, done.stderr


API = {"SNARE_SIGN_IN_API": "/api/login", "SNARE_SIGN_IN_BODY": '{"email":"{username}","password":"{password}"}'}


def lower_role_successes(result: dict) -> list[dict]:
    return [p for p in result["proven"] if p["lane"] == "matrix"]


def test_flawed_notes_has_a_proven_lower_role_success_through_the_json_login(tmp_path):
    with serve(tmp_path, "notes", "flawed") as (url, source):
        result, out, err = matrix(source, url, API)
    assert len(lower_role_successes(result)) >= 1
    assert any(r["finding"] and r["roles"]["B"] == "allowed" for r in result["matrix"]["routes"])
    assert not (source / ".snare" / "sessions").exists()  # no session was made by hand
    for password in ("alice-pw-1", "bob-pw-2", "admin-pw-3"):
        assert password not in out + err


def test_fixed_notes_has_none(tmp_path):
    with serve(tmp_path, "notes", "fixed") as (url, source):
        result, out, err = matrix(source, url, API)
    assert lower_role_successes(result) == []
    assert any(r["roles"]["A"] == "allowed" for r in result["matrix"]["routes"])  # the accounts really signed in: a clean result, not a blind one


def bearer_set(tmp: Path) -> Path:
    """A copy of the notes dev app whose login answers {"token": ...} and whose routes accept only `Authorization: Bearer <token>`: its manifest says bearer."""
    root = tmp / "bearer-set"
    shutil.copytree(NOTES, root / "notes")
    manifest = json.loads((root / "notes" / "manifest.json").read_text())
    manifest["auth"] = {"type": "bearer", "login": {"method": "POST", "path": "/api/login", "body": {"email": "{{email}}", "password": "{{password}}"}},
                        "tokenPath": "$.token", "header": "Authorization", "prefix": "Bearer "}
    (root / "notes" / "manifest.json").write_text(json.dumps(manifest))
    for variant in ("flawed", "fixed", "clean"):
        http, server = root / "notes" / variant / "http.mjs", root / "notes" / variant / "server.mjs"
        h, s = http.read_text(), server.read_text()
        a = 'req.userId = sessions.get(req.cookies.sid) || null;'
        b = 'req.userId = sessions.get(/^Bearer (notes-token-[\\w-]+)$/.exec(req.headers.authorization || "")?.[1] ?? "") || null;'
        c = '''      const sid = crypto.randomBytes(16).toString("hex");
      sessions.set(sid, userId);
      res.setHeader("Set-Cookie", `sid=${sid}; HttpOnly; Path=/; SameSite=Lax`);
      return sid;'''
        d = '''      const token = `notes-token-${userId}-9f3a1c7d2b8e4a60`;
      sessions.set(token, userId);
      return token;'''
        e = "  app.startSession(res, u.id);\n  res.json(200, { ok: true, user: view(u) });"
        f = "  const token = app.startSession(res, u.id);\n  res.json(200, { ok: true, token, user: view(u) });"
        assert a in h and c in h and e in s, variant
        http.write_text(h.replace(a, b).replace(c, d))
        server.write_text(s.replace(e, f))
    return root


def test_a_bearer_app_is_checked_with_a_token_and_the_token_never_appears(tmp_path):
    root = bearer_set(tmp_path)
    env = {**API, "SNARE_SIGN_IN_TOKEN": "$.token"}
    with serve(tmp_path, "notes", "flawed", root) as (url, source):
        result, out, err = matrix(source, url, env)
        flawed_files = {p: p.read_text(errors="replace") for p in source.rglob("*") if p.is_file()}
    assert len(lower_role_successes(result)) >= 1
    with serve(tmp_path, "notes", "flawed", root) as (url3, source3):  # the same command the MCP tool runs: its answer is this output, relayed
        uv = shutil.which("uv", path=os.environ.get("PATH", "")) or "/usr/local/bin/uv"
        env = {"PATH": f"{Path(NODE).parent}:{Path(uv).parent}:/usr/bin:/bin", "HOME": str(Path.home()), **ACCOUNTS, **env}
        sent = subprocess.run([NODE, str(SNARE), "request", "send", "--as", "A", "--path", "/api/me", "--url", url3], cwd=source3, env=env,
                              capture_output=True, text=True, timeout=120)
        mcp_like = sent.stdout + sent.stderr
        assert json.loads(sent.stdout)["status"] == 200
    env = {**API, "SNARE_SIGN_IN_TOKEN": "$.token"}
    with serve(tmp_path, "notes", "fixed", root) as (url2, source2):
        fixed, out2, err2 = matrix(source2, url2, env)
    assert lower_role_successes(fixed) == [] and any(r["roles"]["A"] == "allowed" for r in fixed["matrix"]["routes"])
    seen = mcp_like + out + err + out2 + err2 + "\n".join(flawed_files.values()) + "\n".join(p.read_text(errors="replace") for p in source2.rglob("*") if p.is_file())
    for token in TOKENS.values():
        assert token not in seen  # not in the JSON output, the report, the request log or any file Snare wrote
    assert (source / ".snare" / "request-log.jsonl").exists()


def test_without_the_token_setting_a_bearer_app_is_not_checked_not_passed(tmp_path):
    root = bearer_set(tmp_path)
    with serve(tmp_path, "notes", "flawed", root) as (url, source):
        result, out, err = matrix(source, url, API)  # the login answer holds a token and no cookie: no SNARE_SIGN_IN_TOKEN
    assert lower_role_successes(result) == []
    assert any("SNARE_SIGN_IN_TOKEN" in json.dumps(n) and "not checked" in json.dumps(n).lower() for n in result["not_checked"])
