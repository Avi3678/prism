import json
import time
from pathlib import Path

from fastapi.testclient import TestClient

from snare_scanner import jobs
from snare_scanner.api import create_app
from snare_scanner.findings import Finding, Proof
from snare_scanner.jobs import ScanJob, run_scan
from snare_scanner.lifecycle import Previous
from snare_scanner.signing import sign
from snare_scanner.store import MemoryStore


def job(**kw):
    base = dict(scan_id="s1", workspace_id="w1", repository_id="r1", installation_id=1, full_name="acme/app", branch="main", expires_at=int(time.time()) + 300)
    return ScanJob(**{**base, **kw})


async def test_the_clone_is_deleted_and_findings_written(monkeypatch):
    seen = {}

    async def fake_clone(j, dest: Path):
        (dest / "a.txt").write_text("x")
        seen["dir"] = dest
        return "abc123"

    secret = Finding(fingerprint="fp1", lane="basics", kind="secret", title="t", impact="i", severity="critical",
                     proven=True, proof_level="code", proofs=[Proof(kind="committed_secret", summary="sk_l****")], locations=[], fix="")

    async def fake_scan(d):
        return [secret], {"gitleaks": {"status": "ok", "reason": None}, "trivy": {"status": "not_run", "reason": "binary not installed"}}

    monkeypatch.setattr(jobs.basics, "scan", fake_scan)
    store = MemoryStore(previous={"r1": [Previous("fp-old", "new")]})
    await run_scan(job(), store, fake_clone)
    assert not seen["dir"].exists()
    assert store.scans["s1"]["status"] == "partial" and store.scans["s1"]["commit_sha"] == "abc123"
    assert store.statuses == {"fp1": "new", "fp-old": "fixed"}


async def test_a_failed_clone_fails_the_scan_with_a_plain_reason():
    async def broken(j, dest):
        raise RuntimeError("repository not found")

    store = MemoryStore()
    await run_scan(job(), store, broken)
    assert store.scans["s1"]["status"] == "failed" and "repository not found" in store.scans["s1"]["error"]


def test_the_api_refuses_bad_signatures_and_expired_jobs():
    async def clone(j, d):
        return "x"

    client = TestClient(create_app(MemoryStore(), "k", clone))
    text = job().model_dump_json()
    assert client.post("/scans", json={"job": text, "signature": "bad"}).status_code == 401
    old = job(expires_at=1).model_dump_json()
    assert client.post("/scans", json={"job": old, "signature": sign(old, "k")}).status_code == 410
    assert client.post("/scans", json={"job": text, "signature": sign(text, "k")}).status_code == 202


async def test_a_clone_error_never_leaks_the_token(monkeypatch):
    import subprocess as sp
    from snare_scanner import api, github

    monkeypatch.setenv("GITHUB_APP_ID", "1")
    monkeypatch.setenv("GITHUB_APP_PRIVATE_KEY", "k")
    monkeypatch.setattr(github, "installation_token", lambda *a: "ghs_SECRET")

    def boom(argv, **k):
        raise sp.CalledProcessError(128, argv)

    monkeypatch.setattr(api.subprocess, "run", boom)
    store = MemoryStore()
    await run_scan(job(), store, api.github_clone)
    assert store.scans["s1"]["status"] == "failed" and "ghs_SECRET" not in store.scans["s1"]["error"]


def test_the_repository_list_route_is_signed():
    async def clone(j, d):
        return "x"

    client = TestClient(create_app(MemoryStore(), "k", clone, list_repos=lambda i: [{"id": 1, "full_name": "acme/app", "default_branch": "main"}]))
    text = json.dumps({"installation_id": 7, "expires_at": int(time.time()) + 60})
    assert client.post("/installations/repositories", json={"job": text, "signature": "bad"}).status_code == 401
    r = client.post("/installations/repositories", json={"job": text, "signature": sign(text, "k")})
    assert r.status_code == 200 and r.json()[0]["full_name"] == "acme/app"
