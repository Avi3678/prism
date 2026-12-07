import json
import time

from fastapi.testclient import TestClient

from prism_scanner.api import create_app
from prism_scanner.runs import JobSecrets, MemoryRunStore, callback_key, dispatch_once, fetch_secrets
from prism_scanner.signing import sign
from prism_scanner.store import MemoryStore


def store():
    s = MemoryRunStore()
    s.runs["r1"] = {"id": "r1", "workspace_id": "w1", "kind": "attack", "target_id": "t1", "database_id": None, "status": "queued", "mode": "quick"}
    s.targets["t1"] = {"id": "t1", "url": "https://app.example.com"}
    s.job_secrets["r1"] = JobSecrets(accounts={"A": {"sign_in_url": "https://app.example.com/login", "username": "a", "password": "pw-a"}},
                                     model_provider="openrouter", model_key="sk-or-secret")
    s.queue.append((1, "r1"))
    return s


async def test_the_job_and_the_machine_never_carry_secrets():
    s, seen = store(), []

    async def launch(envelope):
        seen.append(envelope)
        return "m"

    await dispatch_once(s, launch, "k", "https://scanner/runs", 3, True)
    assert "pw-a" not in seen[0] and "sk-or-secret" not in seen[0]
    job = json.loads(json.loads(seen[0])["job"])
    assert job["target_url"] == "https://app.example.com" and job["secrets_url"] == "https://scanner/runs/r1/secrets"


def test_secrets_are_handed_out_once():
    s = store()
    s.runs["r1"]["status"] = "running"
    first = fetch_secrets(s, "r1")
    assert first and first.model_key == "sk-or-secret"
    assert fetch_secrets(s, "r1") is None


def test_the_secrets_route_needs_this_runs_key_and_answers_once():
    s = store()
    s.runs["r1"]["status"] = "running"

    async def clone(j, d):
        return "x"

    c = TestClient(create_app(MemoryStore(), "k", clone, run_store=s))
    body = json.dumps({"run_id": "r1", "expires_at": int(time.time()) + 60})
    assert c.post("/runs/r1/secrets", json={"request": body, "signature": sign(body, "k")}).status_code == 401
    assert c.post("/runs/r1/secrets", json={"request": body, "signature": sign(body, callback_key("k", "r2"))}).status_code == 401
    ok = c.post("/runs/r1/secrets", json={"request": body, "signature": sign(body, callback_key("k", "r1"))})
    assert ok.status_code == 200 and ok.json()["accounts"]["A"]["password"] == "pw-a"
    assert c.post("/runs/r1/secrets", json={"request": body, "signature": sign(body, callback_key("k", "r1"))}).status_code == 409


def test_the_runner_fetches_its_secrets_with_its_own_key():
    from prism_scanner import runner
    from prism_scanner.runs import RunJob
    job = RunJob(run_id="r1", workspace_id="w1", kind="attack", target_url="https://app.example.com", callback_url="u",
                 secrets_url="https://scanner/runs/r1/secrets", expires_at=int(time.time()) + 60)
    calls = []

    class R:
        status_code = 200

        def raise_for_status(self):
            return None

        def json(self):
            return {"model_key": "sk", "model_provider": "openrouter", "accounts": {}, "dsn": None}

    def post(url, json, timeout):
        calls.append((url, json))
        return R()

    got = runner.get_secrets(job, callback_key("k", "r1"), post=post)
    assert got.model_key == "sk" and calls[0][0] == "https://scanner/runs/r1/secrets"
