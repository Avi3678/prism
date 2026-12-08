import asyncio
import json
import time

import httpx

from snare_scanner import launch, runner
from snare_scanner.runs import MemoryRunStore, RunJob, RunOutcome
from snare_scanner.signing import sign


def envelope(job: RunJob, secret="k"):
    text = job.model_dump_json()
    return json.dumps({"job": text, "signature": sign(text, secret)})


def job():
    return RunJob(run_id="r1", workspace_id="w1", kind="data", database_id="d1", callback_url="https://scanner/runs/r1/result",
                  secrets_url="s", expires_at=int(time.time()) + 60)


async def test_the_local_launcher_runs_the_job_and_completes_the_run(monkeypatch):
    s = MemoryRunStore()
    s.runs["r1"] = {"id": "r1", "workspace_id": "w1", "kind": "data", "database_id": "d1", "status": "running", "msg_id": 3}
    monkeypatch.setattr(runner, "execute", lambda j, s, rep=None: RunOutcome(status="done", findings=[], results=[], machine_seconds=1, error=None, summary={}))
    mid = await launch.local_launcher(s, "k")(envelope(job()))
    assert mid == "local-r1"
    for _ in range(50):
        if s.runs["r1"]["status"] == "done":
            break
        await asyncio.sleep(0.02)
    assert s.runs["r1"]["status"] == "done" and s.acked == [3]


async def test_the_local_launcher_refuses_a_forged_job():
    s = MemoryRunStore()
    try:
        await launch.local_launcher(s, "k")(envelope(job(), secret="wrong"))
        raise AssertionError("must refuse")
    except ValueError:
        pass


async def test_the_fly_launcher_starts_a_self_destroying_machine_with_the_job():
    seen = {}

    def handler(request: httpx.Request) -> httpx.Response:
        seen["url"], seen["auth"], seen["body"] = str(request.url), request.headers["authorization"], json.loads(request.content)
        return httpx.Response(200, json={"id": "e286de4f711e86"})

    client = httpx.AsyncClient(transport=httpx.MockTransport(handler))
    mid = await launch.fly_launcher("snare-runner", "tok", "registry.fly.io/snare-runner:1", "iad", "k", client=client)(envelope(job()))
    assert mid == "e286de4f711e86"
    assert seen["url"] == "https://api.machines.dev/v1/apps/snare-runner/machines" and seen["auth"] == "Bearer tok"
    cfg = seen["body"]["config"]
    assert cfg["auto_destroy"] is True and cfg["restart"] == {"policy": "no"} and cfg["image"] == "registry.fly.io/snare-runner:1"
    from snare_scanner.runs import callback_key
    assert "SNARE_JOB" in cfg["env"] and "SCANNER_JOB_SECRET" not in cfg["env"]
    assert cfg["env"]["SNARE_CALLBACK_KEY"] == callback_key("k", "r1")


def test_the_default_mode_is_local(monkeypatch):
    monkeypatch.delenv("RUNNER_MODE", raising=False)
    assert launch.launcher_from_env(MemoryRunStore(), "k").__name__ == "local"
