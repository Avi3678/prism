"""How a run's job reaches a runner: an in-process task (local) or a disposable Fly Machine."""
from __future__ import annotations

import asyncio
import json
import os

import httpx

from prism_scanner import runner
from prism_scanner.runs import JobSecrets, Launch, RunJob, callback_key, complete, fetch_secrets
from prism_scanner.signing import verify

_tasks: set[asyncio.Task] = set()


def local_launcher(store, secret: str) -> Launch:
    async def local(envelope: str) -> str:
        env = json.loads(envelope)
        if not verify(env["job"], env["signature"], secret):
            raise ValueError("bad job signature")
        job = RunJob.model_validate_json(env["job"])

        async def work() -> None:
            secrets = await asyncio.to_thread(fetch_secrets, store, job.run_id) or JobSecrets()
            outcome = await asyncio.to_thread(runner.execute, job, secrets, runner.Reporter.local(store, job.run_id))
            await asyncio.to_thread(complete, store, job.run_id, outcome)

        task = asyncio.create_task(work())
        _tasks.add(task)
        task.add_done_callback(_tasks.discard)
        return f"local-{job.run_id}"

    return local


def fly_launcher(app: str, token: str, image: str, region: str, secret: str, client: httpx.AsyncClient | None = None,
                 image_for_kind: dict[str, str] | None = None) -> Launch:
    async def fly(envelope: str) -> str:
        env = json.loads(envelope)
        if not verify(env["job"], env["signature"], secret):
            raise ValueError("bad job signature")
        job = RunJob.model_validate_json(env["job"])
        chosen = (image_for_kind or {}).get(job.kind, image)
        guest = {"cpu_kind": "performance", "cpus": 2, "memory_mb": 4096} if job.kind in ("attack", "load") else {"cpu_kind": "shared", "cpus": 2, "memory_mb": 2048}
        body = {
            "region": region,
            "config": {
                "image": chosen,
                "env": {"PRISM_JOB": env["job"], "PRISM_CALLBACK_KEY": callback_key(secret, job.run_id)},
                "auto_destroy": True,
                "restart": {"policy": "no"},
                "guest": guest,
            },
        }
        c = client or httpx.AsyncClient(timeout=30)
        try:
            r = await c.post(f"https://api.machines.dev/v1/apps/{app}/machines", json=body, headers={"Authorization": f"Bearer {token}"})
            r.raise_for_status()
            return str(r.json()["id"])
        finally:
            if client is None:
                await c.aclose()

    return fly


def launcher_from_env(store, secret: str) -> Launch:
    if os.environ.get("RUNNER_MODE") == "fly":
        return fly_launcher(os.environ["FLY_RUNNER_APP"], os.environ["FLY_API_TOKEN"], os.environ["FLY_RUNNER_IMAGE"],
                            os.environ.get("FLY_REGION", "iad"), secret,
                            image_for_kind={k: os.environ.get("FLY_ATTACK_IMAGE", os.environ["FLY_RUNNER_IMAGE"]) for k in ("attack", "load")})
    return local_launcher(store, secret)
