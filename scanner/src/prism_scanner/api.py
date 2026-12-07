from __future__ import annotations

import asyncio
import hashlib
import re
import json
import os
import subprocess
import time
from pathlib import Path

from fastapi import BackgroundTasks, FastAPI, HTTPException, Request
from pydantic import BaseModel, ValidationError

from prism_scanner import media
from prism_scanner import runs as live
from prism_scanner.engines.common import scrub
from prism_scanner.fast_check import AgentCheckJob, run_agent_check
from prism_scanner.jobs import Clone, ScanJob, expired, run_pr_scan, run_scan
from prism_scanner.runs import RunOutcome
from prism_scanner.pr import pr_clone
from prism_scanner.signing import verify
from prism_scanner.store import Store


class Signed(BaseModel):
    job: str
    signature: str


class SignedRequest(BaseModel):
    request: str
    signature: str


class SignedOutcome(BaseModel):
    outcome: str
    signature: str


def create_app(store: Store, secret: str, clone: Clone, list_repos=None, pr_clone_fn=None, post_fn=None, verify_owner=None, run_store=None, upload=None) -> FastAPI:
    upload = upload or (lambda path, data: media.upload(os.environ["SUPABASE_URL"], os.environ["SUPABASE_SECRET_KEY"], path, data))
    verify_owner = verify_owner or check_installation_owner
    list_repos = list_repos or list_installation_repos
    pr_clone_fn = pr_clone_fn or pr_clone
    post_fn = post_fn or post_to_github
    app = FastAPI(title="Prism scanner")

    @app.get("/health")
    def health() -> dict:
        return {"ok": True}

    @app.post("/scans", status_code=202)
    async def scans(body: Signed, background: BackgroundTasks) -> dict:
        if not verify(body.job, body.signature, secret):
            raise HTTPException(401, "bad signature")
        try:
            job = ScanJob.model_validate_json(body.job)
        except ValidationError:
            raise HTTPException(400, "bad job")
        if expired(job):
            raise HTTPException(410, "job expired")
        if job.pr_number is not None and job.session_id:
            background.add_task(run_pr_scan, job, store, pr_clone_fn, post_fn)
        else:
            background.add_task(run_scan, job, store, clone)
        return {"queued": job.scan_id}

    @app.post("/installations/repositories")
    async def installation_repositories(body: Signed) -> list[dict]:
        if not verify(body.job, body.signature, secret):
            raise HTTPException(401, "bad signature")
        try:
            req = json.loads(body.job)
            installation_id, expires_at = int(req["installation_id"]), int(req.get("expires_at", 0))
        except (ValueError, KeyError, TypeError):
            raise HTTPException(400, "bad job")
        if expires_at < time.time():
            raise HTTPException(410, "job expired")
        return await asyncio.to_thread(list_repos, installation_id)

    @app.post("/installations/verify")
    async def installation_verify(body: Signed) -> dict:
        if not verify(body.job, body.signature, secret):
            raise HTTPException(401, "bad signature")
        try:
            req = json.loads(body.job)
            iid, uid, login, exp = int(req["installation_id"]), int(req["github_user_id"]), str(req.get("github_login", "")), int(req["expires_at"])
        except (ValueError, KeyError, TypeError):
            raise HTTPException(400, "bad job")
        if exp < time.time():
            raise HTTPException(410, "job expired")
        ok, account_login = await asyncio.to_thread(verify_owner, iid, uid, login)
        return {"ok": ok, "account_login": account_login}

    @app.post("/runs/{run_id}/secrets")
    async def run_secrets(run_id: str, body: SignedRequest) -> dict:
        if not verify(body.request, body.signature, live.callback_key(secret, run_id)):
            raise HTTPException(401, "bad signature")
        try:
            req = json.loads(body.request)
            exp = int(req["expires_at"])
        except (ValueError, KeyError, TypeError):
            raise HTTPException(400, "bad request")
        if req.get("run_id") != run_id or exp < time.time():
            raise HTTPException(400, "bad request")
        got = None if run_store is None else await asyncio.to_thread(live.fetch_secrets, run_store, run_id)
        if got is None:
            raise HTTPException(409, "secrets already taken or run not running")
        return got.model_dump()

    @app.post("/runs/{run_id}/progress")
    async def run_progress(run_id: str, body: SignedRequest) -> dict:
        if not verify(body.request, body.signature, live.callback_key(secret, run_id)):
            raise HTTPException(401, "bad signature")
        try:
            req = json.loads(body.request)
            exp, text = int(req["expires_at"]), scrub(str(req["text"]), 200)
        except (ValueError, KeyError, TypeError):
            raise HTTPException(400, "bad request")
        if req.get("run_id") != run_id or exp < time.time() or run_store is None:
            raise HTTPException(400, "bad request")
        return {"stop": await asyncio.to_thread(run_store.add_progress, run_id, text)}

    @app.post("/runs/{run_id}/media")
    async def run_media(run_id: str, key: str, request: Request) -> dict:
        if not re.fullmatch(r"[A-Za-z0-9-]{1,64}", key):
            raise HTTPException(400, "bad key")
        data = await request.body()
        if not data or len(data) > 200 * 1024 * 1024:
            raise HTTPException(400, "bad body")
        digest = hashlib.sha256(data).hexdigest()
        if not verify(f"{run_id}:{key}:{digest}", request.headers.get("x-prism-signature", ""), live.callback_key(secret, run_id)):
            raise HTTPException(401, "bad signature")
        run = None if run_store is None else await asyncio.to_thread(run_store.run, run_id)
        if not run or run.get("status") != "running":
            raise HTTPException(409, "run is not running")
        path = f"{run['workspace_id']}/{run_id}/{key}.webm"
        await asyncio.to_thread(upload, path, data)
        await asyncio.to_thread(run_store.set_media, run_id, key, path)
        return {"path": path}

    @app.post("/runs/{run_id}/result")
    async def run_result(run_id: str, body: SignedOutcome) -> dict:
        if not verify(body.outcome, body.signature, live.callback_key(secret, run_id)):
            raise HTTPException(401, "bad signature")
        try:
            env = json.loads(body.outcome)
            outcome = RunOutcome.model_validate(env["outcome"])
            exp = int(env["expires_at"])
        except (ValueError, KeyError, TypeError):
            raise HTTPException(400, "bad outcome")
        if env.get("run_id") != run_id:
            raise HTTPException(400, "run id mismatch")
        if exp < time.time():
            raise HTTPException(410, "outcome expired")
        if run_store is None or not await asyncio.to_thread(live.complete, run_store, run_id, outcome):
            raise HTTPException(409, "run is not running")
        return {"ok": True}

    @app.post("/agent/check")
    async def agent_check(body: Signed) -> dict:
        if not verify(body.job, body.signature, secret):
            raise HTTPException(401, "bad signature")
        try:
            job = AgentCheckJob.model_validate_json(body.job)
        except ValidationError:
            raise HTTPException(400, "bad job")
        if job.expires_at < time.time():
            raise HTTPException(410, "job expired")
        return (await run_agent_check(job)).model_dump()

    return app


def check_installation_owner(installation_id: int, user_id: int, login: str) -> tuple[bool, str]:
    from prism_scanner import github
    return github.verify_installation_owner(os.environ["GITHUB_APP_ID"], os.environ["GITHUB_APP_PRIVATE_KEY"], installation_id, user_id, login)


async def github_clone(job: ScanJob, dest: Path) -> str:
    from prism_scanner import github
    token = github.installation_token(os.environ["GITHUB_APP_ID"], os.environ["GITHUB_APP_PRIVATE_KEY"], job.installation_id)
    url = f"https://x-access-token:{token}@github.com/{job.full_name}.git"
    try:
        await asyncio.to_thread(subprocess.run, ["git", "clone", "--depth", "1", "--branch", job.branch, url, str(dest)],
                                check=True, capture_output=True, timeout=180)
    except subprocess.CalledProcessError as e:
        # The command list holds the token; never let it into the stored error.
        raise RuntimeError(f"git clone failed (exit {e.returncode})") from None
    except subprocess.TimeoutExpired:
        raise RuntimeError("git clone timed out after 180s") from None
    out = await asyncio.to_thread(subprocess.run, ["git", "-C", str(dest), "rev-parse", "HEAD"], check=True, capture_output=True, text=True)
    return out.stdout.strip()


async def post_to_github(job: ScanJob, session: dict) -> None:
    from prism_scanner import github
    from prism_scanner.card import card_markdown
    auto = session.get("autonomy") or {}
    merging = auto.get("action") == "merge"
    # Switching on auto-merge needs contents write; ask for it only on the pull requests that use it.
    token = github.installation_token(os.environ["GITHUB_APP_ID"], os.environ["GITHUB_APP_PRIVATE_KEY"], job.installation_id,
                                      {"contents": "write" if merging else "read", "pull_requests": "write", "checks": "write"})
    if merging:
        err = await asyncio.to_thread(github.enable_auto_merge, token, job.full_name, job.pr_number)
        if err:
            session = {**session, "autonomy": {**auto, "action": "person", "reason": f"Needs a person: GitHub would not switch on auto-merge ({err})."}}
    if (session.get("autonomy") or {}).get("action") == "person":
        try:
            await asyncio.to_thread(github.request_reviewers, token, job.full_name, job.pr_number, session.get("reviewers") or [])
        except Exception:
            pass  # a reviewer who cannot be requested must not stop the card
    base = os.environ.get("PRISM_APP_URL", "").rstrip("/")
    card = card_markdown({**session, "url": f"{base}/app/agents/{job.session_id}" if base else ""})
    # Every pull request gets the check; only agent pull requests get the card comment (v1).
    await asyncio.to_thread(github.post_card, token, job.full_name, job.pr_number, job.head_sha or "", session["verdict"], session["summary"], card,
                            comment=session.get("agent") not in ("human", "unknown"))


def list_installation_repos(installation_id: int) -> list[dict]:
    """The repositories an installation can read, for the app's Refresh button (covers a webhook that arrived early)."""
    import httpx
    from prism_scanner import github
    token = github.installation_token(os.environ["GITHUB_APP_ID"], os.environ["GITHUB_APP_PRIVATE_KEY"], installation_id)
    r = httpx.get("https://api.github.com/installation/repositories?per_page=100",
                  headers={"Authorization": f"Bearer {token}", "Accept": "application/vnd.github+json"}, timeout=20)
    r.raise_for_status()
    return [{"id": x["id"], "full_name": x["full_name"], "default_branch": x.get("default_branch", "main")} for x in r.json()["repositories"]]


def main() -> FastAPI:
    from prism_scanner.launch import launcher_from_env
    from prism_scanner.runs import PostgresRunStore
    from prism_scanner.store import PostgresStore
    dsn, secret = os.environ["DATABASE_URL"], os.environ["SCANNER_JOB_SECRET"]
    run_store = PostgresRunStore(dsn)
    app = create_app(PostgresStore(dsn), secret, github_clone, run_store=run_store)

    @app.on_event("startup")
    async def start_dispatcher() -> None:
        launch = launcher_from_env(run_store, secret)
        callback = os.environ.get("SCANNER_PUBLIC_URL", "http://localhost:8080").rstrip("/") + "/runs"
        enabled = os.environ.get("LIVE_RUNS_ENABLED", "true") != "false"
        limit = int(os.environ.get("MAX_CONCURRENT_RUNS", "3"))

        async def loop() -> None:
            last_prune = 0.0
            while True:
                try:
                    await asyncio.to_thread(live.sweep_stale, run_store)
                    if os.environ.get("SUPABASE_URL") and time.time() - last_prune > 86400:
                        last_prune = time.time()
                        paths = await asyncio.to_thread(run_store.old_media, 30)
                        await asyncio.to_thread(media.prune, os.environ["SUPABASE_URL"], os.environ.get("SUPABASE_SECRET_KEY", ""), paths)
                    while await live.dispatch_once(run_store, launch, secret, callback, limit, enabled):
                        pass
                except Exception:
                    pass  # a bad tick must not stop the loop; the next tick retries
                await asyncio.sleep(5)

        app.state.dispatcher = asyncio.create_task(loop())

    return app
