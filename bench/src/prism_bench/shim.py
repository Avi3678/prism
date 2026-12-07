"""Stands in for the Prism app during the benchmark: the plugin's Stop hook calls this, and it runs the real fast tier."""
from __future__ import annotations

import shutil
import time

from fastapi import FastAPI, HTTPException, Request

from prism_scanner.fast_check import AgentCheckJob, run_agent_check

BENCH_TOKEN = "prism_" + "0" * 40
DEFAULT_RULES = ["no-committed-secrets", "no-env-files", "new-table-rls", "ai-rate-limit", "no-new-deps"]


def missing_for_prism() -> list[str]:
    return [b for b in ("gitleaks",) if shutil.which(b) is None]


def create_shim(rules: list[str] | None = None, check=None) -> FastAPI:
    app = FastAPI()
    app.state.events = []
    app.state.errors = 0
    use_rules = rules or DEFAULT_RULES

    @app.post("/api/agent/check")
    async def agent_check(req: Request) -> dict:
        if req.headers.get("authorization") != f"Bearer {BENCH_TOKEN}":
            raise HTTPException(401, "bad token")
        body = await req.json()
        job = AgentCheckJob(workspace_id="bench", repository=str(body.get("repository") or ""), session_ref=str(body.get("sessionRef") or "bench"),
                            round=int(body.get("round") or 1), files=list(body.get("files") or []), deleted=list(body.get("deleted") or []),
                            base_files=dict(body.get("baseFiles") or {}), rules=use_rules, expires_at=int(time.time()) + 120)
        try:
            result = await (check or run_agent_check)(job)
        except Exception:
            app.state.errors += 1
            return {"outcome": "error", "instructions": "", "findings": [], "plan": {}}
        if result.outcome == "error":
            app.state.errors += 1
        app.state.events.append({"round": job.round, "outcome": result.outcome, "findings": result.findings, "duration_ms": result.duration_ms})
        return {"outcome": result.outcome, "instructions": result.instructions, "findings": result.findings, "plan": result.plan}

    @app.get("/events")
    async def events() -> dict:
        return {"events": app.state.events, "errors": app.state.errors}

    @app.post("/reset")
    async def reset() -> dict:
        app.state.events, app.state.errors = [], 0
        return {"ok": True}

    return app
