"""One load run: replay the check's recorded flow from a signed-out start, then send it from many people at once with k6."""
from __future__ import annotations

import os
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Callable
from urllib.parse import urlparse

from snare_scanner.attack import _env
from snare_scanner.engines import e2e, k6
from snare_scanner.runs import JobSecrets, RunJob, RunOutcome


@dataclass
class LoadEngines:
    record: Callable[[dict, Path, dict], dict]
    k6: Callable[..., dict]  # (requests, hosts, users, minutes, workdir, app_host)

    @staticmethod
    def real() -> "LoadEngines":
        harness = Path(os.environ.get("SNARE_E2E_DIR", "/app/e2e"))
        max_users = int(os.environ.get("SNARE_LOAD_MAX_USERS", "50"))
        max_minutes = int(os.environ.get("SNARE_LOAD_MAX_MINUTES", "3"))

        def record(check: dict, d: Path, env: dict) -> dict:
            if (harness / "node_modules").exists() and not (d / "node_modules").exists():
                (d / "node_modules").symlink_to(harness / "node_modules")
            return e2e.run_project(d, env)

        def run_k6(requests, hosts, users, minutes, wd, app_host=None):
            if (harness / "node_modules").exists() and not (wd / "node_modules").exists():
                (wd / "node_modules").symlink_to(harness / "node_modules")
            return k6.run(requests, hosts, users, minutes, wd, max_users=max_users, max_minutes=max_minutes, app_host=app_host)

        return LoadEngines(record=record, k6=run_k6)


def execute_load(job: RunJob, secrets: JobSecrets, workdir: Path, engines: LoadEngines, reporter=None) -> RunOutcome:
    from snare_scanner.engines.common import set_extra_headers
    set_extra_headers(secrets.headers)
    from snare_scanner.runner import Reporter
    reporter = reporter or Reporter()
    started = time.monotonic()
    check = job.checks[0]
    account = secrets.accounts.get("A") or {}
    host = urlparse(job.target_url or "").hostname or ""
    hosts = {host}
    users, minutes = int(job.caps.get("users", 25)), int(job.caps.get("minutes", 2))

    def done(result: dict, findings=None, recordings=None, closable=None) -> RunOutcome:
        return RunOutcome(status="done", findings=findings or [], results=[result], machine_seconds=int(time.monotonic() - started), error=None,
                          summary=result.get("detail", {}), recordings=recordings or {}, closable_kinds=closable or [])

    if not account:
        return done({"engine": "k6", "outcome": "needs_look", "title": "Add test account A so Snare can sign in.", "check_id": check["id"], "detail": {}})
    d = workdir / "flow"
    d.mkdir(parents=True, exist_ok=True)
    cache = (job.recordings.get(check["id"]) or {}).get("files", {})
    e2e.write_project(d, job.target_url or "", {"A": account}, secrets.model_provider or "openrouter", check, cache, signed_out_start=True,
                      identity=f"snare-{job.target_id}" if job.target_id else "")
    if reporter.progress("Replaying the flow once"):
        return done({"engine": "snare", "outcome": "stopped", "title": "Stopped by a person", "detail": {}})
    report = engines.record(check, d, _env(secrets))
    steps = e2e.run_steps(report, forbidden=[account.get("password") or ""])
    video = e2e.find_video(d, report)
    if video:
        reporter.video(check["id"], video)
    outcome, reason = e2e.parse_e2e_report(report)
    if outcome != "pass":
        reason = e2e.refused_reason(d) or reason
        return done({"engine": "k6", "outcome": "needs_look", "title": reason or "The flow could not be replayed.", "check_id": check["id"], "detail": {}})
    requests = e2e.read_requests(d, job.target_url or "")
    recordings = {check["id"]: {"files": e2e.read_cache(d, forbidden=[account.get("password") or ""]),
                                "routes": sorted({urlparse(r["url"]).path for r in requests if urlparse(r["url"]).hostname == host}),
                                "content_hash": check.get("content_hash")}}
    if reporter.progress(f"Sending the flow from up to {users} people at once"):
        return done({"engine": "snare", "outcome": "stopped", "title": "Stopped by a person", "detail": {}}, recordings=recordings)
    try:
        summary = engines.k6(requests, hosts, users, minutes, workdir, app_host=host)
    except RuntimeError as e:
        return done({"engine": "k6", "outcome": "needs_look", "title": str(e), "check_id": check["id"], "detail": {}}, recordings=recordings)
    finding = k6.load_finding(check, summary)
    title = (f"Holds at {summary['max_users']} people" if summary["verdict"] == "holds" else f"Breaks at {summary['max_users']} people")
    return done({"engine": "k6", "outcome": "fail" if finding else "pass", "title": f"{title}: {check['sentence']}", "check_id": check["id"], "detail": {**summary, "steps": steps}},
                findings=[finding] if finding else [], recordings=recordings, closable=["load"])
