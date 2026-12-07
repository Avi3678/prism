"""The runner: executes one live test job and reports back. Runs as a local task or on a disposable Fly Machine."""
from __future__ import annotations

import json
import os
import time
from pathlib import Path

from prism_scanner.engines import models
from prism_scanner.data_check import DataCheckError, lint_to_finding, run_splinter
from prism_scanner.runs import CALLBACK_TTL_S, JobSecrets, RunJob, RunOutcome
from prism_scanner.signing import sign


class Reporter:
    """How a run tells Prism what it is doing, sends its videos, and learns that a person pressed Stop."""

    def __init__(self, progress=None, video=None):
        self._progress, self._video = progress, video

    def progress(self, text: str) -> bool:
        try:
            return bool(self._progress(text)) if self._progress else False
        except Exception:
            return False

    def video(self, key: str, path) -> None:
        try:
            if self._video:
                self._video(key, path)
        except Exception:
            pass  # a missing video must never fail the run

    @staticmethod
    def local(store, run_id: str) -> "Reporter":
        # Local mode keeps the file path; there is no bucket on a laptop.
        return Reporter(progress=lambda text: store.add_progress(run_id, text), video=lambda key, path: store.set_media(run_id, key, str(path)))

    @staticmethod
    def remote(job: RunJob, key: str) -> "Reporter":
        import hashlib
        import httpx
        base = job.callback_url.rsplit("/", 1)[0]

        def progress(text):
            body = json.dumps({"run_id": job.run_id, "expires_at": int(time.time()) + 60, "text": text})
            return httpx.post(f"{base}/progress", json={"request": body, "signature": sign(body, key)}, timeout=10).json().get("stop", False)

        def video(vkey, path):
            data = Path(path).read_bytes()
            sig = sign(f"{job.run_id}:{vkey}:{hashlib.sha256(data).hexdigest()}", key)
            httpx.post(f"{base}/media", params={"key": vkey}, content=data, timeout=180,
                       headers={"content-type": "video/webm", "x-prism-signature": sig}).raise_for_status()

        return Reporter(progress=progress, video=video)


def execute(job: RunJob, secrets: JobSecrets, reporter: "Reporter | None" = None) -> RunOutcome:
    reporter = reporter or Reporter()
    if models.local_only(secrets.model_provider):
        # Claude Code and Codex run only on a person's own machine for their own plan. The hosted runner never uses them.
        return RunOutcome(status="failed", findings=[], results=[], machine_seconds=0, summary={},
                          error="This model runs only on your own machine, with your own sign-in. Choose an API key for hosted runs.")
    if job.kind == "attack":
        import tempfile
        from prism_scanner.attack import AttackEngines, execute_attack
        with tempfile.TemporaryDirectory(prefix="prism-attack-") as d:
            return execute_attack(job, secrets, Path(d), AttackEngines.real(), reporter)
    if job.kind == "load":
        import tempfile
        from prism_scanner.load import LoadEngines, execute_load
        with tempfile.TemporaryDirectory(prefix="prism-load-") as d:
            return execute_load(job, secrets, Path(d), LoadEngines.real(), reporter)
    started = time.monotonic()
    if job.kind != "data":
        return RunOutcome(status="failed", findings=[], results=[], machine_seconds=0, error="This kind of run is not available yet.", summary={})
    try:
        rows = run_splinter(secrets.dsn or "")
    except DataCheckError as e:
        return RunOutcome(status="failed", findings=[], results=[], machine_seconds=int(time.monotonic() - started), error=str(e), summary={})
    findings = [lint_to_finding(r) for r in rows]
    results = [{"engine": "splinter", "outcome": "fail", "title": f.title, "detail": {"severity": f.severity}} for f in findings]
    if not results:
        results = [{"engine": "splinter", "outcome": "pass", "title": "No database issues found", "detail": {}}]
    return RunOutcome(status="done", findings=findings, results=results, machine_seconds=int(time.monotonic() - started), error=None,
                      summary={"lints": len(findings)})


def get_secrets(job: RunJob, key: str, post=None) -> JobSecrets:
    import httpx
    post = post or httpx.post
    text = json.dumps({"run_id": job.run_id, "expires_at": int(time.time()) + 60})
    r = post(job.secrets_url, json={"request": text, "signature": sign(text, key)}, timeout=20)
    r.raise_for_status()
    return JobSecrets.model_validate(r.json())


def envelope_for(job: RunJob, outcome: RunOutcome, key: str) -> dict:
    """Signed with this run's callback key (runs.callback_key), never the scanner's master secret."""
    text = json.dumps({"run_id": job.run_id, "expires_at": int(time.time()) + CALLBACK_TTL_S, "outcome": json.loads(outcome.model_dump_json())})
    return {"outcome": text, "signature": sign(text, key)}


def main() -> None:  # entry point on a Fly Machine: python -m prism_scanner.runner
    import httpx
    key = os.environ["PRISM_CALLBACK_KEY"]
    job = RunJob.model_validate_json(os.environ["PRISM_JOB"])  # the machine's env is set only by the scanner
    if job.expires_at < time.time():
        raise SystemExit("job expired")
    outcome = execute(job, get_secrets(job, key), Reporter.remote(job, key))
    httpx.post(job.callback_url, json=envelope_for(job, outcome, key), timeout=30).raise_for_status()


if __name__ == "__main__":
    main()
