"""Step 1 of the pipeline: dependencies, secrets and config, run as three separate programs."""
from __future__ import annotations

import asyncio
from pathlib import Path
from typing import Literal

from snare_scanner.engines import gitleaks, osv, trivy
from snare_scanner.engines.run import run_engine
from snare_scanner.findings import Finding
from snare_scanner.merge import merge

TIMEOUT_S = 240


async def scan(repo_dir: Path) -> tuple[list[Finding], dict[str, dict]]:
    d = str(repo_dir)
    results = await asyncio.gather(
        run_engine("osv-scanner", ["osv-scanner", "scan", "source", "--format", "json", "-r", d], lambda r: osv.parse(r or {}, repo_dir), TIMEOUT_S),
        run_engine("gitleaks", ["gitleaks", "detect", "--source", d, "--report-format", "json", "--report-path", "-", "--no-banner", "--exit-code", "0"], lambda r: gitleaks.parse(r or []), TIMEOUT_S),
        run_engine("trivy", ["trivy", "config", "--format", "json", "--quiet", d], lambda r: trivy.parse(r or {}), TIMEOUT_S),
    )
    engines = {r.name: {"status": r.status, "reason": r.reason} for r in results}
    return merge([f for r in results for f in r.findings]), engines


def overall_status(engines: dict[str, dict]) -> Literal["done", "partial", "failed"]:
    ok = [e["status"] == "ok" for e in engines.values()]
    if all(ok):
        return "done"
    return "failed" if not any(ok) else "partial"
