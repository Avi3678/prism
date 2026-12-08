"""Trivy (Apache-2.0), run as an unmodified separate program: misconfigurations in Dockerfiles, Kubernetes, Terraform and similar files.
--skip-check-update keeps Trivy from downloading newer checks during a run; it uses the checks it already has."""
from __future__ import annotations

import json

from snare_scanner.engines import trivy
from snare_scanner.lanes.excludes import trivy_skip_dirs
from snare_scanner.lanes.manifest import Manifest
from snare_scanner.lanes.shape import contained
from snare_scanner.lanes.tool import Invocation, Parsed

MANIFEST = Manifest("config", "scanner", "trivy", "Apache-2.0", keyless=True, max_rate=None, needs_host_consent=False, touches="repo",
                    line="attackers_blocked", install="brew install trivy, or https://trivy.dev/latest/getting-started/installation/",
                    sends="nothing during a run (Snare passes --skip-check-update)", order=40)
VERSION_ARGS = ["--version"]


def prepare(ctx) -> Invocation:
    return Invocation(["trivy", "config", "--format", "json", "--quiet", "--skip-check-update", "--exit-code", "0",
                       "--skip-dirs", trivy_skip_dirs(getattr(ctx, "exclude_paths", ())), "."], cwd=ctx.repo)


def parse(text: str, ctx) -> Parsed:
    report = json.loads(text) if text.strip() else {}
    if not isinstance(report, dict):
        raise ValueError("trivy did not write an object")
    results, dropped = [], 0
    for r in report.get("Results") or []:
        target = contained(ctx.repo, r.get("Target"))
        if target is None:
            dropped += 1
            continue
        failed = [m for m in (r.get("Misconfigurations") or []) if (m.get("Status") or "FAIL") == "FAIL"]
        results.append({**r, "Target": target, "Misconfigurations": failed})
    return Parsed(trivy.parse({"Results": results}), dropped)
