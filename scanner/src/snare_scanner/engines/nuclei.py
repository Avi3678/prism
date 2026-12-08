"""Nuclei (ProjectDiscovery, MIT) with its community templates: known issues on a live target."""
from __future__ import annotations

import json
import subprocess
from pathlib import Path

from snare_scanner.engines.common import scrub, test_headers
from snare_scanner.findings import Finding, Proof, fingerprint

SEVERITIES = {"low", "medium", "high", "critical"}


def command(target_url: str, out_path: str) -> list[str]:
    # -dr: no redirect is followed, even by a template that asks to: Nuclei would carry the headers to wherever it points.
    return ["nuclei", "-u", target_url, "-jsonl", "-silent", "-disable-update-check", "-dr", "-o", out_path,
            "-severity", "low,medium,high,critical", "-type", "http", "-rl", "20", "-timeout", "10",
            *[x for k, v in test_headers().items() for x in ("-H", f"{k}: {v}")]]


def parse(jsonl: str) -> list[Finding]:
    out: list[Finding] = []
    for line in jsonl.splitlines():
        try:
            m = json.loads(line)
        except ValueError:
            continue
        info = m.get("info") or {}
        sev = info.get("severity")
        if sev not in SEVERITIES:
            continue
        at = m.get("matched-at") or m.get("host") or ""
        response = (m.get("response") or "").split("\r\n\r\n", 1)[-1]
        out.append(Finding(
            fingerprint=fingerprint("nuclei", m.get("template-id", ""), at),
            lane="security", kind="live", title=info.get("name", m.get("template-id", "Known issue")),
            impact=info.get("description", ""), severity=sev, proven=False, proof_level=None,  # the scanner matched it; Snare did not replay it
            proofs=[Proof(kind="live_request", summary=f"Found at {at}", detail={"template": m.get("template-id"), "excerpt": scrub(response)})],
            locations=[], fix=info.get("remediation", ""),
        ))
    return out


def run(target_url: str, workdir: Path, run_cmd=subprocess.run) -> list[Finding]:
    out_path = workdir / "nuclei.jsonl"
    try:
        run_cmd(command(target_url, str(out_path)), check=True, capture_output=True, timeout=900)
    except (subprocess.CalledProcessError, subprocess.TimeoutExpired, OSError):
        raise RuntimeError("The known-issue scan did not finish.") from None
    return parse(out_path.read_text("utf-8")) if out_path.exists() else []
