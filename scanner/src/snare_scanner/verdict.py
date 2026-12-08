"""Which findings a pull request introduced, and the verdict for the agent session."""
from __future__ import annotations

from typing import Literal

from snare_scanner.findings import Finding
from snare_scanner.rules import RuleResult

BLOCKING_RULES = {"no-committed-secrets", "no-env-files"}
MANIFESTS = {"package.json", "package-lock.json", "pnpm-lock.yaml", "yarn.lock", "bun.lockb", "requirements.txt", "poetry.lock", "uv.lock"}


def introduced(findings: list[Finding], baseline: set[str], changed: list[str]) -> list[Finding]:
    changed_set = set(changed)
    manifest_changed = any(c.split("/")[-1] in MANIFESTS for c in changed)
    out = []
    for f in findings:
        if f.fingerprint in baseline:
            continue
        files = {loc.file for loc in f.locations if loc.file}
        if files & changed_set or (f.kind == "dependency" and manifest_changed):
            out.append(f)
    return out


def verdict(new: list[Finding], results: list[RuleResult]) -> tuple[Literal["pass", "attention", "blocked"], str]:
    broken = [r for r in results if not r.passed]
    critical = [f for f in new if f.severity == "critical"]
    if critical or any(r.key in BLOCKING_RULES for r in broken):
        parts = [f"{len(critical)} critical issue(s)"] if critical else []
        parts += [r.title.lower() for r in broken if r.key in BLOCKING_RULES]
        return "blocked", "Blocked: " + "; ".join(parts) + "."
    if new or broken:
        bits = [f"{len(new)} new issue(s)"] if new else []
        bits += [f"{len(broken)} rule(s) broken"] if broken else []
        return "attention", "Needs attention: " + ", ".join(bits) + "."
    return "pass", "No issues found in what this change reaches."
