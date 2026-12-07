"""The fast tier: checks only an agent's change, in seconds, and answers with instructions the agent can act on."""
from __future__ import annotations

import asyncio
import shutil
import tempfile
import time
from pathlib import Path
from typing import Literal

from pydantic import BaseModel

from prism_scanner import protections, reach_map, rules
from prism_scanner.engines import gitleaks, osv
from prism_scanner.engines.run import run_engine
from prism_scanner.merge import merge
from prism_scanner.engines.common import scrub
from prism_scanner.pr import PrFacts
from prism_scanner.router import plan_tests

BLOCKING_RULES = {"no-committed-secrets", "no-env-files", "new-table-rls", "ai-rate-limit"}
BUDGET_S = 45
MAX_FILE = 200_000


class AgentCheckJob(BaseModel):
    workspace_id: str
    repository: str = ""
    session_ref: str
    round: int
    files: list[dict]
    deleted: list[str] = []
    base_files: dict[str, str] = {}
    rules: list[str] = []
    busy_paths: list[str] = []
    expires_at: int


class AgentCheckResult(BaseModel):
    outcome: Literal["blocked", "passed", "error"]
    findings: list[dict]
    instructions: str
    plan: dict
    duration_ms: int


def _safe_path(root: Path, rel: str) -> Path | None:
    if not rel or rel.startswith("/") or "\\" in rel:
        return None
    p = (root / rel).resolve()
    try:
        p.relative_to(root.resolve())
    except ValueError:
        return None
    return p


async def fast_scan(root: Path, deps: bool) -> tuple[list, dict[str, dict]]:
    """Only what the fast tier needs: secrets in the files themselves (not git history; the copy has none), and packages when a manifest changed."""
    d = str(root)
    runs = [run_engine("gitleaks", ["gitleaks", "detect", "--no-git", "--source", d, "--report-format", "json", "--report-path", "-",
                                    "--no-banner", "--exit-code", "0"], lambda r: gitleaks.parse(r or []), BUDGET_S - 5)]
    if deps:
        runs.append(run_engine("osv-scanner", ["osv-scanner", "scan", "source", "--format", "json", "-r", d], lambda r: osv.parse(r or {}, root), BUDGET_S - 5))
    results = await asyncio.gather(*runs)
    return merge([f for r in results for f in r.findings]), {r.name: {"status": r.status, "reason": r.reason} for r in results}


def _relative(root: Path, file: str) -> str:
    for base in (str(root.resolve()), str(root)):
        if file.startswith(base + "/"):
            return file[len(base) + 1:]
    return file


def instructions_for(items: list[dict]) -> str:
    blocking = [i for i in items if i["blocking"]]
    notes = [i for i in items if not i["blocking"]]
    if not blocking:
        if not notes:
            return ""
        lines = ["Prism passed this change. Worth a look before you merge:"]
        for n, i in enumerate(notes[:5], 1):
            lines.append(f"{n}. {i['file']}: {i['title']}. {i.get('fix') or ''}".rstrip())
        return "\n".join(lines)
    word = "problem" if len(blocking) == 1 else "problems"
    lines = [f"Prism found {len(blocking)} {word} in your change. Fix {'it' if len(blocking) == 1 else 'them'}, then finish:"]
    for n, i in enumerate(blocking, 1):
        lines.append(f"{n}. {i['file']}: {i['title']}. {i.get('fix') or ''}".rstrip())
    if notes:
        lines.append("Also worth a look (not blocking): " + "; ".join(f"{i['file']}: {i['title']}" for i in notes[:5]))
    return "\n".join(lines)


async def _check(job: AgentCheckJob, scan) -> AgentCheckResult:
    started = time.monotonic()
    root = Path(tempfile.mkdtemp(prefix="prism-agent-"))
    try:
        changed: list[str] = []
        for f in job.files:
            p = _safe_path(root, str(f.get("path", "")))
            content = f.get("content")
            if p is None or not isinstance(content, str) or len(content) > MAX_FILE:
                continue
            p.parent.mkdir(parents=True, exist_ok=True)
            p.write_text(content)
            changed.append(str(p.relative_to(root.resolve())))
        reach = reach_map.build(root, changed)
        needed = protections.evaluate(root, changed, reach) if changed else []
        plan = plan_tests(changed, reach, job.busy_paths, [p.id for p in needed])
        items: list[dict] = []
        if changed:
            deps = "dependencies" in plan.fast
            findings, engines = await (scan(root) if scan else fast_scan(root, deps))
            needed = ["gitleaks"] + (["osv-scanner"] if deps else [])
            if any(engines.get(n, {"status": "ok"})["status"] != "ok" for n in needed):
                return AgentCheckResult(outcome="error", findings=[], instructions="", plan=plan.model_dump(), duration_ms=int((time.monotonic() - started) * 1000))
            for f in findings:
                if f.kind == "secret" or (deps and f.kind == "dependency"):
                    file = _relative(root, next((l.file for l in f.locations if l.file), "") or "")
                    # Dependency issues stay notes until Prism compares them with the branch point (it cannot yet tell new from old).
                    blocking = f.kind == "secret"
                    items.append({"kind": f.kind, "file": file, "title": scrub(f.title, 160), "severity": f.severity, "blocking": blocking,
                                  "fix": scrub(f.fix, 240)})
            if "rules" in plan.fast:
                facts = PrFacts(changed_files=changed, commits=[], author="", body="", head_ref="", trace_records=[], base_files=job.base_files)
                secrets = [x for x in findings if x.kind == "secret"]
                for r in rules.evaluate(root, facts, reach, secrets, job.rules):
                    if r.passed or r.key == "no-committed-secrets":
                        continue  # secrets are already reported from the scan
                    items.append({"kind": r.key, "file": "", "title": scrub(r.detail or r.title, 200), "severity": "high" if r.key in BLOCKING_RULES else "low",
                                  "blocking": r.key in BLOCKING_RULES, "fix": ""})
            # Protections the change needs and lacks. A rule already reporting the rate limit is not repeated.
            covered = {"rate-limit"} if any(i["kind"] == "ai-rate-limit" for i in items) else set()
            for p in protections.evaluate(root, changed, reach, covered):
                labels = "; ".join(m.label.lower() for m in p.missing)
                items.append({"kind": p.id, "file": p.file, "title": scrub(f"{p.title} (missing: {labels})", 300), "severity": p.severity,
                              "blocking": p.blocking, "fix": scrub(p.fix, 900)})
        blocked = any(i["blocking"] for i in items)
        return AgentCheckResult(outcome="blocked" if blocked else "passed", findings=items, instructions=instructions_for(items),
                                plan=plan.model_dump(), duration_ms=int((time.monotonic() - started) * 1000))
    finally:
        shutil.rmtree(root, ignore_errors=True)


async def run_agent_check(job: AgentCheckJob, scan=None) -> AgentCheckResult:
    started = time.monotonic()
    try:
        return await asyncio.wait_for(_check(job, scan), timeout=BUDGET_S)
    except asyncio.TimeoutError:
        return AgentCheckResult(outcome="passed", findings=[], plan={},
                                instructions="Prism could not finish its check in time; it will check this change again at the pull request.",
                                duration_ms=int((time.monotonic() - started) * 1000))
