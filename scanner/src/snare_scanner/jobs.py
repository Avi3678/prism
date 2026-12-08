from __future__ import annotations

import re
import shutil
import tempfile
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Awaitable, Callable

from pydantic import BaseModel

from snare_scanner import agents, attack_files, autonomy, basics, pr, protections, reach_map
from snare_scanner.router import plan_tests
from snare_scanner import rules as house_rules
from snare_scanner import verdict as verdicts
from snare_scanner.lifecycle import transitions
from snare_scanner.store import Store


class ScanJob(BaseModel):
    scan_id: str
    workspace_id: str
    repository_id: str
    installation_id: int
    full_name: str
    branch: str
    expires_at: int
    pr_number: int | None = None
    head_sha: str | None = None
    base_sha: str | None = None
    base_ref: str | None = None
    session_id: str | None = None
    pr_author: str = ""
    pr_body: str = ""
    rules: list[str] = []


Clone = Callable[[ScanJob, Path], Awaitable[str]]
Post = Callable[[ScanJob, dict], Awaitable[None]]


async def run_scan(job: ScanJob, store: Store, clone: Clone) -> None:
    store.set_scan(job.scan_id, status="running")
    tmp = Path(tempfile.mkdtemp(prefix="snare-"))
    try:
        try:
            sha = await clone(job, tmp)
        except Exception as e:
            store.set_scan(job.scan_id, status="failed", error=f"Could not read the repository: {e}"[:300],
                           finished_at=datetime.now(timezone.utc))
            return
        # This scan is always of the default branch, the only place attack files become checks (add, change, remove).
        attack_files.sync(tmp, job, store)
        findings, engines = await basics.scan(tmp)
        statuses = transitions(store.previous(job.repository_id), {f.fingerprint for f in findings})
        tags = store.agent_tags(job.repository_id, {f.fingerprint for f in findings})
        store.upsert_findings(job, findings, statuses, tags)
        store.set_scan(job.scan_id, status=basics.overall_status(engines), engines=engines, commit_sha=sha,
                       finished_at=datetime.now(timezone.utc))
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


async def run_pr_scan(job: ScanJob, store: Store, clone: Clone, post: Post) -> None:
    sid = job.session_id
    store.set_scan(job.scan_id, status="running")
    store.set_session(sid, status="checking")
    tmp = Path(tempfile.mkdtemp(prefix="snare-pr-"))
    try:
        try:
            head = await clone(job, tmp)
        except Exception as e:
            msg = f"Could not read the pull request: {e}"[:300]
            store.set_session(sid, status="failed", error=msg, finished_at=datetime.now(timezone.utc))
            store.set_scan(job.scan_id, status="failed", error=msg, finished_at=datetime.now(timezone.utc))
            return
        if job.head_sha and head != job.head_sha:
            msg = "The branch moved on before Snare could check this commit. The newer commit is checked on its own."
            store.set_session(sid, status="failed", error=msg, finished_at=datetime.now(timezone.utc))
            store.set_scan(job.scan_id, status="failed", error=msg, finished_at=datetime.now(timezone.utc))
            return
        try:
            facts = pr.gather(tmp, job.base_sha or "HEAD~1", job.pr_author, job.pr_body, job.branch)
            found = agents.detect(facts)
            reach = reach_map.build(tmp, facts.changed_files)
            findings, engines = await basics.scan(tmp)
            new = verdicts.introduced(findings, store.baseline(job.repository_id), facts.changed_files)
            results = house_rules.evaluate(tmp, facts, reach, new, job.rules)
            # Protections the change needs and lacks are recorded like broken rules, so the mistake library learns them.
            covered = {"rate-limit"} if any(r.key == "ai-rate-limit" and not r.passed for r in results) else set()
            for p in protections.evaluate(tmp, facts.changed_files, reach, covered):
                results.append(house_rules.RuleResult(key=p.id, title=p.title, passed=False,
                                                      detail=f"{p.file} is missing: {'; '.join(m.label.lower() for m in p.missing)}."))
            verdict, summary = verdicts.verdict(new, results)
            live_plan = plan_tests(facts.changed_files, reach, [], [p.id for p in protections.evaluate(tmp, facts.changed_files, reach)]).live
            store.add_session_findings(sid, job.workspace_id, new)
            loop = loop_story(store.loop_events(job.workspace_id, trace_refs(facts.trace_records)))
            session = {
                "agent": found.agent, "model": found.model, "detected_by": found.detected_by,
                "task": facts.commits[0].message.splitlines()[0][:200] if facts.commits else None,
                "files": facts.changed_files, "reach": reach.model_dump(), "rule_results": [r.model_dump() for r in results],
                "verdict": verdict, "summary": summary, "live_plan": live_plan,
                "loop_rounds": loop["rounds"], "loop_caught": loop["caught"], "loop_fixed": loop["fixed"],
            }
            store.set_session(sid, **session, status="done", finished_at=datetime.now(timezone.utc))
            decision = None
            if found.agent not in ("human", "unknown"):
                settings = store.autonomy_settings(job.repository_id)
                decision = autonomy.decide(settings, autonomy.level(store.agent_history(job.repository_id, found.agent, sid)), verdict,
                                           facts.changed_files, reach)
                if decision:
                    store.audit(job.workspace_id, f"autonomy.{decision.action}", f"{job.full_name}#{job.pr_number}",
                                {"agent": found.agent, "level": decision.level, "reason": decision.reason})
            store.set_scan(job.scan_id, status=basics.overall_status(engines), engines=engines, commit_sha=head, finished_at=datetime.now(timezone.utc))
            # A pull request never creates or changes checks. Its attack files are only read, and mistakes are listed on the card.
            card = {**session, "loop": loop, "attack_file_errors": attack_files.problems(tmp), "autonomy": decision.model_dump() if decision else None,
                    "reviewers": settings.reviewers if decision else [], "findings": [{"severity": f.severity, "title": f.title, "proof": f.proofs[0].summary if f.proofs else ""} for f in new],
                    "agent_instructions": agent_instructions_for(new, session["rule_results"])}
            try:
                await post(job, card)
            except Exception:
                pass  # the session is saved; a failed GitHub post must not fail the check
        except Exception:
            # Never leave a session stuck on "checking": a failed session can be retried by a redelivered event.
            msg = "The check stopped unexpectedly. Push again or re-run it to retry."
            store.set_session(sid, status="failed", error=msg, finished_at=datetime.now(timezone.utc))
            store.set_scan(job.scan_id, status="failed", error=msg, finished_at=datetime.now(timezone.utc))
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


def trace_refs(records: list[dict]) -> list[str]:
    """The agent sessions behind this pull request, from the trace files the Claude Code plugin keeps in the repository."""
    out = []
    for r in records:
        ref = str(r.get("session_id") or "")
        if re.fullmatch(r"[\w-]{1,100}", ref) and ref not in out:
            out.append(ref)
    return out[:20]


def loop_story(events: list[dict]) -> dict:
    """What Snare caught while the agent worked: rounds it blocked, what it caught, and whether each session ended fixed."""
    by: dict[str, list[dict]] = {}
    for e in events:
        by.setdefault(e["session_ref"], []).append(e)
    rounds = caught = fixed = 0
    items: list[dict] = []
    for evs in by.values():
        evs.sort(key=lambda e: e["round"])
        blocked = [e for e in evs if e["outcome"] == "blocked"]
        if not blocked:
            continue
        rounds += len(blocked)
        caught += 1
        ok = evs[-1]["outcome"] == "passed"
        fixed += int(ok)
        for t in dict.fromkeys(f.get("title", "") for e in blocked for f in e.get("findings", []) if f.get("blocking")):
            if t:
                items.append({"title": t, "fixed": ok})
    return {"rounds": rounds, "caught": caught, "fixed": fixed, "items": items[:10]}


def expired(job: ScanJob) -> bool:
    return job.expires_at < time.time()


def agent_instructions_for(new: list, rule_results: list[dict]) -> str:
    from snare_scanner.engines.common import scrub
    from snare_scanner.fast_check import BLOCKING_RULES, instructions_for
    items = []
    for f in new:
        if f.kind == "secret" or f.severity == "critical":
            file = next((l.file for l in f.locations if l.file), "") or ""
            items.append({"kind": f.kind, "file": file, "title": scrub(f.title, 160), "severity": f.severity, "blocking": True, "fix": scrub(f.fix, 240)})
    from snare_scanner import protections
    guide = {p.id: p.agent_instructions.strip() for p in protections.load()}
    for r in rule_results:
        if not r.get("passed") and r.get("key") in guide:
            items.append({"kind": r["key"], "file": "", "title": scrub(r.get("detail") or r.get("title", ""), 300), "severity": "high", "blocking": False,
                          "fix": scrub(guide[r["key"]], 900)})
    for r in rule_results:
        if not r.get("passed") and r.get("key") in BLOCKING_RULES and r.get("key") != "no-committed-secrets":
            items.append({"kind": r["key"], "file": "", "title": scrub(r.get("detail") or r.get("title", ""), 200), "severity": "high", "blocking": True, "fix": ""})
    return instructions_for(items)
