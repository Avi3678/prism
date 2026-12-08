import json
import subprocess
import time
from pathlib import Path

from snare_scanner import jobs
from snare_scanner.findings import Finding, Location, Proof
from snare_scanner.jobs import ScanJob, run_pr_scan, run_scan
from snare_scanner.lifecycle import Previous
from snare_scanner.store import MemoryStore


def git(repo: Path, *args: str) -> str:
    return subprocess.run(["git", "-C", str(repo), *args], check=True, capture_output=True, text=True).stdout.strip()


def pr_job(**kw):
    base = dict(scan_id="s1", workspace_id="w1", repository_id="r1", installation_id=1, full_name="acme/app", branch="claude/x",
                expires_at=int(time.time()) + 300, pr_number=7, head_sha="h", base_sha="", base_ref="main", session_id="sess1",
                pr_author="octo", pr_body="", rules=["no-env-files", "no-committed-secrets"])
    return ScanJob(**{**base, **kw})


def secret(fp="fp-secret", file="src/key.ts"):
    return Finding(fingerprint=fp, lane="basics", kind="secret", title="Stripe secret key committed to the repository", impact="i",
                   severity="critical", proven=True, proof_level="code", proofs=[Proof(kind="committed_secret", summary="sk_l**** found in 1 place(s)")],
                   locations=[Location(file=file)], fix="")


async def test_a_pr_scan_detects_the_agent_keeps_introduced_findings_and_posts_a_card(monkeypatch):
    state = {}

    async def fake_clone(job, dest: Path):
        dest.mkdir(parents=True, exist_ok=True)
        git(dest, "init", "-q", "-b", "main")
        git(dest, "config", "user.email", "d@x.dev")
        git(dest, "config", "user.name", "D")
        (dest / "README.md").write_text("x")
        git(dest, "add", ".")
        git(dest, "commit", "-q", "-m", "base")
        state["base"] = git(dest, "rev-parse", "HEAD")
        (dest / "src").mkdir()
        (dest / "src/key.ts").write_text("export const k = 'redacted'")
        (dest / ".env").write_text("A=1")
        git(dest, "add", ".")
        git(dest, "commit", "-q", "-m", "Add key\n\nCo-Authored-By: Claude Opus 5.5 <noreply@anthropic.com>")
        job.base_sha = state["base"]
        job.head_sha = git(dest, "rev-parse", "HEAD")
        return job.head_sha

    async def fake_scan(repo_dir):
        return [secret(), secret("fp-old", "README.md")], {"gitleaks": {"status": "ok", "reason": None}}

    posted = []

    async def fake_post(job, session):
        posted.append(session)

    monkeypatch.setattr(jobs.basics, "scan", fake_scan)
    store = MemoryStore(previous={"r1": [Previous("fp-old", "new")]})
    await run_pr_scan(pr_job(), store, fake_clone, fake_post)

    s = store.sessions["sess1"]
    assert s["agent"] == "claude-code" and s["model"] == "claude-opus-5-5" and s["detected_by"] == "trailer"
    assert s["verdict"] == "blocked" and s["status"] == "done"
    assert set(s["files"]) == {"src/key.ts", ".env"}
    assert [f.fingerprint for f in store.session_findings["sess1"]] == ["fp-secret"]
    assert posted and posted[0]["verdict"] == "blocked" and "sk_l****" in json.dumps(posted[0])
    assert store.findings == []  # a PR scan never changes the default branch's findings


async def test_a_failed_pr_clone_marks_the_session_failed():
    async def bad_clone(job, dest):
        raise RuntimeError("git failed (exit 128)")

    async def no_post(job, session):
        raise AssertionError("must not post")

    store = MemoryStore()
    await run_pr_scan(pr_job(), store, bad_clone, no_post)
    assert store.sessions["sess1"]["status"] == "failed" and "git failed" in store.sessions["sess1"]["error"]


async def test_default_branch_scans_tag_findings_with_the_agent_session_that_introduced_them(monkeypatch):
    async def clone(job, dest: Path):
        dest.mkdir(parents=True, exist_ok=True)
        return "abc"

    async def fake_scan(repo_dir):
        return [secret()], {"gitleaks": {"status": "ok", "reason": None}}

    monkeypatch.setattr(jobs.basics, "scan", fake_scan)
    store = MemoryStore()
    store.tags = {"fp-secret": ("claude-code", "claude-opus-5-5", "sess1")}
    job = ScanJob(scan_id="s2", workspace_id="w1", repository_id="r1", installation_id=1, full_name="acme/app", branch="main",
                  expires_at=int(time.time()) + 300)
    await run_scan(job, store, clone)
    assert store.applied_tags == {"fp-secret": ("claude-code", "claude-opus-5-5", "sess1")}


async def test_a_crash_after_the_clone_marks_the_session_failed_so_it_can_be_retried(monkeypatch):
    async def clone(job, dest: Path):
        dest.mkdir(parents=True, exist_ok=True)
        git(dest, "init", "-q", "-b", "main")
        git(dest, "config", "user.email", "d@x.dev")
        git(dest, "config", "user.name", "D")
        (dest / "a").write_text("x")
        git(dest, "add", ".")
        git(dest, "commit", "-q", "-m", "one")
        job.base_sha = git(dest, "rev-parse", "HEAD")
        return "h"

    async def boom(repo_dir):
        raise RuntimeError("engine exploded")

    monkeypatch.setattr(jobs.basics, "scan", boom)
    store = MemoryStore()
    await run_pr_scan(pr_job(), store, clone, lambda j, s: None)
    assert store.sessions["sess1"]["status"] == "failed"
    assert store.scans["s1"]["status"] == "failed"


async def test_a_branch_that_moved_before_the_clone_is_not_reported_on_the_old_commit():
    async def clone(job, dest: Path):
        dest.mkdir(parents=True, exist_ok=True)
        return "newer-sha"

    async def no_post(job, session):
        raise AssertionError("must not post")

    store = MemoryStore()
    await run_pr_scan(pr_job(head_sha="old-sha"), store, clone, no_post)
    assert store.sessions["sess1"]["status"] == "failed" and "moved" in store.sessions["sess1"]["error"]


async def test_a_pr_that_needs_a_protection_records_it_and_says_so_on_the_card(monkeypatch):
    async def clone(job, dest: Path):
        dest.mkdir(parents=True, exist_ok=True)
        git(dest, "init", "-q", "-b", "main")
        git(dest, "config", "user.email", "d@x.dev")
        git(dest, "config", "user.name", "D")
        (dest / "README.md").write_text("x")
        git(dest, "add", ".")
        git(dest, "commit", "-q", "-m", "base")
        base = git(dest, "rev-parse", "HEAD")
        hook = dest / "src/app/api/webhooks/stripe/route.ts"
        hook.parent.mkdir(parents=True)
        hook.write_text('import Stripe from "stripe";\nexport async function POST(req: Request) {\n  const event = await req.json();\n'
                        '  if (event.type === "checkout.session.completed") await grant(event);\n  return new Response("ok");\n}\n')
        git(dest, "add", ".")
        git(dest, "commit", "-q", "-m", "Add webhook")
        job.base_sha = base
        job.head_sha = git(dest, "rev-parse", "HEAD")
        return job.head_sha

    async def scan(d):
        return [], {"gitleaks": {"status": "ok", "reason": None}}

    posted = []

    async def post(job, card):
        posted.append(card)

    monkeypatch.setattr(jobs.basics, "scan", scan)
    store = MemoryStore()
    await run_pr_scan(pr_job(), store, clone, post)
    s = store.sessions["sess1"]
    hit = [r for r in s["rule_results"] if r["key"] == "webhook-verify-once"]
    assert hit and hit[0]["passed"] is False and "signature" in hit[0]["detail"]
    assert s["verdict"] == "attention"
    from snare_scanner.card import card_markdown
    md = card_markdown(posted[0])
    assert "Protections this change needs" in md and "House rules broken" not in md


async def test_a_pr_scan_saves_the_live_tests_it_planned(monkeypatch):
    async def clone(job, dest: Path):
        dest.mkdir(parents=True, exist_ok=True)
        git(dest, "init", "-q", "-b", "main")
        git(dest, "config", "user.email", "d@x.dev")
        git(dest, "config", "user.name", "D")
        (dest / "README.md").write_text("x")
        git(dest, "add", ".")
        git(dest, "commit", "-q", "-m", "base")
        base = git(dest, "rev-parse", "HEAD")
        route = dest / "src/app/api/checkout/route.ts"
        route.parent.mkdir(parents=True)
        route.write_text('import Stripe from "stripe";\nexport async function POST() { return new Response("ok"); }\n')
        git(dest, "add", ".")
        git(dest, "commit", "-q", "-m", "Add checkout")
        job.base_sha = base
        job.head_sha = git(dest, "rev-parse", "HEAD")
        return job.head_sha

    async def scan(d):
        return [], {"gitleaks": {"status": "ok", "reason": None}}

    async def post(job, card):
        pass

    monkeypatch.setattr(jobs.basics, "scan", scan)
    store = MemoryStore()
    await run_pr_scan(pr_job(), store, clone, post)
    assert "access" in store.sessions["sess1"]["live_plan"] and "pentest" in store.sessions["sess1"]["live_plan"]


async def test_the_card_says_what_snare_caught_in_the_agents_session(monkeypatch):
    async def clone(job, dest: Path):
        dest.mkdir(parents=True, exist_ok=True)
        git(dest, "init", "-q", "-b", "main")
        git(dest, "config", "user.email", "d@x.dev")
        git(dest, "config", "user.name", "D")
        (dest / "README.md").write_text("x")
        git(dest, "add", ".")
        git(dest, "commit", "-q", "-m", "base")
        base = git(dest, "rev-parse", "HEAD")
        (dest / ".agent-trace").mkdir()
        (dest / ".agent-trace/sess-abc.json").write_text(json.dumps({"version": "0.1", "agent": "claude-code", "model": "claude-opus-5-5",
                                                                     "session_id": "sess-abc", "files": ["notes.sql"]}))
        (dest / "notes.sql").write_text("create table notes (id int);\nalter table notes enable row level security;\n")
        git(dest, "add", ".")
        git(dest, "commit", "-q", "-m", "Add notes")
        job.base_sha = base
        job.head_sha = git(dest, "rev-parse", "HEAD")
        return job.head_sha

    async def scan(d):
        return [], {"gitleaks": {"status": "ok", "reason": None}}

    posted = []

    async def post(job, card):
        posted.append(card)

    monkeypatch.setattr(jobs.basics, "scan", scan)
    store = MemoryStore()
    store.loop = [
        {"session_ref": "sess-abc", "round": 1, "outcome": "blocked",
         "findings": [{"kind": "new-table-rls", "title": "New tables without row-level security: notes.", "blocking": True}]},
        {"session_ref": "sess-abc", "round": 2, "outcome": "passed", "findings": []},
        {"session_ref": "someone-else", "round": 1, "outcome": "blocked", "findings": [{"kind": "secret", "title": "Key", "blocking": True}]},
    ]
    await run_pr_scan(pr_job(), store, clone, post)
    s = store.sessions["sess1"]
    assert (s["loop_rounds"], s["loop_caught"], s["loop_fixed"]) == (1, 1, 1)
    from snare_scanner.card import card_markdown
    md = card_markdown(posted[0])
    assert "Caught in the agent's session" in md and "row-level security" in md and "fixed before this pull request" in md
    assert "Key" not in md


async def test_with_autonomy_on_a_clean_text_change_from_a_level_1_agent_merges_on_its_own(monkeypatch):
    from snare_scanner.autonomy import Settings

    async def clone(job, dest: Path):
        dest.mkdir(parents=True, exist_ok=True)
        git(dest, "init", "-q", "-b", "main")
        git(dest, "config", "user.email", "d@x.dev")
        git(dest, "config", "user.name", "D")
        (dest / "README.md").write_text("x")
        git(dest, "add", ".")
        git(dest, "commit", "-q", "-m", "base")
        base = git(dest, "rev-parse", "HEAD")
        (dest / "README.md").write_text("better words")
        git(dest, "add", ".")
        git(dest, "commit", "-q", "-m", "Docs\n\nCo-Authored-By: Claude Opus 5.5 <noreply@anthropic.com>")
        job.base_sha = base
        job.head_sha = git(dest, "rev-parse", "HEAD")
        return job.head_sha

    async def scan(d):
        return [], {"gitleaks": {"status": "ok", "reason": None}}

    posted = []

    async def post(job, card):
        posted.append(card)

    monkeypatch.setattr(jobs.basics, "scan", scan)
    store = MemoryStore()
    store.autonomy = {"r1": Settings(on=True, reviewers=["octo"])}
    store.history = {("r1", "claude-code"): [{"verdict": "pass", "loop_caught": 0, "loop_fixed": 0}] * 10}
    await run_pr_scan(pr_job(), store, clone, post)
    a = posted[0]["autonomy"]
    assert a["action"] == "merge" and a["level"] == 1
    assert store.audit_log and store.audit_log[0]["action"] == "autonomy.merge"
    from snare_scanner.card import card_markdown
    assert "Merging on its own: level 1" in card_markdown(posted[0])


async def test_with_autonomy_off_nothing_is_decided(monkeypatch):
    async def clone(job, dest: Path):
        dest.mkdir(parents=True, exist_ok=True)
        git(dest, "init", "-q", "-b", "main")
        git(dest, "config", "user.email", "d@x.dev")
        git(dest, "config", "user.name", "D")
        (dest / "README.md").write_text("x")
        git(dest, "add", ".")
        git(dest, "commit", "-q", "-m", "base")
        job.base_sha = git(dest, "rev-parse", "HEAD")
        (dest / "README.md").write_text("y")
        git(dest, "add", ".")
        git(dest, "commit", "-q", "-m", "Docs\n\nCo-Authored-By: Claude Opus 5.5 <noreply@anthropic.com>")
        job.head_sha = git(dest, "rev-parse", "HEAD")
        return job.head_sha

    async def scan(d):
        return [], {"gitleaks": {"status": "ok", "reason": None}}

    posted = []

    async def post(job, card):
        posted.append(card)

    monkeypatch.setattr(jobs.basics, "scan", scan)
    store = MemoryStore()
    await run_pr_scan(pr_job(), store, clone, post)
    assert posted[0].get("autonomy") is None and store.audit_log == []
