import asyncio
import json
import time

from fastapi.testclient import TestClient

from prism_scanner.fast_check import AgentCheckJob, instructions_for, run_agent_check
from prism_scanner.findings import Finding, Location, Proof
from prism_scanner.signing import sign


def job(files, **kw):
    base = dict(workspace_id="w1", repository="acme/app", session_ref="s1", round=1, files=files,
                rules=["no-committed-secrets", "no-env-files", "new-table-rls", "ai-rate-limit", "no-new-deps"], expires_at=int(time.time()) + 60)
    return AgentCheckJob(**{**base, **kw})


def secret_finding(path):
    return Finding(fingerprint="f1", lane="basics", kind="secret", title="Stripe secret key committed", impact="i", severity="critical", proven=True,
                   proof_level="code", proofs=[Proof(kind="committed_secret", summary="sk_l**** found")], locations=[Location(file=path)], fix="Roll it.")


async def no_findings(d):
    return [], {}


async def test_a_text_only_change_passes_after_only_the_secrets_check():
    r = await run_agent_check(job([{"path": "README.md", "content": "hello"}]), scan=no_findings)
    assert r.outcome == "passed" and r.plan["fast"] == ["secrets"] and r.instructions == ""


async def test_a_committed_secret_blocks_with_masked_agent_instructions():
    async def scan(d):
        return [secret_finding("src/lib/stripe.ts")], {}

    r = await run_agent_check(job([{"path": "src/lib/stripe.ts", "content": "const k = 'sk_live_51Habcdefghijklmnop'"}]), scan=scan)
    assert r.outcome == "blocked"
    assert "src/lib/stripe.ts" in r.instructions and "Fix" in r.instructions
    assert "sk_live_51Habcdefghijklmnop" not in r.instructions and "sk_live_51Habcdefghijklmnop" not in json.dumps(r.findings)


async def test_house_rules_block_new_tables_without_rls_and_ai_routes_without_limits():
    files = [{"path": "supabase/migrations/009.sql", "content": "create table public.notes (id int);"},
             {"path": "src/app/api/chat/route.ts", "content": 'import OpenAI from "openai";\nexport async function POST() {}'}]
    r = await run_agent_check(job(files), scan=no_findings)
    assert r.outcome == "blocked"
    kinds = {f["kind"] for f in r.findings if f["blocking"]}
    assert {"new-table-rls", "ai-rate-limit"} <= kinds


async def test_a_new_package_is_a_note_not_a_block():
    files = [{"path": "package.json", "content": json.dumps({"dependencies": {"next": "16", "left-pad": "1"}})}]
    r = await run_agent_check(job(files, base_files={"package.json": json.dumps({"dependencies": {"next": "16"}})}), scan=no_findings)
    assert r.outcome == "passed" and any(f["kind"] == "no-new-deps" and not f["blocking"] for f in r.findings)


async def test_paths_that_escape_the_folder_are_refused():
    r = await run_agent_check(job([{"path": "../../etc/passwd", "content": "x"}, {"path": "/abs.ts", "content": "x"}]), scan=no_findings)
    assert r.outcome == "passed" and r.findings == []


def test_instructions_read_as_a_numbered_list_for_the_agent():
    text = instructions_for([{"kind": "secret", "file": "a.ts", "title": "Key committed", "severity": "critical", "blocking": True, "fix": "Move it to an environment variable."},
                             {"kind": "no-new-deps", "file": "package.json", "title": "Adds left-pad", "severity": "low", "blocking": False, "fix": ""}])
    assert text.startswith("Prism found 1 problem in your change. Fix it, then finish:")
    assert "1. a.ts: Key committed. Move it to an environment variable." in text and "Also worth a look" in text


def test_the_route_is_signed_and_answers_in_time(monkeypatch):
    from prism_scanner import api, fast_check
    from prism_scanner.store import MemoryStore

    async def clone(j, d):
        return "x"

    async def quiet(d, deps):
        return [], {}

    monkeypatch.setattr(fast_check, "fast_scan", quiet)
    c = TestClient(api.create_app(MemoryStore(), "k", clone))
    body = job([{"path": "README.md", "content": "x"}]).model_dump_json()
    assert c.post("/agent/check", json={"job": body, "signature": "bad"}).status_code == 401
    r = c.post("/agent/check", json={"job": body, "signature": sign(body, "k")})
    assert r.status_code == 200 and r.json()["outcome"] == "passed"


async def test_a_secrets_engine_that_did_not_run_is_an_error_not_a_pass():
    async def broken(d):
        return [], {"gitleaks": {"status": "failed", "reason": "not a git repository"}}

    r = await run_agent_check(job([{"path": "src/a.ts", "content": "x"}]), scan=broken)
    assert r.outcome == "error" and r.instructions == ""


async def test_dependency_issues_are_notes_until_prism_can_tell_new_from_old():
    async def scan(d):
        f = Finding(fingerprint="d1", lane="basics", kind="dependency", title="lodash has a known issue", impact="i", severity="critical", proven=False,
                    proof_level=None, proofs=[], locations=[Location(file="package.json")], fix="Upgrade.")
        return [f], {}

    r = await run_agent_check(job([{"path": "package.json", "content": "{}"}], rules=[]), scan=scan)
    assert r.outcome == "passed" and r.findings and not r.findings[0]["blocking"]


async def test_reported_paths_are_relative_to_the_change_never_the_scanner_folder():
    async def scan(d):
        return [secret_finding(str(d / "src" / "a.ts"))], {}

    r = await run_agent_check(job([{"path": "src/a.ts", "content": "x"}]), scan=scan)
    assert "1. src/a.ts:" in r.instructions and "prism-agent-" not in r.instructions


async def test_the_fast_scan_reads_files_not_git_history_and_skips_unneeded_engines(monkeypatch, tmp_path):
    from prism_scanner import fast_check
    from prism_scanner.engines.run import EngineResult
    calls = []

    async def fake_run(name, argv, parse, timeout_s):
        calls.append(argv)
        return EngineResult(name, "ok")

    monkeypatch.setattr(fast_check, "run_engine", fake_run)
    await fast_check.fast_scan(tmp_path, deps=False)
    assert [a[0] for a in calls] == ["gitleaks"] and "--no-git" in calls[0]
    calls.clear()
    await fast_check.fast_scan(tmp_path, deps=True)
    assert sorted(a[0] for a in calls) == ["gitleaks", "osv-scanner"]


async def test_a_cancelled_engine_is_killed(monkeypatch):
    from prism_scanner.engines import run
    procs = []
    real = asyncio.create_subprocess_exec

    async def spy(*a, **k):
        p = await real(*a, **k)
        procs.append(p)
        return p

    monkeypatch.setattr(run.asyncio, "create_subprocess_exec", spy)
    t = asyncio.create_task(run.run_engine("sleep", ["sleep", "30"], lambda r: [], 60))
    await asyncio.sleep(0.3)
    t.cancel()
    try:
        await t
    except asyncio.CancelledError:
        pass
    assert procs and procs[0].returncode is not None


SIGNUP = """export async function POST(req: Request) {
  const { email, password } = await req.json();
  await sb.auth.signUp({ email, password });
  await sb.from("credits").insert({ email, amount: 100 });
  return Response.json({ ok: true });
}
"""


async def test_a_missing_protection_is_a_note_the_person_sees_not_a_block():
    r = await run_agent_check(job([{"path": "src/app/api/sign-up/route.ts", "content": SIGNUP}]), scan=no_findings)
    assert r.outcome == "passed"
    notes = [f for f in r.findings if f["kind"] == "signup-multi-account"]
    assert len(notes) == 1 and notes[0]["blocking"] is False and notes[0]["file"] == "src/app/api/sign-up/route.ts"
    assert "normalised" in notes[0]["title"].lower() or "normalis" in notes[0]["fix"].lower()
    assert "Worth a look" in r.instructions
    assert "protections" in r.plan["live"]


async def test_an_ai_route_gets_the_rate_limit_once_and_the_other_protections_as_notes():
    ai = 'import OpenAI from "openai";\nexport async function POST(req: Request) {\n  return Response.json(await new OpenAI().chat.completions.create({ model: "m", messages: [] }));\n}\n'
    r = await run_agent_check(job([{"path": "src/app/api/chat/route.ts", "content": ai}]), scan=no_findings)
    assert r.outcome == "blocked"
    kinds = [f["kind"] for f in r.findings]
    assert kinds.count("ai-rate-limit") == 1
    quota = next(f for f in r.findings if f["kind"] == "ai-route-quota")
    assert quota["blocking"] is False and "rate limit" not in quota["title"].lower()
