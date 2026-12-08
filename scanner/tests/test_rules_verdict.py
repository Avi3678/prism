import json
from pathlib import Path

from snare_scanner.findings import Finding, Location, Proof
from snare_scanner.pr import PrFacts
from snare_scanner.reach_map import Reach, RouteRef
from snare_scanner.rules import RuleResult, evaluate
from snare_scanner.verdict import introduced, verdict


def f(fp, kind="dependency", sev="high", file="package.json"):
    return Finding(fingerprint=fp, lane="basics", kind=kind, title=f"t-{fp}", impact="i", severity=sev, proven=True, proof_level="code",
                   proofs=[Proof(kind="committed_secret" if kind == "secret" else "reachable_dependency", summary="sk_l**** found")],
                   locations=[Location(file=file)], fix="")


def facts(changed, base_pkg=None):
    return PrFacts(changed_files=changed, commits=[], author="", body="", head_ref="h", trace_records=[],
                   base_files={"package.json": json.dumps(base_pkg)} if base_pkg is not None else {})


def test_only_findings_the_change_introduced_count():
    found = [f("old"), f("new-in-changed", kind="secret", file="src/a.ts"), f("new-elsewhere", kind="secret", file="src/z.ts"), f("dep", file="package-lock.json")]
    got = introduced(found, baseline={"old"}, changed=["src/a.ts", "package-lock.json"])
    assert [x.fingerprint for x in got] == ["new-in-changed", "dep"]


def test_rules(tmp_path: Path):
    (tmp_path / "src/app/api/chat").mkdir(parents=True)
    (tmp_path / "src/app/api/chat/route.ts").write_text('import OpenAI from "openai";\nexport async function POST() {}')
    (tmp_path / "src/app/api/safe").mkdir(parents=True)
    (tmp_path / "src/app/api/safe/route.ts").write_text('import OpenAI from "openai";\nimport { Ratelimit } from "@upstash/ratelimit";')
    (tmp_path / "supabase/migrations").mkdir(parents=True)
    (tmp_path / "supabase/migrations/004.sql").write_text(
        "create table public.notes (id int);\ncreate table public.tags (id int);\nalter table public.tags enable row level security;")
    (tmp_path / "package.json").write_text(json.dumps({"dependencies": {"next": "16", "left-pad": "1"}}))
    changed = ["src/app/api/chat/route.ts", "src/app/api/safe/route.ts", "supabase/migrations/004.sql", "package.json", ".env", ".env.example"]
    reach = Reach(files=changed, routes=[RouteRef(path="/api/chat", file="src/app/api/chat/route.ts", kind="api"),
                                         RouteRef(path="/api/safe", file="src/app/api/safe/route.ts", kind="api")], tables=[], apis=["openai"])
    res = {r.key: r for r in evaluate(tmp_path, facts(changed, {"dependencies": {"next": "16"}}), reach, [f("s", kind="secret")],
                                      ["ai-rate-limit", "new-table-rls", "no-new-deps", "no-committed-secrets", "no-env-files"])}
    assert not res["ai-rate-limit"].passed and "/api/chat" in res["ai-rate-limit"].detail and "/api/safe" not in res["ai-rate-limit"].detail
    assert not res["new-table-rls"].passed and "notes" in res["new-table-rls"].detail and "tags" not in res["new-table-rls"].detail
    assert not res["no-new-deps"].passed and "left-pad" in res["no-new-deps"].detail
    assert not res["no-committed-secrets"].passed
    assert not res["no-env-files"].passed and ".env.example" not in res["no-env-files"].detail


def test_disabled_rules_are_not_checked(tmp_path: Path):
    reach = Reach(files=[], routes=[], tables=[], apis=[])
    assert evaluate(tmp_path, facts([]), reach, [], []) == []


def test_verdicts():
    ok = RuleResult(key="no-new-deps", title="t", passed=True, detail="")
    soft = RuleResult(key="no-new-deps", title="No new packages without review", passed=False, detail="Adds left-pad.")
    hard = RuleResult(key="no-env-files", title="No environment files in git", passed=False, detail="Commits .env.")
    assert verdict([], [ok])[0] == "pass"
    assert verdict([f("a", sev="medium")], [ok])[0] == "attention"
    assert verdict([], [soft])[0] == "attention"
    assert verdict([f("a", sev="critical")], [ok])[0] == "blocked"
    assert verdict([], [hard])[0] == "blocked"
    assert "No issues" in verdict([], [ok])[1]
