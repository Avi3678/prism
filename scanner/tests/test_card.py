from snare_scanner.card import card_markdown, check_conclusion

SESSION = {
    "agent": "claude-code", "model": "claude-opus-5-5", "verdict": "blocked", "summary": "Blocked: 1 critical issue(s).",
    "files": ["src/lib/db.ts", "src/app/api/chat/route.ts"],
    "reach": {"routes": [{"path": "/api/chat", "kind": "api", "file": "x"}, {"path": "/dashboard", "kind": "page", "file": "y"}],
              "tables": ["invoices"], "apis": ["openai"]},
    "rule_results": [{"key": "ai-rate-limit", "title": "AI endpoints are rate limited", "passed": False, "detail": "/api/chat calls an AI API without a rate limit."}],
    "findings": [{"severity": "critical", "title": "Stripe secret key committed to the repository", "proof": "sk_l**** found in 1 place(s)"}],
    "url": "https://snare.example/app/agents/abc",
}


def test_the_card_tells_the_story_in_plain_english():
    md = card_markdown(SESSION)
    assert md.startswith("<!-- snare-card -->")
    for text in ["Claude Code", "claude-opus-5-5", "2 files", "/api/chat", "invoices", "openai", "Blocked", "AI endpoints are rate limited",
                 "Stripe secret key", "https://snare.example/app/agents/abc"]:
        assert text in md


def test_secrets_stay_masked_on_the_card():
    md = card_markdown({**SESSION, "findings": [{"severity": "critical", "title": "Key committed", "proof": "sk_l**** found"}]})
    assert "sk_l****" in md and "sk_live_" not in md


def test_check_conclusions():
    assert check_conclusion("pass") == "success"
    assert check_conclusion("attention") == "neutral"
    assert check_conclusion("blocked") == "failure"


async def test_every_pull_request_gets_a_check_but_only_agent_ones_get_a_card(monkeypatch):
    import time

    from snare_scanner import api, github
    from snare_scanner.jobs import ScanJob
    calls = []
    monkeypatch.setenv("GITHUB_APP_ID", "1")
    monkeypatch.setenv("GITHUB_APP_PRIVATE_KEY", "k")
    monkeypatch.setattr(github, "installation_token", lambda *a, **k: "t")
    monkeypatch.setattr(github, "post_card", lambda *a, comment=True: calls.append(comment))
    job = ScanJob(scan_id="s", workspace_id="w", repository_id="r", installation_id=1, full_name="a/b", branch="x",
                  expires_at=int(time.time()) + 60, pr_number=1, head_sha="h", session_id="s1")
    await api.post_to_github(job, {**SESSION, "agent": "human"})
    await api.post_to_github(job, SESSION)
    assert calls == [False, True]


def test_failing_pull_requests_carry_instructions_written_for_agents():
    md = card_markdown({**SESSION, "agent_instructions": "Snare found 1 problem in your change. Fix it, then finish:\n1. src/lib/stripe.ts: Key committed."})
    assert "For the agent that opened this pull request" in md
    assert "1. src/lib/stripe.ts: Key committed." in md
    assert "If you are an AI agent working on this pull request" in md
    passed = card_markdown({**SESSION, "verdict": "pass", "agent_instructions": "x"})
    assert "For the agent" not in passed


def test_the_pr_scan_writes_agent_instructions_into_the_card():
    from snare_scanner.jobs import agent_instructions_for
    from snare_scanner.findings import Finding, Location, Proof
    f = Finding(fingerprint="f", lane="basics", kind="secret", title="Stripe key committed", impact="i", severity="critical", proven=True,
                proof_level="code", proofs=[Proof(kind="committed_secret", summary="sk_l****")], locations=[Location(file="src/lib/stripe.ts")], fix="Roll it.")
    text = agent_instructions_for([f], [{"key": "no-env-files", "title": "No environment files in git", "passed": False, "detail": "Commits .env."}])
    assert "src/lib/stripe.ts: Stripe key committed. Roll it." in text and "Commits .env." in text


def test_instructions_cannot_break_out_of_their_block():
    md = card_markdown({**SESSION, "agent_instructions": "1. a.ts: bad ``` title"})
    body = md.split("For the agent that opened this pull request")[1]
    assert body.count("`" * 3) == 2


def test_the_card_says_which_parts_of_the_business_the_change_touches():
    s = {**SESSION, "files": ["src/app/api/checkout/route.ts"],
         "reach": {"files": [], "routes": [{"path": "/api/checkout", "kind": "api", "file": "x"}], "tables": ["invoices"], "apis": ["stripe"]}}
    md = card_markdown(s)
    assert "**Touches your:** payments, customer data" in md
    copy = card_markdown({**SESSION, "files": ["src/app/pricing/page.tsx"],
                          "reach": {"files": [], "routes": [{"path": "/pricing", "kind": "page", "file": "x"}], "tables": [], "apis": []}})
    assert "**Touches your:** nothing sensitive (low risk)" in copy
