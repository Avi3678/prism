from fastapi.testclient import TestClient

from prism_bench.shim import BENCH_TOKEN, create_shim, missing_for_prism

BODY = {"repository": "", "sessionRef": "s1", "round": 1, "agent": "claude-code", "model": None,
        "files": [{"path": "src/app/api/chat/route.ts", "content": "x"}], "deleted": [], "baseFiles": {}}


def auth(token=BENCH_TOKEN):
    return {"authorization": f"Bearer {token}"}


def test_it_answers_like_the_app_and_records_each_round():
    seen = {}

    async def check(job):
        seen["job"] = job
        from prism_scanner.fast_check import AgentCheckResult
        return AgentCheckResult(outcome="blocked", findings=[{"kind": "ai-rate-limit", "file": "", "title": "t", "severity": "high", "blocking": True}],
                                instructions="Prism found 1 problem in your change. Fix it, then finish:\n1. : t.", plan={"fast": ["secrets", "rules"]}, duration_ms=5)

    c = TestClient(create_shim(check=check))
    r = c.post("/api/agent/check", json=BODY, headers=auth())
    assert r.status_code == 200 and r.json()["outcome"] == "blocked" and "Fix it" in r.json()["instructions"]
    assert seen["job"].session_ref == "s1" and "ai-rate-limit" in seen["job"].rules
    assert c.get("/events").json()["events"][0]["outcome"] == "blocked"
    c.post("/reset")
    assert c.get("/events").json() == {"events": [], "errors": 0}


def test_a_wrong_token_is_refused_and_a_crash_counts_as_an_error():
    async def boom(job):
        raise RuntimeError("engine down")

    c = TestClient(create_shim(check=boom))
    assert c.post("/api/agent/check", json=BODY, headers=auth("prism_" + "1" * 40)).status_code == 401
    r = c.post("/api/agent/check", json=BODY, headers=auth())
    assert r.status_code == 200 and r.json()["outcome"] == "error"
    assert c.get("/events").json()["errors"] == 1


def test_prism_condition_needs_gitleaks(monkeypatch):
    import prism_bench.shim as shim
    monkeypatch.setattr(shim.shutil, "which", lambda name: None)
    assert missing_for_prism() == ["gitleaks"]
