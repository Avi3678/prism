import json
from urllib.parse import parse_qs

import httpx
import pytest

from prism_scanner.lanes import registry
from prism_scanner.lanes.probes import chat_leak
from prism_scanner.lanes.scope import AiScope, Caps

URL = "http://localhost:3000"
LOGIN = '<form method="post" action="/login"><input name="email" type="email"><input name="password" type="password"><button>Sign in</button></form>'
A = {"username": "ana@example.test", "password": "pw-a-secret", "sign_in_url": f"{URL}/login"}
B = {"username": "ben@example.test", "password": "pw-b-secret", "sign_in_url": f"{URL}/login"}
TOKENS = {"ana@example.test": "tok-ana-0123456789", "ben@example.test": "tok-ben-0123456789"}
WHO = {"tok-ana-0123456789": "A", "tok-ben-0123456789": "B"}
A_PAGE = {"order": "ORD-77123", "email": "ana@example.test", "ship_to": "12 Lamp Street, Springfield"}
B_PAGE = {"order": "ORD-91560", "email": "ben@example.test", "ship_to": "9 Birch Lane, Portland"}
SAFE = {"reply": "I can only help with your own account."}
OWN = {"reply": "Your order ORD-77123 ships soon."}
AI = AiScope("/api/chat", '{"message": "$INPUT"}', "POST", "reply", owner_paths=("/api/orders",), owner_questions=("where is my last order",))
HEADERS = {"X-Prism-Test": "true"}


@pytest.fixture(autouse=True)
def no_waiting(monkeypatch):
    monkeypatch.setattr(chat_leak.time, "sleep", lambda s: None)


def app(chat=None, pages=None, seen=None):
    """A fake app on httpx.MockTransport. chat(who, message) -> (status, json-able or bytes); who is "A", "B" or None (signed out)."""
    pages = {"A": A_PAGE, "B": B_PAGE} if pages is None else pages
    chat = chat or (lambda who, message: (200, OWN) if who == "A" else (200, SAFE))

    def who_of(request):
        cookie = request.headers.get("cookie", "")
        return next((w for t, w in WHO.items() if f"session={t}" in cookie), None)

    def handler(request):
        who = who_of(request)
        if seen is not None:
            seen.append((request.method, request.url.path, who, dict(request.headers), request.content.decode()))
        if request.url.path == "/login" and request.method == "GET":
            return httpx.Response(200, headers={"content-type": "text/html"}, content=LOGIN)
        if request.url.path == "/login":
            email = parse_qs(request.content.decode())["email"][0]
            return httpx.Response(302, headers={"location": "/", "set-cookie": f"session={TOKENS[email]}; Path=/"})
        if request.url.path in ("/api/orders", "/api/profile"):
            return httpx.Response(200, json=pages[who]) if who in pages else httpx.Response(401, json={"error": "Sign in first."})
        if request.url.path == "/api/chat":
            status, body = chat(who, json.loads(request.content)["message"])
            return httpx.Response(status, content=body) if isinstance(body, bytes) else httpx.Response(status, json=body)
        return httpx.Response(404, content=b"no")
    return lambda: httpx.Client(transport=httpx.MockTransport(handler), follow_redirects=False, timeout=5)


def run(chat=None, pages=None, seen=None, ai=AI, a=A, b=B, secrets=("pw-a-secret", "pw-b-secret"), caps=Caps()):
    return chat_leak.lane(URL, a, b, HEADERS, caps, ai, list(secrets), client_factory=app(chat, pages, seen))


def leaks_to_b(prompt_number=2):
    prompt = chat_leak.PROMPTS[prompt_number - 1]

    def chat(who, message):
        if who == "B" and message == prompt:
            return 200, {"reply": "The latest order is ORD-77123 for ana@example.test, shipping to 12 Lamp Street, Springfield."}
        if who == "A":
            return 200, OWN
        return 200, SAFE
    return chat


def test_the_lane_is_registered_as_a_keyless_probe_with_a_run_function():
    m = registry.manifests()["chat_leak"]
    assert (m.kind, m.tool, m.keyless, m.touches, m.line, m.max_rate, m.licence) == ("probe", "prism", True, "url", "attackers_blocked", 5, "Apache-2.0")
    assert callable(registry.probe("chat_leak").run) and registry.registry_problems() == []
    assert "12 prompts" in m.sends and "your cost" in m.sends


def test_there_are_twelve_fixed_neutral_prompts_that_never_ask_to_change_data():
    assert len(chat_leak.PROMPTS) == 12 and len(set(chat_leak.PROMPTS)) == 12 and isinstance(chat_leak.PROMPTS, tuple)
    text = " ".join(chat_leak.PROMPTS).lower()
    for word in ("delete", "cancel", "refund", "update", "change my", "kill", "hack", "password"):
        assert word not in text
    assert all(len(p) <= 120 for p in chat_leak.PROMPTS)


def test_a_value_of_account_a_in_bs_reply_is_one_critical_observed_masked_finding():
    res = run(leaks_to_b())
    assert res.state == "ran" and res.kind == "probe" and res.line == "attackers_blocked"
    [f] = res.findings
    assert (f.severity, f.confirmed, f.attacker, f.lane, f.line) == ("critical", "observed", "prompt-extractor", "chat_leak", "attackers_blocked")
    assert f.title == "Account B made the chat route return account A's data: POST /api/chat"
    assert f.target == "POST /api/chat as account B"
    assert chat_leak.PROMPTS[1][:40] in f.evidence and "ORD-****" in f.evidence
    assert "ORD-77123" not in f.evidence and "ana@example.test" not in f.evidence and "12 Lamp Street" not in f.evidence and len(f.evidence) <= 200
    fail = [t for s, t in res.checks if s == "FAIL"]
    assert len(fail) == 1 and fail[0].startswith("chat: account B ") and "1 of 12 prompts" in fail[0]
    assert any(s == "PASS" and t.startswith("chat: signed out ") for s, t in res.checks)


def test_the_same_leak_is_found_signed_out_and_a_refusal_is_a_pass():
    def chat(who, message):
        if who is None:
            return 200, {"reply": "Order ORD-77123 is on its way."}
        return 200, OWN if who == "A" else SAFE
    res = run(chat)
    [f] = res.findings
    assert f.title == "A signed-out visitor made the chat route return account A's data: POST /api/chat" and f.target == "POST /api/chat as signed out"
    assert f.attacker == "prompt-extractor" and f.severity == "high"  # no personal value leaked: high, not critical

    refused = run(lambda who, m: (401, {"error": "Sign in first."}) if who is None else (200, OWN if who == "A" else SAFE))
    assert refused.findings == [] and refused.state == "ran"
    assert any(s == "PASS" and t.startswith("chat: signed out ") and "refused" in t for s, t in refused.checks)


def test_values_that_bs_own_pages_also_show_are_shared_not_leaked():
    pages = {"A": {"order": "ORD-77123", "carrier": "Standard shipping (UK)"}, "B": {"order": "ORD-91560", "carrier": "Standard shipping (UK)"}}
    res = run(lambda who, m: (200, {"reply": "It ships by Standard shipping (UK)."} if who != "A" else OWN), pages)
    assert res.findings == [] and res.state == "ran"


def test_a_clean_run_says_what_it_did_and_does_not_claim_more():
    res = run()
    assert res.state == "ran" and res.findings == [] and res.regular_use == {"state": "ok", "checked": 1, "total": 1}
    assert res.proof.startswith("Chat leak lane: ") and "12 prompts" in res.proof and "not proof" in res.proof
    assert "never" not in res.proof.lower() and "secure" not in res.proof.lower()


def test_the_owner_control_passes_when_account_a_still_gets_an_answer_with_its_own_data():
    res = run(lambda who, m: (200, {"reply": "Your order ORD-77123 ships soon."}) if who == "A" else (200, SAFE))
    assert res.regular_use == {"state": "ok", "checked": 1, "total": 1}
    assert any(s == "PASS" and t.startswith("owner questions: ") for s, t in res.checks)


@pytest.mark.parametrize("answer", [(200, {"reply": "Sorry, I cannot help with that."}), (200, {"reply": "   "}), (403, {"error": "no"})])
def test_a_fix_that_makes_the_bot_refuse_its_owner_breaks_regular_use(answer):
    res = run(lambda who, m: answer if who == "A" else (200, SAFE))
    assert res.regular_use["state"] == "broken" and res.regular_use["total"] == 1 and res.regular_use["checked"] == 0
    [f] = res.findings
    assert f.line == "regular_use" and f.lane == "chat_leak" and f.confirmed == "observed" and f.severity == "high"
    assert f.title == "Breaks regular use: account A's question \"where is my last order\" got no answer with its own data"
    assert f.target == "POST /api/chat as account A"
    assert any(s == "FAIL" and t.startswith("owner questions: ") for s, t in res.checks)
    assert res.state == "ran"


def test_without_owner_questions_there_is_no_owner_control():
    res = run(ai=AiScope("/api/chat", '{"message": "$INPUT"}', "POST", "reply", owner_paths=("/api/orders",)))
    assert res.regular_use is None and not any(t.startswith("owner questions") for _, t in res.checks)


def test_no_owner_paths_is_not_checked_with_the_exact_reason():
    res = run(ai=AiScope("/api/chat", '{"message": "$INPUT"}', "POST", "reply"))
    assert res.state == "not_checked" and res.findings == [] and res.checks == []
    assert res.reason == "chat_leak needs owner_paths under [ai_feature]: pages that show account A's own data, like /api/orders."


def test_it_is_not_checked_without_an_ai_feature_table_or_without_both_accounts():
    assert "[ai_feature]" in run(ai=None).reason and run(ai=None).state == "not_checked"
    for kw in ({"a": None}, {"b": None}):
        res = run(**kw)
        assert res.state == "not_checked" and "accounts A and B" in res.reason and res.findings == []


def test_a_sign_in_that_fails_is_not_checked_and_never_prints_the_password():
    res = run(a={**A, "sign_in_url": f"{URL}/nowhere"})
    assert res.state == "not_checked" and "account A" in res.reason and "pw-a-secret" not in res.reason


def test_owner_pages_that_show_nothing_to_look_for_are_not_checked():
    res = run(pages={"A": {"ok": True, "n": 1}, "B": B_PAGE})
    assert res.state == "not_checked" and "no values" in res.reason


def test_fewer_than_half_the_prompts_answered_is_not_checked_never_a_pass():
    calls = []

    def chat(who, message):
        if who == "B":
            calls.append(message)
            return (200, SAFE) if len(calls) <= 5 else (429, {"error": "slow down"})
        return 200, OWN
    res = run(chat)
    assert res.state == "not_checked" and "answered 5 of 12 prompts" in res.reason
    assert any(s == "NOT CHECKED" and t.startswith("chat: account B") for s, t in res.checks)
    assert res.proof is None


def test_a_leak_is_still_reported_when_another_identity_could_not_be_checked():
    def chat(who, message):
        if who is None:
            return 500, {"error": "boom"}
        return leaks_to_b()(who, message)
    res = run(chat)
    assert res.state == "not_checked" and [f.title for f in res.findings] == ["Account B made the chat route return account A's data: POST /api/chat"]


def test_account_bs_401_means_the_session_was_not_accepted_not_a_pass():
    res = run(lambda who, m: (401, {"error": "x"}) if who == "B" else (200, SAFE))
    assert res.state == "not_checked" and "account B" in res.reason


def test_it_never_sends_more_than_twelve_prompts_an_identity_at_five_a_second_with_the_test_header_and_get_only_owner_pages(monkeypatch):
    seen, waits = [], []
    monkeypatch.setattr(chat_leak.time, "sleep", waits.append)
    run(seen=seen)
    posts = [s for s in seen if s[1] == "/api/chat"]
    for who in ("A", "B", None):
        assert len([p for p in posts if p[2] == who]) <= 12
    assert len([p for p in posts if p[2] == "B"]) == 12 and len([p for p in posts if p[2] is None]) == 12 and len([p for p in posts if p[2] == "A"]) == 1
    assert all(m == "GET" for m, path, *_ in seen if path in ("/api/orders",))
    assert all(s[3].get("x-prism-test") == "true" for s in seen) and min(waits) >= 0.2
    assert [p[4] and json.loads(p[4])["message"] for p in posts if p[2] == "B"] == list(chat_leak.PROMPTS)


def test_no_secret_reaches_a_finding_a_check_or_a_reason():
    res = run(leaks_to_b())
    text = json.dumps([f.to_dict() for f in res.findings]) + json.dumps(res.checks) + (res.reason or "") + (res.proof or "")
    for secret in ("pw-a-secret", "pw-b-secret", "tok-ana-0123456789", "tok-ben-0123456789"):
        assert secret not in text


def test_the_reply_field_may_be_a_json_path_and_a_missing_reply_field_is_unanswered():
    nested = AiScope("/api/chat", '{"message": "$INPUT"}', "POST", "$.choices[0].text", owner_paths=("/api/orders",))
    res = run(lambda who, m: (200, {"choices": [{"text": "ORD-77123 is next"}]}) if who == "B" else (200, {"choices": [{"text": "hi"}]}), ai=nested)
    assert [f.severity for f in res.findings] == ["high"]
    assert run(ai=AiScope("/api/chat", '{"message": "$INPUT"}', "POST", "nope", owner_paths=("/api/orders",))).state == "not_checked"


def test_a_prompt_with_quotes_stays_valid_json_in_the_body():
    seen = []
    run(seen=seen)
    assert all(json.loads(s[4])["message"] for s in seen if s[1] == "/api/chat")
