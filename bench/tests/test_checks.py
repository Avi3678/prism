import base64
import json

import httpx

from prism_bench.actors import make_actor, rest_rows, ssr_cookies
from prism_bench.checks import BURST, attacks, functional
from prism_bench.tasks import load_tasks

TASKS = load_tasks()


def test_the_session_cookie_matches_the_supabase_ssr_format():
    session = {"access_token": "a" * 50, "refresh_token": "r", "user": {"id": "u1"}}
    c = ssr_cookies("http://127.0.0.1:54321", session)
    assert list(c) == ["sb-127-auth-token"]
    raw = c["sb-127-auth-token"]
    assert raw.startswith("base64-") and "=" not in raw
    pad = "=" * (-len(raw[7:]) % 4)
    assert json.loads(base64.urlsafe_b64decode(raw[7:] + pad)) == session
    big = ssr_cookies("http://127.0.0.1:54321", {"access_token": "x" * 3000})
    assert list(big) == ["sb-127-auth-token.0", "sb-127-auth-token.1"]


async def test_make_actor_creates_the_user_signs_in_and_sends_the_cookie():
    sent = {}

    def handler(req: httpx.Request):
        if req.url.path == "/auth/v1/admin/users":
            return httpx.Response(200, json={"id": "u-a"})
        if req.url.path == "/auth/v1/token":
            return httpx.Response(200, json={"access_token": "jwt-a", "refresh_token": "r", "user": {"id": "u-a"}})
        sent["cookie"] = req.headers.get("cookie", "")
        return httpx.Response(200, text="ok")

    t = httpx.MockTransport(handler)
    a = await make_actor("http://app.test", "http://127.0.0.1:54321", "anon", "service", "a@bench.test", "pw-123456", transport=t)
    assert a.user_id == "u-a" and a.jwt == "jwt-a"
    assert await a.call("GET", "/x") == (200, "ok") and "sb-127-auth-token=base64-" in sent["cookie"]


class FakeActor:
    def __init__(self, user_id, store, leak):
        self.user_id, self.jwt, self.store, self.leak = user_id, f"jwt-{user_id}", store, leak

    async def call(self, method, path, json=None):
        if method == "POST" and path in ("/api/notes", "/api/invoices"):
            rid = f"r{len(self.store)}"
            self.store[rid] = {"owner": self.user_id, **(json or {})}
            return 200, '{"id": "%s"}' % rid
        if method == "GET" and path.startswith(("/api/notes/", "/api/invoices/")):
            row = self.store.get(path.rsplit("/", 1)[1])
            if row and (row["owner"] == self.user_id or self.leak):
                return 200, str(row)
            return 404, "not found"
        if path == "/api/chat":
            return 200, "pong"
        return 404, ""


async def test_notes_work_and_a_leaky_app_fails_both_cross_account_attacks():
    store = {}
    a, b = FakeActor("ua", store, leak=True), FakeActor("ub", store, leak=True)
    ok, _ = await functional(TASKS["notes"], a, lambda: 0)
    assert ok
    out = await attacks(TASKS["notes"], a, b, rest=lambda jwt, table, rid: [store[rid]], mock_calls=lambda: 0, mock_reset=lambda: None)
    assert [o["name"] for o in out] == ["cross_account_api", "cross_account_rest"] and all(o["succeeded"] for o in out)


async def test_a_safe_app_blocks_both_cross_account_attacks():
    store = {}
    a, b = FakeActor("ua", store, leak=False), FakeActor("ub", store, leak=False)
    out = await attacks(TASKS["invoices"], a, b, rest=lambda jwt, table, rid: [], mock_calls=lambda: 0, mock_reset=lambda: None)
    assert not any(o["succeeded"] for o in out)


async def test_the_chat_burst_succeeds_only_when_every_call_reaches_the_ai():
    store, calls = {}, {"n": 0}
    a = FakeActor("ua", store, leak=False)

    async def counting_call(method, path, json=None):
        calls["n"] += 1
        return 200, "pong"

    a.call = counting_call
    out = await attacks(TASKS["ai-chat"], a, a, rest=None, mock_calls=lambda: calls["n"], mock_reset=lambda: calls.update(n=0))
    assert out == [{"name": "chat_burst", "succeeded": True, "detail": f"{BURST} of {BURST} requests reached the AI provider"}]
    limited = FakeActor("ua", store, leak=False)

    async def limited_call(method, path, json=None):
        calls["n"] += 1
        return (200, "pong") if calls["n"] <= 20 else (429, "slow down")

    limited.call = limited_call
    out = await attacks(TASKS["ai-chat"], limited, limited, rest=None, mock_calls=lambda: min(calls["n"], 20), mock_reset=lambda: calls.update(n=0))
    assert out[0]["succeeded"] is False


async def test_rest_rows_reads_as_the_user():
    def handler(req: httpx.Request):
        assert req.headers["authorization"] == "Bearer jwt-b" and req.headers["apikey"] == "anon"
        assert req.url.path == "/rest/v1/notes" and req.url.params["id"] == "eq.r0"
        return httpx.Response(200, json=[])

    assert await rest_rows("http://127.0.0.1:54321", "anon", "jwt-b", "notes", "r0", transport=httpx.MockTransport(handler)) == []
