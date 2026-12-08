

def test_an_installation_is_only_owned_by_its_user_or_an_org_member():
    from snare_scanner.github import owner_ok
    assert owner_ok({"id": 5, "type": "User", "login": "ana"}, user_id=5, is_member=False)
    assert not owner_ok({"id": 6, "type": "User", "login": "eve"}, user_id=5, is_member=False)
    assert owner_ok({"id": 9, "type": "Organization", "login": "acme"}, user_id=5, is_member=True)
    assert not owner_ok({"id": 9, "type": "Organization", "login": "acme"}, user_id=5, is_member=False)


def test_the_ownership_route_is_signed_and_uses_the_verifier():
    import json as _json
    import time as _time

    from fastapi.testclient import TestClient

    from snare_scanner.api import create_app
    from snare_scanner.signing import sign
    from snare_scanner.store import MemoryStore

    async def clone(j, d):
        return "x"

    seen = []
    app = create_app(MemoryStore(), "s", clone, verify_owner=lambda iid, uid, login: (seen.append((iid, uid, login)) or (True, "acme")))
    c = TestClient(app)
    job = _json.dumps({"installation_id": 7, "github_user_id": 5, "github_login": "ana", "expires_at": int(_time.time()) + 60})
    assert c.post("/installations/verify", json={"job": job, "signature": "bad"}).status_code == 401
    r = c.post("/installations/verify", json={"job": job, "signature": sign(job, "s")})
    assert r.json() == {"ok": True, "account_login": "acme"} and seen == [(7, 5, "ana")]
