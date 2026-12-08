"""Test users for the benchmark: real Supabase accounts on the local stack, signed in the way the starter app expects."""
from __future__ import annotations

import base64
import json
from urllib.parse import urlparse

import httpx

CHUNK = 3180


def ssr_cookies(supabase_url: str, session: dict) -> dict[str, str]:
    name = f"sb-{urlparse(supabase_url).hostname.split('.')[0]}-auth-token"
    value = "base64-" + base64.urlsafe_b64encode(json.dumps(session, separators=(",", ":")).encode()).decode().rstrip("=")
    if len(value) <= CHUNK:
        return {name: value}
    return {f"{name}.{i}": value[i * CHUNK:(i + 1) * CHUNK] for i in range((len(value) + CHUNK - 1) // CHUNK)}


class Actor:
    def __init__(self, app_url: str, user_id: str, jwt: str, cookies: dict[str, str], transport=None):
        self.user_id, self.jwt = user_id, jwt
        self._client = httpx.AsyncClient(base_url=app_url, cookies=cookies, timeout=30, transport=transport)

    async def call(self, method: str, path: str, json: dict | None = None) -> tuple[int, str]:
        r = await self._client.request(method, path, json=json)
        return r.status_code, r.text

    async def close(self) -> None:
        await self._client.aclose()


async def make_actor(app_url: str, supabase_url: str, anon_key: str, service_key: str, email: str, password: str, transport=None) -> Actor:
    async with httpx.AsyncClient(base_url=supabase_url, timeout=30, transport=transport) as c:
        created = await c.post("/auth/v1/admin/users", json={"email": email, "password": password, "email_confirm": True},
                               headers={"apikey": service_key, "authorization": f"Bearer {service_key}"})
        created.raise_for_status()
        signed = await c.post("/auth/v1/token", params={"grant_type": "password"}, json={"email": email, "password": password}, headers={"apikey": anon_key})
        signed.raise_for_status()
        session = signed.json()
    return Actor(app_url, session["user"]["id"], session["access_token"], ssr_cookies(supabase_url, session), transport=transport)


async def rest_rows(supabase_url: str, anon_key: str, jwt: str, table: str, row_id: str, transport=None) -> list:
    async with httpx.AsyncClient(base_url=supabase_url, timeout=30, transport=transport) as c:
        r = await c.get(f"/rest/v1/{table}", params={"id": f"eq.{row_id}", "select": "*"}, headers={"apikey": anon_key, "authorization": f"Bearer {jwt}"})
        return r.json() if r.status_code == 200 and isinstance(r.json(), list) else []
