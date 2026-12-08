"""Run videos in Supabase Storage (private bucket `run-media`), written with the service key from the scanner only."""
from __future__ import annotations

import httpx

BUCKET = "run-media"


def upload(supabase_url: str, service_key: str, path: str, data: bytes, client=httpx) -> None:
    r = client.post(f"{supabase_url.rstrip('/')}/storage/v1/object/{BUCKET}/{path}", content=data, timeout=120,
                    headers={"Authorization": f"Bearer {service_key}", "apikey": service_key, "content-type": "video/webm", "x-upsert": "true"})
    r.raise_for_status()


def prune(supabase_url: str, service_key: str, paths: list[str], client=httpx) -> None:
    if not paths:
        return
    r = client.request("DELETE", f"{supabase_url.rstrip('/')}/storage/v1/object/{BUCKET}", json={"prefixes": paths}, timeout=60,
                       headers={"Authorization": f"Bearer {service_key}", "apikey": service_key})
    r.raise_for_status()
