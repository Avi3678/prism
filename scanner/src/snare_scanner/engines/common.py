"""Shared helpers for engine adapters."""
from __future__ import annotations

import json
import re

TEST_HEADER = ("X-Snare-Test", "true")
_EXTRA: dict[str, str] = {}
_HEADER_NAME = re.compile(r"^[A-Za-z0-9-]{1,64}$")
_HEADER_VALUE = re.compile(r"^[\x20-\x7e]{1,512}$")


def set_extra_headers(headers: dict[str, str]) -> None:
    """Headers every engine sends for this run, like a Vercel protection bypass. One run per process, so a module value is enough."""
    _EXTRA.clear()
    _EXTRA.update({k: v for k, v in (headers or {}).items() if _HEADER_NAME.match(k) and _HEADER_VALUE.match(str(v))})


def test_headers() -> dict[str, str]:
    return {TEST_HEADER[0]: TEST_HEADER[1], **_EXTRA}
EMAIL = re.compile(r"[\w.+-]+@[\w-]+\.[\w.-]+")
PHONE = re.compile(r"\+?\d[\d ().-]{7,}\d")
SECRETISH = re.compile(r"(sk_live_|sk_test_|ghp_|gho_|xox[bp]-|AKIA|eyJ)[A-Za-z0-9_\-\.]{6,}")


def mask_value(v: str) -> str:
    return f"{v[:4]}****" if len(v) > 6 else "****"


def scrub(text: str, limit: int = 160) -> str:
    """A short, masked excerpt safe to store as proof."""
    text = SECRETISH.sub(lambda m: mask_value(m.group(0)), text or "")
    text = EMAIL.sub(lambda m: mask_value(m.group(0)), text)
    return PHONE.sub(lambda m: mask_value(m.group(0)), text)[:limit]


def _strings(node):
    if isinstance(node, str):
        yield node
    elif isinstance(node, dict):
        for k, v in node.items():
            yield from _strings(k)
            yield from _strings(v)
    elif isinstance(node, list):
        for v in node:
            yield from _strings(v)


def holds_secret(text: str, secrets: list[str]) -> bool:
    """True when the text holds any secret as written, as JSON writes it (quotes, backslashes and non-ASCII escaped), or inside a decoded JSON string."""
    secrets = [x for x in secrets if x]
    forms = {f for x in secrets for f in (x, json.dumps(x)[1:-1], json.dumps(x, ensure_ascii=False)[1:-1])}
    if any(f in text for f in forms):
        return True
    try:
        decoded = list(_strings(json.loads(text)))
    except ValueError:
        return False
    return any(x in d for d in decoded for x in secrets)
