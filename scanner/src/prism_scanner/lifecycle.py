from __future__ import annotations

from dataclasses import dataclass


@dataclass(frozen=True)
class Previous:
    fingerprint: str
    status: str


def transitions(previous: list[Previous], current: set[str]) -> dict[str, str]:
    seen = {p.fingerprint: p.status for p in previous}
    out: dict[str, str] = {}
    for fp in current:
        status = seen.get(fp)
        if status is None:
            out[fp] = "new"
        elif status == "fixed":
            out[fp] = "back"
    for fp, status in seen.items():
        if fp not in current and status in ("new", "back"):
            out[fp] = "fixed"
    return out
