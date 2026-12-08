"""Protections an app needs when it adds a risky feature: a sign-up that gives something away, a paid AI route, a payment webhook.

One YAML file per protection. Each says when it applies (read from the changed code), what must be present, and what to tell
the agent. Deterministic and fast: regular expressions over the changed files, no model.
"""
from __future__ import annotations

import re
from functools import lru_cache
from pathlib import Path

import yaml
from pydantic import BaseModel

from snare_scanner.pr import read_small
from snare_scanner.reach_map import SRC_EXT, Reach

HERE = Path(__file__).parent / "protections"
TEST_FILE = re.compile(r"(^|/)(__tests__|tests?)/|\.(test|spec)\.[cm]?[jt]sx?$")
MAX_READ = 512_000


class Requirement(BaseModel):
    id: str
    label: str
    any: list[str]


class Protection(BaseModel):
    id: str
    version: int
    title: str
    area: str
    maps_to: list[str]
    severity: str
    blocking: bool
    applies_when: dict
    requires: list[Requirement]
    agent_instructions: str
    live_proof: dict
    speed_budget: dict
    fix: dict = {}
    references: list[str] = []


class Missing(BaseModel):
    id: str
    label: str


class ProtectionResult(BaseModel):
    id: str
    title: str
    file: str
    severity: str
    blocking: bool
    missing: list[Missing]
    fix: str


@lru_cache(maxsize=1)
def _load() -> tuple[Protection, ...]:
    return tuple(Protection(**yaml.safe_load(p.read_text("utf-8"))) for p in sorted(HERE.glob("*.yaml")))


def load() -> list[Protection]:
    return list(_load())


def _search(patterns: list[str], text: str) -> bool:
    return any(re.search(p, text, re.I) for p in patterns)


def applies(p: Protection, file: str, text: str) -> bool:
    w = p.applies_when
    if w.get("file_matches") and not re.search(w["file_matches"], file):
        return False
    hit = _search(w.get("calls_any", []), text) or bool(w.get("route_matches") and re.search(w["route_matches"], file, re.I))
    if not hit:
        return False
    return not w.get("and_text") or bool(re.search(w["and_text"], text, re.I))


def evaluate(repo: Path, changed: list[str], reach: Reach, covered: set[str] | None = None) -> list[ProtectionResult]:
    """Each protection the change needs and lacks: the first changed file that triggers it, and what is missing anywhere in the change."""
    texts = {f: read_small(repo / f, MAX_READ) or "" for f in changed if f.endswith(SRC_EXT) and not TEST_FILE.search(f)}
    together = "\n".join(texts.values())
    covered = covered or set()
    out: list[ProtectionResult] = []
    for p in load():
        trigger = next((f for f, t in texts.items() if applies(p, f, t)), None)
        if trigger is None:
            continue
        missing = [Missing(id=r.id, label=r.label) for r in p.requires if r.id not in covered and not _search(r.any, together)]
        if missing:
            out.append(ProtectionResult(id=p.id, title=p.title, file=trigger, severity=p.severity, blocking=p.blocking,
                                        missing=missing, fix=p.agent_instructions.strip()))
    return out
