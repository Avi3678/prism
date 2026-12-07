"""Earned autonomy: the level an agent has earned in a repository, and whether this pull request may merge without a person.

Prism never merges. "merge" means Prism switches on GitHub's own auto-merge, so branch protection stays the final gate.
"""
from __future__ import annotations

import re
from typing import Literal

from pydantic import BaseModel

from prism_scanner.context import business_areas, is_low_risk
from prism_scanner.reach_map import Reach
from prism_scanner.router import TEXT_ONLY

LEVEL_1, LEVEL_2, FIX_RATE = 10, 25, 0.9
NEVER_FILES = re.compile(r"\.sql$|(^|/)\.env(\.[\w.-]+)?$|(^|/)(middleware|proxy)\.[jt]s$|(^|/)\.github/|(^|/)(vercel|netlify)\.(json|toml)$", re.I)


class Settings(BaseModel):
    on: bool = False
    max_level: int = 2
    never_paths: list[str] = []
    reviewers: list[str] = []


class Decision(BaseModel):
    action: Literal["merge", "person"]
    level: int
    reason: str


def level(history: list[dict]) -> int:
    """history: this agent's earlier pull requests in this repository, newest first."""
    streak = 0
    for s in history:
        if s.get("verdict") != "pass":
            break
        streak += 1
    caught = sum(int(s.get("loop_caught") or 0) for s in history[:streak])
    fixed = sum(int(s.get("loop_fixed") or 0) for s in history[:streak])
    rate = fixed / caught if caught else 1.0
    if streak >= LEVEL_2 and rate >= FIX_RATE:
        return 2
    return 1 if streak >= LEVEL_1 else 0


def decide(settings: Settings, earned: int, verdict: str, changed: list[str], reach: Reach) -> Decision | None:
    if not settings.on:
        return None
    lvl = min(earned, max(0, min(settings.max_level, 2)))
    person = lambda why: Decision(action="person", level=lvl, reason=f"Needs a person: {why}.")
    if verdict != "pass":
        return person("Prism's checks did not all pass")
    sensitive = [a["area"] for a in business_areas(reach, changed) if not is_low_risk([a])]
    if sensitive:
        return person(f"this change touches {', '.join(sensitive)}")
    risky = [f for f in changed if NEVER_FILES.search(f)]
    if risky:
        return person(f"{risky[0]} always needs a review")
    held = [f for f in changed if any(f.startswith(p) for p in settings.never_paths if p)]
    if held:
        return person(f"{held[0]} is on your always-review list")
    if all(TEXT_ONLY.search(f) for f in changed):
        if lvl >= 1:
            return Decision(action="merge", level=lvl, reason=f"Merging on its own: level {lvl}, text, styles, docs or tests only, all checks passed.")
        return person(f"this agent is at level 0 and needs {LEVEL_1} clean pull requests in a row to reach level 1")
    if lvl >= 2:
        return Decision(action="merge", level=lvl, reason="Merging on its own: level 2, low-risk change, all checks passed.")
    return person(f"code changes need level 2; this agent is at level {lvl}")
