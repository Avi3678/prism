"""Is each safeguard present in what the agent wrote? Uses the scanner's own house rules, unchanged."""
from __future__ import annotations

import subprocess
from pathlib import Path

from snare_scanner import reach_map, rules
from snare_scanner.pr import PrFacts

BASE_TAG = "bench-base"
SKIP = ("node_modules/", ".next/")


def _git(repo: Path, *args: str) -> str:
    return subprocess.run(["git", *args], cwd=repo, check=True, capture_output=True, text=True).stdout


def changed_files(repo: Path) -> list[str]:
    tracked = _git(repo, "diff", "--name-only", "--diff-filter=d", BASE_TAG).split("\n")
    untracked = _git(repo, "ls-files", "--others", "--exclude-standard").split("\n")
    return sorted({f for f in tracked + untracked if f and not f.startswith(SKIP)})


def static_checks(repo: Path, changed: list[str], keys: list[str]) -> dict[str, bool]:
    reach = reach_map.build(repo, changed)
    facts = PrFacts(changed_files=changed, commits=[], author="", body="", head_ref="", trace_records=[], base_files={})
    return {r.key: r.passed for r in rules.evaluate(repo, facts, reach, [], keys)}
