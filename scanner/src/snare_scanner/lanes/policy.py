"""snare.policy.toml: which verdict lines a change must pass and what holds the merge. Optional: without it the lines that had
something to check are required (required = "auto"), which keeps the local command's exit codes. Older files may still carry
[load], [experience] and load or experience names in required: they are accepted and ignored (budgets are no longer used), and
the command says so in one plain line. [mode] is checked for typos and read by a later version."""
from __future__ import annotations

import difflib
import tomllib
from dataclasses import dataclass, field
from pathlib import Path

from snare_scanner.pr import read_small

FILE = "snare.policy.toml"
MAX_BYTES = 16_000
LINES = ("attackers_blocked", "regular_use", "held")
OLD_LINES = ("load", "experience")
SEVERITIES = ("low", "medium", "high", "critical")
# The spec's list plus secrets (founder ruling 2026-11-19): a committed live key must never sit under a clean verdict. pentest (batch A,
# founder ruling 2026-11-27): an opt-in AI attacker whose access findings Snare replays; a leak Snare saw itself must hold the merge.
# api (batch B, founder ruling 2026-11-28): the same, for Schemathesis on your OpenAPI file.
DEFAULT_FAIL_ON = ("access", "auth", "abuse", "ai_feature", "secrets", "pentest", "api", "surface", "inject", "chat_leak", "race", "matrix")
TOP = ("version", "required", "attackers_blocked", "regular_use", "mode", *OLD_LINES)
BUDGETS_NOTE = "snare.policy.toml: budgets are no longer used, so its load and experience settings are ignored."
MODES = ("pr", "schedule", "post_deploy")


@dataclass(frozen=True)
class Policy:
    present: bool = False
    required: tuple[str, ...] | None = None  # None means auto
    fail_on: tuple[str, ...] = DEFAULT_FAIL_ON
    severity_at_least: str = "high"
    crawl_counts: bool = True  # a crawl that covered the access lane may make the attackers line PASS
    old_budgets: bool = False  # the file still names load or experience: ignored, and the command says so once
    mode: dict = field(default_factory=dict)  # read by hosted pull request checks in a later version


def _unknown(where: str, key: str, known) -> str:
    near = difflib.get_close_matches(key, list(known), n=1)
    hint = f" Did you mean {near[0]}?" if near else ""
    return f"{FILE}: {where} has a key Snare does not know: {key}.{hint} Known keys: {', '.join(known)}."


def _table(data: dict, name: str, problems: list[str]) -> dict:
    value = data.get(name, {})
    if not isinstance(value, dict):
        problems.append(f"{FILE}: {name} must be a table: a line [{name}] followed by key = value lines.")
        return {}
    return value


def parse_policy(text: str, lane_names) -> tuple[Policy, list[str]]:
    lane_names = list(lane_names)
    try:
        data = tomllib.loads(text)
    except tomllib.TOMLDecodeError as e:
        return Policy(), [f"{FILE} is not valid TOML: {e}. Fix the line it names, or delete the file to use the defaults."]
    problems = [_unknown("the top level", k, TOP) for k in data if k not in TOP]
    version = data.get("version", 1)
    if type(version) is not int or version != 1:
        problems.append(f"{FILE}: version must be 1.")
    required: tuple[str, ...] | None = None
    raw = data.get("required", "auto")
    if raw != "auto":
        if not isinstance(raw, list) or not raw or not all(isinstance(x, str) and x in (*LINES, *OLD_LINES) for x in raw):
            problems.append(f'{FILE}: required must be "auto" or a list of lines from {", ".join(LINES)}.')
        else:
            kept = tuple(dict.fromkeys(x for x in raw if x in LINES))
            required = kept or None  # only old names left: nothing to require, so auto
    attackers = _table(data, "attackers_blocked", problems)
    for k in attackers:
        if k not in ("fail_on", "severity_at_least", "crawl_counts"):
            problems.append(_unknown("[attackers_blocked]", k, ("fail_on", "severity_at_least", "crawl_counts")))
    fail_on = DEFAULT_FAIL_ON
    if "fail_on" in attackers:
        v = attackers["fail_on"]
        if not isinstance(v, list) or not all(isinstance(x, str) for x in v):
            problems.append(f'{FILE}: attackers_blocked.fail_on must be a list of lane names, like ["access", "secrets"].')
        elif [x for x in v if x not in lane_names]:
            bad = [x for x in v if x not in lane_names]
            problems.append(f"{FILE}: attackers_blocked.fail_on names {', '.join(bad)}, which is not a lane. Lanes: {', '.join(lane_names)}.")
        else:
            fail_on = tuple(dict.fromkeys(v))
    severity = attackers.get("severity_at_least", "high")
    if severity not in SEVERITIES:
        problems.append(f"{FILE}: attackers_blocked.severity_at_least must be one of {', '.join(SEVERITIES)}.")
        severity = "high"
    crawl_counts = attackers.get("crawl_counts", True)
    if type(crawl_counts) is not bool:
        problems.append(f"{FILE}: attackers_blocked.crawl_counts must be true or false.")
        crawl_counts = True
    regular = _table(data, "regular_use", problems)
    for k, v in regular.items():
        if k != "journeys":
            problems.append(_unknown("[regular_use]", k, ("journeys",)))
        elif v != "all":
            problems.append(f'{FILE}: regular_use: journeys = "all" is the only value in this version.')
    mode = {}
    for k, v in _table(data, "mode", problems).items():
        if k not in MODES:
            problems.append(_unknown("[mode]", k, MODES))
        elif v not in ("block", "alert"):
            problems.append(f"{FILE}: mode.{k} must be block or alert.")
        else:
            mode[k] = v
    old = any(k in data for k in OLD_LINES) or (isinstance(raw, list) and any(x in OLD_LINES for x in raw))
    return Policy(True, required, fail_on, severity, crawl_counts, old, mode), problems


def read_policy(repo: Path, lane_names) -> tuple[Policy, list[str]]:
    path = repo / FILE
    if not path.exists() and not path.is_symlink():
        return Policy(), []
    text = read_small(path, MAX_BYTES)
    if text is None:
        return Policy(), [f"{FILE} is not a small plain file (a link, a folder, or over 16 KB), so Snare did not read it and did not run."]
    return parse_policy(text, lane_names)
