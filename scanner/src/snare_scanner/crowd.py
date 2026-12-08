"""snare crowd: a swarm of attackers against your running app. Background traffic walks account A's pages while one hidden hostile
user, chosen by a seed, tries to read what it should not. This module is the plan only: pure, no network, no files. The same seed,
users and minutes always give the same plan, so a finding can be replayed."""
from __future__ import annotations

import hashlib
import json
import random
import re
import secrets as _secrets
from dataclasses import dataclass

HEADLINE = "a swarm of attackers against your running app"
BEHAVIOURS = ("replay-b", "replay-signed-out")
WORDS = {"replay-b": "replay as account B", "replay-signed-out": "replay signed out"}
MIN_USERS, MAX_USERS, MAX_REMOTE_USERS = 2, 20, 5
DEFAULT_USERS, DEFAULT_MINUTES, MIN_MINUTES, MAX_MINUTES = 10, 2, 1, 5
MAX_COVER = 3
SLOT_NOTE = "timing only until a pool of test accounts exists"
SEED = re.compile(r"[0-9a-f]{4,16}")


@dataclass(frozen=True)
class CrowdPlan:
    seed: str
    users: int  # everyone in the crowd, the hostile user included
    minutes: int
    hostile_slot: int  # 1..users: a label in the report; it does not change what the hostile user can reach
    join_at: int  # seconds after k6 starts, always inside the steady part
    cover_steps: int  # pages the hostile user opens as a regular before attacking
    behaviours: tuple[str, ...]
    ramp_s: int
    hold_s: int
    down_s: int

    @property
    def regulars(self) -> int:
        return self.users - 1

    @property
    def hold_end(self) -> int:
        return self.ramp_s + self.hold_s

    @property
    def total_s(self) -> int:
        return self.ramp_s + self.hold_s + self.down_s

    def as_dict(self) -> dict:
        return {"seed": self.seed, "users": self.users, "minutes": self.minutes, "hostile_slot": self.hostile_slot, "join_at": self.join_at,
                "cover_steps": self.cover_steps, "behaviours": list(self.behaviours), "ramp_s": self.ramp_s, "hold_s": self.hold_s,
                "down_s": self.down_s}

    @property
    def digest(self) -> str:
        return hashlib.sha256(json.dumps(self.as_dict(), sort_keys=True, separators=(",", ":")).encode("utf-8")).hexdigest()[:12]


def new_seed(token_hex=_secrets.token_hex) -> str:
    return token_hex(4)


def plan_problems(users: int, minutes: int, seed: str | None, allow_remote: bool) -> list[str]:
    out = []
    if not MIN_USERS <= users <= MAX_USERS:
        out.append(f"--users must be between {MIN_USERS} and {MAX_USERS} on this machine ({MAX_USERS - 1} regular users and 1 hostile user at most).")
    elif allow_remote and users > MAX_REMOTE_USERS:
        out.append(f"With --allow-remote a crowd has at most {MAX_REMOTE_USERS} users, so it never floods an address that is not on this machine.")
    if not MIN_MINUTES <= minutes <= MAX_MINUTES:
        out.append(f"--minutes must be between {MIN_MINUTES} and {MAX_MINUTES}.")
    if seed is not None and not SEED.fullmatch(seed):
        out.append("--seed must be 4 to 16 characters of 0-9 and a-f, like 7f3a9c01.")
    return out


def make_plan(seed: str, users: int, minutes: int) -> CrowdPlan:
    """Every random choice comes from one Random seeded here, in a fixed order. Call plan_problems first."""
    rng = random.Random(int(seed, 16))
    total = minutes * 60
    ramp = max(10, total // 3)
    down = 10
    hold = max(0, total - ramp - down)
    slot = rng.randint(1, users)
    join = ramp + rng.randint(0, max(0, hold // 2))
    cover = rng.randint(0, MAX_COVER)
    order = list(BEHAVIOURS)
    rng.shuffle(order)
    return CrowdPlan(seed, users, minutes, slot, join, cover, tuple(order), ramp, hold, down)


def clock(seconds: int) -> str:
    return f"{seconds // 60}:{seconds % 60:02d}"


def _n(count: int, word: str) -> str:
    return f"{count} {word}{'' if count == 1 else 's'}"


def hostile_line(plan: CrowdPlan, done: bool = False) -> str:
    joins, walks = ("joined", "walked") if done else ("joins", "walks")
    cover = f"{walks} {_n(plan.cover_steps, 'page')} as a regular" if plan.cover_steps else f"{walks} no page as a regular"
    return (f"user {plan.hostile_slot} of {plan.users} ({SLOT_NOTE}), {joins} at {clock(plan.join_at)}, {cover}, then: "
            + ", ".join(WORDS[b] for b in plan.behaviours))


def replay_command(plan: CrowdPlan, url: str) -> str:
    where = f" --url {url}" if url else ""
    return f"snare crowd{where} --users {plan.users} --minutes {plan.minutes} --seed {plan.seed}"


def render_dry_run(plan: CrowdPlan, url: str) -> str:
    return "\n".join([
        f"Snare crowd: {HEADLINE} (dry run: nothing was sent and k6 was not started)",
        f"Crowd of {plan.users} on {url or 'your app'}, seed {plan.seed} (the same --seed gives the same plan)",
        f"  Regular users  {plan.regulars}, each walking account A's pages from the last crawl",
        f"  Hostile user   {hostile_line(plan)}",
        f"  Timing         ramp up {clock(plan.ramp_s)}, steady {clock(plan.hold_s)}, wind down {clock(plan.down_s)}",
        f"  Plan digest    {plan.digest}",
        f"Replay this plan: {replay_command(plan, url)}",
        "Ready. Run it with --url <address of your running app> and without --dry-run. A real run needs k6 on PATH.",
    ])
