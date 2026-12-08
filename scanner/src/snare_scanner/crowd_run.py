"""One crowd run: sign everyone in over plain HTTP, start k6 with the regular users, and at the plan's moment run the hostile user (cover
pages as account B, then each behaviour in the plan's order) from Snare's own code while k6 keeps the crowd busy. Records the hostile
window, waits for k6 and re-checks account A's pages alone. Ctrl+C, a timeout or an error stops k6 first (the kill switch)."""
from __future__ import annotations

import shutil
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Callable, Mapping
from urllib.parse import urlparse

import httpx

from snare_scanner import crowd_session
from snare_scanner.crowd import CrowdPlan
from snare_scanner.engines import access, k6_crowd, k6_local
from snare_scanner.engines.k6_points import Window

FINISH_MARGIN = 5  # the hostile user stops this many seconds before the steady part ends
MAX_ROUNDS = 200  # a backstop: the deadline normally ends the rounds first, and every read keeps the rate cap


@dataclass
class CrowdDeps:
    start_k6: Callable[[list[str], Path, dict], object] = k6_local.start
    which: Callable[[str], str | None] = shutil.which
    client: Callable[[], httpx.Client] = crowd_session.open_client
    now: Callable[[], float] = time.time
    sleep: Callable[[float], None] = time.sleep


@dataclass
class CrowdRun:
    problems: list[str] = field(default_factory=list)  # set when the run could not start: nothing was sent to k6
    k6_code: int | None = None
    k6_stopped: bool = False  # the kill switch fired (timeout)
    k6_ended_early: bool = False  # k6 ended before the hostile user joined (an abort threshold, or a crash)
    window: Window | None = None
    rounds: int = 0
    planned: list[str] = field(default_factory=list)
    cover: list[str] = field(default_factory=list)
    a_rows: list[dict] = field(default_factory=list)
    hostile: dict[str, list[dict]] = field(default_factory=dict)
    solo_rows: list[dict] = field(default_factory=list)
    points: Path | None = None
    secrets: list[str] = field(default_factory=list)  # session cookie values, to hide from every printed line


def split_pages(pages: list[dict], url: str) -> tuple[list[str], list[str]]:
    """Account A's pages with a record id in the address (what the hostile user tries) and the rest (its cover and its own baseline)."""
    host = urlparse(url).hostname or ""
    planned = [r["url"] for r in access.replay_plan([{"method": "GET", "url": p["url"]} for p in pages], host)]
    return planned, [p["url"] for p in pages if p["url"] not in planned]


def _sign_in_all(plan: CrowdPlan, url: str, accounts: dict, headers: dict, deps: CrowdDeps, rate: int, run: CrowdRun):
    """One session per regular user (all account A), one more for account A alone, and one for account B."""
    labels = [("A", i) for i in range(plan.regulars + 1)] + [("B", 0)]
    got: dict[tuple[str, int], crowd_session.Session] = {}
    for n, (label, i) in enumerate(labels):
        if n:
            deps.sleep(1.0 / max(1, rate))
        session, problem = crowd_session.sign_in(label, accounts[label], url, headers, deps.client)
        if problem:
            run.problems.append(problem)
            return None
        got[(label, i)] = session
        if session.auth:
            run.problems.append(crowd_session.NO_TOKEN.format(who=f"account {label}"))
            return None
        run.secrets += [v for v in session.secret_values() if len(v) >= 8]  # a shorter value would garble ordinary words when hidden
    regular = [got[("A", i)].header() for i in range(plan.regulars)]
    return regular, got[("A", plan.regulars)], got[("B", 0)]


def run_crowd(plan: CrowdPlan, url: str, pages: list[dict], accounts: dict, headers: dict, workdir: Path, deps: CrowdDeps, *,
              env: Mapping[str, str], rate: int, p95_ms: int, error_rate_max: float, progress: Callable[[str], None] = lambda t: None) -> CrowdRun:
    run = CrowdRun()
    k6 = k6_local.find_k6(deps.which)
    if not k6:
        run.problems.append(k6_local.K6_MISSING)
        return run
    run.planned, run.cover = split_pages(pages, url)
    progress(f"Signing in {plan.regulars} regular users as account A, plus account A alone and account B")
    signed = _sign_in_all(plan, url, accounts, headers, deps, rate, run)
    if signed is None:
        return run
    regular, alone, b = signed
    config = k6_crowd.write_project(workdir, plan, pages, regular, headers, p95_ms, error_rate_max)
    try:
        k6_local.assert_within_caps(config)
    except k6_local.CapError as e:
        run.problems.append(str(e))
        return run
    run.points = workdir / k6_local.POINTS
    fetch = lambda urls, session, deadline=None: crowd_session.fetch(urls, session, headers, client_factory=deps.client, rate_per_second=rate,
                                                                     now=deps.now, sleep=deps.sleep, deadline=deadline)
    progress(f"Starting k6 with {plan.regulars} regular users (ramp up {plan.ramp_s} s)")
    t0 = deps.now()
    proc = deps.start_k6(k6_local.k6_argv(k6, workdir), workdir, k6_local.k6_env(env))
    try:
        while deps.now() < t0 + plan.join_at:
            if proc.poll() is not None:
                run.k6_ended_early = True
                break
            deps.sleep(min(1.0, t0 + plan.join_at - deps.now()))
        deadline = t0 + plan.hold_end - FINISH_MARGIN
        progress(f"The hostile user joins (user {plan.hostile_slot} of {plan.users})")
        run.a_rows = fetch(run.planned + run.cover, alone)
        start = deps.now()
        fetch(run.cover[:plan.cover_steps], b, deadline)
        for behaviour in plan.behaviours:
            who = b if behaviour == "replay-b" else None
            run.hostile[behaviour] = fetch(run.planned + run.cover, who, deadline)
        # Then it keeps going, within the rate cap, until the steady part is nearly over, so its effect on the crowd can be measured.
        # Only the first round decides the attack outcome; later rounds are the same reads again.
        rounds = 1
        while rounds < MAX_ROUNDS and deps.now() < deadline:
            for behaviour in plan.behaviours:
                fetch(run.planned, b if behaviour == "replay-b" else None, deadline)
            rounds += 1
        run.rounds = rounds
        run.window = Window(start, deps.now())
        progress("Waiting for k6 to finish")
        run.k6_code = proc.wait(timeout=max(1.0, t0 + plan.total_s + 120 - deps.now()))
        if run.k6_code is None:
            proc.stop()
            run.k6_stopped = True
    except BaseException:
        proc.stop()  # Ctrl+C or any error: k6 never keeps running without Snare
        raise
    progress("Checking account A's pages alone, with no crowd")
    run.solo_rows = fetch([p["url"] for p in pages], alone)
    return run
