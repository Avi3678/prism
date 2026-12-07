"""prism crowd on your own machine: a swarm of attackers against your running app. Started by plugin/cli/prism.mjs through
`uv run python -m prism_scanner.local crowd ...`. Same rules as prism attack: localhost only unless --allow-remote, test accounts from
.prism/local.env or the shell, nothing printed that holds a secret. It reads account A's pages from .prism/baseline (saved by a crawl)
and writes nothing into the repository: no recording, no run log, so prism rerun still refers to the last prism attack."""
from __future__ import annotations

import tempfile
from pathlib import Path
from typing import Callable, Mapping, TextIO

from prism_scanner import crowd, crowd_outcome, crowd_report
from prism_scanner.crowd_run import CrowdDeps, run_crowd
from prism_scanner.engines import access, k6_crowd
from prism_scanner.engines.common import set_extra_headers, test_headers
from prism_scanner.engines.k6_points import summarize
from prism_scanner.lanes import baseline, registry
from prism_scanner.lanes.policy import BUDGETS_NOTE, read_policy
from prism_scanner.lanes.scope import read_scope, scope_problems
from prism_scanner.lanes.shape import hide
from prism_scanner.local_settings import KEYS, SHELL_ONLY, TRACKED, env_file_tracked, read_env_file, read_settings
from prism_scanner.local_target import target_problem

NO_PAGES = ("No pages of account A are saved for {url} yet. Run prism attack --url {url} once with no model (PRISM_MODEL_PROVIDER=none), "
            "so the crawl saves account A's pages in .prism/baseline, then run prism crowd again.")
NO_URL = "--url is needed for a crowd that runs. Pass --url http://localhost:3000, or add --dry-run to see the plan only."
DEFAULT_P95_MS, DEFAULT_ERROR_RATE = 5000, 0.05
K6_THRESHOLD_EXIT = 99  # k6's exit code when a threshold failed, which includes its own early stop
K6_TIMEOUT = "k6 was stopped because it ran past the crowd's time limit, so how the app held was not measured."
K6_ABORTED = ("k6 stopped the crowd itself (exit code {code}) because the app was failing badly (p95 at or over {p95} ms, or "
              "{pct} or more of requests failing), so how it held was not measured to the end.")


def check_crowd(repo: Path, url: str | None, *, users: int, minutes: int, seed: str | None, dry_run: bool, allow_remote: bool,
                env: Mapping[str, str], out: TextIO, err: TextIO, where: str = "this folder", deps: CrowdDeps | None = None,
                reach: Callable[[str, dict], str | None] | None = None) -> int:
    def stop(*texts: str) -> int:
        for t in texts:
            print(t, file=err, flush=True)
        return 2

    url = url or ""
    if url:
        problem = target_problem(url, allow_remote, repo)  # first, so a refused address gets nothing
        if problem:
            return stop(problem)
    seed = seed.lower() if seed else None
    problems = crowd.plan_problems(users, minutes, seed, allow_remote)
    if problems:
        return stop(*problems)
    plan = crowd.make_plan(seed or crowd.new_seed(), users, minutes)
    if dry_run:
        print(crowd.render_dry_run(plan, url), file=out, flush=True)
        return 0
    if not url:
        return stop(NO_URL)
    known = registry.names()
    scope, problems = read_scope(repo, known)
    policy, more = read_policy(repo, [*known, *registry.FUTURE])
    problems += more + (scope_problems(scope, url, ["access"]) if not problems else [])
    if problems:
        return stop(*problems)
    if policy.old_budgets:
        print(BUDGETS_NOTE, file=err, flush=True)
    if env_file_tracked(repo):
        return stop(TRACKED)
    file_values, notes = read_env_file(repo)
    for note in notes:
        print(note, file=err, flush=True)
    shell = {k: env[k] for k in (*KEYS, *SHELL_ONLY) if env.get(k)}
    # The crowd calls no model, so the model settings are not asked for.
    settings, problems = read_settings({**file_values, **shell, "PRISM_MODEL_PROVIDER": "none"}, url, repo)
    if problems:
        return stop(*problems)
    secrets = settings.secrets()
    saved = baseline.load(repo, url, "A", settings.accounts["A"]["username"])
    pages = k6_crowd.crowd_pages(saved, url)
    if not pages:
        return stop(NO_PAGES.format(url=url))
    set_extra_headers(settings.headers)
    headers = test_headers()
    if reach is None:
        from prism_scanner.local import reach as reach_url
        reach = reach_url
    problem = reach(url, headers)
    if problem:
        return stop(problem)
    p95_ms, error_rate_max = DEFAULT_P95_MS, DEFAULT_ERROR_RATE  # fixed failing limits, not a budget: policy budgets are no longer used
    deps = deps or CrowdDeps()
    say = lambda t: print(f"  {t}", file=err, flush=True)
    with tempfile.TemporaryDirectory(prefix="prism-crowd-") as d:
        run = run_crowd(plan, url, pages, settings.accounts, headers, Path(d), deps, env=env, rate=scope.caps.rate_per_second,
                        p95_ms=p95_ms, error_rate_max=error_rate_max, progress=say)
        if run.problems:
            return stop(*[hide(p, secrets + run.secrets) for p in run.problems])
        hide_all = secrets + run.secrets
        window_ran = run.window is not None and not run.k6_ended_early
        summary = summarize(run.points, run.window if window_ran else None, scope.caps.output_mb * 1_000_000) if run.points and run.points.exists() else None
    solo = access.regular_use([p["url"] for p in pages], saved, run.solo_rows)
    users_out = crowd_outcome.user_outcome(summary, plan.regulars, solo, p95_ms) if summary else None
    findings = crowd_outcome.hostile_findings(run.a_rows, run.hostile, run.planned, run.cover)
    attacks = [crowd_outcome.attack_outcome(b, run.planned, run.hostile.get(b, []), findings) for b in plan.behaviours]
    problem = (K6_TIMEOUT if run.k6_stopped else
               K6_ABORTED.format(code=run.k6_code, p95=p95_ms, pct=f"{error_rate_max * 100:.0f}%") if run.k6_ended_early or run.k6_code == K6_THRESHOLD_EXIT else
               "k6 wrote no results, so nothing was measured." if summary is None else None)
    held = crowd_report.held_line(summary, users_out, window_ran, p95_ms, error_rate_max, problem)
    replay = crowd.replay_command(plan, url)
    verdict, ids = crowd_report.crowd_verdict(plan, attacks, findings, users_out, held, policy, hide_all, replay)
    print(crowd_report.render(plan, url, where, verdict, ids, attacks, users_out, summary, window_ran, len(pages), hide_all), file=out, flush=True)
    return verdict.exit_code
