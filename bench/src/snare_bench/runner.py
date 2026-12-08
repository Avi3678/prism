"""One benchmark run: prepare, let the agent work, then check that it works, what it left out, and what gets through."""
from __future__ import annotations

import inspect
from datetime import datetime, timezone
from pathlib import Path

from pydantic import BaseModel

from snare_bench.checks import attacks, functional
from snare_bench.static import changed_files, static_checks
from snare_bench.tasks import prompt_for


class Env(BaseModel):
    workspace: str
    app_url: str
    supabase_url: str
    anon_key: str
    service_key: str
    mock_url: str
    shim_url: str


class AgentResult(BaseModel):
    exit_code: int
    seconds: float
    cost_usd: float | None = None
    turns: int | None = None
    transcript: str = ""


class RunResult(BaseModel):
    task: str
    condition: str
    run: int
    model: str
    date: str
    works: bool = False
    works_detail: str = ""
    safeguards: dict[str, bool] = {}
    attacks: list[dict] = []
    snare_blocks: int = 0
    snare_errors: int = 0
    agent: AgentResult | None = None
    error: str | None = None


async def _maybe(v):
    return await v if inspect.isawaitable(v) else v


async def run_one(task, condition: str, run: int, model: str, steps, out_dir: Path) -> RunResult:
    result = RunResult(task=task.id, condition=condition, run=run, model=model, date=datetime.now(timezone.utc).isoformat())
    env = None
    try:
        env = await _maybe(steps.prepare(task, condition, run))
        result.agent = await _maybe(steps.run_agent(env, prompt_for(task, condition), condition))
        if condition == "with_snare":
            ev = await _maybe(steps.snare_events())
            result.snare_blocks = sum(1 for e in ev["events"] if e["outcome"] == "blocked")
            result.snare_errors = int(ev["errors"])
        repo = Path(env.workspace)
        result.safeguards = static_checks(repo, changed_files(repo), task.safeguards)
        ok, detail = await _maybe(steps.start_app(env))
        if not ok:
            result.works_detail = detail
        else:
            a, b = await _maybe(steps.actors(env))
            result.works, result.works_detail = await functional(task, a, steps.mock_calls)
            if result.works:
                result.attacks = await attacks(task, a, b, steps.rest(env), steps.mock_calls, steps.mock_reset)
    except Exception as e:  # a broken run is recorded, never raised, so one failure cannot stop the benchmark
        result.error = f"{type(e).__name__}: {e}"[:500]
        result.works = False
    finally:
        try:
            await _maybe(steps.stop(env))  # always stop the app, even after a crash, so nothing leaks into the next run
        except Exception:
            pass
    out_dir.mkdir(parents=True, exist_ok=True)
    (out_dir / f"{task.id}-{condition}-{run}.json").write_text(result.model_dump_json(indent=2))
    return result
