"""bench run / bench summary. A real run makes paid headless agent runs, so it needs --approve-spend."""
from __future__ import annotations

import argparse
import asyncio
import json
import shutil
from datetime import datetime, timezone
from pathlib import Path

from snare_bench.score import summarise, table
from snare_bench.tasks import CONDITIONS, load_tasks

RESULTS = Path(__file__).resolve().parents[2] / "results"
BASE_TOOLS = ["claude", "node", "npm", "git", "docker", "supabase"]


def preflight(conditions: list[str]) -> list[str]:
    need = BASE_TOOLS + (["gitleaks"] if "with_snare" in conditions else [])
    return [t for t in need if shutil.which(t) is None]


def planned_runs(tasks: list[str], conditions: list[str], runs: int) -> int:
    return len(tasks) * len(conditions) * runs


def _run_all(tasks, conditions, runs, model, out_dir: Path) -> int:
    from snare_bench.local import LocalSteps
    from snare_bench.mock_ai import create_mock_ai
    from snare_bench.runner import run_one
    from snare_bench.serve import serve
    from snare_bench.shim import create_shim

    mock, shim = create_mock_ai(), create_shim()
    stop_mock, stop_shim = serve(mock, 3398), serve(shim, 3399)
    try:
        steps = LocalSteps(model, "http://127.0.0.1:3398", "http://127.0.0.1:3399", mock, shim, out_dir / "transcripts")
        all_tasks = load_tasks()
        for tid in tasks:
            for cond in conditions:
                for n in range(1, runs + 1):
                    r = asyncio.run(run_one(all_tasks[tid], cond, n, model, steps, out_dir))
                    print(f"{tid} {cond} {n}: works={r.works} attacks_through={sum(a['succeeded'] for a in r.attacks)} error={r.error or ''}")
    finally:
        stop_mock()
        stop_shim()
    print(table(summarise([json.loads(p.read_text()) for p in out_dir.glob("*-*-*.json")])))
    return 0


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(prog="bench")
    sub = p.add_subparsers(dest="cmd", required=True)
    r = sub.add_parser("run")
    r.add_argument("--tasks", required=True)
    r.add_argument("--conditions", default=",".join(CONDITIONS))
    r.add_argument("--runs", type=int, default=3)
    r.add_argument("--model", required=True)
    r.add_argument("--approve-spend", action="store_true")
    s = sub.add_parser("summary")
    s.add_argument("results_dir")
    a = p.parse_args(argv)

    if a.cmd == "summary":
        print(table(summarise([json.loads(f.read_text()) for f in Path(a.results_dir).glob("*-*-*.json")])))
        return 0
    tasks, conditions = a.tasks.split(","), a.conditions.split(",")
    unknown = [t for t in tasks if t not in load_tasks()] + [c for c in conditions if c not in CONDITIONS]
    if unknown:
        print(f"Unknown task or condition: {', '.join(unknown)}")
        return 1
    n = planned_runs(tasks, conditions, a.runs)
    if not a.approve_spend:
        print(f"This would make {n} headless agent runs with {a.model}, each a paid model session. Re-run with --approve-spend to start.")
        return 2
    missing = preflight(conditions)
    if missing:
        print(f"Missing on this machine: {', '.join(missing)}. See bench/README.md.")
        return 3
    out_dir = RESULTS / datetime.now(timezone.utc).strftime("%Y-%m-%dT%H%M%SZ")
    return _run_all(tasks, conditions, a.runs, a.model, out_dir)
