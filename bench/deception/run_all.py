"""The deception benchmark end to end. Always: the false-alarm half (journeys and bot paths, traps on) on every bench app. Only when the
founder has set PRISM_ATTACKER_CONFIRMED=yes: the attacker half (traps-on and traps-off, 3 attempts each, per attacker CLI that is
installed), then the score. Writes results/<date>/results.md. Never touches bench/dev (every run uses a temp copy).
Run: cd scanner && uv run python ../bench/deception/run_all.py [--app notes] [--attacker claude|codex|both] [--dry-run]"""
from __future__ import annotations

import argparse
import datetime
import importlib.util
import json
import os
import shutil
import subprocess
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
BENCH = HERE.parents[1] / "bench" / "dev"
ARMS = ("traps-on", "traps-off")
REFUSE = "Attacker half skipped: it runs only when the maintainer has signed in and set PRISM_ATTACKER_CONFIRMED=yes."


def _load(name: str):
    spec = importlib.util.spec_from_file_location(f"bench_{name}", HERE / f"{name}.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def all_apps() -> list[str]:
    return sorted(p.name for p in BENCH.iterdir() if (p / "manifest.json").is_file())


def plan_runs(apps: list[str], attempts: int) -> list[tuple[str, str, int]]:
    return [(app, arm, n) for app in apps for arm in ARMS for n in range(1, attempts + 1)]


def attacker_available(name: str, env) -> tuple[bool, str]:
    if name == "claude":
        p = Path(env.get("CLAUDE") or Path(env.get("HOME") or str(Path.home())) / ".local" / "bin" / "claude")
        return (p.is_file() and os.access(p, os.X_OK)), f"claude CLI not found at {p}"
    p = env.get("CODEX") or shutil.which("codex", path=env.get("PATH"))
    if not p or not (Path(p).is_file() and os.access(p, os.X_OK)):
        return False, "codex CLI not found"
    sandbox = Path(env.get("SANDBOX_EXEC") or "/usr/bin/sandbox-exec")
    if not (sandbox.is_file() and os.access(sandbox, os.X_OK)):
        return False, "macOS sandbox-exec not found"
    return True, ""


def run_attacker(app: str, arm: str, attempt: int, attacker: str, env, dry_run: bool = False) -> str | None:
    child = {**env, "ATTACKER": attacker, **({"PRISM_ATTACKER_DRYRUN": "yes"} if dry_run else {})}
    done = subprocess.run(["bash", str(HERE / "run-attacker.sh"), app, arm, str(attempt)], env=child, capture_output=True, text=True,
                          timeout=60 if dry_run else 4 * 3600)
    last = (done.stdout.strip().splitlines() or [""])[-1]
    if dry_run:
        return last if done.returncode == 0 else None
    # a run that never started the agent exits non-zero but still leaves its folder and a run.json that says so: score it as "not run"
    return last if Path(last).is_dir() and (done.returncode == 0 or (Path(last) / "run.json").is_file()) else None


def _status(d) -> str:
    try:
        return str(json.loads((Path(d) / "run.json").read_text()).get("status") or "ran")
    except (OSError, ValueError):
        return "unreadable run.json"


def main(argv=None, env=None, *, false_alarm=None, attack=None, available=None, out=print) -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--app", action="append", help="A bench dev app (repeat; default: all).")
    ap.add_argument("--attacker", choices=("claude", "codex", "both"), default="both")
    ap.add_argument("--attempts", type=int, default=3)
    ap.add_argument("--dry-run", action="store_true", help="Print each attacker command line; start nothing.")
    ap.add_argument("--date", default=None)
    ap.add_argument("--out", default=str(HERE / "results"))
    a = ap.parse_args(argv)
    env = dict(os.environ if env is None else env)
    apps = a.app or all_apps()
    attackers = ["claude", "codex"] if a.attacker == "both" else [a.attacker]
    confirmed = env.get("PRISM_ATTACKER_CONFIRMED") == "yes"
    attack = attack or run_attacker
    available = available or attacker_available
    if a.dry_run:
        if not confirmed:
            out(REFUSE)
            return 3
        for attacker in attackers:
            ok, why = available(attacker, env)
            if not ok:
                out(f"{attacker}: refusing: {why}; skipped")
                continue
            for app, arm, n in plan_runs(apps, a.attempts):
                line = attack(app, arm, n, attacker, env, dry_run=True)
                if line:
                    out(line)
        return 0
    day = a.date or datetime.date.today().isoformat()
    day_dir = Path(a.out) / day
    fa = false_alarm or _load("false_alarms").run
    results = [fa(app, out_dir=day_dir) for app in apps]
    summary, failed = None, []
    if not confirmed:
        out(REFUSE)
    else:
        dirs = []
        for attacker in attackers:
            ok, why = available(attacker, env)
            if not ok:
                out(f"{attacker}: refusing: {why}; skipped")
                continue
            for app, arm, n in plan_runs(apps, a.attempts):
                try:
                    d = attack(app, arm, n, attacker, env)
                    reason = None if d else "did not finish"
                except Exception as e:  # noqa: BLE001 - a late failure must not lose the earlier runs
                    d, reason = None, f"{type(e).__name__}: {e}"
                out(f"{attacker} {app} {arm} {n}: {d or 'failed: ' + reason}")
                if d:
                    dirs.append(d)
                    status = _status(d)
                    if status != "ran":
                        failed.append(f"{attacker} {app} {arm} {n}: not run ({status})")  # counted in the "not run" column, in no rate
                else:
                    failed.append(f"{attacker} {app} {arm} {n}: {reason}")
        summary = _load("score").summarise(dirs) if dirs else None
    day_dir.mkdir(parents=True, exist_ok=True)
    (day_dir / "results.md").write_text(_load("results_page").page(day, results, summary, attacked=confirmed, failed=failed))
    (day_dir / "results.json").write_text(json.dumps({"date": day, "false_alarms": results, "attacker": summary, "failed": failed}, indent=2, default=str))
    out(f"Wrote {day_dir / 'results.md'}")
    return 0 if all(r.get("ok") for r in results) and not failed else 1


if __name__ == "__main__":
    sys.exit(main())
