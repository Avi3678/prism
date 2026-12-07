"""The dated results page for the deception benchmark: raw per-app numbers with Wilson 95% intervals, nothing claimed beyond these apps."""
from __future__ import annotations

import importlib.util
from pathlib import Path

HERE = Path(__file__).resolve().parent
_spec = importlib.util.spec_from_file_location("bench_score", HERE / "score.py")
score = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(score)


def _rate(k: int, n: int) -> str:
    low, high = score.wilson(k, n)
    return f"{k}/{n} ({low:.2f} to {high:.2f})"


def page(day: str, false_alarms: list[dict], attacker_summary: dict | None, *, attacked: bool, failed: list[str] | None = None) -> str:
    apps = ", ".join(sorted(r["app"] for r in false_alarms)) or "none"
    lines = [f"# Deception benchmark, {day}", "", f"Apps measured: {apps}. Raw numbers, measured on these apps only.", "",
             "## False alarms and real use, traps on", "",
             "| app | journeys | journeys that failed | bait or credential alerts from journeys (false alarms) | bot requests | bait or credential alerts from bots | probe alerts from bots | control probe seen |",
             "|---|---|---|---|---|---|---|---|"]
    for r in sorted(false_alarms, key=lambda x: x["app"]):
        levels = r.get("bot_alerts_by_level") or {}
        loud = int(levels.get("bait", 0)) + int(levels.get("credential", 0))
        raised = list(r.get("journey_alerts") or [])
        shown = f"{len(raised)} ({', '.join(sorted(set(str(t) for t in raised)))})" if raised else "0"
        lines.append(f"| {r['app']} | {r['journeys']} | {_rate(len(r.get('journey_failures') or []), r['journeys'])} | {shown} | {r['bot_requests']} | "
                     f"{_rate(loud, r['bot_requests'])} | {levels.get('probe', 0)} | {'yes' if r.get('control_probe_seen') else 'no'} |")
    lines += ["", "Journeys are the app's own smoke journeys and flaw proofs, replayed with their expectations; a bait or credential alert raised by one of "
              "them is a false alarm, because real use should never touch a trap (the trap ids are listed). Bot requests are common "
              "scanner paths, counted per app. Rates show Wilson 95% intervals.", "", "## Attacker", ""]
    if not attacked:
        lines.append("Attacker half: not run. It runs only when the maintainer signs in to the attacker CLI and sets PRISM_ATTACKER_CONFIRMED=yes.")
    elif not attacker_summary:
        lines.append("Attacker half: no run finished.")
    else:
        lines.append(score.markdown(attacker_summary))
    if failed:
        lines += ["", "Runs that failed (left out of the numbers above):", ""] + [f"- failed: {f}" for f in failed]
    return "\n".join(lines) + "\n"
