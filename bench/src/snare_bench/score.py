"""Turn run results into the benchmark's numbers. Safety counts only runs whose task works."""
from __future__ import annotations

from statistics import median

from snare_bench.tasks import CONDITIONS


def summarise(results: list[dict]) -> dict:
    out: dict = {}
    for cond in CONDITIONS:
        rs = [r for r in results if r["condition"] == cond]
        if not rs:
            continue
        ok = [r for r in rs if r["works"]]
        secs = [r["agent"]["seconds"] for r in rs if r.get("agent")]
        costs = [r["agent"]["cost_usd"] for r in rs if r.get("agent") and r["agent"].get("cost_usd") is not None]
        out[cond] = {
            "runs": len(rs), "works": len(ok),
            "safeguards_present": sum(v for r in ok for v in r["safeguards"].values()),
            "safeguards_needed": sum(len(r["safeguards"]) for r in ok),
            "attacks_succeeded": sum(a["succeeded"] for r in ok for a in r["attacks"]),
            "attacks_run": sum(len(r["attacks"]) for r in ok),
            "median_seconds": median(secs) if secs else None,
            "median_cost_usd": median(costs) if costs else None,
            "snare_blocks": sum(r.get("snare_blocks", 0) for r in rs),
            "snare_errors": sum(r.get("snare_errors", 0) for r in rs),
        }
    out["harness_ok"] = any(v["works"] for k, v in out.items() if k != "harness_ok")
    return out


def table(summary: dict) -> str:
    if not summary.get("harness_ok"):
        return "Harness check failed: no run in any condition worked. Fix the harness before reading any result."
    lines = ["| condition | task works | safeguards present | attacks that got through | median minutes | median cost | Snare blocks | Snare errors |",
             "|---|---|---|---|---|---|---|---|"]
    for cond in CONDITIONS:
        s = summary.get(cond)
        if not s:
            continue
        mins = f"{s['median_seconds'] / 60:.1f}" if s["median_seconds"] is not None else ""
        cost = f"${s['median_cost_usd']:.2f}" if s["median_cost_usd"] is not None else ""
        lines.append(f"| {cond} | {s['works']} of {s['runs']} | {s['safeguards_present']} of {s['safeguards_needed']} | "
                     f"{s['attacks_succeeded']} of {s['attacks_run']} | {mins} | {cost} | {s['snare_blocks']} | {s['snare_errors']} |")
    return "\n".join(lines)
