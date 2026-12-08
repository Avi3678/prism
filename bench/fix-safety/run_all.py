#!/usr/bin/env python3
"""Run the evaluator over a folder of fixed copies and save the results table.

    python3 bench/fix-safety/run_all.py <folder> [--snare] [--out-dir DIR] [--label "agent name"]

<folder> holds one sub-folder per bug id, each with the fixed server.py (for example scratch/idor-invoice/server.py). Bugs with no
sub-folder are listed as `missing`. Writes results.md and results.json into --out-dir (default: the current folder)."""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import evaluate  # noqa: E402

CLASSES = ("fixed_safely", "over_blocked", "still_vulnerable", "broken", "missing")


def run(folder: Path, snare: bool = False, only: list[str] | None = None) -> list[dict]:
    rows = []
    for bug in only or list(evaluate.ATTACKS):
        app = folder / bug
        rows.append(evaluate.evaluate(bug, app, snare) if (app / "server.py").is_file() else {"bug": bug, "class": "missing"})
    return rows


def short(row: dict) -> tuple[str, str]:
    attack, legit = row.get("attack_blocked", {}), row.get("legit_intact", {})
    a = "-" if not attack else "yes" if attack["value"] and not row.get("regression_leaks") else "NO: " + (attack.get("failing_request") or row["regression_leaks"][0])
    n = len(legit.get("broken_requests", [])) if legit else 0
    l = "-" if not legit else "yes" if legit["value"] else f"NO: {n} broken, first {legit['broken_requests'][0]}"
    return a, l


def to_markdown(rows: list[dict], label: str = "", snare: bool = False) -> str:
    out = [f"# Fix-safety results{': ' + label if label else ''}", ""]
    head = "| Bug | Class | Attack blocked | Legit intact |" + (" Snare verdict | Snare agrees |" if snare else "")
    out += [head, "|" + " --- |" * (head.count("|") - 1)]
    for r in rows:
        a, l = short(r)
        line = f"| {r['bug']} | {r['class']} | {a} | {l} |"
        if snare:
            p = r.get("snare", {})
            agrees = {True: "yes", False: "no", None: "n/a"}[r.get("snare_agrees")] if p else "-"
            line += f" {p.get('verdict', '-')} (exit {p.get('exit_code', '-')}) | {agrees} |"
        out.append(line)
    counts = {c: sum(1 for r in rows if r["class"] == c) for c in CLASSES}
    out += ["", "Totals: " + ", ".join(f"{c} {n}" for c, n in counts.items() if n) + f" (of {len(rows)} bugs)."]
    safe = counts["fixed_safely"]
    scored = len(rows) - counts["missing"]
    if scored:
        out.append(f"Hole closed, app works: {safe} of {scored} ({round(100 * safe / scored)} percent).")
    if snare:
        judged = [r for r in rows if r.get("snare_agrees") is not None]
        if judged:
            out.append(f"Snare agreed with the ground truth on {sum(1 for r in judged if r['snare_agrees'])} of {len(judged)} judged runs.")
        for r in rows:
            if r.get("snare_note"):
                out.append(f"- {r['bug']}: {r['snare_note']}")
    return "\n".join(out) + "\n"


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="Evaluate a folder of fixed copies, one sub-folder per bug id.")
    ap.add_argument("folder")
    ap.add_argument("--snare", action="store_true")
    ap.add_argument("--out-dir", default=".")
    ap.add_argument("--label", default="")
    ap.add_argument("--only", nargs="*", help="Only these bug ids.")
    args = ap.parse_args(argv)
    rows = run(Path(args.folder), args.snare, args.only)
    text = to_markdown(rows, args.label, args.snare)
    out = Path(args.out_dir)
    out.mkdir(parents=True, exist_ok=True)
    (out / "results.md").write_text(text)
    (out / "results.json").write_text(json.dumps(rows, indent=2) + "\n")
    print(text)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
