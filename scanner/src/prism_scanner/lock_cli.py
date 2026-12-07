"""prism lock [name] [--list] [--json] (early): the command line of lock.py."""
from __future__ import annotations

import json
from pathlib import Path
from typing import TextIO

from prism_scanner import lock


def add_parser(sub) -> None:
    p = sub.add_parser("lock", help="Turn every proven flaw into an ordinary e2e test file in security-tests/ (early).")
    p.add_argument("name", nargs="*", help="Only these proofs (default: all).")
    p.add_argument("--list", action="store_true", help="Show each proof and the state of its lock. Writes nothing.")
    p.add_argument("--json", action="store_true", help="Print one JSON object (for a coding agent's tool).")
    p.add_argument("--dir", default=".", help="The repository (default: this folder).")
    p.add_argument("--url", help="Ignored: a lock reads the address of your app from PRISM_APP_URL when it runs.")


RUN = "Run them with no model, for $0: npx e2e run --config security-tests/e2e.config.ts"


def run(args, repo: Path, out: TextIO, err: TextIO) -> int:
    """0 done (or nothing to lock), 1 a lock was kept because you edited it or a proof could not be made into one, 2 refused."""
    if args.list:
        rows = lock.list_locks(repo)
        if args.json:
            print(json.dumps({"locks": rows}, indent=2), file=out)
        elif not rows:
            print("No proofs yet. Save one with prism exploit save <finding id>, prove a write with prism request prove --save <name>, or let prism race prove a rule broken.", file=out)
        for r in rows:
            if not args.json:
                print(f"{r['lock']}  {r['status']}" + (f"  (from {r['proof']})" if r["proof"] else "") + (f"\n    {r['reason']}" if r.get("reason") else ""), file=out)
        return 0
    report = lock.compile_all(repo, args.name or None)
    if args.json:
        print(json.dumps(report.as_dict(), indent=2), file=out)
    else:
        for label, rows in (("Wrote", report.written), ("Updated", report.updated), ("Already current", report.unchanged)):
            for f in rows:
                print(f"{label}: {f}", file=out)
        for f in report.edited:
            print(f"Kept: {f} is not Prism's text any more (you edited it, or it is not a Prism file), so Prism did not overwrite it. "
                  "Move it away and run prism lock again to get a fresh one.", file=out)
        for name, why in report.skipped:
            print(f"Not made: {name}: {why}", file=out)
        for p in report.problems:
            print(p, file=out)
        for n in report.notes:
            print(n, file=out)
        if report.written or report.updated or report.unchanged:
            print(RUN, file=out)
            print("Each lock passes only when the attack is blocked AND the owner still can use the feature. Commit security-tests/ and add .e2e/ to .gitignore.", file=out)
        elif not report.problems and not report.skipped:
            print("No proofs yet. Save one with prism exploit save <finding id>, prove a write with prism request prove --save <name>, or let prism race prove a rule broken.", file=out)
    return 1 if (report.edited or report.skipped or report.problems) else 0
