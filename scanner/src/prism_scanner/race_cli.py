"""prism race [name] [--list] [--json] (early): abuse checks against a rule you state, in .prism/rules/<name>.toml. See race.py for the rules."""
from __future__ import annotations

import json
from pathlib import Path
from typing import Mapping, TextIO

from prism_scanner import race as engine
from prism_scanner.local_report import REPORT_DIR
from prism_scanner.request_tool import Refused, refusal

RACES_FILE = Path(".prism") / "races.json"
SHOWN = {"proven": "PROVEN", "held": "held", "not_checked": "NOT CHECKED"}


def add_parser(sub) -> None:
    p = sub.add_parser("race", help="Fire identical requests at the same instant at your test copy and check a rule you state, like 'a coupon redeems once' (early; no model).")
    p.add_argument("name", nargs="*", help="Only these rules from .prism/rules/ (default: all).")
    p.add_argument("--list", action="store_true", help="Show the rules and send nothing.")
    p.add_argument("--json", action="store_true", help="Print one JSON object (for a coding agent's tool).")
    p.add_argument("--url", help="The address of your running app (default: PRISM_APP_URL). Loopback only.")
    p.add_argument("--allow-remote", action="store_true", help="Refused: a race is not available against a staging host yet.")
    p.add_argument("--dir", default=".", help="The repository that holds .prism/rules (default: this folder).")


def evidence_line(r: engine.Result) -> str:
    e = r.evidence
    if not e.get("requests"):
        return ""
    parts = [f"{e['requests']} requests, {e['success']} succeeded; answers " + ", ".join(f"{k} x{v}" for k, v in e["statuses"].items())]
    t = e["timings_ms"]
    parts.append(f"time {t['min']} to {t['max']} ms")
    if e.get("read_back"):
        rb = e["read_back"]
        parts.append(f"{rb['json_path']} at {rb['path']}: {rb['before']} before, {rb['after']} after")
    return "; ".join(parts)


def save(repo: Path, done: engine.RaceRun) -> None:
    """Keeps the result in .prism/races.json and, when a report from the last run is there, adds the `races` key to its report.json."""
    contract = done.contract()
    folder = repo / RACES_FILE.parent
    if folder.is_dir() and not folder.is_symlink() and not (repo / RACES_FILE).is_symlink():
        (repo / RACES_FILE).write_text(json.dumps({"races": contract}, indent=2) + "\n")
    report = repo / REPORT_DIR / "report.json"
    if report.is_file() and not report.is_symlink():
        try:
            data = json.loads(report.read_text())
            data["races"] = contract
            report.write_text(json.dumps(data, indent=2) + "\n")
        except (OSError, ValueError):
            pass


def run(args, repo: Path, env: Mapping[str, str], out: TextIO, err: TextIO, *, client_factory=None, resolve=None) -> int:
    """0 every rule held, 1 a rule is broken (proven), 2 refused (nothing sent), 3 something could not be checked."""
    names = list(args.name) or None
    if args.list:
        rules, problems = engine.load_rules(repo, names)
        if args.json:
            print(json.dumps({"rules": [{"name": r.name, "rule": r.sentence} for r in rules], "problems": problems}, indent=2), file=out)
        else:
            for r in rules:
                print(f"{r.name}: {r.sentence}", file=out)
            for p in problems:
                print(f"refused: {p}", file=out)
            if not rules and not problems:
                print(NO_RULES, file=out)
        return 2 if problems else 0
    options = {k: v for k, v in (("client_factory", client_factory), ("resolve", resolve)) if v is not None}
    try:
        done = engine.run_rules(repo, env, args.url, names, allow_remote=getattr(args, "allow_remote", False), **options)
    except Refused as e:
        print(json.dumps(refusal(str(e)), indent=2) if args.json else f"Nothing was sent. {e}", file=out if args.json else err)
        return 2
    if not done.results:
        message = NO_RULES
        print(json.dumps({**refusal(message), "races": []}, indent=2) if args.json else f"Nothing was sent. {message}", file=out if args.json else err)
        return 2
    save(repo, done)
    states = {r.verdict for r in done.results}
    if args.json:
        print(json.dumps({"races": done.contract(), "reasons": {r.name: r.reason for r in done.results}, "requests": done.requests, "notes": done.notes}, indent=2), file=out)
    else:
        for r in done.results:
            print(f"{SHOWN[r.verdict]}  {r.rule}", file=out)
            print(f"        {r.reason}", file=out)
            line = evidence_line(r)
            if line:
                print(f"        {line}", file=out)
        for n in done.notes:
            print(n, file=out)
        print(f"{done.requests} requests sent. Early: PROVEN is Prism's own count against your rule; held means the rule did not break in this one burst, not that it never will.", file=out)
    if "proven" in states:
        return 1
    return 3 if "not_checked" in states else 0


NO_RULES = ("There is no rule file in .prism/rules/. A rule is a small TOML file you (or your coding agent) write, like .prism/rules/coupon-once.toml: "
            'name = "coupon-once", as = "A", concurrency = 10, request = { method = "POST", path = "/api/coupons/redeem", json = { code = "SAVE10" } }, '
            'expect = { max_success = 1 }. See: prism race --help.')
