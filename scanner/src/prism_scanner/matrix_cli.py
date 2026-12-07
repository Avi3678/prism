"""prism matrix (early): the route matrix on its own. Every route of the project from its source, tried as signed_out, A, B and the member and
admin accounts that are set, through Prism's request tool, judged by fixed rules with no model. See matrix.py for the rules."""
from __future__ import annotations

import json
from pathlib import Path
from typing import Mapping, TextIO

from prism_scanner import matrix as engine
from prism_scanner.lanes.probes import matrix as lane_mod
from prism_scanner.local_report import REPORT_DIR
from prism_scanner.request_tool import Refused, refusal

MATRIX_FILE = Path(".prism") / "matrix.json"
CELL = {"allowed": "ALLOW", "denied": "deny", "not_checked": "-"}


def add_parser(sub) -> None:
    m = sub.add_parser("matrix", help="Try every route of your project as every role and flag where a lower role succeeds (early; no model).")
    m.add_argument("--url", help="The address of your running app (default: PRISM_APP_URL). Loopback only, or a staging copy you allowed with prism staging allow.")
    m.add_argument("--allow-remote", action="store_true", help="The app is a remote staging copy. Needs a valid consent (prism staging allow) for that exact host.")
    m.add_argument("--dir", default=".", help="The repository to read the routes from (default: this folder).")
    m.add_argument("--json", action="store_true", help="Print the matrix and the findings as JSON.")


def table(contract: dict) -> list[str]:
    roles = [r for r in engine.ROLE_ORDER if any(r in row["roles"] for row in contract["routes"])]
    lines = [f"{'route':<44} " + " ".join(f"{r:<10}" for r in roles) + " finding"]
    for row in contract["routes"]:
        lines.append(f"{(row['method'] + ' ' + row['path'])[:44]:<44} " + " ".join(f"{CELL.get(row['roles'].get(r, 'not_checked'), '-'):<10}" for r in roles) + f" {row['finding'] or ''}")
    return lines


def save(repo: Path, done: engine.Result, secrets: list[str]) -> None:
    """Keeps the result in .prism/matrix.json and, when a report from the last run is there, adds the `matrix` key to its report.json."""
    from prism_scanner.lanes.shape import hide

    contract = done.contract()
    body = {"matrix": contract, "findings": [{"route": f.route.key, "state": f.state, "summary": hide(f.summary, secrets), "evidence": hide(f.evidence, secrets)} for f in done.findings],
            "not_checked": [hide(x, secrets) for x in done.not_checked], "notes": [hide(x, secrets) for x in done.notes], "ask_public": done.ask_public}
    folder = repo / MATRIX_FILE.parent
    if folder.is_dir() and not folder.is_symlink():
        (repo / MATRIX_FILE).write_text(json.dumps(body, indent=2) + "\n")
    report = repo / REPORT_DIR / "report.json"
    if report.is_file() and not report.is_symlink():
        try:
            data = json.loads(report.read_text())
            data["matrix"] = contract
            report.write_text(json.dumps(data, indent=2) + "\n")
        except (OSError, ValueError):
            pass


def run(args, repo: Path, env: Mapping[str, str], out: TextIO, err: TextIO, *, client_factory=None, sleep=None, resolve=None) -> int:
    """0 nothing proven, 1 a lower role is proven through, 2 refused (nothing sent), 3 nothing could be checked or suspects remain."""
    from prism_scanner.request_tool import load

    options = {k: v for k, v in (("resolve", resolve),) if v is not None}
    try:
        secrets = load(repo, env, args.url, allow_remote=args.allow_remote, **options).secrets
        done = engine.run_matrix(repo, env, args.url, allow_remote=args.allow_remote, **{k: v for k, v in (("client_factory", client_factory), ("sleep", sleep), ("resolve", resolve)) if v is not None})
    except Refused as e:
        print(json.dumps(refusal(str(e)), indent=2) if args.json else f"Nothing was sent. {e}", file=out if args.json else err)
        return 2
    save(repo, done, secrets)
    contract = done.contract()
    proven = [f for f in done.findings if f.state == "proven"]
    suspects = [f for f in done.findings if f.state != "proven"]
    if args.json:
        print(json.dumps({"matrix": contract, "proven": [lane_mod.lane_finding(f, secrets).to_dict() for f in proven],
                          "suspects": [f"{f.route.key}: {f.summary}" for f in suspects], "not_checked": done.not_checked, "notes": done.notes,
                          "ask_public": done.ask_public, "requests": done.requests, "writes": done.writes, "records_left": done.records_left}, indent=2), file=out)
    else:
        print("\n".join(table(contract)) if contract["routes"] else "No route was found in the source.", file=out)
        for f in proven:
            print(f"PROVEN  {f.route.key}: {f.summary}\n        {f.evidence}", file=out)
        for f in suspects:
            print(f"suspect {f.route.key}: {f.summary}", file=out)
        for line in done.not_checked[:20]:
            print(f"not checked: {line}", file=out)
        for line in done.notes:
            print(line, file=out)
        if done.ask_public:
            print("Some signed-out writes worked. Tell Prism which are public by design: add them under [matrix] public in prism.scope.toml. " + ", ".join(done.ask_public[:5]), file=out)
        if done.records_left:
            print(f"Records Prism made and left for you to remove: {', '.join(done.records_left[:10])}", file=out)
        print(f"{done.requests} requests, {done.writes} writes. Early: a proven line is proven by Prism's rules; a suspect is not.", file=out)
    if proven:
        return 1
    return 3 if (suspects or not contract["routes"]) else 0
