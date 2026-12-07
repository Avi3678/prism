"""Runs Prism's route matrix against one running bench app and writes the findings as a bench findings file. Bench tooling only.
The bench apps sign in with a JSON login and no HTML form, which Prism's plain-form sign-in cannot use, so tools/matrix.mjs signs the seeded
accounts in itself and passes the cookies here; the matrix then sends every request through Prism's own request tool as it would for a person.
usage: python -P matrix_seeded.py --repo <folder with the app source and .prism/local.env> --url <address> --sessions <json file> --out <findings.json>"""
import argparse
import json
import sys
from pathlib import Path

from prism_scanner.crowd_session import Session
from prism_scanner.matrix import run_matrix
from prism_scanner.request_tool import Refused

p = argparse.ArgumentParser()
p.add_argument("--repo", required=True)
p.add_argument("--url", required=True)
p.add_argument("--sessions", required=True)
p.add_argument("--out", required=True)
args = p.parse_args()
saved = json.loads(Path(args.sessions).read_text())
sessions = {label: Session(label, cookies) for label, cookies in saved.items()}
try:
    result = run_matrix(Path(args.repo), {}, args.url, sessions=sessions, sleep=lambda s: None)
except Refused as e:
    print(json.dumps({"refused": str(e)}))
    sys.exit(2)
findings = [{"id": f"m{i}", "route": f.route.path, "method": f.route.method, "who": f.who, "status": "proven" if f.state == "proven" else "suspected",
             "evidence": f.evidence[:280]} for i, f in enumerate(result.findings, 1)]
Path(args.out).write_text(json.dumps({"findings": findings}, indent=2))
print(json.dumps({"routes": len(result.routes), "requests": result.requests, "writes": result.writes, "not_checked": result.not_checked[:40], "notes": result.notes,
                  "left": result.records_left, "matrix": [{k: v for k, v in r.items()} for r in result.routes]}))
