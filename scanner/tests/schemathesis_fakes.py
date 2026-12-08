"""A stand-in for `schemathesis run` in tests: it writes the JSON report (the keys of schemathesis/cli/json_report.py, 4.34) and a VCR
cassette (the shape of schemathesis/reporting/vcr.py) into the work folder and returns a ToolRun. Real Schemathesis is never run. The
failure `type` strings below are stand-ins: only `code`, `title`, `severity` and `operations` are read."""
from __future__ import annotations

import json

import yaml

from snare_scanner.lanes.tool import ToolRun


def bola(op="GET /api/invoices/{number}"):
    return {"type": "ObjectLevelAuthorization", "code": "ST402", "title": "Object-level authorization bypass", "severity": "high", "count": 1,
            "operations": [op]}


def server_error(op="GET /api/search"):
    return {"type": "ServerError", "code": "ST101", "title": "Server error", "severity": "critical", "count": 2, "operations": [op]}


def interaction(uri, check="object_level_authorization", status="FAILURE", method="GET"):
    return {"id": "1", "status": "FAILURE", "checks": [{"name": check, "status": status, "message": None}],
            "request": {"uri": uri, "method": method, "headers": {}}, "response": {"status": {"code": "200", "message": "OK"}}}


def fake_schemathesis(failures=None, interactions=None, complete=True, tested=3, code=None, calls=None):
    def runner(inv, workdir, timeout_s, max_bytes, which):
        if calls is not None:
            calls.append((inv, timeout_s))
        st = workdir / "st"
        st.mkdir(exist_ok=True)
        report = {"schemathesis_version": "4.34.3", "command": "st run", "seed": 1, "started_at": "2026-11-28T10:00:00+00:00", "running_time": 1.5,
                  "stop_reason": "completed" if complete else "interrupted", "complete": complete, "exit_code": 1 if failures else 0,
                  "operations": {"total": tested, "selected": tested, "tested": tested, "errored": 0, "skipped": 0, "skip_reasons": []},
                  "phases": {}, "test_cases": {}, "failures": failures or [], "errors": [], "warnings": {}, "valid_rates": {}, "baseline": None,
                  "filtered": 0, "auth": {"reauth_count": 0, "reauth_broke": False}}
        (st / "report.json").write_text(json.dumps(report))
        (st / "cassette.yaml").write_text(yaml.safe_dump({"command": "st run", "recorded_with": "Schemathesis 4.34.3", "http_interactions": interactions or []}))
        (workdir / "stdout.out").write_text("Schemathesis finished\n")
        return ToolRun((1 if failures else 0) if code is None else code, st / "report.json")
    return {"runner": runner, "which": lambda n: f"/usr/bin/{n}", "probe": lambda b, a: "4.34.3"}
