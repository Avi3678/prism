"""The matrix lane (early): every route of the project as every role, proven by Snare's fixed rules (matrix.py), with no model.
It uses only Snare's own request tool, so every limit of that tool holds: this machine only, no redirect followed, caps on reads and writes,
and writes only when the PERSON turned them on in .snare/local.env. A proven finding holds the verdict; a suspect is recorded in
.snare/suspects.json and keeps the run INCOMPLETE."""
from __future__ import annotations

from pathlib import Path
from typing import Mapping

from snare_scanner import matrix as engine
from snare_scanner.lanes.shape import LaneFinding, LaneResult, finding_id, hide
from snare_scanner.request_tool import Refused

LANE, LINE = "matrix", "attackers_blocked"
SEVERITY = {"write_other": "high", "read_other": "high", "draft_readable": "high", "admin_route": "high"}
FIX = ("Check on the server, before the route answers or changes anything, that the caller is signed in and owns the record (or has the role the route is for). "
       "If the route is meant to be open to everyone, list it under [matrix] public in snare.scope.toml.")


def lane_finding(f: engine.Finding, secrets: list[str]) -> LaneFinding:
    fid = finding_id(LANE, f.fingerprint)
    return LaneFinding(fid, LANE, LINE, SEVERITY.get(f.kind, "high"), hide(f.summary, secrets), f.route.key, hide(f.evidence, secrets), "observed", FIX, f.fingerprint,
                       candidate=f.candidate, check="matrix")


def lane(repo: Path, url: str, secrets: list[str], *, env: Mapping[str, str] | None = None, client_factory=None, sleep=None, **options) -> tuple[LaneResult, engine.Result | None]:
    """(the lane's result, the matrix result for report.json). The second is None when nothing was sent."""
    result = LaneResult(LANE, LINE, "not_checked", tool="snare", kind="probe")
    extra = {k: v for k, v in (("client_factory", client_factory), ("sleep", sleep)) if v is not None}
    try:
        done = engine.run_matrix(repo, env or {}, url, **extra, **options)
    except Refused as e:
        result.reason = hide(str(e), secrets)
        result.checks = [("NOT CHECKED", result.reason)]
        return result, None
    proven = [f for f in done.findings if f.state == "proven"]
    suspected = [f for f in done.findings if f.state != "proven"]
    result.findings = [lane_finding(f, secrets) for f in proven]
    sent = f"{done.requests} request{'s' if done.requests != 1 else ''} ({done.writes} write{'s' if done.writes != 1 else ''})"
    result.note = f"Route matrix with Snare's own requests, no model: {len(done.routes)} route{'s' if len(done.routes) != 1 else ''}, {sent}."
    for f in proven:
        result.checks.append(("FAIL", f"{f.route.key}: {hide(f.summary, secrets)}"))
    for f in suspected:
        result.checks.append(("NOT CHECKED", f"{f.route.key}: {hide(f.summary, secrets)} (suspected, not proven)"))
    if done.ask_public:
        result.checks.append(("NOT CHECKED", f"Confirm which signed-out writes are public by design, then list them under [matrix] public in snare.scope.toml: {', '.join(done.ask_public[:5])}"))
    if not done.routes:
        result.reason = "No route was found in the source, so the matrix had nothing to try."
        result.checks.append(("NOT CHECKED", result.reason))
        return result, done
    unchecked = [x for x in done.not_checked if not x.startswith('Stopped')]
    if any(x.startswith("Stopped") for x in done.not_checked):
        result.reason = hide(next(x for x in done.not_checked if x.startswith("Stopped")), secrets)
        return result, done
    if not result.checks:
        result.checks.append(("PASS", f"No lower role got through on {len(done.routes)} routes that Snare could try."))
    result.state = "ran"
    if unchecked:
        result.note = (result.note or "") + f" {len(unchecked)} route{'s' if len(unchecked) != 1 else ''} not checked (the reasons are in report.json's matrix and in snare matrix)."
    return result, done


def run(ctx) -> LaneResult:  # the registry asks every probe module for run()
    return lane(ctx.repo, ctx.url, ctx.secrets)[0]
