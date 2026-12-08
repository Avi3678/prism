"""The race lane (early): the rules the person stated in .snare/rules/*.toml, each tried with a burst of identical requests (race.py), no model.
It joins a run only when rule files exist AND the person turned writes on in their own untracked .snare/local.env (a burst is a write). It uses
only Snare's own request tool, so every limit of that tool holds: this machine only, no redirect followed, the write cap, the log. A proven
rule break holds the verdict; a rule that could not be checked is NOT CHECKED, never a pass."""
from __future__ import annotations

from pathlib import Path
from typing import Mapping

from snare_scanner import race as engine
from snare_scanner.lanes.shape import LaneFinding, LaneResult, finding_id, hide
from snare_scanner.request_tool import Refused

LANE, LINE = "race", "attackers_blocked"
FIX = ("Make the check and the change one step the database enforces (a unique constraint, a conditional update, or a transaction with a lock), "
       "so two requests at the same instant cannot both pass the check.")


def lane_finding(r: engine.Result, secrets: list[str]) -> LaneFinding:
    fingerprint = f"{r.name}|{r.rule}"
    candidate = {"class": "race", "rule": r.name}
    return LaneFinding(finding_id(LANE, fingerprint), LANE, LINE, "high", hide(f"A rule you stated is broken: {r.rule}", secrets), f".snare/rules/{r.name}.toml",
                       hide(r.reason, secrets), "observed", FIX, fingerprint, candidate=candidate, check="race")


def lane(repo: Path, url: str, secrets: list[str], *, env: Mapping[str, str] | None = None, client_factory=None, **options) -> tuple[LaneResult, engine.RaceRun | None]:
    """(the lane's result, the run for report.json). The second is None when nothing was sent."""
    result = LaneResult(LANE, LINE, "not_checked", tool="snare", kind="probe")
    extra = {k: v for k, v in (("client_factory", client_factory),) if v is not None}
    try:
        done = engine.run_rules(repo, env or {}, url, None, **extra, **options)
    except Refused as e:
        result.reason = hide(str(e), secrets)
        result.checks = [("NOT CHECKED", result.reason)]
        return result, None
    if not done.results:
        result.reason = "No rule file was found in .snare/rules, so there was nothing to race."
        result.checks = [("NOT CHECKED", result.reason)]
        return result, done
    proven = [r for r in done.results if r.verdict == "proven"]
    held = [r for r in done.results if r.verdict == "held"]
    unchecked = [r for r in done.results if r.verdict == "not_checked"]
    result.findings = [lane_finding(r, secrets) for r in proven]
    result.note = f"Race checks with Snare's own requests, no model: {len(done.results)} rule{'s' if len(done.results) != 1 else ''}, {done.requests} request{'s' if done.requests != 1 else ''}."
    for r in proven:
        result.checks.append(("FAIL", f"{r.name}: {hide(r.reason, secrets)}"))
    for r in unchecked:
        result.checks.append(("NOT CHECKED", f"{r.name}: {hide(r.reason, secrets)}"))
    for r in held:
        result.checks.append(("PASS", f"{r.name}: the rule held in one burst of {r.evidence.get('requests')} requests (not proof that it always will)."))
    if unchecked and not proven:
        result.reason = f"{len(unchecked)} rule{'s' if len(unchecked) != 1 else ''} could not be checked: " + hide(unchecked[0].reason, secrets)
        return result, done
    result.state = "ran"
    if unchecked:
        result.note += f" {len(unchecked)} rule{'s' if len(unchecked) != 1 else ''} not checked."
    return result, done


def run(ctx) -> LaneResult:  # the registry asks every probe module for run()
    return lane(ctx.repo, ctx.url, ctx.secrets)[0]
