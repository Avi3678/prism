"""The local command's plain terminal report, and its exit code (0 passed, 1 proven finding, 2 could not start, 3 not all checked)."""
from __future__ import annotations

import json
import os
import re
import tempfile
from dataclasses import dataclass, field
from importlib import metadata
from pathlib import Path

from prism_scanner import teach
from prism_scanner.engines.access import before_phrase, is_unconfirmed
from prism_scanner.engines.common import holds_secret, scrub
from prism_scanner.findings import Finding
from prism_scanner.lanes.policy import Policy
from prism_scanner.lanes.shape import REGULAR_USE, LaneFinding, LaneResult, from_row, row_lane
from prism_scanner.lanes.verdict import Verdict, collect, decide, render_verdict

LABEL = {"pass": "PASS", "fail": "FAIL", "needs_look": "NOT CHECKED", "skipped": "SKIPPED"}
REPLAY = {
    "replayed": "replayed (the recorded steps ran again without being worked out again)",
    "handed_off": "handed_off (the app changed, so the model finished the flow and it was recorded again)",
    "missed": "recorded (first run, or the file changed, so the model worked out the flow)",
}


CRAWL_NOT_REACHED = ("Not reached by a crawl: pages that open only through buttons, menus or search, single-page routes that are not links, records that exist "
                     "only after an action, multi-step flows, and data that account A never sees. A model-driven run follows your sentences and finds more.")
CRAWL_NOT_CLICKED = ("--click pressed {n} button{s} or GET form{s}, chosen without knowing what they do. Use it only against test accounts. "
                     "A crawl still reaches no multi-step flow and fills no empty form.")


@dataclass
class Row:
    path: str
    sentence: str
    status: str  # pass, fail, needs_look or skipped
    reason: str | None = None
    cache: str | None = None  # replayed, handed_off or missed, from e2e.cache_outcome
    findings: list[Finding] = field(default_factory=list)
    crawl: dict | None = None  # set on the one row a crawl (the None model) produces: what it visited and could not reach
    kind: str = "access"  # access, or works for a regular-use journey (early access)
    regular_use: dict | None = None  # the positive control (access.regular_use): state ok, broken or not_checked, with counts and each broken request
    deferred: bool = False  # an access attack file the crawl did not read because it checked the access lane by links instead
    controls: list[dict] = field(default_factory=list)  # the crawl's other regular-use controls: role accounts and public paths
    attackers: list[str] = field(default_factory=list)  # roster ids a model-driven file's front matter narrowed its replays to; empty means both
    seconds: float | None = None  # wall clock of this row's run (time.monotonic), None for a row that did not run
    steps: list = field(default_factory=list)  # the masked step list the engine produced for this row (label, status, events), for the HTML report
    model_calls: int | None = None  # model calls the engine's reports counted for this row; None when a report could not be read or nothing ran


def _n(count: int, word: str) -> str:
    return f"{count} {word}{'' if count == 1 else 's'}"


def crawl_lines(row: Row) -> list[str]:
    """What a crawl did and did not do, in plain words. A clean result is never 'safe', only 'no leak found on the pages it reached'."""
    c = row.crawl or {}
    lines = ["This was a crawl, not a model-driven session: it signed in by filling the form, followed same-origin links as account A, and tried what it saw as account B and signed out."]
    visited = c.get("visited") or []
    if visited:
        deepest = max(int(v.get("depth") or 0) for v in visited)
        lines.append(f"Visited {_n(len(visited), 'page')}, up to {_n(deepest, 'link')} deep (limits: {c.get('max_pages', 30)} pages, {c.get('max_depth', 3)} links deep).")
    if c.get("capped"):
        lines.append(f"The limit of {c.get('max_pages', 30)} pages was reached, so some linked pages were not visited.")
    for key, text in (("failed", "Could not load"), ("skipped", "Left alone because of its name"),
                      ("elsewhere", "Sent the browser to another address, which Prism did not follow, so not checked")):
        items = c.get(key) or []
        if items:
            lines.append(f"{text}: {_n(len(items), 'page')} ({', '.join(items[:5])}{', and more' if len(items) > 5 else ''}).")
    if c.get("blocked"):
        lines.append(f"{_n(c['blocked'], 'request')} that could change data {'was' if c['blocked'] == 1 else 'were'} blocked.")
    lines.append(CRAWL_NOT_CLICKED.format(n=c.get("clicked", 0), s="" if c.get("clicked") == 1 else "s") if c.get("click") else CRAWL_NOT_REACHED)
    if row.status == "pass":
        lines.append("No leak found on the pages this crawl could reach. That does not mean your app is safe.")
    return lines


def _ru(row: Row) -> str | None:
    return (row.regular_use or {}).get("state")


def control_lines(c: dict) -> list[str]:
    who = c.get("who") or "an account"
    state = c.get("state")
    if state == "ok":
        return [f"Regular use: {who} still opens its pages ({c.get('checked', 0)} of {c.get('total', 0)})."]
    if state == "declared":
        return [f"Regular use: {who} has no page left to compare: every page it opened before is a refusal declared intended in prism.scope.toml."]
    if state == "first_run":
        return [f"Regular use: {who} has no earlier run to compare with; its pages were saved, and the next run checks them."]
    if state == "not_checked":
        return [f"Regular use: {who} was not checked: {c.get('reason') or 'Prism could not replay as this account.'}"]
    if state != "broken":
        return []
    lines = [f"Regular use: {who} can no longer open {_n(len(c.get('broken') or []), 'page')} it opened before."]
    for b in (c.get("broken") or [])[:5]:
        before = "it is listed under public in prism.scope.toml" if c.get("kind") == "public" else f"{b.get('before')} in its last finished run"
        lines.append(f"BREAKS REGULAR USE: {b.get('method', 'GET')} {b['path']} returned {b['after']} for {who} ({before}).")
    if c.get("kind") == "role":
        lines.append("If this restriction is intended, add the path to intended_refusals in prism.scope.toml.")
    return lines


def regular_use_lines(row: Row) -> list[str]:
    ru = row.regular_use or {}
    lines: list[str] = []
    if ru.get("state") == "ok":
        lines.append(f"Regular use: account A's own pages still load ({ru['checked']} of {ru['total']}).")
    elif ru.get("state") == "broken":
        lines.append(f"Regular use: only {ru['checked']} of {ru['total']} of account A's own pages still load.")
        for b in ru.get("broken", [])[:5]:
            before = before_phrase(b)
            lines.append(f"BREAKS REGULAR USE: {b.get('method', 'GET')} {b['path']} returned {b['after']} for account A in a fresh signed-in session ({before}).")
    n = int(ru.get("refused_before") or 0)
    if n:
        lines.append(f"{_n(n, 'page')} linked for account A {'was' if n == 1 else 'were'} refused when recorded too, so "
                     f"{'it is' if n == 1 else 'they are'} not counted as {'a break' if n == 1 else 'breaks'}.")
    for c in row.controls:
        lines += control_lines(c)
    declared = sum(int(c.get("intended") or 0) for c in row.controls)
    if declared:
        lines.append(f"{_n(declared, 'refusal')} declared intended in prism.scope.toml.")
    return lines


def decide_for(rows: list[Row], file_errors: list, lanes: list[LaneResult] | None = None, hide: list[str] | None = None,
               policy: Policy | None = None) -> Verdict:
    lanes = lanes or []
    return decide(rows, file_errors, lanes, collect(rows, lanes, hide or []), policy or Policy())


def exit_code(rows: list[Row], file_errors: list, lanes: list[LaneResult] | None = None, policy: Policy | None = None) -> int:
    """0 clear, 1 hold, 3 incomplete: from the verdict. Without lanes or a policy this is the old rule (Ruling 8)."""
    return decide_for(rows, file_errors, lanes, None, policy).exit_code


def summary(rows: list[Row], file_errors: list, verdict: Verdict | None = None, lanes=()) -> str:
    """The closing sentence. It counts proven findings the way the line above the verdict does (teach.headline): every finding Prism sent
    and saw the answer of, from the rows and from its own probes. With one of those, nothing here says that none was proven or found."""
    code = (verdict or decide_for(rows, file_errors, list(lanes))).exit_code
    proven = sum(1 for f in collect(rows, list(lanes), []) if teach.proof(f) == "proven")
    from_rows = sum(1 for r in rows for f in r.findings if f.proven)
    crawled = any(r.crawl is not None for r in rows)
    broken = any(_ru(r) == "broken" for r in rows) or any(c.get("state") == "broken" for r in rows for c in r.controls)
    clean = all(_ru(r) == "ok" for r in rows if r.status == "pass" and r.kind != "works")
    observed = sum(1 for lane in lanes for f in lane.findings if f.confirmed == "observed")
    working = sum(len(lane.findings) for lane in lanes if lane.name == "exploits")
    only_exploits = not rows and bool(lanes) and all(lane.name == "exploits" for lane in lanes)
    unsure = (sum(1 for r in rows for f in r.findings if is_unconfirmed(f))
              + sum(1 for lane in lanes for f in lane.findings if f.confirmed == "unconfirmed"))
    kept = f"{_n(proven, 'proven finding')} that did not hold the merge (listed above)"
    none = f"{kept}, and not everything was checked." if proven else "No proven findings, but not everything was checked."
    if code == 3 and unsure:
        head = (f"{kept[0].upper() + kept[1:]}. " if proven else "") + (
            f"{'' if proven else 'No proven leak, but '}{_n(unsure, 'possible cross-account read')} could not be confirmed: Prism saw data come "
            "back and could not show whose it is. Check each one by hand.")
    elif code == 1 and from_rows == 0 and working:
        head = (f"{working} saved exploit{' still works' if working == 1 else 's still work'}: Prism replayed {'it' if working == 1 else 'them'} "
                "itself with no model. Evidence is masked.")
    elif only_exploits and code == 0:
        head = "Every saved exploit was blocked again. Only the saved exploits were replayed."
    elif only_exploits:
        head = "Not every saved exploit could be checked (see NOT CHECKED). A check that could not run is never a fix."
    elif code == 1 and from_rows == 0 and observed:
        head = (f"{observed} observed finding{'' if observed == 1 else 's'}: Prism sent the requests itself and saw the answers. Evidence is masked. "
                "Check each one again with its prism rerun line once it is fixed.")
    elif code == 1 and proven == 0:
        head = "The verdict is HOLD because of tool-reported findings in lanes your policy fails on. Prism did not replay them; check each one."
    elif code == 1:
        head = f"{_n(proven, 'proven finding')}. Each one was reproduced against your app. Evidence is masked."
        leaked = any(f.proven and not f.title.startswith("Breaks regular use") for r in rows for f in r.findings)
        if broken and not leaked:
            head += " Attackers were blocked, but regular use is broken: a fix has to block attackers without blocking real users."
        elif broken:
            head += " Regular use is also broken: a fix has to block attackers without blocking real users."
        head += " This was a crawl, so a model-driven run may find more." if crawled else ""
    elif crawled and code == 0:
        head = ("No leak found on the pages the crawl reached, and regular use is intact there. This was a crawl: it read no attack sentence "
                "and reached only linked pages, so a model-driven run may find more.") + (f" {kept}." if proven else "")
    elif not rows and lanes and code == 3 and all(l.name == "chat_leak" and l.state == "ran" for l in lanes):
        head = (f"{kept if proven else 'None found with 12 prompts in the chat_leak lane'}. That is not proof the chat cannot be made to leak, "
                "and it does not check whether one account can read another's pages: add the access or crawl lane for that.")
    elif not rows and lanes and code == 3 and all(l.kind == "probe" and l.state == "ran" for l in lanes):
        names = " and ".join(dict.fromkeys(l.name for l in lanes))
        head = (f"{kept if proven else f'No findings from the {names} lane' + ('' if len(lanes) == 1 else 's')}. "
                f"{'It checks sign-in and route limits only; add' if names == 'abuse' else 'Add'} the access or crawl lane to check that one "
                "account cannot read another's data.")
    elif not rows and lanes and code == 3:
        head = (f"{none} A scanner that finds nothing is not proof; add an access attack to attacks/ for a replayed check." if proven else
                "No proven findings. Only scanners ran, and a scanner that finds nothing is not proof; add an access attack to attacks/ for a replayed check.")
    elif crawled and code == 3:
        head = (f"{none if proven else 'No proven findings.'} This was a crawl, so your attack sentences were not checked. Choose a model with "
                "prism init for the full check.")
        if any(r.crawl is not None and r.status == "pass" and _ru(r) == "ok" for r in rows):
            head += " On the pages the crawl reached: attackers blocked, regular use intact."
    elif not any(r.status != "skipped" for r in rows):
        head = "Nothing was checked. Add an access attack to attacks/, or fix the files marked FILE ERROR."
        head = f"{kept}. {head}" if proven else head
    elif code == 3:
        head = f"{none} Fix what is marked NOT CHECKED or FILE ERROR, then run again."
    else:
        head = "Every attack that ran passed."
        if clean and any(_ru(r) == "ok" for r in rows):
            head += " Attackers blocked, regular use intact."
        head += f" {kept}." if proven else ""
    return f"{head} Exit code {code}."


def _hide(text: str, hide: list[str]) -> str:
    for h in sorted((h for h in hide if h), key=len, reverse=True):
        text = text.replace(h, "****")
    return text


def _finding(f: Finding, hide: list[str], lane: str = "access", row: Row | None = None) -> list[str]:
    lf = from_row(lane, row.path if row else "", row.kind if row else "access", f, hide)
    lines = [f"      {teach.badge(lf)}", f"      Finding ({f.severity}{', proven' if f.proven else ''}): {_hide(f.title, hide)}"]
    for p in f.proofs[:3]:
        lines.append(f"        Proof: {_hide(scrub(p.summary, 200), hide)}")
        excerpt = (p.detail or {}).get("excerpt")
        if excerpt:
            lines.append(f"        Evidence (masked): {_hide(scrub(str(excerpt), 200), hide)}")
    lines += teach.steps_lines(lf, "        ")
    if f.fix:
        lines.append(f"        Fix: {_hide(f.fix, hide)}")
    lines.append(f"        Id: {lf.id} ({lf.confirmed}). Rerun: {lf.rerun}")
    return lines


def lane_lines(lane: LaneResult, hide: list[str]) -> list[str]:
    """One scanner lane: REPORTED, NONE FOUND or NOT CHECKED. Never PASS: a scanner that finds nothing is not proof."""
    probe = lane.kind == "probe"
    if probe:  # Prism sent these requests itself, so a clean probe is a PASS with what it saw, never NONE FOUND
        label = "FAIL" if lane.findings else "NOT CHECKED" if lane.state != "ran" else "PASS"
        tool = " (Prism's own requests, no model)"
    else:
        label = "NOT CHECKED" if lane.state != "ran" else "REPORTED" if lane.findings else "NONE FOUND"
        tool = f" ({lane.tool}{' ' + lane.version if lane.version else ''})" if lane.tool else ""
    lines = [f"{label:<12}" + (" " if len(label) >= 12 else "") + f"lane {lane.name}{tool}"]
    lines += [f"      {state}: {_hide(text, hide)}" for state, text in lane.checks]
    if lane.reason and not (probe and lane.checks):
        lines.append(f"      {_hide(lane.reason, hide)}")
    if lane.note:
        lines.append(f"      {_hide(lane.note, hide)}")
    for title, items in lane.sections:
        lines += [f"      {title}:"] + [f"        {_hide(i, hide)}" for i in items]
    if lane.state == "ran" and not lane.findings and not probe:
        lines.append("      A scanner that finds nothing is not proof that nothing is there.")
    for f in lane.findings:
        lines += [f"      {teach.badge(f)}", f"      Finding ({f.severity}, {f.confirmed}): {f.title}", f"        Where: {f.target}"]
        if f.evidence:
            lines.append(f"        Evidence (masked): {f.evidence}")
        lines += teach.steps_lines(f, "        ")
        if f.fix:
            lines.append(f"        Fix: {f.fix}")
        lines.append(f"        Id: {f.id}. Rerun: {f.rerun}")
    if lane.more:
        lines.append(f"      And {_n(lane.more, 'more finding')} not shown (findings_per_lane in prism.scope.toml).")
    if lane.dropped:
        lines.append(f"      {_n(lane.dropped, 'result')} outside this repository, in .prism, .git or node_modules, or off the --url address "
                     f"{'was' if lane.dropped == 1 else 'were'} left out.")
    return lines


def render(url: str, rows: list[Row], file_errors: list, hide: list[str] | None = None, lanes: list[LaneResult] | None = None,
           verdict: Verdict | None = None, where: str = "this folder") -> str:
    """Secrets are masked only inside what the engine produced (reasons, finding text and evidence), never in file names or fixed wording.
    The verdict comes first; the closing line, which ends with the exit code, stays last."""
    hide = hide or []
    lanes = lanes or []
    verdict = verdict or decide_for(rows, file_errors, lanes, hide)
    lines = [f"Prism attack on {url or where}", ""] + render_verdict(verdict, where, url) + [""]
    for r in rows:
        label = "NO LEAK" if r.crawl is not None and r.status == "pass" else LABEL[r.status]
        only_ru = bool(r.findings) and all(f.title.startswith(REGULAR_USE) for f in r.findings)
        if r.status == "fail" and (only_ru or (_ru(r) == "broken" and not any(f.proofs and "regular use" not in f.title.lower() for f in r.findings))):
            label = "BREAKS REGULAR USE"
        lines += [f"{label:<12}".ljust(12) + (" " if len(label) >= 12 else "") + r.path, f"      {r.sentence}"]
        if r.crawl is not None:
            lines += [f"      {_hide(x, hide)}" for x in crawl_lines(r)]
        lines += [f"      {x}" for x in regular_use_lines(r)]
        if r.cache in REPLAY:
            lines.append(f"      Replay: {REPLAY[r.cache]}")
        if r.reason:
            lines.append(f"      {_hide(r.reason, hide)}")
        for f in r.findings:
            lines += _finding(f, hide, row_lane(r, f), r)
    for lane in lanes:
        lines += lane_lines(lane, hide)
    for e in file_errors:
        lines += [f"{'FILE ERROR':<12}{e.path}", f"      {e.message}"]
    from prism_scanner.run_screen import replay_line
    again = replay_line(rows, lanes)
    lines += ([again] if again else []) + ["", summary(rows, file_errors, verdict, lanes)]
    return "\n".join(lines)


def render_plan(url: str, plan: list[tuple[str, str, str]], file_errors: list, problems: list[str]) -> str:
    """The dry run: what each file would do. Nothing was sent to the app and no model was called."""
    lines = [f"Prism attack on {url or 'this folder'} (dry run: nothing was sent to your app and no model was called)", ""]
    for path, sentence, what in plan:
        lines += [path, f"      {sentence}", f"      {what}"]
    for e in file_errors:
        lines += [f"{'FILE ERROR':<12}{e.path}", f"      {e.message}"]
    lines.append("")
    if problems:
        lines += ["Not ready yet:"] + [f"  {p}" for p in problems]
    else:
        lines.append("Ready. Run the same command without --dry-run to attack.")
    return "\n".join(lines)


# Machine reports, rewritten on every run that records: .prism/report/report.json (schema prism-report-1), findings.sarif (SARIF 2.1.0, for
# GitHub code scanning) and summary.md (for a pull request's job summary). Only text Prism already masked goes in; holds_secret is the
# second lock. The SARIF follows strix/report/sarif.py in Strix (usestrix/strix, Apache-2.0): the level and security-severity maps, the
# SECURITY.md anchor for a finding with no file, and the address as a logical location.
REPORT_DIR = ".prism/report"
SCHEMA = "prism-report-1"
SARIF_SCHEMA = "https://json.schemastore.org/sarif-2.1.0.json"
LEVEL = {"critical": "error", "high": "error", "medium": "warning", "low": "note"}
SCORE = {"critical": "9.5", "high": "8.0", "medium": "5.5", "low": "3.0"}
ANCHOR = "SECURITY.md"
FILE_LINE = re.compile(r"(?P<file>[\w./@+-]+):(?P<line>\d+)")
IN_PARENS = re.compile(r"\((?P<file>[\w./@+-]+)\)$")


def _version() -> str:
    try:
        return metadata.version("prism-scanner")
    except metadata.PackageNotFoundError:
        return "unknown"


def _lane_label(kind: str, state: str, findings: int) -> str:
    if state != "ran":
        return "NOT CHECKED"
    if kind == "probe":
        return "FAIL" if findings else "PASS"
    return "REPORTED" if findings else "NONE FOUND"


def _steps(r: Row, hide: list[str]) -> list[dict]:
    """The row's step list, at most 60, every text masked again."""
    return [{"label": _hide(str(s.get("label") or ""), hide)[:200], "status": str(s.get("status") or ""),
             "events": [_hide(str(e), hide)[:160] for e in (s.get("events") or [])[:8]]} for s in (r.steps or [])[:60] if isinstance(s, dict)]


def _visited(r: Row, hide: list[str]) -> list[dict]:
    """The pages a crawl visited, at most 100: address and depth."""
    return [{"url": _hide(str(v.get("url") or ""), hide)[:300], "depth": int(v.get("depth") or 0)}
            for v in ((r.crawl or {}).get("visited") or [])[:100] if isinstance(v, dict)]


def report_data(url: str, where: str, verdict: Verdict, rows: list[Row], lanes: list[LaneResult], findings: list[LaneFinding],
                file_errors: list, hide: list[str], changed=None, duration: float | None = None, plan=None) -> dict:
    """The run as one JSON object. Findings are already masked where they were made; every other text goes through _hide here."""
    from prism_scanner.attackers import rollup
    from prism_scanner.run_screen import model_total, replay_line
    calls, unknown = model_total(rows)
    data = {
        "schemaVersion": SCHEMA, "tool": {"name": "prism", "version": _version()}, "target": url or None, "where": where,
        "verdict": {"overall": verdict.overall, "exitCode": verdict.exit_code,
                    "lines": [{"key": l.key, "label": l.label, "state": l.state, "reason": _hide(l.reason, hide), "required": l.required} for l in verdict.lines]},
        "rows": [{"path": r.path, "sentence": _hide(r.sentence, hide), "kind": r.kind, "status": LABEL[r.status], "reason": _hide(r.reason, hide) if r.reason else None,
                  "attackers": list(r.attackers), "steps": _steps(r, hide), "visited": _visited(r, hide)} for r in rows],
        "lanes": [{"name": l.name, "line": l.line, "kind": l.kind, "state": l.state, "label": _lane_label(l.kind, l.state, len(l.findings)),
                   "tool": l.tool or None, "version": l.version, "reason": _hide(l.reason, hide) if l.reason else None,
                   "note": _hide(l.note, hide) if l.note else None, "findings": len(l.findings), "more": l.more, "dropped": l.dropped,
                   "checks": [{"state": s, "text": _hide(t, hide)} for s, t in l.checks],
                   **({"exploits": json.loads(_hide(json.dumps(l.exploits), hide))} if l.exploits else {}),
                   **({"sections": [{"title": t, "items": [_hide(i, hide) for i in items]} for t, items in l.sections]} if l.sections else {}),
                   **({"suspects": json.loads(_hide(json.dumps(l.suspects), hide))} if l.suspects else {})}
                  for l in lanes],
        "findings": [{**f.to_dict(), "class": teach.classify(f), "proof": teach.proof(f), "how": teach.how(f), "request": f.target, "response": f.evidence,
                      **({"save": f.save_hint} if f.save_hint else {})} for f in findings],
        "attackers": rollup(rows, lanes, findings),
        "model_calls": calls, "model_calls_complete": not unknown, "replay_summary": replay_line(rows, lanes),
        "duration_seconds": None if duration is None else round(duration, 1),
        "fileErrors": [{"path": e.path, "message": _hide(e.message, hide)} for e in file_errors],
        "changedSince": None if changed is None else {"ref": changed.ref, "files": len(changed.files), "routes": list(changed.routes),
                                                       "patterns": list(changed.patterns)},
    }
    if plan is not None:  # additive: what prism check planned, with each lane's reason, never a secret (plan text is made from fixed words and the request)
        data["plan"] = json.loads(_hide(json.dumps(plan.as_dict()), hide))
    return data


def _locations(f: LaneFinding) -> tuple[list[dict], bool]:
    """A file in the repository when the finding names one (a file and line, a package's lockfile, an attack file); otherwise the
    SECURITY.md anchor and the address as a logical location, so code scanning still shows the finding."""
    m, p = FILE_LINE.fullmatch(f.target), IN_PARENS.search(f.target)
    if m:
        where = {"artifactLocation": {"uri": m["file"]}, "region": {"startLine": int(m["line"])}}
    elif p:
        where = {"artifactLocation": {"uri": p["file"]}}
    elif f.attack_file:
        where = {"artifactLocation": {"uri": f.attack_file}}
    else:
        return [{"physicalLocation": {"artifactLocation": {"uri": ANCHOR}},
                 "logicalLocations": [{"fullyQualifiedName": f.target, "kind": "resource"}]}], True
    return [{"physicalLocation": where}], False


def sarif(data: dict, findings: list[LaneFinding]) -> dict:
    rules: dict[str, dict] = {}
    results = []
    for f in findings:
        rid = f"prism/{f.lane}"
        rule = rules.setdefault(rid, {"id": rid, "name": f.lane, "shortDescription": {"text": f"Prism {f.lane} lane"},
                                      "defaultConfiguration": {"level": LEVEL[f.severity]},
                                      "properties": {"security-severity": SCORE[f.severity], "tags": ["security"]}})
        if float(SCORE[f.severity]) > float(rule["properties"]["security-severity"]):
            rule["properties"]["security-severity"], rule["defaultConfiguration"]["level"] = SCORE[f.severity], LEVEL[f.severity]
        locations, anchored = _locations(f)
        text = (f"{teach.badge(f)}: {f.title} ({f.confirmed}). Where: {f.target}." + (f" Evidence (masked): {f.evidence}." if f.evidence else "")
                + (f" How an attacker uses this: {' '.join(f'{i}. {t}' for i, t in enumerate(teach.how(f), 1))}")
                + (f" Fix: {f.fix}" if f.fix else "") + f" Check it again: {f.rerun}.")
        results.append({"ruleId": rid, "level": LEVEL[f.severity], "message": {"text": text}, "locations": locations,
                        "partialFingerprints": {"prismFingerprint/v1": f.fingerprint},
                        "properties": {"id": f.id, "lane": f.lane, "severity": f.severity, "confirmed": f.confirmed, "proof": teach.proof(f), "class": teach.classify(f),
                                       "rerun": f.rerun, "security-severity": SCORE[f.severity], "synthetic_location": anchored}})
    notes = [{"level": "warning", "message": {"text": f"lane {l['name']}: NOT CHECKED: {l['reason']}"}} for l in data["lanes"] if l["state"] != "ran"]
    notes += [{"level": "note", "message": {"text": f"{l['label']}: {l['state']}: {l['reason']}"}} for l in data["verdict"]["lines"]]
    return {"$schema": SARIF_SCHEMA, "version": "2.1.0", "runs": [{
        "tool": {"driver": {"name": "Prism", "version": data["tool"]["version"], "rules": list(rules.values())}},
        "automationDetails": {"id": "prism/attack/"},
        "invocations": [{"executionSuccessful": True, "toolExecutionNotifications": notes}],
        "results": results}]}


def _cell(text) -> str:
    """Tool-written text in a markdown table or list: no HTML, no code spans, no table breaks."""
    return (str(text or "").replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;").replace("`", "'")
            .replace("|", "\\|").replace("\r", " ").replace("\n", " "))


def summary_md(data: dict) -> str:
    v = data["verdict"]
    where = f"For {_cell(data['where'])}" + (f" on {_cell(data['target'])}" if data.get("target") else " (repository lanes only)")
    lines = [f"## Prism verdict: {v['overall']}", "", where, "", "| Line | State | Reason |", "| --- | --- | --- |"]
    lines += [f"| {l['label']} | {l['state']} | {_cell(l['reason'])} |" for l in v["lines"]]
    if data.get("replay_summary"):
        lines += ["", _cell(data["replay_summary"])]
    if data.get("findings"):
        fs = data["findings"]
        proven = sum(1 for f in fs if f.get("proof") == "proven")
        lines += ["", f"### Findings ({len(fs)})", "", f"{proven} proven (Prism ran it and saw the answer) \u00b7 {len(fs) - proven} reported by a tool (not run by Prism)", ""]
        for f in fs[:50]:
            lines.append(f"- **{str(f.get('proof') or 'reported').upper()}, {f['severity']}, {f['confirmed']}** {_cell(f['title'])}. Where: {_cell(f['target'])}. Check again: `{f['rerun']}`")
            lines += [f"  - What Prism sent: {_cell(f.get('request', f['target']))}", f"  - What came back (masked): {_cell((f.get('response', f.get('evidence')) or 'nothing to show')[:200])}",
                      "  - How an attacker uses this:"]
            lines += [f"    {i}. {_cell(t)}" for i, t in enumerate(f.get("how") or [], 1)]
            lines.append(f"  - Fix: {_cell(f.get('fix') or 'none given')}")
            if f.get("save"):
                lines.append(f"  - {_cell(f['save'])}")
    if data.get("lanes"):
        lines += ["", "### Lanes", "", "| Lane | Result | Reason or note |", "| --- | --- | --- |"]
        lines += [f"| {l['name']} | {l['label']} | {_cell(l['reason'] or l['note'])} |" for l in data["lanes"]]
        for l in data["lanes"]:
            for section in l.get("sections") or []:
                lines += ["", f"### lane {l['name']}: {section['title']}", ""] + [f"- {_cell(i)}" for i in section["items"]]
    for l in data.get("lanes") or []:
        if l.get("suspects"):
            lines += ["", f"### Suspected by the agent, not proven ({len(l['suspects'])})", "",
                      "The agent recorded these. Prism has not proven them, so the run cannot be CLEAR until each is proven by Prism's replay or resolved.", ""]
            lines += [f"- {_cell(x['where'])}: {_cell(x['reason'])} Who: {_cell(x['who'] or 'not said')}. Id: {_cell(x['id'])}" for x in l["suspects"][:50]]
    lines += ["", f"Exit code {v['exitCode']}. Evidence is masked. A scanner that finds nothing is not proof, and NOT CHECKED never counts as a pass."]
    return "\n".join(lines) + "\n"


def write_reports(repo: Path, data: dict, findings: list[LaneFinding], hide: list[str]) -> str | None:
    """Writes the three reports into .prism/report. The folder written, or None when Prism did not write: a link where a folder should be,
    a write error, or text that would hold a secret."""
    root, folder = repo / ".prism", repo / REPORT_DIR
    if root.is_symlink() or not root.is_dir() or folder.is_symlink() or (folder.exists() and not folder.is_dir()):
        return None
    bodies = {"report.json": json.dumps(data, indent=2), "findings.sarif": json.dumps(sarif(data, findings), indent=2), "summary.md": summary_md(data)}
    if any(holds_secret(b, hide) for b in bodies.values()):
        return None
    try:
        folder.mkdir(exist_ok=True)
        for name, body in bodies.items():
            fd, tmp = tempfile.mkstemp(dir=folder, prefix=".tmp-")
            with os.fdopen(fd, "w", encoding="utf-8") as fh:
                fh.write(body)
            os.replace(tmp, folder / name)
    except OSError:
        return None
    return REPORT_DIR
