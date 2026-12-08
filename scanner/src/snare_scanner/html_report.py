"""snare report: one static HTML page built from .snare/report/report.json and .snare/runs/history.jsonl.
No script, no external font, image or request: the page's own CSP forbids everything except its inline style. Every string is escaped here;
text that was masked where it was made (evidence, steps, reasons) is not masked again, but the whole page must pass holds_secret or it is not written."""
from __future__ import annotations

import html
import json
import os
import tempfile
from datetime import datetime, timezone
from pathlib import Path
from typing import Callable

from snare_scanner import gate_info
from snare_scanner.attackers import ACCESS_DEFAULT, LANE_ATTACKER, for_check
from snare_scanner.engines.common import holds_secret

CSP = '<meta http-equiv="Content-Security-Policy" content="default-src \'none\'; style-src \'unsafe-inline\'">'
HTML_FILE = "index.html"
REPORT_DIR = ".snare/report"
HISTORY = ".snare/runs/history.jsonl"
REFUSED = "Snare did not write the HTML report: it would have held a secret."
MAX_ROUNDS = 12

CSS = """
*{box-sizing:border-box}
body{margin:0;font:15px/1.5 -apple-system,BlinkMacSystemFont,"Segoe UI",Helvetica,Arial,sans-serif;color:#111;background:#fff}
main{max-width:860px;margin:0 auto;padding:24px 16px 64px}
h1{font-size:22px;margin:0 0 4px}
h2{font-size:17px;margin:36px 0 10px;padding-top:16px;border-top:2px solid #111}
h3{font-size:15px;margin:0 0 6px}
p{margin:6px 0}
.muted{color:#555}
.card{border:1px solid #bbb;border-radius:6px;padding:12px 14px;margin:10px 0;background:#fafafa}
.fail{border:2px solid #b00020}
.reported{border-style:dashed}
.badge{display:inline-block;font:700 12px/1 ui-monospace,Menlo,Consolas,monospace;border:1px solid #111;border-radius:3px;padding:3px 6px;margin-right:6px;background:#fff}
.verdict{font-size:26px;font-weight:700}
ol{margin:6px 0 6px 22px;padding:0}
li{margin:2px 0;overflow-wrap:anywhere}
code,pre{font:13px/1.4 ui-monospace,Menlo,Consolas,monospace}
pre{background:#eee;border-radius:4px;padding:8px;margin:4px 0;white-space:pre-wrap;overflow-wrap:anywhere}
table{border-collapse:collapse;width:100%}
th,td{border:1px solid #bbb;padding:5px 8px;text-align:left;vertical-align:top;font-size:14px;overflow-wrap:anywhere}
th{background:#eee}
.scroll{overflow-x:auto}
.nw{white-space:nowrap}
.off{color:#555}
details{margin:6px 0}
summary{cursor:pointer}
.row{margin:4px 0;overflow-wrap:anywhere}
.flag td{background:#fde8e8;border-top:2px solid #b00020;border-bottom:2px solid #b00020}
.alert{border:3px double #b00020;background:#fff4f4}
.lead{font-size:17px;margin:8px 0}
.appendix{margin-top:48px}
@page{margin:14mm}
@media print{
body{font-size:11pt;background:#fff;-webkit-print-color-adjust:exact;print-color-adjust:exact}
main{max-width:none;padding:0}
h2{break-after:avoid;margin-top:22px}
.card,tr,li{break-inside:avoid}
.scroll{overflow:visible}
.appendix{break-before:page}
.card{background:#fff}
}
"""


def e(x) -> str:
    return html.escape("" if x is None else str(x), quote=True)


def _list(x) -> list:
    return x if isinstance(x, list) else []


def _dict(x) -> dict:
    return x if isinstance(x, dict) else {}


def _step_list(steps) -> str:
    items = []
    for s in _list(steps):
        s = _dict(s)
        status = e(s.get("status"))
        events = "".join(f"<div class=\"muted\">{e(ev)}</div>" for ev in _list(s.get("events")))
        items.append(f"<li>{e(s.get('label'))}{f' <span class=\"muted\">({status})</span>' if status else ''}{events}</li>")
    return f"<ol>{''.join(items)}</ol>" if items else ""


def _verdict(d: dict, hist: list[dict]) -> str:
    v = _dict(d.get("verdict"))
    plan = _dict(d.get("plan"))
    last = hist[-1] if hist else {}
    cls = " fail" if v.get("overall") == "HOLD" else ""
    rows = "".join(f"<tr><td>{e(l.get('label'))}</td><td class=\"nw\">{e(l.get('state'))}</td><td>{e(l.get('reason'))}</td></tr>" for l in map(_dict, _list(v.get("lines"))))
    bits = [f"exit code {e(v.get('exitCode'))}"]
    for label, val in (("commit", last.get("commit") or d.get("where")), ("plan", plan.get("id")), ("app", d.get("target"))):
        if val:
            bits.append(f"{label} {e(val)}")
    if d.get("duration_seconds") is not None:
        bits.append(f"{e(d['duration_seconds'])}s")
    return (f"<h2>Verdict</h2><div class=\"card{cls}\"><div class=\"verdict\">{e(v.get('overall'))}</div><p class=\"muted\">{' &middot; '.join(bits)}</p>"
            f"<div class=\"scroll\"><table><tr><th>Line</th><th class=\"nw\">State</th><th>Reason</th></tr>{rows}</table></div>"
            "<p class=\"muted\">Clear means no findings on what Snare could reach. It is not proof that the app is secure.</p></div>")


def _plan(d: dict, hist: list[dict]) -> str:
    plan = _dict(d.get("plan"))
    last = _dict(hist[-1]) if hist else {}
    actual = _dict(last.get("lanes")) if last.get("plan") == plan.get("id") else {}
    if plan:
        rows = ""
        for s in map(_dict, _list(plan.get("steps"))):
            on = bool(s.get("on"))
            calls = _list(s.get("calls")) or [0, 0]
            est = f"{e(calls[0])}" if calls[0] == calls[-1] else f"{e(calls[0])} to {e(calls[-1])}"
            act = actual.get(s.get("lane"))
            rows += (f"<tr class=\"{'' if on else 'off'}\"><td>{'ON' if on else 'OFF'}</td><td>{e(s.get('lane'))}</td><td>{e(s.get('why'))}</td>"
                     f"<td>{est if on else ''}</td><td>{('~' + e(s.get('seconds')) + 's') if on else ''}</td><td>{(e(act) + 's') if on and act is not None else ''}</td></tr>")
        head = f"<p>Request: {e(plan.get('request'))} <span class=\"muted\">(plan id {e(plan.get('id'))})</span></p>"
        table = ("<div class=\"scroll\"><table><tr><th></th><th>Lane</th><th>Why</th><th>Model calls (estimate)</th><th>Seconds (estimate)</th><th>Seconds (actual)</th></tr>"
                 f"{rows}</table></div>")
        total = (f"<p class=\"muted\">Estimate: {e(_list(plan.get('calls'))[-1] if plan.get('calls') else 0)} model calls at most. "
                 f"Actual: {e(d.get('model_calls'))} model calls{'' if d.get('model_calls_complete', True) else ' (not all could be counted)'}"
                 f"{', ' + e(d.get('duration_seconds')) + ' seconds' if d.get('duration_seconds') is not None else ''}.</p>")
        return f"<h2>The plan</h2>{head}{table}{total}"
    rows = "".join(f"<tr><td>{e(l.get('name'))}</td><td>{e(l.get('label'))}</td><td>{e(l.get('reason') or l.get('note'))}</td></tr>" for l in map(_dict, _list(d.get("lanes"))))
    table = f"<div class=\"scroll\"><table><tr><th>Lane</th><th>Result</th><th>Reason or note</th></tr>{rows}</table></div>" if rows else ""
    return ("<h2>The plan</h2><p class=\"muted\">This run had no printed plan (it came from snare attack)"
            f"{'. The lanes that were considered:' if rows else ', and no scanner or probe lane was chosen: only the attack files and the crawl ran.'}</p>{table}")


def _by_depth(visited) -> str:
    depths: dict[int, list[str]] = {}
    for v in map(_dict, _list(visited)):
        depths.setdefault(int(v.get("depth") or 0), []).append(str(v.get("url") or ""))
    return "".join(f"<div class=\"row\"><strong>{n} link{'' if n == 1 else 's'} deep:</strong> {', '.join(e(u) for u in urls)}</div>" for n, urls in sorted(depths.items()))


def _attackers(d: dict) -> str:
    finds = {f.get("id"): _dict(f) for f in _list(d.get("findings"))}
    by: dict[str, list[str]] = {}
    for r in map(_dict, _list(d.get("rows"))):
        if r.get("kind") == "works" or r.get("status") == "SKIPPED":
            continue
        ids = _list(r.get("attackers")) or list(ACCESS_DEFAULT)
        body = f"<p class=\"muted\">{e(r.get('path'))}: {e(r.get('sentence'))} ({e(r.get('status'))})</p>"
        if r.get("visited"):
            body += f"<p><strong>Pages visited</strong></p>{_by_depth(r.get('visited'))}"
        body += _step_list(r.get("steps"))
        if r.get("reason"):
            body += f"<p class=\"muted\">{e(r.get('reason'))}</p>"
        for i in ids:
            by.setdefault(i, []).append(body)
    for l in map(_dict, _list(d.get("lanes"))):
        if l.get("kind") == "probe":
            for c in map(_dict, _list(l.get("checks"))):
                by.setdefault(for_check(str(c.get("text") or "")), []).append(f"<p class=\"row\">{e(c.get('state'))}: {e(c.get('text'))}</p>")
        elif l.get("name") in LANE_ATTACKER:
            by.setdefault(LANE_ATTACKER[l["name"]], []).append(
                f"<p class=\"row\">lane {e(l.get('name'))}: {e(l.get('label'))}{' (' + e(l.get('tool')) + ')' if l.get('tool') else ''}</p>")
    cards = ""
    for a in map(_dict, _list(d.get("attackers"))):
        out = a.get("outcome")
        label = {"got_through": "GOT THROUGH", "blocked": "BLOCKED", "reported": "REPORTED", "not_checked": "NOT CHECKED"}.get(out, str(out or "").upper())
        ids = [i for i in _list(a.get("findings"))]
        fl = "".join(f"<p class=\"row\"><span class=\"badge\">{e(str(finds.get(i, {}).get('proof') or 'reported').upper())}</span>{e(finds.get(i, {}).get('title') or i)} <code>{e(i)}</code></p>" for i in ids)
        steps = "".join(by.get(a.get("id"), []))
        detail = f"<details><summary>Steps</summary>{steps}</details>" if steps else "<p class=\"muted\">Nothing was sent as this attacker in this run.</p>"
        cards += (f"<div class=\"card{' fail' if out == 'got_through' else ''}\"><h3>{e(a.get('label'))} <span class=\"badge\">{e(label)}</span></h3>"
                  f"{fl}{detail}</div>")
    return f"<h2>Attackers</h2>{cards or '<p class=\"muted\">No attacker ran.</p>'}"


def _finding(f: dict) -> str:
    proven = f.get("proof") == "proven"
    how = "".join(f"<li>{e(s)}</li>" for s in _list(f.get("how")))
    unsure = f.get("proof") == "unconfirmed"
    note = ("" if proven else "<p class=\"muted\">Snare sent this and saw data come back, but could not show whose it is, so it is not called "
            "a leak. Check it by hand.</p>" if unsure else
            "<p class=\"muted\">Snare did not run this. A tool reported it; check it by hand before acting.</p>")
    return (f"<div class=\"card{' fail' if proven else ' reported'}\"><h3><span class=\"badge\">"
            f"{'PROVEN' if proven else 'UNCONFIRMED' if unsure else 'REPORTED'}</span>{e(f.get('title'))}</h3>"
            f"<p class=\"muted\">{e(f.get('severity'))} severity &middot; {e(f.get('confirmed'))} &middot; lane {e(f.get('lane'))} &middot; id {e(f.get('id'))}</p>{note}"
            f"<p><strong>What Snare sent</strong></p><pre>{e(f.get('request') or f.get('target'))}</pre>"
            f"<p><strong>What came back (masked)</strong></p><pre>{e(f.get('response') or f.get('evidence') or 'nothing to show')}</pre>"
            f"<p><strong>How an attacker uses this</strong></p><ol>{how}</ol>"
            f"<p><strong>Fix</strong></p><p>{e(f.get('fix') or 'none given')}</p>"
            f"<p>Check it again: <code>{e(f.get('rerun'))}</code></p></div>")


def _findings(d: dict) -> str:
    fs = [_dict(f) for f in _list(d.get("findings"))]
    if not fs:
        return "<h2>Findings</h2><p>No findings in this run. That is not proof the app is secure.</p>"
    proven = sum(1 for f in fs if f.get("proof") == "proven")
    unsure = sum(1 for f in fs if f.get("proof") == "unconfirmed")
    said = f" &middot; {unsure} not confirmed (data came back, but whose it is could not be shown)" if unsure else ""
    head = f"<p class=\"muted\">{proven} proven (Snare ran it and saw the answer) &middot; {len(fs) - proven - unsure} reported by a tool (not run by Snare){said}</p>"
    fs.sort(key=lambda f: (f.get("proof") != "proven", {"critical": 0, "high": 1, "medium": 2, "low": 3}.get(f.get("severity"), 4)))
    return f"<h2>Findings</h2>{head}{''.join(_finding(f) for f in fs)}"


def _same_loop(hist: list[dict]) -> list[dict]:
    """The rounds of the loop the latest entry belongs to: the same request digest and branch, newest last, at most MAX_ROUNDS."""
    hist = [_dict(h) for h in hist if isinstance(h, dict)]
    if not hist:
        return []
    last = hist[-1]
    same = [h for h in hist if h.get("request_digest") == last.get("request_digest") and h.get("branch") == last.get("branch")]
    return same[-MAX_ROUNDS:]


def _line_state(h: dict, key: str) -> str | None:
    for l in map(_dict, _list(h.get("lines"))):
        if l.get("key") == key:
            return l.get("state")
    return None


def _timeline(hist) -> str:
    rounds = _same_loop(hist or [])
    if not rounds:
        return "<h2>Fix and recheck</h2><p class=\"muted\">No earlier rounds are saved yet. Run snare check, fix what it found, and run snare recheck: each round appears here.</p>"
    ids: list[str] = []
    for h in rounds:
        for i in _list(h.get("findings")):
            if str(i) not in ids:
                ids.append(str(i))
    head = "".join(f"<th>Round {n}<br><span class=\"muted\">{e(h.get('overall'))} &middot; {e(h.get('commit'))}</span></th>" for n, h in enumerate(rounds, 1))
    body = ""
    for i in ids:
        cells, prev = "", False
        for h in rounds:
            now = i in [str(x) for x in _list(h.get("findings"))]
            cells += ("<td>still reproduces</td>" if prev else "<td style=\"border:2px solid #b00020\">found</td>") if now else ("<td>no longer reproduces</td>" if prev else "<td></td>")
            prev = now
        body += f"<tr><td><code>{e(i)}</code></td>{cells}</tr>"
    ru = "".join(f"<td>{e(_line_state(h, 'regular_use') or 'not recorded')}</td>" for h in rounds)
    table = (f"<div class=\"scroll\"><table><tr><th>Finding</th>{head}</tr>{body}"
             f"<tr><td>Regular use</td>{ru}</tr></table></div>")
    first = {str(x) for x in _list(rounds[0].get("findings"))}
    last = rounds[-1]
    last_ids = [str(x) for x in _list(last.get("findings"))]
    if len(rounds) >= 2 and not (first & set(last_ids)) and _line_state(last, "regular_use") in ("PASS", None) and last.get("overall") != "INCOMPLETE":
        verdict = f"Converged after {len(rounds)} rounds."
    else:
        stuck = [i for i in last_ids if len(rounds) >= 3 and all(i in [str(x) for x in _list(h.get("findings"))] for h in rounds[-3:])]
        verdict = (f"{stuck[0]} still reproduces after 3 fixes: a person needs to look." if stuck
                   else f"Not converged after {len(rounds)} round{'' if len(rounds) == 1 else 's'}.")
    return f"<h2>Fix and recheck</h2>{table}<p><strong>{e(verdict)}</strong></p>"


def _not_checked(d: dict) -> str:
    items: list[tuple[str, str]] = []
    for l in map(_dict, _list(_dict(d.get("verdict")).get("lines"))):
        if l.get("state") == "NOT CHECKED":
            items.append((str(l.get("label")), str(l.get("reason") or "")))
    for l in map(_dict, _list(d.get("lanes"))):
        if l.get("state") != "ran":
            items.append((f"lane {l.get('name')}", str(l.get("reason") or "")))
    for s in map(_dict, _list(_dict(d.get("plan")).get("steps"))):
        if not s.get("on"):
            items.append((f"lane {s.get('lane')} (OFF)", str(s.get("why") or "")))
    for r in map(_dict, _list(d.get("rows"))):
        if r.get("status") in ("NOT CHECKED", "SKIPPED"):
            items.append((f"{r.get('path')} ({r.get('status')})", str(r.get("reason") or "")))
    for a in map(_dict, _list(d.get("attackers"))):
        if a.get("outcome") == "not_checked":
            items.append((f"attacker: {a.get('label')}", "Snare did not try this attacker in this run."))
    for fe in map(_dict, _list(d.get("fileErrors"))):
        items.append((f"FILE ERROR {fe.get('path')}", str(fe.get("message") or "")))
    rows = "".join(f"<tr><td>{e(k)}</td><td>{e(v)}</td></tr>" for k, v in items)
    body = f"<div class=\"scroll\"><table><tr><th>What</th><th>Why it was not checked</th></tr>{rows}</table></div>" if items else "<p class=\"muted\">Everything Snare planned was checked.</p>"
    return f"<h2>Not checked</h2>{body}<p class=\"muted\">Snare checks the pages and requests it can reach. What is listed here, and anything it cannot reach, was not looked at.</p>"


def _proven_count(d: dict) -> int:
    return sum(1 for f in map(_dict, _list(d.get("findings"))) if f.get("proof") == "proven")


def _suspect_items(d: dict) -> list[dict]:
    return [_dict(x) for l in map(_dict, _list(d.get("lanes"))) if l.get("name") == "suspects" for x in _list(l.get("suspects"))]


def _plain_verdict(d: dict) -> str:
    overall = _dict(d.get("verdict")).get("overall")
    n = _proven_count(d)
    if overall == "HOLD":
        return (f"Do not ship this change yet. Snare proved {n} issue{'' if n == 1 else 's'} on a running test copy of the app." if n
                else "Do not ship this change yet. A check Snare requires did not pass.")
    if overall == "CLEAR":
        return "Snare found no issue on what it could reach. That is not proof that the app is secure."
    return "This is not a clean result: not everything was checked, or something suspected has not been proven. The sections below say what."


def _summary(d: dict, locks: dict | None, hist: list[dict], date: str | None) -> str:
    v = _dict(d.get("verdict"))
    cls = " fail" if v.get("overall") == "HOLD" else ""
    sus = [s for s in _suspect_items(d)]
    bits = [f"<li><strong>{_proven_count(d)}</strong> proven issue{'' if _proven_count(d) == 1 else 's'} (Snare sent the request and saw the answer)</li>",
            f"<li><strong>{len(sus)}</strong> suspect{'' if len(sus) == 1 else 's'} not proven (reported by the agent or a scanner)</li>"]
    if locks is not None:
        bits.append(f"<li><strong>{e(locks.get('count', 0))}</strong> lock{'' if locks.get('count') == 1 else 's'} in security-tests/ (ordinary test files that run on every pull request)</li>")
    mx = gate_info.matrix(d)
    alert = ""
    if mx:
        bits.append(f"<li><strong>{mx['flagged']}</strong> of {mx['total']} route{'' if mx['total'] == 1 else 's'} where a lower role was allowed</li>")
        if mx["public_changed"]:
            alert = (f"<div class=\"card alert\"><strong>The public-by-design list changed in this change.</strong> Added: "
                     f"{', '.join(f'<code>{e(p)}</code>' for p in mx['public_changed'])}. Anyone signed out can use these routes by design. Check each one is meant to be public.</div>")
    when = (_dict(hist[-1]).get("at") if hist else None) or date
    return (f"<h2>Summary</h2><div class=\"card{cls}\"><div class=\"verdict\">{e(v.get('overall'))}</div><p class=\"lead\">{e(_plain_verdict(d))}</p>"
            f"<ul>{''.join(bits)}</ul>"
            f"<p class=\"muted\">{e(d.get('target') or 'repository only')}{' &middot; ' + e(when) if when else ''}</p></div>{alert}")


def _suspects(d: dict) -> str:
    items = _suspect_items(d)
    if not items:
        return ""
    rows = "".join(f"<tr><td>{e(x.get('where'))}</td><td>{e(x.get('who') or 'not said')}</td><td>{e(x.get('reason'))}</td>"
                   f"<td>{e(x.get('label'))} <code>{e(x.get('id'))}</code></td></tr>" for x in items[:100])
    more = f"<p class=\"muted\">{len(items) - 100} more are in .snare/suspects.json.</p>" if len(items) > 100 else ""
    return ("<h2>Suspects, not proven</h2><p class=\"muted\">Someone or something said these may be flaws. Snare has not proven them. "
            "While one is open the result cannot be CLEAR.</p>"
            f"<div class=\"scroll\"><table><tr><th>Where</th><th>Reported by</th><th>What was said</th><th>Status</th></tr>{rows}</table></div>{more}")


def _cell_state(x) -> str:
    return {"allowed": "allowed", "denied": "denied", "not_checked": "not checked"}.get(x, "")


def _matrix(d: dict) -> str:
    mx = gate_info.matrix(d)
    if not mx:
        return ""
    cols = [r for r in gate_info.ROLES if any(r in row["roles"] for row in mx["routes"])]
    head = "".join(f"<th>{e(c.replace('_', ' '))}</th>" for c in cols)
    body = ""
    for row in mx["routes"]:
        cells = "".join(f"<td class=\"nw\">{_cell_state(row['roles'].get(c)) or '&ndash;'}</td>" for c in cols)
        flag = "<span class=\"badge\">LOWER ROLE ALLOWED</span> " if row["flagged"] else ""
        body += (f"<tr class=\"{'flag' if row['flagged'] else ''}\"><td class=\"nw\">{e(row['method'])}</td><td>{flag}{e(row['path'])}</td>{cells}"
                 f"<td>{e(row['source'])}</td><td>{('<code>' + e(row['finding']) + '</code>') if row['finding'] else ''}</td></tr>")
    changed = ""
    if mx["public_changed"]:
        changed = (f"<div class=\"card alert\"><strong>Public by design, added in this change:</strong> "
                   f"{', '.join(f'<code>{e(p)}</code>' for p in mx['public_changed'])}</div>")
    public = f"<p class=\"muted\">Public by design: {', '.join(f'<code>{e(p)}</code>' for p in mx['public'])}</p>" if mx["public"] else ""
    extra = f"<p class=\"muted\">{mx['extra']} more route(s) are in report.json.</p>" if mx["extra"] else ""
    return (f"<h2>Who can reach what</h2>{changed}"
            f"<p class=\"muted\">Each route was tried as each role. Rows with a lower role allowed come first and are marked: a finding is attached, or a signed-out request worked on a route that is not public by design.</p>"
            f"<div class=\"scroll\"><table><tr><th>Method</th><th>Route</th>{head}<th>Found by</th><th>Finding</th></tr>{body}</table></div>{public}{extra}")


def _locks(locks: dict | None) -> str:
    if locks is None:
        return ""
    n = int(locks.get("count") or 0)
    if not n:
        return ("<h2>Locks</h2><p class=\"muted\">No locks in security-tests/ yet. A lock turns one proven flaw into an ordinary test file that fails "
                "if the flaw comes back and runs on every pull request.</p>")
    names = "".join(f"<li><code>{e(x)}</code></li>" for x in _list(locks.get("names")))
    return (f"<h2>Locks</h2><p>{n} lock{'' if n == 1 else 's'} in security-tests/. Each is an ordinary test file in your repository; "
            f"it passes only while the attack is blocked and the owner can still use the feature.</p><ol>{names}</ol>")


def _run_details(d: dict, hist: list[dict], date: str | None) -> str:
    last = _dict(hist[-1]) if hist else {}
    tool = _dict(d.get("tool"))
    rows = [("Date", last.get("at") or date or "not recorded"), ("Commit", last.get("commit") or d.get("where") or "not recorded"),
            ("App checked", d.get("target") or "repository only"), ("Snare", f"{tool.get('name') or 'snare'} {tool.get('version') or ''}".strip())]
    for l in map(_dict, _list(d.get("lanes"))):
        if l.get("tool"):
            rows.append((f"Tool: {l.get('name')}", f"{l.get('tool')} {l.get('version') or 'version not recorded'}" + ("" if l.get("state") == "ran" else " (not run)")))
    rows.append(("Model calls", d.get("model_calls")))
    if d.get("duration_seconds") is not None:
        rows.append(("Duration", f"{d.get('duration_seconds')} seconds"))
    body = "".join(f"<tr><th>{e(k)}</th><td>{e(v)}</td></tr>" for k, v in rows)
    return f"<h2>Run details</h2><div class=\"scroll\"><table>{body}</table></div>"


def render(data: dict, history: list[dict] | None = None, locks: dict | None = None, date: str | None = None) -> str:
    d = _dict(data)
    hist = [h for h in (history or []) if isinstance(h, dict)]
    body = (_summary(d, locks, hist, date) + _verdict(d, hist) + _findings(d) + _suspects(d) + _matrix(d) + _timeline(hist) + _locks(locks)
            + _not_checked(d) + _run_details(d, hist, date)
            + f"<div class=\"appendix\"><p class=\"muted\">For your engineers: what Snare planned and every step each attacker took.</p>{_plan(d, hist)}{_attackers(d)}</div>")
    return (f"<!doctype html>\n<html lang=\"en\"><head><meta charset=\"utf-8\">{CSP}<meta name=\"viewport\" content=\"width=device-width,initial-scale=1\">"
            f"<title>Snare report</title><style>{CSS}</style></head><body><main><h1>Snare report</h1>"
            f"<p class=\"muted\">One static page: no script, no network, evidence masked. Print it or save it as a PDF from your browser.</p>{body}</main></body></html>\n")


def write(repo: Path, page: str, hide: list[str]) -> str | None:
    """.snare/report/index.html, or None when Snare did not write: a link where a folder should be, a write error, or a secret in the page."""
    root, folder = repo / ".snare", repo / REPORT_DIR
    if root.is_symlink() or not root.is_dir() or folder.is_symlink() or (folder.exists() and not folder.is_dir()):
        return None
    if holds_secret(page, hide):
        return None
    try:
        folder.mkdir(exist_ok=True)
        fd, tmp = tempfile.mkstemp(dir=folder, prefix=".tmp-")
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            fh.write(page)
        os.replace(tmp, folder / HTML_FILE)
    except OSError:
        return None
    return f"{REPORT_DIR}/{HTML_FILE}"


def read_history(repo: Path) -> list[dict]:
    path = repo / HISTORY
    if path.is_symlink() or not path.is_file():
        return []
    out = []
    try:
        for line in path.read_text(encoding="utf-8").splitlines():
            try:
                x = json.loads(line)
            except ValueError:
                continue
            if isinstance(x, dict):
                out.append(x)
    except OSError:
        return []
    return out


def generate(repo: Path, hide: list[str], opener: Callable[[str], object] | None = None, open_it: bool = True) -> tuple[str, int]:
    """Reads the last report and history, writes the page. (message, exit code): 0 written, 2 nothing to build from or Snare refused."""
    src = repo / REPORT_DIR / "report.json"
    if src.is_symlink() or not src.is_file():
        return "There is no report to turn into a page yet. Run snare attack first.", 2
    try:
        data = json.loads(src.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return "Snare could not read .snare/report/report.json. Run snare attack again.", 2
    if not isinstance(data, dict):
        return "Snare could not read .snare/report/report.json. Run snare attack again.", 2
    when = None
    try:
        when = datetime.fromtimestamp(src.stat().st_mtime, timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
    except OSError:
        pass
    written = write(repo, render(data, read_history(repo), locks=gate_info.read_locks(repo), date=when), hide)
    if written is None:
        return REFUSED, 2
    if open_it and opener is not None:
        opener((repo / written).resolve().as_uri())
    return f"HTML report: {written}", 0
