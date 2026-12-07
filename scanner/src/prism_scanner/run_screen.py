"""The default terminal screen: one block per attack file, crawl and lane, attacker sub-lines, a summary, then the verdict's two lines.
Every number on it is measured or counted in this run; nothing is a fixed claim. The long form is `prism attack --verbose` and summary.md."""
from __future__ import annotations

import os
import sys

from prism_scanner import teach
from prism_scanner.attackers import ACCESS_DEFAULT, LANE_ATTACKER, ROSTER, for_check, rollup
from prism_scanner.lanes.shape import REGULAR_USE, LaneResult, from_row, row_lane
from prism_scanner.lanes.verdict import collect, render_verdict

SHOWN = 8  # lines of one section on the screen; summary.md holds them all
UNCOUNTED = ("pentest", "ai_feature")  # lanes whose own program calls a model, which Prism cannot count
LEFT = 70  # width of the left column before the mode and the time
SENTENCE = 52


def symbols(env=os.environ, encoding=None) -> dict:
    enc = (encoding or getattr(sys.stdout, "encoding", "") or "").lower()
    ascii_only = env.get("PRISM_ASCII") == "1" or "utf" not in enc
    return {"pass": "ok" if ascii_only else "✓", "fail": "FAIL" if ascii_only else "✗", "skipped": "skip" if ascii_only else "-",
            "needs_look": "?", "dot": "|" if ascii_only else "·", "ascii": ascii_only}


def model_line(calls: int | None, label: str | None, unknown: bool = False, uncounted: str = "") -> str:
    """`calls` is the sum of the counts that were readable; None when none could be read. `unknown` says some report could not be read."""
    if label is None:
        return ("0 calls (no model chosen)" if not calls else f"{calls} calls") + uncounted
    if calls is None:
        return f"not counted: the engine report could not be read ({label})"
    return f"{'at least ' if unknown else ''}{calls} call{'' if calls == 1 else 's'} ({label}){' (one report could not be read)' if unknown else ''}{uncounted}"


def model_total(rows) -> tuple[int | None, bool]:
    """(calls, unknown): the sum of the readable per-row counts over the rows that ran, None when none was readable, and whether any row's report
    could not be read."""
    counts = [r.model_calls for r in rows if r.status != "skipped" and not getattr(r, "deferred", False)]
    known = [c for c in counts if c is not None]
    return (sum(known) if known else (0 if not counts else None)), len(known) != len(counts)


def _n(count: int, word: str) -> str:
    return f"{count} {word}{'' if count == 1 else 's'}"


def replay_line(rows, lanes) -> str | None:
    """What this run replayed, in one line: committed exploits (no Prism model call), recordings of attack files, and Prism's model calls.
    None when there was neither. An exploit that was NOT CHECKED is not counted as replayed, and an unreadable count is never a number."""
    exploits = [e for lane in lanes if lane.name == "exploits" for e in lane.exploits]
    replayed = sum(1 for r in rows if r.cache == "replayed")
    recorded = sum(1 for r in rows if r.cache in ("missed", "handed_off"))
    parts = []
    if exploits:
        done = sum(1 for e in exploits if e["state"] in ("WORKS", "BLOCKED"))
        missed = f", {len(exploits) - done} not checked" if done != len(exploits) else ""
        parts.append(f"Exploits {done} replayed (0 Prism model calls){missed}.")
    if replayed or recorded:
        parts.append(f"Recordings {replayed} replayed, {recorded} recorded.")
    if not parts:
        return None
    calls, unknown = model_total(rows)
    said = "not counted" if calls is None else f"{'at least ' if unknown else ''}{calls}"
    others = [lane.name for lane in lanes if lane.name in UNCOUNTED]
    if others:
        said += f", not counting the {' and '.join(others)} lane{'' if len(others) == 1 else 's'}"
    return " ".join(parts + [f"Model calls {said}."])


def _first(text: str | None, limit: int = 110) -> str:
    t = " ".join((text or "").split())
    cut = t.split(". ")[0].rstrip(".")
    cut = cut if len(cut) <= limit else cut[: limit - 3].rstrip() + "..."
    return cut


def _seconds(s: float | None) -> str:
    return f"{s:.1f}s" if s is not None else ""


def _head(left: str, mode: str = "", secs: float | None = None) -> str:
    left = left if len(left) <= LEFT else left[: LEFT - 3] + "..."
    return f" {left:<{LEFT}}{mode:<11}{_seconds(secs)}".rstrip()


def _sub(sym: str, label: str, detail: str = "", tail: str = "") -> str:
    width = 4 if sym in ("ok", "FAIL", "skip") else 1  # the plain-ASCII symbols are wider than the one-character marks
    return f"   {sym:<{width}} {label:<30}{detail}{('  ' + tail) if tail else ''}".rstrip()


def _mode(row) -> str:
    if row.crawl is not None:
        return "no model"
    return {"replayed": "replayed", "missed": "recorded", "handed_off": "re-recorded"}.get(row.cache or "", "")


def _row_findings(row, hide):
    return [from_row(row_lane(row, f), row.path, row.kind, f, hide) for f in row.findings]


def _access_lines(row, hide, sym) -> list[str]:
    """Who tried what in an access file or the crawl, then whether the owner still gets in."""
    found = _row_findings(row, hide)
    names = row.attackers or ACCESS_DEFAULT if row.crawl is None else ACCESS_DEFAULT
    unit = "pages" if row.crawl is not None else "reads"
    lines = []
    if row.status in ("pass", "fail"):
        for i in names:
            got = [f for f in found if f.attacker == i and f.confirmed != "unconfirmed"]
            unsure = [f for f in found if f.attacker == i and f.confirmed == "unconfirmed"]
            if unsure:
                lines.append(_sub(sym["needs_look"], ROSTER[i], f"{_n(len(unsure), 'read')} not confirmed  {unsure[0].target}", unsure[0].id))
            if got:
                more = f" (+{len(got) - 1} more)" if len(got) > 1 else ""
                lines.append(_sub(sym["fail"], ROSTER[i], f"{_n(len(got), 'leak')}  {got[0].target}{more}".replace(" as account B", "").replace(" as signed out", ""), got[0].id))
            elif not unsure:
                lines.append(_sub(sym["pass"], ROSTER[i], "nothing leaked"))
        ru = row.regular_use or {}
        if ru.get("state") == "ok":
            lines.insert(0, _sub(sym["pass"], "owner still gets in", f"{ru.get('checked', 0)} of {ru.get('total', 0)} {unit}"))
        elif ru.get("state") == "broken":
            ids = [f.id for f in found if f.title.startswith(REGULAR_USE)]
            lines.insert(0, _sub(sym["fail"], "owner locked out", f"{ru.get('checked', 0)} of {ru.get('total', 0)} {unit} still load", ids[0] if ids else ""))
        elif ru.get("state") == "not_checked":
            lines.insert(0, _sub(sym["needs_look"], "owner still gets in", f"NOT CHECKED: {_first(ru.get('reason'))}"))
        for c in row.controls:
            who = (c.get("who") or "an account")
            st = c.get("state")
            if st == "ok":
                lines.append(_sub(sym["pass"], f"{who} still gets in", f"{c.get('checked', 0)} of {c.get('total', 0)} pages"))
            elif st == "broken":
                lines.append(_sub(sym["fail"], f"{who} locked out", f"{_n(len(c.get('broken') or []), 'page')}"))
            elif st in ("not_checked", "first_run", "declared"):
                lines.append(_sub(sym["needs_look"], f"{who}", "NOT CHECKED: " + _first(c.get("reason")) if st == "not_checked"
                                  else "no earlier run to compare with yet" if st == "first_run" else "refusals declared intended"))
    elif any(f.confirmed == "unconfirmed" for f in found):
        for f in found:
            lines.append(_sub(sym["needs_look"], ROSTER.get(f.attacker, "attacker"), f"NOT CONFIRMED  {f.target}", f.id))
        lines.append(_sub(sym["needs_look"], "NOT CHECKED", _first(row.reason)))
    else:
        lines.append(_sub(sym["needs_look"], "NOT CHECKED", _first(row.reason)))
    return lines


def _row_block(row, hide, sym) -> list[str]:
    if row.status == "skipped":
        return [_head(f"{row.path}  skipped: {_first(row.reason)}")]
    if getattr(row, "deferred", False):
        return [_head(f"{row.path}  not read with no model; the crawl covers it")]
    sentence = row.sentence if len(row.sentence) <= SENTENCE else row.sentence[: SENTENCE - 3] + "..."
    if row.crawl is not None:
        c = row.crawl
        seen = len(c.get("visited") or [])
        deep = max((int(v.get("depth") or 0) for v in (c.get("visited") or [])), default=0)
        left = f"crawl (no model)  {_n(seen, 'page')}, {_n(deep, 'link')} deep" if seen else "crawl (no model)"
        return [_head(left, "", row.seconds)] + _access_lines(row, hide, sym)
    if row.kind == "works":
        head = _head(f"{row.path}  \"{sentence}\"", _mode(row), row.seconds)
        found = _row_findings(row, hide)
        if row.status == "pass":
            return [head, _sub(sym["pass"], "journey completes")]
        if row.status == "fail":
            return [head, _sub(sym["fail"], "journey broke", found[0].target if found else "", found[0].id if found else "")]
        return [head, _sub(sym["needs_look"], "NOT CHECKED", _first(row.reason))]
    return [_head(f"{row.path}  \"{sentence}\"", _mode(row), row.seconds)] + _access_lines(row, hide, sym)


def _exploit_block(lane: LaneResult, sym) -> list[str]:
    """The committed attacks, one line per file. The counts in the last line are this run's own."""
    out = [_head("lane exploits (committed attacks, Prism's own requests, no model)", "", lane.seconds)]
    for e in lane.exploits:
        key, said = {"WORKS": ("fail", "WORKS"), "BLOCKED": ("pass", "blocked again")}.get(e["state"], ("needs_look", "NOT CHECKED"))
        name = e["name"] or e["path"].removeprefix("exploits/")
        detail = said if e["state"] == "BLOCKED" else f"{said}: {_first(e['reason'], 90)}"
        out.append(f"   {sym[key]:<4} {name}  {detail}{('  ' + e['id']) if e['id'] else ''}")
        out += [f"        {n}" for n in e["notes"]]
    if not lane.exploits:
        out.append(_sub(sym["needs_look"], "NOT CHECKED", _first(lane.reason)))
    if lane.note:
        out.append(f"   {lane.note}")
    return out


SHOWN_IDS = 3


def _own_ids(lane: LaneResult, text: str) -> str:
    """The ids of the findings that belong to this check line, and how many more there are."""
    ids = list(dict.fromkeys(f.id for f in lane.findings if f.check and text.startswith(f.check)))
    return " ".join(ids[:SHOWN_IDS]) + (f" +{len(ids) - SHOWN_IDS} more" if len(ids) > SHOWN_IDS else "")


def _lane_block(lane: LaneResult, sym) -> list[str]:
    if lane.name == "exploits":
        return _exploit_block(lane, sym)
    if lane.kind == "probe":
        out = [_head(f"lane {lane.name} (Prism's own requests)", "", lane.seconds)]
        for state, text in lane.checks:
            who = ROSTER[for_check(text)]
            fid = _own_ids(lane, text)
            if text.lower().startswith("owner questions"):
                who = "owner still gets answers"
                text = text.split(": ", 1)[-1]
                key = {"PASS": "pass", "FAIL": "fail"}.get(state, "needs_look")
                out.append(_sub(sym[key], who, ("NOT CHECKED: " if key == "needs_look" else "") + _first(text, 90), fid if key == "fail" else ""))
                continue
            if text.lower().startswith(("sign-in limit", "account enumeration")):
                text = text.split(": ", 1)[-1]
            key = {"PASS": "pass", "FAIL": "fail"}.get(state, "needs_look")
            detail = _first(text, 90)
            out.append(_sub(sym[key], who, ("NOT CHECKED: " if key == "needs_look" else "") + detail, fid if key == "fail" else ""))
        if not lane.checks:
            out.append(_sub(sym["needs_look"], "NOT CHECKED", _first(lane.reason)))
        for title, items in lane.sections:
            cap = len(items) if title == "Not explored" else SHOWN  # what was not reached is never cut
            out.append(f"   {title}:")
            out += [f"      {i}" for i in items[:cap]]
            if len(items) > cap:
                out.append(f"      and {len(items) - cap} more (all in .prism/report/summary.md)")
        return out
    tool = f" ({lane.tool}{' ' + lane.version if lane.version else ''})" if lane.tool else ""
    if lane.state != "ran":
        result = f"NOT CHECKED: {_first(lane.reason, 70)}"
        key = "needs_look"
    elif lane.findings:
        result, key = f"reported by {lane.tool or lane.name}: {len(lane.findings)}", "fail"
    else:
        result, key = "none found", "pass"
    attacker = LANE_ATTACKER.get(lane.name)
    if attacker is None:
        return [_head(f"{sym[key]} lane {lane.name}{tool}  {result}", "", lane.seconds)]
    first = lane.findings[0].id if lane.findings else ""
    return [_head(f"lane {lane.name}{tool}", "", lane.seconds), _sub(sym[key], ROSTER[attacker], result, first)]


def _save_hints(found, details: bool, said: set) -> list[str]:
    """One line per finding that can be saved as an exploit, under the block that found it. Only when the run was recorded: save reads the log."""
    out = []
    for f in found:
        if details and f.save_hint and f.id not in said:
            said.add(f.id)
            out.append(f"   {f.save_hint}")
    return out


def render_screen(url, rows, lanes, verdict, file_errors, hide, *, model_label, duration, version, where, env=os.environ, encoding=None,
                  notes=(), details: bool = True, attacker: str = "") -> str:
    sym = symbols(env, encoding)
    findings = collect(rows, lanes, hide)
    lines = [f"PRISM {version}  {url or where}  model: {model_label or 'none'}"] + [f"{n}" for n in notes] + [""]
    said: set[str] = set()
    for r in rows:
        lines += _row_block(r, hide, sym) + _save_hints(_row_findings(r, hide), details, said)
    for lane in lanes:
        lines += _lane_block(lane, sym) + _save_hints(lane.findings, details, said)
    for e in file_errors:
        lines.append(_head(f"{e.path}  FILE ERROR: {_first(e.message)}"))
    ran = [r for r in rows if r.crawl is None]
    files = [r for r in ran]
    replayed = sum(1 for r in files if r.cache == "replayed")
    recorded = sum(1 for r in files if r.cache in ("missed", "handed_off"))
    skipped = sum(1 for r in files if r.status == "skipped")
    unchecked = sum(1 for r in files if r.status == "needs_look" and not getattr(r, "deferred", False))
    crawls = sum(1 for r in rows if r.crawl is not None)
    attacks = [_n(len(files), "file"), f"{replayed} replayed", f"{recorded} recorded"]
    for n, word in ((skipped, "skipped"), (unchecked, "not checked"), (crawls, "crawl"), (len(file_errors), "file error")):
        if n:
            attacks.append(f"{n} {word}")
    roll = rollup(rows, lanes, findings)
    tried = sum(1 for a in roll if a["tried"])
    got = sum(1 for a in roll if a["outcome"] == "got_through")
    total, unknown = model_total(rows)
    uncounted_tools = [l.tool or l.name for l in lanes if l.name in UNCOUNTED and l.state == "ran"]
    uncounted = f"; {', '.join(uncounted_tools)} model calls are not counted" if uncounted_tools else ""
    dot = f" {sym['dot']} "
    lines += ["", f" {'Findings':<10} {teach.headline(findings, sym['dot'])}", f" {'Attacks':<10} {dot.join(attacks)}", f" {'Attackers':<10} {tried} tried{dot}{got} got through",
              f" {'Model':<10} {model_line(total, model_label, unknown, uncounted)}"]
    again = replay_line(rows, lanes)
    lines += ([f" {'Replay':<10} {again}"] if again else []) + [f" {'Duration':<10} {duration:.1f}s", ""]
    if attacker:  # whether the AI attacker ran and, when it did not, why and the fix: never cut short
        lines += [f" {attacker}", ""]
    lines += render_verdict(verdict, where, url)
    lines.append(f"Exit code {verdict.exit_code}." + (" Details: .prism/report/summary.md (prism attack --verbose prints them here)" if details else ""))
    text = "\n".join(lines)
    return text.encode("ascii", "replace").decode("ascii") if sym["ascii"] else text
