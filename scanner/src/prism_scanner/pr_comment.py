"""The pull request comment: a pure function from a report.json dict to markdown.
Verdict first, then at most three PROVEN findings (Prism sent the request and saw the answer), each with what was sent, what came back
(already masked), how an attacker uses it and the fix. Reported findings (a tool said so) are only counted. No raw HTML, and the whole
comment is checked against the run's secrets before it is returned."""
from __future__ import annotations

import re

from prism_scanner import gate_info
from prism_scanner.changes import deleted_line
from prism_scanner.engines.common import holds_secret

MARKER = "<!-- prism-pr-comment -->"  # a workflow finds its own comment by this line and edits it instead of posting a new one
REFUSAL = "Prism did not write the comment: it would have held a secret."
MIN_LIMIT, MAX_LIMIT, DEFAULT_LIMIT = 1, 5, 3
EVIDENCE_CHARS = 200
STEPS_SHOWN = 3
REMOVED_SHOWN = 10
SAVED_SHOWN = 20  # saved exploits listed one by one; the rest are counted
_SAVED_ORDER = ("WORKS", "NOT CHECKED", "BLOCKED")
_SAVED_WORDS = {"WORKS": "WORKS", "NOT CHECKED": "NOT CHECKED", "BLOCKED": "blocked again"}
_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3}
_SPECIAL = re.compile(r"([\\`*_\[\]#~!|])")


def _esc(text) -> str:
    """Tool-written text as plain markdown: one line, no HTML, no links, no emphasis, no table breaks."""
    s = " ".join(str(text if text is not None else "").split())
    s = s.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")
    return _SPECIAL.sub(r"\\\1", s)


def _unlink(text) -> str:
    """Text a committed exploit file can write (a title, a path, its saved proof): it must not mention a person or become a link. A bare
    address is a link in a comment without any markdown, so it is broken apart too."""
    s = str(text if text is not None else "")
    return re.sub(r"(?i)\bwww\.", "www .", s.replace("@", " at ").replace("://", " : //"))


def _plural(n: int, word: str) -> str:
    return f"{n} {word}" + ("" if n == 1 else "s")


def _proven(report: dict) -> list[dict]:
    fs = [f for f in report.get("findings") or [] if f.get("proof") == "proven"]
    return sorted(fs, key=lambda f: (_ORDER.get(f.get("severity"), 9), str(f.get("id"))))


def _finding(i: int, f: dict, _esc=_esc) -> list[str]:
    sent = f.get("request") or f.get("target")
    came = (f.get("response") if f.get("response") is not None else f.get("evidence")) or "nothing to show"
    steps = (f.get("how") or [])[:STEPS_SHOWN]
    lines = ["", f"### {i}. PROVEN, {_esc(f.get('severity'))}: {_esc(f.get('title'))}", "",
             f"**What Prism sent:** {_esc(sent)}", "", f"**What came back (masked):** {_esc(str(came)[:EVIDENCE_CHARS])}", "",
             "**How an attacker uses this:**"]
    lines += [f"{n}. {_esc(s)}" for n, s in enumerate(steps, 1)]
    lines += ["", f"**Fix:** {_esc(f.get('fix') or 'none given')}", "", f"Check it again: `{_esc(f.get('rerun') or 'prism rerun ' + str(f.get('id')))}`".replace("\\", "")]
    return lines


def _not_checked(report: dict, _esc=_esc) -> list[str]:
    items = [f"{l.get('name')}: {l.get('reason') or 'not run'}" for l in report.get("lanes") or [] if l.get("state") != "ran"]
    items += [f"{r.get('path')}: {r.get('reason') or 'not run'}" for r in report.get("rows") or [] if r.get("status") == "NOT CHECKED"]
    if not items:
        return []
    return ["", "<details>", f"<summary>Not checked ({len(items)})</summary>", ""] + [f"- {_esc(x)}" for x in items] + ["", "</details>"]


def _suspected(report: dict, _esc=_esc) -> list[str]:
    """What the person's own agent suspects and Prism has not proven. Never worded as a finding: it is why the verdict cannot be CLEAR."""
    items = [x for lane in report.get("lanes") or [] if lane.get("name") == "suspects" for x in lane.get("suspects") or []]
    if not items:
        return []
    out = ["", f"### Suspected, not proven ({_plural(len(items), 'flaw')})", "",
           "The agent that wrote this change recorded these. Prism has not proven them, so this is not a clean result."]
    out += [f"- {_esc(x.get('where'))}: {_esc(x.get('reason'))}" for x in items[:STEPS_SHOWN * 2]]
    return out


LOCKS_SHOWN = 5
PUBLIC_SHOWN = 5


def _gate(report: dict, locks: dict | None, _esc=_esc) -> list[str]:
    """At most three lines: the locks in security-tests/, the route matrix and a change to the public-by-design list. Never a verdict."""
    out: list[str] = []
    n = int((locks or {}).get("count") or 0)
    if n:
        names = [str(x) for x in (locks or {}).get("names") or []]
        more = f", and {n - LOCKS_SHOWN} more" if n > LOCKS_SHOWN else ""
        out += ["", f"**Locks:** {_plural(n, 'test')} in security-tests/ ({_esc(', '.join(names[:LOCKS_SHOWN]))}{more}). Whether they pass is the lock step of this job."]
    mx = gate_info.matrix(report)
    if mx:
        out += ["", f"**Route matrix:** {mx['flagged']} of {_plural(mx['total'], 'route')} where a lower role was allowed (full table in the report)."]
        if mx["public_changed"]:
            shown = mx["public_changed"][:PUBLIC_SHOWN]
            more = f" and {len(mx['public_changed']) - PUBLIC_SHOWN} more" if len(mx["public_changed"]) > PUBLIC_SHOWN else ""
            out += ["", f"**Public-by-design list changed:** {_esc(', '.join(shown))}{more}. Check each is meant for signed-out users."]
    return out


def _removed(paths, _esc) -> list[str]:
    """Committed exploit files this change deleted (check.py reads them from git). A warning only: the verdict is not changed."""
    lines = [f"**Warning:** {_esc(deleted_line(p))}" for p in paths[:REMOVED_SHOWN]]
    more = len(paths) - REMOVED_SHOWN
    if more > 0:
        lines.append(f"**Warning:** {_plural(more, 'more exploit file')} {'was' if more == 1 else 'were'} deleted in this change.")
    return [x for line in lines for x in ("", line)]


def _saved(report: dict, esc) -> list[str]:
    """One entry for each file in exploits/: its state, the proof written in the file when it was saved, and what this run got."""
    rows = [e for lane in report.get("lanes") or [] if lane.get("name") == "exploits" for e in lane.get("exploits") or []]
    if not rows:
        return []
    rows = sorted(rows, key=lambda e: (_SAVED_ORDER.index(e["state"]) if e.get("state") in _SAVED_ORDER else 1, str(e.get("path"))))
    out = ["", f"### Exploits ({_plural(len(rows), 'saved attack')})", ""]
    for e in rows[:SAVED_SHOWN]:
        saved, now = e.get("saved") or {}, e.get("now") or {}
        out.append(f"- **{_SAVED_WORDS.get(e.get('state'), 'NOT CHECKED')}** {esc(e.get('name') or e.get('path'))}")
        if saved.get("excerpt"):
            on = f" on {esc(saved['at'])}" if saved.get("at") else ""
            out.append(f"  - Proof saved{on} (as written in the file, not checked again): {esc(str(saved['excerpt'])[:EVIDENCE_CHARS])}")
        elif e.get("name"):
            out.append("  - There is no saved proof in the file.")
        statuses = ", ".join(str(int(s)) for s in now.get("statuses") or [])
        said = [f"answered {statuses}."] if statuses else []
        if now.get("evidence"):
            said.append(f"What came back (masked): {esc(str(now['evidence'])[:EVIDENCE_CHARS])}")
        else:
            said.append(esc(e.get("reason")))
        out.append("  - Today: " + " ".join(said))
    rest = rows[SAVED_SHOWN:]
    if rest:
        counts = ", ".join(f"{n} {_SAVED_WORDS[s]}" for s in _SAVED_ORDER if (n := sum(e.get("state") == s for e in rest)))
        out += ["", f"{_plural(len(rest), 'more saved attack')} {'is' if len(rest) == 1 else 'are'} in the full report ({counts})."]
    return out


FIX_PREFIX = "prism-fix/"


def fix_line(branch: str | None, locks_code: str | None, locks_found: bool = True) -> str | None:
    """The one line a fix pull request gets: did the lock for the finding hold on the agent's fix? None for any other branch. `locks_code` is
    the exit code of `npx e2e run --config security-tests/e2e.config.ts` in this job; anything but 0, or no lock to run, is never a pass."""
    b = str(branch or "")
    if not b.startswith(FIX_PREFIX):
        return None
    finding = re.sub(r"[^A-Za-z0-9._-]", "", b[len(FIX_PREFIX):])[:64]
    if not finding:
        return None
    if not locks_found or locks_code is None or str(locks_code).strip() == "":
        return f"Prism fix check: the lock for {finding} could not run here, so this is not a pass."
    if str(locks_code).strip() == "0":
        return f"Prism fix check: the lock for {finding} now PASSES (attack blocked, owner still works)."
    return f"Prism fix check: the lock for {finding} still FAILS (or could not run). Do not merge this fix yet."


def render(report: dict, limit: int = DEFAULT_LIMIT, secrets: list[str] | None = None, removed=(), locks: dict | None = None) -> str:
    text = _build(report, limit, _esc, removed, _unlink, locks)
    # Escaping can hide a secret from the check (an underscore becomes \_), so the text is also checked as it was before escaping.
    plain = _build(report, limit, lambda x: " ".join(str(x if x is not None else "").split()), removed, lambda x: x, locks)
    if holds_secret(text, list(secrets or [])) or holds_secret(plain, list(secrets or [])):
        return MARKER + "\n" + REFUSAL + "\n"
    return text


def _build(report: dict, limit: int, _esc, removed, unlink, locks=None) -> str:
    if not isinstance(limit, int) or isinstance(limit, bool) or not MIN_LIMIT <= limit <= MAX_LIMIT:
        raise ValueError(f"limit must be a whole number from {MIN_LIMIT} to {MAX_LIMIT}")
    v = report.get("verdict") or {}
    overall = v.get("overall") or "INCOMPLETE"
    where = _esc(report.get("where") or "this change") + (f" on {_esc(report.get('target'))}" if report.get("target") else "")
    out = [MARKER, f"## Prism verdict: {_esc(overall)}", "", f"For {where}", ""]
    quiet = lambda text: _esc(unlink(text))
    out += [f"- **{_esc(l.get('label'))}** {_esc(l.get('state'))}: {quiet(l.get('reason'))}" for l in v.get("lines") or []]
    out += _removed(list(removed), _esc)
    out += _saved(report, quiet)
    out += _suspected(report, quiet)
    out += _gate(report, locks, quiet)
    allf = report.get("findings") or []
    proven = _proven(report)
    shown = proven[:limit]
    if not allf:
        out += ["", "No findings. " + ("Clear means no findings on what Prism could reach." if overall == "CLEAR"
                                       else f"The verdict is {_esc(overall)}, so not everything was checked; this is not a clean result.")]
    for i, f in enumerate(shown, 1):
        out += _finding(i, f, quiet if f.get("lane") == "exploits" else _esc)
    hidden = len(allf) - len(shown)
    if hidden:
        unsure = sum(1 for f in allf if f.get("proof") == "unconfirmed")
        reported = sum(1 for f in allf if f.get("proof") != "proven") - unsure
        said = f"{reported} reported by a tool, not run by Prism" + (f"; {unsure} not confirmed: data came back, but whose it is could not be shown" if unsure else "")
        out += ["", f"{_plural(hidden, 'more finding')} ({said}) {'is' if hidden == 1 else 'are'} in the full report."]
    out += _not_checked(report, quiet)
    out += ["", "Evidence is masked. NOT CHECKED never counts as a pass."]
    return "\n".join(out) + "\n"
