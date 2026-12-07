"""Suspected flaws the person's own coding agent recorded in .prism/suspects.json (the prism_suspect tool, plugin/mcp). Early.

A suspect is the agent's say-so, never Prism's proof. Each run reads the file: while any suspect is unresolved, a "suspects" lane
reports NOT CHECKED with must_run set, so the run is INCOMPLETE (exit 3) and never CLEAR, and no policy file can change that. Only a
real finding of Prism's own replay (a lane finding) can fail a line. A file that cannot be read is also NOT CHECKED, never ignored."""
from __future__ import annotations

import hashlib
import json
import os
import re
import stat
import tempfile
from datetime import datetime, timezone
from pathlib import Path

from prism_scanner.engines.common import scrub
from prism_scanner.lanes.shape import LaneResult, hide

FILE = Path(".prism") / "suspects.json"
SCHEMA = "prism-suspects-1"
LANE = "suspects"
LABEL = "suspected by the agent, not proven"
MAX_BYTES = 1_000_000
SHOWN = 5


PROVEN_LABEL = "proven by Prism's own request proof (prism_prove); still open until it is fixed or resolved"
SUSPECT_ID = re.compile(r"s-[0-9a-f]{7}")


PROOF_BY = ("prism_prove", "prism_matrix")  # the request proof, or the route matrix's own rules


def is_proven(s: dict) -> bool:
    proof = s.get("proof")
    return isinstance(proof, dict) and proof.get("by") in PROOF_BY


def mark_proven(repo: Path, suspect_id: str, proof: dict, by: str = "prism_prove") -> str | None:
    """Records Prism's own proof on a suspect in .prism/suspects.json. The only code that writes `proof`: prism request prove calls it after
    its own write-effect or ownership rule said proven. The suspect stays open (the run stays INCOMPLETE until it is fixed and resolved).
    None when written, else the plain reason it was not."""
    if not SUSPECT_ID.fullmatch(suspect_id or ""):
        return "the suspect id must look like s-1a2b3c4"
    items, problem = read(repo)
    if problem:
        return f"{FILE.as_posix()} could not be read ({problem})"
    hit = next((i for i in items if i.get("id") == suspect_id), None)
    if hit is None:
        return f"there is no suspect {suspect_id}"
    hit["proof"] = {"by": by if by in PROOF_BY else "prism_prove", "at": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
                    **{k: str(v)[:300] for k, v in proof.items() if k in ("kind", "summary")}}
    return write(repo, items)


def write(repo: Path, items: list[dict]) -> str | None:
    """Saves .prism/suspects.json atomically (mode 0600). None when written, else the plain reason it was not. Never follows a link."""
    folder = repo / FILE.parent
    if folder.is_symlink() or (folder.exists() and not folder.is_dir()) or (repo / FILE).is_symlink():
        return f"{FILE.parent.as_posix()} or {FILE.as_posix()} is a link or not a plain folder or file, so nothing was saved"
    text = json.dumps({"schemaVersion": SCHEMA, "label": LABEL, "suspects": items}, indent=2) + "\n"
    try:
        folder.mkdir(exist_ok=True)
        fd, tmp = tempfile.mkstemp(dir=folder, prefix=".suspects-", suffix=".tmp")
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            fh.write(text)
        os.replace(tmp, repo / FILE)
    except OSError as e:
        return f"it could not be written ({type(e).__name__})"
    return None


def add(repo: Path, *, method: str, route: str, who: str, reason: str, file: str = "", line: int | None = None, reopen: bool = False) -> str | None:
    """Records one suspect (the id is the one prism_suspect makes from the same fields, so the two never double up) and returns its id, or
    None when the store cannot be used (unreadable, a link, full). A suspect that exists is kept as it is; with reopen, a resolved one is opened
    again because a later run found the flaw again. Used by the route matrix."""
    items, problem = read(repo)
    if problem or items is None:
        return None
    reason, who, route, file = (_cell(x, n) for x, n in ((reason, 300), (who, 80), (route, 200), (file, 200)))
    sid = "s-" + hashlib.sha256("|".join([method, route, file, str(line) if line is not None else "", reason]).encode()).hexdigest()[:7]
    hit = next((i for i in items if i.get("id") == sid), None)
    if hit is not None and not (reopen and hit.get("status") == "resolved"):
        return sid
    if hit is None:
        if len(items) >= 100:
            return None
        hit = {"id": sid, "route": route, "method": method, "who": who, "reason": reason, "file": file, "line": line, "status": "open", "resolution": "",
               "label": LABEL, "createdAt": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.000Z")}
        items.append(hit)
    else:
        hit.update(status="open", resolution="")
        hit.pop("resolvedBy", None)
    folder = repo / FILE.parent
    try:
        if folder.is_symlink() or (folder.exists() and not folder.is_dir()):
            return None
        folder.mkdir(exist_ok=True)
        fd, tmp = tempfile.mkstemp(dir=folder, prefix=".suspects-", suffix=".tmp")
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            fh.write(json.dumps({"schemaVersion": SCHEMA, "label": LABEL, "suspects": items}, indent=2) + "\n")
        os.replace(tmp, repo / FILE)
    except OSError:
        return None
    return sid


def _plural(n: int) -> str:
    return f"{n} flaw is" if n == 1 else f"{n} flaws are"


def _cell(value, limit: int) -> str:
    return " ".join(str(value if value is not None else "").split())[:limit]


def read(repo: Path) -> tuple[list[dict] | None, str | None]:
    """(every suspect, None) or (None, why it could not be read). A missing file is ([], None): nothing was recorded."""
    p = repo / FILE
    try:
        st = os.lstat(p)
    except FileNotFoundError:
        return [], None
    except OSError as e:
        return None, f"{type(e).__name__}"
    if not stat.S_ISREG(st.st_mode):
        return None, "it is a link or not a plain file"
    if st.st_size > MAX_BYTES:
        return None, "it is larger than 1 MB"
    try:
        data = json.loads(p.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None, "it is not valid JSON"
    items = data.get("suspects") if isinstance(data, dict) and data.get("schemaVersion") == SCHEMA else None
    if not isinstance(items, list) or not all(isinstance(i, dict) for i in items):
        return None, f"it is not a {SCHEMA} file"
    return items, None


def open_ones(items: list[dict]) -> list[dict]:
    return [i for i in items if i.get("status") != "resolved"]


def _where(s: dict, hide_: list[str]) -> str:
    route = _cell(scrub(str(s.get("route") or ""), 120), 120)
    method = _cell(s.get("method"), 10).upper()
    at = f"{method} {route}".strip() if route else ""
    file = _cell(scrub(str(s.get("file") or ""), 120), 120)
    line = s.get("line")
    spot = f"{file}:{line}" if file and isinstance(line, int) and not isinstance(line, bool) else file
    return hide(" at ".join(x for x in (at, spot) if x) or "somewhere not named", hide_)


def tool_of(s: dict) -> str:
    """The scanner that reported an imported suspect (prism suspects import), else "". Never the agent."""
    src = s.get("source")
    return _cell(scrub(str(src.get("tool") or ""), 40), 40) if isinstance(src, dict) and src.get("kind") == "sarif" else ""


def label_of(s: dict) -> str:
    if is_proven(s):
        return PROVEN_LABEL
    tool = tool_of(s)
    return f"reported by {tool}, not proven" if tool else LABEL


def describe(s: dict, hide_: list[str]) -> dict:
    """One suspect as plain, masked text for the reports."""
    return {"id": _cell(s.get("id"), 20), "where": _where(s, hide_), "who": hide(_cell(scrub(str(s.get("who") or ""), 80), 80), hide_),
            "reason": hide(_cell(scrub(str(s.get("reason") or ""), 300), 300), hide_), "label": label_of(s)}


def lane(repo: Path, hide_: list[str], problems: list[str] | None = None) -> LaneResult | None:
    """The lane to add to a run, or None when no suspect is waiting. Never reads a .env file; it reads only .prism/suspects.json."""
    items, problem = read(repo)
    if problem:
        reason = (f"Suspected, not proven: {FILE.as_posix()} could not be read ({problem}), so Prism cannot say whether the agent left suspected "
                  "flaws unresolved. Fix or remove the file, then run again.")
        return LaneResult(LANE, "attackers_blocked", "not_checked", tool="", must_run=True, reason=reason)
    waiting = open_ones(items or [])
    if problems:
        said = " ".join(problems)[:600]
        extra = f" {_plural(len(waiting))} also open and not resolved." if waiting else ""
        return LaneResult(LANE, "attackers_blocked", "not_checked", tool="", must_run=True,
                          reason=f"Suspected, not proven: a scanner's SARIF report was not read. {said}{extra} Fix or remove the file, then run again.")
    if not waiting:
        return None
    shown = [describe(s, hide_) for s in waiting]
    first = shown[0]
    more = f" And {len(shown) - 1} more." if len(shown) > 1 else ""
    proven = [d for d, s in zip(shown, waiting) if is_proven(s)]
    by = "recorded by the agent" if not any(tool_of(s) for s in waiting) else "recorded by the agent or reported by a scanner"
    said = (f"Suspected, not proven: {_plural(len(shown))} {by} and not resolved. Prism has not proven "
            f"{'it' if len(shown) == 1 else 'any of them'}." if not proven else
            f"{_plural(len(shown))} {by} and not resolved; Prism's own proof showed {len(proven)} of them "
            f"({', '.join(p['id'] for p in proven[:3])}) is real, so fix {'it' if len(proven) == 1 else 'them'}.")
    reason = (f"{said} First: {first['where']}: {first['reason']} ({first['id']}).{more} "
              "Prove each with Prism's own replay, or resolve it with prism_suspect and a reason.")
    result = LaneResult(LANE, "attackers_blocked", "not_checked", tool="", must_run=True, reason=reason)
    result.suspects = shown
    return result
