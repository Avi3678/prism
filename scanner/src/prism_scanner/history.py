"""The run history: .prism/runs/history.jsonl, one JSON line per prism check or prism recheck, newest last, at most 500 lines kept.
A line holds ids, line states and numbers only: never evidence, a request or response body, a password or a header value. Every line is checked
with holds_secret before it is written. The loop's rounds are the lines with the same request digest and branch (the same grouping prism report draws)."""
from __future__ import annotations

import hashlib
import json
import os
import tempfile
from pathlib import Path

from prism_scanner.engines.common import holds_secret

HISTORY = ".prism/runs/history.jsonl"
MAX_LINES = 500
MAX_ROUNDS = 12
STOP_AFTER = 3
MAX_BYTES = 2_000_000


def digest(request: str) -> str:
    return hashlib.sha256((request or "").strip().lower().encode("utf-8")).hexdigest()[:12]


def entry(*, plan: str, request: str, branch: str, commit: str, overall: str, lines: list[dict], findings: list[str], calls: int, seconds: float,
          lanes: dict[str, float], at: str) -> dict:
    """One history line. `lines` keeps only each verdict line's key and state; the request is kept as a digest, not as text."""
    return {"v": 1, "at": at, "plan": plan, "request_digest": digest(request), "branch": branch, "commit": commit, "overall": overall,
            "lines": [{"key": str(l.get("key")), "state": str(l.get("state"))} for l in lines if isinstance(l, dict)],
            "findings": [str(i) for i in findings], "calls": int(calls), "seconds": round(float(seconds), 1),
            "lanes": {str(k): round(float(v), 1) for k, v in lanes.items()}}


def read(repo: Path) -> list[dict]:
    path = repo / HISTORY
    try:
        if path.is_symlink() or not path.is_file() or path.stat().st_size > MAX_BYTES:
            return []
        text = path.read_text(encoding="utf-8")
    except OSError:
        return []
    out = []
    for raw in text.splitlines():
        try:
            x = json.loads(raw)
        except ValueError:
            continue
        if isinstance(x, dict):
            out.append(x)
    return out


def append(repo: Path, line: dict, secrets: list[str]) -> bool:
    """Adds one line and keeps the newest MAX_LINES. False (nothing written) when the line would hold a secret or the folder is a link."""
    body = json.dumps(line, separators=(",", ":"))
    if holds_secret(body, secrets):
        return False
    root, folder = repo / ".prism", repo / ".prism" / "runs"
    path = folder / "history.jsonl"
    if root.is_symlink() or not root.is_dir() or folder.is_symlink() or (folder.exists() and not folder.is_dir()) or path.is_symlink():
        return False
    tmp = None
    try:
        folder.mkdir(exist_ok=True)
        raw = path.read_text(encoding="utf-8").splitlines() if path.is_file() else []
        keep = [r for r in raw if r.strip()][-(MAX_LINES - 1):] + [body]
        fd, tmp = tempfile.mkstemp(dir=folder, prefix=".tmp-", suffix=".jsonl")
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            fh.write("\n".join(keep) + "\n")
        os.replace(tmp, path)
        return True
    except OSError:
        if tmp:
            Path(tmp).unlink(missing_ok=True)
        return False


def rounds(entries: list[dict]) -> list[dict]:
    """The rounds of the loop the newest line belongs to: the same request digest and branch, oldest first, at most MAX_ROUNDS."""
    rows = [e for e in entries if isinstance(e, dict)]
    if not rows:
        return []
    last = rows[-1]
    same = [e for e in rows if e.get("request_digest") == last.get("request_digest") and e.get("branch") == last.get("branch")]
    return same[-MAX_ROUNDS:]


def _ids(e: dict) -> set[str]:
    return {str(i) for i in (e.get("findings") or [])}


def _state(e: dict, key: str) -> str | None:
    for l in e.get("lines") or []:
        if isinstance(l, dict) and l.get("key") == key:
            return l.get("state")
    return None


def converged(entries: list[dict]) -> bool:
    """The newest round has none of the finding ids of the round before it or of the first round, the owner's regular use did not break, and
    nothing at or above the policy severity is left (its verdict is CLEAR). A single round never converges: nothing was fixed and checked again."""
    r = rounds(entries)
    if len(r) < 2:
        return False
    last = r[-1]
    return last.get("overall") == "CLEAR" and not (_ids(last) & (_ids(r[-2]) | _ids(r[0]))) and _state(last, "regular_use") != "FAIL"


def stop_reason(entries: list[dict]) -> str | None:
    """One honest line when the loop should stop for a person: the same id in each of the last three rounds."""
    r = rounds(entries)
    if len(r) < STOP_AFTER:
        return None
    stuck = [i for i in sorted(_ids(r[-1])) if all(i in _ids(e) for e in r[-STOP_AFTER:])]
    return f"{stuck[0]} still reproduces after {STOP_AFTER} fixes: a person needs to look." if stuck else None


def last_seconds(entries: list[dict]) -> dict[str, float]:
    """Seconds each lane took in the newest round, for the plan's time estimate. {} when there is no history."""
    rows = [e for e in entries if isinstance(e, dict)]
    lanes = rows[-1].get("lanes") if rows else None
    out: dict[str, float] = {}
    if isinstance(lanes, dict):
        for k, v in lanes.items():
            if isinstance(v, (int, float)) and not isinstance(v, bool) and v >= 0:
                out[str(k)] = float(v)
    return out
