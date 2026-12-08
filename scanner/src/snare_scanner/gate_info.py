"""What the buyer-facing report and the PR comment add: the locks in security-tests/ and the route matrix in report.json (key `matrix`).
Pure reads, no network. The matrix shape is the contract with the finder (B3):
  matrix: {routes: [{method, path, source: code|crawl|openapi|noir, roles: {signed_out|A|B|member|admin: allowed|denied|not_checked}, finding: id|null}],
           public: [path patterns], public_changed: [path patterns added in this change]}
Anything that does not fit the shape is left out, never guessed."""
from __future__ import annotations

import fnmatch
import os
from pathlib import Path

LOCK_DIR = "security-tests"
LOCK_SUFFIX = ".e2e.ts"
MAX_LOCKS = 200
ROLES = ("signed_out", "A", "B", "member", "admin")
STATES = ("allowed", "denied", "not_checked")
MAX_ROUTES = 300
MAX_PATTERNS = 100


def read_locks(repo: Path) -> dict:
    """{"count": n, "names": [...]} for the files security-tests/*.e2e.ts (a link is not counted). Missing folder: count 0."""
    folder = repo / LOCK_DIR
    if folder.is_symlink() or not folder.is_dir():
        return {"count": 0, "names": []}
    try:
        names = sorted(n[: -len(LOCK_SUFFIX)] for n in os.listdir(folder)
                       if n.endswith(LOCK_SUFFIX) and not n.startswith(".") and (folder / n).is_file() and not (folder / n).is_symlink())
    except OSError:
        return {"count": 0, "names": []}
    return {"count": len(names), "names": [n[:80] for n in names[:MAX_LOCKS]]}


def _str(x, limit=200) -> str:
    return " ".join(str(x if x is not None else "").split())[:limit]


def _patterns(x) -> list[str]:
    return [_str(p) for p in x[:MAX_PATTERNS] if isinstance(p, str) and p.strip()] if isinstance(x, list) else []


def is_public(path: str, patterns: list[str]) -> bool:
    return any(fnmatch.fnmatchcase(path, p) or path == p.rstrip("*").rstrip("/") for p in patterns)


def matrix(data: dict) -> dict | None:
    """The matrix of a report, cleaned: {"routes": [...], "public": [...], "public_changed": [...], "flagged": n, "extra": n}, or None when
    the report has none. A row is flagged when the finder attached a finding to it (a lower role was allowed) or when a signed-out request
    was allowed on a route that is not in the public list."""
    m = data.get("matrix") if isinstance(data, dict) else None
    if not isinstance(m, dict) or not isinstance(m.get("routes"), list):
        return None
    public, changed = _patterns(m.get("public")), _patterns(m.get("public_changed"))
    rows = []
    for r in m["routes"]:
        if not isinstance(r, dict) or not isinstance(r.get("path"), str):
            continue
        roles = r.get("roles") if isinstance(r.get("roles"), dict) else {}
        clean = {k: roles[k] for k in ROLES if roles.get(k) in STATES}
        finding = _str(r.get("finding"), 20) or None if isinstance(r.get("finding"), str) else None
        path = _str(r["path"])
        flagged = bool(finding) or (clean.get("signed_out") == "allowed" and not is_public(path, public))
        rows.append({"method": _str(r.get("method"), 10).upper(), "path": path, "source": _str(r.get("source"), 10), "roles": clean,
                     "finding": finding, "flagged": flagged})
    rows.sort(key=lambda x: (not x["flagged"], x["path"], x["method"]))
    return {"routes": rows[:MAX_ROUTES], "extra": max(0, len(rows) - MAX_ROUTES), "flagged": sum(1 for x in rows if x["flagged"]),
            "total": len(rows), "public": public, "public_changed": changed}
