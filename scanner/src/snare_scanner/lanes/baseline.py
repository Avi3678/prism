"""Each account's last answers per page, so the crawl's regular-use controls compare before and after a change across runs. Kept in
.snare/baseline/ (git-ignored with the rest of .snare), one file per address and account. It holds only each page's address, status and
JSON key shape: never a body, a value, a password or a header. A page that broke in this run keeps its earlier entry, so a break is reported
on every run until it is fixed and is never absorbed."""
from __future__ import annotations

import hashlib
import json
import os
import tempfile
from pathlib import Path
from urllib.parse import urlparse

from snare_scanner.engines.access import _shape
from snare_scanner.lanes.shape import origin
from snare_scanner.pr import read_small

MAX_PAGES = 120
MAX_SHAPE = 200
MAX_BYTES = 1_000_000


def key(url: str, label: str, username: str) -> str:
    return hashlib.sha256(f"v1\n{origin(url)}\n{label}\n{username}".encode("utf-8")).hexdigest()


def _folder(repo: Path) -> Path:
    return repo / ".snare" / "baseline"


def load(repo: Path, url: str, label: str, username: str) -> list[dict]:
    text = read_small(_folder(repo) / f"{key(url, label, username)}.json", MAX_BYTES)
    if text is None:
        return []
    try:
        data = json.loads(text)
    except ValueError:
        return []
    pages = data.get("pages") if isinstance(data, dict) and data.get("version") == 1 else None
    if not isinstance(pages, dict):
        return []
    out = []
    for u, v in list(pages.items())[:MAX_PAGES]:
        if (isinstance(u, str) and isinstance(v, dict) and type(v.get("status")) is int and isinstance(v.get("shape"), list)
                and all(isinstance(x, str) for x in v["shape"])):
            out.append({"url": u, "status": v["status"], "shape": v["shape"][:MAX_SHAPE]})
        else:
            return []  # one bad entry means the file cannot be trusted
    return out


def save(repo: Path, url: str, label: str, username: str, now_rows: list[dict], broken_paths: set[str], previous: list[dict]) -> bool:
    """Writes this run's answers in one step. A page whose path is in broken_paths keeps its previous entry. True when written."""
    root, folder = repo / ".snare", _folder(repo)
    if root.is_symlink() or not root.is_dir() or folder.is_symlink() or (folder.exists() and not folder.is_dir()):
        return False
    prev = {r["url"]: r for r in previous}
    pages: dict[str, dict] = {}
    for r in now_rows:
        if int(r.get("status") or 0) == 0:
            continue  # no answer is not an answer
        u = r["url"]
        if (urlparse(u).path or u) in broken_paths and u in prev:
            pages[u] = {"status": prev[u]["status"], "shape": list(prev[u].get("shape") or [])}
        else:
            pages[u] = {"status": int(r["status"]), "shape": sorted(_shape(r.get("body") or ""))[:MAX_SHAPE]}
    for u, r in prev.items():
        pages.setdefault(u, {"status": r["status"], "shape": list(r.get("shape") or [])})  # a page not reached this run keeps its entry
    body = json.dumps({"version": 1, "pages": dict(list(pages.items())[:MAX_PAGES])})
    tmp = None
    try:
        folder.mkdir(exist_ok=True)
        fd, tmp = tempfile.mkstemp(dir=folder, prefix=".tmp-", suffix=".json")
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            fh.write(body)
        os.replace(tmp, folder / f"{key(url, label, username)}.json")
        return True
    except OSError:
        if tmp:
            Path(tmp).unlink(missing_ok=True)
        return False
