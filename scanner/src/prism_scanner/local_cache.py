"""Recordings kept on disk by the local command: one file per attack in .prism/cache, named by the attack file's content hash."""
from __future__ import annotations

import hashlib
import json
import os
import re
import tempfile
from pathlib import Path
from urllib.parse import urlparse

from prism_scanner.engines.common import holds_secret
from prism_scanner.engines.e2e import MAX_CACHE_BYTES, MAX_CACHE_FILES
from prism_scanner.pr import read_small

FOLDER = ".prism"
HASH = re.compile(r"[0-9a-f]{64}")
NAME = re.compile(r"[^/\\]{1,200}\.json")
MAX_FILE = MAX_CACHE_FILES * MAX_CACHE_BYTES * 2  # JSON escaping can double the size


def key(content_hash: str, url: str, username: str) -> str:
    """The name a recording is kept under: the attack, the address it was recorded on and account A, all hashed together, so a recording
    made for one app or one account is never replayed on another and no address or user name appears in a file name."""
    u = urlparse(url)
    origin = f"{u.scheme}://{(u.hostname or '').lower()}:{u.port or ''}"
    return hashlib.sha256(f"v2\n{content_hash}\n{origin}\n{username}".encode("utf-8")).hexdigest()


def _plain_dir(p: Path) -> bool:
    return not p.is_symlink() and (not p.exists() or p.is_dir())


def prepare(repo: Path) -> str | None:
    """Makes .prism/ (kept out of git by its own .gitignore holding *) and .prism/cache/. None when ready, else the plain problem."""
    root, cache = repo / FOLDER, repo / FOLDER / "cache"
    ignore = root / ".gitignore"
    try:
        if not _plain_dir(root):
            return f"{FOLDER} is not a plain folder, so Prism will not write into it. Move it away and run again."
        root.mkdir(exist_ok=True)
        if ignore.is_symlink():
            return f"{FOLDER}/.gitignore is a link, so Prism will not use it. Replace it with a file holding a line with only *."
        if not ignore.exists():
            with open(ignore, "x", encoding="utf-8") as fh:
                fh.write("*\n")
        elif "*" not in [line.strip() for line in (read_small(ignore, 4_000) or "").splitlines()]:
            return f"{FOLDER}/.gitignore must hold a line with only * so recordings and settings in {FOLDER} are never committed."
        if not _plain_dir(cache):
            return f"{FOLDER}/cache is not a plain folder, so Prism will not write into it. Move it away and run again."
        cache.mkdir(exist_ok=True)
    except OSError as e:
        return f"Prism could not write to {FOLDER} ({e.strerror or 'unknown error'})."
    return None


def load(repo: Path, content_hash: str) -> dict | None:
    """The saved recording for this exact attack, or None when there is none or it cannot be trusted (the attack then records again)."""
    if not HASH.fullmatch(content_hash or ""):
        return None
    text = read_small(repo / FOLDER / "cache" / f"{content_hash}.json", MAX_FILE)
    if text is None:
        return None
    try:
        data = json.loads(text)
    except ValueError:
        return None
    files = data.get("files") if isinstance(data, dict) else None
    if not isinstance(files, dict) or not files or len(files) > MAX_CACHE_FILES or data.get("content_hash") != content_hash:
        return None
    if not all(isinstance(k, str) and NAME.fullmatch(k) and isinstance(v, str) and len(v.encode("utf-8")) <= MAX_CACHE_BYTES
               for k, v in files.items()):
        return None
    return {"files": files}


def save(repo: Path, content_hash: str, recording: dict, forbidden: list[str]) -> bool:
    """Writes the recording in one step. Leaves out any file that holds a password, key or header value. True when written."""
    if not HASH.fullmatch(content_hash or ""):
        return False
    hide = [f for f in forbidden if f]
    files = {k: v for k, v in (recording.get("files") or {}).items()
             if isinstance(k, str) and NAME.fullmatch(k) and isinstance(v, str) and not holds_secret(v, hide)}
    if not files:
        return False
    cache = repo / FOLDER / "cache"
    body = json.dumps({"version": 1, "content_hash": content_hash, "files": files, "routes": list(recording.get("routes") or [])})
    tmp = None
    try:
        fd, tmp = tempfile.mkstemp(dir=cache, prefix=".tmp-", suffix=".json")
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            fh.write(body)
        os.replace(tmp, cache / f"{content_hash}.json")
        return True
    except OSError:
        if tmp:
            Path(tmp).unlink(missing_ok=True)
        return False
