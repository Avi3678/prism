"""The last run's findings, so snare rerun <id> can check one again. Kept in .snare/runs/latest.json (git-ignored with the rest of .snare).
Holds ids, lanes, titles, fingerprints and attack file paths; for a pentesting engine or Schemathesis finding Snare replayed, the path it replayed; and,
for a finding snare exploit save can turn into a test, its candidate (a class, a path, who got through and which check). Never a query
string, evidence, a request body, a password or a header value."""
from __future__ import annotations

import json
import os
import re
import tempfile
from pathlib import Path

from snare_scanner.engines.common import holds_secret
from snare_scanner.lanes.shape import ID, LaneFinding
from snare_scanner.pr import read_small

REPLAYED = {"pentest": "the pentesting engine", "api": "Schemathesis"}  # lanes whose observed findings rerun by replaying one request
MAX_BYTES, MAX_FINDINGS = 2_000_000, 2_000
ATTACK = re.compile(r"attacks/[a-z0-9][a-z0-9-]{0,62}\.md")
REPLAY = re.compile(r"/[^\s?#]{0,199}")
NO_LOG = "No finding {fid} in the last run (.snare/runs/latest.json). Run snare attack, then use an id it prints under a finding."


def _folder(repo: Path) -> Path:
    return repo / ".snare" / "runs"


def save(repo: Path, url: str, findings: list[LaneFinding], secrets: list[str], request: str = "", plan_id: str = "") -> bool:
    """request and plan_id (from snare check) are kept beside the findings so snare recheck files its round under the same request."""
    root, folder = repo / ".snare", _folder(repo)
    if root.is_symlink() or not root.is_dir() or folder.is_symlink() or (folder.exists() and not folder.is_dir()):
        return False
    rows = []
    for f in findings[:MAX_FINDINGS]:
        row = {"id": f.id, "lane": f.lane, "fingerprint": f.fingerprint, "title": f.title[:200], "attack_file": f.attack_file}
        by_exploit = bool(f.candidate) and f.candidate.get("replay_with") == "exploit"  # rerun by that request, not by the access check
        if f.lane in REPLAYED and f.confirmed == "observed" and f.target.startswith("GET /") and not by_exploit:
            row["replay"] = f.target[4:].split(" ", 1)[0]  # the path snare rerun replays as accounts A and B
        if f.candidate:
            row["candidate"] = f.candidate  # the holds_secret check below covers it too
        rows.append(row)
    meta = {"request": request.strip()[:300], "plan_id": plan_id[:16]} if (request or plan_id) else {}
    body = json.dumps({"version": 1, "url": url, **meta, "findings": rows})
    if holds_secret(body, secrets):
        return False  # titles are already masked; this is the second lock
    tmp = None
    try:
        folder.mkdir(exist_ok=True)
        fd, tmp = tempfile.mkstemp(dir=folder, prefix=".tmp-", suffix=".json")
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            fh.write(body)
        os.replace(tmp, folder / "latest.json")
        return True
    except OSError:
        if tmp:
            Path(tmp).unlink(missing_ok=True)
        return False


def read_meta(repo: Path) -> dict | None:
    """{url, request, plan_id} of the last run, or None when there is no readable log."""
    text = read_small(_folder(repo) / "latest.json", MAX_BYTES)
    try:
        data = json.loads(text) if text is not None else None
    except ValueError:
        return None
    if not isinstance(data, dict) or data.get("version") != 1 or not isinstance(data.get("url"), str):
        return None
    return {"url": data["url"], "request": data["request"] if isinstance(data.get("request"), str) else "",
            "plan_id": data["plan_id"] if isinstance(data.get("plan_id"), str) else ""}


def find(repo: Path, fid: str, lanes) -> tuple[dict | None, str | None]:
    if not ID.fullmatch(fid or ""):
        return None, "That is not a finding id. Ids look like f-1a2b3c4; snare attack prints one under each finding."
    text = read_small(_folder(repo) / "latest.json", MAX_BYTES)
    try:
        data = json.loads(text) if text is not None else None
    except ValueError:
        data = None
    if not isinstance(data, dict) or data.get("version") != 1 or not isinstance(data.get("url"), str) or not isinstance(data.get("findings"), list):
        return None, NO_LOG.format(fid=fid)
    entry = next((e for e in data["findings"] if isinstance(e, dict) and e.get("id") == fid), None)
    if entry is None:
        return None, NO_LOG.format(fid=fid)
    attack, replay = entry.get("attack_file"), entry.get("replay")
    if (entry.get("lane") not in list(lanes) or not isinstance(entry.get("fingerprint"), str) or (attack is not None and not (isinstance(attack, str) and ATTACK.fullmatch(attack)))
            or (replay is not None and not (isinstance(replay, str) and REPLAY.fullmatch(replay)))):
        return None, "The entry for this id in .snare/runs/latest.json is not one Snare wrote. Run snare attack again."
    return {**entry, "url": data["url"], "title": str(entry.get("title") or "")[:200]}, None
