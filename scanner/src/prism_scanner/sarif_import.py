"""prism suspects import (early): results from Semgrep, CodeQL, Opengrep or any SARIF 2.1.0 tool become suspects in .prism/suspects.json.

A SARIF result is a tool's say-so, never Prism's proof: each one is stored "reported by <tool>, not proven" and, like every open suspect, keeps
a run from CLEAR (suspects.py). The file is untrusted input. It is read, never run: nothing in it is fetched, opened or executed, and a path
in it is only text. Limits: the file must sit inside the repository and be a plain file (no link), at most 5 MB, 20 runs and 2000 results;
every text is masked and cut short; a path that points outside the repository or at a secret file is dropped (the suspect is kept, without
the file); at most 100 suspects are kept in all (the same cap as the agent's tool), and results over that are counted in one extra open
suspect so they are never silently lost. A file that is not valid SARIF 2.1.0 is refused with the reason, and nothing is written."""
from __future__ import annotations

import hashlib
import json
import os
import re
import stat
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import unquote

from prism_scanner import suspects
from prism_scanner.engines.common import scrub

MAX_BYTES = 5_000_000
MAX_RUNS = 20
MAX_RESULTS = 2000
MAX_SUSPECTS = 100
MAX_FILES = 20
EXTENSIONS = (".sarif", ".sarif.json")
SOURCE = "sarif"

_CONTROL = re.compile(r"[\x00-\x1f\x7f]")
_SECRETS = [
    re.compile(r"\b(?:sk|pk|rk)[-_](?:live|test|proj|ant)?[-_]?[A-Za-z0-9_-]{16,}"),
    re.compile(r"\b(?:AKIA|ASIA)[A-Z0-9]{16}\b"),
    re.compile(r"\bgh[pousr]_[A-Za-z0-9]{20,}"),
    re.compile(r"\bxox[abprs]-[A-Za-z0-9-]{10,}"),
    re.compile(r"\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}"),
    re.compile(r"\b(?:Bearer|Basic)\s+[A-Za-z0-9._~+/=-]{12,}", re.I),
    re.compile(r"\b[A-Fa-f0-9]{40,}\b"),
]
_ASSIGN = re.compile(r"\b((?:[A-Za-z0-9_]*(?:secret|token|password|passwd|pwd|api[_-]?key|apikey|credential|private[_-]?key)[A-Za-z0-9_]*)\s*[:=]\s*)[\"']?[^\s\"',;]{4,}", re.I)
_SECRET_FILE = re.compile(r"(^|/)\.env(\.|$)|\.(pem|key|p12|pfx|keystore)$|(^|/)id_(rsa|ed25519|ecdsa)", re.I)
_SENSITIVE = re.compile(_SECRET_FILE.pattern + r"|(^|/)\.prism/", re.I)  # a path named inside a report may not point into Prism's own folder either


class Refused(Exception):
    """The file cannot be used; the message is the plain reason."""


def _mask(text, limit: int) -> str:
    s = _CONTROL.sub(" ", str(text if text is not None else ""))
    s = " ".join(s.split())
    s = _ASSIGN.sub(lambda m: f"{m.group(1)}****", s)
    for rx in _SECRETS:
        s = rx.sub("****", s)
    return scrub(s, limit)


def _inside(repo: Path, path: Path) -> Path:
    """The real path of a plain file inside the repository, or Refused. A link anywhere on the way is refused."""
    root = repo.resolve()
    try:
        real = path.resolve(strict=True)
    except OSError:
        raise Refused("it does not exist or cannot be read")
    if root != real and root not in real.parents:
        raise Refused("it is outside the repository. Save the SARIF file inside the repository (for example .prism/sarif/) and import it from there")
    walk = root
    for part in real.relative_to(root).parts:
        walk = walk / part
        if walk.is_symlink():
            raise Refused("it is, or sits behind, a link")
    try:
        given = Path(os.path.abspath(path)).relative_to(Path(os.path.abspath(repo)))
    except ValueError:
        given = None
    if given is not None:
        walk = Path(os.path.abspath(repo))
        for part in given.parts:
            walk = walk / part
            if walk.is_symlink():
                raise Refused("it is, or sits behind, a link")
    return real


def _read(repo: Path, path: Path) -> object:
    real = _inside(repo, path)
    if _SECRET_FILE.search(real.relative_to(repo.resolve()).as_posix()):
        raise Refused("it looks like a secret file")
    if not real.name.lower().endswith(EXTENSIONS):
        raise Refused("it is not named *.sarif or *.sarif.json")
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
    try:
        fd = os.open(real, flags)
    except OSError:
        raise Refused("it cannot be opened")
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise Refused("it is not a plain file")
        if st.st_size > MAX_BYTES:
            raise Refused(f"it is larger than {MAX_BYTES // 1_000_000} MB")
        with os.fdopen(fd, "rb", closefd=False) as fh:
            raw = fh.read(MAX_BYTES + 1)
    finally:
        os.close(fd)
    if len(raw) > MAX_BYTES:
        raise Refused(f"it is larger than {MAX_BYTES // 1_000_000} MB")
    try:
        return json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, ValueError, RecursionError):
        raise Refused("it is not valid JSON")


def _location(repo: Path, uri) -> str | None:
    """A repository-relative path from a SARIF artifact uri, or None when it names nothing safe."""
    if not isinstance(uri, str) or not uri or len(uri) > 400:
        return None
    u = unquote(uri)
    if u.lower().startswith("file://"):
        u = u[7:]
        if u.startswith("/"):
            try:
                u = Path(u).resolve().relative_to(repo.resolve()).as_posix()
            except (ValueError, OSError):
                return None
    if "://" in u or ":" in u.split("/")[0] or u.startswith(("/", "\\", "~")) or "\\" in u or _CONTROL.search(u):
        return None
    parts = u.split("/")
    if any(p == ".." for p in parts):
        return None
    u = "/".join(p for p in parts if p not in ("", "."))
    if not u or _SENSITIVE.search(u) or len(u) > 120:
        return None
    return u


def _text(node) -> str:
    if isinstance(node, dict):
        for k in ("text", "markdown"):
            if isinstance(node.get(k), str) and node[k].strip():
                return node[k]
    return ""


def _validate(doc) -> list[dict]:
    if not isinstance(doc, dict) or doc.get("version") != "2.1.0":
        raise Refused('it is not SARIF 2.1.0 (the top level must hold "version": "2.1.0")')
    runs = doc.get("runs")
    if not isinstance(runs, list):
        raise Refused('it has no "runs" list')
    if len(runs) > MAX_RUNS:
        raise Refused(f"it has more than {MAX_RUNS} runs")
    total = 0
    for run in runs:
        if not isinstance(run, dict) or not isinstance(((run.get("tool") or {}).get("driver") if isinstance(run.get("tool"), dict) else None), dict):
            raise Refused('a run has no "tool.driver"')
        results = run.get("results", [])
        if not isinstance(results, list) or not all(isinstance(r, dict) for r in results):
            raise Refused('a run\'s "results" is not a list of objects')
        total += len(results)
    if total > MAX_RESULTS:
        raise Refused(f"it holds {total} results, more than the {MAX_RESULTS} Prism will take. Narrow the scan, or import one rule set at a time")
    return runs


def _from_results(repo: Path, runs: list[dict], filename: str) -> tuple[list[dict], dict]:
    out: list[dict] = []
    stats = {"suppressed": 0, "not_failures": 0, "path_dropped": 0}
    now = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    for run in runs:
        driver = run["tool"]["driver"]
        tool = _mask(driver.get("name") or "a SARIF tool", 40) or "a SARIF tool"
        version = _mask(driver.get("version") or driver.get("semanticVersion") or "", 30)
        for r in run.get("results", []):
            if r.get("suppressions"):
                stats["suppressed"] += 1
                continue
            if r.get("kind", "fail") != "fail" or r.get("level") == "none":
                stats["not_failures"] += 1
                continue
            rule = r.get("ruleId")
            if not isinstance(rule, str):
                nested = r.get("rule")
                rule = nested.get("id") if isinstance(nested, dict) else ""
            rule = _mask(rule if isinstance(rule, str) else "", 80)
            message = _mask(_text(r.get("message")) or "no message given", 300)
            file, line = "", None
            locs = r.get("locations")
            phys = locs[0].get("physicalLocation") if isinstance(locs, list) and locs and isinstance(locs[0], dict) else None
            if isinstance(phys, dict):
                art = phys.get("artifactLocation")
                uri = art.get("uri") if isinstance(art, dict) else None
                f = _location(repo, uri)
                if f:
                    file = f
                elif uri:
                    stats["path_dropped"] += 1
                region = phys.get("region")
                n = region.get("startLine") if isinstance(region, dict) else None
                if file and isinstance(n, int) and not isinstance(n, bool) and 1 <= n <= 1_000_000:
                    line = n
            reason = f"{rule}: {message}" if rule else message
            reason = reason[:300]
            sid = "s-" + hashlib.sha256("|".join([SOURCE, tool, rule, file, str(line or ""), message]).encode()).hexdigest()[:7]
            out.append({"id": sid, "route": "", "method": "", "who": f"reported by {tool}", "reason": reason, "file": file, "line": line,
                        "status": "open", "resolution": "", "label": f"reported by {tool}, not proven", "createdAt": now,
                        "source": {"kind": SOURCE, "tool": tool, "version": version, "rule": rule, "file": _mask(filename, 80)}})
    return out, stats


def import_file(repo: Path, path: Path) -> tuple[str, int]:
    """(message, exit code): 0 imported (or nothing new), 2 refused. Nothing is written when the file is refused."""
    shown = _mask(path.name, 80)
    try:
        runs = _validate(_read(repo, path))
        found, stats = _from_results(repo, runs, path.name)
    except Refused as e:
        return f"Prism did not import {shown}: {e}.", 2
    items, problem = suspects.read(repo)
    if problem:
        return f"Prism did not import {shown}: {suspects.FILE.as_posix()} could not be read ({problem}). Fix or move that file first.", 2
    have = {i.get("id") for i in items}
    added, dup, over = [], 0, 0
    for s in found:
        if s["id"] in have:
            dup += 1
            continue
        if len(items) + len(added) >= MAX_SUSPECTS - 1:
            over += 1
            continue
        have.add(s["id"])
        added.append(s)
    if over:
        tool = found[0]["source"]["tool"] if found else "a SARIF tool"
        note = f"{over} more result{'s' if over != 1 else ''} in {shown} were not imported because Prism keeps at most {MAX_SUSPECTS} suspects. Resolve some, or narrow the scan, then import again"
        sid = "s-" + hashlib.sha256(f"{SOURCE}|over|{shown}".encode()).hexdigest()[:7]
        if sid not in have:
            added.append({"id": sid, "route": "", "method": "", "who": f"reported by {tool}", "reason": note[:300], "file": "", "line": None,
                          "status": "open", "resolution": "", "label": f"reported by {tool}, not proven", "createdAt": found[0]["createdAt"],
                          "source": {"kind": SOURCE, "tool": tool, "version": "", "rule": "", "file": shown}})
    if added:
        bad = suspects.write(repo, items + added)
        if bad:
            return f"Prism did not import {shown}: {bad}.", 2
    skipped = [f"{n} {w}" for n, w in ((stats["suppressed"], "suppressed by the tool itself"), (stats["not_failures"], "not failures (passes or notes)"),
                                       (stats["path_dropped"], "had a path outside the repository or at a secret file, kept without a file")) if n]
    msg = (f"Imported {len(added) - (1 if over else 0)} suspect{'s' if len(added) - (1 if over else 0) != 1 else ''} from {shown}, "
           f"each labelled reported by the tool, not proven. {dup} already recorded.")
    if over:
        msg += f" {over} over the cap were counted in one extra open suspect."
    if skipped:
        msg += " Not imported or changed: " + "; ".join(skipped) + "."
    msg += " Each open suspect keeps the run from CLEAR until Prism proves it or you resolve it with a reason."
    return msg, 0


def import_folder(repo: Path, folder: str) -> list[str]:
    """Imports every SARIF file directly inside a configured folder (the same checks as one file). Returns one plain problem per refusal,
    which the run reports as NOT CHECKED; [] when all were read (or the folder is empty)."""
    if not isinstance(folder, str) or not folder.strip() or Path(folder).is_absolute() or ".." in Path(folder).parts:
        return [f"The SARIF folder {_mask(folder, 60)!r} must be a relative path inside the repository."]
    base = repo / folder
    if not base.exists():
        return []
    try:
        _inside(repo, base)
        names = sorted(n for n in os.listdir(base) if n.lower().endswith(EXTENSIONS) and not n.startswith("."))
    except (Refused, OSError):
        return [f"The SARIF folder {_mask(folder, 60)!r} is not a plain folder inside the repository, so no SARIF file was read."]
    problems = []
    if len(names) > MAX_FILES:
        problems.append(f"The SARIF folder holds {len(names)} files; Prism read only the first {MAX_FILES}.")
        names = names[:MAX_FILES]
    for n in names:
        msg, code = import_file(repo, base / n)
        if code != 0:
            problems.append(msg)
    return problems
