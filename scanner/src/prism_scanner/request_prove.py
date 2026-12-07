"""prism request prove (early): Prism decides proven or not by its own rules, with no model, from a suspect and one candidate request.

A READ uses the ownership rules the saved exploits already use (exploit_replay + lanes/ownership): a record is called account A's only when
account A's own list page shows it for A and not for B or a signed-out visitor, and "proven" means a role that should not got that record's
data. A WRITE uses the write-effect rule: a baseline read as an authorised role, one marked write as the weaker role, a read back as the
authorised role; proven ONLY if the marker is there afterwards and was not there before. If the write is refused, the same marked write as
the authorised role must show up in the same read-back, or the read-back could not have seen a write and the answer is NOT CHECKED. Anything
that cannot be completed is NOT CHECKED with the plain reason, never a pass. Nothing is deleted: the records Prism made are named, and the
person removes them. A proven write can be kept as .prism/proofs/<name>.json and replayed with no model."""
from __future__ import annotations

import json
import os
import re
from datetime import datetime, timezone
from pathlib import Path
from typing import Callable, Mapping

from prism_scanner import crowd_session, exploit_cli, exploit_files, exploit_replay, suspects
from prism_scanner.exploit_files import NAME, path_problem
from prism_scanner.request_tool import (MAX_BODY, PLACEHOLDER, ROLES, Config, Refused, Requester, default_resolve, load, masked,
                                        randomness)

PROOFS = ".prism/proofs"
CANDIDATE_KEYS = {"read": ("kind", "as", "path", "list_path", "list_link", "list_json"),
                  "write": ("kind", "as", "method", "path", "json", "read_back")}
WRITE_METHODS = ("POST", "PUT", "PATCH")
CLEANUP = ("Prism deleted nothing. {made} Remove those records yourself or reset your test data; Prism never deletes a record it did not "
           "make, and it makes no clean-up request of its own yet.")
SESSION_RANK = {"signed_out": 0, "A": 1, "B": 1, "member": 1, "admin": 2}


def _answer(state: str, reason: str, **more) -> dict:
    return {"state": state, "reason": reason, **more}


def _not_checked(reason: str, **more) -> dict:
    return _answer("not_checked", reason, **more)


def validate(candidate) -> str | None:
    """Why this candidate is not a request Prism can use, or None. The agent supplies it; nothing in it can widen a limit."""
    if not isinstance(candidate, dict) or candidate.get("kind") not in CANDIDATE_KEYS:
        return "candidate must be an object with kind read or write."
    kind = candidate["kind"]
    extra = [k for k in candidate if k not in CANDIDATE_KEYS[kind]]
    if extra:
        return f"candidate has a key Prism does not use: {re.sub(r'[^A-Za-z0-9_]', '?', str(extra[0]))[:30]}. Known keys: {', '.join(CANDIDATE_KEYS[kind])}."

    def role(v, name, allowed):
        return None if v in allowed else f"{name} must be one of {', '.join(allowed)}."

    def path(v, name):
        problem = path_problem(v.replace(PLACEHOLDER, "x") if isinstance(v, str) else v)
        return f"{name} {problem}." if problem else None

    if kind == "read":
        return (role(candidate.get("as"), "as", ("B", "signed_out")) or path(candidate.get("path"), "path") or path(candidate.get("list_path"), "list_path")
                or (None if (candidate.get("list_link") is None) != (candidate.get("list_json") is None) else "give exactly one of list_link and list_json."))
    rb = candidate.get("read_back")
    if not isinstance(rb, dict) or set(rb) - {"as", "path"}:
        return "read_back must be an object with as and path: how Prism looks, as an authorised role, for the record the write made."
    body = candidate.get("json")
    if not isinstance(body, (dict, list)) or len(json.dumps(body)) > MAX_BODY:
        return f"json must be an object of at most {MAX_BODY} bytes with {PLACEHOLDER} in at least one text value."
    if candidate.get("method") not in WRITE_METHODS:
        return f"method must be one of {', '.join(WRITE_METHODS)}. Prism does not prove a DELETE: it would need a record Prism made first."
    weak, good = candidate.get("as"), rb.get("as")
    return (role(weak, "as", tuple(ROLES)) or role(good, "read_back.as", tuple(r for r in ROLES if r != "signed_out"))
            or (f"as and read_back.as must be different roles." if weak == good else None)
            or (f"{weak} is not weaker than {good}: as must be the role that should NOT be allowed to write."
                if SESSION_RANK[weak] > SESSION_RANK[good] else None)
            or path(candidate.get("path"), "path") or path(rb.get("path"), "read_back.path"))


# -- reads: the saved exploits' own ownership rules ------------------------------------------------------------------------------------

def prove_read(repo: Path, config: Config, candidate: dict, client_factory) -> dict:
    who = {"B": "B", "signed_out": "signed-out"}[candidate["as"]]
    try:
        data, default = exploit_cli.build({"class": "access-read", "path": candidate["path"], "as": who, "method": "GET"}, "request", None)
    except exploit_cli._No:
        return _not_checked("path must be one record's address, like /api/invoices/4821 (no query string or braces).")
    names = list(data["vars"])
    if not names:
        return _not_checked("The path names no record (an id), so Prism cannot show that what comes back is account A's own. It is not called proven.")
    var = names[0]
    capture = {"as": "A", "path": candidate["list_path"]}
    if candidate.get("list_link") is not None:
        capture["link"] = str(candidate["list_link"]).replace("{id}", "{" + var + "}")
    else:
        capture["json"] = candidate["list_json"]
    data["vars"][var]["capture"] = capture
    data["name"] = "request-read"
    parsed = exploit_files.parse(f"{exploit_files.DIR}/request-read.json", json.dumps(data))
    if isinstance(parsed, exploit_files.ExploitError):
        return _not_checked(masked(parsed.message, config.secrets, 300))
    options = {"client_factory": client_factory} if client_factory is not None else {}
    replay = exploit_replay.Replay(config.url, config.accounts_orig, config.headers, config.scope, config.secrets, env={}, sleep=lambda s: None, **options)
    result = replay.run(parsed)
    reason = masked(result.reason, config.secrets, 300)
    if result.state == "works":
        return _answer("proven", reason, requests=result.requests, status=result.status, fields=list(result.fields)[:20])
    if result.state == "blocked":
        return _answer("not_proven", reason, requests=result.requests)
    return _not_checked(reason, requests=result.requests)


# -- writes: the write-effect rule -----------------------------------------------------------------------------------------------------

def _unreal(a: dict) -> str | None:
    s = a["status"]
    if s == 0:
        return "got no answer"
    if s in (408, 429) or s >= 500:
        return f"answered {s}, which is not a real answer to the question"
    if a["truncated"]:
        return "answered with more than Prism reads, so part of it was not checked"
    return None


def prove_write(req: Requester, candidate: dict) -> dict:
    weak, method, path, body = candidate["as"], candidate["method"], candidate["path"], candidate["json"]
    good, look = candidate["read_back"]["as"], candidate["read_back"]["path"]
    m1, m2 = (f"prism-marker-{randomness.token_hex(4)}" for _ in range(2))
    keyed = PLACEHOLDER in look
    writes = 0
    made: list[str] = []

    def readback(marker: str) -> dict:
        return req.exchange(good, "GET", look, marker=marker if keyed else None)

    base = readback(m1)
    why = _unreal(base)
    if why or base["status"] in (401, 403) or (not keyed and not 200 <= base["status"] < 300) or (keyed and not (200 <= base["status"] < 300 or base["status"] == 404)):
        return _not_checked(f"The read before the write (as {good}, GET {look}) {why or f'answered {base['status']}'}, so Prism has no baseline to compare with.", writes_sent=0)
    if m1 in base["text"] or m2 in base["text"]:
        return _not_checked(f"The read before the write already shows the marker (GET {look} repeats what it is asked), so Prism could not tell its own write from an echo.", writes_sent=0)
    first = req.exchange(weak, method, path, body, marker=m1)
    writes += 1
    made.append(m1)
    after = readback(m1)
    why = _unreal(after)
    if why or not (200 <= after["status"] < 300 or (keyed and after["status"] == 404)):
        return _not_checked(f"The write as {weak} answered {first['status']}, but the read back (as {good}, GET {look}) {why or f'answered {after['status']}'}, so Prism cannot say if it took effect.",
                            writes_sent=writes, markers=made, cleanup=CLEANUP.format(made=f"If the write took effect, a record carries {m1}."))
    if 200 <= after["status"] < 300 and m1 in after["text"]:
        return _answer("proven", f"As {weak}, {method} {path} answered {first['status']}, and the marker it carried is now visible to {good} at {look} "
                       f"(it was not there before). {weak.replace('_', ' ')} could write here; whether that role should is your rule, and the route is the one to guard.",
                       status=first["status"], writes_sent=writes, markers=made, cleanup=CLEANUP.format(made=f"A record carrying {m1} was created by {weak}."))
    s = first["status"]
    if s not in (401, 403):
        shape = ("answered with success but no record with the marker shows up in the read back: the read back may not list what this route makes, or the app dropped it silently"
                 if 200 <= s < 300 else f"answered {s}, which does not say it was refused for lack of permission (a bad request looks the same)")
        return _not_checked(f"The write as {weak} {shape}. Prism does not call it blocked.", writes_sent=writes, markers=made,
                            cleanup=CLEANUP.format(made=f"Possibly a record carrying {m1}."))
    # Refused for real. Show the read back can see a write at all, with the same write by the authorised role.
    control = req.exchange(good, method, path, body, marker=m2)
    writes += 1
    made.append(m2)
    seen = readback(m2)
    if not 200 <= control["status"] < 300 or _unreal(seen) or m2 not in seen["text"]:
        return _not_checked(f"The write as {weak} was refused ({s}), but the same write as {good} did not show up in the read back "
                            f"(it answered {control['status']}), so Prism cannot show the read back would have seen {weak}'s write.", writes_sent=writes,
                            markers=made, cleanup=CLEANUP.format(made=f"Possibly a record carrying {m2}."))
    return _answer("not_proven", f"As {weak}, {method} {path} was refused ({s}) and nothing with its marker appeared; the same write as {good} did "
                   "appear in the read back, so the read back can see this kind of write.", status=s, writes_sent=writes, markers=made,
                   cleanup=CLEANUP.format(made=f"The control write by {good} created a record carrying {m2}."))


def prove(repo: Path, env: Mapping[str, str], url: str | None, candidate, *, suspect: str | None = None, session: str | None = None,
          resolve: Callable[[str], list[str]] = default_resolve, client_factory=None, allow_remote: bool = False) -> dict:
    """The verdict as a plain dict {state: proven | not_proven | not_checked, reason, ...}. A proof is recorded on the suspect only here."""
    problem = validate(candidate)
    if problem:
        return _not_checked(problem)
    try:
        config = load(repo, env, url, session=session, resolve=resolve, allow_remote=allow_remote)
        req = Requester(repo, config, client_factory=client_factory)
        if candidate["kind"] == "write":
            if not config.writes:
                return _not_checked(f"Writes are off, so a write cannot be proven. Only you can turn them on, for a test copy of your app: add "
                                    f"PRISM_REQUEST_WRITES=yes to .prism/local.env (your own untracked file). It stays suspected. Nothing was sent.")
            out = prove_write(req, candidate)
        else:
            from urllib.parse import urlparse
            if urlparse(config.url).hostname not in ("localhost", "127.0.0.1", "::1", "[::1]") and config.host_header:
                return _not_checked("A read proof opens pages by name, so use http://localhost:<port> or an IP address, not another name for this machine.")
            # a remote read proof goes through the same pinned, logged client as every other remote request
            out = prove_read(repo, config, candidate, req.client_factory if config.remote is not None else client_factory)
            n = out.get("requests", 0)
            if n:
                req._append({"t": datetime.now().strftime("%Y-%m-%dT%H:%M:%S"), "session": config.session, "role": "prove", "method": "GET",
                             "path": masked(candidate["path"], config.secrets, 200), "write": False, "sent": True, "status": out.get("status", 0), "n": n})
    except Refused as e:
        return _not_checked(str(e), writes_sent=0)
    out["kind"] = candidate["kind"]
    if config.notes:
        out["notes"] = config.notes
    if suspect and out["state"] == "proven":
        problem = suspects.mark_proven(repo, suspect, {"kind": candidate["kind"], "summary": out["reason"]})
        out["suspect"] = (f"{suspect} is now marked proven by Prism (still open until fixed and resolved)." if problem is None
                          else f"{suspect} was not marked: {problem}.")
    elif suspect:
        out["suspect"] = f"{suspect} stays suspected: Prism did not prove it."
    return out


# -- saving a proven write as a test, and replaying it ------------------------------------------------------------------------------

def _folder(repo: Path) -> Path:
    base = repo / ".prism"
    folder = base / "proofs"
    if base.is_symlink() or folder.is_symlink() or (folder.exists() and not folder.is_dir()):
        raise Refused(".prism or .prism/proofs is a link or not a folder, so nothing was saved.")
    return folder


def save(repo: Path, name: str, candidate: dict, result: dict, secrets: list[str], suspect: str | None) -> str | None:
    """Writes .prism/proofs/<name>.json for a PROVEN write only. None when written, else why not. Never overwrites."""
    if result.get("state") != "proven" or candidate.get("kind") != "write":
        return "Only a proven write is saved. Nothing was written."
    if not NAME.fullmatch(name or ""):
        return "name must be lower case letters, digits and dashes, up to 63 characters."
    data = {"prism_write_proof": 1, "name": name, "title": f"{candidate['as']} can {candidate['method']} {candidate['path']}"[:200],
            "suspect": suspect, "candidate": candidate,
            "proof": {"saved_at": datetime.now(timezone.utc).strftime("%Y-%m-%d"), "summary": masked(result["reason"], secrets, 300)}}
    text = json.dumps(data, indent=2)
    body = json.dumps(candidate)
    if masked(body, secrets, 100_000) != body or any(s and s in text for s in secrets):
        return "The candidate holds something that looks like a secret, so Prism did not write the file."
    try:
        folder = _folder(repo)
        folder.mkdir(parents=True, exist_ok=True)
        fd = os.open(folder / f"{name}.json", os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0), 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            fh.write(text + "\n")
    except FileExistsError:
        return f".prism/proofs/{name}.json already exists, so nothing was written (Prism never overwrites a proof). Choose another name."
    except (OSError, Refused) as e:
        return f"Prism could not write the file ({e if isinstance(e, Refused) else type(e).__name__})."
    return None


def load_proof(repo: Path, name: str) -> tuple[dict | None, str | None]:
    """(the candidate, None) from a saved proof, or (None, why it is refused). The file is read as plain JSON: nothing in it is run."""
    if not NAME.fullmatch(name or ""):
        return None, "name must be lower case letters, digits and dashes."
    path = repo / PROOFS / f"{name}.json"
    try:
        if (repo / ".prism").is_symlink() or (repo / PROOFS).is_symlink() or path.is_symlink() or not path.is_file() or path.stat().st_size > 20_000:
            return None, f"There is no plain proof file .prism/proofs/{name}.json."
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None, "The proof file is not valid JSON."
    if not isinstance(data, dict) or set(data) - {"prism_write_proof", "name", "title", "suspect", "candidate", "proof"} or data.get("prism_write_proof") != 1:
        return None, "The file is not a proof Prism wrote (unknown keys or version)."
    if data.get("name") != name:
        return None, "The name inside the file must be the file's own name."
    candidate = data.get("candidate")
    problem = validate(candidate)
    if problem or candidate.get("kind") != "write":
        return None, f"The candidate in the file is refused: {problem or 'only a write is saved'}"
    return candidate, None


def replay(repo: Path, env: Mapping[str, str], url: str | None, name: str, **options) -> dict:
    """Runs a saved proof again with no model, through the same gates as a fresh proof. A proof file can never turn writes on, widen the
    address or make an unchecked result a pass: not_proven needs the refusal AND the control write, and everything else is NOT CHECKED."""
    candidate, problem = load_proof(repo, name)
    if problem:
        return _not_checked(problem)
    out = prove(repo, env, url, candidate, **options)
    out["replayed"] = name
    return out
