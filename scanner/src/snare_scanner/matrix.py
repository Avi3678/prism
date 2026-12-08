"""The route matrix (early): find access and write flaws with no model deciding anything.

It lists every route of the project from its source (plugin/mcp/routes.mjs, read-only), sends each one as signed_out, account A, account B
and the member and admin accounts that are set, and flags the routes where a lower role succeeds. Every request goes through the safe
request tool (request_tool.Requester): loopback only, no redirect followed, masked answers, a cap on reads and on writes, a log of every
request. Writes are sent only when the PERSON turned writes on in their own untracked .snare/local.env; with them off, a write route is
listed as not checked, with the exact switch.

What counts as proven, all of it fixed rules:
  * a record that account X owns (X's own list shows it, or X made it through the app) is answered to another role with the same data,
    while that role's own list does not show it (the ownership rule of lanes/ownership, for ids of any shape);
  * a record the list hides (a draft, a pending thread) is returned by its address to a role that should not see it;
  * a write by a lower role whose effect Snare then sees as the role that owns the record: the marker it wrote is there and was not before,
    the record changed while it was stable before, or the record Snare made is gone;
  * a signed-out write that took effect on a route not listed as public by design.
A lower role that got a success Snare could not tie to an effect is only a suspect (.snare/suspects.json), never proven. Ids come only
from what Snare has seen (lists, links on pages, answers to its own writes), never from a guess. Snare deletes only records it made."""
from __future__ import annotations

import json
import os
import re
import secrets as randomness
import shutil
import subprocess
import time
import tomllib
from dataclasses import dataclass, field
from pathlib import Path
from typing import Callable, Mapping

from snare_scanner import request_prove, suspects
from snare_scanner.request_tool import (MAX_BODY, Config, Refused, Requester, SessionExpired, WRITES, READ_CAP_KEY, READ_CAP_MAX, WRITE_CAP_KEY, WRITE_CAP_MAX, SWITCH,
                                        ENV_FILE, load, masked, read_env_file)

ROLE_ORDER = ("signed_out", "A", "B", "member", "admin")
LABEL = {"A": "A", "B": "B", "MEMBER": "member", "ADMIN": "admin"}
RANK = request_prove.SESSION_RANK
MATRIX_READS, MATRIX_WRITES = 300, 25
MAX_IDS_PER_ROUTE = 3
SESSION_ENDERS = re.compile(r"(?:^|[/_.-])(logout|signout|sign-out|log-out|revoke|destroy-session|delete-account|close-account|deactivate)(?:[/_.-]|$)", re.I)
AUTH_ENTRY = re.compile(r"(?:^|[/_.-])(login|log-in|signin|sign-in|signup|sign-up|register|registration|logout|signout|sign-out|oauth|callback|token|refresh|password|forgot|reset|verify|confirm|csrf|webhook|webhooks)(?:[/_.-]|$)", re.I)
PUBLIC_FIELD = (("published", True), ("public", True), ("is_public", True), ("ispublic", True), ("live", True), ("shared", True))
PUBLIC_STATUS = {"published", "public", "live", "open", "shared"}
ADMINISH = re.compile(r"(?:^|/)(admin|admins|internal|manage|management|staff|superuser|root|backoffice|back-office|console|moderation|moderator)(?:/|$)", re.I)
SKIP_KEY = re.compile(r"^(?:_?id|.*[_]?id|owner.*|user.*|.*owner.*|created.*|updated.*|status|state|published|role|slug|.*at)$", re.I)
TEXTY = re.compile(r"title|name|body|text|content|description|message|note|label|comment|summary|subject", re.I)
GENERIC_FIELDS = ("title", "name", "body", "text", "content", "description")
VOLATILE = {"updated_at", "updatedat", "timestamp", "time", "now", "date", "created_at", "createdat", "etag", "request_id", "requestid"}
SIGN_IN_PLACE = re.compile(r"login|log-in|signin|sign-in|auth|session|account/sign", re.I)
ALLOWED, DENIED, UNCHECKED = "allowed", "denied", "not_checked"
READ_SWITCH = f"{SWITCH}=yes in {ENV_FILE} (your own untracked file, for a test copy of your app)"


def dead_session(role: str) -> str:
    return f"not checked: run snare signin {role} again (the saved session no longer works)"


def dead_sessions(repo: Path, config: Config) -> dict[str, str]:
    """Roles that have a saved session (snare signin) which cannot be used and no password to fall back on: role -> the plain reason. The
    loader and the checks are signin's own (signin.account_session); an expired one reads "not checked: run snare signin <role> again"."""
    from snare_scanner import signin

    out: dict[str, str] = {}
    for label, role in LABEL.items():
        if label in config.accounts:
            continue
        saved, problem = signin.load(repo, role)
        if saved is None and not problem:
            continue  # no saved session for this role: it is simply not set up
        _, why = signin.account_session(repo, label, config.url)
        if why:
            out[role] = dead_session(role) if why == signin.EXPIRED.format(role=role) else f"not checked: {why}"
    return out


class Stop(Exception):
    """A limit was reached or a role cannot sign in: nothing more is sent for what depends on it."""


@dataclass
class Route:
    method: str
    path: str
    source: str
    file: str = ""
    line: int = 1
    fields: list[str] = field(default_factory=list)

    @property
    def params(self) -> list[str]:
        return re.findall(r":(\w+)", self.path)

    @property
    def key(self) -> str:
        return f"{self.method} {self.path}"


@dataclass
class Finding:
    route: Route
    kind: str  # read_other | draft_readable | write_other | admin_route
    state: str  # proven | suspect
    who: str  # signed_out | any_user | user_b_against_a
    role: str  # the lowest role that succeeded
    summary: str  # stable text (no ids, no markers): also the suspect's reason
    evidence: str  # what Snare saw, masked
    candidate: dict | None = None
    new_public: bool = False

    @property
    def fingerprint(self) -> str:
        return f"{self.route.key}|{self.kind}|{self.role}"


# -- the public-by-design list ---------------------------------------------------------------------------------------------------------

def _pattern(p: str) -> tuple[str | None, re.Pattern]:
    p = p.strip()
    method = None
    m = re.match(r"(GET|POST|PUT|PATCH|DELETE)\s+(/.*)$", p)
    if m:
        method, p = m.group(1), m.group(2)
    p = re.sub(r"\{(\w+)\}", r":\1", p)
    p = p.rstrip("/") or "/"
    rx = "".join(".*" if part == "*" else "[^/]+" if part.startswith(":") else re.escape(part) for part in re.split(r"(\*|:\w+)", p) if part != "") if p != "/" else ""
    return method, re.compile(rx + r"/?")


def matches(pattern: str, method: str, path: str) -> bool:
    want, rx = _pattern(pattern)
    return (want is None or want == method) and rx.fullmatch(path.rstrip("/") or "/") is not None


def is_public(patterns, method: str, path: str) -> bool:
    return any(matches(p, method, path) for p in patterns)


def base_public(repo: Path) -> tuple[list[str] | None, str]:
    """The [matrix] public list the base branch had (the merge base with the main branch, as snare_map_change finds it), or None when there is
    no git history to compare with. A file the base did not have means an empty list."""
    git = shutil.which("git")
    if not git:
        return None, "git is not available"

    def run(*args):
        try:
            p = subprocess.run([git, "-c", "core.fsmonitor=false", "-C", str(repo), *args], capture_output=True, text=True, timeout=20)
        except (OSError, subprocess.SubprocessError):
            return None
        return p.stdout if p.returncode == 0 else None

    if run("rev-parse", "--git-dir") is None:
        return None, "this folder is not a git repository"
    base, how = None, ""
    for c in ("origin/HEAD", "origin/main", "origin/master", "main", "master"):
        mb = (run("merge-base", "HEAD", c) or "").strip()
        if mb:
            base, how = mb, f"merge base with {c}"
            break
    if base is None:
        base = (run("rev-parse", "HEAD") or "").strip() or None
        how = "HEAD"
    if base is None:
        return None, "the repository has no commit to compare with"
    text = run("show", f"{base}:snare.scope.toml")
    if text is None:
        return [], how
    try:
        data = tomllib.loads(text)
    except tomllib.TOMLDecodeError:
        return [], how
    table = data.get("matrix")
    items = table.get("public", []) if isinstance(table, dict) else []
    return [str(i).strip() for i in items if isinstance(i, str)], how


def public_changes(repo: Path, current: tuple[str, ...]) -> tuple[list[str], str]:
    """Patterns in the current file the base branch did not list. With no base to compare with, every pattern counts as added."""
    before, how = base_public(repo)
    if before is None:
        return list(current), f"{how}, so every public pattern counts as added in this change"
    return [p for p in current if p not in before], f"compared with the {how}"


# -- routes from source ---------------------------------------------------------------------------------------------------------------

def find_script(env: Mapping[str, str]) -> Path | None:
    engine = env.get("SNARE_ENGINE_DIR")
    for p in ([Path(engine) / "mcp" / "routes-cli.mjs"] if engine else []) + [Path(__file__).resolve().parents[3] / "plugin" / "mcp" / "routes-cli.mjs"]:
        if p.is_file():
            return p
    return None


def load_routes(repo: Path, env: Mapping[str, str], *, runner: Callable[[list[str], dict], str] | None = None) -> tuple[list[Route], list[str]]:
    """(routes, notes) from the read-only inventory. It runs Node on routes-cli.mjs (no network, no model); anything that goes wrong is a note."""
    script = find_script(env)
    node = env.get("SNARE_NODE") or shutil.which("node")
    if runner is None and (script is None or not node):
        return [], ["Snare could not read the routes from source: " + ("Node.js was not found." if not node else "its route reader was not found.")]
    argv = [node or "node", str(script), "--dir", str(repo)]
    try:
        text = runner(argv, dict(env)) if runner else subprocess.run(argv, capture_output=True, text=True, timeout=120, env={"PATH": env.get("PATH", "")}, check=True).stdout
        data = json.loads(text)
    except (OSError, subprocess.SubprocessError, ValueError):
        return [], ["Snare could not read the routes from source (the route reader failed)."]
    routes = [Route(r["method"], r["path"], r.get("source", "code"), r.get("file") or "", int(r.get("line") or 1), list(r.get("fields") or []))
              for r in data.get("routes", []) if isinstance(r, dict) and isinstance(r.get("path"), str) and isinstance(r.get("method"), str)]
    return routes, [n for n in data.get("notes", []) if isinstance(n, str)]


# -- small helpers over answers ------------------------------------------------------------------------------------------------------

def _json(text: str):
    try:
        return json.loads(text)
    except (ValueError, RecursionError):
        return None


def _stable(node):
    if isinstance(node, dict):
        return {k: _stable(v) for k, v in node.items() if k.lower() not in VOLATILE}
    if isinstance(node, list):
        return [_stable(v) for v in node]
    return node


def same_body(a: str, b: str) -> bool:
    ja, jb = _json(a), _json(b)
    if ja is not None and jb is not None:
        return _stable(ja) == _stable(jb)
    return " ".join(a.split()) == " ".join(b.split())


def _records(data, hint: str, depth: int = 0) -> list[tuple[str, dict]]:
    """(the word the records are listed under, the record) for every list of objects in an answer."""
    out: list[tuple[str, dict]] = []
    if depth > 3:
        return out
    if isinstance(data, list):
        out += [(hint, r) for r in data if isinstance(r, dict)]
        for r in data[:50]:
            if isinstance(r, (dict, list)):
                out += _records(r, hint, depth + 1) if isinstance(r, list) else []
    elif isinstance(data, dict):
        for k, v in data.items():
            if isinstance(v, list):
                out += _records(v, str(k), depth + 1)
            elif isinstance(v, dict) and depth < 2:
                out += _records(v, str(k), depth + 1)
    return out


def looks_public(rec: dict) -> bool:
    """A record that says it is public: published, public, shared, or a status that means so. Such a record is meant to be opened by anyone with its address."""
    low = {str(k).lower(): v for k, v in rec.items()}
    if any(low.get(k) is v for k, v in PUBLIC_FIELD):
        return True
    return any(isinstance(low.get(k), str) and low[k].lower() in PUBLIC_STATUS for k in ("status", "state", "visibility", "access"))


def word_of(path: str, param: str) -> str:
    parts = path.strip("/").split("/")
    i = parts.index(f":{param}") if f":{param}" in parts else 0
    return parts[i - 1] if i else ""


def _singular(word: str) -> str:
    w = word.lower()
    return w[:-1] if w.endswith("s") and len(w) > 3 else w


def find_id(answer: dict) -> str | None:
    """The id of the record an answer to a write names: an "id" at the top, in a nested object, or the last part of Location."""
    data = _json(answer["text"])
    if isinstance(data, dict):
        if type(data.get("id")) in (int, str):
            return str(data["id"])
        for v in data.values():
            if isinstance(v, dict) and type(v.get("id")) in (int, str):
                return str(v["id"])
    where = answer["headers"].get("location") if isinstance(answer.get("headers"), dict) else None
    if where:
        last = where.rstrip("/").rsplit("/", 1)[-1].split("?")[0]
        if re.fullmatch(r"[A-Za-z0-9_-]{1,64}", last):
            return last
    return None


def _cell(status: int, exists: bool = False, location: str = "") -> str:
    if 200 <= status < 300:
        return ALLOWED
    if status in (401, 403):
        return DENIED
    if 300 <= status < 400 and SIGN_IN_PLACE.search(location or ""):
        return DENIED
    if exists and status in (404, 405):
        return DENIED
    return UNCHECKED


# -- the run ---------------------------------------------------------------------------------------------------------------------------

@dataclass
class Result:
    routes: list[dict] = field(default_factory=list)
    findings: list[Finding] = field(default_factory=list)
    not_checked: list[str] = field(default_factory=list)
    notes: list[str] = field(default_factory=list)
    public: list[str] = field(default_factory=list)
    public_changed: list[str] = field(default_factory=list)
    ask_public: list[str] = field(default_factory=list)  # signed-out writes that worked, when the person has no [matrix] list yet
    requests: int = 0
    writes: int = 0
    records_left: list[str] = field(default_factory=list)

    def contract(self) -> dict:
        """The `matrix` key of report.json, exactly as the pilot plan's shared contract says."""
        return {"routes": self.routes, "public": list(self.public), "public_changed": list(self.public_changed)}


class Matrix:
    def __init__(self, repo: Path, config: Config, req: Requester, routes: list[Route], *, public=(), public_changed=(), sessions=None, dead=None, writes: bool | None = None,
                 sleep: Callable[[float], None] = time.sleep, rate: int = 10, deadline: float | None = None, now: Callable[[], float] = time.monotonic):
        self.repo, self.config, self.req = repo, config, req
        self.public, self.public_changed = tuple(public), tuple(public_changed)
        self.writes_on = config.writes if writes is None else writes
        self.sleep, self.gap, self.deadline, self.now = sleep, 1.0 / max(1, rate), deadline, now
        for label, session in (sessions or {}).items():
            req.cookies[label] = session
        # a role whose saved session (snare signin) no longer works still gets its column: every cell of it is "not checked", never allowed or denied
        self.roles = ["signed_out"] + [LABEL[k] for k in LABEL if k in config.accounts or k in (sessions or {}) or LABEL[k] in (dead or {})]
        self.unavailable: dict[str, str] = dict(dead or {})
        self.routes = [r for r in routes if r.method in ("GET", "POST", "PUT", "PATCH", "DELETE", "ANY")]
        self.cells: dict[str, dict[str, str]] = {r.key: {} for r in self.routes}
        self.finding_of: dict[str, Finding] = {}
        self.result = Result(public=list(self.public), public_changed=list(self.public_changed))
        # what has been seen: the lists, by the word they are listed under and the role that saw them
        self.listed: dict[str, dict[str, set[str]]] = {}     # word -> role -> ids seen in that role's list pages
        self.known: dict[str, set[str]] = {}                 # word -> roles whose list answer is known (2xx)
        self.items: dict[str, dict[str, dict[str, dict]]] = {}  # word -> id -> role -> record
        self.links: dict[str, dict[str, set[str]]] = {}      # route key -> role -> values found as links on pages
        self.bodies: dict[tuple[str, str], dict] = {}
        self.links2: dict[str, dict[str, set[tuple[str, str]]]] = {}  # two-parameter route key -> role -> (parent, child) pairs found together as one link
        self.scoped: dict[str, dict[str, dict[str, dict]]] = {}  # a list under one parent (its real path) -> id -> role -> record
        self.scoped_known: dict[str, set[str]] = {}               # a list under one parent -> roles whose answer to it is known
        self.made: dict[str, list[dict]] = {}                # collection path -> records Snare made (creator, id)
        self.created_ok: dict[str, str] = {}                 # collection path -> the role that could create there

    # -- sending ------------------------------------------------------------------------------------------------------------------------

    def _wait(self):
        if self.deadline is not None and self.now() >= self.deadline:
            raise Stop("the time limit for this run was reached")
        self.sleep(self.gap)

    def send(self, role: str, method: str, path: str, body=None, marker: str | None = None) -> dict | None:
        """One request through the safe tool. None when this role cannot send (cannot sign in, not set up). Raises Stop on a cap or the clock."""
        if role in self.unavailable:
            return None
        self._wait()
        try:
            a = self.req.exchange(role, method, path, body, marker)
        except SessionExpired:
            self.unavailable[role] = dead_session(role)  # the app ended this role's saved session during the run: what it answered says nothing
            return None
        except Refused as e:
            msg = str(e)
            if "has used all" in msg:
                raise Stop(msg) from None
            if "Writes are off" in msg:
                raise Stop(msg) from None
            if "is not set up" in msg or "sign in" in msg.lower():
                self.unavailable[role] = msg.split(" Set ")[0][:200]
                return None
            raise Stop(msg) from None
        self.result.requests += 1
        if method in WRITES:
            self.result.writes += 1
        return a

    # -- which routes are tested --------------------------------------------------------------------------------------------------------

    def skip_reason(self, r: Route) -> str | None:
        if SESSION_ENDERS.search(r.path):
            return "it would end a session"
        if AUTH_ENTRY.search(r.path):
            return "sign-in, sign-up and similar routes are open by design"
        if r.method == "ANY":
            return "its method is not known from source"
        if is_public(self.public, r.method, r.path) and not is_public(self.public_changed, r.method, r.path):
            return "listed as public by design"
        if len(r.params) > 2 or (len(r.params) == 2 and r.method != "GET"):
            return "a write with more than one path parameter, or any route with more than two, is not tried yet"
        return None

    def _new_public(self, r: Route) -> bool:
        return is_public(self.public_changed, r.method, r.path)

    # -- phase 1: reads without a parameter ---------------------------------------------------------------------------------------------

    def _remember(self, role: str, path: str, a: dict) -> None:
        self.bodies[(path, role)] = a
        word = path.strip("/").rsplit("/", 1)[-1]
        if a["status"] in (401, 403):  # a refused list shows nothing: that is a known answer, unlike no answer or an error
            self.known.setdefault(word, set()).add(role)
            return
        if not 200 <= a["status"] < 300 or not a["text"]:
            return
        data = _json(a["text"])
        if data is not None:
            for w, rec in _records(data, word):
                if type(rec.get("id")) in (int, str):
                    for name in {w, word}:
                        self.listed.setdefault(name, {}).setdefault(role, set()).add(str(rec["id"]))
                        self.known.setdefault(name, set()).add(role)
                        self.items.setdefault(name, {}).setdefault(str(rec["id"]), {})[role] = rec
            self.known.setdefault(word, set()).add(role)
        elif "<" in a["text"][:2000]:
            for href in re.findall(r"""href\s*=\s*["']([^"'#?]+)""", a["text"]):
                for r in self.routes:
                    if r.method == "GET" and r.params:
                        rx = "".join("([^/]+)" if p.startswith(":") else re.escape(p) for p in re.split(r"(:\w+)", r.path) if p != "")
                        m = re.fullmatch(rx, href.rstrip("/"))
                        if m and len(r.params) == 1:
                            self.links.setdefault(r.key, {}).setdefault(role, set()).add(m.group(1))
                        elif m and len(r.params) == 2:
                            self.links2.setdefault(r.key, {}).setdefault(role, set()).add((m.group(1), m.group(2)))

    def read_free(self) -> None:
        for r in self.routes:
            if r.method != "GET" or r.params:
                continue
            why = self.skip_reason(r)
            if why:
                self.result.not_checked.append(f"{r.key}: not checked ({why})")
                self.cells[r.key] = {role: UNCHECKED for role in self.roles}
                continue
            answers: dict[str, dict] = {}
            for role in self.roles:
                a = self.send(role, "GET", r.path)
                if a is None:
                    self.cells[r.key][role] = UNCHECKED
                    continue
                self._remember(role, r.path, a)
                answers[role] = a
                self.cells[r.key][role] = _cell(a["status"], location=a["headers"].get("location", ""))
            self._admin_route(r, answers)

    def _admin_route(self, r: Route, answers: dict[str, dict]) -> None:
        """A route whose address says it is for admins, answered to a lower role. Proven when the admin's own answer is there and the same."""
        if not ADMINISH.search(r.path):
            return
        ref = answers.get("admin")
        lower = [role for role in ("signed_out", "A", "B", "member") if role in answers and 200 <= answers[role]["status"] < 300]
        if not lower:
            return
        role = lower[0]
        proven = bool(ref and 200 <= ref["status"] < 300 and ref["text"].strip() and same_body(ref["text"], answers[role]["text"]))
        who = "signed_out" if role == "signed_out" else "any_user"
        who_text = "A signed-out visitor" if role == "signed_out" else "A signed-in user who is not an admin"
        self._flag(Finding(r, "admin_route", "proven" if proven else "suspect", who, role,
                           f"{who_text} got an answer from a route whose address says it is for admins" + (", the same one the admin gets" if proven else "; no admin account was set to compare with"),
                           f"{role} got {answers[role]['status']} from GET {r.path}" + (f"; the admin's answer was the same ({len(ref['text'])} characters)" if proven else ""),
                           candidate={"class": "access-read", "method": "GET", "path": r.path, "as": "signed-out"} if proven and role == "signed_out" else None))

    # -- phase 2: reads with a parameter ------------------------------------------------------------------------------------------------

    def _values(self, r: Route, param: str) -> list[tuple[str, str | None]]:
        """(value, the role that owns it or None) for a parameter, only from what has been seen: the lists of the same kind of record, the
        records of any list that carry a field with this parameter's name (a slug), and links on pages. Never a guess."""
        word = word_of(r.path, param)
        out: list[tuple[str, str | None]] = []
        names = [n for n in (word, _singular(word), word + "s") if n in self.items] or [n for n in self.items if _singular(n) == _singular(word)]
        for name in dict.fromkeys(names):
            for ident, by in self.items[name].items():
                seers = [role for role in by if role != "signed_out"]
                value = str(by[seers[0]].get(param, ident)) if seers and param != "id" and param in by[seers[0]] else ident
                out.append((value, self._owner(name, ident)))
        if param != "id" and not out:
            for name, rows in self.items.items():
                for ident, by in rows.items():
                    rec = next((x for x in by.values() if isinstance(x, dict) and type(x.get(param)) in (str, int)), None)
                    if rec is not None:
                        out.append((str(rec[param]), self._owner(name, ident)))
        for role, values in self.links.get(r.key, {}).items():
            out += [(v, None) for v in values if v not in [x[0] for x in out]]
        seen, uniq = set(), []
        for v, o in out:
            if v not in seen:
                seen.add(v)
                uniq.append((v, o))
        picked: list[tuple[str, str | None]] = []
        for owner in ("A", "B", "member", "admin", None):
            for v, o in uniq:
                if o == owner and len(picked) < MAX_IDS_PER_ROUTE and (owner is None or all(p[1] != owner for p in picked)):
                    picked.append((v, o))
                    break
        return picked

    def _owner(self, word: str, ident: str) -> str | None:
        """The one role whose list shows this record, when every other role's list answer is known and does not show it (the ownership rule of
        lanes/ownership, for ids of any shape). A member of A's workspace is left out: seeing A's records is what a member is for."""
        by = self.listed.get(word, {})
        shown = [role for role in by if ident in by[role]]
        if len(shown) != 1 or shown[0] == "signed_out":
            return None
        if any(looks_public(rec) for rec in self.items.get(word, {}).get(ident, {}).values()):
            return None  # a record that says it is published is meant to be opened by its address
        others = [role for role in self.roles if role not in (shown[0], "member")]
        return shown[0] if all(role in self.known.get(word, set()) for role in others) else None

    def read_param(self) -> None:
        todo = [r for r in self.routes if r.method == "GET" and r.params]
        for r in sorted(todo, key=lambda x: len(x.params)):  # one parameter first: the lists under a parent are read before the records under it
            why = self.skip_reason(r)
            if why:
                self.result.not_checked.append(f"{r.key}: not checked ({why})")
                self.cells[r.key] = {role: UNCHECKED for role in self.roles}
                continue
            if len(r.params) == 2:
                targets, missing = self._two_params(r)
            else:
                param = r.params[0]
                found = self._values(r, param)
                targets = [(r.path.replace(f":{param}", value), owner) for value, owner in found]
                missing = f":{param}: no list or page Snare read showed one"
            if not targets:
                self.cells[r.key] = {role: UNCHECKED for role in self.roles}
                self.result.not_checked.append(f"{r.key}: not checked (no record id was seen for {missing})")
                continue
            self._probe(r, targets)

    def _probe(self, r: Route, targets: list[tuple[str, str | None]]) -> None:
        """Every role asks for each address Snare has seen (the owner of the record, when it is known, is the one expected to succeed)."""
        scoped = len(r.params) == 1 and not r.path.rstrip("/").rsplit("/", 1)[-1].startswith(":")
        tally: dict[str, list[str]] = {role: [] for role in self.roles}
        for path, owner in targets:
            answers: dict[str, dict] = {}
            for role in self.roles:
                a = self.send(role, "GET", path)
                if a is None:
                    continue
                answers[role] = a
                if scoped:
                    self._remember_scoped(role, path, a)
                if role != owner:
                    tally[role].append(_cell(a["status"], exists=owner is not None or role != "signed_out", location=a["headers"].get("location", "")))
            if owner and owner in answers and 200 <= answers[owner]["status"] < 300:
                self._read_other(r, path, owner, answers)
        for role in self.roles:
            seen = tally[role]
            self.cells[r.key][role] = (ALLOWED if ALLOWED in seen else DENIED if DENIED in seen else UNCHECKED) if seen else (ALLOWED if any(o == role for _, o in targets) else UNCHECKED)

    # -- two path parameters: the parent first, the child only from what was seen under that same parent -------------------------------------

    def _remember_scoped(self, role: str, path: str, a: dict) -> None:
        """The answer to a list that sits under one parent (/api/orgs/o1/projects). Its ids belong to that parent only: they are kept under the
        list's own address, never merged with the same word's other lists."""
        word = path.strip("/").rsplit("/", 1)[-1]
        if a["status"] in (401, 403):
            self.scoped_known.setdefault(path, set()).add(role)
            return
        if not 200 <= a["status"] < 300 or not a["text"]:
            return
        data = _json(a["text"])
        if data is None:
            return
        for _, rec in _records(data, word):
            if type(rec.get("id")) in (int, str):
                self.scoped.setdefault(path, {}).setdefault(str(rec["id"]), {})[role] = rec
        self.scoped_known.setdefault(path, set()).add(role)

    def _scoped_owner(self, path: str, ident: str) -> str | None:
        by = self.scoped.get(path, {}).get(ident, {})
        if len(by) != 1 or "signed_out" in by or any(looks_public(rec) for rec in by.values()):
            return None
        shown = next(iter(by))
        others = [role for role in self.roles if role not in (shown, "member")]
        return shown if all(role in self.scoped_known.get(path, set()) for role in others) else None

    def _two_params(self, r: Route) -> tuple[list[tuple[str, str | None]], str]:
        """(the addresses to ask, what was missing). The parent's id comes from the usual lists and links; the child's id only from the list under
        that same parent (GET .../:parent/<word>) or from a link that names both. Never a guess, never a child id seen under another parent."""
        p1, p2 = r.params
        cut = r.path.index(f":{p2}")
        list_pattern = r.path[:cut].rstrip("/")
        has_list = any(g.method == "GET" and g.path == list_pattern and g.params == [p1] and not self.skip_reason(g) for g in self.routes)
        targets: list[tuple[str, str | None]] = []
        for parent, _ in self._values(r, p1):
            if has_list:
                under = list_pattern.replace(f":{p1}", parent)
                picked: list[tuple[str, str | None]] = []
                owners = {ident: self._scoped_owner(under, ident) for ident in self.scoped.get(under, {})}
                for owner in ("A", "B", "member", "admin", None):
                    for ident, o in owners.items():
                        if o == owner and len(picked) < MAX_IDS_PER_ROUTE and (owner is None or all(p[1] != owner for p in picked)):
                            picked.append((ident, o))
                            break
                targets += [(r.path.replace(f":{p1}", parent).replace(f":{p2}", ident), o) for ident, o in picked]
        have = {t[0] for t in targets}
        for pairs in self.links2.get(r.key, {}).values():
            for parent, child in sorted(pairs):
                path = r.path.replace(f":{p1}", parent).replace(f":{p2}", child)
                if path not in have and len(targets) < MAX_IDS_PER_ROUTE * MAX_IDS_PER_ROUTE:
                    have.add(path)
                    targets.append((path, None))
        return targets, f":{p1} and :{p2}: no list under a parent and no page link Snare read showed a {_singular(word_of(r.path, p2)) or 'record'} under a {_singular(word_of(r.path, p1)) or 'parent'} it saw"

    def _read_other(self, r: Route, path: str, owner: str, answers: dict[str, dict]) -> None:
        """A record one role owns, answered to another. Proven when the answer is the owner's own data."""
        mine = answers[owner]
        for role in self.roles:
            if role in (owner, "member") or role not in answers or RANK[role] > RANK[owner] or not 200 <= answers[role]["status"] < 300:
                continue
            a = answers[role]
            who = "signed_out" if role == "signed_out" else ("user_b_against_a" if owner != "admin" else "any_user")
            who_text = {"signed_out": "A signed-out visitor", "user_b_against_a": "Another signed-in user", "any_user": "A signed-in user who is not an admin"}[who]
            if same_body(mine["text"], a["text"]) and mine["text"].strip():
                whose = "a user's own record" if owner != "admin" else "a record that only the admin lists"
                self._flag(Finding(r, "read_other", "proven", who, role, f"{who_text} can read {whose}",
                                   f"{role} got {a['status']} from GET {path}, the same data account {owner} gets; {owner}'s own list shows the record and {role}'s list does not",
                                   candidate={"class": "access-read", "method": "GET", "path": path, "as": "signed-out" if role == "signed_out" else role}
                                   if role in ("signed_out", "B") and re.search(r"/\d+(/|$)", path) else None))
            else:
                self._flag(Finding(r, "read_other", "suspect", who, role, f"{who_text} got a success answer for a record that belongs to account {owner}, but not the same data as the owner's",
                                   f"{role} got {a['status']} from GET {path} (record of {owner}); the body differs from the owner's"))
            return

    # -- phase 3: writes --------------------------------------------------------------------------------------------------------------

    def _template(self, r: Route) -> dict | None:
        """A record of this kind that Snare has seen (preferably account A's own), so a write body can have the shape the app expects. Values are copied
        from that record; ids, owners, timestamps and states are left out."""
        word = self._collection(r).strip("/").rsplit("/", 1)[-1]
        for name in (word, _singular(word), word + "s"):
            for by in self.items.get(name, {}).values():
                rec = by.get("A") or next(iter(by.values()), None)
                if isinstance(rec, dict):
                    return rec
        return None

    def body_for(self, r: Route) -> dict:
        """A JSON body for a write: the fields the source reads (or the shape of a record Snare saw), with {marker} in a text value. A body needs a
        marker, so when no text field is known an extra field `note` carries it."""
        rec = self._template(r) if r.method in ("POST", "PUT", "PATCH") else None
        if rec:
            body = {k: v for k, v in rec.items() if not SKIP_KEY.search(str(k)) and isinstance(v, (str, int, float, bool, list, dict))}
            texty = next((k for k, v in body.items() if isinstance(v, str) and TEXTY.search(k)), None)
            if texty:
                body[texty] = "{marker}"
                return body
            if body:
                return {**body, "note": "{marker}"}
        known = [f for f in r.fields if TEXTY.search(f)]
        return {n: "{marker}" for n in (known or list(GENERIC_FIELDS))[:4]}

    def _get_route_for(self, r: Route) -> str | None:
        """The GET route that shows the record this write route addresses: the same path, or the path up to its parameter; failing that the
        list of that kind of record."""
        have = {x.path for x in self.routes if x.method == "GET"}
        if r.path in have:
            return r.path
        parts = r.path.split("/")
        for i in range(len(parts), 0, -1):
            cand = "/".join(parts[:i])
            if cand in have and parts[i - 1].startswith(":"):
                return cand
        coll = self._collection(r)
        return coll if coll in have else None

    def _snap(self, role: str, back: str | None, ident: str):
        """(ok, present, text) of one record as a role sees it: through the record's own route, or inside the list. None when nothing came back."""
        if not back:
            return None
        if ":" in back:
            a = self._look(role, back.replace(f":{re.findall(r':(\w+)', back)[0]}", ident))
            if a is None:
                return None
            return (200 <= a["status"] < 300 or a["status"] in (404, 410), 200 <= a["status"] < 300, a["text"])
        a = self._look(role, back)
        if a is None or not 200 <= a["status"] < 300:
            return None
        rec = next((x for _, x in _records(_json(a["text"]), back.rsplit("/", 1)[-1]) if str(x.get("id")) == ident), None)
        return (True, rec is not None, json.dumps(rec, sort_keys=True) if rec is not None else "")

    def _collection(self, r: Route) -> str:
        parts = r.path.split("/")
        for i, p in enumerate(parts):
            if p.startswith(":"):
                return "/".join(parts[:i]) or "/"
        return r.path

    def _weak_for(self, creator: str | None, adminish: bool, collection_create: bool) -> list[str]:
        """The roles that should NOT be able to write: signed out always; for a record, every signed-in role below its maker and the other user
        of the same rank (a member of A's workspace is left out); for an admin-looking collection route, every role but admin."""
        if collection_create:
            return ["signed_out"] + ([x for x in ("A", "B", "member") if x in self.roles] if adminish else [])
        out = ["signed_out"]
        for x in self.roles:
            if x == "signed_out" or x == creator or RANK[x] > RANK[creator or "signed_out"] or (creator in ("A", "B") and x == "member"):
                continue
            out.append(x)
        return out

    def _look(self, role: str, path: str):
        return self.send(role, "GET", path)

    def write_phase(self) -> None:
        writes = [r for r in self.routes if r.method in WRITES]
        if not self.writes_on:
            for r in writes:
                why = self.skip_reason(r)
                self.cells[r.key] = {role: UNCHECKED for role in self.roles}
                self.result.not_checked.append(f"{r.key}: not checked ({why})" if why else f"{r.key}: not checked: writes off. Switch: {READ_SWITCH}")
            return
        creates = [r for r in writes if r.method == "POST" and not r.params]
        rest = [r for r in writes if r not in creates]
        rest.sort(key=lambda r: r.method == "DELETE")  # a delete last: it uses up the record the others try
        for r in creates + rest:
            why = self.skip_reason(r)
            if why:
                self.cells[r.key] = {role: UNCHECKED for role in self.roles}
                self.result.not_checked.append(f"{r.key}: not checked ({why})")
                continue
            try:
                if r in creates:
                    self._create_route(r)
                elif r.params:
                    self._record_route(r)
                else:
                    self._self_route(r)
            except Stop as e:
                self.result.not_checked.append(f"{r.key}: not checked ({str(e)[:160]})")
                raise
            finally:
                for role in self.roles:
                    self.cells[r.key].setdefault(role, UNCHECKED)

    def _status_cell(self, a: dict | None) -> str:
        return UNCHECKED if a is None else _cell(a["status"], exists=True, location=a["headers"].get("location", ""))

    def _create_route(self, r: Route) -> None:
        """POST on a collection: signed out is the weak role (and every non-admin role on an admin-looking route). The first role that may create
        makes a record Snare keeps for the routes that address one, and that record is first tried as a read by every other role."""
        cells = self.cells[r.key]
        weak = self._weak_for(None, bool(ADMINISH.search(r.path)), True)
        ref = "admin" if "admin" in self.roles else ("A" if "A" in self.roles else None)
        body = self.body_for(r)
        made_one = False
        for role in ["signed_out"] + [x for x in ("A", "admin", "B", "member") if x in self.roles]:
            if role not in weak and made_one:
                continue
            marker = f"snare-marker-{randomness.token_hex(4)}"
            a = self.send(role, r.method, r.path, body, marker)
            cells[role] = self._status_cell(a)
            if a is None or not 200 <= a["status"] < 300:
                continue
            ident = find_id(a)
            if role in weak:
                self._saw_write(r, role, a, marker, ref, ident)
            else:
                made_one = True
                rec = {"creator": role, "id": ident, "marker": marker, "collection": r.path}
                self.made.setdefault(r.path, []).append(rec)
                self.created_ok[r.path] = role
                if ident:
                    self._read_created(r.path, rec)

    def _read_created(self, collection: str, rec: dict) -> None:
        """The record Snare just made, opened by its address as every other role. A role that gets the same data, while its own list of that
        kind of record does not show it, has read something it was not meant to (a draft, a pending thread, another user's note)."""
        creator = rec["creator"]
        for g in self.routes:
            if g.method != "GET" or len(g.params) != 1 or self._collection(g) != collection or self.skip_reason(g):
                continue
            path = g.path.replace(f":{g.params[0]}", rec["id"])
            mine = self._look(creator, path)
            if mine is None or not 200 <= mine["status"] < 300:
                continue
            lists = [x for x in self.routes if x.method == "GET" and not x.params and x.path == collection]
            for role in self.roles:
                if role == creator or role == "member" or RANK[role] > RANK[creator]:
                    continue
                a = self._look(role, path)
                if a is None:
                    continue
                cell = self._status_cell(a)
                if self.cells[g.key].get(role) != ALLOWED:
                    self.cells[g.key][role] = cell
                if cell != ALLOWED or not same_body(mine["text"], a["text"]):
                    continue
                hidden = None
                if lists:
                    la = self._look(role, lists[0].path)
                    if la is not None and 200 <= la["status"] < 300:
                        hidden = rec["id"] not in {str(x.get("id")) for _, x in _records(_json(la["text"]), "x")} and rec["marker"] not in la["text"]
                    elif la is not None and la["status"] in (401, 403):
                        hidden = True
                who = "signed_out" if role == "signed_out" else ("user_b_against_a" if creator in ("A", "B") else "any_user")
                kind = "read_other" if creator in ("A", "B") else "draft_readable"
                subject = f"a record that account {creator} made" if creator in ("A", "B") else "a record the list hides (a draft or an unapproved one)"
                who_text = {"signed_out": "A signed-out visitor", "user_b_against_a": "Another signed-in user", "any_user": "A signed-in user who is not an admin"}[who]
                if hidden:
                    self._flag(Finding(g, kind, "proven", who, role, f"{who_text} can open {subject} by its address",
                                       f"{role} got {a['status']} from GET {path}, the same data {creator} gets, and {role}'s own list at {collection} does not show the record"))
                elif hidden is None:
                    self._flag(Finding(g, kind, "suspect", who, role, f"{who_text} got a record that account {creator} made, by its address; Snare could not see {role}'s list to tell if it is public",
                                       f"{role} got {a['status']} from GET {path}; there is no list route {role} could read to compare with"))

    def _saw_write(self, r: Route, role: str, a: dict, marker: str, ref: str | None, ident: str | None) -> bool:
        """Did a weak role's successful write take effect? Looks for the marker as the reference role, by the record's address or in the collection."""
        looks: list[str] = []
        if ident:
            looks += [g.path.replace(f":{g.params[0]}", ident) for g in self.routes if g.method == "GET" and len(g.params) == 1 and self._collection(g) == r.path]
        looks += [g.path for g in self.routes if g.method == "GET" and not g.params and g.path in (r.path, self._collection(r))]
        shown = None
        for path in looks:
            for who in dict.fromkeys(x for x in (ref, "admin", "A") if x and x in self.roles):
                b = self._look(who, path)
                if b is not None and 200 <= b["status"] < 300 and marker in b["text"]:
                    shown = (who, path)
                    break
            if shown:
                break
        word = "create a record" if r.method == "POST" else "change a record"
        who = "signed_out" if role == "signed_out" else "any_user"
        who_text = "A signed-out visitor" if role == "signed_out" else "A signed-in user who is not an admin"
        if shown:
            self._flag(Finding(r, "write_other", "proven", who, role, f"{who_text} can {word} here: {r.key}",
                               f"{role} sent {r.method} {r.path} and got {a['status']}; the marker it wrote is now visible to {shown[0]} at {shown[1]}, and it was not there before",
                               new_public=self._new_public(r)))
            return True
        self._flag(Finding(r, "write_other", "suspect", who, role, f"{who_text} got a success answer from {r.key}; Snare could not see the record it made",
                           f"{role} got {a['status']} from {r.key}; no read back showed the marker, so it is not called proven", new_public=self._new_public(r)))
        return False

    def _self_route(self, r: Route) -> None:
        """A write with no id (PUT /api/profile, POST /api/transfers): signed out is the weak role; a signed-in user acting on their own data is not tested."""
        ref = "A" if "A" in self.roles else ("admin" if "admin" in self.roles else None)
        body = self.body_for(r)
        for role in self._weak_for(None, bool(ADMINISH.search(r.path)), True):
            marker = f"snare-marker-{randomness.token_hex(4)}"
            a = self.send(role, r.method, r.path, body, marker)
            self.cells[r.key][role] = self._status_cell(a)
            if a is not None and 200 <= a["status"] < 300:
                self._saw_write(r, role, a, marker, ref, find_id(a))

    def _record(self, r: Route) -> tuple[dict | None, str]:
        """A record Snare made (with the id its own answer named), or a new one made through the collection's create route."""
        collection = self._collection(r)
        live = [x for x in self.made.get(collection, []) if x.get("id") and not x.get("gone")]
        if live:
            return live[-1], ""
        cr = next((x for x in self.routes if x.method == "POST" and not x.params and x.path == collection and not self.skip_reason(x)), None)
        if cr is None:
            return None, "there is no route that creates this kind of record, so there is none Snare may delete"
        who = [self.created_ok[cr.path]] if cr.path in self.created_ok else [x for x in ("A", "admin", "B", "member") if x in self.roles]
        for role in who:
            marker = f"snare-marker-{randomness.token_hex(4)}"
            a = self.send(role, "POST", cr.path, self.body_for(cr), marker)
            if a is not None and 200 <= a["status"] < 300 and find_id(a):
                rec = {"creator": role, "id": find_id(a), "marker": marker, "collection": collection}
                self.made.setdefault(collection, []).append(rec)
                self.created_ok[cr.path] = role
                return rec, ""
        return None, "no role could create a record to try this on"

    def _record_route(self, r: Route) -> None:
        param = r.params[0]
        back = self._get_route_for(r)
        record, why = self._record(r)
        if record is None and r.method != "DELETE":  # a change may use a record a list showed: one role's alone, or a shared one with the admin as the reference
            values = self._values(r, param)
            owned = next(((v, o) for v, o in values if o), None)
            shared = next((v for v, o in values if o is None), None) if "admin" in self.roles else None
            if owned:
                record = {"creator": owned[1], "id": owned[0], "marker": None, "seed": True, "collection": self._collection(r)}
            elif shared:
                record = {"creator": "admin", "id": shared, "marker": None, "seed": True, "shared": True, "collection": self._collection(r)}
        if record is None:
            self.result.not_checked.append(f"{r.key}: not checked ({why})")
            return
        for role in self._weak_for(record["creator"], bool(ADMINISH.search(r.path)), False):
            if record.get("gone"):
                record, why = self._record(r)
                if record is None:
                    self.result.not_checked.append(f"{r.key}: not checked for {role} ({why})")
                    continue
            self._try_write(r, param, back, record, role)

    def _try_write(self, r: Route, param: str, back: str | None, record: dict, role: str) -> None:
        cells, creator = self.cells[r.key], record["creator"]
        path = r.path.replace(f":{param}", record["id"])
        before, before2 = self._snap(creator, back, record["id"]), self._snap(creator, back, record["id"])
        usable = bool(before and before2 and before[0] and before[1] and before2[1] and before[2] == before2[2])
        marker = f"snare-marker-{randomness.token_hex(4)}"
        if r.method == "DELETE":
            self.req.own(path)
            a = self.send(role, "DELETE", path)
        else:
            a = self.send(role, r.method, path, self.body_for(r), marker)
        cells[role] = self._status_cell(a)
        if a is None or not 200 <= a["status"] < 300:
            return
        shared = bool(record.get("shared"))
        who = "signed_out" if role == "signed_out" else ("user_b_against_a" if creator in ("A", "B", "member") else "any_user")
        owner_text = {"signed_out": "A signed-out visitor", "user_b_against_a": "Another signed-in user", "any_user": "A signed-in user who is not an admin"}[who]
        verb = {"DELETE": "delete", "POST": "act on", "PUT": "change", "PATCH": "change"}[r.method]
        of = "a record that another account made" if who == "user_b_against_a" else "a record that the admin's account made" if creator == "admin" and not shared else "a shared record" if shared else "a record"
        effect = None
        if usable:
            after = self._snap(creator, back, record["id"])
            if after is not None and after[0]:
                if r.method == "DELETE":
                    if not after[1]:
                        effect = f"{creator} can no longer find the record it could see before"
                        record["gone"] = True
                elif after[1]:
                    if marker in after[2] and marker not in before[2]:
                        effect = f"the marker it wrote is now in the record as {creator} sees it"
                    elif after[2] != before[2]:
                        effect = f"the record {creator} reads changed (it was the same on two reads before)"
        proven = bool(effect) and not (shared and role != "signed_out")  # a signed-in user on a shared record: Snare cannot tell whose it should be
        if effect:
            tail = "" if proven else "; the record is shared, so Snare cannot tell whether this user was meant to change it"
            self._flag(Finding(r, "write_other", "proven" if proven else "suspect", who, role, f"{owner_text} can {verb} {of}: {r.key}" if proven else f"{owner_text} changed {of}: {r.key}",
                               f"{role} sent {r.method} {path} and got {a['status']}; {effect}{tail}", new_public=self._new_public(r)))
        else:
            why = "no read back shows the record" if not back else "the read back showed no change" if usable else "the record could not be read steadily before the write"
            self._flag(Finding(r, "write_other", "suspect", who, role, f"{owner_text} got a success answer from {r.key} on {of}; Snare could not see its effect",
                               f"{role} got {a['status']} from {r.method} {path}; {why}, so it is not called proven", new_public=self._new_public(r)))

    # -- results ------------------------------------------------------------------------------------------------------------------------

    def _flag(self, f: Finding) -> None:
        old = self.finding_of.get(f.route.key)
        if old is not None and (old.state == "proven" or f.state != "proven"):
            return
        self.finding_of[f.route.key] = f
        self.result.findings = [x for x in self.result.findings if x.route.key != f.route.key] + [f]

    def run(self) -> Result:
        try:
            self.read_free()
            self.read_param()
            self.write_phase()
        except Stop as e:
            self.result.not_checked.append(f"Stopped: {str(e)[:200]}. Everything after this point was not checked.")
        for role, why in self.unavailable.items():
            self.result.notes.append(f"Role {role} was not used: {why}")
            if why.startswith("not checked:"):
                self.result.not_checked.append(f"role {role}: {why}")
        for collection, recs in self.made.items():
            self.result.records_left += [f"{collection}/{x['id']} (made by {x['creator']})" for x in recs if x.get("id") and not x.get("gone")]
        out = []
        for r in self.routes:
            cells = {role: self.cells.get(r.key, {}).get(role, UNCHECKED) for role in self.roles}
            f = self.finding_of.get(r.key)
            out.append({"method": r.method, "path": r.path, "source": r.source, "roles": cells, "finding": None})
            out[-1]["_finding"] = f
        self.result.routes = out
        if not self.writes_on and any(r.method in WRITES for r in self.routes):
            self.result.notes.append(f"Write routes were listed but not tried. To try them on a test copy of your app, add {READ_SWITCH}.")
        return self.result


def _no_secrets(text: str, secrets: list[str]) -> str:
    return masked(text, secrets, 400)


def finish(result: Result, repo: Path, secrets: list[str], *, ask: bool) -> Result:
    """Records every flagged route as a suspect, marks the proven ones, gives each finding its id, and fills the matrix's finding keys."""
    from snare_scanner.lanes.shape import finding_id

    for row in result.routes:
        f = row.pop("_finding", None)
        if f is None:
            continue
        fid = finding_id("matrix", f.fingerprint)
        row["finding"] = fid if f.state == "proven" else None
        f.evidence = _no_secrets(f.evidence, secrets)
        sid = suspects.add(repo, method=f.route.method, route=f.route.path, who=f.who.replace("_", " "), reason=f.summary, file=f.route.file, line=f.route.line,
                           reopen=f.state == "proven")
        if f.state == "proven" and sid:
            suspects.mark_proven(repo, sid, {"kind": "matrix", "summary": f.summary}, by="snare_matrix")
        elif sid is None:
            result.notes.append(f"Snare could not record {f.route.key} as a suspect in .snare/suspects.json.")
    if ask:
        result.ask_public = [f"{f.route.method} {f.route.path}" for f in result.findings if f.who == "signed_out" and f.route.method in WRITES and f.kind == "write_other"]
    return result


def settings(repo: Path, env: Mapping[str, str], url: str | None, *, session: str | None = None, resolve=None, allow_remote: bool = False):
    """The request tool's own settings with the matrix's default caps (reads 300, writes 25) unless the person set their own."""
    options = {"resolve": resolve} if resolve else {}
    config = load(repo, env, url, session=session or f"matrix-{randomness.token_hex(4)}", allow_remote=allow_remote, **options)
    file_values, _ = read_env_file(repo)
    explicit = lambda key: bool(env.get(key) or file_values.get(key))
    if not explicit(READ_CAP_KEY):
        config.read_cap = MATRIX_READS
    if not explicit(WRITE_CAP_KEY):
        config.write_cap = MATRIX_WRITES
    from snare_scanner import staging

    staging.clamp(config)  # a remote staging copy keeps the lower remote caps whatever the matrix's own defaults are
    return config


def run_matrix(repo: Path, env: Mapping[str, str], url: str | None, *, routes: list[Route] | None = None, runner=None, sessions=None, client_factory=None,
               resolve=None, sleep: Callable[[float], None] = time.sleep, minutes: int = 5, allow_remote: bool = False) -> Result:
    """The whole matrix for one repository. Raises Refused when the request tool refuses the address or settings (nothing was sent)."""
    config = settings(repo, env, url, resolve=resolve, allow_remote=allow_remote)
    notes: list[str] = []
    if routes is None:
        routes, notes = load_routes(repo, env, runner=runner)
    req = Requester(repo, config, client_factory=client_factory)
    public = list(config.scope.matrix.public) if config.scope is not None else []
    changed, how = public_changes(repo, tuple(public))
    rate = config.scope.caps.rate_per_second if config.scope is not None else 10
    m = Matrix(repo, config, req, routes, public=public, public_changed=changed, sessions=sessions, dead=dead_sessions(repo, config), sleep=sleep, rate=rate,
               deadline=time.monotonic() + 60 * (config.scope.caps.minutes_per_lane if config.scope is not None else minutes) if sleep is time.sleep else None)
    result = m.run()
    result.notes = [*notes, *result.notes]
    if public:
        result.notes.append(f"Public by design list: {len(public)} pattern{'s' if len(public) != 1 else ''}; {how}.")
    if not routes:
        result.notes.append("No route was found in the source, so nothing could be tried.")
    ask = not (config.scope.matrix.present if config.scope is not None else False)
    return finish(result, repo, req.secrets, ask=ask)  # req.secrets also holds what only a run learns: a cookie or token from signing in
