"""snare lock (early): turns every proven flaw into an ordinary e2e test file the person commits.

Inputs: the saved read exploits (exploits/*.json, exploit_files), the proven writes (.snare/proofs/*.json, request_prove) and the proven rule
breaks of snare race (.snare/race-proofs/*.json, race). Output:
security-tests/<name>.e2e.ts, one per proof, plus security-tests/support/snare-lock.ts (the shared checks) and an e2e config. They run with
`npx e2e run --config security-tests/e2e.config.ts`: no model, no agent step, no Snare account.

Why Python and not Node: the exploit and proof readers, their validation rules (path_problem, NAME, the ownership word of an access read) and
the saved-file safety rules already live here, so the compiler reads a file exactly as `snare exploit run` does and cannot disagree with it.
The generated files are TypeScript because that is what e2e runs.

Each lock checks two things, so a broken app never passes: the ATTACK is blocked (B cannot read A's record; the weaker role's marked write does
not show up) AND the CONTROL still works (A still reads its record; the authorised role's write still shows up). A check that cannot run fails
with a plain message. No password or cookie is ever written: the e2e config reads accounts from the person's shell or their own untracked
.snare/local.env, and the sign-in fills them through e2e's credentials handle.

A file Snare wrote carries a header with a hash of its own text. If the person edits it, the hash no longer matches, and Snare reports the file
instead of overwriting it."""
from __future__ import annotations

import hashlib
import json
import os
import re
from dataclasses import dataclass, field
from pathlib import Path

from snare_scanner import exploit_files, exploit_replay, race, request_prove
from snare_scanner.exploit_files import NAME

DIR = "security-tests"
SUPPORT = "support/snare-lock.ts"
VERSION = 1
HEADER = re.compile(r"// snare-lock v(\d+) (?:source=(\S+) )?sha256=([0-9a-f]{64})")
CONFIG_NAMES = ("e2e.config.ts", "e2e.config.mts", "e2e.config.js", "e2e.config.mjs")
ROLE = {"signed-out": "signed_out"}
HERE = Path(__file__).resolve().parent / "lock_support"


class CannotLock(Exception):
    """This proof cannot be made into a lock, with the plain reason."""


@dataclass
class Source:
    kind: str  # read, write or race
    name: str  # the proof's own name
    origin: str  # exploits/<name>.json or .snare/proofs/<name>.json
    title: str
    file: str  # security-tests/<file>.e2e.ts
    text: str | None = None  # the lock's file text, None when it cannot be made
    spec: dict | None = None
    reason: str | None = None


# -- the text of a lock ---------------------------------------------------------------------------------------------------------------

def wrap(body: str, origin: str | None) -> str:
    """The file text: one header line with the hash of everything after it."""
    digest = hashlib.sha256(body.encode("utf-8")).hexdigest()
    where = f"source={origin} " if origin else ""
    return f"// snare-lock v{VERSION} {where}sha256={digest}\n{body}"


def state_of(text: str) -> str:
    """ours (Snare's text, unchanged), edited (a Snare file the person changed) or foreign (no header: not a Snare file)."""
    head, _, body = text.partition("\n")
    m = HEADER.fullmatch(head.strip())
    if not m:
        return "foreign"
    return "ours" if hashlib.sha256(body.encode("utf-8")).hexdigest() == m.group(3) else "edited"


def _js(value) -> str:
    return json.dumps(value, indent=2, ensure_ascii=True)


def _role(identity: str) -> str:
    return ROLE.get(identity, identity)


def read_spec(exploit: exploit_files.Exploit) -> dict:
    """The data of one access-read lock, or CannotLock. The record rule is exploit_replay's own: the record is found at run time in account
    A's list page, never from a fixed id."""
    if exploit.klass != "access-read":
        raise CannotLock(f"the class {exploit.klass} is not made into a test file yet (early: only reads of another account's record and proven writes are).")
    try:
        name, word = exploit_replay.Replay.record_var(exploit)
    except exploit_replay._Stop as e:
        raise CannotLock(str(e)) from None
    capture = exploit.vars[name].capture
    control_id = exploit.works_if["control"]
    owner = next(s.as_ for s in exploit.steps if s.id == control_id)
    nolist = exploit_replay.NO_LIST
    if capture is None or capture.as_ != owner or owner != "A":
        raise CannotLock(nolist)
    if capture.link is not None:
        before = capture.link.split("?", 1)[0].split("/")
        same = "{" + name + "}" in before and before[before.index("{" + name + "}") - 1] == word
    else:
        same = word in (capture.path.rstrip("/").rsplit("/", 1)[-1], (capture.json or "").split(".", 1)[0])
    if not same:
        raise CannotLock(nolist)
    record = {"name": name, "word": word, "list": capture.path}
    if capture.link is not None:
        record["link"] = capture.link
    else:
        record["json"] = capture.json
    return {"owner": _role(owner), "record": record,
            "controls": [{"as": _role(s.as_), "path": s.path} for s in exploit.steps if s.role == "control"],
            "attacks": [{"as": _role(s.as_), "path": s.path} for s in exploit.steps if s.role == "attack"],
            "min": exploit.works_if.get("min", 1)}


def write_spec(candidate: dict) -> dict:
    problem = request_prove.validate(candidate)
    if problem or candidate.get("kind") != "write":
        raise CannotLock(f"the proof is refused: {problem or 'only a write is kept'}")
    rb = candidate["read_back"]
    return {"weaker": candidate["as"], "authorised": rb["as"],
            "write": {"method": candidate["method"], "path": candidate["path"], "json": candidate["json"]}, "readBack": {"path": rb["path"]}}


def race_spec(rule: race.Rule) -> dict:
    return race.lock_spec(rule)


def _title(text: str) -> str:
    return re.sub(r"[^\x20-\x7e]", "?", text)[:160]


def render(kind: str, title: str, spec: dict, origin: str) -> str:
    if kind == "race":
        said = f"{_title(title)} (lock: the rule holds under a burst, and the feature still works)"
        notes = ("// Keeps two things true: a burst of identical requests breaks none of the rule you stated, AND at least one request of the burst still succeeds.\n"
                 "// It sends the burst to your TEST copy each run, deletes nothing and needs SNARE_REQUEST_WRITES=yes from you. Reset the test data it changes.\n")
    elif kind == "read":
        said = f"{_title(title)} (lock: blocked, and the owner can still open it)"
        notes = ("// Keeps two things true: the attackers below cannot read account A's record, AND account A still can.\n"
                 "// The record is found at run time on A's own list page; nothing here is a fixed id, a password or a cookie.\n")
    else:
        said = f"{_title(title)} (lock: blocked, and the authorised role can still do it)"
        notes = ("// Keeps two things true: the weaker role's marked write does not show up for the authorised role, AND the authorised role's write still does.\n"
                 "// It writes two marked records to your TEST copy per run (fresh markers each time) and deletes nothing: needs SNARE_REQUEST_WRITES=yes from you.\n")
    body = (f"{notes}// Edit this file if you like: snare lock will then leave it alone and tell you.\n"
            "import { test } from '@e2e-dev/web';\nimport { lock } from './support/snare-lock.ts';\n\n"
            f"test({json.dumps(said)}, async ({{ app, browser, request }}) => {{\n"
            f"  await lock.{kind}({{ app, browser, request }}, {_js(spec).replace(chr(10), chr(10) + '  ')});\n}});\n")
    return wrap(body, origin)


CONFIG = """// The e2e config for the lock files in security-tests/. Made by snare lock; it keeps three promises:
//  - no run sends e2e's anonymous usage telemetry (run: npx e2e run --config security-tests/e2e.config.ts);
//  - requests go to your own machine only, unless a staging consent you made (snare staging allow) AND two variables you set in your own shell allow one host;
//  - no password is in any file: accounts come from your shell or your own untracked .snare/local.env.
import { existsSync, readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import { defineConfig } from 'e2e';
import { web } from '@e2e-dev/web';

process.env.E2E_TELEMETRY_DISABLED ??= '1';
process.env.DO_NOT_TRACK ??= '1';

const root = fileURLToPath(new URL('%(root)s', import.meta.url));
process.env.SNARE_LOCK_ROOT = root;

const ROLES = { A: 'A', B: 'B', member: 'MEMBER', admin: 'ADMIN' } as const;
const KEYS = new Set(['SNARE_APP_URL', 'SNARE_SIGN_IN_URL', 'SNARE_REQUEST_WRITES', 'SNARE_PREFER_SESSION',
  ...Object.values(ROLES).flatMap((l) => [`SNARE_${l}_USERNAME`, `SNARE_${l}_PASSWORD`])]);
const saved: Record<string, string> = {};
const file = `${root}/.snare/local.env`;
if (existsSync(file)) {
  for (const line of readFileSync(file, 'utf8').split('\\n')) {
    const m = /^\\s*(?:export\\s+)?([A-Z][A-Z0-9_]*)\\s*=\\s*(.*?)\\s*$/.exec(line);
    if (m && KEYS.has(m[1])) saved[m[1]] = m[2].replace(/^(['"])(.*)\\1$/, '$2');
  }
}
const get = (key: string) => process.env[key] || saved[key];
// SNARE_SIGN_IN_URL, SNARE_REQUEST_WRITES and SNARE_PREFER_SESSION are read by the checks themselves from the environment.
for (const k of ['SNARE_SIGN_IN_URL', 'SNARE_REQUEST_WRITES', 'SNARE_PREFER_SESSION']) if (get(k)) process.env[k] = get(k);

const url = get('SNARE_APP_URL') || 'http://localhost:3000';
const host = new URL(url).hostname.toLowerCase().replace(/^\\[|\\]$/g, '');
const local = host === 'localhost' || host.endsWith('.localhost') || host === '::1' || /^127(\\.\\d{1,3}){3}$/.test(host);
if (!local) {
  // The host is never written into a lock or this file: it comes from your shell at run time. The consent file itself is checked before every request.
  if (process.env.SNARE_LOCK_ALLOW_REMOTE !== 'yes' || process.env.SNARE_STAGING_HOST !== host || new URL(url).protocol !== 'https:') {
    throw new Error(`SNARE LOCK: ${new URL(url).host} is not on this machine, so nothing was sent. These tests are for a local or test copy of your own app. ` +
      'To use a remote staging copy you own or may test, run snare staging allow in your own terminal, then set SNARE_LOCK_ALLOW_REMOTE=yes and SNARE_STAGING_HOST=<the host> in your own shell (a file cannot set them) and use an https address.');
  }
}

const credentials: Record<string, { username: string; password: string }> = {};
for (const [role, label] of Object.entries(ROLES)) {
  const username = get(`SNARE_${label}_USERNAME`);
  const password = get(`SNARE_${label}_PASSWORD`);
  if (!username || !password) continue;
  if (password.length < 8) throw new Error(`SNARE LOCK: SNARE_${label}_PASSWORD must be at least 8 characters.`);
  credentials[role] = { username, password };
}

export default defineConfig({
  tests: ['%(glob)s'],
  retries: 0,
  targets: [{ engine: web(), app: { url } }],
  ...(Object.keys(credentials).length ? { credentials } : {}),
});
"""


def support_text() -> str:
    return wrap((HERE / "snare-lock.ts").read_text(encoding="utf-8"), None)


def config_text() -> str:
    """The config always lives in security-tests/ (run: npx e2e run --config security-tests/e2e.config.ts), so the nearest tsconfig is ours."""
    return wrap(CONFIG % {"root": "../", "glob": "*.e2e.ts"}, None)


# e2e resolves a bare name ('e2e', '@e2e-dev/web') through the nearest tsconfig's paths and baseUrl BEFORE node_modules. The lock folder gets a
# tsconfig of its own with none of them (and no extends), so a file added at the repository root cannot stand in for the framework.
TSCONFIG = '{\n  "compilerOptions": {\n    "strict": true,\n    "module": "esnext",\n    "moduleResolution": "bundler",\n    "target": "es2022",\n    "noEmit": true\n  }\n}\n'
RUN_COMMAND = f"npx e2e run --config {DIR}/e2e.config.ts"


# -- the inputs -----------------------------------------------------------------------------------------------------------------------

def sources(repo: Path) -> tuple[list[Source], list[str]]:
    """Every proof that could become a lock (with its text, or the reason it cannot), and problems with the proof folders."""
    out: list[Source] = []
    problems: list[str] = []
    exploits, errors = exploit_files.load_dir(repo)
    problems += [f"{e.path}: {e.message}" for e in errors]
    for e in exploits:
        s = Source("read", e.name, f"exploits/{e.name}.json", e.title, e.name)
        try:
            s.spec = read_spec(e)
            s.text = render("read", e.title, s.spec, s.origin)
        except CannotLock as why:
            s.reason = str(why)
        out.append(s)
    folder = repo / request_prove.PROOFS
    if (repo / ".snare").is_symlink() or folder.is_symlink():
        problems.append(".snare or .snare/proofs is a link, so Snare did not read the proven writes.")
    elif folder.is_dir():
        for p in sorted(folder.glob("*.json")):
            name = p.stem
            if not NAME.fullmatch(name) or p.is_symlink():
                problems.append(f".snare/proofs/{p.name}: rename it with lower case letters, digits and dashes (and no link).")
                continue
            candidate, why = request_prove.load_proof(repo, name)
            s = Source("write", name, f"{request_prove.PROOFS}/{name}.json", name, name)
            if candidate is None:
                s.reason = why
            else:
                try:
                    s.title = f"{candidate['as']} can {candidate['method']} {candidate['path']}"
                    s.spec = write_spec(candidate)
                    s.text = render("write", s.title, s.spec, s.origin)
                except CannotLock as why2:
                    s.reason = str(why2)
            out.append(s)
    folder = repo / race.PROOFS
    if (repo / ".snare").is_symlink() or folder.is_symlink():
        problems.append(f".snare or {race.PROOFS} is a link, so Snare did not read the proven races.")
    elif folder.is_dir():
        for p in sorted(folder.glob("*.json")):
            name = p.stem
            if not NAME.fullmatch(name) or p.is_symlink():
                problems.append(f"{race.PROOFS}/{p.name}: rename it with lower case letters, digits and dashes (and no link).")
                continue
            rule, why = race.load_proof(repo, name)
            s = Source("race", name, f"{race.PROOFS}/{name}.json", name, name)
            if rule is None:
                s.reason = why
            else:
                s.title = rule.sentence
                s.spec = race_spec(rule)
                s.text = render("race", s.title, s.spec, s.origin)
            out.append(s)
    taken: set[str] = set()
    for s in out:  # one file per proof: a read and a write of the same name do not share a file
        if s.file in taken:
            s.file = f"{s.name}-{s.kind}"
            if s.spec:
                s.text = render(s.kind, s.title, s.spec, s.origin)
        taken.add(s.file)
    return out, problems


# -- writing --------------------------------------------------------------------------------------------------------------------------

@dataclass
class Report:
    written: list[str] = field(default_factory=list)
    updated: list[str] = field(default_factory=list)
    unchanged: list[str] = field(default_factory=list)
    edited: list[str] = field(default_factory=list)
    skipped: list[tuple[str, str]] = field(default_factory=list)
    problems: list[str] = field(default_factory=list)
    notes: list[str] = field(default_factory=list)

    def as_dict(self) -> dict:
        return {"written": self.written, "updated": self.updated, "unchanged": self.unchanged, "edited": self.edited,
                "skipped": [{"proof": n, "reason": r} for n, r in self.skipped], "problems": self.problems, "notes": self.notes}


def _safe(repo: Path) -> Path:
    folder = repo / DIR
    if folder.is_symlink() or (folder.exists() and not folder.is_dir()) or (folder / "support").is_symlink():
        raise CannotLock(f"{DIR} is a link or not a folder, so nothing was written.")
    return folder


def _put(path: Path, text: str, rel: str, report: Report) -> None:
    """Writes one file Snare owns: new files are created, Snare's own unchanged files are refreshed, and a file the person edited is kept."""
    if path.is_symlink() or (path.exists() and not path.is_file()):
        report.edited.append(rel)
        return
    if path.exists():
        current = path.read_text(encoding="utf-8", errors="replace")
        mine = state_of(current)
        if mine != "ours":
            report.edited.append(rel)
            return
        if current == text:
            report.unchanged.append(rel)
            return
        report.updated.append(rel)
    else:
        report.written.append(rel)
    path.parent.mkdir(parents=True, exist_ok=True)
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC | getattr(os, "O_NOFOLLOW", 0), 0o644)
    with os.fdopen(fd, "w", encoding="utf-8") as fh:
        fh.write(text)


def _put_tsconfig(folder: Path, report: Report) -> None:
    """Always exactly our text: a tsconfig here that maps names or extends another one is put back (JSON has no room for a header)."""
    path = folder / "tsconfig.json"
    rel = f"{DIR}/tsconfig.json"
    if path.is_symlink() or (path.exists() and not path.is_file()):
        report.problems.append(f"{rel} is a link or not a file, so the locks may resolve names from a tsconfig Snare did not write. Remove it and run snare lock again.")
        return
    if path.exists():
        if path.read_text(encoding="utf-8", errors="replace") == TSCONFIG:
            report.unchanged.append(rel)
            return
        report.updated.append(rel)
    else:
        report.written.append(rel)
    path.parent.mkdir(parents=True, exist_ok=True)
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC | getattr(os, "O_NOFOLLOW", 0), 0o644)
    with os.fdopen(fd, "w", encoding="utf-8") as fh:
        fh.write(TSCONFIG)


def compile_all(repo: Path, names: list[str] | None = None) -> Report:
    report = Report()
    found, report.problems = sources(repo)
    chosen = [s for s in found if names is None or s.name in names or s.file in names]
    if names:
        missing = [n for n in names if not any(s.name == n or s.file == n for s in found)]
        if missing:
            report.problems.append(f"No proof is named {missing[0]}. Proofs: " + (", ".join(s.name for s in found) or "none (save one with snare exploit save or snare request prove --save)") + ".")
    try:
        folder = _safe(repo)
    except CannotLock as e:
        report.problems.append(str(e))
        return report
    made = [s for s in chosen if s.text]
    report.skipped = [(s.origin, s.reason or "") for s in chosen if not s.text]
    if not made:
        return report
    for s in made:
        _put(folder / f"{s.file}.e2e.ts", s.text, f"{DIR}/{s.file}.e2e.ts", report)
    _put(folder / SUPPORT, support_text(), f"{DIR}/{SUPPORT}", report)
    _put(folder / "e2e.config.ts", config_text(), f"{DIR}/e2e.config.ts", report)
    _put_tsconfig(folder, report)
    if any((repo / n).exists() for n in CONFIG_NAMES):
        report.notes.append(f"Your own e2e config at the root was not touched and is not used by the locks. Run them with: {RUN_COMMAND}")
    return report


def list_locks(repo: Path) -> list[dict]:
    """One row per proof: whether its lock is missing, current, out of date, edited or cannot be made. Plus locks whose proof is gone."""
    found, _ = sources(repo)
    rows: list[dict] = []
    seen: set[str] = set()
    for s in found:
        path = repo / DIR / f"{s.file}.e2e.ts"
        seen.add(path.name)
        if not s.text:
            status = "cannot be made"
        elif not path.exists():
            status = "missing"
        else:
            current = path.read_text(encoding="utf-8", errors="replace")
            status = "edited by you" if state_of(current) != "ours" else "current" if current == s.text else "out of date"
        rows.append({"proof": s.origin, "kind": s.kind, "lock": f"{DIR}/{s.file}.e2e.ts", "status": status, **({"reason": s.reason} if s.reason else {})})
    folder = repo / DIR
    if folder.is_dir() and not folder.is_symlink():
        for p in sorted(folder.glob("*.e2e.ts")):
            if p.name not in seen:
                rows.append({"proof": None, "kind": None, "lock": f"{DIR}/{p.name}", "status": "no proof file for it" if state_of(p.read_text(encoding="utf-8", errors="replace")) != "foreign" else "yours (not made by Snare)"})
    return rows
