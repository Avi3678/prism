"""Attack files: plain-English attacks kept next to the customer's code, one sentence per file in attacks/*.md."""
from __future__ import annotations

import hashlib
import re
from pathlib import Path

from pydantic import BaseModel

from snare_scanner.attackers import ACCESS_DEFAULT, ATTACKER_LANE, ROSTER, normalise
from snare_scanner.pr import read_small

DIR = "attacks"
MAX_FILES, MAX_BYTES, MIN_SENTENCE, MAX_SENTENCE, MAX_USERS = 50, 2_000, 8, 200, 10_000
NAME = re.compile(r"[a-z0-9][a-z0-9-]{0,62}\.md")
OPTION = re.compile(r"(kind|users)\s*:\s*(.*)", re.I)
FRONT = re.compile(r"(attackers|tags|kind|users)\s*:\s*(.*)", re.I)
TAG = re.compile(r"[a-z0-9-]{1,30}")
MAX_TAGS = 10
CONTROL = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]")
KINDS = ("access", "abuse", "load", "works")
HOSTED_WORKS = "Regular-use journeys (kind: works) run only from the local command for now (early access), so Snare's hosted runs skip this file."
# The same two patterns as classifyCheck in app/src/lib/checks.ts. Keep them in step.
LOAD = re.compile(r"(\d{1,5})\s+(people|users|visitors|customers)\b.*\b(at once|at the same time|together)|\bholds?\s+(\d{1,5})\s+(people|users)", re.I)
ABUSE = re.compile(r"\bcannot be used to\b|\b(drain|burn|run up|spam|abuse)\b|\bfree plan twice\b|\bonly once\b", re.I)


class AttackFile(BaseModel):
    path: str
    sentence: str
    kind: str
    users: int | None = None
    content_hash: str
    attackers: list[str] = []  # roster ids from the front matter; empty means the kind's default. Not part of content_hash.
    tags: list[str] = []  # labels for snare attack --tags. Not part of content_hash.


class AttackFileError(BaseModel):
    path: str
    message: str


def classify(sentence: str) -> tuple[str, int | None]:
    m = LOAD.search(sentence)
    if m:
        return "load", int(m.group(1) or m.group(4))
    if ABUSE.search(sentence):
        return "abuse", None
    return "access", None


def content_hash(sentence: str, kind: str, users: int | None) -> str:
    """Covers only what the attack means, so a new note or a blank line never throws a recording away."""
    return hashlib.sha256(f"v1\n{kind}\n{users or ''}\n{sentence}".encode("utf-8")).hexdigest()


def parse(path: str, text: str) -> AttackFile | AttackFileError:
    def err(message: str) -> AttackFileError:
        return AttackFileError(path=path, message=message)

    text = text.lstrip("﻿")
    if CONTROL.search(text):
        return err("This file holds characters that are not plain text.")
    parts: list[str] = []
    options: dict[str, str] = {}
    front: dict[str, str] = {}
    ended = False
    lines = text.splitlines()
    start = 0
    if lines and lines[0].strip() == "---":
        close = next((i for i in range(1, len(lines)) if lines[i].strip() == "---"), None)
        if close is None:
            return err("The front matter starting on line 1 has no closing ---.")
        for n, raw in enumerate(lines[1:close], 2):
            line = raw.strip()
            if not line or line.startswith("#"):
                continue
            fm = FRONT.fullmatch(line)
            if not fm:
                return err(f"Line {n} is not understood. Front matter allows attackers:, tags:, kind: and users:.")
            key = fm.group(1).lower()
            if key in front:
                return err(f"Line {n} repeats '{key}:'. Keep one.")
            front[key] = fm.group(2).strip()
        start = close + 1
    for n, raw in enumerate(lines[start:], start + 1):
        line = raw.strip()
        if not line or line.startswith("#"):
            ended = ended or bool(parts)
            continue
        m = OPTION.fullmatch(line)
        if not m and not ended:
            parts.append(line)
            continue
        if not m:
            return err(f"Line {n} is not understood. After the sentence, only 'kind:' and 'users:' lines and notes starting with # are allowed.")
        if not parts:
            return err("Write the attack as one sentence before any 'kind:' or 'users:' line.")
        key = m.group(1).lower()
        if key in options or key in front:
            return err(f"Line {n} repeats '{key}:'. Keep one.")
        options[key] = m.group(2).strip().lower()
        ended = True
    for key in ("kind", "users"):
        if key in front:
            options[key] = front[key].lower()
    sentence = " ".join(" ".join(parts).split())
    if not sentence:
        return err("This file has no attack yet. Write one sentence saying what must stay true.")
    if len(sentence) < MIN_SENTENCE:
        return err(f"The sentence is too short. Write at least {MIN_SENTENCE} characters.")
    if len(sentence) > MAX_SENTENCE:
        return err(f"The sentence is {len(sentence)} characters long. Keep it to {MAX_SENTENCE} or fewer.")
    guess_kind, guess_users = classify(sentence)
    kind = options.get("kind", guess_kind)
    if kind not in KINDS:
        return err("'kind:' must be access, abuse, load or works.")
    users: int | None = None
    if "users" in options:
        if kind != "load":
            return err("'users:' only works with 'kind: load'.")
        if not re.fullmatch(r"\d{1,5}", options["users"]) or not 1 <= int(options["users"]) <= MAX_USERS:
            return err(f"'users:' must be a whole number from 1 to {MAX_USERS}.")
        users = int(options["users"])
    elif kind == "load":
        users = guess_users
    if kind == "load" and (users is None or not 1 <= users <= MAX_USERS):
        return err(f"A load attack needs a number of people from 1 to {MAX_USERS}. Add a line like 'users: 25'.")
    attackers: list[str] = []
    if "attackers" in front:
        names = [x for x in (n.strip() for n in front["attackers"].split(",")) if x]
        if not names:
            return err("'attackers:' needs at least one name, for example 'attackers: another customer, signed-out visitor'.")
        for name in names:
            rid = normalise(name)
            if rid is None:
                return err(f"'{name}' is not an attacker Snare has. The attackers are: {', '.join(ROSTER)}.")
            if rid not in ACCESS_DEFAULT:
                return err(f"{rid} runs in the {ATTACKER_LANE[rid]} lane: add --lanes {ATTACKER_LANE[rid]}.")
            if rid not in attackers:
                attackers.append(rid)
        if kind not in ("access", "works"):
            return err("'attackers:' only narrows access files (another customer, signed-out visitor).")
    tags: list[str] = []
    if "tags" in front:
        for t in (x.strip().lower() for x in front["tags"].split(",")):
            if not t:
                continue
            if not TAG.fullmatch(t):
                return err(f"Tag '{t[:40]}' is not allowed. Use lower case letters, numbers and dashes, up to 30 characters.")
            if t not in tags:
                tags.append(t)
        if len(tags) > MAX_TAGS:
            return err(f"Use at most {MAX_TAGS} tags.")
    return AttackFile(path=path, sentence=sentence, kind=kind, users=users, content_hash=content_hash(sentence, kind, users),
                      attackers=attackers, tags=tags)


def load_dir(repo: Path) -> tuple[list[AttackFile], list[AttackFileError]]:
    """Every attack file directly inside attacks/, and one plain error for each file that cannot be used. Never follows a link."""
    root = repo / DIR
    if root.is_symlink() or not root.is_dir():
        return [], []
    try:
        names = sorted(p.name for p in root.iterdir())
    except OSError:
        return [], []
    attacks: list[AttackFile] = []
    errors: list[AttackFileError] = []
    seen = 0
    for name in names:
        if name.startswith(".") or name == "README.md" or not name.lower().endswith(".md"):
            continue
        seen += 1
        if seen > MAX_FILES:
            errors.append(AttackFileError(path=DIR, message=f"Only the first {MAX_FILES} attack files are read. Remove some."))
            break
        if not NAME.fullmatch(name):
            shown = re.sub(r"[^A-Za-z0-9._ -]", "?", name)[:80]
            errors.append(AttackFileError(path=f"{DIR}/{shown}", message="Rename this file using lower case letters, numbers and dashes, ending in .md."))
            continue
        path = f"{DIR}/{name}"
        p = root / name
        if p.is_symlink() or not p.is_file():
            errors.append(AttackFileError(path=path, message="This is not a regular file, so it was skipped."))
            continue
        text = read_small(p, MAX_BYTES)
        if text is None:
            errors.append(AttackFileError(path=path, message=f"This file is larger than {MAX_BYTES} bytes. Keep one short attack per file."))
            continue
        got = parse(path, text)
        (attacks if isinstance(got, AttackFile) else errors).append(got)
    return attacks, errors


def sync(repo: Path, job, store) -> dict | None:
    """Reads attacks/ from a fresh clone of the default branch and saves it as checks. It must never fail the scan, so it never raises."""
    try:
        attacks, errors = load_dir(repo)
        # The hosted runner has no code to act out a journey, and its checks table has no such kind: say so instead of saving it.
        errors += [AttackFileError(path=a.path, message=HOSTED_WORKS) for a in attacks if a.kind == "works"]
        return store.sync_attacks(job.workspace_id, job.repository_id, [a.model_dump(exclude={"attackers", "tags"}) for a in attacks if a.kind != "works"], [e.model_dump() for e in errors])
    except Exception:
        return None


def problems(repo: Path) -> list[dict]:
    """The file mistakes in a clone's attacks/ folder, for a pull request card. Saves nothing and never raises."""
    try:
        return [e.model_dump() for e in load_dir(repo)[1]]
    except Exception:
        return []
