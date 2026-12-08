"""snare fix-guard --base <ref> (early): refuse a fix that touches what must not change.

A fix from your own coding agent may change the app. It may not change the lock that proves the flaw, nor anything that changes HOW the locks run:
the scope file, Snare's own folder, the saved exploits, all of .github/, package.json and the lockfiles, .npmrc and .yarnrc, tsconfig and jsconfig
files, the e2e / playwright / vitest / jest configs, .gitattributes, .gitmodules, any submodule, any symlink and any nested git repository. A fix that
edits the test it must pass, or the program that runs the test, has proven nothing.

Name resolution: e2e resolves a bare name ('e2e', '@e2e-dev/web') through the nearest tsconfig's paths and baseUrl before node_modules. `snare lock` therefore
writes security-tests/tsconfig.json with no extends, baseUrl or paths, and the locks run with --config security-tests/e2e.config.ts. As a second layer this guard
refuses any change whose first path segment is `e2e`, starts with `e2e.`, or is `@e2e-dev`, `node_modules` or `.e2e`; `.pnpmfile.cjs`, `pnpm-workspace.yaml`,
`.pnp.cjs`, `.pnp.loader.mjs`, `bunfig.toml`, and anything under `.yarn/`, `patches/` or `node_modules/` at any depth; and any file that a tsconfig or jsconfig at the
base commit names in a relative `extends`. A package named in `extends` (not a path) is not checked here.

What it reads: `git diff --raw` against the base (renames split into both names, old and new modes), plus files the agent created and did not stage.
Names are compared without case and with `./` and repeated slashes removed. It also refuses a hook in .git/hooks (anything but git's own *.sample
files) and, when you pass --snapshot-file, a .git/config or hooks listing (and .git/info/attributes, .git/info/exclude and objects/info/alternates) that differs from the snapshot taken by `snare fix-guard --snapshot` right
after checkout. Every git call runs with hooks and fsmonitor switched off.

What it does not read: the CONTENT of the app files a fix may change. A change to app code can still be wrong or hostile in ways no path rule sees,
so a person reads the draft pull request. Exit 0 clean, 1 a forbidden change was found, 2 could not tell (git failed): never a pass."""
from __future__ import annotations

import fnmatch
import hashlib
import json
import os
import posixpath
import re
import subprocess
from pathlib import Path

from snare_scanner.lock import CONFIG_NAMES

FORBIDDEN_DIRS = ("security-tests/", ".snare/", ".github/", "exploits/")
FORBIDDEN_FILES = ("snare.scope.toml",)
# Matched on the file's own name at any depth, lower case.
FORBIDDEN_NAMES = ("package.json", "package-lock.json", "npm-shrinkwrap.json", "yarn.lock", "pnpm-lock.yaml", "bun.lockb", "bun.lock",
                   ".npmrc", ".yarnrc", ".yarnrc.yml", ".gitattributes", ".gitmodules", *(n.lower() for n in CONFIG_NAMES))
_EXT = ("ts", "mts", "cts", "js", "mjs", "cjs", "json")
FORBIDDEN_PATTERNS = ("tsconfig*.json", "jsconfig*.json", *(f"{n}.{e}" for n in ("e2e.config", "playwright.config", "vitest.config", "vitest.workspace", "jest.config") for e in _EXT))
# Names that could stand in for e2e or its packages, or change how they are installed. e2e resolves a bare name ('e2e', '@e2e-dev/web') through the nearest
# tsconfig's paths and baseUrl BEFORE node_modules, so a new file with such a name at the root can replace the framework. First path segment only:
FORBIDDEN_FIRST = ("e2e", "@e2e-dev", "node_modules", ".e2e")
FORBIDDEN_FIRST_PREFIX = ("e2e.",)
# Package-manager and install hooks, at any depth: a directory when it ends with "/", else a file name.
FORBIDDEN_ANY_DEPTH_DIRS = (".yarn", "patches", "node_modules")
FORBIDDEN_ANY_DEPTH_FILES = (".pnpmfile.cjs", "pnpm-workspace.yaml", ".pnp.cjs", ".pnp.loader.mjs", "bunfig.toml")
OWN_OUTPUT = (".snare/fix-brief.md", ".snare/report/")  # Snare's own files in a CI checkout: untracked ones are not the agent's change
LINK, SUBMODULE = "120000", "160000"
GIT = ["git", "-c", "core.hooksPath=/dev/null", "-c", "core.fsmonitor=false"]
# What the Claude Code action itself sets in a checkout (the bot's name and the origin address, which may carry its token): not the agent's change.
CONFIG_IGNORED = ("user.name", "user.email", "remote.origin.url", "remote.origin.fetch")


def _norm(p: str) -> str:
    parts = [x for x in p.replace("\\", "/").split("/") if x not in ("", ".")]
    return "/".join(parts).lower()


def forbidden(path: str) -> bool:
    n = _norm(path)
    segs = n.split("/")
    base = segs[-1]
    first = segs[0]
    if (first in FORBIDDEN_FIRST or first.startswith(FORBIDDEN_FIRST_PREFIX) or base in FORBIDDEN_ANY_DEPTH_FILES
            or any(d in segs[:-1] for d in FORBIDDEN_ANY_DEPTH_DIRS)):
        return True
    return (n in FORBIDDEN_FILES or any(n.startswith(d) for d in FORBIDDEN_DIRS) or base in FORBIDDEN_NAMES
            or any(fnmatch.fnmatchcase(base, pat) for pat in FORBIDDEN_PATTERNS) or ".git" in n.split("/"))


def _git(repo: Path, *args: str) -> list[str]:
    r = subprocess.run([*GIT, "-C", str(repo), *args], capture_output=True, text=True, check=False)
    if r.returncode != 0:
        raise RuntimeError(r.stderr.strip()[:200] or "git failed")
    return [x for x in r.stdout.split("\0" if "-z" in args else "\n") if x]


def _raw_diff(repo: Path, base: str) -> list[tuple[str, str, str]]:
    """(old mode, new mode, path) for every changed path; a rename is a delete and an add."""
    tokens = _git(repo, "diff", "--raw", "-z", "--no-renames", "--no-abbrev", base, "--")
    out = []
    for i in range(0, len(tokens) - 1, 2):
        head = tokens[i].lstrip(":").split()
        out.append((head[0], head[1], tokens[i + 1]))
    return out


def touched(repo: Path, base: str) -> tuple[list[tuple[str, str, str]], list[str]]:
    """(changed paths with modes, untracked paths): tracked and committed changes against base, then new files."""
    changed = _raw_diff(repo, base)
    untracked = _git(repo, "ls-files", "-z", "--others", "--exclude-standard")
    return changed, untracked


def _git_path(repo: Path, what: str) -> Path:
    p = Path(_git(repo, "rev-parse", "--git-path", what)[0])
    return p if p.is_absolute() else repo / p


def _hooks_dir(repo: Path) -> Path:
    """Always the repository's own hooks folder: `--git-path hooks` would answer /dev/null once core.hooksPath is set."""
    p = Path(_git(repo, "rev-parse", "--git-common-dir")[0])
    return (p if p.is_absolute() else repo / p) / "hooks"


def _hooks(repo: Path) -> list[str]:
    d = _hooks_dir(repo)
    if not d.is_dir():
        return []
    return sorted(str(p.relative_to(d)) for p in d.rglob("*") if not (p.is_file() and p.name.endswith(".sample")) or p.is_symlink())


def _hooks_listing(repo: Path) -> list[str]:
    d = _hooks_dir(repo)
    return sorted(str(p.relative_to(d)) for p in d.rglob("*")) if d.is_dir() else []


def _config_hash(repo: Path) -> str:
    cfg = _git_path(repo, "config")
    kept = []
    for entry in _git(repo, "config", "--file", str(cfg), "--list", "-z"):
        if entry.split("\n", 1)[0].lower() not in CONFIG_IGNORED:
            kept.append(entry)
    for name in ("config.worktree", "info/attributes", "info/exclude", "objects/info/alternates"):
        extra = _git_path(repo, name)
        if extra.is_file():
            kept.append(f"{name}\n" + extra.read_text(errors="replace"))
    return hashlib.sha256("\0".join(kept).encode()).hexdigest()


_TSCONFIG_NAME = ("tsconfig*.json", "jsconfig*.json")


def _json_loose(text: str):
    """tsconfig is JSON with comments and trailing commas: strip both (outside strings) and parse."""
    out, i, n, in_str = [], 0, len(text), False
    while i < n:
        c = text[i]
        if in_str:
            out.append(c)
            if c == "\\" and i + 1 < n:
                out.append(text[i + 1])
                i += 1
            elif c == '"':
                in_str = False
        elif c == '"':
            in_str = True
            out.append(c)
        elif text.startswith("//", i):
            while i < n and text[i] != "\n":
                i += 1
            continue
        elif text.startswith("/*", i):
            end = text.find("*/", i + 2)
            i = n if end < 0 else end + 2
            continue
        else:
            out.append(c)
        i += 1
    return json.loads(re.sub(r",(\s*[}\]])", r"\1", "".join(out)))


def extended_files(repo: Path, base: str) -> set[str]:
    """Normalised paths of the files that any tsconfig/jsconfig at the base commit names in `extends` by a relative path (the file, with .json, or a folder's tsconfig.json).
    A tsconfig at the base that is not valid JSON-with-comments names nothing here (TypeScript cannot read it either); a git failure raises."""
    names = _git(repo, "ls-tree", "-r", "--name-only", "-z", base)
    found: set[str] = set()
    for name in names:
        if not any(fnmatch.fnmatchcase(name.rsplit("/", 1)[-1].lower(), pat) for pat in _TSCONFIG_NAME):
            continue
        r = subprocess.run([*GIT, "-C", str(repo), "show", f"{base}:{name}"], capture_output=True, check=False)
        if r.returncode != 0:
            raise RuntimeError(f"cannot read {name} at {base}")
        try:
            cfg = _json_loose(r.stdout.decode("utf-8"))
        except (ValueError, UnicodeDecodeError):
            continue
        ext = cfg.get("extends") if isinstance(cfg, dict) else None
        for e in ([ext] if isinstance(ext, str) else ext if isinstance(ext, list) else []):
            if isinstance(e, str) and e.startswith((".", "/")):
                target = posixpath.normpath(posixpath.join(posixpath.dirname(name), e))
                found.update(_norm(t) for t in (target, target + ".json", target + "/tsconfig.json"))
    return found


def snapshot(repo: Path) -> dict:
    return {"config": _config_hash(repo), "hooks": hashlib.sha256("\0".join(_hooks_listing(repo)).encode()).hexdigest()}


def check(repo: Path, base: str, snapshot_file: str | None = None) -> tuple[int, list[str]]:
    if not base or base.startswith("-"):
        return 2, ["The base must be a branch, tag or commit."]
    try:
        _git(repo, "rev-parse", "--verify", "--quiet", base + "^{commit}")
        changed, untracked = touched(repo, base)
        extended = extended_files(repo, base)
        hooks = _hooks(repo)
        now = snapshot(repo)
        before = json.loads(Path(snapshot_file).read_text()) if snapshot_file else None
    except (RuntimeError, OSError, ValueError, KeyError, IndexError) as e:
        return 2, [f"Snare could not read the change against {base} ({e}), so it cannot tell whether the fix is allowed."]
    bad = [p for old, new, p in changed if forbidden(p) or LINK in (old, new) or SUBMODULE in (old, new)]
    bad += [f"{p} (a tsconfig extends it)" for _, _, p in changed if _norm(p) in extended and not forbidden(p)]
    for p in untracked:
        if any(_norm(p).startswith(_norm(o)) for o in OWN_OUTPUT):
            continue
        if _norm(p) in extended and not forbidden(p):
            bad.append(f"{p} (a tsconfig extends it)")
        if forbidden(p) or p.endswith("/") or os.path.islink(repo / p):  # a trailing slash is a nested git repository
            bad.append(p)
    bad += [f".git/hooks/{h} (a git hook)" for h in hooks]
    if before is not None:
        if not isinstance(before, dict) or before.get("config") != now["config"]:
            bad.append(".git/config (changed since checkout)")
        if before.get("hooks") != now["hooks"]:
            bad.append(".git/hooks (the listing changed since checkout)")
    bad = sorted(set(bad))
    return (1, bad) if bad else (0, [])


def run(args, repo: Path, out, err) -> int:
    if args.snapshot:
        if not args.snapshot_file:
            print("--snapshot needs --snapshot-file <path>.", file=err)
            return 2
        try:
            Path(args.snapshot_file).write_text(json.dumps(snapshot(repo)))
        except (RuntimeError, OSError) as e:
            print(f"Snare could not record the snapshot ({e}).", file=err)
            return 2
        print("Recorded a hash of .git/config and the hooks listing.", file=out)
        return 0
    if not args.base:
        print("Give --base <ref> (or --snapshot with --snapshot-file).", file=err)
        return 2
    code, bad = check(repo, args.base, args.snapshot_file)
    if code == 2:
        print(bad[0], file=err)
    elif code == 1:
        print("The fix touches files it must not change, so no pull request is opened:", file=err)
        for p in bad:
            print(f"  {p}", file=err)
        print("Change the app's code only. The lock, its config and package files, snare.scope.toml, .snare/, .github/, links and git's own files stay as they are.", file=err)
    else:
        print("The fix changes none of the protected paths (locks, scope, .snare/, exploits/, .github/, package and lock files, test and TypeScript configs, "
              "git attributes, submodules, links) and git's hooks and config are as at checkout. It says nothing about the app code the fix did change.", file=out)
    return code
