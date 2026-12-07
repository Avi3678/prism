"""prism attack --changed-since <ref>: the files a change touched, read with git on this machine (git diff against the merge base, plus
uncommitted and new files; never a fetch), and the routes of a file-based router they are. A route with a [param], :param or $param segment
has no concrete address, so it is listed and never opened. This narrows only two things: the crawl's first start paths and what the pentest
lane is told. Every attack file and every other lane still checks the whole app."""
from __future__ import annotations

import os
import re
import subprocess
from dataclasses import dataclass
from pathlib import Path

from prism_scanner.exploit_files import DIR, FILE_NAME

# A branch, tag or commit. It never starts with "-", so git can never read it as an option, and ".." (a range) is refused.
REF = re.compile(r"[A-Za-z0-9_][A-Za-z0-9._/@^~{}-]{0,99}")
MAX_FILES, MAX_ROUTES, MAX_LISTED = 500, 20, 50
GIT_TIMEOUT_S = 20
BAD_REF = "--changed-since needs a branch, tag or commit, like main or origin/main ({ref!r} is not one)."
# (pattern on the path inside the repository, how its route part is written). Group "r" is the route part.
RULES = (
    (re.compile(r"(?:src/)?app/(?P<r>(?:[^/]+/)*)(?:page|route)\.(?:tsx|ts|jsx|js|mdx)"), "folder"),  # Next.js app router
    (re.compile(r"src/routes/(?P<r>(?:[^/]+/)*)\+(?:page(?:\.server)?\.(?:svelte|ts|js)|server\.(?:ts|js))"), "folder"),  # SvelteKit
    (re.compile(r"server/api/(?P<r>.+?)\.(?:ts|js)"), "api"),  # Nuxt server routes
    (re.compile(r"(?:src/)?pages/(?P<r>.+?)\.(?:tsx|ts|jsx|js|mdx|md|vue|astro)"), "file"),  # Next.js pages, Nuxt and Astro pages
)


@dataclass(frozen=True)
class Changed:
    ref: str
    files: tuple[str, ...]
    routes: tuple[str, ...]  # concrete paths: the crawl may open them
    patterns: tuple[str, ...]  # routes with a parameter: listed only
    truncated: bool = False  # more than MAX_FILES files changed; only the first were read


def route_of(path: str) -> tuple[str, bool] | None:
    """(route, has a parameter) for a file of a file-based router, or None."""
    for rule, how in RULES:
        m = rule.fullmatch(path)
        if not m:
            continue
        parts = [p for p in m["r"].split("/") if p]
        if how == "api":
            parts = ["api", *parts]
        if how == "file" and parts and parts[-1] == "index":
            parts = parts[:-1]
        out, dynamic = [], False
        for p in parts:
            if (p.startswith("(") and p.endswith(")")) or p.startswith("@"):
                continue  # route groups and parallel slots are not part of the address
            if p.startswith("_"):
                return None  # private folders, _app, _document and _error are not routes
            dynamic = dynamic or "[" in p or p.startswith((":", "$"))
            out.append(p)
        return "/" + "/".join(out), dynamic
    return None


def changed(ref: str, files: list[str]) -> Changed:
    kept = list(dict.fromkeys(files))
    routes, patterns = [], []
    for f in kept[:MAX_FILES]:
        found = route_of(f)
        if found:
            (patterns if found[1] else routes).append(found[0])
    return Changed(ref, tuple(kept[:MAX_FILES]), tuple(dict.fromkeys(routes))[:MAX_ROUTES], tuple(dict.fromkeys(patterns))[:MAX_ROUTES],
                   len(kept) > MAX_FILES)


def read(repo: Path, ref: str, run=subprocess.run) -> tuple[Changed | None, str | None]:
    if not REF.fullmatch(ref or "") or ".." in ref:
        return None, BAD_REF.format(ref=(ref or "")[:40])
    git = ["git", "-c", "core.fsmonitor=false", "-C", str(repo)]

    def call(*args):
        return run([*git, *args], capture_output=True, text=True, timeout=GIT_TIMEOUT_S, stdin=subprocess.DEVNULL)

    try:
        known = call("rev-parse", "--verify", "--quiet", "--end-of-options", f"{ref}^{{commit}}")
        if known.returncode != 0:
            if "not a git repository" in (known.stderr or "").lower():
                return None, "--changed-since needs a git repository: --dir is not inside one."
            return None, f"--changed-since {ref}: git does not know that branch, tag or commit here. In CI, fetch the full history (fetch-depth: 0)."
        diff = call("diff", "--name-only", "-z", "--no-renames", "--merge-base", ref, "--")
        new = call("ls-files", "--others", "--exclude-standard", "-z", "--full-name")
    except (OSError, subprocess.SubprocessError):
        return None, "--changed-since needs git on this machine."
    if diff.returncode != 0 or new.returncode != 0:
        return None, f"--changed-since {ref}: git diff did not work here. It needs git 2.30 or newer and a history shared with {ref}."
    files = sorted(f for f in {*diff.stdout.split("\0"), *new.stdout.split("\0")} if f)
    return changed(ref, files), None


def deleted_exploits(repo: Path, ref: str, run=subprocess.run) -> tuple[str, ...]:
    """The committed exploit files (exploits/<name>.json, relative to the folder) that the change since the merge base with ref removed,
    committed or not. A rename counts: the file under the old name is gone. Asked on its own, so the file cap of read() never hides one.
    () when git cannot say."""
    if not REF.fullmatch(ref or "") or ".." in ref:
        return ()
    argv = ["git", "-c", "core.fsmonitor=false", "-C", str(repo), "diff", "--name-only", "-z", "--no-renames", "--relative", "--diff-filter=D",
            "--merge-base", ref, "--", DIR]
    try:
        r = run(argv, capture_output=True, text=True, timeout=GIT_TIMEOUT_S, stdin=subprocess.DEVNULL)
    except (OSError, subprocess.SubprocessError):
        return ()
    if r.returncode != 0:
        return ()
    gone = [f for f in r.stdout.split("\0") if f.startswith(f"{DIR}/") and FILE_NAME.fullmatch(f[len(DIR) + 1:])]
    return tuple(sorted(f for f in gone if not os.path.lexists(repo / f)))


def removed_exploits(repo: Path, ref: str | None) -> tuple[str, ...]:
    """deleted_exploits against ref, or with none against the merge base with origin/HEAD, else HEAD (only deletions not committed yet),
    the same choice prism check makes. A shallow checkout has no history to compare with, so there nothing committed can be seen."""
    for base in ((ref,) if ref else ("origin/HEAD", "HEAD")):
        if read(repo, base)[1] is None:
            return deleted_exploits(repo, base)
    return ()


def deleted_line(path: str) -> str:
    return f"{path} was deleted in this change: that attack is no longer checked."


def _n(count: int, word: str) -> str:
    return f"{count} {word}{'' if count == 1 else 's'}"


def describe(c: Changed, crawl_runs: bool, pentest_runs: bool) -> list[str]:
    """Three lines printed on every --changed-since run: what changed, what was narrowed, and that nothing else was."""
    files = _n(len(c.files), "file") + (f" (only the first {MAX_FILES} were read)" if c.truncated else "")
    shown = ", ".join(c.routes[:5]) + (", ..." if len(c.routes) > 5 else "")
    routes = f"{_n(len(c.routes), 'route')} Prism can open ({shown})" if c.routes else "no route Prism can open"
    params = f", and {len(c.patterns)} with a parameter ({', '.join(c.patterns[:5])})" if c.patterns else ""
    narrowed = []
    if crawl_runs and c.routes:
        narrowed.append("the crawl starts at the changed routes first (they share its 30-page cap)")
    if pentest_runs:
        narrowed.append("the pentest lane is told what changed and asked to look there first")
    return [f"Changed since {c.ref}: {files}; {routes}{params}.",
            ("Narrowed: " + "; ".join(narrowed) + ".") if narrowed else
            "Narrowed: nothing in this run. Changed routes feed only the crawl (no model) and the pentest lane.",
            "Not narrowed: every attack file and every other lane checks the whole app as usual, so the verdict is for the whole run, not only the change."]


def for_instructions(c: Changed) -> str:
    """The section added to the pentest lane's instruction file. File names only, never file contents."""
    out = [f"\n## What changed since {c.ref} (prism attack --changed-since)\n\n", "Look here first. The rest of the app stays in scope.\n\n"]
    if c.routes:
        out.append("- Changed routes: " + ", ".join(c.routes) + "\n")
    if c.patterns:
        out.append("- Changed routes with a parameter (find a real id first): " + ", ".join(c.patterns) + "\n")
    more = f" and {len(c.files) - MAX_LISTED} more" if len(c.files) > MAX_LISTED else ""
    out.append("- Changed files: " + (", ".join(c.files[:MAX_LISTED]) or "(none)") + more + "\n")
    return "".join(out)
