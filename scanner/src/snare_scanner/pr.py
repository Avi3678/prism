"""What a pull request changed, read from git: files, commits, agent trace records and the base manifest."""
from __future__ import annotations

import asyncio
import json
import os
import subprocess
from pathlib import Path

from pydantic import BaseModel

from snare_scanner import github

MAX_TRACE_BYTES = 64_000
BASE_FILES = ("package.json",)


class Commit(BaseModel):
    name: str
    email: str
    message: str


class PrFacts(BaseModel):
    changed_files: list[str]
    commits: list[Commit]
    author: str
    body: str
    head_ref: str
    trace_records: list[dict]
    base_files: dict[str, str]


def _git(repo: Path, *args: str) -> str:
    return subprocess.run(["git", "-C", str(repo), *args], check=True, capture_output=True, text=True, timeout=60).stdout


def merge_base(repo: Path, base_sha: str) -> str | None:
    try:
        return _git(repo, "merge-base", base_sha, "HEAD").strip() or None
    except subprocess.CalledProcessError:
        return None


def read_small(p: Path, limit: int) -> str | None:
    """A regular file's text, or None for links, devices, missing or oversized files (never follows a symlink)."""
    try:
        if p.is_symlink() or not p.is_file() or p.stat().st_size > limit:
            return None
        with p.open("rb") as fh:
            return fh.read(limit + 1)[:limit].decode("utf-8", errors="ignore")
    except OSError:
        return None


def gather(repo: Path, base_sha: str, author: str, body: str, head_ref: str) -> PrFacts:
    # Compare against where the branch left the base, not the base's current tip, so work merged to the base
    # since the branch was cut is not counted as the pull request's.
    since = merge_base(repo, base_sha) or base_sha
    changed = [f for f in _git(repo, "diff", "--name-only", since, "HEAD").splitlines() if f]
    raw = _git(repo, "log", "--format=%an%x1f%ae%x1f%B%x1e", f"{since}..HEAD")
    commits = []
    for entry in raw.split("\x1e"):
        parts = entry.strip("\n").split("\x1f")
        if len(parts) == 3:
            commits.append(Commit(name=parts[0], email=parts[1], message=parts[2].strip()))
    records: list[dict] = []
    for f in changed:
        if not (f.startswith(".agent-trace/") and f.endswith(".json")):
            continue
        text = read_small(repo / f, MAX_TRACE_BYTES)
        if text is None:
            continue
        try:
            data = json.loads(text)
        except (ValueError, RecursionError):
            continue
        if isinstance(data, dict):
            records.append(data)
    base_files: dict[str, str] = {}
    for name in BASE_FILES:
        try:
            base_files[name] = _git(repo, "show", f"{since}:{name}")
        except subprocess.CalledProcessError:
            pass
    return PrFacts(changed_files=changed, commits=commits, author=author, body=body, head_ref=head_ref,
                   trace_records=records, base_files=base_files)


async def pr_clone(job, dest: Path) -> str:
    token = github.installation_token(os.environ["GITHUB_APP_ID"], os.environ["GITHUB_APP_PRIVATE_KEY"], job.installation_id)
    url = f"https://x-access-token:{token}@github.com/{job.full_name}.git"
    try:
        await asyncio.to_thread(subprocess.run, ["git", "clone", "--depth", "50", "--branch", job.branch, url, str(dest)],
                                check=True, capture_output=True, timeout=240)
        await asyncio.to_thread(subprocess.run, ["git", "-C", str(dest), "fetch", "--depth", "50", "origin", job.base_sha],
                                check=True, capture_output=True, timeout=120)
        for _ in range(3):  # deepen until the branch point is in the clone, so the diff is against the merge base
            if merge_base(dest, job.base_sha):
                break
            await asyncio.to_thread(subprocess.run, ["git", "-C", str(dest), "fetch", "--deepen", "200", "origin", job.branch, job.base_sha],
                                    check=True, capture_output=True, timeout=180)
    except subprocess.CalledProcessError as e:
        # The command and its output can hold the token; never let either into the stored error.
        raise RuntimeError(f"git failed (exit {e.returncode})") from None
    except subprocess.TimeoutExpired:
        raise RuntimeError("git timed out") from None
    out = await asyncio.to_thread(subprocess.run, ["git", "-C", str(dest), "rev-parse", "HEAD"], check=True, capture_output=True, text=True)
    return out.stdout.strip()
