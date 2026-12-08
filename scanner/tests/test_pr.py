import asyncio
import json
import subprocess
from pathlib import Path

import pytest

from snare_scanner import pr
from snare_scanner.pr import gather


def git(repo: Path, *args: str) -> str:
    return subprocess.run(["git", "-C", str(repo), *args], check=True, capture_output=True, text=True).stdout.strip()


@pytest.fixture
def repo(tmp_path: Path) -> tuple[Path, str]:
    r = tmp_path / "r"
    r.mkdir()
    git(r, "init", "-q", "-b", "main")
    git(r, "config", "user.email", "dev@example.com")
    git(r, "config", "user.name", "Dev")
    (r / "package.json").write_text(json.dumps({"dependencies": {"next": "16.0.0"}}))
    (r / "a.ts").write_text("export const a = 1\n")
    git(r, "add", ".")
    git(r, "commit", "-q", "-m", "base")
    base = git(r, "rev-parse", "HEAD")
    git(r, "checkout", "-q", "-b", "claude/feature")
    (r / "a.ts").write_text("export const a = 2\n")
    (r / ".agent-trace").mkdir()
    (r / ".agent-trace" / "s1.json").write_text(json.dumps({"agent": "claude-code", "model": "claude-opus-5-5", "files": ["a.ts"]}))
    (r / ".agent-trace" / "bad.json").write_text("{not json")
    (r / ".agent-trace" / "huge.json").write_text(json.dumps({"agent": "cursor", "pad": "x" * 70_000}))
    git(r, "add", ".")
    git(r, "commit", "-q", "-m", "Change a\n\nCo-Authored-By: Claude Opus 5.5 <noreply@anthropic.com>")
    return r, base


def test_gather_reads_the_diff_commits_trace_records_and_base_manifest(repo):
    r, base = repo
    facts = gather(r, base, author="octo", body="hi", head_ref="claude/feature")
    assert set(facts.changed_files) == {"a.ts", ".agent-trace/s1.json", ".agent-trace/bad.json", ".agent-trace/huge.json"}
    assert len(facts.commits) == 1 and "Co-Authored-By: Claude Opus 5.5" in facts.commits[0].message
    assert facts.trace_records == [{"agent": "claude-code", "model": "claude-opus-5-5", "files": ["a.ts"]}]
    assert json.loads(facts.base_files["package.json"]) == {"dependencies": {"next": "16.0.0"}}
    assert facts.head_ref == "claude/feature" and facts.author == "octo"


def test_a_failed_clone_never_leaks_the_token(monkeypatch, tmp_path):
    monkeypatch.setenv("GITHUB_APP_ID", "1")
    monkeypatch.setenv("GITHUB_APP_PRIVATE_KEY", "k")
    monkeypatch.setattr(pr.github, "installation_token", lambda *a, **k: "ghs_SECRETTOKEN")

    def boom(cmd, **kw):
        raise subprocess.CalledProcessError(128, cmd, output=b"", stderr=b"fatal: ghs_SECRETTOKEN")

    monkeypatch.setattr(pr.subprocess, "run", boom)

    class J:
        installation_id = 1
        full_name = "acme/app"
        branch = "claude/feature"
        base_sha = "b1"

    with pytest.raises(RuntimeError) as e:
        asyncio.run(pr.pr_clone(J(), tmp_path / "d"))
    assert "ghs_SECRETTOKEN" not in str(e.value)


def test_nested_and_symlinked_trace_files_are_ignored(repo, tmp_path):
    r, base = repo
    (r / ".agent-trace" / "deep.json").write_text("[" * 60_000)
    outside = tmp_path / "outside.json"
    outside.write_text(json.dumps({"agent": "cursor"}))
    (r / ".agent-trace" / "link.json").symlink_to(outside)
    git(r, "add", ".")
    git(r, "commit", "-q", "-m", "more")
    facts = gather(r, base, author="", body="", head_ref="claude/feature")
    assert facts.trace_records == [{"agent": "claude-code", "model": "claude-opus-5-5", "files": ["a.ts"]}]


def test_changes_on_main_after_branching_are_not_counted_as_the_pull_requests(repo):
    r, base = repo
    git(r, "checkout", "-q", "main")
    (r / "main-only.ts").write_text("x")
    git(r, "add", ".")
    git(r, "commit", "-q", "-m", "main work\n\nCo-Authored-By: Claude <noreply@anthropic.com>")
    moved_base = git(r, "rev-parse", "HEAD")
    git(r, "checkout", "-q", "claude/feature")
    facts = gather(r, moved_base, author="", body="", head_ref="claude/feature")
    assert "main-only.ts" not in facts.changed_files and "a.ts" in facts.changed_files
    assert all("main work" not in c.message for c in facts.commits)
