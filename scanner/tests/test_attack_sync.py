import subprocess
import time
from pathlib import Path

from snare_scanner import attack_files, jobs
from snare_scanner.card import card_markdown
from snare_scanner.jobs import ScanJob, run_pr_scan, run_scan
from snare_scanner.store import MemoryStore, PostgresStore

A = "A signed-in user cannot open another account's invoices"
B = "Someone who is not signed in cannot see the account pages"


def job(**kw):
    base = dict(scan_id="s1", workspace_id="w1", repository_id="r1", installation_id=1, full_name="acme/app", branch="main", expires_at=int(time.time()) + 300)
    return ScanJob(**{**base, **kw})


def write(repo: Path, files: dict[str, str]) -> None:
    (repo / "attacks").mkdir(parents=True, exist_ok=True)
    for name, text in files.items():
        (repo / "attacks" / name).write_text(text)


def test_a_sync_adds_changes_and_removes(tmp_path):
    store = MemoryStore()
    write(tmp_path, {"invoices.md": A, "signed-out.md": B})
    assert attack_files.sync(tmp_path, job(), store) == {"added": 2, "changed": 0, "removed": 0, "unchanged": 0}
    first = dict(store.file_checks["r1"]["attacks/invoices.md"])
    assert first["sentence"] == A and first["kind"] == "access" and first["workspace_id"] == "w1"

    (tmp_path / "attacks" / "signed-out.md").unlink()
    write(tmp_path, {"invoices.md": A + " or receipts"})
    assert attack_files.sync(tmp_path, job(), store) == {"added": 0, "changed": 1, "removed": 1, "unchanged": 0}
    now = store.file_checks["r1"]["attacks/invoices.md"]
    assert now["id"] == first["id"] and now["content_hash"] != first["content_hash"]  # the same check, a new hash
    assert store.stale_recordings == [first["id"]] and list(store.file_checks["r1"]) == ["attacks/invoices.md"]

    assert attack_files.sync(tmp_path, job(), store) == {"added": 0, "changed": 0, "removed": 0, "unchanged": 1}


def test_a_broken_file_keeps_its_last_good_check_and_reports_the_error(tmp_path):
    store = MemoryStore()
    write(tmp_path, {"invoices.md": A})
    attack_files.sync(tmp_path, job(), store)
    write(tmp_path, {"invoices.md": A + "\nkind: sql"})
    assert attack_files.sync(tmp_path, job(), store) == {"added": 0, "changed": 0, "removed": 0, "unchanged": 0}
    assert store.file_checks["r1"]["attacks/invoices.md"]["sentence"] == A
    assert store.attack_errors["r1"] == [{"path": "attacks/invoices.md", "message": "'kind:' must be access, abuse, load or works."}]


async def test_a_default_branch_scan_syncs(monkeypatch):
    async def fake_clone(j, dest: Path):
        write(dest, {"invoices.md": A})
        return "abc123"

    async def fake_scan(d):
        return [], {"gitleaks": {"status": "ok", "reason": None}}

    monkeypatch.setattr(jobs.basics, "scan", fake_scan)
    store = MemoryStore()
    store.file_checks["r1"] = {"attacks/gone.md": {"id": "x", "path": "attacks/gone.md", "content_hash": "0" * 64}}
    await run_scan(job(), store, fake_clone)
    assert list(store.file_checks["r1"]) == ["attacks/invoices.md"] and store.scans["s1"]["status"] == "done"


async def test_a_pull_request_scan_saves_nothing_and_reports_mistakes(monkeypatch):
    def git(repo: Path, *args: str) -> str:
        return subprocess.run(["git", "-C", str(repo), *args], check=True, capture_output=True, text=True).stdout.strip()

    async def fake_clone(j, dest: Path):
        dest.mkdir(parents=True, exist_ok=True)
        git(dest, "init", "-q", "-b", "main")
        git(dest, "config", "user.email", "d@x.dev")
        git(dest, "config", "user.name", "D")
        (dest / "README.md").write_text("x")
        git(dest, "add", ".")
        git(dest, "commit", "-q", "-m", "base")
        j.base_sha = git(dest, "rev-parse", "HEAD")
        write(dest, {"new-one.md": B, "broken.md": B + "\nkind: sql"})
        git(dest, "add", ".")
        git(dest, "commit", "-q", "-m", "Add attacks")
        j.head_sha = git(dest, "rev-parse", "HEAD")
        return j.head_sha

    async def fake_scan(d):
        return [], {"gitleaks": {"status": "ok", "reason": None}}

    cards = []

    async def fake_post(j, card):
        cards.append(card)

    monkeypatch.setattr(jobs.basics, "scan", fake_scan)
    store = MemoryStore()
    before = {"attacks/main-only.md": {"id": "x", "path": "attacks/main-only.md", "content_hash": "0" * 64}}
    store.file_checks["r1"] = dict(before)
    pr = job(branch="claude/x", pr_number=7, head_sha="h", base_sha="", base_ref="main", session_id="sess1", pr_author="octo")
    await run_pr_scan(pr, store, fake_clone, fake_post)
    assert store.sessions["sess1"]["status"] == "done"
    assert store.file_checks["r1"] == before and store.attack_errors == {} and store.stale_recordings == []
    assert cards[0]["attack_file_errors"] == [{"path": "attacks/broken.md", "message": "'kind:' must be access, abuse, load or works."}]


def test_the_card_lists_attack_file_mistakes():
    base = {"agent": "claude-code", "verdict": "pass", "summary": "Passed.", "files": [], "reach": {}}
    md = card_markdown({**base, "attack_file_errors": [{"path": "attacks/broken.md", "message": "'kind:' must be access, abuse or load."}]})
    assert "**Attack files Snare could not use**" in md
    assert "- `attacks/broken.md`: 'kind:' must be access, abuse or load." in md
    assert "take effect once they reach the default branch" in md
    assert "Attack files" not in card_markdown(base) and "Attack files" not in card_markdown({**base, "attack_file_errors": []})


class FakeConn:
    def __init__(self, rows):
        self.rows, self.calls = rows, []

    def __enter__(self):
        return self

    def __exit__(self, *a):
        return False

    def transaction(self):
        return self

    def execute(self, sql, params=None):
        self.calls.append((" ".join(sql.split()), params))
        rows = self.rows

        class R:
            def fetchall(self):
                return rows
        return R()


def test_postgres_sync_touches_only_file_checks_of_this_repository():
    st, conn = object.__new__(PostgresStore), FakeConn([("id-old", "attacks/old.md", "0" * 64), ("id-same", "attacks/same.md", "1" * 64),
                                                        ("id-gone", "attacks/gone.md", "2" * 64), ("id-broken", "attacks/broken.md", "4" * 64)])
    st._connect = lambda: conn
    attacks = [{"path": "attacks/old.md", "sentence": "s1 long enough", "kind": "access", "users": None, "content_hash": "9" * 64},
               {"path": "attacks/same.md", "sentence": "s2 long enough", "kind": "access", "users": None, "content_hash": "1" * 64},
               {"path": "attacks/new.md", "sentence": "s3 long enough", "kind": "abuse", "users": None, "content_hash": "3" * 64}]
    errors = [{"path": "attacks/broken.md", "message": "'kind:' must be access, abuse or load."}]
    assert st.sync_attacks("w1", "r1", attacks, errors) == {"added": 1, "changed": 1, "removed": 1, "unchanged": 1}
    sql = [c[0] for c in conn.calls]
    assert "pg_advisory_xact_lock" in sql[0]
    assert sql[1] == "select id, source_path, content_hash from checks where repository_id = %s and source = 'file'"
    assert any(s.startswith("insert into checks") and "'file'" in s for s in sql)
    assert ("update check_recordings set status = 'stale' where check_id = %s", ["id-old"]) in conn.calls
    assert ("delete from checks where id = any(%s)", [["id-gone"]]) in conn.calls  # the broken file keeps its last good check
    assert any(s.startswith("update repositories set attack_errors") for s in sql)
