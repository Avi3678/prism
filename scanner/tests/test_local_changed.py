"""snare attack --changed-since: changed routes become the crawl's first start paths, and the run says what was and was not narrowed."""
import io
import json
import shutil
import subprocess

import pytest
from test_local_crawl import ENV, PRIVATE, engines, repo_with

from snare_scanner.local import main, run_local

URL = "http://localhost:3000"
GIT = shutil.which("git")
pytestmark = pytest.mark.skipif(GIT is None, reason="git is not installed")


def git_repo(tmp_path):
    repo = repo_with(tmp_path, PRIVATE)

    def g(*args):
        subprocess.run([GIT, "-c", "user.email=t@example.test", "-c", "user.name=t", "-c", "commit.gpgsign=false", *args],
                       cwd=repo, check=True, capture_output=True)
    g("init", "-q", "-b", "main")
    g("add", ".")
    g("commit", "-q", "-m", "one")
    g("checkout", "-q", "-b", "feature")
    (repo / "app" / "settings").mkdir(parents=True)
    (repo / "app" / "settings" / "page.tsx").write_text("x\n")
    (repo / "app" / "invoices" / "[id]").mkdir(parents=True)
    (repo / "app" / "invoices" / "[id]" / "page.tsx").write_text("x\n")
    (repo / "app" / "logout").mkdir(parents=True)
    (repo / "app" / "logout" / "page.tsx").write_text("x\n")
    g("add", ".")
    g("commit", "-q", "-m", "two")
    return repo


def run(repo, eng, **options):
    out, err = io.StringIO(), io.StringIO()
    code = run_local(repo, URL, env=ENV, out=out, err=err, engines=eng, reach=lambda u, h: None, **options)
    return code, out.getvalue(), err.getvalue()


def test_changed_routes_become_the_crawl_s_first_start_paths_and_the_run_says_what_was_not_narrowed(tmp_path):
    repo, files, calls = git_repo(tmp_path), {}, []
    code, out, err = run(repo, engines(calls, leak=False, files=files), changed_since="main")
    crawl = next(text for name, text in files.items() if name.endswith("crawl.e2e.ts"))
    assert 'const EXTRA: string[] = ["/settings"]' in crawl  # the route with [id] is listed, never opened; /logout is never opened
    assert "Changed since main: 3 files; 2 routes Snare can open (/logout, /settings), and 1 with a parameter (/invoices/[id])." in err
    assert "Narrowed: the crawl starts at the changed routes first" in err
    assert "Not narrowed: every attack file and every other lane checks the whole app as usual" in err
    assert code == 0 and "the routes changed since main" in out


def test_a_ref_git_does_not_know_stops_before_anything_is_sent(tmp_path):
    repo, calls = git_repo(tmp_path), []
    code, _, err = run(repo, engines(calls), changed_since="no-such-branch")
    assert code == 2 and calls == [] and "git does not know that branch, tag or commit" in err


def test_the_report_json_records_the_change(tmp_path):
    repo = git_repo(tmp_path)
    run(repo, engines([], leak=False), changed_since="main")
    data = json.loads((repo / ".snare" / "report" / "report.json").read_text())
    assert data["changedSince"] == {"ref": "main", "files": 3, "routes": ["/logout", "/settings"], "patterns": ["/invoices/[id]"]}


def test_main_accepts_changed_since(tmp_path):
    repo = git_repo(tmp_path)
    out, err = io.StringIO(), io.StringIO()
    code = main(["attack", "--url", URL, "--dir", str(repo), "--changed-since", "main", "--dry-run"], env=ENV, out=out, err=err,
                engines=engines([]))
    assert code == 0 and "Changed since main" in err.getvalue() and "Ready." in out.getvalue()
