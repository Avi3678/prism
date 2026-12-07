import shutil
import subprocess

import pytest

from prism_scanner import changes

GIT = shutil.which("git")


@pytest.mark.parametrize("path, route", [
    ("app/page.tsx", ("/", False)),
    ("app/invoices/page.tsx", ("/invoices", False)),
    ("src/app/(shop)/orders/page.tsx", ("/orders", False)),
    ("app/api/invoices/route.ts", ("/api/invoices", False)),
    ("app/invoices/[id]/page.tsx", ("/invoices/[id]", True)),
    ("app/@modal/settings/page.tsx", ("/settings", False)),
    ("pages/index.tsx", ("/", False)),
    ("pages/settings/index.tsx", ("/settings", False)),
    ("pages/api/users/[id].ts", ("/api/users/[id]", True)),
    ("src/routes/account/+page.svelte", ("/account", False)),
    ("src/routes/api/orders/+server.ts", ("/api/orders", False)),
    ("src/routes/(app)/team/[slug]/+page.server.ts", ("/team/[slug]", True)),
    ("pages/profile.vue", ("/profile", False)),
    ("server/api/exports.ts", ("/api/exports", False)),
    ("src/pages/blog/index.astro", ("/blog", False)),
])
def test_a_file_based_router_file_maps_to_its_route(path, route):
    assert changes.route_of(path) == route


@pytest.mark.parametrize("path", ["pages/_app.tsx", "pages/_document.tsx", "app/_components/page.tsx", "lib/db.ts", "README.md",
                                  "app/invoices/layout.tsx", "src/routes/+layout.svelte", "components/Nav.vue"])
def test_files_that_are_not_routes_map_to_nothing(path):
    assert changes.route_of(path) is None


def test_changed_splits_concrete_routes_from_routes_with_a_parameter_and_keeps_order():
    c = changes.changed("main", ["lib/db.ts", "app/invoices/page.tsx", "app/invoices/[id]/page.tsx", "app/invoices/page.tsx", "app/page.tsx"])
    assert c.ref == "main" and c.routes == ("/invoices", "/") and c.patterns == ("/invoices/[id]",) and len(c.files) == 4 and not c.truncated


@pytest.mark.parametrize("ref", ["-p", "--output=x", "main..evil", "a b", "", "x" * 101, "main;rm"])
def test_a_ref_that_could_read_as_an_option_or_a_range_is_refused_before_git_runs(ref, tmp_path):
    ran = []
    c, problem = changes.read(tmp_path, ref, run=lambda *a, **k: ran.append(a))
    assert c is None and "--changed-since needs a branch, tag or commit" in problem and ran == []


def test_the_description_says_what_was_narrowed_and_that_the_verdict_is_for_the_whole_run():
    c = changes.changed("main", ["app/settings/page.tsx", "app/invoices/[id]/page.tsx"])
    lines = changes.describe(c, crawl_runs=True, pentest_runs=False)
    assert lines[0] == "Changed since main: 2 files; 1 route Prism can open (/settings), and 1 with a parameter (/invoices/[id])."
    assert lines[1].startswith("Narrowed: the crawl starts at the changed routes first")
    assert lines[2] == ("Not narrowed: every attack file and every other lane checks the whole app as usual, "
                        "so the verdict is for the whole run, not only the change.")
    none = changes.describe(c, crawl_runs=False, pentest_runs=False)
    assert none[1].startswith("Narrowed: nothing in this run")


def test_the_pentest_instructions_list_the_change_and_keep_the_rest_in_scope():
    text = changes.for_instructions(changes.changed("origin/main", ["app/settings/page.tsx", "app/invoices/[id]/page.tsx", "lib/db.ts"]))
    assert "## What changed since origin/main" in text and "The rest of the app stays in scope." in text
    assert "/settings" in text and "/invoices/[id]" in text and "lib/db.ts" in text


@pytest.mark.skipif(GIT is None, reason="git is not installed")
def test_read_lists_branch_changes_uncommitted_edits_and_new_files_but_not_main_s_later_commits(tmp_path):
    def g(*args):
        subprocess.run([GIT, "-c", "user.email=t@example.test", "-c", "user.name=t", "-c", "commit.gpgsign=false", *args],
                       cwd=tmp_path, check=True, capture_output=True)
    g("init", "-q", "-b", "main")
    (tmp_path / "app").mkdir()
    (tmp_path / "app" / "page.tsx").write_text("x\n")
    g("add", ".")
    g("commit", "-q", "-m", "one")
    g("checkout", "-q", "-b", "feature")
    (tmp_path / "app" / "settings").mkdir()
    (tmp_path / "app" / "settings" / "page.tsx").write_text("x\n")
    g("add", ".")
    g("commit", "-q", "-m", "two")
    (tmp_path / "app" / "page.tsx").write_text("changed\n")  # uncommitted
    (tmp_path / "notes.md").write_text("new\n")  # untracked
    c, problem = changes.read(tmp_path, "main")
    assert problem is None and c.files == ("app/page.tsx", "app/settings/page.tsx", "notes.md") and c.routes == ("/", "/settings")
    c, problem = changes.read(tmp_path, "no-such-branch")
    assert c is None and "git does not know that branch, tag or commit" in problem
    c, problem = changes.read(tmp_path / "app", "main")
    assert problem is None  # a folder inside the repository works too
