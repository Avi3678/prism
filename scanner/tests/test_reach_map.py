from pathlib import Path

from snare_scanner.reach_map import build

APP = Path(__file__).parent / "fixtures" / "next_app"


def test_a_shared_file_reaches_every_page_and_route_that_imports_it():
    r = build(APP, ["src/lib/db.ts"])
    assert "src/lib/invoices.ts" in r.files and "src/app/api/chat/route.ts" in r.files
    assert {(x.path, x.kind) for x in r.routes} == {("/dashboard", "page"), ("/api/chat", "api")}
    assert set(r.tables) == {"invoices", "messages"}
    assert r.apis == ["openai"]


def test_an_isolated_change_reaches_only_itself():
    r = build(APP, ["src/app/about/page.tsx"])
    assert r.files == ["src/app/about/page.tsx"]
    assert [(x.path, x.kind) for x in r.routes] == [("/about", "page")]
    assert r.tables == [] and r.apis == []


def test_tables_created_by_a_changed_migration_are_reached():
    assert build(APP, ["supabase/migrations/003_notes.sql"]).tables == ["notes"]


def test_deleted_or_unknown_files_do_not_crash():
    assert build(APP, ["src/gone.ts"]).files == ["src/gone.ts"]
