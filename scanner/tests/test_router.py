from snare_scanner.reach_map import Reach, RouteRef
from snare_scanner.router import ALL_TESTS, plan_tests


def reach(routes=(), tables=(), apis=(), files=()):
    return Reach(files=list(files), routes=[RouteRef(path=p, file=f, kind=k) for p, f, k in routes], tables=list(tables), apis=list(apis))


def test_a_text_only_change_gets_only_the_secrets_check():
    p = plan_tests(["README.md", "src/app/globals.css", "src/app/pricing/copy.mdx"], reach())
    assert p.fast == ["secrets"] and p.live == []
    assert set(p.reasons) == set(ALL_TESTS) and "only text" in p.reasons["load"]


def test_a_route_that_reads_data_gets_rules_and_the_access_check():
    p = plan_tests(["src/app/api/invoices/[id]/route.ts"], reach(routes=[("/api/invoices/[id]", "src/app/api/invoices/[id]/route.ts", "api")], tables=["invoices"]))
    assert p.fast == ["secrets", "rules"] and p.live == ["access"]
    assert "/api/invoices/[id]" in p.reasons["access"] and "skipped" in p.reasons["load"].lower()


def test_sign_in_payments_or_uploads_add_a_targeted_pentest():
    p = plan_tests(["src/app/api/checkout/route.ts"], reach(routes=[("/api/checkout", "src/app/api/checkout/route.ts", "api")], apis=["stripe"]))
    assert "pentest" in p.live and "/api/checkout" in p.reasons["pentest"]


def test_migrations_get_the_database_check_and_manifests_the_dependency_check():
    p = plan_tests(["supabase/migrations/009_notes.sql", "package.json"], reach(tables=["notes"]))
    assert "database" in p.live and "dependencies" in p.fast and "rules" in p.fast


def test_busy_paths_and_paid_ai_routes():
    p = plan_tests(["src/app/api/search/route.ts"], reach(routes=[("/api/search", "src/app/api/search/route.ts", "api")], tables=["products"]),
                   busy_paths=["/api/search"])
    assert "load" in p.live and "/api/search" in p.reasons["load"]
    ai = plan_tests(["src/app/api/chat/route.ts"], reach(routes=[("/api/chat", "src/app/api/chat/route.ts", "api")], apis=["openai"]))
    assert "cost" in ai.live and "load" not in ai.live
