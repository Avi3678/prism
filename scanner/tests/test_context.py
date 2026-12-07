from prism_scanner.context import business_areas, is_low_risk
from prism_scanner.reach_map import Reach, RouteRef


def reach(routes=(), tables=(), apis=()):
    return Reach(files=[], routes=[RouteRef(path=p, file="f", kind="api") for p in routes], tables=list(tables), apis=list(apis))


def names(areas):
    return [a["area"] for a in areas]


def test_checkout_touches_payments_and_customer_data():
    a = business_areas(reach(routes=["/api/checkout"], tables=["invoices"], apis=["stripe"]), ["src/app/api/checkout/route.ts"])
    assert names(a) == ["payments", "customer data"]
    assert "/api/checkout" in a[0]["because"] and "stripe" in a[0]["because"]


def test_sign_up_with_credits_touches_sign_in_and_the_free_plan():
    a = business_areas(reach(routes=["/sign-up"], tables=["profiles"]), ["supabase/migrations/011_credits.sql", "app/sign-up/actions.ts"])
    assert names(a) == ["sign-in", "customer data", "free plan and credits", "database schema"]


def test_an_ai_route_touches_paid_ai():
    assert names(business_areas(reach(routes=["/api/chat"], apis=["openai"]), [])) == ["paid AI"]


def test_a_copy_change_touches_nothing_sensitive_and_is_low_risk():
    a = business_areas(reach(routes=["/pricing"]), ["src/app/pricing/page.tsx"])
    assert a == [] and is_low_risk(a)


def test_low_risk_excludes_payments_sign_in_schema_paid_ai_and_admin():
    assert not is_low_risk(business_areas(reach(routes=["/admin/users"]), []))
    assert not is_low_risk(business_areas(reach(apis=["anthropic"]), []))
    assert is_low_risk(business_areas(reach(routes=["/dashboard"], tables=["notes"]), []))
