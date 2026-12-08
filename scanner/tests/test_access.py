import json

from list_fakes import list_rows
from snare_scanner.engines.access import burst_finding, find_leaks, interesting_values, replay_plan

CHECK = {"id": "c1", "sentence": "A free user cannot open another account's invoice"}


def r(url, method="GET", body=None):
    return {"method": method, "url": url, "headers": {}, "postData": body}


def test_only_id_bearing_requests_on_the_target_are_replayed():
    plan = replay_plan([
        r("https://app.example.com/api/invoices/4821"),
        r("https://app.example.com/api/notes?owner=3fa85f64-5717-4562-b3fc-2c963f66afa6"),
        r("https://app.example.com/api/me"),
        r("https://evil.example.net/api/invoices/4821"),
        r("https://app.example.com/api/orders", "POST", json.dumps({"orderId": 991234})),
    ], "app.example.com")
    assert [p["url"] for p in plan] == [
        "https://app.example.com/api/invoices/4821",
        "https://app.example.com/api/notes?owner=3fa85f64-5717-4562-b3fc-2c963f66afa6",
    ]  # the POST to /api/orders is a write, never replayed


def test_values_worth_comparing():
    vals = interesting_values(json.dumps({"id": 4821, "email": "ana@client.com", "total": 1250, "status": "paid", "memo": "Rent for March"}))
    assert {"ana@client.com", "4821", "1250", "Rent for March"} <= vals and "paid" not in vals


def listing(who):
    """Account A's list names invoice 4821, nobody else's does: what shows the record is A's."""
    return list_rows("https://app.example.com/api/invoices/4821", who)


def test_b_reading_as_data_is_a_leak_but_shared_data_is_not():
    url = "https://app.example.com/api/invoices/4821"
    a = [{"url": url, "status": 200, "body": json.dumps({"email": "ana@client.com", "plan": "Pro plan monthly"})}]
    b_leak = [{"url": url, "status": 200, "body": json.dumps({"email": "ana@client.com", "plan": "Pro plan monthly"})}]
    leaks = find_leaks(a + listing("A"), b_leak + listing("B"), listing("anon"), CHECK, only={url})
    assert len(leaks) == 1 and leaks[0].severity == "critical" and leaks[0].proof_level == "live"
    assert "ana@client.com" not in leaks[0].model_dump_json() and "ana@****" in leaks[0].model_dump_json()
    b_denied = [{"url": url, "status": 403, "body": "forbidden"}]
    assert find_leaks(a, b_denied, [], CHECK) == []
    shared = [{"url": url, "status": 200, "body": json.dumps({"plan": "Pro plan monthly"})}]
    b_own = [{"url": url, "status": 200, "body": json.dumps({"plan": "Pro plan monthly"})},
             {"url": "https://app.example.com/api/plans", "status": 200, "body": json.dumps({"name": "Pro plan monthly"})}]
    assert find_leaks(shared, b_own, [], CHECK, only={url}) == []


def test_signed_out_access_is_reported_too():
    url = "https://app.example.com/api/invoices/4821"
    a = [{"url": url, "status": 200, "body": json.dumps({"memo": "Rent for March at Studio 4"})}]
    anon = [{"url": url, "status": 200, "body": json.dumps({"memo": "Rent for March at Studio 4"})}]
    leaks = find_leaks(a + listing("A"), listing("B"), anon + listing("anon"), CHECK, only={url})
    assert len(leaks) == 1 and "signed out" in leaks[0].title


def test_no_rate_limit_on_a_paid_ai_route_is_high():
    ok = [{"url": "u", "status": 200, "body": "{}"}] * 20
    f = burst_finding(ok, "https://app.example.com/api/chat", paid_ai=True)
    assert f and f.severity == "high" and "/api/chat" in f.title
    limited = ok[:15] + [{"url": "u", "status": 429, "body": ""}] * 5
    assert burst_finding(limited, "https://app.example.com/api/chat", paid_ai=True) is None
    assert burst_finding(ok, "https://app.example.com/api/search", paid_ai=False).severity == "medium"
    assert burst_finding([], "u", paid_ai=False) is None


def test_leaks_on_two_plan_urls_do_not_hide_each_other():
    u1, u2 = "https://app.example.com/api/invoices/4821", "https://app.example.com/api/invoices/4821/items"
    body = json.dumps({"email": "ana@client.com"})
    a = [{"url": u1, "status": 200, "body": body}, {"url": u2, "status": 200, "body": body}]
    b = [{"url": u1, "status": 200, "body": body}, {"url": u2, "status": 200, "body": body}]
    assert len(find_leaks(a, b, [], CHECK, only={u1, u2}, baseline_urls=set())) == 2


def test_write_requests_are_never_replayed():
    plan = replay_plan([r("https://app.example.com/api/projects/4821", "DELETE"), r("https://app.example.com/api/pay/4821", "POST"),
                        r("https://app.example.com/api/projects/4821")], "app.example.com")
    assert [p["method"] for p in plan] == ["GET"]


# The positive control: a fix that blocks the attacker must not block account A's own use.
BASE = "https://app.example.com"


def row(path, status=200, body=None):
    return {"url": BASE + path, "status": status, "body": json.dumps(body) if body is not None else ""}


INVOICE = {"id": 4821, "customer": "Ana Lopez", "email": "ana@client.com", "total": 1250}


def test_regular_use_is_ok_when_a_own_reads_answer_the_same_way_in_a_fresh_session():
    from snare_scanner.engines.access import regular_use
    plan = [BASE + "/api/invoices/4821"]
    ru = regular_use(plan, [row("/api/invoices/4821", 200, INVOICE)], [row("/api/invoices/4821", 200, {**INVOICE, "total": 99999, "customer": "Other Name"})])
    assert ru["state"] == "ok" and (ru["checked"], ru["total"]) == (1, 1) and ru["broken"] == []  # new values are not a break, only a lost shape is


def test_regular_use_breaks_when_a_request_that_worked_when_recorded_now_fails_and_names_both_statuses():
    from snare_scanner.engines.access import regular_use
    plan = [BASE + "/api/invoices/4821", BASE + "/invoices/4821"]
    ru = regular_use(plan, [row("/api/invoices/4821", 200, INVOICE), row("/invoices/4821", 200)],
                     [row("/api/invoices/4821", 403, {"error": "Forbidden"}), row("/invoices/4821", 200)])
    assert ru["state"] == "broken" and (ru["checked"], ru["total"]) == (1, 2)
    assert ru["broken"] == [{"method": "GET", "path": "/api/invoices/4821", "before": 200, "after": 403, "why": "refused account A"}]


def test_regular_use_breaks_when_a_answer_loses_its_data_even_with_a_2xx():
    from snare_scanner.engines.access import regular_use
    ru = regular_use([BASE + "/api/invoices/4821"], [row("/api/invoices/4821", 200, INVOICE)], [row("/api/invoices/4821", 200, {"invoice": None})])
    assert ru["state"] == "broken" and ru["broken"][0]["why"] == "lost its data"


def test_regular_use_does_not_call_a_refusal_that_was_there_when_recorded_a_break_but_breaks_when_nothing_was_recorded():
    from snare_scanner.engines.access import regular_use
    plan = [BASE + "/api/invoices/4821"]
    both = regular_use(plan, [row("/api/invoices/4821", 403)], [row("/api/invoices/4821", 403)])
    assert both["state"] == "not_checked" and both["broken"] == [] and both["refused_before"] == 1 and both["total"] == 0
    assert "refused when recorded too" in both["reason"]
    none = regular_use(plan, [], [row("/api/invoices/4821", 500)])
    assert none["state"] == "broken" and none["broken"][0]["before"] is None
    assert regular_use(plan, [], [row("/api/invoices/4821", 200, INVOICE)])["state"] == "ok"  # an old recording has no recorded answers: a 2xx is enough


def test_regular_use_is_not_checked_when_a_could_not_be_replayed_and_a_break_still_wins():
    from snare_scanner.engines.access import regular_use
    plan = [BASE + "/api/invoices/4821", BASE + "/api/invoices/4822"]
    gone = regular_use(plan, [], [row("/api/invoices/4821", 200, INVOICE)])
    assert gone["state"] == "not_checked" and "Snare could not replay as account A" in gone["reason"]
    zero = regular_use(plan, [], [row("/api/invoices/4821", 0), row("/api/invoices/4822", 0)])
    assert zero["state"] == "not_checked"
    mixed = regular_use(plan, [], [row("/api/invoices/4821", 403)])
    assert mixed["state"] == "broken"


def test_a_redirect_that_was_a_redirect_when_recorded_is_not_a_break():
    from snare_scanner.engines.access import regular_use
    plan = [BASE + "/invoices/4821"]
    assert regular_use(plan, [row("/invoices/4821", 302)], [row("/invoices/4821", 302)])["state"] == "ok"
    assert regular_use(plan, [row("/invoices/4821", 200)], [row("/invoices/4821", 302)])["state"] == "broken"


def test_role_use_a_listed_path_refused_is_declared_not_a_break_and_the_rest_still_count():
    from snare_scanner.engines.access import role_use
    urls = [BASE + "/admin/users", BASE + "/invoices"]
    before = [row("/admin/users", 200, {"people": ["x"]}), row("/invoices", 200, {"rows": [1]})]
    for status in (401, 403, 404, 302):
        ok = role_use(urls, before, [row("/admin/users", status), row("/invoices", 200, {"rows": [1]})], "the member account (MEMBER)", ("/admin",))
        assert ok["state"] == "ok" and ok["broken"] == [] and ok["intended"] == 1 and ok["checked"] == 1 and ok["total"] == 1, status
    only = role_use(urls[:1], before, [row("/admin/users", 403)], "the member account (MEMBER)", ("/admin",))
    assert only["state"] == "declared" and only["intended"] == 1 and only["broken"] == []


def test_role_use_an_unlisted_path_refused_a_server_error_or_lost_data_is_still_a_break():
    from snare_scanner.engines.access import role_use
    urls = [BASE + "/admin/users", BASE + "/invoices"]
    before = [row("/admin/users", 200, {"people": ["x"]}), row("/invoices", 200, {"rows": [1]})]
    now = [row("/admin/users", 403), row("/invoices", 403)]
    r = role_use(urls, before, now, "the member account (MEMBER)", ("/admin",))
    assert r["state"] == "broken" and [b["path"] for b in r["broken"]] == ["/invoices"] and r["intended"] == 1
    assert role_use(urls, before, now, "the member account (MEMBER)")["state"] == "broken"  # nothing declared: both refusals count
    for bad in (row("/admin/users", 500), row("/admin/users", 200, {"other": 1})):
        r = role_use(urls[:1], before, [bad], "the admin account (ADMIN)", ("/admin",))
        assert r["state"] == "broken" and "intended" not in r


def test_account_a_own_refusal_is_always_a_break_whatever_the_scope_lists():
    from snare_scanner.engines.access import regular_use
    ru = regular_use([BASE + "/admin/users"], [row("/admin/users", 200, {"people": ["x"]})], [row("/admin/users", 403)])
    assert ru["state"] == "broken"  # regular_use takes no list of intended refusals: only role accounts can declare one


def test_only_who_narrows_which_identities_are_tried():
    from snare_scanner.engines.access import find_leaks
    url = "https://app.example.com/api/invoices/4821"
    body = json.dumps({"email": "ana@client.com", "plan": "Pro plan monthly"})
    row = lambda: [{"url": url, "status": 200, "body": body}]
    both = find_leaks(row(), row(), row(), CHECK)
    assert {f.proofs[0].detail["as"] for f in both} == {"another-customer", "signed-out-visitor"}
    only_anon = find_leaks(row(), row(), row(), CHECK, only_who={"signed-out-visitor"})
    assert [f.proofs[0].detail["as"] for f in only_anon] == ["signed-out-visitor"]
    assert find_leaks(row(), row(), row(), CHECK, only_who={"another-customer"})[0].proofs[0].detail["as"] == "another-customer"
