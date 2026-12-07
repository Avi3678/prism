import json
from prism_scanner import crowd_outcome
from prism_scanner.engines.k6_points import Summary

URL = "http://127.0.0.1:4321"
OK = {"state": "ok", "checked": 4, "total": 4, "broken": []}
BROKEN = {"state": "broken", "checked": 3, "total": 4, "broken": [{"method": "GET", "path": "/api/invoices/4821", "before": 200, "after": 403, "why": "refused account A"}]}


def summary(**users):
    s = Summary()
    s.users = {slot: {"done": d, "failed": f, "journey_ms": ms} for slot, (d, f, ms) in users.items()}
    return s


def test_each_user_is_completed_slow_or_failed_and_unseen_users_are_not_checked():
    u = crowd_outcome.user_outcome(summary(**{"1": (3, 0, [400.0]), "2": (2, 0, [6000.0]), "3": (1, 1, [500.0])}), 5, OK, 5000)
    assert {k: u[k] for k in ("completed", "slow", "failed", "not_checked", "regulars")} == {"completed": 1, "slow": 1, "failed": 1, "not_checked": 2, "regulars": 5}


def test_a_page_that_fails_alone_is_broken_regular_use_and_one_that_fails_only_in_the_crowd_is_a_load_problem():
    crowd_fail = summary(**{"1": (1, 1, [500.0]), "2": (2, 0, [500.0])})
    assert crowd_outcome.user_outcome(crowd_fail, 2, BROKEN, 5000)["state"] == "broken"
    assert crowd_outcome.user_outcome(crowd_fail, 2, OK, 5000)["state"] == "under_load"
    assert crowd_outcome.user_outcome(summary(**{"1": (2, 0, [500.0])}), 1, OK, 5000)["state"] == "ok"
    assert crowd_outcome.user_outcome(summary(), 3, OK, 5000)["state"] == "not_checked"
    assert crowd_outcome.user_outcome(crowd_fail, 2, {"state": "not_checked", "reason": "x"}, 5000)["state"] == "not_checked"


A_ROWS = [{"url": f"{URL}/invoices/4821", "status": 200, "body": "<pre>Loading</pre>"},
          {"url": f"{URL}/api/invoices/4821", "status": 200, "body": json.dumps({"id": 4821, "customer": "Ana Lopez", "email": "ana.billing@example.test"})},
          {"url": f"{URL}/", "status": 200, "body": "home"},
          {"url": f"{URL}/invoices", "status": 200, "body": '<a href="/invoices/4821">Invoice</a>'}]
PLANNED, COVER = [f"{URL}/invoices/4821", f"{URL}/api/invoices/4821"], [f"{URL}/", f"{URL}/invoices"]


def rows(api_status, api_body, page_status=200):
    return [{"url": PLANNED[0], "status": page_status, "body": "<pre>Loading</pre>"}, {"url": PLANNED[1], "status": api_status, "body": api_body},
            {"url": COVER[0], "status": 200, "body": "home"}, {"url": COVER[1], "status": 200, "body": '<a href="/invoices/7310">Invoice</a>'}]


def test_a_leak_to_account_b_is_proven_and_signed_out_is_blocked():
    hostile = {"replay-b": rows(200, A_ROWS[1]["body"]), "replay-signed-out": rows(401, "", 302)}
    found = crowd_outcome.hostile_findings(A_ROWS, hostile, PLANNED, COVER)
    assert len(found) == 1 and found[0].title == "Another account's data is readable by account B: /api/invoices/4821" and found[0].severity == "critical"
    b = crowd_outcome.attack_outcome("replay-b", PLANNED, hostile["replay-b"], found)
    anon = crowd_outcome.attack_outcome("replay-signed-out", PLANNED, hostile["replay-signed-out"], found)
    assert (b["state"], len(b["findings"]), b["tried"]) == ("succeeded", 1, 2) and (anon["state"], anon["findings"]) == ("blocked", [])


def test_429_is_rate_limited_and_a_missing_answer_or_nothing_to_try_is_not_reached():
    assert crowd_outcome.attack_outcome("replay-b", PLANNED, rows(429, ""), [])["state"] == "rate_limited"
    assert crowd_outcome.attack_outcome("replay-b", PLANNED, rows(0, ""), [])["state"] == "not_reached"
    assert crowd_outcome.attack_outcome("replay-b", PLANNED, rows(403, "")[:1], [])["state"] == "not_reached"
    assert crowd_outcome.attack_outcome("replay-b", [], [], [])["state"] == "not_reached"
    assert crowd_outcome.attack_outcome("replay-b", PLANNED, rows(403, ""), [])["state"] == "blocked"
