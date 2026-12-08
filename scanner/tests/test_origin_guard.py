"""What keeps every run on the app's own origin, without a browser. The real-browser proof is test_signed_in_real.py."""
import json
import socket

import pytest
from e2e_fakes import make_report

from snare_scanner import attack
from snare_scanner.engines import e2e, k6, k6_crowd, origin_guard
from snare_scanner.engines.common import set_extra_headers
from snare_scanner.local_report import Row, crawl_lines
from snare_scanner.runs import JobSecrets, RunJob

APP = "http://127.0.0.1:3000"
OTHER = "http://127.0.0.1:4000"
ACCOUNTS = {"A": {"sign_in_url": APP + "/login", "username": "a@test.dev", "password": "pw-aaaaaa"},
            "B": {"sign_in_url": APP + "/login", "username": "b@test.dev", "password": "pw-bbbbbb"}}


@pytest.mark.parametrize("url,rule", [("http://localhost:3000/x", "localhost:3000"), ("https://App.Example.com", "app.example.com:443"),
                                      ("http://[::1]:8080/", "[::1]:8080"), ("http://app.test", "app.test:80"),
                                      ("http://*:80/", ""), ("http://a;*.com/", ""), ("http://a,b/", "")])
def test_the_browser_may_connect_to_one_host_and_port_and_a_strange_host_gets_none(url, rule):
    assert origin_guard.bypass_rule(url) == rule


def test_the_dead_proxy_refuses_connections_while_snare_holds_it():
    with origin_guard.dead_proxy() as address:
        host, port = address.split(":")
        with pytest.raises(OSError):
            socket.create_connection((host, int(port)), timeout=2)


def test_every_browser_run_starts_behind_the_fence(tmp_path):
    seen = []
    e2e.run_project(tmp_path, {"PATH": "x"}, run_cmd=lambda cmd, **kw: seen.append(kw["env"]) or type("P", (), {"stdout": "{}"})())
    assert seen[0]["PATH"] == "x" and seen[0][origin_guard.PROXY_ENV].startswith("127.0.0.1:")
    e2e.write_explore_project(tmp_path / "x", APP, skip="a", assets="b")
    e2e.write_crawl_project(tmp_path / "c", APP, ACCOUNTS)
    for folder in ("x", "c"):
        config = (tmp_path / folder / "e2e.config.ts").read_text()
        assert "chromium.launch = " in config and '"<-loopback>;127.0.0.1:3000"' in config
        assert "disable_non_proxied_udp" in config


def test_an_account_whose_sign_in_url_is_elsewhere_adds_no_address(tmp_path):
    elsewhere = {k: {**v, "sign_in_url": "https://idp.example.net/login"} for k, v in ACCOUNTS.items()}
    e2e.write_crawl_project(tmp_path, APP, elsewhere)
    e2e.write_project(tmp_path / "m", APP, elsewhere, "openrouter", {"sentence": "x", "kind": "access"}, {})
    for p in list(tmp_path.rglob("*.ts")):
        assert "idp.example.net" not in p.read_text(), p


def test_the_header_is_put_on_requests_by_the_engine_for_the_app_only(tmp_path):
    set_extra_headers({"x-bypass": "s3cret-value", "User-Agent": "snare-test"})
    try:
        e2e.write_crawl_project(tmp_path, APP, ACCOUNTS)
        config = (tmp_path / "e2e.config.ts").read_text()
        assert 'headers: {"X-Snare-Test": "true", "x-bypass": "s3cret-value"}' in config and 'userAgent: "snare-test"' in config
        assert "credentialOrigins" not in config
    finally:
        set_extra_headers({})


def rows(*urls):
    return [{"method": "GET", "url": u, "headers": {"upgrade-insecure-requests": "1", "cookie": "s=1", "accept": "text/html"}, "postData": None}
            for u in urls]


def test_another_port_or_scheme_on_the_same_host_is_never_recorded_or_replayed(tmp_path):
    mine, others = APP + "/invoices/4821", [OTHER + "/invoices/4821", "https://127.0.0.1:3000/invoices/4821", "http://127.0.0.1:3000@127.0.0.1:4000/x"]
    (tmp_path / "requests.jsonl").write_text("".join(json.dumps(r) + "\n" for r in rows(mine, *others)))
    assert [r["url"] for r in e2e.read_requests(tmp_path, APP + "/")] == [mine]
    e2e.write_replay(tmp_path, rows(mine, *others), burst={**rows(others[0])[0], "times": 3}, url=APP)
    text = (tmp_path / "tests" / "replay.e2e.ts").read_text()
    assert mine in text and not [o for o in others if o in text] and "replay burst" not in text
    sent = json.loads(text.split("const REQUESTS = ")[1].split(";\n")[0])
    assert sent[0]["headers"] == {"accept": "text/html"}  # a replay never looks like a page load to the route rule


def test_the_crowd_walks_only_the_apps_own_origin():
    saved = [{"url": APP + "/invoices/4821", "status": 200}, {"url": OTHER + "/invoices/4821", "status": 200}]
    assert [p["url"] for p in k6_crowd.crowd_pages(saved, APP)] == [APP + "/invoices/4821"]


def test_the_load_test_follows_no_redirect():
    assert k6.k6_config(5, 1, 50, 3)["maxRedirects"] == 0


def refuse(tmp_path, *entries):
    (tmp_path / origin_guard.REFUSED_FILE).write_text("".join(json.dumps(dict(zip(("step", "kind", "to"), e))) + "\n" for e in entries) + "not json\n")
    return tmp_path


def test_a_refused_sign_in_is_said_plainly_with_the_origin_only(tmp_path):
    why = origin_guard.refused_reason(refuse(tmp_path, ("sign in A", "top", "https://idp.example.net/authorize?state=SECRET")))
    assert why.startswith("Signing in tried to go to another address (https://idp.example.net).")
    assert "did not follow" in why and "not checked" in why and "SECRET" not in why
    assert origin_guard.refused_reason(tmp_path, ("check",)) is None


def test_a_third_party_the_page_only_reads_from_is_no_reason(tmp_path):
    assert origin_guard.refused_reason(refuse(tmp_path, ("check", "asset", "https://fonts.example.net"))) is None
    assert origin_guard.refused_reason(tmp_path / "nothing") is None


def test_only_what_snare_held_back_that_the_app_may_need_excuses_a_failed_journey(tmp_path):
    assert not origin_guard.blocked_something_needed(refuse(tmp_path, ("works", "data", "https://stats.example.net")), "works")
    for kind in ("top", "popup", "repost", "near", "redirect"):
        assert origin_guard.blocked_something_needed(refuse(tmp_path, ("works", kind, OTHER)), "works"), kind
    assert not origin_guard.blocked_something_needed(refuse(tmp_path, ("sign in A", "near", OTHER)), "works")


def test_an_address_the_app_made_up_never_reaches_the_report_as_text(tmp_path):
    why = origin_guard.refused_reason(refuse(tmp_path, ("crawl", "top", "javascript:alert(1) <b>run this</b>")))
    assert "run this" not in why and "another address" in why


def job(kind="access"):
    check = {"id": "c1", "sentence": "private data stays private", "kind": kind}
    return RunJob(run_id="r", workspace_id="w", kind="attack", target_id="t", target_url=APP, base_url=APP, checks=[check], recordings={},
                  callback_url="u", expires_at=0, caps={})


SECRETS = JobSecrets(accounts=ACCOUNTS, model_provider="openrouter", model_key="not-a-key")
INVOICE = APP + "/invoices/4821"
BODY = json.dumps({"email": "ana.billing@example.test", "customer": "Ana Lopez"})


def engines(report, *held):
    def record(check, d, env):
        (d / "requests.jsonl").write_text(json.dumps({"method": "GET", "url": INVOICE, "headers": {}, "postData": None}) + "\n")
        if held:
            refuse(d, *held)
        return report

    def replay(d, env):
        for who, status, body in (("A", 200, BODY), ("B", 403, ""), ("anon", 401, "")):
            (d / f"replay-{who}.json").write_text(json.dumps([{"url": INVOICE, "status": status, "body": body}]))

    return attack.AttackEngines(nuclei=None, record=record, replay=replay, pentest=None)


def test_an_access_check_whose_run_held_back_another_port_is_not_a_pass(tmp_path):
    clean = attack.execute_attack(job(), SECRETS, tmp_path / "a", engines(make_report()), scanners=False)
    assert clean.results[0]["outcome"] == "pass"
    held = attack.execute_attack(job(), SECRETS, tmp_path / "b", engines(make_report(), ("check", "near", OTHER)), scanners=False)
    row = held.results[0]
    assert row["outcome"] == "needs_look" and OTHER in row["detail"]["reason"] and "did not follow" in row["detail"]["reason"]
    assert "access" not in held.closable_kinds


def test_a_check_that_failed_because_sign_in_went_elsewhere_says_so(tmp_path):
    out = attack.execute_attack(job(), SECRETS, tmp_path, engines(make_report(setup_status="failed"), ("sign in A", "top", "https://idp.example.net")),
                                scanners=False)
    assert out.results[0]["outcome"] == "needs_look" and "Signing in tried to go to another address (https://idp.example.net)" in out.results[0]["detail"]["reason"]


def journey_report():
    steps = [{"api": "agent.assert", "label": "the page shows it", "status": "failed", "startedAt": "2026-11-30T10:00:00.000Z", "error": {"category": "test"}}]
    return make_report("failed", title="works", steps=steps)


def test_a_journey_snare_held_back_is_not_checked_and_never_a_fault_of_the_app(tmp_path):
    blamed = attack.execute_works(job("works"), SECRETS, tmp_path / "a", engines(journey_report()))
    assert blamed.results[0]["outcome"] == "fail" and blamed.findings
    held = attack.execute_works(job("works"), SECRETS, tmp_path / "b", engines(journey_report(), ("works", "redirect", "/api/items")))
    assert held.results[0]["outcome"] == "needs_look" and held.findings == [] and "redirect" in held.results[0]["detail"]["reason"]


def test_the_report_names_the_pages_a_crawl_did_not_follow_elsewhere():
    row = Row("crawl", "x", "needs_look", crawl={"visited": [], "elsewhere": [APP + "/billing"]})
    assert any("another address" in line and "/billing" in line for line in crawl_lines(row))


def test_a_third_partys_data_request_is_named_for_a_failed_sign_in_only(tmp_path):
    assert origin_guard.refused_reason(refuse(tmp_path, ("check", "data", "https://stats.example.net"))) is None
    why = origin_guard.refused_reason(refuse(tmp_path, ("sign in A", "data", "https://idp.example.net")))
    assert why.startswith("Signing in did not finish.") and "https://idp.example.net" in why and "did not follow" in why
