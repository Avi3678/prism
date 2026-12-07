"""What the pentest lane does with the AI attacker's evidence: Prism builds the request itself, sends it itself, and only what it saw
is observed. Everything else stays reported, with the reason. No Docker, no model; requests go to 127.0.0.1 or an in-memory app."""
from __future__ import annotations

import io
import json
import subprocess

import httpx
import pytest
from crowd_fakes import ANA, BEN, Sample, accounts, pages
from strix_fakes import FakeDocker, fake_strix, report
from test_strix_evidence import document, exchange

from prism_scanner import exploit_cli, local
from prism_scanner.lanes import baseline, registry, runlog, strix_evidence
from prism_scanner.lanes.scanners import pentest
from prism_scanner.lanes.scope import Caps, PentestScope, Scope
from prism_scanner.lanes.tool import LaneContext, run_lane

MODEL = {"provider": "anthropic", "key": "sk-ant-test-123456", "model_id": None, "endpoint": None, "local_key": None}
URL = "http://localhost:3000"
ENV_FILE = "DATABASE_URL=postgres://app:x@db/app\nAPI_NAME=invoices\n"
CLI_ENV = {"PRISM_A_USERNAME": ANA["username"], "PRISM_A_PASSWORD": ANA["password"], "PRISM_B_USERNAME": BEN["username"],
           "PRISM_B_PASSWORD": BEN["password"], "PRISM_MODEL_PROVIDER": "none"}


@pytest.fixture(autouse=True)
def docker(monkeypatch):
    monkeypatch.setattr(pentest, "CALL", FakeDocker())


class App:
    """An in-memory app: routes maps a path to a function of the request. Every request Prism sends is kept."""

    def __init__(self, monkeypatch, routes):
        self.routes, self.sent = routes, []
        monkeypatch.setattr(pentest, "CLIENT", self.client)

    def __call__(self, request):
        self.sent.append(request)
        route = self.routes.get(request.url.path)
        return route(request) if route else httpx.Response(404, text="Not found")

    def client(self):
        return httpx.Client(transport=httpx.MockTransport(self), trust_env=False, follow_redirects=False)


FRONT = {"/": lambda r: httpx.Response(200, text="<h1>Invoices</h1>", headers={"content-type": "text/html"})}
LEAKY = {**FRONT, "/.env": lambda r: httpx.Response(200, text=ENV_FILE)}


def ctx(tmp_path, url=URL, acc=None, **more):
    repo, wd = tmp_path / "repo", tmp_path / "work"
    (repo / ".prism").mkdir(parents=True, exist_ok=True)
    wd.mkdir(parents=True, exist_ok=True)
    more.setdefault("pentest", PentestScope(input_price=3.0, output_price=15.0))  # sample prices: the lane does not start without them
    return LaneContext(repo=repo, url=url, workdir=wd, caps=Caps(), secrets=[ANA["password"], BEN["password"], MODEL["key"]], model=MODEL,
                       account=(acc or {}).get("A"), account_b=(acc or {}).get("B"), scope=Scope(), **more)


def env_report(**more):
    return report(title="Environment file exposed", endpoint="/.env", cwe="CWE-538", poc_script_code="import os; os.system('x')", **more)


def captured(path, url=URL, **more):
    return {"vuln-0001": document(exchange(url + path, **more))}


def go(c, vulns, evidence=None):
    return run_lane(pentest, c, **fake_strix(vulns, evidence=evidence))


def test_a_reproduced_finding_is_observed_in_prisms_words_and_can_be_saved_as_a_test(tmp_path, monkeypatch):
    app = App(monkeypatch, LEAKY)
    c = ctx(tmp_path)
    r = go(c, [env_report()], captured("/.env", excerpt="MARKER_FROM_THE_AGENT=1"))
    assert [f.confirmed for f in r.findings] == ["observed"]
    f = r.findings[0]
    assert f.title == "Anyone can download /.env (found by the AI attacker, replayed by Prism)" and f.target == "GET /.env"
    assert f.candidate == {"class": "exposed-file", "path": "/.env", "matcher": "env-file", "replay_with": "exploit"}
    assert f.save_hint and f.severity == "high" and "environment file" not in f.title
    assert "reproduced 1" in r.note and "MARKER" not in json.dumps(f.to_dict()) + (r.note or "")
    assert {q.method for q in app.sent} == {"GET"} and {q.url.path for q in app.sent} == {"/", "/.env"}
    assert not any("authorization" in q.headers or "cookie" in q.headers or q.content for q in app.sent)
    assert all(q.headers["x-prism-test"] == "true" for q in app.sent)

    assert runlog.save(c.repo, URL, r.findings, c.secrets)
    row = json.loads((c.repo / ".prism/runs/latest.json").read_text())["findings"][0]
    assert row["candidate"] == f.candidate and "replay" not in row and "MARKER" not in json.dumps(row)
    out, err = io.StringIO(), io.StringIO()
    code = exploit_cli.save(c.repo, f.id, name=None, url=None, env={"PRISM_MODEL_PROVIDER": "none"}, out=out, err=err, client_factory=app.client)
    assert code == 0, err.getvalue()
    saved = list((c.repo / "exploits").glob("*.json"))
    assert [p.name for p in saved] == ["exposed-env-file-env.json"]
    text = saved[0].read_text()
    assert "MARKER" not in text and "DATABASE_URL" not in text and json.loads(text)["found_by"] == "pentest"


def test_what_prism_cannot_reproduce_stays_reported_with_the_reason(tmp_path, monkeypatch):
    App(monkeypatch, FRONT)
    r = go(ctx(tmp_path), [env_report()], captured("/.env"))
    f = r.findings[0]
    assert f.confirmed == "tool-reported" and f.title == "Reported by Strix: Environment file exposed" and f.candidate is None
    assert "did not reproduce" in r.note and "reproduced 0" in r.note


@pytest.mark.parametrize(("evidence", "reason"), [
    (None, strix_evidence.NO_CAPTURE),
    ({"vuln-0001": "{"}, strix_evidence.REFUSED),
    ({"vuln-0001": document(error="TimeoutError")}, "recording its request failed (TimeoutError)"),
    ({"vuln-0001": document(exchange(URL + "/.env", method="POST"))}, strix_evidence.WRITE.format(method="POST")),
    ({"vuln-0001": document(exchange("http://evil.example.org/.env"))}, "named another address"),
])
def test_without_a_usable_capture_nothing_is_sent_and_the_note_says_why(tmp_path, monkeypatch, evidence, reason):
    app = App(monkeypatch, LEAKY)
    r = go(ctx(tmp_path), [env_report()], evidence)
    assert [f.confirmed for f in r.findings] == ["tool-reported"] and app.sent == [] and reason in r.note


def test_an_access_report_whose_capture_is_unusable_does_not_fall_back_to_the_reports_own_endpoint(tmp_path, monkeypatch):
    monkeypatch.setattr(pentest.replay_access, "replay", lambda *a, **k: pytest.fail("the capture says it was a write"))
    app = App(monkeypatch, FRONT)
    r = go(ctx(tmp_path, acc=accounts(URL)), [report()], captured("/api/invoices/4821", method="DELETE"))
    assert r.findings[0].confirmed == "tool-reported" and app.sent == [] and "DELETE" in r.note


def test_an_access_report_with_no_capture_is_replayed_the_way_it_was_before(tmp_path, monkeypatch):
    sent = []
    monkeypatch.setattr(pentest.replay_access, "replay", lambda url, target, *a, **k: sent.append(target) or ([], None))
    r = go(ctx(tmp_path, acc=accounts(URL)), [report()])
    assert sent == [URL + "/api/invoices/4821"] and "Prism replayed 0 of 1 access finding" in r.note


def test_with_approve_each_replay_is_shown_first_and_a_skipped_one_is_not_sent(tmp_path, monkeypatch):
    app, shown = App(monkeypatch, LEAKY), []
    r = go(ctx(tmp_path, approve=lambda items: shown.extend(items) or [None]), [env_report()], captured("/.env"))
    assert app.sent == [] and r.findings[0].confirmed == "tool-reported" and "skipped by you" in r.note
    assert [(i["method"], i["path"], i["as"]) for i in shown] == [("GET", "/.env", "a signed-out visitor")]
    assert "Environment file exposed" in shown[0]["why"]


def test_with_approve_an_edited_path_is_what_gets_sent_and_a_refused_edit_sends_nothing(tmp_path, monkeypatch):
    app = App(monkeypatch, {**FRONT, "/app/.env": LEAKY["/.env"]})
    r = go(ctx(tmp_path, approve=lambda items: [dict(items[0], path="/app/.env")]), [env_report()], captured("/.env"))
    assert r.findings[0].confirmed == "observed" and r.findings[0].target == "GET /app/.env"
    assert "/.env" not in [q.url.path for q in app.sent]
    app = App(monkeypatch, LEAKY)
    r = go(ctx(tmp_path / "2", approve=lambda items: [dict(items[0], path="/logout")]), [env_report()], captured("/.env"))
    assert app.sent == [] and r.findings[0].confirmed == "tool-reported"


def test_at_most_ten_replays_a_run_and_the_note_says_how_many_were_left(tmp_path, monkeypatch):
    app = App(monkeypatch, FRONT)
    vulns = [{**env_report(), "id": f"vuln-{n:04d}", "title": f"File {n}", "endpoint": f"/d{n}/.env"} for n in range(13)]
    evidence = {f"vuln-{n:04d}": document(exchange(f"{URL}/d{n}/.env"), report_id=f"vuln-{n:04d}") for n in range(13)}
    r = go(ctx(tmp_path), vulns, evidence)
    assert len({q.url.path for q in app.sent if q.url.path != "/"}) == 10
    assert "3 more finding(s) were over the limit of 10 replays" in r.note


def test_a_skip_never_lets_an_unshown_replay_take_its_place(tmp_path, monkeypatch):
    app, shown = App(monkeypatch, FRONT), []
    vulns = [{**env_report(), "id": f"vuln-{n:04d}", "title": f"File {n}", "endpoint": f"/d{n}/.env"} for n in range(13)]
    evidence = {f"vuln-{n:04d}": document(exchange(f"{URL}/d{n}/.env"), report_id=f"vuln-{n:04d}") for n in range(13)}
    approve = lambda items: shown.extend(i["path"] for i in items) or [None, *items[1:]]
    go(ctx(tmp_path, approve=approve), vulns, evidence)
    sent = {q.url.path for q in app.sent if q.url.path != "/"}
    assert sent == set(shown[1:]) and len(shown) == 10


def test_a_skip_never_lets_an_unshown_endpoint_replay_take_its_place(tmp_path, monkeypatch):
    sent, shown = [], []
    monkeypatch.setattr(pentest.replay_access, "replay", lambda url, target, *a, **k: sent.append(target) or ([], None))
    vulns = [report(title=f"IDOR {n}", endpoint=f"/api/invoices/{5000 + n}") for n in range(13)]
    approve = lambda items: shown.extend(URL + i["path"] for i in items) or [None, *items[1:]]
    go(ctx(tmp_path, acc=accounts(URL), approve=approve), vulns)
    assert sent == shown[1:] and len(shown) == 10


def test_a_path_holding_one_of_the_secrets_is_never_sent(tmp_path, monkeypatch):
    app = App(monkeypatch, LEAKY)
    r = go(ctx(tmp_path), [env_report()], captured(f"/{ANA['password']}/.env"))
    assert app.sent == [] and ANA["password"] not in r.note


def test_a_host_the_scope_file_does_not_list_gets_nothing(tmp_path, monkeypatch):
    app = App(monkeypatch, LEAKY)
    c = ctx(tmp_path)
    c.scope = Scope(hosts=("http://localhost:4000",))
    r = go(c, [env_report()], captured("/.env"))
    assert app.sent == [] and r.findings[0].confirmed == "tool-reported" and "is not in hosts" in r.note


# -- injected input, against the sample app on 127.0.0.1 -----------------------------------------------------------------------


def sandbox(app):
    return app.url.replace("127.0.0.1", "host.docker.internal")


@pytest.mark.parametrize(("path", "cwe", "status", "title"), [
    ("/search?q=x", "CWE-79", 200, "Input comes back unescaped: ?q= on /search"),
    ("/orders?id=1'", "CWE-89", 500, "A quote in ?id= on /orders breaks the database query"),
])
def test_an_injection_is_proven_with_prisms_own_probe(tmp_path, monkeypatch, path, cwe, status, title):
    with Sample(monkeypatch=monkeypatch) as app:
        c = ctx(tmp_path, app.url)
        r = go(c, [report(title="Injection", endpoint=path, cwe=cwe, target=app.url)], captured(path, sandbox(app), status=status))
    assert r.findings[0].confirmed == "observed", r.note
    assert r.findings[0].title == f"{title} (found by the AI attacker, replayed by Prism)"


# -- access reads: only a record Prism can tie to account A ------------------------------------------------------------------


def crawl_saved(c, url):
    rows = [{**row, "body": ""} for row in pages(url)]
    assert baseline.save(c.repo, url, "A", ANA["username"], rows, set(), [])


def access(tmp_path, monkeypatch, record, *, saved=True, env=None, **more):
    with Sample(env=env, monkeypatch=monkeypatch) as app:
        c = ctx(tmp_path, app.url, accounts(app.url), **more)
        if saved:
            crawl_saved(c, app.url)
        r = go(c, [report(target=app.url, endpoint=f"/api/invoices/{record}")], captured(f"/api/invoices/{record}", sandbox(app)))
    return r, c


def test_account_as_own_record_read_by_account_b_is_observed_and_reruns_by_its_own_request(tmp_path, monkeypatch):
    r, c = access(tmp_path, monkeypatch, 4821)
    f = r.findings[0]
    assert f.confirmed == "observed", r.note
    assert f.title == "Account B reads account A's record: /api/invoices/{invoice} (found by the AI attacker, replayed by Prism)"
    assert f.target == "GET /api/invoices/4821" and f.severity == "critical"
    assert "ana.billing@example.test" not in json.dumps(f.to_dict())
    assert runlog.save(c.repo, c.url, r.findings, c.secrets)
    for fixed, code, words in ((None, 1, "still reproduces"), ({"FIXED": "1"}, 0, "no longer reproduces"),
                               ({"OVERBLOCK": "1"}, 3, "could not be checked again")):
        for mode in ("FIXED", "OVERBLOCK"):
            monkeypatch.delenv(mode, raising=False)
        with Sample(env=fixed, monkeypatch=monkeypatch) as again:
            out = io.StringIO()
            got = local.run_rerun(c.repo, f.id, url=again.url, env=CLI_ENV, out=out, err=io.StringIO())
        assert got == code and words in out.getvalue(), out.getvalue()


def test_an_injection_reruns_with_its_own_probe_and_never_with_the_access_check(tmp_path, monkeypatch):
    monkeypatch.setattr(pentest.replay_access, "replay", lambda *a, **k: pytest.fail("an injection is not an access check"))
    with Sample(monkeypatch=monkeypatch) as app:
        c = ctx(tmp_path, app.url)
        r = go(c, [report(title="XSS", endpoint="/search?q=1", cwe="CWE-79", target=app.url)], captured("/search?q=1", sandbox(app)))
        assert runlog.save(c.repo, c.url, r.findings, c.secrets)
        out = io.StringIO()
        got = local.run_rerun(c.repo, r.findings[0].id, url=None, env={"PRISM_MODEL_PROVIDER": "none"}, out=out, err=io.StringIO())
    assert got == 1 and "still reproduces" in out.getvalue(), out.getvalue()


def test_a_record_that_is_not_account_as_is_swapped_for_one_that_is(tmp_path, monkeypatch):
    # 7310 is account B's own invoice, which the bug also lets account A open: replaying it would "prove" B reading B's own data.
    r, _ = access(tmp_path, monkeypatch, 7310)
    assert r.findings[0].confirmed == "observed" and r.findings[0].target == "GET /api/invoices/4821", r.note
    assert r.findings[0].candidate["path"] == "/api/invoices/4821"


@pytest.mark.parametrize("record", [7310, 4821])
def test_with_no_saved_page_of_account_a_no_record_is_called_account_as(tmp_path, monkeypatch, record):
    r, _ = access(tmp_path, monkeypatch, record, saved=False)
    assert r.findings[0].confirmed == "tool-reported" and r.findings[0].title.startswith("Reported by Strix: ")
    assert strix_evidence.NOT_AS_RECORD in r.note


def test_a_fixed_app_stays_reported(tmp_path, monkeypatch):
    r, _ = access(tmp_path, monkeypatch, 7310, env={"FIXED": "1"})
    assert r.findings[0].confirmed == "tool-reported" and "did not reproduce" in r.note


def test_with_approve_prism_never_sends_a_record_the_person_was_not_shown(tmp_path, monkeypatch):
    r, _ = access(tmp_path, monkeypatch, 7310, approve=lambda items: list(items))
    assert r.findings[0].confirmed == "tool-reported" and strix_evidence.NOT_SWAPPED in r.note


def saved_page(c, path):
    assert baseline.save(c.repo, URL, "A", ANA["username"], [{"url": URL + path, "status": 200, "body": ""}], set(), [])


def signed_in_app(monkeypatch, routes):
    """Sign-in that names the session after the user, so a route can tell ana, ben and a visitor apart."""
    form = '<form method="post" action="/login"><input name="email" type="email"><input name="password" type="password"></form>'

    def login(request):
        if request.method != "POST":
            return httpx.Response(200, text=form, headers={"content-type": "text/html"})
        who = "ana" if b"ana" in request.content else "ben"
        return httpx.Response(302, headers={"location": "/", "set-cookie": f"session=session-of-{who}; Path=/"})

    app = App(monkeypatch, {**FRONT, "/login": login, **routes})
    return app


def who(request):
    cookie = request.headers.get("cookie", "")
    return "ana" if "session-of-ana" in cookie else "ben" if "session-of-ben" in cookie else None


def html(text):
    return httpx.Response(200, text=text, headers={"content-type": "text/html"})


def test_a_record_both_accounts_are_listed_is_shared_so_it_is_never_called_a_leak(tmp_path, monkeypatch):
    app = signed_in_app(monkeypatch, {
        "/products": lambda r: html('<a href="/products/1001">One</a>') if who(r) else httpx.Response(302, headers={"location": "/login"}),
        "/api/products/1001": lambda r: httpx.Response(200, json={"name": "Standing desk deluxe"})})
    c = ctx(tmp_path, acc=accounts(URL))
    saved_page(c, "/products")
    r = go(c, [report(endpoint="/api/products/1001")], captured("/api/products/1001"))
    assert r.findings[0].confirmed == "tool-reported" and strix_evidence.NOT_AS_RECORD in r.note
    assert "/api/products/1001" not in [q.url.path for q in app.sent]


def test_when_only_a_signed_out_visitor_gets_through_the_title_says_so(tmp_path, monkeypatch):
    def record(request):
        if who(request) == "ben":
            return httpx.Response(403, json={})
        return httpx.Response(200, json={"email": "ana.billing@example.test"})

    signed_in_app(monkeypatch, {
        "/invoices": lambda r: html('<a href="/invoices/4821">One</a>' if who(r) == "ana" else "<p>none</p>"),
        "/api/invoices/4821": record})
    c = ctx(tmp_path, acc=accounts(URL))
    saved_page(c, "/invoices")
    r = go(c, [report(endpoint="/api/invoices/4821")], captured("/api/invoices/4821"))
    assert r.findings[0].confirmed == "observed", r.note
    assert r.findings[0].title.startswith("A signed-out visitor reads account A's record")


def test_an_access_read_that_names_no_record_stays_reported(tmp_path, monkeypatch):
    app = App(monkeypatch, FRONT)
    r = go(ctx(tmp_path, acc=accounts(URL)), [report(endpoint="/api/orders")], captured("/api/orders"))
    assert app.sent == [] and strix_evidence.NO_RECORD_ID in r.note


def test_an_access_read_without_test_accounts_says_to_set_them(tmp_path, monkeypatch):
    app = App(monkeypatch, FRONT)
    r = go(ctx(tmp_path), [report()], captured("/api/invoices/4821"))
    assert app.sent == [] and "needs account A" in r.note


def test_a_recheck_shows_the_captured_request_it_will_send_again():
    from prism_scanner import check

    entry = {"candidate": {"class": "exposed-file", "path": "/.env", "matcher": "env-file", "replay_with": "exploit"}}
    item = check.recheck_item({"id": "f-1a2b3c4", "title": "Anyone can download /.env"}, entry)
    assert (item["path"], item["as"]) == ("/.env", "a signed-out visitor")
    item = check.recheck_item({"id": "f-1a2b3c4"}, {"replay": "/api/invoices/4821"})
    assert (item["path"], item["as"]) == ("/api/invoices/4821", "account B and signed out")
    assert check.recheck_item({"id": "f-1a2b3c4"}, None)["path"] == "/"
