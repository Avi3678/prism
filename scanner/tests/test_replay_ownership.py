"""A replay is only a leak when Snare can show the record is account A's. That account A can OPEN it proves nothing: the sample's planted bug
lets A open account B's invoice too."""
import httpx
import pytest
from crowd_fakes import ANA, Sample, accounts
from engine_fakes import report
from test_replay_access import ctx, lane, save_pages
from test_pentest_engine_confirm import App, docker, html, signed_in_app, who  # noqa: F401 - docker is an autouse stand-in: Docker never runs

from snare_scanner.lanes import baseline, replay_access

URL = "http://localhost:3000"


def observed(r):
    return [f for f in r.findings if f.confirmed == "observed"]


@pytest.mark.parametrize("saved", [False, True])
def test_account_b_s_own_invoice_is_never_called_account_a_s(tmp_path, monkeypatch, saved):
    # 7310 is Ben's (account B's) own invoice. Replayed, Ben receives it, which is no leak at all.
    with Sample(monkeypatch=monkeypatch) as app:
        r, _ = lane(tmp_path, monkeypatch, app, [report(endpoint="/api/invoices/7310", target=app.url)], saved=saved)
    assert not [f for f in r.findings if "7310" in f"{f.title} {f.target}" and f.confirmed == "observed"], r.note
    if saved:  # as with a captured request: account A's own record on the same route is tried instead, and it really leaks
        assert [f.target for f in observed(r)] == ["GET /api/invoices/4821"]
    else:
        assert observed(r) == [] and "could not show this record belongs to account A" in r.note


def test_the_proven_text_says_only_what_snare_showed(tmp_path, monkeypatch):
    with Sample(monkeypatch=monkeypatch) as app:
        save_pages(tmp_path, app.url)
        leaks, problem = replay_access.replay(app.url, f"{app.url}/api/invoices/4821", accounts(app.url), {}, "f1", repo=tmp_path)
    assert problem is None and [x.title for x in leaks] == ["Another account's data is readable by account B: /api/invoices/4821"]
    assert leaks[0].impact == replay_access.SHOWN.format(who="Account B", count="3")
    assert leaks[0].proofs[0].summary == "GET /api/invoices/4821 as account B returned A's data (3 value(s))"


def test_a_swap_that_finds_nothing_names_the_record_it_really_tried(tmp_path, monkeypatch):
    with Sample(env={"FIXED": "1"}, monkeypatch=monkeypatch) as app:
        r, _ = lane(tmp_path, monkeypatch, app, [report(endpoint="/api/invoices/7310", target=app.url)])
    assert observed(r) == [] and "tried account A's record /api/invoices/4821 instead" in r.note


def go(tmp_path, monkeypatch, endpoint, listed_on=None, **more):
    """The pentest lane against the app signed_in_app set up, with account A's saved pages as given."""
    from test_pentest_engine_confirm import go as run

    c = ctx(tmp_path, URL, accounts(URL))
    if listed_on:
        (c.repo / ".snare").mkdir()
        assert baseline.save(c.repo, URL, "A", ANA["username"], [{"url": URL + listed_on, "status": 200, "body": ""}], set(), [])
    for name, value in more.items():
        setattr(c, name, value)
    return run(c, [report(endpoint=endpoint, target=URL)])


def test_a_public_record_is_never_called_account_a_s(tmp_path, monkeypatch):
    app = signed_in_app(monkeypatch, {
        "/products": lambda r: html('<a href="/products/1001">One</a>'),  # the same list for A, B and a visitor
        "/api/products/1001": lambda r: httpx.Response(200, json={"name": "Standing desk deluxe"})})
    r = go(tmp_path, monkeypatch, "/api/products/1001", "/products")
    assert observed(r) == [] and "could not show this record belongs to account A" in r.note
    assert "/api/products/1001" not in [q.url.path for q in app.sent]


def test_a_record_none_of_account_a_s_pages_list_stays_reported(tmp_path, monkeypatch):
    signed_in_app(monkeypatch, {"/invoices": lambda r: html("<p>No links here.</p>"),
                                "/api/invoices/4821": lambda r: httpx.Response(200, json={"email": "ana.billing@example.test"})})
    r = go(tmp_path, monkeypatch, "/api/invoices/4821", "/invoices")
    assert observed(r) == [] and "could not show this record belongs to account A" in r.note


def test_the_record_id_coming_back_alone_is_no_leak(tmp_path, monkeypatch):
    signed_in_app(monkeypatch, {
        "/invoices": lambda r: html('<a href="/invoices/4821">One</a>' if who(r) == "ana" else "<p>none</p>"),
        "/api/invoices/4821": lambda r: httpx.Response(200, json={"id": 4821, **({"email": "ana.billing@example.test"} if who(r) == "ana" else {})})})
    r = go(tmp_path, monkeypatch, "/api/invoices/4821", "/invoices")
    assert observed(r) == [] and "no data of account A came back" in r.note


def test_an_address_that_names_no_record_is_never_proven(tmp_path, monkeypatch):
    app = App(monkeypatch, {})
    r = go(tmp_path, monkeypatch, "/api/announcements")
    assert observed(r) == [] and app.sent == [] and "names no record" in r.note


def test_with_approve_the_access_check_never_tries_another_record(tmp_path, monkeypatch):
    sent = []
    real = replay_access.crowd_session.fetch
    monkeypatch.setattr(replay_access.crowd_session, "fetch", lambda urls, *a, **k: sent.extend(urls) or real(urls, *a, **k))
    with Sample(monkeypatch=monkeypatch) as app:
        c = ctx(tmp_path, app.url, accounts(app.url))
        save_pages(c.repo, app.url)
        c.approve = lambda items: list(items)
        from test_pentest_engine_confirm import go as run
        r = run(c, [report(endpoint="/api/invoices/7310", target=app.url)])
    assert observed(r) == [] and "did not try another record" in r.note and not [u for u in sent if "4821" in u]
