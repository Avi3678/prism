import httpx

from crowd_fakes import Sample, accounts
from snare_scanner import crowd_session

FORM = ('<form method="get" action="/search"><input name="q"></form>'
        '<form method="post" action="/session"><input type="hidden" name="csrf" value="t0k3n">'
        '<label>Email <input name="email" type="email"></label><input name="password" type="password"><button>Sign in</button></form>')


def test_the_sign_in_form_is_the_first_post_form_with_a_password_field():
    assert crowd_session.find_sign_in_form(FORM) == {"action": "/session", "user": "email", "password": "password", "hidden": {"csrf": "t0k3n"}}
    assert crowd_session.find_sign_in_form('<form method="post"><input name="q"></form>') is None
    assert crowd_session.find_sign_in_form('<form method="get"><input name="u"><input type="password" name="p"></form>') is None
    plain = crowd_session.find_sign_in_form('<form method="post"><input name="handle"><input type="password" name="pw"></form>')
    assert plain["user"] == "handle" and plain["password"] == "pw"


def test_each_sign_in_is_a_fresh_session_and_the_password_never_appears_in_it(monkeypatch):
    with Sample(monkeypatch=monkeypatch) as app:
        acc = accounts(app.url)
        one, p1 = crowd_session.sign_in("A", acc["A"], app.url, {"X-Snare-Test": "true"})
        two, p2 = crowd_session.sign_in("A", acc["A"], app.url, {"X-Snare-Test": "true"})
        assert p1 is None and p2 is None and one.cookies != two.cookies and "session" in one.cookies
        assert "ana-test-password" not in one.header()
        rows = crowd_session.fetch([f"{app.url}/api/invoices/4821", f"{app.url}/api/invoices/7310"], one, {"X-Snare-Test": "true"}, sleep=lambda s: None)
        assert [r["status"] for r in rows] == [200, 200]  # the sample's bug: ana reads ben's invoice too
        anon = crowd_session.fetch([f"{app.url}/api/invoices/4821"], None, {}, sleep=lambda s: None)
        assert anon[0]["status"] == 401


def test_a_wrong_password_another_origin_or_a_missing_form_is_a_plain_problem(monkeypatch):
    with Sample(monkeypatch=monkeypatch) as app:
        bad = {**accounts(app.url)["A"], "password": "not-the-password"}
        assert crowd_session.sign_in("A", bad, app.url, {})[1].startswith("Snare could not sign in as account A over plain HTTP")
        moved = {**accounts(app.url)["A"], "sign_in_url": f"{app.url}/"}
        assert "plain form only" in crowd_session.sign_in("A", moved, app.url, {})[1]
        elsewhere = {**accounts(app.url)["A"], "sign_in_url": "http://127.0.0.2:9/login"}
        assert "same address as --url" in crowd_session.sign_in("A", elsewhere, app.url, {})[1]
    gone = crowd_session.sign_in("B", accounts("http://127.0.0.1:9")["B"], "http://127.0.0.1:9", {})
    assert gone[0] is None and "could not reach the sign-in page for account B" in gone[1]


def test_fetch_keeps_the_rate_and_stops_at_the_deadline():
    t = [0.0]
    naps = []

    def sleep(s):
        naps.append(s)
        t[0] += s

    transport = httpx.MockTransport(lambda req: httpx.Response(200, text="ok"))
    client = lambda: httpx.Client(transport=transport)
    rows = crowd_session.fetch([f"http://127.0.0.1/{i}" for i in range(5)], None, {}, client_factory=client, rate_per_second=4,
                               now=lambda: t[0], sleep=sleep, deadline=0.6)
    assert naps == [0.25, 0.25, 0.25] and len(rows) == 3  # the 4th request would start at 0.75, past the deadline
    assert len(crowd_session.fetch(["http://127.0.0.1/x"], None, {}, client_factory=client, sleep=sleep)) == 1
