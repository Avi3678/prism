import httpx
import pytest
from sample_server import ANA, sample_app

from snare_scanner.lanes.probes import abuse
from snare_scanner.lanes.scope import AbuseScope, Caps, Route

FAST = Caps(rate_per_second=20, minutes_per_lane=1)
CHAT = Route("POST", "/api/chat", '{"message": "What is due?"}')


def account(url):
    return {**ANA, "sign_in_url": f"{url}/login"}


def probe(url, attempts=10, routes=(), caps=FAST, **kw):
    return abuse.lane(url, account(url), {"X-Snare-Test": "true"}, caps, AbuseScope(attempts, tuple(routes)), [ANA["password"]], **kw)


def test_no_sign_in_limit_and_no_chat_limit_are_two_observed_high_findings(monkeypatch):
    with sample_app(monkeypatch) as url:
        r = probe(url, routes=[CHAT])
    assert r.state == "ran" and r.kind == "probe" and r.proof is None
    assert [(f.severity, f.title, f.confirmed) for f in r.findings] == [
        ("high", "No limit on POST /api/chat", "observed"), ("high", "Sign-in has no limit on wrong attempts", "observed")]
    assert [s for s, _ in r.checks] == ["PASS", "FAIL", "FAIL"]
    assert "10 wrong sign-ins were all answered" in r.checks[2][1]
    assert all(ANA["password"] not in f.evidence + f.title + f.target for f in r.findings)


def test_with_limits_on_every_check_passes_and_says_what_it_saw(monkeypatch):
    with sample_app(monkeypatch, LIMIT="1") as url:
        r = probe(url, attempts=15, routes=[CHAT])
    assert r.state == "ran" and r.findings == []
    assert r.checks[0] == ("PASS", "account enumeration: a wrong password for account A's address and for an address with no account got the same answer.")
    assert ("PASS", "POST /api/chat: refused after 10 requests as account A (answered 429 with Retry-After).") in r.checks
    assert ("PASS", "sign-in limit: sign-in refused after 5 wrong sign-ins (answered 429 with Retry-After).") in r.checks
    assert r.proof.startswith("Abuse lane: account enumeration: ") and "sign-in refused after 5 wrong sign-ins" in r.proof


def test_an_app_that_says_no_account_with_that_email_is_an_enumeration_finding(monkeypatch):
    with sample_app(monkeypatch, TELLS="1", LIMIT="1") as url:
        r = probe(url)
    enum = [f for f in r.findings if "which addresses have an account" in f.title]
    assert len(enum) == 1 and enum[0].severity == "medium" and enum[0].target == "POST /login"
    assert "No account with that email" in enum[0].evidence and "ana@" not in enum[0].evidence  # the address is masked
    assert ("FAIL", "account enumeration: a wrong password for account A's address got another answer than one for an address with no account.") in r.checks


def test_each_check_stops_at_the_first_refusal_and_never_passes_the_attempt_cap(monkeypatch):
    sent = []

    def handler(request):
        sent.append(request)
        if request.method == "GET":
            return httpx.Response(200, text='<form method="post" action="/login"><input name="email" type="email"><input name="password" type="password"></form>')
        if b"ana-test-password" in request.content:
            return httpx.Response(302, headers={"Set-Cookie": "session=abcdefghijkl; Path=/", "Location": "/"})
        return httpx.Response(401, text="Wrong email or password.")

    r = probe("http://127.0.0.1:9", attempts=7, client_factory=lambda: httpx.Client(transport=httpx.MockTransport(handler)))
    posts = [q for q in sent if q.method == "POST"]
    assert len(posts) == 1 + 7  # one real sign-in, then at most `attempts` wrong ones across enumeration and the limit check
    assert all(b"example.invalid" in q.content or b"ana%40example.test" in q.content for q in posts)
    assert r.findings[0].title == "Sign-in has no limit on wrong attempts"


def test_the_time_cap_makes_the_lane_not_checked_never_a_pass(monkeypatch):
    clock = {"t": 0.0}
    with sample_app(monkeypatch) as url:
        r = abuse.run(abuse.ProbeContext(url, account(url), {}, Caps(rate_per_second=1, minutes_per_lane=1), AbuseScope(50), [],
                                         now=lambda: clock["t"], sleep=lambda s: clock.__setitem__("t", clock["t"] + s * 10)))
    assert r.state == "not_checked" and "time cap" in r.reason and r.findings == []


def test_a_sign_in_snare_cannot_fill_is_not_checked_with_the_plain_form_reason(monkeypatch):
    def handler(request):
        return httpx.Response(200, text="<div id=app></div>")  # a sign-in drawn by JavaScript only
    r = probe("http://127.0.0.1:9", client_factory=lambda: httpx.Client(transport=httpx.MockTransport(handler)))
    assert r.state == "not_checked" and "plain form" in r.reason and r.checks == []


@pytest.mark.parametrize("status,headers,body,first,want", [
    (429, {}, "", "", "answered 429"),
    (401, {"retry-after": "60"}, "", "", "answered 401 with Retry-After"),
    (200, {}, "Please complete the captcha", "Wrong password", "answered 200 with a challenge or a too-many-attempts message"),
    (401, {}, "Wrong password", "Wrong password", None),
    (401, {}, "Too many attempts", "Too many attempts", None),  # it said so from the first try: not a sign of a limit
])
def test_what_counts_as_a_refusal(status, headers, body, first, want):
    assert abuse.refusal(abuse.Answer(status, body, "retry-after" in headers), first) == want


def test_the_compared_shape_drops_the_address_tokens_and_hidden_values():
    a = abuse.Answer(401, '<p>Wrong for ana@example.test</p><input type="hidden" name="csrf" value="x1"> t=AbCdEfGhIjKlMnOpQrStUv')
    b = abuse.Answer(401, '<p>Wrong for snare-probe-1a2b@example.invalid</p><input type="hidden" name="csrf" value="y2"> t=ZyXwVuTsRqPoNmLkJiHgFe')
    sent = ["ana@example.test", "snare-probe-1a2b@example.invalid"]
    assert abuse.shape(a, sent) == abuse.shape(b, sent)


def test_with_no_sign_of_a_limit_the_lane_warns_once_about_limits_keyed_on_a_proxy_header(monkeypatch):
    with sample_app(monkeypatch) as url:
        r = probe(url, routes=[CHAT])
    assert r.note is not None and r.note.count("X-Forwarded-For") == 1
    assert "cannot fire for requests that come from this machine" in r.note and "staging" in r.note
    with sample_app(monkeypatch, LIMIT="1") as url:
        assert probe(url, routes=[CHAT]).note is None  # a limit fired, so nothing to warn about
