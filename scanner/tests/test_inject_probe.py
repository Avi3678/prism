"""The inject probe: harmless markers on GET parameters the crawl found, confirmed twice. Fakes on httpx.MockTransport; nothing here leaves the test."""
from urllib.parse import parse_qsl, urlparse

import httpx
import pytest

from snare_scanner import attackers
from snare_scanner.lanes import policy, registry
from snare_scanner.lanes.probes import inject, surface
from snare_scanner.lanes.scope import Caps

URL = "http://localhost:3000"
HTML = {"content-type": "text/html; charset=utf-8"}
POST_LINE = ("NOT CHECKED", "post forms: not tried (Snare sends no payloads in POST bodies)")
PG_ERROR = b"<html>ERROR: syntax error at or near \"'\" LINE 1: SELECT * FROM orders WHERE id = 7'</html>"


@pytest.fixture(autouse=True)
def no_waiting(monkeypatch):
    monkeypatch.setattr(inject.time, "sleep", lambda s: None)


def app(handler, seen=None):
    def wrapped(request):
        if seen is not None:
            seen.append((request.method, request.url.host, request.url.path, request.url.query.decode(), dict(request.headers)))
        return handler(request)
    return lambda: httpx.Client(transport=httpx.MockTransport(wrapped), follow_redirects=False, timeout=5)


def tokens(*values):
    it = iter(values)
    return lambda: next(it, "deadbeef")


def echo(template=b"<html><p>You searched for %s</p></html>", param="q", escape=False):
    def handler(request):
        value = dict(parse_qsl(request.url.query.decode())).get(param, "")
        if escape:
            value = value.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;").replace('"', "&quot;").replace("'", "&#x27;")
        return httpx.Response(200, headers=HTML, content=template % value.encode())
    return handler


def run(handler, seeds, tmp_path, seen=None, remote=False, secrets=(), token=None):
    return inject.lane(URL, {"X-Snare-Test": "true"}, Caps(), list(secrets), tmp_path / "lane-inject", remote=remote, seeds=seeds,
                       client_factory=app(handler, seen), token=token or tokens("aaaa1111", "bbbb2222"))


def test_the_lane_is_registered_as_a_keyless_get_only_probe_that_feeds_the_attackers_line():
    m = registry.manifests()["inject"]
    assert (m.kind, m.tool, m.keyless, m.touches, m.line, m.max_rate, m.needs_host_consent) == ("probe", "snare", True, "url", "attackers_blocked", 10, False)
    assert "GET" in m.sends and "20 parameters" in m.sends and "40" in m.sends
    assert callable(registry.probe("inject").run) and registry.registry_problems() == []
    assert "inject" in policy.DEFAULT_FAIL_ON


def test_the_input_prober_is_on_the_roster_and_owns_its_check_lines():
    assert attackers.ROSTER["input-prober"] == "input prober"
    for text in ("reflected input: 1 parameter tried, nothing came back unescaped", "sql errors: 1 parameter tried, none", "post forms: not tried (Snare sends no payloads in POST bodies)"):
        assert attackers.for_check(text) == "input-prober"


def test_a_raw_echo_is_one_medium_finding_confirmed_by_a_second_marker(tmp_path):
    seen = []
    res = run(echo(), ["/search?q=x"], tmp_path, seen=seen)
    hits = [f for f in res.findings if "unescaped" in f.title]
    assert [(f.severity, f.confirmed, f.attacker, f.lane, f.line) for f in hits] == [("medium", "observed", "input-prober", "inject", "attackers_blocked")]
    assert hits[0].title == "Input comes back unescaped in the page (reflected XSS risk): ?q= on /search"
    sent = [q for _, _, _, q, _ in seen if "prsm" in q]
    assert len(sent) == 2 and sent[0] != sent[1] and "aaaa1111" in sent[0] and "bbbb2222" in sent[1]
    assert any(state == "FAIL" and text.startswith("reflected input:") for state, text in res.checks)
    assert res.state == "ran" and POST_LINE in res.checks


def test_a_marker_that_comes_back_escaped_is_no_finding_and_says_what_was_tried(tmp_path):
    res = run(echo(escape=True), ["/search?q=x"], tmp_path)
    assert not [f for f in res.findings if "unescaped" in f.title]
    assert ("PASS", "reflected input: 1 parameter tried, nothing came back unescaped") in res.checks
    assert ("PASS", "sql errors: 1 parameter tried, no database error came back for a single quote") in res.checks


def test_a_marker_inside_a_script_string_or_an_html_comment_is_no_finding(tmp_path):
    script = b"<html><script>var q = %s;</script></html>"
    comment = b"<html><!-- last search: %s --></html>"
    for template in (script, comment):
        assert not run(echo(template), ["/search?q=x"], tmp_path).findings


def test_only_an_html_answer_counts_a_json_echo_is_not_a_page(tmp_path):
    def handler(request):
        return httpx.Response(200, headers={"content-type": "application/json"}, content=b'{"q": "%s"}' % dict(parse_qsl(request.url.query.decode())).get("q", "").encode())
    assert not run(handler, ["/api/search?q=x"], tmp_path).findings


def test_a_reflection_that_does_not_repeat_with_a_second_marker_is_no_finding(tmp_path):
    state = {"n": 0}
    def handler(request):
        state["n"] += 1
        q = dict(parse_qsl(request.url.query.decode())).get("q", "")
        return httpx.Response(200, headers=HTML, content=(f"<html>{q}</html>" if "aaaa1111" in q else "<html>nothing</html>").encode())
    assert not run(handler, ["/search?q=x"], tmp_path).findings


def sql_app(error_on_original=False, error_on_double=False):
    def handler(request):
        value = dict(parse_qsl(request.url.query.decode())).get("id", "")
        broken = (value.endswith("'") and not value.endswith("''")) or (value.endswith("''") and error_on_double) or (value == "7" and error_on_original)
        return httpx.Response(500 if broken else 200, headers=HTML, content=PG_ERROR if broken else b"<html>order 7</html>")
    return handler


def test_a_quote_that_breaks_the_query_is_a_high_finding_on_a_remote_address_and_medium_here(tmp_path):
    remote = run(sql_app(), ["/orders?id=7"], tmp_path, remote=True)
    local = run(sql_app(), ["/orders?id=7"], tmp_path, remote=False)
    for res, severity in ((remote, "high"), (local, "medium")):
        hits = [f for f in res.findings if "database query" in f.title]
        assert [(f.severity, f.confirmed, f.attacker) for f in hits] == [(severity, "observed", "input-prober")]
        assert hits[0].title == "A quote in ?id= on /orders breaks the database query (SQL injection risk)"
        assert any(state == "FAIL" and text.startswith("sql errors:") for state, text in res.checks)
    assert "development servers show errors" in [f for f in local.findings if "database query" in f.title][0].evidence
    assert "development servers show errors" not in [f for f in remote.findings if "database query" in f.title][0].evidence


def test_an_error_the_page_already_shows_without_the_quote_is_no_finding(tmp_path):
    assert not [f for f in run(sql_app(error_on_original=True), ["/orders?id=7"], tmp_path).findings if "database query" in f.title]


def test_an_error_that_stays_with_the_doubled_quote_is_not_confirmed(tmp_path):
    assert not [f for f in run(sql_app(error_on_double=True), ["/orders?id=7"], tmp_path).findings if "database query" in f.title]


def test_each_database_error_signature_is_recognised_and_plain_text_is_not():
    for text in ("ERROR: syntax error at or near", "unterminated quoted string at or near", "You have an error in your SQL syntax; check", "SQLITE_ERROR: near", "unrecognized token: \"'\"",
                 "Unclosed quotation mark after the character string", "ORA-00933: SQL command not properly ended"):
        assert inject.SQL_ERRORS.search(text), text
    assert not inject.SQL_ERRORS.search("We could not find an order called O'Brien's")


def test_only_get_only_the_url_origin_never_a_skipped_path_and_at_most_forty_requests(tmp_path):
    seen = []
    seeds = [f"/p{i}?a={i}" for i in range(30)] + ["/admin/delete?id=1", "/account?action=delete", "/out?x=logout", "https://other.example/x?a=1", "//other.example/x?a=1"]
    res = run(echo(escape=True, param="a"), seeds, tmp_path, seen=seen)
    assert len(seen) <= inject.MAX_REQUESTS == 40 and inject.MAX_PARAMS == 20
    assert {m for m, *_ in seen} == {"GET"} and {h for _, h, *_ in seen} == {"localhost"}
    assert not any(("delete" in p or "logout" in p or "delete" in q or "logout" in q or p == "/x") for _, _, p, q, _ in seen)
    assert all(h.get("x-snare-test") == "true" for *_, h in seen)
    assert any("not reached" in text for _, text in res.checks), res.checks  # the cap is said, never hidden


def test_an_answer_that_redirects_off_the_origin_is_not_followed(tmp_path):
    seen = []
    def handler(request):
        return httpx.Response(302, headers={"location": "https://evil.example/landing"})
    res = run(handler, ["/go?next=x"], tmp_path, seen=seen)
    assert {h for _, h, *_ in seen} == {"localhost"} and not res.findings


def test_no_page_with_a_parameter_is_not_checked_never_a_pass(tmp_path):
    res = run(echo(), [], tmp_path)
    assert res.state == "not_checked" and "No page with a parameter was found signed out" in res.reason
    assert ("NOT CHECKED", "reflected input and sql errors: no page with a parameter was found signed out") in res.checks
    assert POST_LINE in res.checks and res.findings == []


def test_the_post_forms_line_is_always_there(tmp_path):
    assert POST_LINE in run(echo(escape=True), ["/search?q=x"], tmp_path).checks
    assert POST_LINE in run(echo(), ["/search?q=x"], tmp_path).checks


def test_evidence_quotes_at_most_eighty_characters_and_hides_secrets(tmp_path):
    padding = b"x" * 300
    template = padding + b" hunter2-token " + b"<p>%s</p>" + b" hunter2-token " + padding
    res = run(echo(template), ["/search?q=x"], tmp_path, secrets=["hunter2-token"])
    f = next(f for f in res.findings if "unescaped" in f.title)
    quoted = f.evidence.split("[", 1)[1].rsplit("]", 1)[0]
    assert len(quoted) <= 80 and "hunter2-token" not in f.evidence and "xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx" not in f.evidence


def test_without_seeds_the_lane_crawls_first_and_then_probes(tmp_path):
    home = b'<html><a href="/search?q=x">s</a></html>'
    def handler(request):
        if request.url.path == "/search":
            return echo()(request)
        return httpx.Response(200, headers=HTML, content=home)
    res = inject.lane(URL, {}, Caps(), [], tmp_path / "lane-inject", client_factory=app(handler), token=tokens("aaaa1111", "bbbb2222"))
    assert [f.title for f in res.findings if "unescaped" in f.title] == ["Input comes back unescaped in the page (reflected XSS risk): ?q= on /search"]


def test_the_lane_stays_inside_the_url_origin_for_an_ipv4_target(tmp_path):
    seen = []
    res = inject.lane("http://127.0.0.1:4000", {}, Caps(), [], tmp_path / "w", seeds=["/search?q=x"], client_factory=app(echo(escape=True), seen), token=tokens("aaaa1111"))
    assert {urlparse(f"http://{h}").hostname for _, h, *_ in seen} == {"127.0.0.1"} and res.state == "ran"
