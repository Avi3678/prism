import httpx
import pytest

from snare_scanner.lanes import registry
from snare_scanner.lanes.probes import surface
from snare_scanner.lanes.scope import Caps

URL = "http://localhost:3000"
PAGE = b'<html><a href="/pricing">p</a><a href="/logout?next=/">out</a><a href="https://other.example/x">x</a><script src="/assets/app.js"></script></html>'
GOOD_HEADERS = {"content-type": "text/html", "content-security-policy": "default-src 'self'; frame-ancestors 'none'",
                "x-content-type-options": "nosniff", "referrer-policy": "strict-origin-when-cross-origin"}


@pytest.fixture(autouse=True)
def no_waiting(monkeypatch):
    monkeypatch.setattr(surface.time, "sleep", lambda s: None)


def app(routes, seen=None, default=(404, {"content-type": "text/html"}, b"<html>not found</html>")):
    """A fake app on httpx.MockTransport. routes: path or path?query -> (status, headers, body bytes, or a function of the request)."""
    def handler(request):
        q = request.url.query.decode() if request.url.query else ""
        key = request.url.path + (f"?{q}" if q else "")
        if seen is not None:
            seen.append((request.method, key, dict(request.headers)))
        status, headers, body = routes.get(key, routes.get(request.url.path, default))
        return httpx.Response(status, headers=headers, content=body(request) if callable(body) else body)
    return lambda: httpx.Client(transport=httpx.MockTransport(handler), follow_redirects=False, timeout=5)


def no_tool(name):
    return None


def run(routes, tmp_path, url=URL, seen=None, which=no_tool, runner=None, remote=False):
    return surface.lane(url, {"X-Snare-Test": "true"}, Caps(), [], tmp_path / "lane-surface", remote=remote, which=which,
                        runner=runner, client_factory=app(routes, seen))


def test_the_lane_is_registered_as_a_keyless_probe_with_a_run_function():
    m = registry.manifests()["surface"]
    assert (m.kind, m.tool, m.keyless, m.touches, m.line) == ("probe", "snare", True, "url", "attackers_blocked")
    assert callable(registry.probe("surface").run) and registry.registry_problems() == []


def test_it_crawls_same_origin_links_and_scripts_with_get_only_and_skips_log_out(tmp_path):
    seen = []
    res = run({"/": (200, GOOD_HEADERS, PAGE), "/pricing": (200, GOOD_HEADERS, b"<html>ok</html>"),
               "/assets/app.js": (200, {"content-type": "text/javascript"}, b"console.log(1)")}, tmp_path, seen=seen)
    paths = [p for _, p, _ in seen]
    assert {"/", "/pricing", "/assets/app.js"} <= set(paths)
    assert not any(p.startswith("/logout") for p in paths) and all(m == "GET" for m, _, _ in seen)
    assert all(h.get("x-snare-test") == "true" for _, _, h in seen)
    assert ("PASS", "pages: read 2 pages and 1 script signed out, up to 2 links deep") in res.checks


def test_missing_headers_are_one_low_finding_each_and_never_high(tmp_path):
    res = run({"/": (200, {"content-type": "text/html"}, b"<html></html>")}, tmp_path)
    titles = sorted(f.title for f in res.findings if f.title.startswith("Missing security header"))
    assert titles == ["Missing security header: Content-Security-Policy", "Missing security header: Referrer-Policy",
                      "Missing security header: X-Content-Type-Options", "Missing security header: X-Frame-Options (or CSP frame-ancestors)"]
    assert {f.severity for f in res.findings if f.title.startswith("Missing")} == {"low"}
    assert all(f.attacker == "signed-out-visitor" and f.confirmed == "observed" for f in res.findings)


def test_good_headers_pass_and_hsts_is_asked_only_on_https(tmp_path):
    res = run({"/": (200, GOOD_HEADERS, b"<html></html>")}, tmp_path)
    assert not [f for f in res.findings if f.title.startswith("Missing")]
    assert any(state == "PASS" and text.startswith("security headers:") for state, text in res.checks)
    res = run({"/": (200, GOOD_HEADERS, b"<html></html>")}, tmp_path, url="https://staging.example.test", remote=True)
    assert [f.title for f in res.findings if f.title.startswith("Missing")] == ["Missing security header: Strict-Transport-Security"]


def test_no_answer_at_all_is_not_checked_never_a_pass(tmp_path):
    def down():
        def handler(request):
            raise httpx.ConnectError("refused")
        return httpx.Client(transport=httpx.MockTransport(handler))
    res = surface.lane(URL, {}, Caps(), [], tmp_path / "w", client_factory=down)
    assert res.state == "not_checked" and "got no answer" in res.reason and res.findings == []


SPA = (200, {"content-type": "text/html"}, b"<html><div id=root></div></html>")


def test_a_single_page_app_that_answers_200_everywhere_gives_no_exposed_file(tmp_path):
    res = surface.lane(URL, {}, Caps(), [], tmp_path / "w", which=no_tool,
                       client_factory=app({"/": (200, GOOD_HEADERS, b"<html></html>")}, default=SPA))
    assert not [f for f in res.findings if f.title.startswith("Exposed")]
    assert any(text.startswith("exposed files: none of 6") for _, text in res.checks)


def test_a_real_env_file_and_git_head_are_high_and_never_quoted(tmp_path):
    env = b"DATABASE_URL=postgres://u:hunter2-secret@db/app\nSTRIPE_KEY=sk_live_abc\n"
    res = run({"/": (200, GOOD_HEADERS, b"<html></html>"), "/.env": (200, {"content-type": "text/plain"}, env),
               "/.git/HEAD": (200, {"content-type": "text/plain"}, b"ref: refs/heads/main\n")}, tmp_path)
    exposed = {f.target: f for f in res.findings if f.title.startswith("Exposed")}
    assert set(exposed) == {"GET /.env", "GET /.git/HEAD"} and {f.severity for f in exposed.values()} == {"high"}
    text = repr(res)
    assert "hunter2-secret" not in text and "sk_live_abc" not in text
    assert "2 KEY=value lines (values not shown)" in exposed["GET /.env"].evidence


def test_an_env_path_that_answers_html_is_not_an_env_file(tmp_path):
    res = run({"/": (200, GOOD_HEADERS, b"<html></html>"), "/.env": (200, {"content-type": "text/html"}, b"<html>A=1</html>")}, tmp_path)
    assert not [f for f in res.findings if f.title.startswith("Exposed")]


import json

from snare_scanner.lanes.tool import ToolRun


def gitleaks(leaks, calls=None):
    def runner(inv, workdir, timeout_s, max_bytes, which):
        if calls is not None:
            calls.append(inv.argv)
        out = workdir / "stdout.out"
        out.write_text(json.dumps([{**l, "File": str(workdir / "pages" / l["File"])} for l in leaks]))
        return ToolRun(0, out)
    return runner


BUNDLE = {"/": (200, GOOD_HEADERS, b'<html><script src="/assets/app.js"></script></html>'),
          "/assets/app.js": (200, {"content-type": "text/javascript"}, b'const k="sk-proj-REALKEY"')}


def test_gitleaks_reads_the_fetched_pages_with_redact_and_a_hit_names_the_page_not_the_value(tmp_path):
    calls = []
    res = run(BUNDLE, tmp_path, which=lambda n: f"/usr/bin/{n}",
              runner=gitleaks([{"RuleID": "openai-api-key", "File": "001.js", "StartLine": 1, "Secret": "REDACTED"}], calls))
    argv = calls[0]
    assert argv[:2] == ["gitleaks", "dir"] and "--redact" in argv
    f = next(f for f in res.findings if "Possible secret" in f.title)
    assert (f.severity, f.target, f.confirmed) == ("high", "GET /assets/app.js", "tool-reported")
    assert "REALKEY" not in repr(res)


def test_generic_and_jwt_rules_are_medium_because_public_keys_look_the_same(tmp_path):
    res = run(BUNDLE, tmp_path, which=lambda n: f"/usr/bin/{n}",
              runner=gitleaks([{"RuleID": "jwt", "File": "001.js", "StartLine": 1}, {"RuleID": "generic-api-key", "File": "000.html", "StartLine": 1}]))
    assert sorted(f.severity for f in res.findings if "Possible secret" in f.title) == ["medium", "medium"]


def test_without_gitleaks_the_lane_is_not_checked_and_says_how_to_get_it(tmp_path):
    res = run(BUNDLE, tmp_path)
    assert res.state == "not_checked" and "gitleaks is not installed" in res.reason
    assert any(s == "NOT CHECKED" and t.startswith("secrets in pages: gitleaks is not installed") for s, t in res.checks)


def test_a_redirect_parameter_that_sends_visitors_anywhere_is_medium(tmp_path):
    seen = []
    routes = {"/": (200, GOOD_HEADERS, b'<html><a href="/login?next=/home">in</a><a href="/logout?next=/">out</a></html>'),
              "/login": (200, GOOD_HEADERS, b"<html></html>")}

    def handler_factory():  # an open redirect: any next= value on /login goes into Location
        def handler(request):
            seen.append(str(request.url))
            if request.url.path == "/login" and "example.invalid" in str(request.url):
                return httpx.Response(302, headers={"location": dict(request.url.params)["next"]})
            status, headers, body = routes.get(request.url.path, (404, {}, b""))
            return httpx.Response(status, headers=headers, content=body)
        return httpx.Client(transport=httpx.MockTransport(handler), follow_redirects=False)
    res = surface.lane(URL, {}, Caps(), [], tmp_path / "w", which=no_tool, client_factory=handler_factory)
    f = next(f for f in res.findings if f.title.startswith("Open redirect"))
    assert f.severity == "medium" and f.target == "GET /login?next=..."
    assert not any("/logout" in u for u in seen)  # the skip rule: never a log out link, not even for a redirect try


def test_no_redirect_parameter_means_nothing_tried_and_said_so(tmp_path):
    res = run({"/": (200, GOOD_HEADERS, b"<html></html>")}, tmp_path)
    assert ("NOT CHECKED", "open redirects: no link the crawl found carries a redirect parameter (next, redirect, return_to...), so none was tried") in res.checks


def test_cors_that_reflects_any_origin_with_credentials_is_high(tmp_path):
    def factory():
        def handler(request):
            h = dict(GOOD_HEADERS)
            if request.headers.get("origin"):
                h |= {"access-control-allow-origin": request.headers["origin"], "access-control-allow-credentials": "true"}
            return httpx.Response(200, headers=h, content=b"<html></html>")
        return httpx.Client(transport=httpx.MockTransport(handler))
    res = surface.lane(URL, {}, Caps(), [], tmp_path / "w", which=no_tool, client_factory=factory)
    f = next(f for f in res.findings if f.title.startswith("Any website can read"))
    assert f.severity == "high"


TRACE = b"<html><h1>Server Error</h1><pre>Traceback (most recent call last):\n  File \"app.py\"</pre></html>"


def test_on_this_machine_debug_pages_are_not_checked_with_the_reason(tmp_path):
    res = run({"/": (200, GOOD_HEADERS, b"<html></html>")}, tmp_path)
    assert any(s == "NOT CHECKED" and t.startswith("debug pages and source maps: not checked on this machine") for s, t in res.checks)


def test_on_a_remote_address_a_trace_on_the_not_found_page_is_medium(tmp_path):
    client = lambda: httpx.Client(transport=httpx.MockTransport(lambda r: httpx.Response(
        200 if r.url.path == "/" else 500, headers=GOOD_HEADERS | {"strict-transport-security": "max-age=1"},
        content=b"<html></html>" if r.url.path == "/" else TRACE)))
    res = surface.lane("https://staging.example.test", {}, Caps(), [], tmp_path / "w", remote=True, which=no_tool, client_factory=client)
    assert any(f.title.startswith("A debug page or stack trace") and f.severity == "medium" for f in res.findings)


# ---- review fixes: C1 origin safety, I1 public keys, I2 request caps, M1-M5 ----

EVIL = (b'<html><a href="/.//evil.example/steal">a</a><a href="/a/..//evil.example/b">b</a><a href="//evil.example/z">c</a>'
        b'<a href="/go">go</a><script src="/.//evil.example/s.js"></script><script src="//evil.example/t.js"></script></html>')


def test_no_request_ever_leaves_the_origin_and_no_header_goes_off_origin(tmp_path):
    sent = []

    def factory():
        def handler(request):
            sent.append((request.url.host, request.url.port, request.url.path, dict(request.headers)))
            if request.url.path == "/go":
                return httpx.Response(302, headers={"location": "/.//evil.example/r"})
            if request.url.path == "/":
                return httpx.Response(200, headers=GOOD_HEADERS, content=EVIL)
            return httpx.Response(200, headers=GOOD_HEADERS, content=b"<html></html>")
        return httpx.Client(transport=httpx.MockTransport(handler))
    surface.lane(URL, {"X-Snare-Test": "bypass-secret"}, Caps(), [], tmp_path / "w", which=no_tool, client_factory=factory)
    assert sent and {(h, p) for h, p, _, _ in sent} == {("localhost", 3000)}
    assert not any(path.startswith("//") for _, _, path, _ in sent)
    assert not any("evil.example" in h for h, _, _, _ in sent)


def test_a_redirect_loop_stops_at_the_documented_cap(tmp_path):
    seen = []

    def factory():
        def handler(request):
            seen.append(request.url.path)
            if request.url.path == "/":
                return httpx.Response(200, headers=GOOD_HEADERS, content=b'<html><a href="/loop">l</a></html>')
            n = int(request.url.path[5:] or 0) if request.url.path.startswith("/loop") else 0
            return httpx.Response(302, headers={"location": f"/loop{n + 1}"})
        return httpx.Client(transport=httpx.MockTransport(handler))
    surface.lane(URL, {}, Caps(), [], tmp_path / "w", which=no_tool, client_factory=factory)
    assert len(seen) <= surface.TOTAL_MAX and surface.TOTAL_MAX < 200


def test_a_page_that_only_redirects_off_origin_is_not_checked_not_a_pass(tmp_path):
    res = run({"/": (302, {"location": "https://other.example/"}, b"")}, tmp_path)
    assert res.state == "not_checked" and "no page" in res.reason
    assert not any(s == "PASS" and t.startswith("pages:") for s, t in res.checks)


def test_the_skip_rule_reads_the_query_string_and_reset_style_words(tmp_path):
    seen = []
    page = b'<html><a href="/x?action=delete">1</a><a href="/y?logout=1">2</a><a href="/reset-db">3</a><a href="/ok">4</a></html>'
    run({"/": (200, GOOD_HEADERS, page), "/ok": (200, GOOD_HEADERS, b"<html></html>")}, tmp_path, seen=seen)
    paths = [p for _, p, _ in seen]
    assert "/ok" in paths and not any(("delete" in p) or ("logout" in p) or ("reset" in p) for p in paths)


def test_an_endless_body_is_cut_at_the_size_cap_and_the_lane_still_finishes(tmp_path):
    def endless():
        while True:
            yield b"x" * 65536

    def factory():
        return httpx.Client(transport=httpx.MockTransport(lambda r: httpx.Response(200, headers={"content-type": "text/html"}, content=endless())))
    res = surface.lane(URL, {}, Caps(), [], tmp_path / "w", which=no_tool, client_factory=factory)
    assert res.state in ("ran", "not_checked")


def test_gitleaks_shares_the_lane_deadline_with_the_requests(tmp_path):
    clock = [0.0]

    def now():
        clock[0] += 1.0
        return clock[0]
    timeouts = []

    def runner(inv, workdir, timeout_s, max_bytes, which):
        timeouts.append(timeout_s)
        out = workdir / "stdout.out"
        out.write_text("[]")
        return ToolRun(0, out)
    surface.lane(URL, {}, Caps(), [], tmp_path / "w", which=lambda n: f"/usr/bin/{n}", runner=runner, client_factory=app(BUNDLE), now=now, sleep=lambda s: None)
    assert timeouts and timeouts[0] < Caps().minutes_per_lane * 60 - 5


def test_public_by_design_keys_are_medium_and_the_advice_does_not_name_gitleaksignore(tmp_path):
    res = run(BUNDLE, tmp_path, which=lambda n: f"/usr/bin/{n}",
              runner=gitleaks([{"RuleID": "gcp-api-key", "File": "001.js", "StartLine": 1}]))
    f = next(f for f in res.findings if "Possible secret" in f.title)
    assert f.severity == "medium" and ".gitleaksignore" not in f.fix and "ignore_rules" in f.fix


def test_ignore_rules_drops_that_rule_and_says_how_many(tmp_path):
    res = surface.lane(URL, {}, Caps(), [], tmp_path / "w", which=lambda n: f"/usr/bin/{n}", ignore_rules=("openai-api-key",),
                       runner=gitleaks([{"RuleID": "openai-api-key", "File": "001.js", "StartLine": 1}]), client_factory=app(BUNDLE))
    assert not [f for f in res.findings if "Possible secret" in f.title]
    assert any("1 ignored by ignore_rules" in t for _, t in res.checks)


def test_an_exposed_file_on_this_machine_says_the_server_serves_the_project_folder(tmp_path):
    res = run({"/": (200, GOOD_HEADERS, b"<html></html>"), "/.env": (200, {"content-type": "text/plain"}, b"A=1\n")}, tmp_path)
    f = next(f for f in res.findings if f.title.startswith("Exposed"))
    assert "serving your project folder" in f.evidence


def test_surface_hands_over_links_with_a_query_and_get_forms_never_post_forms_or_skipped_links(tmp_path):
    page = (b'<html><a href="/search?q=shoes">s</a><a href="/logout?next=/">out</a><a href="https://other.example/x?a=1">x</a>'
            b'<form action="/find"><input name="term" value="a"><input type="submit"></form>'
            b'<form method="post" action="/login"><input name="email"></form>'
            b'<form method="GET" action="/delete-it"><input name="id"></form></html>')
    res = run({"/": (200, {"content-type": "text/html"}, page)}, tmp_path)
    assert "/search?q=shoes" in res.seeds and "/find?term=a" in res.seeds
    assert not [s for s in res.seeds if "login" in s or "logout" in s or "delete" in s or "other.example" in s]


# Shaped like the client script Vite's dev server serves: its own log lines and its hot-module function. The token is made up.
VITE_CLIENT = (b'import "/node_modules/vite/dist/client/env.mjs";\nconsole.debug("[vite] connecting...");\n'
               b'const wsToken = "made-up-token";\nexport function createHotContext(ownerPath) {}\n')
DEV = {"/": (200, GOOD_HEADERS, b'<html><script type="module" src="/@vite/client"></script><script type="module" src="/src/main.js"></script>'
                                b'<script src="/@vite/env"></script></html>'),
       "/@vite/client": (200, {"content-type": "text/javascript"}, VITE_CLIENT),
       "/src/main.js": (200, {"content-type": "text/javascript"}, b"const appKey = 1"),
       "/@vite/env": (200, {"content-type": "text/javascript"}, b"const defines = {}")}


def scanned(tmp_path):
    return {p.read_text() for p in (tmp_path / "lane-surface" / "pages").iterdir()}


def test_vites_own_client_script_is_left_out_on_this_machine_and_the_report_says_so(tmp_path):
    res = run(DEV, tmp_path, which=lambda n: f"/usr/bin/{n}", runner=gitleaks([]))
    files = scanned(tmp_path)
    assert not any("wsToken" in t for t in files) and "const appKey = 1" in files and "const defines = {}" in files  # the app's own stay
    line = next(t for s, t in res.checks if t.startswith("secrets in pages"))
    assert "1 development tool script left out" in line
    shown = dict(res.sections)["Left out of the secrets check"]
    assert shown == ["/@vite/client  Vite's own development client script, which carries the dev server's connection token. "
                     "Your own files, bundles included, were checked."]


def test_vites_client_is_checked_on_an_address_that_is_not_this_machine(tmp_path):
    res = run(DEV, tmp_path, url="https://staging.example.test", remote=True, which=lambda n: f"/usr/bin/{n}", runner=gitleaks([]))
    assert any("wsToken" in t for t in scanned(tmp_path)) and "Left out of the secrets check" not in dict(res.sections)


@pytest.mark.parametrize("path,body", [
    ("/@vite/client", b"const apiKey = 'an app file at the same address, without the marks of the Vite client'"),
    ("/assets/index-abc.js", VITE_CLIENT),  # a bundle that happens to hold the client's text
    ("/src/@vite/client.js", VITE_CLIENT),
    ("/node_modules/.vite/deps/thing.js", VITE_CLIENT),
])
def test_only_the_tools_own_script_at_its_own_address_is_left_out(tmp_path, path, body):
    routes = {"/": (200, GOOD_HEADERS, f'<html><script src="{path}"></script></html>'.encode()),
              path: (200, {"content-type": "text/javascript"}, body)}
    run(routes, tmp_path, which=lambda n: f"/usr/bin/{n}", runner=gitleaks([]))
    assert body.decode() in scanned(tmp_path)


def test_a_vite_client_under_a_base_path_is_left_out_too(tmp_path):
    routes = {"/": (200, GOOD_HEADERS, b'<html><script src="/shop/@vite/client?v=1"></script></html>'),
              "/shop/@vite/client?v=1": (200, {"content-type": "text/javascript"}, VITE_CLIENT)}
    run(routes, tmp_path, which=lambda n: f"/usr/bin/{n}", runner=gitleaks([]))
    assert not any("wsToken" in t for t in scanned(tmp_path))
