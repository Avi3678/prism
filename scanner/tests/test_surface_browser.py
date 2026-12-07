"""The surface lane with a browser: what the browser saw signed out is fed to the same checks, shown plainly, and a browser that did not run
is never read as checked."""
import io
from pathlib import Path

import pytest

from test_local_lanes import tools
from test_surface_probe import GOOD_HEADERS, app, gitleaks

from prism_scanner.lanes.probes import browse, surface
from prism_scanner.lanes.scope import Caps
from prism_scanner.local import run_local

URL = "http://localhost:3000"
SHELL = (200, GOOD_HEADERS, b'<html><div id="root"></div><script type="module" src="/main.js"></script></html>')
ROUTES = {"/": SHELL, "/main.js": (200, {"content-type": "text/javascript"}, b"render()"),
          "/products": SHELL, "/api/products": (200, {"content-type": "application/json"}, b'{"key":"sk-live-in-data"}'),
          "/lazy.js": (200, {"content-type": "text/javascript"}, b"export const a = 1")}


@pytest.fixture(autouse=True)
def no_waiting(monkeypatch):
    monkeypatch.setattr(surface.time, "sleep", lambda s: None)


def seen_by_browser(**over):
    base = dict(ran=True, pages=[{"path": "/", "status": 200}, {"path": "/products", "status": 200}],
                data=[{"method": "GET", "path": "/api/products", "status": 200, "note": ""},
                      {"method": "POST", "path": "/api/track", "status": 0, "note": "blocked"},
                      {"method": "GET", "path": "/api/me", "status": 302, "note": "redirect"}],
                scripts=["/main.js", "/lazy.js"], links=["/products", "/out?next=/home"], buttons=4, forms=1)
    return browse.Exploration(**{**base, **over})


def run(tmp_path, explore, routes=ROUTES, seen=None, leaks=()):
    return surface.lane(URL, {}, Caps(), [], tmp_path / "w", which=lambda n: f"/usr/bin/{n}", runner=gitleaks(list(leaks)),
                        client_factory=app(routes, seen), explore=explore)


def sections(res):
    return {title: items for title, items in res.sections}


def test_what_the_browser_saw_is_read_with_the_lanes_own_get_requests(tmp_path):
    seen = []
    res = run(tmp_path, lambda wd, s: seen_by_browser(), seen=seen)
    paths = [p for _, p, _ in seen]
    assert {"/products", "/api/products", "/lazy.js"} <= set(paths)
    assert "/api/track" not in paths and "/api/me" not in paths  # a request that was not sent, or not followed, is not sent by Prism either
    assert all(m == "GET" for m, _, _ in seen) and res.state == "ran"
    texts = {p.name: p.read_text() for p in (tmp_path / "w" / "pages").iterdir()}
    assert any("sk-live-in-data" in t for t in texts.values()) and any("export const a" in t for t in texts.values())


def test_a_secret_in_a_data_answer_names_that_route(tmp_path):
    def runner(inv, workdir, timeout_s, max_bytes, which):
        import json
        from prism_scanner.lanes.tool import ToolRun
        hit = next(p for p in sorted((workdir / "pages").iterdir()) if "sk-live-in-data" in p.read_text())
        out = workdir / "stdout.out"
        out.write_text(json.dumps([{"RuleID": "stripe-access-token", "File": str(hit), "StartLine": 1}]))
        return ToolRun(0, out)
    res = surface.lane(URL, {}, Caps(), [], tmp_path / "w", which=lambda n: f"/usr/bin/{n}", runner=runner,
                       client_factory=app(ROUTES), explore=lambda wd, s: seen_by_browser())
    assert [f.target for f in res.findings if "Possible secret" in f.title] == ["GET /api/products"]


def test_a_data_route_or_page_whose_name_could_change_data_is_never_requested_by_prism(tmp_path):
    seen = []
    ex = seen_by_browser(data=[{"method": "GET", "path": "/api/seed", "status": 200, "note": ""},
                               {"method": "GET", "path": "/api/items?action=delete", "status": 200, "note": ""}],
                         pages=[{"path": "/", "status": 200}, {"path": "/reset-demo", "status": 200}],
                         scripts=["//evil.example/x.js"], links=["//evil.example/y"])
    run(tmp_path, lambda wd, s: ex, seen=seen)
    assert not [p for _, p, _ in seen if "seed" in p or "delete" in p or "reset" in p or "evil" in p]


def test_the_request_cap_stays_what_it_was(tmp_path):
    seen = []
    many = [{"method": "GET", "path": f"/api/r/{i}", "status": 200, "note": ""} for i in range(500)]
    run(tmp_path, lambda wd, s: seen_by_browser(data=many, scripts=[f"/s{i}.js" for i in range(500)]), seen=seen)
    assert len(seen) <= surface.TOTAL_MAX


def test_it_shows_what_was_explored_and_what_was_not_without_query_values(tmp_path):
    ex = seen_by_browser(data=[{"method": "GET", "path": "/api/search?token=verysecretvalue", "status": 200, "note": ""},
                               {"method": "POST", "path": "/api/track", "status": 0, "note": "blocked"}],
                         skipped=["/logout"], off_origin=["https://cdn.example"], hash_routes=2, too_deep=3)
    res = run(tmp_path, lambda wd, s: ex)
    shown = sections(res)
    pages = "\n".join(shown["Pages opened in a browser, signed out"])
    data = "\n".join(shown["Data requests those pages made (method, status, path)"])
    missed = "\n".join(shown["Not explored"])
    assert "200  /products" in pages
    assert "/api/search?..." in data and "verysecretvalue" not in repr(res.sections) and "POST" in data and "not sent" in data
    for said in ("4 buttons", "1 form", "/logout", "1 other address", "2 links that differ only after #", "3 links", "sign-in"):
        assert said in missed, said
    assert ("PASS", "browser: opened 2 pages signed out and saw 2 data requests") in res.checks


def test_a_browser_that_did_not_run_is_not_checked_with_the_one_command_and_the_lane_did_not_finish(tmp_path):
    why = "The browser engine is not installed. Run: prism init --yes --install"
    res = run(tmp_path, lambda wd, s: browse.Exploration(ran=False, reason=why, short="engine not installed; run: prism init --yes --install"))
    line = next(t for s, t in res.checks if t.startswith("browser:"))
    assert [s for s, t in res.checks if t.startswith("browser:")] == ["NOT CHECKED"] and "prism init --yes --install" in line
    assert res.state == "not_checked" and "prism init --yes --install" in res.reason
    assert "JavaScript" in "\n".join(sections(res)["Not explored"])
    assert any(t.startswith("pages: read") for _, t in res.checks)  # the plain requests still ran


def test_an_explorer_that_crashes_is_not_checked_never_a_pass(tmp_path):
    def boom(wd, s):
        raise RuntimeError("no")
    res = run(tmp_path, boom)
    assert res.state == "not_checked" and ("NOT CHECKED" in [s for s, t in res.checks if t.startswith("browser:")])


def test_the_first_run_screen_shows_the_routes_and_the_command_when_there_is_no_browser(tmp_path):
    def go(ex):
        out, err = io.StringIO(), io.StringIO()
        t = tools("[]")
        t["client_factory"] = app(ROUTES)
        t["explore"] = lambda wd, s: ex
        code = run_local(tmp_path, URL, env={}, out=out, err=err, reach=lambda u, h: None, tools=t, verbose=False)
        return code, out.getvalue()
    code, text = go(seen_by_browser())
    assert code == 3 and "Pages opened in a browser, signed out" in text and "/api/products" in text and "Not explored" in text
    code, text = go(browse.Exploration(ran=False, reason="The browser engine is not installed. Run: prism init --yes --install",
                                       short="engine not installed; run: prism init --yes --install"))
    assert code == 3 and "run: prism init --yes --install" in text and "CLEAR" not in text
    summary = (tmp_path / ".prism" / "report" / "summary.md").read_text()
    assert "prism init --yes --install" in summary and "Not explored" in summary


def test_without_the_shell_the_explorer_never_starts_the_engine(tmp_path):
    """e2e downloads a missing browser by itself, so Prism must check before it starts it."""
    started = []
    ex = browse.explore(URL, tmp_path, harness=Path(tmp_path), headers={}, remote=False, rate=10, seconds=100,
                        problem=lambda: None, shell=lambda h: "The headless Chromium shell is not installed.",
                        run_cmd=lambda *a, **k: started.append(a))
    assert not ex.ran and "prism init --yes --install" in ex.reason and started == []
    ex = browse.explore(URL, tmp_path, harness=Path(tmp_path), headers={}, remote=False, rate=10, seconds=100,
                        problem=lambda: "The browser engine is not installed. Run: prism init --yes --install (or: cd x && npm ci)",
                        shell=lambda h: pytest.fail("not asked"), run_cmd=lambda *a, **k: started.append(a))
    assert not ex.ran and "prism init --yes --install" in ex.short and started == []


def test_shell_problem_reads_playwrights_own_answer(tmp_path):
    import subprocess
    cli = tmp_path / "node_modules" / "playwright-core"
    cli.mkdir(parents=True)
    (cli / "cli.js").write_text("")
    root = tmp_path / "cache" / "chromium_headless_shell-7"
    answer = f"Chrome Headless Shell 1 (playwright chromium-headless-shell v7)\n  Install location:    {root}\n"
    run = lambda *a, **k: subprocess.CompletedProcess(a, 0, answer, "")
    assert "not installed" in browse.shell_problem(tmp_path, run=run)
    (root / "chrome-headless-shell-x").mkdir(parents=True)
    (root / "chrome-headless-shell-x" / "chrome-headless-shell").write_text("")
    assert "not installed" in browse.shell_problem(tmp_path, run=run)  # not finished
    (root / "INSTALLATION_COMPLETE").write_text("")
    assert browse.shell_problem(tmp_path, run=run) is None


def test_the_signed_out_browser_project_has_no_account_no_click_no_model_and_the_surface_skip_rule(tmp_path):
    from prism_scanner.engines import e2e
    e2e.write_explore_project(tmp_path, URL + "/", skip=surface.SKIP.pattern, assets=surface.ASSET.pattern, headers={"X-Prism-Test": "1"},
                              gap_ms=0, budget_ms=60_000)
    files = {str(p.relative_to(tmp_path)): p.read_text() for p in tmp_path.rglob("*.ts")}
    assert set(files) == {"e2e.config.ts", "tests/crawl.e2e.ts"}
    test, config = files["tests/crawl.e2e.ts"], files["e2e.config.ts"]
    assert "session" not in test and "password" not in test + config and "agent" not in test + config
    assert ".click(" not in test and ".tap(" not in test and ".fill(" not in test and ".submit(" not in test
    assert "requests.jsonl" not in test and "recorded-A" not in test  # nothing the signed-out look does not need is written
    assert surface.SKIP.pattern in test and "route.fetch()" in test and "route.continue" not in test and "connect-src" in test
    assert "postData" not in test and "@@" not in test + config


def test_read_explore_is_empty_when_missing_or_broken(tmp_path):
    from prism_scanner.engines import e2e
    assert e2e.read_explore(tmp_path) == {}
    (tmp_path / "explore.json").write_text("[1]")
    assert e2e.read_explore(tmp_path) == {}


def test_what_the_browser_wrote_becomes_paths_on_this_origin_only():
    raw = {"visited": [{"url": URL + "/", "depth": 0, "status": 200}, {"url": "https://other.example/", "depth": 1, "status": 200}],
           "requests": [{"method": "GET", "url": URL + "/api/a?x=1", "status": 200, "note": "", "kind": "data"},
                        {"method": "GET", "url": "https://other.example/api", "status": 200, "note": "", "kind": "data"},
                        {"method": "GET", "url": URL + "/m.js", "status": 200, "note": "", "kind": "script"}],
           "links": [URL + "/a", "https://other.example/b"], "skipped": [URL + "/logout"], "failed": [], "offOrigin": ["https://other.example"],
           "buttons": 2, "forms": 0, "tooDeep": 0, "hashRoutes": 0, "notOpened": 0, "requestCap": False, "timeUp": False, "capped": False,
           "blocked": 0, "redirects": [], "busy": [], "streams": 0, "done": True}
    ex = browse.from_raw(raw, URL)
    assert ex.ran and [p["path"] for p in ex.pages] == ["/"] and [d["path"] for d in ex.data] == ["/api/a?x=1"]
    assert ex.scripts == ["/m.js"] and ex.links == ["/a"] and ex.skipped == ["/logout"]
    assert not browse.from_raw({}, URL).ran and not browse.from_raw({**raw, "visited": []}, URL).ran
    unfinished = browse.from_raw({**raw, "done": False}, URL)
    assert unfinished.ran is False and "did not finish" in unfinished.reason and unfinished.pages  # what it saw is still shown
