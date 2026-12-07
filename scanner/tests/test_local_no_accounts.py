import io

import pytest

from test_local_lanes import tools
from test_surface_probe import GOOD_HEADERS, app

from prism_scanner.lanes.probes import surface
from prism_scanner.local import run_local

URL = "http://localhost:3000"
SITE = {"/": (200, GOOD_HEADERS, b'<html><a href="/pricing">p</a></html>'), "/pricing": (200, GOOD_HEADERS, b"<html></html>")}


@pytest.fixture(autouse=True)
def no_waiting(monkeypatch):
    monkeypatch.setattr(surface.time, "sleep", lambda s: None)


def run(repo, routes=SITE, env=None, **options):
    out, err = io.StringIO(), io.StringIO()
    t = tools("[]")
    t["client_factory"] = app(routes)
    code = run_local(repo, URL, env=env or {}, out=out, err=err, reach=lambda u, h: None, tools=t, verbose=False, **options)
    return code, out.getvalue(), err.getvalue()


def test_no_accounts_runs_the_signed_out_lanes_and_says_cross_account_checks_did_not_run(tmp_path):
    (tmp_path / "package.json").write_text("{}")
    code, out, err = run(tmp_path)
    assert code == 3
    assert "Cross-account checks not run: no test accounts." in out and "prism init --accounts" in out
    assert "lane surface" in out and "Set PRISM_A_USERNAME" not in out + err and "Choose a model" not in out + err
    assert "CLEAR" not in out


def test_no_accounts_never_needs_attack_files_or_a_model_or_the_browser(tmp_path):
    code, out, err = run(tmp_path, env={"PATH": "/nowhere"})
    assert code == 3 and "No attack files found" not in err and "browser engine" not in err


def test_waiting_attack_files_are_counted_in_the_note(tmp_path):
    (tmp_path / "attacks").mkdir()
    (tmp_path / "attacks" / "a.md").write_text("A signed-in user cannot open another account's invoices\n")
    _, out, _ = run(tmp_path)
    assert "1 attack file in attacks/ waits for them." in out


def test_a_folder_that_is_not_a_project_gets_only_the_url_lanes(tmp_path):
    _, out, _ = run(tmp_path)
    assert "lane secrets" not in out and "lane deps" not in out and "lane surface" in out


def test_an_exposed_env_file_is_hold_with_no_accounts(tmp_path):
    routes = {**SITE, "/.env": (200, {"content-type": "text/plain"}, b"SECRET_KEY=abc\n")}
    code, out, _ = run(tmp_path, routes)
    assert code == 1 and "Exposed file anyone can download: /.env" in out and "SECRET_KEY=abc" not in out


def _attack_file(repo):
    (repo / "attacks").mkdir()
    (repo / "attacks" / "a.md").write_text("A signed-in user cannot open another account's invoices\n")


def test_explicit_access_lane_with_no_accounts_still_stops_with_the_account_message(tmp_path):
    _attack_file(tmp_path)  # without one the run would stop earlier, on "No attack files found"
    code, _, err = run(tmp_path, lanes="access")
    assert code == 2 and "Set PRISM_A_USERNAME and PRISM_A_PASSWORD for test account A." in err


def test_one_account_set_is_a_setup_mistake_not_no_account_mode(tmp_path):
    _attack_file(tmp_path)
    code, _, err = run(tmp_path, env={"PRISM_A_USERNAME": "ana@example.test", "PRISM_A_PASSWORD": "pw-aaaaaaaa"})
    assert code == 2 and "PRISM_B_USERNAME" in err


def test_the_dry_run_lists_the_surface_lane_and_sends_nothing(tmp_path):
    sent = []
    out, err = io.StringIO(), io.StringIO()
    code = run_local(tmp_path, URL, env={}, out=out, err=err, dry_run=True, reach=lambda u, h: sent.append(u))
    assert code == 0 and sent == [] and "lane surface" in out.getvalue() and "signed out" in out.getvalue()


def test_the_tags_note_reaches_the_compact_screen(tmp_path):
    from test_local_run import ENV, engines, repo_with
    repo = repo_with(tmp_path, {"a.md": "---\ntags: billing\n---\nA signed-in user cannot open another account's invoices\n"})
    out, err = io.StringIO(), io.StringIO()
    run_local(repo, URL, env=ENV, out=out, err=err, engines=engines([], leak=False), reach=lambda u, h: None, tags="billing", verbose=False)
    assert "Only attack files tagged billing ran (1 of 1)." in out.getvalue()


def test_inject_runs_only_when_asked_and_shows_its_check_lines_on_the_screen(tmp_path):
    page = b'<html><a href="/search?q=x">s</a></html>'
    def echo(request):
        return f"<html>{request.url.params.get('q', '')}</html>".encode()
    routes = {"/": (200, GOOD_HEADERS, page), "/search": (200, {"content-type": "text/html"}, echo)}
    _, default_out, _ = run(tmp_path, routes)
    assert "lane inject" not in default_out
    code, out, _ = run(tmp_path, routes, lanes="inject")
    assert "lane inject" in out and "input prober" in out and "reflected input" in out and "post forms" in out
    assert code != 0 and "CLEAR" not in out


def test_inject_after_surface_reuses_the_crawl_and_does_not_crawl_again(tmp_path):
    seen = []
    base = app({"/": (200, GOOD_HEADERS, b'<html><a href="/search?q=x">s</a></html>'), "/search": (200, {"content-type": "text/html"}, b"<html>ok</html>")}, seen)
    out, err = io.StringIO(), io.StringIO()
    t = tools("[]")
    t["client_factory"] = base
    run_local(tmp_path, URL, env={}, out=out, err=err, reach=lambda u, h: None, tools=t, verbose=False, lanes="surface,inject")
    homes = [p for _, p, _ in seen if p == "/"]
    assert "lane inject" in out.getvalue() and len(homes) <= 2  # surface's crawl plus its CORS request; inject never fetched "/" itself
