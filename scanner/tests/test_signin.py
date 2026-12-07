"""prism signin: the person signs in once by hand and Prism reuses the session. Every rule has a test that tries to get past it.
The browser engine is a fake here (the real one is in test_signin_real.py, PRISM_REAL_BROWSER=1)."""
import io
import json
import os
import stat
import subprocess
from pathlib import Path

import httpx
import pytest
from signin_fixtures import ADMIN_TOKEN, TOKEN, FakeEngine, app, cookie, other_server

from prism_scanner import attack, local, signin
from prism_scanner.engines import e2e
from prism_scanner.local_settings import read_settings
from prism_scanner.request_tool import Requester, load, SessionExpired

IDP_VALUE = "idp-cookie-value-that-must-not-be-kept"


def run_capture(repo, url, engine, **options):
    out, err = io.StringIO(), io.StringIO()
    code = signin.capture(repo, options.pop("role", "A"), url, allow_remote=options.pop("allow_remote", False), env=options.pop("env", {}), out=out,
                          err=err, is_tty=options.pop("is_tty", lambda: True), engine=engine, wait=options.pop("wait", lambda *a: True), **options)
    return code, out.getvalue(), err.getvalue()


def saved_session(repo, url, role="A", value=TOKEN, landing="/dashboard", **more):
    signin.save(repo, role, url, [cookie(value=value, **more)], landing)


def requester(repo, url, env=None):
    config = load(repo, env or {}, url, session="t1")
    return Requester(repo, config)


# -- the capture: what the person types and what is kept ---------------------------------------------------------------------------------

def test_no_terminal_is_refused_and_nothing_is_opened_or_saved(tmp_path):
    engine = FakeEngine([cookie()])
    code, out, err = run_capture(tmp_path, "http://127.0.0.1:3000", engine, is_tty=lambda: False)
    assert code == 2 and "own terminal" in err and not engine.started
    assert not (tmp_path / ".prism").exists()


def test_an_app_that_is_not_on_this_machine_needs_the_consent_flag(tmp_path):
    engine = FakeEngine([cookie(domain="app.example.com")])
    code, _, err = run_capture(tmp_path, "https://app.example.com", engine)
    assert code == 2 and "--allow-remote" in err and not engine.started


def test_the_session_is_saved_for_the_apps_own_host_only_with_mode_0600_and_no_value_is_printed(tmp_path):
    with app() as (url, hits):
        engine = FakeEngine([cookie(), cookie("idp_session", IDP_VALUE, domain="login.idp.example"), cookie("track", "t" * 20, domain="ads.example")], base=url)
        code, out, err = run_capture(tmp_path, url, engine)
    assert code == 0, err
    path = tmp_path / ".prism" / "sessions" / "A.json"
    text = path.read_text()
    assert TOKEN in text and IDP_VALUE not in text and "ads.example" not in text  # the app's own host only
    assert stat.S_IMODE(path.stat().st_mode) == 0o600 and stat.S_IMODE(path.parent.stat().st_mode) == 0o700
    assert (tmp_path / ".prism" / ".gitignore").read_text().strip() == "*"
    for shown in (out, err):
        assert TOKEN not in shown and IDP_VALUE not in shown
    assert "1 cookie " in out and "works" in out
    assert json.loads(text)["landing"] == "/dashboard" and json.loads(text)["origin"] == url


def test_the_capture_adds_nothing_of_prisms_own_to_the_browser(tmp_path):
    """No header option, no route, no fence, no credentials, no password: the project is only open the page, wait, and read the cookies."""
    with app() as (url, _):
        engine = FakeEngine([cookie()], base=url)
        run_capture(tmp_path, url, engine, env={"ANTHROPIC_API_KEY": "sk-secret-key-value", "PRISM_A_PASSWORD": "pw-secret-value-1", "PATH": "/usr/bin", "HOME": "/h"})
    project = "\n".join(engine.project.values())
    for banned in ("route(", "headers", "prismFenced", "chromium.launch", "credentials", "password", "fill(", "setCookies", "X-Prism", "proxy"):
        assert banned not in project, banned
    assert "browser.cookies()" in project
    assert engine.env.get("PATH") == "/usr/bin" and "ANTHROPIC_API_KEY" not in engine.env and "PRISM_A_PASSWORD" not in engine.env


def test_browser_without_an_app_cookie_saves_nothing_and_says_why(tmp_path):
    with app() as (url, _):
        engine = FakeEngine([cookie("idp_session", IDP_VALUE, domain="login.idp.example")], base=url)
        code, _, err = run_capture(tmp_path, url, engine)
    assert code == 2 and "no cookie" in err and not (tmp_path / ".prism" / "sessions" / "A.json").exists()


def test_the_browser_closed_before_enter_saves_nothing(tmp_path):
    with app() as (url, _):
        engine = FakeEngine([cookie()], base=url)
        code, _, err = run_capture(tmp_path, url, engine, wait=lambda *a: False)
    assert code == 2 and "before you pressed Enter" in err and engine.stopped
    assert not list((tmp_path / ".prism" / "sessions").glob("*.json"))


def test_a_role_must_be_one_of_the_four(tmp_path):
    code, _, err = run_capture(tmp_path, "http://127.0.0.1:3000", FakeEngine([]), role="root")
    assert code == 2


# -- links ---------------------------------------------------------------------------------------------------------------------------------

def test_a_link_for_dot_prism_the_folder_or_the_file_is_refused(tmp_path):
    with app() as (url, _):
        elsewhere = tmp_path / "elsewhere"
        elsewhere.mkdir()
        # .prism is a link
        repo1 = tmp_path / "r1"
        repo1.mkdir()
        (repo1 / ".prism").symlink_to(elsewhere)
        code, _, err = run_capture(repo1, url, FakeEngine([cookie()], base=url))
        assert code == 2 and "link" in err and not list(elsewhere.rglob("*.json"))
        # .prism/sessions is a link
        repo2 = tmp_path / "r2"
        (repo2 / ".prism").mkdir(parents=True)
        (repo2 / ".prism" / ".gitignore").write_text("*\n")
        (repo2 / ".prism" / "sessions").symlink_to(elsewhere)
        code, _, err = run_capture(repo2, url, FakeEngine([cookie()], base=url))
        assert code == 2 and "link" in err and not list(elsewhere.rglob("*.json"))
        # the file is a link
        repo3 = tmp_path / "r3"
        repo3.mkdir()
        assert signin.prepare(repo3) is None
        (repo3 / ".prism" / "sessions" / "A.json").symlink_to(elsewhere / "target.json")
        engine = FakeEngine([cookie()], base=url)
        code, _, err = run_capture(repo3, url, engine)
        assert code == 2 and "link" in err and not engine.started and not (elsewhere / "target.json").exists()
        # and a session in a link is never read or forgotten through
        loaded, why = signin.load(repo3, "A")
        assert loaded is None and "link" in why
        with pytest.raises(signin.SigninError):
            signin.forget(repo3, "A")


def test_a_session_file_other_users_can_read_is_not_used(tmp_path):
    saved_session(tmp_path, "http://127.0.0.1:3000")
    path = tmp_path / ".prism" / "sessions" / "A.json"
    os.chmod(path, 0o644)
    loaded, why = signin.load(tmp_path, "A")
    assert loaded is None and "chmod 600" in why


def test_a_session_file_git_tracks_is_not_used(tmp_path):
    saved_session(tmp_path, "http://127.0.0.1:3000")
    subprocess.run(["git", "init", "-q"], cwd=tmp_path, check=True)
    subprocess.run(["git", "add", "-f", ".prism/sessions/A.json"], cwd=tmp_path, check=True)
    loaded, why = signin.load(tmp_path, "A")
    assert loaded is None and "tracked by git" in why


def test_a_garbled_file_is_not_trusted(tmp_path):
    saved_session(tmp_path, "http://127.0.0.1:3000")
    path = tmp_path / ".prism" / "sessions" / "A.json"
    path.write_text(json.dumps({"version": 1, "role": "B", "origin": "http://127.0.0.1:3000", "saved_at": 1, "cookies": []}))
    os.chmod(path, 0o600)
    assert signin.load(tmp_path, "A")[0] is None
    path.write_text("{not json")
    os.chmod(path, 0o600)
    assert "not a session file" in signin.load(tmp_path, "A")[1]


# -- masking -------------------------------------------------------------------------------------------------------------------------------

def test_session_values_join_the_secrets_list_even_for_a_role_that_is_not_used(tmp_path):
    with app() as (url, _):
        saved_session(tmp_path, url, "A")
        saved_session(tmp_path, url, "admin", value=ADMIN_TOKEN)
        settings, problems = read_settings({}, url, tmp_path)
        assert not [p for p in problems if "test account A" in p]
        assert settings.accounts["A"]["session"]["cookies"] == {"sid": TOKEN}
        assert TOKEN in settings.secrets() and ADMIN_TOKEN in settings.secrets() and f"sid={TOKEN}" in settings.secrets()
        # with no address (a report) every saved value is still hidden
        assert TOKEN in read_settings({}, "", tmp_path)[0].secrets()


def test_a_response_that_echoes_the_session_is_masked_in_what_the_agent_sees_and_in_the_log(tmp_path):
    with app() as (url, _):
        saved_session(tmp_path, url)
        out = requester(tmp_path, url).send("A", "GET", "/api/me")
    assert out["status"] == 200 and TOKEN not in json.dumps(out) and "****" in out["body"]
    assert TOKEN not in (tmp_path / ".prism" / "request-log.jsonl").read_text()


def test_the_session_is_not_in_any_file_prism_writes_for_a_browser_run_and_goes_only_by_environment(tmp_path):
    with app() as (url, _):
        saved_session(tmp_path, url)
        settings, _ = read_settings({}, url, tmp_path)
    accounts = {"A": settings.accounts["A"]}
    folder = tmp_path / "proj"
    e2e.write_crawl_project(folder, "http://127.0.0.1:3000", accounts)
    for f in folder.rglob("*"):
        if f.is_file():
            assert TOKEN not in f.read_text(), f
    config = (folder / "e2e.config.ts").read_text()
    setup = (folder / "tests" / "auth.setup.e2e.ts").read_text()
    assert "PRISM_A_PASSWORD" not in config and "credentials: {\n\n  }" in config
    assert "browser.setCookies(saved)" in setup and "signIn(" not in setup.split("test.setup")[1]
    from prism_scanner.runs import JobSecrets
    env = attack._env(JobSecrets(accounts=accounts, model_provider="none"))
    assert json.loads(env["PRISM_SESSION_A"])[0]["value"] == TOKEN and env["PRISM_A_PASSWORD"] == ""
    local_env = attack._env(JobSecrets(accounts=accounts, model_provider="claude-code"))
    assert "E2E_SECRET_PRISM_SESSION_A" in local_env and "PRISM_SESSION_A" not in local_env


# -- the saved session wins only when asked, or when no password is set -------------------------------------------------------------------------

def test_a_password_wins_over_a_saved_session_unless_the_person_prefers_the_session(tmp_path):
    with app() as (url, _):
        saved_session(tmp_path, url)
        env = {"PRISM_A_USERNAME": "a@example.test", "PRISM_A_PASSWORD": "a-test-password"}
        assert "session" not in read_settings(env, url, tmp_path)[0].accounts["A"]
        assert read_settings({**env, "PRISM_PREFER_SESSION": "yes"}, url, tmp_path)[0].accounts["A"]["session"]["role"] == "A"


# -- expiry: NOT CHECKED, never a pass ------------------------------------------------------------------------------------------------------------

def test_an_expired_session_is_not_checked_for_the_request_tool(tmp_path):
    with app() as (url, hits):
        saved_session(tmp_path, url, value="sess-expired-0000000000")
        req = requester(tmp_path, url)
        from prism_scanner.request_tool import Refused
        with pytest.raises(Refused, match="prism signin A again"):
            req.exchange("A", "GET", "/api/me")
        assert not any(p == "/api/me" for _, p, _ in hits.rows)  # the probe of the landing page found out first, so no real request went with a dead session


def test_a_session_that_dies_mid_run_is_caught_by_the_landing_page_check(tmp_path):
    valid = [TOKEN]
    with app(valid=valid) as (url, _):
        saved_session(tmp_path, url)
        req = requester(tmp_path, url)
        assert req.send("A", "GET", "/api/me")["status"] == 200
        valid.clear()  # the app ends the session
        req2 = requester(tmp_path, url)
        out = req2.send("A", "GET", "/api/me")
        assert out["ok"] is False and out["state"] == "not_checked" and "prism signin A again" in out["reason"]
        # the same session already open when it died: a 401 AND a dead landing page
        out = req.send("A", "GET", "/api/me")
        assert out.get("state") == "not_checked" and "prism signin A again" in out["reason"]
        assert out.get("status") is None  # never presented as a pass or as an answer


def test_a_real_refusal_for_a_working_session_is_a_normal_answer_not_an_expiry(tmp_path):
    with app() as (url, _):
        saved_session(tmp_path, url)  # the ordinary user: /api/admin answers 401 to them, and the dashboard still works
        out = requester(tmp_path, url).send("A", "GET", "/api/admin")
    assert out["status"] == 401 and out.get("state") is None


def test_a_redirect_to_the_sign_in_page_is_an_expiry_signal_and_a_redirect_elsewhere_is_never_followed(tmp_path):
    valid = [TOKEN]
    with app(valid=valid) as (url, hits), other_server() as (other, other_hits):
        saved_session(tmp_path, url)
        req = requester(tmp_path, url)
        out = req.send("A", "GET", "/api/away")
        assert out["status"] == 302
        assert other_hits.rows == []  # the redirect to the other server was not followed, and the cookie went nowhere
        valid.clear()
        with pytest.raises(SessionExpired):
            req.exchange("A", "GET", "/api/to-login")
        assert other_hits.rows == []


def test_the_status_command_tells_which_roles_work_without_printing_a_value(tmp_path):
    valid = [TOKEN]
    with app(valid=valid) as (url, _):
        saved_session(tmp_path, url, "A")
        saved_session(tmp_path, url, "B", value="sess-other-111111111")
        out = io.StringIO()
        signin.status(tmp_path, url, out)
        text = out.getvalue()
        assert "A: saved under a minute ago" in text and "A: saved under a minute ago for " + url in text and "; works" in text
        assert "B:" in text and "expired. Run prism signin B again" in text
        assert "member: no saved session" in text and "admin: no saved session" in text
        assert TOKEN not in text and "sess-other" not in text
        # an old one is shown as old
        out = io.StringIO()
        signin.status(tmp_path, None, out, now=lambda: __import__("time").time() + 3 * 86400)
        assert "3 days ago" in out.getvalue() and "no app address" in out.getvalue()


def test_forget_deletes_one_role(tmp_path):
    saved_session(tmp_path, "http://127.0.0.1:3000", "A")
    saved_session(tmp_path, "http://127.0.0.1:3000", "B", value="sess-other-111111111")
    assert "Forgot" in signin.forget(tmp_path, "A")
    assert not (tmp_path / ".prism" / "sessions" / "A.json").exists() and (tmp_path / ".prism" / "sessions" / "B.json").exists()
    assert "no saved session" in signin.forget(tmp_path, "A")


# -- the session goes to its own origin only ----------------------------------------------------------------------------------------------------------

def test_a_session_saved_for_one_address_is_never_sent_to_another(tmp_path):
    with app() as (url, hits), app() as (url2, hits2), other_server() as (other, other_hits):
        saved_session(tmp_path, url)
        loaded, why = signin.account_session(tmp_path, "A", url2)
        assert loaded is None and "only to the app it came from" in why
        settings, problems = read_settings({}, url2, tmp_path)
        assert "A" not in settings.accounts and any("only to the app it came from" in p for p in problems)
        assert hits2.rows == [] and other_hits.rows == []
        # and the sign-in page of another address is refused too
        account = read_settings({}, url, tmp_path)[0].accounts["A"]
        assert signin.resume("A", {**account, "sign_in_url": other + "/login"}, url, {}, httpx.Client)[0] is None
        assert other_hits.rows == []


def test_the_probe_does_not_follow_a_redirect_to_another_server(tmp_path):
    with app() as (url, _), other_server() as (other, other_hits):
        state = signin.probe(url, {}, {"sid": "sess-expired-0000000000"}, "/api/away")
        assert state == "expired" and other_hits.rows == []


def test_a_cookie_for_a_parent_domain_reaches_a_host_below_it_and_a_foreign_one_never_does():
    assert signin.host_matches(".example.com", "app.example.com") and not signin.host_matches("example.com", "badexample.com")
    cookies = signin.only_this_app([cookie(domain=".example.com"), cookie("x", "v" * 8, domain="evil.test"), cookie("y", "v" * 8, domain="badexample.com")], "https://app.example.com")
    assert [c["name"] for c in cookies] == ["sid"]


# -- the command line ----------------------------------------------------------------------------------------------------------------------------

def run_main(*argv):
    out, err = io.StringIO(), io.StringIO()
    code = local.main(list(argv), env={}, out=out, err=err)
    return code, out.getvalue(), err.getvalue()


def test_the_command_line_refuses_without_a_terminal_and_has_status_and_forget(tmp_path):
    code, out, err = run_main("signin", "A", "--url", "http://127.0.0.1:3000", "--dir", str(tmp_path))
    assert code == 2 and "own terminal" in err  # a test run has no terminal
    saved_session(tmp_path, "http://127.0.0.1:3000")
    code, out, _ = run_main("signin", "--status", "--dir", str(tmp_path))
    assert code == 0 and "A: saved" in out and TOKEN not in out
    code, out, _ = run_main("signin", "--forget", "A", "--dir", str(tmp_path))
    assert code == 0 and "Forgot" in out
    assert run_main("signin", "--dir", str(tmp_path))[0] == 2  # one mode only
    assert run_main("signin", "A", "--status", "--dir", str(tmp_path))[0] == 2
    with pytest.raises(SystemExit):
        run_main("signin", "root", "--dir", str(tmp_path))
