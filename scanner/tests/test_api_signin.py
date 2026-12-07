"""Sign-in through the app's JSON API (PRISM_SIGN_IN_API), with cookies or a bearer token, and tokens saved by prism signin.
Every test runs against a small loopback app; the real CLI against the bench dev app is in test_api_signin_cli.py."""
from __future__ import annotations

import base64
import json
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest

from prism_scanner import api_signin, crowd_session, matrix, signin
from prism_scanner.request_tool import Refused, Requester, load

PW_A = "alice-test-password"
PW_B = 'bob"pass\\word-test'
TOKEN_A = "faketoken-alice-5e1c9a7b3d2f4860"
TOKEN_B = "faketoken-bob-9f3a1c7d2b8e4a60"
COOKIE_A = "sess-alice-0c7a1e5d9b3f2468"
ACCOUNTS = {"alice@example.test": (PW_A, TOKEN_A, COOKIE_A, "alice"), "bob@example.test": (PW_B, TOKEN_B, "sess-bob-2468b3f9d1e5a7c0", "bob")}
ENV = {"PRISM_A_USERNAME": "alice@example.test", "PRISM_A_PASSWORD": PW_A, "PRISM_B_USERNAME": "bob@example.test", "PRISM_B_PASSWORD": PW_B}


def jwt(exp: int | None, who: str = "alice") -> str:
    enc = lambda d: base64.urlsafe_b64encode(json.dumps(d).encode()).rstrip(b"=").decode()
    return f"{enc({'alg': 'HS256', 'typ': 'JWT'})}.{enc({'sub': who, **({} if exp is None else {'exp': exp})})}.c2lnbmF0dXJlLWZha2U"


class App:
    def __init__(self, mode):
        self.mode = mode  # "cookie" or "token"
        self.bodies: list[dict] = []
        self.hits: list[str] = []
        self.login_name = "email"


@pytest.fixture
def make_app():
    servers = []

    def start(mode="cookie", login_field="email", token_for=None, login_status=None):
        state = App(mode)
        state.login_name = login_field

        class H(BaseHTTPRequestHandler):
            def log_message(self, *a):
                pass

            def send(self, code, body, headers=()):
                data = json.dumps(body).encode()
                self.send_response(code)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(data)))
                for k, v in headers:
                    self.send_header(k, v)
                self.end_headers()
                self.wfile.write(data)

            def who(self):
                auth = self.headers.get("Authorization", "")
                cookie = self.headers.get("Cookie", "")
                for email, (_, token, sid, name) in ACCOUNTS.items():
                    t = (token_for or {}).get(email, token)
                    if auth == f"Bearer {t}" or self.headers.get("X-Auth") == f"Token {t}" or f"sid={sid}" in cookie:
                        return email, name
                return None

            def do_GET(self):
                state.hits.append(f"GET {self.path}")
                me = self.who()
                if self.path == "/api/me":
                    return self.send(200, {"name": me[1]}) if me else self.send(401, {"error": "sign in"})
                if self.path == "/api/echo":  # an app that reflects the credential it was given: Prism must still never show it
                    return self.send(200, {"authorization": self.headers.get("Authorization"), "cookie": self.headers.get("Cookie"), "who": me and me[1]})
                self.send(404, {"error": "not found"})

            def do_POST(self):
                n = int(self.headers.get("Content-Length") or 0)
                raw = self.rfile.read(n)
                state.hits.append(f"POST {self.path}")
                if self.path != "/api/login":
                    return self.send(404, {"error": "not found"})
                body = json.loads(raw or b"{}")
                state.bodies.append(body)
                email, pw = body.get(state.login_name), body.get("password")
                row = ACCOUNTS.get(email)
                if login_status:
                    return self.send(login_status, {"error": "no"})
                if not row or row[0] != pw:
                    return self.send(401, {"error": "wrong email or password"})
                if state.mode == "token":
                    t = (token_for or {}).get(email, row[1])
                    return self.send(200, {"data": {"token": t}, "user": email})
                return self.send(200, {"ok": True}, [("Set-Cookie", f"sid={row[2]}; Path=/; HttpOnly")])

        server = ThreadingHTTPServer(("127.0.0.1", 0), H)
        threading.Thread(target=server.serve_forever, daemon=True).start()
        servers.append(server)
        return f"http://127.0.0.1:{server.server_port}", state

    yield start
    for s in servers:
        s.shutdown()


def repo_with(tmp_path, lines=()):
    (tmp_path / ".prism").mkdir(exist_ok=True)
    (tmp_path / ".prism" / ".gitignore").write_text("*\n")
    (tmp_path / ".prism" / "local.env").write_text("\n".join(lines) + "\n")
    return tmp_path


def requester(repo, url, env):
    return Requester(repo, load(repo, {**ENV, **env}, url, session="t1"))


def everything_in(repo) -> str:
    return "\n".join(p.read_text(errors="replace") for p in repo.rglob("*") if p.is_file() and ".git" not in p.parts)


# -- cookies -----------------------------------------------------------------------------------------------------------------------

def test_a_json_sign_in_that_sets_a_cookie_signs_the_request_tool_in(tmp_path, make_app):
    url, app = make_app("cookie")
    r = requester(repo_with(tmp_path), url, {"PRISM_SIGN_IN_API": "/api/login"}).send("A", "GET", "/api/me")
    assert r["status"] == 200 and "alice" in r["body"]
    assert app.bodies == [{"email": "alice@example.test", "password": PW_A}]
    assert not any(h == "GET /login" for h in app.hits)  # the form was never looked for


def test_a_value_with_quotes_and_a_backslash_is_escaped_into_the_json_body(tmp_path, make_app):
    url, app = make_app("cookie")
    r = requester(repo_with(tmp_path), url, {"PRISM_SIGN_IN_API": "/api/login"}).send("B", "GET", "/api/me")
    assert r["status"] == 200 and app.bodies[-1]["password"] == PW_B


def test_a_body_template_with_other_field_names_is_filled_in(tmp_path, make_app):
    url, app = make_app("cookie", login_field="username")
    env = {"PRISM_SIGN_IN_API": "/api/login", "PRISM_SIGN_IN_BODY": '{"username":"{username}","password":"{password}","remember":true}'}
    assert requester(repo_with(tmp_path), url, env).send("A", "GET", "/api/me")["status"] == 200
    assert app.bodies[0] == {"username": "alice@example.test", "password": PW_A, "remember": True}


# -- tokens ------------------------------------------------------------------------------------------------------------------------

def test_a_token_from_the_answer_is_sent_as_a_bearer_header_and_never_shown(tmp_path, make_app):
    url, app = make_app("token")
    repo = repo_with(tmp_path)
    req = requester(repo, url, {"PRISM_SIGN_IN_API": "/api/login", "PRISM_SIGN_IN_TOKEN": "$.data.token"})
    me = req.send("A", "GET", "/api/me")
    echo = req.send("A", "GET", "/api/echo")  # the app prints the Authorization header it received
    assert me["status"] == 200 and echo["status"] == 200
    shown = json.dumps([me, echo])
    assert TOKEN_A not in shown and "Bearer faketoken" not in shown and "****" in echo["body"]
    assert TOKEN_A not in everything_in(repo)  # not the request log, not any file in the project


def test_the_token_header_and_prefix_can_be_changed(tmp_path, make_app):
    url, app = make_app("token")
    env = {"PRISM_SIGN_IN_API": "/api/login", "PRISM_SIGN_IN_TOKEN": "$.data.token", "PRISM_SIGN_IN_HEADER": "X-Auth", "PRISM_SIGN_IN_PREFIX": "Token"}
    assert requester(repo_with(tmp_path), url, env).send("A", "GET", "/api/me")["status"] == 200


def test_a_matrix_like_flow_with_two_tokens_keeps_them_apart(tmp_path, make_app):
    url, app = make_app("token")
    req = requester(repo_with(tmp_path), url, {"PRISM_SIGN_IN_API": "/api/login", "PRISM_SIGN_IN_TOKEN": "$.data.token"})
    assert "alice" in req.send("A", "GET", "/api/me")["body"] and "bob" in req.send("B", "GET", "/api/me")["body"]
    assert req.send("signed_out", "GET", "/api/me")["status"] == 401


def test_an_expired_jwt_in_the_login_answer_is_not_checked_and_shows_no_value(tmp_path, make_app):
    old = jwt(int(time.time()) - 3600)
    url, app = make_app("token", token_for={"alice@example.test": old})
    repo = repo_with(tmp_path)
    req = requester(repo, url, {"PRISM_SIGN_IN_API": "/api/login", "PRISM_SIGN_IN_TOKEN": "$.data.token"})
    with pytest.raises(Refused) as e:
        req.send("A", "GET", "/api/me")
    assert "expired" in str(e.value) and "not checked" in str(e.value) and old not in str(e.value)


# -- refusals and messages ---------------------------------------------------------------------------------------------------------

@pytest.mark.parametrize("body", ['{"email":"{username}","password":"{password}","x":"{token}"}', '{"email":"{email}"}', '{"a":"{username}{secret}"}'])
def test_other_placeholders_are_refused_and_nothing_is_sent(tmp_path, make_app, body):
    url, app = make_app("cookie")
    with pytest.raises(Refused) as e:
        load(repo_with(tmp_path), {**ENV, "PRISM_SIGN_IN_API": "/api/login", "PRISM_SIGN_IN_BODY": body}, url)
    assert "PRISM_SIGN_IN_BODY" in str(e.value) and "{username}" in str(e.value)
    assert app.hits == []


def test_a_body_that_is_not_json_is_refused(tmp_path, make_app):
    url, app = make_app("cookie")
    for body in ('email={username}&password={password}', '{"email":{username}}', '["{username}"]'):
        with pytest.raises(Refused) as e:
            load(repo_with(tmp_path), {**ENV, "PRISM_SIGN_IN_API": "/api/login", "PRISM_SIGN_IN_BODY": body}, url)
        assert "PRISM_SIGN_IN_BODY" in str(e.value)


def test_a_sign_in_api_on_another_origin_is_refused_and_nothing_is_sent(tmp_path, make_app):
    url, app = make_app("cookie")
    other, other_app = make_app("cookie")
    for api in (other + "/api/login", "http://127.0.0.1:1/api/login", "//evil.example/api/login"):
        with pytest.raises(Refused) as e:
            load(repo_with(tmp_path), {**ENV, "PRISM_SIGN_IN_API": api}, url)
        assert "same address" in str(e.value)
    assert app.hits == [] and other_app.hits == []


def test_a_wrong_password_names_the_method_the_status_and_the_setting_but_no_value(tmp_path, make_app):
    url, app = make_app("cookie")
    req = requester(repo_with(tmp_path), url, {"PRISM_SIGN_IN_API": "/api/login", "PRISM_A_PASSWORD": "not-the-password"})
    with pytest.raises(Refused) as e:
        req.send("A", "GET", "/api/me")
    text = str(e.value)
    assert "by API" in text and "POST /api/login" in text and "401" in text and "PRISM_SIGN_IN_BODY" in text
    assert "not-the-password" not in text and PW_A not in text


def test_a_missing_token_path_names_the_setting(tmp_path, make_app):
    url, app = make_app("token")
    req = requester(repo_with(tmp_path), url, {"PRISM_SIGN_IN_API": "/api/login", "PRISM_SIGN_IN_TOKEN": "$.nothing.here"})
    with pytest.raises(Refused) as e:
        req.send("A", "GET", "/api/me")
    assert "PRISM_SIGN_IN_TOKEN" in str(e.value) and "200" in str(e.value) and TOKEN_A not in str(e.value)


def test_an_answer_with_no_cookie_and_no_token_setting_says_which_setting_to_add(tmp_path, make_app):
    url, app = make_app("token")  # the answer holds a token, but the person set no PRISM_SIGN_IN_TOKEN
    req = requester(repo_with(tmp_path), url, {"PRISM_SIGN_IN_API": "/api/login"})
    with pytest.raises(Refused) as e:
        req.send("A", "GET", "/api/me")
    assert "set no cookie" in str(e.value) and "PRISM_SIGN_IN_TOKEN" in str(e.value)


def test_a_form_sign_in_failure_names_the_method_the_status_and_the_settings_too(tmp_path, make_app):
    url, app = make_app("cookie")  # there is no /login page here: it answers 404
    req = requester(repo_with(tmp_path), url, {})
    with pytest.raises(Refused) as e:
        req.send("A", "GET", "/api/me")
    text = str(e.value)
    assert "plain form at /login" in text and "404" in text and "PRISM_SIGN_IN_URL" in text and "PRISM_SIGN_IN_API" in text


def test_a_redirect_from_the_sign_in_route_is_never_followed(tmp_path, make_app):
    url, app = make_app("cookie", login_status=302)
    req = requester(repo_with(tmp_path), url, {"PRISM_SIGN_IN_API": "/api/login"})
    with pytest.raises(Refused):
        req.send("A", "GET", "/api/me")
    assert app.hits == ["POST /api/login"]


def test_the_api_settings_alone_do_nothing_and_say_so(tmp_path, make_app):
    url, _ = make_app("cookie")
    with pytest.raises(Refused) as e:
        load(repo_with(tmp_path), {**ENV, "PRISM_SIGN_IN_TOKEN": "$.token"}, url)
    assert "PRISM_SIGN_IN_API" in str(e.value)


# -- tokens the app keeps in its own page storage (prism signin) ---------------------------------------------------------------------

def test_tokens_are_taken_from_storage_by_the_rules():
    access = jwt(int(time.time()) + 3600)
    supabase = json.dumps({"access_token": access, "refresh_token": "opaque-refresh-1234567890", "token_type": "bearer", "user": {"id": "u1"}})
    found = signin.tokens_from_storage({
        "local:sb-abcdefg-auth-token": supabase,
        "local:theme": "dark",
        "local:authToken": "opaque-auth-token-value-0123456789",
        "session:note": "just some long text that is not a token at all",
        "local:other": jwt(None, "x"),
        "local:wrapped": json.dumps(jwt(None, "y")),
        "local:cart": json.dumps({"items": [1, 2, 3]}),
        "local:user": json.dumps({"token": "short"}),
    })
    assert set(found) == {"local:sb-abcdefg-auth-token", "local:authToken", "local:other", "local:wrapped"}
    assert found["local:sb-abcdefg-auth-token"] == access  # Supabase: the access token, not the refresh token
    assert signin.choose_token(found) == access  # a JWT named access wins


def test_a_saved_token_is_kept_at_mode_600_sent_as_a_bearer_and_never_printed(tmp_path, make_app):
    url, app = make_app("token")
    repo = repo_with(tmp_path)
    tok = jwt(int(time.time()) + 3600, "alice")
    app_tok = {"alice@example.test": tok}
    url, app = make_app("token", token_for=app_tok)
    signin.save(repo, "A", url, [], "/", tokens={"local:sb-xyz-auth-token": tok})
    path = repo / ".prism" / "sessions" / "A.json"
    assert oct(path.stat().st_mode & 0o777) == "0o600"
    req = Requester(repo, load(repo, {}, url, session="t2"))
    r = req.send("A", "GET", "/api/me")
    assert r["status"] == 200 and tok not in json.dumps(r) and tok not in everything_in(repo).replace(path.read_text(), "")
    import io

    out = io.StringIO()
    signin.status(repo, url, out)
    assert tok not in out.getvalue() and "1 token" in out.getvalue() and "works" in out.getvalue()


def test_a_saved_jwt_past_its_exp_is_not_checked_and_says_to_sign_in_again(tmp_path, make_app):
    url, app = make_app("token")
    repo = repo_with(tmp_path)
    old = jwt(int(time.time()) - 60, "alice")
    signin.save(repo, "A", url, [], "/", tokens={"local:token": old})
    config = load(repo, {}, url, session="t3")
    assert "A" not in config.accounts  # not used
    dead = matrix.dead_sessions(repo, config)
    assert dead == {"A": "not checked: run prism signin A again (the saved session no longer works)"}
    out_ = signin.account_session(repo, "A", url)
    assert out_[0] is None and "prism signin A again" in out_[1] and old not in out_[1]
    assert app.hits == []  # nothing was sent for it


def test_a_saved_token_the_app_turns_away_is_not_checked(tmp_path, make_app):
    url, app = make_app("token")
    repo = repo_with(tmp_path)
    signin.save(repo, "A", url, [], "/api/me", tokens={"local:token": jwt(int(time.time()) + 3600, "nobody")})  # unknown to the app: answers 401, also on the landing page
    req = Requester(repo, load(repo, {}, url, session="t4"))
    r = req.send("A", "GET", "/api/me")
    assert r["state"] == "not_checked" and "prism signin A again" in r["reason"]


def test_a_saved_browser_session_wins_when_preferred_over_the_api_sign_in(tmp_path, make_app):
    url, app = make_app("cookie")
    repo = repo_with(tmp_path)
    signin.save(repo, "A", url, [{"name": "sid", "value": COOKIE_A, "domain": "127.0.0.1", "path": "/", "expires": None, "secure": False, "httpOnly": True, "sameSite": None}], "/")
    cfg = load(repo, {**ENV, "PRISM_SIGN_IN_API": "/api/login", "PRISM_PREFER_SESSION": "yes"}, url, session="t5")
    assert cfg.accounts["A"].get("session") and "api" not in cfg.accounts["A"]
    cfg = load(repo, {**ENV, "PRISM_SIGN_IN_API": "/api/login"}, url, session="t6")
    assert cfg.accounts["A"].get("api") and not cfg.accounts["A"].get("session")  # with a password and no preference: the API sign-in


# -- the browser steps and the other lanes ---------------------------------------------------------------------------------------------

def test_for_browser_turns_a_cookie_sign_in_into_a_session_and_leaves_a_token_sign_in_out(tmp_path, make_app):
    url, app = make_app("cookie")
    cfg = load(repo_with(tmp_path), {**ENV, "PRISM_SIGN_IN_API": "/api/login"}, url, session="t7")
    got, notes = api_signin.for_browser(cfg.accounts_orig, url, {}, crowd_session.open_client)
    assert got["A"]["session"]["cookies"] == {"sid": COOKIE_A} and notes == []
    url2, _ = make_app("token")
    cfg2 = load(repo_with(tmp_path), {**ENV, "PRISM_SIGN_IN_API": "/api/login", "PRISM_SIGN_IN_TOKEN": "$.data.token"}, url2, session="t8")
    got2, notes2 = api_signin.for_browser(cfg2.accounts_orig, url2, {}, crowd_session.open_client)
    assert got2 == {} and any("token" in n and "browser" in n for n in notes2) and TOKEN_A not in json.dumps(notes2)


def test_a_lane_that_can_only_send_a_cookie_says_so_for_a_token_account(tmp_path, make_app):
    from prism_scanner.lanes.scanners import spider

    url, _ = make_app("token")
    cfg = load(repo_with(tmp_path), {**ENV, "PRISM_SIGN_IN_API": "/api/login", "PRISM_SIGN_IN_TOKEN": "$.data.token"}, url, session="t9")

    class Ctx:
        spider = None
        account = cfg.accounts_orig["A"]
        secrets: list = []
        headers: dict = {}
        session = None
    Ctx.url = url
    why = spider.ready(Ctx, None)
    assert why and "token" in why and TOKEN_A not in why


def test_the_settings_are_read_from_the_untracked_env_file_with_a_quoted_body(tmp_path, make_app):
    url, app = make_app("token")
    lines = [f"{k}={v}" for k, v in ENV.items() if k != "PRISM_B_PASSWORD"] + ["PRISM_B_PASSWORD='bob-test-password'",
             "PRISM_SIGN_IN_API=/api/login", "PRISM_SIGN_IN_BODY='{\"email\":\"{username}\",\"password\":\"{password}\"}'", "PRISM_SIGN_IN_TOKEN=$.data.token"]
    repo = repo_with(tmp_path, lines)
    cfg = load(repo, {}, url, session="t10")
    assert cfg.accounts["A"]["api"]["token"] == "$.data.token" and cfg.accounts["A"]["api"]["body"] == api_signin.DEFAULT_BODY
    assert Requester(repo, cfg).send("A", "GET", "/api/me")["status"] == 200
