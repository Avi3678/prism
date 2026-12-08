"""Saved sessions (snare signin) as roles in the route matrix: used with the request tool's own precedence, and a dead one is NOT CHECKED."""
import time

from matrix_fixtures import FIELDS, ROUTES, app
from signin_fixtures import cookie

from snare_scanner import matrix, signin
from snare_scanner.matrix import Route, run_matrix
from snare_scanner.request_tool import SessionExpired

STATE_KEY = {"A": "A", "B": "B", "admin": "ADMIN"}


def routes():
    return [Route(m, p, "code", "server.js", i + 1, FIELDS.get(f"{m} {p}", [])) for i, (m, p) in enumerate(ROUTES)]


def repo_with(tmp_path, extra=()):
    (tmp_path / ".snare").mkdir(exist_ok=True)
    (tmp_path / ".snare" / ".gitignore").write_text("*\n")
    (tmp_path / ".snare" / "local.env").write_text("\n".join(["SNARE_REQUEST_WRITES=yes", *extra]) + "\n")
    return tmp_path


def sid(state, role):
    return state.sessions_for((STATE_KEY[role],))[STATE_KEY[role]].cookies["sid"]


def save_all(repo, url, state, roles=("A", "B", "admin")):
    for role in roles:
        signin.save(repo, role, url, [cookie(value=sid(state, role))], "/")


def cells(result):
    return {f"{r['method']} {r['path']}": r for r in result.routes}


def test_the_matrix_uses_saved_sessions_as_roles_with_no_password_and_proves_the_same_flaws(tmp_path):
    repo = repo_with(tmp_path)
    with app("flawed") as (url, state):
        save_all(repo, url, state)
        result = run_matrix(repo, {}, url, routes=routes(), sleep=lambda s: None)
    assert {"A", "B", "admin"} <= set(result.routes[0]["roles"])
    f = {x.route.key: x for x in result.findings}
    assert (f["GET /api/notes/:id"].state, f["GET /api/notes/:id"].who) == ("proven", "user_b_against_a")
    assert f["POST /api/posts/:id/publish"].state == "proven"
    assert not any("/login" in h for h in state.hits)  # no password sign-in was tried: there was none


def test_the_fixed_app_has_no_lower_role_success_with_saved_sessions(tmp_path):
    repo = repo_with(tmp_path)
    with app("fixed") as (url, state):
        save_all(repo, url, state)
        result = run_matrix(repo, {}, url, routes=routes(), sleep=lambda s: None)
    assert [f.route.key for f in result.findings if f.route.key != "POST /api/contact"] == []


def test_a_password_wins_over_a_saved_session_unless_the_person_prefers_the_session(tmp_path):
    repo = repo_with(tmp_path, ["SNARE_A_USERNAME=a@example.test", "SNARE_A_PASSWORD=a-test-password"])
    with app("flawed") as (url, state):
        save_all(repo, url, state, ("A",))
        assert "session" not in matrix.settings(repo, {}, url).accounts["A"]
        assert matrix.settings(repo, {"SNARE_PREFER_SESSION": "yes"}, url).accounts["A"]["session"]["role"] == "A"


def test_an_expired_saved_session_makes_that_roles_cells_not_checked_never_allowed_or_denied(tmp_path):
    repo = repo_with(tmp_path)
    with app("flawed") as (url, state):
        save_all(repo, url, state, ("A", "admin"))
        signin.save(repo, "B", url, [cookie(value=sid(state, "B"), expires=int(time.time()) - 3600)], "/")
        result = run_matrix(repo, {}, url, routes=routes(), sleep=lambda s: None)
    rows = cells(result)
    assert all(row["roles"]["B"] == "not_checked" for row in rows.values())  # not one allowed or denied cell for B
    assert any(row["roles"]["A"] != "not_checked" for row in rows.values())
    assert any("run snare signin B again" in n for n in result.not_checked) and any("run snare signin B again" in n for n in result.notes)
    assert not any(f.role == "B" for f in result.findings)


def test_a_session_the_app_ended_during_the_run_is_not_checked_from_then_on():
    class Dies:
        def exchange(self, role, method, path, body=None, marker=None):
            if role == "B":
                raise SessionExpired("The saved session for B no longer works")
            return {"status": 200, "text": "{}", "headers": {}, "path": path}

    from snare_scanner.request_tool import Config
    config = Config(url="http://127.0.0.1:1", base="http://127.0.0.1:1", host_header=None, accounts={"A": {}, "B": {}}, headers={}, writes=False, read_cap=9, write_cap=9,
                    secrets=[], session="s", scope=None, accounts_orig={}, notes=[])
    m = matrix.Matrix(None, config, Dies(), [Route("GET", "/api/posts", "code"), Route("GET", "/api/notes", "code")], sleep=lambda s: None)
    result = m.run()
    assert all(r["roles"]["B"] == "not_checked" for r in result.routes) and all(r["roles"]["A"] == "allowed" for r in result.routes)
    assert any("run snare signin B again" in n for n in result.not_checked) and not any(x.startswith("Stopped") for x in result.not_checked)
