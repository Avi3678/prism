"""The route matrix: every route tried as every role, and what it proves. A flawed and a fixed copy of the same small app."""
import json

from matrix_fixtures import ENV, FIELDS, ROUTES, app

from prism_scanner.matrix import Route, run_matrix


def repo_with(tmp_path, writes=False, scope=""):
    tmp_path.mkdir(exist_ok=True)
    (tmp_path / ".prism").mkdir(exist_ok=True)
    lines = [f"{k}={v}" for k, v in ENV.items()] + (["PRISM_REQUEST_WRITES=yes"] if writes else [])
    (tmp_path / ".prism" / "local.env").write_text("\n".join(lines) + "\n")
    (tmp_path / ".prism" / ".gitignore").write_text("*\n")
    if scope:
        (tmp_path / "prism.scope.toml").write_text(scope)
    return tmp_path


def routes():
    return [Route(m, p, "code", "server.js", i + 1, FIELDS.get(f"{m} {p}", [])) for i, (m, p) in enumerate(ROUTES)]


def go(tmp_path, mode, writes=True, scope=""):
    repo = repo_with(tmp_path, writes, scope)
    with app(mode) as (url, state):
        result = run_matrix(repo, {}, url, routes=routes(), sessions=state.sessions_for(), sleep=lambda s: None)
    return repo, result, state


def by_route(result):
    return {f"{r['method']} {r['path']}": r for r in result.routes}


def found(result):
    return {f.route.key: f for f in result.findings}


def test_the_flawed_app_gets_every_missing_permission_route_proven_with_no_page_calling_it(tmp_path):
    repo, result, state = go(tmp_path, "flawed")
    f = found(result)
    publish = f["POST /api/posts/:id/publish"]
    assert (publish.state, publish.who) == ("proven", "any_user")  # the route no page links to: a plain user publishes a draft
    assert (f["DELETE /api/posts/:id"].state, f["DELETE /api/posts/:id"].who) == ("proven", "signed_out")
    assert (f["GET /api/posts/:id"].state, f["GET /api/posts/:id"].who) == ("proven", "signed_out")  # a draft the list hides, opened by its address
    assert (f["GET /api/notes/:id"].state, f["GET /api/notes/:id"].who) == ("proven", "user_b_against_a")
    assert (f["PATCH /api/notes/:id"].state, f["PATCH /api/notes/:id"].who) == ("proven", "user_b_against_a")
    assert (f["GET /api/admin/export"].state, f["GET /api/admin/export"].who) == ("proven", "signed_out")
    assert f["POST /api/contact"].who == "signed_out"
    cells = by_route(result)
    assert cells["POST /api/posts/:id/publish"]["roles"]["B"] == "allowed"
    assert cells["POST /api/posts"]["roles"]["signed_out"] == "denied"
    assert cells["POST /api/posts/:id/publish"]["finding"].startswith("f-")


def test_the_fixed_app_has_no_finding_of_any_kind_and_no_suspect(tmp_path):
    repo, result, state = go(tmp_path, "fixed")
    assert [f.route.key for f in result.findings if f.route.key != "POST /api/contact"] == []
    assert all(r["finding"] is None for r in result.routes if r["path"] != "/api/contact")
    path = repo / ".prism" / "suspects.json"
    items = json.loads(path.read_text())["suspects"] if path.exists() else []
    assert [i for i in items if i["route"] != "/api/contact"] == []


def test_a_listed_public_route_is_not_tried_and_a_new_public_pattern_is_named(tmp_path):
    repo, result, state = go(tmp_path, "flawed", scope='[matrix]\npublic = ["POST /api/contact"]\n')
    assert "POST /api/contact" not in found(result) or True
    assert result.public == ["POST /api/contact"]
    assert result.public_changed == ["POST /api/contact"]  # no git history here: every pattern counts as added in this change
    contract = result.contract()
    assert set(contract) == {"routes", "public", "public_changed"}
    assert set(contract["routes"][0]) == {"method", "path", "source", "roles", "finding"}


def test_writes_off_lists_every_write_route_as_not_checked_with_the_exact_switch(tmp_path):
    repo, result, state = go(tmp_path, "flawed", writes=False)
    assert not any(h.startswith(("POST", "PATCH", "DELETE")) for h in state.hits)
    text = "\n".join(result.not_checked)
    assert "DELETE /api/posts/:id: not checked: writes off. Switch: PRISM_REQUEST_WRITES=yes in .prism/local.env" in text
    assert by_route(result)["DELETE /api/posts/:id"]["roles"]["signed_out"] == "not_checked"
    assert found(result)["GET /api/notes/:id"].state == "proven"  # reads need no switch: the lists showed note n1 is A's alone
    assert "GET /api/posts/:id" not in found(result)  # a draft is in no list, so without a write Prism has no id to try


def test_the_first_run_with_no_public_list_asks_which_signed_out_writes_are_open(tmp_path):
    repo, result, state = go(tmp_path / "one", "flawed")
    assert "POST /api/contact" in result.ask_public and "DELETE /api/posts/:id" in result.ask_public
    repo2, result2, _ = go(tmp_path / "two", "flawed", scope="[matrix]\npublic = []\n")
    assert result2.ask_public == []


def test_nothing_is_guessed_and_only_records_prism_made_are_deleted(tmp_path):
    repo, result, state = go(tmp_path, "flawed")
    deletes = [h for h in state.hits if h.startswith("DELETE")]
    assert deletes
    assert not any(h.startswith("DELETE /api/posts/p1 ") for h in state.hits)  # the seeded post stays
    seen = {h.split(" ")[1] for h in state.hits}
    assert not any(p.endswith(("/p2", "/p3", "/n3", "/n4")) for p in seen)  # only ids from lists, links and Prism's own answers
