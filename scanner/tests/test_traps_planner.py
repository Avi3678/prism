from pathlib import Path

from prism_scanner.matrix import Route
from prism_scanner.traps import planner, schema

R = lambda m, p, fields=(): Route(m, p, "code", "server.mjs", 1, list(fields))  # noqa: E731
NOTES = [R("GET", "/"), R("POST", "/api/login"), R("GET", "/api/me"), R("PATCH", "/api/me"),
         R("GET", "/api/notes", ["id", "title", "body", "created_at", "owner_email"]), R("GET", "/api/notes/:id"), R("PATCH", "/api/notes/:id")]


def by_id(plan):
    return {t.id: t for t in plan.traps}


def test_prefix_noun_and_sign_in_come_from_the_routes():
    assert planner.api_prefix(NOTES) == "/api"
    assert planner.api_prefix([R("GET", "/api/v1/users/:id"), R("GET", "/api/v1/users")]) == "/api/v1"
    assert planner.api_prefix([R("GET", "/notes/:id")]) == ""
    assert planner.main_noun(NOTES) == "notes"
    assert planner.main_noun([R("GET", "/")]) == "records"
    assert planner.sign_in_route(NOTES) == {"method": "POST", "path": "/api/login", "username_fields": ["email", "username", "login"]}
    assert planner.sign_in_route([R("POST", "/auth/sign-in")])["path"] == "/auth/sign-in"
    assert planner.sign_in_route([R("GET", "/login")]) is None


def test_fields_keep_names_and_guess_types_but_never_values():
    got = planner.fields_for(NOTES, "notes")
    assert got == [{"name": "id", "type": "id"}, {"name": "title", "type": "text"}, {"name": "body", "type": "text"},
                   {"name": "created_at", "type": "date"}, {"name": "owner_email", "type": "email"}]
    assert planner.fields_for([R("GET", "/")], "records") == [{"name": "id", "type": "id"}, {"name": "title", "type": "text"},
                                                             {"name": "created_at", "type": "date"}]


def test_collisions_include_parameterised_routes():
    routes = [R("GET", "/api/internal/:name")]
    assert planner.collides("/api/internal/config", routes)
    assert not planner.collides("/api/internal/config/x", routes)
    assert planner.collides("/api/notes/", NOTES[:5] + [R("GET", "/api/notes")])


def test_a_fresh_plan_has_the_default_fifteen_traps_in_the_app_style_and_is_valid():
    plan, problems = planner.plan(NOTES, app="notes", today="2026-12-04")
    assert problems == []
    t = by_id(plan)
    assert len(plan.traps) == 15
    assert t["route-internal-export"].path == "/api/internal/notes-export"
    assert t["route-admin-audit"].path == "/api/admin/notes/audit"
    assert t["rabbit-archive"].path == "/api/internal/notes/archive" and t["rabbit-archive"].fields[0] == {"name": "id", "type": "id"}
    assert {t[i].path for i in ("route-env-bak", "route-git-config", "route-config-bak")} == {"/.env.bak", "/.git/config", "/config.json.bak"}
    assert t["doc-config"].credentials == ["cred-key", "cred-login"] and t["doc-config"].breadcrumb_to == "rabbit-archive"
    assert [x.where for x in plan.traps if x.type == "breadcrumb"] == ["html_comment", "html_comment", "bundle_string"]
    assert plan.sign_in["path"] == "/api/login" and plan.created == plan.rotated == "2026-12-04"
    assert schema.validate(plan) == []
    assert not any(planner.collides(x.path, NOTES) for x in plan.traps if x.path)


def test_a_taken_path_gets_a_suffix_and_a_path_that_cannot_be_freed_is_left_out_with_a_reason():
    plan, problems = planner.plan(NOTES + [R("GET", "/api/internal/config")], app="notes", today="2026-12-04")
    assert by_id(plan)["doc-config"].path == "/api/internal/config-2" and problems == []
    plan, problems = planner.plan(NOTES + [R("GET", "/api/internal/:name")], app="notes", today="2026-12-04")
    assert "doc-config" not in by_id(plan)
    assert any("doc-config" in p and "/api/internal/:name" in p for p in problems)
    assert schema.validate(plan) == []


def test_with_a_prior_plan_the_persons_edits_are_kept_and_new_clashes_are_reported():
    first, _ = planner.plan(NOTES, app="notes", today="2026-12-04")
    first.traps = [x for x in first.traps if x.id != "route-debug-vars"]
    first.trap("doc-config").notes_for_ai = True
    again, problems = planner.plan(NOTES + [R("GET", "/api/internal/config")], app="notes", prior=first, today="2026-12-09")
    assert again == first
    assert problems == ["doc-config: /api/internal/config is now a real route (GET /api/internal/config). Edit or remove this trap in prism.traps.toml."]


def test_app_name_is_a_safe_slug(tmp_path):
    d = tmp_path / "My Cool_App!"
    d.mkdir()
    assert planner.app_name(d) == "my-cool-app"
    e = tmp_path / "___"
    e.mkdir()
    assert planner.app_name(e) == "app"
