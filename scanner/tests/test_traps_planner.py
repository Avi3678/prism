from pathlib import Path

from snare_scanner.matrix import Route
from snare_scanner.traps import planner, schema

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
    assert problems == ["doc-config: /api/internal/config is now a real route (GET /api/internal/config). Edit or remove this trap in snare.traps.toml."]


def test_app_name_is_a_safe_slug(tmp_path):
    d = tmp_path / "My Cool_App!"
    d.mkdir()
    assert planner.app_name(d) == "my-cool-app"
    e = tmp_path / "___"
    e.mkdir()
    assert planner.app_name(e) == "app"


# -- the protect flow's kinds (workstream B) -----------------------------------------------------------------------------------------

ORIGIN = "https://app.example.com"
MAP = {"schema": "snare-map-1", "areas": {"admin": [], "internal": [], "exports": [], "sign_in": None},
       "ci": [{"file": ".github/workflows/ci.yml", "triggers": ["push"], "env_names": ["NODE_ENV"], "secret_names": []},
              {"file": ".github/workflows/release.yml", "triggers": ["push"], "env_names": ["RELEASE_API_TOKEN"], "secret_names": []}],
       "agents": [{"file": "AGENTS.md", "servers": []}]}
BILLING = NOTES + [R("GET", "/api/billing/:id", ["id", "amount"])]


def test_with_an_origin_and_a_map_every_new_kind_is_planned_and_valid():
    plan, problems = planner.plan(NOTES, app="notes", today="2026-12-07", origin=ORIGIN, map_data=MAP)
    assert problems == []
    t = by_id(plan)
    assert t["admin-legacy"].type == "decoy_admin" and t["admin-legacy"].path == "/admin/legacy"
    assert t["cb-internal"].path == "/api/internal/v2/sync" and t["cb-internal"].file == "deploy/internal-services.json"
    assert t["mcp-ops"].path == "/api/internal/mcp" and t["mcp-ops"].file == "config/agents/mcp.servers.json"
    assert t["mcp-ops"].server_name == "internal-ops"
    beacon = t["beacon"]
    assert beacon.path == f"/assets/b-{__import__('hashlib').sha256(b'notes').hexdigest()[:6]}.js"
    assert beacon.allowed_hosts == ["app.example.com", "localhost", "127.0.0.1"]
    assert schema.validate(plan) == []
    assert plan.origin == ORIGIN


def test_one_ci_canary_per_workflow_and_a_clashing_env_name_is_renamed():
    plan, _ = planner.plan(NOTES, app="notes", today="2026-12-07", origin=ORIGIN, map_data=MAP)
    canaries = [x for x in plan.traps if x.type == "ci_canary"]
    assert [(c.id, c.workflow, c.path) for c in canaries] == [("ci-ci", ".github/workflows/ci.yml", "/api/internal/releases"),
                                                              ("ci-release", ".github/workflows/release.yml", "/api/internal/releases-2")]
    assert canaries[0].env_names == ["RELEASE_API_URL", "RELEASE_API_TOKEN"]
    assert canaries[1].env_names == ["SNARE_RELEASE_API_URL", "SNARE_RELEASE_API_TOKEN"]


def test_without_an_origin_the_four_kinds_are_left_out_with_the_reason():
    plan, problems = planner.plan(NOTES, app="notes", today="2026-12-07", map_data=MAP)
    assert {x.type for x in plan.traps} & set(planner.ORIGIN_KINDS) == set()
    assert "admin-legacy" in by_id(plan)
    needs = "left out, needs your public address (snare protect --origin https://...)"
    assert problems == [f"cb-internal: {needs}", f"ci-ci: {needs}", f"ci-release: {needs}", f"mcp-ops: {needs}", f"beacon: {needs}"]


def test_without_a_map_or_origin_the_classic_plan_is_unchanged():
    plan, problems = planner.plan(NOTES, app="notes", today="2026-12-07")
    assert len(plan.traps) == 15 and problems == []


def test_the_admin_decoy_goes_near_the_admin_area():
    m = {**MAP, "areas": {**MAP["areas"], "admin": ["/api/admin/users"]}}
    plan, _ = planner.plan(NOTES, app="notes", today="2026-12-07", map_data=m)
    assert by_id(plan)["admin-legacy"].path == "/api/admin/legacy"
    plan, _ = planner.plan(NOTES + [R("GET", "/admin/:page")], app="notes", today="2026-12-07", map_data=MAP)
    assert by_id(plan)["admin-legacy"].path == "/console/login"


def test_add_on_a_prior_plan_appends_only_those_kinds():
    first, _ = planner.plan(NOTES, app="notes", today="2026-12-04")
    before = [x.id for x in first.traps]
    again, problems = planner.plan(NOTES, app="notes", prior=first, today="2026-12-07", add=("decoy_admin",))
    assert problems == []
    assert [x.id for x in again.traps] == before + ["admin-legacy"]
    assert again.trap("admin-legacy").created == "2026-12-07"
    _, problems = planner.plan(NOTES, app="notes", prior=again, today="2026-12-07", add=("decoy_admin", "nonsense"))
    assert problems == ["nonsense: not a kind Snare can add (it adds decoy_admin, callback_credential, ci_canary, mcp_decoy, clone_beacon).",
                        "decoy_admin: already planned (admin-legacy)."]
    third, problems = planner.plan(NOTES, app="notes", prior=again, today="2026-12-07", add=("ci_canary",), origin=ORIGIN, map_data=MAP)
    assert [x.id for x in third.traps if x.type == "ci_canary"] == ["ci-ci", "ci-release"] and schema.validate(third) == []


def test_near_adds_a_decoy_beside_the_named_route_and_a_rabbit_hole_under_that_parent():
    first, _ = planner.plan(BILLING, app="notes", today="2026-12-04")
    again, problems = planner.plan(BILLING, app="notes", prior=first, today="2026-12-07", near=["billing"])
    t = by_id(again)
    assert problems == []
    assert t["route-billing-export"].path == "/api/internal-billing-export"
    assert "rabbit-billing" not in t  # /api/internal/notes/archive is already a rabbit hole under /api
    fresh, _ = planner.plan([R("GET", "/billing/:id", ["id", "amount"])], app="b", today="2026-12-07", near="billing")
    f = by_id(fresh)
    assert f["route-billing-export"].path == "/internal-billing-export"
    assert schema.validate(fresh) == []
    none, _ = planner.plan(BILLING, app="notes", prior=planner.plan(BILLING, app="notes", today="2026-12-04")[0], today="2026-12-07", near=["payroll"])
    assert "route-payroll-export" not in by_id(none)


def test_a_decoy_file_named_in_a_source_file_is_refused(tmp_path):
    import subprocess
    (tmp_path / "server.js").write_text("const cfg = require('./deploy/internal-services.json')\n")
    subprocess.run(["git", "init", "-q"], cwd=tmp_path, check=True)
    subprocess.run(["git", "add", "-A"], cwd=tmp_path, check=True)
    plan, problems = planner.plan(NOTES, app="notes", today="2026-12-07", origin=ORIGIN, map_data=MAP, repo=tmp_path)
    assert "cb-internal" not in by_id(plan)
    assert "cb-internal: left out, because a source file mentions internal-services.json, so app code may read it." in problems
    assert "mcp-ops" in by_id(plan)


def test_a_client_loaded_path_is_always_refused():
    for rel in (".mcp.json", ".cursor/mcp.json", ".vscode/mcp.json", ".codex/config.toml", ".claude/settings.local.json", "./.mcp.json"):
        assert planner.decoy_file_problem(rel, None, []) is not None, rel
    assert planner.decoy_file_problem("AGENTS.md", MAP, []) is not None
    assert planner.decoy_file_problem("config/agents/mcp.servers.json", MAP, []) is None


def test_the_map_is_read_from_the_folder_only_when_its_routes_match(tmp_path, monkeypatch):
    import json
    (tmp_path / ".snare").mkdir()
    routes = [{"method": r.method, "path": r.path} for r in NOTES]
    (tmp_path / ".snare" / "map.json").write_text(json.dumps({**MAP, "routes": routes}))
    monkeypatch.chdir(tmp_path)
    plan, _ = planner.plan(NOTES, app="notes", today="2026-12-07")
    assert "admin-legacy" in by_id(plan)
    plan, _ = planner.plan(NOTES + [R("GET", "/other")], app="notes", today="2026-12-07")
    assert "admin-legacy" not in by_id(plan)
    plan, _ = planner.plan(NOTES + [R("GET", "/other")], app="notes", today="2026-12-07", repo=tmp_path)
    assert "admin-legacy" in by_id(plan)
