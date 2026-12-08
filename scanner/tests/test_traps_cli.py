import io
import json

import pytest

from snare_scanner import local
from snare_scanner.matrix import Route
from snare_scanner.traps import schema

R = lambda m, p: Route(m, p, "code", "server.mjs", 1, [])  # noqa: E731
ROUTES = [R("POST", "/api/login"), R("GET", "/api/notes"), R("GET", "/api/notes/:id")]


def run(tmp_path, *argv, routes=ROUTES, today="2026-12-04"):
    out, err = io.StringIO(), io.StringIO()
    deps = {"routes": lambda repo, env: (routes, []), "today": today}
    code = local.main(["traps", *argv, "--dir", str(tmp_path)], env={}, out=out, err=err, traps=deps)
    return code, out.getvalue(), err.getvalue()


def test_plan_writes_the_file_and_prints_each_trap(tmp_path):
    code, out, _ = run(tmp_path, "plan")
    assert code == 0
    plan, problems = schema.load(tmp_path)
    assert problems == [] and len(plan.traps) == 15
    assert "route-internal-export  decoy_route  probe  /api/internal/notes-export" in out
    assert "snare traps install" in out


def test_plan_check_writes_nothing_and_exits_1_on_a_clash(tmp_path):
    run(tmp_path, "plan")
    before = (tmp_path / schema.PLAN_FILE).read_text()
    code, out, _ = run(tmp_path, "plan", "--check", routes=ROUTES + [R("GET", "/api/internal/config")])
    assert code == 1 and "doc-config: /api/internal/config is now a real route" in out
    assert (tmp_path / schema.PLAN_FILE).read_text() == before
    assert run(tmp_path, "plan", "--check")[0] == 0


def test_plan_with_no_routes_refuses(tmp_path):
    code, _, err = run(tmp_path, "plan", routes=[])
    assert code == 2 and "found no routes" in err


def test_a_broken_plan_file_is_reported_not_overwritten(tmp_path):
    (tmp_path / schema.PLAN_FILE).write_text('schema = "snare-traps-1"\napp = "Bad App"\n')
    code, _, err = run(tmp_path, "plan")
    assert code == 2 and "app must be" in err
    assert (tmp_path / schema.PLAN_FILE).read_text().startswith('schema = "snare-traps-1"')


def test_list_json_is_the_inventory(tmp_path):
    run(tmp_path, "plan")
    code, out, _ = run(tmp_path, "list", "--json")
    data = json.loads(out)
    assert code == 0 and data["version"] == 1
    row = next(r for r in data["traps"] if r["id"] == "cred-key")
    assert row == {"id": "cred-key", "type": "honey_credential", "path": None, "level": "credential", "enabled": True,
                   "created": "2026-12-04", "rotated": "2026-12-04", "attack": ["T1078", "T1552"]}


def test_list_without_a_plan_says_how_to_make_one(tmp_path):
    code, out, _ = run(tmp_path, "list")
    assert code == 0 and "snare traps plan" in out


def test_rotate_bumps_the_version_and_stops_at_255(tmp_path):
    run(tmp_path, "plan")
    code, out, _ = run(tmp_path, "rotate", today="2026-12-10")
    plan, _ = schema.load(tmp_path)
    assert code == 0 and plan.version == 2 and plan.rotated == "2026-12-10"
    assert "redeploy" in out and "still raise" in out
    plan.version = 255
    schema.save(tmp_path, plan)
    assert run(tmp_path, "rotate")[0] == 2


def test_rotate_reports_a_linked_plan_file_with_exit_2(tmp_path):
    run(tmp_path, "plan")
    real = tmp_path / "real.toml"
    (tmp_path / schema.PLAN_FILE).rename(real)
    (tmp_path / schema.PLAN_FILE).symlink_to(real)
    code, _, err = run(tmp_path, "rotate")
    assert code == 2 and "link" in err


def test_test_alert_runs_the_vendored_runtime_and_passes_its_exit_code(tmp_path):
    (tmp_path / "snare-traps").mkdir()
    (tmp_path / "snare-traps" / "snare-traps.mjs").write_text("// Snare traps runtime\n")
    (tmp_path / "server.mjs").write_text("http.createServer(h)")
    calls = []

    def runner(argv, env):
        calls.append((argv, env))
        return 1
    out, err = io.StringIO(), io.StringIO()
    code = local.main(["traps", "test-alert", "--dir", str(tmp_path)], env={"SNARE_TRAPS_WEBHOOK": "https://x.example.com/h", "PATH": "/usr/bin"},
                      out=out, err=err, traps={"runner": runner})
    assert code == 1
    assert calls[0][0][-2:] == [str(tmp_path / "snare-traps" / "snare-traps.mjs"), "--test-alert"]
    assert calls[0][1]["SNARE_TRAPS_WEBHOOK"] == "https://x.example.com/h"


def test_test_alert_without_an_installed_runtime_says_install_first(tmp_path):
    out, err = io.StringIO(), io.StringIO()
    assert local.main(["traps", "test-alert", "--dir", str(tmp_path)], env={}, out=out, err=err, traps={"runner": lambda a, e: 0}) == 2
    assert "snare traps install" in err.getvalue()


def _alert(tmp_path, env, runner):
    out, err = io.StringIO(), io.StringIO()
    code = local.main(["traps", "test-alert", "--dir", str(tmp_path)], env=env, out=out, err=err, traps={"runner": runner})
    return code, err.getvalue()


def test_test_alert_uses_the_python_runtime_when_there_is_no_node_one(tmp_path):
    (tmp_path / "snare_traps.py").write_text("# Snare traps runtime\n")
    calls = []
    code, _ = _alert(tmp_path, {}, lambda a, e: calls.append(a) or 0)
    assert code == 0 and calls[0][-2:] == [str(tmp_path / "snare_traps.py"), "--test-alert"] and "-I" in calls[0]


def test_test_alert_refuses_a_symlinked_runtime(tmp_path):
    real = tmp_path / "real.mjs"
    real.write_text("// x\n")
    (tmp_path / "snare-traps").mkdir()
    (tmp_path / "snare-traps" / "snare-traps.mjs").symlink_to(real)
    calls = []
    code, err = _alert(tmp_path, {}, lambda a, e: calls.append(a) or 0)
    assert code == 2 and not calls and "snare traps install" in err


def test_test_alert_does_not_forward_the_secret(tmp_path):
    (tmp_path / "snare_traps.py").write_text("# x\n")
    seen = []
    _alert(tmp_path, {"SNARE_TRAPS_SECRET": "s" * 40, "SNARE_TRAPS_WEBHOOK": "https://x.example.com/h", "OTHER": "1"}, lambda a, e: seen.append(e) or 0)
    assert "SNARE_TRAPS_SECRET" not in seen[0] and "OTHER" not in seen[0] and "SNARE_TRAPS_WEBHOOK" in seen[0]


def test_test_alert_timeout_and_missing_node_exit_2_with_one_line(tmp_path):
    import subprocess
    (tmp_path / "snare_traps.py").write_text("# x\n")

    def timeout(a, e):
        raise subprocess.TimeoutExpired(a, 30)

    def missing(a, e):
        raise FileNotFoundError("node")
    for runner, word in ((timeout, "30 seconds"), (missing, "node")):
        code, err = _alert(tmp_path, {}, runner)
        assert code == 2 and word in err and "Traceback" not in err


NEXT_LINE = ("{verb} under Next.js needs SNARE_TRAPS_CLIENT_IP_HEADER with SNARE_TRAPS_TRUSTED_PROXIES or SNARE_TRAPS_PLATFORM set in this "
             "shell; see Traps in docs/self-host.md.")
NEXT_EVENTS_LINE = ("verify under Next.js reads alerts from the local alerts endpoint: start your app with SNARE_TRAPS_SINK=memory and "
                    "SNARE_TRAPS_MEMORY_PORT=<port>, then set SNARE_TRAPS_EVENTS_URL=http://127.0.0.1:<port>/__snare_traps/events.")
NEXT_LOCK_HINT = ("Under Next.js, run the lock with SNARE_TRAPS_EVENTS_URL=http://127.0.0.1:<port>/__snare_traps/events, the port your app's "
                  "SNARE_TRAPS_MEMORY_PORT names.")


NEXT_OK = {"SNARE_TRAPS_CLIENT_IP_HEADER": "x-real-ip", "SNARE_TRAPS_PLATFORM": "vercel"}


def _next_repo(tmp_path):
    (tmp_path / "package.json").write_text(json.dumps({"dependencies": {"next": "15.5.0"}}))
    return {"routes": lambda repo, env: ([], []), "requester": lambda *a, **k: pytest.fail("nothing is sent under Next.js")}


@pytest.mark.parametrize("verb", ["verify", "lock"])
def test_verify_and_lock_stop_with_one_clear_line_under_next(tmp_path, verb):
    deps = _next_repo(tmp_path)
    out, err = io.StringIO(), io.StringIO()
    assert local.main(["traps", verb, "--dir", str(tmp_path)], env={}, out=out, err=err, traps=deps) == 2
    assert err.getvalue().strip() == NEXT_LINE.format(verb=verb) and out.getvalue() == ""


def test_verify_under_next_with_the_header_setting_still_needs_the_events_address(tmp_path):
    deps = _next_repo(tmp_path)
    out, err = io.StringIO(), io.StringIO()
    env = {"SNARE_TRAPS_CLIENT_IP_HEADER": "x-forwarded-for", "SNARE_TRAPS_TRUSTED_PROXIES": "10.0.0.1"}
    assert local.main(["traps", "verify", "--dir", str(tmp_path)], env=env, out=out, err=err, traps=deps) == 2
    assert err.getvalue().strip() == NEXT_EVENTS_LINE


def test_lock_under_next_with_the_header_setting_is_not_stopped_by_the_next_check(tmp_path):
    deps = _next_repo(tmp_path)
    out, err = io.StringIO(), io.StringIO()
    local.main(["traps", "lock", "--dir", str(tmp_path)], env=NEXT_OK, out=out, err=err, traps=deps)
    assert "under Next.js needs" not in err.getvalue()


def test_other_frameworks_are_not_stopped_by_the_next_check(tmp_path):
    (tmp_path / "package.json").write_text(json.dumps({"dependencies": {"express": "4.0.0"}}))
    out, err = io.StringIO(), io.StringIO()
    local.main(["traps", "lock", "--dir", str(tmp_path)], env={}, out=out, err=err, traps={"routes": lambda repo, env: ([], [])})
    assert "under Next.js needs" not in err.getvalue()


def test_the_header_alone_is_refused_under_next(tmp_path):
    deps = _next_repo(tmp_path)
    out, err = io.StringIO(), io.StringIO()
    assert local.main(["traps", "lock", "--dir", str(tmp_path)], env={"SNARE_TRAPS_CLIENT_IP_HEADER": "x-real-ip"}, out=out, err=err, traps=deps) == 2
    assert err.getvalue().strip() == NEXT_LINE.format(verb="lock")


def _lock_next(tmp_path, env, clash=False):
    from snare_scanner.matrix import Route
    from snare_scanner.traps import planner, schema
    R = lambda m, p: Route(m, p, "code", "server.mjs", 1, [])  # noqa: E731
    routes = [R("GET", "/"), R("POST", "/api/login"), R("GET", "/api/notes")]
    plan, _ = planner.plan(routes, app="notes", today="2026-12-04")
    (tmp_path / "package.json").write_text(json.dumps({"dependencies": {"next": "15.5.0"}}))
    schema.save(tmp_path, plan)
    if clash:
        routes = routes + [R("GET", "/api/internal/config")]
    out, err = io.StringIO(), io.StringIO()
    code = local.main(["traps", "lock", "--dir", str(tmp_path)], env=env, out=out, err=err, traps={"routes": lambda repo, e: (routes, [])})
    return code, out.getvalue(), err.getvalue()


def test_lock_under_next_prints_the_hint_when_the_events_address_is_unset(tmp_path):
    code, out, err = _lock_next(tmp_path, NEXT_OK)
    assert code == 0 and NEXT_LOCK_HINT in out


def test_lock_under_next_prints_the_hint_when_the_lock_fails_on_a_clash(tmp_path):
    code, out, err = _lock_next(tmp_path, NEXT_OK, clash=True)
    assert code == 1 and NEXT_LOCK_HINT in out


def test_lock_under_next_does_not_print_the_hint_when_the_events_address_is_set(tmp_path):
    code, out, err = _lock_next(tmp_path, {**NEXT_OK, "SNARE_TRAPS_EVENTS_URL": "http://127.0.0.1:47120/__snare_traps/events"})
    assert code == 0 and NEXT_LOCK_HINT not in out


def test_lock_under_next_does_not_print_the_hint_on_exit_2(tmp_path):
    (tmp_path / "package.json").write_text(json.dumps({"dependencies": {"next": "15.5.0"}}))
    out, err = io.StringIO(), io.StringIO()
    assert local.main(["traps", "lock", "--dir", str(tmp_path)], env=NEXT_OK, out=out, err=err, traps={"routes": lambda r, e: ([], [])}) == 2
    assert NEXT_LOCK_HINT not in out.getvalue()


def test_plan_origin_is_checked_and_stored(tmp_path):
    code, _, err = run(tmp_path, "plan", "--origin", "http://x.example.com")
    assert code == 2 and "origin" in err and not (tmp_path / schema.PLAN_FILE).exists()
    code, _, _ = run(tmp_path, "plan", "--origin", "https://app.example.com", "--near", "orders", "--add", "ci_canary")
    plan, problems = schema.load(tmp_path)
    assert code == 0 and problems == [] and plan.origin == "https://app.example.com"


def test_plan_passes_the_repo_to_the_planner_so_a_source_mention_keeps_a_decoy_file_out(tmp_path):
    # A source file that names the decoy config means app code may read it: only the planner given the repo can see that.
    (tmp_path / "server.mjs").write_text("const cfg = readFileSync('config/internal-api.json')\n", encoding="utf-8")
    import subprocess
    subprocess.run(["git", "init", "-q"], cwd=tmp_path, check=True)
    subprocess.run(["git", "add", "server.mjs"], cwd=tmp_path, check=True)
    seen = {}
    from snare_scanner.traps import planner
    real = planner.plan

    def spy(*a, **kw):
        seen.update(kw)
        return real(*a, **kw)
    planner.plan = spy
    try:
        run(tmp_path, "plan", "--origin", "https://app.example.com")
    finally:
        planner.plan = real
    assert seen.get("repo") == tmp_path


def test_add_and_near_on_an_existing_plan_are_saved(tmp_path):
    assert run(tmp_path, "plan")[0] == 0
    before, _ = schema.load(tmp_path)
    code, out, _ = run(tmp_path, "plan", "--origin", "https://app.example.com", "--add", "decoy_admin")
    after, problems = schema.load(tmp_path)
    assert problems == [] and after.origin == "https://app.example.com"
    assert len(after.traps) == len(before.traps) + 1 and any(t.type == "decoy_admin" for t in after.traps)
    assert "Updated" in out
    code, _, _ = run(tmp_path, "plan", "--near", "notes")
    again, _ = schema.load(tmp_path)
    assert len(again.traps) >= len(after.traps)


def test_plan_check_on_an_existing_plan_with_add_writes_nothing(tmp_path):
    assert run(tmp_path, "plan")[0] == 0
    text = (tmp_path / schema.PLAN_FILE).read_text(encoding="utf-8")
    run(tmp_path, "plan", "--check", "--add", "decoy_admin")
    assert (tmp_path / schema.PLAN_FILE).read_text(encoding="utf-8") == text


def test_install_prints_why_a_decoy_file_was_refused(tmp_path, monkeypatch):
    from snare_scanner.traps import install as installer
    real = installer.install

    def fake(repo, plan, framework, runtime_dir=None):
        r = installer.Result(framework="node")
        r.refused.append(".mcp.json")
        r.refused_why[".mcp.json"] = ".mcp.json is a file an MCP or agent client loads by itself"
        return r
    assert run(tmp_path, "plan")[0] == 0
    monkeypatch.setattr(installer, "install", fake)
    code, out, _ = run(tmp_path, "install")
    assert code == 1
    assert "Refused: .mcp.json, because .mcp.json is a file an MCP or agent client loads by itself" in out
    assert "is a link or not a file" not in out
    assert real is not fake
