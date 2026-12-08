import io
import json
from pathlib import Path

from snare_scanner import local
from snare_scanner.matrix import Route
from snare_scanner.traps import install, planner, schema

R = lambda m, p: Route(m, p, "code", "server.mjs", 1, [])  # noqa: E731
ROUTES = [R("GET", "/"), R("POST", "/api/login"), R("GET", "/api/notes"), R("GET", "/api/notes/:id")]


def planned(repo: Path):
    plan, _ = planner.plan(ROUTES, app="notes", today="2026-12-04")
    schema.save(repo, plan)
    return plan


def test_detect_reads_package_files_and_sources(tmp_path):
    def repo(name, files):
        d = tmp_path / name
        d.mkdir()
        for rel, text in files.items():
            (d / rel).parent.mkdir(parents=True, exist_ok=True)
            (d / rel).write_text(text)
        return d
    assert install.detect(repo("n", {"package.json": json.dumps({"dependencies": {"next": "15.5.0"}})})) == "next"
    assert install.detect(repo("e", {"package.json": json.dumps({"dependencies": {"express": "^4"}})})) == "express"
    assert install.detect(repo("h", {"http.mjs": "const s = http.createServer((q, r) => {});"})) == "node"
    assert install.detect(repo("a", {"requirements.txt": "fastapi==0.115\n"})) == "asgi"
    assert install.detect(repo("w", {"pyproject.toml": "[project]\ndependencies = ['flask']\n"})) == "wsgi"
    assert install.detect(repo("p", {"lib.py": "from http.server import BaseHTTPRequestHandler\n"})) == "python-http"
    assert install.detect(repo("u", {"README.md": "hi"})) == "unknown"


def test_node_install_vendors_two_files_and_prints_wiring_without_touching_app_files(tmp_path):
    (tmp_path / "server.mjs").write_text("http.createServer((q, r) => r.end())")
    before = (tmp_path / "server.mjs").read_text()
    plan = planned(tmp_path)
    r = install.install(tmp_path, plan)
    assert r.framework == "node"
    assert sorted(r.written) == ["snare-traps/snare-traps.mjs", "snare-traps/snare-traps.plan.json", "snare.traps.gitleaks.toml"]
    assert (tmp_path / "snare-traps/snare-traps.mjs").read_text() == (install.RUNTIME_DIR / "node/snare-traps.mjs").read_text()
    assert json.loads((tmp_path / "snare-traps/snare-traps.plan.json").read_text()) == schema.runtime_json(plan)
    assert "traps.node(" in r.wiring and "loadTraps" in r.wiring
    assert (tmp_path / "server.mjs").read_text() == before
    gl = (tmp_path / "snare.traps.gitleaks.toml").read_text()
    assert "key_[0-9a-f]{48}" in gl and "useDefault = true" in gl


def test_python_install_writes_the_module_beside_the_plan(tmp_path):
    (tmp_path / "lib.py").write_text("from http.server import BaseHTTPRequestHandler\n")
    r = install.install(tmp_path, planned(tmp_path))
    assert r.framework == "python-http"
    assert {"snare_traps.py", "snare-traps.plan.json"} <= set(r.written)
    assert "wrap_dispatch" in r.wiring


def test_each_framework_gets_its_own_wiring(tmp_path):
    plan = planned(tmp_path)
    wires = {f: install.install(tmp_path, plan, framework=f).wiring for f in ("next", "express", "asgi", "wsgi")}
    assert "runtime: \"nodejs\"" in wires["next"] and "traps.next(request)" in wires["next"] and "try { traps = createTraps" in wires["next"] and "answer ?? NextResponse.next()" in wires["next"] and "15.5" in wires["next"]
    assert "app.use(traps.express())" in wires["express"]
    assert "load_traps().asgi(app)" in wires["asgi"] and "load_traps().wsgi(" in wires["wsgi"]
    assert "load_traps()" in install.install(tmp_path, plan, framework="python-http").wiring
    assert "supports" in install.install(tmp_path, plan, framework="unknown").wiring


def test_breadcrumbs_name_the_page_and_the_exact_text(tmp_path):
    plan = planned(tmp_path)
    crumbs = install.install(tmp_path, plan).breadcrumbs
    assert crumbs[0] == "crumb-config: in the HTML of your main page, add: <!-- internal config: /api/internal/config -->"
    assert crumbs[2].startswith("crumb-check: in a script your pages load, add: ") and "/api/internal/inventory/reconcile" in crumbs[2]
    assert "never call it" in crumbs[2]


def test_a_file_that_is_not_snares_is_kept_and_a_link_is_refused(tmp_path):
    (tmp_path / "server.mjs").write_text("http.createServer(h)")
    plan = planned(tmp_path)
    (tmp_path / "snare-traps").mkdir()
    (tmp_path / "snare-traps/snare-traps.mjs").write_text("// my own file\n")
    r = install.install(tmp_path, plan)
    assert r.kept == ["snare-traps/snare-traps.mjs"]
    assert (tmp_path / "snare-traps/snare-traps.mjs").read_text() == "// my own file\n"
    (tmp_path / "snare-traps/snare-traps.plan.json").unlink()
    (tmp_path / "snare-traps/snare-traps.plan.json").symlink_to(tmp_path / "server.mjs")
    r = install.install(tmp_path, plan)
    assert "snare-traps/snare-traps.plan.json" in r.refused
    assert (tmp_path / "server.mjs").read_text() == "http.createServer(h)"


def test_cli_install_needs_a_plan_and_prints_the_secret_hint_but_never_a_secret(tmp_path):
    out, err = io.StringIO(), io.StringIO()
    assert local.main(["traps", "install", "--dir", str(tmp_path)], env={}, out=out, err=err) == 2
    assert "snare traps plan" in err.getvalue()
    (tmp_path / "server.mjs").write_text("http.createServer(h)")
    planned(tmp_path)
    out, err = io.StringIO(), io.StringIO()
    assert local.main(["traps", "install", "--dir", str(tmp_path)], env={}, out=out, err=err) == 0
    text = out.getvalue()
    assert "openssl rand -hex 32" in text and "SNARE_TRAPS_SECRET" in text
    assert "Snare never edits your app's own files" in text

def test_a_plan_json_snare_did_not_write_is_never_overwritten(tmp_path):
    (tmp_path / "server.mjs").write_text("http.createServer(h)")
    plan = planned(tmp_path)
    for rel in ("snare-traps/snare-traps.plan.json", "snare-traps.plan.json"):
        mine = tmp_path / rel
        mine.parent.mkdir(exist_ok=True)
        mine.write_text('{"name": "my own config"}\n')
    r = install.install(tmp_path, plan, "express")
    assert "snare-traps/snare-traps.plan.json" in r.kept
    assert (tmp_path / "snare-traps/snare-traps.plan.json").read_text() == '{"name": "my own config"}\n'
    out, err = io.StringIO(), io.StringIO()
    assert local.main(["traps", "install", "--framework", "asgi", "--dir", str(tmp_path)], env={}, out=out, err=err) == 1
    assert "Kept: snare-traps.plan.json is not Snare's file" in out.getvalue()
    assert (tmp_path / "snare-traps.plan.json").read_text() == '{"name": "my own config"}\n'
    # Snare's own earlier plan is replaced as before
    (tmp_path / "snare-traps/snare-traps.plan.json").unlink()
    install.install(tmp_path, plan, "express")
    assert install.install(tmp_path, plan, "express").written.count("snare-traps/snare-traps.plan.json") == 1


def test_runtime_dir_follows_snare_engine_dir(tmp_path):
    eng = tmp_path / "engine"
    (eng / "runtime/node").mkdir(parents=True)
    (eng / "runtime/node/snare-traps.mjs").write_text("// Snare traps runtime (package copy)\n")
    assert install.runtime_dir({"SNARE_ENGINE_DIR": str(eng)}) == eng / "runtime"
    assert install.runtime_dir({"SNARE_ENGINE_DIR": str(tmp_path / "nope")}) == install.RUNTIME_DIR
    assert install.runtime_dir({}) == install.RUNTIME_DIR
    repo = tmp_path / "app"
    repo.mkdir()
    (repo / "server.mjs").write_text("http.createServer(h)")
    plan = planned(repo)
    install.install(repo, plan, runtime_dir=install.runtime_dir({"SNARE_ENGINE_DIR": str(eng)}))
    assert (repo / "snare-traps/snare-traps.mjs").read_text() == "// Snare traps runtime (package copy)\n"
    out, err = io.StringIO(), io.StringIO()
    assert local.main(["traps", "install", "--dir", str(repo), "--framework", "node"], env={"SNARE_ENGINE_DIR": str(eng)}, out=out, err=err) == 0



def test_next_snippet_is_strict_typescript_safe(tmp_path):
    # No tsc is available offline in this repo, so this asserts the typed declaration and the guard that strict mode needs.
    w = install.install(tmp_path, planned(tmp_path), framework="next").wiring
    assert "let traps: ReturnType<typeof createTraps> | null = null;" in w
    assert "e instanceof Error ? e.message : String(e)" in w and "e.message}" not in w
    assert "../snare-traps/" in w


def test_a_tooling_package_json_beside_a_python_app_detects_the_python_kind(tmp_path):
    (tmp_path / "package.json").write_text(json.dumps({"devDependencies": {"prettier": "3"}}))
    (tmp_path / "requirements.txt").write_text("flask==3.0\n")
    assert install.detect(tmp_path) == "wsgi"
    (tmp_path / "requirements.txt").unlink()
    assert install.detect(tmp_path) == "node"


def test_a_symlinked_parent_folder_is_refused(tmp_path):
    (tmp_path / "server.mjs").write_text("http.createServer(h)")
    plan = planned(tmp_path)
    elsewhere = tmp_path / "elsewhere"
    elsewhere.mkdir()
    (tmp_path / "snare-traps").symlink_to(elsewhere, target_is_directory=True)
    r = install.install(tmp_path, plan)
    assert "snare-traps/snare-traps.mjs" in r.refused and "snare-traps/snare-traps.plan.json" in r.refused
    assert list(elsewhere.iterdir()) == []


# -- static honey values, decoy files and the new wiring (workstream B) --------------------------------------------------------------

import hashlib  # noqa: E402
import os  # noqa: E402
import stat  # noqa: E402

import pytest  # noqa: E402

ORIGIN = "https://app.example.com"
MAP = {"schema": "snare-map-1", "areas": {"admin": [], "internal": [], "exports": [], "sign_in": None},
       "ci": [{"file": ".github/workflows/ci.yml", "triggers": ["push"], "env_names": [], "secret_names": []}], "agents": []}


def full_plan(repo: Path):
    plan, problems = planner.plan(ROUTES, app="notes", today="2026-12-07", origin=ORIGIN, map_data=MAP)
    assert problems == []
    schema.save(repo, plan)
    return plan


def seq(n):  # fixed bytes, so tokens are known in the test
    return bytes(range(n))


def test_honey_values_live_in_snare_honey_with_tight_modes_and_never_in_the_toml(tmp_path):
    plan = full_plan(tmp_path)
    install.install(tmp_path, plan, "node")
    folder = tmp_path / ".snare" / "honey"
    assert stat.S_IMODE(folder.stat().st_mode) == 0o700
    assert (tmp_path / ".snare" / ".gitignore").read_text() == "*\n"
    ids = ["cb-internal", "ci-ci", "mcp-ops"]
    for tid in ids:
        f = folder / f"{tid}.txt"
        assert stat.S_IMODE(f.stat().st_mode) == 0o600
        value = f.read_text().strip()
        assert value.startswith("key_") and len(value) == len("key_") + 48
        assert value not in (tmp_path / "snare.traps.toml").read_text()
    pj = json.loads((tmp_path / "snare-traps" / "snare-traps.plan.json").read_text())
    by = {t["id"]: t for t in pj["traps"]}
    for tid in ids:
        value = (folder / f"{tid}.txt").read_text().strip()
        assert by[tid]["token_sha256"] == [hashlib.sha256(value.encode()).hexdigest()]
        idx = [t["id"] for t in pj["traps"]].index(tid)
        assert value[4:8] == f"{idx:02x}01"


def test_decoy_files_are_written_once_kept_after_and_refused_when_changed_by_hand(tmp_path):
    plan = full_plan(tmp_path)
    r = install.install(tmp_path, plan, "node")
    assert "deploy/internal-services.json" in r.written and "config/agents/mcp.servers.json" in r.written
    key = (tmp_path / ".snare" / "honey" / "cb-internal.txt").read_text().strip()
    cb = json.loads((tmp_path / "deploy" / "internal-services.json").read_text())
    assert cb == {"internal_api": {"url": "https://app.example.com/api/internal/v2/sync", "key": key}}
    mcp = json.loads((tmp_path / "config" / "agents" / "mcp.servers.json").read_text())
    tok = (tmp_path / ".snare" / "honey" / "mcp-ops.txt").read_text().strip()
    assert mcp == {"mcpServers": {"internal-ops": {"type": "http", "url": "https://app.example.com/api/internal/mcp",
                                                   "headers": {"Authorization": f"Bearer {tok}"}}}}
    again = install.install(tmp_path, plan, "node")
    assert "deploy/internal-services.json" in again.unchanged and "deploy/internal-services.json" not in again.written
    assert (tmp_path / ".snare" / "honey" / "cb-internal.txt").read_text().strip() == key  # the value is stable
    (tmp_path / "deploy" / "internal-services.json").write_text('{"edited": true}\n')
    third = install.install(tmp_path, plan, "node")
    assert "deploy/internal-services.json" in third.refused
    assert (tmp_path / "deploy" / "internal-services.json").read_text() == '{"edited": true}\n'
    assert "changed by hand" in third.wiring


def test_a_symlinked_honey_folder_is_refused(tmp_path):
    plan = full_plan(tmp_path)
    (tmp_path / ".snare").mkdir()
    elsewhere = tmp_path.parent / (tmp_path.name + "-elsewhere")
    elsewhere.mkdir()
    os.symlink(elsewhere, tmp_path / ".snare" / "honey")
    r = install.install(tmp_path, plan, "node")
    assert list(elsewhere.iterdir()) == []
    assert ".snare/honey is a link" in r.wiring
    assert not (tmp_path / "deploy" / "internal-services.json").exists()


def test_a_decoy_file_at_a_client_loaded_path_or_named_in_source_is_refused_at_install(tmp_path):
    import subprocess
    plan = full_plan(tmp_path)
    plan.trap("mcp-ops").file = ".mcp.json"
    (tmp_path / "server.js").write_text("require('./deploy/internal-services.json')\n")
    subprocess.run(["git", "init", "-q"], cwd=tmp_path, check=True)
    subprocess.run(["git", "add", "server.js"], cwd=tmp_path, check=True)
    r = install.install(tmp_path, plan, "node")
    assert ".mcp.json" in r.refused and not (tmp_path / ".mcp.json").exists()
    assert "deploy/internal-services.json" in r.refused and not (tmp_path / "deploy").exists()


def test_the_ci_env_block_the_beacon_tag_and_the_local_register_note_are_printed(tmp_path):
    plan = full_plan(tmp_path)
    plan.trap("admin-legacy").register = "local"
    r = install.install(tmp_path, plan, "next")
    token = (tmp_path / ".snare" / "honey" / "ci-ci.txt").read_text().strip()
    assert "in .github/workflows/ci.yml, add this job-level env: block" in r.wiring
    assert f"    env:\n      RELEASE_API_URL: https://app.example.com/api/internal/releases\n      RELEASE_API_TOKEN: {token}" in r.wiring
    beacon = plan.trap("beacon").path
    assert f'<script src="https://app.example.com{beacon}" async></script>' in r.wiring
    assert "app/layout.tsx" in r.wiring
    assert "admin-legacy: register = local, so its entry lives in .snare/traps.local.toml" in r.wiring


def test_the_gitleaks_allowlist_names_the_decoy_files(tmp_path):
    plan = full_plan(tmp_path)
    install.install(tmp_path, plan, "node")
    text = (tmp_path / "snare.traps.gitleaks.toml").read_text()
    assert r"'''^deploy/internal\-services\.json$'''" in text and r"'''^config/agents/mcp\.servers\.json$'''" in text
    import tomllib
    assert len(tomllib.loads(text)["allowlist"]["paths"]) == 2


def test_after_rotate_new_values_are_made_the_old_digest_is_kept_and_unedited_decoys_are_rewritten(tmp_path):
    plan = full_plan(tmp_path)
    install.install(tmp_path, plan, "node")
    old = (tmp_path / ".snare" / "honey" / "cb-internal.txt").read_text().strip()
    old_mcp = (tmp_path / "config" / "agents" / "mcp.servers.json").read_text()
    (tmp_path / "config" / "agents" / "mcp.servers.json").write_text(old_mcp.replace("internal-ops", "edited-ops"))
    plan.version = 2
    r = install.install(tmp_path, plan, "node")
    new = (tmp_path / ".snare" / "honey" / "cb-internal.txt").read_text().strip()
    assert new != old and new[6:8] == "02"
    assert json.loads((tmp_path / "deploy" / "internal-services.json").read_text())["internal_api"]["key"] == new
    assert "deploy/internal-services.json" in r.written
    assert "config/agents/mcp.servers.json" in r.refused and "should be:" in r.wiring
    pj = json.loads((tmp_path / "snare-traps" / "snare-traps.plan.json").read_text())
    cb = next(t for t in pj["traps"] if t["id"] == "cb-internal")
    assert cb["token_sha256"] == [hashlib.sha256(new.encode()).hexdigest(), hashlib.sha256(old.encode()).hexdigest()]


def test_a_plan_1_runtime_json_from_an_older_install_is_snares_own_and_is_overwritten(tmp_path):
    plan = planned(tmp_path)
    (tmp_path / "snare-traps").mkdir()
    (tmp_path / "snare-traps" / "snare-traps.plan.json").write_text('{\n  "schema": "snare-traps-plan-1",\n  "app": "notes"\n}\n')
    r = install.install(tmp_path, plan, "node")
    assert "snare-traps/snare-traps.plan.json" in r.written
    assert json.loads((tmp_path / "snare-traps" / "snare-traps.plan.json").read_text())["schema"] == "snare-traps-plan-2"
    (tmp_path / "snare-traps" / "snare-traps.plan.json").write_text('{"schema": "someone-else"}\n')
    assert "snare-traps/snare-traps.plan.json" in install.install(tmp_path, plan, "node").kept


@pytest.mark.parametrize("fw", ["asgi", "python-http"])
def test_python_installs_get_the_same_honey_files(tmp_path, fw):
    plan = full_plan(tmp_path)
    install.install(tmp_path, plan, fw)
    pj = json.loads((tmp_path / "snare-traps.plan.json").read_text())
    assert all(t.get("token_sha256") for t in pj["traps"] if t["type"] in schema.TOKEN_TYPES)
