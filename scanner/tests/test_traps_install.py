import io
import json
from pathlib import Path

from prism_scanner import local
from prism_scanner.matrix import Route
from prism_scanner.traps import install, planner, schema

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
    assert sorted(r.written) == ["prism-traps/prism-traps.mjs", "prism-traps/prism-traps.plan.json", "prism.traps.gitleaks.toml"]
    assert (tmp_path / "prism-traps/prism-traps.mjs").read_text() == (install.RUNTIME_DIR / "node/prism-traps.mjs").read_text()
    assert json.loads((tmp_path / "prism-traps/prism-traps.plan.json").read_text()) == schema.runtime_json(plan)
    assert "traps.node(" in r.wiring and "loadTraps" in r.wiring
    assert (tmp_path / "server.mjs").read_text() == before
    gl = (tmp_path / "prism.traps.gitleaks.toml").read_text()
    assert "key_[0-9a-f]{48}" in gl and "useDefault = true" in gl


def test_python_install_writes_the_module_beside_the_plan(tmp_path):
    (tmp_path / "lib.py").write_text("from http.server import BaseHTTPRequestHandler\n")
    r = install.install(tmp_path, planned(tmp_path))
    assert r.framework == "python-http"
    assert {"prism_traps.py", "prism-traps.plan.json"} <= set(r.written)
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


def test_a_file_that_is_not_prisms_is_kept_and_a_link_is_refused(tmp_path):
    (tmp_path / "server.mjs").write_text("http.createServer(h)")
    plan = planned(tmp_path)
    (tmp_path / "prism-traps").mkdir()
    (tmp_path / "prism-traps/prism-traps.mjs").write_text("// my own file\n")
    r = install.install(tmp_path, plan)
    assert r.kept == ["prism-traps/prism-traps.mjs"]
    assert (tmp_path / "prism-traps/prism-traps.mjs").read_text() == "// my own file\n"
    (tmp_path / "prism-traps/prism-traps.plan.json").unlink()
    (tmp_path / "prism-traps/prism-traps.plan.json").symlink_to(tmp_path / "server.mjs")
    r = install.install(tmp_path, plan)
    assert "prism-traps/prism-traps.plan.json" in r.refused
    assert (tmp_path / "server.mjs").read_text() == "http.createServer(h)"


def test_cli_install_needs_a_plan_and_prints_the_secret_hint_but_never_a_secret(tmp_path):
    out, err = io.StringIO(), io.StringIO()
    assert local.main(["traps", "install", "--dir", str(tmp_path)], env={}, out=out, err=err) == 2
    assert "prism traps plan" in err.getvalue()
    (tmp_path / "server.mjs").write_text("http.createServer(h)")
    planned(tmp_path)
    out, err = io.StringIO(), io.StringIO()
    assert local.main(["traps", "install", "--dir", str(tmp_path)], env={}, out=out, err=err) == 0
    text = out.getvalue()
    assert "openssl rand -hex 32" in text and "PRISM_TRAPS_SECRET" in text
    assert "Prism never edits your app's own files" in text

def test_a_plan_json_prism_did_not_write_is_never_overwritten(tmp_path):
    (tmp_path / "server.mjs").write_text("http.createServer(h)")
    plan = planned(tmp_path)
    for rel in ("prism-traps/prism-traps.plan.json", "prism-traps.plan.json"):
        mine = tmp_path / rel
        mine.parent.mkdir(exist_ok=True)
        mine.write_text('{"name": "my own config"}\n')
    r = install.install(tmp_path, plan, "express")
    assert "prism-traps/prism-traps.plan.json" in r.kept
    assert (tmp_path / "prism-traps/prism-traps.plan.json").read_text() == '{"name": "my own config"}\n'
    out, err = io.StringIO(), io.StringIO()
    assert local.main(["traps", "install", "--framework", "asgi", "--dir", str(tmp_path)], env={}, out=out, err=err) == 1
    assert "Kept: prism-traps.plan.json is not Prism's file" in out.getvalue()
    assert (tmp_path / "prism-traps.plan.json").read_text() == '{"name": "my own config"}\n'
    # Prism's own earlier plan is replaced as before
    (tmp_path / "prism-traps/prism-traps.plan.json").unlink()
    install.install(tmp_path, plan, "express")
    assert install.install(tmp_path, plan, "express").written.count("prism-traps/prism-traps.plan.json") == 1


def test_runtime_dir_follows_prism_engine_dir(tmp_path):
    eng = tmp_path / "engine"
    (eng / "runtime/node").mkdir(parents=True)
    (eng / "runtime/node/prism-traps.mjs").write_text("// Prism traps runtime (package copy)\n")
    assert install.runtime_dir({"PRISM_ENGINE_DIR": str(eng)}) == eng / "runtime"
    assert install.runtime_dir({"PRISM_ENGINE_DIR": str(tmp_path / "nope")}) == install.RUNTIME_DIR
    assert install.runtime_dir({}) == install.RUNTIME_DIR
    repo = tmp_path / "app"
    repo.mkdir()
    (repo / "server.mjs").write_text("http.createServer(h)")
    plan = planned(repo)
    install.install(repo, plan, runtime_dir=install.runtime_dir({"PRISM_ENGINE_DIR": str(eng)}))
    assert (repo / "prism-traps/prism-traps.mjs").read_text() == "// Prism traps runtime (package copy)\n"
    out, err = io.StringIO(), io.StringIO()
    assert local.main(["traps", "install", "--dir", str(repo), "--framework", "node"], env={"PRISM_ENGINE_DIR": str(eng)}, out=out, err=err) == 0



def test_next_snippet_is_strict_typescript_safe(tmp_path):
    # No tsc is available offline in this repo, so this asserts the typed declaration and the guard that strict mode needs.
    w = install.install(tmp_path, planned(tmp_path), framework="next").wiring
    assert "let traps: ReturnType<typeof createTraps> | null = null;" in w
    assert "e instanceof Error ? e.message : String(e)" in w and "e.message}" not in w
    assert "../prism-traps/" in w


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
    (tmp_path / "prism-traps").symlink_to(elsewhere, target_is_directory=True)
    r = install.install(tmp_path, plan)
    assert "prism-traps/prism-traps.mjs" in r.refused and "prism-traps/prism-traps.plan.json" in r.refused
    assert list(elsewhere.iterdir()) == []
