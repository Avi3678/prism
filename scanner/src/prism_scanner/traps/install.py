"""prism traps install: copies one runtime file (no dependencies) and the compiled plan into the repository, writes a gitleaks allowlist for the
honey key format, and prints the wiring and breadcrumbs for the person's coding agent. It never edits the app's own files."""
from __future__ import annotations

import json
import os
import re
from dataclasses import dataclass, field
from pathlib import Path

from prism_scanner.traps import schema
from prism_scanner.traps.schema import Plan, Trap

RUNTIME_DIR = Path(__file__).resolve().parents[4] / "runtime"


def runtime_dir(env) -> Path:
    """The runtime folder: engine/runtime in the npm package (PRISM_ENGINE_DIR), else the source tree's runtime/."""
    engine = (env or {}).get("PRISM_ENGINE_DIR")
    if engine and (Path(engine) / "runtime").is_dir():
        return Path(engine) / "runtime"
    return RUNTIME_DIR
GITLEAKS_FILE = "prism.traps.gitleaks.toml"
MARK = "Prism traps runtime"
PLAN_MARK = f'"schema": "{schema.RUNTIME_SCHEMA}"'  # a plan JSON Prism wrote carries this line near the top
FRAMEWORKS = ("next", "express", "node", "asgi", "wsgi", "python-http")
SKIP_DIRS = {"node_modules", ".git", ".venv", "venv", "dist", "build", ".next", "__pycache__", ".prism"}


@dataclass
class Result:
    framework: str
    written: list[str] = field(default_factory=list)
    kept: list[str] = field(default_factory=list)
    refused: list[str] = field(default_factory=list)
    wiring: str = ""
    breadcrumbs: list[str] = field(default_factory=list)


def _sources(repo: Path, suffixes: tuple[str, ...], limit: int = 400):
    n = 0
    for dirpath, dirnames, filenames in os.walk(repo):
        dirnames[:] = [d for d in dirnames if d not in SKIP_DIRS and not d.startswith(".")]
        if Path(dirpath).relative_to(repo).parts.__len__() > 3:
            dirnames[:] = []
        for f in filenames:
            if f.endswith(suffixes):
                n += 1
                if n > limit:
                    return
                yield Path(dirpath) / f


def _read(path: Path) -> str:
    try:
        return path.read_text(encoding="utf-8", errors="replace")[:200_000] if path.is_file() and not path.is_symlink() else ""
    except OSError:
        return ""


def _python_kind(repo: Path) -> str | None:
    py_deps = " ".join(_read(repo / n).lower() for n in ("requirements.txt", "pyproject.toml", "Pipfile", "setup.py"))
    if re.search(r"\b(fastapi|starlette|quart|litestar)\b", py_deps):
        return "asgi"
    if re.search(r"\b(flask|django|bottle|falcon|pyramid)\b", py_deps):
        return "wsgi"
    return None


def detect(repo: Path) -> str:
    pkg = repo / "package.json"
    has_pkg = pkg.is_file()
    if has_pkg and not pkg.is_symlink():
        try:
            data = json.loads(_read(pkg) or "{}")
        except ValueError:
            data = {}
        deps = {**(data.get("dependencies") or {}), **(data.get("devDependencies") or {})}
        if "next" in deps:
            return "next"
        if "express" in deps or "connect" in deps:
            return "express"
        # A package.json with no server dependency may be tooling beside a Python app.
        py = _python_kind(repo)
        if py:
            return py
        return "node"
    if any("createServer" in _read(p) for p in _sources(repo, (".mjs", ".js", ".cjs", ".ts"))):
        return "node"
    py = _python_kind(repo)
    if py:
        return py
    if any("BaseHTTPRequestHandler" in _read(p) for p in _sources(repo, (".py",))):
        return "python-http"
    return "unknown"


NODE_IMPORT = 'import { loadTraps } from "./prism-traps/prism-traps.mjs";  // adjust the path to where this file sits\nconst traps = loadTraps();'
WIRING = {
    "node": NODE_IMPORT + "\n// Wrap the handler you already pass to http.createServer:\nconst server = http.createServer(traps.node(handler));",
    "express": NODE_IMPORT + "\n// Before your routes (after express.json() if you use it):\napp.use(traps.express());",
    "next": ('// middleware.ts at the project root (or src/). Needs Next.js 15.5 or later (Node.js middleware).\n'
             '// If middleware.ts lives in src/, the import paths below become ../prism-traps/...\n'
             'import { NextResponse, type NextRequest } from "next/server";\n'
             'import { createTraps } from "./prism-traps/prism-traps.mjs";\n'
             'import plan from "./prism-traps/prism-traps.plan.json";\n'
             'let traps: ReturnType<typeof createTraps> | null = null;\n'
             'try { traps = createTraps({ plan }); } catch (e) { console.log(`prism_traps: off (${e instanceof Error ? e.message : String(e)})`); }\n'
             'export async function middleware(request: NextRequest) {\n'
             '  const answer = traps ? await traps.next(request) : null;\n'
             '  return answer ?? NextResponse.next();\n'
             '}\n'
             'export const config = { runtime: "nodejs" };\n'
             '// If you already have a middleware.ts, call traps.next(request) first and return its answer when it is not null.'),
    "asgi": "from prism_traps import load_traps\n# After you create the app (FastAPI, Starlette):\napp = load_traps().asgi(app)",
    "wsgi": ("from prism_traps import load_traps\n# Flask: app.wsgi_app = load_traps().wsgi(app.wsgi_app)\n"
             "# Django (wsgi.py): application = load_traps().wsgi(application)"),
    "python-http": ("from prism_traps import load_traps\ntraps = load_traps()\n"
                    "# Where your handler calls dispatch(method, path, headers, raw, ip), call the wrapped one instead:\n"
                    "status, headers, body = traps.wrap_dispatch(dispatch)(method, path, headers, raw, ip)"),
}
UNKNOWN = ("Prism could not tell which framework this app uses. It supports Next.js (15.5 or later), Express or Connect, plain Node http, "
           "ASGI (FastAPI, Starlette), WSGI (Flask, Django) and Python's http.server. Pass --framework <one of: "
           + ", ".join(FRAMEWORKS) + ">. The plain Node wrapper:\n" + WIRING["node"])
LABEL = {"decoy_document": "internal config", "rabbit_hole": "export archive", "ai_checkpoint": "reconcile endpoint", "decoy_route": "internal"}


def breadcrumb_text(plan: Plan, trap: Trap) -> str:
    target = plan.trap(trap.target)
    path = target.path if target else ""
    label = "deploy settings" if target and target.format == "env" else LABEL.get(target.type if target else "", "internal")
    if trap.where == "html_comment":
        return f"{trap.id}: in the HTML of your main page, add: <!-- {label}: {path} -->"
    if trap.where == "robots":
        return f"{trap.id}: in robots.txt, add: Disallow: {path}"
    name = re.sub(r"[^A-Z0-9]+", "_", label.upper()).strip("_")
    return f"{trap.id}: in a script your pages load, add: const OPS_{name}_URL = \"{path}\"; (leave it unused: never call it from your app)"


def _owned(path: Path, text_marker: str | None) -> str:
    """new, ours or foreign (a file Prism did not write), or link."""
    if path.is_symlink() or (path.exists() and not path.is_file()):
        return "link"
    if not path.exists():
        return "new"
    if text_marker is None:
        return "ours"
    return "ours" if text_marker in _read(path)[:2000] else "foreign"


def _write(repo: Path, rel: str, text: str, marker: str | None, r: Result) -> None:
    path = repo / rel
    if path.parent.is_symlink():
        r.refused.append(rel)
        return
    state = _owned(path, marker)
    if state == "link":
        r.refused.append(rel)
        return
    if state == "foreign":
        r.kept.append(rel)
        return
    path.parent.mkdir(parents=True, exist_ok=True)
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC | getattr(os, "O_NOFOLLOW", 0), 0o644)
    with os.fdopen(fd, "w", encoding="utf-8") as fh:
        fh.write(text)
    r.written.append(rel)


def gitleaks_text(plan: Plan) -> str:
    return ("# Prism traps: honey keys are derived at run time and never committed, but a decoy document saved from a running app holds one.\n"
            f"# This allowlist stops gitleaks reporting them. Use: gitleaks detect --config {GITLEAKS_FILE}\n"
            "[extend]\nuseDefault = true\n\n[allowlist]\ndescription = \"Prism honey keys (not real credentials)\"\n"
            f"regexes = ['''{re.escape(plan.token_prefix)}[0-9a-f]{{48}}''']\n")


def install(repo: Path, plan: Plan, framework: str | None = None, runtime_dir: Path = RUNTIME_DIR) -> Result:
    fw = framework or detect(repo)
    r = Result(framework=fw)
    plan_json = json.dumps(schema.runtime_json(plan), indent=2) + "\n"
    if fw in ("next", "express", "node", "unknown"):
        _write(repo, "prism-traps/prism-traps.mjs", (runtime_dir / "node" / "prism-traps.mjs").read_text(encoding="utf-8"), MARK, r)
        _write(repo, f"prism-traps/{schema.RUNTIME_PLAN}", plan_json, PLAN_MARK, r)
    else:
        _write(repo, "prism_traps.py", (runtime_dir / "python" / "prism_traps.py").read_text(encoding="utf-8"), MARK, r)
        _write(repo, schema.RUNTIME_PLAN, plan_json, PLAN_MARK, r)
    _write(repo, GITLEAKS_FILE, gitleaks_text(plan), "Prism traps", r)
    r.wiring = WIRING.get(fw, UNKNOWN)
    r.breadcrumbs = [breadcrumb_text(plan, t) for t in plan.traps if t.type == "breadcrumb" and t.enabled]
    return r
