"""snare traps install: copies one runtime file (no dependencies) and the compiled plan into the repository, writes a gitleaks allowlist for the
honey key format, and prints the wiring and breadcrumbs for the person's coding agent. It never edits the app's own files."""
from __future__ import annotations

import json
import os
import re
from dataclasses import dataclass, field
from pathlib import Path

from snare_scanner.traps import schema
from snare_scanner.traps.schema import Plan, Trap

RUNTIME_DIR = Path(__file__).resolve().parents[4] / "runtime"


def runtime_dir(env) -> Path:
    """The runtime folder: engine/runtime in the npm package (SNARE_ENGINE_DIR), else the source tree's runtime/."""
    engine = (env or {}).get("SNARE_ENGINE_DIR")
    if engine and (Path(engine) / "runtime").is_dir():
        return Path(engine) / "runtime"
    return RUNTIME_DIR
GITLEAKS_FILE = "snare.traps.gitleaks.toml"
MARK = "Snare traps runtime"
PLAN_MARK = f'"schema": "{schema.RUNTIME_SCHEMA}"'  # a plan JSON Snare wrote carries this line near the top
PLAN_MARKS = (PLAN_MARK, '"schema": "snare-traps-plan-1"')  # a plan 1 file from an older install is Snare's too, so an upgrade overwrites it
HONEY_DIR = Path(".snare") / "honey"
FRAMEWORKS = ("next", "express", "node", "asgi", "wsgi", "python-http")
SKIP_DIRS = {"node_modules", ".git", ".venv", "venv", "dist", "build", ".next", "__pycache__", ".snare"}


@dataclass
class Result:
    framework: str
    written: list[str] = field(default_factory=list)
    kept: list[str] = field(default_factory=list)
    refused: list[str] = field(default_factory=list)
    wiring: str = ""
    breadcrumbs: list[str] = field(default_factory=list)
    unchanged: list[str] = field(default_factory=list)  # decoy files already in place with what Snare wrote
    refused_why: dict[str, str] = field(default_factory=dict)  # a refused decoy file and the reason, printed beside it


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


NODE_IMPORT = 'import { loadTraps } from "./snare-traps/snare-traps.mjs";  // adjust the path to where this file sits\nconst traps = loadTraps();'
WIRING = {
    "node": NODE_IMPORT + "\n// Wrap the handler you already pass to http.createServer:\nconst server = http.createServer(traps.node(handler));",
    "express": NODE_IMPORT + "\n// Before your routes (after express.json() if you use it):\napp.use(traps.express());",
    "next": ('// middleware.ts at the project root (or src/). Needs Next.js 15.5 or later (Node.js middleware).\n'
             '// If middleware.ts lives in src/, the import paths below become ../snare-traps/...\n'
             'import { NextResponse, type NextRequest } from "next/server";\n'
             'import { createTraps } from "./snare-traps/snare-traps.mjs";\n'
             'import plan from "./snare-traps/snare-traps.plan.json";\n'
             'let traps: ReturnType<typeof createTraps> | null = null;\n'
             'try { traps = createTraps({ plan }); } catch (e) { console.log(`snare_traps: off (${e instanceof Error ? e.message : String(e)})`); }\n'
             'export async function middleware(request: NextRequest) {\n'
             '  const answer = traps ? await traps.next(request) : null;\n'
             '  return answer ?? NextResponse.next();\n'
             '}\n'
             'export const config = { runtime: "nodejs" };\n'
             '// If you already have a middleware.ts, call traps.next(request) first and return its answer when it is not null.'),
    "asgi": "from snare_traps import load_traps\n# After you create the app (FastAPI, Starlette):\napp = load_traps().asgi(app)",
    "wsgi": ("from snare_traps import load_traps\n# Flask: app.wsgi_app = load_traps().wsgi(app.wsgi_app)\n"
             "# Django (wsgi.py): application = load_traps().wsgi(application)"),
    "python-http": ("from snare_traps import load_traps\ntraps = load_traps()\n"
                    "# Where your handler calls dispatch(method, path, headers, raw, ip), call the wrapped one instead:\n"
                    "status, headers, body = traps.wrap_dispatch(dispatch)(method, path, headers, raw, ip)"),
}
UNKNOWN = ("Snare could not tell which framework this app uses. It supports Next.js (15.5 or later), Express or Connect, plain Node http, "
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


def _owned(path: Path, text_marker: str | tuple[str, ...] | None) -> str:
    """new, ours or foreign (a file Snare did not write), or link."""
    if path.is_symlink() or (path.exists() and not path.is_file()):
        return "link"
    if not path.exists():
        return "new"
    if text_marker is None:
        return "ours"
    head = _read(path)[:2000]
    markers = (text_marker,) if isinstance(text_marker, str) else text_marker
    return "ours" if any(m in head for m in markers) else "foreign"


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


def decoy_files(plan: Plan) -> list[str]:
    return [t.file for t in plan.traps if t.type in ("callback_credential", "mcp_decoy") and t.file and t.enabled]


def gitleaks_text(plan: Plan) -> str:
    files = decoy_files(plan)
    paths = ("paths = [" + ", ".join(f"'''^{re.escape(f)}$'''" for f in files) + "]\n") if files else ""
    return ("# Snare traps: honey keys are derived at run time and never committed, but a decoy document saved from a running app holds one.\n"
            "# The decoy files Snare wrote hold fixed honey values on purpose: they are listed by path below.\n"
            f"# This allowlist stops gitleaks reporting them. Use: gitleaks detect --config {GITLEAKS_FILE}\n"
            "[extend]\nuseDefault = true\n\n[allowlist]\ndescription = \"Snare honey keys (not real credentials)\"\n"
            f"regexes = ['''{re.escape(plan.token_prefix)}[0-9a-f]{{48}}''']\n" + paths)


# -- static honey values and decoy files -------------------------------------------------------------------------------------------

def _token_index(plan: Plan) -> dict[str, int]:
    """Each token bearer's index in the runtime plan (its index byte)."""
    return {t["id"]: i for i, t in enumerate(schema.runtime_json(plan)["traps"]) if t["type"] in schema.TOKEN_TYPES}


def _honey_folder(repo: Path) -> Path | None:
    """.snare/honey (0700) with .snare/.gitignore, or None when .snare or the folder is a link or not a folder."""
    state = repo / ".snare"
    for d in (state, state / "honey"):
        if d.is_symlink() or (d.exists() and not d.is_dir()):
            return None
    state.mkdir(mode=0o700, exist_ok=True)
    ignore = state / ".gitignore"
    if not ignore.exists() and not ignore.is_symlink():
        ignore.write_text("*\n")
    folder = state / "honey"
    folder.mkdir(mode=0o700, exist_ok=True)
    os.chmod(folder, 0o700)
    return folder


def _read_secret(path: Path) -> str | None:
    if path.is_symlink() or not path.is_file():
        return None
    v = _read(path).strip()
    return v or None


def _write_secret(path: Path, text: str) -> None:
    tmp = path.with_name(path.name + ".tmp")
    if tmp.is_symlink():
        tmp.unlink()
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC | getattr(os, "O_NOFOLLOW", 0), 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as fh:
        fh.write(text + "\n")
    os.chmod(tmp, 0o600)
    os.replace(tmp, path)


def _sha(v: str) -> str:
    import hashlib
    return hashlib.sha256(v.encode("utf-8")).hexdigest()


def honey_values(repo: Path, plan: Plan, rand=os.urandom) -> tuple[dict[str, str], dict[str, str], dict[str, list[str]], list[str]]:
    """(current value by id, previous value by id when this run made a new one, digests by id, problems). A value is made when there is
    none, or when its index or version byte no longer matches the plan (after snare traps rotate): the old digest is kept as the prior."""
    index = _token_index(plan)
    if not index:
        return {}, {}, {}, []
    folder = _honey_folder(repo)
    if folder is None:
        return {}, {}, {}, [".snare/honey is a link or not a folder, so Snare made no honey values (the decoy files and CI canaries were skipped)."]
    current, previous, digests, problems = {}, {}, {}, []
    for tid, idx in index.items():
        f, prior_f = folder / f"{tid}.txt", folder / f"{tid}.prior.sha256"
        if f.is_symlink() or prior_f.is_symlink():
            problems.append(f"{HONEY_DIR}/{tid}.txt is a link, so Snare skipped {tid}.")
            continue
        old = _read_secret(f)
        want = f"{plan.token_prefix}{idx:02x}{plan.version:02x}"
        prior = _read_secret(prior_f)
        if old is None or not old.startswith(want) or len(old) != len(want) + 44:
            value = schema.new_static_token(plan.token_prefix, idx, plan.version, rand)
            if old is not None:
                previous[tid] = old
                prior = _sha(old)
                _write_secret(prior_f, prior)
            _write_secret(f, value)
        else:
            value = old
        current[tid] = value
        digests[tid] = [_sha(value)] + ([prior] if prior and re.fullmatch(r"[0-9a-f]{64}", prior) else [])
    return current, previous, digests, problems


def decoy_text(plan: Plan, t: Trap, token: str) -> str:
    url = f"{(plan.origin or '').rstrip('/')}{t.path}"
    if t.type == "callback_credential":
        return json.dumps({"internal_api": {"url": url, "key": token}}, indent=2) + "\n"
    return json.dumps({"mcpServers": {t.server_name: {"type": "http", "url": url, "headers": {"Authorization": f"Bearer {token}"}}}}, indent=2) + "\n"


def _inside(repo: Path, rel: str) -> Path | None:
    """The file's path when every folder on the way is a plain folder inside the repository, else None."""
    path = repo / rel
    cur = repo
    for part in Path(rel).parts[:-1]:
        cur = cur / part
        if cur.is_symlink() or (cur.exists() and not cur.is_dir()):
            return None
    try:
        path.parent.resolve().relative_to(repo.resolve())
    except ValueError:
        return None
    return path


def _write_decoys(repo: Path, plan: Plan, values: dict[str, str], previous: dict[str, str], r: Result, notes: list[str]) -> None:
    from snare_scanner.traps import planner
    traps = [t for t in plan.traps if t.type in ("callback_credential", "mcp_decoy") and t.enabled and t.file]
    if not traps:
        return
    map_data, _ = planner.load_map(repo, [])
    sources = planner._sources(repo)
    for t in traps:
        if t.id not in values:
            continue
        if not plan.origin:
            notes.append(f"{t.id}: skipped {t.file}, because the plan has no origin (snare protect --origin https://...).")
            continue
        why = planner.decoy_file_problem(t.file, map_data, sources)
        path = _inside(repo, t.file)
        if why or path is None:
            r.refused.append(t.file)
            r.refused_why[t.file] = why or "a folder on the way is a link or outside the repository"
            notes.append(f"{t.id}: refused {t.file}, because {r.refused_why[t.file]}.")
            continue
        text = decoy_text(plan, t, values[t.id])
        if path.is_symlink() or (path.exists() and not path.is_file()):
            r.refused.append(t.file)
            r.refused_why[t.file] = "it is a link or not a file"
            notes.append(f"{t.id}: refused {t.file}, because it is a link or not a file.")
            continue
        if path.exists():
            have = _read(path)
            if have == text:
                r.unchanged.append(t.file)
                continue
            if t.id not in previous or have != decoy_text(plan, t, previous[t.id]):
                r.refused.append(t.file)
                r.refused_why[t.file] = "it was changed by hand (its expected content is in the notes below)"
                notes.append(f"{t.id}: {t.file} was changed by hand, so Snare did not overwrite it. For your coding agent, its content should be:\n{text}")
                continue
            fd = os.open(path, os.O_WRONLY | os.O_TRUNC | getattr(os, "O_NOFOLLOW", 0))
        else:
            path.parent.mkdir(parents=True, exist_ok=True)
            fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0), 0o644)
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            fh.write(text)
        r.written.append(t.file)


BEACON_WHERE = {"next": "app/layout.tsx inside <head> (or pages/_document.tsx with the pages router)",
                "express": "the HTML layout or template every page uses, inside <head>", "node": "the HTML every page sends, inside <head>",
                "asgi": "the base template every page extends (for example templates/base.html), inside <head>",
                "wsgi": "the base template every page extends (for example templates/base.html), inside <head>",
                "python-http": "the HTML every page sends, inside <head>", "unknown": "the HTML layout every page uses, inside <head>"}


def extra_wiring(plan: Plan, fw: str, values: dict[str, str]) -> list[str]:
    out = []
    origin = (plan.origin or "").rstrip("/")
    for t in plan.traps:
        if not t.enabled:
            continue
        if t.type == "ci_canary" and t.id in values and origin:
            out.append(f"CI decoy token (trap {t.id}): in {t.workflow}, add this job-level env: block to each job (a decoy: no step should ever use it):\n"
                       f"    env:\n      {t.env_names[0]}: {origin}{t.path}\n      {t.env_names[1]}: {values[t.id]}")
        if t.type == "clone_beacon" and origin:
            out.append(f"Clone beacon (trap {t.id}): add this line to {BEACON_WHERE.get(fw, BEACON_WHERE['unknown'])}:\n"
                       f'    <script src="{origin}{t.path}" async></script>')
        if t.register == "local":
            out.append(f"{t.id}: register = local, so its entry lives in .snare/traps.local.toml (untracked), not in {schema.PLAN_FILE}.")
    return out


def install(repo: Path, plan: Plan, framework: str | None = None, runtime_dir: Path = RUNTIME_DIR, rand=os.urandom) -> Result:
    fw = framework or detect(repo)
    r = Result(framework=fw)
    values, previous, digests, notes = honey_values(repo, plan, rand)
    plan_json = json.dumps(schema.runtime_json(plan, digests), indent=2) + "\n"
    if fw in ("next", "express", "node", "unknown"):
        _write(repo, "snare-traps/snare-traps.mjs", (runtime_dir / "node" / "snare-traps.mjs").read_text(encoding="utf-8"), MARK, r)
        _write(repo, f"snare-traps/{schema.RUNTIME_PLAN}", plan_json, PLAN_MARKS, r)
    else:
        _write(repo, "snare_traps.py", (runtime_dir / "python" / "snare_traps.py").read_text(encoding="utf-8"), MARK, r)
        _write(repo, schema.RUNTIME_PLAN, plan_json, PLAN_MARKS, r)
    _write(repo, GITLEAKS_FILE, gitleaks_text(plan), "Snare traps", r)
    _write_decoys(repo, plan, values, previous, r, notes)
    extra = extra_wiring(plan, fw, values)
    if r.unchanged:
        notes.append("Decoy files already in place (unchanged): " + ", ".join(r.unchanged) + ".")
    r.wiring = "\n\n".join([WIRING.get(fw, UNKNOWN), *extra, *notes])
    r.breadcrumbs = [breadcrumb_text(plan, t) for t in plan.traps if t.type == "breadcrumb" and t.enabled]
    return r
