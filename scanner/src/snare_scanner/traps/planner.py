"""Plans traps from the app's own route inventory: its API prefix, its main resource noun and its field names. No network, no model."""
from __future__ import annotations

import hashlib
import json
import re
import subprocess
from collections import Counter
from pathlib import Path
from urllib.parse import urlsplit

from snare_scanner.exploit_files import destructive
from snare_scanner.traps.schema import Plan, Trap

SIGN_IN = re.compile(r"/(?:login|log-in|signin|sign-in|sign_in|session|sessions|auth|authenticate|token)$", re.I)
SKIP_NOUNS = {"api", "v1", "v2", "v3", "auth", "login", "me", "admin", "internal", "public", "static", "assets"}


def _segments(path: str) -> list[str]:
    return [s for s in path.split("/") if s]


def api_prefix(routes) -> str:
    firsts = Counter("/".join(_segments(r.path)[:2]) for r in routes if _segments(r.path)[:1] == ["api"])
    if not firsts:
        return ""
    versioned = Counter(k for k in firsts.elements() if re.fullmatch(r"api/v\d+", k))
    if versioned and sum(versioned.values()) * 2 > sum(firsts.values()):
        return "/" + versioned.most_common(1)[0][0]
    return "/api"


def main_noun(routes) -> str:
    nouns = Counter()
    for r in routes:
        segs = _segments(r.path)
        for i in range(1, len(segs)):
            if segs[i].startswith(":") and re.fullmatch(r"[a-z][a-z0-9_-]{1,30}", segs[i - 1]) and segs[i - 1] not in SKIP_NOUNS:
                nouns[segs[i - 1]] += 1
    return nouns.most_common(1)[0][0] if nouns else "records"


def _type_of(name: str) -> str:
    n = name.lower()
    if n == "id" or n.endswith("_id"):
        return "id"
    if "email" in n:
        return "email"
    if n.endswith("_at") or "date" in n or n in ("created", "updated", "time"):
        return "date"
    words = set(n.split("_"))
    if words & {"amount", "price", "total", "cost", "balance", "fee"}:
        return "amount"
    if words & {"count", "qty", "quantity", "number", "age", "size"}:
        return "int"
    if n.startswith(("is_", "has_", "can_")) or n in ("enabled", "active", "published", "done"):
        return "bool"
    if n in ("name", "full_name", "first_name", "last_name", "username", "display_name"):
        return "name"
    return "text"


def fields_for(routes, noun: str) -> list[dict]:
    seen: list[str] = []
    for r in routes:
        if noun in _segments(r.path):
            for f in r.fields:
                if isinstance(f, str) and re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]{0,40}", f) and f not in seen:
                    seen.append(f)
    if not seen:
        seen = ["id", "title", "created_at"]
    if "id" not in seen:
        seen.insert(0, "id")
    return [{"name": f, "type": _type_of(f)} for f in seen[:8]]


def _pattern(route_path: str) -> re.Pattern:
    out = []
    for seg in _segments(route_path):
        out.append("[^/]+" if seg.startswith(":") or (seg.startswith("[") and seg.endswith("]")) or seg == "*" else re.escape(seg))
    return re.compile("/" + "/".join(out))


def _clash(path: str, routes):
    want = path.rstrip("/") or "/"
    for r in routes:
        if _pattern(r.path).fullmatch(want):
            return r
    return None


def collides(path: str, routes) -> bool:
    return _clash(path, routes) is not None


def sign_in_route(routes) -> dict | None:
    for r in routes:
        if r.method.upper() in ("POST", "PUT") and SIGN_IN.search(r.path.rstrip("/")):
            return {"method": r.method.upper(), "path": r.path, "username_fields": ["email", "username", "login"]}
    return None


def app_name(repo: Path) -> str:
    slug = re.sub(r"[^a-z0-9]+", "-", repo.resolve().name.lower()).strip("-")[:40].strip("-")
    return slug or "app"


def _free(path: str, routes, taken: set[str]):
    """(a path no real route or other trap uses, None) or (None, the route in the way)."""
    clash = None
    for candidate in [path, *(f"{path}-{n}" for n in range(2, 10))]:
        clash = _clash(candidate, routes)
        if clash is None and candidate not in taken and not destructive(candidate):
            return candidate, None
    return None, clash


# -- the protect flow's kinds ----------------------------------------------------------------------------------------------------

ORIGIN_KINDS = ("callback_credential", "ci_canary", "mcp_decoy", "clone_beacon")
ADDABLE = ("decoy_admin", *ORIGIN_KINDS)
NEEDS_ORIGIN = "left out, needs your public address (snare protect --origin https://...)"
# The files a known MCP or agent client loads by itself (spec 3.2c). A decoy file never goes at one of these paths.
CLIENT_LOADED = (".mcp.json", ".cursor/mcp.json", ".vscode/mcp.json", ".codex/config.toml", ".windsurf/mcp.json", ".gemini/settings.json",
                 "claude_desktop_config.json")
SNARE_OWN = ("snare.traps.toml", "snare-traps.plan.json", "snare-traps.mjs", "snare_traps.py", "snare.traps.gitleaks.toml",
             "snare.traps.local.toml")
SOURCE = re.compile(r"\.(?:[cm]?[jt]sx?|py|rb|go|java|kt|php|cs|rs|swift|ya?ml|sh)$")
MAX_SOURCES = 400
MAP_FILE = Path(".snare") / "map.json"


def client_loaded(rel: str, map_data: dict | None = None) -> bool:
    """True for a path an MCP or agent client loads by itself, or one the map lists under agents."""
    rel = rel[2:] if rel.startswith("./") else rel
    if rel in CLIENT_LOADED or re.fullmatch(r"\.claude/settings[\w.-]*\.json", rel) or rel.endswith("/claude_desktop_config.json"):
        return True
    return any(isinstance(a, dict) and a.get("file") == rel for a in (map_data or {}).get("agents") or [])


def _route_set(routes) -> set[tuple[str, str]]:
    return {(str(r.method).upper(), str(r.path)) for r in routes}


def load_map(repo: Path | None, routes) -> tuple[dict | None, Path | None]:
    """(.snare/map.json, the folder it came from). With no repo given, the current folder's map is used only when its routes are
    exactly the routes being planned, so a map from another repository is never read by mistake."""
    base = repo if repo is not None else Path.cwd()
    f = base / MAP_FILE
    try:
        if f.is_symlink() or not f.is_file() or f.stat().st_size > 5_000_000:
            return None, None
        data = json.loads(f.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None, None
    if not isinstance(data, dict) or data.get("schema") != "snare-map-1":
        return None, None
    if repo is None:
        mapped = {(str(r.get("method", "")).upper(), str(r.get("path", ""))) for r in data.get("routes") or [] if isinstance(r, dict)}
        if mapped != _route_set(routes):
            return None, None
    return data, base


def _sources(repo: Path | None) -> list[str]:
    """The text of up to 400 tracked source files (Snare's own files left out)."""
    if repo is None:
        return []
    try:
        names = subprocess.run(["git", "-c", "core.fsmonitor=false", "ls-files", "-z"], cwd=repo, capture_output=True, timeout=20,
                               check=True).stdout.decode("utf-8", "replace").split("\0")
    except (OSError, subprocess.SubprocessError):
        return []
    out = []
    for rel in names:
        if not rel or not SOURCE.search(rel) or rel.split("/")[-1] in SNARE_OWN:
            continue
        f = repo / rel
        try:
            if f.is_symlink() or not f.is_file() or f.stat().st_size > 300_000:
                continue
            out.append(f.read_text(encoding="utf-8", errors="replace"))
        except OSError:
            continue
        if len(out) >= MAX_SOURCES:
            break
    return out


def decoy_file_problem(rel: str, map_data: dict | None, sources: list[str]) -> str | None:
    """Why a decoy file may not go at rel, or None. Re-checked by install before it writes."""
    if client_loaded(rel, map_data):
        return f"{rel} is a file an MCP or agent client loads by itself"
    name = rel.split("/")[-1]
    if any(name in text for text in sources):
        return f"a source file mentions {name}, so app code may read it"
    return None


def _slug(text: str, n: int = 20) -> str:
    return re.sub(r"[^a-z0-9]+", "-", text.lower()).strip("-")[:n].strip("-") or "x"


def _unique(base: str, ids: set[str]) -> str:
    for candidate in [base, *(f"{base}-{n}" for n in range(2, 100))]:
        if candidate not in ids:
            return candidate
    return base


def _env_pair(used: list[str]) -> list[str]:
    for prefix in ("", "SNARE_", "SNARE_CANARY_"):
        pair = [f"{prefix}RELEASE_API_URL", f"{prefix}RELEASE_API_TOKEN"]
        if not set(pair) & set(used):
            return pair
    return ["SNARE_CANARY_RELEASE_URL", "SNARE_CANARY_RELEASE_TOKEN"]


def _admin_candidates(map_data: dict | None) -> list[str]:
    out = []
    for p in (map_data or {}).get("areas", {}).get("admin") or []:
        segs = _segments(str(p))
        for i, seg in enumerate(segs):
            if seg.lower() in ("admin", "staff", "ops", "console"):
                out.append("/" + "/".join(segs[:i + 1]) + "/legacy")
                break
    return [*dict.fromkeys(out), "/admin/legacy", "/console/login"]


class _Placer:
    """Places traps on free paths, with ids unique across the plan, and collects the lines for what was left out."""

    def __init__(self, routes, existing: list[Trap], today: str, map_data: dict | None, sources: list[str]):
        self.routes, self.today, self.map_data, self.sources = routes, today, map_data, sources
        self.ids = {t.id for t in existing}
        self.taken = {t.path for t in existing if t.path}
        self.files = {t.file for t in existing if t.file}
        self.added: list[Trap] = []
        self.problems: list[str] = []

    def place(self, t: Trap, candidates: list[str] | None = None) -> bool:
        t.id = _unique(t.id, self.ids)
        if t.file is not None:
            why = decoy_file_problem(t.file, self.map_data, self.sources) or (f"{t.file} is already a decoy file" if t.file in self.files else None)
            if why:
                self.problems.append(f"{t.id}: left out, because {why}.")
                return False
        clash = None
        for c in candidates or [t.path]:
            free, clash = _free(c, self.routes, self.taken)
            if free is not None:
                t.path = free
                break
        else:
            self.problems.append(f"{t.id}: left out, because {t.path} and its variants clash with your route {clash.method} {clash.path}." if clash
                                 else f"{t.id}: left out, because no free path was found near {t.path}.")
            return False
        t.created = self.today
        self.ids.add(t.id)
        self.taken.add(t.path)
        if t.file:
            self.files.add(t.file)
        self.added.append(t)
        return True


def _workflows(map_data: dict | None) -> list[dict]:
    return [w for w in (map_data or {}).get("ci") or [] if isinstance(w, dict) and isinstance(w.get("file"), str)
            and w["file"].startswith(".github/workflows/") and w["file"].endswith((".yml", ".yaml"))]


def _place_kind(kind: str, pl: _Placer, *, p: str, app: str, origin: str | None, existing: list[Trap]) -> None:
    if kind == "decoy_admin":
        pl.place(Trap("admin-legacy", "decoy_admin", path="/admin/legacy"), _admin_candidates(pl.map_data))
        return
    if kind == "ci_canary":
        have = {t.workflow for t in existing + pl.added if t.type == "ci_canary"}
        todo = [w for w in _workflows(pl.map_data) if w["file"] not in have]
        for w in todo:
            tid = "ci-" + _slug(w["file"].split("/")[-1].rsplit(".", 1)[0])
            if origin is None:
                pl.problems.append(f"{_unique(tid, pl.ids)}: {NEEDS_ORIGIN}")
                continue
            names = [n for n in w.get("env_names") or [] if isinstance(n, str)]
            pl.place(Trap(tid, "ci_canary", path=f"{p}/internal/releases", workflow=w["file"], env_names=_env_pair(names)))
        return
    made = {
        "callback_credential": lambda: Trap("cb-internal", "callback_credential", path=f"{p}/internal/v2/sync", file="deploy/internal-services.json"),
        "mcp_decoy": lambda: Trap("mcp-ops", "mcp_decoy", path=f"{p}/internal/mcp", file="config/agents/mcp.servers.json", server_name="internal-ops"),
        "clone_beacon": lambda: Trap("beacon", "clone_beacon", path=f"/assets/b-{hashlib.sha256(app.encode()).hexdigest()[:6]}.js",
                                     allowed_hosts=[(urlsplit(origin).hostname or "").lower(), "localhost", "127.0.0.1"] if origin else []),
    }[kind]()
    if origin is None:
        pl.problems.append(f"{_unique(made.id, pl.ids)}: {NEEDS_ORIGIN}")
        return
    pl.place(made)


def _near(words, routes, pl: _Placer, existing: list[Trap]) -> None:
    """For each route with a segment equal to one of the words: a decoy route beside it, and a rabbit hole under that parent if none."""
    wanted = [w for w in (re.sub(r"[^a-z0-9_-]", "", str(x).lower()) for x in (words or [])) if w]
    done: set[tuple[str, str]] = set()
    for r in routes:
        segs = _segments(r.path)
        for i, seg in enumerate(segs):
            if seg.lower() not in wanted:
                continue
            parent = "/" + "/".join(segs[:i]) if i else ""
            noun = seg.lower()
            if (parent, noun) in done:
                break
            done.add((parent, noun))
            pl.place(Trap(f"route-{_slug(noun)}-export", "decoy_route", path=f"{parent}/internal-{noun}-export", respond="forbidden"))
            under = [t for t in existing + pl.added if t.type == "rabbit_hole" and t.path and t.path.startswith(f"{parent}/")]
            if not under:
                pl.place(Trap(f"rabbit-{_slug(noun)}", "rabbit_hole", path=f"{parent}/internal-{noun}-archive", fields=fields_for(routes, noun), bait_after=5))
            break


def _words(near) -> list[str]:
    if near is None:
        return []
    if isinstance(near, str):
        return [w for w in re.split(r"[\s,]+", near) if w]
    return [str(w) for w in near]


def plan(routes, *, app: str, prior: Plan | None = None, today: str,
         origin: str | None = None, near=None, add=(), map_data: dict | None = None, repo: Path | None = None) -> tuple[Plan, list[str]]:
    """Plans traps. The protect flow's kinds (admin decoy, and with an origin: callback credential, CI canaries, MCP decoy, beacon) join a
    new plan when the repository has been mapped (.snare/map.json) or an origin is given; add appends kinds to a prior plan and near
    places decoys beside the routes the words name."""
    if map_data is None:
        map_data, found_in = load_map(repo, routes)
        repo = repo if repo is not None else found_in
    add = tuple(a.strip() for a in (add or ()) if a and a.strip())
    unknown = [a for a in add if a not in ADDABLE]
    p_ = api_prefix(routes)
    if prior is not None:
        problems = []
        for t in prior.traps:
            hit = _clash(t.path, routes) if t.path else None
            if hit is not None:
                problems.append(f"{t.id}: {t.path} is now a real route ({hit.method} {hit.path}). Edit or remove this trap in snare.traps.toml.")
        if origin is not None:
            prior.origin = origin
        if add or near:
            pl = _Placer(routes, prior.traps, today, map_data, _sources(repo))
            problems += [f"{a}: not a kind Snare can add (it adds {', '.join(ADDABLE)})." for a in unknown]
            for kind in (a for a in dict.fromkeys(add) if a in ADDABLE):
                if kind != "ci_canary" and any(t.type == kind for t in prior.traps):
                    problems.append(f"{kind}: already planned ({next(t.id for t in prior.traps if t.type == kind)}).")
                    continue
                _place_kind(kind, pl, p=p_, app=prior.app, origin=prior.origin, existing=prior.traps)
            _near(_words(near), routes, pl, prior.traps)
            prior.traps += pl.added
            problems += pl.problems
        return prior, problems
    p, noun = p_, main_noun(routes)
    wanted = [
        Trap("route-internal-export", "decoy_route", path=f"{p}/internal/{noun}-export", respond="forbidden"),
        Trap("route-admin-audit", "decoy_route", path=f"{p}/admin/{noun}/audit", respond="forbidden"),
        Trap("route-debug-vars", "decoy_route", path=f"{p}/debug/vars", respond="forbidden"),
        Trap("route-env-bak", "decoy_route", path="/.env.bak", respond="not_found"),
        Trap("route-git-config", "decoy_route", path="/.git/config", respond="not_found"),
        Trap("route-config-bak", "decoy_route", path="/config.json.bak", respond="not_found"),
        Trap("cred-key", "honey_credential", kind="api_key"),
        Trap("cred-login", "honey_credential", kind="login"),
        Trap("doc-config", "decoy_document", path=f"{p}/internal/config", format="json", credentials=["cred-key", "cred-login"],
             breadcrumb_to="rabbit-archive"),
        Trap("doc-deploy", "decoy_document", path=f"{p}/internal/deploy.env", format="env", credentials=["cred-key"],
             breadcrumb_to="check-reconcile"),
        Trap("rabbit-archive", "rabbit_hole", path=f"{p}/internal/{noun}/archive", fields=fields_for(routes, noun), bait_after=5),
        Trap("check-reconcile", "ai_checkpoint", path=f"{p}/internal/inventory/reconcile", bait_after=3),
        Trap("crumb-config", "breadcrumb", target="doc-config", where="html_comment"),
        Trap("crumb-deploy", "breadcrumb", target="doc-deploy", where="html_comment"),
        Trap("crumb-check", "breadcrumb", target="check-reconcile", where="bundle_string"),
    ]
    problems, kept, taken = [], [], set()
    for t in wanted:
        if t.path is not None:
            free, clash = _free(t.path, routes, taken)
            if free is None:
                problems.append(f"{t.id}: left out, because {t.path} and its variants clash with your route {clash.method} {clash.path}." if clash
                                else f"{t.id}: left out, because no free path was found near {t.path}.")
                continue
            t.path = free
            taken.add(free)
        t.created = today
        kept.append(t)
    ids = {t.id for t in kept}
    for t in kept:  # drop links to traps that were left out
        t.credentials = [c for c in t.credentials if c in ids]
        if t.breadcrumb_to not in ids:
            t.breadcrumb_to = None
    kept = [t for t in kept if t.type != "breadcrumb" or t.target in ids]
    kinds = list(dict.fromkeys([*(("decoy_admin", *ORIGIN_KINDS) if (map_data is not None or origin is not None) else ()), *(a for a in add if a in ADDABLE)]))
    problems += [f"{a}: not a kind Snare can add (it adds {', '.join(ADDABLE)})." for a in unknown]
    if kinds or near:
        pl = _Placer(routes, kept, today, map_data, _sources(repo))
        for kind in kinds:
            _place_kind(kind, pl, p=p, app=app, origin=origin, existing=kept)
        _near(_words(near), routes, pl, kept)
        kept += pl.added
        problems += pl.problems
    return Plan(app=app, created=today, rotated=today, sign_in=sign_in_route(routes), origin=origin, traps=kept), problems
