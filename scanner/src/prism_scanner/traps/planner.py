"""Plans traps from the app's own route inventory: its API prefix, its main resource noun and its field names. No network, no model."""
from __future__ import annotations

import re
from collections import Counter
from pathlib import Path

from prism_scanner.exploit_files import destructive
from prism_scanner.traps.schema import Plan, Trap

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


def plan(routes, *, app: str, prior: Plan | None = None, today: str) -> tuple[Plan, list[str]]:
    if prior is not None:
        problems = []
        for t in prior.traps:
            hit = _clash(t.path, routes) if t.path else None
            if hit is not None:
                problems.append(f"{t.id}: {t.path} is now a real route ({hit.method} {hit.path}). Edit or remove this trap in prism.traps.toml.")
        return prior, problems
    p, noun = api_prefix(routes), main_noun(routes)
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
    return Plan(app=app, created=today, rotated=today, sign_in=sign_in_route(routes), traps=kept), problems
