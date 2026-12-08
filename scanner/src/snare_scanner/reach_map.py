"""What a change reaches: the files that import it, the pages and API routes they serve, the tables and paid APIs they use."""
from __future__ import annotations

import json
import re
from collections import defaultdict, deque
from pathlib import Path
from typing import Literal

from pydantic import BaseModel

from snare_scanner.pr import read_small

SRC_EXT = (".ts", ".tsx", ".js", ".jsx", ".mjs", ".cjs")
SKIP_DIRS = {"node_modules", ".next", "dist", "build", ".git", "coverage", ".vercel"}
MAX_FILES = 5000
MAX_READ = 512_000
IMPORT = re.compile(r"""(?:import\s[^'"]*?from\s*|import\s*\(\s*|require\s*\(\s*|export\s[^'"]*?from\s*)['"]([^'"]+)['"]""")
TABLE_USE = re.compile(r"""\.from\(\s*['"]([A-Za-z0-9_]+)['"]\s*\)""")
TABLE_CREATE = re.compile(r"create\s+table\s+(?:if\s+not\s+exists\s+)?(?:public\.)?\"?([A-Za-z0-9_]+)\"?", re.I)
API_PACKAGES = {
    "openai": "openai", "@anthropic-ai/sdk": "anthropic", "ai": "vercel-ai", "@google/generative-ai": "google-ai",
    "stripe": "stripe", "resend": "resend", "twilio": "twilio", "@sendgrid/mail": "sendgrid",
}
AI_APIS = {"openai", "@anthropic-ai/sdk", "ai", "@google/generative-ai"}


class RouteRef(BaseModel):
    path: str
    file: str
    kind: Literal["page", "api"]


class Reach(BaseModel):
    files: list[str]
    routes: list[RouteRef]
    tables: list[str]
    apis: list[str]


def _sources(repo: Path) -> list[str]:
    out: list[str] = []
    for p in repo.rglob("*"):
        if len(out) >= MAX_FILES:
            break
        rel = p.relative_to(repo)
        if any(part in SKIP_DIRS for part in rel.parts) or p.is_symlink() or not p.is_file():
            continue
        if p.suffix in SRC_EXT:
            out.append(rel.as_posix())
    return out


def _alias(repo: Path) -> tuple[str, str] | None:
    try:
        paths = json.loads((repo / "tsconfig.json").read_text("utf-8")).get("compilerOptions", {}).get("paths", {})
    except (OSError, ValueError):
        paths = {}
    for key, targets in paths.items():
        if key.endswith("/*") and targets:
            return key[:-1], targets[0].lstrip("./").rstrip("*")
    return ("@/", "src/") if (repo / "src").is_dir() else None


def _resolve(spec: str, importer: str, alias: tuple[str, str] | None, known: set[str]) -> str | None:
    if spec.startswith("."):
        base = (Path(importer).parent / spec).as_posix()
    elif alias and spec.startswith(alias[0]):
        base = alias[1] + spec[len(alias[0]):]
    else:
        return None
    parts: list[str] = []
    for seg in base.split("/"):
        if seg == "..":
            if parts:
                parts.pop()
        elif seg and seg != ".":
            parts.append(seg)
    base = "/".join(parts)
    for cand in [base, *(base + e for e in SRC_EXT), *(f"{base}/index{e}" for e in SRC_EXT)]:
        if cand in known:
            return cand
    return None


def _package(spec: str) -> str:
    return "/".join(spec.split("/")[:2]) if spec.startswith("@") else spec.split("/")[0]


def _route(file: str) -> RouteRef | None:
    m = re.match(r"^(?:src/)?app/(.*?)(?:/)?(page|route)\.(?:tsx|ts|jsx|js)$", file)
    if m:
        segs = [s for s in m.group(1).split("/") if s and not (s.startswith("(") and s.endswith(")"))]
        return RouteRef(path="/" + "/".join(segs), file=file, kind="api" if m.group(2) == "route" else "page")
    m = re.match(r"^(?:src/)?pages/(.*)\.(?:tsx|ts|jsx|js)$", file)
    if m and not m.group(1).startswith("_"):
        path = "/" + re.sub(r"(^|/)index$", "", m.group(1))
        return RouteRef(path=path.rstrip("/") or "/", file=file, kind="api" if m.group(1).startswith("api/") else "page")
    return None


def build(repo: Path, changed: list[str]) -> Reach:
    files = _sources(repo)
    known = set(files)
    alias = _alias(repo)
    importers: dict[str, set[str]] = defaultdict(set)
    packages: dict[str, set[str]] = defaultdict(set)
    texts: dict[str, str] = {}
    for f in files:
        text = read_small(repo / f, MAX_READ)
        if text is None:
            continue
        texts[f] = text
        for spec in IMPORT.findall(text):
            target = _resolve(spec, f, alias, known)
            if target:
                importers[target].add(f)
            else:
                packages[f].add(_package(spec))
    seen = set(changed)
    queue = deque(c for c in changed if c in known)
    while queue:
        cur = queue.popleft()
        for imp in importers.get(cur, ()):
            if imp not in seen:
                seen.add(imp)
                queue.append(imp)
    reached = sorted(seen)
    routes = sorted({r.file: r for f in reached if (r := _route(f))}.values(), key=lambda r: r.path)
    tables: set[str] = set()
    apis: set[str] = set()
    for f in reached:
        tables.update(TABLE_USE.findall(texts.get(f, "")))
        apis.update(API_PACKAGES[name] for name in packages.get(f, ()) if name in API_PACKAGES)
    for f in changed:
        if f.endswith(".sql"):
            tables.update(TABLE_CREATE.findall(read_small(repo / f, MAX_READ) or ""))
    return Reach(files=reached, routes=routes, tables=sorted(tables), apis=sorted(apis))
