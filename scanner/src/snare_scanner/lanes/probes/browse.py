"""The signed-out look in a real browser, for the surface lane: the existing crawl (engines/e2e) with no account. It opens the app,
follows its links like a visitor, and notes the pages it opened and the requests those pages made (method, address, status). It signs in
nowhere, presses nothing, sends no form and calls no model. A browser that did not run, or did not finish, is never "checked"."""
from __future__ import annotations

import os
import re
import shutil
import subprocess
from dataclasses import dataclass, field
from pathlib import Path
from typing import Callable
from urllib.parse import urlparse

from snare_scanner.attack import link_modules
from snare_scanner.engines import e2e

INSTALL = "snare init --yes --install"
SHELL = "chromium-headless-shell"
MAX_SECONDS = 150  # the browser's own time budget, whatever the lane's is


@dataclass
class Exploration:
    ran: bool
    reason: str = ""  # why it did not run or did not finish, with what to do
    short: str = ""  # the same on one short line, for the compact screen
    pages: list[dict] = field(default_factory=list)  # {path, status}: pages the browser opened
    data: list[dict] = field(default_factory=list)  # {method, path, status, note}: what those pages asked for with fetch, XHR or a beacon
    scripts: list[str] = field(default_factory=list)  # paths of the scripts the pages loaded
    links: list[str] = field(default_factory=list)  # paths of the in-app links seen
    skipped: list[str] = field(default_factory=list)  # links left alone because of their name
    failed: list[str] = field(default_factory=list)
    redirects: list[str] = field(default_factory=list)  # "from -> to" for a page address that answered with a redirect
    off_origin: list[str] = field(default_factory=list)  # other addresses linked to, redirected to or asked for: never reached
    buttons: int = 0
    forms: int = 0
    too_deep: int = 0
    not_opened: int = 0
    hash_routes: int = 0
    capped: bool = False
    request_cap: bool = False
    time_up: bool = False


def not_run(why: str, short: str, **seen) -> Exploration:
    return Exploration(ran=False, reason=why, short=short, **seen)


def shell_problem(harness: Path, run: Callable = subprocess.run) -> str | None:
    """Whether the headless Chromium shell the browser engine launches is on this machine, asked the way plugin/cli/harness.mjs asks:
    Playwright's dry run names where it goes (no network, nothing installed). Snare checks before it starts the engine, because the engine
    downloads a missing browser by itself."""
    missing = "The headless Chromium shell for the browser engine is not installed."
    cli = harness / "node_modules" / "playwright-core" / "cli.js"
    if not cli.is_file():
        return missing
    try:
        done = run([shutil.which("node") or "node", str(cli), "install", "--dry-run", SHELL], capture_output=True, text=True, timeout=30,
                   env={k: v for k, v in os.environ.items() if k in ("PATH", "HOME", "PLAYWRIGHT_BROWSERS_PATH")})
    except (OSError, subprocess.SubprocessError):
        return missing
    block = next((b for b in re.split(r"\n\s*\n", done.stdout or "") if re.search(r"playwright chromium-headless-shell v\d+", b)), "")
    where = re.search(r"Install location:\s+(.+)", block)
    if done.returncode != 0 or where is None:
        return missing
    root = Path(where.group(1).strip())
    exe = "chrome-headless-shell.exe" if os.name == "nt" else "chrome-headless-shell"
    ready = (root / "INSTALLATION_COMPLETE").is_file() and any((d / exe).is_file() for d in root.iterdir() if d.is_dir())
    return None if ready else missing


def _path(url: str, origin: str) -> str | None:
    """Path plus query when the address is on this origin and cannot be read as another host, else None."""
    try:
        if e2e.origin_of(url) != origin:
            return None
        u = urlparse(url)
    except ValueError:
        return None
    path = (u.path or "/") + (f"?{u.query}" if u.query else "")
    return None if path.startswith("//") else path


def from_raw(raw: dict, url: str) -> Exploration:
    """What the browser wrote, kept to this origin. Everything in it came from the app, so each field is checked."""
    origin = e2e.origin_of(url)
    dicts = lambda key: [x for x in raw.get(key, []) if isinstance(x, dict)] if isinstance(raw.get(key), list) else []
    strings = lambda key: [str(x) for x in raw.get(key, []) if isinstance(x, str)] if isinstance(raw.get(key), list) else []
    number = lambda value: value if isinstance(value, int) and not isinstance(value, bool) and value >= 0 else 0
    paths = lambda items: list(dict.fromkeys(p for p in (_path(str(i), origin) for i in items) if p))
    pages, data, scripts = [], {}, []
    for v in dicts("visited"):
        path = _path(str(v.get("url")), origin)
        if path:
            pages.append({"path": path, "status": number(v.get("status"))})
    for r in dicts("requests"):
        path = _path(str(r.get("url")), origin)
        if not path:
            continue
        method = str(r.get("method") or "GET")[:10].upper()
        if r.get("kind") == "script" and method == "GET":
            scripts.append(path)
        elif r.get("kind") == "data":
            row = {"method": method, "path": path, "status": number(r.get("status")), "note": str(r.get("note") or "")[:10]}
            if (method, path) not in data or not data[(method, path)]["status"]:
                data[(method, path)] = row
    seen = dict(pages=pages, data=list(data.values()), scripts=list(dict.fromkeys(scripts)), links=paths(strings("links")),
                skipped=paths(strings("skipped")), failed=paths(strings("failed")),
                redirects=[f"{_path(str(r.get('from')), origin)} -> {_path(str(r.get('to')), origin) or 'another address'}"
                           for r in dicts("redirects") if _path(str(r.get("from")), origin)],
                off_origin=strings("offOrigin")[:20], buttons=number(raw.get("buttons")), forms=number(raw.get("forms")),
                too_deep=number(raw.get("tooDeep")), not_opened=number(raw.get("notOpened")), hash_routes=number(raw.get("hashRoutes")),
                capped=bool(raw.get("capped")), request_cap=bool(raw.get("requestCap")), time_up=bool(raw.get("timeUp")))
    if not pages:
        return not_run(f"The browser opened no page on {origin}, so nothing was explored in it. Is the app still running? Run again with "
                       "SNARE_DEBUG=1 to see the details.", "it opened no page, so nothing was explored", **seen)
    if not raw.get("done"):
        return not_run("The browser step did not finish, so only part of the app was explored. Run again.",
                       "it did not finish, so only part of the app was explored", **seen)
    return Exploration(ran=True, **seen)


def explore(url: str, workdir: Path, *, harness: Path, headers: dict[str, str], remote: bool, rate: float, seconds: float,
            problem: Callable[[], str | None], shell: Callable[[Path], str | None] = shell_problem,
            run_cmd: Callable = subprocess.run) -> Exploration:
    """One signed-out look. `problem` says why the browser engine cannot run (local.harness_problem). Off this machine the browser's
    requests are spaced at the lane's rate."""
    from snare_scanner.lanes.probes import surface

    why = problem()
    if why is not None:
        short = (f"engine not installed; run: {INSTALL}" if "not installed" in why or INSTALL in why
                 else "the engine cannot run here; see below")
        return not_run(why, short)
    why = shell(harness)
    if why is not None:
        return not_run(f"{why} Run: {INSTALL}", f"browser not installed; run: {INSTALL}")
    folder = Path(workdir) / "browser"
    folder.mkdir(parents=True, exist_ok=True)
    budget = max(10, min(MAX_SECONDS, int(seconds)))
    e2e.write_explore_project(folder, url, skip=surface.SKIP.pattern, assets=surface.ASSET.pattern, headers=headers,
                              gap_ms=int(1000 / max(rate, 0.1)) if remote else 0, budget_ms=budget * 1000)
    link_modules(harness, folder)
    env = {k: v for k, v in os.environ.items() if k in ("PATH", "HOME", "NODE_PATH", "PLAYWRIGHT_BROWSERS_PATH")}
    env.update({"E2E_TELEMETRY_DISABLED": "1", "DO_NOT_TRACK": "1"})
    try:
        e2e.run_project(folder, env, run_cmd=run_cmd, timeout=budget + 150)
        return from_raw(e2e.read_explore(folder), url)
    finally:
        modules = folder / "node_modules"
        if modules.is_symlink():
            modules.unlink()
        else:
            shutil.rmtree(modules, ignore_errors=True)
