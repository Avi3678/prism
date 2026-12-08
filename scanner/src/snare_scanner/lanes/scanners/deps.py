"""OSV-Scanner (Apache-2.0), run as an unmodified separate program: known vulnerabilities in the dependencies your lockfiles name.
It looks advisories up online, so the names and versions of your dependencies leave this machine; your code does not."""
from __future__ import annotations

import json

from snare_scanner.engines import osv
from snare_scanner.lanes.manifest import Manifest
from snare_scanner.lanes.shape import contained
from snare_scanner.lanes.tool import Invocation, Parsed

MANIFEST = Manifest("deps", "scanner", "osv-scanner", "Apache-2.0", keyless=True, max_rate=None, needs_host_consent=False, touches="repo",
                    line="attackers_blocked", install="brew install osv-scanner, or https://google.github.io/osv-scanner/installation/",
                    sends="the names and versions of your dependencies, to look up advisories (osv.dev and deps.dev); never your code", order=30)
VERSION_ARGS = ["--version"]
NOTHING = "osv-scanner found no lockfile or manifest to check in this folder."


ONLINE_NOTICE = ("OSV-Scanner sends the names and versions of your dependencies to the OSV service (osv.dev and deps.dev) to look up advisories. "
                 "Your code is not sent. Set offline = true in snare.scope.toml to use only databases already on this machine.")
OFFLINE_NOTICE = "OSV-Scanner runs offline (offline = true in snare.scope.toml): nothing is sent out, and it uses only advisory databases already on this machine."


def notice(ctx) -> str:
    """The plain line to print before this lane runs (founder ruling 9)."""
    return OFFLINE_NOTICE if getattr(ctx, "offline", False) else ONLINE_NOTICE


def prepare(ctx) -> Invocation:
    # Exit 1 means vulnerabilities were found; 128 means no packages were found. Both are answers, not errors.
    # Offline: --offline stops network features and --offline-vulnerabilities reads local databases; Snare never passes --download-offline-databases.
    mode = ["--offline", "--offline-vulnerabilities"] if getattr(ctx, "offline", False) else []
    return Invocation(["osv-scanner", "scan", "source", "-r", *mode, "--format", "json", "."], ok_codes=(0, 1), nothing_codes=(128,), cwd=ctx.repo)


def parse(text: str, ctx) -> Parsed:
    report = json.loads(text) if text.strip() else {}
    if not isinstance(report, dict):
        raise ValueError("osv-scanner did not write an object")
    kept, dropped = [], 0
    for f in osv.parse(report, ctx.repo):
        lock = f.locations[0].file if f.locations else None
        rel = contained(ctx.repo, lock)
        if rel is None:
            dropped += 1
            continue
        kept.append(f.model_copy(update={"locations": [f.locations[0].model_copy(update={"file": rel}), *f.locations[1:]]}))
    return Parsed(kept, dropped)
