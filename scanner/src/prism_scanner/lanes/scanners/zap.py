"""ZAP's baseline scan (Apache-2.0), run unmodified in its own Docker image: it spiders the --url address for one minute and runs passive
rules; it does not attack. Docker only, opt-in, and the image must already be on this machine: Prism never pulls it. The container gets the
X-Prism-Test header, never PRISM_HEADER, because Prism never puts a header value on a command line."""
from __future__ import annotations

import json
import os
import re
import secrets as tokens
import subprocess
from urllib.parse import urlparse

from prism_scanner.engines.common import scrub
from prism_scanner.findings import Finding, Proof, fingerprint
from prism_scanner.lanes.manifest import Manifest
from prism_scanner.lanes.shape import same_origin
from prism_scanner.lanes.tool import Invocation, Parsed, base_env
from prism_scanner.local_target import is_local

IMAGE = "ghcr.io/zaproxy/zaproxy:stable"
MANIFEST = Manifest("zap", "scanner", "docker", "Apache-2.0", keyless=True, max_rate=None, needs_host_consent=False, touches="url",
                    line="attackers_blocked", install=f"install Docker, then run docker pull {IMAGE} yourself",
                    sends="requests to the --url address only (a one-minute spider and passive rules)", order=60)
RISK = {"3": "high", "2": "medium", "1": "low"}  # 0 is ZAP's informational level and is left out (mapping inferred from ZAP's sample report)
TAG = re.compile(r"<[^>]+>")
DOCKER_ENV = ("DOCKER_HOST", "DOCKER_CONTEXT", "DOCKER_CONFIG")
CALL = subprocess.run


def ready(ctx, which) -> str | None:
    try:
        done = CALL([which("docker") or "docker", "image", "inspect", IMAGE], capture_output=True, timeout=20,
                    env=base_env(pass_env=DOCKER_ENV), stdin=subprocess.DEVNULL)
    except (OSError, subprocess.SubprocessError):
        done = None
    if done is None or done.returncode != 0:
        return f"The ZAP image is not on this machine, or Docker is not running. Start Docker and run docker pull {IMAGE} yourself; Prism never downloads it."
    return None


def target_for(url: str, platform: str) -> tuple[str, list[str]]:
    """On Linux the container shares this machine's network; elsewhere Docker Desktop names this machine host.docker.internal."""
    if platform.startswith("linux"):
        return url, ["--network", "host"]
    u = urlparse(url)
    if not is_local(u.hostname or ""):
        return url, []
    return u._replace(netloc="host.docker.internal" + (f":{u.port}" if u.port else "")).geturl(), []


def _replacer() -> str:
    k = "replacer.full_list(0)"
    pairs = (("description", "prism"), ("enabled", "true"), ("matchtype", "REQ_HEADER"), ("matchstr", "X-Prism-Test"),
             ("regex", "false"), ("replacement", "true"))
    return " ".join(f"-config {k}.{a}={b}" for a, b in pairs)


def prepare(ctx) -> Invocation:
    name = f"prism-zap-{tokens.token_hex(4)}"
    wrk = ctx.workdir / "zap"
    wrk.mkdir(exist_ok=True)
    os.chmod(wrk, 0o777)  # ZAP runs as its own user in the container and writes its report here; the folder holds only that report
    target, net = target_for(ctx.url, ctx.platform)
    return Invocation(["docker", "run", "--rm", "--name", name, "-v", f"{wrk}:/zap/wrk/:rw", *net, IMAGE, "zap-baseline.py",
                       "-t", target, "-J", "zap.json", "-m", "1", "-T", str(max(1, ctx.caps.minutes_per_lane - 1)), "-I", "-z", _replacer()],
                      output="zap/zap.json", ok_codes=(0, 1, 2), pass_env=DOCKER_ENV, cleanup=["docker", "kill", name])


def _plain(value, limit: int) -> str:
    return scrub(" ".join(TAG.sub(" ", str(value or "")).split()), limit)


def parse(text: str, ctx) -> Parsed:
    data = json.loads(text) if text.strip() else {}
    if not isinstance(data, dict):
        raise ValueError("ZAP did not write an object")
    target, _ = target_for(ctx.url, ctx.platform)
    out, targets, dropped = [], {}, 0
    for site in data.get("site") or []:
        for alert in (site or {}).get("alerts") or []:
            severity = RISK.get(str(alert.get("riskcode")))
            if severity is None:
                continue
            here = [i for i in alert.get("instances") or [] if isinstance(i, dict) and same_origin(str(i.get("uri") or ""), target)]
            if not here:
                dropped += 1
                continue
            first = here[0]
            path = urlparse(str(first.get("uri"))).path or "/"
            method = str(first.get("method") or "GET").upper()[:10]
            fp = fingerprint("zap", str(alert.get("pluginid") or alert.get("alertRef") or ""), path)
            targets[fp] = f"{method} {path}"
            out.append(Finding(fingerprint=fp, lane="security", kind="live", title=_plain(alert.get("name") or alert.get("alert") or "ZAP alert", 160),
                               impact=_plain(alert.get("desc"), 300), severity=severity, proven=False, proof_level=None,
                               proofs=[Proof(kind="live_request", summary=f"ZAP flagged {method} {path} ({len(here)} place{'' if len(here) == 1 else 's'})",
                                             detail={"excerpt": _plain(first.get("evidence"), 200)})],
                               locations=[], fix=_plain(alert.get("solution"), 300)))
    note = "ZAP ran without PRISM_HEADER, because Prism never puts a header value on a command line." if ctx.headers else None
    return Parsed(out, dropped, note, targets)
