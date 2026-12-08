"""Nuclei (MIT), run as an unmodified separate program with the community templates the person downloaded themselves: known issues on
the --url address. Callbacks to outside servers are off (-ni), Snare never triggers a template download, the rate is capped, and a result
on any other origin is dropped. Header values go in a file only Snare can read, never on the command line."""
from __future__ import annotations

import json
import os
from urllib.parse import urlparse

from snare_scanner.engines import nuclei
from snare_scanner.engines.common import TEST_HEADER
from snare_scanner.findings import fingerprint
from snare_scanner.lanes.manifest import Manifest
from snare_scanner.lanes.shape import same_origin
from snare_scanner.lanes.tool import Invocation, Parsed

MANIFEST = Manifest("web", "scanner", "nuclei", "MIT", keyless=True, max_rate=20, needs_host_consent=False, touches="url",
                    line="attackers_blocked",
                    install="brew install nuclei, or a release from https://github.com/projectdiscovery/nuclei/releases, then run nuclei -update-templates once yourself",
                    sends="requests to the --url address only: interactsh callbacks are off (-ni) and the template download is blocked during a run", order=50)
VERSION_ARGS = ["-version"]
EXCLUDED_TAGS = "dos,fuzz,intrusive"
AUTO_NOTE = ("Nuclei ran in automatic mode (-as): it detects the technology of your app and runs only the community templates that match it. "
             "The full set (about 6,600 templates) does not finish inside the lane time cap at the capped request rate, so templates for "
             "technologies it did not detect, such as generic exposed-file checks, did not run.")


def prepare(ctx) -> Invocation:
    path = ctx.workdir / "headers.txt"
    lines = [f"{TEST_HEADER[0]}: {TEST_HEADER[1]}", *(f"{k}: {v}" for k, v in ctx.headers.items())]
    path.unlink(missing_ok=True)  # the work folder is Snare's own; a second run in it starts from a fresh file
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as fh:
        fh.write("\n".join(lines) + "\n")
    rate = min(ctx.caps.rate_per_second, MANIFEST.max_rate)
    # -dr: no redirect is followed, even by a template that asks to: Nuclei would carry the headers to wherever it points.
    return Invocation(["nuclei", "-u", ctx.url, "-jsonl", "-silent", "-duc", "-ni", "-dr", "-rl", str(rate), "-timeout", "10",
                       "-severity", "low,medium,high,critical", "-type", "http", "-etags", EXCLUDED_TAGS, "-mhe", "10", "-as", "-H", str(path)],
                      env={"DISABLE_NUCLEI_TEMPLATES_PUBLIC_DOWNLOAD": "true"})


def parse(text: str, ctx) -> Parsed:
    kept, targets, dropped = [], {}, 0
    for line in text.splitlines():
        try:
            m = json.loads(line)
        except ValueError:
            continue
        if not isinstance(m, dict):
            continue
        at = str(m.get("matched-at") or m.get("host") or "")
        if not same_origin(at, ctx.url):
            dropped += 1
            continue
        kept.append(line)
        targets[fingerprint("nuclei", str(m.get("template-id", "")), at)] = f"GET {urlparse(at).path or '/'}"
    return Parsed(nuclei.parse("\n".join(kept)), dropped, AUTO_NOTE, targets=targets)
