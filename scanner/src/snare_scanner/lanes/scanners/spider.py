"""katana (projectdiscovery/katana, MIT), run unmodified as a separate program you install: a keyless crawl of the --url address, signed in
as account A over plain HTTP, that reads links and the addresses written in JavaScript files (-jc), so it reaches single-page routes and API
addresses no link points to. It reports no findings by itself: the same-origin GET paths it found become extra start paths for Snare's crawl,
which visits them as account A and replays what they show as account B and signed out. So it runs only with the crawl lane and no model.
The session cookie and header values go only into a file only Snare can read, never on a command line. katana's update check is off, and
Snare never passes -kb (it downloads a model). katana is told to follow no redirect (-dr), so the cookie and SNARE_HEADER stay on the
address it was given. headless = true does not run: that browser is katana's own, and Snare cannot keep what it sends on your app's
address."""
from __future__ import annotations

import json
import os
import re
from urllib.parse import urlparse

from snare_scanner.crowd_session import NO_TOKEN, sign_in
from snare_scanner.engines.common import TEST_HEADER
from snare_scanner.engines.e2e import CRAWL_SKIP
from snare_scanner.lanes.manifest import Manifest
from snare_scanner.lanes.scope import SpiderScope, path_ok
from snare_scanner.lanes.shape import same_origin
from snare_scanner.lanes.tool import Invocation, Parsed

MANIFEST = Manifest("spider", "scanner", "katana", "MIT", keyless=True, max_rate=20, needs_host_consent=False, touches="url",
                    line="attackers_blocked", min_version="1.8.0",
                    install=("a release from https://github.com/projectdiscovery/katana/releases, or "
                             "go install github.com/projectdiscovery/katana/cmd/katana@latest"),
                    sends="requests to the --url address only, signed in as account A, following no redirect",
                    order=14)
VERSION_ARGS = ["-version"]
SEEDS_CRAWL = True  # local.py runs this lane before the crawl and gives the crawl its seeds
MAX_SEEDS = 20
SKIP = re.compile(CRAWL_SKIP, re.I)
ASSET = re.compile(r"\.(?:m?js|css|map|png|jpe?g|gif|svg|ico|webp|avif|woff2?|ttf|eot|txt|xml)$", re.I)
SIGN_IN = sign_in  # tests replace it
NO_A = "The spider lane crawls signed in as test account A. Set SNARE_A_USERNAME and SNARE_A_PASSWORD."
NO_HEADLESS = ("headless = true is switched off: katana's browser would put account A's cookie and SNARE_HEADER on requests to other addresses, "
               "and Snare cannot stop it. Remove headless under [spider] in snare.scope.toml to run the spider without a browser.")


def ready(ctx, which) -> str | None:
    if ctx.spider is not None and ctx.spider.headless:
        return NO_HEADLESS
    if not ctx.account:
        return NO_A
    session, problem = SIGN_IN("A", ctx.account, ctx.url, {TEST_HEADER[0]: TEST_HEADER[1], **ctx.headers})
    if problem:
        return problem
    if session.auth:
        return NO_TOKEN.format(who="account A")
    ctx.secrets.extend(v for v in session.secret_values() if len(v) >= 8)
    ctx.session = session.header()
    return None


def prepare(ctx) -> Invocation:
    s = ctx.spider or SpiderScope()
    path = ctx.workdir / "headers.txt"
    lines = [f"{TEST_HEADER[0]}: {TEST_HEADER[1]}", *(f"{k}: {v}" for k, v in ctx.headers.items()),
             *([f"Cookie: {ctx.session}"] if getattr(ctx, "session", None) else [])]
    path.unlink(missing_ok=True)  # a second run in the same work folder starts from a fresh file
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as fh:
        fh.write("\n".join(lines) + "\n")
    rate = min(ctx.caps.rate_per_second, MANIFEST.max_rate)
    seconds = max(30, ctx.caps.minutes_per_lane * 60 - 30)  # katana stops itself before Snare's own time cap
    return Invocation(["katana", "-u", ctx.url, "-jc", "-d", str(s.depth), "-ct", f"{seconds}s", "-rl", str(rate), "-c", "5", "-timeout", "10",
                       "-fs", "fqdn", "-cos", CRAWL_SKIP, "-iqp", "-H", str(path), "-jsonl", "-or", "-ob", "-silent", "-nc", "-duc",
                       "-dr"])


def parse(text: str, ctx) -> Parsed:
    seeds, seen, dropped = [], 0, 0
    home = urlparse(ctx.url).path or "/"
    for line in text.splitlines():
        try:
            m = json.loads(line)
        except ValueError:
            continue
        req = m.get("request") if isinstance(m, dict) else None
        if not isinstance(req, dict) or not req.get("endpoint"):
            continue
        seen += 1
        at = str(req["endpoint"])
        if not same_origin(at, ctx.url):
            dropped += 1
            continue
        p = urlparse(at).path or "/"
        if str(req.get("method") or "GET").upper() != "GET" or p == home or ASSET.search(p) or SKIP.search(p) or not path_ok(p):
            continue
        seeds.append(p)
    found = list(dict.fromkeys(seeds))
    kept = found[:MAX_SEEDS]
    more = f" (the first {MAX_SEEDS} were kept)" if len(found) > MAX_SEEDS else ""
    note = (f"katana reported {seen} address{'' if seen == 1 else 'es'}; {len(found)} same-origin path{'' if len(found) == 1 else 's'}{more} "
            "were given to the crawl as start paths. This lane finds nothing by itself: the crawl replays what those pages show.")
    return Parsed([], dropped, note, seeds=kept)
