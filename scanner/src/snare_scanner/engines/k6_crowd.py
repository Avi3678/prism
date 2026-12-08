"""The k6 project for snare crowd's regular users: one ramping scenario whose users each walk account A's pages with their own signed-in
session, check that each page answers as it did when the crawl saved it, and tag every sample actor=regular and slot=<user number>.
The script is Snare's own; k6 runs it unmodified. Sessions and headers live in crowd-plan.json (file mode 600, in a temporary folder)."""
from __future__ import annotations

import json
import os
import re
from pathlib import Path
from urllib.parse import urlparse

from snare_scanner.crowd import CrowdPlan
from snare_scanner.engines.e2e import CRAWL_SKIP, origin_of
from snare_scanner.engines.k6 import MAX_REQUESTS, RISKY

THINK_MIN, THINK_SPREAD = 1.0, 2.0

SCRIPT = r"""import http from 'k6/http';
import { check, sleep, randomSeed } from 'k6';
import { Counter, Trend } from 'k6/metrics';

const PLAN = JSON.parse(open('./crowd-plan.json'));
const done = new Counter('snare_journey_done');
const failed = new Counter('snare_journey_failed');
const journey = new Trend('snare_journey_ms', true);  // average page time per walk

export function regular() {
  randomSeed(PLAN.seed + __VU * 100003 + __ITER);
  const slot = String(__VU);
  const tags = { actor: 'regular', slot: slot };
  const headers = Object.assign({}, PLAN.headers, { Cookie: PLAN.sessions[(__VU - 1) % PLAN.sessions.length] });
  let spent = 0;
  let ok = true;
  for (const p of PLAN.pages) {
    const res = http.get(p.url, { headers: headers, redirects: 0, tags: { name: p.url, actor: 'regular', slot: slot } });
    spent += res.timings.duration;
    if (!check(res, { 'answers as before': (r) => r.status === p.status }, tags)) ok = false;
    sleep(PLAN.think_min + Math.random() * PLAN.think_spread);
  }
  journey.add(spent / PLAN.pages.length, tags);  // the average page time of this walk, think time left out
  (ok ? done : failed).add(1, tags);
}

export function handleSummary(data) {
  return { 'summary.json': JSON.stringify(data) };
}
"""


def crowd_pages(saved: list[dict], url: str) -> list[dict]:
    """Account A's saved pages a regular user walks: same origin as --url, answered below 400 when saved, never a risky or signing-out route."""
    home = origin_of(url)
    out = []
    for r in saved:
        u = urlparse(r["url"])
        path = f"{u.path}?{u.query}"
        if origin_of(r["url"]) != home or not 0 < int(r["status"]) < 400 or RISKY.search(path) or re.search(CRAWL_SKIP, path, re.I):
            continue
        out.append({"url": r["url"], "status": int(r["status"])})
    return out[:MAX_REQUESTS]


def crowd_config(plan: CrowdPlan, p95_ms: int, error_rate_max: float) -> dict:
    stages = [{"duration": f"{plan.ramp_s}s", "target": plan.regulars}, {"duration": f"{plan.hold_s}s", "target": plan.regulars},
              {"duration": f"{plan.down_s}s", "target": 0}]
    abort = lambda rule: [{"threshold": rule, "abortOnFail": True, "delayAbortEval": "10s"}]
    return {
        "scenarios": {"regular": {"executor": "ramping-vus", "exec": "regular", "startVUs": 0, "stages": [s for s in stages if s["duration"] != "0s"],
                                  "gracefulRampDown": "5s", "tags": {"actor": "regular"}}},
        # A failing app stops the crowd early: the crowd is there to measure, not to keep hurting it.
        "thresholds": {"http_req_failed{actor:regular}": abort(f"rate<{error_rate_max}"), "http_req_duration{actor:regular}": abort(f"p(95)<{p95_ms}")},
        "noConnectionReuse": False,
    }


def write_project(workdir: Path, plan: CrowdPlan, pages: list[dict], sessions: list[str], headers: dict, p95_ms: int, error_rate_max: float) -> dict:
    """Writes crowd.js, crowd-plan.json (mode 600: it holds session cookies) and k6.json. Returns the config, for the caps check."""
    workdir.mkdir(parents=True, exist_ok=True)
    (workdir / "crowd.js").write_text(SCRIPT)
    data = {"seed": int(plan.seed[:12], 16), "pages": pages, "sessions": sessions, "headers": headers,
            "think_min": THINK_MIN, "think_spread": THINK_SPREAD}
    path = workdir / "crowd-plan.json"
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as fh:
        fh.write(json.dumps(data))
    config = crowd_config(plan, p95_ms, error_rate_max)
    (workdir / "k6.json").write_text(json.dumps(config))
    return config
