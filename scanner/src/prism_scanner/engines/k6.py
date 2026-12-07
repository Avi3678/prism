"""Load tests: the recorded flow converted with har-to-k6 (Apache-2.0) and run by the unmodified k6 binary (AGPL-3.0)."""
from __future__ import annotations

import json
import re
import subprocess
from pathlib import Path
from urllib.parse import urlparse

from prism_scanner.engines.common import test_headers
from prism_scanner.findings import Finding, Proof, fingerprint

RISKY = re.compile(r"sign[-_]?up|register|invite|e-?mail|sms|otp|magic|verify|recover|resend|forgot|confirm|password[-_]?reset|reset[-_]?password|notify", re.I)
MAX_REQUESTS = 30
DROP_HEADERS = {"content-length", "host", "cookie", ":authority", ":method", ":path", ":scheme"}


def keep_for_load(requests: list[dict], hosts: set[str]) -> list[dict]:
    out = []
    for r in requests:
        u = urlparse(r["url"])
        if u.hostname in hosts and not RISKY.search(f"{u.path}?{u.query}"):
            out.append(r)
    return out[:MAX_REQUESTS]


def to_har(requests: list[dict]) -> dict:
    entries = []
    for r in requests:
        headers = [{"name": k, "value": v} for k, v in (r.get("headers") or {}).items() if k.lower() not in DROP_HEADERS]
        headers += [{"name": k, "value": v} for k, v in test_headers().items()]
        req = {"method": r.get("method", "GET"), "url": r["url"], "httpVersion": "HTTP/1.1", "headers": headers, "queryString": [],
               "cookies": [], "headersSize": -1, "bodySize": -1}
        if r.get("postData"):
            ctype = next((v for k, v in (r.get("headers") or {}).items() if k.lower() == "content-type"), "application/json")
            req["postData"] = {"mimeType": ctype, "text": r["postData"]}
        entries.append({"startedDateTime": "2026-01-01T00:00:00.000Z", "time": 0, "request": req,
                        "response": {"status": 200, "statusText": "OK", "httpVersion": "HTTP/1.1", "headers": [], "cookies": [],
                                     "content": {"size": 0, "mimeType": "text/plain"}, "redirectURL": "", "headersSize": -1, "bodySize": -1},
                        "cache": {}, "timings": {"send": 0, "wait": 0, "receive": 0}})
    return {"log": {"version": "1.2", "creator": {"name": "Prism", "version": "1"}, "entries": entries}}


def k6_config(users: int, minutes: int, max_users: int, max_minutes: int, target_urls: list[str] | None = None) -> dict:
    u = max(1, min(int(users), max_users))
    total = max(60, min(int(minutes), max_minutes) * 60)
    up = max(10, total // 3)
    down = 10
    hold = max(0, total - up - down)
    stages = [{"duration": f"{up}s", "target": u}, {"duration": f"{hold}s", "target": u}, {"duration": f"{down}s", "target": 0}]
    return {
        "stages": [s for s in stages if s["duration"] != "0s"],
        "thresholds": _thresholds(target_urls),
        # A redirect is never followed: k6 would carry PRISM_HEADER (and, on the same host, cookies) to wherever it points.
        "maxRedirects": 0,
        "noConnectionReuse": False,
    }


def _thresholds(target_urls: list[str] | None) -> dict:
    """Abort rules on the app's own requests only, so the sign-in provider's rate limits never decide the verdict."""
    fail = [{"threshold": "rate<0.05", "abortOnFail": True, "delayAbortEval": "10s"}]
    slow = [{"threshold": "p(95)<5000", "abortOnFail": True, "delayAbortEval": "10s"}]
    if not target_urls:
        return {"http_req_failed": fail, "http_req_duration": slow}
    out: dict = {}
    for u in sorted(set(target_urls))[:MAX_REQUESTS]:
        out[f"http_req_failed{{name:{u}}}"] = fail
        out[f"http_req_duration{{name:{u}}}"] = slow
    return out


OPTIONS = re.compile(r"export\s+const\s+options\s*=\s*\{.*?\n\};?\n", re.S)


def prepare_script(text: str) -> str:
    text = OPTIONS.sub("", text)
    return text + """
export function handleSummary(data) {
  return { "summary.json": JSON.stringify(data) };
}
"""


def _v(data: dict, metric: str, key: str, default=0.0):
    return (((data.get("metrics") or {}).get(metric) or {}).get("values") or {}).get(key, default)


def parse_summary(data: dict, users: int, target_urls: list[str] | None = None) -> dict:
    names = [f"{{name:{u}}}" for u in sorted(set(target_urls or []))]
    if names and any(f"http_req_failed{n}" in (data.get("metrics") or {}) for n in names):
        rate = max(float(_v(data, f"http_req_failed{n}", "rate")) for n in names)
        p95 = max(float(_v(data, f"http_req_duration{n}", "p(95)")) for n in names)
    else:
        rate = float(_v(data, "http_req_failed", "rate"))
        p95 = float(_v(data, "http_req_duration", "p(95)"))
    # The peak of people actually active; vus_max is what k6 allocated up front, always the target.
    max_users = int(_v(data, "vus", "max", 0) or _v(data, "vus_max", "max", 0))
    breaks = rate >= 0.05 or p95 >= 5000 or max_users < users
    return {"verdict": "breaks" if breaks else "holds", "max_users": max_users, "p95_ms": int(round(p95)),
            "p50_ms": int(round(float(_v(data, "http_req_duration", "med")))), "error_rate": round(rate, 4),
            "requests": int(_v(data, "http_reqs", "count", 0)), "rps": round(float(_v(data, "http_reqs", "rate")), 1)}


def load_finding(check: dict, s: dict) -> Finding | None:
    goal = int(check.get("users") or 0)
    if s["verdict"] != "breaks" or not goal:
        return None
    why = f"{s['error_rate'] * 100:.1f}% of requests failed" if s["error_rate"] >= 0.05 else f"the slowest requests took {s['p95_ms']} ms"
    return Finding(
        fingerprint=fingerprint("load", check["id"]), lane="load", kind="load",
        title=f"Breaks at {s['max_users']} people: {check['sentence']}",
        impact=f"Your goal was {goal} people at once. With {s['max_users']}, {why}.",
        severity="medium" if s["max_users"] > goal / 2 else "high", proven=False, proof_level=None,  # measured by the load tool, not replayed by Prism
        proofs=[Proof(kind="live_request", summary=f"p95 {s['p95_ms']} ms, {s['error_rate'] * 100:.1f}% errors, {s['requests']} requests",
                      detail={k: s[k] for k in ("max_users", "p95_ms", "p50_ms", "error_rate", "requests", "rps")})],
        locations=[], fix="Look at the slowest route first: database queries without an index and calls to outside services are the usual causes.",
    )


def run(requests: list[dict], hosts: set[str], users: int, minutes: int, workdir: Path, run_cmd=subprocess.run,
        max_users: int = 50, max_minutes: int = 3, app_host: str | None = None) -> dict:
    kept = keep_for_load(requests, hosts)
    (workdir / "flow.har").write_text(json.dumps(to_har(kept)))
    # Verdict and abort rules count only the app's own requests (app_host), never the sign-in provider's.
    target_urls = [r["url"] for r in kept if not app_host or urlparse(r["url"]).hostname == app_host]
    (workdir / "k6.json").write_text(json.dumps(k6_config(users, minutes, max_users, max_minutes, target_urls)))
    try:
        run_cmd(["npx", "har-to-k6", str(workdir / "flow.har"), "-o", str(workdir / "raw.js")], cwd=str(workdir), check=True, capture_output=True, timeout=120)
        raw = workdir / "raw.js"
        (workdir / "script.js").write_text(prepare_script(raw.read_text("utf-8")))
        run_cmd(["k6", "run", "--config", str(workdir / "k6.json"), "--no-usage-report", "--quiet", str(workdir / "script.js")], cwd=str(workdir), capture_output=True,
                timeout=max_minutes * 60 + 120)
    except (OSError, subprocess.CalledProcessError, subprocess.TimeoutExpired):
        raise RuntimeError("The load test did not run.") from None
    summary = workdir / "summary.json"
    if not summary.exists():
        raise RuntimeError("The load test did not run.")
    return parse_summary(json.loads(summary.read_text("utf-8")), max(1, min(users, max_users)), target_urls)
