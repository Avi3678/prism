"""Schemathesis (schemathesis/schemathesis, MIT), run unmodified as a separate program you install: it reads your OpenAPI file and sends
requests built from it to the --url address, signed in as account A, with account B as the second user of its object-level authorization
check (one user's own record read as the other). By default it sends GET requests only; writes = true under [api] lets it send POST, PUT,
PATCH and DELETE with made-up data, so use test data. Its findings are tool-reported ("Reported by Schemathesis"). confirm() replays each
access failure whose concrete GET address Schemathesis recorded as accounts A and B and signed out, with Prism's own check, and only a leak
Prism saw itself is observed. Session cookies and header values go only into files only Prism can read, never on a command line. Sign-up
through the schema and Schemathesis's cache are switched off."""
from __future__ import annotations

import json
import os
import re
from pathlib import Path
from urllib.parse import urljoin, urlparse

import yaml

from prism_scanner.crowd_session import NO_TOKEN, sign_in
from prism_scanner.engines.common import TEST_HEADER, scrub, test_headers
from prism_scanner.findings import Finding, Proof, fingerprint
from prism_scanner.lanes import replay_access
from prism_scanner.lanes.manifest import Manifest
from prism_scanner.lanes.shape import RANK, same_origin
from prism_scanner.lanes.tool import Invocation, Parsed

MANIFEST = Manifest("api", "scanner", "schemathesis", "MIT", keyless=True, max_rate=20, needs_host_consent=False, touches="url",
                    line="attackers_blocked", min_version="4.34.0", install="uv tool install schemathesis (or pipx install schemathesis)",
                    sends=("requests built from your OpenAPI file to the --url address only, as accounts A and B and signed out; "
                           "GET only unless writes = true under [api]"),
                    order=56)
VERSION_ARGS = ["--version"]
CHECKS = "not_a_server_error,ignored_auth,object_level_authorization"
ACCESS_CHECKS = ("ignored_auth", "object_level_authorization")
ACCESS = re.compile(r"authori[sz]ation|\bauth", re.I)
REPORT, CASSETTE, CONFIG, AUTH = "st/report.json", "st/cassette.yaml", "schemathesis.toml", "auth.json"
PREFIX = "Reported by Schemathesis: "
MAX_OPS, MAX_REPLAYS, MAX_CASSETTE = 20, 10, 20_000_000
NO_SPEC = ('The api lane has no OpenAPI file to read. Add [api] to prism.scope.toml with spec = "openapi.yaml" (a file in this repository) '
           'or spec = "/openapi.json" (a path on your app).')
NO_AB = "The api lane signs in as test accounts A and B. Set PRISM_A_USERNAME, PRISM_A_PASSWORD, PRISM_B_USERNAME and PRISM_B_PASSWORD."
FIX = {"access": "Check on the server that the signed-in user owns the record before returning it, on every route that takes an id.",
       "other": "Validate input before using it, and answer input the route does not accept with a 4xx, never a 5xx."}
SIGN_IN = sign_in  # tests may replace it


def _private(path: Path, text: str) -> None:
    path.unlink(missing_ok=True)
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as fh:
        fh.write(text)


def _spec_file(ctx) -> Path | None:
    p = ctx.repo / ctx.api.spec
    try:
        inside = p.resolve().is_relative_to(ctx.repo.resolve())
    except OSError:
        return None
    return p.resolve() if inside and p.is_file() and not p.is_symlink() else None


def ready(ctx, which) -> str | None:
    if ctx.api is None:
        return NO_SPEC
    if not ctx.api.spec.startswith("/") and _spec_file(ctx) is None:
        return f"The OpenAPI file {ctx.api.spec} is not a plain file in this repository, so the api lane did not run."
    if not (ctx.account and ctx.account_b):
        return NO_AB
    for label, account in (("A", ctx.account), ("B", ctx.account_b)):
        session, problem = SIGN_IN(label, account, ctx.url, {TEST_HEADER[0]: TEST_HEADER[1], **ctx.headers})
        if problem:
            return problem
        if session.auth:
            return NO_TOKEN.format(who=f"account {label}")
        ctx.secrets.extend(v for v in session.secret_values() if len(v) >= 8)
        ctx.sessions[label] = session.header()
    return None


def config(ctx) -> str:
    """schemathesis.toml: JSON strings are valid TOML strings, so every value is written with json.dumps."""
    headers = {TEST_HEADER[0]: TEST_HEADER[1], **ctx.headers}
    pairs = ", ".join(f"{json.dumps(k)} = {json.dumps(v)}" for k, v in headers.items())
    text = (f"headers = {{ {pairs} }}\n\n[auth]\nauto-signup = false\n\n[auth.wfc]\npath = {json.dumps(str(ctx.workdir / AUTH))}\n"
            'user = "A"\npeers = ["A", "B"]\n\n[cache]\nenabled = false\n')
    if not ctx.api.writes:
        # Real Schemathesis 4.34.4 also sends one request with a method the schema does not list (TRACE) in its coverage phase, whatever
        # --include-method says. An empty list switches that off, so a GET-only run sends GET only.
        text += "\n[phases.coverage]\nunexpected-methods = []\n"
    return text


def prepare(ctx) -> Invocation:
    a = ctx.api
    (ctx.workdir / "st").mkdir(exist_ok=True)
    users = [{"name": label, "fixedHeaders": [{"name": "Cookie", "value": cookie}]} for label, cookie in ctx.sessions.items()]
    _private(ctx.workdir / AUTH, json.dumps({"auth": users}))
    _private(ctx.workdir / CONFIG, config(ctx))
    spec = urljoin(ctx.url, a.spec) if a.spec.startswith("/") else str(_spec_file(ctx))
    rate = min(ctx.caps.rate_per_second, MANIFEST.max_rate)
    seconds = max(60, ctx.caps.minutes_per_lane * 60 - 30)  # Schemathesis stops itself before Prism's own time cap
    return Invocation(["schemathesis", "--config-file", str(ctx.workdir / CONFIG), "--no-color", "run", spec, "--url", ctx.url,
                       "--checks", CHECKS, "--phases", "examples,coverage,fuzzing,stateful" if a.writes else "examples,coverage,fuzzing",
                       "--max-examples", str(a.max_examples), "--rate-limit", f"{rate}/s", "--workers", "1", "--max-time", str(seconds),
                       *([] if a.writes else ["--include-method", "GET"]), "--report", "json,vcr", "--report-dir", str(ctx.workdir / "st"),
                       "--report-json-path", str(ctx.workdir / REPORT), "--report-vcr-path", str(ctx.workdir / CASSETTE)],
                      output=REPORT, ok_codes=(0, 1))


def parse(text: str, ctx) -> Parsed:
    data = json.loads(text) if text.strip() else None
    if not isinstance(data, dict) or not isinstance(data.get("operations"), dict):
        raise ValueError("not a Schemathesis JSON report")
    ops, out, targets = data["operations"], [], {}
    for g in data.get("failures") or []:
        if not isinstance(g, dict):
            continue
        title, code = scrub(str(g.get("title") or g.get("type") or "API check failed"), 120), scrub(str(g.get("code") or ""), 12)
        access = bool(ACCESS.search(f"{g.get('type') or ''} {title}"))
        severity = str(g.get("severity") or "").lower()
        severity = severity if severity in RANK else ("high" if access else "medium")
        for op in (g.get("operations") or [])[:MAX_OPS]:
            method, _, path = str(op).partition(" ")
            method, path = method.upper()[:10], path[:200]
            fp = fingerprint("schemathesis", code or title, f"{method} {path}")
            targets[fp] = f"{method} {path}".strip()
            out.append(Finding(fingerprint=fp, lane="security", kind="api-access" if access else "api",
                               title=PREFIX + title + (f" ({code})" if code else ""),
                               impact=scrub(f"Schemathesis saw this on {method} {path} in {g.get('count') or 1} case(s).", 300),
                               severity=severity, proven=False, proof_level=None,
                               proofs=[Proof(kind="live_request", summary=scrub(f"Schemathesis {code or 'check'} failed on {method} {path}", 200), detail={"excerpt": ""})],
                               locations=[], fix=FIX["access" if access else "other"]))
    a, errors = ctx.api, [e for e in data.get("errors") or [] if isinstance(e, dict)]
    note = (f"Schemathesis tested {ops.get('tested', 0)} of {ops.get('selected', 0)} operations from {a.spec}, "
            + ("GET only" if not a.writes else "writes included (writes = true)") + ", as account A with account B as its second user. "
            "Every finding here is reported by Schemathesis unless it is marked observed."
            + (f" It also reported {len(errors)} error group(s) it could not test past." if errors else ""))
    problem = None
    if data.get("complete") is not True:
        problem = (f"Schemathesis stopped before it finished (it says {scrub(str(data.get('stop_reason') or 'not complete'), 40)}), so the API "
                   "was not fully tested. What it reported before stopping is kept, reported by Schemathesis.")
    elif not ops.get("tested"):
        problem = "Schemathesis tested no operation of your OpenAPI file, so nothing was checked. Check spec under [api], and that its routes answer as account A."
    return Parsed(out, 0, note, targets, problem)


def reads(cassette: Path, url: str, limit: int) -> list[str]:
    """Concrete GET addresses on --url whose recorded ignored_auth or object_level_authorization check failed, from the VCR cassette."""
    try:
        if cassette.is_symlink() or cassette.stat().st_size > limit:
            return []
        data = yaml.safe_load(cassette.read_text("utf-8", errors="replace"))
    except (OSError, yaml.YAMLError):
        return []
    out = []
    for i in (data.get("http_interactions") or []) if isinstance(data, dict) else []:
        if not isinstance(i, dict) or not isinstance(i.get("request"), dict):
            continue
        failed = any(isinstance(c, dict) and c.get("name") in ACCESS_CHECKS and str(c.get("status")).upper() == "FAILURE" for c in i.get("checks") or [])
        uri = str(i["request"].get("uri") or "")
        if failed and str(i["request"].get("method")).upper() == "GET" and same_origin(uri, url):
            target = replay_access.replayable(url, "GET", urlparse(uri).path)
            if target:
                out.append(target)
    return list(dict.fromkeys(out))


def _template(path: str) -> re.Pattern:
    """/api/invoices/{number} as a pattern for concrete paths."""
    return re.compile("^" + re.sub(r"\\\{[^/]*?\\\}", "[^/]+", re.escape(path)) + "$")


def confirm(parsed: Parsed, ctx) -> Parsed:
    todo = [f for f in parsed.findings if f.kind == "api-access"]
    if not todo:
        return parsed
    found = reads(ctx.workdir / CASSETTE, ctx.url, min(MAX_CASSETTE, ctx.caps.output_mb * 1_000_000))
    kept, why, confirmed, tried = [], [], 0, 0
    for f in parsed.findings:
        if f.kind != "api-access":
            kept.append(f)
            continue
        method, _, template = parsed.targets.get(f.fingerprint, "").partition(" ")
        match = [t for t in found if _template(template).match(urlparse(t).path)] if method == "GET" else []
        if not match or tried >= MAX_REPLAYS:
            kept.append(f)
            why.append(f"{template}: not a GET, so not replayed" if method != "GET" else
                       f"{template}: no concrete GET address was recorded for it, so not replayed" if not match else
                       f"{template}: over {MAX_REPLAYS} replays, not replayed")
            continue
        tried += 1
        target = match[0]
        leaks, problem = replay_access.replay(ctx.url, target, {"A": ctx.account, "B": ctx.account_b}, test_headers(), f.fingerprint,
                                              secrets=ctx.secrets, repo=ctx.repo, scope=ctx.scope)
        if problem or not leaks:
            kept.append(f)
            why.append(f"{template}: {problem}" if problem else
                       f"{template}: replayed {urlparse(target).path} as account B and signed out, no data of account A came back")
            continue
        confirmed += 1
        for leak in leaks:
            fp = fingerprint("api-replay", leak.title)
            kept.append(leak.model_copy(update={"fingerprint": fp, "title": f"{leak.title} (found by Schemathesis, replayed by Prism)"}))
            parsed.targets[fp] = f"GET {leak.proofs[0].detail['replay_path']}"  # the record tried, which may be another of account A's
            parsed.observed.add(fp)
    parsed.findings = kept
    parsed.note = ((parsed.note or "") + f" Prism replayed {confirmed} of {len(todo)} access finding(s) as accounts A and B and saw the leak itself."
                   + (" Not confirmed: " + "; ".join(why[:5]) + "." if why else ""))
    return parsed
