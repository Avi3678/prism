"""One attack run: Nuclei, then each plain-English check (recorded by e2e, replayed as A, B and signed out), then the pentesting engine."""
from __future__ import annotations

import json
import os
import shutil
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Callable
from urllib.parse import urljoin, urlparse

from snare_scanner import approve as approve_mod
from snare_scanner.engines import access, e2e, models, nuclei, origin_guard, pentest_engine
from snare_scanner.findings import Finding, Proof, fingerprint
from snare_scanner.runs import JobSecrets, RunJob, RunOutcome

PAID_AI_HINT = ("/chat", "/ai", "/generate", "/completion", "/assistant")


def link_modules(harness: Path, d: Path) -> None:
    """Gives a run folder the browser engine's node_modules: a link, or a copy where links are not allowed (Windows without Developer Mode)."""
    src, dst = harness / "node_modules", d / "node_modules"
    if not src.exists() or dst.exists():
        return
    try:
        dst.symlink_to(src)
    except OSError:
        shutil.copytree(src, dst, symlinks=True)


@dataclass
class AttackEngines:
    nuclei: Callable[[str, Path], list[Finding]]
    record: Callable[[dict, Path, dict], dict]
    replay: Callable[[Path, dict], dict | None]
    pentest: Callable[[str, str, float, str, str, Path], list[Finding]]

    @staticmethod
    def real(harness: Path | None = None) -> "AttackEngines":
        harness = harness or Path(os.environ.get("SNARE_E2E_DIR", "/app/e2e"))

        def record(check: dict, d: Path, env: dict) -> dict:
            link_modules(harness, d)
            return e2e.run_project(d, env)

        def replay(d: Path, env: dict) -> dict:
            link_modules(harness, d)
            for recorder in ("check.e2e.ts", "crawl.e2e.ts"):  # only the replay runs, never the recording or the crawl again
                (d / "tests" / recorder).unlink(missing_ok=True)
            return e2e.run_project(d, env)

        return AttackEngines(
            nuclei=lambda url, wd: nuclei.run(url, wd),
            record=record, replay=replay,
            pentest=lambda url, mode, budget, provider, key, wd: pentest_engine.run(url, mode, budget, provider, key, wd, minutes=60 if mode == "deep" else 15),
        )


def _env(secrets: JobSecrets) -> dict:
    env = {k: v for k, v in os.environ.items() if k in ("PATH", "HOME", "NODE_PATH", "PLAYWRIGHT_BROWSERS_PATH")}
    env["E2E_TELEMETRY_DISABLED"] = "1"  # e2e's anonymous usage telemetry and update checks stay off for every run Snare starts
    env["DO_NOT_TRACK"] = "1"
    provider = secrets.model_provider or "openrouter"
    from snare_scanner import signin

    local = models.local_only(provider)
    for label, a in secrets.accounts.items():  # a session the person signed in by hand: the cookies go to the engine's process only, by name
        if a.get("session"):
            env[("E2E_SECRET_SNARE_SESSION_" if local else "SNARE_SESSION_") + label] = json.dumps(signin.browser_cookies(a["session"]))
    if local:
        # Claude Code or Codex: the agent process gets every variable except E2E_SECRET_*, so the passwords go under those names, and
        # no key, login store, header or model variable is passed at all. The tool finds its own sign-in through HOME, as the person's own copy would.
        for label, a in secrets.accounts.items():
            env[f"E2E_SECRET_SNARE_{label}_PASSWORD"] = a.get("password") or ""
        return env
    for label, a in secrets.accounts.items():
        env[f"SNARE_{label}_PASSWORD"] = a.get("password") or ""
    if provider == "anthropic":
        env["ANTHROPIC_API_KEY"] = secrets.model_key or ""
    elif provider == "openrouter" or provider not in models.providers():
        env["OPENROUTER_API_KEY"] = secrets.model_key or ""
    # Subscriptions read e2e's login store (HOME is passed above; XDG_CONFIG_HOME or E2E_OAUTH_CREDENTIALS when set).
    env.update({k: v for k, v in secrets.model_env.items() if k in models.FORWARD and v})
    return env


def retarget_accounts(accounts: dict[str, dict], base_url: str, url: str) -> dict[str, dict]:
    """On a pull request's own preview, test accounts sign in there too, unless they use a separate sign-in host."""
    base, new = urlparse(base_url).hostname, urlparse(url).hostname
    if not base or not new or base == new:
        return accounts
    out = {}
    for label, a in accounts.items():
        u = urlparse(a.get("sign_in_url") or "")
        out[label] = {**a, "sign_in_url": u._replace(netloc=u.netloc.replace(base, new, 1)).geturl()} if u.hostname == base else dict(a)
    return out


class CallTally:
    """Model calls summed over every engine report of one run (record and replay). One unreadable report makes the total unknown (None)."""

    def __init__(self, model: bool = True):
        self.total: int | None = 0
        self.model = model  # False: nothing chooses a model, so a missing report cannot hide a call

    def add(self, report: dict | None) -> None:
        n = e2e.model_calls(report) if report is not None else None
        if n is None and not self.model:
            n = 0
        self.total = None if self.total is None or n is None else self.total + n


def cache_counts(results: list[dict]) -> dict:
    out = {"replayed": 0, "handed_off": 0, "missed": 0}
    for r in results:
        state = (r.get("detail") or {}).get("cache")
        if state in out:
            out[state] += 1
    return out


def could_not_confirm(findings: list[Finding]) -> str:
    n = len(findings)
    return (f"Snare saw {n} possible cross-account read{'' if n == 1 else 's'} it could not confirm (below), so this is neither a pass "
            "nor a proven leak.")


def regular_use_findings(ru: dict, check: dict) -> list[Finding]:
    """One proven finding for each of account A's own requests that no longer works: the fix that blocked the attacker also blocked the owner."""
    out = []
    for b in ru.get("broken", []):
        before = access.before_phrase(b)
        out.append(Finding(
            fingerprint=fingerprint("regular_use", check["id"], b["path"]), lane="security", kind="access",
            title=f"Breaks regular use: account A's own {b['path']} no longer loads",
            impact=f"Your check \"{check['sentence']}\" blocks attackers, but account A could not use its own page. A fix that also blocks real users is not a fix.",
            severity="high", proven=True, proof_level="live",
            proofs=[Proof(kind="live_request", summary=f"GET {b['path']} as account A in a fresh signed-in session returned {b['after']} ({before}): {b['why']}",
                          detail={"before": b["before"], "after": b["after"], "path": b["path"]})],
            locations=[], fix=f"Let the signed-in owner read their own record at {b['path']}. Block only the other accounts and signed-out visitors.",
        ))
    return out


def gate_replays(approve, url: str, sentence: str, plan: list[dict], baseline: list[dict], only_who: set | None) -> tuple[list[dict], list[dict], int, int]:
    """Shows the requests an AI attacker's recording causes Snare to send (the pages to try as account B and signed out, then the pages whose answers
    are only compared) and returns (plan, baseline, skipped by the person, refused because they left the address). A None answer is a skip;
    an answer whose path no longer passes the origin and path rules is dropped, never sent."""
    who = " and ".join(w for w in ("account B", "signed out") if only_who is None or access.ATTACKER_OF[w] in only_who)
    items = [{"method": r["method"], "path": _path_of(r["url"]), "as": who, "why": f"account A read this while recording: {sentence}"} for r in plan]
    items += [{"method": r["method"], "path": _path_of(r["url"]), "as": who, "why": "account A also read this; it shows what each account sees anyway"}
              for r in baseline]
    answered = approve(items)
    skipped = refused = 0
    kept: list[dict | None] = []
    for row, item in zip([*plan, *baseline], answered):
        sent = approve_mod.resolve(url, item) if item is not None else None
        if item is None:
            skipped += 1
        elif sent is None:
            refused += 1
        kept.append({**row, "url": sent} if sent else None)
    rows = [r for r in kept if r]
    split = sum(1 for r in kept[:len(plan)] if r)
    return rows[:split], rows[split:], skipped, refused


def _path_of(url: str) -> str:
    u = urlparse(url)
    return (u.path or "/") + (f"?{u.query}" if u.query else "")


def execute_attack(job: RunJob, secrets: JobSecrets, workdir: Path, engines: AttackEngines, reporter=None, scanners: bool = True,
                   approve=None) -> RunOutcome:
    """scanners=False runs only the plain-English checks: no Nuclei and no pentesting engine (the local command). approve (snare check --approve) is called with
    the requests Snare is about to send because of what the model recorded and returns the ones the person let through (None skips one)."""
    from snare_scanner.engines.common import set_extra_headers
    set_extra_headers(secrets.headers)
    from snare_scanner.runner import Reporter
    reporter = reporter or Reporter()
    started = time.monotonic()
    url = job.target_url or ""
    host = urlparse(url).hostname or ""
    findings: list[Finding] = []
    results: list[dict] = []
    recordings: dict[str, dict] = {}
    tally = CallTally()

    def stopped() -> RunOutcome:
        results.append({"engine": "snare", "outcome": "stopped", "title": "Stopped by a person", "detail": {}})
        return RunOutcome(status="done", findings=findings, results=results, machine_seconds=int(time.monotonic() - started), error=None,
                          summary={"findings": len(findings), "stopped": True, "cache": cache_counts(results), "model_calls": tally.total}, recordings=recordings, closable_kinds=[])

    if scanners:
        if reporter.progress("Looking for known issues"):
            return stopped()
        try:
            found = engines.nuclei(url, workdir)
            findings += found
            results.append({"engine": "nuclei", "outcome": "fail" if found else "pass",
                            "title": f"{len(found)} known issue(s) found" if found else "No known issues found", "detail": {}})
        except RuntimeError as e:
            results.append({"engine": "nuclei", "outcome": "needs_look", "title": str(e), "detail": {}})

    secrets = secrets.model_copy(update={"accounts": retarget_accounts(secrets.accounts, job.base_url or url, url)})
    have_accounts = {"A", "B"} <= set(secrets.accounts)
    env = _env(secrets)
    for check in job.checks:
        if check.get("kind") == "works":
            # A journey needs the local command's model session; the hosted path has no code for it, so it says so and does not record it.
            results.append({"engine": "e2e", "outcome": "skipped", "title": check["sentence"], "check_id": check["id"],
                            "detail": {"reason": "Regular-use journeys (kind: works) run only from the local command for now (early access)."}})
            continue
        if check.get("kind") not in ("access", "abuse"):
            continue
        if reporter.progress(f"Checking: {check['sentence']}"):
            return stopped()
        if not have_accounts:
            results.append({"engine": "e2e", "outcome": "needs_look", "title": check["sentence"], "check_id": check["id"],
                            "detail": {"reason": "Add test accounts A and B to run this check."}})
            continue
        only_who = set(check["attackers"]) if check.get("attackers") else None  # the file's own front matter narrows who is tried
        d = workdir / f"check-{check['id']}"
        d.mkdir(parents=True, exist_ok=True)
        cache = (job.recordings.get(check["id"]) or {}).get("files", {})
        # One identity per saved app, so a recording made on the saved address also replays on a pull request preview.
        e2e.write_project(d, url, secrets.accounts, secrets.model_provider or "openrouter", check, cache,
                          identity=f"snare-{job.target_id}" if job.target_id else "",
                          model_id=secrets.model_id, endpoint=secrets.model_endpoint, max_model_calls=job.caps.get("maxModelCalls"))
        report = engines.record(check, d, env)
        tally.add(report)
        cache_state = e2e.cache_outcome(report, bool(cache))
        steps = e2e.run_steps(report, forbidden=[x.get("password") or "" for x in secrets.accounts.values()])
        video = e2e.find_video(d, report)
        if video:
            reporter.video(check["id"], video)
        outcome, reason = e2e.parse_e2e_report(report, secrets.model_provider)
        if outcome != "pass":
            reason = e2e.refused_reason(d) or reason
            results.append({"engine": "e2e", "outcome": "needs_look", "title": check["sentence"], "check_id": check["id"],
                            "detail": {"reason": reason, "cache": cache_state}})
            continue
        requests = e2e.read_requests(d, url)
        passwords = [x.get("password") or "" for x in secrets.accounts.values()]
        recordings[check["id"]] = {"files": e2e.read_cache(d, forbidden=passwords), "routes": sorted({urlparse(r["url"]).path for r in requests}),
                                   "content_hash": check.get("content_hash")}
        plan = access.replay_plan(requests, host)
        # Requests without ids show what each session sees anyway: its own baseline, so shared data is never called a leak.
        baseline = [r for r in requests if r["method"] == "GET" and r not in plan][:CRAWL_BASELINE]  # account A's lists are among these
        burst = None
        if check["kind"] == "abuse":
            target = next((r for r in requests if r["method"] in ("POST", "PUT", "PATCH")), None)
            burst = {**target, "times": 20} if target else None
        skipped = refused = 0
        if approve is not None and check["kind"] == "access" and plan:
            plan, baseline, skipped, refused = gate_replays(approve, url, check["sentence"], plan, baseline, only_who)
            if not plan:
                why = (f"All the requests for this check were {approve_mod.SKIPPED}, so nothing was sent and nothing was checked." if not refused else
                       "The requests for this check were skipped or refused (an edited path left the address or broke the path rules), so nothing was sent and nothing was checked.")
                results.append({"engine": "e2e", "outcome": "needs_look", "title": check["sentence"], "check_id": check["id"],
                                "detail": {"reason": why, "cache": cache_state}})
                continue
        e2e.write_replay(d, plan + baseline, burst, url=url)
        tally.add(engines.replay(d, env))
        got = e2e.read_replay(d)
        recorded_a = e2e.read_recorded(d)
        if check["kind"] == "access" and not plan:
            results.append({"engine": "e2e", "outcome": "needs_look", "title": check["sentence"], "check_id": check["id"],
                            "detail": {"reason": "Snare found no records of account A to try as account B. Make the check name a page that shows A's own data and has a record id in its address, like /invoices/4821.",
                                       "cache": cache_state}})
            continue
        if check["kind"] == "access":
            # Every planned page needs an answer as B and signed out. A missing file or a fetch that threw (status 0) is not a refusal.
            for label, key in (("account B", "B"), ("signed out", "anon")):
                if only_who is not None and access.ATTACKER_OF[label] not in only_who:
                    continue
                answered = {x["url"] for x in got[key] if x["status"] != 0}
                if any(p["url"] not in answered for p in plan):
                    results.append({"engine": "e2e", "outcome": "needs_look", "title": check["sentence"], "check_id": check["id"],
                                    "detail": {"reason": f"Snare could not replay as {label}, so it cannot say whether the data is protected.",
                                               "cache": cache_state}})
                    break
            else:
                label = None
            if label:
                continue
        leaks = access.find_leaks(got["A"], got["B"], got["anon"], check, only={r["url"] for r in plan}, baseline_urls={r["url"] for r in baseline},
                                 only_who=only_who)
        abuse = access.burst_finding(got["burst"], burst["url"], any(h in burst["url"] for h in PAID_AI_HINT)) if burst else None
        ru = access.regular_use([p["url"] for p in plan], recorded_a, got["A"]) if check["kind"] == "access" else None
        new = leaks + ([abuse] if abuse else []) + (regular_use_findings(ru, check) if ru else [])
        findings += new
        replay_steps = []
        for purl in [p["url"] for p in plan][:10]:
            path = urlparse(purl).path
            a_row = next((x for x in got["A"] if x["url"] == purl), None)
            replay_steps.append({"label": f"Opened {path} as account A", "status": "passed" if a_row and 200 <= a_row["status"] < 300 else "failed", "events": []})
            for who, rows in (("as account B", got["B"]), ("signed out", got["anon"])):
                row = next((x for x in rows if x["url"] == purl), None)
                if not row:
                    continue
                hit = [f for f in leaks if f.proofs and f"GET {path} as " in f.proofs[0].summary and who.split()[-1] in f.title]
                leaked = any(not access.is_unconfirmed(f) for f in hit)
                word = "got A's data" if leaked else "got data Snare could not show is A's" if hit else ("refused" if row["status"] >= 300 or row["status"] == 0 else "allowed, no data of A")
                replay_steps.append({"label": f"Tried it {who}: {word} ({row['status']})", "status": "failed" if leaked else "passed", "events": []})
        if skipped or refused:
            replay_steps.append({"label": f"{skipped + refused} request(s) {approve_mod.SKIPPED} or refused: not sent, not checked", "status": "skipped", "events": []})
        detail = {"replayed": len(plan), "steps": steps + replay_steps, "cache": cache_state}
        if ru:
            detail["regular_use"] = ru  # optional: a consumer that does not know it ignores it
        unsure = [f for f in new if access.is_unconfirmed(f)]
        outcome = "fail" if len(new) > len(unsure) else "needs_look" if unsure or (ru and ru["state"] == "not_checked") or skipped or refused else "pass"
        # The same host on another port is another origin and was sent nothing. An API there was therefore never tried, so no pass.
        unreached = origin_guard.unreached_neighbour(d) if check["kind"] == "access" else None
        if outcome == "pass" and unreached:
            outcome = "needs_look"
            detail["reason"] = unreached
        elif outcome == "needs_look":
            detail["reason"] = (could_not_confirm(unsure) if unsure else
                                f"{skipped + refused} request(s) were {approve_mod.SKIPPED} or refused, so they were not checked." if skipped or refused else ru["reason"])
        results.append({"engine": "e2e", "outcome": outcome, "title": check["sentence"], "check_id": check["id"], "detail": detail})
        shutil.rmtree(d / "node_modules", ignore_errors=True)

    if scanners and secrets.model_key:
        if reporter.progress("Running the AI pentest"):
            return stopped()
        budget = float(job.caps.get("budgetUsd", 2))
        try:
            found = engines.pentest(url, job.mode, budget, secrets.model_provider or "openrouter", secrets.model_key, workdir)
            outcome, reason = ("fail" if found else "pass"), None
        except pentest_engine.EngineIncomplete as e:  # a pentest that did not finish is never "no issues"
            found, outcome, reason = e.findings, "needs_look", e.reason
        findings += found
        title = (f"Pentest did not finish: {reason}" if reason else
                 f"The AI pentest reported {len(found)} issue(s). Snare did not replay them." if found else "Pentest found no issues")
        results.append({"engine": "pentest", "outcome": outcome, "title": title,
                        "detail": {"mode": job.mode, **({"reason": reason} if reason else {})}})

    # Only engines that finished may close earlier findings; a failed sign-in or a timeout must not mark them fixed.
    closable = []
    if any(r["engine"] == "nuclei" and r["outcome"] != "needs_look" for r in results):
        closable.append("live")
    if any(r["engine"] == "pentest" and r["outcome"] != "needs_look" for r in results):
        closable.append("pentest")
    if not any(r["engine"] == "e2e" and r["outcome"] == "needs_look" for r in results):
        closable += ["access", "abuse"]
    return RunOutcome(status="done", findings=findings, results=results, machine_seconds=int(time.monotonic() - started), error=None,
                      summary={"findings": len(findings), "cache": cache_counts(results), "model_calls": tally.total}, recordings=recordings, closable_kinds=closable)


def execute_works(job: RunJob, secrets: JobSecrets, workdir: Path, engines: AttackEngines, reporter=None) -> RunOutcome:
    """The works kind (early access, local command only): sign in as account A, act the sentence out, assert it completed. The model's steps are
    recorded once into the content-hash cache and replayed on later runs. Nothing is replayed as B or signed out, and no scanner runs."""
    from snare_scanner.engines.common import set_extra_headers
    set_extra_headers(secrets.headers)
    from snare_scanner.runner import Reporter
    reporter = reporter or Reporter()
    started = time.monotonic()
    url = job.target_url or ""
    findings: list[Finding] = []
    results: list[dict] = []
    recordings: dict[str, dict] = {}
    secrets = secrets.model_copy(update={"accounts": retarget_accounts(secrets.accounts, job.base_url or url, url)})
    env = _env(secrets)
    tally = CallTally()
    passwords = [x.get("password") or "" for x in secrets.accounts.values()]
    for check in [c for c in job.checks if c.get("kind") == "works"]:
        row = {"engine": "e2e", "title": check["sentence"], "check_id": check["id"]}
        if reporter.progress(f"Acting out: {check['sentence']}"):
            results.append({**row, "outcome": "needs_look", "detail": {"reason": "Stopped by a person."}})
            break
        if "A" not in secrets.accounts:
            results.append({**row, "outcome": "needs_look", "detail": {"reason": "Add test account A to run this journey."}})
            continue
        d = workdir / f"works-{check['id']}"
        d.mkdir(parents=True, exist_ok=True)
        cache = (job.recordings.get(check["id"]) or {}).get("files", {})
        e2e.write_project(d, url, {"A": secrets.accounts["A"]}, secrets.model_provider or "openrouter", check, cache,
                          identity=f"snare-{job.target_id}" if job.target_id else "", model_id=secrets.model_id, endpoint=secrets.model_endpoint, journey=True,
                          max_model_calls=job.caps.get("maxModelCalls"))
        report = engines.record(check, d, env)
        tally.add(report)
        cache_state = e2e.cache_outcome(report, bool(cache), title="works")
        state, step, reason = e2e.parse_works(report, secrets.model_provider, forbidden=passwords)
        why = e2e.refused_reason(d)
        # A journey that failed where Snare held something back is not the app's fault: NOT CHECKED, with what was not followed.
        if why and (state == "needs_look" or (state == "fail" and origin_guard.blocked_something_needed(d, "works"))):
            state, reason = "needs_look", why
        steps = e2e.run_steps(report, "works", forbidden=passwords)
        detail = {"steps": steps, "cache": cache_state}
        if state == "pass":
            recordings[check["id"]] = {"files": e2e.read_cache(d, forbidden=passwords), "routes": [], "content_hash": check.get("content_hash")}
        elif state == "fail":
            findings.append(Finding(
                fingerprint=fingerprint("works", check["id"]), lane="basics", kind="works", title=f"Regular use broken: {check['sentence']}",
                impact="A regular signed-in user could not finish this journey. A change that stops attackers must not stop real use.",
                severity="high", proven=False, proof_level=None,  # the browser engine's judgement of a model-driven run, not a replay
                proofs=[Proof(kind="live_request", summary=f"Account A could not complete this journey. Failing step: {step}", detail={"step": step})],
                locations=[], fix="Run the journey by hand as account A, find the step that no longer works, and fix it without reopening the access the attack file blocks."))
            detail["reason"] = reason
        else:
            detail["reason"] = reason
        results.append({**row, "outcome": {"pass": "pass", "fail": "fail"}.get(state, "needs_look"), "detail": detail})
        shutil.rmtree(d / "node_modules", ignore_errors=True)
    return RunOutcome(status="done", findings=findings, results=results, machine_seconds=int(time.monotonic() - started), error=None,
                      summary={"findings": len(findings), "cache": cache_counts(results), "works": True, "model_calls": tally.total}, recordings=recordings, closable_kinds=[])


CRAWL_CHECK = {"id": "crawl", "sentence": "An account's data stays private on the pages a crawl can reach", "kind": "access"}
CRAWL_BASELINE = 25  # a crawl reaches many pages without a record id; each one is one more way to see which values are shared

ROLE_WORDS = {"MEMBER": "the member account (MEMBER)", "ADMIN": "the admin account (ADMIN)"}
PUBLIC_WORDS = "a signed-out visitor (public paths)"
INTENDED_HINT = " If this restriction is intended, add the path to intended_refusals in snare.scope.toml."


def control_findings(who: str, control: dict, check: dict) -> list[Finding]:
    """One proven finding for each page a role account or a signed-out visitor could open before and cannot now."""
    out = []
    for b in control.get("broken", []):
        public = b.get("why") == "refused a signed-out visitor"
        before = "" if public else f" ({b.get('before')} in its last finished run)"
        out.append(Finding(
            fingerprint=fingerprint("regular_use", check["id"], who, b["path"]), lane="security", kind="access",
            title=f"Breaks regular use: {who} can no longer open {b['path']}",
            impact=(f"{b['path']} is listed under public in snare.scope.toml, but a signed-out visitor was refused." if public else
                    f"{who.capitalize()} opened {b['path']} in its last finished run and is refused now. A fix that locks out the people who should get in is not a fix."),
            severity="high", proven=True, proof_level="live",
            proofs=[Proof(kind="live_request", summary=f"GET {b['path']} as {who} in a fresh session returned {b['after']}{before}: {b['why']}",
                          detail={"before": b.get("before"), "after": b["after"], "path": b["path"]})],
            locations=[], fix=(f"Let {who} open {b['path']} again. Block only the accounts that must not see it."
                               + ("" if public else INTENDED_HINT))))
    return out


def replay_steps(plan: list[dict], got: dict[str, list[dict]]) -> list[dict]:
    """The crawl's replays for the HTML report: one step per request and identity, `METHOD path as <who> -> status`, no bodies. For account B and
    signed out the status is answered (a 200s answer) or refused; whether an answer was a leak is the finding's job, not the step's. A path is the address without the host."""
    out = []
    for who, key in (("account A", "A"), ("account B", "B"), ("signed out", "anon")):
        status = {x["url"]: x["status"] for x in got.get(key, [])}
        for p in plan[:40]:
            s = status.get(p["url"])
            if s is None or s == 0:
                continue
            u = urlparse(p["url"])
            ok = 200 <= s < 300
            out.append({"label": f"{p.get('method', 'GET')} {u.path or '/'}{'?' + u.query if u.query else ''} as {who} -> {s}",
                        "status": ("passed" if ok else "failed") if key == "A" else ("answered" if ok else "refused"), "events": []})
    return out


def execute_crawl(job: RunJob, secrets: JobSecrets, workdir: Path, engines: AttackEngines, reporter=None, click: bool = False, *,
                  public: tuple[str, ...] = (), paths: tuple[str, ...] = (), baseline: dict[str, list[dict]] | None = None,
                  intended: tuple[str, ...] = ()) -> RunOutcome:
    """The local None model: no model chooses pages. Sign in as A and B by filling the form, follow same-origin links as A, then replay the
    reads that show a record as B and signed out and compare them (the same replay and comparison as execute_attack). The result is one row.
    Role accounts beyond A and B (MEMBER, ADMIN) replay the same pages as extra regular-use controls, compared with their own last finished
    run (`baseline`: label to saved answers; A's saved answers stand in for its recording where they exist). `public` paths must open signed
    out and are never compared as leaks. `intended` (snare.scope.toml intended_refusals) are path prefixes a role account may now be refused. Nothing here is used by the hosted path."""
    from snare_scanner.engines.common import set_extra_headers
    set_extra_headers(secrets.headers)
    from snare_scanner.runner import Reporter
    reporter = reporter or Reporter()
    started = time.monotonic()
    url = job.target_url or ""
    host = urlparse(url).hostname or ""
    baseline = baseline or {}
    tally = CallTally(model=False)  # the crawl chooses no model, so a missing report counts no calls

    def done(outcome: str, title: str, reason: str | None = None, crawl: dict | None = None, findings: list[Finding] | None = None,
             replayed: int = 0, steps: list | None = None, ru: dict | None = None, controls: list | None = None,
             answers: dict | None = None, listed: int = 0) -> RunOutcome:
        detail = {"reason": reason, "crawl": crawl or {}, "replayed": replayed, "steps": steps or []}
        if ru:
            detail["regular_use"] = ru
        if controls:
            detail["controls"] = controls
        if answers:
            detail["answers"] = answers
        if listed:
            detail["listed"] = listed
        return RunOutcome(status="done", findings=findings or [], results=[{"engine": "crawl", "outcome": outcome, "title": title, "check_id": "crawl", "detail": detail}],
                          machine_seconds=int(time.monotonic() - started), error=None, summary={"findings": len(findings or []), "crawl": True, "model_calls": tally.total},
                          recordings={}, closable_kinds=[])

    title = "Pages reached by following links (no model)"
    if reporter.progress("Signing in and following links (no model)"):
        return done("needs_look", title, "Stopped by a person.")
    secrets = secrets.model_copy(update={"accounts": retarget_accounts(secrets.accounts, job.base_url or url, url)})
    roles = [label for label in ROLE_WORDS if label in secrets.accounts]
    d = workdir / "crawl"
    d.mkdir(parents=True, exist_ok=True)
    e2e.write_crawl_project(d, url, secrets.accounts, identity=f"snare-{job.target_id}" if job.target_id else "", click=click, paths=paths)
    env = _env(secrets)
    report = engines.record(CRAWL_CHECK, d, env)
    tally.add(report)
    crawl = e2e.read_crawl(d)
    outcome, _ = e2e.parse_e2e_report(report, secrets.model_provider, title="crawl")
    failed = e2e.failed_setups(report)
    if failed and failed <= set(roles):
        # A role account that cannot sign in must not stop the crawl: only the crawl's own result decides whether it finished.
        crawl_result = e2e._result(report, "crawl")
        outcome = "pass" if crawl_result and crawl_result.get("status") == "passed" else "needs_look"
    if failed & {"A", "B", "?"}:
        elsewhere = e2e.refused_reason(d, tuple(f"sign in {x}" for x in sorted(failed)))
        return done("needs_look", title, elsewhere or "Snare could not fill in the sign-in form for a test account. A crawl handles a plain form only: a user name or email field, "
                    "a password field and a button, with no captcha, code or second step. Check the account details, and set SNARE_SIGN_IN_URL if the form is not at /login.", crawl)
    seen = len(crawl.get("visited", []))
    left = e2e.refused_reason(d, ("crawl",)) if crawl.get("elsewhere") else None
    if outcome != "pass" or not crawl:
        return done("needs_look", title, "The crawl did not finish, so Snare cannot say what it reached. Run again; if it keeps happening, run with SNARE_DEBUG=1.", crawl)
    if seen < 2:
        return done("needs_look", title, left or f"The crawl reached only {seen} page{'' if seen == 1 else 's'} after signing in, which is too few to compare. "
                    "The app may show everything on one page, open pages only through buttons, or sign out when a page is opened.", crawl)
    public_urls = list(dict.fromkeys(urljoin(url, p) for p in public))
    requests = [r for r in e2e.read_requests(d, url) if r["url"] not in public_urls]  # public pages are meant to be public: never a leak
    plan = access.replay_plan(requests, host)
    baseline_rows = [r for r in requests if r["method"] == "GET" and r not in plan][:CRAWL_BASELINE]
    if not plan:
        return done("needs_look", title, "The pages the crawl reached show no records of account A with an id in the address, like /invoices/4821, "
                    "so there is nothing to try as account B. The links may not lead to them: a model-driven run can open them by following your sentence.", crawl)
    if reporter.progress("Trying what the crawl saw as account B and signed out"):
        return done("needs_look", title, "Stopped by a person.", crawl)
    signed_in_roles = tuple(label for label in roles if label not in failed)
    extra_reads = [{"method": "GET", "url": u, "headers": {}, "postData": None} for u in public_urls]
    e2e.write_replay(d, plan + baseline_rows + extra_reads, None, extra=signed_in_roles, url=url)
    tally.add(engines.replay(d, env))
    got = e2e.read_replay(d, extra=tuple(roles))
    planned = {p["url"] for p in plan}
    for label, key in (("account B", "B"), ("signed out", "anon")):
        answered = {x["url"] for x in got[key] if x["status"] != 0}
        if any(p["url"] not in answered for p in plan):
            return done("needs_look", title, f"Snare could not replay as {label}, so it cannot say whether the data is protected.", crawl)
    leaks = access.find_leaks(got["A"], got["B"], got["anon"], CRAWL_CHECK, only=planned, baseline_urls={r["url"] for r in baseline_rows})
    page_urls = [p["url"] for p in plan] + [r["url"] for r in baseline_rows]
    saved_a = baseline.get("A", [])
    before_a = list({**{r["url"]: r for r in e2e.read_recorded(d)}, **{r["url"]: r for r in saved_a}}.values())
    saved_urls = {r["url"] for r in saved_a}
    ru = access.regular_use([p["url"] for p in plan] + [r["url"] for r in baseline_rows if r["url"] in saved_urls], before_a, got["A"])
    controls: list[dict] = []
    control_found: list[Finding] = []
    for label in roles:
        who = ROLE_WORDS[label]
        if label in failed or not got.get(label):
            reason = ((e2e.refused_reason(d, (f"sign in {label}",)) or
                       f"Snare could not sign in as {label} by filling the form. Check SNARE_{label}_USERNAME and SNARE_{label}_PASSWORD.") if label in failed
                      else f"Snare could not replay as {who}.")
            controls.append({"who": who, "kind": "role", "state": "not_checked", "checked": 0, "total": 0, "broken": [], "reason": reason})
            continue
        c = {"who": who, "kind": "role", **access.role_use(page_urls, baseline.get(label, []), got[label], who, intended)}
        controls.append(c)
        control_found += control_findings(who, c, CRAWL_CHECK)
    if public_urls:
        c = {"who": PUBLIC_WORDS, "kind": "public", **access.public_use(public_urls, got["anon"])}
        controls.append(c)
        control_found += control_findings(PUBLIC_WORDS, c, CRAWL_CHECK)
    answers = {label: got[label] for label in ("A", *signed_in_roles) if got.get(label)}
    idless = [r["url"] for r in baseline_rows]
    lists = access.find_list_leaks(got["A"], got["B"], got["anon"], CRAWL_CHECK, idless, set(idless))
    answered = lambda rows: {x["url"] for x in rows if x["status"] != 0}
    listed = len(set(idless) & answered(got["A"]) & answered(got["B"]))
    new = leaks + lists + regular_use_findings(ru, CRAWL_CHECK) + control_found
    steps = replay_steps(plan, got)
    unsure = [f for f in new if access.is_unconfirmed(f)]
    if len(new) == len(unsure) and (unsure or ru["state"] == "not_checked"):
        return done("needs_look", title, could_not_confirm(unsure) if unsure else ru["reason"], crawl, new, replayed=len(plan), ru=ru,
                    controls=controls, answers=answers, listed=listed, steps=steps)
    return done("fail" if new else "pass", title, None, crawl, new, replayed=len(plan), ru=ru, controls=controls, answers=answers, listed=listed, steps=steps)
