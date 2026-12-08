"""snare check "<what you want checked>": the one front door. It reads your words and what changed, prints a plan (what is on, what is off and
why, the most model calls and the time it could take), asks before spending model calls, then runs exactly those lanes through check_local.
Nothing here sends a request to your app before the plan is shown, and `--plan` sends nothing at all. `snare attack` is unchanged."""
from __future__ import annotations

import json
import re
import shutil
import sys
import time
from pathlib import Path
from typing import Callable, Mapping, TextIO

import io
import subprocess
from datetime import datetime, timezone

from snare_scanner import approve as approve_mod, attack_files, gate_info, attacker as attacker_mod, changes, conductor, crowd, crowd_cli, history, html_report, local_cache, pr_comment
from snare_scanner.engines import models
from snare_scanner.lanes import baseline, registry, runlog
from snare_scanner.lanes.scope import read_scope
from snare_scanner.lanes.shape import hide
from snare_scanner.local import PROJECT_MARKERS, _report_stamp, check_local, compared, run_rerun
from snare_scanner.local_report import REPORT_DIR, _version
from snare_scanner.local_settings import KEYS, SHELL_ONLY, read_env_file, read_settings
from snare_scanner.local_target import is_local, target_problem
from snare_scanner.pr import read_small

DEFAULT_BUDGET_MINUTES = 15
MAX_BUDGET_MINUTES = 240
MAX_MODEL_CALLS = 1000
BUDGET = re.compile(r"(\d{1,3})\s*(m|min|mins|minutes?|h|hours?)?", re.I)
GENERIC = {"api", "app", "the", "and", "for", "page", "pages", "route", "routes", "get", "can", "see", "own"}
REMOTE_CROWD_USERS = 5
NO_TERMINAL = ("This plan could use up to {n} model calls and there is no terminal to ask in. Run it with --yes (and --max-model-calls {cap}) "
               "if you agree, or pass the plan id shown above with --plan-id.")
NO_TERMINAL_ATTACKER = ("This plan would start the AI attacker (up to {cap} of your model) and could use up to {n} Snare model calls, and there is no "
                        "terminal to ask in. Run it with --yes if you agree, or pass the plan id shown above with --plan-id. --no-attacker leaves "
                        "the attacker out.")
STALE_PLAN = "The plan changed since it was shown (it is now {now}, you passed {given}). Nothing was sent. Read the plan above, then run it again."
LIMIT_RANGE = "--limit must be a whole number from {lo} to {hi}."
NO_TERMINAL_APPROVE = approve_mod.NO_TERMINAL
NOTHING_ON = ("Nothing attack-related is on in this plan, so Snare checked nothing it could call safe. "
              "Verdict: INCOMPLETE. Name what to check (login, chat, data, api, secrets, dependencies, injection) or change something first.")
NOT_ATTACKED = "No attack lane ran in this check, so it cannot read CLEAR. Verdict: INCOMPLETE."


def parse_budget(text: str) -> int | None:
    """'10m', '10', '2h' as minutes (1 to 240), or None when it is not a usable budget."""
    m = BUDGET.fullmatch((text or "").strip())
    if not m:
        return None
    n = int(m.group(1)) * (60 if (m.group(2) or "").lower().startswith("h") else 1)
    return n if 1 <= n <= MAX_BUDGET_MINUTES else None


def _words(text: str) -> set[str]:
    return {w for w in re.split(r"[^a-z0-9]+", text.lower()) if len(w) >= 3 and w not in GENERIC}


def related(a: attack_files.AttackFile, routes: tuple[str, ...]) -> bool:
    """An attack file is related to a change when its words (sentence, file name, tags) share a word with a changed route's segments.
    With no changed route to compare (a change that touched no file-based route) nothing can be ruled out, so it counts as related."""
    if not routes:
        return True
    segments = set().union(*(_words(r) for r in routes))
    return bool(segments & (_words(a.sentence) | _words(Path(a.path).stem) | {t for tag in a.tags for t in _words(tag)}))


def read_open_findings(repo: Path) -> list[dict]:
    """The last run's findings (id, lane, attack_file) from .snare/runs/latest.json; [] when there is none or it cannot be trusted."""
    text = read_small(repo / ".snare" / "runs" / "latest.json", 2_000_000)
    try:
        rows = json.loads(text).get("findings") if text else None
    except (ValueError, AttributeError):
        rows = None
    return [r for r in rows if isinstance(r, dict) and isinstance(r.get("id"), str)] if isinstance(rows, list) else []


def read_changed(repo: Path, since: str | None) -> tuple[changes.Changed | None, str | None]:
    """--since REF when given (a bad one is a problem). Otherwise the merge base with origin/HEAD, else HEAD (only uncommitted and new files),
    else no change at all (not a git repository)."""
    if since:
        return changes.read(repo, since)
    for ref in ("origin/HEAD", "HEAD"):
        found, problem = changes.read(repo, ref)
        if problem is None:
            return found, None
    return None, None


def _git(repo: Path, *args: str) -> str:
    git = shutil.which("git")
    if git is None:
        return ""
    try:
        r = subprocess.run([git, "-c", "core.fsmonitor=false", "-C", str(repo), *args], capture_output=True, text=True, timeout=10)
    except (OSError, subprocess.SubprocessError):
        return ""
    return r.stdout.strip() if r.returncode == 0 else ""


def _lane_seconds(result) -> dict[str, float]:
    """Seconds each lane or attack file took in this run, keyed like the plan's steps (a lane name, or an attack file path)."""
    out: dict[str, float] = {}
    if result is None:
        return out
    for l in result.lanes:
        if l.seconds is not None:
            out[l.name] = out.get(l.name, 0.0) + l.seconds
    for r in result.rows:
        if r.seconds is not None:
            out["crawl" if r.crawl is not None else r.path] = r.seconds
    return out


def append_history(repo: Path, plan, code: int, seconds: float, result=None, report: dict | None = None, secrets=(), request: str | None = None,
                   extra_findings=()) -> bool:
    """One line in .snare/runs/history.jsonl for this round: ids, line states and numbers only (see history.py). A run that could not start
    (code 2) is not a round. False when nothing was written (a secret would have been in the line, or .snare is not writable)."""
    if code not in (0, 1, 3):
        return False
    lines = ((report or {}).get("verdict") or {}).get("lines") or []
    ids = [f.id for f in (result.findings if result is not None else [])] + list(extra_findings)
    line = history.entry(plan=plan.plan_id, request=plan.request if request is None else request, branch=_git(repo, "rev-parse", "--abbrev-ref", "HEAD"),
                         commit=_git(repo, "rev-parse", "--short", "HEAD"), overall=("CLEAR", "HOLD", "COULD NOT START", "INCOMPLETE")[code] if code != 2 else "",
                         lines=lines, findings=list(dict.fromkeys(ids)), calls=int((report or {}).get("model_calls") or 0), seconds=seconds,
                         lanes=_lane_seconds(result), at=datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"))
    return history.append(repo, line, list(secrets))


def _recheck_lines(open_findings: list[dict], replayed: list[dict], result, reruns: list[tuple[str, int]], url: str) -> list[str]:
    """One line per open finding, in run_rerun's words: no longer reproduces, still reproduces, or could not be checked again."""
    on = f" on {url}" if url else ""
    texts = {f["id"]: t for f, (t, _) in zip(replayed, reruns)}
    lines = []
    for f in open_findings:
        fid, lane = f["id"], f.get("lane")
        if fid in texts:
            lines.append(texts[fid])
        elif result is None:
            lines.append(f"{fid} could not be checked again{on}: nothing ran.")
        elif any(x.id == fid and x.confirmed == "unconfirmed" for x in result.findings):
            lines.append(f"{fid} could not be checked again{on}: Snare could not show whose data came back.")
        elif any(x.id == fid for x in result.findings):
            lines.append(f"{fid} still reproduces{on}: {str(f.get('title') or '')[:200]}.")
        else:
            only = f.get("attack_file") if lane in ("access", "works") else None
            if lane in ("access", "works", "crawl"):
                done = compared(result.rows, lane, only, f)
            else:
                done = any(l.name == lane and l.state == "ran" for l in result.lanes)
            lines.append(f"{fid} no longer reproduces{on}." if done else
                         f"{fid} could not be checked again{on}: the {lane} lane did not finish (NOT CHECKED in the report below).")
    return lines


def recheck_item(f: dict, entry: dict | None) -> dict:
    """What --approve shows before a recheck sends an AI attacker finding's request again: its captured request when Snare proved it from
    that, else the path it replayed as accounts."""
    own = (entry or {}).get("candidate")
    own = own if isinstance(own, dict) and own.get("replay_with") == "exploit" else {}
    return {"method": "GET", "path": own.get("path") or (entry or {}).get("replay") or "/",
            "as": "account B and signed out" if own.get("class", "access-read") == "access-read" else "a signed-out visitor",
            "why": f"checking again: {f.get('title') or f['id']} (reported by the AI attacker lane, replayed by Snare)"}


def _ask_terminal(question: str) -> str:
    return input(question)


def run_check(repo: Path, url: str | None, request: str, *, since: str | None = None, plan_only: bool = False, yes: bool = False,
              plan_id: str | None = None, max_model_calls: int | None = None, budget: str | None = None, swarm: bool = False,
              deep: bool = False, approve: bool = False, fmt: str = "text", allow_remote: bool = False, verbose: bool = False,
              env: Mapping[str, str], out: TextIO, err: TextIO, ask: Callable[[str], str] | None = None,
              limit: int = pr_comment.DEFAULT_LIMIT, recheck: bool = False, no_attacker: bool = False, **run_options) -> int:
    def stop(*texts: str) -> int:
        for t in texts:
            print(t, file=err, flush=True)
        return 2

    request = (request or "").strip()
    url = url or ""
    open_findings: list[dict] = []
    decision = None
    if recheck:  # R1: the lanes of the last run's open findings, filed under the request that run was made for
        meta = runlog.read_meta(repo)
        open_findings = read_open_findings(repo)
        if meta is None or not open_findings:
            return stop(conductor.NOTHING_TO_RECHECK)
        request, url = meta["request"], url or meta["url"]
    if max_model_calls is not None and not 0 <= max_model_calls <= MAX_MODEL_CALLS:
        return stop(f"--max-model-calls needs a whole number from 0 to {MAX_MODEL_CALLS} (0 runs the lanes that use no model).")
    minutes = DEFAULT_BUDGET_MINUTES
    if budget is not None:
        minutes = parse_budget(budget)
        if minutes is None:
            return stop(f"--budget needs a time from 1m to {MAX_BUDGET_MINUTES}m, like 10m ({budget[:20]!r} is not one).")
    if url:
        problem = target_problem(url, allow_remote, repo)  # first: a refused address gets nothing, not even a plan that reads this folder
        if problem:
            return stop(problem)
    tty = ask is not None or sys.stdin.isatty()
    if approve and not tty:
        return stop(NO_TERMINAL_APPROVE)
    comment = fmt == "pr-comment"
    if comment and not pr_comment.MIN_LIMIT <= limit <= pr_comment.MAX_LIMIT:
        return stop(LIMIT_RANGE.format(lo=pr_comment.MIN_LIMIT, hi=pr_comment.MAX_LIMIT))

    manifests = registry.manifests()
    known = list(manifests)
    scope, problems = read_scope(repo, known)
    if problems:
        return stop(*problems)
    which = (run_options.get("tools") or {}).get("which", shutil.which)
    file_values, _ = read_env_file(repo)
    changed, problem = (None, None) if recheck else read_changed(repo, since)
    if problem:
        return stop(problem)
    vals = {**file_values, **{k: v for k, v in env.items() if k.startswith("SNARE_")}}
    who = vals.get("SNARE_A_USERNAME") or ""
    found, _ = attack_files.load_dir(repo)
    routes = changed.routes if changed is not None else ()
    files = [(a.path, bool(who) and local_cache.load(repo, local_cache.key(a.content_hash, url, who)) is not None, related(a, routes))
             for a in found if a.kind == "access"]
    crowd_ready = bool(which("k6") and who and url and baseline.load(repo, url, "A", who))
    replayed = [f for f in open_findings if f.get("lane") in runlog.REPLAYED]  # Pentesting engine and API findings: checked by replaying one request, never by running the lane again
    s = conductor.signals(repo, changed, env=env, which=which, file_values=file_values, scope=scope, text="" if recheck else request,
                          open_findings=[f for f in open_findings if f not in replayed] if recheck else read_open_findings(repo),
                          cached={p for p, c, _ in files if c}, crowd_ready=crowd_ready, last_seconds=history.last_seconds(history.read(repo)))
    project = any((repo / m).exists() for m in PROJECT_MARKERS)
    if recheck and not s.open_findings:
        p = conductor.Plan(request, [], [], 0, minutes)  # only replayed findings: nothing to plan, each is replayed on its own below
    else:
        if not recheck:  # a recheck never starts the AI attacker: it sends a finding's own request again, with no model
            asked = deep or "deep" in conductor.intents(request)  # the person named the attacker for this run
            decision = attacker_mod.decide(repo, url, env, scope, which=which, no_attacker=no_attacker,
                                           no_model_calls=max_model_calls == 0 and not asked, asked=asked, planning=plan_only)
        p = conductor.plan(s, text="" if recheck else request, project=project, attack_files=files, max_model_calls=max_model_calls,
                           budget_minutes=minutes, swarm=swarm and not recheck, deep=deep and not recheck and not no_attacker, recheck=recheck,
                           since=changed.ref if (changed is not None and since) else None, attacker=decision)
    if recheck and not p.stop:
        p.request = request  # the round is filed, and the plan id made, under the request the last run was made for
        p.notes.insert(0, "Recheck: only the lanes of the open findings (" + ", ".join(f["id"] for f in open_findings[:6]) +
                       (", ..." if len(open_findings) > 6 else "") + "), then the fix verification.")
    removed = changes.deleted_exploits(repo, changed.ref) if changed is not None else ()
    gone = [changes.deleted_line(f) for f in removed]  # said whatever the plan is; the verdict is not changed by it
    p.notes += gone
    shell = {k: env[k] for k in (*KEYS, *SHELL_ONLY) if env.get(k)}
    secrets = read_settings({**file_values, **shell}, url or "http://localhost", repo)[0].secrets() + (decision.secrets if decision else [])
    label = models.label(s.model) if s.model != "none" else "none"
    text = hide(conductor.render_plan(p, url, label, _version()), secrets)
    if p.stop:  # a stopped plan prints only its reason, so the deleted files are said beside it
        return stop(text, *(hide(line, secrets) for line in gone))
    if recheck:  # the plan's last line names the command that runs it
        text = re.sub(r"Run it: .*$", "Run it: snare recheck (or snare recheck --yes in an agent).", text)
    if not (recheck and not p.steps):
        print(text, file=out if plan_only else err, flush=True)
    if plan_only:
        return 0
    if plan_id is not None and plan_id != p.plan_id:
        return stop(STALE_PLAN.format(now=p.plan_id, given=plan_id[:20]))
    hi = p.calls[1]
    spends = hi > 0 or "pentest" in p.lanes
    if spends and not yes and plan_id is None:
        if not tty:
            if p.attacker_cap:  # not the line above: --max-model-calls 0 would leave the attacker out and change the plan
                return stop(NO_TERMINAL_ATTACKER.format(cap=p.attacker_cap, n=hi))
            return stop(NO_TERMINAL.format(n=hi, cap=hi))
        spend = f"up to {p.attacker_cap}" if p.attacker_cap else "its dollar cap is in the plan"
        extra = f" and the AI attacker's own model ({spend})" if "pentest" in p.lanes else ""
        answer = (ask or _ask_terminal)(f"Run this plan? It may use up to {hi} model calls{extra}. [y/N] ")
        if answer.strip().lower() not in ("y", "yes"):
            print("Not run.", file=err, flush=True)
            return 0
    if not (p.lanes or p.attack_files) and not (recheck and replayed):
        print(NOTHING_ON, file=err if comment else out, flush=True)
        return 3

    # A crawl with no recorded attack file to run means the keyless crawl runs, so no model is chosen for it.
    run_env = dict(env)
    if "crawl" in p.lanes and not p.attack_files:
        run_env["SNARE_MODEL_PROVIDER"] = "none"
    screen = io.StringIO() if recheck else (err if comment else out)  # a recheck prints one line per finding first, then this screen
    options = {k: v for k, v in run_options.items() if k in ("engines", "reach", "tools")}
    started = time.monotonic()
    report_path = repo / REPORT_DIR / "report.json"
    before = _report_stamp(report_path)
    gate = approve_mod.Approver(url, ask or approve_mod.terminal_ask(err), err) if approve else None
    reruns: list[tuple[str, int]] = []
    if recheck and replayed:  # replay the one request of each: no lane runs again, no model
        for f in replayed:
            buf = io.StringIO()
            path = None
            if gate is not None and f.get("lane") == "pentest":  # a request the AI attacker's report causes Snare to send again: the person decides
                entry, _ = runlog.find(repo, f["id"], [*registry.names(), "abuse"])
                item = recheck_item(f, entry)
                try:
                    answer = gate.review([item])[0]
                except approve_mod.StopRun:
                    print(approve_mod.STOPPED, file=err, flush=True)
                    return 3
                if answer is None or approve_mod.resolve(url, answer) is None:
                    reruns.append((f"{f['id']} was {approve_mod.SKIPPED}, so it was not checked again.", 3))
                    continue
                path = answer["path"]
            rc = run_rerun(repo, f["id"], url=url, env=run_env, out=buf, err=err, allow_remote=allow_remote, replay_path=path, **options)
            reruns.append((re.sub(r" Exit code \d\.$", "", buf.getvalue().strip()) or f"{f['id']} could not be checked again.", rc))
    if p.lanes or p.attack_files:
        result = check_local(repo, url, env=run_env, out=screen, err=err, allow_remote=allow_remote, plan=p, model_cap=p.max_model_calls,
                             attack_paths=p.attack_files, verbose=verbose, approve=gate, request=request, attacker=decision,
                             no_attacker=no_attacker, **options)
        code = result.code
    else:
        result, code = None, 0
    if code == 0 and not p.has_attack and not (recheck and not p.steps):
        print(NOT_ATTACKED, file=screen, flush=True)
        code = 3
    if code != 2 and any(rc != 0 for _, rc in reruns):
        code = 1 if any(rc == 1 for _, rc in reruns) else 3 if code != 1 else 1
    if "swarm" in p.lanes and code != 2:
        users = min(crowd.DEFAULT_USERS, REMOTE_CROWD_USERS) if not is_local(_host(url)) else crowd.DEFAULT_USERS
        crowd_code = crowd_cli.check_crowd(repo, url, users=users, minutes=crowd.DEFAULT_MINUTES, seed=None, dry_run=False, allow_remote=allow_remote,
                                           env=run_env, out=screen, err=err, deps=run_options.get("crowd_deps"), reach=run_options.get("reach"))
        crowd_code = 3 if crowd_code == 2 else crowd_code  # the swarm could not start: the attack run still stands, but the check is incomplete
        code = 1 if 1 in (code, crowd_code) else 3 if 3 in (code, crowd_code) else 0
        print(f"Verdict with the swarm: {('CLEAR', 'HOLD', 'COULD NOT START', 'INCOMPLETE')[code]}", file=screen, flush=True)
    wrote = _report_stamp(report_path) not in (None, before)
    report = json.loads(report_path.read_text("utf-8")) if wrote else None
    if recheck:
        for line in _recheck_lines(open_findings, replayed, result, reruns, url):
            print(line, file=out, flush=True)
        if screen.getvalue():
            print(screen.getvalue(), end="", file=out, flush=True)
    appended = append_history(repo, p, code, time.monotonic() - started, result=result, report=report, secrets=secrets, request=request,
                              extra_findings=[f["id"] for f, (_, rc) in zip(replayed, reruns) if rc == 1] if recheck else ())
    if recheck and appended:
        rounds = history.read(repo)
        if history.converged(rounds):
            print(f"Converged after {len(history.rounds(rounds))} rounds.", file=out, flush=True)
        elif history.stop_reason(rounds):
            print(history.stop_reason(rounds), file=out, flush=True)
    if wrote and scope.report.html:
        html_report.generate(repo, secrets, open_it=False)  # the page from this run's report; a refusal leaves no page and the run's verdict stands
    if comment:
        if wrote:
            print(pr_comment.render(report, limit=limit, secrets=secrets, removed=removed, locks=gate_info.read_locks(repo)), end="", file=out, flush=True)
        else:
            print("This run wrote no report, so there is no comment to print.", file=err, flush=True)
    return code


def _host(url: str) -> str:
    from urllib.parse import urlparse
    return urlparse(url).hostname or ""
