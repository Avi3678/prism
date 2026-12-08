"""snare attack on your own machine: runs attacks/*.md against your app with your own test accounts and model key.
No database and no hosted service. plugin/cli/attack.mjs starts it with `uv run python -m snare_scanner.local attack ...`."""
from __future__ import annotations

import argparse
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Callable, Mapping, TextIO
from urllib.parse import unquote, urljoin, urlparse

from snare_scanner.engines import pentest_engine
from snare_scanner import api_signin, approve as approve_mod, attack_files, attacker as attacker_mod, changes, crowd, crowd_cli, exploit_files, html_report, local_cache, pr_comment
from snare_scanner import crowd_session, gate_info, sarif_import
from snare_scanner import suspects as suspects_mod
from snare_scanner.attack import AttackEngines, execute_attack, execute_crawl, execute_works
from snare_scanner.engines.e2e import CRAWL_SKIP, origin_of
from snare_scanner.engines.common import set_extra_headers, test_headers
from snare_scanner.lanes import baseline, registry, runlog
from snare_scanner.lanes.policy import BUDGETS_NOTE, read_policy
from snare_scanner.lanes.scope import path_ok, read_scope, scope_problems, select_lanes
from snare_scanner.lanes.shape import LaneFinding, LaneResult
from snare_scanner.lanes.shape import hide as mask
from snare_scanner.lanes.tool import NOT_INSTALLED, LaneContext, run_lane
from snare_scanner.lanes.verdict import collect, decide
from snare_scanner.local_report import REPORT_DIR, Row, render, render_plan, report_data, write_reports
from snare_scanner.local_report import _version as report_version
from snare_scanner.run_screen import render_screen
from snare_scanner.engines import models
from snare_scanner.local_settings import KEYS, ROLE_LABELS, SHELL_ONLY, TRACKED, env_file_tracked, read_env_file, read_settings, stored_logins
from snare_scanner.local_target import is_local, target_problem
from snare_scanner.runner import Reporter
from snare_scanner.runs import JobSecrets, RunJob

HARNESS = Path(__file__).resolve().parents[3] / "runner" / "e2e"  # scanner/src/snare_scanner/local.py -> the repository root
NOT_READ = ("not checked: no model chose its pages; the crawl checked every linked page instead. "
            "The crawl does not read this sentence: it checked the pages it could reach, not the data this sentence names.")
NEEDS_MODEL = "needs a model: choose one with snare init"
NO_ACCOUNTS = ("Cross-account checks not run: no test accounts. Add two with snare init --accounts (in your own terminal) to check "
               "whether one account can read another's data.")
MODEL_STEP_CAP = 25      # e2e's default per-step budget; one recording is at most 2 x its cap + 4 calls
REPLAY_BOUND = 4         # the two asserts of a replayed recording
MIN_RECORD_STEPS = 5     # a recording given fewer steps than this cannot finish an access attempt, so it is not started
NO_ACCOUNT_LANES = ("surface", "secrets", "deps")
REPO_LANES = ("secrets", "deps")
EXPLOITS_NOT_LISTED = ("snare.scope.toml's lanes list does not include exploits, so the files in exploits/ were not replayed. "
                       'Add "exploits" to lanes to replay them.')
EXPLOITS_LEFT_OUT = "snare.scope.toml's lanes list leaves out exploits"
PROJECT_MARKERS = ("package.json", "pyproject.toml", "requirements.txt", "go.mod", "Gemfile", "Cargo.toml", "composer.json", ".git")
ACCOUNT_PROBES = ("abuse", "matrix")  # probes that sign in as account A; surface needs no account
SKIPPED = {
    "abuse": "Abuse sentences are not read by the local command. The abuse lane checks sign-in limits and the routes under [abuse] in snare.scope.toml: add --lanes abuse.",
    "load": "Load attacks are not part of Snare's security checks, so the local command does not run them.",
}


def _count(n: int, word: str) -> str:
    return f"{n} {word}{'' if n == 1 else 's'}"


def accounts_given(repo: Path, env: Mapping[str, str]) -> bool:
    """True when account A or B is named in the shell or in .snare/local.env. Only the names are looked at here; read_settings checks the rest."""
    values, _ = read_env_file(repo)
    return any(env.get(f"SNARE_{x}_USERNAME") or values.get(f"SNARE_{x}_USERNAME") for x in ("A", "B"))


def matrix_routes_exist(repo: Path, env: Mapping[str, str]) -> bool:
    """True when Snare's source reader finds at least one route in this folder (it reads files only; no request is sent)."""
    from snare_scanner import matrix as matrix_mod

    try:
        return bool(matrix_mod.load_routes(repo, env)[0])
    except Exception:
        return False


def race_rules_ready(repo: Path, env: Mapping[str, str], url: str) -> bool:
    """True when .snare/rules holds a rule file AND the person turned writes on (a burst is a write). Reads files only; nothing is sent."""
    from snare_scanner import request_tool

    folder = repo / ".snare" / "rules"
    if (repo / ".snare").is_symlink() or folder.is_symlink() or not folder.is_dir() or not any(folder.glob("*.toml")):
        return False
    try:
        return request_tool.load(repo, env, url).writes
    except request_tool.Refused:
        return False


def no_account_lanes(repo: Path, which) -> tuple[str, ...]:
    """Signed-out lanes for a run with no test accounts: the repository readers only in a project folder, Nuclei only when installed."""
    project = any((repo / m).exists() for m in PROJECT_MARKERS)
    lanes = tuple(n for n in NO_ACCOUNT_LANES if project or n not in REPO_LANES)
    return lanes + (("web",) if which("nuclei") else ())


def reach(url: str, headers: dict) -> str | None:
    """One GET to the address, to stop before any model call when the app is not running. Any answer, even an error page, counts."""
    import httpx
    try:
        with httpx.Client(trust_env=False) as client:  # the app is on this machine: HTTP_PROXY and friends must not see it
            client.get(url, headers=headers, timeout=10, follow_redirects=False)
        return None
    except httpx.HTTPError:
        return f"Snare could not reach {url}. Start your app, or check the address."


def signed_out_look(url: str, headers: dict, remote: bool, caps, harness: Path, tools: dict | None) -> Callable:
    """The surface lane's browser step: the existing crawl with no account (lanes/probes/browse). A test may pass its own in tools."""
    if tools and "explore" in tools:
        return tools["explore"]
    from snare_scanner.lanes.probes import browse, surface

    return lambda workdir, seconds: browse.explore(url, workdir, harness=harness, headers=headers, remote=remote,
                                                   rate=min(caps.rate_per_second, surface.MAX_RATE), seconds=seconds,
                                                   problem=lambda: harness_problem(harness))


def sign_in_problems(settings, url: str) -> list[str]:
    """The test accounts and SNARE_HEADER go to the sign-in page, so it must be the same address as --url. --allow-remote does not widen this."""
    for a in settings.accounts.values():
        if origin_of(a["sign_in_url"]) != origin_of(url):
            return ["SNARE_SIGN_IN_URL must be a path like /login, or an address with the same host and port as --url. "
                    "Snare never sends your test accounts or SNARE_HEADER to another address."]
        if a.get("api") and origin_of(a["api"]["url"]) != origin_of(url):
            return ["SNARE_SIGN_IN_API must be a path like /api/login, or an address with the same host and port as --url. "
                    "Snare never sends your test accounts or SNARE_HEADER to another address."]
    return []


NODE_RANGE = "Node.js 22.22.3 or newer on Node.js 22, or 24.8 or newer"


def node_version() -> str | None:
    node = shutil.which("node")
    if node is None:
        return None
    try:
        p = subprocess.run([node, "--version"], capture_output=True, text=True, timeout=10)
    except (OSError, subprocess.SubprocessError):
        return None
    return p.stdout.strip().lstrip("v") or None


def node_supported(version: str) -> bool:
    """e2e's own range: ^22.22.3 || >=24.8.0."""
    m = re.fullmatch(r"(\d+)\.(\d+)\.(\d+)", version or "")
    if not m:
        return False
    major, minor, patch = (int(x) for x in m.groups())
    if major == 22:
        return (minor, patch) >= (22, 3)
    if major == 24:
        return minor >= 8
    return major > 24


def _installed(harness: Path, name: str) -> str | None:
    try:
        return json.loads((harness / "node_modules" / name / "package.json").read_text("utf-8")).get("version")
    except (OSError, ValueError, AttributeError):
        return None


def harness_problem(harness: Path, provider: str | None = None, version: Callable[[], str | None] = node_version) -> str | None:
    if shutil.which("npx") is None:
        return "Snare needs Node.js 22.22.3 or newer, with npx, to drive the browser. Install it, then run again."
    if not (harness / "node_modules" / "e2e").is_dir():
        return (f"The browser engine is not installed. Run: snare init --yes --install "
                f"(or: cd {harness} && npm ci && npx playwright-core install chromium)")
    v = version()
    if v is None or not node_supported(v):
        return f"Snare needs {NODE_RANGE} to drive the browser{'' if v is None else f' (this is {v})'}. Install it, then run again."
    missing = [f"{name}@{want}" for name, want in models.packages(provider).items() if _installed(harness, name) != want]
    if missing:
        return f"The {models.label(provider)} model needs {', '.join(missing)} in the browser engine. Run: snare init --yes --install"
    return None


def login_problem(settings, env: Mapping[str, str], harness: Path | None = None, which=None, run=None) -> str | None:
    """A subscription needs e2e's login (or OPENCODE_API_KEY for OpenCode). Checked by name only; tokens are never read out.
    Claude Code and Codex are asked instead: Snare runs the tool's own status command and looks only at its exit code. It never
    opens the tool's credential files and never shows what the tool printed."""
    p = models.providers().get(settings.model_provider or "", {})
    if p.get("kind") == "agent":
        return _agent_problem(p, harness or HARNESS, which or shutil.which, run or subprocess.run)
    if p.get("kind") != "subscription":
        return None
    if p.get("key_env") and settings.model_env.get(p["key_env"]):
        return None
    if p["login"] in stored_logins(env):
        return None
    return f"No {p['label']} sign-in found. Run: snare login {p['login']} (e2e's own sign-in), then run again."


def _agent_problem(p: dict, harness: Path, which, run) -> str | None:
    tool = p["binary"]
    own = harness / "node_modules" / ".bin" / tool  # the copy npm put in Snare's engine folder, as published
    binary = str(own) if own.exists() else which(tool)
    if not binary:
        return (f"{tool} is not installed. Run: snare init --yes --install (it installs the unmodified {tool} from npm into Snare's engine folder), "
                f"or install it yourself, then run: {p['login_command']}")
    signed_out = f"{tool} is not signed in. Run: {p['login_command']} (the tool's own sign-in, in this terminal), then run again."
    try:
        # Only PATH and HOME: the tool finds its own sign-in as it normally does. No shell, no keys, no passwords.
        done = run([binary, *p["status_args"]], capture_output=True, text=True, timeout=30, shell=False,
                   env={k: v for k, v in os.environ.items() if k in ("PATH", "HOME")})
    except (OSError, subprocess.SubprocessError):
        return signed_out
    return None if done.returncode == 0 else signed_out


def _check(a: attack_files.AttackFile) -> dict:
    return {"id": Path(a.path).stem, "sentence": a.sentence, "kind": a.kind, "users": a.users, "content_hash": a.content_hash,
            "attackers": a.attackers}


COMMITTED_ASKS = ("snare.scope.toml lists pentest, but a file committed to the repository cannot turn the AI attacker on, so it did not run. "
                  f"Turn it on on this machine: {attacker_mod.SETUP}")


def _attacker_held(attacker, listed: bool) -> LaneResult | None:
    """The NOT CHECKED row of an AI attacker that was turned on and cannot run, or that only a committed lanes list asked for."""
    if attacker is None:
        return None
    if attacker.state == "blocked" and attacker.why == pentest_engine.NOT_INSTALLED:  # an optional download the person has not made: never a failure
        return LaneResult("pentest", "attackers_blocked", "not_checked", tool="deep-scan", reason=f"{pentest_engine.NOT_INSTALLED}: run snare scan --deep to install it (it asks first)")
    if attacker.state == "blocked":
        return LaneResult("pentest", "attackers_blocked", "not_checked", tool="deep-scan", must_run=True, reason=f"{attacker.why}. Fix: {attacker.fix}")
    if listed and attacker.state == "off":
        return LaneResult("pentest", "attackers_blocked", "not_checked", tool="deep-scan", reason=COMMITTED_ASKS)
    return None


def _attacker_line(attacker, held: LaneResult | None, results: list[LaneResult], scope) -> str:
    """The screen's one line about the AI attacker: what it did, or why it did not run and the fix. "" when this run says nothing about it."""
    if held is not None:
        return f"AI attacker: did not run. {held.reason}"
    ran = next((r for r in results if r.name == "pentest"), None)
    if ran is None:
        return attacker.line if attacker is not None else ""
    if ran.state != "ran":
        return f"AI attacker: did not run or did not finish. {ran.reason}"
    proof = ("Finding nothing is not proof that your app is safe." if not ran.findings else
             "What it reports is not proven unless Snare replayed it.")
    return f"AI attacker: ran, with spend capped at ${scope.budget_usd:g}. {proof}"


@dataclass
class LocalResult:
    code: int
    rows: list[Row] = field(default_factory=list)
    lanes: list[LaneResult] = field(default_factory=list)
    findings: list[LaneFinding] = field(default_factory=list)
    url: str = ""


def commit_label(repo: Path, run=subprocess.run) -> str:
    """The short commit the verdict is for, with a note when files changed since; "this folder" outside git or without a commit."""
    git = shutil.which("git")
    if git is None:
        return "this folder"
    base = [git, "-c", "core.fsmonitor=false", "-C", str(repo)]
    try:
        head = run([*base, "rev-parse", "--short", "HEAD"], capture_output=True, text=True, timeout=10)
        if head.returncode != 0 or not head.stdout.strip():
            return "this folder"
        dirty = run([*base, "status", "--porcelain", "--untracked-files=no"], capture_output=True, text=True, timeout=10)
    except (OSError, subprocess.SubprocessError):
        return "this folder"
    sha = head.stdout.strip()
    return f"{sha} plus uncommitted changes" if dirty.returncode == 0 and dirty.stdout.strip() else sha


MAX_START = 25  # extra start paths for the crawl, at most; they share its 30-page cap


def crawl_paths(scope_paths: tuple[str, ...], changed=None, seeds=()) -> tuple[tuple[str, ...], str]:
    """The crawl's extra start paths, in order: snare.scope.toml's paths, then the routes a change touched, then the paths the spider lane found. Every
    one still passes the scope file's path rule and the crawl's skip rule (never log out, delete or pay). The label says where they came
    from, for the verdict line."""
    skip = re.compile(CRAWL_SKIP, re.I)
    out = list(scope_paths)
    parts = ["the paths in snare.scope.toml"] if scope_paths else []
    more = [p for p in (changed.routes if changed is not None else ()) if p != "/" and p not in out and path_ok(p) and not skip.search(p)]
    if more:
        parts.append(f"the routes changed since {changed.ref}")
    out += more
    extra = [p for p in seeds if p != "/" and p not in out and path_ok(p) and not skip.search(p)]
    if extra:
        parts.append("the paths katana found")
    out += extra
    return tuple(dict.fromkeys(out))[:MAX_START], " and ".join(parts)


def plan_lanes(plan, known, scope) -> tuple[str, list[str]]:
    """The --lanes value a conductor plan means: its lanes that this command runs (the swarm is snare crowd, run by snare check afterwards),
    plus access when it has attack files. A scope file's own lanes list can only narrow, so planned lanes outside it are dropped and named."""
    chosen = [n for n in plan.lanes if n in known]
    if plan.attack_files:
        chosen.append("access")
    allowed = set(scope.lanes) if scope.lanes else None
    dropped = [n for n in chosen if allowed is not None and n not in allowed]
    return ",".join(n for n in dict.fromkeys(chosen) if n not in dropped), dropped


def run_local(repo: Path, url: str, *, env: Mapping[str, str], out: TextIO, err: TextIO, allow_remote: bool = False,
              dry_run: bool = False, click: bool = False, engines: AttackEngines | None = None,
              reach: Callable[[str, dict], str | None] = reach, lanes: str | None = None, only: str | None = None,
              tools: dict | None = None, where: str | None = None, record: bool = True, changed_since: str | None = None, tags: str | None = None, verbose: bool = True, approve=None,
              no_attacker: bool = False) -> int:
    return check_local(repo, url, env=env, out=out, err=err, allow_remote=allow_remote, dry_run=dry_run, click=click, engines=engines,
                       reach=reach, lanes=lanes, only=only, tools=tools, where=where, record=record, changed_since=changed_since, tags=tags, verbose=verbose,
                       approve=approve, no_attacker=no_attacker).code


def check_local(repo: Path, url: str, *, env: Mapping[str, str], out: TextIO, err: TextIO, allow_remote: bool = False,
                dry_run: bool = False, click: bool = False, engines: AttackEngines | None = None,
                reach: Callable[[str, dict], str | None] = reach, lanes: str | None = None, only: str | None = None,
                tools: dict | None = None, where: str | None = None, record: bool = True, changed_since: str | None = None, tags: str | None = None, verbose: bool = True,
                plan=None, model_cap: int | None = None, attack_paths: list[str] | None = None, approve=None, request: str = "",
                attacker: attacker_mod.Decision | None = None, no_attacker: bool = False) -> LocalResult:
    """verbose=True prints the long report (what the library and `snare rerun` use); the command line's default is the compact run screen.
    plan (a conductor.Plan) chooses the lanes and, unless attack_paths says otherwise, the attack files; model_cap is the most model calls this run may
    use (None: no cap, as snare attack always ran); plan, model_cap and attack_paths are how snare check calls this. approve (approve.Approver, from
    --approve) shows each request an AI attacker causes Snare to send; a q from the person ends the run INCOMPLETE and nothing after it is sent.
    The AI attacker joins a run with no --lanes once the person turned it on (attacker.decide); with a plan, `attacker` is what snare check
    decided (None: a recheck, which never includes it)."""
    def say(text: str) -> None:
        print(text, file=err, flush=True)

    gone: list[str] = []  # committed exploit files this change deleted (snare attack; snare check says it in its plan)

    def stop(*texts: str) -> LocalResult:
        for t in [*texts, *gone]:
            say(t)
        return LocalResult(2, url=url)

    url = url or ""
    if url:
        problem = target_problem(url, allow_remote, repo)  # first, so a refused address gets nothing, not even a folder in the repository
        if problem:
            return stop(problem)
    manifests = registry.manifests()
    known = list(manifests)
    scope, problems = read_scope(repo, known)
    policy, more = read_policy(repo, [*known, *registry.FUTURE])
    problems += more
    if policy.old_budgets and not more:
        say(BUDGETS_NOTE)
    dropped: list[str] = []
    listed = False
    if plan is not None:
        lanes, dropped = plan_lanes(plan, known, scope)
        if attack_paths is None:
            attack_paths = list(plan.attack_files)
        if dropped:
            say(f"snare.scope.toml lists lanes, so these planned lanes did not run: {', '.join(dropped)}.")
    which = (tools or {}).get("which", shutil.which)
    mine = attacker_mod.own(repo, env)
    pentest_scope = attacker_mod.effective(scope.pentest, mine)  # the person's cap and source yes: the repository's file can only narrow them
    no_accounts = not accounts_given(repo, env)
    default = no_account_lanes(repo, which) if no_accounts and lanes is None and not scope.lanes else registry.DEFAULT
    saved = bool(any(exploit_files.load_dir(repo)))  # exploits/ has a file, readable or not
    narrowed_exploits = plan is not None and saved and "exploits" in dropped  # snare check planned them and the scope file dropped them
    if narrowed_exploits and not lanes:
        selected, more = [], []  # nothing else was planned: the run still reaches a verdict, which says the exploits were not checked
    else:
        selected, more = select_lanes(lanes, scope, known, default)
    problems += more
    if lanes is None and plan is None and not problems:  # snare attack with its default lanes
        listed = "pentest" in selected  # only a lanes list in snare.scope.toml can have put it there
        attacker = attacker_mod.decide(repo, url, env, scope, which=which, no_attacker=no_attacker, planning=dry_run)
        selected = [n for n in selected if n != "pentest"]
        if attacker.state == "ready":
            selected.append("pentest")
    elif no_attacker and plan is None and "pentest" in selected:  # --lanes names it and --no-attacker takes it back
        attacker = attacker_mod.decide(repo, url, env, scope, which=which, no_attacker=True)
        selected = [n for n in selected if n != "pentest"]
    if lanes is None and plan is None:  # committed exploits replay on every run; with none, the lane is not part of the run at all
        if not saved:
            selected = [n for n in selected if n != "exploits"]
        elif "exploits" not in selected:
            if scope.lanes:
                narrowed_exploits = True
            else:
                selected.append("exploits")
    if lanes is None and plan is None and not scope.lanes and url and not no_accounts and "matrix" not in selected and matrix_routes_exist(repo, env):
        selected.append("matrix")  # test accounts are set and the source has routes: the route matrix (early) joins the default run
    if lanes is None and plan is None and not scope.lanes and url and "race" not in selected and race_rules_ready(repo, env, url):
        selected.append("race")  # rule files exist and writes are on: the race checks (early) join the default run
    if not problems and not url:
        # --url is optional only when every selected lane just reads this folder (founder ruling 4)
        needs = [n for n in selected if manifests[n].kind == "replay" or manifests[n].touches == "url"]
        if needs:
            problems.append(f"--url is needed for the lanes {', '.join(needs)}, because they send requests to your running app. "
                            "Pass --url http://localhost:3000, or choose lanes that only read this folder, like --lanes secrets,deps,config.")
    if not problems and url:
        problems += scope_problems(scope, url, selected)
    if problems:
        return stop(*problems)
    changed = None
    if changed_since is not None:
        changed, problem = changes.read(repo, changed_since)
        if problem:
            return stop(problem)
    if plan is None and record:
        gone += [changes.deleted_line(f) for f in changes.removed_exploits(repo, changed_since)]
    problem = local_cache.prepare(repo)  # before anything is read, recorded or run, so .snare/.gitignore exists
    if problem:
        return stop(problem)
    replays = [n for n in selected if manifests[n].kind == "replay"]
    scanners = [n for n in selected if manifests[n].kind == "scanner"]
    probes = sorted((n for n in selected if manifests[n].kind == "probe"), key=lambda n: manifests[n].order)
    seeding = [n for n in scanners if getattr(registry.scanner(n), "SEEDS_CRAWL", False)]  # run first; their seeds start the crawl
    attacks, file_errors = attack_files.load_dir(repo) if replays else ([], [])
    if only is not None:
        attacks, file_errors = [a for a in attacks if a.path == only], [e for e in file_errors if e.path == only]
        if not attacks and not file_errors:
            return stop(f"{only} is not an attack file in {repo / attack_files.DIR}.")
    notes: list[str] = list(gone)
    if verbose:  # the compact screen prints the notes itself
        for line in gone:
            say(line)
    crawl_trigger = any(a.kind == "access" for a in attacks) or (plan is not None and "crawl" in plan.lanes)  # before --tags: the crawl and the lanes are not narrowed by a tag
    if attack_paths is not None and replays:
        attacks, file_errors = [a for a in attacks if a.path in attack_paths], [e for e in file_errors if e.path in attack_paths]
    if tags is not None:
        wanted_tags = [t for t in (x.strip().lower() for x in tags.split(",")) if t]
        if not wanted_tags:
            return stop("--tags needs at least one tag, like --tags billing.")
        if replays:
            kept = [a for a in attacks if set(a.tags) & set(wanted_tags)]
            if not kept:
                return stop(f"No attack file is tagged {', '.join(wanted_tags)}. Add 'tags: {wanted_tags[0]}' in a --- block at the top of an attack file.")
            tag_note = f"Only attack files tagged {', '.join(wanted_tags)} ran ({len(kept)} of {len(attacks)})."
            attacks = kept
            say(tag_note)
            notes.append(tag_note)
    wanted = ({"access", "abuse", "load"} if "access" in replays else set()) | ({"works"} if "works" in replays else set())
    attacks = [a for a in attacks if a.kind in wanted]
    if narrowed_exploits:
        say(EXPLOITS_NOT_LISTED) if verbose else None
        notes.append(EXPLOITS_NOT_LISTED)
    if (lanes is None and plan is None and "exploits" in selected and replays and not attacks and not file_errors
            and not ("crawl" in replays and crawl_trigger)):
        # A checkout with saved exploits and no attack file (a CI job): replaying them needs no model, no browser and no attack file.
        selected = [n for n in selected if n not in replays]
        replays = []
    if plan is not None:
        for n in plan.notes:
            say(n) if verbose else None
            notes.append(n)
    if replays and not attacks and not file_errors and not ("crawl" in replays and crawl_trigger) and attack_paths is None:
        return stop(f"No attack files found in {repo / attack_files.DIR}. Run snare init to add starter files." if lanes is None else
                    f"No attack files for the lanes {', '.join(replays)} in {repo / attack_files.DIR}. Run snare init to add starter files.")
    if env_file_tracked(repo):
        return stop(TRACKED)
    file_values, env_notes = read_env_file(repo)
    for note in env_notes:
        say(note)
    if no_accounts and not replays:
        waiting = [a for a in attack_files.load_dir(repo)[0] if a.kind in ("access", "works")]
        note = NO_ACCOUNTS + (f" {_count(len(waiting), 'attack file')} in attacks/ {'waits' if len(waiting) == 1 else 'wait'} for them." if waiting else "")
        if verbose:  # the compact screen prints the notes itself
            say(note)
        notes.append(note)
    shell = {k: env[k] for k in (*KEYS, *SHELL_ONLY) if env.get(k)}
    settings, settings_problems = read_settings({**file_values, **shell}, url, repo)  # the shell wins over the file
    attacker_model = attacker.model if attacker is not None else attacker_mod.model_of({**file_values, **shell}, mine)
    hide = settings.secrets() + [v for v in (attacker_model.get("key"), attacker_model.get("local_key")) if v]
    held = _attacker_held(attacker, listed)  # a NOT CHECKED row for an attacker that was meant to run and will not
    crawling = settings.model_provider == "none"
    harness = Path(env.get("SNARE_E2E_DIR") or HARNESS)
    problems = []
    if replays:
        problems += settings_problems + sign_in_problems(settings, url)
        if click and not crawling:
            problems.append("--click only applies to the crawl, which runs when no model is chosen (SNARE_MODEL_PROVIDER=none).")
        if replays == ["crawl"] and not crawling:
            problems.append("The crawl lane runs only with no model (SNARE_MODEL_PROVIDER=none). Choose None with snare init, or pick another lane.")
        unset = [x for x in (scope.accounts or ()) if x in ROLE_LABELS and x not in settings.accounts]
        if unset:
            problems.append(f"accounts in snare.scope.toml lists {', '.join(unset)}, but SNARE_{unset[0]}_USERNAME and SNARE_{unset[0]}_PASSWORD are not set.")
        login = login_problem(settings, env, harness)
        if login:
            problems.append(login)
        if not dry_run and any(a.get("session") for a in settings.accounts.values()):  # a browser run must not start on a session that has expired
            from snare_scanner import signin
            problems += signin.problems(settings, url, (tools or {}).get("client_factory"), test_headers())
        if engines is None:
            missing = harness_problem(harness, settings.model_provider)
            if missing:
                problems.append(missing)
    elif click:
        problems.append("--click only applies to the crawl, which runs when no model is chosen (SNARE_MODEL_PROVIDER=none).")
    if any(p in ACCOUNT_PROBES for p in probes) and not replays:  # a probe signs in as account A over plain HTTP: it needs no model, no browser and no account B
        problems += [p for p in settings_problems if "SNARE_A_" in p or "SNARE_SIGN_IN" in p] + sign_in_problems(settings, url)
    if seeding and not (crawling and "crawl" in replays):
        problems.append("The spider lane only gives the crawl extra start paths, so it runs with the crawl lane and no model "
                        "(SNARE_MODEL_PROVIDER=none). Add crawl to --lanes, or choose None with snare init.")
    who = (settings.accounts.get("A") or {}).get("username") or ""
    keys = {a.content_hash: local_cache.key(a.content_hash, url, who) for a in attacks}
    cached = {a.content_hash: None if crawling else local_cache.load(repo, keys[a.content_hash]) for a in attacks if a.kind in ("access", "works")}
    lane_kwargs = {k: v for k, v in (tools or {}).items() if k in ("runner", "which", "probe")}

    if changed is not None:
        for line in changes.describe(changed, crawl_runs=crawling and "crawl" in replays and crawl_trigger, pentest_runs="pentest" in scanners):
            say(line)
    if dry_run:
        for line in gone if not verbose else ():
            say(line)
        plan = [(a.path, a.sentence,
                 f"skipped: {SKIPPED[a.kind]}" if a.kind not in ("access", "works") else
                 NEEDS_MODEL if a.kind == "works" and crawling else
                 "replays from its recording in .snare/cache (regular-use journey, early access)" if a.kind == "works" and cached[a.content_hash] else
                 f"records with {models.label(settings.model_provider) or 'your model'} (regular-use journey, early access; first run, or the file changed)" if a.kind == "works" else
                 "no model: the crawl checks the pages it reaches by links; it does not read this sentence" if crawling else
                 "replays from its recording in .snare/cache" if cached[a.content_hash] else
                 f"records with {models.label(settings.model_provider) or 'your model'} (first run, or the file changed)") for a in attacks]
        for n in scanners:
            m = manifests[n]
            resolve = getattr(registry.scanner(n), "resolve", None)
            what = (f"runs {m.tool} on {'this folder' if m.touches == 'repo' else url}; sends {m.sends}"
                    if (resolve(which) if resolve else which(m.tool)) else
                    "NOT CHECKED when run: " + (registry.scanner(n).missing() if resolve else NOT_INSTALLED.format(tool=m.tool, install=m.install)))
            if n == "pentest":
                what = f"the AI attacker, up to ${pentest_scope.budget_usd:g} of your model: {what}"
            plan.append((f"lane {n}", f"{m.tool} ({m.licence}), run as a separate program you installed", what))
        for n in probes:
            if n == "exploits":
                files = len(exploit_files.load_dir(repo)[0])
                plan.append((f"lane {n}", "Snare's own requests (Apache-2.0), no model, no browser",
                             f"replays {_count(files, 'file')} in exploits/ against {url}: GET requests as your test accounts and signed out (a chat "
                             "exploit also posts one of Snare's fixed prompts to the route under [ai_feature]), 0 model calls"))
                continue
            if n == "surface":
                s = registry.probe("surface")
                plan.append((f"lane {n}", "Snare's own requests (Apache-2.0), no model, no account",
                             f"first opens {url} signed out in the browser engine, if it is installed, and follows links (at most 30 pages; the pages' own GET and HEAD "
                             f"requests to that address only, no click, no form); then Snare itself sends at most {s.TOTAL_MAX} GET requests to {url} signed out ({s.CRAWL_MAX} for the crawl of up to {s.MAX_PAGES} pages and {s.MAX_SCRIPTS} scripts, "
                             f"every redirect counted, then {len(s.EXPOSED)} well-known file paths, one request with a foreign Origin and at most {s.MAX_REDIRECT_TRIES} redirect tries), "
                             f"at most {min(scope.caps.rate_per_second, s.MAX_RATE)} a second and within the lane's time cap; "
                             "gitleaks reads the fetched pages on this machine"))
                continue
            if n == "chat_leak":
                ai = scope.ai_feature
                route = f"{ai.method} {ai.path}" if ai else "the chat route under [ai_feature]"
                plan.append((f"lane {n}", "Snare's own requests (Apache-2.0), no model of Snare's, no browser",
                             f"reads account A's own pages{' (' + ', '.join(ai.owner_paths) + ')' if ai and ai.owner_paths else ''}, then sends at most 12 prompts each as account B, signed out "
                             f"and account A to {route} on {url}, at most {min(scope.caps.rate_per_second, manifests[n].max_rate)} a second; "
                             "your feature's own model answers them, at your cost"))
                continue
            if n == "inject":
                j = registry.probe("inject")
                own = "" if "surface" in probes else f" after its own signed-out crawl of at most {registry.probe('surface').CRAWL_MAX} GET requests"
                plan.append((f"lane {n}", "Snare's own requests (Apache-2.0), no model, no browser, no account",
                             f"sends GET requests only to {url}{own}: a harmless marker and a single quote on at most {j.MAX_PARAMS} parameters the crawl found, "
                             f"at most {j.MAX_REQUESTS} requests, at most {min(scope.caps.rate_per_second, j.MAX_RATE)} a second"))
                continue
            if n == "race":
                plan.append((f"lane {n}", "Snare's own requests (Apache-2.0), no model, no browser",
                             f"reads the rules in .snare/rules, then for each sends a burst of identical writes at the same instant to {url} (at most 20, counted against your write "
                             "cap) and reads back the state the rule names; a proven rule break holds the verdict (early)"))
                continue
            if n == "matrix":
                plan.append((f"lane {n}", "Snare's own requests (Apache-2.0), no model, no browser",
                             f"reads the routes from your source, then sends them to {url} as signed out and your test accounts: reads (at most 300), and writes only if you "
                             "turned them on in .snare/local.env (at most 25); a proven lower-role success holds the verdict (early)"))
                continue
            m, a = manifests[n], scope.abuse
            routes = f", then up to {a.attempts} requests to each of {', '.join(r.label for r in a.routes)} as account A" if a.routes else ""
            plan.append((f"lane {n}", "Snare's own requests (Apache-2.0), no model, no browser",
                         f"signs in once as account A, then sends up to {a.attempts} wrong sign-ins with made-up addresses{routes} to {url}, "
                         f"at most {min(scope.caps.rate_per_second, m.max_rate)} a second; each check stops at the first refusal"))
        if held is not None:
            plan.append(("lane pentest", "the AI attacker", f"NOT CHECKED when run: {held.reason}"))
        print(render_plan(url, plan, file_errors, problems), file=out, flush=True)
        if attacker is not None:
            print(mask(attacker.line, hide), file=out, flush=True)
        return LocalResult(2 if problems else 0, url=url)
    if problems:
        return stop(*problems)
    set_extra_headers(settings.headers)
    if replays or probes or any(manifests[n].touches == "url" for n in scanners):
        problem = reach(url, test_headers())
        if problem:
            return stop(problem)

    gated = approve is not None and ((bool(replays) and not crawling and any(a.kind == "access" for a in attacks)) or "pentest" in scanners)
    if approve is not None:
        say(approve_mod.LIMITS if gated else approve_mod.NOTHING)
        approve = approve if gated else None
    halted = False  # the person answered q: everything after this is NOT CHECKED and nothing more is sent

    def stopped_at_request() -> None:
        nonlocal halted
        if not halted:
            say(approve_mod.STOPPED)
        halted = True

    rows: list[Row] = []
    results: list[LaneResult] = []
    matrix_contract = None  # the matrix lane's `matrix` key for report.json, when it ran
    race_contract = None  # the race lane's `races` key for report.json, when it ran
    spent = 0  # model calls counted so far, for model_cap
    started = time.monotonic()
    reporter = Reporter(progress=lambda text: say(f"  {text}"))  # say returns None, so the run is never told to stop
    with tempfile.TemporaryDirectory(prefix="snare-local-") as d:
        def run_scanner(name: str) -> LaneResult:
            t = time.monotonic()
            done = scan(name)
            done.seconds = time.monotonic() - t
            return done

        def scan(name: str) -> LaneResult:
            m = manifests[name]
            line = getattr(registry.scanner(name), "notice", lambda c: None)
            wd = Path(d) / f"lane-{name}"  # a folder outside the scanned repository: tools write their output files here
            wd.mkdir()
            ctx = LaneContext(repo=repo, url=url, workdir=wd, caps=scope.caps, headers=settings.headers, secrets=hide, offline=scope.offline, exclude_paths=scope.exclude_paths,
                              account=settings.accounts.get("A"), ai=scope.ai_feature, account_b=settings.accounts.get("B"), pentest=pentest_scope, request=request,
                              changed=changed, spider=scope.spider, api=scope.api, scope=scope, approve=approve.review if approve is not None else None,
                              model=attacker_model if name == "pentest" else
                              {"provider": settings.model_provider, "key": settings.model_key, "model_id": settings.model_id,
                               "endpoint": settings.model_endpoint, "local_key": settings.model_env.get("SNARE_LOCAL_API_KEY")})
            if name == "pentest" and mine.cap is None:  # the person's cap cannot be read: never spend on a guess
                return LaneResult(name, m.line, "not_checked", tool=m.tool, reason=f"{attacker_mod.CAP} is not a number Snare can use as a cap. Fix: {attacker_mod.SETUP}")
            if approve is not None and name == "pentest":
                budget = pentest_scope.budget_usd
                try:
                    if not approve.start(f"Start the AI attacker (at most ${budget:.2f} of your model)? [y/N] "):
                        return LaneResult(name, m.line, "not_checked", tool=m.tool, reason=f"The AI attacker was {approve_mod.SKIPPED}, so it did not run.")
                except approve_mod.StopRun:
                    stopped_at_request()
                    return LaneResult(name, m.line, "not_checked", tool=m.tool, reason=approve_mod.STOPPED)
            say(f"  Running the {name} lane ({m.tool})")
            note = line(ctx)
            if note:
                say(f"  {note}")
            try:
                return run_lane(registry.scanner(name), ctx, **lane_kwargs)
            except approve_mod.StopRun:
                stopped_at_request()
                return LaneResult(name, m.line, "not_checked", tool=m.tool, reason=approve_mod.STOPPED)
            except Exception as e:  # a lane's crash is NOT CHECKED, never a clean scan, and keeps what the other lanes found
                if env.get("SNARE_DEBUG"):
                    raise
                return LaneResult(name, m.line, "not_checked", tool=m.tool,
                                  reason=f"Snare stopped this lane because of an unexpected error ({type(e).__name__}). Run again with SNARE_DEBUG=1 to see the details.")

        seeds: list[str] = []
        for name in seeding:  # before the crawl: what they find becomes its start paths
            done = run_scanner(name)
            results.append(done)
            seeds += done.seeds
        if replays:
            engines = engines or AttackEngines.real(harness)
            # Role accounts are the crawl's controls only; model-driven runs keep their generated projects exactly as before (A and B).
            browser_accounts, api_notes = api_signin.for_browser(settings.accounts, url, test_headers(), (tools or {}).get("client_factory") or crowd_session.open_client)
            from snare_scanner import signin as _signin

            hide.extend(v for v in _signin.session_values(browser_accounts) if v not in hide)  # cookies an API sign-in just gave: hidden like a password
            for note in api_notes:
                if verbose:  # the compact screen prints the notes itself
                    say(note)
                notes.append(note)
            secrets = JobSecrets(accounts={k: v for k, v in browser_accounts.items() if k in ("A", "B")}, model_provider=settings.model_provider,
                                 model_key=settings.model_key, headers=settings.headers, model_id=settings.model_id,
                                 model_endpoint=settings.model_endpoint, model_env=settings.model_env)
            crawled = crawling and "crawl" in replays and crawl_trigger
            if crawled:
                crawl_accounts = {k: v for k, v in browser_accounts.items() if k in ("A", "B") or scope.accounts is None or k in scope.accounts}
                start, start_label = crawl_paths(scope.paths, changed, seeds)
                t = time.monotonic()
                rows.append(crawl_row(url, secrets.model_copy(update={"accounts": crawl_accounts}), Path(d), engines, reporter, click, hide, env,
                                      repo=repo, public=scope.public, paths=start, paths_label=start_label, intended=scope.intended_refusals))
                rows[-1].seconds = time.monotonic() - t
            for a in attacks:
                if halted:
                    rows.append(Row(a.path, a.sentence, "needs_look", reason=approve_mod.STOPPED, kind=a.kind))
                    continue
                if a.kind not in ("access", "works"):
                    rows.append(Row(a.path, a.sentence, "skipped", reason=SKIPPED[a.kind]))
                    continue
                if a.kind == "works" and crawling:
                    rows.append(Row(a.path, a.sentence, "needs_look", reason=NEEDS_MODEL, kind="works"))
                    continue
                if crawling:
                    rows.append(Row(a.path, a.sentence, "needs_look", reason=NOT_READ, deferred=crawled))
                    continue
                check, cache = _check(a), cached[a.content_hash]
                step_cap = None
                if model_cap is not None:  # snare check: a row starts only when its most possible calls still fit in what is left
                    left = model_cap - spent
                    step_cap = min(MODEL_STEP_CAP, (left - 4) // 2)
                    bound = REPLAY_BOUND if cache else 2 * (step_cap if step_cap > 0 else 0) + 4
                    if (cache and left < REPLAY_BOUND) or (not cache and step_cap < MIN_RECORD_STEPS):
                        rows.append(Row(a.path, a.sentence, "needs_look", reason=f"over the model-call budget ({model_cap})", kind=a.kind))
                        continue
                    step_cap = max(1, min(MODEL_STEP_CAP, left // 2)) if cache else step_cap
                t = time.monotonic()
                try:
                    job = RunJob(run_id="local", workspace_id="local", kind="attack", target_id="local", target_url=url, base_url=url,
                                 checks=[check], recordings={check["id"]: cache} if cache else {}, callback_url="local", expires_at=0,
                                 caps={"maxModelCalls": step_cap} if step_cap is not None else {})
                    # One run per file, so each finding belongs to the file that found it. scanners=False: no Nuclei, no pentesting engine.
                    outcome = (execute_works(job, secrets, Path(d), engines, reporter) if a.kind == "works"
                               else execute_attack(job, secrets, Path(d), engines, reporter, scanners=False,
                                                                                         approve=approve.review if approve is not None else None))
                    result = next((r for r in outcome.results if r.get("check_id") == check["id"]), {"outcome": "needs_look", "detail": {}})
                    detail = result.get("detail") or {}
                    if check["id"] in outcome.recordings:
                        local_cache.save(repo, keys[a.content_hash], outcome.recordings[check["id"]], hide)
                    rows.append(Row(a.path, a.sentence, result["outcome"], reason=detail.get("reason"), cache=detail.get("cache"),
                                    findings=list(outcome.findings), regular_use=detail.get("regular_use"), kind=a.kind,
                                    attackers=list(a.attackers), model_calls=outcome.summary.get("model_calls"), seconds=time.monotonic() - t,
                                    steps=list(detail.get("steps") or [])))
                    if model_cap is not None:  # an unreadable count is charged at its most, so the cap holds even when e2e's report is lost
                        counted = outcome.summary.get("model_calls")
                        spent += counted if isinstance(counted, int) else (REPLAY_BOUND if cache else bound)
                except approve_mod.StopRun:
                    stopped_at_request()
                    rows.append(Row(a.path, a.sentence, "needs_look", kind=a.kind, seconds=time.monotonic() - t, reason=approve_mod.STOPPED))
                except Exception as e:  # one file's crash must not throw away what the other files proved
                    if env.get("SNARE_DEBUG"):
                        raise
                    rows.append(Row(a.path, a.sentence, "needs_look", kind=a.kind, seconds=time.monotonic() - t,
                                    reason=f"Snare stopped on this file because of an unexpected error ({type(e).__name__}). Run again with SNARE_DEBUG=1 to see the details."))
                    if model_cap is not None:
                        spent += REPLAY_BOUND if cache else bound
        for name in scanners:
            if name not in seeding:
                if halted:
                    results.append(LaneResult(name, manifests[name].line, "not_checked", tool=manifests[name].tool, reason=approve_mod.STOPPED))
                else:
                    results.append(run_scanner(name))
        for name in probes:  # last: once the app refuses this machine, later requests from it may be refused too
            m = manifests[name]
            if halted:
                results.append(LaneResult(name, m.line, "not_checked", tool="snare", kind="probe", reason=approve_mod.STOPPED))
                continue
            say(f"  Running the {name} lane (Snare's own requests, no model)")
            t = time.monotonic()
            try:
                if name == "exploits":
                    results.append(registry.probe(name).lane(repo, url, settings.accounts, test_headers(), scope, hide, env=env,
                                                             client_factory=(tools or {}).get("client_factory")))
                elif name == "matrix":
                    from snare_scanner.lanes.probes import matrix as matrix_lane
                    lane_result, matrix_done = matrix_lane.lane(repo, url, hide, env={**{k: v for k, v in file_values.items()}, **env},
                                                                client_factory=(tools or {}).get("client_factory"))
                    results.append(lane_result)
                    if matrix_done is not None:
                        matrix_contract = matrix_done.contract()
                elif name == "race":
                    from snare_scanner.lanes.probes import race as race_lane
                    lane_result, race_done = race_lane.lane(repo, url, hide, env={**{k: v for k, v in file_values.items()}, **env},
                                                            client_factory=(tools or {}).get("client_factory"))
                    results.append(lane_result)
                    if race_done is not None:
                        race_contract = race_done.contract()
                elif name == "surface":
                    remote = not is_local(urlparse(url).hostname or "")
                    results.append(registry.probe(name).lane(url, test_headers(), scope.caps, hide, Path(d) / "lane-surface",
                                                             remote=remote, which=which,
                                                             explore=signed_out_look(url, test_headers(), remote, scope.caps, harness, tools),
                                                             runner=lane_kwargs.get("runner"), client_factory=(tools or {}).get("client_factory"),
                                                             ignore_rules=scope.surface.ignore_rules))
                elif name == "chat_leak":
                    results.append(registry.probe(name).lane(url, settings.accounts.get("A"), settings.accounts.get("B"), test_headers(), scope.caps,
                                                             scope.ai_feature, hide, client_factory=(tools or {}).get("client_factory")))
                elif name == "inject":  # the surface lane's seeds when it ran; otherwise the lane crawls signed out itself
                    ran = next((r for r in results if r.name == "surface"), None)
                    results.append(registry.probe(name).lane(url, test_headers(), scope.caps, hide, Path(d) / "lane-inject",
                                                             remote=not is_local(urlparse(url).hostname or ""),
                                                             seeds=list(ran.seeds) if ran is not None else None,
                                                             client_factory=(tools or {}).get("client_factory")))
                else:
                    results.append(registry.probe(name).lane(url, settings.accounts["A"], test_headers(), scope.caps, scope.abuse, hide,
                                                             client_factory=(tools or {}).get("client_factory")))
                results[-1].seconds = time.monotonic() - t
            except Exception as e:  # a probe's crash is NOT CHECKED, never a pass
                if env.get("SNARE_DEBUG"):
                    raise
                results.append(LaneResult(name, m.line, "not_checked", tool="snare", kind="probe",
                                          reason=f"Snare stopped this lane because of an unexpected error ({type(e).__name__}). Run again with SNARE_DEBUG=1 to see the details."))
    for lane in results:
        if lane.name == "pentest":
            lane.must_run = lane.must_run or mine.on  # a lane that could not make its start safe has set it already
    if held is not None:
        results.append(held)
    attacker_line = mask(_attacker_line(attacker, held, results, pentest_scope), hide)
    if narrowed_exploits:  # a verdict line, not only a note: exit 0 over exploits that never ran would read as a fix
        results.append(registry.probe("exploits").not_replayed(repo, EXPLOITS_NOT_LISTED, EXPLOITS_LEFT_OUT))
    sarif_dir = (env.get("SNARE_SARIF_DIR") or file_values.get("SNARE_SARIF_DIR") or "").strip() if record else ""
    sarif_problems = sarif_import.import_folder(repo, sarif_dir) if sarif_dir else []  # a configured folder of scanner reports, read on every run
    waiting = suspects_mod.lane(repo, hide, sarif_problems) if record else None  # the agent's unproven suspicions: never a pass, never CLEAR
    if waiting is not None:
        results.append(waiting)
    findings = collect(rows, results, hide)
    verdict = decide(rows, file_errors, results, findings, policy, not_run=NO_ACCOUNTS if no_accounts and not replays else None)
    label = where or commit_label(repo)
    duration = time.monotonic() - started
    if verbose:
        print(render(url, rows, file_errors, hide, lanes=results, verdict=verdict, where=label), file=out, flush=True)
        if attacker_line:
            print(attacker_line, file=out, flush=True)
    else:
        label_model = settings.model_provider if replays and not crawling else None  # the provider id, like claude-code
        print(render_screen(url, rows, results, verdict, file_errors, hide, model_label=label_model or None, duration=duration, version=report_version(),
                            where=label, notes=notes, details=record, attacker=attacker_line), file=out, flush=True)
    if record:
        runlog.save(repo, url, findings, hide, request=plan.request if plan is not None else "", plan_id=plan.plan_id if plan is not None else "")
        data = report_data(url, label, verdict, rows, results, findings, file_errors, hide, changed=changed, duration=duration, plan=plan)
        if matrix_contract is not None:
            data["matrix"] = matrix_contract
        if race_contract is not None:
            data["races"] = race_contract
        written = write_reports(repo, data, findings, hide)
        say(f"Reports: {written}/report.json, findings.sarif and summary.md." if written else
            "Snare did not write the reports in .snare/report: the folder is a link or not writable, or a report would have held a secret.")
    return LocalResult(verdict.exit_code, rows, results, findings, url)


def run_rerun(repo: Path, fid: str, *, url: str | None, env: Mapping[str, str], out: TextIO, err: TextIO, allow_remote: bool = False,
              replay_path: str | None = None, **options) -> int:
    """Checks one finding of the last run again: only its lane, and for an attack file only that file. The report goes to err; out gets one
    line. It never rewrites the log, and the stored address is checked like any other (--allow-remote is still needed off this machine)."""
    entry, problem = runlog.find(repo, fid, [*registry.names(), "abuse"])
    if problem:
        print(problem, file=err)
        return 2
    target = url or entry["url"]
    on = f" on {target}" if target else ""
    lane = entry["lane"]
    if lane in runlog.REPLAYED:
        own = entry.get("candidate")
        if lane == "pentest" and isinstance(own, dict) and own.get("replay_with") == "exploit":
            return _rerun_exploit(repo, fid, entry, target, env=env, out=out, err=err, allow_remote=allow_remote, replay_path=replay_path)
        if not entry.get("replay"):
            again = "--lanes pentest again (a new run of the pentesting engine, at your model's cost)" if lane == "pentest" else f"--lanes {lane} again"
            print(f"{fid} was reported by {runlog.REPLAYED[lane]} and Snare could not replay it, so it cannot be checked on its own{on}. "
                  f"Run snare attack {again}. Exit code 3.", file=out)
            return 3
        return _rerun_replay(repo, fid, entry, target, env=env, out=out, err=err, allow_remote=allow_remote, replay_path=replay_path)
    only = entry.get("attack_file") if lane in ("access", "works") else None
    res = check_local(repo, target, env=env, out=err, err=err, allow_remote=allow_remote, lanes=lane, only=only, record=False, **options)
    if res.code == 2:
        return 2
    again = next((f for f in res.findings if f.fingerprint == entry["fingerprint"] and f.lane == entry["lane"]), None)
    if again is not None and again.confirmed == "unconfirmed":
        print(f"{fid} could not be checked again{on}: Snare could not show whose data came back, so it says neither that it reproduces nor "
              "that it is fixed. Exit code 3.", file=out)
        return 3
    if again is not None:
        print(f"{fid} still reproduces{on}: {entry['title']}. Exit code 1.", file=out)
        return 1
    if lane in ("access", "works", "crawl"):
        finished = compared(res.rows, lane, only, entry)
    else:
        finished = any(l.name == lane and l.state == "ran" for l in res.lanes)
    if not finished:
        print(f"{fid} could not be checked again{on}: the {lane} lane did not finish (NOT CHECKED in the report above). Exit code 3.", file=out)
        return 3
    print(f"{fid} no longer reproduces{on}. Exit code 0.", file=out)
    return 0


def compared(rows: list, lane: str, only: str | None, entry: dict) -> bool:
    """Whether this run really compared what the finding was about, so that its absence means something. A row that needs a look only for
    other, unconfirmed reads still did. For a replayed record the same record must have opened for account A again: a record that was
    never reached, or that its owner is refused, is no fix."""
    mine = [r for r in rows if (r.crawl is not None if lane == "crawl" else r.path == only)]
    done = [r for r in mine if r.status in ("pass", "fail") or (any(f.proofs and f.proofs[0].detail.get("unconfirmed") for f in r.findings)
                                                              and (r.regular_use or {}).get("state") != "not_checked")]
    path = (entry.get("candidate") or {}).get("path") if isinstance(entry.get("candidate"), dict) else None
    if not path or lane == "works":
        return bool(done)
    def opened(r) -> bool:
        said = [(str(s.get("label")), str(s.get("status"))) for s in r.steps or []]
        return any(label.startswith(f"GET {path} as account A -> 2") or (label == f"Opened {path} as account A" and state == "passed")
                   for label, state in said)
    return any(opened(r) for r in done)


def _rerun_exploit(repo: Path, fid: str, entry: dict, url: str, *, env: Mapping[str, str], out: TextIO, err: TextIO, allow_remote: bool,
                   replay_path: str | None = None) -> int:
    """An AI attacker's finding Snare proved from its captured request: that request again, with Snare's exploit replay. No engine run and
    no model. An access read must again be a record Snare can show is account A's, and no other record stands in. 0 only when the replay
    says blocked, which needs its control request to work."""
    from snare_scanner import exploit_cli, exploit_replay
    from snare_scanner.lanes import engine_evidence

    if not url:
        print("There is no address to check: pass --url.", file=err)
        return 2
    ready = exploit_cli._setup(repo, url, env, err, allow_remote)
    if ready is None:
        return 2
    scope, settings, _ = ready
    on = f" on {url}"
    candidate = {**entry["candidate"], **({"path": replay_path} if replay_path else {})}
    exploit = engine_evidence.built(candidate)
    if exploit is None:
        print(f"{fid} could not be checked again{on}: {engine_evidence.BAD_PATH}. Exit code 3.", file=out)
        return 3
    secrets = settings.secrets()
    replayer = exploit_replay.Replay(url, settings.accounts, test_headers(), scope, secrets)
    unowned = _not_account_as(repo, replayer, exploit, candidate["path"], entry["url"]) if exploit.klass == "access-read" else None
    if unowned:
        print(mask(f"{fid} could not be checked again{on}: {unowned}. Exit code 3.", secrets), file=out)
        return 3
    pinned = frozenset(v.pinned for v in exploit.vars.values() if v.pinned)
    result = replayer.run(exploit, vouched=pinned if exploit.klass == "access-read" else frozenset())  # shown to be A's just above
    if result.state == "works":
        print(mask(f"{fid} still reproduces{on}: {entry['title']}. Exit code 1.", secrets), file=out)
        return 1
    if result.state == "blocked":
        print(f"{fid} no longer reproduces{on}. Exit code 0.", file=out)
        return 0
    print(mask(f"{fid} could not be checked again{on}: {result.reason.rstrip('.')}. Exit code 3.", secrets), file=out)
    return 3


def _not_account_as(repo: Path, replayer, exploit, path: str, crawled: str) -> str | None:
    """Why Snare cannot show now that this path's record is account A's (lanes/ownership), or None when it can."""
    from snare_scanner import exploit_cli, exploit_replay
    from snare_scanner.lanes import ownership, replay_access

    i = exploit_cli.record_segment(path)
    if i is None:
        return replay_access.NO_RECORD
    parts = path.split("/")
    record = unquote(parts[i])
    try:
        replayer._allowed(exploit)  # the scope file's hosts and consent, before the first request
        replayer._accounts_ready(exploit)
        own = ownership.record_of_a(repo, replayer.accounts["A"]["username"], replayer, record, parts[i - 1], crawled)
    except exploit_replay._Stop as e:
        return str(e).rstrip(".")
    return None if own == record else replay_access.NOT_SWAPPED


def _rerun_replay(repo: Path, fid: str, entry: dict, url: str, *, env: Mapping[str, str], out: TextIO, err: TextIO, allow_remote: bool, replay_path: str | None = None) -> int:
    """A pentesting engine or Schemathesis finding Snare replayed: replay only its request again as accounts A and B and signed out. No engine run, no
    model. 0 only when the record is still shown to be account A's and the others were really refused it."""
    from snare_scanner import exploit_cli
    from snare_scanner.lanes import replay_access

    if not url:
        print("There is no address to check: pass --url.", file=err)
        return 2
    ready = exploit_cli._setup(repo, url, env, err, allow_remote)
    if ready is None:
        return 2
    scope, settings, _ = ready
    on = f" on {url}"
    missing = [label for label in ("A", "B") if label not in settings.accounts]
    if missing:
        print(f"Set SNARE_{missing[0]}_USERNAME and SNARE_{missing[0]}_PASSWORD: checking this finding again signs in as accounts A and B.", file=err)
        return 2
    secrets = settings.secrets()
    leaks, problem = replay_access.replay(url, urljoin(url, replay_path or entry["replay"]), settings.accounts, test_headers(), fid,
                                          secrets=secrets, repo=repo, scope=scope, may_swap=False, crawled=entry["url"])
    if problem:
        print(mask(f"{fid} could not be checked again{on}: {problem}. Exit code 3.", secrets), file=out)
        return 3
    if leaks:
        print(mask(f"{fid} still reproduces{on}: {entry['title']}. Exit code 1.", secrets), file=out)
        return 1
    print(f"{fid} no longer reproduces{on}. Exit code 0.", file=out)
    return 0


def crawl_row(url: str, secrets: JobSecrets, workdir: Path, engines: AttackEngines, reporter: Reporter, click: bool, hide: list[str], env: Mapping[str, str],
              repo: Path | None = None, public: tuple[str, ...] = (), paths: tuple[str, ...] = (), paths_label: str = "", intended: tuple[str, ...] = ()) -> Row:
    """One crawl for the whole run. A crash is a NOT CHECKED row, never a pass, and keeps what the other rows proved. With `repo`, each account's
    last answers are read from .snare/baseline before and saved after a crawl that finished (a broken page keeps its old entry)."""
    title = "Pages reached by following links (no model)"
    sentence = "Signed in as account A, followed same-origin links, then tried every page that shows a record as account B and signed out"
    labels = [label for label in ("A", "MEMBER", "ADMIN") if label in secrets.accounts]
    saved = {label: baseline.load(repo, url, label, secrets.accounts[label]["username"]) for label in labels} if repo else {}
    try:
        job = RunJob(run_id="local", workspace_id="local", kind="attack", target_id="local", target_url=url, base_url=url,
                     checks=[], recordings={}, callback_url="local", expires_at=0)
        outcome = execute_crawl(job, secrets, workdir, engines, reporter, click=click, public=public, paths=paths, baseline=saved, intended=intended)
    except Exception as e:
        if env.get("SNARE_DEBUG"):
            raise
        return Row(title, sentence, "needs_look", crawl={},
                   reason=f"Snare stopped the crawl because of an unexpected error ({type(e).__name__}). Run again with SNARE_DEBUG=1 to see the details.")
    result = outcome.results[0]
    detail = result.get("detail") or {}
    controls = detail.get("controls") or []
    if repo and (result["outcome"] in ("pass", "fail") or outcome.findings):  # a crawl with only unconfirmed reads did finish
        broken = {"A": {b["path"] for b in (detail.get("regular_use") or {}).get("broken", [])}}
        for label, words in (("MEMBER", "the member account (MEMBER)"), ("ADMIN", "the admin account (ADMIN)")):
            broken[label] = {b["path"] for c in controls if c.get("who") == words for b in c.get("broken", [])}
        for label, rows in (detail.get("answers") or {}).items():
            baseline.save(repo, url, label, secrets.accounts[label]["username"], rows, broken.get(label, set()), saved.get(label, []))
    crawl = {**(detail.get("crawl") or {}), "replayed": detail.get("replayed", 0), "listed": detail.get("listed", 0), "paths": paths_label or bool(paths)}
    return Row(title, sentence, result["outcome"], reason=detail.get("reason"), findings=list(outcome.findings), crawl=crawl,
               regular_use=detail.get("regular_use"), controls=controls, model_calls=outcome.summary.get("model_calls"),
               steps=list(detail.get("steps") or []))


def _report_stamp(path: Path):
    try:
        st = path.stat()
        return st.st_mtime_ns, st.st_size
    except OSError:
        return None


def _run_pr_comment(args, repo: Path, env: Mapping[str, str], out: TextIO, err: TextIO, run_options: dict) -> int:
    """The run screen goes to stderr; stdout gets only the comment, made from the report.json THIS run wrote."""
    if not pr_comment.MIN_LIMIT <= args.limit <= pr_comment.MAX_LIMIT:
        print(f"--limit must be a whole number from {pr_comment.MIN_LIMIT} to {pr_comment.MAX_LIMIT}.", file=err)
        return 2
    path = repo / REPORT_DIR / "report.json"
    before = _report_stamp(path)
    code = run_local(repo, args.url, env=env, out=err, err=err, allow_remote=args.allow_remote, dry_run=args.dry_run, click=args.click,
                     lanes=args.lanes, changed_since=args.changed_since, tags=args.tags, verbose=False, no_attacker=args.no_attacker, **run_options)
    after = _report_stamp(path)
    if after is None or after == before:
        print("This run wrote no report, so there is no comment to print.", file=err)
        return code
    file_values, _ = read_env_file(repo)
    shell = {k: env[k] for k in (*KEYS, *SHELL_ONLY) if env.get(k)}
    secrets = read_settings({**file_values, **shell}, args.url or "", repo)[0].secrets()
    removed = changes.removed_exploits(repo, args.changed_since)
    print(pr_comment.render(json.loads(path.read_text(encoding="utf-8")), limit=args.limit, secrets=secrets, removed=removed, locks=gate_info.read_locks(repo)), end="", file=out)
    return code


def main(argv: list[str] | None = None, env: Mapping[str, str] | None = None, out: TextIO | None = None, err: TextIO | None = None,
         **run_options) -> int:
    env = os.environ if env is None else env
    out, err = out or sys.stdout, err or sys.stderr
    parser = argparse.ArgumentParser(prog="snare")
    sub = parser.add_subparsers(dest="command", required=True)
    attack = sub.add_parser("attack", help="Run attacks/*.md against your running app from this machine.")
    attack.add_argument("--url", help="The address of your running app, like http://localhost:3000. Optional only when every lane you choose just reads this folder.")
    attack.add_argument("--dir", default=".", help="The repository that holds attacks/ (default: this folder).")
    attack.add_argument("--dry-run", action="store_true", help="Show what would run. Sends nothing and calls no model.")
    attack.add_argument("--allow-remote", action="store_true", help="Attack an address that is not on this machine. Only for an app you own.")
    attack.add_argument("--click", action="store_true",
                        help="Only with no model: also press buttons and submit GET forms that hold a value. This may trigger actions in your app, so use it only against test accounts.")
    attack.add_argument("--lanes", help="What runs, as a comma list: access, crawl, works (Snare's own replays, the default), abuse (Snare's own "
                                        "sign-in and flood checks, no model), secrets (gitleaks), deps (OSV-Scanner), config (Trivy), web (Nuclei), "
                                        "ai_feature (garak, prompt injection on your chat route), zap (ZAP baseline in Docker), spider (katana: more start paths for the crawl), api (Schemathesis on your OpenAPI file), pentest (Snare's pentesting engine, an AI attacker: needs Docker and an API key model). Scanners must be installed by you.")
    attack.add_argument("--no-attacker", action="store_true", help="Leave the AI attacker out of this run (once you turn it on with snare attacker setup, it is on by default).")
    attack.add_argument("--tags", help="Only attack files with one of these tags, as a comma list (tags: in the file's --- block). The crawl and the lanes still run.")
    attack.add_argument("--verbose", action="store_true", help="Print the full report here: every finding's proof, evidence and fix. The default is a compact screen; the full report is always in .snare/report/summary.md.")
    attack.add_argument("--changed-since", metavar="REF",
                        help="A branch, tag or commit, like main. Routes changed since then (file-based routers) become the crawl's first start "
                             "paths and the pentest lane is told what changed. Nothing else is narrowed: every attack file and every other lane "
                             "still checks the whole app.")
    attack.add_argument("--approve", action="store_true", help="Ask before each request an AI attacker causes Snare to send (needs a terminal). "
                                                               "It does not cover the AI attacker lane's own requests or a model agent's own browser steps.")
    check = sub.add_parser("check", help="Say what to check in plain words; Snare prints a plan, then runs only what it needs.")
    check.add_argument("request", nargs="?", default="", help='What you want checked, like "check my login flow on all fronts". Optional: the change in this folder is read too.')
    check.add_argument("--url", help="The address of your running app, like http://localhost:3000.")
    check.add_argument("--dir", default=".", help="The repository to read (default: this folder).")
    check.add_argument("--since", metavar="REF", help="A branch, tag or commit to compare with (default: the merge base with origin/HEAD, else uncommitted files only).")
    check.add_argument("--plan", action="store_true", help="Print the plan and stop. Sends nothing and calls no model.")
    check.add_argument("--yes", action="store_true", help="Run without asking, even when the plan could use model calls. Use --max-model-calls to cap them.")
    check.add_argument("--plan-id", help="Run only if the plan is still the one with this id (printed with every plan).")
    check.add_argument("--max-model-calls", type=int, metavar="N", help="The most model calls Snare may use (default 40 with a model, 0 without). 0 runs only lanes that use no model.")
    check.add_argument("--budget", metavar="TIME", help="The most wall-clock time, like 10m (default 15m). Lanes that would not fit are left off, with the reason.")
    check.add_argument("--swarm", action="store_true", help="After the attacks, run snare crowd (many users at once). Needs the load tool it names and a saved crawl of account A.")
    check.add_argument("--deep", action="store_true", help="Ask for the AI attacker in this run (needs Docker and your own API-key model). Once you turn it on with snare attacker setup, it runs by default on an app on this machine.")
    check.add_argument("--no-attacker", action="store_true", help="Leave the AI attacker out of this run.")
    check.add_argument("--approve", action="store_true", help="Ask before each request an AI attacker causes Snare to send (needs a terminal). "
                                                               "It does not cover the AI attacker lane's own requests or a model agent's own browser steps.")
    check.add_argument("--format", dest="fmt", choices=("text", "pr-comment"), default="text", help="pr-comment: print a pull request comment to stdout (the verdict and at most three proven findings, as markdown) and the plan and run screen to stderr. "
                                                                                                 "The comment starts with a marker line so a workflow can update one comment.")
    check.add_argument("--limit", type=int, default=pr_comment.DEFAULT_LIMIT, help=f"With --format pr-comment: how many findings to show ({pr_comment.MIN_LIMIT} to {pr_comment.MAX_LIMIT}, default {pr_comment.DEFAULT_LIMIT}).")
    check.add_argument("--verbose", action="store_true", help="Print the full report here instead of the compact screen.")
    check.add_argument("--allow-remote", action="store_true", help="Attack an address that is not on this machine. Only for an app you own.")
    attack.add_argument("--format", choices=("pr-comment",), help="pr-comment: print a pull request comment to stdout (the verdict and at most three proven findings, as markdown) and the run screen to stderr. "
                                                                  "The comment starts with a marker line so a workflow can update one comment.")
    attack.add_argument("--limit", type=int, default=pr_comment.DEFAULT_LIMIT, help=f"With --format pr-comment: how many findings to show ({pr_comment.MIN_LIMIT} to {pr_comment.MAX_LIMIT}, default {pr_comment.DEFAULT_LIMIT}).")
    state = sub.add_parser("attacker-status", help="What the AI attacker still needs on this machine, with the command for each. Starts nothing.")
    state.add_argument("--dir", default=".", help="The repository that holds .snare (default: this folder).")
    page = sub.add_parser("report", help="Write the last run as one HTML page you can open (.snare/report/index.html).")
    page.add_argument("--dir", default=".", help="The repository that holds .snare (default: this folder).")
    page.add_argument("--open", action="store_true", help="Open the page in your browser after writing it.")
    again = sub.add_parser("rerun", help="Check one finding from the last snare attack again.")
    again.add_argument("id", help="The finding id, like f-1a2b3c4, printed under each finding.")
    again.add_argument("--url", help="Another address for the same app (default: the address of the last run).")
    again.add_argument("--dir", default=".", help="The repository that holds .snare (default: this folder).")
    again.add_argument("--allow-remote", action="store_true", help="The app is not on this machine. Only for an app you own.")
    redo = sub.add_parser("recheck", help="After a fix: run again only the lanes of the open findings from the last run, plus the fix verification.")
    redo.add_argument("--url", help="Another address for the same app (default: the address of the last run).")
    redo.add_argument("--dir", default=".", help="The repository that holds .snare (default: this folder).")
    redo.add_argument("--yes", action="store_true", help="Run without asking, even when the plan could use model calls. Use --max-model-calls to cap them.")
    redo.add_argument("--max-model-calls", type=int, metavar="N", help="The most model calls Snare may use (0 runs only lanes that use no model).")
    redo.add_argument("--approve", action="store_true", help="Ask before Snare replays a request the AI attacker lane reported (needs a terminal).")
    redo.add_argument("--allow-remote", action="store_true", help="The app is not on this machine. Only for an app you own.")
    saved = sub.add_parser("exploit", help="Keep an attack that worked as a file in exploits/, and replay those files with no model.")
    verbs = saved.add_subparsers(dest="verb", required=True)
    keep = verbs.add_parser("save", help="Replay a finding of the last run and, only if it works now, write exploits/<name>.json.")
    keep.add_argument("id", help="The finding id, like f-1a2b3c4.")
    keep.add_argument("--name", help="The file name without .json (default: from the finding).")
    keep.add_argument("--url", help="Another address for the same app (default: the address of the last run).")
    play = verbs.add_parser("run", help="Replay the committed exploits: no model, no browser, no attack file.")
    play.add_argument("name", nargs="?", help="One exploit's name (default: every file in exploits/).")
    play.add_argument("--url", help="The address of your running app.")
    show = verbs.add_parser("list", help="The committed exploits: name, class and attack file.")
    for p in (keep, play, show):
        p.add_argument("--dir", default=".", help="The repository that holds exploits/ (default: this folder).")
    for p in (keep, play):
        p.add_argument("--allow-remote", action="store_true", help="The app is not on this machine. Only for an app you own.")
    from snare_scanner import request_cli, signin
    request_cli.add_parser(sub)
    from snare_scanner import matrix_cli
    matrix_cli.add_parser(sub)
    from snare_scanner import race_cli
    race_cli.add_parser(sub)
    from snare_scanner import lock_cli
    lock_cli.add_parser(sub)
    from snare_scanner import staging
    staging.add_parser(sub)
    signin.add_parser(sub)
    from snare_scanner.traps import cli as traps_cli
    traps_cli.add_parser(sub)
    from snare_scanner.deep_scan import cli as deep_scan_cli
    deep_scan_cli.add_parser(sub)
    bad = sub.add_parser("suspects", help="Turn a scanner's SARIF report (Semgrep, CodeQL, Opengrep) into suspects, labelled reported by the tool, not proven (early).")
    bad_verbs = bad.add_subparsers(dest="verb", required=True)
    bring = bad_verbs.add_parser("import", help="Read one SARIF 2.1.0 file inside this repository and record its results as suspects. Nothing in it is run or fetched.")
    bring.add_argument("file", help="A *.sarif or *.sarif.json file inside the repository, like .snare/sarif/semgrep.sarif.")
    bring.add_argument("--dir", default=".", help="The repository that holds .snare (default: this folder).")
    fb = sub.add_parser("fix-brief", help="Write .snare/fix-brief.md: what your own coding agent needs to fix each PROVEN finding (early). Snare writes no fix.")
    fb.add_argument("--json", action="store_true", help="Print the findings as JSON.")
    fb.add_argument("--finding", help="Only this finding id.")
    fb.add_argument("--dir", default=".", help="The repository (default: this folder).")
    fg = sub.add_parser("fix-guard", help="Refuse a fix that touches the locks, how they run (package files, configs), .snare/, .github/, links or git hooks (early).")
    fg.add_argument("--base", help="The branch, tag or commit the fix starts from.")
    fg.add_argument("--snapshot", action="store_true", help="Record a hash of .git/config and the hooks listing into --snapshot-file (run right after checkout).")
    fg.add_argument("--snapshot-file", help="Where the snapshot is written (--snapshot) or read (--base).")
    fg.add_argument("--dir", default=".", help="The repository (default: this folder).")
    fc = sub.add_parser("fix-check", help="Print the one line a fix pull request (branch snare-fix/<finding>) gets from its lock run (early).")
    fc.add_argument("--branch", required=True, help="The pull request's branch.")
    fc.add_argument("--locks-code", default="", help="The exit code of the lock run; empty when it did not run.")
    fc.add_argument("--no-locks", action="store_true", help="There were no locks to run.")
    fc.add_argument("--dir", default=".", help="The repository (default: this folder).")
    flock = sub.add_parser("crowd", help=crowd.HEADLINE, description=f"{crowd.HEADLINE}. Background traffic walks account A's pages "
                           "while one hidden attacker, chosen by a seed, tries to read what it should not. The hostile user's slot number "
                           "is timing only until a pool of test accounts exists.")
    flock.add_argument("--url", help="The address of your running app, like http://localhost:3000. Not needed with --dry-run.")
    flock.add_argument("--dir", default=".", help="The repository that holds .snare (default: this folder).")
    flock.add_argument("--users", type=int, default=crowd.DEFAULT_USERS, help=f"Everyone in the crowd, the hostile user included ({crowd.MIN_USERS} to {crowd.MAX_USERS}).")
    flock.add_argument("--minutes", type=int, default=crowd.DEFAULT_MINUTES, help=f"How long k6 runs ({crowd.MIN_MINUTES} to {crowd.MAX_MINUTES}).")
    flock.add_argument("--seed", help="Replay a plan: 4 to 16 characters of 0-9 and a-f. Without it Snare picks one and prints it.")
    flock.add_argument("--dry-run", action="store_true", help="Print the plan only. Sends nothing and starts no k6.")
    flock.add_argument("--allow-remote", action="store_true", help="The app is not on this machine. Only for an app you own; at most 5 users.")
    args = parser.parse_args(argv)
    repo = Path(args.dir).resolve()
    if not repo.is_dir():
        print(f"{args.dir} is not a folder.", file=err)
        return 2
    try:
        if args.command == "crowd":
            return crowd_cli.check_crowd(repo, args.url, users=args.users, minutes=args.minutes, seed=args.seed, dry_run=args.dry_run,
                                         allow_remote=args.allow_remote, env=env, out=out, err=err, deps=run_options.get("crowd_deps"),
                                         reach=run_options.get("reach"))
        if args.command == "lock":
            return lock_cli.run(args, repo, out, err)
        if args.command == "traps":
            from snare_scanner.traps import cli as traps_cli
            return traps_cli.run(args, repo, env, out, err, run_options.get("traps") or {})
        if args.command == "deep-scan":
            from snare_scanner.deep_scan import cli as deep_scan_cli
            return deep_scan_cli.run(args, repo, env, out, err, run_options.get("deep_scan") or {})
        if args.command == "fix-brief":
            from snare_scanner import fix_brief
            return fix_brief.run(args, repo, env, out, err)
        if args.command == "fix-guard":
            from snare_scanner import fix_guard
            return fix_guard.run(args, repo, out, err)
        if args.command == "fix-check":
            line = pr_comment.fix_line(args.branch, args.locks_code, not args.no_locks)
            if line:
                print(line, file=out)
            return 0
        if args.command == "signin":
            return signin.run(args, repo, env, out, err, **{k: v for k, v in (run_options.get("signin") or {}).items()})
        if args.command == "suspects":
            message, code = sarif_import.import_file(repo, Path(args.file) if Path(args.file).is_absolute() else repo / args.file)
            print(message, file=out if code == 0 else err, flush=True)
            return code
        if args.command == "request":
            tools = run_options.get("tools") or {}
            return request_cli.run(args, repo, env, out, err, client_factory=tools.get("client_factory"), resolve=tools.get("resolve"))
        if args.command == "matrix":
            tools = run_options.get("tools") or {}
            return matrix_cli.run(args, repo, env, out, err, client_factory=tools.get("client_factory"), resolve=tools.get("resolve"))
        if args.command == "staging":
            return staging.run(args, repo, out, err, **(run_options.get("staging") or {}))
        if args.command == "race":
            tools = run_options.get("tools") or {}
            return race_cli.run(args, repo, env, out, err, client_factory=tools.get("client_factory"))
        if args.command == "attacker-status":
            scope, problems = read_scope(repo, registry.names())
            for line in problems or attacker_mod.status(repo, env, scope, (run_options.get("tools") or {}).get("which", shutil.which)):
                print(line, file=out, flush=True)
            return 2 if problems else 0
        if args.command == "exploit":
            from snare_scanner import exploit_cli
            if args.verb == "list":
                return exploit_cli.list_files(repo, out)
            factory = (run_options.get("tools") or {}).get("client_factory")
            if args.verb == "run":
                return exploit_cli.run_files(repo, args.name, url=args.url, env=env, out=out, err=err, allow_remote=args.allow_remote,
                                             client_factory=factory)
            return exploit_cli.save(repo, args.id, name=args.name, url=args.url, env=env, out=out, err=err, allow_remote=args.allow_remote,
                                    client_factory=factory)
        if args.command == "report":
            file_values, _ = read_env_file(repo)
            shell = {k: env[k] for k in (*KEYS, *SHELL_ONLY) if env.get(k)}
            secrets = read_settings({**file_values, **shell}, "", repo)[0].secrets()
            if run_options.get("opener") is None:
                import webbrowser
                run_options["opener"] = webbrowser.open
            message, code = html_report.generate(repo, secrets, opener=run_options["opener"], open_it=args.open)
            print(message, file=out if code == 0 else err, flush=True)
            return code
        if args.command == "check":
            from snare_scanner import check as check_command
            return check_command.run_check(repo, args.url, args.request, since=args.since, plan_only=args.plan, yes=args.yes, plan_id=args.plan_id,
                                           max_model_calls=args.max_model_calls, budget=args.budget, swarm=args.swarm, deep=args.deep,
                                           approve=args.approve, fmt=args.fmt, limit=args.limit, allow_remote=args.allow_remote, verbose=args.verbose,
                                           no_attacker=args.no_attacker,
                                           env=env, out=out, err=err, **run_options)
        if args.command == "recheck":
            from snare_scanner import check as check_command
            return check_command.run_check(repo, args.url, "", yes=args.yes, max_model_calls=args.max_model_calls, allow_remote=args.allow_remote,
                                           approve=args.approve, recheck=True, env=env, out=out, err=err, **run_options)
        if args.command == "rerun":
            return run_rerun(repo, args.id, url=args.url, env=env, out=out, err=err, allow_remote=args.allow_remote, **run_options)
        ask = run_options.pop("ask", None)
        if args.approve:
            if ask is None and not sys.stdin.isatty():
                print(approve_mod.NO_TERMINAL, file=err)
                return 2
            run_options["approve"] = approve_mod.Approver(args.url or "", ask or approve_mod.terminal_ask(err), err)
        if args.format == "pr-comment":
            return _run_pr_comment(args, repo, env, out, err, run_options)
        return run_local(repo, args.url, env=env, out=out, err=err, allow_remote=args.allow_remote, dry_run=args.dry_run, click=args.click,
                         lanes=args.lanes, changed_since=args.changed_since, tags=args.tags, verbose=args.verbose, no_attacker=args.no_attacker,
                         **run_options)
    except KeyboardInterrupt:
        if args.command == "crowd":
            print("\nStopped. k6 was stopped too, and nothing was saved.", file=err)
            return 130
        print("\nStopped. Recordings of the attacks that finished are kept in .snare/cache.", file=err)
        return 130
    except Exception as e:
        if env.get("SNARE_DEBUG"):
            raise
        print(f"Snare stopped because of an unexpected error ({type(e).__name__}). Run again with SNARE_DEBUG=1 to see the details.", file=err)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
