"""Runs one outside scanner as an unmodified separate program: found on PATH (never bundled; fetched only by the CLI, after you agree), given only PATH, HOME and the
temp variables, in its own process group so a timeout or Ctrl+C stops it and every child, with its output going to a file that may not
grow past the cap. Nothing a tool prints is trusted: an error exit, a timeout, an output over the cap or output Prism cannot read makes the
lane NOT CHECKED, never a clean scan."""
from __future__ import annotations

import os
import re
import shutil
import signal
import subprocess
import sys
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Callable

from prism_scanner.engines.common import scrub
from prism_scanner.findings import Finding
from prism_scanner.lanes.scope import CEILINGS, Caps
from prism_scanner.lanes.shape import LaneResult, cut, from_tool, hide

POLL_S = 0.2
STDERR_KEEP = 4_000
VERSION_TIMEOUT_S = 10
CLEANUP_TIMEOUT_S = 30
VERSION = re.compile(r"(\d+)\.(\d+)\.(\d+)")
SAFE_ENV = ("PATH", "HOME", "TMPDIR", "TEMP", "TMP", "SYSTEMROOT")
NOT_INSTALLED = "{tool} is not installed, so this lane did not run. Install it yourself: {install}. Prism can fetch some tools as pinned, checksum-checked releases after you agree (prism init --tools), and never bundles any."


@dataclass
class Invocation:
    argv: list[str]
    output: str = "stdout"  # "stdout", or a file the tool writes itself, relative to the work folder
    ok_codes: tuple[int, ...] = (0,)
    nothing_codes: tuple[int, ...] = ()  # exit codes that mean "there was nothing to scan" (osv-scanner 128)
    env: dict[str, str] = field(default_factory=dict)  # extra variables; never a secret
    pass_env: tuple[str, ...] = ()  # names copied from Prism's own environment (Docker's connection settings for ZAP)
    cwd: Path | None = None  # default: the work folder
    cleanup: list[str] | Callable[[], None] | None = None  # after a timeout, an over-cap stop or Ctrl+C: a command (docker kill <name>) or a function
    remove: tuple[Path, ...] = ()  # files deleted as soon as the tool has stopped, however it stopped (one where it saves the model key)
    # Called once the tool has stopped, however it stopped, and before its output is read (the pentest lane takes its fence down here).
    # Returns (a note for the report, why the run cannot count or None). A reason makes the lane NOT CHECKED.
    close: Callable[[], tuple[str | None, str | None]] | None = None


class NotReady(Exception):
    """A lane's prepare() could not make it safe to start its tool: nothing is started, and the run is never CLEAR."""


@dataclass
class ToolRun:
    code: int | None
    output: Path | None
    timed_out: bool = False
    over_cap: bool = False
    stderr: str = ""


@dataclass
class LaneContext:
    repo: Path
    url: str
    workdir: Path
    caps: Caps
    headers: dict[str, str] = field(default_factory=dict)
    secrets: list[str] = field(default_factory=list)
    platform: str = sys.platform
    exclude_paths: tuple[str, ...] = ()  # from prism.scope.toml: extra folders the secrets and config lanes skip
    offline: bool = False  # from prism.scope.toml: scanners that look things up online must use local data only
    account: dict | None = None  # test account A, for a scanner that must be signed in (ai_feature); its password never reaches the tool
    ai: object | None = None  # [ai_feature] from prism.scope.toml (scope.AiScope)
    session: str | None = None  # a Cookie header a lane's ready() signed in for: a secret, its values are added to secrets
    account_b: dict | None = None  # test account B, for a lane that replays what a tool reported (pentest); its password never reaches the tool
    model: dict | None = None  # the model choice for a lane that runs its own AI (pentest): provider, key, model_id, endpoint, local_key
    pentest: object | None = None  # [pentest] from prism.scope.toml (scope.PentestScope)
    changed: object | None = None  # prism attack --changed-since: changes.Changed (files and routes a change touched)
    spider: object | None = None  # [spider] from prism.scope.toml (scope.SpiderScope)
    api: object | None = None  # [api] from prism.scope.toml (scope.ApiScope)
    sessions: dict[str, str] = field(default_factory=dict)  # label -> Cookie header a lane's ready() signed in for (secrets: masked)
    approve: object | None = None  # prism check --approve: approve(items) -> list[item | None], called before a lane's confirm() sends its replays
    request: str = ""  # prism check "<sentence>": what the person asked for, in their words, for a lane that runs its own AI (pentest)
    scope: object | None = None  # the whole prism.scope.toml (scope.Scope), for a lane whose confirm() replays with Prism's exploit replay


@dataclass
class Parsed:
    findings: list[Finding]
    dropped: int = 0
    note: str | None = None
    targets: dict[str, str] = field(default_factory=dict)  # fingerprint -> the target to show, when the adapter knows it better
    problem: str | None = None  # the tool ran but did not really test: the lane is NOT CHECKED with this reason, and keeps its findings
    observed: set[str] = field(default_factory=set)  # fingerprints Prism confirmed with its own requests (a lane's confirm() step)
    seeds: list[str] = field(default_factory=list)  # same-origin paths for the crawl's start list (the spider lane)
    evidence: dict = field(default_factory=dict)  # fingerprint -> what the pentest lane's confirm() needs to replay a finding's captured request


def base_env(extra: dict[str, str] | None = None, pass_env: tuple[str, ...] = ()) -> dict[str, str]:
    env = {k: v for k, v in os.environ.items() if k in SAFE_ENV or k in pass_env}
    env["NO_COLOR"] = "1"
    env.update(extra or {})
    return env


def _size(p: Path) -> int:
    try:
        return p.stat().st_size
    except OSError:
        return 0


def _kill(proc: subprocess.Popen) -> None:
    try:
        if sys.platform != "win32":
            os.killpg(proc.pid, signal.SIGKILL)
        else:
            proc.kill()
    except (ProcessLookupError, PermissionError, OSError):
        pass


def _stop(proc: subprocess.Popen, inv: Invocation) -> None:
    _kill(proc)
    try:
        proc.wait()  # SIGKILL to the whole group was sent; reap it so no zombie is left (a blocking wait does not poll with time.sleep)
    except OSError:
        pass
    if callable(inv.cleanup):
        try:
            inv.cleanup()
        except Exception:  # cleanup is best effort; the lane is already NOT CHECKED
            pass
    elif inv.cleanup:
        try:
            subprocess.run(inv.cleanup, capture_output=True, timeout=CLEANUP_TIMEOUT_S, env=base_env(pass_env=inv.pass_env), stdin=subprocess.DEVNULL)
        except (OSError, subprocess.SubprocessError):
            pass


def _tail(p: Path) -> str:
    try:
        with p.open("rb") as fh:
            fh.seek(max(0, _size(p) - STDERR_KEEP))
            return fh.read().decode("utf-8", errors="replace")
    except OSError:
        return ""


def run(inv: Invocation, workdir: Path, timeout_s: float, max_bytes: int, which=shutil.which) -> ToolRun:
    stdout_path, stderr_path = workdir / "stdout.out", workdir / "stderr.out"
    out_path = stdout_path if inv.output == "stdout" else workdir / inv.output
    argv = [which(inv.argv[0]) or inv.argv[0], *inv.argv[1:]]
    timed_out = over = False
    with open(stdout_path, "wb") as out, open(stderr_path, "wb") as err:
        proc = subprocess.Popen(argv, cwd=inv.cwd or workdir, stdin=subprocess.DEVNULL, stdout=out, stderr=err, shell=False,
                                env=base_env(inv.env, inv.pass_env), start_new_session=sys.platform != "win32")
        started = time.monotonic()
        try:
            while proc.poll() is None:
                if time.monotonic() - started > timeout_s:
                    timed_out = True
                    break
                if _size(stdout_path) > max_bytes or _size(out_path) > max_bytes:
                    over = True
                    break
                time.sleep(POLL_S)
        except BaseException:  # Ctrl+C: never leave a scanner running behind Prism
            _stop(proc, inv)
            raise
        if timed_out or over:
            _stop(proc, inv)
        else:
            _kill(proc)  # the tool exited; anything it left running in its group goes too
    if not (timed_out or over) and (_size(out_path) > max_bytes or _size(stdout_path) > max_bytes):
        over = True
    code = None if timed_out or over else proc.returncode
    return ToolRun(code, out_path if out_path.exists() else None, timed_out, over, _tail(stderr_path))


def version_of(binary: str, args: list[str]) -> str | None:
    try:
        p = subprocess.run([binary, *args], capture_output=True, text=True, timeout=VERSION_TIMEOUT_S, env=base_env(), stdin=subprocess.DEVNULL)
    except (OSError, subprocess.SubprocessError):
        return None
    m = VERSION.search(f"{p.stdout or ''} {p.stderr or ''}")
    return ".".join(m.groups()) if m else None


def older(version: str, minimum: str) -> bool:
    return tuple(int(x) for x in version.split(".")) < tuple(int(x) for x in minimum.split("."))


def run_lane(mod, ctx: LaneContext, runner=run, which=shutil.which, probe=version_of) -> LaneResult:
    m = mod.MANIFEST
    result = LaneResult(m.name, m.line, "not_checked", tool=m.tool)
    resolve = getattr(mod, "resolve", None)  # a lane whose tool is not a program on PATH finds it itself and says how to install it
    binary = resolve(which) if resolve else which(m.tool)
    if not binary:
        result.reason = mod.missing() if resolve else NOT_INSTALLED.format(tool=m.tool, install=m.install)
        return result
    ready = getattr(mod, "ready", None)
    if ready is not None:
        problem = ready(ctx, which)
        if problem:
            result.reason = problem
            return result
    version_args = getattr(mod, "VERSION_ARGS", None)
    result.version = getattr(mod, "PINNED_VERSION", None)  # a vendored tool's version is the copy Prism carries: nothing is asked
    if version_args:
        result.version = probe(binary, version_args)
        if m.min_version and (result.version is None or older(result.version, m.min_version)):
            this = f" (this is {result.version})" if result.version else ""
            result.reason = f"Prism needs {m.tool} {m.min_version} or newer for this lane{this}. Upgrade it: {m.install}."
            return result
    own = getattr(mod, "minutes", None)
    minutes = own(ctx) if callable(own) else ctx.caps.minutes_per_lane
    mb = ctx.caps.output_mb
    try:  # nothing may come between prepare() and the try that calls close(): what prepare set up must always be taken down
        inv = mod.prepare(ctx)
    except NotReady as e:
        result.reason, result.must_run = hide(str(e), ctx.secrets), True
        return result
    said, unsafe = None, None
    try:
        done = runner(inv, ctx.workdir, minutes * 60, mb * 1_000_000, which)
    finally:
        try:
            for path in inv.remove:
                path.unlink(missing_ok=True)
        finally:
            if inv.close is not None:
                said, unsafe = inv.close()
    result = _read(mod, ctx, inv, done, result, minutes, mb)
    if said:
        result.note = hide(" ".join(filter(None, [result.note, said])), ctx.secrets)
    if unsafe:
        unsafe = hide(unsafe, ctx.secrets)
        result.reason = unsafe if result.state == "ran" else " ".join(filter(None, [result.reason, unsafe]))
        result.state, result.must_run = "not_checked", True
    return result


def _read(mod, ctx: LaneContext, inv: Invocation, done: ToolRun, result: LaneResult, minutes: int, mb: int) -> LaneResult:
    """What a tool that has stopped amounts to."""
    m = mod.MANIFEST
    if done.timed_out:
        hint = getattr(mod, "TIMEOUT_HINT", None)
        result.reason = (f"{m.tool} did not finish within {minutes} minutes, so it was stopped. {hint}" if hint else
                         f"{m.tool} did not finish within {minutes} minutes (minutes_per_lane), so it was stopped. "
                         f"Raise the cap in prism.scope.toml (up to {CEILINGS['minutes_per_lane']}) or scan less.")
        return result
    if done.over_cap:
        result.reason = (f"{m.tool} wrote more than {mb} MB of results (output_mb), so Prism stopped it and read nothing. "
                         f"Raise the cap in prism.scope.toml (up to {CEILINGS['output_mb']}) or scan less.")
        return result
    if done.code in inv.nothing_codes:
        result.state, result.note = "ran", getattr(mod, "NOTHING", "There was nothing for this tool to scan.")
        return result
    if done.code not in inv.ok_codes:
        last = done.stderr.strip().splitlines()[-1] if done.stderr.strip() else ""
        last = hide(scrub(last, 200), ctx.secrets).rstrip(".")
        result.reason = f"{m.tool} stopped with exit code {done.code}{': ' + last if last else ''}."
        return result
    text = done.output.read_text("utf-8", errors="replace") if done.output else ""
    try:
        parsed = mod.parse(text, ctx)
    except Exception as e:  # a parser bug or a changed output format must never read as a clean scan
        result.reason = f"Prism could not read {m.tool}'s output ({type(e).__name__}). The tool's output format may have changed."
        return result
    confirm = getattr(mod, "confirm", None)
    if confirm is not None:
        parsed = confirm(parsed, ctx)  # Prism's own requests may turn a tool-reported finding into an observed one
    found = [from_tool(m.name, m.line, f, ctx.secrets, parsed.targets.get(f.fingerprint),
                       "observed" if f.fingerprint in parsed.observed else "tool-reported") for f in parsed.findings]
    shown, more = cut(found, ctx.caps.findings_per_lane) if found else ([], 0)
    result.state, result.findings, result.more, result.dropped, result.note = "ran", shown, more, parsed.dropped, parsed.note
    result.seeds = list(parsed.seeds)
    if parsed.problem:
        result.state, result.reason = "not_checked", hide(parsed.problem, ctx.secrets)
    return result
