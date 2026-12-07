"""Strix (usestrix/strix, Apache-2.0): an AI pentest of the live target, run as `strix -n`. Shared by the hosted runner (run() below),
which still installs upstream's release from PyPI, and the local pentest lane (lanes/scanners/pentest.py), which runs the copy in
vendor/strix (its changes are listed in vendor/strix/PRISM-CHANGES.md) through uv, in an environment of its own. Strix names each run itself (./strix_runs/<generated name>/; it has no run
name option, and -r means --resume in 1.7.1), so Prism reads the run folder that appeared during the run. A run that did not finish, or
did not start, is StrixIncomplete: never an empty list that would read as "nothing found"."""
from __future__ import annotations

import json
import os
import shlex
import subprocess
import sys
from pathlib import Path
from typing import Mapping
from urllib.parse import urlparse

from prism_scanner.engines.common import scrub, test_headers
from prism_scanner.findings import Finding, Proof, fingerprint

# The local lane: the vendored copy (vendor/strix/PRISM-UPSTREAM.md) and its own default STRIX_IMAGE (strix/config/settings.py).
VERSION = "1.7.1"
COMMIT = "685bbc8138d35fc9fe378ac37ec0d9198b9c46a3"
IMAGE = "ghcr.io/usestrix/strix-sandbox:1.4.1"
# The hosted runner (runner/strix.Dockerfile) still installs the PyPI release, so it keeps that release's image.
HOSTED_VERSION = "1.7.0"  # the newest strix-agent on PyPI (1.7.1 is a GitHub release only)
HOSTED_IMAGE = "ghcr.io/usestrix/strix-sandbox:1.3.0"
PACKAGE = "prism-security"  # the npm package's name (plugin/cli/package.json), which names Prism's per-user folder
RUNS = "strix_runs"
MODES = ("quick", "standard", "deep")
SEVERITIES = {"low", "medium", "high", "critical"}
LLM = {"openrouter": ("openrouter/anthropic/claude-sonnet-5.5", "OPENROUTER_API_KEY"), "anthropic": ("anthropic/claude-sonnet-5-5", "ANTHROPIC_API_KEY")}
CONFIG = "strix-config.json"  # given as --config, so Strix neither reads nor writes ~/.strix/cli-config.json
MCP_CONFIG = "strix-mcp-servers.json"  # given as STRIX_MCP_CONFIG, so Strix never reads ~/.strix/mcp-servers.json
# PostHog and Scarf off; no update check against GitHub or PyPI; no fetch of LiteLLM's price list from GitHub at import; and the
# redacted evidence file for each finding switched on (the PyPI release ignores that one).
QUIET = {"STRIX_TELEMETRY": "0", "STRIX_NO_UPDATE_CHECK": "1", "LITELLM_LOCAL_MODEL_COST_MAP": "True", "STRIX_PRISM_EVIDENCE": "1"}


class StrixIncomplete(Exception):
    """Strix did not finish a run Prism can read. Carries whatever it reported before it stopped, which stays tool-reported."""

    def __init__(self, reason: str, findings: list[Finding] | None = None):
        super().__init__(reason)
        self.reason = reason
        self.findings = list(findings or [])


def strix_dir(env: Mapping[str, str] | None = None) -> Path | None:
    """The vendored copy: PRISM_STRIX_DIR when set (from the shell only, never from a repository's files), else vendor/strix when this
    engine runs from a copy of the Prism repository, else the one the installed package carries. An installed engine runs from a
    per-user site-packages, so the prism command names the package's engine folder in PRISM_ENGINE_DIR (plugin/cli/home.mjs).
    None when there is no copy to run."""
    env = os.environ if env is None else env
    given, packaged = env.get("PRISM_STRIX_DIR"), env.get("PRISM_ENGINE_DIR")
    here = Path(__file__).resolve()
    if given:
        folder = Path(given).resolve()
    elif here.parents[2].name == "src" and here.parents[3].name == "scanner":
        folder = here.parents[4] / "vendor" / "strix"
    elif packaged:
        folder = Path(packaged).resolve() / "vendor" / "strix"
    else:
        return None
    return folder if (folder / "pyproject.toml").is_file() else None


def venv_dir(env: Mapping[str, str] | None = None, platform: str = sys.platform, home: Path | None = None) -> Path:
    """The copy's own Python environment, in Prism's per-user folder (the same base as plugin/cli/home.mjs), one for each vendored
    commit. Never inside the copy, the package or your repository."""
    env = os.environ if env is None else env
    base = env.get("PRISM_HOME") or env.get("XDG_CACHE_HOME")
    if not base:
        home = home or Path.home()
        base = (home / "Library" / "Caches" if platform == "darwin" else
                Path(env.get("LOCALAPPDATA") or home / "AppData" / "Local") if platform == "win32" else home / ".cache")
    return Path(base).absolute() / PACKAGE / "strix" / COMMIT[:12] / "venv"


def venv_bin(env: Mapping[str, str] | None = None) -> Path:
    folder = venv_dir(env)
    return folder / "Scripts" / "strix.exe" if sys.platform == "win32" else folder / "bin" / "strix"


def launch_argv(folder: Path, arguments: list[str]) -> list[str]:
    """--frozen --no-sync: a run uses what is installed and downloads nothing."""
    return ["uv", "run", "--frozen", "--no-sync", "--no-dev", "--quiet", "--project", str(folder), "strix", *arguments]


# What the installed attacker's own code answers when it can run inside Prism's fence (vendor/strix/PRISM-CHANGES.md, P4).
FENCE_ANSWER = "prism-fence 1"


def fence_check_argv(folder: Path, uv: str = "uv") -> list[str]:
    """Asks the code a run would load, not the files in the folder: the environment may have been installed from another copy."""
    return [uv, "run", "--frozen", "--no-sync", "--no-dev", "--quiet", "--project", str(folder), "python", "-I", "-c",
            "from strix.runtime import docker_client as d; print('prism-fence', d.PRISM_FENCE)"]


def launch_env(env: Mapping[str, str] | None = None) -> dict[str, str]:
    """What uv itself needs. Nothing else of Prism's own uv settings is passed on: UV_NO_EDITABLE would break the install, because
    only an editable one builds without a Go toolchain."""
    env = os.environ if env is None else env
    cache = {"UV_CACHE_DIR": env["UV_CACHE_DIR"]} if env.get("UV_CACHE_DIR") else {}
    return {"UV_PROJECT_ENVIRONMENT": str(venv_dir(env)), **cache}


def install_command(env: Mapping[str, str] | None = None) -> str:
    """The one-time install, for the person to run. Prism never runs it by itself."""
    folder = strix_dir(env) or "<the vendor/strix folder of a copy of the Prism repository>"
    return (f"env -u UV_NO_EDITABLE UV_PROJECT_ENVIRONMENT={shlex.quote(str(venv_dir(env)))} "
            f"uv sync --frozen --no-dev --project {shlex.quote(str(folder)) if isinstance(folder, Path) else folder}")


def command(target_url: str, mode: str, budget_usd: float) -> list[str]:
    mode = mode if mode in MODES else "quick"
    return ["strix", "-n", "--scan-mode", mode, "--target", target_url, "--max-budget-usd", f"{budget_usd:g}",
            "--instruction", f"Only test {target_url}. Never send requests to any other host. Do not change or delete data you did not create. "
                             "Every request must carry these headers: " + "; ".join(f"{k}: {v}" for k, v in test_headers().items()) + "."]


def env(provider: str | None, key: str | None, model_id: str | None = None, endpoint: str | None = None,
        image: str = IMAGE) -> dict | None:
    """STRIX_LLM and the key, with Strix's telemetry and update check off and its sandbox image pinned. None when Strix cannot use this
    model from Prism (a subscription or an agent sign-in, or no key)."""
    base = {"STRIX_IMAGE": image, **QUIET}
    if provider == "local":
        if not (endpoint and model_id):
            return None
        return {**base, "STRIX_LLM": f"openai/{model_id}", "LLM_API_BASE": endpoint, "LLM_API_KEY": key or "none"}
    if provider not in LLM or not key:
        return None
    model, var = LLM[provider]
    if model_id:
        model = f"{provider}/{model_id}"
    return {**base, "STRIX_LLM": model, var: key, "LLM_API_KEY": key}


def isolate(workdir: Path) -> tuple[list[str], dict[str, str]]:
    """(arguments, variables) that keep Strix's settings in the run folder (read in strix-agent 1.7.0's source, never run).
    Without them it reads the person's own ~/.strix files, MCP servers and their tokens included, into an agent steered by the target's
    pages, and saves the model key to ~/.strix/cli-config.json once its model check passes. It saves the key to the --config file
    instead, so the caller removes saved_files() as soon as Strix stops. HOME is left alone: Docker's current context is read from it."""
    config, servers = workdir.absolute() / CONFIG, workdir.absolute() / MCP_CONFIG
    config.write_text(json.dumps({"env": {}}), encoding="utf-8")
    servers.write_text(json.dumps([]), encoding="utf-8")
    return ["--config", str(config)], {"STRIX_MCP_CONFIG": str(servers)}


def saved_files(workdir: Path) -> tuple[Path, Path]:
    """The files that can hold the model key: the config, and the temporary file Strix writes it through."""
    config = workdir.absolute() / CONFIG
    return config, config.with_name(CONFIG + ".tmp")


def runs_in(workdir: Path) -> set[str]:
    base = workdir / RUNS
    return {p.name for p in base.iterdir() if (p / "run.json").is_file()} if base.is_dir() else set()


def new_run(workdir: Path, before: set[str] | frozenset = frozenset()) -> Path | None:
    """The run folder Strix wrote during this run: the newest one with a run.json that was not there before."""
    fresh = [workdir / RUNS / name for name in runs_in(workdir) - set(before)]
    return max(fresh, key=lambda p: (p / "run.json").stat().st_mtime) if fresh else None


def read_run(run_dir: Path) -> tuple[list[dict], str]:
    """(reports, run status). Strix writes vulnerabilities.json only once it has a report, so a completed run with no such file has none.
    Raises ValueError (or OSError) when the files are not what strix-agent 1.7.0 writes."""
    record = json.loads((run_dir / "run.json").read_text("utf-8"))
    if not isinstance(record, dict):
        raise ValueError("run.json is not an object")
    path = run_dir / "vulnerabilities.json"
    vulns = json.loads(path.read_text("utf-8")) if path.exists() else []
    if not isinstance(vulns, list):
        raise ValueError("vulnerabilities.json is not a list")
    return [v for v in vulns if isinstance(v, dict)], str(record.get("status") or "unknown")


def parse(vulns: list[dict], target_host: str) -> list[Finding]:
    out: list[Finding] = []
    for v in vulns:
        sev = str(v.get("severity", "")).lower()
        target = urlparse(v.get("target") or "").hostname
        if sev not in SEVERITIES or (target and target != target_host):
            continue
        endpoint = v.get("endpoint") or ""
        out.append(Finding(
            fingerprint=fingerprint("strix", v.get("title", ""), endpoint), lane="security", kind="pentest",
            title=scrub(v.get("title") or "Issue found in the pentest", 200), impact=scrub(v.get("impact") or v.get("description") or "", 400),
            severity=sev, proven=False, proof_level=None,  # reported by Strix: Prism did not replay it, so it is never called proven
            proofs=[Proof(kind="live_request", summary=scrub(f"{v.get('method') or ''} {endpoint}".strip(), 200),
                          detail={"poc": scrub(v.get("poc_description") or "", 400), "cwe": v.get("cwe"), "confidence": v.get("confidence")})],
            locations=[], fix=scrub(v.get("remediation_steps") or "", 600),
        ))
    return out


def run(target_url: str, mode: str, budget_usd: float, provider: str, key: str, workdir: Path, run_cmd=subprocess.run,
        minutes: int = 15) -> list[Finding]:
    """The hosted pentest. Returns the findings of a run that completed (empty only when it completed with no report); raises
    StrixIncomplete otherwise, with what it reported before stopping."""
    variables = env(provider, key, image=HOSTED_IMAGE) or env("openrouter", key, image=HOSTED_IMAGE)
    if variables is None:
        raise StrixIncomplete("There is no model key for Strix, so the pentest did not run.")
    before = runs_in(workdir)
    stopped = None
    # A minimal environment: Strix is an AI agent steered by target content, so it never sees the runner's own keys.
    base = {k: os.environ[k] for k in ("PATH", "HOME", "DOCKER_HOST", "LANG") if k in os.environ}
    own_args, own_env = isolate(workdir)
    try:
        run_cmd([*command(target_url, mode, budget_usd), *own_args], cwd=str(workdir), env={**base, **variables, **own_env},
                capture_output=True, timeout=minutes * 60)
    except subprocess.TimeoutExpired:
        stopped = f"Strix did not finish within {minutes} minutes, so it was stopped."
    except OSError as e:
        raise StrixIncomplete(f"Strix could not start ({type(e).__name__}).") from e
    finally:
        for path in saved_files(workdir):
            path.unlink(missing_ok=True)
    run_dir = new_run(workdir, before)
    if run_dir is None:
        raise StrixIncomplete(stopped or "Strix exited without starting a run (no new folder under strix_runs), so nothing was tested.")
    try:
        vulns, status = read_run(run_dir)
    except (OSError, ValueError) as e:
        raise StrixIncomplete("Prism could not read Strix's run files. Its output format may have changed.") from e
    found = parse(vulns, urlparse(target_url).hostname or "")
    if stopped or status != "completed":
        raise StrixIncomplete(stopped or f"Strix stopped before it finished (its run.json says {status}).", found)
    return found
