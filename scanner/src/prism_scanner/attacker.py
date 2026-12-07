"""The AI attacker (the pentest lane): whether this run includes it, and its spend cap.

Only the person turns it on or sets its cap: in their own .prism/local.env, which git ignores, or with a variable in their shell or CI.
A file committed to the repository (prism.scope.toml, prism.policy.toml, a local.env that git tracks) can be edited by a pull request from a
fork, so it can only lower the cap or turn the attacker off, never turn it on, raise the cap or ask for your source to be sent."""
from __future__ import annotations

import math
import subprocess
import sys
from dataclasses import dataclass, field, replace
from pathlib import Path
from typing import Callable, Mapping
from urllib.parse import urlparse

from prism_scanner.engines import models, strix
from prism_scanner.lanes.scanners import pentest
from prism_scanner.lanes.scope import BUDGET_DEFAULT, BUDGET_MAX, BUDGET_MIN, PentestScope, Scope
from prism_scanner.lanes.tool import base_env
from prism_scanner.local_settings import ENV_FILE, KEYS as SETTING_KEYS, env_file_state, read_env_file
from prism_scanner.local_target import is_local

SWITCH, CAP, SOURCE, PROVIDER = "PRISM_ATTACKER", "PRISM_ATTACKER_BUDGET_USD", "PRISM_ATTACKER_SOURCE", "PRISM_ATTACKER_PROVIDER"
IN_PRICE, OUT_PRICE = "PRISM_ATTACKER_INPUT_USD_PER_MTOK", "PRISM_ATTACKER_OUTPUT_USD_PER_MTOK"
KEYS = (SWITCH, CAP, SOURCE, PROVIDER, IN_PRICE, OUT_PRICE)
PRICE_MAX = 10_000.0
NO_PRICES = "it has no prices for your model, so it could count the cost as $0 and your spend cap would never stop it"
IGNORED = f"The AI attacker settings in {ENV_FILE} were ignored: {{why}}. Only your own untracked file, or a variable you set, turns it on."


@dataclass(frozen=True)
class Own:
    """What the person chose."""
    said: str = ""  # PRISM_ATTACKER as written: "" means never chosen
    cap: float | None = BUDGET_DEFAULT  # dollars a run; None: they wrote one Prism cannot use
    source: bool = False
    provider: str = ""
    note: str = ""  # why settings in local.env did not count
    input_price: float | None = None  # US dollars per million tokens
    output_price: float | None = None

    @property
    def on(self) -> bool:
        return self.said == "on"


def _not_yours(repo: Path) -> str | None:
    """Why .prism/local.env cannot be taken as the person's own file, or None when it can."""
    folder = repo / ".prism"
    if folder.is_symlink() or (folder / ".git").exists():
        return ".prism is a link or a repository of its own, so the file may come from a commit"
    state = env_file_state(repo)
    if state == "tracked":
        return "it is tracked by git, so it is a committed file"
    return "Prism could not ask git whether it is committed" if state == "unknown" else None


def _cap(text: str) -> float | None:
    try:
        value = float(text)
    except ValueError:
        return None
    return value if math.isfinite(value) and BUDGET_MIN <= value <= BUDGET_MAX else None


def _price(text: str) -> float | None:
    try:
        value = float(text.strip())
    except ValueError:
        return None
    return value if math.isfinite(value) and 0 < value <= PRICE_MAX else None


def own(repo: Path, env: Mapping[str, str]) -> Own:
    """The person's choices: their shell first, then their own .prism/local.env."""
    saved = {k: v for k, v in read_env_file(repo)[0].items() if k in KEYS}
    note = ""
    why = _not_yours(repo) if saved else None
    if why:
        saved, note = {}, IGNORED.format(why=why)
    values = {**saved, **{k: env[k] for k in KEYS if env.get(k)}}
    cap = values.get(CAP, "").strip()
    return Own(values.get(SWITCH, "").strip().lower(), _cap(cap) if cap else BUDGET_DEFAULT,
               values.get(SOURCE, "").strip().lower() in ("yes", "on"), values.get(PROVIDER, "").strip().lower(), note,
               _price(values.get(IN_PRICE, "")), _price(values.get(OUT_PRICE, "")))


def effective(scope: PentestScope, mine: Own) -> PentestScope:
    """The [pentest] settings a run uses: the person's cap, lowered by the repository's when it is lower; source only with the person's yes
    and only when the repository does not say no."""
    cap = mine.cap if mine.cap is not None else BUDGET_MIN
    return replace(scope, budget_usd=cap if scope.budget_usd is None else min(cap, scope.budget_usd),
                   source=mine.source and scope.source is not False,
                   input_price=mine.input_price, output_price=mine.output_price)


SETUP = "prism attacker setup"
USABLE = ("key", "endpoint")  # the kinds of model the attacker can be given: an API key, or an OpenAI-compatible endpoint
NOT_SET_UP = f"AI attacker: not set up, so it does not run. Turn it on: {SETUP}"
OFF = f"AI attacker: off on this machine, so it does not run. Turn it on: {SETUP}"
SKIPPED = "AI attacker: on, but skipped for this run by {why}."
DISABLED = "AI attacker: does not run here. prism.scope.toml's lanes list leaves out pentest, so this repository turned it off."
REMOTE = ("AI attacker: does not run. It is on by default only for an app on this machine. For an address you own, add --deep to prism check "
          "(--lanes pentest to prism attack), with --allow-remote and consent under [pentest] in prism.scope.toml.")


def model_of(values: Mapping[str, str], mine: Own) -> dict:
    """The attacker's model: PRISM_ATTACKER_PROVIDER, else the agent steps' model when the attacker can use it, else whichever API key is set."""
    table = models.providers()

    def usable(name: str) -> bool:
        return table.get(name, {}).get("kind") in USABLE

    general = (values.get("PRISM_MODEL_PROVIDER") or "").strip().lower()
    provider = mine.provider or (general if usable(general) else "anthropic" if values.get("ANTHROPIC_API_KEY") else
                                 "openrouter" if values.get("OPENROUTER_API_KEY") else "")
    if not usable(provider):
        return {"provider": None, "key": None, "model_id": None, "endpoint": None, "local_key": None}
    p = table[provider]
    model_id = (values.get("PRISM_MODEL") or "").strip() if general in ("", provider) else ""  # another provider's model id means nothing here
    return {"provider": provider, "key": (values.get(p["key_env"]) or None) if p["kind"] == "key" else None,
            "model_id": model_id if models.MODEL_ID.fullmatch(model_id) else None,
            "endpoint": ((values.get("PRISM_MODEL_ENDPOINT") or "").strip() or None) if p["kind"] == "endpoint" else None,
            "local_key": values.get("PRISM_LOCAL_API_KEY") or None}


def _docker(which, *args: str) -> bool:
    """One read-only question to Docker on this machine. Nothing is pulled, built or started."""
    try:
        done = pentest.CALL([which("docker") or "docker", *args], capture_output=True, timeout=20,
                            env=base_env(pass_env=pentest.DOCKER_ENV), stdin=subprocess.DEVNULL)
    except (OSError, subprocess.SubprocessError):
        return False
    return done.returncode == 0


def problems(mine: Own, model: dict, which: Callable[[str], str | None]) -> list[tuple[str, str]]:
    """Everything that stops the attacker on this machine, in the order to fix it: (why, the one thing to do). Looks only; downloads nothing."""
    out: list[tuple[str, str]] = []
    if mine.cap is None:
        out.append((f"{CAP} must be a number from {BUDGET_MIN:g} to {BUDGET_MAX:g} (US dollars a run)", SETUP))
    if strix.strix_dir() is None:
        out.append(("Prism's copy of the AI attacker was not found beside this engine",
                    "reinstall Prism (its package carries it), or set PRISM_STRIX_DIR to the vendor/strix folder of a copy of the Prism repository"))
    elif not (which("uv") and which(str(strix.venv_bin()))):
        out.append(("it is not installed yet", strix.install_command()))
    later = ("its container image cannot be checked until Docker runs", f"docker pull {strix.IMAGE} (unless it is already here)")
    if not which("docker"):
        out += [("Docker is not installed", "install Docker from https://docs.docker.com/get-docker/"), later]
    elif not _docker(which, "info"):
        out += [("Docker is not running", "open -a Docker" if sys.platform == "darwin" else "start Docker (on Linux: sudo systemctl start docker)"),
                later]
    elif not _docker(which, "image", "inspect", strix.IMAGE):
        out.append(("its container image is not on this machine", f"docker pull {strix.IMAGE}"))
    provider = model.get("provider")
    p = models.providers().get(provider or "", {})
    if not provider:
        out.append(("it has no model it can use (an Anthropic or OpenRouter API key, or a local model; a subscription sign-in cannot be passed to it)",
                    SETUP))
    elif p["kind"] == "key" and not model.get("key"):
        out.append((f"{p['key_env']} is not set", f"{SETUP} (or set {p['key_env']} in your shell)"))
    elif p["kind"] == "endpoint" and (not model.get("model_id") or models.endpoint_problem(model.get("endpoint") or "")):
        out.append(("the local model needs PRISM_MODEL and an https or this-machine PRISM_MODEL_ENDPOINT",
                    "prism init --model local --endpoint <url> --model-id <id>"))
    if mine.input_price is None or mine.output_price is None:
        out.append((NO_PRICES, f"{SETUP} (or set {IN_PRICE} and {OUT_PRICE}, in US dollars per million tokens, from your provider's pricing page)"))
    return out


@dataclass(frozen=True)
class Decision:
    """Whether one run includes the AI attacker, with the line the screen says about it."""
    state: str  # off (never turned on), ready, blocked (turned on, cannot run), skipped, disabled (by the repository), remote
    line: str
    scope: PentestScope = field(default_factory=PentestScope)  # effective: the cap and source this run would use
    model: dict = field(default_factory=dict)
    why: str = ""
    fix: str = ""

    @property
    def wanted(self) -> bool:
        """Turned on and meant for this run: if it then does not run, the run is not CLEAR."""
        return self.state in ("ready", "blocked")

    @property
    def cap(self) -> str:
        return f"${self.scope.budget_usd:g}"

    @property
    def secrets(self) -> list[str]:
        return [v for v in (self.model.get("key"), self.model.get("local_key")) if v]


def label(model: dict) -> str:
    return models.label(model.get("provider")) or "your"


def values_of(repo: Path, env: Mapping[str, str]) -> dict[str, str]:
    """The settings as the run reads them: .prism/local.env, then the shell over it."""
    return {**read_env_file(repo)[0], **{k: env[k] for k in SETTING_KEYS if env.get(k)}}


def decide(repo: Path, url: str, env: Mapping[str, str], scope: Scope, *, which: Callable[[str], str | None], no_attacker: bool = False,
           no_model_calls: bool = False, asked: bool = False, planning: bool = False) -> Decision:
    """asked: the person named the attacker for this run (--deep, or their own words). planning: only a plan, so a missing address is not
    held against it. Docker is asked about only when the person turned the attacker on and nothing else rules this run out."""
    mine = own(repo, env)
    model = model_of(values_of(repo, env), mine)
    wanted = effective(scope.pentest, mine)

    def said(state: str, line: str, why: str = "", fix: str = "") -> Decision:
        return Decision(state, f"{line} {mine.note}".rstrip(), wanted, model, why, fix)

    if not mine.on:
        return said("off", OFF if mine.said else NOT_SET_UP)
    if no_attacker:
        return said("skipped", SKIPPED.format(why="--no-attacker"))
    if no_model_calls:
        return said("skipped", SKIPPED.format(why="--max-model-calls 0, which runs only checks that use no model"))
    if scope.lanes is not None and "pentest" not in scope.lanes:
        return said("disabled", DISABLED)
    host = urlparse(url).hostname or ""
    if url and not is_local(host) and not asked:
        return said("remote", REMOTE)
    found = problems(mine, model, which)
    if not url and not planning:
        found.insert(0, ("there is no app address to attack", "add --url http://localhost:3000"))
    if found:
        why, fix = found[0]
        return said("blocked", f"AI attacker: will not run. {why}. Fix: {fix}", why, fix)
    sent = "your app's pages and answers" + (", and a filtered copy of your source" if wanted.source else ", and not your source")
    return said("ready", f"AI attacker: on, up to ${wanted.budget_usd:g} of your {label(model)} model this run. It sends that provider {sent}. "
                         "Skip once: --no-attacker")


def status(repo: Path, env: Mapping[str, str], scope: Scope, which: Callable[[str], str | None]) -> list[str]:
    """prism attacker status: the person's choices and everything still missing, each with its next command. It starts and downloads nothing."""
    mine = own(repo, env)
    model = model_of(values_of(repo, env), mine)
    used = effective(scope.pentest, mine)
    cap = "not usable" if mine.cap is None else f"${used.budget_usd:g} a run"
    out = [f"AI attacker: {'on' if mine.on else 'off'} on this machine. Spend cap: {cap}. Source code: "
           f"{'a filtered copy is sent' if used.source else 'not sent'}. Model: {label(model) if model['provider'] else 'none it can use'}."]
    out += [mine.note] if mine.note else []
    found = problems(mine, model, which)
    if found:
        out.append("Still needed, in this order:")
        out += [f"  - {why}. Next: {fix}" for why, fix in found]
    if not mine.on:
        out.append(f"Turn it on: {SETUP}")
    elif not found:
        out.append("Everything it needs is here: prism attack and prism check include it for an app on this machine. A run costs money at your "
                   "model provider, up to the cap.")
    return out
