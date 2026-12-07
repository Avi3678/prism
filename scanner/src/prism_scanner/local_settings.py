"""The local command's settings: test accounts A and B, the model key and one optional header.
They come from the shell or from .prism/local.env, which prism init writes (after the person confirms) and Prism reads."""
from __future__ import annotations

import json
import os
import re
import shutil
import subprocess
from dataclasses import dataclass, field
from pathlib import Path
from typing import Mapping
from urllib.parse import urljoin, urlparse

from prism_scanner import api_signin
from prism_scanner.engines import models
from prism_scanner.pr import read_small

ENV_FILE = ".prism/local.env"
ROLE_LABELS = ("MEMBER", "ADMIN")  # optional: a member and an admin of account A's own workspace, used only by the crawl's regular-use controls
KEYS = ("PRISM_A_USERNAME", "PRISM_A_PASSWORD", "PRISM_B_USERNAME", "PRISM_B_PASSWORD", "PRISM_SIGN_IN_URL",
        "PRISM_SIGN_IN_API", "PRISM_SIGN_IN_BODY", "PRISM_SIGN_IN_TOKEN", "PRISM_SIGN_IN_HEADER", "PRISM_SIGN_IN_PREFIX",
        "PRISM_MEMBER_USERNAME", "PRISM_MEMBER_PASSWORD", "PRISM_ADMIN_USERNAME", "PRISM_ADMIN_PASSWORD",
        "PRISM_MODEL_PROVIDER", "PRISM_MODEL", "PRISM_MODEL_ENDPOINT", "ANTHROPIC_API_KEY", "OPENROUTER_API_KEY",
        "OPENCODE_API_KEY", "PRISM_LOCAL_API_KEY", "PRISM_HEADER",
        "PRISM_ATTACKER", "PRISM_ATTACKER_BUDGET_USD", "PRISM_ATTACKER_SOURCE", "PRISM_ATTACKER_PROVIDER",
        "PRISM_ATTACKER_INPUT_USD_PER_MTOK", "PRISM_ATTACKER_OUTPUT_USD_PER_MTOK",
        "PRISM_REQUEST_WRITES", "PRISM_REQUEST_CAP", "PRISM_WRITE_CAP", "PRISM_PREFER_SESSION", "PRISM_SARIF_DIR")
# Read from the shell only, never from .prism/local.env: a copy of e2e's login store for CI, and where that store lives.
SHELL_ONLY = ("E2E_OAUTH_CREDENTIALS", "XDG_CONFIG_HOME")
# Read by the prism command before the engine starts (the remembered app address); the engine skips it without a note.
COMMAND_ONLY = ("PRISM_APP_URL",)
PROVIDERS = {"anthropic": "ANTHROPIC_API_KEY", "openrouter": "OPENROUTER_API_KEY"}
LINE = re.compile(r"(?:export\s+)?([A-Z][A-Z0-9_]*)\s*=\s*(.*)")
MIN_PASSWORD = 8
HEADER_NAME = re.compile(r"[A-Za-z0-9-]{1,64}")


@dataclass
class Settings:
    accounts: dict[str, dict] = field(default_factory=dict)
    model_provider: str | None = None
    model_key: str | None = None
    headers: dict[str, str] = field(default_factory=dict)
    model_id: str | None = None
    model_endpoint: str | None = None
    model_env: dict[str, str] = field(default_factory=dict)  # passed to e2e as is: models.FORWARD only
    hidden: list[str] = field(default_factory=list)  # every value of every session saved by prism signin, used or not: never printed

    def secrets(self) -> list[str]:
        """Every value that must never be printed or saved, including every token inside a copied e2e login store."""
        values = [a["password"] for a in self.accounts.values()] + [self.model_key or ""] + list(self.headers.values())
        values += [v for k, v in self.model_env.items() if k in ("OPENCODE_API_KEY", "PRISM_LOCAL_API_KEY")]
        values += oauth_values(self.model_env.get("E2E_OAUTH_CREDENTIALS", ""))
        from prism_scanner import signin

        values += signin.session_values(self.accounts) + self.hidden  # a session saved by prism signin is a secret like a password
        return [v for v in values if v]


def oauth_values(raw: str) -> list[str]:
    """Every string of 8 or more characters inside an e2e login store, so none of them is ever printed."""
    out: list[str] = []

    def walk(node) -> None:
        if isinstance(node, dict):
            for v in node.values():
                walk(v)
        elif isinstance(node, list):
            for v in node:
                walk(v)
        elif isinstance(node, str) and len(node) >= 8:
            out.append(node)

    try:
        walk(json.loads(raw)) if raw else None
    except ValueError:
        out.append(raw) if len(raw) >= 8 else None
    return out


def stored_logins(env: Mapping[str, str]) -> set[str]:
    """Which providers have an e2e login: the top-level names in E2E_OAUTH_CREDENTIALS or e2e's oauth.json. Tokens are never kept."""
    raw = env.get("E2E_OAUTH_CREDENTIALS")
    if raw is None:
        base = Path(env["XDG_CONFIG_HOME"]) if env.get("XDG_CONFIG_HOME") else Path(env.get("HOME") or os.path.expanduser("~")) / ".config"
        raw = read_small(base / "e2e" / "oauth.json", 256_000)
    try:
        data = json.loads(raw or "{}")
    except ValueError:
        return set()
    return {k for k, v in data.items() if isinstance(v, dict)} if isinstance(data, dict) else set()


def env_file_state(repo: Path) -> str:
    """"tracked" when git tracks .prism/local.env, in any capital letters (a Mac or Windows disk opens Local.env as local.env);
    "untracked" when git says it does not, or the folder is in no repository; "unknown" when the folder is in one and git cannot answer."""
    inside = any((p / ".git").exists() for p in (repo.resolve(), *repo.resolve().parents))
    git = shutil.which("git")
    if git is not None:
        try:
            p = subprocess.run([git, "-c", "core.fsmonitor=false", "-C", str(repo), "ls-files", "-z", "--", f":(icase){ENV_FILE}"],
                               capture_output=True, timeout=10)
        except (OSError, subprocess.SubprocessError):
            p = None
        if p is not None and p.returncode == 0:
            return "tracked" if p.stdout else "untracked"
    return "unknown" if inside else "untracked"


def env_file_tracked(repo: Path) -> bool:
    """True when git tracks .prism/local.env, which would put passwords in the history. Quietly False without git or outside a repository."""
    return env_file_state(repo) == "tracked"


TRACKED = (f"{ENV_FILE} is tracked by git, so your passwords may be in the history. Prism will not read it. "
           f"Run git rm --cached {ENV_FILE}, change the passwords you stored there, and run again.")


def _unquote(value: str) -> str:
    """A quoted value without its quotes, and anything after the closing quote that is a # comment dropped. Unquoted: a comment starts at a space then #."""
    if value[:1] in ("'", '"'):
        end = value.find(value[0], 1)
        if end > 0 and (value[end + 1:].strip() == "" or value[end + 1:].lstrip().startswith("#")):
            return value[1:end]
        return value[1:-1] if len(value) >= 2 and value[0] == value[-1] else value
    return re.split(r"\s+#", value, maxsplit=1)[0].rstrip()


def read_env_file(repo: Path) -> tuple[dict[str, str], list[str]]:
    """KEY=value lines from .prism/local.env, and one note per line that was ignored. Only Prism's own keys are read."""
    path = repo / ENV_FILE
    text = read_small(path, 16_000)
    if text is None:
        return ({}, [f"{ENV_FILE} is not a small plain file, so it was not read."]) if path.exists() or path.is_symlink() else ({}, [])
    values: dict[str, str] = {}
    notes: list[str] = []
    for n, raw in enumerate(text.splitlines(), 1):
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        m = LINE.fullmatch(line)
        if not m:
            notes.append(f"{ENV_FILE} line {n} is not KEY=value, so it was ignored.")
            continue
        key, value = m.group(1), m.group(2).strip()
        if key in SHELL_ONLY:
            notes.append(f"{ENV_FILE} line {n} sets {key}, which Prism reads only from your shell, so it was ignored.")
            continue
        if key in COMMAND_ONLY:
            continue
        if key not in KEYS:
            notes.append(f"{ENV_FILE} line {n} sets {key}, which Prism does not use, so it was ignored.")
            continue
        value = _unquote(value)
        values[key] = value
    return values, notes


def _saved_sessions(accounts: dict, problems: list[str], env: Mapping[str, str], repo: Path, url: str, sign_in_url: str) -> None:
    """Accounts the person signed in by hand (prism signin): used where no password is set, or where PRISM_PREFER_SESSION says so.
    The account's "session" entry holds the cookies for the app's own host only."""
    from prism_scanner import signin

    prefer = (env.get(signin.PREFER) or "").strip().lower() in signin.TRUE
    header, prefix, _ = api_signin.header_settings(env)  # where a token saved by prism signin is sent (problems are said once, by read_settings)
    for label in ("A", "B", *ROLE_LABELS):
        if label in accounts and not prefer:
            continue
        session, why = signin.account_session(repo, label, url, header=header, prefix=prefix)
        if session is None:
            if why and label not in accounts:
                problems.append(why)
            continue
        accounts[label] = {"username": f"saved-session-{label}", "password": "", "sign_in_url": sign_in_url, "session": session}
        missing = f"Set PRISM_{label}_USERNAME and PRISM_{label}_PASSWORD for test account {label}."
        problems[:] = [p for p in problems if p != missing and not p.startswith(f"PRISM_{label}_PASSWORD must be")]


def read_settings(env: Mapping[str, str], url: str, repo: Path | None = None) -> tuple[Settings, list[str]]:
    """The settings, and one plain problem per missing or wrong value. Problems name the setting, never its value."""
    problems: list[str] = []
    sign_in_url = urljoin(url, env.get("PRISM_SIGN_IN_URL") or "/login")
    if urlparse(sign_in_url).scheme not in ("http", "https"):
        problems.append("PRISM_SIGN_IN_URL must be a path like /login or an http or https address.")
    api, api_problems = api_signin.read(env, url)  # a sign-in through the app's JSON API (PRISM_SIGN_IN_API); wins over the form
    problems += api_problems
    problems += api_signin.header_settings(env)[2] if not (env.get("PRISM_SIGN_IN_API") or "").strip() else []
    extra = {"api": api} if api else {}
    accounts: dict[str, dict] = {}
    for label in ("A", "B"):
        username, password = env.get(f"PRISM_{label}_USERNAME") or "", env.get(f"PRISM_{label}_PASSWORD") or ""
        if username and len(password) < MIN_PASSWORD:
            # Prism hides every secret it knows by replacing it wherever it would be printed; a short one would garble ordinary words.
            problems.append(f"PRISM_{label}_PASSWORD must be at least {MIN_PASSWORD} characters, so Prism can hide it safely in its output. Use a longer test password.")
        elif username and password:
            accounts[label] = {"username": username, "password": password, "sign_in_url": sign_in_url, **extra}
        else:
            problems.append(f"Set PRISM_{label}_USERNAME and PRISM_{label}_PASSWORD for test account {label}.")
    for label in ROLE_LABELS:
        username, password = env.get(f"PRISM_{label}_USERNAME") or "", env.get(f"PRISM_{label}_PASSWORD") or ""
        if not username and not password:
            continue
        if not username or not password:
            problems.append(f"Set both PRISM_{label}_USERNAME and PRISM_{label}_PASSWORD for the {label.lower()} account, or neither.")
        elif len(password) < MIN_PASSWORD:
            problems.append(f"PRISM_{label}_PASSWORD must be at least {MIN_PASSWORD} characters, so Prism can hide it safely in its output. Use a longer test password.")
        else:
            accounts[label] = {"username": username, "password": password, "sign_in_url": sign_in_url, **extra}
    if repo is not None and url:
        _saved_sessions(accounts, problems, env, repo, url, sign_in_url)
    table = models.providers()
    explicit = (env.get("PRISM_MODEL_PROVIDER") or "").strip().lower()
    provider: str | None = None
    key: str | None = None
    endpoint: str | None = None
    model_id = (env.get("PRISM_MODEL") or "").strip() or None
    if explicit and explicit not in table:
        names = models.order()
        problems.append(f"PRISM_MODEL_PROVIDER must be one of {', '.join(names[:-1])} or {names[-1]}.")
    else:
        # Without a choice, the old rule: a key in the shell picks its provider.
        provider = explicit or ("anthropic" if env.get("ANTHROPIC_API_KEY") else "openrouter" if env.get("OPENROUTER_API_KEY") else None)
        p = table.get(provider or "", {})
        if provider is None:
            problems.append("Choose a model for agent steps: run prism init (or prism init --yes --model none, which needs no key and runs the crawl), or set ANTHROPIC_API_KEY or OPENROUTER_API_KEY.")
        elif p["kind"] == "key":
            key = env.get(p["key_env"]) or None
            if not key:
                problems.append(f"Set {p['key_env']}.")
        elif p["kind"] == "endpoint":
            endpoint = (env.get("PRISM_MODEL_ENDPOINT") or "").strip()
            bad = models.endpoint_problem(endpoint)
            if bad:
                problems.append(bad)
            if not model_id:
                problems.append("Set PRISM_MODEL to the id of the model your endpoint serves.")
    if model_id and not models.MODEL_ID.fullmatch(model_id):
        problems.append("PRISM_MODEL may hold only letters, numbers and . _ : / @ + - (up to 100 characters).")
    model_env = {k: env[k] for k in models.FORWARD if env.get(k)}
    headers: dict[str, str] = {}
    raw = env.get("PRISM_HEADER") or ""
    if raw:
        name, sep, value = raw.partition(":")
        if sep and HEADER_NAME.fullmatch(name.strip()) and value.strip():
            headers[name.strip()] = value.strip()
        else:
            problems.append("PRISM_HEADER must look like Name: value.")
    hidden: list[str] = []
    if repo is not None:
        from prism_scanner import signin

        hidden = signin.saved_values(repo)
    return Settings(accounts, provider, key, headers, model_id, endpoint or None, model_env, hidden), problems
