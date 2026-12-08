"""The models Snare can use for agent steps. providers.json is the one table, read here and by plugin/cli. Each entry is one
AI SDK provider package and the line that builds a model with it; e2e takes the built model (it has no default)."""
from __future__ import annotations

import ipaddress
import json
import re
from functools import lru_cache
from pathlib import Path
from urllib.parse import urlparse

TABLE = Path(__file__).with_name("providers.json")
MODEL_ID = re.compile(r"[A-Za-z0-9][A-Za-z0-9._:/@+-]{0,99}")
DEFAULT_ENDPOINT = "http://127.0.0.1:11434/v1"
# What e2e may need from the shell to find a login or a key, and nothing else (attack._env passes only these).
FORWARD = ("XDG_CONFIG_HOME", "E2E_OAUTH_CREDENTIALS", "OPENCODE_API_KEY", "SNARE_LOCAL_API_KEY")


@lru_cache(maxsize=1)
def _table() -> dict:
    return json.loads(TABLE.read_text("utf-8"))


def providers() -> dict[str, dict]:
    return _table()["providers"]


def order() -> list[str]:
    return list(_table()["order"])


def label(provider: str | None) -> str:
    return providers().get(provider or "", {}).get("label", provider or "")


def key_env(provider: str | None) -> str | None:
    return providers().get(provider or "", {}).get("key_env")


def packages(provider: str | None) -> dict[str, str]:
    return dict(providers().get(provider or "", {}).get("packages", {}))


def local_only(provider: str | None) -> bool:
    """True for providers that run a person's own signed-in tool (Claude Code, Codex). They run on that person's machine for that
    person's own plan and are never used by the hosted runner."""
    return providers().get(provider or "", {}).get("kind") == "agent"


def endpoint_problem(value: str) -> str | None:
    """e2e's rule for an OpenAI-compatible base URL: https, or http on this machine. None when it is accepted."""
    try:
        u = urlparse((value or "").strip())
        host = (u.hostname or "").lower()
    except ValueError:
        return f"SNARE_MODEL_ENDPOINT must be a base URL like {DEFAULT_ENDPOINT}."
    if u.scheme not in ("http", "https") or not host or u.username or u.password:
        return f"SNARE_MODEL_ENDPOINT must be a base URL like {DEFAULT_ENDPOINT}."
    if u.scheme == "https":
        return None
    try:
        loopback = host == "localhost" or ipaddress.ip_address(host).is_loopback
    except ValueError:
        loopback = False
    return None if loopback else "SNARE_MODEL_ENDPOINT must use https unless it is on this machine (localhost or 127.0.0.1)."


def model_setup(provider: str, model_id: str | None = None, endpoint: str | None = None) -> tuple[str, str]:
    """The import line and the agents.default value for e2e.config.ts. JSON escaping keeps the id inert; the id is also checked."""
    p = providers().get(provider)
    if not p or p["kind"] == "none":
        raise ValueError(f"no model setup for {provider!r}")
    model = model_id if model_id is not None else p.get("model", "")
    if p["kind"] == "agent" and model_id is None and not model:
        return p["import"], f"{{ executor: {p['factory']}() }}"  # no default id: the tool chooses its own
    if not MODEL_ID.fullmatch(model or ""):
        raise ValueError("model id")
    literal = json.dumps(model)
    if p["kind"] == "agent":
        return p["import"], f"{{ executor: {p['factory']}({{ model: {literal} }}) }}"
    if p["kind"] == "endpoint":
        if endpoint_problem(endpoint or ""):
            raise ValueError("endpoint")
        expr = (f"createOpenAICompatible({{ name: 'local', baseURL: {json.dumps(endpoint.strip())}, supportsStructuredOutputs: true, "
                f"apiKey: process.env.SNARE_LOCAL_API_KEY || undefined }}).chatModel({literal})")
        return p["import"], f"{{ model: {expr} }}"
    return p["import"], f"{{ model: {p['factory']}({literal}) }}"
