"""snare.traps.toml (committed: the person's register of every trap) and the runtime plan JSON it compiles to."""
from __future__ import annotations

import json
import os
import re
import ipaddress
import tomllib
from collections.abc import Callable
from dataclasses import dataclass, field
from pathlib import Path
from urllib.parse import urlsplit

SCHEMA = "snare-traps-1"
RUNTIME_SCHEMA = "snare-traps-plan-2"
PLAN_FILE = "snare.traps.toml"
RUNTIME_PLAN = "snare-traps.plan.json"
TOKEN_TYPES = ("callback_credential", "ci_canary", "mcp_decoy")
TYPES = ("decoy_route", "decoy_document", "honey_credential", "rabbit_hole", "ai_checkpoint", "breadcrumb",
         "callback_credential", "ci_canary", "mcp_decoy", "decoy_admin", "clone_beacon")
WITH_PATH = ("decoy_route", "decoy_document", "rabbit_hole", "ai_checkpoint",
             "callback_credential", "ci_canary", "mcp_decoy", "decoy_admin", "clone_beacon")
LEVEL = {"decoy_route": "probe", "decoy_document": "bait", "honey_credential": "credential", "rabbit_hole": "bait", "ai_checkpoint": "bait",
         "breadcrumb": "none", "callback_credential": "credential", "ci_canary": "credential", "mcp_decoy": "bait",
         "decoy_admin": "probe", "clone_beacon": "bait"}
ATTACK = {"decoy_route": ["T1595", "T1083"], "decoy_document": ["T1552.001"], "honey_credential": ["T1078", "T1552"],
          "rabbit_hole": ["T1119"], "ai_checkpoint": ["T1595"], "breadcrumb": [],
          "callback_credential": ["T1552.001", "T1078"], "ci_canary": ["T1552.001", "T1195.002"], "mcp_decoy": ["T1552.001", "T1078"],
          "decoy_admin": ["T1110", "T1078"], "clone_beacon": ["T1598"]}
RESPONDS = ("forbidden", "not_found", "empty")
FORMATS = ("json", "env", "git_config")
KINDS = ("api_key", "login")
WHERE = ("html_comment", "bundle_string", "robots")
FIELD_TYPES = ("id", "email", "name", "text", "date", "amount", "int", "bool")
OPTIONAL = ("path", "respond", "format", "credentials", "breadcrumb_to", "kind", "fields", "bait_after", "target", "where", "notes_for_ai",
            "file", "workflow", "env_names", "allowed_hosts", "server_name")
REGISTERS = ("repo", "local")
TRAP_KEYS = frozenset(("id", "type", "enabled", "created", "register", *OPTIONAL))
ID = re.compile(r"[a-z0-9][a-z0-9-]{0,62}")
APP = re.compile(r"[a-z0-9-]{1,40}")
PREFIX = re.compile(r"[A-Za-z][A-Za-z0-9_-]{0,15}")
HEADER_NAME = re.compile(r"[a-z0-9-]{1,40}")
COOKIE_NAME = re.compile(r"[A-Za-z0-9_.-]{1,40}")
FIELD_NAME = re.compile(r"[A-Za-z_][A-Za-z0-9_]{0,40}")
LOCAL = re.compile(r"[a-z0-9][a-z0-9.-]{0,30}")
TEST_DOMAIN = re.compile(r"(?:[a-z0-9-]+\.)*[a-z0-9-]+\.test")
ENV_NAME = re.compile(r"[A-Z][A-Z0-9_]{2,40}")
SERVER_NAME = re.compile(r"[a-z][a-z0-9-]{1,30}")
HOST = re.compile(r"[a-z0-9]([a-z0-9.-]{0,60}[a-z0-9])?")
DATE = re.compile(r"\d{4}-\d{2}-\d{2}")
PATH = re.compile(r"/[A-Za-z0-9._~!$&'()*+,;=:@%/-]{0,199}")
HEAD = ("# The traps Snare planned for this app (snare traps plan). Commit this file. Edit or remove any trap, then run snare traps install\n"
        "# again. Honey values are never stored here: the runtime derives them from SNARE_TRAPS_SECRET. Keep the honey_credential traps;\n"
        "# removing one changes the honey values (run snare traps rotate after).")


@dataclass
class Trap:
    id: str
    type: str
    path: str | None = None
    respond: str | None = None
    format: str | None = None
    credentials: list[str] = field(default_factory=list)
    breadcrumb_to: str | None = None
    kind: str | None = None
    fields: list[dict] = field(default_factory=list)
    bait_after: int | None = None
    target: str | None = None
    where: str | None = None
    notes_for_ai: bool = False
    file: str | None = None
    workflow: str | None = None
    env_names: list[str] = field(default_factory=list)
    allowed_hosts: list[str] = field(default_factory=list)
    server_name: str | None = None
    register: str = "repo"
    enabled: bool = True
    created: str = ""

    @property
    def level(self) -> str:
        return LEVEL.get(self.type, "none")


@dataclass
class Plan:
    app: str
    version: int = 1
    created: str = ""
    rotated: str = ""
    token_prefix: str = "key_"
    token_headers: list[str] = field(default_factory=lambda: ["authorization", "x-api-key"])
    token_cookies: list[str] = field(default_factory=list)
    sign_in: dict | None = None
    honey_local: str = "ops-admin"
    honey_domain: str = "example.test"
    origin: str | None = None
    traps: list[Trap] = field(default_factory=list)

    def trap(self, trap_id: str) -> Trap | None:
        return next((t for t in self.traps if t.id == trap_id), None)


def path_ok(path) -> bool:
    return isinstance(path, str) and bool(PATH.fullmatch(path)) and "//" not in path and not any(s in (".", "..") for s in path.split("/"))


def _empty(v) -> bool:
    return v is None or v == [] or v is False


# -- writing ----------------------------------------------------------------------------------------------------------------------

def _v(value) -> str:
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, int):
        return str(value)
    if isinstance(value, str):
        return json.dumps(value, ensure_ascii=True)  # JSON's escapes (\" \\ \n \uXXXX) are all valid in a TOML basic string
    if isinstance(value, dict):
        return "{ " + ", ".join(f"{k} = {_v(v)}" for k, v in value.items()) + " }"
    if isinstance(value, list):
        return "[" + ", ".join(_v(v) for v in value) + "]"
    raise TypeError(f"cannot write {type(value).__name__} to {PLAN_FILE}")


def dump(plan: Plan) -> str:
    lines = [HEAD, f"schema = {_v(SCHEMA)}", f"app = {_v(plan.app)}", f"version = {plan.version}", f"created = {_v(plan.created)}",
             f"rotated = {_v(plan.rotated)}",
             *([f"origin = {_v(plan.origin)}"] if plan.origin else []), "", "[token]", f"prefix = {_v(plan.token_prefix)}", f"headers = {_v(plan.token_headers)}",
             f"cookies = {_v(plan.token_cookies)}", ""]
    if plan.sign_in:
        lines += ["[sign_in]", *(f"{k} = {_v(v)}" for k, v in plan.sign_in.items()), ""]
    lines += ["[honey_login]", f"local = {_v(plan.honey_local)}", f"domain = {_v(plan.honey_domain)}", ""]
    for t in plan.traps:
        lines += ["[[trap]]", f"id = {_v(t.id)}", f"type = {_v(t.type)}"]
        lines += [f"{k} = {_v(getattr(t, k))}" for k in OPTIONAL if not _empty(getattr(t, k))]
        if t.register != "repo":
            lines.append(f"register = {_v(t.register)}")
        lines += [f"enabled = {_v(t.enabled)}", f"created = {_v(t.created)}", ""]
    return "\n".join(lines)


def save(repo: Path, plan: Plan) -> None:
    path = repo / PLAN_FILE
    if path.is_symlink() or (path.exists() and not path.is_file()):
        raise ValueError(f"{PLAN_FILE} is a link or not a file, so Snare did not write it.")
    text = dump(plan)  # render first: a failure here must not leave the old plan truncated
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC | getattr(os, "O_NOFOLLOW", 0), 0o644)
    with os.fdopen(fd, "w", encoding="utf-8") as fh:
        fh.write(text)


# -- reading ----------------------------------------------------------------------------------------------------------------------

def load_text(text: str) -> tuple[Plan | None, list[str]]:
    try:
        return _load_text(text)
    except (TypeError, ValueError, AttributeError) as e:  # backstop: a wrongly typed value must never crash the reader
        return None, [f"{PLAN_FILE}: a value has the wrong type ({type(e).__name__})."]


def _load_text(text: str) -> tuple[Plan | None, list[str]]:
    try:
        d = tomllib.loads(text)
    except tomllib.TOMLDecodeError as e:
        return None, [f"{PLAN_FILE} is not valid TOML ({str(e)[:120]})."]
    if d.get("schema") != SCHEMA:
        return None, [f"{PLAN_FILE}: schema must be {SCHEMA!r}."]
    tok, hl, raw = d.get("token") or {}, d.get("honey_login") or {}, d.get("trap") or []
    if not isinstance(tok, dict) or not isinstance(hl, dict) or not isinstance(raw, list) or not all(isinstance(t, dict) for t in raw):
        return None, [f"{PLAN_FILE}: the [token], [honey_login] or [[trap]] tables are malformed."]
    problems, traps = [], []
    for i, t in enumerate(raw):
        label = f"trap {i + 1} ({str(t.get('id'))[:40]})"
        for k in sorted(set(t) - TRAP_KEYS):
            problems.append(f"{label}: unknown key {k[:40]}.")
        if not isinstance(t.get("id"), str) or not isinstance(t.get("type"), str):
            problems.append(f"{label}: needs an id and a type.")
            continue
        traps.append(Trap(**{k: t[k] for k in TRAP_KEYS if k in t}))
    sign_in = d.get("sign_in")
    plan = Plan(app=d.get("app", ""), version=d.get("version", 1), created=d.get("created", ""), rotated=d.get("rotated", ""),
                token_prefix=tok.get("prefix", "key_"), token_headers=tok.get("headers", ["authorization", "x-api-key"]),
                token_cookies=tok.get("cookies", []), sign_in=dict(sign_in) if isinstance(sign_in, dict) else sign_in,
                honey_local=hl.get("local", "ops-admin"), honey_domain=hl.get("domain", "example.test"), origin=d.get("origin"), traps=traps)
    return plan, problems + validate(plan)


def load(repo: Path) -> tuple[Plan | None, list[str]]:
    path = repo / PLAN_FILE
    if path.is_symlink() or (path.exists() and not path.is_file()):
        return None, [f"{PLAN_FILE} is a link or not a file, so Snare did not read it."]
    if not path.exists():
        return None, []
    return load_text(path.read_text(encoding="utf-8", errors="replace"))


# -- checking ---------------------------------------------------------------------------------------------------------------------

def _whole(n, low, high) -> bool:
    return isinstance(n, int) and not isinstance(n, bool) and low <= n <= high


def _file_ok(f) -> bool:
    return (isinstance(f, str) and 0 < len(f) <= 200 and not f.startswith("/") and "\\" not in f and ".." not in f.split("/")
            and "" not in f.split("/") and not re.search(r"[\x00-\x1f]", f))


def _new_kind_problems(t: Trap) -> list[str]:
    p: list[str] = []
    if t.register not in REGISTERS:
        p.append(f"{t.id}: register must be one of {', '.join(REGISTERS)}.")
    if t.file is not None and not _file_ok(t.file):
        p.append(f"{t.id}: file must be a relative path inside the repository (no .. and no leading /), at most 200 characters.")
    if t.type in ("callback_credential", "mcp_decoy") and t.file is None:
        p.append(f"{t.id}: a {t.type} needs a file.")
    if t.workflow is not None and not (isinstance(t.workflow, str) and len(t.workflow) <= 200 and t.workflow.startswith(".github/workflows/")
                                       and t.workflow.endswith((".yml", ".yaml")) and _file_ok(t.workflow)):
        p.append(f"{t.id}: workflow must be a file under .github/workflows/ ending .yml or .yaml.")
    if t.type == "ci_canary":
        if t.workflow is None:
            p.append(f"{t.id}: a ci_canary needs a workflow.")
        if not (isinstance(t.env_names, list) and len(t.env_names) == 2 and len(set(t.env_names)) == 2
                and all(isinstance(n, str) and ENV_NAME.fullmatch(n) for n in t.env_names)):
            p.append(f"{t.id}: env_names must be two different names like RELEASE_API_TOKEN (capitals, digits, _).")
    if t.type == "clone_beacon":
        h = t.allowed_hosts
        if not (isinstance(h, list) and 1 <= len(h) <= 10 and all(isinstance(x, str) and HOST.fullmatch(x) for x in h)):
            p.append(f"{t.id}: allowed_hosts must be 1 to 10 host names.")
    if t.type == "mcp_decoy" and not (isinstance(t.server_name, str) and SERVER_NAME.fullmatch(t.server_name)):
        p.append(f"{t.id}: server_name must be lower-case letters, digits and dashes, starting with a letter.")
    return p


def origin_problem(url: str) -> str | None:
    """None when url is an https origin with a host name (no IP literal, no localhost), no path, query, userinfo or port other than 443."""
    if not isinstance(url, str) or not url or len(url) > 253:
        return "origin must be a web address like https://app.example.com."
    try:
        u = urlsplit(url)
        port = u.port
    except ValueError:
        return "origin is not a valid web address."
    if u.scheme != "https":
        return "origin must start with https://."
    if u.username is not None or u.password is not None or "@" in u.netloc:
        return "origin must not carry a user name or password."
    if u.path not in ("", "/") or u.query or u.fragment:
        return "origin must be only the site's address, with no path, query or fragment."
    if port not in (None, 443):
        return "origin must use the standard https port."
    host = (u.hostname or "").lower()
    if not host or host == "localhost" or host.endswith(".localhost") or "[" in u.netloc or ":" in host:
        return "origin must be a public host name, not localhost or an address."
    try:
        ipaddress.ip_address(host)
        return "origin must be a host name, not an IP address."
    except ValueError:
        pass
    if not re.fullmatch(r"(?:[a-z0-9-]{1,63}\.)+[a-z0-9-]{2,63}", host):
        return "origin must be a host name like app.example.com."
    return None


def new_static_token(prefix: str, idx: int, version: int, rand: Callable[[int], bytes] = os.urandom) -> str:
    """A fixed token with the derived key's shape: prefix, index, version, then 22 random bytes (44 hex)."""
    return prefix + f"{idx:02x}{version:02x}" + rand(22).hex()


def validate(plan: Plan) -> list[str]:
    p: list[str] = []
    if not isinstance(plan.app, str) or not APP.fullmatch(plan.app):
        p.append("app must be 1 to 40 lower-case letters, digits or dashes.")
    if not _whole(plan.version, 1, 255):
        p.append("version must be a whole number from 1 to 255.")
    for name in ("created", "rotated"):
        v = getattr(plan, name)
        if v and not (isinstance(v, str) and DATE.fullmatch(v)):
            p.append(f"{name} must be a date like 2026-12-04.")
    if not isinstance(plan.token_prefix, str) or not PREFIX.fullmatch(plan.token_prefix):
        p.append("token.prefix must be a letter, then up to 15 letters, digits, _ or -.")
    if not isinstance(plan.token_headers, list) or not all(isinstance(h, str) and HEADER_NAME.fullmatch(h) for h in plan.token_headers):
        p.append("token.headers must be lower-case header names.")
    if not isinstance(plan.token_cookies, list) or not all(isinstance(c, str) and COOKIE_NAME.fullmatch(c) for c in plan.token_cookies):
        p.append("token.cookies must be cookie names.")
    si = plan.sign_in
    if si is not None and (not isinstance(si, dict) or not path_ok(si.get("path")) or str(si.get("method", "POST")).upper() not in ("POST", "PUT")
                           or not isinstance(si.get("username_fields", []), list)
                           or not all(isinstance(f, str) and FIELD_NAME.fullmatch(f) for f in si.get("username_fields", []))):
        p.append("sign_in needs method POST or PUT, a path starting with /, and username_fields (field names).")
    if not isinstance(plan.honey_local, str) or not LOCAL.fullmatch(plan.honey_local):
        p.append("honey_login.local must be lower-case letters, digits, dots or dashes.")
    if not isinstance(plan.honey_domain, str) or not TEST_DOMAIN.fullmatch(plan.honey_domain):
        p.append("honey_login.domain must end in .test (a name that can never receive mail), like example.test.")
    if plan.origin is not None:
        why = origin_problem(plan.origin) if isinstance(plan.origin, str) else "origin must be text."
        if why:
            p.append(f"origin: {why}")
    if len(plan.traps) > 255:
        p.append("at most 255 traps.")
    ids: dict[str, Trap] = {}
    paths: set[str] = set()
    for t in plan.traps:
        if not isinstance(t.id, str) or not ID.fullmatch(t.id):
            p.append(f"trap id {str(t.id)[:40]!r} must be lower-case letters, digits and dashes.")
            continue
        if t.id in ids:
            p.append(f"duplicate trap id {t.id}.")
        ids[t.id] = t
        if t.type not in TYPES:
            p.append(f"{t.id}: unknown type {str(t.type)[:30]}.")
            continue
        if t.type in WITH_PATH:
            if not path_ok(t.path):
                p.append(f"{t.id}: path must start with /, have no ?, #, spaces or . segments, and be at most 200 characters.")
            elif t.path in paths:
                p.append(f"{t.id}: path {t.path} is used by another trap.")
            else:
                paths.add(t.path)
        elif t.path is not None:
            p.append(f"{t.id}: a {t.type} has no path.")
        if t.type == "decoy_route" and t.respond not in RESPONDS:
            p.append(f"{t.id}: respond must be one of {', '.join(RESPONDS)}.")
        if t.type == "decoy_document" and t.format not in FORMATS:
            p.append(f"{t.id}: format must be one of {', '.join(FORMATS)}.")
        if t.type == "honey_credential" and t.kind not in KINDS:
            p.append(f"{t.id}: kind must be one of {', '.join(KINDS)}.")
        if t.type in ("rabbit_hole", "ai_checkpoint") and not _whole(t.bait_after, 1, 50):
            p.append(f"{t.id}: bait_after must be a whole number from 1 to 50.")
        if t.type == "breadcrumb" and t.where not in WHERE:
            p.append(f"{t.id}: where must be one of {', '.join(WHERE)}.")
        if not isinstance(t.fields, list) or len(t.fields) > 12 or not all(
                isinstance(f, dict) and set(f) == {"name", "type"} and isinstance(f["name"], str) and FIELD_NAME.fullmatch(f["name"])
                and f["type"] in FIELD_TYPES for f in t.fields):
            p.append(f"{t.id}: fields must be at most 12 {{ name, type }} pairs, type one of {', '.join(FIELD_TYPES)}.")
        p.extend(_new_kind_problems(t))
        if not isinstance(t.enabled, bool) or not isinstance(t.notes_for_ai, bool):
            p.append(f"{t.id}: enabled and notes_for_ai must be true or false.")
        if t.created and not (isinstance(t.created, str) and DATE.fullmatch(t.created)):
            p.append(f"{t.id}: created must be a date like 2026-12-04.")
    if sum(1 for t in plan.traps if t.type == "honey_credential" and t.kind == "login") > 1:
        p.append("at most one honey login (kind = \"login\").")
    for t in plan.traps:
        if not isinstance(t.id, str) or t.type not in TYPES:
            continue
        if not isinstance(t.credentials, list):
            p.append(f"{t.id}: credentials must be a list of trap ids.")
        for c in t.credentials if isinstance(t.credentials, list) else []:
            if not isinstance(c, str) or c not in ids or ids[c].type != "honey_credential":
                p.append(f"{t.id}: credentials: {str(c)[:40]} is not a honey credential in this file.")
        for key in ("breadcrumb_to", "target"):
            ref = getattr(t, key)
            if ref is None:
                continue
            if not isinstance(ref, str):
                p.append(f"{t.id}: {key} must be a trap id.")
            elif ref not in ids:
                p.append(f"{t.id}: {key} {str(ref)[:40]} is not a trap in this file.")
            elif ids[ref].type not in WITH_PATH:
                p.append(f"{t.id}: {key} {ref} has no path.")
        if t.type == "breadcrumb" and t.target is None:
            p.append(f"{t.id}: a breadcrumb needs a target.")
    return p


def runtime_json(plan: Plan, token_digests: dict[str, list[str]] | None = None) -> dict:
    """The plan the runtimes read. token_digests maps a token trap's id to SHA-256 hex digests (current first, then at most one prior)."""
    ordered = ([t for t in plan.traps if t.type == "honey_credential"] + [t for t in plan.traps if t.type in TOKEN_TYPES]
               + [t for t in plan.traps if t.type != "honey_credential" and t.type not in TOKEN_TYPES])
    traps = []
    for t in ordered:
        d = {"id": t.id, "type": t.type, **{k: getattr(t, k) for k in OPTIONAL if not _empty(getattr(t, k))}}
        if t.type in TOKEN_TYPES and token_digests and token_digests.get(t.id):
            d["token_sha256"] = list(token_digests[t.id][:2])
        if not t.enabled:
            d["enabled"] = False
        traps.append(d)
    return {"schema": RUNTIME_SCHEMA, "app": plan.app, "version": plan.version,
            "token": {"prefix": plan.token_prefix, "headers": list(plan.token_headers), "cookies": list(plan.token_cookies)},
            "sign_in": plan.sign_in, "honey_login": {"local": plan.honey_local, "domain": plan.honey_domain},
            **({"origin": plan.origin} if plan.origin else {}), "traps": traps}
