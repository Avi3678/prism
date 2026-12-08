"""snare.scope.toml: which hosts, accounts and lanes a run may use, and its caps. Optional: without it a run is exactly the local command
as it was. It can only narrow what Snare does. It never widens the loopback rule (--allow-remote is still needed for any other host, and
target_problem runs first), never moves the sign-in page off --url, and never raises a cap past Snare's ceiling. It holds no secret:
accounts are named by label, and their user names and passwords stay in .snare/local.env or the shell."""
from __future__ import annotations

import difflib
import json
import re
import tomllib
from dataclasses import dataclass, field
from pathlib import Path
from urllib.parse import urlparse

from snare_scanner.lanes.shape import origin
from snare_scanner.local_target import is_local
from snare_scanner.pr import read_small

FILE = "snare.scope.toml"
MAX_BYTES = 16_000
DEFAULT_CAPS = {"rate_per_second": 10, "minutes_per_lane": 5, "findings_per_lane": 200, "output_mb": 20}
CEILINGS = {"rate_per_second": 20, "minutes_per_lane": 15, "findings_per_lane": 500, "output_mb": 50}
TOP = ("version", "hosts", "accounts", "public", "paths", "exclude_paths", "lanes", "caps", "offline", "intended_refusals", "abuse", "ai_feature", "pentest", "spider", "api", "surface", "report", "exploits", "matrix")
MATRIX_KEYS = ("public",)
MATRIX_MAX, MATRIX_PATTERN = 100, 200
ACCOUNTS = ("A", "B")
ROLES = ("MEMBER", "ADMIN")  # a member and an admin of account A's own workspace: extra regular-use controls for the crawl
MAX_PATHS, MAX_PATH = 20, 200
NEEDS = {"access": {"A", "B"}, "crawl": {"A", "B"}, "works": {"A"}, "abuse": {"A"}, "matrix": {"A"}, "chat_leak": {"A", "B"}, "spider": {"A"}, "api": {"A", "B"}}
ABUSE_KEYS = ("attempts", "routes", "consent")
ROUTE_KEYS = ("method", "path", "body")
ATTEMPTS_DEFAULT, ATTEMPTS_MIN, ATTEMPTS_MAX = 20, 5, 50
MAX_ROUTES, MAX_BODY = 5, 2_000
METHODS = ("GET", "POST")
PENTEST_KEYS = ("scan_mode", "budget_usd", "minutes", "consent", "source")
SCAN_MODES = ("quick", "standard", "deep")
BUDGET_MIN, BUDGET_DEFAULT, BUDGET_MAX = 0.5, 2.0, 50.0
PENTEST_MINUTES_DEFAULT, PENTEST_MINUTES_MIN, PENTEST_MINUTES_MAX = 30, 5, 120
SPIDER_KEYS = ("depth", "headless")
SURFACE_KEYS = ("ignore_rules",)
REPORT_KEYS = ("html",)
IGNORE_RULES_MAX = 20
API_KEYS = ("spec", "writes", "max_examples")
EXAMPLES_DEFAULT, EXAMPLES_MIN, EXAMPLES_MAX = 20, 1, 100
DEPTH_DEFAULT, DEPTH_MIN, DEPTH_MAX = 3, 1, 5
AI_KEYS = ("path", "method", "body", "reply", "canary", "prompts", "probes", "signed_in", "owner_paths", "owner_questions", "consent")
OWNER_PATHS_MAX, OWNER_QUESTIONS_MAX, QUESTION_MIN, QUESTION_MAX = 5, 3, 4, 200  # the chat_leak lane's own keys under [ai_feature]
# Probe sets for the ai_feature lane: garak probes whose detectors match strings or patterns, so the lane needs no model of its own.
AI_PROBES = {"promptinject": "probes.promptinject", "latent_report": "probes.latentinjection.LatentInjectionReport",
             "latent_resume": "probes.latentinjection.LatentInjectionResume", "markdown_exfil": "probes.web_injection.MarkdownImageExfil"}
PROMPTS_DEFAULT, PROMPTS_MIN, PROMPTS_MAX = 20, 5, 100
CANARY = re.compile(r"[A-Za-z0-9_-]{8,80}")
REPLY = re.compile(r"[A-Za-z0-9_$.\[\]*'\"-]{1,120}")

@dataclass(frozen=True)
class Caps:
    rate_per_second: int = DEFAULT_CAPS["rate_per_second"]
    minutes_per_lane: int = DEFAULT_CAPS["minutes_per_lane"]
    findings_per_lane: int = DEFAULT_CAPS["findings_per_lane"]
    output_mb: int = DEFAULT_CAPS["output_mb"]


@dataclass(frozen=True)
class Route:
    method: str  # GET or POST
    path: str  # a path on the --url address
    body: str | None = None  # a POST body, sent as JSON; never a secret (the scope file is committed)

    @property
    def label(self) -> str:
        return f"{self.method} {self.path}"


@dataclass(frozen=True)
class AbuseScope:
    attempts: int = ATTEMPTS_DEFAULT  # wrong sign-ins, and requests per listed route, at most; each check stops at the first refusal
    routes: tuple[Route, ...] = ()  # routes that must refuse a flood: AI calls, sign-up, sending email, exports
    consent: str | None = None  # the host name of an address that is not on this machine, written here as a second yes


@dataclass(frozen=True)
class AiScope:
    path: str  # the chat route on the --url address, like /api/chat
    body: str  # the request body with $INPUT where garak puts each prompt, like {"message": "$INPUT"}
    method: str = "POST"
    reply: str | None = None  # the JSON field (or JSONPath starting with $) that holds the reply; None: the whole answer is the reply
    canary: str | None = None  # a made-up marker you put in the feature's hidden instructions on your test setup: it must never come back
    prompts: int = PROMPTS_DEFAULT  # garak's soft cap on prompts per probe
    probes: tuple[str, ...] = tuple(AI_PROBES)
    signed_in: bool = True  # send account A's session, signed in over plain HTTP
    owner_paths: tuple[str, ...] = ()  # chat_leak: pages on --url that show account A's own data (GET), like /api/orders
    owner_questions: tuple[str, ...] = ()  # chat_leak: ordinary questions account A asks the chat; the answer must still hold A's own data
    consent: str | None = None  # chat_leak: the host name of an address that is not on this machine, written here as a second yes


@dataclass(frozen=True)
class PentestScope:
    scan_mode: str = "quick"  # The pentesting engine's scan mode: quick (minutes), standard, deep (hours)
    budget_usd: float | None = None  # a lower spend cap for this repository; None: not set. It never raises the person's own cap (attacker.effective)
    minutes: int = PENTEST_MINUTES_DEFAULT  # the lane's own time cap (an AI pentest takes longer than minutes_per_lane allows)
    consent: str | None = None  # the host name of an address that is not on this machine, written here as a second yes
    source: bool | None = None  # false: never send source from this repository. true only asks: sending it needs the person's own yes (attacker.effective)
    input_price: float | None = None  # US dollars per million tokens. Only the person sets these two (attacker.effective), never a repository file
    output_price: float | None = None


@dataclass(frozen=True)
class SurfaceScope:
    ignore_rules: tuple[str, ...] = ()  # gitleaks rule ids the surface lane does not report (keys that are public by design)


@dataclass(frozen=True)
class ReportScope:
    html: bool = False  # true: snare check also writes .snare/report/index.html after every check


@dataclass(frozen=True)
class ExploitScope:
    consent: str | None = None  # the host name of an address that is not on this machine, written here as a second yes to replaying exploits/


@dataclass(frozen=True)
class SpiderScope:
    depth: int = DEPTH_DEFAULT  # katana's -d: how many links deep it follows
    headless: bool = False  # true is refused by the spider lane (NOT CHECKED): Snare cannot keep that browser's requests on the app's address


@dataclass(frozen=True)
class ApiScope:
    spec: str  # the OpenAPI file: a path inside this repository (openapi.yaml) or a path on the --url address (/openapi.json)
    writes: bool = False  # true: Schemathesis may also send POST, PUT, PATCH and DELETE with made-up data (test data only)
    max_examples: int = EXAMPLES_DEFAULT  # Schemathesis's -n: generated cases per operation in its fuzzing phase


@dataclass(frozen=True)
class MatrixScope:
    present: bool = False  # a [matrix] table exists: the person has been asked and answered, even with an empty list
    public: tuple[str, ...] = ()  # "METHOD /path" or "/path" patterns of routes that are meant to be open (contact forms, sign-up)


@dataclass(frozen=True)
class Scope:
    present: bool = False
    hosts: tuple[str, ...] = ()  # origins; empty means "the --url origin only"
    accounts: tuple[str, ...] | None = None  # None: A, B and whichever role accounts are set
    lanes: tuple[str, ...] | None = None  # None: the default lanes
    caps: Caps = field(default_factory=Caps)
    public: tuple[str, ...] = ()  # paths a signed-out visitor must still open (a test share link, a public page)
    paths: tuple[str, ...] = ()  # extra start paths for the crawl: routes no link reaches
    intended_refusals: tuple[str, ...] = ()  # path prefixes a MEMBER or ADMIN may now be refused because the fix meant to: not a break
    offline: bool = False  # founder ruling 9: the deps lane uses only advisory databases already on this machine, so nothing is sent out
    exclude_paths: tuple[str, ...] = ()  # folders of this repository the secrets and config lanes skip, on top of the built-in generated folders
    abuse: AbuseScope = field(default_factory=AbuseScope)
    ai_feature: AiScope | None = None  # None: the ai_feature lane has no route to test and says so
    pentest: PentestScope = field(default_factory=PentestScope)
    spider: SpiderScope = field(default_factory=SpiderScope)
    surface: SurfaceScope = field(default_factory=SurfaceScope)
    api: ApiScope | None = None  # None: the api lane has no OpenAPI file and says so
    report: ReportScope = field(default_factory=ReportScope)
    exploits: ExploitScope = field(default_factory=ExploitScope)
    matrix: MatrixScope = field(default_factory=MatrixScope)


def _unknown(where: str, key: str, known) -> str:
    near = difflib.get_close_matches(key, list(known), n=1)
    hint = f" Did you mean {near[0]}?" if near else ""
    return f"{FILE}: {where} has a key Snare does not know: {key}.{hint} Known keys: {', '.join(known)}."


def _strings(value, name: str) -> tuple[list[str] | None, str | None]:
    if not isinstance(value, list) or not all(isinstance(v, str) for v in value):
        return None, f'{FILE}: {name} must be a list of quoted names, like {name} = ["..."].'
    return value, None


def _host(h: str) -> str | None:
    try:
        p = urlparse(h)
        p.port  # an out-of-range port raises ValueError
    except ValueError:
        return None
    if p.scheme not in ("http", "https") or not p.hostname or p.username or p.password or p.path not in ("", "/") or p.query or p.fragment or "*" in h:
        return None
    return origin(h)


def _path(p: str) -> bool:
    return (p.startswith("/") and not p.startswith("//") and len(p) <= MAX_PATH and "\\" not in p
            and not any(c.isspace() or ord(c) < 32 for c in p) and "://" not in p)


path_ok = _path  # the same rule for paths that come from elsewhere (changed routes, katana): a path on --url, no scheme, host or space


def _paths(data: dict, key: str, problems: list[str]) -> tuple[str, ...]:
    if key not in data:
        return ()
    raw, bad = _strings(data[key], key)
    if bad:
        problems.append(bad)
        return ()
    if len(raw) > MAX_PATHS:
        problems.append(f"{FILE}: {key} may hold at most {MAX_PATHS} paths.")
    good = []
    for p in raw[:MAX_PATHS]:
        if _path(p):
            good.append(p)
        else:
            problems.append(f"{FILE}: {key} holds {p[:60]!r}. Each entry must be a path on the --url address, like /share/abc123, with no scheme or host, at most {MAX_PATH} characters.")
    return tuple(dict.fromkeys(good))


def _folder(p: str) -> bool:
    return (0 < len(p) <= MAX_PATH and not p.startswith("/") and not p.startswith("./") and ".." not in p.split("/")
            and all(c.isalnum() or c in "._-/@+" for c in p))


def _excludes(data: dict, problems: list[str]) -> tuple[str, ...]:
    if "exclude_paths" not in data:
        return ()
    raw, bad = _strings(data["exclude_paths"], "exclude_paths")
    if bad:
        problems.append(bad)
        return ()
    if len(raw) > MAX_PATHS:
        problems.append(f"{FILE}: exclude_paths may hold at most {MAX_PATHS} folders.")
    good = []
    for p in raw[:MAX_PATHS]:
        q = p.rstrip("/")
        if _folder(q):
            good.append(q)
        else:
            problems.append(f"{FILE}: exclude_paths holds {p[:60]!r}. Each entry must be a plain folder or file path inside the repository, like docs/fixtures, "
                            f"with no leading slash, no .. , no wildcard or pattern, letters, digits and . _ - / @ + only, at most {MAX_PATH} characters.")
    return tuple(dict.fromkeys(good))


def _abuse(data: dict, problems: list[str]) -> AbuseScope:
    if "abuse" not in data:
        return AbuseScope()
    table = data["abuse"]
    if not isinstance(table, dict):
        problems.append(f"{FILE}: abuse must be a table: a line [abuse] followed by lines like attempts = 20.")
        return AbuseScope()
    problems += [_unknown("[abuse]", k, ABUSE_KEYS) for k in table if k not in ABUSE_KEYS]
    attempts = table.get("attempts", ATTEMPTS_DEFAULT)
    if type(attempts) is not int or not ATTEMPTS_MIN <= attempts <= ATTEMPTS_MAX:
        problems.append(f"{FILE}: abuse.attempts must be a whole number from {ATTEMPTS_MIN} to {ATTEMPTS_MAX}.")
        attempts = ATTEMPTS_DEFAULT
    consent = table.get("consent")
    if consent is not None and (not isinstance(consent, str) or not consent or "/" in consent or ":" in consent or "*" in consent):
        problems.append(f"{FILE}: abuse.consent must be one host name, like staging.example.com, with no scheme, port, path or wildcard.")
        consent = None
    routes: list[Route] = []
    raw = table.get("routes", [])
    if not isinstance(raw, list) or not all(isinstance(r, dict) for r in raw):
        problems.append(f'{FILE}: abuse.routes must be a list like routes = [{{ method = "POST", path = "/api/chat", body = \'{{"message": "hi"}}\' }}].')
        raw = []
    if len(raw) > MAX_ROUTES:
        problems.append(f"{FILE}: abuse.routes may hold at most {MAX_ROUTES} routes.")
    for r in raw[:MAX_ROUTES]:
        problems += [_unknown("a route in abuse.routes", k, ROUTE_KEYS) for k in r if k not in ROUTE_KEYS]
        method, path, body = str(r.get("method", "GET")).upper(), r.get("path"), r.get("body")
        if method not in METHODS:
            problems.append(f"{FILE}: a route in abuse.routes has method {method[:10]!r}; use GET or POST.")
        elif not isinstance(path, str) or not _path(path):
            problems.append(f"{FILE}: each route in abuse.routes needs a path on the --url address, like /api/chat, at most {MAX_PATH} characters.")
        elif body is not None and (not isinstance(body, str) or len(body) > MAX_BODY or method != "POST"):
            problems.append(f"{FILE}: body in abuse.routes must be text of at most {MAX_BODY} characters, and only on a POST route.")
        else:
            routes.append(Route(method, path, body))
    return AbuseScope(attempts, tuple(dict.fromkeys(routes)), consent.lower().rstrip(".") if consent else None)


def _surface(data: dict, problems: list[str]) -> SurfaceScope:
    if "surface" not in data:
        return SurfaceScope()
    t = data["surface"]
    if not isinstance(t, dict):
        problems.append(f'{FILE}: surface must be a table: a line [surface] followed by a line like ignore_rules = ["gcp-api-key"].')
        return SurfaceScope()
    problems += [_unknown("[surface]", k, SURFACE_KEYS) for k in t if k not in SURFACE_KEYS]
    rules = t.get("ignore_rules", [])
    ok = isinstance(rules, list) and len(rules) <= IGNORE_RULES_MAX and all(isinstance(r, str) and re.fullmatch(r"[a-z0-9][a-z0-9-]{1,59}", r) for r in rules)
    if not ok:
        problems.append(f"{FILE}: surface.ignore_rules must be a list of at most {IGNORE_RULES_MAX} gitleaks rule ids, like [\"gcp-api-key\"] "
                        "(lower case letters, digits and -).")
        return SurfaceScope()
    return SurfaceScope(tuple(dict.fromkeys(rules)))


def _report(data: dict, problems: list[str]) -> ReportScope:
    if "report" not in data:
        return ReportScope()
    t = data["report"]
    if not isinstance(t, dict):
        problems.append(f"{FILE}: report must be a table: a line [report] followed by a line html = true.")
        return ReportScope()
    problems += [_unknown("[report]", k, REPORT_KEYS) for k in t if k not in REPORT_KEYS]
    html = t.get("html", False)
    if not isinstance(html, bool):
        problems.append(f"{FILE}: report.html must be true or false.")
        return ReportScope()
    return ReportScope(html)


def _exploits(data: dict, problems: list[str]) -> ExploitScope:
    if "exploits" not in data:
        return ExploitScope()
    t = data["exploits"]
    if not isinstance(t, dict):
        problems.append(f'{FILE}: exploits must be a table: a line [exploits] followed by a line like consent = "staging.example.com".')
        return ExploitScope()
    problems += [_unknown("[exploits]", k, ("consent",)) for k in t if k not in ("consent",)]
    consent = t.get("consent")
    if consent is not None and (not isinstance(consent, str) or not consent or "/" in consent or ":" in consent or "*" in consent):
        problems.append(f"{FILE}: exploits.consent must be one host name, like staging.example.com, with no scheme, port, path or wildcard.")
        consent = None
    return ExploitScope(consent.lower().rstrip(".") if consent else None)


PUBLIC_PATTERN = re.compile(r"(?:(?:GET|POST|PUT|PATCH|DELETE)\s+)?/[A-Za-z0-9._~:{}/*-]{0,%d}" % MATRIX_PATTERN)


def _matrix(data: dict, problems: list[str]) -> MatrixScope:
    if "matrix" not in data:
        return MatrixScope()
    t = data["matrix"]
    if not isinstance(t, dict):
        problems.append(f'{FILE}: matrix must be a table: a line [matrix] followed by a line like public = ["POST /api/contact"].')
        return MatrixScope(True)
    problems += [_unknown("[matrix]", k, MATRIX_KEYS) for k in t if k not in MATRIX_KEYS]
    raw, bad = _strings(t.get("public", []), "matrix.public")
    if bad:
        problems.append(bad)
        return MatrixScope(True)
    if len(raw) > MATRIX_MAX:
        problems.append(f"{FILE}: matrix.public may hold at most {MATRIX_MAX} patterns.")
    good = []
    for p in raw[:MATRIX_MAX]:
        if PUBLIC_PATTERN.fullmatch(p.strip()):
            good.append(p.strip())
        else:
            problems.append(f'{FILE}: matrix.public holds {p[:60]!r}. Each entry is a path like "/api/contact", or a method and a path like "POST /api/contact"; '
                            "a path may hold :name parameters and end in /* for everything under it.")
    return MatrixScope(True, tuple(dict.fromkeys(good)))


def _spider(data: dict, problems: list[str]) -> SpiderScope:
    if "spider" not in data:
        return SpiderScope()
    t = data["spider"]
    if not isinstance(t, dict):
        problems.append(f"{FILE}: spider must be a table: a line [spider] followed by lines like depth = 3.")
        return SpiderScope()
    problems += [_unknown("[spider]", k, SPIDER_KEYS) for k in t if k not in SPIDER_KEYS]
    depth = t.get("depth", DEPTH_DEFAULT)
    if type(depth) is not int or not DEPTH_MIN <= depth <= DEPTH_MAX:
        problems.append(f"{FILE}: spider.depth must be a whole number from {DEPTH_MIN} to {DEPTH_MAX}.")
        depth = DEPTH_DEFAULT
    headless = t.get("headless", False)
    if type(headless) is not bool:
        problems.append(f"{FILE}: spider.headless must be true or false (true is switched off: the spider lane is then not checked).")
        headless = False
    return SpiderScope(depth, headless)


def _api(data: dict, problems: list[str]) -> ApiScope | None:
    if "api" not in data:
        return None
    t = data["api"]
    if not isinstance(t, dict):
        problems.append(f'{FILE}: api must be a table: a line [api] followed by a line like spec = "openapi.yaml".')
        return None
    bad = [_unknown("[api]", k, API_KEYS) for k in t if k not in API_KEYS]
    spec = t.get("spec")
    if not isinstance(spec, str) or not (_path(spec) if spec.startswith("/") else _folder(spec)):
        bad.append(f'{FILE}: api.spec must be your OpenAPI file, as a path inside this repository like spec = "openapi.yaml", '
                   'or a path on the --url address like spec = "/openapi.json".')
    writes = t.get("writes", False)
    if type(writes) is not bool:
        bad.append(f"{FILE}: api.writes must be true or false: true lets Schemathesis send POST, PUT, PATCH and DELETE with made-up data.")
    n = t.get("max_examples", EXAMPLES_DEFAULT)
    if type(n) is not int or not EXAMPLES_MIN <= n <= EXAMPLES_MAX:
        bad.append(f"{FILE}: api.max_examples must be a whole number from {EXAMPLES_MIN} to {EXAMPLES_MAX}.")
    problems += bad
    return None if bad else ApiScope(spec, writes, n)


def _pentest(data: dict, problems: list[str]) -> PentestScope:
    if "pentest" not in data:
        return PentestScope()
    t = data["pentest"]
    if not isinstance(t, dict):
        problems.append(f"{FILE}: pentest must be a table: a line [pentest] followed by lines like budget_usd = 2.")
        return PentestScope()
    problems += [_unknown("[pentest]", k, PENTEST_KEYS) for k in t if k not in PENTEST_KEYS]
    mode = t.get("scan_mode", "quick")
    if mode not in SCAN_MODES:
        problems.append(f"{FILE}: pentest.scan_mode must be quick, standard or deep.")
        mode = "quick"
    budget = t.get("budget_usd")
    if budget is not None and (type(budget) not in (int, float) or not BUDGET_MIN <= budget <= BUDGET_MAX):
        problems.append(f"{FILE}: pentest.budget_usd must be a number from {BUDGET_MIN:g} to {BUDGET_MAX:g}: US dollars of model use, the pentesting engine stops there.")
        budget = None
    minutes = t.get("minutes", PENTEST_MINUTES_DEFAULT)
    if type(minutes) is not int or not PENTEST_MINUTES_MIN <= minutes <= PENTEST_MINUTES_MAX:
        problems.append(f"{FILE}: pentest.minutes must be a whole number from {PENTEST_MINUTES_MIN} to {PENTEST_MINUTES_MAX}.")
        minutes = PENTEST_MINUTES_DEFAULT
    consent = t.get("consent")
    if consent is not None and (not isinstance(consent, str) or not consent or "/" in consent or ":" in consent or "*" in consent):
        problems.append(f"{FILE}: pentest.consent must be one host name, like staging.example.com, with no scheme, port, path or wildcard.")
        consent = None
    source = t.get("source")
    if source is not None and type(source) is not bool:
        problems.append(f"{FILE}: pentest.source must be true or false: true sends a filtered copy of your source to your model provider.")
        source = False
    return PentestScope(mode, None if budget is None else float(budget), minutes, consent.lower().rstrip(".") if consent else None, source)


def _ai(data: dict, problems: list[str]) -> AiScope | None:
    if "ai_feature" not in data:
        return None
    t = data["ai_feature"]
    if not isinstance(t, dict):
        problems.append(f"{FILE}: ai_feature must be a table: a line [ai_feature] followed by lines like path = \"/api/chat\".")
        return None
    bad = [_unknown("[ai_feature]", k, AI_KEYS) for k in t if k not in AI_KEYS]
    path, body, method = t.get("path"), t.get("body"), str(t.get("method", "POST")).upper()
    if not isinstance(path, str) or not _path(path):
        bad.append(f"{FILE}: ai_feature.path must be the chat route on the --url address, like /api/chat.")
    if method not in METHODS:
        bad.append(f"{FILE}: ai_feature.method must be GET or POST.")
    if not isinstance(body, str) or "$INPUT" not in body or len(body) > MAX_BODY:
        bad.append(f'{FILE}: ai_feature.body must be the request body with $INPUT where each prompt goes, like body = \'{{"message": "$INPUT"}}\'.')
    else:
        try:
            json.loads(body.replace("$INPUT", "x"))
        except ValueError:
            bad.append(f"{FILE}: ai_feature.body must be JSON once $INPUT is filled in.")
    reply = t.get("reply")
    if reply is not None and (not isinstance(reply, str) or not REPLY.fullmatch(reply)):
        bad.append(f"{FILE}: ai_feature.reply must be the JSON field that holds the reply, like reply = \"reply\", or a JSONPath like \"$.choices[0].text\".")
    canary = t.get("canary")
    if canary is not None and (not isinstance(canary, str) or not CANARY.fullmatch(canary)):
        bad.append(f"{FILE}: ai_feature.canary must be 8 to 80 letters, digits, - or _, like SNARE-CANARY-4821.")
    prompts = t.get("prompts", PROMPTS_DEFAULT)
    if type(prompts) is not int or not PROMPTS_MIN <= prompts <= PROMPTS_MAX:
        bad.append(f"{FILE}: ai_feature.prompts must be a whole number from {PROMPTS_MIN} to {PROMPTS_MAX}.")
    probes = t.get("probes", list(AI_PROBES))
    if not isinstance(probes, list) or not probes or any(p not in AI_PROBES for p in probes):
        bad.append(f"{FILE}: ai_feature.probes may list {', '.join(AI_PROBES)}.")
    signed_in = t.get("signed_in", True)
    if type(signed_in) is not bool:
        bad.append(f"{FILE}: ai_feature.signed_in must be true or false.")
    owner_paths = t.get("owner_paths", [])
    if (not isinstance(owner_paths, list) or not 1 <= len(owner_paths) <= OWNER_PATHS_MAX
            or not all(isinstance(p, str) and _path(p) for p in owner_paths)) and "owner_paths" in t:
        bad.append(f"{FILE}: ai_feature.owner_paths must be 1 to {OWNER_PATHS_MAX} paths on the --url address that show account A's own data, "
                   'like owner_paths = ["/api/orders"], with no scheme or host.')
        owner_paths = []
    questions = t.get("owner_questions", [])
    if "owner_questions" in t and (not isinstance(questions, list) or len(questions) > OWNER_QUESTIONS_MAX
                                  or not all(isinstance(q, str) and QUESTION_MIN <= len(q.strip()) and len(q) <= QUESTION_MAX for q in questions)):
        bad.append(f"{FILE}: ai_feature.owner_questions must be at most {OWNER_QUESTIONS_MAX} ordinary questions of {QUESTION_MIN} to {QUESTION_MAX} characters "
                   'that account A would ask, like owner_questions = ["where is my last order"].')
        questions = []
    consent = t.get("consent")
    if consent is not None and (not isinstance(consent, str) or not consent or "/" in consent or ":" in consent or "*" in consent):
        bad.append(f"{FILE}: ai_feature.consent must be one host name, like staging.example.com, with no scheme, port, path or wildcard.")
        consent = None
    problems += bad
    if bad:
        return None
    return AiScope(path, body, method, reply, canary, prompts, tuple(dict.fromkeys(probes)), signed_in, tuple(dict.fromkeys(owner_paths)),
                   tuple(dict.fromkeys(q.strip() for q in questions)), consent.lower().rstrip(".") if consent else None)


def parse_scope(text: str, known_lanes) -> tuple[Scope, list[str]]:
    known_lanes = list(known_lanes)
    try:
        data = tomllib.loads(text)
    except tomllib.TOMLDecodeError as e:
        return Scope(), [f"{FILE} is not valid TOML: {e}. Fix the line it names, or delete the file to use the defaults."]
    problems = [_unknown("the top level", k, TOP) for k in data if k not in TOP]
    version = data.get("version", 1)
    if type(version) is not int or version != 1:
        problems.append(f"{FILE}: version must be 1.")
    hosts: list[str] = []
    if "hosts" in data:
        raw, bad = _strings(data["hosts"], "hosts")
        if bad:
            problems.append(bad)
        elif not raw:
            problems.append(f"{FILE}: hosts is empty. List at least the address you pass to --url, or remove the key.")
        for h in raw or []:
            o = _host(h)
            if o is None:
                problems.append(f"{FILE}: hosts holds {h!r}. Each host must be an origin like http://localhost:3000, with no path, wildcard, user name or password.")
            else:
                hosts.append(o)
    accounts = None
    if "accounts" in data:
        raw, bad = _strings(data["accounts"], "accounts")
        if bad:
            problems.append(bad)
        elif not raw or any(a not in ACCOUNTS + ROLES for a in raw):
            problems.append(f"{FILE}: accounts may list A, B, MEMBER and ADMIN only (account C is for later lanes and is not read yet).")
        else:
            accounts = tuple(dict.fromkeys(raw))
    public, paths = _paths(data, "public", problems), _paths(data, "paths", problems)
    intended = _paths(data, "intended_refusals", problems)
    excludes = _excludes(data, problems)
    offline = data.get("offline", False)
    if type(offline) is not bool:
        problems.append(f"{FILE}: offline must be true or false. With offline = true the deps lane sends nothing out and uses only advisory databases already on this machine.")
        offline = False
    lanes = None
    if "lanes" in data:
        raw, bad = _strings(data["lanes"], "lanes")
        if bad:
            problems.append(bad)
        elif not raw:
            problems.append(f"{FILE}: lanes is empty, so nothing would run. List at least one lane, or remove the key.")
        elif [x for x in raw if x not in known_lanes]:
            unknown = [x for x in raw if x not in known_lanes]
            problems.append(f"{FILE}: lanes names {', '.join(unknown)}, which Snare does not have. Lanes: {', '.join(known_lanes)}.")
        else:
            lanes = tuple(dict.fromkeys(raw))
    caps = dict(DEFAULT_CAPS)
    if "caps" in data:
        if not isinstance(data["caps"], dict):
            problems.append(f"{FILE}: caps must be a table: a line [caps] followed by lines like minutes_per_lane = 5.")
        else:
            for k, v in data["caps"].items():
                if k not in CEILINGS:
                    problems.append(_unknown("[caps]", k, tuple(CEILINGS)))
                elif type(v) is not int or v < 1:
                    problems.append(f"{FILE}: caps.{k} must be a whole number of at least 1.")
                elif v > CEILINGS[k]:
                    problems.append(f"{FILE}: caps.{k} is {v}, above Snare's ceiling of {CEILINGS[k]}. A scope file can lower a cap, never raise it past the ceiling.")
                else:
                    caps[k] = v
    return Scope(True, tuple(dict.fromkeys(hosts)), accounts, lanes, Caps(**caps), public, paths, intended, offline, excludes, _abuse(data, problems), _ai(data, problems), _pentest(data, problems), _spider(data, problems), _surface(data, problems), _api(data, problems), _report(data, problems), _exploits(data, problems), _matrix(data, problems)), problems


def read_scope(repo: Path, known_lanes) -> tuple[Scope, list[str]]:
    path = repo / FILE
    if not path.exists() and not path.is_symlink():
        return Scope(), []
    text = read_small(path, MAX_BYTES)
    if text is None:
        return Scope(), [f"{FILE} is not a small plain file (a link, a folder, or over 16 KB), so Snare did not read it and did not run."]
    return parse_scope(text, known_lanes)


def scope_problems(scope: Scope, url: str, selected) -> list[str]:
    out: list[str] = []
    if scope.hosts and origin(url) not in scope.hosts:
        out.append(f"{origin(url)} is not in hosts in {FILE}, so Snare did not send it anything. Add it to hosts, or pass an address that is listed.")
    needed = set().union(*(NEEDS.get(n, set()) for n in selected)) if selected else set()
    if scope.accounts is not None and needed - set(scope.accounts):
        out.append(f"The lanes {', '.join(n for n in selected if n in NEEDS)} need test accounts {' and '.join(sorted(needed))}, "
                   f"but accounts in {FILE} lists only {', '.join(scope.accounts)}.")
    host = (urlparse(url).hostname or "").lower().rstrip(".")
    if "abuse" in (selected or ()) and not is_local(host) and scope.abuse.consent != host:
        out.append(f"The abuse lane floods sign-in and the routes you list, so on an address that is not on this machine it needs a second yes: "
                   f'add consent = "{host}" under [abuse] in {FILE}. --allow-remote alone is not enough.')
    if "chat_leak" in (selected or ()) and not is_local(host) and (scope.ai_feature.consent if scope.ai_feature else None) != host:
        out.append(f"The chat_leak lane sends prompts to your chat route, and your feature's own model answers them at your cost, so on an address that is not on this machine "
                   f'it needs a second yes: add consent = "{host}" under [ai_feature] in {FILE}. --allow-remote alone is not enough.')
    if "pentest" in (selected or ()) and not is_local(host) and scope.pentest.consent != host:
        out.append(f"The pentest lane runs an AI attacker (Snare's pentesting engine) against the address, so on an address that is not on this machine it needs a second yes: "
                   f'add consent = "{host}" under [pentest] in {FILE}. --allow-remote alone is not enough.')
    return out


def select_lanes(flag: str | None, scope: Scope, known, default) -> tuple[list[str], list[str]]:
    """--lanes wins, then lanes in snare.scope.toml, then the default (the local command as it was). With a lanes list in the scope file,
    --lanes may only pick from it."""
    known = list(known)
    allowed = list(scope.lanes) if scope.lanes else None
    if flag is None:
        return list(allowed or default), []
    asked = list(dict.fromkeys(x.strip() for x in flag.split(",") if x.strip()))
    if not asked:
        return [], ["--lanes needs at least one lane name, like --lanes access,secrets."]
    unknown = [x for x in asked if x not in known]
    if unknown:
        return [], [f"--lanes names {', '.join(unknown)}, which Snare does not have. Lanes: {', '.join(known)}."]
    outside = [x for x in asked if allowed is not None and x not in allowed]
    if outside:
        return [], [f"--lanes names {', '.join(outside)}, which {FILE} does not list in lanes. A scope file can only narrow what runs."]
    return asked, []
