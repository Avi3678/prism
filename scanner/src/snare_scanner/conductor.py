"""The conductor: from a plain-English request, the change and this machine, the attack lanes to run and why. Rules, not a model.
Pure: no network, no subprocess; it reads only small files in the repository."""
from __future__ import annotations

import hashlib
import json
import re
from dataclasses import dataclass, field
from pathlib import Path

from snare_scanner import exploit_files, reach_map
from snare_scanner.router import MANIFESTS, PAID_AI, SENSITIVE, TEXT_ONLY

INTENTS = {
    "login": r"\b(log ?in|sign ?in|sign ?up|auth\w*|password|session|credentials?)\b",
    "chat": r"\b(chat ?bots?|chat|assistant|prompt[- ]?injection|jailbreak|llm|ai feature)\b",
    "data": r"\b(other (users?|accounts?|customers?)|another (user|account|customer)|someone else|leak\w*|idor|access control|tenants?|orders?|invoices?|records?)\b",
    "api": r"\b(api|endpoints?|openapi|swagger|graphql)\b",
    "secrets": r"\b(secrets?|api keys?|\.env)\b",
    "deps": r"\b(dependenc\w*|packages?|npm|cves?|vulnerable versions?)\b",
    "inject": r"\b(xss|sqli|sql injection|script injection)\b",
    "swarm": r"\b(swarm|many attackers|crowd|while (it is )?busy|under attack)\b",
    "deep": r"\b(pen ?test|ai attacker|ai-powered|deep)\b",
    "all": r"\b(all fronts|everything|every angle|full check|all checks|fully)\b",
    "recheck": r"\b(re-?check|again|after (the|my) fix|i fixed|verify (the|my) fix)\b",
}
_RE = {k: re.compile(v, re.I) for k, v in INTENTS.items()}


def intents(text: str) -> set[str]:
    t = text or ""
    found = {k for k, r in _RE.items() if r.search(t)}
    if "chat" in found and re.search(r"prompt[- ]?injection", t, re.I):
        found.discard("inject")
    if "api" in found and "chat" in found and not re.search(r"\b(api|endpoints?|openapi)\b", re.sub(r"(?i)api keys?", "", t)):
        found.discard("api")
    return found


TOOLS = ("gitleaks", "osv-scanner", "trivy", "nuclei", "garak", "schemathesis", "docker", "k6")
CONFIG_FILE = re.compile(r"(^|/)(Dockerfile|docker-compose\.ya?ml|compose\.ya?ml)$|\.tf$|(^|/)(k8s|kubernetes)/.*\.ya?ml$", re.I)


@dataclass
class Signals:
    words: set[str] = field(default_factory=set)
    files: tuple[str, ...] = ()
    code_changed: bool = False
    docs_only: bool = False
    deps_changed: bool = False
    config_changed: bool = False
    auth_touched: bool = False
    data_touched: bool = False
    chat_touched: bool = False
    routes: tuple[str, ...] = ()
    accounts: bool = False  # both A and B named
    account_a: bool = False
    model: str = "none"
    tools: set[str] = field(default_factory=set)
    exploits: int = 0  # files in exploits/ (readable or not: one Snare cannot read must still show as not checked)
    ai_feature: bool = False  # [ai_feature] set in snare.scope.toml
    api_scope: bool = False   # [api] set
    crowd_ready: bool = False
    matrix_routes: bool = False  # Snare's source reader found a route in this folder (read only when test account A is set and code changed)
    open_findings: list[dict] = field(default_factory=list)
    cached: set[str] = field(default_factory=set)  # attack file paths with a recording
    last_seconds: dict[str, float] = field(default_factory=dict)


def signals(repo: Path, changed, *, env, which, file_values: dict | None = None, scope=None, text: str = "",
            open_findings=(), cached=(), last_seconds=None, crowd_ready=False) -> Signals:
    """Everything the rules read, with no side effects. `changed` is a changes.Changed (or None); `env` and `file_values` are the shell and
    .snare/local.env (the shell wins); `which` is shutil.which or a fake."""
    vals = {**(file_values or {}), **{k: v for k, v in env.items() if k.startswith("SNARE_")}}
    s = Signals(words=intents(text), account_a=bool(vals.get("SNARE_A_USERNAME")),
                accounts=bool(vals.get("SNARE_A_USERNAME") and vals.get("SNARE_B_USERNAME")),
                model=(vals.get("SNARE_MODEL_PROVIDER") or "none"), tools={t for t in TOOLS if which(t)},
                ai_feature=bool(scope is not None and getattr(scope, "ai_feature", None)),
                api_scope=bool(scope is not None and getattr(scope, "api", None)), crowd_ready=crowd_ready,
                open_findings=list(open_findings), cached=set(cached), last_seconds=dict(last_seconds or {}),
                exploits=sum(map(len, exploit_files.load_dir(repo))))
    if changed is None or not changed.files:
        return s
    files = list(changed.files)
    s.files = tuple(files)
    code = [f for f in files if not TEXT_ONLY.search(f)]
    s.code_changed, s.docs_only = bool(code), not code
    if code and s.account_a:
        from snare_scanner import matrix as matrix_mod

        try:
            s.matrix_routes = bool(matrix_mod.load_routes(repo, {**vals, "PATH": env.get("PATH", "")})[0])
        except Exception:
            s.matrix_routes = False
    s.deps_changed = any(MANIFESTS.search(f) for f in files)
    s.config_changed = any(CONFIG_FILE.search(f) for f in files)
    if code:
        reach = reach_map.build(repo, code)
        s.routes = tuple(r.path for r in reach.routes)
        s.auth_touched = any(SENSITIVE.search(f) for f in code) or any(SENSITIVE.search(p) for p in s.routes)
        s.data_touched = any(r.kind == "api" for r in reach.routes) or bool(reach.tables) or any(f.endswith(".sql") for f in files)
        ai_path = getattr(getattr(scope, "ai_feature", None), "path", None)
        s.chat_touched = bool(PAID_AI & set(reach.apis)) or (ai_path is not None and ai_path in s.routes)
    return s


CAP = 25          # e2e's default per-step model-call budget
REPLAY_CALLS = 4  # the two asserts of a replayed recording
MIN_RECORD_CAP = 5  # a recording given fewer steps than this cannot finish an access attempt, so it is not started
DEFAULT_MODEL_CALLS = 40
DEFAULT_SECONDS = {"surface": 15, "abuse": 30, "matrix": 60, "crawl": 90, "secrets": 10, "deps": 20, "config": 30, "web": 120, "api": 120,
                   "inject": 30, "chat_leak": 60, "ai_feature": 300, "swarm": 140, "pentest": 900, "zap": 120}
EXPLOIT_SECONDS = 2  # per committed exploit file: a few requests at 10 a second
EXPLOITS_WHY = "committed exploits replay on every run"
ATTACK_FILE_SECONDS = {"replay": 45, "record": 150}
NEEDS_TOOL = {"secrets": "gitleaks", "deps": "osv-scanner", "config": "trivy", "web": "nuclei", "ai_feature": "garak", "api": "schemathesis",
              "pentest": "docker", "zap": "docker", "swarm": "k6"}
DROP_ORDER = ("swarm", "pentest", "zap", "web", "api", "inject")
ORDER = ("exploits", "surface", "crawl", "matrix", "abuse", "secrets", "deps", "config", "web", "api", "inject", "chat_leak", "ai_feature", "zap", "pentest", "swarm")
# Lanes that attack the running app (as opposed to reading the repository): a plan with none of these on can never be CLEAR.
ATTACK_LANES = {"exploits", "surface", "crawl", "matrix", "abuse", "web", "api", "inject", "chat_leak", "ai_feature", "zap", "pentest", "swarm"}
# Requests to the app from lanes with a fixed cap (surface and the others whose cap is in their manifest or scope; never invented).
REQUEST_CAPS = {"surface": 77, "inject": 40, "chat_leak": 36}
REPO_LANES = ("secrets", "deps", "config")
# What an idle lane says when nothing asked for it. Lanes not listed here are simply left out of the plan screen when nothing wants them.
IDLE = {"deps": "no package list changed", "chat_leak": "no chat route in this change or your words",
        "swarm": 'not asked for (say "swarm" or add --swarm)', "pentest": "only when asked by name (--deep): the AI attacker calls its own model"}
DOES = {
    "surface": "signed-out visitor: the pages it links (headers, exposed files, redirects, CORS)",
    "abuse": "credential stuffer and account prober on sign-in, as account A",
    "matrix": "every route from your source as every role, proven by fixed rules (early, no model)",
    "crawl": "account B and a signed-out visitor replay account A's pages",
    "inject": "reflected-input canaries on GET parameters the crawl finds (POST forms are not tried)",
    "secrets": "keys and passwords in the code",
    "deps": "known-vulnerable package versions",
    "config": "risky Dockerfile, Terraform and compose settings",
    "web": "Nuclei's known-issue templates against the running app",
    "api": "Schemathesis against your OpenAPI file",
    "chat_leak": "prompts to your chat route as two customers: can one read the other's data",
    "ai_feature": "garak prompt-injection probes against your chat route",
    "zap": "ZAP baseline scan in Docker",
    "pentest": "the AI attacker (Snare's pentesting engine, in Docker, with your own API-key model)",
    "swarm": "snare crowd after the attack run (10 users, 2 minutes; at most 5 against a remote address)",
}
NO_ACCOUNTS_REASON = "needs two test accounts (snare init --accounts)"
NO_ACCOUNT_A_REASON = "needs test account A (snare init --accounts)"
NO_AI_SCOPE_REASON = "add [ai_feature] path and body to snare.scope.toml"
NO_MODEL_REASON = "needs a model (snare init --model ...)"
NOTHING_TO_RECHECK = "Nothing to recheck: run snare check first."
AMBIGUOUS = ("Snare did not recognise what to attack in: '{text}'. Using the change instead. "
             "Name the target: login, chat, data, api, secrets, dependencies, injection, swarm.")
_ZAP = re.compile(r"\bzap\b", re.I)


def matches(text: str) -> list[str]:
    """The phrases of the request that named an intent, in the order they were written, lower-cased and without repeats."""
    hits: list[tuple[int, str]] = []
    for k, r in _RE.items():
        if k in intents(text):
            m = r.search(text or "")
            if m:
                hits.append((m.start(), m.group(0).lower()))
    return list(dict.fromkeys(w for _, w in sorted(hits)))


@dataclass
class Step:
    lane: str           # a lane name, or an attack file path for model-driven rows
    on: bool
    why: str
    calls: tuple[int, int] = (0, 0)
    seconds: float = 0
    who: str = ""       # what it does, for the plan screen
    cap: int = 0        # for a recording: the step cap handed to e2e (maxSteps)


@dataclass
class Plan:
    request: str
    steps: list[Step]
    notes: list[str]
    max_model_calls: int
    budget_minutes: int
    stop: str | None = None  # a plan that cannot run at all says why (exit 2)
    read: str = ""           # the "Read:" line: what the plan was drawn from
    model: str = "none"
    attacker_line: str = ""  # whether this run includes the AI attacker (attacker.decide), said under the plan
    attacker_cap: str = ""   # its spend cap for this run, like $2

    @property
    def lanes(self) -> list[str]:
        return [s.lane for s in self.steps if s.on and not s.lane.startswith("attacks/")]

    @property
    def attack_files(self) -> list[str]:
        return [s.lane for s in self.steps if s.on and s.lane.startswith("attacks/")]

    @property
    def has_attack(self) -> bool:
        return any(s.on and (s.lane in ATTACK_LANES or s.lane.startswith("attacks/")) for s in self.steps)

    @property
    def calls(self) -> tuple[int, int]:
        on = [s for s in self.steps if s.on]
        return sum(s.calls[0] for s in on), sum(s.calls[1] for s in on)

    @property
    def seconds(self) -> float:
        return sum(s.seconds for s in self.steps if s.on)

    @property
    def requests(self) -> int:
        return sum(REQUEST_CAPS.get(s.lane, 0) for s in self.steps if s.on)

    @property
    def plan_id(self) -> str:
        key = json.dumps([self.request.strip().lower(), sorted(self.lanes), sorted(self.attack_files)], separators=(",", ":"))
        return hashlib.sha256(key.encode("utf-8")).hexdigest()[:8]

    def as_dict(self) -> dict:
        return {"request": self.request, "id": self.plan_id, "notes": self.notes, "max_model_calls": self.max_model_calls,
                "budget_minutes": self.budget_minutes, "calls": list(self.calls), "seconds": round(self.seconds),
                "steps": [{"lane": s.lane, "on": s.on, "why": s.why, "calls": list(s.calls), "seconds": round(s.seconds)} for s in self.steps]}


def _unmet(lane: str, s: Signals) -> str | None:
    """Why a lane cannot run here, or None. Reasons are fixed strings; nothing is installed to make them go away."""
    tool = NEEDS_TOOL.get(lane)
    if tool and tool not in s.tools:
        return f"{tool} not installed"
    if lane in ("crawl", "chat_leak") and not s.accounts:
        return NO_ACCOUNTS_REASON
    if lane == "abuse" and not s.account_a:
        return NO_ACCOUNT_A_REASON
    if lane in ("chat_leak", "ai_feature") and not s.ai_feature:
        return NO_AI_SCOPE_REASON
    if lane == "api" and not s.api_scope:
        return "add [api] spec to snare.scope.toml"
    if lane == "swarm" and not s.crowd_ready:
        return "needs saved pages of account A (a check with two test accounts and no model saves them)"
    if lane == "pentest":
        if s.model == "none":
            return NO_MODEL_REASON
        from snare_scanner.engines import models
        if models.providers().get(s.model, {}).get("kind") not in ("key", "endpoint"):
            return f"needs an API-key model (the pentesting engine cannot use {s.model}): snare init --model anthropic"
    return None


def plan(s: Signals, *, text: str = "", project: bool = False, attack_files=(), max_model_calls: int | None = None,
         budget_minutes: int = 15, swarm: bool = False, deep: bool = False, explicit_lanes=None, recheck: bool = False,
         since: str | None = None, attacker=None) -> Plan:
    """The decision table of the conductor, top to bottom. `attack_files` is a list of (path, has a recording) or
    (path, has a recording, related to this change); a file with no third value counts as related. Pure."""
    words = s.words | intents(text)
    limit = max_model_calls if max_model_calls is not None else (DEFAULT_MODEL_CALLS if s.model != "none" else 0)
    shown = ", ".join(matches(text)) if text else ""
    read = ("your words" + (f" ({shown})" if shown else "") if text.strip() else "") if (text.strip() or s.files) else "nothing but this folder"
    if s.files:
        head = ", ".join(s.files[:2]) + (f", {len(s.files) - 2} more" if len(s.files) > 2 else "")
        read += (" and " if text.strip() else "") + f"{len(s.files)} file{'s' if len(s.files) != 1 else ''} changed" + (f" since {since}" if since else "") + f" ({head})"
    out = Plan(text, [], [], limit, budget_minutes, read=read, model=s.model)
    want: dict[str, str] = {}
    files: list[tuple[str, bool, bool]] = [(f[0], bool(f[1]), (bool(f[2]) if len(f) > 2 else True)) for f in attack_files]
    keyless = limit == 0 or s.model == "none"
    unrelated: dict[str, str] = {}
    chosen_files: dict[str, str] = {}

    def ask(lane: str, why: str) -> None:
        want.setdefault(lane, why)

    def access(why: str) -> None:
        """crawl when the model is none (or its budget is 0), else the recorded attack files; a model is never used where the crawl answers."""
        if keyless or not files or not s.accounts:
            ask("crawl", why)
            return
        for path, cached, related in files:
            if cached:
                chosen_files.setdefault(path, "replays its recording")
            elif related or not s.files:
                chosen_files.setdefault(path, "records it (new or changed)")
            else:
                unrelated[path] = "not related to this change; recorded runs replay on snare check with no change"

    if recheck or "recheck" in words:                                                                          # R1
        if not s.open_findings:
            out.stop = NOTHING_TO_RECHECK
            return out
        for f in s.open_findings:
            lane, af = f.get("lane"), f.get("attack_file")
            if af and lane in ("access", "works"):
                chosen_files.setdefault(af, "replays its recording")
            elif lane in ORDER:
                ask(lane, f"rechecks finding {f.get('id', '')}".strip())
        # The fix verification (the owner's regular use) must run every round, or a recheck of a scanner finding alone would read INCOMPLETE:
        # whatever produced that line last time (the crawl, or recorded attack files) runs again.
        if "crawl" in s.last_seconds and "crawl" not in want:
            ask("crawl", "fix verification: account A's own pages must still load")
        for path, cached, *_ in files:
            if path in s.last_seconds and path not in chosen_files and cached:
                chosen_files[path] = "fix verification: replays its recording"
    elif explicit_lanes:
        for lane in explicit_lanes:
            ask(lane, "named with --lanes")
    else:
        everything = "all" in words
        no_change = not s.files
        ask_all = "asked for everything" if everything else ""
        if text.strip() and not words:                                                                         # R16
            out.notes.append(AMBIGUOUS.format(text=text.strip()[:80]))
        if no_change and not words:                                                                            # R2
            ask("surface", "first run: a signed-out look at the app")
            if project:
                ask("secrets", "first run: keys in the code")
                ask("deps", "first run: package versions")
            if "nuclei" in s.tools:
                ask("web", "first run: known issues (Nuclei is installed)")
            access("first run: two test accounts are set")
        if s.docs_only:                                                                                         # R3
            ask("secrets", "only text changed")
        if s.code_changed or everything:                                                                        # R4
            ask("secrets", ask_all or "code changed")
        if s.deps_changed or "deps" in words or everything:                                                     # R5
            ask("deps", ask_all or ("your words" if "deps" in words else "a package list changed"))
        if s.config_changed or everything:                                                                      # R6
            ask("config", ask_all or "a Dockerfile, Terraform or compose file changed")
        if s.data_touched or "data" in words or everything:                                                     # R7
            why = ask_all or ("your words" if "data" in words else "the change reaches data")
            ask("surface", why)
            access(why)
        if s.auth_touched or "login" in words or everything:                                                    # R8
            why = ask_all or ("your words" if "login" in words else "the change reaches sign-in")
            ask("surface", why)
            ask("abuse", why)
            access(why)
        if s.chat_touched or "chat" in words or everything:                                                     # R9
            why = ask_all or ("your words" if "chat" in words else "the change reaches your chat feature")
            if not everything or s.chat_touched or "chat" in words or s.ai_feature:  # "all" with no chat route anywhere leaves chat idle
                ask("chat_leak", why)
                ask("ai_feature", why)
        if "api" in words or (s.api_scope and any(r.startswith("/api") for r in s.routes)) or (everything and s.api_scope):  # R10
            ask("api", ask_all or ("your words" if "api" in words else "the change reaches an API route"))
        if "inject" in words or everything:                                                                     # R11
            ask("inject", ask_all or "your words")
        if everything and "nuclei" in s.tools:                                                                  # R12
            ask("web", ask_all)
    if s.account_a and s.matrix_routes and not explicit_lanes and not (recheck or "recheck" in words) and not text.strip() and s.code_changed:  # R19: the route matrix (early)
        ask("matrix", "test accounts are set and code changed")
    if swarm or "swarm" in words:                                                                               # R13
        ask("swarm", "your words" if "swarm" in words else "--swarm")
    if deep or "deep" in words:                                                                                 # R14
        ask("pentest", "your words" if "deep" in words else "--deep")
    if _ZAP.search(text or "") or "zap" in (explicit_lanes or ()):                                              # R15
        ask("zap", "named")
    if attacker is not None and attacker.wanted:                                                                # R18: turned on by the person
        ask("pentest", "you turned the AI attacker on")
    elif attacker is not None and attacker.state == "skipped":
        want.pop("pentest", None)

    if s.exploits:                                                                                              # R17: saved attacks always replay
        want["exploits"] = EXPLOITS_WHY

    steps: dict[str, Step] = {}
    for lane in ORDER:
        if lane in want:
            who = f"exploits: {s.exploits} file{'' if s.exploits == 1 else 's'}, 0 model calls" if lane == "exploits" else DOES.get(lane, "")
            if lane == "pentest" and attacker is not None and attacker.wanted:  # judged by attacker.decide, with the attacker's own model
                problem = attacker.why or None
                who = (f"AI attacker, up to {attacker.cap} of your model: sends app pages and answers"
                       + (" and your source" if attacker.scope.source else ""))
            else:
                problem = _unmet(lane, s)
            steps[lane] = Step(lane, problem is None, problem or want[lane], who=who)
        elif lane in IDLE and not explicit_lanes:
            steps[lane] = Step(lane, False, IDLE[lane])
    for lane in want:
        if lane not in ORDER:
            steps[lane] = Step(lane, False, f"{lane} is not a lane Snare knows")
    for path, why in chosen_files.items():
        if s.model == "none":
            steps[path] = Step(path, False, NO_MODEL_REASON)
        elif why.startswith("replays"):
            steps[path] = Step(path, True, why, (REPLAY_CALLS, REPLAY_CALLS), who="replays a recorded access attempt")
        else:
            steps[path] = Step(path, True, why, (0, 2 * CAP + 4), who="records a new access attempt", cap=CAP)
    for path, why in unrelated.items():
        steps.setdefault(path, Step(path, False, why))

    # Budget 1: model calls. Replays first, then records in file order; a record gets the cap e2e will be held to.
    left = limit
    for st in [x for x in steps.values() if x.on and x.lane.startswith("attacks/") and x.calls[1] == REPLAY_CALLS]:
        if st.calls[1] <= left:
            left -= st.calls[1]
        else:
            st.on, st.why, st.calls = False, f"over the model-call budget ({limit})", (0, 0)
    for st in [x for x in steps.values() if x.on and x.lane.startswith("attacks/") and x.calls[1] != REPLAY_CALLS]:
        cap = min(CAP, (left - 4) // 2)
        if cap >= MIN_RECORD_CAP:
            st.cap, st.calls = cap, (0, 2 * cap + 4)
            left -= st.calls[1]
        else:
            st.on, st.why, st.calls, st.cap = False, f"over the model-call budget ({limit})", (0, 0), 0

    # Budget 2: time.
    for st in steps.values():
        if st.on:
            default = ATTACK_FILE_SECONDS["replay" if st.calls[1] == REPLAY_CALLS else "record"] if st.lane.startswith("attacks/") else DEFAULT_SECONDS.get(st.lane, 60)
            if st.lane == "exploits":
                default = EXPLOIT_SECONDS * s.exploits
            st.seconds = s.last_seconds.get(st.lane, default)
    # A lane the person asked for by name (the AI attacker, the swarm, ZAP) is never dropped for time: it adds its own time to the budget,
    # and the plan says so. Without this the default 15 minutes could never hold the 15 minute AI attacker next to anything else.
    named = {lane for lane in ("pentest", "swarm", "zap") if lane in want and steps[lane].on}
    extra = sum(steps[lane].seconds for lane in named)
    limit_s = budget_minutes * 60 + extra
    if extra:
        out.notes.append(f"Asked for by name ({', '.join(sorted(named))}): about {round(extra / 60)} more minutes than the {budget_minutes} minute budget.")
    drop = [x for x in DROP_ORDER if x in steps and x not in named] + [x for x in reversed(list(steps)) if x not in DROP_ORDER and x not in named]
    drop = [x for x in drop if x != "exploits"]  # a committed test is never left out for time
    for lane in drop:
        if sum(x.seconds for x in steps.values() if x.on) <= limit_s:
            break
        if steps[lane].on:
            steps[lane].on, steps[lane].why, steps[lane].calls, steps[lane].seconds = False, "over the time budget", (0, 0), 0

    order = list(ORDER)
    # Registry order: surface, crawl, the attack files, then the rest.
    after_crawl = order.index("crawl") + 0.5
    ranked = sorted(steps.values(), key=lambda x: after_crawl if x.lane.startswith("attacks/") else order.index(x.lane) if x.lane in order else 99)
    out.steps = ranked
    if attacker is not None:
        runs = "pentest" in out.lanes
        out.attacker_cap = attacker.cap if runs else ""
        out.attacker_line = "" if attacker.state == "off" and runs else attacker.line
    return out


def _quoted(request: str) -> str:
    if re.search(r'["$`\\]', request):
        import shlex
        return shlex.quote(request)
    return f'"{request}"'


def _calls(lo: int, hi: int, unit: str = "") -> str:
    n = f"{lo}" if lo == hi else f"{lo} to {hi}"
    return n + unit


def _minutes(seconds: float) -> str:
    return f"about {max(1, round(seconds / 60))} min"


def render_plan(plan: Plan, url: str, model_label: str, version: str = "") -> str:
    """The plan as plain text: what is on, what is off and why, what it will cost in model calls and time. Sends nothing."""
    if plan.stop:
        return plan.stop
    lo, hi = plan.calls
    lines = [f"SNARE {version}".rstrip() + f"  {url or 'this folder'}  model: {model_label}",
             f'Plan for "{plan.request}"' if plan.request.strip() else "Plan for the change in this folder"]
    if plan.read:
        lines.append(f"  Read: {plan.read}")
    lines += [f"  {n}" for n in plan.notes]
    if plan.attacker_line:
        lines.append(f"  {plan.attacker_line}")
    lines.append("")
    for st in sorted(plan.steps, key=lambda x: not x.on):  # stable: ON rows first, registry order kept
        name = st.lane.ljust(12) if len(st.lane) < 12 else st.lane + " "
        if st.on:
            text = st.who or st.why
            if st.who and st.why and len(f"{st.who} ({st.why})") <= 90:
                text = f"{st.who} ({st.why})"
            calls = f"{_calls(*st.calls)} calls" if st.calls[1] else "0 calls"
            lines.append(f"  ON   {name}{text[:90].ljust(90)}  {calls:>10}   ~{round(st.seconds)}s")
        else:
            lines.append(f"  OFF  {name}{st.why[:90]}")
    lines.append("")
    est = [f"{_calls(lo, hi)} Snare model call{'' if lo == hi == 1 else 's'}", _minutes(plan.seconds)]
    if plan.requests:
        est.append(f"up to {plan.requests} requests to {url or 'your app'} from the capped lanes")
    est.append("no credits (runs on this machine)")
    lines.append("Estimate: " + ", ".join(est) + ".")
    uncounted = []
    if "pentest" in plan.lanes:
        uncounted.append("the AI attacker's own model use" + (f" (spend capped at {plan.attacker_cap})" if plan.attacker_cap else ""))
    if "chat_leak" in plan.lanes:
        uncounted.append("chat_leak sends at most 36 prompts to your chat route, answered by your feature's model")
    if "ai_feature" in plan.lanes:
        uncounted.append("garak's prompts go to your chat route")
    if uncounted:
        lines.append("Not counted: " + "; ".join(uncounted) + ".")
    lines.append(f"Budget: {hi} of {plan.max_model_calls} model calls, {max(1, round(plan.seconds / 60))} of {plan.budget_minutes} minutes. "
                 "Tokens are not shown: Snare counts model calls, not tokens.")
    run = f"snare check {_quoted(plan.request)}" if plan.request.strip() else "snare check"
    lines.append(f"Plan id: {plan.plan_id}. Run it: {run} (or snare check --yes in an agent).")
    return "\n".join(lines)
