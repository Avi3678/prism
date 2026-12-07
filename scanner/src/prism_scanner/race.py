"""Race and rule checks (early): abuse checks against a rule the PERSON states, with no model deciding anything.

The person (or their agent, in a file) writes the rule in .prism/rules/<name>.toml: "a coupon redeems once", "an invite link works once", "stock
never goes below zero". Prism's own code then sends N identical requests at the same instant to a local test copy of the app, reads back the
state the rule names, and decides by the rule as written:

  PROVEN       more requests succeeded (2xx) than the rule allows AND, when the rule names a read-back, the value read back moved by more than
               the rule allows. Observed evidence only.
  held         the rule was not broken in this run. This is not "safe": one burst of N requests, once.
  NOT CHECKED  anything that does not let Prism conclude: writes off, a rate limit (429), a server error, a timeout, a session the app did not
               accept, a read-back that is not a number, no request that succeeded at all. Never "blocked", never "proven".

Every request leaves through the request tool's one egress (request_tool.Requester.exchange): loopback only, the pinned address, no redirect
followed, the person's own accounts and saved sessions, the log in .prism/request-log.jsonl. A burst is a WRITE, so it needs
PRISM_REQUEST_WRITES=yes set by the person in their own untracked .prism/local.env or shell, and its requests count against the write cap
(PRISM_WRITE_CAP, at most 25) before the first one is sent. At most 20 requests per burst, and one rule runs at a time. Prism deletes nothing."""
from __future__ import annotations

import json
import os
import re
import secrets as randomness
import statistics
import threading
import time
import tomllib
from collections import Counter
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass, field
from pathlib import Path
from typing import Callable, Mapping

from prism_scanner.exploit_files import NAME, path_problem
from prism_scanner.request_tool import ROLES, SWITCH, Refused, Requester, default_resolve, load, masked

RULES = ".prism/rules"
LOCK = ".prism/race.lock"
MAX_CONCURRENCY = 20
MIN_CONCURRENCY = 2
MAX_RULE_FILES = 20
MAX_FILE = 8_000
STALE_SECONDS = 900
WRITE_METHODS = ("POST", "PUT", "PATCH")
TOP = ("name", "as", "request", "concurrency", "expect", "read_back")
REQUEST_KEYS = ("method", "path", "json")
EXPECT_KEYS = ("max_success",)
READ_BACK_KEYS = ("method", "path", "json_path", "max_increase", "as")
JSON_PATH = re.compile(r"\$(?:\.[A-Za-z_][A-Za-z0-9_-]{0,40}|\[\d{1,3}\]){1,8}")
SIGN_IN = re.compile(r"log-?in|sign-?in", re.I)
PASSWORD_FORM = re.compile(r"type=[\"']?password", re.I)
_RUNNING = threading.Lock()


@dataclass
class RuleError:
    path: str
    message: str


@dataclass
class ReadBack:
    path: str
    json_path: str
    max_increase: float
    as_: str


@dataclass
class Rule:
    name: str
    as_: str
    method: str
    path: str
    json: object
    concurrency: int
    max_success: int
    read_back: ReadBack | None = None
    origin: str = ""

    def data(self) -> dict:
        """The rule as the TOML file holds it (a proof keeps this, so a lock does not depend on the file staying as it is)."""
        out: dict = {"name": self.name, "as": self.as_, "concurrency": self.concurrency,
                     "request": {"method": self.method, "path": self.path, **({"json": self.json} if self.json is not None else {})},
                     "expect": {"max_success": self.max_success}}
        if self.read_back:
            rb = self.read_back
            out["read_back"] = {"method": "GET", "path": rb.path, "json_path": rb.json_path, "max_increase": rb.max_increase, "as": rb.as_}
        return out

    @property
    def sentence(self) -> str:
        said = f"{self.name}: at most {self.max_success} of {self.concurrency} identical {self.method} {self.path} requests as {self.as_} may succeed"
        if self.read_back:
            rb = self.read_back
            said += f", and {rb.json_path} at {rb.path} may rise by at most {_num(rb.max_increase)}"
        return said


@dataclass
class Result:
    name: str
    rule: str
    verdict: str  # proven, held or not_checked
    reason: str
    evidence: dict = field(default_factory=dict)

    def contract(self) -> dict:
        return {"name": self.name, "rule": self.rule, "verdict": self.verdict, "evidence": self.evidence}


@dataclass
class RaceRun:
    results: list[Result] = field(default_factory=list)
    notes: list[str] = field(default_factory=list)
    secrets: list[str] = field(default_factory=list)
    requests: int = 0

    def contract(self) -> list[dict]:
        return [r.contract() for r in self.results]


def _num(v) -> str:
    return str(int(v)) if float(v).is_integer() else str(v)


# -- the rule file -----------------------------------------------------------------------------------------------------------------

class _Bad(Exception):
    pass


def _clean(key) -> str:
    return re.sub(r"[^A-Za-z0-9_-]", "?", str(key))[:30]


def _table(value, allowed: tuple[str, ...], where: str) -> dict:
    if not isinstance(value, dict):
        raise _Bad(f"{where} must be a table, like {where} = {{ ... }}.")
    for key in value:
        if key not in allowed:
            raise _Bad(f"{where} has an unknown key: {_clean(key)}. Known keys: {', '.join(allowed)}. A rule file holds no password, cookie or header.")
    return value


def _int(value, where: str, low: int, high: int | None = None) -> int:
    if isinstance(value, bool) or not isinstance(value, int):
        raise _Bad(f"{where} must be a whole number.")
    if value < low:
        raise _Bad(f"{where} must be at least {low}.")
    if high is not None and value > high:
        raise _Bad(f"{where} must be at most {high}. Prism sends at most {MAX_CONCURRENCY} requests at once, and refuses more.")
    return value


def _path(value, where: str) -> str:
    if isinstance(value, str) and "{" in value:
        raise _Bad(f"{where} may not hold braces: a race sends the same request every time, so {{marker}} is not used.")
    problem = path_problem(value)
    if problem:
        raise _Bad(f"{where} {problem}.")
    return value


def parse(origin: str, text: str, *, stem: str | None = None) -> Rule | RuleError:
    """The rule in this file's text, or a RuleError with the plain reason. Strict: an unknown key is refused."""
    try:
        return _parse(origin, text, stem)
    except _Bad as e:
        return RuleError(origin, str(e))


def parse_data(origin: str, data, *, stem: str | None = None) -> Rule | RuleError:
    """The same checks for a rule that is already a dict (a kept proof)."""
    try:
        return _from_data(origin, data, stem)
    except _Bad as e:
        return RuleError(origin, str(e))


def _parse(origin: str, text: str, stem: str | None) -> Rule:
    try:
        data = tomllib.loads(text)
    except tomllib.TOMLDecodeError:
        raise _Bad("The file is not valid TOML. A rule looks like: name = \"coupon-once\", as = \"A\", concurrency = 10, "
                   "request = { method = \"POST\", path = \"/api/coupons/redeem\" }, expect = { max_success = 1 }.") from None
    return _from_data(origin, data, stem)


def _from_data(origin: str, data, stem: str | None) -> Rule:
    _table(data, TOP, "the file")
    for need in ("name", "as", "request", "concurrency", "expect"):
        if need not in data:
            raise _Bad(f"{need} is missing.")
    name = data["name"]
    if not isinstance(name, str) or not NAME.fullmatch(name):
        raise _Bad("name must be lower case letters, digits and dashes, up to 63 characters.")
    if stem is not None and name != stem:
        raise _Bad(f"name is {name} but the file is {stem}.toml: the name inside must be the file's own name.")
    role = data["as"]
    if role not in ROLES:
        raise _Bad(f"as must be one of {', '.join(ROLES)}.")
    req = _table(data["request"], REQUEST_KEYS, "request")
    method = req.get("method")
    if method not in WRITE_METHODS:
        raise _Bad(f"request.method must be one of {', '.join(WRITE_METHODS)}. A race fires writes; Prism sends no DELETE and a GET has nothing to race.")
    path = _path(req.get("path"), "request.path")
    body = req.get("json")
    if body is not None:
        if not isinstance(body, (dict, list)):
            raise _Bad("request.json must be a table (a JSON object).")
        raw = json.dumps(body)
        if "{marker}" in raw:
            raise _Bad("request.json may not hold {marker}: a race sends the same request every time. Use the value your rule is about, like a coupon code.")
        if len(raw) > 4_096:
            raise _Bad("request.json is larger than 4096 bytes.")
        if masked(raw, [], 100_000) != raw:
            raise _Bad("request.json holds something that looks like a secret (a password, token or key). Rule files hold no secrets: "
                       "accounts come from .prism/local.env or prism signin.")
    count = _int(data["concurrency"], "concurrency", MIN_CONCURRENCY, MAX_CONCURRENCY)
    expect = _table(data["expect"], EXPECT_KEYS, "expect")
    if "max_success" not in expect:
        raise _Bad("expect.max_success is missing.")
    top = _int(expect["max_success"], "expect.max_success", 0)
    if top >= count:
        raise _Bad(f"expect.max_success is {top} but concurrency is {count}: a burst of {count} cannot break a rule that allows {top}. Make concurrency larger than max_success.")
    back = None
    if "read_back" in data:
        rb = _table(data["read_back"], READ_BACK_KEYS, "read_back")
        if rb.get("method", "GET") != "GET":
            raise _Bad("read_back.method must be GET.")
        rb_path = _path(rb.get("path"), "read_back.path")
        jp = rb.get("json_path")
        if not isinstance(jp, str) or not JSON_PATH.fullmatch(jp):
            raise _Bad("read_back.json_path must look like $.credits or $.account.balance or $.items[0].count.")
        limit = rb.get("max_increase")
        if isinstance(limit, bool) or not isinstance(limit, (int, float)) or limit < 0:
            raise _Bad("read_back.max_increase must be a number of at least 0: how much the value may rise during the burst.")
        who = rb.get("as", role)
        if who not in ROLES:
            raise _Bad(f"read_back.as must be one of {', '.join(ROLES)}.")
        back = ReadBack(rb_path, jp, limit, who)
    return Rule(name, role, method, path, body, count, top, back, origin)


def load_rules(repo: Path, names: list[str] | None = None) -> tuple[list[Rule], list[str]]:
    """(the valid rules, one problem line per file that is refused). With names, only those files are looked at."""
    base, folder = repo / ".prism", repo / RULES
    if base.is_symlink() or folder.is_symlink():
        return [], [f"{RULES} (or .prism) is a link, so Prism read no rule from it."]
    if not folder.is_dir():
        return [], []
    rules: list[Rule] = []
    problems: list[str] = []
    files = sorted(folder.glob("*.toml"))
    if len(files) > MAX_RULE_FILES:
        problems.append(f"{RULES} holds {len(files)} rule files; Prism reads at most {MAX_RULE_FILES}. The rest were not read.")
        files = files[:MAX_RULE_FILES]
    for path in files:
        stem = path.stem
        if names is not None and stem not in names:
            continue
        origin = f"{RULES}/{path.name}"
        try:
            if path.is_symlink() or not path.is_file():
                problems.append(f"{origin}: it is a link or not a plain file, so it was not read.")
                continue
            if path.stat().st_size > MAX_FILE:
                problems.append(f"{origin}: it is larger than {MAX_FILE} bytes, so it was not read.")
                continue
            text = path.read_text(encoding="utf-8")
        except (OSError, UnicodeDecodeError):
            problems.append(f"{origin}: it could not be read as text.")
            continue
        got = parse(origin, text, stem=stem)
        if isinstance(got, RuleError):
            problems.append(f"{origin}: {got.message}")
        else:
            rules.append(got)
    return rules, problems


# -- a proven rule break, kept so that prism lock can make it a test ---------------------------------------------------------------

PROOFS = ".prism/race-proofs"


def save_proof(repo: Path, rule: Rule, result: Result) -> str | None:
    """Writes .prism/race-proofs/<name>.json for a PROVEN rule break. None when written, else why not. The file holds the rule (no secret by
    construction: parse refused one) and a one-line summary; a later proof of the same rule replaces it."""
    if result.verdict != "proven":
        return "Only a proven rule break is kept."
    base, folder = repo / ".prism", repo / PROOFS
    if base.is_symlink() or folder.is_symlink() or (folder.exists() and not folder.is_dir()):
        return ".prism or .prism/race-proofs is a link or not a folder, so the proof was not kept."
    body = {"prism_race_proof": 1, "name": rule.name, "rule": rule.data(),
            "proof": {"saved_at": time.strftime("%Y-%m-%d"), "summary": masked(result.reason, [], 300)}}
    try:
        folder.mkdir(parents=True, exist_ok=True)
        target = folder / f"{rule.name}.json"
        if target.is_symlink():
            return f"{PROOFS}/{rule.name}.json is a link, so the proof was not kept."
        tmp = folder / f".{rule.name}.{os.getpid()}.tmp"
        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC | getattr(os, "O_NOFOLLOW", 0), 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            fh.write(json.dumps(body, indent=2) + "\n")
        os.replace(tmp, target)
    except OSError as e:
        return f"The proof was not kept ({type(e).__name__})."
    return None


def load_proof(repo: Path, name: str) -> tuple[Rule | None, str | None]:
    """(the rule, None) from a kept proof, or (None, why it is refused). The file is read as plain JSON and run through the same rule checks."""
    if not NAME.fullmatch(name or ""):
        return None, "name must be lower case letters, digits and dashes."
    path = repo / PROOFS / f"{name}.json"
    try:
        if (repo / ".prism").is_symlink() or (repo / PROOFS).is_symlink() or path.is_symlink() or not path.is_file() or path.stat().st_size > 20_000:
            return None, f"There is no plain proof file {PROOFS}/{name}.json."
        data = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None, "The proof file is not valid JSON."
    if not isinstance(data, dict) or set(data) - {"prism_race_proof", "name", "rule", "proof"} or data.get("prism_race_proof") != 1 or data.get("name") != name:
        return None, "The file is not a race proof Prism wrote (unknown keys, version or name)."
    got = parse_data(f"{PROOFS}/{name}.json", data.get("rule"), stem=name)
    if isinstance(got, RuleError):
        return None, f"The rule in the file is refused: {got.message}"
    return got, None


def lock_spec(rule: Rule) -> dict:
    """What the generated e2e test carries (prism-lock.ts, RaceLock)."""
    spec: dict = {"as": rule.as_, "method": rule.method, "path": rule.path, "concurrency": rule.concurrency, "maxSuccess": rule.max_success}
    if rule.json is not None:
        spec["json"] = rule.json
    if rule.read_back:
        rb = rule.read_back
        spec["readBack"] = {"as": rb.as_, "path": rb.path, "jsonPath": rb.json_path, "maxIncrease": rb.max_increase}
    return spec


# -- one run at a time ---------------------------------------------------------------------------------------------------------------

def _acquire(repo: Path) -> Callable[[], None]:
    base = repo / ".prism"
    if base.is_symlink() or (base.exists() and not base.is_dir()):
        raise Refused(".prism is a link or not a folder, so Prism ran no rule.")
    base.mkdir(exist_ok=True)
    path = repo / LOCK
    if not _RUNNING.acquire(blocking=False):
        raise Refused("A rule run is already running in this process. Prism runs one rule at a time.")
    try:
        for attempt in (0, 1):
            try:
                fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0), 0o600)
            except FileExistsError:
                try:
                    stale = time.time() - path.stat().st_mtime > STALE_SECONDS
                except OSError:
                    stale = False
                if attempt == 0 and stale:
                    path.unlink(missing_ok=True)
                    continue
                raise Refused(f"A rule run is already running (or one stopped without cleaning up: remove {LOCK} if none is). Prism runs one rule at a time.") from None
            with os.fdopen(fd, "w") as fh:
                fh.write(f"{os.getpid()}\n")
            break
    except BaseException:
        _RUNNING.release()
        raise

    def release() -> None:
        try:
            path.unlink(missing_ok=True)
        finally:
            _RUNNING.release()

    return release


# -- reading answers -----------------------------------------------------------------------------------------------------------------

def _unreal(role: str, a: dict) -> str | None:
    """Why this answer says nothing about the rule (so it can never count as the app holding it), or None."""
    s = a["status"]
    if s == 0:
        return "no answer (a timeout, or the app is not running)"
    if s in (408, 429):
        return f"{s}, a rate limit or a timeout"
    if s >= 500:
        return f"{s}, a server error"
    if role != "signed_out":
        if s == 401:
            return "401, the session was not accepted"
        if 300 <= s < 400 and SIGN_IN.search(a["headers"].get("location", "")):
            return "a redirect to the sign-in page, the session was not accepted"
        if 200 <= s < 300 and "html" in a["headers"].get("content-type", "").lower() and PASSWORD_FORM.search(a["text"] or ""):
            return "the sign-in form, the session was not accepted"
    return None


def _value(text: str, json_path: str):
    """The number at json_path in a JSON answer, or None."""
    try:
        node = json.loads(text)
    except ValueError:
        return None
    for part in re.findall(r"\.([A-Za-z_][A-Za-z0-9_-]*)|\[(\d+)\]", json_path):
        key, index = part
        try:
            node = node[key] if key else node[int(index)]
        except (KeyError, IndexError, TypeError):
            return None
    return node if isinstance(node, (int, float)) and not isinstance(node, bool) else None


def _read_back(req: Requester, rb: ReadBack, when: str) -> tuple[float | None, str | None]:
    """(the value, None) or (None, why not)."""
    a = req.exchange(rb.as_, "GET", rb.path)
    why = _unreal(rb.as_, a)
    if why:
        return None, f"The read {when} the burst (as {rb.as_}, GET {rb.path}) got {why}."
    if not 200 <= a["status"] < 300:
        return None, f"The read {when} the burst (as {rb.as_}, GET {rb.path}) answered {a['status']}."
    if a["truncated"]:
        return None, f"The read {when} the burst (GET {rb.path}) was longer than Prism reads."
    value = _value(a["text"], rb.json_path)
    if value is None:
        return None, f"The read {when} the burst (GET {rb.path}) holds no number at {rb.json_path}, so Prism cannot compare it."
    return value, None


# -- one rule ----------------------------------------------------------------------------------------------------------------------

def _not_checked(rule: Rule, reason: str, **evidence) -> Result:
    return Result(rule.name, rule.sentence, "not_checked", reason, {"requests": 0, **evidence})


def run_rule(req: Requester, rule: Rule) -> Result:
    """One burst for one rule, decided by the rule alone."""
    cfg = req.config
    try:
        sent, wrote = req.counts()
        if wrote + rule.concurrency > cfg.write_cap:
            return _not_checked(rule, f"This rule sends {rule.concurrency} writes at once, and this session may send {cfg.write_cap} (PRISM_WRITE_CAP in .prism/local.env sets the limit, "
                                      f"up to 25; {wrote} already used). Nothing was sent.")
        if rule.as_ != "signed_out":
            req._session(rule.as_)  # signed in once, before the burst: the threads share the session and sign in nothing
        if rule.read_back and rule.read_back.as_ != "signed_out":
            req._session(rule.read_back.as_)
        before = None
        if rule.read_back:
            before, why = _read_back(req, rule.read_back, "before")
            if why:
                return _not_checked(rule, why + " Nothing was sent to the rule's route.")
        answers = _burst(req, rule)
    except Refused as e:
        return _not_checked(rule, masked(str(e), req.secrets, 400))
    statuses = Counter(str(a["status"]) for a, _ in answers)
    reals = answers
    success = sum(1 for a, _ in reals if 200 <= a["status"] < 300 and _unreal(rule.as_, a) is None)
    problems = Counter(w for a, _ in reals if (w := _unreal(rule.as_, a)))
    times = [ms for _, ms in reals]
    evidence: dict = {"requests": len(answers), "success": success, "statuses": dict(sorted(statuses.items())),
                      "timings_ms": {"min": round(min(times)), "median": round(statistics.median(times)), "max": round(max(times))}}
    after = why_after = None
    if rule.read_back:
        after, why_after = _read_back(req, rule.read_back, "after")
        evidence["read_back"] = {"path": rule.read_back.path, "json_path": rule.read_back.json_path, "before": before, "after": after}
    over = success > rule.max_success
    moved = after is not None and before is not None and after - before > rule.read_back.max_increase if rule.read_back else None
    if over and (rule.read_back is None or moved):
        said = f"{success} of {len(answers)} identical requests succeeded and the rule allows {rule.max_success}"
        if rule.read_back:
            said += f"; {rule.read_back.json_path} went from {_num(before)} to {_num(after)}, past the {_num(rule.read_back.max_increase)} the rule allows"
        if problems:
            said += f" ({sum(problems.values())} other answers were not usable: {', '.join(problems)})"
        return Result(rule.name, rule.sentence, "proven", said + ". Prism deleted nothing: reset your test data.", evidence)
    if problems:
        return Result(rule.name, rule.sentence, "not_checked", f"{sum(problems.values())} of {len(answers)} answers were not usable ({', '.join(problems)}), "
                      "so Prism cannot say whether the rule held. It is not called blocked.", evidence)
    if why_after:
        return Result(rule.name, rule.sentence, "not_checked", why_after, evidence)
    if success == 0 and rule.max_success > 0:
        return Result(rule.name, rule.sentence, "not_checked", "No request succeeded, so the feature was not exercised (the code may already be used in your test data, "
                      "or the body is not accepted). Reset the test data and run again.", evidence)
    if over:
        return Result(rule.name, rule.sentence, "held", f"{success} of {len(answers)} requests answered with success, more than the {rule.max_success} the rule allows, "
                      f"but the state did not move past the limit ({rule.read_back.json_path} {_num(before)} to {_num(after)}). Held by the state you named, "
                      "in this one burst; it is not a pass.", evidence)
    return Result(rule.name, rule.sentence, "held", f"{success} of {len(answers)} identical requests succeeded; the rule allows {rule.max_success}. "
                  "The rule held in this one burst. That is not proof it always will.", evidence)


def _burst(req: Requester, rule: Rule) -> list[tuple[dict, float]]:
    """Fires rule.concurrency identical requests released together. Every request goes through req.exchange, the one egress."""
    n = rule.concurrency
    gate = threading.Barrier(n)
    blank = {"status": 0, "text": "", "truncated": False, "headers": {}, "size": 0, "marker": None, "role": rule.as_, "method": rule.method, "path": rule.path}

    def fire(_):
        try:
            gate.wait(timeout=15)
        except threading.BrokenBarrierError:
            return dict(blank), 0.0
        start = time.monotonic()
        try:
            answer = req.exchange(rule.as_, rule.method, rule.path, rule.json, race=True)
        except Refused:
            answer = dict(blank, status=401) if rule.as_ != "signed_out" else dict(blank)  # a session the app turned away mid-burst
        except Exception:
            answer = dict(blank)
        return answer, (time.monotonic() - start) * 1000

    with ThreadPoolExecutor(max_workers=n) as pool:
        got = list(pool.map(fire, range(n)))
    return got


# -- the run -----------------------------------------------------------------------------------------------------------------------

def run_rules(repo: Path, env: Mapping[str, str], url: str | None, names: list[str] | None = None, *, session: str | None = None,
              resolve: Callable[[str], list[str]] = default_resolve, client_factory=None, allow_remote: bool = False) -> RaceRun:
    """Every chosen rule, one at a time. Raises Refused (nothing sent) for a bad rule file, an unknown name, an address that is not this machine."""
    rules, problems = load_rules(repo, names)
    if problems:
        raise Refused(" ".join(problems))
    for n in names or []:
        if not any(r.name == n for r in rules):
            raise Refused(f"No rule is named {_clean(n)}. Rules in {RULES}: " + (", ".join(r.name for r in load_rules(repo)[0]) or "none") + ".")
    if allow_remote and url:  # a race sends bursts at once; against a staging host that is not available yet (the pinned client is, the burst limit is not)
        from prism_scanner.local_target import target_problem

        why = target_problem(url, True)
        if why:
            raise Refused(why)
    config = load(repo, env, url, session=session or f"race-{randomness.token_hex(4)}", resolve=resolve)
    if config.remote is not None:
        raise Refused("NOT CHECKED: a race against a remote staging host is not available in staging mode yet: it does not go through the pinned client with a burst limit. Nothing was sent.")
    done = RaceRun(secrets=list(config.secrets), notes=list(config.notes))
    if not rules:
        return done
    if not config.writes:
        for r in rules:
            done.results.append(_not_checked(r, f"Not checked: writes off. A race sends writes to your app, so only you can turn it on, for a test copy of it: "
                                                f"add {SWITCH}=yes to .prism/local.env (your own untracked file) or set it in your shell. Nothing was sent."))
        return done
    release = _acquire(repo)
    try:
        from prism_scanner import crowd_session

        req = Requester(repo, config, client_factory=client_factory or crowd_session.open_client)
        for r in rules:
            result = run_rule(req, r)
            if result.verdict == "proven":
                why = save_proof(repo, r, result)
                done.notes.append(f"{r.name}: " + (f"the proof is kept in {PROOFS}/{r.name}.json; prism lock makes it a test in security-tests/." if why is None else why))
            done.results.append(result)
            done.requests += int(result.evidence.get("requests", 0))
        done.secrets = req.secrets
    finally:
        release()
    return done
