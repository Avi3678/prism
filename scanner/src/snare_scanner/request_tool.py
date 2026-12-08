"""The safe request tool (early): one HTTP request to the person's OWN app as a chosen role, sent by Snare's code, never by the agent.

The agent names a role (signed_out, A, B, member, admin), a method and a path. Snare signs in as that role with the test accounts from the
person's untracked .snare/local.env, sends the one request, and returns the status, a short list of headers and a size-limited body excerpt
with secrets masked. The agent never sees a cookie, a token or a password. There is no shell and no code execution in this feature.

Hard limits, none of which an argument, a committed file or the app's own answer can widen:
  * loopback only: the host is resolved here and every address must be loopback (a name that resolves anywhere else is refused); a name is
    then connected to by its resolved address, so a second lookup cannot send the request elsewhere;
  * the app's own origin only (the saved SNARE_APP_URL when there is one, and the hosts of snare.scope.toml can only narrow it);
  * no redirect is followed; the answer's own Location is shown, never opened;
  * GET, HEAD and OPTIONS freely; POST, PUT, PATCH and DELETE only when the PERSON turned writes on in their own untracked .snare/local.env
    (or their shell), with the same trust rule as the AI attacker settings (a tracked file, or a .snare that is a link, is ignored);
  * every write body carries a marker value Snare makes, a DELETE may remove only a record this session wrote, and a write cap applies;
  * a request cap per session, a response cap, a body-size cap, and a log of every request in .snare/request-log.jsonl."""
from __future__ import annotations

import ipaddress
import json
import os
import re
import secrets as randomness
import socket
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Callable, Mapping
from urllib.parse import urlparse

import httpx

from snare_scanner import crowd_session, signin, staging
from snare_scanner.attacker import _not_yours
from snare_scanner.engines.common import scrub
from snare_scanner.exploit_files import path_problem
from snare_scanner.lanes import registry
from snare_scanner.lanes.scope import FILE as SCOPE_FILE
from snare_scanner.lanes.scope import read_scope
from snare_scanner.lanes.shape import hide, origin
from snare_scanner.local_settings import ENV_FILE, KEYS, SHELL_ONLY, read_env_file, read_settings

ROLES = {"signed_out": None, "A": "A", "B": "B", "member": "MEMBER", "admin": "ADMIN"}
READS = ("GET", "HEAD", "OPTIONS")
WRITES = ("POST", "PUT", "PATCH", "DELETE")
SWITCH, READ_CAP_KEY, WRITE_CAP_KEY = "SNARE_REQUEST_WRITES", "SNARE_REQUEST_CAP", "SNARE_WRITE_CAP"
READ_CAP, READ_CAP_MAX = 100, 500
WRITE_CAP, WRITE_CAP_MAX = 5, 25
MAX_RESPONSE, EXCERPT, MAX_BODY, MAX_LOG = 200_000, 2_000, 4_096, 5_000_000
LOG = ".snare/request-log.jsonl"
SESSION = re.compile(r"[A-Za-z0-9._-]{1,64}")
PLACEHOLDER = "{marker}"
EXTRA_HEADER = re.compile(r"authorization|x-api-key|x-snare-traps-token")  # Snare's own trap check only; never offered to the CLI or MCP
MARKER = re.compile(r"snare-marker-[0-9a-f]{8}")
SHOWN_HEADERS = ("content-type", "content-length", "location", "allow", "cache-control", "www-authenticate", "retry-after",
                 "access-control-allow-origin", "access-control-allow-methods", "x-ratelimit-limit", "x-ratelimit-remaining", "etag")
TEXTY = re.compile(r"text/|json|xml|javascript|html|x-www-form-urlencoded", re.I)
# JSON "password": "..." style fields and key=value pairs are masked in a body excerpt on top of scrub()'s token shapes.
FIELD = re.compile(r'(?i)("?[\w-]{0,30}(?:pass(?:word|wd)?|secret|token|api[_-]?key|apikey|credential|private[_-]?key|session|cookie|authorization|csrf)[\w-]{0,30}"?\s{0,3}[:=]\s{0,3})'
                   r'("(?:[^"\\]|\\.){0,500}"|[^\s,;&}\]]{1,500})')
BEARER = re.compile(r"(?i)\b(bearer|basic)\s+[A-Za-z0-9._~+/=-]{8,}")
TRUE = ("yes", "on", "true", "1")


class Refused(Exception):
    """Nothing was sent, with the plain reason."""


class SessionExpired(Refused):
    """The saved session (snare signin) no longer works: the answer was the app's sign-in request and the page the person landed on says the same.
    The request was sent, but nothing can be concluded from it: it is NOT CHECKED."""


@dataclass
class Config:
    url: str
    base: str  # the origin requests are sent to (the resolved address for a name that is not localhost)
    host_header: str | None
    accounts: dict
    headers: dict
    writes: bool
    read_cap: int
    write_cap: int
    secrets: list[str]
    session: str
    scope: object = None
    remote: object = None  # staging.Remote for a consented remote staging host, else None (this machine)
    client_factory: Callable[[], httpx.Client] | None = None  # the pinned client of a remote host
    race_concurrency: int | None = None  # at most this many at once in any race check (5 remotely)
    writes_note: str | None = None
    accounts_orig: dict = field(default_factory=dict)  # the same accounts with the sign-in address as the person wrote it (for Snare's own replay)
    notes: list[str] = field(default_factory=list)


def masked(text: str, secrets: list[str], limit: int = EXCERPT) -> str:
    """Secret-looking text hidden: every value Snare knows, key=value and JSON fields, bearer tokens and token shapes."""
    text = hide(text[: limit * 4], secrets)  # only what can be shown is looked at: a long answer cannot make the masking slow
    text = FIELD.sub(lambda m: f"{m.group(1)}****", text)
    text = BEARER.sub(lambda m: f"{m.group(1)} ****", text)
    return scrub(text, limit)


def default_resolve(host: str) -> list[str]:
    return sorted({info[4][0].split("%", 1)[0] for info in socket.getaddrinfo(host, None, type=socket.SOCK_STREAM)})


def _loopback(address: str) -> bool:
    try:
        ip = ipaddress.ip_address(address)
    except ValueError:
        return False
    if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped is not None:
        ip = ip.ipv4_mapped
    return ip.is_loopback


def pin(url: str, resolve: Callable[[str], list[str]]) -> tuple[str, str | None]:
    """(the origin to send to, the Host header or None). Refuses unless every address the host has is loopback."""
    try:
        parts = urlparse(url)
        host = (parts.hostname or "").lower().rstrip(".")
        port = parts.port or {"http": 80, "https": 443}.get(parts.scheme, 0)
    except ValueError:
        raise Refused("That is not a web address Snare can use. Use one like http://localhost:3000.") from None
    if parts.scheme not in ("http", "https") or not host or not port:
        raise Refused("That is not a web address Snare can use. Use one like http://localhost:3000.")
    if parts.username or parts.password:
        raise Refused("Leave the user name and password out of the address. Snare signs in with the test accounts you set.")
    try:
        ipaddress.ip_address(host)
        literal = True
    except ValueError:
        literal = False
    if literal:
        if not _loopback(host):
            raise Refused(f"{host} is not a loopback address. Snare's request tool sends only to your own machine (127.0.0.1, ::1 or localhost).")
        return f"{parts.scheme}://{parts.netloc.rsplit('@', 1)[-1]}", None
    try:
        found = resolve(host)
    except OSError:
        found = []
    if not found:
        raise Refused(f"{host} did not resolve to any address, so Snare did not send it anything.")
    elsewhere = [a for a in found if not _loopback(a)]
    if elsewhere:
        raise Refused(f"{host} resolves to {elsewhere[0]}, which is not a loopback address, so Snare did not send it anything. "
                      "The request tool sends only to your own machine. A remote staging copy is reached only by a command you type with --allow-remote, after snare staging allow.")
    if host == "localhost":
        return f"{parts.scheme}://{parts.netloc}", None
    chosen = next((a for a in found if ":" not in a), found[0])
    shown = f"[{chosen}]" if ":" in chosen else chosen
    return f"{parts.scheme}://{shown}:{port}", f"{host}:{port}"


def _saved_app_url(repo: Path, env: Mapping[str, str], trusted: bool) -> str | None:
    if env.get("SNARE_APP_URL"):
        return env["SNARE_APP_URL"]
    if not trusted:
        return None
    from snare_scanner.pr import read_small

    text = read_small(repo / ENV_FILE, 16_000) or ""
    for line in text.splitlines():
        m = re.fullmatch(r"\s*(?:export\s+)?SNARE_APP_URL\s*=\s*(.*?)\s*", line)
        if m:
            return m.group(1).strip("'\"") or None
    return None


def _cap(text: str | None, default: int, top: int) -> int:
    try:
        value = int(str(text).strip()) if text else default
    except ValueError:
        return default
    return value if 1 <= value <= top else default


def _local_name(host: str) -> bool:
    if host == "localhost" or host.endswith(".localhost"):
        return True
    try:
        return ipaddress.ip_address(host.strip("[]")).is_loopback
    except ValueError:
        return False


def load(repo: Path, env: Mapping[str, str], url: str | None, *, session: str | None = None,
         resolve: Callable[[str], list[str]] = default_resolve, allow_remote: bool = False) -> Config:
    """The settings for one request, or Refused. Writes are on only when the person's own untracked file or shell says so."""
    if session is not None and not SESSION.fullmatch(session):
        raise Refused("session must be 1 to 64 letters, digits, dots, dashes or underscores.")
    why = _not_yours(repo) if (repo / ENV_FILE).exists() or (repo / ENV_FILE).is_symlink() else None
    file_values, notes = ({}, []) if why else read_env_file(repo)
    if why:
        notes = [f"{ENV_FILE} was ignored: {why}. Only your own untracked file, or a variable you set in your shell, counts."]
    shell = {k: env[k] for k in (*KEYS, *SHELL_ONLY) if env.get(k)}
    values = {**file_values, **shell}
    saved = _saved_app_url(repo, env, not why)
    url = url or saved
    if not url:
        raise Refused("There is no app address. Set SNARE_APP_URL (snare init --url) or pass the address of your running app, like http://localhost:3000.")
    if saved and origin(saved) != origin(url):
        raise Refused(f"This request tool sends only to your app's own address, {origin(saved)}, not {origin(url)}.")
    scope, problems = read_scope(repo, registry.names())
    if problems:
        raise Refused(problems[0])
    if scope.hosts and origin(url) not in scope.hosts:
        raise Refused(f"{origin(url)} is not in hosts in {SCOPE_FILE}, so Snare did not send it anything.")
    remote, base, host_header = None, None, None
    try:
        host = (urlparse(url).hostname or "").lower().rstrip(".")
    except ValueError:
        host = ""
    if host and not _local_name(host) and allow_remote:  # ONLY an explicit allow_remote=True: a consent and an address are never enough by themselves
        consent, why = staging.read_consent(repo)
        try:
            remote = staging.remote_pin(url, resolve, consent, why)
        except staging.Problem as e:
            raise Refused(str(e)) from None
        base = f"https://{remote.host}"
    if remote is None:
        base, host_header = pin(url, resolve)
    settings, said = read_settings(values, url, repo)
    bad = [p for p in said if "SNARE_SIGN_IN" in p or "SNARE_HEADER" in p]
    if bad:
        raise Refused(bad[0])
    accounts, orig = {}, {}
    for label, account in settings.accounts.items():
        if scope.accounts is not None and label not in scope.accounts:
            continue
        place = urlparse(account["sign_in_url"])
        if origin(account["sign_in_url"]) != origin(url):
            raise Refused("SNARE_SIGN_IN_URL must be on the same address as the app. Snare never sends your test accounts anywhere else.")
        orig[label] = account
        accounts[label] = {**account, "sign_in_url": base + (place.path or "/") + (f"?{place.query}" if place.query else "")}
        if account.get("api"):
            if origin(account["api"]["url"]) != origin(url):
                raise Refused("SNARE_SIGN_IN_API must be on the same address as the app. Snare never sends your test accounts anywhere else.")
            api_at = urlparse(account["api"]["url"])
            accounts[label]["api"] = {**account["api"], "url": base + (api_at.path or "/") + (f"?{api_at.query}" if api_at.query else "")}
    day = time.strftime("%Y%m%d")
    switch = values.get(SWITCH, "").strip().lower() in TRUE
    config = Config(url=url, base=base, host_header=host_header, accounts=accounts, headers=dict(settings.headers),
                  writes=switch and (remote is None or remote.consent.writes), read_cap=_cap(values.get(READ_CAP_KEY), READ_CAP, READ_CAP_MAX),
                  write_cap=_cap(values.get(WRITE_CAP_KEY), WRITE_CAP, WRITE_CAP_MAX), secrets=settings.secrets(),
                  session=session or f"cli-{day}", scope=scope, accounts_orig=orig, notes=list(notes))
    if remote is not None:
        config.remote = remote
        config.client_factory = lambda: staging.pinned_client(remote.host, remote.ip)
        config.race_concurrency = staging.REMOTE_RACE_CONCURRENCY
        if switch and not remote.consent.writes:
            config.writes_note = (f"{SWITCH}=yes is set, but the staging consent for {remote.host} has writes = false. A remote write needs BOTH: you edit "
                                  f"writes = true in {staging.FILE} yourself, and set {SWITCH}=yes.")
        config.notes.append(f"Remote staging copy {remote.host} (consent until {remote.consent.expires_at.isoformat()}), pinned to {remote.ip}. Every request is logged in {staging.LOG}.")
        staging.clamp(config)
    return config


class Requester:
    """One session's requests. Every request goes through exchange(), which holds every rule."""

    def __init__(self, repo: Path, config: Config, *, client_factory: Callable[[], httpx.Client] | None = None):
        self.repo, self.config = repo, config
        self.cookies: dict[str, crowd_session.Session] = {}
        self.secrets = list(config.secrets)
        inner = client_factory or config.client_factory or crowd_session.open_client
        self.client_factory = inner
        if config.remote is not None:  # one place logs every remote request, the sign-in included; a request that cannot be logged is not sent
            inner = config.client_factory  # ALWAYS the pinned client: a factory passed in (a race, a test, a lane) is ignored for a remote host
            try:
                staging.check_log(repo)
                inner().close()  # builds the pinned client once now: PinFailed here means the pin is not in effect, and nothing has been sent
            except staging.NotSent as e:
                raise Refused(f"{e}") from None
            except (staging.Problem, OSError) as e:
                raise Refused(f"Snare cannot keep the staging log ({e}), so it sent nothing.") from None
            self.client_factory = lambda: staging.logging_client(repo, inner(), config.session, lambda t: masked(t, self.secrets, 300))
        self.owned_paths: set[str] = set()  # a record's address Snare's own code learned from the answer to a write it sent (the route matrix)

    # -- the log: also the session's counters ---------------------------------------------------------------------------------------

    def _log_file(self) -> Path:
        folder = self.repo / ".snare"
        if folder.is_symlink() or (folder.exists() and not folder.is_dir()):
            raise Refused(".snare is a link or not a folder, so Snare cannot keep its request log and sent nothing.")
        return folder / "request-log.jsonl"

    def _entries(self) -> list[dict]:
        path = self._log_file()
        if path.is_symlink():
            raise Refused(f"{LOG} is a link, so Snare sent nothing. Move it away.")
        if not path.exists():
            return []
        if path.stat().st_size > MAX_LOG:
            raise Refused(f"{LOG} is larger than {MAX_LOG // 1_000_000} MB, so Snare sent nothing. Move it away to start a new log.")
        out = []
        for line in path.read_text(encoding="utf-8", errors="replace").splitlines():
            try:
                row = json.loads(line)
            except ValueError:
                continue
            if isinstance(row, dict):
                out.append(row)
        return out

    def _append(self, entry: dict) -> None:
        path = self._log_file()
        path.parent.mkdir(exist_ok=True)
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_APPEND | getattr(os, "O_NOFOLLOW", 0), 0o600)
        with os.fdopen(fd, "a", encoding="utf-8") as fh:
            fh.write(json.dumps(entry, ensure_ascii=True) + "\n")

    def counts(self) -> tuple[int, int]:
        mine = [e for e in self._entries() if e.get("session") == self.config.session and e.get("sent")]
        return sum(int(e.get("n", 1)) for e in mine), sum(1 for e in mine if e.get("write"))

    def written_markers(self) -> set[str]:
        return {e["marker"] for e in self._entries() if e.get("session") == self.config.session and e.get("write") and e.get("sent")
                and e.get("status") and isinstance(e.get("marker"), str)}

    def own(self, path: str) -> None:
        """Says that this path is a record Snare made itself, so a DELETE of it may be sent. Only Snare's own code calls this, after a write whose
        answer named the record: the request tool's callers (the agent, the command line) have no way to."""
        self.owned_paths.add(path)

    # -- who sends ---------------------------------------------------------------------------------------------------------------

    def _session(self, role: str) -> crowd_session.Session | None:
        label = ROLES[role]
        if label is None:
            return None
        if label not in self.cookies:
            account = self.config.accounts.get(label)
            if account is None:
                raise Refused(f"The role {role} is not set up. Set SNARE_{label}_USERNAME and SNARE_{label}_PASSWORD (at least 8 characters) in "
                              f"{ENV_FILE}, which you edit yourself. Snare never takes a password from the chat.")
            session, problem = crowd_session.sign_in(label, account, self.config.base, self._headers(), self.client_factory)
            if session is None and problem and account.get("session") and "no longer works" in problem:
                raise SessionExpired(problem)
            if session is None:
                raise Refused(hide(problem or crowd_session.NO_FORM.format(who=f"account {label}"), self.secrets))
            self.cookies[label] = session
            self._append({"t": time.strftime("%Y-%m-%dT%H:%M:%S"), "session": self.config.session, "role": role, "signin": True, "sent": False})
            self.secrets.extend(v for v in session.secret_values() if len(v) >= 4 and v not in self.secrets)  # the token is hidden from now on
        return self.cookies[label]

    def _headers(self) -> dict:
        out = dict(self.config.headers)
        if self.config.host_header:
            out["Host"] = self.config.host_header
        return out

    # -- the checks ------------------------------------------------------------------------------------------------------------

    def _check(self, role: str, method: str, path: str, body, marker: str | None, plain: bool = False) -> tuple[bytes | None, str | None]:
        """(the body to send, the marker it carries) after every rule, or Refused. `plain` is for Snare's race runner only: a write body the
        PERSON stated in a rule file is sent exactly as written (no marker is put in it, because identical requests are the point), still only
        when writes are on, still a JSON object of at most MAX_BODY bytes, and never a DELETE."""
        if role not in ROLES:
            raise Refused(f"role must be one of {', '.join(ROLES)}.")
        method = method.upper() if isinstance(method, str) else ""
        if method not in READS and method not in WRITES:
            raise Refused(f"method must be one of {', '.join((*READS, *WRITES))}.")
        problem = path_problem(path.replace(PLACEHOLDER, "x") if isinstance(path, str) else path)
        if problem:
            raise Refused(f"path {problem}.")
        if method in READS:
            if body is not None:
                raise Refused(f"{method} sends no body.")
            if PLACEHOLDER in path:  # only Snare's own read-back of a marked record, with the marker it made
                if marker is None or not MARKER.fullmatch(marker):
                    raise Refused(f"{PLACEHOLDER} in a path needs a marker value Snare made, like snare-marker-1a2b3c4d.")
                return None, marker
            return None, None
        if not self.config.writes and self.config.writes_note:
            raise Refused(self.config.writes_note + " Nothing was sent.")
        if not self.config.writes:
            raise Refused(f"Writes are off. A write changes data in your app, so only you can turn it on: add {SWITCH}=yes to {ENV_FILE} "
                          "(your own untracked file) or set it in your shell, for a test copy of your app. Nothing was sent.")
        if marker is not None and not MARKER.fullmatch(marker):
            raise Refused("marker must be a value Snare made, like snare-marker-1a2b3c4d.")
        made = marker or f"snare-marker-{randomness.token_hex(4)}"
        if plain:
            if method == "DELETE":
                raise Refused("A race sends no DELETE.")
            if body is not None and not isinstance(body, (dict, list)):
                raise Refused(f"A {method} body must be a JSON object.")
            data = None if body is None else json.dumps(body, separators=(",", ":"), ensure_ascii=True).encode()
            if data is not None and len(data) > MAX_BODY:
                raise Refused(f"The body is larger than {MAX_BODY} bytes.")
            return data, made
        if method == "DELETE":
            if path not in self.owned_paths and (marker is None or PLACEHOLDER not in path or marker not in self.written_markers()):
                raise Refused("A DELETE may remove only a record this session wrote: pass the marker of an earlier write and put {marker} in the path. "
                              "Snare never deletes a record it did not create.")
            if body is not None:
                raise Refused("A DELETE sends no body.")
            return None, made
        if not isinstance(body, (dict, list)):
            raise Refused(f"A {method} needs a JSON body (an object) that holds {PLACEHOLDER} in at least one text value, so the record it makes is recognisable.")
        count = [0]

        def put(node, depth=0):
            if depth > 8:
                raise Refused("The body is nested too deeply.")
            if isinstance(node, str):
                if PLACEHOLDER in node:
                    count[0] += 1
                return node.replace(PLACEHOLDER, made)
            if isinstance(node, dict):
                return {k: put(v, depth + 1) for k, v in node.items()}
            if isinstance(node, list):
                return [put(v, depth + 1) for v in node]
            return node

        filled = put(body)
        if count[0] < 1:
            raise Refused(f"Every write body must hold {PLACEHOLDER} in a text value: Snare puts its own marker there so the record is recognisable.")
        data = json.dumps(filled, separators=(",", ":"), ensure_ascii=True).encode()
        if len(data) > MAX_BODY:
            raise Refused(f"The body is larger than {MAX_BODY} bytes.")
        return data, made

    # -- the one way a request leaves --------------------------------------------------------------------------------------------

    def exchange(self, role: str, method: str, path: str, body=None, marker: str | None = None, *, race: bool = False, extra_headers: dict | None = None) -> dict:
        """Sends one request and returns the raw answer for Snare's own code: {status, text, truncated, headers, size, marker, role,
        method, path}. Nothing here is shown to the agent: send() masks it. `race` is for the race runner only (race.py): it sends the stated
        body as written, and the runner has already reserved the whole burst against the caps (checking the log again inside a burst of
        threads would let every thread see the same count). Every other rule, the loopback pin, the writes switch and the log, still applies."""
        extra = {}
        for k, v in (extra_headers or {}).items():
            if not isinstance(k, str) or not EXTRA_HEADER.fullmatch(k) or not isinstance(v, str) or len(v) > 512 or any(c in v for c in "\r\n\0"):
                raise Refused("Snare's trap check may add only an authorization, x-api-key or x-snare-traps-token header (lower-case) with a short one-line value.")
            extra[k] = v
            if len(v) >= 4 and v not in self.secrets:
                self.secrets.append(v)  # masked in the log from now on
        data, made = self._check(role, method, path, body, marker, plain=race)
        method = method.upper()
        write = method in WRITES
        path = path.replace(PLACEHOLDER, made) if made and PLACEHOLDER in path else path
        sent, wrote = self.counts() if not race else (0, 0)
        if not write and sent - wrote >= self.config.read_cap:
            raise Refused(f"This session has used all {self.config.read_cap} read requests it may send ({READ_CAP_KEY} in {ENV_FILE} sets the limit, up to {READ_CAP_MAX}).")
        if write and wrote >= self.config.write_cap:
            raise Refused(f"This session has used all {self.config.write_cap} writes it may send ({WRITE_CAP_KEY} in {ENV_FILE} sets the limit, up to {WRITE_CAP_MAX}).")
        session = self._session(role)
        headers = self._headers()
        if data is not None:
            headers["Content-Type"] = "application/json"
        if session is not None:
            headers.update(session.request_headers())
        for k in [h for h in headers if h.lower() in extra]:
            del headers[k]  # a configured header of the same name is replaced, never duplicated
        headers.update(extra)
        entry = {"t": time.strftime("%Y-%m-%dT%H:%M:%S"), "session": self.config.session, "role": role, "method": method,
                 "path": masked(path, self.secrets, 300), "write": write, "sent": True, "status": 0}
        if write:
            entry["marker"] = made
            entry["wrote"] = masked(data.decode() if data else "(no body)", self.secrets, 500)
        answer = {"status": 0, "text": "", "truncated": False, "headers": {}, "size": 0, "marker": made, "role": role, "method": method, "path": path}
        try:
            with self.client_factory() as client:  # a fresh client each time: no cookie the app sets is ever carried to another request
                with client.stream(method, self.config.base + path, headers=headers, content=data, follow_redirects=False) as r:
                    content, truncated = b"", False
                    for chunk in r.iter_bytes():
                        content += chunk
                        if len(content) > MAX_RESPONSE:
                            content, truncated = content[:MAX_RESPONSE], True
                            break
                    answer.update(status=r.status_code, truncated=truncated, size=len(content), headers=dict(r.headers),
                                  text=content.decode(r.encoding or "utf-8", errors="replace") if TEXTY.search(r.headers.get("content-type", "text/plain")) else "")
        except staging.NotSent as e:
            answer["not_sent"] = staging.LOG_FAILED if isinstance(e, staging.LogFailed) else staging.PIN_FAILED
            entry["sent"] = False
        except (httpx.HTTPError, httpx.InvalidURL, LookupError):
            pass
        finally:
            entry["status"] = answer["status"]
            self._append(entry)
        self._check_session(role, answer)
        return answer

    def _check_session(self, role: str, answer: dict) -> None:
        """A role signed in by hand (snare signin) whose answer looks like a sign-in request: ask the page the person landed on, with the same
        cookies. If that is a sign-in request too, the session has expired and nothing can be concluded: SessionExpired, never a pass. If the landing
        page works, the answer was a real refusal (a role may be refused a page) and it stands."""
        account = self.config.accounts.get(ROLES[role] or "")
        saved = account.get("session") if account else None
        if not saved or not answer["status"] or not signin.expired(answer["status"], answer["headers"], answer["text"], self.config.base + answer["path"]):
            return
        state = signin.probe(self.config.base, self._headers(), saved["cookies"], saved["landing"], self.client_factory, saved.get("auth"))
        self._append({"t": time.strftime("%Y-%m-%dT%H:%M:%S"), "session": self.config.session, "role": role, "method": "GET", "path": "(session check)",
                      "write": False, "sent": True, "status": 0 if state == "unreachable" else (401 if state == "expired" else 200)})
        if state == "expired":
            raise SessionExpired(signin.EXPIRED.format(role=saved["role"]))

    def send(self, role: str, method: str, path: str, body=None, marker: str | None = None) -> dict:
        """What the agent may see: the status, a few headers and a masked, size-limited body. Never a cookie, token or password."""
        try:
            a = self.exchange(role, method, path, body, marker)
        except SessionExpired as e:
            return {"ok": False, "sent": True, "state": "not_checked", "role": role, "reason": str(e)}
        sent, wrote = self.counts()
        shown = {k: masked(v, self.secrets, 300) for k, v in a["headers"].items() if k.lower() in SHOWN_HEADERS}
        out = {"ok": a["status"] != 0, "sent": True, "role": role, "method": a["method"], "path": a["path"], "status": a["status"],
               "headers": shown, "body": masked(a["text"], self.secrets) if a["text"] else "", "body_bytes": a["size"],
               "body_cut": a["truncated"] or len(a["text"]) > EXCERPT, "requests_used": sent, "writes_used": wrote}
        if a.get("not_sent"):
            out["sent"] = False
            out["reason"] = a["not_sent"]
        elif a["status"] == 0:
            out["reason"] = "Snare got no answer. Is your app running at that address?"
        if a["status"] and 300 <= a["status"] < 400:
            out["note"] = "A redirect. Snare does not follow redirects; the Location above is only shown."
        if a["method"] in WRITES:
            out["marker"] = a["marker"]
            out["note"] = (out.get("note", "") + f" The record carries the marker {a['marker']}. Snare deleted nothing and cannot undo this write: "
                           "remove the record yourself or reset your test data.").strip()
        return out


def refusal(reason: str) -> dict:
    return {"ok": False, "sent": False, "reason": reason}
