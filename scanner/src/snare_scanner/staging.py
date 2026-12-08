"""Staging mode (early): Snare's request tool, route matrix, write proof and locks may be pointed at a REMOTE test copy of your app, never
production, and only with a written, per-host consent that the PERSON typed in their own terminal.

The consent lives OUTSIDE the repository: ~/.config/snare/staging/<sha256 of the repository's real path>.toml (folder 0700, file 0600, never through a
link), so a file written inside the repository, by anyone or anything, cannot grant it. Only `snare staging allow <https://host>` makes it, and only
when it runs in a real terminal and the person types the whole sentence "I own or am authorised to test <host>, and it is not a production system"
themselves (a check against mistakes, not a boundary against a program running as the person with a shell). MCP tools never reach a remote address at all: every tool that takes a url refuses one that is not on this machine. The file names one
exact host (no wildcard), the repository, who granted it, when, and when it ends (at most 30 days).

A remote address is used only when ALL of this holds (every item has a test):
  * a valid consent for exactly that host (outside the repository, not a link, not expired);
  * the caller passed allow_remote=True: only a command the person types (--allow-remote) does; consent plus an address is never enough by itself;
  * https, port 443, no user name or password, a name and not an IP address;
  * the name has a label that says test copy (staging, stage, dev, test, qa, preview, sandbox, uat; whole label, dot or dash separated) and
    no label that says production (prod, production, live);
  * the name resolves ONLY to public addresses (not private, loopback, link-local, metadata 169.254.169.254, IPv6 unique-local, shared 100.64/10,
    or an address that embeds an IPv4 one: NAT64, 6to4, Teredo);
  * the connection goes to the address that was checked, not to a second lookup (DNS rebinding): the HTTP client connects to the pinned IP
    while the TLS name and the Host header stay the host's own, and a probe proves the pin is in effect before anything is sent;
  * no redirect is followed (the one egress, request_tool.Requester.exchange, never follows one), and a remote Requester always uses the pinned
    client, whatever factory a caller passes.

Remote writes need writes = true in the consent file AND SNARE_REQUEST_WRITES=yes from the person. Caps are lower: 100 reads and 10 writes;
race checks refuse a remote target. Locks are not pinned yet (ordinary name lookup; the browser sign-in follows redirects). Every remote request is logged (time, method, path without its query, status; never a body, a header or a cookie)
in .snare/staging-log.jsonl, and a request is not sent when that log cannot be written."""
from __future__ import annotations

import datetime as dt
import hashlib
import ipaddress
import json
import os
import re
import socket
import sys
import tomllib
from dataclasses import dataclass
from pathlib import Path
from typing import Callable, TextIO
from urllib.parse import urlparse

import httpcore
import httpx

FILE = "~/.config/snare/staging/<hash of this repository>.toml"  # shown in messages; consent_path() is the real path
LOG = ".snare/staging-log.jsonl"
SENTENCE = "I own or am authorised to test {host}, and it is not a production system"
MAX_DAYS, DEFAULT_DAYS = 30, 7
REMOTE_READ_CAP, REMOTE_WRITE_CAP, REMOTE_RACE_CONCURRENCY = 100, 10, 5
PORT = 443
MAX_FILE, MAX_LOG = 4_096, 5_000_000
STAGING_LABELS = frozenset({"staging", "stage", "dev", "test", "qa", "preview", "sandbox", "uat"})
PRODUCTION_LABELS = frozenset({"prod", "production", "live"})
LOCAL_TLDS = frozenset({"localhost", "local", "internal", "lan", "home", "corp", "arpa", "onion"})
HOST = re.compile(r"(?=.{4,253}\Z)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z][a-z0-9-]{0,61}[a-z0-9]\Z")
DATE = re.compile(r"\d{4}-\d{2}-\d{2}\Z")
NAME_OK = re.compile(r"[^\x00-\x1f\x7f\"\\]{1,80}\Z")
NO_TTY = ("`snare staging allow` needs your own terminal, because you must type the consent sentence yourself. It refuses when its input or output "
          "is not a terminal (a script, a pipe, an agent's tool), and nothing was saved.")
HOW = "Run `snare staging allow https://<host>` in your own terminal."
LOG_FAILED = "not sent: the staging log could not be written"
PIN_FAILED = "not sent: the pinned connection could not be verified"


class Problem(Exception):
    """A plain reason Snare will not use or make something. Nothing was sent."""


class NotSent(httpx.HTTPError):
    """Snare did not send this request, and says why."""


class LogFailed(NotSent):
    """The staging log could not be written, so the request was not sent (a request that cannot be logged is not made)."""


class PinFailed(NotSent):
    """The pinned transport did not take effect, so Snare refuses to send anything."""


@dataclass(frozen=True)
class Consent:
    host: str
    granted_by: str
    granted_at: dt.date
    expires_at: dt.date
    writes: bool

    def days_left(self, today: dt.date) -> int:
        return (self.expires_at - today).days


def _today() -> dt.date:
    return dt.date.today()


# -- the host: a name that says test copy, never an address -------------------------------------------------------------------------

def host_problem(host: str) -> str | None:
    """None when this is a host name that may carry a consent, else the plain reason. No wildcard, no IP address, nothing that looks like production."""
    if not isinstance(host, str) or host != host.lower() or host.endswith(".") or not HOST.match(host):
        return (f"{str(host)[:80]!r} is not an exact host name. Use one host name such as staging.example.com: no wildcard, no address, "
                "no port, no capital letters.")
    labels = host.split(".")
    if labels[-1] in LOCAL_TLDS:
        return f"{host} is a private or local name, not a remote test copy. For an app on this machine use http://localhost:<port>."
    words = set(re.split(r"[.-]", host))
    if words & PRODUCTION_LABELS:
        return f"{host} has a label ({', '.join(sorted(words & PRODUCTION_LABELS))}) that says production. Snare does not test production."
    if not words & STAGING_LABELS:
        return (f"{host} does not look like a test copy. Snare refuses a name without a whole label that is one of "
                f"{', '.join(sorted(STAGING_LABELS))}, like staging.example.com or app-qa.example.com. Point Snare at a staging copy, never production.")
    return None


def address_problem(address: str) -> str | None:
    """None when this IP address is public, else why Snare will not connect to it."""
    try:
        ip = ipaddress.ip_address(address.split("%", 1)[0])
    except ValueError:
        return f"{address!r} is not an IP address"
    if isinstance(ip, ipaddress.IPv6Address):
        if ip.ipv4_mapped is not None:
            return address_problem(str(ip.ipv4_mapped))
        for net in ("64:ff9b::/96", "64:ff9b:1::/48", "2002::/16", "2001::/32", "::/96", "fec0::/10"):
            if ip in ipaddress.ip_network(net):
                return f"{ip} embeds or stands for an IPv4 address (NAT64, 6to4, Teredo or old-style), so Snare will not connect to it"
    if ip.is_loopback:
        return f"{ip} is a loopback address, which is this machine, not a remote host"
    if ip.is_link_local:
        return f"{ip} is a link-local address (cloud metadata lives at 169.254.169.254)"
    if ip.is_multicast or ip.is_unspecified or ip.is_reserved or ip.is_private or not ip.is_global:
        return f"{ip} is not a public address (private, shared, reserved or unique-local)"
    return None


def default_resolve(host: str) -> list[str]:
    return sorted({info[4][0].split("%", 1)[0] for info in socket.getaddrinfo(host, None, type=socket.SOCK_STREAM)})


# -- reading and checking the consent file --------------------------------------------------------------------------------------------

def _date(value) -> dt.date | None:
    if isinstance(value, dt.datetime):
        return None
    if isinstance(value, dt.date):
        return value
    if isinstance(value, str) and DATE.match(value):
        try:
            return dt.date.fromisoformat(value)
        except ValueError:
            return None
    return None


def real_repo(repo: Path) -> str:
    return os.path.realpath(repo)


def consent_path(repo: Path) -> Path:
    """~/.config/snare/staging/<sha256 of the repository's absolute real path>.toml. Nothing but HOME moves it: not the repository, not an argument."""
    digest = hashlib.sha256(real_repo(repo).encode("utf-8")).hexdigest()
    return Path(os.path.expanduser("~")) / ".config" / "snare" / "staging" / f"{digest}.toml"


def _folder_problem(path: Path) -> str | None:
    """Why the consent folders cannot be trusted, or None. ~/.config itself may be a link (dotfile managers); snare and staging may not."""
    for folder in (path.parent.parent, path.parent):
        if folder.is_symlink():
            return f"{folder} is a link, so Snare ignores a consent in it."
        if folder.exists():
            if not folder.is_dir():
                return f"{folder} is not a folder."
            if folder.stat().st_mode & 0o022:
                return f"{folder} can be written by other users, so Snare ignores a consent in it. Run chmod 700 {folder}."
    return None


def read_consent(repo: Path, today: dt.date | None = None) -> tuple[Consent | None, str | None]:
    """(the consent, None) when the file is there and every rule holds today; else (None, the plain reason). A missing file is a reason too.
    A file inside the repository is never read."""
    today = today or _today()
    path = consent_path(repo)
    bad = _folder_problem(path)
    if bad:
        return None, bad
    if path.is_symlink():
        return None, f"{path} is a link, so Snare ignores it."
    if not path.exists():
        return None, f"There is no consent for a remote host in this repository. {HOW}"
    if not path.is_file():
        return None, f"{path} is not a plain file, so Snare ignores it."
    try:
        st = path.stat()
        if st.st_size > MAX_FILE:
            return None, f"{path} is larger than {MAX_FILE} bytes, so Snare ignores it."
        if st.st_mode & 0o077:
            return None, f"{path} can be read or written by other users (it must be mode 0600), so Snare ignores it."
        data = tomllib.loads(path.read_text(encoding="utf-8"))
    except (OSError, UnicodeDecodeError, tomllib.TOMLDecodeError):
        return None, f"{path} could not be read as TOML. Remove it with `snare staging revoke` and make it again with `snare staging allow`."
    host, said, by, writes = data.get("host"), data.get("consent"), data.get("granted_by"), data.get("writes", False)
    if data.get("repo") != real_repo(repo):
        return None, "The consent file is for another repository. Make a new one in this repository with `snare staging allow`."
    if not isinstance(host, str) or host_problem(host):
        return None, f"The host in the consent file is not an exact test-copy host name ({host_problem(host) if isinstance(host, str) else 'it is missing'})."
    if said != SENTENCE.format(host=host):
        return None, f"The consent sentence in the consent file is not exactly: {SENTENCE.format(host=host)}. Snare checks it word for word. Make it again with `snare staging allow`."
    if not (isinstance(by, str) and NAME_OK.match(by)):
        return None, "granted_by in the consent file is missing or not a plain name."
    if not isinstance(writes, bool):
        return None, "writes in the consent file must be true or false."
    granted, expires = _date(data.get("granted_at")), _date(data.get("expires_at"))
    if granted is None or expires is None:
        return None, "granted_at and expires_at in the consent file must be dates like 2026-12-04."
    if granted > today:
        return None, "granted_at in the consent file is in the future."
    if expires < granted or (expires - granted).days > MAX_DAYS:
        return None, f"expires_at in the consent file must be after granted_at and at most {MAX_DAYS} days after it."
    if today > expires:
        return None, f"The consent for {host} ended on {expires.isoformat()}. Make a new one with `snare staging allow https://{host}`, if you still own it or may test it."
    return Consent(host, by, granted, expires, writes), None


def _prepare(repo: Path) -> None:
    from snare_scanner import local_cache

    problem = local_cache.prepare(repo)  # .snare with its own .gitignore holding *; refuses a link
    if problem:
        raise Problem(problem)


def write_consent(repo: Path, host: str, granted_by: str, *, today: dt.date | None = None, days: int = DEFAULT_DAYS, writes: bool = False) -> Consent:
    """Writes the consent outside the repository. ONLY the interactive `allow` command and the tests call this: no tool, flag or MCP argument reaches it."""
    today = today or _today()
    problem = host_problem(host)
    if problem:
        raise Problem(problem)
    if not NAME_OK.match(granted_by or ""):
        raise Problem("The name must be 1 to 80 characters, with no quote, backslash or control character.")
    if not 1 <= days <= MAX_DAYS:
        raise Problem(f"The consent can last 1 to {MAX_DAYS} days.")
    target = consent_path(repo)
    try:
        for folder in (target.parent.parent, target.parent):
            if folder.is_symlink():
                raise Problem(f"{folder} is a link, so Snare will not write a consent in it.")
            folder.mkdir(mode=0o700, exist_ok=True, parents=True)
            os.chmod(folder, 0o700)
    except OSError as e:
        raise Problem(f"Snare could not make {target.parent} ({e.strerror or 'unknown error'}).") from None
    if target.is_symlink() or (target.exists() and not target.is_file()):
        raise Problem(f"{target} is a link or not a plain file, so Snare will not write it. Move it away.")
    expires = today + dt.timedelta(days=days)
    text = (f'# Written by `snare staging allow`. Delete it, or run `snare staging revoke`, to end the consent.\n'
            f'repo = {json.dumps(real_repo(repo))}\nhost = "{host}"\nconsent = "{SENTENCE.format(host=host)}"\ngranted_by = "{granted_by}"\n'
            f'granted_at = "{today.isoformat()}"\nexpires_at = "{expires.isoformat()}"\nwrites = {"true" if writes else "false"}\n')
    tmp = target.with_name(f".staging.{os.getpid()}.tmp")
    try:
        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0), 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            fh.write(text)
        os.replace(tmp, target)
        os.chmod(target, 0o600)
    except OSError as e:
        try:
            os.unlink(tmp)
        except OSError:
            pass
        raise Problem(f"Snare could not write {target} ({e.strerror or 'unknown error'}).") from None
    return Consent(host, granted_by, today, expires, writes)


# -- which address, and may a remote request go to it ---------------------------------------------------------------------------------

def split(url: str) -> tuple[str, int]:
    """(host, port) of an https address, or Problem. A name only: no IP address, no user name or password, port 443."""
    try:
        parts = urlparse(url)
        host, port = (parts.hostname or "").lower().rstrip("."), parts.port or PORT
    except ValueError:
        raise Problem("That is not a web address Snare can use. Use one like https://staging.example.com.") from None
    if parts.scheme != "https":
        raise Problem(f"A remote test copy must be reached over https, not {parts.scheme or 'nothing'}. Snare did not send anything.")
    if parts.username or parts.password:
        raise Problem("Leave the user name and password out of the address. Snare signs in with the test accounts you set.")
    if port != PORT:
        raise Problem(f"A remote test copy is reached on port {PORT} only, not {port}. Snare did not send anything.")
    return host, port


@dataclass(frozen=True)
class Remote:
    """A remote target that passed every check: connect to ip, say host."""
    host: str
    ip: str
    consent: Consent


def remote_pin(url: str, resolve: Callable[[str], list[str]], consent: Consent | None, problem: str | None) -> Remote:
    """Every rule for a remote address, or Problem. The caller has already checked --allow-remote or an explicit address."""
    host, _ = split(url)
    if consent is None:
        raise Problem(f"{host} is not on this machine and there is no valid consent to test it. {problem or HOW}")
    if host != consent.host:
        raise Problem(f"The consent in {FILE} is for {consent.host}, not {host}. Snare did not send anything. One consent covers one exact host.")
    bad = host_problem(host)
    if bad:
        raise Problem(bad)
    try:
        found = resolve(host)
    except OSError:
        found = []
    if not found:
        raise Problem(f"{host} did not resolve to any address, so Snare did not send it anything.")
    for address in found:
        why = address_problem(address)
        if why:
            raise Problem(f"{host} resolves to {address}: {why}. A staging host must resolve only to public addresses, so Snare did not send it anything.")
    chosen = next((a for a in found if ":" not in a), found[0])
    return Remote(host, chosen, consent)


class PinnedBackend(httpcore.SyncBackend):
    """Connects to the address that was checked, whatever the name resolves to now: a second lookup cannot send the request elsewhere. The URL keeps the
    real host name, so the TLS name check and the Host header are the host's own. The address is checked again at connect time."""

    def __init__(self, host: str, ip: str, ip_ok: Callable[[str], bool] | None = None):
        super().__init__()
        self.host, self.ip, self.ip_ok = host, ip, ip_ok
        self.refused = 0  # connections to any other name that this backend turned away: the probe in pinned_client() counts on it

    def connect_tcp(self, host, port, timeout=None, local_address=None, socket_options=None):
        if host.lower().rstrip(".") != self.host:
            self.refused += 1
            raise httpcore.ConnectError(f"Snare connects to {self.host} only.")
        if not (self.ip_ok(self.ip) if self.ip_ok else address_problem(self.ip) is None):
            raise httpcore.ConnectError("The pinned address is not a public address.")
        return super().connect_tcp(self.ip, port, timeout=timeout, local_address=local_address, socket_options=socket_options)


PROBE = "https://127.0.0.1:1/snare-pin-probe"


def pinned_client(remote_host: str, ip: str, *, ip_ok: Callable[[str], bool] | None = None) -> httpx.Client:
    """The one HTTP client of a remote session: no proxy from the environment, no redirect, pinned to the checked address. ip_ok is for tests only.

    httpx has no public way to give its transport a network backend, so the pool is replaced through a private attribute. That is checked, not
    trusted: before the client is returned, a probe asks it for another address (a loopback one, so nothing leaves this machine even if the pin
    were ignored). A working pin turns that away without connecting and counts it; if the count is not 1, PinFailed is raised and nothing is sent."""
    backend = PinnedBackend(remote_host, ip, ip_ok)
    transport = httpx.HTTPTransport(trust_env=False)
    transport._pool = httpcore.ConnectionPool(ssl_context=httpx.create_ssl_context(verify=True, trust_env=False), network_backend=backend,
                                              max_connections=5, max_keepalive_connections=0)
    client = httpx.Client(transport=transport, trust_env=False, timeout=10, follow_redirects=False)
    try:
        client.get(PROBE)
    except httpx.HTTPError:
        pass
    if backend.refused != 1:
        client.close()
        raise PinFailed(f"{PIN_FAILED} (the HTTP library did not use Snare's pinned connection). Nothing was sent.")
    return client


# -- the log -------------------------------------------------------------------------------------------------------------------------

def _log_path(repo: Path) -> Path:
    folder = repo / ".snare"
    if folder.is_symlink() or (folder.exists() and not folder.is_dir()):
        raise Problem(".snare is a link or not a folder, so Snare cannot keep the staging log and sent nothing.")
    path = folder / "staging-log.jsonl"
    if path.is_symlink():
        raise Problem(f"{LOG} is a link, so Snare sent nothing. Move it away.")
    if path.exists() and path.stat().st_size > MAX_LOG:
        raise Problem(f"{LOG} is larger than {MAX_LOG // 1_000_000} MB, so Snare sent nothing. Move it away to start a new log.")
    return path


def check_log(repo: Path) -> None:
    """Problem when a remote request could not be logged. Called before a remote session starts."""
    path = _log_path(repo)
    _prepare(repo)
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_APPEND | getattr(os, "O_NOFOLLOW", 0), 0o600)
    os.close(fd)


def append_log(repo: Path, entry: dict) -> None:
    path = _log_path(repo)
    path.parent.mkdir(exist_ok=True)
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_APPEND | getattr(os, "O_NOFOLLOW", 0), 0o600)
    with os.fdopen(fd, "a", encoding="utf-8") as fh:
        fh.write(json.dumps(entry, ensure_ascii=True) + "\n")


def logging_client(repo: Path, client: httpx.Client, session: str, hide: Callable[[str], str], now: Callable[[], str] | None = None) -> httpx.Client:
    """Adds the staging log to a client: a line when a request is about to leave (before it does, so a log that cannot be written stops it) and a
    line with the status when the answer comes. Method, path WITHOUT its query, status and time only; never a body, header or cookie. hide() masks
    anything secret-looking in the path."""
    stamp = now or (lambda: dt.datetime.now().strftime("%Y-%m-%dT%H:%M:%S"))

    def shown(request: httpx.Request) -> str:
        return hide(request.url.path)[:300]

    def going(request: httpx.Request) -> None:
        try:
            append_log(repo, {"t": stamp(), "session": session, "event": "request", "method": request.method, "host": request.url.host, "path": shown(request)})
        except (Problem, OSError) as e:
            raise LogFailed(f"The staging log could not be written, so nothing was sent ({e}).") from None

    def came(response: httpx.Response) -> None:
        try:
            append_log(repo, {"t": stamp(), "session": session, "event": "response", "method": response.request.method, "host": response.request.url.host,
                              "path": shown(response.request), "status": response.status_code})
        except (Problem, OSError):
            pass

    client.event_hooks = {"request": [going], "response": [came]}
    return client


def clamp(config) -> None:
    """Lowers a remote configuration's caps to the remote ceilings (the matrix's own defaults are higher). No effect on a local one."""
    if getattr(config, "remote", False):
        config.read_cap = min(config.read_cap, REMOTE_READ_CAP)
        config.write_cap = min(config.write_cap, REMOTE_WRITE_CAP)


# -- the person's commands: snare staging allow | status | revoke ---------------------------------------------------------------------------

def add_parser(sub) -> None:
    p = sub.add_parser("staging", help="Allow Snare to test a REMOTE staging copy of your app, with a written consent that expires (early). Never production.")
    verbs = p.add_subparsers(dest="verb", required=True)
    allow = verbs.add_parser("allow", help="In your own terminal: type the consent sentence for one https staging host. Needs a terminal.")
    allow.add_argument("url", help="The https address of your staging copy, like https://staging.example.com")
    allow.add_argument("--days", type=int, default=DEFAULT_DAYS, help=f"How long the consent lasts, 1 to {MAX_DAYS} days (default {DEFAULT_DAYS}).")
    verbs.add_parser("status", help="Show the consent, when it ends, and whether writes are on.")
    verbs.add_parser("revoke", help="Delete the consent now.")
    for v in verbs.choices.values():
        v.add_argument("--dir", default=".", help="The repository that holds .snare (default: this folder).")


def allow(repo: Path, url: str, *, days: int, out: TextIO, err: TextIO, is_tty: Callable[[], bool] | None = None, ask: Callable[[str], str] | None = None,
          today: dt.date | None = None, env=None) -> int:
    """0 saved, 2 refused. Refuses without a terminal, and in CI; the sentence and the name are typed by the person, never taken from an argument."""
    tty = is_tty or (lambda: sys.stdin.isatty() and sys.stdout.isatty())
    if not tty():
        print(NO_TTY, file=err)
        return 2
    if (os.environ if env is None else env).get("CI"):
        print("`snare staging allow` does not run in CI (the CI variable is set): a consent is made by a person at their own terminal. Nothing was saved.", file=err)
        return 2
    try:
        host, _ = split(url)
        bad = host_problem(host)
        if bad:
            raise Problem(bad)
        if not 1 <= days <= MAX_DAYS:
            raise Problem(f"--days must be 1 to {MAX_DAYS}.")
    except Problem as e:
        print(f"{e} Nothing was saved.", file=err)
        return 2
    question = ask or input
    sentence = SENTENCE.format(host=host)
    print(f"Snare will be allowed to send requests to {host}, a REMOTE address, for {days} day{'s' if days != 1 else ''}.\n"
          "Never point Snare at a production system. Do this only for a test copy you own or are authorised to test.\n"
          f"To agree, type this sentence exactly:\n\n  {sentence}\n", file=out, flush=True)
    try:
        typed = question("> ")
        if typed != sentence:
            print("That is not the sentence, word for word. Nothing was saved.", file=err)
            return 2
        who = question("Your name (kept in the consent file): ").strip()
    except (EOFError, KeyboardInterrupt):
        print("Nothing was saved.", file=err)
        return 2
    try:
        consent = write_consent(repo, host, who, today=today, days=days)
    except Problem as e:
        print(f"{e} Nothing was saved.", file=err)
        return 2
    print(f"Saved {consent_path(repo)}: {host}, until {consent.expires_at.isoformat()}. Writes are off. To allow writes to the staging copy, you edit that file "
          "(writes = true; it is outside the repository) and set SNARE_REQUEST_WRITES=yes yourself; Snare will not. Requests are logged in .snare/staging-log.jsonl.", file=out)
    return 0


def status(repo: Path, *, out: TextIO, today: dt.date | None = None) -> int:
    today = today or _today()
    consent, why = read_consent(repo, today)
    if consent is None:
        print(f"No usable consent. {why}", file=out)
        return 1
    print(f"Remote staging is allowed for {consent.host}, granted by {consent.granted_by} on {consent.granted_at.isoformat()}, "
          f"until {consent.expires_at.isoformat()} ({consent.days_left(today)} day(s) left). Writes in the file: {'on' if consent.writes else 'off'} "
          f"(a write also needs SNARE_REQUEST_WRITES=yes). Caps: {REMOTE_READ_CAP} reads, {REMOTE_WRITE_CAP} writes; race checks are not available remotely.", file=out)
    return 0


def revoke(repo: Path, *, out: TextIO, err: TextIO) -> int:
    path = consent_path(repo)
    if path.parent.is_symlink() or path.parent.parent.is_symlink():
        print(f"{path.parent} is a link, so Snare will not delete anything in it.", file=err)
        return 2
    if not path.exists() and not path.is_symlink():
        print("There is no consent to revoke.", file=out)
        return 0
    try:
        path.unlink()
    except OSError as e:
        print(f"Snare could not delete {path} ({e.strerror or 'unknown error'}). Delete it yourself.", file=err)
        return 2
    print(f"Revoked: {path} is deleted. Snare will not send to a remote host from this repository.", file=out)
    return 0


def run(args, repo: Path, out: TextIO, err: TextIO, **options) -> int:
    if args.verb == "allow":
        return allow(repo, args.url, days=args.days, out=out, err=err, **options)
    if args.verb == "status":
        return status(repo, out=out, **{k: v for k, v in options.items() if k == "today"})
    return revoke(repo, out=out, err=err)
