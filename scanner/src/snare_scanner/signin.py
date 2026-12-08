"""snare signin (early): the PERSON signs in once, in a real browser, and Snare keeps that session for later runs.

For an app with SSO, MFA, Okta, Auth0, Clerk or a magic link there is no password Snare could type. So Snare opens a visible browser through
its own e2e engine at the app's sign-in page, and waits while the person signs in by hand (they may pass through another site, the identity
provider, on the way). When they press Enter in their terminal, Snare takes the cookies of the APP's own host out of that browser, drops every
other site's cookies, and writes them to .snare/sessions/<role>.json (inside the folder .snare/.gitignore keeps out of git; mode 0600; refused
when .snare, .snare/sessions or the file is a link).

During the capture Snare adds no header, no cookie and no password of its own to anything the browser sends, and it does not run the origin
fence (engines/origin_guard) that the model-driven and replay runs use: the fence would stop the person at the identity provider, and nothing of
Snare's is there to protect. The person's own sign-in is the only thing that happens in that window.

Everywhere Snare later signs in as a role (the request tool, the crawl, attack files, replays) it uses the saved cookies instead of a password,
only on the app's own origin. A saved session is never given to a model and never printed: it joins Snare's secrets list, so it is masked in
every output. A session that no longer works is NOT CHECKED with "run snare signin <role> again", never a pass."""
from __future__ import annotations

import json
import os
import re
import secrets as randomness
import shutil
import subprocess
import sys
import tempfile
import threading
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Callable, Mapping, TextIO
from urllib.parse import urljoin, urlparse

from snare_scanner import api_signin, local_cache
from snare_scanner.engines.origin_guard import origin_of

ROLES = ("A", "B", "member", "admin")
LABEL_OF = {"A": "A", "B": "B", "member": "MEMBER", "admin": "ADMIN"}
ROLE_OF = {v: k for k, v in LABEL_OF.items()}
FOLDER = ".snare/sessions"
VERSION = 1
MAX_FILE, MAX_COOKIES, MAX_COOKIE = 200_000, 80, 8_192
WAIT_SECONDS = 15 * 60  # how long the person has to sign in
MIN_SECRET = 6  # a cookie value shorter than this is not hidden: it would garble ordinary words
PREFER = "SNARE_PREFER_SESSION"
TRUE = ("yes", "on", "true", "1")
LANDING = re.compile(r"/[A-Za-z0-9._~!$&'()*+,;=:@%/-]{0,200}")
NAME = re.compile(r"[\x21-\x7e]{1,256}")  # a cookie name: printable ASCII, no space
TOKEN_NAME = re.compile(r"[A-Za-z0-9._:@/-]{1,120}")  # where a token was kept: "local:sb-abc-auth-token"
TOKEN_KEY = re.compile(r"(?i)token|auth|session|jwt")
SUPABASE_KEY = re.compile(r"(?i)^(?:local|session):sb-[\w.-]+-auth-token$")
MAX_TOKENS, MAX_STORAGE_VALUE = 10, 20_000
HOST = re.compile(r"[a-z0-9._-]{1,253}|\[[0-9a-f:.]+\]")
SIGN_IN_PATH = re.compile(r"(?i)/(log-?in|sign-?in|sign_in|signin|auth|sso|oauth2?|authorize|session/new|users/sign_in)(/|$|\b)")
ENV_KEYS = ("PATH", "HOME", "NODE_PATH", "PLAYWRIGHT_BROWSERS_PATH", "DISPLAY", "XAUTHORITY", "WAYLAND_DISPLAY", "XDG_RUNTIME_DIR")

NO_TTY = ("snare signin needs you at your own terminal: you sign in by hand in a browser window and then press Enter here. "
          "It does not run without a terminal (not from a script, a CI job or an agent's shell), so nothing was opened or saved.")
EXPIRED = "The saved session for {role} no longer works (the app sent Snare to its sign-in page). Run snare signin {role} again. This was not checked."
STOPPED = "Snare did not save a session."
NOT_USABLE = "Run snare signin again after signing in afresh."


class SigninError(Exception):
    """Plain reason; nothing was saved or opened."""


@dataclass
class Saved:
    role: str
    origin: str
    saved_at: float
    landing: str
    cookies: list[dict]
    tokens: dict[str, str] = field(default_factory=dict)  # bearer tokens the app kept in its own page storage: name -> value, never printed


# -- the folder and the file ---------------------------------------------------------------------------------------------------------


def _file(repo: Path, role: str) -> Path:
    return repo / FOLDER / f"{role}.json"


def _folder_problem(repo: Path) -> str | None:
    """Why the sessions folder cannot be trusted, or None. A link anywhere on the way means the file could be somewhere else."""
    for p, name in ((repo / ".snare", ".snare"), (repo / FOLDER, FOLDER)):
        if p.is_symlink() or (p.exists() and not p.is_dir()):
            return f"{name} is a link or not a plain folder, so Snare will not use it. Move it away."
    if (repo / ".snare" / ".git").exists():
        return ".snare holds a repository of its own, so Snare will not trust a session file in it."
    return None


def _tracked(repo: Path, role: str) -> bool:
    """True when git tracks the session file (it would then come from a commit, not from the person)."""
    git = shutil.which("git")
    if git is None:
        return False
    try:
        p = subprocess.run([git, "-c", "core.fsmonitor=false", "-C", str(repo), "ls-files", "-z", "--", f":(icase){FOLDER}/{role}.json"],
                           capture_output=True, timeout=10)
    except (OSError, subprocess.SubprocessError):
        return False
    return p.returncode == 0 and bool(p.stdout)


def prepare(repo: Path) -> str | None:
    """.snare with its .gitignore, and .snare/sessions (mode 0700). None when ready, else the plain problem."""
    problem = _folder_problem(repo) or local_cache.prepare(repo) or _folder_problem(repo)
    if problem:
        return problem
    try:
        folder = repo / FOLDER
        folder.mkdir(mode=0o700, exist_ok=True)
        os.chmod(folder, 0o700)
    except OSError as e:
        return f"Snare could not make {FOLDER} ({e.strerror or 'unknown error'})."
    return None


def _clean_cookie(c) -> dict | None:
    """Only the fields Snare uses, each checked. Anything else in a captured cookie is dropped."""
    if not isinstance(c, dict):
        return None
    name, value, domain = c.get("name"), c.get("value"), c.get("domain")
    if not (isinstance(name, str) and NAME.fullmatch(name) and isinstance(value, str) and len(value) <= MAX_COOKIE and "\n" not in value
            and "\r" not in value and ";" not in value and isinstance(domain, str)):
        return None
    domain = domain.lower().lstrip(".")
    if not HOST.fullmatch(domain):
        return None
    path = c.get("path") if isinstance(c.get("path"), str) and c.get("path", "").startswith("/") and len(c["path"]) <= 200 else "/"
    expires = c.get("expires")
    expires = int(expires) if isinstance(expires, (int, float)) and not isinstance(expires, bool) and expires > 0 else None
    same = c.get("sameSite") if c.get("sameSite") in ("Strict", "Lax", "None") else None
    return {"name": name, "value": value, "domain": domain, "path": path, "expires": expires, "secure": c.get("secure") is True,
            "httpOnly": c.get("httpOnly") is True, "sameSite": same}


def host_matches(domain: str, host: str) -> bool:
    domain, host = domain.lower().lstrip("."), host.lower()
    return host == domain or host.endswith("." + domain)


def only_this_app(cookies, url: str) -> list[dict]:
    """The cookies the APP's own host would receive, cleaned. Every other site's cookie (the identity provider's, a tracker's) is dropped."""
    host = (urlparse(url).hostname or "").lower()
    host = f"[{host}]" if ":" in host else host
    out = []
    for c in cookies if isinstance(cookies, list) else []:
        clean = _clean_cookie(c)
        if clean and host_matches(clean["domain"], host.strip("[]")) and len(out) < MAX_COOKIES:
            out.append(clean)
    return out


def save(repo: Path, role: str, url: str, cookies: list[dict], landing: str = "/", now: Callable[[], float] = time.time,
         tokens: dict[str, str] | None = None) -> None:
    """Writes .snare/sessions/<role>.json: mode 0600, never through a link, replaced whole. Raises SigninError."""
    if role not in ROLES:
        raise SigninError(f"The role must be one of {', '.join(ROLES)}.")
    problem = prepare(repo)
    if problem:
        raise SigninError(problem)
    target = _file(repo, role)
    if target.is_symlink() or (target.exists() and not target.is_file()):
        raise SigninError(f"{FOLDER}/{role}.json is a link or not a plain file, so Snare will not write it. Move it away.")
    data = {"version": VERSION, "role": role, "origin": origin_of(url), "saved_at": int(now()),
            "landing": landing if LANDING.fullmatch(landing or "") else "/", "cookies": cookies}
    if tokens:
        data["tokens"] = {k: v for k, v in tokens.items() if TOKEN_NAME.fullmatch(k) and api_signin.TOKEN_VALUE.fullmatch(v)}
    tmp = target.with_name(f".{role}.{randomness.token_hex(6)}.tmp")
    try:
        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0), 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            fh.write(json.dumps(data, ensure_ascii=True))
            fh.flush()
            os.fsync(fh.fileno())
        os.replace(tmp, target)
        os.chmod(target, 0o600)
    except OSError as e:
        try:
            os.unlink(tmp)
        except OSError:
            pass
        raise SigninError(f"Snare could not write {FOLDER}/{role}.json ({e.strerror or 'unknown error'}).") from None


def load(repo: Path, role: str) -> tuple[Saved | None, str | None]:
    """(the saved session, None) or (None, why not). (None, None) means no file. A file Snare cannot trust is never read."""
    if role not in ROLES:
        return None, f"The role must be one of {', '.join(ROLES)}."
    path = _file(repo, role)
    problem = _folder_problem(repo)
    if problem:
        return None, problem
    if not path.is_symlink() and not path.exists():
        return None, None
    if path.is_symlink() or not path.is_file():
        return None, f"{FOLDER}/{role}.json is a link or not a plain file, so Snare did not read it."
    st = path.stat()
    if os.name == "posix" and st.st_mode & 0o077:
        return None, f"{FOLDER}/{role}.json can be read by other users on this machine, so Snare did not use it. Run chmod 600 on it, or snare signin {role} again."
    if st.st_size > MAX_FILE:
        return None, f"{FOLDER}/{role}.json is larger than expected, so Snare did not read it."
    if _tracked(repo, role):
        return None, f"{FOLDER}/{role}.json is tracked by git, so it is a committed file and Snare did not use it. Run git rm --cached on it and snare signin {role} again."
    try:
        raw = json.loads(path.read_text("utf-8"))
        cookies = [c for c in (_clean_cookie(x) for x in raw["cookies"]) if c][:MAX_COOKIES]
        landing = raw.get("landing") if LANDING.fullmatch(str(raw.get("landing") or "")) else "/"
        kept = raw.get("tokens") if isinstance(raw.get("tokens"), dict) else {}
        tokens = {k: v for k, v in kept.items() if isinstance(k, str) and TOKEN_NAME.fullmatch(k) and isinstance(v, str)
                  and api_signin.TOKEN_VALUE.fullmatch(v)}
        saved = Saved(role, str(raw["origin"]), float(raw["saved_at"]), landing, cookies, dict(list(tokens.items())[:MAX_TOKENS]))
    except (OSError, ValueError, KeyError, TypeError):
        return None, f"{FOLDER}/{role}.json is not a session file Snare can read. Run snare signin {role} again."
    if raw.get("version") != VERSION or raw.get("role") != role or not re.fullmatch(r"https?://[a-z0-9._\[\]:-]{1,260}", saved.origin):
        return None, f"{FOLDER}/{role}.json is not a session file Snare can read. Run snare signin {role} again."
    return saved, None


def forget(repo: Path, role: str) -> str:
    """Removes one saved session. Returns the line to print."""
    if role not in ROLES:
        raise SigninError(f"The role must be one of {', '.join(ROLES)}.")
    problem = _folder_problem(repo)
    path = _file(repo, role)
    if problem:
        raise SigninError(problem)
    if path.is_symlink() or (path.exists() and not path.is_file()):
        raise SigninError(f"{FOLDER}/{role}.json is a link or not a plain file, so Snare did not touch it.")
    if not path.exists():
        return f"There was no saved session for {role}."
    os.unlink(path)
    return f"Forgot the saved session for {role}. Sign in to your app's own sign-out if you also want it ended there."


# -- using a saved session -----------------------------------------------------------------------------------------------------------


def cookies_for(saved: Saved, url: str, now: float | None = None) -> dict[str, str]:
    """name -> value for the cookies this app's host would receive and that have not expired. A later cookie of the same name wins."""
    now = time.time() if now is None else now
    host = (urlparse(url).hostname or "").lower()
    out: dict[str, str] = {}
    for c in saved.cookies:
        if c["expires"] is not None and c["expires"] <= now:
            continue
        if host_matches(c["domain"], host):
            out[c["name"]] = c["value"]
    return out


def choose_token(tokens: Mapping[str, str]) -> str | None:
    """The one token to send: a JWT whose name says access first, then any JWT, then the first other one."""
    first = lambda k: "access" in k.lower() or "auth-token" in k.lower()  # an access token, or Supabase's sb-<ref>-auth-token
    order = sorted(tokens.items(), key=lambda kv: (0 if api_signin.JWT.fullmatch(kv[1]) and first(kv[0]) else
                                                    1 if api_signin.JWT.fullmatch(kv[1]) else 2, kv[0]))
    return order[0][1] if order else None


def account_session(repo: Path, label: str, url: str, now: float | None = None, header: str = api_signin.DEFAULT_HEADER,
                    prefix: str = api_signin.DEFAULT_PREFIX) -> tuple[dict | None, str | None]:
    """(the session as an account's "session" entry, None), or (None, the plain reason there is none). (None, None): nothing saved.
    A bearer token saved by snare signin is sent in `header` after `prefix`; a JWT past its exp time makes the session "not checked"."""
    role = ROLE_OF.get(label)
    if role is None:
        return None, None
    saved, problem = load(repo, role)
    if saved is None:
        return None, problem
    if saved.origin != origin_of(url):
        return None, (f"The saved session for {role} was made for {saved.origin}, and this run is for {origin_of(url)}. "
                      f"Snare sends a session only to the app it came from. Run snare signin {role} again for this address.")
    cookies = cookies_for(saved, url, now)
    token = choose_token(saved.tokens)
    if token and api_signin.jwt_expired(token, now):
        return None, EXPIRED.format(role=role)
    if not cookies and not token:
        return None, EXPIRED.format(role=role)
    out = {"role": role, "cookies": cookies, "landing": saved.landing, "saved_at": saved.saved_at, "host": (urlparse(url).hostname or "").lower()}
    if token:
        out["token"] = token
        out["auth"] = api_signin.auth_headers({"header": header, "prefix": prefix}, token)
    return out, None


def session_values(accounts: Mapping[str, dict]) -> list[str]:
    """Every value that must be masked wherever Snare prints: each cookie value, and the Cookie header they make."""
    out: list[str] = []
    for a in accounts.values():
        s = a.get("session") if isinstance(a, dict) else None
        if s:
            out += [v for v in s["cookies"].values() if len(v) >= MIN_SECRET]
            if s["cookies"]:
                out.append("; ".join(f"{k}={v}" for k, v in sorted(s["cookies"].items())))
            out += api_signin.secret_forms(s.get("token") or "", s.get("auth") or {})
    return out


def saved_values(repo: Path) -> list[str]:
    """Every cookie value in every readable saved session, whatever address this run is for: they are masked wherever Snare prints."""
    out: list[str] = []
    for role in ROLES:
        saved, _ = load(repo, role)
        if saved is not None:
            out += [c["value"] for c in saved.cookies if len(c["value"]) >= MIN_SECRET]
            for v in saved.tokens.values():
                out += [v, api_signin.DEFAULT_PREFIX + v]
    return out


def browser_cookies(session: dict) -> list[dict]:
    """The session as e2e's browser.setCookies wants it (domain form). Only for the engine's own process: never printed or written to a file."""
    return [{"name": k, "value": v, "domain": session["host"], "path": "/"} for k, v in sorted(session["cookies"].items())]


def expired(status: int, headers: Mapping[str, str], text: str, url: str) -> bool:
    """True when an answer looks like the app asking for a sign-in: 401, a redirect to a sign-in page or to another site, or a page with a
    sign-in form. A 403 is not: that is a permission answer from a signed-in user."""
    if status == 401:
        return True
    where = headers.get("location") if hasattr(headers, "get") else None
    if 300 <= status < 400 and where:
        try:
            target = urljoin(url, where)
            return origin_of(target) != origin_of(url) or bool(SIGN_IN_PATH.search(urlparse(target).path))
        except ValueError:
            return True
    if 200 <= status < 300 and "html" in (headers.get("content-type", "") if hasattr(headers, "get") else "").lower():
        from snare_scanner import crowd_session

        return crowd_session.find_sign_in_form(text) is not None
    return False


def probe(url: str, headers: Mapping[str, str], cookies: Mapping[str, str], landing: str, client_factory=None,
          auth: Mapping[str, str] | None = None) -> str:
    """One GET of the page the person landed on after signing in, with the saved cookies and no redirect followed: "ok", "expired" or "unreachable"."""
    import httpx

    from snare_scanner import crowd_session

    factory = client_factory or crowd_session.open_client
    sent = dict(headers)
    if cookies:
        sent["Cookie"] = "; ".join(f"{k}={v}" for k, v in sorted(cookies.items()))
    sent.update(auth or {})
    place = origin_of(url) + (landing if LANDING.fullmatch(landing or "") else "/")
    try:
        with factory() as client:
            r = client.get(place, headers=sent)
    except (httpx.HTTPError, httpx.InvalidURL):
        return "unreachable"
    return "expired" if expired(r.status_code, r.headers, r.text[:20_000], place) else "ok"


def resume(label: str, account: dict, url: str, headers: dict, client_factory) -> tuple[object | None, str | None]:
    """crowd_session.sign_in for an account that has a saved session: (Session, None), or (None, the plain reason). Sends nothing but the one
    probe GET, and only to url, which must be the app's own address."""
    from snare_scanner import crowd_session

    s = account["session"]
    if origin_of(account["sign_in_url"]) != origin_of(url):
        return None, "SNARE_SIGN_IN_URL must be on the same address as --url. Snare never sends your session to another address."
    state = probe(url, headers, s["cookies"], s["landing"], client_factory, s.get("auth"))
    if state == "expired":
        return None, EXPIRED.format(role=s["role"])
    if state == "unreachable":
        return None, f"Snare could not reach the app at {origin_of(url)} to check the saved session for {s['role']}. Start your app, or check the address."
    return crowd_session.Session(label, dict(s["cookies"]), dict(s.get("auth") or {}), api_signin.secret_forms(s.get("token") or "", s.get("auth") or {})), None


def problems(settings, url: str, client_factory=None, headers: Mapping[str, str] | None = None) -> list[str]:
    """One plain line per saved-session account that does not work now (for a run that opens a browser: it must not start on a dead session)."""
    out = []
    for label, a in settings.accounts.items():
        s = a.get("session")
        if not s:
            continue
        state = probe(url, headers or {}, s["cookies"], s["landing"], client_factory, s.get("auth"))
        if state == "expired":
            out.append(EXPIRED.format(role=s["role"]))
        elif state == "unreachable":
            out.append(f"Snare could not reach the app to check the saved session for {s['role']}.")
    return out


# -- the capture -----------------------------------------------------------------------------------------------------------------------


def js(value: str) -> str:
    return json.dumps(value)


def _token_in(key: str, value: str) -> str | None:
    """The token one storage entry holds, or None. A JWT is taken wherever it is; any other text only under a name with token, auth, session or jwt."""
    text = value.strip()
    if text[:1] == '"' and text[-1:] == '"':  # a JSON string literal: the token inside the quotes
        try:
            inner = json.loads(text)
        except ValueError:
            inner = None
        text = inner.strip() if isinstance(inner, str) else text
    if text[:1] in ("{", "["):
        try:
            data = json.loads(text)
        except ValueError:
            return None
        if isinstance(data, list):
            data = data[0] if data and isinstance(data[0], dict) else None
        if not isinstance(data, dict):
            return None
        if isinstance(data.get("currentSession"), dict):  # an older Supabase client keeps the session one level down
            data = data["currentSession"]
        for name in ("access_token", "accessToken", "token", "id_token", "jwt"):
            found = data.get(name)
            if isinstance(found, str) and api_signin.TOKEN_VALUE.fullmatch(found) and (api_signin.JWT.fullmatch(found) or TOKEN_KEY.search(key)):
                return found
        return None
    if api_signin.JWT.fullmatch(text) and api_signin.TOKEN_VALUE.fullmatch(text):
        return text
    if TOKEN_KEY.search(key) and api_signin.TOKEN_VALUE.fullmatch(text) and len(text) >= 16:
        return text
    return None


def tokens_from_storage(storage) -> dict[str, str]:
    """name -> token for the bearer tokens in the app's own page storage ({"local:key": value, "session:key": value}). Never printed."""
    out: dict[str, str] = {}
    for key, value in (storage.items() if isinstance(storage, dict) else []):
        if not (isinstance(key, str) and isinstance(value, str) and TOKEN_NAME.fullmatch(key) and len(value) <= MAX_STORAGE_VALUE):
            continue
        found = _token_in(key, value)
        if found and len(out) < MAX_TOKENS:
            out[key] = found
    return out


def write_project(folder: Path, url: str, sign_in_path: str) -> None:
    """The one-test project that opens the sign-in page and waits for the person. No credentials, no model, no header, no route and no fence:
    Snare adds nothing to what the browser sends. The test only reads the browser's cookies when the person says they are done."""
    (folder / "tests").mkdir(parents=True, exist_ok=True)
    (folder / "e2e.config.ts").write_text(f"""import type {{ E2EConfig }} from 'e2e';
import {{ web }} from '@e2e-dev/web';

export default {{
  projectId: 'snare-signin',
  timeout: {(WAIT_SECONDS + 300) * 1000},
  launchTimeout: 90000,
  targets: [{{ engine: web(), app: {{ url: {js(url)} }} }}],
}} satisfies E2EConfig;
""")
    (folder / "tests" / "signin.e2e.ts").write_text(f"""import {{ test }} from '@e2e-dev/web';
import {{ existsSync, writeFileSync }} from 'node:fs';

const pause = (ms: number) => new Promise((done) => setTimeout(done, ms));

// The person signs in by hand. Snare clicks nothing and types nothing here. It waits for the file the terminal writes when they press Enter.
test('signin', async ({{ app, browser }}) => {{
  await app.open({js(sign_in_path)});
  writeFileSync('ready', '1');
  for (let i = 0; i < {WAIT_SECONDS * 2 + 20} && !existsSync('done'); i++) await pause(500);
  if (!existsSync('done')) throw new Error('SIGNIN_TIMEOUT: the person did not finish in time');
  const here = await browser.url();
  // The page's own storage (a token the app keeps there) is read only while the browser is on the app's own address, never on an identity provider's.
  let storage = {{}};
  try {{
    if (new URL(here).origin === {js(origin_of(url))}) storage = await browser.evaluate(
      "(() => {{ const out = {{}}; for (const [kind, s] of [['local', window.localStorage], ['session', window.sessionStorage]]) " +
      "for (let i = 0; i < Math.min(s.length, 200); i++) {{ const k = s.key(i); const v = s.getItem(k); if (v !== null && v.length <= {MAX_STORAGE_VALUE}) out[kind + ':' + k] = v; }} return out; }})()");
  }} catch {{ storage = {{}}; }}
  writeFileSync('captured.json', JSON.stringify({{ url: here, cookies: await browser.cookies(), storage }}));
}});
""")


class Browser:
    """The real engine: npx e2e run (visible unless headed=False, which only a test uses), in the project folder."""

    def __init__(self, harness: Path, headed: bool = True):
        self.harness, self.headed, self.proc = harness, headed, None
        self._log = None

    def start(self, folder: Path, env: dict) -> None:
        from snare_scanner.attack import link_modules

        link_modules(self.harness, folder)
        args = [shutil.which("npx") or "npx", "e2e", "run", "--reporter", "json"] + (["--headed"] if self.headed else [])
        self._log = open(folder / "report.json", "w")
        self.proc = subprocess.Popen(args, cwd=str(folder), env=env, stdout=self._log, stderr=subprocess.DEVNULL, stdin=subprocess.DEVNULL)

    def alive(self) -> bool:
        return self.proc is not None and self.proc.poll() is None

    def finish(self, seconds: float = 60) -> bool:
        try:
            self.proc.wait(timeout=seconds)
        except subprocess.TimeoutExpired:
            self.stop()
            return False
        finally:
            if self._log:
                self._log.close()
        return self.proc.returncode == 0

    def stop(self) -> None:
        if self.proc and self.proc.poll() is None:
            self.proc.terminate()
            try:
                self.proc.wait(timeout=10)
            except subprocess.TimeoutExpired:
                self.proc.kill()


def engine_env(env: Mapping[str, str]) -> dict:
    """What the browser process gets: where things are, and nothing of the person's settings, keys or passwords."""
    out = {k: v for k, v in env.items() if k in ENV_KEYS}
    out["E2E_TELEMETRY_DISABLED"] = "1"
    out["DO_NOT_TRACK"] = "1"
    return out


def _enter_wait(engine, err: TextIO, stdin: TextIO, seconds: float, sleep=time.sleep) -> bool:
    """True when the person pressed Enter; False when the browser was closed or the time ran out."""
    pressed = threading.Event()

    def read() -> None:
        try:
            stdin.readline()
        except (OSError, ValueError):
            return
        pressed.set()

    threading.Thread(target=read, daemon=True).start()
    end = time.monotonic() + seconds
    while not pressed.is_set():
        if not engine.alive() or time.monotonic() > end:
            return False
        sleep(0.3)
    return True


def _landing(final_url: str, url: str) -> str:
    """The path the browser ended on, when it is on the app: the page Snare later uses to tell whether the session still works."""
    try:
        if origin_of(final_url) == origin_of(url):
            p = urlparse(final_url).path or "/"
            if LANDING.fullmatch(p) and not SIGN_IN_PATH.search(p):
                return p
    except ValueError:
        pass
    return "/"


def capture(repo: Path, role: str, url: str, *, allow_remote: bool, env: Mapping[str, str], out: TextIO, err: TextIO, sign_in_path: str | None = None,
            is_tty: Callable[[], bool] | None = None, engine=None, wait: Callable[..., bool] | None = None, harness: Path | None = None,
            harness_problem: Callable[[], str | None] | None = None, client_factory=None, now: Callable[[], float] = time.time) -> int:
    """0 saved, 2 refused or not saved. Prints counts and plain words, never a cookie or a token."""
    from snare_scanner.local_target import target_problem

    tty = is_tty or (lambda: sys.stdin.isatty() and sys.stderr.isatty())
    if role not in ROLES:
        print(f"The role must be one of {', '.join(ROLES)}.", file=err)
        return 2
    if not tty():
        print(NO_TTY, file=err)
        return 2
    if not url:
        print("There is no app address. Pass --url <address of your app>, or run snare init --url.", file=err)
        return 2
    bad = target_problem(url, allow_remote, repo)
    if bad:
        print(bad, file=err)
        return 2
    try:
        problem = prepare(repo)
        if problem:
            raise SigninError(problem)
        target = _file(repo, role)
        if target.is_symlink() or (target.exists() and not target.is_file()):
            raise SigninError(f"{FOLDER}/{role}.json is a link or not a plain file, so Snare will not write it. Move it away.")
    except SigninError as e:
        print(f"{e} {STOPPED}", file=err)
        return 2
    from snare_scanner import local

    place = harness or local.HARNESS
    if engine is None:
        missing = (harness_problem or (lambda: local.harness_problem(place)))()
        if missing:
            print(missing, file=err)
            return 2
        engine = Browser(place)
    path = urlparse(urljoin(url, sign_in_path)).path if sign_in_path else "/login"
    path = path if LANDING.fullmatch(path or "") else "/"
    folder = Path(tempfile.mkdtemp(prefix="snare-signin-"))
    try:
        write_project(folder, url, path)
        print(f"Opening a browser at {origin_of(url)}{path}. Sign in as the {role} user the way you normally do (single sign-on, a code, a magic link: all fine).\n"
              "Snare types nothing and sends nothing of its own while you do. When you can see you are signed in to your app, come back here and press Enter.",
              file=err, flush=True)
        engine.start(folder, engine_env(env))
        for _ in range(600):  # up to a minute for the window to open
            if (folder / "ready").exists() or not engine.alive():
                break
            time.sleep(0.1)
        if not (folder / "ready").exists():
            engine.stop()
            print(f"The browser did not open the sign-in page. {STOPPED} Check snare doctor, and that your app is running at {origin_of(url)}.", file=err)
            return 2
        answered = (wait or _enter_wait)(engine, err, sys.stdin, WAIT_SECONDS)
        if not answered:
            engine.stop()
            print(f"The browser was closed, or {WAIT_SECONDS // 60} minutes passed, before you pressed Enter. {STOPPED}", file=err)
            return 2
        (folder / "done").write_text("1")
        engine.finish()
        try:
            captured = json.loads((folder / "captured.json").read_text("utf-8"))
        except (OSError, ValueError):
            print(f"Snare could not read the browser's cookies. {STOPPED}", file=err)
            return 2
    finally:
        shutil.rmtree(folder, ignore_errors=True)
    cookies = only_this_app(captured.get("cookies") if isinstance(captured, dict) else None, url)
    tokens = tokens_from_storage(captured.get("storage") if isinstance(captured, dict) else None)
    if not cookies and not tokens:
        print(f"The browser held no cookie and no token for {origin_of(url)}, so there is nothing to save. A token is taken from the page's own storage "
              f"(local storage or session storage) when it looks like a JWT or sits under a name with token, auth, session or jwt, "
              f"and only while the browser is on your app's own address when you press Enter. {STOPPED}", file=err)
        return 2
    landing = _landing(str(captured.get("url") or ""), url)
    try:
        save(repo, role, url, cookies, landing, now, tokens)
    except SigninError as e:
        print(f"{e} {STOPPED}", file=err)
        return 2
    chosen = choose_token(tokens)
    if chosen and api_signin.jwt_expired(chosen):
        print(f"Saved the session for {role}, but its token has already expired (its exp time has passed). {NOT_USABLE}", file=err)
        return 2
    state = probe(url, {}, {c["name"]: c["value"] for c in cookies}, landing, client_factory,
                  api_signin.auth_headers(None, chosen) if chosen else None)
    verdict = {"ok": "Checked: the session works.", "expired": "Warning: the app did not accept the session when Snare tried it just now.",
               "unreachable": "Snare could not reach the app to check it."}[state]
    kept = f"{len(cookies)} cookie{'s' if len(cookies) != 1 else ''}" + (f" and {len(tokens)} token{'s' if len(tokens) != 1 else ''}" if tokens else "")
    print(f"Saved the session for {role} ({kept} for {origin_of(url)} only) in {FOLDER}/{role}.json. {verdict}", file=out)
    return 0 if state == "ok" else 2


# -- status ----------------------------------------------------------------------------------------------------------------------------


def _age(seconds: float) -> str:
    seconds = max(0, int(seconds))
    for size, unit in ((86400, "day"), (3600, "hour"), (60, "minute")):
        if seconds >= size:
            n = seconds // size
            return f"{n} {unit}{'s' if n != 1 else ''}"
    return "under a minute"


def status(repo: Path, url: str | None, out: TextIO, client_factory=None, now: Callable[[], float] = time.time) -> int:
    """Which roles have a session, its age, and whether it still works. Never prints a value."""
    shown = 0
    for role in ROLES:
        saved, problem = load(repo, role)
        if saved is None and problem is None:
            print(f"{role}: no saved session", file=out)
            continue
        shown += 1
        if saved is None:
            print(f"{role}: not usable. {problem}", file=out)
            continue
        line = f"{role}: saved {_age(now() - saved.saved_at)} ago for {saved.origin}, {len(saved.cookies)} cookies" + (
            f" and {len(saved.tokens)} token{'s' if len(saved.tokens) != 1 else ''}" if saved.tokens else "")
        if not url:
            line += "; whether it works was not checked (no app address)"
        elif origin_of(url) != saved.origin:
            line += f"; not checked: this run's address is {origin_of(url)}"
        else:
            cookies = cookies_for(saved, url, now())
            token = choose_token(saved.tokens)
            if token and api_signin.jwt_expired(token, now()):
                state = "expired"
            elif cookies or token:
                state = probe(url, {}, cookies, saved.landing, client_factory, api_signin.auth_headers(None, token) if token else None)
            else:
                state = "expired"
            line += {"ok": "; works", "expired": f"; expired. Run snare signin {role} again", "unreachable": "; not checked (the app did not answer)"}[state]
        print(line, file=out)
    if not shown:
        print("Sign in once per role with snare signin A (or B, member, admin).", file=out)
    return 0


# -- the command line ------------------------------------------------------------------------------------------------------------------


def add_parser(sub) -> None:
    p = sub.add_parser("signin", help="Sign in once in a real browser (SSO, MFA, magic links), and let Snare reuse that session (early).")
    p.add_argument("role", nargs="?", choices=ROLES, help="The role to sign in as: A, B, member or admin.")
    p.add_argument("--status", action="store_true", help="Which roles have a saved session, how old, and whether it still works. Prints no value.")
    p.add_argument("--forget", metavar="ROLE", choices=ROLES, help="Delete the saved session of one role.")
    p.add_argument("--path", help="The app's sign-in page (default: /login).")
    p.add_argument("--url", help="The address of your app (default: SNARE_APP_URL).")
    p.add_argument("--dir", default=".", help="The repository that holds .snare (default: this folder).")
    p.add_argument("--allow-remote", action="store_true", help="The app is not on this machine. Only for an app you own or may test in writing.")


def run(args, repo: Path, env: Mapping[str, str], out: TextIO, err: TextIO, **options) -> int:
    modes = [bool(args.role), bool(args.status), bool(args.forget)]
    if sum(modes) != 1:
        print("Use one of: snare signin <A|B|member|admin>, snare signin --status, snare signin --forget <role>.", file=err)
        return 2
    if args.status:
        return status(repo, args.url or env.get("SNARE_APP_URL"), out, client_factory=options.get("client_factory"))
    if args.forget:
        try:
            print(forget(repo, args.forget), file=out)
        except SigninError as e:
            print(str(e), file=err)
            return 2
        return 0
    return capture(repo, args.role, args.url or env.get("SNARE_APP_URL") or "", allow_remote=args.allow_remote, env=env, out=out, err=err,
                   sign_in_path=args.path, **options)
