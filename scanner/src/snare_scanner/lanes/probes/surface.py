"""The surface lane: what a signed-out visitor can reach (no model, no account). The checks use Snare's own GET requests over plain HTTP.
  0. when the caller gives it a browser (snare attack does): the signed-out look in lanes/probes/browse opens the app and follows its
     links, so pages and data requests that appear only after JavaScript runs are found. What it saw only adds addresses for the GET
     requests below, under the same limits. A browser that did not run leaves the lane NOT CHECKED;
  1. pages: a same-origin crawl from --url by links and script tags (MAX_PAGES pages, MAX_SCRIPTS scripts, MAX_DEPTH links deep), never a
     path the crawl skip rule names (log out, delete, pay...);
  2. security headers on the first page that answered;
  3. exposed files; 4. secrets in pages with gitleaks; 5. open redirects and CORS;
  6. on an address that is not this machine only: debug pages and published source maps.
Bodies are never printed: evidence says what matched, never what a file holds."""
from __future__ import annotations

import json
import re
import secrets as tokens
import shutil
import time
from dataclasses import dataclass, field
from html.parser import HTMLParser
from pathlib import Path
from typing import Callable
from urllib.parse import parse_qsl, unquote, urlencode, urljoin, urlparse

import httpx

from snare_scanner.crowd_session import open_client
from snare_scanner.engines.common import scrub
from snare_scanner.engines.e2e import CRAWL_MAX_DEPTH, CRAWL_MAX_PAGES, CRAWL_SKIP, EXPLORE_NET, origin_of
from snare_scanner.findings import fingerprint
from snare_scanner.lanes.probes import browse
from snare_scanner.lanes.probes.abuse import Pacer
from snare_scanner.lanes.scope import Caps
from snare_scanner.lanes.shape import LaneFinding, LaneResult, finding_id, hide
from snare_scanner.lanes.tool import NOT_INSTALLED, Invocation
from snare_scanner.lanes.tool import run as run_tool

LANE, LINE, ATTACKER = "surface", "attackers_blocked", "signed-out-visitor"
MAX_RATE, MAX_PAGES, MAX_SCRIPTS, MAX_DEPTH, MAX_BODY = 10, 30, 30, 2, 2_000_000
MAX_SEEDS = 50  # paths with a parameter handed to the inject lane
MAX_DATA = 20  # data routes the browser saw that are read again with a plain GET; inside CRAWL_MAX, so the lane's total never grows
CRAWL_MAX = 80  # every GET of the crawl counts: pages, scripts, redirects, JSON and plain text alike
SKIP = re.compile(CRAWL_SKIP + "|reset|wipe|purge|seed|revoke", re.I)  # matched on the path and the query string, decoded
ASSET = re.compile(r"\.(?:css|map|png|jpe?g|gif|svg|ico|webp|avif|woff2?|ttf|eot|pdf|zip|mp4|webm)$", re.I)
HEADER_FIX = {
    "Content-Security-Policy": "Send a Content-Security-Policy header, starting from default-src 'self', so injected scripts cannot run.",
    "X-Content-Type-Options": "Send X-Content-Type-Options: nosniff so browsers do not guess file types.",
    "X-Frame-Options (or CSP frame-ancestors)": "Send X-Frame-Options: DENY, or frame-ancestors 'none' in your CSP, so other sites cannot frame your pages.",
    "Referrer-Policy": "Send Referrer-Policy: strict-origin-when-cross-origin so full addresses are not leaked to other sites.",
    "Strict-Transport-Security": "Send Strict-Transport-Security: max-age=31536000 so browsers always use HTTPS.",
}


def skipped(path_and_query: str) -> bool:
    """The crawl skip rule on a path plus its query string (?action=delete, ?logout=1)."""
    return bool(SKIP.search(unquote(path_and_query)))


@dataclass
class Page:
    path: str  # path plus ?query, on the --url origin
    status: int
    headers: httpx.Headers
    text: str
    kind: str  # html, js, data (the answer of a data route the browser saw) or other


@dataclass
class SurfaceContext:
    url: str
    headers: dict[str, str]
    caps: Caps
    secrets: list[str]
    workdir: Path
    remote: bool = False
    ignore_rules: tuple[str, ...] = ()
    deadline: float = float("inf")  # one deadline for the requests and for gitleaks
    which: Callable[[str], str | None] = shutil.which
    runner: Callable = run_tool
    client_factory: Callable[[], httpx.Client] = open_client
    now: Callable[[], float] = time.monotonic
    sleep: Callable[[float], None] = lambda seconds: time.sleep(seconds)  # looked up when called, so a test can stub the wait
    explore: Callable[[Path, float], browse.Exploration] | None = None  # (folder, seconds): the browser's signed-out look, when there is one


@dataclass
class _State:
    checks: list[tuple[str, str]] = field(default_factory=list)
    findings: list[LaneFinding] = field(default_factory=list)
    gaps: list[str] = field(default_factory=list)  # a check that should have run and did not: the lane is NOT CHECKED


class Links(HTMLParser):
    def __init__(self):
        super().__init__()
        self.pages: list[str] = []
        self.scripts: list[str] = []

    def handle_starttag(self, tag, attrs):
        a = dict(attrs)
        if tag == "a" and a.get("href"):
            self.pages.append(a["href"])
        elif tag == "script" and a.get("src"):
            self.scripts.append(a["src"])


class _Forms(HTMLParser):
    """GET forms and the names of their fields, for the inject lane's start list. A POST form is never listed."""
    SKIP_TYPES = {"password", "file", "submit", "button", "image", "reset", "checkbox", "radio"}

    def __init__(self):
        super().__init__()
        self.forms: list[tuple[str, list[tuple[str, str]]]] = []
        self._open: tuple[str, list[tuple[str, str]]] | None = None

    def handle_starttag(self, tag, attrs):
        a = dict(attrs)
        if tag == "form":
            self._open = (a.get("action") or "", []) if (a.get("method") or "get").strip().lower() == "get" else None
        elif tag in ("input", "textarea", "select") and self._open is not None and a.get("name"):
            if (a.get("type") or "text").lower() not in self.SKIP_TYPES:
                self._open[1].append((a["name"], a.get("value") or "x"))

    def handle_endtag(self, tag):
        if tag == "form" and self._open is not None:
            if self._open[1]:
                self.forms.append(self._open)
            self._open = None


def find_seeds(ctx: "SurfaceContext", pages: list[Page], links: list[str]) -> list[str]:
    """Same-origin paths with a query string, from links with a query and GET forms (for the inject lane): at most MAX_SEEDS, one per path and
    set of parameter names, never a path the crawl skip rule names."""
    origin, out, seen = origin_of(ctx.url), [], set()
    candidates = list(links)
    for page in pages:
        if page.kind != "html":
            continue
        parser = _Forms()
        try:
            parser.feed(page.text)
        except Exception:  # a page html.parser cannot read has no forms Snare lists
            continue
        base = urljoin(ctx.url, page.path)
        for action, fields in parser.forms:
            u = urljoin(base, action.strip())
            if origin_of(u) == origin:
                candidates.append(urlparse(u).path + "?" + urlencode(fields))
    for c in candidates:
        u = urlparse(c)
        names = tuple(sorted(k for k, _ in parse_qsl(u.query, keep_blank_values=True)))
        if not names or (u.path, names) in seen or skipped(c) or c.startswith("//") or not c.startswith("/"):
            continue
        seen.add((u.path, names))
        out.append(c)
    return out[:MAX_SEEDS]


def _n(count: int, word: str) -> str:
    return f"{count} {word}{'' if count == 1 else 's'}"


def _path(u: str) -> str:
    p = urlparse(u)
    return (p.path or "/") + (f"?{p.query}" if p.query else "")


# The first part of a finding's key to how its check line begins.
CHECK_OF = {"header": "security headers:", "exposed": "exposed files:", "secret": "secrets in pages:", "redirect": "open redirects:",
            "cors": "cors:", "debug": "debug pages and source maps:", "sourcemap": "debug pages and source maps:"}


def _finding(ctx: SurfaceContext, key: str, severity: str, title: str, target: str, evidence: str, fix: str,
             confirmed: str = "observed", candidate: dict | None = None) -> LaneFinding:
    fp = fingerprint("surface", key)
    s = ctx.secrets
    return LaneFinding(finding_id(LANE, fp), LANE, LINE, severity, hide(title, s), hide(target, s), hide(scrub(evidence, 200), s),
                       confirmed, hide(fix, s), fp, attacker=ATTACKER, candidate=candidate, check=CHECK_OF[key.split("|")[0]])


def _base(url: str) -> str:
    p = urlparse(url)
    return f"{p.scheme}://{p.netloc}"


def _read(ctx: SurfaceContext, r: httpx.Response) -> httpx.Response:
    """The answer with its body cut at MAX_BODY and at the lane deadline, read in chunks so a huge or endless body never sits in memory."""
    body = b""
    for chunk in r.iter_bytes():
        body += chunk
        if len(body) >= MAX_BODY or ctx.now() > ctx.deadline:
            body = body[:MAX_BODY]
            break
    keep = [(k, v) for k, v in r.headers.multi_items() if k.lower() not in ("content-encoding", "content-length", "transfer-encoding")]
    return httpx.Response(r.status_code, headers=keep, content=body)


def _get(ctx: SurfaceContext, client: httpx.Client, pacer: Pacer, path: str, extra: dict | None = None) -> httpx.Response | None:
    """One GET. The address is the --url origin plus a path that starts with one /, never //; it is checked again right before the send,
    so no header (SNARE_HEADER and friends) can ever go to another host."""
    if not path.startswith("/") or path.startswith("//") or pacer.sent >= TOTAL_MAX:
        return None
    full = _base(ctx.url) + path
    if origin_of(full) != origin_of(ctx.url):
        return None
    if not pacer.next():
        return None
    try:
        with client.stream("GET", full, headers={**ctx.headers, **(extra or {})}) as r:
            return _read(ctx, r)
    except (httpx.HTTPError, httpx.InvalidURL):
        return None


def _kind(r: httpx.Response, path: str) -> str:
    ctype = r.headers.get("content-type", "").lower()
    if "html" in ctype:
        return "html"
    if "javascript" in ctype or urlparse(path).path.endswith((".js", ".mjs")):
        return "js"
    return "other"


def _readable(path: str) -> bool:
    """An address the browser saw that Snare's own GET may read: on this origin, not a file ending it never opens, not a name it leaves alone."""
    return path.startswith("/") and not path.startswith("//") and not skipped(path) and not ASSET.search(urlparse(path).path)


def _data_routes(found: browse.Exploration | None) -> list[str]:
    """The GET data routes the browser's pages asked for that answered: never one that was blocked, redirected or never opened."""
    rows = found.data if found else []
    return list(dict.fromkeys(d["path"] for d in rows if d["method"] == "GET" and not d["note"] and d["status"] and _readable(d["path"])))


def _crawl(ctx: SurfaceContext, client: httpx.Client, pacer: Pacer, found: browse.Exploration | None = None) -> tuple[list[Page], list[str]]:
    """Pages and scripts reached signed out, and every same-origin link seen (for the redirect check). What a browser saw is added: its
    data routes and pages are read after the first page, its scripts after the ones the HTML names."""
    origin = origin_of(ctx.url)
    data = _data_routes(found)[:MAX_DATA]
    opened = [p["path"] for p in found.pages if _readable(p["path"])] if found else []
    queue: list[tuple[str, int]] = [(_path(ctx.url), 0), *((p, MAX_DEPTH) for p in data), *((p, 1) for p in opened)]
    seen: set[str] = set()
    pages: list[Page] = []
    scripts: list[str] = []
    links: list[str] = []
    while queue and sum(p.kind == "html" for p in pages) < MAX_PAGES and pacer.sent < CRAWL_MAX:
        path, depth = queue.pop(0)
        if path in seen:
            continue
        seen.add(path)
        r = _get(ctx, client, pacer, path)
        if r is None:
            continue
        loc = r.headers.get("location")
        if 300 <= r.status_code < 400 and loc:
            target = urljoin(urljoin(ctx.url, path), loc)
            if origin_of(target) == origin and not skipped(_path(target)):
                queue.append((_path(target), depth))
        kind = _kind(r, path)
        if path in data and kind == "other":
            kind = "data"
        text = r.text[:MAX_BODY] if kind in ("html", "js", "data") else ""
        pages.append(Page(path, r.status_code, r.headers, text, kind))
        if kind != "html" or depth >= MAX_DEPTH:
            continue
        parser = Links()
        try:
            parser.feed(text)
        except Exception:  # a page html.parser cannot read is still a page; its links are just not followed
            continue
        base = urljoin(ctx.url, path)
        for href in parser.pages:
            u = urljoin(base, href.strip())
            p = urlparse(u)
            if origin_of(u) != origin or p.scheme not in ("http", "https") or skipped(_path(u)) or ASSET.search(p.path) or _path(u).startswith("//"):
                continue
            links.append(_path(u))
            queue.append((_path(u), depth + 1))
        for src in parser.scripts:
            u = urljoin(base, src.strip())
            if origin_of(u) == origin and _path(u) not in scripts and not _path(u).startswith("//"):
                scripts.append(_path(u))
    if found:  # the app's own files first: packages a dev server serves one by one must not use up the limit
        more = sorted((p for p in found.scripts if _readable(p) and p not in scripts), key=lambda p: "/node_modules/" in p)
        scripts += more
        links += [p for p in [*found.links, *_data_routes(found)] if _readable(p)]
    for path in scripts[:MAX_SCRIPTS]:
        if path in seen:
            continue
        if pacer.sent >= CRAWL_MAX:
            break
        seen.add(path)
        r = _get(ctx, client, pacer, path)
        if r is not None:
            pages.append(Page(path, r.status_code, r.headers, r.text[:MAX_BODY], "js"))
    return pages, list(dict.fromkeys(links))


def _headers(ctx: SurfaceContext, pages: list[Page], st: _State) -> None:
    first = next((p for p in pages if p.kind == "html" and p.status < 400), None)
    if first is None:
        st.checks.append(("NOT CHECKED", "security headers: no page answered with HTML, so there were no headers to read"))
        return
    h = first.headers
    missing = [name for key, name in (("content-security-policy", "Content-Security-Policy"),
                                      ("x-content-type-options", "X-Content-Type-Options")) if key not in h]
    if "x-frame-options" not in h and "frame-ancestors" not in h.get("content-security-policy", ""):
        missing.append("X-Frame-Options (or CSP frame-ancestors)")
    if "referrer-policy" not in h:
        missing.append("Referrer-Policy")
    if urlparse(ctx.url).scheme == "https" and "strict-transport-security" not in h:
        missing.append("Strict-Transport-Security")
    for name in missing:
        st.findings.append(_finding(ctx, f"header|{name}", "low", f"Missing security header: {name}", f"GET {first.path}",
                                    f"GET {first.path} answered {first.status} without {name}.", HEADER_FIX[name]))
    st.checks.append(("FAIL" if missing else "PASS",
                      f"security headers: {first.path} is missing {', '.join(missing)} (low)" if missing
                      else f"security headers: {first.path} sends every header Snare checks"))


ENV_LINE = re.compile(rb"^\s*(?:export\s+)?[A-Z][A-Z0-9_]*\s*=", re.M)
ENV_FIX = ("Stop serving the file: keep .env files out of the web root and the build output, and block dotfiles in the server. Then rotate "
           "every value the file held, because anyone could have read it.")
GIT_FIX = "Block /.git in the server and deploy a build, not the repository folder. Anyone can rebuild your source from an exposed .git."


def _env_shape(b: bytes) -> int:
    return 0 if b.lstrip()[:1] == b"<" else len(ENV_LINE.findall(b))


@dataclass(frozen=True)
class Exposed:
    path: str
    severity: str
    what: str
    shape: Callable[[bytes], int]  # 0 when the body is not this file; otherwise a count used in the evidence
    fix: str
    name: str = ""  # what an exploit file calls this check (exploit_files.MATCHERS)


EXPOSED = (
    Exposed("/.env", "high", "an environment file", _env_shape, ENV_FIX, "env-file"),
    Exposed("/.env.local", "high", "an environment file", _env_shape, ENV_FIX, "env-file"),
    Exposed("/.env.production", "high", "an environment file", _env_shape, ENV_FIX, "env-file"),
    Exposed("/.git/HEAD", "high", "the git HEAD file", lambda b: int(b.startswith(b"ref: refs/") or bool(re.fullmatch(rb"[0-9a-f]{40}\s*", b))), GIT_FIX, "git-head"),
    Exposed("/.git/config", "high", "the git config file", lambda b: int(b"[core]" in b[:4000] and b.lstrip()[:1] != b"<"), GIT_FIX, "git-config"),
    Exposed("/.DS_Store", "low", "a macOS folder index", lambda b: int(b[:8] == b"\x00\x00\x00\x01Bud1"),
            "Delete .DS_Store files from the deployed folder and block dotfiles in the server: they list your file names.", "ds-store"),
)
MATCHERS = {e.name: e for e in EXPOSED}  # one per name: the check an exploit file may ask for


def _exposed(ctx: SurfaceContext, client: httpx.Client, pacer: Pacer, st: _State) -> httpx.Response | None:
    """Returns the answer for a path that cannot exist (debug pages reuse it)."""
    baseline = _get(ctx, client, pacer, f"/snare-{tokens.token_hex(6)}-not-here")
    base_body = baseline.content if baseline is not None else None
    hits = 0
    for e in EXPOSED:
        r = _get(ctx, client, pacer, e.path)
        if r is None or r.status_code != 200 or r.content == base_body:
            continue
        count = e.shape(r.content[:MAX_BODY])
        if not count:
            continue
        hits += 1
        detail = f"{_n(count, 'KEY=value line')} (values not shown)" if e.what == "an environment file" else "(content not shown)"
        st.findings.append(_finding(ctx, f"exposed|{e.path}", e.severity, f"Exposed file anyone can download: {e.path}", f"GET {e.path}",
                                    f"GET {e.path} answered 200 with {e.what}: {detail}." + ("" if ctx.remote else
                                    " This server is serving your project folder: start it in a build folder instead of the folder that holds your project files."), e.fix,
                                    candidate={"class": "exposed-file", "path": e.path, "matcher": e.name}))
    st.checks.append(("FAIL", f"exposed files: {_n(hits, 'path')} of {len(EXPOSED)} answered with the real file") if hits else
                     ("PASS", f"exposed files: none of {len(EXPOSED)} well-known paths answered with the real file"))
    return baseline


# Rules whose matches are often public by design (a Supabase anon key, a Firebase web key, a Mapbox public token): medium, so they do not hold the merge at the default severity_at_least = high
SOFT_RULES = ("generic-api-key", "jwt", "gcp-api-key", "algolia-api-key", "mapbox-api-token")
GITLEAKS_INSTALL = "brew install gitleaks, or snare init --tools gitleaks"
SECRET_FIX = ("If it is a server key: revoke and rotate it with its provider now, and move the call that needs it to your server. A key meant to be "
              "public (a Firebase web key, a publishable key, an anon key) is fine: list its gitleaks rule id under [surface] ignore_rules in "
              "snare.scope.toml to stop reporting that rule, or leave it, because medium findings do not hold the merge while severity_at_least is high.")


# A development server's own client scripts, which are the tool's code and not the app's. One is left out of the secrets check only on this
# machine, only at the tool's own address and only when it reads like that script: (name, path, marks it must hold, what it carries).
DEV_SCRIPTS = (
    ("Vite's own development client script", re.compile(r"(?:^|/)@vite/client$"), ("[vite] connecting", "createHotContext"),
     "the dev server's connection token"),
)


def _dev_script(ctx: SurfaceContext, page: Page) -> str | None:
    """Why this fetched file is left out of the secrets check, or None. Everything else a dev server serves is checked: source files,
    bundles, packages, and Vite's /@vite/env, which holds the app's own `define` values."""
    if ctx.remote or page.kind != "js":
        return None
    for name, path, marks, carries in DEV_SCRIPTS:
        if path.search(urlparse(page.path).path) and all(m in page.text for m in marks):
            return f"{name}, which carries {carries}."
    return None


def _secrets(ctx: SurfaceContext, pages: list[Page], st: _State) -> list[str]:
    """Runs the check and returns the lines that say what was left out of it."""
    own = [(p, _dev_script(ctx, p)) for p in pages]
    left = [f"{_shown(ctx, p.path)}  {why} Your own files, bundles included, were checked." for p, why in own if why]
    pages = [p for p, why in own if not why]
    if not ctx.which("gitleaks"):
        text = "secrets in pages: " + NOT_INSTALLED.format(tool="gitleaks", install=GITLEAKS_INSTALL)
        st.checks.append(("NOT CHECKED", text))
        st.gaps.append(text)
        return []
    folder = ctx.workdir / "pages"
    folder.mkdir(parents=True, exist_ok=True)
    index: dict[str, str] = {}
    for i, p in enumerate(x for x in pages if x.text):
        name = f"{i:03d}.{ {'js': 'js', 'data': 'json'}.get(p.kind, 'html')}"
        (folder / name).write_text(p.text, "utf-8")
        index[name] = p.path
    inv = Invocation(["gitleaks", "dir", str(folder), "--redact", "--report-format", "json", "--report-path", "-", "--no-banner",
                      "--exit-code", "0", "--max-target-megabytes", "5"])
    done = ctx.runner(inv, ctx.workdir, max(1.0, ctx.deadline - ctx.now()), ctx.caps.output_mb * 1_000_000, ctx.which)
    try:
        data = json.loads(done.output.read_text("utf-8")) if done.code == 0 and done.output else None
    except (OSError, ValueError):
        data = None
    if not isinstance(data, list):
        text = "secrets in pages: gitleaks did not finish or wrote something Snare cannot read, so the pages were not checked"
        st.checks.append(("NOT CHECKED", text))
        st.gaps.append(text)
        return []
    hits = ignored = 0
    for leak in data:
        if not isinstance(leak, dict):
            continue
        rule = str(leak.get("RuleID") or "unknown-rule")[:80]
        path = index.get(Path(str(leak.get("File") or "")).name)
        if path is None:
            continue
        if rule in ctx.ignore_rules:
            ignored += 1
            continue
        hits += 1
        # Secret and Match are never read: with --redact they say REDACTED.
        st.findings.append(_finding(ctx, f"secret|{rule}|{urlparse(path).path}", "medium" if rule in SOFT_RULES else "high",
                                    f"Possible secret ({rule}) in a page anyone can load", f"GET {path}",
                                    f"gitleaks rule {rule} matched in GET {path} (line {leak.get('StartLine') or '?'}); it ran with --redact, so the value never reached Snare.",
                                    SECRET_FIX, confirmed="tool-reported"))
    skip = f" ({ignored} ignored by ignore_rules)" if ignored else ""
    if left:
        skip += f" ({_n(len(left), 'development tool script')} left out)"
    st.checks.append(("FAIL", f"secrets in pages: gitleaks matched {_n(hits, 'possible secret')} in what a signed-out visitor loads{skip}") if hits else
                     ("PASS", f"secrets in pages: gitleaks found nothing in {_n(len(index), 'file')} a signed-out visitor loads{skip}"))
    return left


FOREIGN = "https://example.invalid"  # RFC 2606: never a real site
REDIRECT_PARAMS = {"next", "redirect", "redirect_to", "redirect_uri", "redirecturl", "return", "return_to", "returnto", "returnurl",
                   "url", "continue", "dest", "destination", "goto", "target", "to"}
MAX_REDIRECT_TRIES = 10
MAX_MAPS = 5
TOTAL_MAX = CRAWL_MAX + 1 + 6 + 1 + MAX_REDIRECT_TRIES + MAX_MAPS  # the crawl, the not-found probe, six file paths, one CORS request, redirect tries, source maps
REDIRECT_FIX = "Accept only paths on your own site in this parameter (start with a single /, not //), or keep a list of allowed hosts."
CORS_FIX = ("Answer Access-Control-Allow-Origin only for your own sites, from a fixed list, and never echo the Origin header back together "
            "with Access-Control-Allow-Credentials: true.")


def _redirects(ctx: SurfaceContext, client: httpx.Client, pacer: Pacer, links: list[str], st: _State) -> None:
    tries, done = [], set()
    for link in links:
        u = urlparse(link)
        q = parse_qsl(u.query, keep_blank_values=True)
        for i, (k, _) in enumerate(q):
            if k.lower() in REDIRECT_PARAMS and (u.path, k) not in done and not skipped(link):
                done.add((u.path, k))
                tries.append((u.path, k, q, i))
    if not tries:
        st.checks.append(("NOT CHECKED", "open redirects: no link the crawl found carries a redirect parameter (next, redirect, return_to...), so none was tried"))
        return
    hits = 0
    for path, k, q, i in tries[:MAX_REDIRECT_TRIES]:
        sent = list(q)
        sent[i] = (k, f"{FOREIGN}/snare-check")
        r = _get(ctx, client, pacer, f"{path}?{urlencode(sent)}")
        loc = r.headers.get("location", "") if r is not None else ""
        if r is not None and 300 <= r.status_code < 400 and urlparse(urljoin(ctx.url, loc)).hostname == "example.invalid":
            hits += 1
            st.findings.append(_finding(ctx, f"redirect|{path}|{k}", "medium", f"Open redirect: {path} sends visitors to any site", f"GET {path}?{k}=...",
                                        f"GET {path} with {k}={FOREIGN}/snare-check answered {r.status_code} to that foreign address.", REDIRECT_FIX))
    n = min(len(tries), MAX_REDIRECT_TRIES)
    st.checks.append(("FAIL", f"open redirects: {_n(hits, 'parameter')} of {n} sent visitors to a foreign site") if hits else
                     ("PASS", f"open redirects: {_n(n, 'redirect parameter')} tried, none sent visitors to a foreign site"))


def _cors(ctx: SurfaceContext, client: httpx.Client, pacer: Pacer, st: _State) -> None:
    start = _path(ctx.url)
    r = _get(ctx, client, pacer, start, {"Origin": FOREIGN})
    if r is None:
        st.checks.append(("NOT CHECKED", "cors: no answer to the request with a foreign Origin"))
        return
    allowed = r.headers.get("access-control-allow-origin", "")
    creds = r.headers.get("access-control-allow-credentials", "").lower() == "true"
    if allowed == FOREIGN and creds:
        st.findings.append(_finding(ctx, f"cors|creds|{start}", "high", "Any website can read your pages with the visitor's cookies",
                                    f"GET {start} from Origin {FOREIGN}", f"GET {start} with Origin {FOREIGN} answered Access-Control-Allow-Origin: {FOREIGN} and Allow-Credentials: true.", CORS_FIX))
        st.checks.append(("FAIL", "cors: a foreign Origin was allowed, with cookies"))
    elif allowed == FOREIGN:
        st.findings.append(_finding(ctx, f"cors|open|{start}", "low", "Any website can read your pages (no cookies)", f"GET {start} from Origin {FOREIGN}",
                                    f"GET {start} with Origin {FOREIGN} answered Access-Control-Allow-Origin: {FOREIGN}.", CORS_FIX))
        st.checks.append(("FAIL", "cors: a foreign Origin was allowed, without cookies (low)"))
    else:
        st.checks.append(("PASS", "cors: a foreign Origin was not allowed"))


DEBUG = re.compile(r"Traceback \(most recent call last\)|Werkzeug Debugger|seeing this error because you have <code>DEBUG = True|"
                   r"Whoops! There was an error|Action Controller: Exception caught|\n\s+at [\w$.<>]+ \((?:/|[A-Z]:\\)[^)\n]+:\d+:\d+\)", re.I)
DEBUG_FIX = "Turn debug mode off in production (DEBUG=False, NODE_ENV=production, APP_DEBUG=false) and show a plain error page instead."
MAP_FIX = "Do not publish source maps on public addresses (for example productionBrowserSourceMaps: false), or serve them only to your error tracker."


def _remote_only(ctx: SurfaceContext, client: httpx.Client, pacer: Pacer, pages: list[Page], baseline: httpx.Response | None, st: _State) -> None:
    if not ctx.remote:
        st.checks.append(("NOT CHECKED", "debug pages and source maps: not checked on this machine, where development servers show them by design; "
                                         "run against your staging address with --allow-remote"))
        return
    bodies = [(p.path, p.text) for p in pages if p.kind in ("html", "data")] + ([("a path that does not exist", baseline.text[:MAX_BODY])] if baseline is not None else [])
    shown = next((path for path, text in bodies if DEBUG.search(text)), None)
    if shown:
        st.findings.append(_finding(ctx, "debug|page", "medium", "A debug page or stack trace is shown to visitors", f"GET {shown}",
                                    f"The answer for {shown} holds a stack trace or a framework debug page.", DEBUG_FIX))
    maps = 0
    for p in [p for p in pages if p.kind == "js"][:MAX_MAPS]:
        r = _get(ctx, client, pacer, urlparse(p.path).path + ".map")
        if r is not None and r.status_code == 200 and r.text.lstrip().startswith("{") and '"mappings"' in r.text[:MAX_BODY]:
            maps += 1
    if maps:
        st.findings.append(_finding(ctx, "sourcemap", "low", "Source maps are published", f"{_n(maps, 'script')} with a .map file",
                                    f"{_n(maps, 'script')} on this address have a downloadable .map file with your original source.", MAP_FIX))
    st.checks.append(("FAIL" if shown or maps else "PASS",
                      f"debug pages and source maps: {'a debug page' if shown else 'no debug page'}, {_n(maps, 'published source map')}"))


def _look(ctx: SurfaceContext, st: _State) -> browse.Exploration | None:
    if ctx.explore is None:
        return None
    try:
        found = ctx.explore(ctx.workdir, ctx.caps.minutes_per_lane * 60)
    except Exception as e:  # the browser step's crash is NOT CHECKED, never a pass, and the plain requests still run
        found = browse.not_run(f"The browser step stopped on an unexpected error ({type(e).__name__}). Run again with SNARE_DEBUG=1 to see the details.",
                               "it stopped on an unexpected error, so nothing was explored")
    if found.ran:
        st.checks.append(("PASS", f"browser: opened {_n(len(found.pages), 'page')} signed out and saw {_n(len(found.data), 'data request')}"))
    else:
        st.checks.append(("NOT CHECKED", f"browser: {found.short or found.reason}"))
        st.gaps.append(f"browser: {found.reason}")
    return found


def _shown(ctx: SurfaceContext, path: str) -> str:
    """An address as it is shown: no query value, and no secret Snare knows."""
    bare, _, query = path.partition("?")
    return hide(scrub(bare + ("?..." if query else ""), 200), ctx.secrets)


NOT_SENT = {"blocked": "not sent (Snare sends nothing that could change data)", "redirect": "redirect not followed",
            "stream": "event stream not opened", "cap": "not sent (the browser's request limit)"}


def _sections(ctx: SurfaceContext, found: browse.Exploration, pages: list[Page]) -> list[tuple[str, list[str]]]:
    """What the signed-out look explored and what it did not, in plain lines for the screen and the reports."""
    shown = lambda p: _shown(ctx, p)
    some = lambda items: ", ".join(shown(i) for i in items[:5]) + (f" and {len(items) - 5} more" if len(items) > 5 else "")
    out = []
    if found.pages:
        out.append(("Pages opened in a browser, signed out", [f"{p['status'] or '-'}  {shown(p['path'])}" for p in found.pages]))
    if found.data:
        rows = []
        for d in found.data:
            answer = NOT_SENT.get(d["note"]) or (str(d["status"]) if d["status"] else "no answer")
            rows.append(f"{d['method']:<4} {answer}  {shown(d['path'])}")
        out.append(("Data requests those pages made (method, status, path)", rows))
    elif found.pages:
        out.append(("Data requests those pages made (method, status, path)", ["none were seen"]))
    missed = []
    if not found.ran:
        missed.append((f"Pages, links and data requests that appear only after JavaScript runs. {found.reason}" if not found.pages
                       else f"Part of the app. {found.reason}"))
    if found.pages:
        if found.buttons or found.forms:
            missed.append(f"No button was pressed and no form was sent: {_n(found.buttons, 'button')} and {_n(found.forms, 'form')} seen on the "
                          "pages opened. Anything that opens only that way, or through a menu or search, was not reached.")
        if found.skipped:
            missed.append(f"Left alone because of their name: {some(found.skipped)}.")
        if found.redirects:
            missed.append(f"Redirects the browser did not follow itself (a target on this app is opened as its own page): {some(found.redirects)}.")
        if found.off_origin:
            n = len(found.off_origin)
            missed.append(f"{n} other address{'' if n == 1 else 'es'} that pages link to or ask for: nothing was sent there "
                          f"({', '.join(hide(scrub(o, 100), ctx.secrets) for o in found.off_origin[:5])}).")
        if found.hash_routes:
            missed.append(f"{_n(found.hash_routes, 'link')} that differ only after # were not opened as separate pages.")
        if found.too_deep:
            missed.append(f"{_n(found.too_deep, 'link')} more than {CRAWL_MAX_DEPTH} links deep.")
        if found.capped:
            missed.append(f"The limit of {CRAWL_MAX_PAGES} pages was reached with {_n(found.not_opened, 'linked page')} still waiting.")
        if found.request_cap:
            missed.append(f"The limit of {EXPLORE_NET} requests in the browser was reached, so later requests were not sent.")
        if found.time_up:
            missed.append("The browser's time limit was reached before every linked page was opened.")
        if found.failed:
            missed.append(f"Pages that did not load: {some(found.failed)}.")
    read = {p.path for p in pages}
    unread = [p for p in found.scripts if _readable(p) and p not in read]
    if unread:
        missed.append(f"{_n(len(unread), 'script')} the pages loaded were not read for secrets (at most {MAX_SCRIPTS} scripts are read).")
    waiting = [p for p in _data_routes(found) if p not in read]
    if waiting:
        missed.append(f"{_n(len(waiting), 'data route')} not read again by Snare's own checks (at most {MAX_DATA}): {some(waiting)}.")
    missed.append("Anything behind a sign-in, and anything no page it opened links to or asks for.")
    out.append(("Not explored", missed))
    return out


def run(ctx: SurfaceContext) -> LaneResult:
    result = LaneResult(LANE, LINE, "not_checked", tool="snare", kind="probe")
    st = _State()
    found = _look(ctx, st)
    if found is not None:
        result.sections = _sections(ctx, found, [])
    ctx.deadline = ctx.now() + ctx.caps.minutes_per_lane * 60
    pacer = Pacer(min(ctx.caps.rate_per_second, MAX_RATE), ctx.now, ctx.sleep, ctx.deadline)
    with ctx.client_factory() as client:
        pages, links = _crawl(ctx, client, pacer, found)
        html, js = sum(p.kind == "html" for p in pages), sum(p.kind == "js" for p in pages)
        if found is not None:
            result.sections = _sections(ctx, found, pages)
        if not pages:
            result.reason = f"Snare got no answer from {ctx.url} signed out, so nothing was checked. Is the app still running?"
            return result
        if html == 0:
            result.reason = (f"No page on {ctx.url} answered with HTML signed out (it may only redirect to another address or to a sign-in), "
                             "so no page was read.")
            result.checks = [*st.checks, ("NOT CHECKED", f"pages: {result.reason}")]
            return result
        data = sum(p.kind == "data" for p in pages)
        st.checks.append(("PASS", f"pages: read {_n(html, 'page')}, {_n(js, 'script')} and {_n(data, 'data answer')} signed out with plain requests"
                          if found is not None and found.pages else
                          f"pages: read {_n(html, 'page')} and {_n(js, 'script')} signed out, up to {MAX_DEPTH} links deep"))
        _headers(ctx, pages, st)
        baseline = _exposed(ctx, client, pacer, st)
        _cors(ctx, client, pacer, st)
        _redirects(ctx, client, pacer, links, st)
        _remote_only(ctx, client, pacer, pages, baseline, st)
    left = _secrets(ctx, pages, st)
    if left:
        result.sections = [*result.sections, ("Left out of the secrets check", left)]
    result.seeds = find_seeds(ctx, pages, links)
    result.checks, result.findings = st.checks, st.findings
    if st.gaps:
        result.reason = st.gaps[0]
        return result
    result.state = "ran"
    return result


def lane(url: str, headers: dict[str, str], caps: Caps, secrets: list[str], workdir: Path, *, remote: bool = False,
         which: Callable[[str], str | None] | None = None, runner: Callable | None = None,
         client_factory: Callable[[], httpx.Client] | None = None, ignore_rules: tuple[str, ...] = (),
         now: Callable[[], float] | None = None, sleep: Callable[[float], None] | None = None,
         explore: Callable[[Path, float], browse.Exploration] | None = None) -> LaneResult:
    """What local.py calls: one run of the surface lane against --url, signed out."""
    workdir = Path(workdir)
    workdir.mkdir(parents=True, exist_ok=True)
    ctx = SurfaceContext(url, dict(headers), caps, list(secrets), workdir, remote, tuple(ignore_rules), explore=explore)
    if now is not None:
        ctx.now = now
    if sleep is not None:
        ctx.sleep = sleep
    if which is not None:
        ctx.which = which
    if runner is not None:
        ctx.runner = runner
    if client_factory is not None:
        ctx.client_factory = client_factory
    return run(ctx)


def discover(url: str, headers: dict[str, str], caps: Caps, secrets: list[str], *, client_factory: Callable[[], httpx.Client] | None = None,
             now: Callable[[], float] | None = None, sleep: Callable[[float], None] | None = None) -> list[str]:
    """The crawl alone (at most CRAWL_MAX GET requests, signed out) and the seeds it finds: what the inject lane uses when the surface lane did not run."""
    ctx = SurfaceContext(url, dict(headers), caps, list(secrets), Path("."))
    for name, value in (("now", now), ("sleep", sleep), ("client_factory", client_factory)):
        if value is not None:
            setattr(ctx, name, value)
    ctx.deadline = ctx.now() + caps.minutes_per_lane * 60
    pacer = Pacer(min(caps.rate_per_second, MAX_RATE), ctx.now, ctx.sleep, ctx.deadline)
    with ctx.client_factory() as client:
        pages, links = _crawl(ctx, client, pacer)
    return find_seeds(ctx, pages, links)
