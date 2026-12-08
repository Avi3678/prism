"""What keeps every browser run Snare starts on the app's own origin: the signed-out look, the signed-in crawl, attack files, journeys,
sign-ins and replays all use this module. SNARE_HEADER, cookies and test accounts must never reach another origin. Two layers:

1. The route rule (ONE_HOP_JS). A browser does not route redirect hops (seen in a real run: a same-origin 302 reached a second origin with
   the routed request's headers on it), so Snare reads each answer one hop at a time with route.fetch (maxRedirects 0) and never hands the
   browser a redirect. A request that starts at another origin is refused. A connect-src policy added to each answer keeps WebSockets,
   workers, beacons and pings on this origin, and the app's headers that make a browser send reports elsewhere are taken off.

2. The network fence (config_prelude). Some requests are never routed: shared and service workers, speculation-rule prefetches and
   prerenders. So Chromium itself is started with a proxy that refuses every connection, for everything but the app's own host and port.
   e2e takes no launch arguments, so the generated config adds them to playwright-core's chromium.launch. A signed-in test opens nothing
   unless that really happened.

Neither layer reads anything from the repository under test, and nothing can add a second origin."""
from __future__ import annotations

import contextlib
import json
import re
import socket
from urllib.parse import urlparse

PROXY_ENV = "SNARE_FENCE_PROXY"
REFUSED_FILE = "refused.jsonl"
_HOST = re.compile(r"[a-z0-9._-]+|\[[0-9a-f:.]+\]")


def origin_of(url: str) -> str:
    """scheme://host[:port] as the browser writes it (a default port is left out)."""
    u = urlparse(url)
    host = (u.hostname or "").lower()
    host = f"[{host}]" if ":" in host else host
    port = u.port
    default = {"http": 80, "https": 443}.get(u.scheme)
    return f"{u.scheme}://{host}" + (f":{port}" if port and port != default else "")


def bypass_rule(url: str) -> str:
    """The one host:port the browser may connect to itself. A host with any other character (a `*` or a `;` would widen the rule) gets
    none, so the browser then reaches nothing by itself."""
    u = urlparse(url)
    host = (u.hostname or "").lower()
    host = f"[{host}]" if ":" in host else host
    port = u.port or {"http": 80, "https": 443}.get(u.scheme)
    return f"{host}:{port}" if port and _HOST.fullmatch(host) else ""


@contextlib.contextmanager
def dead_proxy():
    """An address on this machine that refuses every connection: a port Snare holds and never listens on, so nothing else can take it."""
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        yield f"127.0.0.1:{s.getsockname()[1]}"


PRELUDE = r"""import { chromium } from 'playwright-core';

// Snare's network fence: Chromium sends everything but the app's own host and port to a proxy that refuses every connection, so no
// request, redirect hop, socket or worker reaches another address, routed or not. WebRTC may not send UDP around that proxy.
const FENCE = [
  '--proxy-server=http://' + (process.env.@@ENV@@ || '127.0.0.1:1'),
  '--proxy-bypass-list=' + @@BYPASS@@,
  '--force-webrtc-ip-handling-policy=disable_non_proxied_udp',
];
const launch = chromium.launch.bind(chromium);
chromium.launch = (options: any = {}) => {
  (globalThis as any).snareFenced = true;
  return launch({ ...options, args: [...(options.args ?? []), ...FENCE] });
};
"""


def config_prelude(target_url: str) -> str:
    """The lines every generated e2e.config.ts starts its browser with."""
    rule = bypass_rule(target_url)
    return PRELUDE.replace("@@ENV@@", PROXY_ENV).replace("@@BYPASS@@", json.dumps("<-loopback>" + (f";{rule}" if rule else "")))


def web_options(headers: dict[str, str]) -> str:
    """The argument of web(): the headers the engine puts on requests for the app's own origin only (route.fetch included). With headers
    set, the engine also refuses service workers."""
    if not headers:
        return ""
    extra = {k: v for k, v in headers.items() if k.lower() not in ("user-agent", "accept-language")}
    named = {k.lower(): v for k, v in headers.items()}
    options = [f"headers: {json.dumps(extra)}"]  # the engine takes these two only as options of their own
    if "user-agent" in named:
        options.append(f"userAgent: {json.dumps(named['user-agent'])}")
    if "accept-language" in named:
        options.append(f"locale: {json.dumps(named['accept-language'].split(',')[0].split(';')[0].strip())}")
    return "{ " + ", ".join(options) + " }"


# Shared by the signed-out look and every signed-in test. It needs a constant ORIGIN in the file.
ONE_HOP_JS = r"""
// One hop only: the answer is read with no redirect followed. A redirect is handed back to the caller, never to the browser. Every other
// answer goes to the page with Snare's connect-src policy, and without the headers that would have the browser report somewhere else.
async function oneHop(route: any) {
  const res = await route.fetch();
  const headers: Record<string, string> = {};
  for (const [k, v] of Object.entries(res.headers)) {
    if (!['content-encoding', 'content-length', 'transfer-encoding', 'report-to', 'reporting-endpoints', 'nel', 'speculation-rules'].includes(k.toLowerCase())) headers[k.toLowerCase()] = String(v);
  }
  for (const k of ['content-security-policy', 'content-security-policy-report-only']) {
    if (headers[k]) headers[k] = headers[k].replace(/(^|[;,])\s*report-(uri|to)\b[^;,]*/gi, '$1');
  }
  if (res.status >= 300 && res.status < 400 && headers['location'] !== undefined) {
    let to = '';
    try { to = new URL(headers['location'], route.request.url).href; } catch { /* no readable target */ }
    return { status: res.status as number, headers, redirect: to as string | null };
  }
  const body = await res.body();
  const policy = "connect-src 'self' " + ORIGIN.replace(/^http/, 'ws') + ' data: blob:';
  headers['content-security-policy'] = headers['content-security-policy'] ? headers['content-security-policy'] + ', ' + policy : policy;
  await route.fulfill({ status: res.status, headers, body });
  return { status: res.status as number, headers, redirect: null as string | null };
}
"""

# The signed-in tests' rule, on top of oneHop. It needs ORIGIN and appendFileSync in the file.
GUARD_JS = r"""
// What Snare would not follow, kept for the report. `top`: the page itself tried to leave for another address.
const REFUSED: { step: string; kind: string; to: string }[] = [];
function refused(step: string, kind: string, to: string) {
  if (REFUSED.some((e) => e.step === step && e.kind === kind && e.to === to)) return;
  REFUSED.push({ step, kind, to });
  appendFileSync('refused.jsonl', JSON.stringify({ step, kind, to }) + '\n');
}
const TOP = '/__snare_left__';
const BLANK = '/__snare_blank__';  // an empty page of Snare's own on the app's address
const originOr = (u: string) => { try { return new URL(u).origin; } catch { return 'an unreadable address'; } };
const blank = (script: string, attribute: string) => '<!doctype html><html ' + attribute + '><link rel="icon" href="data:,"><script>' + script + '</script></html>';
const inline = (text: string) => JSON.stringify(text).replace(/</g, '\\u003c');
// A page the browser was not allowed to load: blank. When it was the whole tab, and not a frame, it says so to the route rule.
function stopped(route: any, kind: string, to: string) {
  const say = 'if (window === window.top) new Image().src = ' + inline(ORIGIN + TOP + '?kind=' + kind + '&to=' + encodeURIComponent(to)) + ' + (window.opener ? "&popup=1" : "")';
  return route.fulfill({ status: 200, contentType: 'text/html', body: blank(say, 'data-snare-left') });
}
// Only this origin is reached. `before` sees each request that may leave and returns false to hold it back.
async function guardOrigin(browser: any, step: () => string, before?: (r: any) => boolean) {
  if (!(globalThis as any).snareFenced) throw new Error('SNARE_FENCE: the network fence did not start, so Snare opened nothing');
  let hops = 0;
  await browser.route(/.*/, async (route: any) => {
    const r = route.request;
    const u = new URL(r.url);
    const page = r.headers['upgrade-insecure-requests'] === '1';  // Chromium puts this on page and frame loads only
    const reads = ['GET', 'HEAD', 'OPTIONS'].includes(r.method);
    const near = u.hostname === new URL(ORIGIN).hostname;  // the same host on another port or scheme is another origin too
    if (u.origin !== ORIGIN) {
      if (page) return stopped(route, 'page', u.origin);
      if (!reads || near) refused(step(), near ? 'near' : 'data', u.origin);
      return route.abort();
    }
    if (u.pathname === TOP) {
      // A new window the app opened is not the step itself leaving: it is kept for the reason, if the step then fails.
      const kind = u.searchParams.has('popup') ? 'popup' : u.searchParams.get('kind') === 'repost' ? 'repost' : 'top';
      refused(step(), kind, u.searchParams.get('to') ?? '');
      return route.fulfill({ status: 204, body: '' });
    }
    if (u.pathname === BLANK) return route.fulfill({ status: 200, contentType: 'text/html', body: blank('', '') });
    if (before && !before(r)) return page ? route.fulfill({ status: 204, body: '' }) : route.abort();
    // A stream never ends, so it cannot be read one hop at a time.
    if (String(r.headers['accept'] ?? '').includes('text/event-stream')) return route.abort();
    try {
      const a = await oneHop(route);
      if (a.redirect === null) { if (page) hops = 0; return; }
      const away = originOr(a.redirect) !== ORIGIN;
      const held = { ...a.headers };
      delete held['location'];
      if (!page) {
        // A background request is told it was redirected, with nowhere to go. A page's own fetch sees it as any redirect it did not follow.
        refused(step(), away ? (!reads || near ? (near ? 'near' : 'data') : 'asset') : 'redirect', away ? originOr(a.redirect) : u.pathname);
        return route.fulfill({ status: a.status, headers: held, body: '' });
      }
      if (away) return stopped(route, 'page', originOr(a.redirect));
      if (!reads && (a.status === 307 || a.status === 308)) return stopped(route, 'repost', u.pathname);  // it would send the form again
      if (++hops > 20) return route.abort();
      // A redirect on this origin: the browser is sent there by a page of Snare's own, so the next address is routed and checked too.
      const cookies = held['set-cookie'] === undefined ? {} : { 'set-cookie': held['set-cookie'] };
      return route.fulfill({ status: 200, headers: { ...cookies, 'content-type': 'text/html', 'cache-control': 'no-store' },
        body: blank('location.replace(' + inline(a.redirect) + ')', 'data-snare-hop') });
    } catch {
      try { await route.abort(); } catch { /* already answered, or the page moved on */ }
    }
  });
}
const pause = (ms: number) => new Promise((done) => setTimeout(done, ms));
// Waits until the browser is past Snare's own redirect pages.
async function settle(browser: any) {
  for (let i = 0; i < 100; i++) {
    try { if (!(await browser.evaluate(() => document.documentElement.hasAttribute('data-snare-hop')))) return; } catch { /* between two pages */ }
    await pause(100);
  }
}
// After a step that must stay on the app: a short wait for a page that moves on late, then the step fails if the tab tried to leave.
async function stayed(browser: any, step: string) {
  await pause(1000);
  await settle(browser);
  if (REFUSED.some((e) => e.step === step && (e.kind === 'top' || e.kind === 'repost'))) {
    throw new Error('SNARE_LEFT_ORIGIN: this step tried to go to an address Snare does not follow');
  }
}
"""

NEVER = "Snare never sends your test accounts, cookies or SNARE_HEADER anywhere but your app's own address, so it did not follow it, and this was not checked."


def _entries(folder) -> list[dict]:
    try:
        lines = (folder / REFUSED_FILE).read_text("utf-8").splitlines()
    except OSError:
        return []
    out = []
    for line in lines[:500]:
        try:
            e = json.loads(line)
        except ValueError:
            continue
        if isinstance(e, dict):
            out.append({k: str(e.get(k) or "")[:200] for k in ("step", "kind", "to")})
    return out


def _places(entries: list[dict]) -> str:
    """The refused addresses as origins only: everything else in them came from the app and may hold a token."""
    out = []
    for e in entries:
        try:
            place = origin_of(e["to"])
        except ValueError:
            continue
        if re.fullmatch(r"https?://[a-z0-9._\[\]:-]{1,200}", place):
            out.append(place)
    return ", ".join(list(dict.fromkeys(out))[:3]) or "another address"


def refused_reason(folder, steps: tuple[str, ...] | None = None) -> str | None:
    """Why a run that did not pass is NOT CHECKED because of something Snare did not follow, in plain words, or None. `steps` limits it to
    some of the run's steps ("sign in A", "check", "works", "crawl"). A third party the page only reads from (a font, a script) is never a
    reason: it was never needed for a verdict."""
    entries = [e for e in _entries(folder) if steps is None or e["step"] in steps]
    for sign_in in (True, False):
        mine = [e for e in entries if e["step"].startswith("sign in") == sign_in]
        what = "Signing in" if sign_in else "A step"
        left = [e for e in mine if e["kind"] == "top"] or [e for e in mine if e["kind"] == "popup" and sign_in]
        if left:
            return f"{what} tried to go to another address ({_places(left)}). {NEVER}"
        if any(e["kind"] == "repost" for e in mine):
            return (f"{what} was answered with a 307 or 308 redirect, which sends the form again to a new address. Snare did not follow it, "
                    "so this was not checked.")
        near = [e for e in mine if e["kind"] == "near"]
        if near:
            return f"{what} sends requests to another address ({_places(near)}). {NEVER}"
        # A third party's data request is only worth naming when signing in failed: that is how a sign-in service shows up.
        sent = [e for e in mine if e["kind"] == "data"] if sign_in else []
        if sent:
            return (f"Signing in did not finish. It tried to send requests to another address ({_places(sent)}). If your sign-in goes through "
                    f"that service, this is why. {NEVER}")
        if any(e["kind"] == "redirect" for e in mine):
            return (f"{what} made a background request that your app answered with a redirect. Snare does not follow a redirect for a "
                    "background request, which may be why this did not finish, so it was not checked. If the app needs it, use the address it redirects to.")
    return None


def unreached_neighbour(folder) -> str | None:
    """Why a clean access check is not a pass: the check's pages asked the app's own host on another port or scheme, and nothing was sent."""
    if not any(e["step"] == "check" and e["kind"] == "near" for e in _entries(folder)):
        return None
    return refused_reason(folder, ("check",))


def blocked_something_needed(folder, step: str) -> bool:
    """True when a failure in this step may be Snare's doing: it must not be blamed on the app. A third party's data request is left out
    (analytics and error reporting send to one on most pages)."""
    return any(e["step"] == step and e["kind"] in ("top", "popup", "repost", "near", "redirect") for e in _entries(folder))
