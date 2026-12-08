"""e2e (e2e-inc/e2e, Apache-2.0): plain-English checks recorded by an agent, replayed from its cache with no model calls."""
from __future__ import annotations

import json
import re
import shutil
import subprocess
from pathlib import Path
from urllib.parse import urlparse

from datetime import datetime

from snare_scanner.engines import models, origin_guard
from snare_scanner.engines.origin_guard import origin_of, refused_reason
from snare_scanner.engines.common import holds_secret, scrub, test_headers

STATIC = (".js", ".css", ".png", ".jpg", ".jpeg", ".gif", ".svg", ".webp", ".ico", ".woff", ".woff2", ".ttf", ".map")
MAX_CACHE_FILES, MAX_CACHE_BYTES, MAX_BODY = 200, 64_000, 20_000
# Headers a replay never copies: the session's own, and the one Chromium puts on page loads (a replay is a background request, and the
# route rule must read it as one).
NOT_REPLAYED = ("cookie", "authorization", "content-length", "host", "upgrade-insecure-requests")

def js(value: str) -> str:
    """A JavaScript string literal: JSON escaping keeps any sentence or URL inert."""
    return json.dumps(value)


def fetch_all_js() -> str:
    """The one read both the recording session and the replay sessions use, so what A got when recording and what it gets in a fresh session are comparable."""
    return """async ({ list, auth }) => Promise.all(list.map(async (r) => {
    try {
      const headers = { ...r.headers, ...""" + json.dumps(test_headers()) + """ };
      if (auth) headers['authorization'] = auth;
      const res = await fetch(r.url, { method: r.method, body: r.postData ?? undefined, headers, credentials: 'include', redirect: 'manual' });
      // A redirect is not followed: it is an answer of its own, and counts as refused (never as the page behind it).
      if (res.type === 'opaqueredirect') return { url: r.url, status: 302, body: '' };
      return { url: r.url, status: res.status, body: (await res.text()).slice(0, 20000) };
    } catch { return { url: r.url, status: 0, body: '' }; }
  }))"""


ANSWERS_JS = r"""
// The positive control's baseline: the reads of this session that show a record (an id in the address), read again at the end
// of the recording, in this same signed-in session, the same way the replay reads them.
const FETCH_ALL = @@FETCH@@;
const ID_RE = new RegExp(@@ID@@, 'i');
const STATIC_END = @@STATIC@@;
const WANT = new Map<string, any>();
let RECORD_AUTH = '';
function noteRead(r: any) {
  const a = r.headers['authorization'];
  if (a && !RECORD_AUTH) RECORD_AUTH = a;
  if (r.method !== 'GET') return;
  const u = new URL(r.url);
  if (STATIC_END.some((e: string) => u.pathname.toLowerCase().endsWith(e)) || u.pathname.includes('/_next/static/')) return;
  if (!ID_RE.test(u.pathname) && !ID_RE.test(u.search.slice(1))) return;
  const headers: Record<string, string> = {};
  for (const k of Object.keys(r.headers)) if (!@@DROP@@.includes(k.toLowerCase())) headers[k] = r.headers[k];
  if (!WANT.has(r.url)) WANT.set(r.url, { method: 'GET', url: r.url, postData: null, headers });
}
async function writeAnswers(browser: any) {
  try {
    const out = await browser.evaluate(FETCH_ALL, { list: [...WANT.values()].slice(0, 40), auth: RECORD_AUTH });
    writeFileSync('recorded-A.json', JSON.stringify(out));
  } catch { /* nothing recorded: the control then needs only a 2xx, and says so */ }
}
"""


def answers_js() -> str:
    from snare_scanner.engines.access import ID
    return (ANSWERS_JS.replace("@@DROP@@", json.dumps(list(NOT_REPLAYED))).replace("@@FETCH@@", fetch_all_js()).replace("@@ID@@", js(ID.pattern)).replace("@@STATIC@@", json.dumps(list(STATIC))))


def guard_js() -> str:
    """What every signed-in test file starts with: the route rule that keeps it on the app's own origin (engines/origin_guard)."""
    return origin_guard.ONE_HOP_JS + origin_guard.GUARD_JS


def config_head(target_url: str) -> str:
    return "import type { E2EConfig } from 'e2e';\nimport { web } from '@e2e-dev/web';\n" + origin_guard.config_prelude(target_url)


def setup_file(target_url: str, setups: list[str], extra: str = "") -> str:
    return ("import { test } from '@e2e-dev/web';\nimport { credentials } from 'e2e';\nimport { appendFileSync } from 'node:fs';\n\n"
            f"const ORIGIN = {js(origin_of(target_url))};\n" + guard_js() + extra + "\n" + "\n\n".join(setups) + "\n")


def restore_setup(label: str, landing: str, strict: bool = True) -> str:
    """The setup test for an account the person signed in by hand (snare signin): put its cookies in the browser and open the page the person
    landed on. No password, no agent step, no model. The cookies come from the engine's own environment (never a file) and are for the app's
    own host only; guardOrigin keeps this browser on the app's origin like every other signed-in run."""
    env_a, env_b = f"SNARE_SESSION_{label}", f"E2E_SECRET_SNARE_SESSION_{label}"
    return f"""test.setup('authenticate {label}', {{ sessions: ['{label}'] }}, async ({{ app, session, browser }}) => {{
  await guardOrigin(browser, () => 'sign in {label}');
  const saved = JSON.parse(process.env.{env_b} ?? process.env.{env_a} ?? '[]');
  if (!saved.length) throw new Error('SIGN_IN_FORM: the saved session for {label} is missing, so Snare did not sign in');
  await browser.setCookies(saved);
  await app.open({js(landing)});
  await settle(browser);
  await stayed(browser, 'sign in {label}');
  await session.save('{label}');
}});"""


def session_accounts(accounts: dict[str, dict]) -> dict[str, dict]:
    return {k: v for k, v in accounts.items() if v.get("session")}


def write_project(dir: Path, target_url: str, accounts: dict[str, dict], provider: str, check: dict, cache_files: dict[str, str],
                  signed_out_start: bool = False, identity: str = "", model_id: str | None = None, endpoint: str | None = None, journey: bool = False,
                  max_model_calls: int | None = None) -> None:
    """journey=True writes the works test (act the sentence as account A, then assert it) instead of the access check.
    max_model_calls caps each agent step (maxModelCalls and maxSteps, 1 to 25); None writes nothing new."""
    # e2e keys every recording on the project id and the app identity. Both must be the same on every run, or nothing ever replays:
    # without projectId it is made from this folder's path (a new temporary folder per run), and without identity from the address
    # (a new one per pull request preview).
    app_identity = f", identity: {js(identity)}" if identity else ""
    known = provider in models.providers() and models.providers()[provider]["kind"] != "none"
    imp, agent = models.model_setup(provider if known else "openrouter", model_id if known else None, endpoint)
    if max_model_calls is not None:
        n = min(25, max(1, int(max_model_calls)))
        agent = agent[:-1].rstrip() + f", maxModelCalls: {n}, maxSteps: {n} }}"
    # An agent provider (Claude Code, Codex) starts a process that gets every variable except E2E_SECRET_*, so the passwords travel
    # under those names (attack._env). Every other provider keeps SNARE_*_PASSWORD.
    prefix = "E2E_SECRET_SNARE" if known and models.local_only(provider) else "SNARE"
    by_hand = session_accounts(accounts)  # signed in by the person (snare signin): no password exists, so no credentials entry either
    creds = ",\n".join(
        f"    {label}: {{ username: {js(a['username'])}, password: process.env.{prefix}_{label}_PASSWORD ?? '' }}" for label, a in sorted(accounts.items())
        if label not in by_hand)
    signed_out_start = signed_out_start and "A" not in by_hand
    (dir / "tests").mkdir(parents=True, exist_ok=True)
    (dir / "e2e.config.ts").write_text(config_head(target_url) + f"""{imp}

export default {{
  projectId: 'snare',
  targets: [{{ engine: web({origin_guard.web_options(test_headers())}), app: {{ url: {js(target_url)}{app_identity} }} }}],
  agents: {{ default: {agent} }},
  cache: {{ mode: 'read-write', dir: '.e2e/cache' }},
  video: 'on',
  credentials: {{
{creds}
  }},
}} satisfies E2EConfig;
""")
    setups = []
    for label, a in sorted(accounts.items()):
        if label in by_hand:
            setups.append(restore_setup(label, a["session"]["landing"]))
            continue
        setups.append(f"""test.setup('authenticate {label}', {{ sessions: [{js(label).replace('"', "'")}] }}, async ({{ app, agent, session, browser }}) => {{
  await guardOrigin(browser, () => 'sign in {label}');
  const who = credentials.user('{label}');
  await app.open({js(urlparse(a['sign_in_url']).path or '/')});
  await settle(browser);
  await agent.act('sign in with the username {{username}} and the password {{password}}', {{ params: {{ username: who.username, password: who.password }} }});
  await stayed(browser, 'sign in {label}');
  await agent.assert('the user is signed in');
  await session.save('{label}');
}});""")
    (dir / "tests" / "auth.setup.e2e.ts").write_text(setup_file(target_url, setups))
    if journey:
        (dir / "tests" / "works.e2e.ts").write_text(f"""import {{ test }} from '@e2e-dev/web';
import {{ appendFileSync }} from 'node:fs';

const ORIGIN = {js(origin_of(target_url))};
{guard_js()}
test('works', {{ session: 'A' }}, async ({{ app, agent, browser }}) => {{
  await guardOrigin(browser, () => 'works');
  await app.open('/');
  await settle(browser);
  await agent.act({js("Do what a regular signed-in user does, using only your own account: " + check["sentence"])});
  await stayed(browser, 'works');
  await agent.assert({js("The page shows that this worked: " + check["sentence"])});
}});
""")
        cache = dir / ".e2e" / "cache"
        cache.mkdir(parents=True, exist_ok=True)
        for name, text in cache_files.items():
            if "/" not in name and name.endswith(".json"):
                (cache / name).write_text(text)
        return
    session_opt = "" if signed_out_start else ", { session: 'A' }"
    imports = "import { test } from '@e2e-dev/web';\nimport { appendFileSync, writeFileSync } from 'node:fs';\n" + ("import { credentials } from 'e2e';\n" if signed_out_start else "")
    if signed_out_start:
        path = js(urlparse(accounts["A"]["sign_in_url"]).path or "/")
        sign_in = f"""  const who = credentials.user('A');
  await app.open({path});
  await settle(browser);
  await agent.act('sign in with the username {{username}} and the password {{password}}', {{ params: {{ username: who.username, password: who.password }} }});
  await stayed(browser, step);
  await agent.assert('the user is signed in');
  step = 'check';
"""
    else:
        sign_in = "  await app.open('/');\n  await settle(browser);\n"
    first = "sign in A" if signed_out_start else "check"
    (dir / "tests" / "check.e2e.ts").write_text(f"""{imports}
const ORIGIN = {js(origin_of(target_url))};
{guard_js()}{answers_js()}
test('check'{session_opt}, async ({{ app, agent, browser }}) => {{
  let step = '{first}';
  await guardOrigin(browser, () => step, (r) => {{
    noteRead(r);
    appendFileSync('requests.jsonl', JSON.stringify({{ method: r.method, url: r.url, headers: r.headers, postData: r.postData ?? null }}) + '\\n');
    return true;
  }});
{sign_in}  await agent.act({js("Do what a normal user does to reach this goal, using only your own account: " + check["sentence"])});
  await stayed(browser, 'check');
  await agent.assert('the page finished loading without an error message');
  await writeAnswers(browser);
}});
""")
    cache = dir / ".e2e" / "cache"
    cache.mkdir(parents=True, exist_ok=True)
    for name, text in cache_files.items():
        if "/" not in name and name.endswith(".json"):
            (cache / name).write_text(text)


CRAWL_MAX_PAGES, CRAWL_MAX_DEPTH = 30, 3
# Paths and labels a crawl never follows or presses. Kept wide on purpose: skipping too much is safe, skipping too little is not.
CRAWL_SKIP = "log-?out|sign-?out|delete|remove|destroy|unsubscribe|cancel|pay|purchase|checkout|deactivate|close.?account"


SIGN_IN_HELPER = r"""
// Plain browser automation, no model: find the fields by label or type, fill them, press the button, and check that the page moved on.
async function signIn(screen: any, browser: any, who: any, signInPath: string) {
  const labelled = screen.getByLabel(/e-?mail|user ?name|login|account/i).first();
  const user = (await labelled.count()) > 0 ? labelled : browser.locator('input[type=email], input[type=text], input:not([type])').first();
  const pass = browser.locator('input[type=password]').first();
  if ((await user.count()) === 0 || (await pass.count()) === 0) throw new Error('SIGN_IN_FORM: no user name field and password field were found on the sign-in page');
  await user.fill(who.username);
  await pass.fill(who.password);
  const named = screen.getByRole('button', /sign ?in|log ?in|continue|submit|next/i).first();
  const button = (await named.count()) > 0 ? named : browser.locator('button[type=submit], input[type=submit], form button').first();
  if ((await button.count()) === 0) throw new Error('SIGN_IN_FORM: no sign-in button was found');
  await button.tap();
  for (let i = 0; i < 40; i++) {
    await new Promise((r) => setTimeout(r, 250));
    const here = new URL(await browser.url()).pathname;
    if (here !== signInPath || (await browser.locator('input[type=password]').count()) === 0) return;
  }
  throw new Error('SIGN_IN_FORM: the page did not move on after the sign-in button was pressed');
}
"""

CRAWL_TEST = r"""import { test } from '@e2e-dev/web';
import { appendFileSync, writeFileSync } from 'node:fs';
@@ANSWERS@@
const ORIGIN = @@ORIGIN@@;
const START = @@START@@;
const MAX_PAGES = @@MAX_PAGES@@;
const MAX_DEPTH = @@MAX_DEPTH@@;
const CLICK = @@CLICK@@;
const MAX_CLICKS = 5;
const SKIP = /(@@SKIP@@)/i;

test('crawl', @@SESSION@@async ({ app, browser }) => {
  const stats = { visited: [] as { url: string; depth: number }[], failed: [] as string[], skipped: [] as string[], elsewhere: [] as string[], blocked: 0, clicked: 0, capped: false };
@@ROUTE@@@@DIALOGS@@
  const seen = new Set<string>();
  const queue: [string, number][] = [[ORIGIN + START, 0]];
  try {
    while (queue.length > 0) {
      if (stats.visited.length >= MAX_PAGES) { stats.capped = true; break; }
      const [url, depth] = queue.shift()!;
      const key = url.split('#')[0];
      if (seen.has(key)) continue;
      seen.add(key);
      let path = '';
      try { const u = new URL(key); if (u.origin !== ORIGIN) continue; path = u.pathname; } catch { continue; }
@@LEAVE@@
      try {
@@GOTO@@
      } catch {
@@FAILED@@
      }
@@VISITED@@
@@CLICKS@@
    }
@@FINISH@@
  } finally {
@@SAVE@@
  }
});
"""

# What the account crawl puts into the shared loop above.
ACCOUNT_PARTS = {
    "SESSION": "{ session: 'A' }, ",
    "ROUTE": r"""  // Only this origin is reached (guardOrigin). Only reads leave the browser.
  await guardOrigin(browser, () => 'crawl', (r) => {
    noteRead(r);
    if (r.method === 'GET' || r.method === 'HEAD') {
      appendFileSync('requests.jsonl', JSON.stringify({ method: r.method, url: r.url, headers: r.headers, postData: null }) + '\n');
    } else if (r.method !== 'OPTIONS') {
      stats.blocked++;
      return false;
    }
    return true;
  });
""",
    "LEAVE": "      if (SKIP.test(path)) { stats.skipped.push(key); continue; }",
    "GOTO": """        try {
          await browser.goto(key, { waitUntil: 'networkidle' });
        } catch (error) {
          if (!(await browser.evaluate(() => document.documentElement.matches('[data-snare-hop], [data-snare-left]')))) throw error;
        }
        await settle(browser);""",
    "FAILED": """        stats.failed.push(key);
        continue;""",
    "VISITED": """      // A page that sent the browser to another address was not opened: it is not counted as one the crawl reached.
      if (await browser.evaluate((origin: string) => location.origin !== origin || document.documentElement.hasAttribute('data-snare-left'), ORIGIN)) {
        stats.elsewhere.push(key);
        continue;
      }
      stats.visited.push({ url: key, depth });
      if (depth < MAX_DEPTH) {
        const links = await browser.evaluate(() => [...document.querySelectorAll('a[href]')].map((a: any) => a.href as string));
        for (const l of links) queue.push([l, depth + 1]);
      }""",
    "FINISH": "    await writeAnswers(browser);",
    "SAVE": "    writeFileSync('crawl.json', JSON.stringify({ ...stats, maxPages: MAX_PAGES, maxDepth: MAX_DEPTH, click: CLICK }));",
}


def _fill(template: str, parts: dict[str, str]) -> str:
    for name, text in parts.items():
        template = template.replace(f"@@{name}@@", text)
    return template


CRAWL_CLICKS = r"""      if (CLICK) {
        // Opt in only. Presses non-submit buttons and [onclick] elements, and submits GET forms that already hold a value. Never a POST form.
        const marked = await browser.evaluate((arg: { skip: string }) => {
          const bad = new RegExp(arg.skip, 'i');
          const out: string[] = [];
          let i = 0;
          const wording = (el: any) => [el.innerText, el.value, el.getAttribute('aria-label'), el.title, el.getAttribute('onclick'), el.getAttribute('href'), el.id].join(' ');
          for (const el of Array.from(document.querySelectorAll('button, input[type=button], [onclick]')) as any[]) {
            if (el.disabled || (el.tagName === 'BUTTON' && el.type !== 'button' && el.form) || bad.test(wording(el))) continue;  // a button inside a form may submit it
            el.setAttribute('data-snare-click', 'b' + i++);
            out.push('b' + (i - 1));
          }
          for (const form of Array.from(document.forms) as any[]) {
            const method = (form.getAttribute('method') || 'get').toLowerCase();
            const submit = form.querySelector('button[type=submit], input[type=submit], button:not([type])');
            const fields = Array.from(form.querySelectorAll('input, select, textarea')) as any[];
            if (method !== 'get' || !submit || bad.test(wording(submit)) || bad.test(form.getAttribute('action') || '')) continue;
            if (fields.some((f) => f.type === 'password' || f.type === 'file')) continue;
            if (fields.some((f) => f.required && !f.value)) continue;
            if (!fields.some((f) => f.name && f.type !== 'submit' && f.type !== 'hidden' && f.value)) continue;
            submit.setAttribute('data-snare-click', 'f' + i++);
            out.push('f' + (i - 1));
          }
          return out;
        }, { skip: SKIP.source });
        for (const id of marked.slice(0, MAX_CLICKS)) {
          try {
            await browser.locator('[data-snare-click="' + id + '"]').click({ timeout: 3000 });
            stats.clicked++;
            await new Promise((r) => setTimeout(r, 600));
            await browser.goto(key, { waitUntil: 'networkidle' });
          } catch { /* a press that could not happen is not an error */ }
        }
      }"""


def _identity(identity: str) -> str:
    return f", identity: {js(identity)}" if identity else ""


# The signed-out look: the same loop with no account. It reads each answer one hop at a time (engines/origin_guard, as the signed-in runs
# do) and follows no redirect itself: a same-origin target of a page becomes a page to open, checked again like any link. Service workers
# are refused because their requests are not routed.
EXPLORE_NET = 600  # requests the pages may make in one look, at most
EXPLORE_ROUTE = r"""  const MAX_REQUESTS = @@MAX_REQUESTS@@;
  const MAX_REPEATS = 5;
  const GAP_MS = @@GAP_MS@@;
  const BUDGET_MS = @@BUDGET_MS@@;
  const ASSET = new RegExp(@@ASSET@@, 'i');
  const began = Date.now();
  const net: { url: string; method: string; status: number; type: string; note: string }[] = [];
  const redirects = new Map<string, string>();
  const offOrigin = new Set<string>();
  const data = new Set<string>();
  const links = new Set<string>();
  const deep = new Set<string>();
  const hashes = new Set<string>();
  const asked = new Map<string, number>();
  const extra = { redirects: [] as { from: string; to: string }[], busy: [] as string[], buttons: 0, forms: 0, requestCap: false, timeUp: false, done: false };
  let sent = 0;
  let gate = 0;
  const bare = (u: string) => u.split('#')[0];
  const leftAlone = (u: URL) => {
    try { return SKIP.test(decodeURIComponent(u.pathname + u.search)); } catch { return true; }
  };
  function save() {
    const requests = net.filter((e) => data.has(e.url) || e.note === 'blocked' || e.note === 'stream' || /javascript/i.test(e.type))
      .map((e) => ({ method: e.method, url: e.url, status: e.status, note: e.note, kind: data.has(e.url) || e.note === 'blocked' || e.note === 'stream' ? 'data' : 'script' }));
    const unopened = [...deep].filter((u) => !seen.has(u)).length;
    const waiting = new Set(queue.map(([u]) => bare(u)).filter((u) => !seen.has(u))).size;
    writeFileSync('explore.json', JSON.stringify({ ...stats, ...extra, requests: requests, links: [...links].slice(0, 200), offOrigin: [...offOrigin].slice(0, 20),
      tooDeep: unopened, notOpened: waiting, hashRoutes: hashes.size, maxPages: MAX_PAGES, maxDepth: MAX_DEPTH, maxRequests: MAX_REQUESTS }));
  }
  await browser.addInitScript(() => {
    performance.setResourceTimingBufferSize(5000);
    if (navigator.serviceWorker) navigator.serviceWorker.register = () => Promise.reject(new Error('blocked by Snare'));
  });
  // A refused page load is answered here with a blank page: aborting one leaves the browser on its error page, which breaks the next load.
  const refuse = (route: any) => String(route.request.headers['accept'] ?? '').includes('text/html')
    ? route.fulfill({ status: 200, contentType: 'text/html', body: '' }) : route.abort();
  if (!(globalThis as any).snareFenced) throw new Error('SNARE_FENCE: the network fence did not start, so Snare opened nothing');
  // Only this origin is reached, and only reads leave the browser.
  await browser.route(/.*/, async (route) => {
    const r = route.request;
    const u = new URL(r.url);
    if (u.origin !== ORIGIN) { offOrigin.add(u.origin); return refuse(route); }
    // A page the app's own script sends the browser to is under the same name rule as a link.
    if (String(r.headers['accept'] ?? '').includes('text/html') && leftAlone(u)) { stats.skipped.push(bare(r.url)); return refuse(route); }
    const again = (asked.get(r.method + ' ' + r.url) ?? 0) + 1;
    asked.set(r.method + ' ' + r.url, again);
    if (again > MAX_REPEATS) return route.abort();
    const entry = { url: r.url, method: r.method, status: 0, type: '', note: '' };
    if (net.length < MAX_REQUESTS * 2) net.push(entry);
    if (r.method !== 'GET' && r.method !== 'HEAD') { stats.blocked++; entry.note = 'blocked'; return refuse(route); }
    if (String(r.headers['accept'] ?? '').includes('text/event-stream')) { entry.note = 'stream'; return route.abort(); }
    if (sent >= MAX_REQUESTS) { entry.note = 'cap'; extra.requestCap = true; return route.abort(); }
    sent++;
    if (GAP_MS > 0) {
      const at = Math.max(Date.now(), gate);
      gate = at + GAP_MS;
      await new Promise((done) => setTimeout(done, at - Date.now()));
    }
    try {
      const a = await oneHop(route);
      entry.status = a.status;
      entry.type = a.headers['content-type'] ?? '';
      if (a.redirect !== null) {
        redirects.set(r.url, a.redirect);
        entry.note = 'redirect';
        await refuse(route);
      }
    } catch {
      try { await route.abort(); } catch { /* already answered, or the page moved on */ }
    }
  });
"""
EXPLORE_LEAVE = r"""      const here = new URL(key);
      if (ASSET.test(path)) continue;
      if (leftAlone(here)) { stats.skipped.push(key); continue; }
      if (Date.now() - began > BUDGET_MS) { extra.timeUp = true; break; }"""
EXPLORE_FAILED = r"""        // A page that answered but never went quiet (it keeps asking for something) is still read.
        if (!net.some((e) => e.url === new URL(key).href && e.status > 0) || bare(await browser.url()) !== new URL(key).href) {
          stats.failed.push(key);
          save();
          continue;
        }
        extra.busy.push(key);"""
EXPLORE_VISITED = r"""      const to = redirects.get(new URL(key).href);
      if (to !== undefined) {  // a page address that redirects: its target is a page of its own, checked again like any link
        extra.redirects.push({ from: key, to });
        if (to && new URL(to).origin === ORIGIN) queue.unshift([to, depth]);
        else if (to) offOrigin.add(new URL(to).origin);
        save();
        continue;
      }
      const answer = net.find((e) => e.url === new URL(key).href && e.status > 0);
      stats.visited.push({ url: key, depth, status: answer ? answer.status : 0 } as any);
      try {
        const found = await browser.evaluate(() => ({
          links: [...document.querySelectorAll('a[href], area[href]')].slice(0, 500).map((a: any) => String(a.href)),
          buttons: document.querySelectorAll('button, input[type=button], input[type=submit], [role=button], [onclick]').length,
          forms: document.forms.length,
          data: performance.getEntriesByType('resource').filter((e: any) => ['fetch', 'xmlhttprequest', 'beacon'].includes(e.initiatorType)).map((e) => e.name),
        }));
        extra.buttons += found.buttons;
        extra.forms += found.forms;
        for (const d of found.data) data.add(d);
        for (const l of found.links) {
          let to: URL;
          try { to = new URL(l); } catch { continue; }
          if (to.protocol !== 'http:' && to.protocol !== 'https:') continue;
          if (to.origin !== ORIGIN) { offOrigin.add(to.origin); continue; }
          if (to.hash.startsWith('#/')) hashes.add(to.href);
          if (!ASSET.test(to.pathname) && !leftAlone(to)) links.add(bare(to.href));
          if (ASSET.test(to.pathname)) continue;
          if (depth < MAX_DEPTH) queue.push([to.href, depth + 1]);
          else deep.add(bare(to.href));
        }
      } catch { /* the page left before it could be read */ }
      save();"""
# A page that never goes quiet is given this long, and one address is asked at most this often while one page is open: polling must not
# use up the request limit.
EXPLORE_GOTO = r"""        asked.clear();
        await browser.goto(key, { waitUntil: 'networkidle', timeout: 10000 });"""
EXPLORE_PARTS = {"GOTO": EXPLORE_GOTO, "SESSION": "", "ROUTE": EXPLORE_ROUTE, "LEAVE": EXPLORE_LEAVE, "FAILED": EXPLORE_FAILED, "VISITED": EXPLORE_VISITED,
                 "FINISH": "    extra.done = true;", "SAVE": "    save();"}


def write_explore_project(dir: Path, target_url: str, *, skip: str, assets: str, headers: dict[str, str] | None = None, gap_ms: int = 0,
                          budget_ms: int = 150_000) -> None:
    """The signed-out look: no account, no sign-in, no model, no click and no form. `skip` is the pattern a path and its query must not
    match to be opened, `assets` the file endings never opened as pages, `gap_ms` the least time between two requests (0: none)."""
    test_dir = dir / "tests"
    test_dir.mkdir(parents=True, exist_ok=True)
    # web({ headers }) is what puts them on route.fetch, for the app's own origin only.
    (dir / "e2e.config.ts").write_text(config_head(target_url) + f"""
export default {{
  projectId: 'snare',
  targets: [{{ engine: web({origin_guard.web_options(headers or {})}), app: {{ url: {js(target_url)} }} }}],
  timeout: {int(budget_ms) + 60_000},
}} satisfies E2EConfig;
""")
    route = _fill(EXPLORE_ROUTE, {"MAX_REQUESTS": str(EXPLORE_NET), "GAP_MS": str(int(gap_ms)), "BUDGET_MS": str(int(budget_ms)), "ASSET": js(assets)})
    test = _fill(CRAWL_TEST, {**EXPLORE_PARTS, "ROUTE": route}).replace("test('crawl'", "test('explore'")
    test = (test.replace("import { appendFileSync, writeFileSync } from 'node:fs';", "import { writeFileSync } from 'node:fs';")
            .replace("@@ANSWERS@@\n", origin_guard.ONE_HOP_JS).replace("@@ORIGIN@@", js(origin_of(target_url))).replace("@@START@@", js(urlparse(target_url).path or "/"))
            .replace("@@MAX_PAGES@@", str(CRAWL_MAX_PAGES)).replace("@@MAX_DEPTH@@", str(CRAWL_MAX_DEPTH)).replace("@@CLICK@@", "false")
            .replace("@@SKIP@@", skip)
            .replace("@@DIALOGS@@\n", "  await browser.onDialog('dismiss');\n")
            .replace("@@CLICKS@@", ""))
    (test_dir / "crawl.e2e.ts").write_text(test)


def read_explore(dir: Path) -> dict:
    """What the signed-out look wrote about itself, or {} when it wrote nothing readable."""
    try:
        raw = json.loads((dir / "explore.json").read_text("utf-8"))
    except (OSError, ValueError):
        return {}
    return raw if isinstance(raw, dict) else {}


def write_crawl_project(dir: Path, target_url: str, accounts: dict[str, dict], identity: str = "", click: bool = False,
                        paths: tuple[str, ...] = ()) -> None:
    """The no-model project: sign in as each account by filling the form, then crawl as A by following same-origin links.
    No agent, no model and no attack sentence in any file; passwords come from the environment by name only."""
    by_hand = session_accounts(accounts)
    creds = ",\n".join(
        f"    {label}: {{ username: {js(a['username'])}, password: process.env.SNARE_{label}_PASSWORD ?? '' }}" for label, a in sorted(accounts.items())
        if label not in by_hand)
    (dir / "tests").mkdir(parents=True, exist_ok=True)
    (dir / "e2e.config.ts").write_text(config_head(target_url) + f"""
export default {{
  projectId: 'snare',
  targets: [{{ engine: web({origin_guard.web_options(test_headers())}), app: {{ url: {js(target_url)}{_identity(identity)} }} }}],
  cache: {{ mode: 'read-write', dir: '.e2e/cache' }},
  video: 'on',
  credentials: {{
{creds}
  }},
}} satisfies E2EConfig;
""")
    setups = []
    for label, a in sorted(accounts.items()):
        if label in by_hand:
            setups.append(restore_setup(label, a["session"]["landing"]))
            continue
        path = urlparse(a["sign_in_url"]).path or "/"
        setups.append(f"""test.setup('authenticate {label}', {{ sessions: [{js(label).replace('"', "'")}] }}, async ({{ app, screen, session, browser }}) => {{
  await guardOrigin(browser, () => 'sign in {label}');
  const who = credentials.user('{label}');
  await app.open({js(path)});
  await settle(browser);
  await signIn(screen, browser, who, {js(path)});
  await stayed(browser, 'sign in {label}');
  await session.save('{label}');
}});""")
    (dir / "tests" / "auth.setup.e2e.ts").write_text(setup_file(target_url, setups, SIGN_IN_HELPER))
    start = urlparse(target_url).path or "/"
    crawl = (_fill(CRAWL_TEST, ACCOUNT_PARTS).replace("@@ANSWERS@@", guard_js() + answers_js()).replace("@@ORIGIN@@", js(origin_of(target_url))).replace("@@START@@", js(start))
             .replace("@@MAX_PAGES@@", str(CRAWL_MAX_PAGES)).replace("@@MAX_DEPTH@@", str(CRAWL_MAX_DEPTH))
             .replace("@@CLICK@@", "true" if click else "false").replace("@@SKIP@@", CRAWL_SKIP)
             .replace("@@DIALOGS@@", "  await browser.onDialog('dismiss');\n" if click else "")
             .replace("@@CLICKS@@", CRAWL_CLICKS if click else ""))
    if paths:  # extra start paths from snare.scope.toml: still same origin, still under CRAWL_SKIP and the page cap; JSON keeps them inert
        crawl = crawl.replace("  const queue: [string, number][] = [[ORIGIN + START, 0]];",
                              f"  const EXTRA: string[] = {json.dumps(list(paths))};\n"
                              "  const queue: [string, number][] = [[ORIGIN + START, 0], ...EXTRA.map((p: string): [string, number] => [ORIGIN + p, 0])];", 1)
    (dir / "tests" / "crawl.e2e.ts").write_text(crawl)


def read_crawl(dir: Path) -> dict:
    """What the crawl wrote about itself. A missing or unreadable file means it did not finish."""
    try:
        raw = json.loads((dir / "crawl.json").read_text("utf-8"))
    except (OSError, ValueError):
        return {}
    if not isinstance(raw, dict):
        return {}

    def urls(key):
        return [str(x.get("url") if isinstance(x, dict) else x) for x in raw[key] if x][:200] if isinstance(raw.get(key), list) else []

    visited = [x for x in raw.get("visited", []) if isinstance(x, dict) and x.get("url")] if isinstance(raw.get("visited"), list) else []
    return {"visited": [{"url": str(x["url"]), "depth": int(x.get("depth") or 0)} for x in visited][:200], "failed": urls("failed"), "skipped": urls("skipped"), "elsewhere": urls("elsewhere"),
            "blocked": int(raw.get("blocked") or 0), "clicked": int(raw.get("clicked") or 0), "capped": bool(raw.get("capped")),
            "max_pages": int(raw.get("maxPages") or CRAWL_MAX_PAGES), "max_depth": int(raw.get("maxDepth") or CRAWL_MAX_DEPTH), "click": bool(raw.get("click"))}


def run_project(dir: Path, env: dict, run_cmd=subprocess.run, timeout: int = 600) -> dict:
    try:
        with origin_guard.dead_proxy() as proxy:  # where the browser sends everything that is not for the app: nothing answers there
            p = run_cmd([shutil.which("npx") or "npx", "e2e", "run", "--reporter", "json"], cwd=str(dir), env={**env, origin_guard.PROXY_ENV: proxy},
                        capture_output=True, text=True, timeout=timeout)
    except (subprocess.TimeoutExpired, OSError):
        return {"tests": [], "error": "timeout"}
    try:
        return json.loads(p.stdout or "{}")
    except ValueError:
        return {"tests": [], "error": "unreadable report"}


def _results(report: dict) -> list[dict]:
    run = report.get("run") if isinstance(report, dict) else None
    res = run.get("results") if isinstance(run, dict) else None
    return [r for r in res if isinstance(r, dict)] if isinstance(res, list) else []


def _result(report: dict, title: str) -> dict | None:
    return next((r for r in _results(report) if r.get("kind") == "test" and r.get("titlePath") == [title]), None)


def parse_e2e_report(report: dict, provider: str | None = None, title: str = "check") -> tuple[str, str | None]:
    results = _results(report)
    if any(r.get("kind") == "setup" and r.get("status") in ("failed", "skipped", "timedOut", "interrupted") for r in results):
        why = "Snare could not sign in with a test account. Check the account details and that there is no captcha."
        if models.local_only(provider):
            why += f" If the tool itself is signed out, run {models.providers()[provider]['login_command']}."
        return "needs_look", why
    check = _result(report, title)
    if check and check.get("status") == "passed":
        return "pass", None
    return "needs_look", "The flow could not be completed. The app may have changed; Snare will record it again next run."


def _ms(iso: str | None) -> float | None:
    try:
        return datetime.fromisoformat(str(iso).replace("Z", "+00:00")).timestamp() * 1000
    except ValueError:
        return None


def _attempt(report: dict, title: str) -> dict | None:
    r = _result(report, title)
    attempts = r.get("attempts") if r else None
    return attempts[-1] if isinstance(attempts, list) and attempts else None


def run_steps(report: dict, title: str = "check", forbidden: list[str] | None = None) -> list[dict]:
    hide = [f for f in (forbidden or []) if f]

    def clean(text: str, limit: int) -> str:
        for f in hide:
            text = text.replace(f, "****")
        return scrub(text, limit)

    a = _attempt(report, title)
    if not a:
        return []
    start = _ms(a.get("startedAt")) or 0
    out = []
    for s in (a.get("steps") or [])[:60]:
        at = _ms(s.get("startedAt"))
        events = [clean(str(e.get("detail") or e.get("name") or ""), 160) for e in (s.get("events") or []) if isinstance(e, dict) and e.get("kind") != "model"][:8]
        out.append({"label": clean(str(s.get("label") or s.get("api") or ""), 200), "api": s.get("api", ""), "status": s.get("status", ""),
                    "at_ms": int(max(0, (at or start) - start)), "duration_ms": int(s.get("durationMs") or 0), "events": [e for e in events if e]})
    return out


CACHE_MODES = {"self-finalized": "replayed", "agent-concluded": "handed_off", "missed": "missed"}


def cache_outcome(report: dict, had_cache: bool, title: str = "check") -> str:
    """replayed: the recorded steps ran from the saved recording. handed_off: the app changed and the model took over. missed: nothing saved was used."""
    a = _attempt(report, title) or {}
    acts = [s for s in (a.get("steps") or []) if isinstance(s, dict) and s.get("api") == "agent.act"]
    if not acts:
        return "missed"
    modes = [CACHE_MODES.get(str(s["cache"].get("mode"))) if isinstance(s.get("cache"), dict) else None for s in acts]
    if all(modes):  # the engine says how each step used its recording
        if "handed_off" in modes:
            return "handed_off"
        return "replayed" if all(m == "replayed" for m in modes) else "missed"
    # A report without the cache field: fall back to whether a step called the model.
    if not had_cache:
        return "missed"
    calls = sum(1 for s in acts for e in (s.get("events") or []) if isinstance(e, dict) and e.get("kind") == "model")
    return "handed_off" if calls else "replayed"


def model_calls(report: dict) -> int | None:
    """Every model call the engine reports in this run: each step event of kind 'model', across every result's last attempt
    (sign-in setups included). None when the report could not be read, so the screen never claims zero by mistake."""
    if not isinstance(report, dict) or report.get("error"):
        return None
    n = 0
    for r in _results(report):
        attempts = r.get("attempts")
        a = attempts[-1] if isinstance(attempts, list) and attempts and isinstance(attempts[-1], dict) else {}
        for s in a.get("steps") or []:
            if isinstance(s, dict):
                n += sum(1 for e in (s.get("events") or []) if isinstance(e, dict) and e.get("kind") == "model")
    return n


MAX_VIDEO = 200 * 1024 * 1024


def find_video(project_dir: Path, report: dict, title: str = "check") -> Path | None:
    a = _attempt(report, title) or {}
    out = project_dir / ".e2e"
    names = [x.get("path") for x in (a.get("artifacts") or []) if isinstance(x, dict) and x.get("kind") == "video" and x.get("path")]
    candidates = [out / "results" / n for n in names] + [out / n for n in names] + sorted(out.rglob("video.webm")) if out.exists() else []
    for c in candidates:
        try:
            if c.is_symlink() or not c.is_file() or c.stat().st_size > MAX_VIDEO:
                continue
            c.resolve().relative_to(out.resolve())
            return c
        except (OSError, ValueError):
            continue
    return None


def _same_origin(url: str, origin: str) -> bool:
    try:
        return origin_of(url) == origin
    except (ValueError, TypeError, AttributeError):
        return False


def read_requests(dir: Path, url: str) -> list[dict]:
    """The recorded requests to the app's own origin: another port or scheme on the same host is another origin."""
    home = origin_of(url)
    out, seen = [], set()
    path = dir / "requests.jsonl"
    if not path.exists():
        return out
    for line in path.read_text("utf-8").splitlines():
        try:
            r = json.loads(line)
        except ValueError:
            continue
        u = urlparse(r.get("url", ""))
        if not _same_origin(r.get("url", ""), home) or u.path.lower().endswith(STATIC) or "/_next/static/" in u.path:
            continue
        key = (r.get("method"), r.get("url"), r.get("postData"))
        if key in seen:
            continue
        seen.add(key)
        out.append({"method": r.get("method", "GET"), "url": r["url"], "headers": r.get("headers") or {}, "postData": r.get("postData")})
    return out


def read_cache(dir: Path, forbidden: list[str] | None = None) -> dict[str, str]:
    cache = dir / ".e2e" / "cache"
    out: dict[str, str] = {}
    if cache.exists():
        for p in sorted(cache.glob("*.json"))[:MAX_CACHE_FILES]:
            if p.is_file() and not p.is_symlink() and p.stat().st_size <= MAX_CACHE_BYTES:
                text = p.read_text("utf-8")
                if holds_secret(text, forbidden or []):
                    continue  # never keep a recording that holds a typed password
                out[p.name] = text
    return out


def write_replay(dir: Path, requests: list[dict], burst: dict | None, extra: tuple[str, ...] = (), *, url: str) -> None:
    """`url` is the app's address: a request for any other origin is never written, so it is never sent (and counts as unanswered)."""
    home = origin_of(url)
    requests = [r for r in requests if _same_origin(r.get("url", ""), home)]
    if burst and not _same_origin(burst.get("url", ""), home):
        burst = None
    for label in extra:  # role accounts (the crawl's controls); a label becomes a session name in generated code, so it is checked
        if not re.fullmatch(r"[A-Z]{1,12}", label):
            raise ValueError(f"not a session label: {label!r}")
    clean = [{"method": r["method"], "url": r["url"], "postData": r.get("postData"),
              "headers": {k: v for k, v in r.get("headers", {}).items() if k.lower() not in NOT_REPLAYED}}
             for r in requests]
    payload = json.dumps(clean)
    fetch_all = fetch_all_js()
    capture = """  let SESSION_AUTH = '';
  await guardOrigin(browser, () => 'replay', (r) => {
    const a = r.headers['authorization'];
    if (a && !SESSION_AUTH) SESSION_AUTH = a;
    return true;
  });
  await app.open('/');
  await settle(browser);
  // A front page that left for another address: the requests are sent from an empty page on the app's own address instead.
  if (new URL(await browser.url()).origin !== ORIGIN) await browser.goto(ORIGIN + BLANK);"""
    tests = []
    # Each session reuses its own bearer token, read from the first request its own app sends (apps that sign in with tokens).
    for who, opt in (("A", "{ session: 'A' }"), ("B", "{ session: 'B' }"), ("anon", "{}"), *((x, f"{{ session: '{x}' }}") for x in extra)):
        tests.append(f"""test('replay {who}', {opt}, async ({{ app, browser }}) => {{
{capture}
  const out = await browser.evaluate({fetch_all}, {{ list: REQUESTS, auth: SESSION_AUTH }});
  writeFileSync('replay-{who}.json', JSON.stringify(out));
}});""")
    if burst:
        times = max(1, min(int(burst.get("times", 20)), 30))
        one = json.dumps([{k: burst[k] for k in ("method", "url", "postData", "headers")}] * times)
        tests.append(f"""test('replay burst', {{ session: 'A' }}, async ({{ app, browser }}) => {{
{capture}
  const out = await browser.evaluate({fetch_all}, {{ list: {one}, auth: SESSION_AUTH }});
  writeFileSync('replay-burst.json', JSON.stringify(out));
}});""")
    (dir / "tests").mkdir(parents=True, exist_ok=True)
    (dir / "tests" / "replay.e2e.ts").write_text(
        "import { test } from '@e2e-dev/web';\nimport { appendFileSync, writeFileSync } from 'node:fs';\n\nconst ORIGIN = " + js(home) + ";\n"
        + guard_js() + "\nconst REQUESTS = " + payload + ";\n\n" + "\n\n".join(tests) + "\n")


def read_replay(dir: Path, extra: tuple[str, ...] = ()) -> dict[str, list[dict]]:
    out: dict[str, list[dict]] = {}
    for who in ("A", "B", "anon", "burst", *extra):
        p = dir / f"replay-{who}.json"
        try:
            rows = json.loads(p.read_text("utf-8")) if p.exists() else []
        except ValueError:
            rows = []
        out[who] = [{"url": r.get("url", ""), "status": int(r.get("status", 0)), "body": str(r.get("body", ""))[:MAX_BODY]} for r in rows if isinstance(r, dict)]
    return out


def failed_setups(report: dict) -> set[str]:
    """The labels whose sign-in setup did not pass ("authenticate A" gives "A"); "?" for a failed setup without a readable title."""
    out: set[str] = set()
    for r in _results(report):
        if r.get("kind") == "setup" and r.get("status") in ("failed", "skipped", "timedOut", "interrupted"):
            title = str((r.get("titlePath") or [""])[-1])
            out.add(title.removeprefix("authenticate ").strip() if title.startswith("authenticate ") else "?")
    return out


def read_recorded(dir: Path) -> list[dict]:
    """What account A got for its id-bearing reads at the end of the recording. A missing or unreadable file is an empty list."""
    try:
        rows = json.loads((dir / "recorded-A.json").read_text("utf-8"))
    except (OSError, ValueError):
        return []
    if not isinstance(rows, list):
        return []
    return [{"url": r.get("url", ""), "status": int(r.get("status", 0)), "body": str(r.get("body", ""))[:MAX_BODY]} for r in rows if isinstance(r, dict)]


NOT_YOUR_APP = ("infrastructure", "configuration", "internal", "interrupted")


def parse_works(report: dict, provider: str | None = None, title: str = "works", forbidden: list[str] | None = None) -> tuple[str, str | None, str | None]:
    """A journey is pass, fail (with the failing step named) or needs_look. Only a failed assertion that the journey completed, or a failed act that
    the engine classes as a test failure, is a fail: a model, browser or sign-in problem is never blamed on the app. Unverified against a real model report."""
    outcome, why = parse_e2e_report(report, provider, title=title)
    if outcome == "pass":
        return "pass", None, None
    if "sign in" in (why or ""):
        return "needs_look", None, why
    attempt = _attempt(report, title) or {}
    raw = [s for s in (attempt.get("steps") or []) if isinstance(s, dict)]
    labels = run_steps(report, title, forbidden)
    for i, s in enumerate(raw):
        if s.get("status") in ("passed", "skipped", None, ""):
            continue
        label = labels[i]["label"] if i < len(labels) and labels[i]["label"] else str(s.get("api") or "a step")
        err = s.get("error") if isinstance(s.get("error"), dict) else {}
        category = err.get("category")
        if category in NOT_YOUR_APP:
            return "needs_look", label, f"The model or the browser engine had a problem at the step \"{label}\", not your app. Run again."
        if s.get("api") == "agent.assert" or (s.get("api") == "agent.act" and category == "test"):
            return "fail", label, f"The journey did not complete. Failing step: {label}"
        break
    return "needs_look", None, "The journey could not be completed or judged. The app may have changed; Snare will record it again next run."
