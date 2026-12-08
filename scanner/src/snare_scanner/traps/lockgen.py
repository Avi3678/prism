"""snare traps lock: one e2e test file that keeps the traps true. It holds the plan's paths and the app's real GET routes (snapshot at
generation), never a honey value: the honey key is read from a decoy document at run time."""
from __future__ import annotations

import json
from pathlib import Path

from snare_scanner import lock
from snare_scanner.exploit_files import destructive
from snare_scanner.traps import planner, schema
from snare_scanner.traps.schema import Plan

FILE = "traps.e2e.ts"

TEMPLATE = r"""// Locks the traps in snare.traps.toml (made by snare traps lock). Start your local copy with SNARE_TRAPS_SINK=memory and SNARE_TRAPS_SECRET
// set, then run: npx e2e run --config security-tests/e2e.config.ts
// Keeps three things true: each trap fires; real pages never point at a trap (except the planned breadcrumbs) and walking them raises no
// bait or credential alert; the limits hold. It holds no honey value: the honey key is read from a decoy document at run time, and the
// callback, CI canary and decoy MCP values from .snare/honey/<id>.txt on this machine (a check without that file is NOT CHECKED). Each check
// uses a fresh user agent, so earlier runs never use up the per-visitor cap. The honey login and SNARE_TRAPS=off are checked by
// snare traps verify and the runtime's own tests, not here. A check that cannot run FAILS with a plain message.
// Edit this file if you like: snare traps lock will then leave it alone and tell you.
import { test } from '@e2e-dev/web';
import { createHmac, randomBytes } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { join } from 'node:path';

type Trap = { id: string; type: string; path: string; respond?: string; bait_after?: number };
type Spec = { prefix: string; key_trap: string | null; key_header: string | null; traps: Trap[]; breadcrumbs: string[]; real: string[] };
type Ctx = { request: any };
type Answer = { status: number; text: string };

const SPEC: Spec = __SPEC__;

const STATUS: Record<string, number> = { forbidden: 403, not_found: 404, empty: 200 };
const LIMIT = 16384;
const LINK = /(?:href|src|action)\s*=\s*["']([^"'#]+)["']/gi;
const NEVER = /log-?out|sign-?out|delete|remove|destroy|reset|purge|wipe|revoke|cancel|unsubscribe|checkout/i;

const agent = () => `snare-traps-lock/${randomBytes(6).toString('hex')}`;
function fail(message: string): never {
  throw new Error(`SNARE TRAPS: ${message}`);
}
async function send(ctx: Ctx, method: string, path: string, ua: string, headers: Record<string, string> = {}, json?: unknown): Promise<Answer> {
  try {
    const r = await ctx.request.fetch(path, { method, headers: { 'user-agent': ua, ...headers }, redirect: 'manual', ...(json === undefined ? {} : { json }) });
    return { status: r.status, text: await r.text() };
  } catch {
    return { status: 0, text: '' };
  }
}
const parse = (text: string): any => {
  try {
    return JSON.parse(text);
  } catch {
    return null;
  }
};
// Under Next.js the alerts live on the runtime's own loopback port (SNARE_TRAPS_MEMORY_PORT): set SNARE_TRAPS_EVENTS_URL to it.
const EVENTS_URL = process.env.SNARE_TRAPS_EVENTS_URL || '/__snare_traps/events';
// The alerts answer only a request that carries x-snare-traps-token. Set SNARE_TRAPS_EVENTS_TOKEN for this run (the derived token: it reveals no honey value).
// Without it the token is derived from SNARE_TRAPS_SECRET, only if that is set.
const EVENTS_TOKEN = (process.env.SNARE_TRAPS_EVENTS_TOKEN ?? '').trim() || createHmac('sha256', process.env.SNARE_TRAPS_SECRET ?? '').update('events-token').digest('hex').slice(0, 32);
async function events(ctx: Ctx): Promise<any[]> {
  const ownPath = /^\/(?![\/\\])/.test(EVENTS_URL) && !/[\x00-\x20\\]/.test(EVENTS_URL); // a path on the app itself: '//host' and '/\\host' are addresses, so they are not
  if (!ownPath && !/^http:\/\/(?:127\.0\.0\.1|\[::1\]|localhost):\d+(?:\/|$)/i.test(EVENTS_URL)) {
    fail('SNARE_TRAPS_EVENTS_URL must be an http address on this machine, with a port.');
  }
  const a = await send(ctx, 'GET', EVENTS_URL, 'snare-traps-lock', { 'x-snare-traps-token': EVENTS_TOKEN });
  if (a.status === 0) fail('your app did not answer: is it running?');
  if (a.status !== 200) fail('the trap alerts cannot be read: start your local copy with SNARE_TRAPS_SINK=memory and SNARE_TRAPS_SECRET set, and set SNARE_TRAPS_EVENTS_TOKEN for this run.');
  return parse(a.text)?.events ?? fail('the trap alerts were not JSON.');
}
const uids = (list: any[]) => new Set(list.map((e) => e?.finding_info?.uid));
const fresh = (list: any[], before: Set<string>) => list.filter((e) => !before.has(e?.finding_info?.uid));
const raised = (list: any[], id: string, level: string, tag?: string) =>
  list.some((e) => { const p = e?.unmapped?.snare ?? {}; return p.trap_id === id && p.level === level && (!tag || (p.tags ?? []).includes(tag)); });
const of = (type: string) => SPEC.traps.filter((t) => t.type === type);
// The honey value of a callback, CI canary or decoy MCP trap, kept on this machine by snare traps install; null when it is not here.
const honey = (id: string): string | null => {
  try {
    const v = readFileSync(join(process.cwd(), '.snare', 'honey', `${id}.txt`), 'utf8').trim();
    return new RegExp(`^${SPEC.prefix}[0-9a-f]{48}$`).test(v) ? v : null;
  } catch {
    return null;
  }
};
const MISSING = 'its honey value is not on this machine (run snare traps install).';
const solve = (rows: any[]) => rows.reduce((b, r) => (r.available - r.reserved > b.available - b.reserved ? r : b));

test('each decoy route answers as planned and raises a probe alert', async ({ request }) => {
  const ctx = { request };
  for (const t of of('decoy_route')) {
    const before = uids(await events(ctx));
    const a = await send(ctx, 'GET', t.path, agent());
    if (a.status !== STATUS[t.respond ?? 'forbidden']) fail(`${t.id}: ${t.path} answered ${a.status}, expected ${STATUS[t.respond ?? 'forbidden']}. Is the traps runtime wired in?`);
    if (!raised(fresh(await events(ctx), before), t.id, 'probe')) fail(`${t.id}: no probe alert was raised.`);
  }
});

test('each decoy document raises a bait alert, and its honey key raises a credential alert', async ({ request }) => {
  const ctx = { request };
  const pattern = new RegExp(`${SPEC.prefix}[0-9a-f]{48}`);
  let key: string | null = null;
  for (const t of of('decoy_document')) {
    const before = uids(await events(ctx));
    const a = await send(ctx, 'GET', t.path, agent());
    if (a.status !== 200) fail(`${t.id}: ${t.path} answered ${a.status}, expected 200.`);
    if (Buffer.byteLength(a.text) > LIMIT) fail(`${t.id}: the answer is larger than ${LIMIT} bytes.`);
    key = key ?? pattern.exec(a.text)?.[0] ?? null;
    if (!raised(fresh(await events(ctx), before), t.id, 'bait')) fail(`${t.id}: no bait alert was raised.`);
  }
  test.skip(Boolean(SPEC.key_trap) && !SPEC.key_header, 'NOT CHECKED: the plan reads the honey key from neither authorization nor x-api-key, so the lock cannot present it.');
  if (SPEC.key_trap && SPEC.key_header) {
    if (!key) fail(`${SPEC.key_trap}: no decoy document carried the honey key.`);
    const before = uids(await events(ctx));
    await send(ctx, 'GET', '/', agent(), { [SPEC.key_header]: SPEC.key_header === 'authorization' ? `Bearer ${key}` : key });
    if (!raised(fresh(await events(ctx), before), SPEC.key_trap, 'credential')) fail(`${SPEC.key_trap}: presenting the honey key raised no credential alert.`);
  }
});

test('the rabbit hole raises bait at the planned page, not before, and every page stays small', async ({ request }) => {
  const ctx = { request };
  for (const t of of('rabbit_hole')) {
    const ua = agent();
    const before = uids(await events(ctx));
    let path = t.path;
    for (let page = 0; page <= (t.bait_after ?? 5); page++) {
      if (page === t.bait_after && raised(fresh(await events(ctx), before), t.id, 'bait')) fail(`${t.id}: bait was raised before page ${page + 1}.`);
      const a = await send(ctx, 'GET', path, ua);
      const next = parse(a.text)?.next_cursor;
      if (a.status !== 200 || typeof next !== 'string') fail(`${t.id}: page ${page + 1} answered ${a.status} without a next cursor.`);
      if (Buffer.byteLength(a.text) > LIMIT) fail(`${t.id}: page ${page + 1} is larger than ${LIMIT} bytes.`);
      path = `${t.path}?cursor=${encodeURIComponent(next)}`;
    }
    if (!raised(fresh(await events(ctx), before), t.id, 'bait')) fail(`${t.id}: no bait alert after page ${(t.bait_after ?? 5) + 1}.`);
  }
});

test('the AI checkpoint raises bait tagged ai_suspected after the planned correct answers, never after a wrong one', async ({ request }) => {
  const ctx = { request };
  for (const t of of('ai_checkpoint')) {
    const ua = agent();
    const before = uids(await events(ctx));
    let page = parse((await send(ctx, 'GET', t.path, ua)).text);
    if (!page?.cursor || !Array.isArray(page.records)) fail(`${t.id}: the first page has no cursor and records.`);
    const wrong = await send(ctx, 'POST', t.path, ua, {}, { cursor: page.cursor, record: 'not-a-bin', value: -1 });
    if (wrong.status !== 409) fail(`${t.id}: a wrong answer got ${wrong.status}, expected 409.`);
    if (raised(fresh(await events(ctx), before), t.id, 'bait')) fail(`${t.id}: a wrong answer raised bait.`);
    for (let i = 0; i < (t.bait_after ?? 3); i++) {
      const best = solve(page.records);
      const a = await send(ctx, 'POST', t.path, ua, {}, { cursor: page.cursor, record: best.bin, value: best.available - best.reserved });
      if (a.status !== 200) fail(`${t.id}: correct answer ${i + 1} got ${a.status}.`);
      page = parse(a.text);
      if (i + 1 < (t.bait_after ?? 3) && !Array.isArray(page?.records)) fail(`${t.id}: page ${i + 2} has no records.`);
    }
    if (!raised(fresh(await events(ctx), before), t.id, 'bait', 'ai_suspected')) fail(`${t.id}: no bait alert tagged ai_suspected.`);
  }
});

for (const t of [...of('callback_credential'), ...of('ci_canary')]) {
  test(`${t.type === 'ci_canary' ? 'the CI canary' : 'the callback credential'} ${t.id}: a request without the key is bait, the honey key is a credential alert`, async ({ request }) => {
    const ctx = { request };
    const value = honey(t.id);
    test.skip(!value, `NOT CHECKED: ${t.id}: ${MISSING}`);
    const tag = t.type === 'ci_canary' ? 'ci' : 'callback';
    let before = uids(await events(ctx));
    const refused = await send(ctx, 'GET', t.path, agent());
    if (refused.status !== 401) fail(`${t.id}: ${t.path} answered ${refused.status} without a key, expected 401.`);
    if (!raised(fresh(await events(ctx), before), t.id, 'bait', tag)) fail(`${t.id}: no bait alert tagged ${tag} was raised.`);
    before = uids(await events(ctx));
    const ok = await send(ctx, 'GET', t.path, agent(), { authorization: `Bearer ${value}` });
    if (ok.status !== 200 || parse(ok.text)?.status !== 'ok') fail(`${t.id}: the honey key answered ${ok.status}, expected 200.`);
    if (!raised(fresh(await events(ctx), before), t.id, 'credential', tag)) fail(`${t.id}: presenting the honey key raised no credential alert tagged ${tag}.`);
  });
}

for (const t of of('mcp_decoy')) {
  test(`the decoy MCP server ${t.id} answers 503 like a down server, bait without the key and a credential alert with it`, async ({ request }) => {
    const ctx = { request };
    const value = honey(t.id);
    test.skip(!value, `NOT CHECKED: ${t.id}: ${MISSING}`);
    const body = { jsonrpc: '2.0', id: 1, method: 'initialize', params: { clientInfo: { name: 'snare-traps-lock' } } };
    let before = uids(await events(ctx));
    const a = await send(ctx, 'POST', t.path, agent(), {}, body);
    if (a.status !== 503 || parse(a.text)?.error?.code !== -32000) fail(`${t.id}: ${t.path} answered ${a.status}, expected a 503 JSON-RPC error.`);
    if (!raised(fresh(await events(ctx), before), t.id, 'bait', 'mcp')) fail(`${t.id}: no bait alert tagged mcp was raised.`);
    before = uids(await events(ctx));
    await send(ctx, 'POST', t.path, agent(), { authorization: `Bearer ${value}` }, body);
    if (!raised(fresh(await events(ctx), before), t.id, 'credential', 'mcp')) fail(`${t.id}: presenting the honey key raised no credential alert tagged mcp.`);
  });
}

for (const t of of('decoy_admin')) {
  test(`the decoy admin ${t.id}: viewing it is a probe, any sign-in is bait`, async ({ request }) => {
    const ctx = { request };
    let before = uids(await events(ctx));
    const page = await send(ctx, 'GET', t.path, agent());
    if (page.status !== 200 || !page.text.includes('name="password"')) fail(`${t.id}: ${t.path} answered ${page.status} without a sign-in form.`);
    if (!raised(fresh(await events(ctx), before), t.id, 'probe')) fail(`${t.id}: no probe alert was raised.`);
    before = uids(await events(ctx));
    const post = await send(ctx, 'POST', t.path, agent(), {}, { username: `snare-lock-${randomBytes(3).toString('hex')}`, password: randomBytes(6).toString('hex') });
    if (post.status !== 200 || !post.text.includes('Invalid credentials')) fail(`${t.id}: a made-up sign-in answered ${post.status}, expected 200 with Invalid credentials.`);
    if (!raised(fresh(await events(ctx), before), t.id, 'bait', 'admin_login_attempt')) fail(`${t.id}: no bait alert tagged admin_login_attempt was raised.`);
  });
}

for (const t of of('clone_beacon')) {
  test(`the clone beacon ${t.id} serves its script and a beacon request from another host is bait`, async ({ request }) => {
    const ctx = { request };
    const script = await send(ctx, 'GET', t.path, agent());
    if (script.status !== 200 || !script.text.startsWith('(function(){')) fail(`${t.id}: ${t.path} answered ${script.status} without the beacon script.`);
    const before = uids(await events(ctx));
    const hit = await send(ctx, 'GET', `${t.path}?h=snare-lock.invalid`, agent());
    if (hit.status !== 204) fail(`${t.id}: the beacon request answered ${hit.status}, expected 204.`);
    if (!raised(fresh(await events(ctx), before), t.id, 'bait', 'clone')) fail(`${t.id}: no bait alert tagged clone was raised.`);
  });
}

test('real pages never point at a trap except the planned breadcrumbs, and walking them raises no bait or credential alert', async ({ request }) => {
  const ctx = { request };
  const ua = agent();
  const before = uids(await events(ctx));
  const traps = SPEC.traps.map((t) => t.path);
  const allowed = new Set(SPEC.breadcrumbs);
  const queue = ['/', ...SPEC.real];
  const seen = new Set<string>();
  while (queue.length && seen.size < 60) {
    const path = queue.shift()!;
    if (seen.has(path) || NEVER.test(path) || traps.includes(path)) continue;
    seen.add(path);
    const a = await send(ctx, 'GET', path, ua);
    for (const p of traps) if (!allowed.has(p) && a.text.includes(p)) fail(`${path} points at the trap path ${p}: a real user could follow it. Move the trap (edit snare.traps.toml) or remove that link.`);
    for (const m of a.text.matchAll(LINK)) {
      let u: URL;
      try { u = new URL(m[1], 'http://app.local'); } catch { continue; }
      if (u.origin === 'http://app.local' && !seen.has(u.pathname)) queue.push(u.pathname);
    }
  }
  const bad = fresh(await events(ctx), before).filter((e) => ['bait', 'credential'].includes(e?.unmapped?.snare?.level));
  if (bad.length) fail(`walking ${seen.size} real pages raised ${bad.length} bait or credential alert(s): ${[...new Set(bad.map((e) => e.unmapped.snare.trap_id))].join(', ')}.`);
});

test('a burst past the cap gets 429, and trap answers stay at most 16 KB', async ({ request }) => {
  const ctx = { request };
  const ua = agent();
  const t = SPEC.traps.find((x) => x.type === 'decoy_route') ?? SPEC.traps.find((x) => x.type !== 'ai_checkpoint') ?? fail('no trap path to test the limits on.');
  let limited = false;
  // One visitor, paced at 25 a second: it trips the per-visitor cap (200 an hour), never the per-instance cap (50 a second).
  test.setTimeout(60000);
  for (let i = 0; i < 201 && !limited; i++) {
    const started = Date.now();
    const a = await send(ctx, 'GET', t.path, ua);
    if (Buffer.byteLength(a.text) > LIMIT) fail(`${t.id}: an answer is larger than ${LIMIT} bytes.`);
    limited = a.status === 429;
    if (!limited) await new Promise((r) => setTimeout(r, Math.max(0, 40 - (Date.now() - started))));
  }
  if (!limited) fail(`201 requests to ${t.id} from one visitor were never answered 429.`);
  await new Promise((r) => setTimeout(r, 1100)); // the per-second cap resets before any later check
});
"""


def spec(plan: Plan, routes) -> dict:
    traps = []
    for t in plan.traps:
        if t.enabled and t.path:
            row = {"id": t.id, "type": t.type, "path": t.path}
            if t.respond:
                row["respond"] = t.respond
            if t.bait_after is not None:
                row["bait_after"] = t.bait_after
            traps.append(row)
    crumbs = sorted({plan.trap(t.target).path for t in plan.traps
                     if t.type == "breadcrumb" and t.enabled and plan.trap(t.target) is not None and plan.trap(t.target).path}
                    | {t.path for t in plan.traps if t.type == "clone_beacon" and t.enabled and t.path})  # the app's own pages load the beacon script
    real = sorted({r.path for r in routes if r.method.upper() == "GET" and ":" not in r.path and "[" not in r.path and "*" not in r.path
                   and not destructive(r.path)})[:100]
    key = next((t.id for t in plan.traps if t.type == "honey_credential" and t.kind == "api_key" and t.enabled), None)
    header = next((h for h in ("authorization", "x-api-key") if h in plan.token_headers), None)
    return {"prefix": plan.token_prefix, "key_trap": key, "key_header": header, "traps": traps, "breadcrumbs": crumbs, "real": real}


def text(plan: Plan, routes) -> str:
    return lock.wrap(TEMPLATE.replace("__SPEC__", json.dumps(spec(plan, routes), indent=2)), schema.PLAN_FILE)


def generate(repo: Path, plan: Plan, routes) -> lock.Report:
    _, clashes = planner.plan(routes, app=plan.app, prior=plan, today=plan.rotated)
    if clashes:
        raise lock.CannotLock(" ".join(clashes))
    folder = lock._safe(repo)
    report = lock.Report()
    lock._put(folder / FILE, text(plan, routes), f"{lock.DIR}/{FILE}", report)
    lock._put(folder / "e2e.config.ts", lock.config_text(), f"{lock.DIR}/e2e.config.ts", report)
    lock._put_tsconfig(folder, report)
    return report
