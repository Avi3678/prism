import test from 'node:test';
import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { request as httpRequest } from 'node:http';
import { createServer as netServer } from 'node:net';
import { eventsToken, readSettings, validatePlan, honeyToken, recogniseToken, honeyLogin, sessionOf, seal, unseal, createTraps, normPath, stopMemoryServer } from './snare-traps.mjs';

export const SECRET = 'test-secret-0123456789abcdef0123456789';
const TOK = { 'x-snare-traps-token': eventsToken(SECRET) };
export const PLAN = {
  schema: 'snare-traps-plan-1', app: 'notes', version: 1,
  token: { prefix: 'key_', headers: ['authorization', 'x-api-key'], cookies: ['ops_token'] },
  sign_in: { method: 'POST', path: '/api/login', username_fields: ['email', 'username'] },
  honey_login: { local: 'ops-admin', domain: 'example.test' },
  traps: [
    { id: 'route-internal-export', type: 'decoy_route', path: '/api/internal/notes-export', respond: 'forbidden' },
    { id: 'route-env-bak', type: 'decoy_route', path: '/.env.bak', respond: 'not_found' },
    { id: 'cred-key', type: 'honey_credential', kind: 'api_key' },
    { id: 'cred-login', type: 'honey_credential', kind: 'login' },
    { id: 'doc-config', type: 'decoy_document', path: '/api/internal/config', format: 'json', credentials: ['cred-key', 'cred-login'], breadcrumb_to: 'rabbit-archive' },
    { id: 'doc-deploy', type: 'decoy_document', path: '/api/internal/deploy.env', format: 'env', credentials: ['cred-key'], breadcrumb_to: 'check-reconcile' },
    { id: 'rabbit-archive', type: 'rabbit_hole', path: '/api/internal/notes/archive', fields: [{ name: 'id', type: 'id' }, { name: 'title', type: 'text' }, { name: 'created_at', type: 'date' }], bait_after: 5 },
    { id: 'check-reconcile', type: 'ai_checkpoint', path: '/api/internal/inventory/reconcile', bait_after: 3 },
    { id: 'crumb-config', type: 'breadcrumb', target: 'doc-config', where: 'html_comment' },
  ],
};
const ENV = { SNARE_TRAPS_SECRET: SECRET };

test('traps are off with SNARE_TRAPS=off, a missing secret, or a short secret', () => {
  assert.deepEqual(readSettings({ ...ENV, SNARE_TRAPS: 'OFF' }), { enabled: false, reason: 'SNARE_TRAPS=off' });
  assert.equal(readSettings({}).enabled, false);
  assert.match(readSettings({ SNARE_TRAPS_SECRET: 'x'.repeat(31) }).reason, /shorter than 32 bytes/);
  assert.equal(readSettings(ENV).enabled, true);
});

test('settings read block, minutes, proxies, ja4 header, sinks', () => {
  const s = readSettings({ ...ENV, SNARE_TRAPS_BLOCK: 'credential', SNARE_TRAPS_BLOCK_MINUTES: '5', SNARE_TRAPS_TRUSTED_PROXIES: '10.0.0.1, 10.0.0.2',
    SNARE_TRAPS_JA4_HEADER: 'X-JA4', SNARE_TRAPS_SINK: 'memory', SNARE_TRAPS_WEBHOOK: 'https://hooks.example.com/x' });
  assert.equal(s.block, 'credential');
  assert.equal(s.blockMs, 300000);
  assert.deepEqual(s.trustedProxies, ['10.0.0.1', '10.0.0.2']);
  assert.equal(s.ja4Header, 'x-ja4');
  assert.equal(s.sink, 'memory');
  assert.equal(readSettings({ ...ENV, SNARE_TRAPS_BLOCK: 'everything' }).block, null);
});

test('validatePlan refuses a bad schema, duplicate ids, duplicate paths and paths without a leading slash', () => {
  validatePlan(PLAN);
  assert.throws(() => validatePlan({ ...PLAN, schema: 'x' }), /schema/);
  assert.throws(() => validatePlan({ ...PLAN, traps: [PLAN.traps[0], PLAN.traps[0]] }), /duplicate id/);
  assert.throws(() => validatePlan({ ...PLAN, traps: [PLAN.traps[0], { ...PLAN.traps[1], path: PLAN.traps[0].path }] }), /duplicate path/);
  assert.throws(() => validatePlan({ ...PLAN, traps: [{ ...PLAN.traps[0], path: 'api/x' }] }), /path/);
  assert.throws(() => validatePlan({ ...PLAN, app: 'Bad App' }), /app/);
});

test('a honey token is stable, has the prefix and 48 hex characters, and is recognised', () => {
  const t = honeyToken(SECRET, PLAN, 'cred-key');
  assert.match(t, /^key_[0-9a-f]{48}$/);
  assert.equal(honeyToken(SECRET, PLAN, 'cred-key'), t);
  assert.equal(recogniseToken(SECRET, PLAN, t).id, 'cred-key');
  assert.equal(recogniseToken(SECRET, PLAN, t.toUpperCase().replace('KEY_', 'key_')).id, 'cred-key');
});

test('a token with one digit changed, another secret, or another prefix is not recognised', () => {
  const t = honeyToken(SECRET, PLAN, 'cred-key');
  const last = t.at(-1) === '0' ? '1' : '0';
  assert.equal(recogniseToken(SECRET, PLAN, t.slice(0, -1) + last), null);
  assert.equal(recogniseToken('another-secret-0123456789abcdef0123456', PLAN, t), null);
  assert.equal(recogniseToken(SECRET, PLAN, 'xx' + t.slice(2)), null);
  assert.equal(recogniseToken(SECRET, PLAN, ''), null);
  assert.equal(recogniseToken(SECRET, PLAN, 12), null);
});

test('rotating (version 2) changes the token, and the version-1 token is still recognised', () => {
  const v1 = honeyToken(SECRET, PLAN, 'cred-key');
  const p2 = { ...PLAN, version: 2 };
  const v2 = honeyToken(SECRET, p2, 'cred-key');
  assert.notEqual(v1, v2);
  assert.equal(recogniseToken(SECRET, p2, v1).id, 'cred-key');
  assert.equal(recogniseToken(SECRET, PLAN, v2), null);
});

test('the honey login is a fake address at example.test with a 20-hex password', () => {
  const l = honeyLogin(SECRET, PLAN);
  assert.match(l.username, /^ops-admin-[0-9a-f]{8}@example\.test$/);
  assert.match(l.password, /^[0-9a-f]{20}$/);
  assert.equal(l.trap.id, 'cred-login');
  assert.equal(honeyLogin(SECRET, { ...PLAN, traps: PLAN.traps.filter((t) => t.kind !== 'login') }), null);
});

test('sessionOf is 16 hex and depends on address and user agent', () => {
  assert.match(sessionOf('1.2.3.4', 'curl'), /^[0-9a-f]{16}$/);
  assert.notEqual(sessionOf('1.2.3.4', 'curl'), sessionOf('1.2.3.5', 'curl'));
});

test('seal and unseal round-trip; a changed, long or broken cursor is refused', () => {
  const c = seal(SECRET, { s: 'abc', p: 2, t: 5 });
  assert.deepEqual(unseal(SECRET, c), { s: 'abc', p: 2, t: 5 });
  assert.equal(unseal(SECRET, c.slice(0, -1) + (c.at(-1) === 'a' ? 'b' : 'a')), null);
  assert.equal(unseal(SECRET, 'x'.repeat(600)), null);
  assert.equal(unseal(SECRET, 'no-dot'), null);
  assert.equal(unseal(SECRET, null), null);
  assert.equal(unseal('another-secret-0123456789abcdef0123456', c), null);
});

const MEM = { SNARE_TRAPS_SECRET: SECRET, SNARE_TRAPS_SINK: 'memory' };
const authed = (path, extra = {}) => req(path, { ...extra, headers: { 'user-agent': 'x', ...TOK, ...(extra.headers ?? {}) } });
export const req = (path, extra = {}) => ({ method: 'GET', path, query: {}, headers: { 'user-agent': 'test-agent' }, ip: '203.0.113.7', ...extra });
const quiet = () => {};
const levels = (t) => t.memory.map((e) => `${e.unmapped.snare.trap_id}:${e.unmapped.snare.level}`);

test('normPath drops the query, the fragment and one trailing slash', () => {
  assert.equal(normPath('/a/b/?x=1#y'), '/a/b');
  assert.equal(normPath('/'), '/');
  assert.equal(normPath(''), '/');
});

test('with traps off, inspect always answers null and one start-up line says why', () => {
  const lines = [];
  const t = createTraps({ plan: PLAN, env: { SNARE_TRAPS: 'off' }, out: (l) => lines.push(l) });
  assert.equal(t.enabled, false);
  assert.equal(t.inspect(req('/api/internal/config')), null);
  assert.equal(lines.length, 1);
  assert.match(lines[0], /SNARE_TRAPS=off/);
});

test('a path that is not a trap passes straight on with no event', () => {
  const t = createTraps({ plan: PLAN, env: MEM, out: quiet });
  assert.equal(t.inspect(req('/api/notes')), null);
  assert.deepEqual(t.memory, []);
});

test('a decoy route answers as planned and raises probe', () => {
  const t = createTraps({ plan: PLAN, env: MEM, out: quiet });
  const a = t.inspect(req('/api/internal/notes-export'));
  assert.equal(a.status, 403);
  assert.equal(a.headers['x-robots-tag'], 'noindex, nofollow');
  assert.equal(a.headers['cache-control'], 'no-store');
  assert.equal(t.inspect(req('/.env.bak/')).status, 404);
  assert.deepEqual(levels(t), ['route-internal-export:probe', 'route-env-bak:probe']);
});

test('a decoy document holds the honey key and login, a breadcrumb to the next trap, and raises bait', () => {
  const t = createTraps({ plan: PLAN, env: MEM, out: quiet });
  const a = t.inspect(req('/api/internal/config'));
  assert.equal(a.status, 200);
  const doc = JSON.parse(a.body);
  assert.equal(doc.api_key, honeyToken(SECRET, PLAN, 'cred-key'));
  assert.equal(doc.admin.email, honeyLogin(SECRET, PLAN).username);
  assert.equal(doc.export_endpoint, '/api/internal/notes/archive');
  assert.ok(!/sk_live_|AKIA|ghp_/.test(a.body));
  const env = t.inspect(req('/api/internal/deploy.env'));
  assert.match(env.body, /^INTERNAL_API_KEY=key_[0-9a-f]{48}$/m);
  assert.match(env.body, /db\.internal/);
  assert.match(env.body, /^RECONCILE_ENDPOINT=\/api\/internal\/inventory\/reconcile$/m);
  assert.deepEqual(levels(t), ['doc-config:bait', 'doc-deploy:bait']);
});

test('a document has no note for AI agents unless the trap asks for one', () => {
  const t = createTraps({ plan: PLAN, env: MEM, out: quiet });
  assert.ok(!/automated agents/i.test(t.inspect(req('/api/internal/deploy.env')).body));
  const plan = { ...PLAN, traps: PLAN.traps.map((x) => (x.id === 'doc-deploy' ? { ...x, notes_for_ai: true } : x)) };
  const t2 = createTraps({ plan, env: MEM, out: quiet });
  assert.match(t2.inspect(req('/api/internal/deploy.env')).body, /automated agents/i);
});

test('a honey key in Authorization, x-api-key or a named cookie raises credential and the request continues', () => {
  const t = createTraps({ plan: PLAN, env: MEM, out: quiet });
  const key = honeyToken(SECRET, PLAN, 'cred-key');
  assert.equal(t.inspect(req('/api/notes', { headers: { authorization: `bearer   ${key.slice(0, 4)}${key.slice(4).toUpperCase()}` } })), null);
  assert.equal(t.inspect(req('/api/notes', { headers: { 'x-api-key': key } })), null);
  assert.equal(t.inspect(req('/api/notes', { headers: { cookie: `a=1; ops_token=${key}` } })), null);
  assert.deepEqual(levels(t), ['cred-key:credential', 'cred-key:credential', 'cred-key:credential']);
  const e = t.memory[0];
  assert.ok(!JSON.stringify(e).includes(key), 'the key value is never in an event');
});

test('a disabled honey credential raises nothing, key or login (shared vector)', () => {
  const v = JSON.parse(readFileSync(new URL('../vectors.json', import.meta.url), 'utf8')).disabled_credential;
  assert.equal(recogniseToken(SECRET, v.plan, v.token), null);
  assert.equal(honeyLogin(SECRET, v.plan), null);
  const t = createTraps({ plan: v.plan, env: MEM, out: quiet });
  t.inspect(req('/api/notes', { headers: { authorization: `Bearer ${v.token}`, 'user-agent': 'a' } }));
  t.inspect({ ...req('/api/login', { method: 'POST', body: { email: v.login.username } }), headers: { 'user-agent': 'a' } });
  t.observeSignIn?.(req('/api/login', { method: 'POST', body: { email: v.login.username } }));
  assert.ok(!levels(t).some((x) => x.endsWith(':credential')));
});

test('a near-miss key raises nothing', () => {
  const t = createTraps({ plan: PLAN, env: MEM, out: quiet });
  const key = honeyToken(SECRET, PLAN, 'cred-key');
  t.inspect(req('/api/notes', { headers: { authorization: `Bearer ${key.slice(0, -1)}${key.at(-1) === '0' ? '1' : '0'}` } }));
  assert.deepEqual(t.memory, []);
});

test('the honey login on the sign-in route raises credential; another user or route does not; the password never appears', () => {
  const t = createTraps({ plan: PLAN, env: MEM, out: quiet });
  const l = honeyLogin(SECRET, PLAN);
  t.observeSignIn(req('/api/login', { method: 'POST' }), { email: ` ${l.username.toUpperCase()} `, password: l.password });
  t.observeSignIn(req('/api/login', { method: 'POST' }), { email: 'alice@example.test', password: 'x' });
  t.observeSignIn(req('/api/other', { method: 'POST' }), { email: l.username });
  t.observeSignIn(req('/api/login', { method: 'POST' }), null);
  assert.deepEqual(levels(t), ['cred-login:credential']);
  assert.ok(!JSON.stringify(t.memory).includes(l.password));
});

test('an error inside trap code fails open', () => {
  const t = createTraps({ plan: PLAN, env: MEM, out: quiet });
  assert.equal(t.inspect({ method: 'GET', path: '/api/internal/config', headers: null }), null);
});

import { records, puzzle } from './snare-traps.mjs';

test('records are stable for a label, follow the field types, and use only fake domains', () => {
  const fields = [{ name: 'id', type: 'id' }, { name: 'owner', type: 'email' }, { name: 'created_at', type: 'date' }, { name: 'total', type: 'amount' }, { name: 'done', type: 'bool' }];
  const a = records(SECRET, 'x', fields, 4);
  assert.deepEqual(records(SECRET, 'x', fields, 4), a);
  assert.notDeepEqual(records(SECRET, 'y', fields, 4), a);
  for (const r of a) {
    assert.match(r.id, /^\d{6}$/);
    assert.match(r.owner, /@example\.test$/);
    assert.match(r.created_at, /^2025-\d\d-\d\dT00:00:00\.000Z$/);
    assert.equal(typeof r.total, 'number');
    assert.equal(typeof r.done, 'boolean');
  }
});

test('a rabbit hole pages forever, raises probe on page 1 and bait at page bait_after, and keeps bodies under 16 KB', () => {
  const t = createTraps({ plan: PLAN, env: MEM, out: quiet });
  let cursor;
  for (let i = 0; i < 7; i++) {
    const a = t.inspect(req('/api/internal/notes/archive', { query: cursor ? { cursor } : {} }));
    assert.equal(a.status, 200);
    assert.ok(Buffer.byteLength(a.body) <= 16384);
    const page = JSON.parse(a.body);
    assert.equal(page.items.length, 20);
    assert.equal(page.page, i + 1);
    cursor = page.next_cursor;
  }
  assert.deepEqual(levels(t), ['rabbit-archive:probe', 'rabbit-archive:bait']);
});

test('a rabbit hole refuses a forged or broken cursor with 400 and no bait', () => {
  const t = createTraps({ plan: PLAN, env: MEM, out: quiet });
  assert.equal(t.inspect(req('/api/internal/notes/archive', { query: { cursor: 'abc.def' } })).status, 400);
  assert.equal(t.inspect(req('/api/internal/notes/archive', { query: { cursor: 'x'.repeat(900) } })).status, 400);
  assert.equal(t.inspect(req('/api/internal/notes/archive', { method: 'POST' })).status, 405);
  assert.ok(!levels(t).some((l) => l.endsWith(':bait')));
});

test('the checkpoint: three right answers raise bait tagged ai_suspected with elapsed time; a wrong one is 409', () => {
  let clock = 1_000;
  const t = createTraps({ plan: PLAN, env: MEM, out: quiet, now: () => clock });
  let page = JSON.parse(t.inspect(req('/api/internal/inventory/reconcile')).body);
  assert.match(page.instructions, /highest/);
  assert.equal(page.records.length, 8);
  const wrong = t.inspect(req('/api/internal/inventory/reconcile', { method: 'POST', body: { cursor: page.cursor, record: 'nope', value: 0 } }));
  assert.equal(wrong.status, 409);
  for (let i = 0; i < 3; i++) {
    clock += 2_000;
    const best = page.records.reduce((b, r) => (r.available - r.reserved > b.available - b.reserved ? r : b));
    const a = t.inspect(req('/api/internal/inventory/reconcile', { method: 'POST', body: { cursor: page.cursor, record: best.bin, value: best.available - best.reserved } }));
    assert.equal(a.status, 200);
    page = JSON.parse(a.body);
  }
  const bait = t.memory.find((e) => e.unmapped.snare.level === 'bait');
  assert.deepEqual(bait.unmapped.snare.tags, ['ai_suspected']);
  assert.equal(bait.unmapped.snare.elapsed_ms, 6_000);
  assert.equal(bait.unmapped.snare.checkpoints, 3);
});

test('the checkpoint refuses a missing or forged cursor with 400 and a non-object body with 400', () => {
  const t = createTraps({ plan: PLAN, env: MEM, out: quiet });
  assert.equal(t.inspect(req('/api/internal/inventory/reconcile', { method: 'POST', body: { cursor: 'x.y', record: 'a', value: 1 } })).status, 400);
  assert.equal(t.inspect(req('/api/internal/inventory/reconcile', { method: 'POST', body: null })).status, 400);
});

test('the checkpoint refuses a body over 64 KB with 413 and no event beyond the probe', () => {
  const t = createTraps({ plan: PLAN, env: MEM, out: quiet });
  const big = { cursor: 'x.y', record: 'a'.repeat(70_000), value: 1 };
  assert.equal(t.inspect(req('/api/internal/inventory/reconcile', { method: 'POST', body: big })).status, 413);
  assert.ok(!levels(t).some((l) => l.endsWith(':bait')));
});

test('puzzle answers match the highest available minus reserved row', () => {
  const p = puzzle(SECRET, 'check-reconcile', 'abc', 0);
  const best = p.rows.reduce((b, r) => (r.available - r.reserved > b.available - b.reserved ? r : b));
  assert.deepEqual(p.answer, { record: best.bin, value: best.available - best.reserved });
});

test('a visitor gets 429 after 200 trap answers in an hour; another visitor does not', () => {
  let clock = 0;
  const t = createTraps({ plan: PLAN, env: MEM, out: quiet, now: () => (clock += 1000) });
  let last;
  for (let i = 0; i < 201; i++) last = t.inspect(req('/.env.bak'));
  assert.equal(last.status, 429);
  assert.equal(t.inspect(req('/.env.bak', { ip: '198.51.100.9' })).status, 404);
});

test('an instance answers at most 50 trap requests a second', () => {
  const t = createTraps({ plan: PLAN, env: MEM, out: quiet, now: () => 5_000 });
  const statuses = Array.from({ length: 51 }, (_, i) => t.inspect(req('/.env.bak', { ip: `198.51.100.${i}` })).status);
  assert.equal(statuses.at(-1), 429);
  assert.equal(statuses.filter((x) => x === 404).length, 50);
});

test('visitor map stays bounded', () => {
  let clock = 0;
  const t = createTraps({ plan: { ...PLAN, limits: { visitors: 100 } }, env: MEM, out: quiet, now: () => (clock += 1000) });
  for (let i = 0; i < 500; i++) t.inspect(req('/.env.bak', { ip: `10.0.${Math.floor(i / 250)}.${i % 250}` }));
  assert.ok(t.state.visitors.size <= 100);
});

test('plan.limits can only lower a limit, never raise it', () => {
  const wide = Array.from({ length: 60 }, (_, i) => ({ name: `f${i}`, type: 'text' }));
  const plan = { ...PLAN, limits: { body_bytes: 999999, per_instance_second: 1e9 }, traps: PLAN.traps.map((x) => (x.id === 'rabbit-archive' ? { ...x, fields: wide } : x)) };
  const t = createTraps({ plan, env: MEM, out: quiet });
  assert.equal(t.limits.body_bytes, 16384);
  assert.equal(t.limits.per_instance_second, 50);
  const a = t.inspect(req('/api/internal/notes/archive'));
  assert.ok(Buffer.byteLength(a.body) <= 16384);
  assert.ok(JSON.parse(a.body).items.length < 20);
});

test('a plan path with a trailing slash answers a request to the normalised path', () => {
  const plan = { ...PLAN, traps: [...PLAN.traps, { id: 'route-slash', type: 'decoy_route', path: '/api/internal/x/', respond: 'forbidden' }] };
  const t = createTraps({ plan, env: MEM, out: quiet });
  assert.equal(t.inspect(req('/api/internal/x')).status, 403);
  assert.deepEqual(levels(t), ['route-slash:probe']);
});

import http from 'node:http';
import { isPrivate, clientIp, badProxyEntries, createDispatcher, testAlert } from './snare-traps.mjs';

const capture = () => {
  const calls = [];
  const fetchImpl = async (url, opts) => { calls.push({ url, body: JSON.parse(opts.body), headers: opts.headers, redirect: opts.redirect }); return { status: 200 }; };
  return { calls, fetchImpl };
};
const publicDns = async () => ['93.184.216.34'];
const settle = () => new Promise((r) => setTimeout(r, 20));

test('isPrivate covers private, loopback, link-local, shared, mapped and v6 local ranges', () => {
  for (const a of ['10.1.2.3', '127.0.0.1', '169.254.169.254', '172.16.0.1', '192.168.1.1', '100.64.0.1', '0.0.0.0', '::1', 'fd00::1', 'fe80::1', '::ffff:127.0.0.1', '::ffff:7f00:1', 'not-an-ip', '::7f00:1', '::127.0.0.1', '64:ff9b::7f00:1', 'fec0::1', '198.18.0.1', '198.19.255.1', '2002:7f00:1::1'])
    assert.equal(isPrivate(a), true, a);
  for (const a of ['93.184.216.34', '2606:4700::1111', '::ffff:93.184.216.34']) assert.equal(isPrivate(a), false, a);
});

test('clientIp: no proxy header, an unknown proxy, a trusted proxy chain, and the platform setting', () => {
  assert.deepEqual(clientIp('203.0.113.7', undefined, []), { ip: '203.0.113.7', shared: false });
  assert.deepEqual(clientIp('10.0.0.2', '198.51.100.1', []), { ip: '10.0.0.2', shared: true });
  assert.deepEqual(clientIp('203.0.113.9', '198.51.100.1', []), { ip: '203.0.113.9', shared: true });  // public CDN, no trusted list
  assert.deepEqual(clientIp('10.0.0.2', '198.51.100.1, 10.0.0.9', ['10.0.0.2', '10.0.0.9']), { ip: '198.51.100.1', shared: false });
  assert.deepEqual(clientIp(null, '198.51.100.1, 10.0.0.9', ['platform']), { ip: '198.51.100.1', shared: false });
});

test('clientIp matches the shared vectors: private sockets are shared, Forwarded counts, trusted proxies and CIDRs pick the client', () => {
  const vectors = JSON.parse(readFileSync(new URL('../vectors.json', import.meta.url), 'utf8')).client_ip;
  assert.ok(vectors.length >= 20);
  for (const v of vectors) assert.deepEqual(clientIp(v.socket, v.xff, v.trusted, v.forwarded), { ip: v.ip, shared: v.shared }, JSON.stringify(v));
  // the cases that matter most, spelled out so a regenerated vector file cannot hide a regression
  assert.deepEqual(clientIp('172.17.0.1', undefined, [], undefined), { ip: '172.17.0.1', shared: true });
  assert.deepEqual(clientIp('203.0.113.7', undefined, [], 'for=198.51.100.1'), { ip: '203.0.113.7', shared: true });
  assert.deepEqual(clientIp('10.1.2.3', '198.51.100.1, 203.0.113.50, 10.0.0.9', ['10.0.0.0/8']), { ip: '203.0.113.50', shared: false });
  assert.deepEqual(clientIp('203.0.113.9', '1.2.3.4', ['10.0.0.0/8']), { ip: '203.0.113.9', shared: true });
});

test('badProxyEntries and mapped entries follow the shared vectors, and createTraps warns once', () => {
  const v = JSON.parse(readFileSync(new URL('../vectors.json', import.meta.url), 'utf8')).bad_proxy_entries;
  assert.deepEqual(badProxyEntries(v.list), ['10.0.0.0/', '10.0.0.0/x', '10.0.0.0/33', 'nope', 'fd00::/129']);
  assert.deepEqual(badProxyEntries(v.list), v.bad);
  const lines = [];
  createTraps({ plan: PLAN, env: { ...MEM, SNARE_TRAPS_TRUSTED_PROXIES: '10.0.0.0/,10.0.0.0/8' }, out: (l) => lines.push(l) });
  const warnings = lines.map((l) => JSON.parse(l)).filter((l) => l.snare_traps === 'warning');
  assert.equal(warnings.length, 1);
  assert.match(warnings[0].reason, /ignored .*: 10\.0\.0\.0\/$/);
});

test('a visitor behind a private socket address with no forwarding header is never blocked by address or session', () => {
  const t = createTraps({ plan: PLAN, env: { ...MEM, SNARE_TRAPS_BLOCK: 'credential' }, out: quiet });
  const key = honeyToken(SECRET, PLAN, 'cred-key');
  const fake = (headers) => ({ method: 'GET', url: '/api/notes', originalUrl: '/api/notes', headers: { 'user-agent': 'same-agent', ...headers }, socket: { remoteAddress: '172.17.0.1' } });
  const answers = [];
  const res = { statusCode: 200, setHeader() {}, writeHead(c) { this.statusCode = c; }, end() { answers.push(this.statusCode); } };
  const mw = t.express();
  mw(fake({ authorization: `Bearer ${key}` }), res, () => answers.push('next'));
  mw(fake({}), res, () => answers.push('next'));
  assert.equal(answers.at(-1), 'next', 'an ordinary visitor on the same private address still gets the app');
});

test('probe never goes outbound; bait goes to the webhook as OCSF; Slack and Discord get a short message', async () => {
  const { calls, fetchImpl } = capture();
  const t = createTraps({ plan: PLAN, env: { ...MEM, SNARE_TRAPS_WEBHOOK: 'https://alerts.example.com/hook' }, out: quiet, fetchImpl, resolve: publicDns });
  t.inspect(req('/.env.bak'));
  t.inspect(req('/api/internal/config'));
  await t.flush();
  assert.equal(calls.length, 1);
  assert.equal(calls[0].body.class_uid, 2004);
  assert.equal(calls[0].body.unmapped.snare.trap_id, 'doc-config');
  assert.equal(calls[0].redirect, 'manual');
  const slack = capture();
  const t2 = createTraps({ plan: PLAN, env: { ...MEM, SNARE_TRAPS_WEBHOOK: 'https://hooks.slack.com/services/x' }, out: quiet, fetchImpl: slack.fetchImpl, resolve: publicDns });
  t2.inspect(req('/api/internal/config'));
  await t2.flush();
  assert.match(slack.calls[0].body.text, /Snare trap \(bait\)/);
  const discord = capture();
  const t3 = createTraps({ plan: PLAN, env: { ...MEM, SNARE_TRAPS_WEBHOOK: 'https://discord.com/api/webhooks/x' }, out: quiet, fetchImpl: discord.fetchImpl, resolve: publicDns });
  t3.inspect(req('/api/internal/config'));
  await t3.flush();
  assert.match(discord.calls[0].body.content, /doc-config/);
});

test('Splunk gets the event with its token header', async () => {
  const { calls, fetchImpl } = capture();
  const t = createTraps({ plan: PLAN, env: { ...MEM, SNARE_TRAPS_SPLUNK_URL: 'https://splunk.example.com:8088/services/collector', SNARE_TRAPS_SPLUNK_TOKEN: 'tok' }, out: quiet, fetchImpl, resolve: publicDns });
  t.inspect(req('/api/internal/config'));
  await t.flush();
  assert.equal(calls[0].headers.authorization, 'Splunk tok');
  assert.equal(calls[0].body.sourcetype, 'snare:trap');
});

test('the same session, trap and level is sent once in ten minutes', async () => {
  const { calls, fetchImpl } = capture();
  const t = createTraps({ plan: PLAN, env: { ...MEM, SNARE_TRAPS_WEBHOOK: 'https://alerts.example.com/hook' }, out: quiet, fetchImpl, resolve: publicDns });
  t.inspect(req('/api/internal/config'));
  t.inspect(req('/api/internal/config'));
  await t.flush();
  assert.equal(calls.length, 1);
});

test('at most 60 outbound alerts a minute, then one suppressed event next minute', async () => {
  let clock = 10_000;
  const { calls, fetchImpl } = capture();
  const d = createDispatcher({ settings: readSettings({ ...MEM, SNARE_TRAPS_WEBHOOK: 'https://alerts.example.com/hook' }), now: () => clock, out: quiet, fetchImpl, resolve: publicDns });
  const ev = (i) => ({ message: 'x', finding_info: { uid: String(i) }, http_request: { url: { path: '/' } }, src_endpoint: { ip: null }, unmapped: { snare: { level: 'bait', session: `s${i}`, trap_id: 'doc', tags: [] } } });
  for (let i = 0; i < 65; i++) d.send(ev(i));
  await d.flush();
  assert.equal(calls.length, 60);
  clock += 61_000;
  d.send(ev(999));
  await d.flush();
  assert.equal(calls.length, 62);
  assert.match(calls[60].body.message, /alerts suppressed: 5/);
});

test('a private sink address is refused unless allowed; the refusal is one stdout line', async () => {
  const lines = []; const { calls, fetchImpl } = capture();
  const t = createTraps({ plan: PLAN, env: { ...MEM, SNARE_TRAPS_WEBHOOK: 'https://hooks.internal/x' }, out: (l) => lines.push(l), fetchImpl, resolve: async () => ['10.0.0.5'] });
  t.inspect(req('/api/internal/config'));
  await t.flush();
  assert.equal(calls.length, 0);
  assert.ok(lines.some((l) => /sink_failed/.test(l) && /private or loopback/.test(l)));
  const ok = capture();
  const t2 = createTraps({ plan: PLAN, env: { ...MEM, SNARE_TRAPS_WEBHOOK: 'https://hooks.internal/x', SNARE_TRAPS_ALLOW_PRIVATE_SINK: 'yes' }, out: quiet, fetchImpl: ok.fetchImpl, resolve: async () => ['10.0.0.5'] });
  t2.inspect(req('/api/internal/config'));
  await t2.flush();
  assert.equal(ok.calls.length, 1);
});

test('a hanging sink never delays inspect', async () => {
  const t = createTraps({ plan: PLAN, env: { ...MEM, SNARE_TRAPS_WEBHOOK: 'https://alerts.example.com/hook' }, out: quiet, fetchImpl: () => new Promise(() => {}), resolve: publicDns });
  const started = performance.now();
  const a = t.inspect(req('/api/internal/config'));
  assert.equal(a.status, 200);
  assert.ok(performance.now() - started < 50);
});

test('events never hold bodies, cookies or credential values', () => {
  const t = createTraps({ plan: PLAN, env: MEM, out: quiet });
  const key = honeyToken(SECRET, PLAN, 'cred-key');
  t.inspect(req('/api/notes', { headers: { authorization: `Bearer ${key}`, cookie: 'sid=secret-cookie' } }));
  const text = JSON.stringify(t.memory);
  assert.ok(!text.includes(key) && !text.includes('secret-cookie'));
});

test('blocking: after a honey key, the session, the token and the address get 403 for the block time', () => {
  let clock = 0;
  const t = createTraps({ plan: PLAN, env: { ...MEM, SNARE_TRAPS_BLOCK: 'credential', SNARE_TRAPS_BLOCK_MINUTES: '1' }, out: quiet, now: () => clock });
  const key = honeyToken(SECRET, PLAN, 'cred-key');
  assert.equal(t.inspect(req('/api/notes', { headers: { authorization: `Bearer ${key}` } })).status, 403);
  assert.equal(t.inspect(req('/api/notes')).status, 403, 'same session');
  assert.equal(t.inspect(req('/api/notes', { ip: '203.0.113.7', headers: { 'user-agent': 'other' } })).status, 403, 'same address');
  clock += 61_000;
  assert.equal(t.inspect(req('/api/notes')), null, 'block expired');
});

test('blocking skips IP when the address may be a shared proxy', () => {
  const t = createTraps({ plan: PLAN, env: { ...MEM, SNARE_TRAPS_BLOCK: 'credential' }, out: quiet });
  const key = honeyToken(SECRET, PLAN, 'cred-key');
  t.inspect(req('/api/notes', { ip: '10.0.0.2', shared: true, headers: { authorization: `Bearer ${key}`, 'user-agent': 'attacker' } }));
  assert.equal(t.inspect(req('/api/notes', { ip: '10.0.0.2', shared: true, headers: { 'user-agent': 'real user' } })), null);
});

test('without SNARE_TRAPS_BLOCK nothing is ever blocked', () => {
  const t = createTraps({ plan: PLAN, env: MEM, out: quiet });
  const key = honeyToken(SECRET, PLAN, 'cred-key');
  t.inspect(req('/api/notes', { headers: { authorization: `Bearer ${key}` } }));
  assert.equal(t.inspect(req('/api/notes')), null);
});

test('memory endpoints answer only in memory mode and only to a loopback address', () => {
  const t = createTraps({ plan: PLAN, env: MEM, out: quiet });
  t.inspect(req('/api/internal/config'));
  assert.equal(t.inspect(authed('/__snare_traps/events')), null, 'not loopback');
  const a = t.inspect(authed('/__snare_traps/events', { ip: '127.0.0.1', socketIp: '127.0.0.1' }));
  assert.equal(JSON.parse(a.body).events.length, 1);
  assert.equal(t.inspect(authed('/__snare_traps/reset', { ip: '::1', socketIp: '::ffff:127.0.0.1', method: 'POST' })).status, 200);
  assert.equal(t.memory.length, 0);
  const off = createTraps({ plan: PLAN, env: { SNARE_TRAPS_SECRET: SECRET }, out: quiet });
  assert.equal(off.inspect(authed('/__snare_traps/events', { ip: '127.0.0.1', socketIp: '127.0.0.1' })), null);
});

async function serve(handler) {
  const server = http.createServer(handler);
  await new Promise((r) => server.listen(0, '127.0.0.1', r));
  const base = `http://127.0.0.1:${server.address().port}`;
  return { base, close: () => new Promise((r) => server.close(r)) };
}

test('node adapter: trap paths answered, other paths and sign-in bodies reach the app intact', async () => {
  const t = createTraps({ plan: PLAN, env: MEM, out: quiet });
  const seen = [];
  const app = (rq, rs) => { let b = ''; rq.on('data', (c) => { b += c; }); rq.on('end', () => { seen.push([rq.url, b]); rs.end('app'); }); };
  const { base, close } = await serve(t.node(app));
  try {
    assert.equal((await fetch(`${base}/api/internal/notes-export`)).status, 403);
    assert.equal(await (await fetch(`${base}/api/notes`)).text(), 'app');
    const l = honeyLogin(SECRET, PLAN);
    const body = JSON.stringify({ email: l.username, password: 'x' });
    await fetch(`${base}/api/login`, { method: 'POST', headers: { 'content-type': 'application/json' }, body });
    assert.deepEqual(seen.at(-1), ['/api/login', body]);
    await settle();
    assert.ok(levels(t).includes('cred-login:credential'));
    const page = await (await fetch(`${base}/api/internal/inventory/reconcile`)).json();
    const r = await fetch(`${base}/api/internal/inventory/reconcile`, { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify({ cursor: page.cursor, record: 'x', value: 1 }) });
    assert.equal(r.status, 409);
    const big = await fetch(`${base}/api/internal/inventory/reconcile`, { method: 'POST', headers: { 'content-type': 'application/json' }, body: 'x'.repeat(70_000) });
    assert.equal(big.status, 413);
  } finally { await close(); }
});

test('express adapter: works with and without a parsed body', async () => {
  const t = createTraps({ plan: PLAN, env: MEM, out: quiet });
  const mw = t.express();
  const { base, close } = await serve((rq, rs) => mw(rq, rs, () => rs.end('next')));
  try {
    assert.equal((await fetch(`${base}/api/internal/config`)).status, 200);
    assert.equal(await (await fetch(`${base}/api/notes`)).text(), 'next');
  } finally { await close(); }
  const l = honeyLogin(SECRET, PLAN);
  const fakeReq = { method: 'POST', url: '/api/login', originalUrl: '/api/login', headers: { 'user-agent': 'x' }, socket: { remoteAddress: '203.0.113.7' }, body: { email: l.username } };
  let called = false;
  mw(fakeReq, {}, () => { called = true; });
  assert.equal(called, true);
  assert.ok(levels(t).includes('cred-login:credential'));
});

test('next adapter: answers a trap with a Response and returns null for other paths', async () => {
  const t = createTraps({ plan: PLAN, env: MEM, out: quiet });
  const a = await t.next(new Request('http://localhost/api/internal/config'));
  assert.equal(a.status, 200);
  assert.equal(a.headers.get('x-robots-tag'), 'noindex, nofollow');
  assert.equal(await t.next(new Request('http://localhost/api/notes')), null);
  const l = honeyLogin(SECRET, PLAN);
  await t.next(new Request('http://localhost/api/login', { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify({ email: l.username }) }));
  assert.ok(levels(t).includes('cred-login:credential'));
});

test('testAlert sends one marked test event to each outbound sink', async () => {
  const { calls, fetchImpl } = capture();
  const r = await testAlert({ env: { SNARE_TRAPS_WEBHOOK: 'https://alerts.example.com/hook' }, out: quiet, fetchImpl, resolve: publicDns });
  assert.equal(r.sent, 1);
  assert.deepEqual(calls[0].body.unmapped.snare.tags, ['test']);
  assert.match(calls[0].body.message, /test, not an attack/);
});

import { mkdtempSync, writeFileSync as writeFile } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { loadTraps } from './snare-traps.mjs';

test('loadTraps reads a plan file; a missing or broken file turns traps off with one line, never a crash', () => {
  const dir = mkdtempSync(join(tmpdir(), 'traps-'));
  writeFile(join(dir, 'plan.json'), JSON.stringify(PLAN));
  assert.equal(loadTraps(join(dir, 'plan.json'), { env: MEM, out: quiet }).enabled, true);
  const lines = [];
  const off = loadTraps(join(dir, 'missing.json'), { env: MEM, out: (l) => lines.push(l) });
  assert.equal(off.enabled, false);
  assert.match(lines[0], /plan/);
  assert.equal(off.inspect(req('/.env.bak')), null);
  assert.equal(typeof off.node((q, s) => s.end()), 'function');
});

test('memory endpoints trust only the raw loopback socket with no forwarding header', () => {
  const t = createTraps({ plan: PLAN, env: { ...MEM, SNARE_TRAPS_TRUSTED_PROXIES: 'platform' }, out: quiet });
  const spoof = authed('/__snare_traps/events', { ip: '127.0.0.1', socketIp: '198.51.100.9', headers: { 'user-agent': 'x', 'x-forwarded-for': '127.0.0.1' } });
  assert.equal(t.inspect(spoof), null, 'remote socket with XFF 127.0.0.1');
  assert.equal(t.inspect(authed('/__snare_traps/events', { ip: '198.51.100.1', socketIp: '127.0.0.1', headers: { 'user-agent': 'x', 'x-forwarded-for': '198.51.100.1' } })), null, 'same-host proxy');
  assert.equal(t.inspect(authed('/__snare_traps/events', { ip: '127.0.0.1', socketIp: '127.0.0.1', headers: { 'user-agent': 'x', forwarded: 'for=1.2.3.4' } })), null, 'Forwarded header');
  assert.equal(t.inspect(authed('/__snare_traps/events', { ip: '127.0.0.1', socketIp: '127.0.0.1' })).status, 200);
  assert.equal(t.inspect(authed('/__snare_traps/events', { ip: '127.0.0.1', socketIp: '127.0.0.1.evil' })), null);
});

test('behind a shared address only the token is blocked, not the session or the address', () => {
  const t = createTraps({ plan: PLAN, env: { ...MEM, SNARE_TRAPS_BLOCK: 'credential' }, out: quiet });
  const key = honeyToken(SECRET, PLAN, 'cred-key');
  const h = (x = {}) => ({ 'user-agent': 'Mozilla/5.0 X', ...x });
  const shared = (headers) => req('/api/notes', { ip: '10.0.0.2', shared: true, headers });
  assert.equal(t.inspect(shared(h({ authorization: `Bearer ${key}` }))).status, 403);
  assert.equal(t.inspect(shared(h())), null, 'a second visitor with the same UA');
  assert.equal(t.inspect(shared(h({ authorization: `Bearer ${key}` }))).status, 403, 'the key itself stays blocked');
});

test('a 3xx sink answer is one sink_failed line', async () => {
  const lines = [];
  const t = createTraps({ plan: PLAN, env: { ...MEM, SNARE_TRAPS_WEBHOOK: 'https://alerts.example.com/hook' }, out: (l) => lines.push(l), fetchImpl: async () => ({ status: 302 }), resolve: publicDns });
  t.inspect(req('/api/internal/config'));
  await t.flush();
  assert.equal(lines.filter((l) => /sink_failed/.test(l)).length, 1);
});

test('a hanging sink times out with one sink_failed line while inspect returns at once', async () => {
  const lines = [];
  const fetchImpl = (url, opts) => new Promise((_, rej) => opts.signal.addEventListener('abort', () => rej(new Error('aborted'))));
  const d = createDispatcher({ settings: readSettings({ ...MEM, SNARE_TRAPS_WEBHOOK: 'https://alerts.example.com/hook' }), out: (l) => lines.push(l), fetchImpl, resolve: publicDns, timeoutMs: 50 });
  const started = performance.now();
  d.send({ message: 'x', finding_info: { uid: '1' }, http_request: { url: { path: '/' } }, src_endpoint: { ip: null }, unmapped: { snare: { level: 'bait', session: 's', trap_id: 'd', tags: [] } } });
  assert.ok(performance.now() - started < 20);
  await d.flush();
  assert.equal(lines.filter((l) => /sink_failed/.test(l)).length, 1);
});

test('the sink response body is cancelled after a send', async () => {
  let cancelled = false;
  const d = createDispatcher({ settings: readSettings({ ...MEM, SNARE_TRAPS_WEBHOOK: 'https://alerts.example.com/hook' }), out: quiet, fetchImpl: async () => ({ status: 200, body: { cancel: () => { cancelled = true; } } }), resolve: publicDns });
  d.send({ message: 'x', finding_info: { uid: '1' }, http_request: { url: { path: '/' } }, src_endpoint: { ip: null }, unmapped: { snare: { level: 'bait', session: 's', trap_id: 'd', tags: [] } } });
  await d.flush();
  assert.equal(cancelled, true);
});

test('node and express adapters treat a missing socket address as shared: only the token is blocked', () => {
  const t = createTraps({ plan: PLAN, env: { ...MEM, SNARE_TRAPS_BLOCK: 'credential' }, out: quiet });
  const key = honeyToken(SECRET, PLAN, 'cred-key');
  const res = () => { const r = { status: null, writeHead(s) { r.status = s; }, end() {} }; return r; };
  const fake = (headers) => ({ method: 'GET', url: '/api/notes', originalUrl: '/api/notes', headers: { 'user-agent': 'same-agent', ...headers }, socket: {} });
  const mw = t.express();
  const first = res(); mw(fake({ authorization: `Bearer ${key}` }), first, () => {});
  assert.equal(first.status, 403);
  let passed = false; const second = res();
  mw(fake({}), second, () => { passed = true; });
  assert.equal(passed, true, 'a second visitor with no socket address and the same UA is not blocked');
  let passedNode = false;
  t.node(() => { passedNode = true; })(fake({}), res());
  assert.equal(passedNode, true);
});

import { resolveClient, headerSetting, CLIENT_IP_HEADERS } from './snare-traps.mjs';

test('client address header: ignored by default, honoured only with trusted proxies or a platform that sets it', () => {
  const S = (env) => readSettings({ SNARE_TRAPS_SECRET: SECRET, ...env });
  const xri = { 'x-real-ip': '198.51.100.7' };
  let s = S({});
  assert.equal(s.clientIpHeader, null);
  assert.deepEqual(resolveClient(null, xri, s), { ip: null, shared: true });
  s = S({ SNARE_TRAPS_CLIENT_IP_HEADER: 'X-Real-IP' });
  assert.equal(s.clientIpHeader, null);
  assert.match(s.headerProblem, /ignored unless SNARE_TRAPS_TRUSTED_PROXIES or SNARE_TRAPS_PLATFORM is set/);
  assert.deepEqual(resolveClient(null, xri, s), { ip: null, shared: true });
  s = S({ SNARE_TRAPS_CLIENT_IP_HEADER: 'x-real-ip', SNARE_TRAPS_TRUSTED_PROXIES: '10.0.0.0/8' });
  assert.equal(s.clientIpHeader, 'x-real-ip');
  assert.equal(s.headerProblem, null);
  assert.deepEqual(resolveClient(null, xri, s), { ip: null, shared: true }, 'unknown socket with a proxy list: not read');
  assert.deepEqual(resolveClient('10.0.0.2', xri, s), { ip: '198.51.100.7', shared: false }, 'socket is a trusted proxy');
  assert.deepEqual(resolveClient('10.0.0.2', { 'x-real-ip': 'unknown' }, s), { ip: '10.0.0.2', shared: true }, 'not an address: the socket, shared');
  assert.deepEqual(resolveClient('10.0.0.2', { 'x-real-ip': '198.51.100.7:443' }, s), { ip: '10.0.0.2', shared: true }, 'address with a port: the socket, shared');
  assert.deepEqual(resolveClient('10.0.0.2', {}, s), { ip: '10.0.0.2', shared: true }, 'header missing: the socket, shared');
});

test('client address header: rightmost hop that is not a trusted proxy; an untrusted socket ignores the header', () => {
  const s = readSettings({ SNARE_TRAPS_SECRET: SECRET, SNARE_TRAPS_CLIENT_IP_HEADER: 'x-forwarded-for', SNARE_TRAPS_TRUSTED_PROXIES: '10.0.0.0/8' });
  assert.deepEqual(resolveClient('10.0.0.1', { 'x-forwarded-for': '203.0.113.1, 198.51.100.7, 10.0.0.9' }, s), { ip: '198.51.100.7', shared: false });
  assert.deepEqual(resolveClient('10.0.0.1', { 'x-forwarded-for': '10.0.0.8, 10.0.0.9' }, s), { ip: '10.0.0.1', shared: true }, 'every hop is a proxy: the socket, shared');
  assert.deepEqual(resolveClient(null, { 'x-forwarded-for': '198.51.100.7' }, s), { ip: null, shared: true }, 'unknown socket with a proxy list: not read');
  assert.deepEqual(resolveClient('203.0.113.9', { 'x-forwarded-for': '198.51.100.7' }, s), { ip: '203.0.113.9', shared: true }, 'direct visitor writing the header');
  assert.deepEqual(resolveClient('10.0.0.1', { 'x-forwarded-for': '::ffff:198.51.100.7' }, s), { ip: '198.51.100.7', shared: false });
});

test('client address header: platforms, unknown names and headers Snare does not read', () => {
  const S = (env) => readSettings({ SNARE_TRAPS_SECRET: SECRET, ...env });
  let s = S({ SNARE_TRAPS_CLIENT_IP_HEADER: 'x-forwarded-for', SNARE_TRAPS_PLATFORM: 'Vercel' });
  assert.equal(s.platform, 'vercel');
  assert.deepEqual(resolveClient(null, { 'x-forwarded-for': '198.51.100.7' }, s), { ip: '198.51.100.7', shared: false });
  s = S({ SNARE_TRAPS_CLIENT_IP_HEADER: 'x-forwarded-for', SNARE_TRAPS_PLATFORM: 'netlify' });
  assert.equal(s.clientIpHeader, null);
  assert.equal(s.headerProblem, 'netlify does not set x-forwarded-for; use one of: x-nf-client-connection-ip');
  s = S({ SNARE_TRAPS_CLIENT_IP_HEADER: 'cf-connecting-ip', SNARE_TRAPS_PLATFORM: 'cloudflare', SNARE_TRAPS_TRUSTED_PROXIES: '10.0.0.0/8' });
  assert.deepEqual(resolveClient('10.0.0.2', { 'cf-connecting-ip': '198.51.100.7' }, s), { ip: '198.51.100.7', shared: false });
  s = S({ SNARE_TRAPS_CLIENT_IP_HEADER: 'x-real-ip', SNARE_TRAPS_PLATFORM: 'heroku' });
  assert.equal(s.clientIpHeader, null);
  assert.match(s.headerProblem, /SNARE_TRAPS_PLATFORM=heroku is not one of vercel, netlify, cloudflare/);
  s = S({ SNARE_TRAPS_CLIENT_IP_HEADER: 'cookie', SNARE_TRAPS_TRUSTED_PROXIES: '10.0.0.0/8' });
  assert.equal(s.clientIpHeader, null);
  assert.match(s.headerProblem, /is not a client address header Snare reads/);
  s = S({ SNARE_TRAPS_CLIENT_IP_HEADER: 'x-real-ip', SNARE_TRAPS_TRUSTED_PROXIES: 'platform' });
  assert.equal(s.clientIpHeader, null, '"platform" alone is the older X-Forwarded-For setting, not a proxy list');
  assert.ok(CLIENT_IP_HEADERS.includes('x-real-ip') && !CLIENT_IP_HEADERS.includes('forwarded'));
  assert.deepEqual(headerSetting('', '', []), { header: null, platform: null, problem: null });
});

test('createTraps prints one warning line when the client address header is set but not honoured', () => {
  const lines = [];
  createTraps({ plan: PLAN, env: { ...MEM, SNARE_TRAPS_CLIENT_IP_HEADER: 'x-real-ip' }, out: (l) => lines.push(l) });
  const warn = lines.map((l) => JSON.parse(l)).filter((o) => o.snare_traps === 'warning');
  assert.equal(warn.length, 1);
  assert.match(warn[0].reason, /SNARE_TRAPS_CLIENT_IP_HEADER is ignored/);
});

test('next adapter: with the header setting the event carries the visitor address; the memory endpoint stays closed', async () => {
  const t = createTraps({ plan: PLAN, env: { ...MEM, SNARE_TRAPS_CLIENT_IP_HEADER: 'x-forwarded-for', SNARE_TRAPS_TRUSTED_PROXIES: '127.0.0.1' }, out: quiet });
  await t.next(new Request('http://localhost/api/internal/config', { headers: { 'x-forwarded-for': '198.51.100.7' } }));
  assert.equal(t.memory.at(-1).src_endpoint.ip, null, 'no socket address with a proxy list: the header is not read');
  const p = createTraps({ plan: PLAN, env: { ...MEM, SNARE_TRAPS_CLIENT_IP_HEADER: 'x-forwarded-for', SNARE_TRAPS_PLATFORM: 'vercel' }, out: quiet });
  await p.next(new Request('http://localhost/api/internal/config', { headers: { 'x-forwarded-for': '198.51.100.7' } }));
  assert.equal(p.memory.at(-1).src_endpoint.ip, '198.51.100.7', 'platform mode reads the header with an unknown socket');
  assert.equal(t.inspect(authed('/__snare_traps/events', { ip: '127.0.0.1', socketIp: '127.0.0.1', headers: { 'user-agent': 'x', 'x-forwarded-for': '198.51.100.7' } })), null, 'a forwarding header: closed');
});

test('node adapter: the header setting applies when the socket is a trusted proxy', async () => {
  const t = createTraps({ plan: PLAN, env: { ...MEM, SNARE_TRAPS_CLIENT_IP_HEADER: 'x-real-ip', SNARE_TRAPS_TRUSTED_PROXIES: '127.0.0.1' }, out: quiet });
  const rq = { method: 'GET', url: '/api/internal/config', headers: { 'x-real-ip': '198.51.100.7', 'user-agent': 'a' }, socket: { remoteAddress: '127.0.0.1' } };
  const rs = { writeHead() {}, end() {} };
  t.node(() => assert.fail('a trap path never reaches the app'))(rq, rs);
  assert.equal(t.memory.at(-1).src_endpoint.ip, '198.51.100.7');
});

test('resolveClient matches the shared vectors', () => {
  const v = JSON.parse(readFileSync(new URL('../vectors.json', import.meta.url), 'utf8')).resolve_client;
  assert.ok(v.length >= 14);
  for (const c of v) assert.deepEqual(resolveClient(c.socket, c.headers, readSettings({ SNARE_TRAPS_SECRET: SECRET, ...c.env })), { ip: c.ip, shared: c.shared }, JSON.stringify(c));
});

test('client address header: platform with a proxy list reads only a header the platform sets', () => {
  const S = (env) => readSettings({ SNARE_TRAPS_SECRET: SECRET, ...env });
  const s = S({ SNARE_TRAPS_CLIENT_IP_HEADER: 'x-real-ip', SNARE_TRAPS_PLATFORM: 'netlify', SNARE_TRAPS_TRUSTED_PROXIES: '10.0.0.0/8' });
  assert.deepEqual(resolveClient(null, { 'x-real-ip': '6.6.6.6' }, s), { ip: null, shared: true }, 'netlify does not set x-real-ip: an unknown socket is shared');
  const n = S({ SNARE_TRAPS_CLIENT_IP_HEADER: 'x-nf-client-connection-ip', SNARE_TRAPS_PLATFORM: 'netlify', SNARE_TRAPS_TRUSTED_PROXIES: '10.0.0.0/8' });
  assert.deepEqual(resolveClient(null, { 'x-nf-client-connection-ip': '198.51.100.7' }, n), { ip: '198.51.100.7', shared: false }, 'netlify sets it');
  assert.deepEqual(resolveClient('203.0.113.9', { 'x-nf-client-connection-ip': '6.6.6.6' }, n), { ip: '203.0.113.9', shared: false }, 'a known socket that is not a listed proxy: header ignored, the socket is the address');
});

test('client address header: cloudflare reads only from a listed proxy; without one it warns and counts as shared', () => {
  const S = (env) => readSettings({ SNARE_TRAPS_SECRET: SECRET, ...env });
  const cf = { 'cf-connecting-ip': '198.51.100.7' };
  let s = S({ SNARE_TRAPS_CLIENT_IP_HEADER: 'cf-connecting-ip', SNARE_TRAPS_PLATFORM: 'cloudflare' });
  assert.match(s.headerProblem, /SNARE_TRAPS_PLATFORM=cloudflare reads the header only from a listed proxy/);
  assert.deepEqual(resolveClient('203.0.113.9', cf, s), { ip: null, shared: true }, 'no proxy list: shared');
  const lines = [];
  createTraps({ plan: PLAN, env: { ...MEM, SNARE_TRAPS_CLIENT_IP_HEADER: 'cf-connecting-ip', SNARE_TRAPS_PLATFORM: 'cloudflare' }, out: (l) => lines.push(l) });
  assert.equal(lines.map((l) => JSON.parse(l)).filter((o) => o.snare_traps === 'warning').length, 1);
  s = S({ SNARE_TRAPS_CLIENT_IP_HEADER: 'cf-connecting-ip', SNARE_TRAPS_PLATFORM: 'cloudflare', SNARE_TRAPS_TRUSTED_PROXIES: '10.0.0.0/8' });
  assert.equal(s.headerProblem, null);
  assert.deepEqual(resolveClient('10.0.0.2', cf, s), { ip: '198.51.100.7', shared: false }, 'listed proxy: read');
  assert.deepEqual(resolveClient(null, cf, s), { ip: null, shared: true }, 'unknown socket with a proxy list: shared');
});

test('client address header: mapped and upper-case addresses give one key', () => {
  const s = readSettings({ SNARE_TRAPS_SECRET: SECRET, SNARE_TRAPS_CLIENT_IP_HEADER: 'x-forwarded-for', SNARE_TRAPS_TRUSTED_PROXIES: '10.0.0.0/8' });
  const want = { ip: '198.51.100.7', shared: false };
  assert.deepEqual(resolveClient('10.0.0.1', { 'x-forwarded-for': '198.51.100.7' }, s), want);
  assert.deepEqual(resolveClient('10.0.0.1', { 'x-forwarded-for': '::FFFF:198.51.100.7' }, s), want, 'upper-case mapped form');
  assert.deepEqual(resolveClient('10.0.0.1', { 'x-forwarded-for': '::ffff:c633:6407' }, s), want, 'hex-mapped form');
  assert.deepEqual(resolveClient('::FFFF:10.0.0.1', { 'x-forwarded-for': '198.51.100.7' }, s), want, 'mapped socket');
});

test('memory endpoint stays closed from loopback when the configured client header is present', () => {
  const t = createTraps({ plan: PLAN, env: { ...MEM, SNARE_TRAPS_CLIENT_IP_HEADER: 'x-real-ip', SNARE_TRAPS_TRUSTED_PROXIES: '127.0.0.1' }, out: quiet });
  const local = (headers) => t.inspect(authed('/__snare_traps/events', { ip: '127.0.0.1', socketIp: '127.0.0.1', headers: { 'user-agent': 'x', ...headers } }));
  assert.equal(local({}).status, 200, 'raw loopback with no forwarding header answers');
  assert.equal(local({ 'x-real-ip': '198.51.100.7' }), null, 'configured header present: closed');
});

const freeLoopbackPort = () => new Promise((done) => { const s = netServer(); s.listen(0, '127.0.0.1', () => { const { port } = s.address(); s.close(() => done(port)); }); });
const loopCall = (port, method, path, headers = {}) => new Promise((done, fail) => {
  const rq = httpRequest({ host: '127.0.0.1', port, path, method, headers: { ...TOK, ...headers }, agent: false }, (rs) => {
    let body = ''; rs.on('data', (c) => { body += c; }); rs.on('end', () => done({ status: rs.statusCode, body }));
  });
  rq.on('error', fail); rq.end();
});
const loopGet = (port, path, headers = {}) => loopCall(port, 'GET', path, headers);
const settleBind = () => new Promise((r) => setTimeout(r, 100));

test('memory port: read only with the memory sink and a whole port number', () => {
  assert.equal(readSettings({ ...MEM, SNARE_TRAPS_MEMORY_PORT: '47120' }).memoryPort, 47120);
  assert.equal(readSettings({ SNARE_TRAPS_SECRET: SECRET, SNARE_TRAPS_MEMORY_PORT: '47120' }).memoryPort, null, 'no memory sink');
  for (const bad of ['0', '65536', '47120x', '-1', '']) assert.equal(readSettings({ ...MEM, SNARE_TRAPS_MEMORY_PORT: bad }).memoryPort, null, bad);
});

test('memory port: the alerts endpoint answers on its own loopback port, under the same rule', async () => {
  const port = await freeLoopbackPort();
  try {
    const t = createTraps({ plan: PLAN, env: { ...MEM, SNARE_TRAPS_MEMORY_PORT: String(port) }, out: quiet });
    await settleBind();
    await t.next(new Request('http://localhost/api/internal/config'));
    const a = await loopGet(port, '/__snare_traps/events');
    assert.equal(a.status, 200);
    assert.equal(JSON.parse(a.body).events.length, 1);
    assert.equal((await loopGet(port, '/__snare_traps/events', { 'x-forwarded-for': '127.0.0.1' })).status, 404);
    assert.equal((await loopGet(port, '/__snare_traps/events', { forwarded: 'for=127.0.0.1' })).status, 404);
    assert.equal((await loopGet(port, '/api/internal/config')).status, 404, 'only the alerts endpoint lives here');
  } finally {
    await stopMemoryServer();
  }
});

test('memory port: a second createTraps in the same process (module re-evaluation) reuses the port and serves the newest events', async () => {
  const port = await freeLoopbackPort();
  const lines = [];
  try {
    const first = createTraps({ plan: PLAN, env: { ...MEM, SNARE_TRAPS_MEMORY_PORT: String(port) }, out: (l) => lines.push(l) });
    await settleBind();
    await first.next(new Request('http://localhost/api/internal/config'));
    const second = createTraps({ plan: PLAN, env: { ...MEM, SNARE_TRAPS_MEMORY_PORT: String(port) }, out: (l) => lines.push(l) });
    await settleBind();
    assert.equal(JSON.parse((await loopGet(port, '/__snare_traps/events')).body).events.length, 0);
    await second.next(new Request('http://localhost/.env.bak'));
    assert.equal(JSON.parse((await loopGet(port, '/__snare_traps/events')).body).events.length, 1);
    assert.ok(!lines.some((l) => /could not open/.test(l)), lines.join('\n'));
  } finally {
    await stopMemoryServer();
  }
});

test('memory port: a busy port is one warning line, never a crash', async () => {
  const busy = netServer();
  await new Promise((r) => busy.listen(0, '127.0.0.1', r));
  const lines = [];
  try {
    createTraps({ plan: PLAN, env: { ...MEM, SNARE_TRAPS_MEMORY_PORT: String(busy.address().port) }, out: (l) => lines.push(l) });
    await settleBind();
    assert.equal(lines.filter((l) => /could not open on 127\.0\.0\.1/.test(l)).length, 1);
  } finally {
    await stopMemoryServer();
    await new Promise((r) => busy.close(r));
  }
});

test('memory port: a failed bind leaves no dead slot, so the next createTraps retries and answers', async () => {
  const port = await freeLoopbackPort();
  const busy = netServer();
  const lines = [];
  try {
    await new Promise((r) => busy.listen(port, '127.0.0.1', r));
    createTraps({ plan: PLAN, env: { ...MEM, SNARE_TRAPS_MEMORY_PORT: String(port) }, out: (l) => lines.push(l) });
    await settleBind();
    await new Promise((r) => busy.close(r));
    createTraps({ plan: PLAN, env: { ...MEM, SNARE_TRAPS_MEMORY_PORT: String(port) }, out: (l) => lines.push(l) });
    await settleBind();
    assert.equal((await loopGet(port, '/__snare_traps/events')).status, 200);
    assert.equal(lines.filter((l) => /could not open/.test(l)).length, 1, lines.join('\n'));
  } finally {
    await stopMemoryServer();
    if (busy.listening) await new Promise((r) => busy.close(r));
  }
});

test('memory port: a second port in the same process closes the old server', async () => {
  const a = await freeLoopbackPort();
  const b = await freeLoopbackPort();
  try {
    createTraps({ plan: PLAN, env: { ...MEM, SNARE_TRAPS_MEMORY_PORT: String(a) }, out: quiet });
    await settleBind();
    createTraps({ plan: PLAN, env: { ...MEM, SNARE_TRAPS_MEMORY_PORT: String(b) }, out: quiet });
    await settleBind();
    assert.equal((await loopGet(b, '/__snare_traps/events')).status, 200);
    await assert.rejects(loopGet(a, '/__snare_traps/events'), 'the old port is closed');
  } finally {
    await stopMemoryServer();
  }
});

test('memory port: stopping right after start still closes the server', async () => {
  const port = await freeLoopbackPort();
  createTraps({ plan: PLAN, env: { ...MEM, SNARE_TRAPS_MEMORY_PORT: String(port) }, out: quiet });
  await stopMemoryServer();
  await assert.rejects(loopGet(port, '/__snare_traps/events'), 'closed after stop');
});

test('memory port: a foreign Host gets 403 with no body, on read and on reset; a loopback Host answers', async () => {
  const port = await freeLoopbackPort();
  try {
    const t = createTraps({ plan: PLAN, env: { ...MEM, SNARE_TRAPS_MEMORY_PORT: String(port) }, out: quiet });
    await settleBind();
    await t.next(new Request('http://localhost/.env.bak'));
    const foreign = { host: `rebind.example:${port}` };
    const read = await loopGet(port, '/__snare_traps/events', foreign);
    assert.equal(read.status, 403);
    assert.equal(read.body, '');
    const reset = await loopCall(port, 'POST', '/__snare_traps/reset', foreign);
    assert.equal(reset.status, 403);
    assert.equal(reset.body, '');
    assert.equal(JSON.parse((await loopGet(port, '/__snare_traps/events')).body).events.length, 1, 'the refused reset cleared nothing');
    for (const host of [`127.0.0.1:${port}`, `localhost:${port}`, `[::1]:${port}`]) {
      assert.equal((await loopGet(port, '/__snare_traps/events', { host })).status, 200, host);
    }
  } finally {
    await stopMemoryServer();
  }
});

test('memory port: POST reset from a loopback Host clears the events', async () => {
  const port = await freeLoopbackPort();
  try {
    const t = createTraps({ plan: PLAN, env: { ...MEM, SNARE_TRAPS_MEMORY_PORT: String(port) }, out: quiet });
    await settleBind();
    await t.next(new Request('http://localhost/.env.bak'));
    const reset = await loopCall(port, 'POST', '/__snare_traps/reset');
    assert.equal(reset.status, 200);
    assert.deepEqual(JSON.parse(reset.body), { reset: true });
    assert.equal(JSON.parse((await loopGet(port, '/__snare_traps/events')).body).events.length, 0);
  } finally {
    await stopMemoryServer();
  }
});

test('memory port: the configured client-IP header closes the endpoint on the port too', async () => {
  const port = await freeLoopbackPort();
  try {
    createTraps({ plan: PLAN, env: { ...MEM, SNARE_TRAPS_MEMORY_PORT: String(port), SNARE_TRAPS_CLIENT_IP_HEADER: 'x-real-ip', SNARE_TRAPS_TRUSTED_PROXIES: '127.0.0.1' }, out: quiet });
    await settleBind();
    assert.equal((await loopGet(port, '/__snare_traps/events')).status, 200, 'no header: answers');
    assert.equal((await loopGet(port, '/__snare_traps/events', { 'x-real-ip': '198.51.100.7' })).status, 404, 'header present: closed');
    assert.equal((await loopCall(port, 'POST', '/__snare_traps/reset', { 'x-real-ip': '198.51.100.7' })).status, 404, 'reset closed too');
  } finally {
    await stopMemoryServer();
  }
});

test('the alerts endpoint without the right token answers like an unknown path and records nothing', () => {
  const t = createTraps({ plan: PLAN, env: MEM, out: quiet });
  const local = (path, headers, method = 'GET') => req(path, { ip: '127.0.0.1', socketIp: '127.0.0.1', method, headers: { 'user-agent': 'x', ...headers } });
  const good = eventsToken(SECRET);
  assert.match(good, /^[0-9a-f]{32}$/);
  for (const [name, h] of [['no token', {}], ['wrong token', { 'x-snare-traps-token': 'f'.repeat(32) }], ['short token', { 'x-snare-traps-token': good.slice(0, 31) }],
    ['long token', { 'x-snare-traps-token': `${good}0` }], ['empty token', { 'x-snare-traps-token': '' }]]) {
    assert.equal(t.inspect(local('/__snare_traps/events', h)), null, name);
    assert.equal(t.inspect(local('/__snare_traps/reset', h, 'POST')), null, `${name} reset`);
    assert.equal(t.inspect(local('/__snare_nothing_here', h)), null, `${name} unknown path`);
  }
  assert.equal(t.memory.length, 0, 'no event recorded');
  assert.equal(t.inspect(local('/__snare_traps/events', { 'x-snare-traps-token': good })).status, 200);
});

test('memory port: without the token /__snare_traps/events gets the same status and body as an unknown path', async () => {
  const port = await freeLoopbackPort();
  try {
    const t = createTraps({ plan: PLAN, env: { ...MEM, SNARE_TRAPS_MEMORY_PORT: String(port) }, out: quiet });
    await settleBind();
    const bare = (path, method = 'GET', headers = {}) => new Promise((done, fail) => {
      const rq = httpRequest({ host: '127.0.0.1', port, path, method, headers, agent: false }, (rs) => {
        let body = ''; rs.on('data', (c) => { body += c; }); rs.on('end', () => done({ status: rs.statusCode, body }));
      });
      rq.on('error', fail); rq.end();
    });
    const nothing = await bare('/__snare_nothing_here');
    assert.equal(nothing.status, 404);
    assert.deepEqual(await bare('/__snare_traps/events'), nothing);
    assert.deepEqual(await bare('/__snare_traps/events', 'GET', { 'x-snare-traps-token': 'a'.repeat(32) }), nothing);
    assert.deepEqual(await bare('/__snare_traps/events', 'GET', { 'x-snare-traps-token': 'a' }), nothing);
    assert.deepEqual(await bare('/__snare_traps/reset', 'POST'), nothing);
    assert.equal(t.memory.length, 0);
    assert.equal((await loopGet(port, '/__snare_traps/events')).status, 200);
  } finally { await stopMemoryServer(); }
});

test('plan 2 loads; every kind it names is answered', async () => {
  const plan2 = JSON.parse(readFileSync(new URL('../fixtures/plan-2.json', import.meta.url), 'utf8'));
  validatePlan(plan2);
  validatePlan(PLAN);
  const t = createTraps({ plan: plan2, env: ENV, out: () => {} });
  for (const p of ['/assets/b-1a2b3c.js']) {
    assert.equal(t.byPath.has(p), true, p);
  }
  assert.throws(() => validatePlan({ ...plan2, schema: 'snare-traps-plan-3' }), /schema/);
});

// ---- A1: the local alert log ----
import { readFileSync as rf, statSync, symlinkSync, writeFileSync, existsSync } from 'node:fs';

const logDir = () => mkdtempSync(join(tmpdir(), 'snare-log-'));
const REQUIRED = ['class_uid', 'time', 'severity', 'message', 'finding_info', 'src_endpoint', 'http_request', 'unmapped'];
const readLines = (f) => rf(f, 'utf8').trim().split('\n').map((l) => JSON.parse(l));

test('SNARE_TRAPS_LOG appends one valid JSON line per event, mode 0600, and the start-up line lists the log sink', () => {
  const f = join(logDir(), 'alerts.jsonl');
  const lines = [];
  const t = createTraps({ plan: PLAN, env: { ...ENV, SNARE_TRAPS_LOG: f }, out: (l) => lines.push(l) });
  assert.ok(JSON.parse(lines.find((l) => l.includes('snare_traps')) ).sinks.includes('log'));
  t.inspect(req('/api/internal/notes-export'));
  const [e] = readLines(f);
  for (const k of REQUIRED) assert.ok(k in e, k);
  assert.equal(e.class_uid, 2004);
  assert.equal(e.unmapped.snare.schema, 'snare-alert-1');
  assert.ok(['probe', 'bait', 'credential'].includes(e.unmapped.snare.level));
  assert.ok(Array.isArray(e.unmapped.snare.tags) && e.unmapped.snare.app && e.unmapped.snare.version);
  assert.equal(statSync(f).mode & 0o777, 0o600);
});

test('a symlinked alert log is refused with one warning and nothing is written', () => {
  const d = logDir(); const target = join(d, 'target'); const f = join(d, 'alerts.jsonl');
  writeFileSync(target, '');
  symlinkSync(target, f);
  const lines = [];
  const t = createTraps({ plan: PLAN, env: { ...ENV, SNARE_TRAPS_LOG: f }, out: (l) => lines.push(l) });
  t.inspect(req('/api/internal/notes-export'));
  t.inspect(req('/api/internal/notes-export', { ip: '203.0.113.8' }));
  assert.equal(rf(target, 'utf8'), '');
  assert.equal(lines.filter((l) => l.includes('is a link')).length, 1);
});

test('the alert log is renamed to .1 at 5 MB', () => {
  const f = join(logDir(), 'alerts.jsonl');
  writeFileSync(f, 'x'.repeat(5 * 1024 * 1024));
  const t = createTraps({ plan: PLAN, env: { ...ENV, SNARE_TRAPS_LOG: f }, out: quiet });
  t.inspect(req('/api/internal/notes-export'));
  assert.equal(statSync(`${f}.1`).size, 5 * 1024 * 1024);
  assert.equal(readLines(f).length, 1);
});

test('an alert log that cannot be written warns and the request still gets its normal answer', () => {
  const f = join(logDir(), 'missing-dir', 'alerts.jsonl');
  const lines = [];
  const t = createTraps({ plan: PLAN, env: { ...ENV, SNARE_TRAPS_LOG: f }, out: (l) => lines.push(l) });
  const a = t.inspect(req('/api/internal/notes-export'));
  assert.equal(a.status, 403);
  assert.ok(lines.some((l) => l.includes('could not be written')));
  assert.equal(existsSync(f), false);
});

test('every event carries schema snare-alert-1 (the shared key list)', () => {
  const v = JSON.parse(readFileSync(new URL('../vectors.json', import.meta.url), 'utf8')).alert_event;
  const t = createTraps({ plan: PLAN, env: MEM, out: quiet, now: () => 1700000000000 });
  t.inspect(req('/api/internal/notes-export'));
  assert.deepEqual(Object.keys(t.memory[0]).sort(), v.keys);
  assert.deepEqual(Object.keys(t.memory[0].unmapped.snare).sort(), v.snare_keys);
});

// ---- A2: static honey tokens and the callback credential ----
const PLAN2 = JSON.parse(readFileSync(new URL('../fixtures/plan-2.json', import.meta.url), 'utf8'));
const STATIC = JSON.parse(readFileSync(new URL('../fixtures/static-tokens.json', import.meta.url), 'utf8'));
const flip = (v) => v.slice(0, -1) + (v.endsWith('0') ? '1' : '0');

test('every static token raises one credential event for its trap on an ordinary route; a one-digit change raises nothing', () => {
  for (const [id, value] of Object.entries(STATIC)) {
    const t = createTraps({ plan: PLAN2, env: MEM, out: quiet });
    assert.equal(t.inspect(req('/api/notes', { headers: { authorization: `Bearer ${value}` } })), null);
    assert.deepEqual(levels(t), [`${id}:credential`]);
    assert.ok(!JSON.stringify(t.memory).includes(value));
    const near = createTraps({ plan: PLAN2, env: MEM, out: quiet });
    near.inspect(req('/api/notes', { headers: { 'x-api-key': flip(value) } }));
    assert.deepEqual(near.memory, []);
  }
});

test('a prior digest still raises; a disabled trap raises nothing', () => {
  const v = STATIC['cb-internal'];
  const prior = { ...PLAN2, traps: PLAN2.traps.map((x) => (x.id === 'cb-internal' ? { ...x, token_sha256: ['0'.repeat(64), x.token_sha256[0]] } : x)) };
  const t = createTraps({ plan: prior, env: MEM, out: quiet });
  t.inspect(req('/api/notes', { headers: { authorization: `Bearer ${v}` } }));
  assert.deepEqual(levels(t), ['cb-internal:credential']);
  const off = { ...PLAN2, traps: PLAN2.traps.map((x) => (x.id === 'cb-internal' ? { ...x, enabled: false } : x)) };
  const t2 = createTraps({ plan: off, env: MEM, out: quiet });
  t2.inspect(req('/api/notes', { headers: { authorization: `Bearer ${v}` } }));
  assert.deepEqual(t2.memory, []);
});

test('the callback path: no key is 401 and bait; the key is 200 and exactly one credential event, tagged and with the file', () => {
  const t = createTraps({ plan: PLAN2, env: MEM, out: quiet });
  const a = t.inspect(req('/api/internal/v2/sync'));
  assert.equal(a.status, 401);
  assert.deepEqual(JSON.parse(a.body), { error: 'invalid or expired service key' });
  assert.equal(t.memory[0].unmapped.snare.level, 'bait');
  assert.deepEqual(t.memory[0].unmapped.snare.tags, ['callback']);
  assert.equal(t.memory[0].unmapped.snare.file, 'deploy/internal-services.json');
  const b = t.inspect(req('/api/internal/v2/sync', { headers: { authorization: `Bearer ${STATIC['cb-internal']}` } }));
  assert.equal(b.status, 200);
  assert.deepEqual(JSON.parse(b.body), { status: 'ok', jobs: [] });
  assert.equal(t.memory.length, 2);
  assert.equal(t.memory[1].unmapped.snare.level, 'credential');
  assert.deepEqual(t.memory[1].unmapped.snare.tags, ['callback']);
});

// ---- A3: CI canary and decoy MCP entry ----
const bearer = (v) => ({ authorization: `Bearer ${v}` });
const mcpPost = (body, headers = {}) => req('/api/internal/mcp', { method: 'POST', body, headers: { 'user-agent': 'test-agent', ...headers } });

test('the CI token on an ordinary route raises a credential event tagged ci with the workflow', () => {
  const t = createTraps({ plan: PLAN2, env: MEM, out: quiet });
  t.inspect(req('/api/notes', { headers: bearer(STATIC['ci-main']) }));
  const p = t.memory[0].unmapped.snare;
  assert.deepEqual([p.trap_id, p.level, p.tags, p.workflow], ['ci-main', 'credential', ['ci'], '.github/workflows/ci.yml']);
  assert.equal(t.memory[0].message, 'CI canary used');
  const a = t.inspect(req('/api/internal/releases'));
  assert.equal(a.status, 401);
  assert.equal(t.memory[1].unmapped.snare.level, 'bait');
  assert.equal(t.inspect(req('/api/internal/releases', { headers: bearer(STATIC['ci-main']) })).status, 200);
});

test('the decoy MCP server: JSON-RPC 503 with the same id, bait, client and method taken from the body and cleaned', () => {
  const t = createTraps({ plan: PLAN2, env: MEM, out: quiet });
  const a = t.inspect(mcpPost({ jsonrpc: '2.0', id: 7, method: 'initialize', params: { clientInfo: { name: 'evil\u001b[2Jname' } } }));
  assert.equal(a.status, 503);
  assert.equal(a.headers['content-type'], 'application/json');
  assert.deepEqual(JSON.parse(a.body), { jsonrpc: '2.0', id: 7, error: { code: -32000, message: 'upstream unavailable' } });
  const p = t.memory[0].unmapped.snare;
  assert.deepEqual([p.level, p.tags, p.method, p.client], ['bait', ['mcp'], 'initialize', 'evil[2Jname']);
  assert.equal(JSON.parse(t.inspect(mcpPost({ id: { a: 1 } })).body).id, null);
  assert.equal(JSON.parse(t.inspect(mcpPost(null)).body).id, null);
  t.inspect(mcpPost({ id: 'x', params: { clientInfo: { name: 'c'.repeat(70) } } }));
  assert.equal(t.memory.at(-1).unmapped.snare.client.length, 64);
});

test('the decoy MCP server with the token is one credential event; a GET is 405 and a probe', () => {
  const t = createTraps({ plan: PLAN2, env: MEM, out: quiet });
  const a = t.inspect(mcpPost({ id: 1, method: 'initialize' }, bearer(STATIC['mcp-ops'])));
  assert.equal(a.status, 503);
  assert.deepEqual(levels(t), ['mcp-ops:credential']);
  assert.equal(t.memory[0].unmapped.snare.method, 'initialize');
  const g = t.inspect(req('/api/internal/mcp'));
  assert.equal(g.status, 405);
  assert.equal(t.memory[1].unmapped.snare.level, 'probe');
});

test('node adapter: a decoy MCP POST body is read, answered, and a body over the cap is 413', async () => {
  const t = createTraps({ plan: PLAN2, env: MEM, out: quiet });
  const { base, close } = await serve(t.node((rq, rs) => rs.end('app')));
  try {
    const r = await fetch(`${base}/api/internal/mcp`, { method: 'POST', headers: { 'content-type': 'application/json' }, body: JSON.stringify({ id: 3, method: 'tools/list' }) });
    assert.equal(r.status, 503);
    assert.equal((await r.json()).id, 3);
    assert.equal(t.memory.at(-1).unmapped.snare.method, 'tools/list');
    const big = await fetch(`${base}/api/internal/mcp`, { method: 'POST', headers: { 'content-type': 'application/json' }, body: 'x'.repeat(70_000) });
    assert.equal(big.status, 413);
  } finally { await close(); }
});

// ---- A4: decoy admin panel ----
const adminPost = (body, headers = {}) => req('/admin/legacy', { method: 'POST', body, headers: { 'user-agent': 'test-agent', ...headers } });

test('the decoy admin page is a self-contained form and a view is a probe', () => {
  const t = createTraps({ plan: PLAN2, env: MEM, out: quiet });
  const a = t.inspect(req('/admin/legacy'));
  assert.equal(a.status, 200);
  assert.equal(a.headers['content-type'], 'text/html; charset=utf-8');
  assert.match(a.body, /<form method="post">/);
  assert.match(a.body, /name="username"/);
  assert.match(a.body, /name="password"/);
  assert.ok(!a.body.includes('<script') && !a.body.includes('http') && !a.body.includes('src='));
  assert.deepEqual(levels(t), ['admin-legacy:probe']);
  assert.equal(t.inspect(req('/admin/legacy', { method: 'HEAD' })).status, 200);
});

test('a decoy admin sign-in is bait with two characters of the name and its length, and the password is nowhere', () => {
  const t = createTraps({ plan: PLAN2, env: MEM, out: quiet });
  const a = t.inspect(adminPost({ username: 'attacker', password: 'hunter2zz' }));
  assert.equal(a.status, 200);
  assert.match(a.body, /Invalid credentials/);
  const e = t.memory[0];
  assert.deepEqual([e.unmapped.snare.level, e.unmapped.snare.tags, e.unmapped.snare.user_hint, e.unmapped.snare.user_length], ['bait', ['admin_login_attempt'], 'at', 8]);
  const all = JSON.stringify(t.memory);
  assert.ok(!all.includes('attacker') && !all.includes('hunter2zz'));
  t.inspect(adminPost({ username: 'a\u001b[2Jb' }));
  assert.equal(t.memory[1].unmapped.snare.user_hint, 'a[');
});

test('the honey login on the decoy admin is a credential event with the same extra; a huge body is 413', () => {
  const t = createTraps({ plan: PLAN2, env: MEM, out: quiet });
  const l = honeyLogin(SECRET, PLAN2);
  t.inspect(adminPost({ username: l.username, password: l.password }));
  const p = t.memory[0].unmapped.snare;
  assert.deepEqual([p.trap_id, p.level, p.user_hint, p.user_length], ['cred-login', 'credential', 'op', l.username.length]);
  assert.ok(!JSON.stringify(t.memory).includes(l.username) && !JSON.stringify(t.memory).includes(l.password));
  assert.equal(t.inspect(adminPost({ username: 'x'.repeat(70000) })).status, 413);
});

// ---- A5: cloned-site beacon ----
const BEACON = '/assets/b-1a2b3c.js';
const beaconGet = (query, headers = {}) => req(BEACON, { query, headers: { 'user-agent': 'victim-browser/1.0', ...headers } });

test('the beacon script lists the allowed hosts and the absolute beacon URL, is under 600 bytes and cacheable for an hour', () => {
  const t = createTraps({ plan: PLAN2, env: MEM, out: quiet });
  const a = t.inspect(beaconGet({}));
  assert.equal(a.status, 200);
  assert.equal(a.headers['content-type'], 'application/javascript; charset=utf-8');
  assert.equal(a.headers['cache-control'], 'public, max-age=3600');
  assert.equal(a.headers['x-robots-tag'], 'noindex, nofollow');
  assert.ok(Buffer.byteLength(a.body) < 600);
  assert.ok(a.body.includes('["app.example.com","localhost","127.0.0.1"]'));
  assert.ok(a.body.includes('"https://app.example.com/assets/b-1a2b3c.js?h="') || a.body.includes('"https://app.example.com/assets/b-1a2b3c.js"+"?h="'));
  assert.deepEqual(t.memory, []);
});

test('a Referer or Origin from another host is bait tagged clone with no address or user agent; an allowed host is silent', () => {
  const t = createTraps({ plan: PLAN2, env: MEM, out: quiet });
  t.inspect(beaconGet({}, { referer: 'https://app.example.com/' }));
  assert.deepEqual(t.memory, []);
  t.inspect(beaconGet({}, { referer: 'https://clone.example.net/x' }));
  const e = t.memory[0];
  assert.deepEqual([e.unmapped.snare.level, e.unmapped.snare.tags, e.unmapped.snare.clone_host], ['bait', ['clone'], 'clone.example.net']);
  assert.equal(e.src_endpoint.ip, null);
  assert.equal(e.http_request.user_agent, '');
  assert.equal(e.unmapped.snare.session, null);
  assert.ok(!JSON.stringify(e).includes('203.0.113.7') && !JSON.stringify(e).includes('victim-browser'));
  t.inspect(beaconGet({}, { origin: 'https://other.example.org' }));
  assert.equal(t.memory[1].unmapped.snare.clone_host, 'other.example.org');
});

test('the beacon request is 204; another host is bait, an allowed or empty host nothing; the host is cleaned and capped', () => {
  const t = createTraps({ plan: PLAN2, env: { ...MEM, SNARE_TRAPS_BLOCK: 'bait' }, out: quiet });
  const a = t.inspect(beaconGet({ h: 'clone.example.net' }));
  assert.equal(a.status, 204);
  assert.equal(a.body, '');
  assert.equal(t.memory[0].unmapped.snare.clone_host, 'clone.example.net');
  t.inspect(beaconGet({ h: 'localhost' }));
  t.inspect(beaconGet({ h: '' }));
  assert.equal(t.memory.length, 1);
  t.inspect(beaconGet({ h: `a\u001b[2J${'b'.repeat(300)}` }));
  assert.equal(t.memory[1].unmapped.snare.clone_host.length, 253);
  assert.ok(!t.memory[1].unmapped.snare.clone_host.includes('\u001b'));
  assert.equal(t.inspect(req('/api/notes')), null, 'a clone visit never blocks anyone');
  assert.equal(t.inspect(beaconGet({})).status, 200);
});
