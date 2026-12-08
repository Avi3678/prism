// Writes runtime/vectors.json: values the Python runtime must reproduce exactly. Run: node runtime/node/make-vectors.mjs
import { writeFileSync } from 'node:fs';
import * as rt from './snare-traps.mjs';  // namespace import: `records` only exists from Task 3
const { eventsToken, honeyToken, honeyLogin, sessionOf, seal, records, clientIp, badProxyEntries, resolveClient, readSettings } = rt;
import { SECRET, PLAN } from './snare-traps.test.mjs';

const p2 = { ...PLAN, version: 2 };
// [socket, X-Forwarded-For, Forwarded, SNARE_TRAPS_TRUSTED_PROXIES entries]
const CLIENT_CASES = [
  ['203.0.113.7', null, null, []], ['10.0.0.2', null, null, []], ['127.0.0.1', null, null, []], ['::1', null, null, []],
  ['::ffff:172.17.0.1', null, null, []], ['169.254.1.1', null, null, []], ['fd00::5', null, null, []], ['fe80::1', null, null, []],
  ['203.0.113.7', null, 'for=198.51.100.1', []], ['203.0.113.7', '198.51.100.1', null, []], ['10.0.0.2', '198.51.100.1', null, []],
  ['10.1.2.3', '198.51.100.1, 10.0.0.9', null, ['10.0.0.0/8']],
  ['10.1.2.3', '198.51.100.1, 203.0.113.50, 10.0.0.9', null, ['10.0.0.0/8']],
  ['203.0.113.9', '1.2.3.4', null, ['10.0.0.0/8']], ['203.0.113.9', null, null, ['10.0.0.0/8']],
  ['10.1.2.3', null, null, ['10.0.0.0/8']], ['10.1.2.3', null, 'for=1.2.3.4', ['10.0.0.0/8']], ['10.1.2.3', '10.0.0.9, 10.0.0.8', null, ['10.0.0.0/8']],
  ['fd00::9', '2001:db8::1', null, ['fd00::/8']], ['::ffff:10.0.0.2', '198.51.100.1', null, ['10.0.0.2']],
  ['10.1.2.3', '198.51.100.1', null, ['10.0.0.0/']], ['10.1.2.3', '198.51.100.1', null, ['10.0.0.0/x']], ['10.1.2.3', '198.51.100.1', null, ['10.0.0.0/8/9']],
  ['10.0.0.2', '198.51.100.1', null, ['::ffff:10.0.0.2']], ['10.0.0.2', '198.51.100.1', null, ['::ffff:a00:2']], ['10.1.2.3', '198.51.100.1', null, ['::ffff:10.0.0.0/104']],
  [null, '198.51.100.1, 10.0.0.9', null, ['platform']], ['192.168.1.5', null, null, ['10.0.0.0/8']],
  ['10.0.0.2', 'unknown, 10.0.0.9', null, ['10.0.0.0/8']], ['10.0.0.2', '198.51.100.7, garbage', null, ['10.0.0.0/8']],
];
// [socket, request headers, SNARE_TRAPS_* settings]
const XRI = 'x-real-ip', XFF = 'x-forwarded-for';
const T8 = { SNARE_TRAPS_TRUSTED_PROXIES: '10.0.0.0/8' };
const RESOLVE_CASES = [
  [null, { [XRI]: '198.51.100.7' }, {}],
  [null, { [XRI]: '198.51.100.7' }, { SNARE_TRAPS_CLIENT_IP_HEADER: XRI }],
  [null, { [XRI]: '198.51.100.7' }, { SNARE_TRAPS_CLIENT_IP_HEADER: XRI, ...T8 }],
  [null, { [XFF]: '198.51.100.7' }, { SNARE_TRAPS_CLIENT_IP_HEADER: XFF, ...T8 }],
  [null, { [XFF]: '198.51.100.7, 10.0.0.9' }, { SNARE_TRAPS_CLIENT_IP_HEADER: XFF, ...T8 }],
  ['203.0.113.9', { [XFF]: '198.51.100.7' }, { SNARE_TRAPS_CLIENT_IP_HEADER: XFF, ...T8 }],
  ['10.0.0.2', { [XRI]: '198.51.100.7' }, { SNARE_TRAPS_CLIENT_IP_HEADER: XRI, ...T8 }],
  ['10.0.0.2', { [XRI]: 'unknown' }, { SNARE_TRAPS_CLIENT_IP_HEADER: XRI, ...T8 }],
  ['10.0.0.2', { [XRI]: '198.51.100.7:443' }, { SNARE_TRAPS_CLIENT_IP_HEADER: XRI, ...T8 }],
  ['10.0.0.2', { [XFF]: '10.0.0.9' }, { SNARE_TRAPS_CLIENT_IP_HEADER: XFF, ...T8 }],
  ['10.0.0.2', { [XFF]: '10.0.0.8, 10.0.0.9' }, { SNARE_TRAPS_CLIENT_IP_HEADER: XFF, ...T8 }],
  [null, { [XFF]: '198.51.100.7' }, { SNARE_TRAPS_CLIENT_IP_HEADER: XFF, SNARE_TRAPS_PLATFORM: 'vercel' }],
  [null, { [XFF]: '198.51.100.7' }, { SNARE_TRAPS_CLIENT_IP_HEADER: XFF, SNARE_TRAPS_PLATFORM: 'netlify' }],
  [null, { 'cf-connecting-ip': '::ffff:198.51.100.7' }, { SNARE_TRAPS_CLIENT_IP_HEADER: 'cf-connecting-ip', SNARE_TRAPS_PLATFORM: 'cloudflare' }],
  [null, { [XRI]: '198.51.100.7' }, { SNARE_TRAPS_CLIENT_IP_HEADER: 'cookie', ...T8 }],
  [null, { [XRI]: '198.51.100.7' }, { SNARE_TRAPS_CLIENT_IP_HEADER: XRI, SNARE_TRAPS_TRUSTED_PROXIES: 'platform' }],
  ['127.0.0.1', { [XFF]: '198.51.100.7' }, { SNARE_TRAPS_CLIENT_IP_HEADER: XFF, SNARE_TRAPS_TRUSTED_PROXIES: '127.0.0.1' }],
  [null, { [XRI]: '6.6.6.6' }, { SNARE_TRAPS_CLIENT_IP_HEADER: XRI, SNARE_TRAPS_PLATFORM: 'netlify', ...T8 }],
  ['10.0.0.2', { [XFF]: '203.0.113.1, 198.51.100.7, 10.0.0.9' }, { SNARE_TRAPS_CLIENT_IP_HEADER: XFF, ...T8 }],
  ['10.0.0.2', { [XFF]: '::FFFF:198.51.100.7' }, { SNARE_TRAPS_CLIENT_IP_HEADER: XFF, ...T8 }],
  ['203.0.113.9', { [XFF]: '6.6.6.6' }, { SNARE_TRAPS_CLIENT_IP_HEADER: XFF, SNARE_TRAPS_PLATFORM: 'vercel', ...T8 }],
  [null, { 'cf-connecting-ip': '198.51.100.7' }, { SNARE_TRAPS_CLIENT_IP_HEADER: 'cf-connecting-ip', SNARE_TRAPS_PLATFORM: 'cloudflare' }],
  ['10.0.0.2', { 'cf-connecting-ip': '198.51.100.7' }, { SNARE_TRAPS_CLIENT_IP_HEADER: 'cf-connecting-ip', SNARE_TRAPS_PLATFORM: 'cloudflare', ...T8 }],
  ['203.0.113.7', {}, {}],
];
import { createTraps } from './snare-traps.mjs';
const _t = createTraps({ plan: PLAN, env: { SNARE_TRAPS_SECRET: SECRET, SNARE_TRAPS_SINK: 'memory' }, out: () => {}, now: () => 1700000000000 });
_t.inspect({ method: 'GET', path: '/api/internal/notes-export', query: {}, headers: { 'user-agent': 'test-agent' }, ip: '203.0.113.7' });
const alertEvent = { keys: Object.keys(_t.memory[0]).sort(), snare_keys: Object.keys(_t.memory[0].unmapped.snare).sort() };
import { readFileSync } from 'node:fs';
const PLAN2 = JSON.parse(readFileSync(new URL('../fixtures/plan-2.json', import.meta.url), 'utf8'));
const STATIC = JSON.parse(readFileSync(new URL('../fixtures/static-tokens.json', import.meta.url), 'utf8'));
const flip = (v) => v.slice(0, -1) + (v.endsWith('0') ? '1' : '0');
const STATIC_CASES = [...Object.entries(STATIC).flatMap(([id, v]) => [[id, { authorization: `Bearer ${v}` }], [`${id} (one digit off)`, { 'x-api-key': flip(v) }]]),
  ['upper-case hex', { 'x-api-key': STATIC['ci-main'].slice(0, 4) + STATIC['ci-main'].slice(4).toUpperCase() }], ['short', { authorization: 'Bearer key_0201' }]].map(([name, headers]) => {
  const t = createTraps({ plan: PLAN2, env: { SNARE_TRAPS_SECRET: SECRET, SNARE_TRAPS_SINK: 'memory' }, out: () => {} });
  t.inspect({ method: 'GET', path: '/api/notes', query: {}, headers: { 'user-agent': 'test-agent', ...headers }, ip: '203.0.113.7' });
  return { name, headers, events: t.memory.map((e) => [e.unmapped.snare.trap_id, e.unmapped.snare.level, e.unmapped.snare.tags, e.unmapped.snare.where ?? null]) };
});
const _bt = createTraps({ plan: PLAN2, env: { SNARE_TRAPS_SECRET: SECRET }, out: () => {} });
const beaconScript = _bt.inspect({ method: 'GET', path: '/assets/b-1a2b3c.js', query: {}, headers: { 'user-agent': 'victim-browser/1.0' }, ip: '203.0.113.7' }).body;
const pOff = { ...PLAN, traps: PLAN.traps.map((t) => (t.type === 'honey_credential' ? { ...t, enabled: false } : t)) };
const out = {
  secret: SECRET,
  alert_event: alertEvent,
  static_tokens: STATIC_CASES,
  beacon_script: beaconScript,
  plan: PLAN,
  events_token: eventsToken(SECRET),
  honey_token: honeyToken(SECRET, PLAN, 'cred-key'),
  honey_token_v2: honeyToken(SECRET, p2, 'cred-key'),
  honey_login: (({ username, password }) => ({ username, password }))(honeyLogin(SECRET, PLAN)),
  session: { ip: '203.0.113.7', ua: 'curl/8.0', value: sessionOf('203.0.113.7', 'curl/8.0') },
  cursor: { state: { s: 'abc', p: 2, t: 5 }, sealed: seal(SECRET, { s: 'abc', p: 2, t: 5 }) },
  disabled_credential: { plan: pOff, token: honeyToken(SECRET, pOff, 'cred-key'), login: (({ username, password }) => ({ username, password }))(honeyLogin(SECRET, PLAN)) },
  bad_proxy_entries: { list: ['10.0.0.0/8', '10.0.0.0/', '10.0.0.0/x', '10.0.0.0/33', 'nope', 'platform', '::ffff:10.0.0.2', 'fd00::/129'], bad: badProxyEntries(['10.0.0.0/8', '10.0.0.0/', '10.0.0.0/x', '10.0.0.0/33', 'nope', 'platform', '::ffff:10.0.0.2', 'fd00::/129']) },
  client_ip: CLIENT_CASES.map(([socket, xff, forwarded, trusted]) => ({ socket, xff, forwarded, trusted, ...clientIp(socket, xff, trusted, forwarded) })),
  resolve_client: RESOLVE_CASES.map(([socket, headers, env]) => ({ socket, headers, env, ...resolveClient(socket, headers, readSettings({ SNARE_TRAPS_SECRET: SECRET, ...env })) })),
  ...(typeof records === 'function' ? { records: records(SECRET, 'rab|rabbit-archive|0', PLAN.traps[6].fields, 3) } : {}),
};
writeFileSync(new URL('../vectors.json', import.meta.url), `${JSON.stringify(out, null, 2)}\n`);
console.log('wrote runtime/vectors.json');
