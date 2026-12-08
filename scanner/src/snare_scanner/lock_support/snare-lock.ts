// Shared helpers for the lock files next to this one (made by `snare lock`). Plain code, no model, no agent step.
//
// What it will and will not do:
//  - It sends requests only to your app's own address (the target's app.url), by path. A path that names another address is refused.
//  - A remote address is refused unless ALL of this holds: YOU set SNARE_LOCK_ALLOW_REMOTE=yes in your own shell (no file can set it), YOU set
//    SNARE_STAGING_HOST to the exact host name in your shell (the host is never written into a lock), the address is https on port 443, the name has a
//    label that says test copy (staging, dev, qa ...), and the consent file outside the repository (~/.config/snare/staging/<hash of this repository>.toml, made by `snare staging allow`) holds an unexpired consent for that
//    exact host. A remote write also needs writes = true in that file. Nothing here makes or extends a consent.
//  - Passwords are never in a file: the e2e config reads them from your shell or your own untracked .snare/local.env, and the sign-in fills
//    them through e2e's credentials handle. A session lives in memory for one run, or is READ AT RUN TIME from .snare/sessions/<role>.json when
//    you made one with snare signin (never copied into a test file). A saved session wins when no password is set, or when you set
//    SNARE_PREFER_SESSION=yes in your shell. A session that no longer works makes the lock FAIL ("sign in again"); it is never a pass.
//  - An app that signs in through a JSON route (SNARE_SIGN_IN_API, with SNARE_SIGN_IN_BODY, SNARE_SIGN_IN_TOKEN) is signed in through e2e's request
//    fixture, on the app's own address only, and the cookies or the bearer token the answer holds live in memory for one run. No file gets them.
//  - A check that cannot run FAILS with a plain message. Nothing here turns "could not tell" into a pass.
import { createHash, randomBytes } from 'node:crypto';
import { execFileSync } from 'node:child_process';
import { existsSync, lstatSync, readFileSync, realpathSync } from 'node:fs';
import { homedir } from 'node:os';
import { fileURLToPath } from 'node:url';
import { credentials } from 'e2e';

export type Role = 'signed_out' | 'A' | 'B' | 'member' | 'admin';
type Ctx = { app: any; browser: any; request: any };
type Answer = { status: number; text: string; headers: Record<string, string>; json: () => unknown };
type Cred = { cookie: string; headers: Record<string, string> }; // a Cookie header and/or the header a bearer token travels in
type Who = Record<string, Cred | null>; // role -> what it sends (null for signed_out); held in memory only

const WHO: Record<string, string> = { A: 'account A', B: 'account B', member: 'the member account', admin: 'the admin account', signed_out: 'a signed-out visitor' };
const EMAIL = /[\w.+-]+@[\w-]+\.[\w.-]+/g;
const ID = /^(\d{1,12}|[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}|[A-Za-z0-9_-]{20,})$/i;
const SIGN_IN = /log-?in|sign-?in/i;
const sessions = new Map<string, Cred>(); // role -> what it sends, this process only
const fromFile = new Set<string>(); // the roles whose session came from a saved file: a refusal of it means the session died

function stop(message: string): never {
  throw new Error(message);
}

const who = (role: string) => WHO[role] ?? role;
const isId = (v: string) => ID.test(v) && /\d/.test(v);

// -- the address: your own app only -------------------------------------------------------------------------------------------

function loopback(host: string): boolean {
  const h = host.toLowerCase().replace(/^\[|\]$/g, '');
  return h === 'localhost' || h.endsWith('.localhost') || h === '::1' || /^127(\.\d{1,3}){3}$/.test(h);
}

const STAGING_LABELS = ['staging', 'stage', 'dev', 'test', 'qa', 'preview', 'sandbox', 'uat'];
const PRODUCTION_LABELS = ['prod', 'production', 'live'];

/** The consent file: ~/.config/snare/staging/<sha256 of this repository's real path>.toml. The repository is found from where THIS file lives
 *  (security-tests/support/snare-lock.ts), never from an environment variable, so SNARE_LOCK_ROOT cannot point it at another repository's consent. */
function consentFile(): { file: string; repo: string } {
  const repo = realpathSync(fileURLToPath(new URL('../../', import.meta.url)));
  return { file: `${homedir()}/.config/snare/staging/${createHash('sha256').update(repo).digest('hex')}.toml`, repo };
}

/** null when the consent file holds a valid, unexpired consent for exactly this host (and, when asked, writes = true); else the plain reason. */
function stagingProblem(host: string, needWrites: boolean): string | null {
  const words = host.split(/[.-]/);
  if (!/^(?=.{4,253}$)([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z][a-z0-9-]{0,61}[a-z0-9]$/.test(host)) return `${host} is not an exact host name`;
  if (words.some((w) => PRODUCTION_LABELS.includes(w))) return `${host} has a label that says production`;
  if (!words.some((w) => STAGING_LABELS.includes(w))) return `${host} does not look like a test copy (it needs a label like staging, dev or qa)`;
  let found: { file: string; repo: string };
  try { found = consentFile(); } catch { return 'the repository of this lock could not be found'; }
  const { file, repo } = found;
  try {
    for (const dir of [`${homedir()}/.config/snare`, `${homedir()}/.config/snare/staging`, file]) if (lstatSync(dir).isSymbolicLink()) return `${dir} is a link, so Snare ignores the consent`;
    if ((lstatSync(file).mode & 0o077) !== 0) return 'the consent file can be read or written by other users (it must be mode 0600), so Snare ignores it';
  } catch { /* a missing file is reported just below */ }
  let text = '';
  try { text = readFileSync(file, 'utf8'); } catch { return 'there is no consent for this repository: run snare staging allow https://' + host + ' in your own terminal'; }
  if (text.length > 4096) return 'the consent file is too large';
  const get = (key: string) => new RegExp(`^${key}\\s*=\\s*"([^"\\\\]*)"\\s*$`, 'm').exec(text)?.[1];
  const day = (v?: string) => (v && /^\d{4}-\d{2}-\d{2}$/.test(v) && !Number.isNaN(Date.parse(v + 'T00:00:00Z')) ? Date.parse(v + 'T00:00:00Z') : null);
  const repoLine = /^repo\s*=\s*(".*")\s*$/m.exec(text)?.[1];
  let said: unknown = null;
  try { said = repoLine ? JSON.parse(repoLine) : null; } catch { /* not a string */ }
  if (said !== repo) return 'the consent file is for another repository';
  if (get('host') !== host) return `the consent is for ${get('host') ?? 'no host'}, not ${host}`;
  if (get('consent') !== `I own or am authorised to test ${host}, and it is not a production system`) return 'the consent sentence is not the exact one';
  const [granted, expires, now] = [day(get('granted_at')), day(get('expires_at')), Date.now()];
  if (granted === null || expires === null) return 'granted_at and expires_at in the consent file must be dates like 2026-12-04';
  if (granted > now || expires < granted || expires - granted > 30 * 86_400_000) return 'the dates in the consent file are not valid (at most 30 days)';
  if (now > expires + 86_400_000 - 1) return `the consent for ${host} has expired: run snare staging allow again`;
  if (needWrites && !/^writes\s*=\s*true\s*$/m.test(text)) return `the consent has writes = false for ${host}`;
  return null;
}

function remoteProblem(url: URL, needWrites: boolean): string | null {
  const host = url.hostname.toLowerCase();
  if (process.env.SNARE_LOCK_ALLOW_REMOTE !== 'yes') {
    return `${url.host} is not on this machine, so nothing was sent. These tests are made for a local or test copy of your own app. If you own it and have said yes to testing it, set SNARE_LOCK_ALLOW_REMOTE=yes in your own shell (no committed file can set it), and read the staging notes in docs/self-host.md.`;
  }
  if (process.env.SNARE_STAGING_HOST !== host) return `set SNARE_STAGING_HOST=${host} in your own shell to say this is the staging host you mean (it is never written into a lock). Nothing was sent.`;
  if (url.protocol !== 'https:' || (url.port && url.port !== '443') || url.username || url.password) return `${url.host} must be an https address on port 443 with no user name. Nothing was sent.`;
  const why = stagingProblem(host, needWrites);
  return why ? `${why}. Nothing was sent.` : null;
}

function appOrigin(ctx: Ctx): URL {
  const raw = String(ctx.app?.baseUrl ?? process.env.SNARE_APP_URL ?? '');
  let url: URL;
  try {
    url = new URL(raw);
  } catch {
    return stop('SNARE LOCK: the app address is not set. Set SNARE_APP_URL (or app.url in the e2e config) to your running test copy, like http://localhost:3000.');
  }
  if (!loopback(url.hostname)) {
    const why = remoteProblem(url, false);
    if (why) stop(`SNARE LOCK: ${why}`);
  }
  return url;
}

function checkPath(path: string): string {
  if (typeof path !== 'string' || !path.startsWith('/') || path.startsWith('//') || /[^\x21-\x7e]/.test(path) || /[\\#]/.test(path) || path.includes('://')) {
    stop(`SNARE LOCK: ${JSON.stringify(path)} is not a plain path on your app, so nothing was sent.`);
  }
  const decoded = (() => { try { return decodeURIComponent(decodeURIComponent(path)); } catch { return path; } })();
  if (decoded.startsWith('//') || decoded.split('?')[0].split('/').some((s) => s === '.' || s === '..') || decoded.includes('://')) {
    stop(`SNARE LOCK: ${JSON.stringify(path)} does not stay on your app, so nothing was sent.`);
  }
  return path;
}

// -- signing in: a browser sign-in with e2e's credentials handle, or a session file you made ------------------------------------

const SIGN_IN_PATH = /\/(log-?in|sign-?in|sign_in|signin|auth|sso|oauth2?|authorize|session\/new|users\/sign_in)(\/|$|\b)/i;
const dead = (role: string) => `SNARE LOCK: the saved session for ${who(role)} no longer works. Sign in again: run snare signin ${role} again. Nothing was checked.`;

// -- settings and tokens ------------------------------------------------------------------------------------------------------

const SETTING_KEYS = new Set(['SNARE_SIGN_IN_API', 'SNARE_SIGN_IN_BODY', 'SNARE_SIGN_IN_TOKEN', 'SNARE_SIGN_IN_HEADER', 'SNARE_SIGN_IN_PREFIX',
  ...['A', 'B', 'MEMBER', 'ADMIN'].flatMap((l) => [`SNARE_${l}_USERNAME`, `SNARE_${l}_PASSWORD`])]);
let localEnv: Record<string, string> | null = null;

/** A setting from your shell, else from your own .snare/local.env. Only Snare's own sign-in settings and test accounts are ever read from the file. */
function setting(name: string): string | undefined {
  if (process.env[name]) return process.env[name];
  if (localEnv === null) {
    localEnv = {};
    const file = `${process.env.SNARE_LOCK_ROOT ?? '.'}/.snare/local.env`;
    try {
      if (existsSync(file) && !lstatSync(file).isSymbolicLink()) {
        for (const line of readFileSync(file, 'utf8').split('\n')) {
          const m = /^\s*(?:export\s+)?([A-Z][A-Z0-9_]*)\s*=\s*(.*?)\s*$/.exec(line);
          if (m && SETTING_KEYS.has(m[1])) localEnv[m[1]] = m[2].replace(/^(['"])(.*)\1$/, '$2');
        }
      }
    } catch { localEnv = {}; }
  }
  return localEnv[name] || undefined;
}

const JWT = /^[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]*$/;
function jwtExpired(token: string): boolean {
  if (!JWT.test(token)) return false;
  try {
    const exp = JSON.parse(Buffer.from(token.split('.')[1], 'base64url').toString('utf8'))?.exp;
    return typeof exp === 'number' && exp <= Date.now() / 1000;
  } catch { return false; }
}

/** The one token to send from a saved session's tokens: a JWT whose name says access, then any JWT, then the first other one (as signin.choose_token). */
function chooseToken(tokens: unknown): string | null {
  if (!tokens || typeof tokens !== 'object') return null;
  const rank = ([k, v]: [string, unknown]) => (typeof v === 'string' && JWT.test(v) ? (/access|auth-token/i.test(k) ? 0 : 1) : 2);
  const list = Object.entries(tokens as Record<string, unknown>).filter(([, v]) => typeof v === 'string' && /^[\x21-\x7e]{8,8192}$/.test(v as string));
  list.sort((a, b) => rank(a) - rank(b) || (a[0] < b[0] ? -1 : 1));
  return list.length ? (list[0][1] as string) : null;
}

function tokenHeader(): { header: string; prefix: string } {
  const header = /^[A-Za-z0-9-]{1,64}$/.test(setting('SNARE_SIGN_IN_HEADER') ?? '') ? (setting('SNARE_SIGN_IN_HEADER') as string) : 'Authorization';
  let prefix = setting('SNARE_SIGN_IN_PREFIX') ?? 'Bearer ';
  if (!/^[\x20-\x7e]{0,32}$/.test(prefix)) prefix = 'Bearer ';
  if (/^[A-Za-z]+$/.test(prefix)) prefix += ' ';
  return { header, prefix };
}

function trackedByGit(root: string, role: string): boolean {
  try {
    return execFileSync('git', ['-c', 'core.fsmonitor=false', '-C', root, 'ls-files', '-z', '--', `:(icase).snare/sessions/${role}.json`], { stdio: ['ignore', 'pipe', 'ignore'], timeout: 10000 }).length > 0;
  } catch {
    return false;
  }
}

/** The saved session of one role (snare signin), read now: its Cookie header and the page the person landed on. null when there is no file.
 *  A file that cannot be trusted or has expired stops the check, because this role was asked for a saved session. Same rules as signin.load. */
function sessionFile(role: Role, origin: URL): { cookie: string; headers: Record<string, string>; landing: string } | null {
  const root = process.env.SNARE_LOCK_ROOT ?? '.';
  const file = `${root}/.snare/sessions/${role}.json`;
  if (!existsSync(file)) return null;
  const rel = `.snare/sessions/${role}.json`;
  const bad = (why: string) => stop(`SNARE LOCK: ${rel} ${why}. Run snare signin ${role} again (sign in again). Nothing was checked.`);
  for (const dir of [`${root}/.snare`, `${root}/.snare/sessions`]) if (lstatSync(dir).isSymbolicLink()) bad('is behind a link, so Snare will not use it');
  const st = lstatSync(file);
  if (st.isSymbolicLink() || !st.isFile()) bad('is a link or not a plain file, so Snare did not read it');
  if (process.platform !== 'win32' && (st.mode & 0o077) !== 0) bad('can be read by other users on this machine (run chmod 600 on it)');
  if (st.size > 200000) bad('is larger than expected');
  if (trackedByGit(root, role)) bad('is tracked by git, so it is a committed file');
  let data: any;
  try { data = JSON.parse(readFileSync(file, 'utf8')); } catch { return bad('is not a session file Snare can read'); }
  if (data?.version !== 1 || data?.role !== role || typeof data?.origin !== 'string' || !Array.isArray(data?.cookies)) bad('is not a session file Snare can read');
  if (data.origin !== origin.origin) {
    stop(`SNARE LOCK: the saved session for ${who(role)} was made for ${data.origin}, and this run is for ${origin.origin}. A session is sent only to the app it came from. ` +
      `Run snare signin ${role} again for this address. Nothing was checked.`);
  }
  const host = origin.hostname.toLowerCase().replace(/^\[|\]$/g, '');
  const now = Date.now() / 1000;
  const mine = data.cookies.filter((c: any) => c && typeof c.name === 'string' && typeof c.value === 'string' && typeof c.domain === 'string' &&
    !/[;\r\n]/.test(c.value) && (c.expires == null || c.expires > now) &&
    (host === String(c.domain).toLowerCase().replace(/^\./, '') || host.endsWith('.' + String(c.domain).toLowerCase().replace(/^\./, ''))));
  const token = chooseToken(data.tokens);
  if (token && jwtExpired(token)) stop(dead(role));
  if (!mine.length && !token) stop(dead(role));
  const landing = typeof data.landing === 'string' && /^\/[A-Za-z0-9._~!$&'()*+,;=:@%/-]{0,200}$/.test(data.landing) && !data.landing.startsWith('//') ? data.landing : '/';
  const { header, prefix } = tokenHeader();
  return { cookie: mine.map((c: any) => `${c.name}=${c.value}`).join('; '), headers: token ? { [header]: prefix + token } : {}, landing };
}

/** True when an answer looks like the app asking for a sign-in (signin.expired): 401, a redirect to another site or a sign-in page, or a sign-in form. */
function asksForSignIn(origin: URL, a: Answer): boolean {
  if (a.status === 401) return true;
  const where = a.headers.location;
  if (a.status >= 300 && a.status < 400 && where) {
    try {
      const to = new URL(where, origin);
      return to.origin !== origin.origin || SIGN_IN_PATH.test(to.pathname);
    } catch {
      return true;
    }
  }
  return a.status >= 200 && a.status < 300 && /html/i.test(a.headers['content-type'] ?? '') && /type=["']?password/i.test(a.text.slice(0, 20000));
}

async function browserSignIn(ctx: Ctx, role: Role, origin: URL): Promise<string> {
  const { browser } = ctx;
  let user: { username: string; password: any };
  try {
    user = credentials.user(role);
  } catch {
    return stop(`SNARE LOCK: no test account for ${who(role)}. Set SNARE_${role === 'A' || role === 'B' ? role : role.toUpperCase()}_USERNAME and SNARE_..._PASSWORD ` +
      'in your shell or your own .snare/local.env (at least 8 characters), or sign in once with snare signin. Nothing was checked.');
  }
  const signIn = (() => {
    try { const u = new URL(String(process.env.SNARE_SIGN_IN_URL ?? '/login'), origin); return u.origin === origin.origin ? u : null; } catch { return null; }
  })();
  if (!signIn) stop('SNARE LOCK: SNARE_SIGN_IN_URL must be on the same address as your app. Test accounts are never sent anywhere else.');
  await browser.clearCookies();
  try {
    await browser.goto(signIn.pathname + signIn.search);
  } catch {
    stop(`SNARE LOCK: could not open the sign-in page ${signIn.pathname} on ${origin.host}. Is your app running at that address? Nothing was checked.`);
  }
  const before = (await browser.cookies('/')).map((c: any) => `${c.name}=${c.value}`).join('; ');
  const name = browser.locator('input[type="email"], input[name*="mail" i], input[name*="user" i], input[name*="login" i], input[id*="user" i], input[id*="mail" i], input[type="text"]').first();
  const pass = browser.locator('input[type="password"]').first();
  try {
    await name.fill(user.username);
    await pass.fill(user.password);
    await pass.press('Enter');
  } catch {
    stop(`SNARE LOCK: could not fill the sign-in form at ${signIn.pathname} as ${who(role)}. This sign-in handles a plain form with a user name (or email) field and a password field. ` +
      'Sign in once with snare signin instead, or set SNARE_SIGN_IN_URL to the right page. Nothing was checked.');
  }
  for (let i = 0; i < 40; i++) { // up to 10 s: the page moves on, or (a page that signs in with a script) a new cookie arrives
    const now = new URL(await browser.url());
    if (now.pathname !== signIn.pathname) break;
    if (i >= 4 && (await browser.cookies('/')).map((c: any) => `${c.name}=${c.value}`).join('; ') !== before) break;
    await new Promise((r) => setTimeout(r, 250));
  }
  const cookies = await browser.cookies('/');
  if (!cookies.length) stop(`SNARE LOCK: signing in as ${who(role)} gave no session cookie, so nothing was checked. Are the test account's user name and password right for this copy of the app?`);
  return cookies.map((c: any) => `${c.name}=${c.value}`).join('; ');
}

const BODY = '{"email":"{username}","password":"{password}"}';

/** The sign-in body with the two values put in, each escaped for a JSON string, in one pass. Only {username} and {password} may stand in it. */
function signInBody(template: string, username: string, password: string): unknown {
  const values: Record<string, string> = { username, password };
  const fill = (u: string, p: string) => template.replace(/\{(\w+)\}/g, (all, name) => (name in values ? JSON.stringify(name === 'username' ? u : p).slice(1, -1) : all));
  for (const m of template.matchAll(/\{(\w+)\}/g)) {
    if (!(m[1] in values)) stop(`SNARE LOCK: SNARE_SIGN_IN_BODY may hold only {username} and {password} as placeholders, not {${m[1]}}. Nothing was sent.`);
  }
  try {
    JSON.parse(fill('a"b\\c', 'd\ne'));
    const body = JSON.parse(fill(username, password));
    if (body && typeof body === 'object' && !Array.isArray(body)) return body;
  } catch { /* said below */ }
  return stop('SNARE LOCK: SNARE_SIGN_IN_BODY must be a JSON object with {username} and {password} inside quoted text. Nothing was sent.');
}

function tokenAt(data: unknown, path: string): unknown {
  if (!/^\$(?:\.[A-Za-z_][\w-]{0,63}|\[\d{1,4}\]){1,8}$/.test(path)) stop('SNARE LOCK: SNARE_SIGN_IN_TOKEN must be a path into the answer like $.token or $.data.access_token. Nothing was sent.');
  let node: any = data;
  for (const m of path.slice(1).matchAll(/\.([A-Za-z_][\w-]*)|\[(\d+)\]/g)) {
    node = node == null ? undefined : m[1] !== undefined ? node[m[1]] : node[Number(m[2])];
  }
  return node;
}

/** Signs in through the app's JSON route (SNARE_SIGN_IN_API) with e2e's request fixture, on the app's own address only, no redirect followed.
 *  The cookies the answer sets, or the token at SNARE_SIGN_IN_TOKEN, stay in memory. Nothing is written anywhere. */
async function apiSignIn(ctx: Ctx, role: Role, origin: URL): Promise<Cred> {
  const label = role === 'A' || role === 'B' ? role : role.toUpperCase();
  const username = setting(`SNARE_${label}_USERNAME`);
  const password = setting(`SNARE_${label}_PASSWORD`);
  if (!username || !password) {
    stop(`SNARE LOCK: no test account for ${who(role)}. Set SNARE_${label}_USERNAME and SNARE_${label}_PASSWORD (at least 8 characters) in your shell or your own .snare/local.env, ` +
      'or sign in once with snare signin. Nothing was checked.');
  }
  let target: URL;
  try { target = new URL(String(setting('SNARE_SIGN_IN_API')), origin); } catch { return stop('SNARE LOCK: SNARE_SIGN_IN_API must be a path like /api/login. Nothing was sent.'); }
  if (target.origin !== origin.origin) stop('SNARE LOCK: SNARE_SIGN_IN_API must be on the same address as your app. Test accounts are never sent anywhere else, so nothing was sent.');
  const body = signInBody(setting('SNARE_SIGN_IN_BODY') || BODY, username, password);
  let r: any;
  try {
    r = await ctx.request.fetch(target.pathname + target.search, { method: 'POST', json: body, headers: { accept: 'application/json' }, redirect: 'manual' });
  } catch {
    return stop(`SNARE LOCK: could not reach the sign-in route ${target.pathname} on ${origin.host} (method: API sign-in). Is your app running at that address? Nothing was checked.`);
  }
  const status: number = r.status;
  if (status >= 300) {
    stop(`SNARE LOCK: signing in as ${who(role)} by API (POST ${target.pathname}) was answered ${status}, so nothing was checked. Check the test account, or set SNARE_SIGN_IN_BODY if the route expects other field names.`);
  }
  const tokenPath = setting('SNARE_SIGN_IN_TOKEN');
  if (tokenPath) {
    let token: unknown;
    try { token = tokenAt(JSON.parse(await r.text()), tokenPath); } catch (e: any) { if (String(e?.message).startsWith('SNARE LOCK')) throw e; token = undefined; }
    if (typeof token !== 'string' || !/^[\x21-\x7e]{8,8192}$/.test(token)) {
      stop(`SNARE LOCK: signing in as ${who(role)} by API (POST ${target.pathname}) was answered ${status}, but no token was found at the place SNARE_SIGN_IN_TOKEN names. Set SNARE_SIGN_IN_TOKEN to the path of the token in the answer. Nothing was checked.`);
    }
    if (jwtExpired(token)) stop(`SNARE LOCK: the token for ${who(role)} has already expired, so nothing was checked.`);
    const { header, prefix } = tokenHeader();
    return { cookie: '', headers: { [header]: prefix + token } };
  }
  const cookie = String(r.headers['set-cookie'] ?? '').split('\n').map((c) => c.split(';')[0].trim()).filter((c) => /^[^=\s]+=[^;\r\n]*$/.test(c)).join('; ');
  if (!cookie) {
    stop(`SNARE LOCK: signing in as ${who(role)} by API (POST ${target.pathname}) was answered ${status}, but the answer set no session cookie. ` +
      'If your app answers with a token, set SNARE_SIGN_IN_TOKEN to its path in the answer, like $.token. Nothing was checked.');
  }
  return { cookie, headers: {} };
}

/** Everyone the lock needs, signed in once for this process. Never writes a cookie anywhere. */
async function signInAll(ctx: Ctx, roles: Role[]): Promise<Who> {
  const origin = appOrigin(ctx);
  const out: Who = { signed_out: null };
  const prefer = ['yes', 'on', 'true', '1'].includes(String(process.env.SNARE_PREFER_SESSION ?? '').toLowerCase());
  for (const role of new Set(roles)) {
    if (role === 'signed_out') continue;
    if (!sessions.has(role)) {
      const hasPassword = (() => { try { credentials.user(role); return true; } catch { return false; } })();
      const saved = !hasPassword || prefer ? sessionFile(role, origin) : null; // a password wins unless you prefer the session
      if (saved) {
        const cred: Cred = { cookie: saved.cookie, headers: saved.headers };
        const probe = await send(ctx, { [role]: cred }, role, 'GET', saved.landing); // is it still signed in? asked now, with no redirect followed
        if (probe.status === 0) stop(`SNARE LOCK: could not reach ${origin.host} to check the saved session for ${who(role)}. Is your app running at that address? Nothing was checked.`);
        if (asksForSignIn(origin, probe)) stop(dead(role));
        fromFile.add(role);
        sessions.set(role, cred);
      } else if (setting('SNARE_SIGN_IN_API')) { // a JSON sign-in route wins over the form
        sessions.set(role, await apiSignIn(ctx, role, origin));
      } else {
        sessions.set(role, { cookie: await browserSignIn(ctx, role, origin), headers: {} });
      }
    }
    out[role] = sessions.get(role) as Cred;
  }
  return out;
}

// -- one request ---------------------------------------------------------------------------------------------------------------

async function send(ctx: Ctx, people: Who, role: Role, method: string, path: string, json?: unknown): Promise<Answer> {
  checkPath(path);
  const headers: Record<string, string> = {};
  const cred = people[role];
  if (cred) {
    if (cred.cookie) headers.cookie = cred.cookie;
    Object.assign(headers, cred.headers);
  }
  let answer: Answer;
  try {
    const r = await ctx.request.fetch(path, { method, headers, redirect: 'manual', ...(json === undefined ? {} : { json }) });
    const text = await r.text();
    answer = { status: r.status, text, headers: r.headers, json: () => JSON.parse(text) };
  } catch {
    answer = { status: 0, text: '', headers: {}, json: () => null };
  }
  // a role signed in by a saved session that the app now turns away: the session died, so nothing this run says is a pass
  if (fromFile.has(role) && asksForSignIn(appOrigin(ctx), answer)) stop(dead(role));
  return answer;
}

/** Why this answer says nothing about the attack (so it can never count as blocked), or null. */
function unreal(role: Role, a: Answer): string | null {
  const s = a.status;
  const signedIn = role !== 'signed_out';
  if (s === 0) return `${who(role)} got no answer: is your app running?`;
  if (s === 408 || s === 429) return `${who(role)} was answered ${s} (rate limited or timed out), so it was not really tried`;
  if (s >= 500) return `${who(role)} was answered ${s}, a server error, which is not a refusal`;
  if (signedIn && s === 401) return `${who(role)} was answered 401: its session was not accepted, which is not a refusal of the attack`;
  if (signedIn && s >= 300 && s < 400 && SIGN_IN.test(a.headers.location ?? '')) return `${who(role)} was sent to the sign-in page, so its session was not accepted`;
  if (signedIn && s >= 200 && s < 300 && /html/i.test(a.headers['content-type'] ?? '') && /type=["']?password/i.test(a.text)) return `${who(role)} was shown the sign-in form, so its session was not accepted`;
  return null;
}

// -- values and records (the same rules as Snare's saved exploits) ---------------------------------------------------------------

function leaves(node: unknown, out: unknown[], depth = 0) {
  if (depth > 12) return;
  if (Array.isArray(node)) node.forEach((v) => leaves(v, out, depth + 1));
  else if (node && typeof node === 'object') Object.values(node).forEach((v) => leaves(v, out, depth + 1));
  else out.push(node);
}

/** What in this answer can show whose it is: emails, numbers of 4 or more digits, text of 6 or more characters. */
function interesting(body: string): Set<string> {
  const vals = new Set<string>(body.match(EMAIL) ?? []);
  let data: unknown;
  try { data = JSON.parse(body); } catch { return vals; }
  const all: unknown[] = [];
  leaves(data, all);
  for (const v of all) {
    if (typeof v === 'number' && String(Math.trunc(v)).length >= 4) vals.add(String(Math.trunc(v)));
    else if (typeof v === 'string' && v.length >= 6) vals.add(v);
  }
  return vals;
}

function jsonIds(page: string, text: string, word: string): string[] {
  let data: any;
  try { data = JSON.parse(text); } catch { return []; }
  const named = page.split('?')[0].replace(/\/$/, '').split('/').pop() === word;
  const lists: unknown[] = named ? [data] : [];
  if (data && typeof data === 'object' && !Array.isArray(data)) for (const k of named ? [word, 'data', 'items', 'results'] : [word]) lists.push(data[k]);
  const out: string[] = [];
  for (const rows of lists) if (Array.isArray(rows)) for (const item of rows) if (item && (typeof item.id === 'number' || typeof item.id === 'string')) out.push(String(item.id));
  return out.filter(isId);
}

function linkIds(text: string, word: string, link: string | undefined, name: string): string[] {
  const found: string[] = [];
  const re = link ? new RegExp('^' + link.split('?')[0].replace(/[.*+?^${}()|[\]\\]/g, '\\$&').replace('\\{' + name + '\\}', '([A-Za-z0-9_-]{1,64})') + '$') : null;
  for (const m of text.matchAll(/href\s*=\s*["']([^"']+)["']/gi)) {
    let u: URL;
    try { u = new URL(m[1].trim(), 'http://x.invalid/'); } catch { continue; }
    if (u.host !== 'x.invalid' && !m[1].startsWith('/')) continue;
    const parts = u.pathname.split('/');
    const ids: string[] = [];
    if (!u.search) for (let i = 1; i < parts.length; i++) if (parts[i - 1] === word) ids.push(decodeURIComponent(parts[i]));
    const hit = re && !u.search ? u.pathname.match(re) : null;
    if (hit) ids.push(hit[1]);
    for (const id of ids) if (isId(id) && !found.includes(id)) found.push(id);
  }
  return found;
}

type Record_ = { name: string; word: string; list: string; link?: string; json?: string };

/** An id of account A's own record, read now from A's own list page: listed for A, and not for anyone who is meant to be kept out. */
async function ownedRecord(ctx: Ctx, people: Who, r: Record_, others: Role[]): Promise<string> {
  const mine = await send(ctx, people, 'A', 'GET', r.list);
  if (mine.status < 200 || mine.status >= 300) stop(`CONTROL FAILED: ${who('A')} could not open its own list ${r.list} (${mine.status || 'no answer'}), so Snare cannot find a record of A's. If you just fixed this, the fix may also block the owner.`);
  let ids = r.json ? (() => {
    let node: any;
    try { node = JSON.parse(mine.text); } catch { return []; }
    for (const part of r.json.split('.')) node = Array.isArray(node) ? node[Number(part)] : node?.[part];
    return typeof node === 'string' || typeof node === 'number' ? [String(node)] : [];
  })() : linkIds(mine.text, r.word, r.link, r.name);
  const listed = new Set([...jsonIds(r.list, mine.text, r.word), ...linkIds(mine.text, r.word, undefined, r.name)]);
  if (r.json) ids = ids.filter((x) => listed.has(x));
  const shared = new Set<string>();
  for (const who_ of others) {
    const seen = await send(ctx, people, who_, 'GET', r.list);
    const why = unreal(who_, seen);
    if (why) stop(`NOT CHECKED: what ${who(who_)} is shown on ${r.list} is not known (${why}), so Snare cannot show the record is A's.`);
    if (seen.status >= 200 && seen.status < 300) {
      for (const x of [...jsonIds(r.list, seen.text, r.word), ...linkIds(seen.text, r.word, r.link, r.name)]) shared.add(x);
    }
  }
  const own = ids.filter((x) => !shared.has(x));
  if (!own.length) stop(`NOT CHECKED: no record of account A can be used: ${r.list} must list one for A alone (not for ${others.map(who).join(' or ')}), so Snare cannot show a record is A's.`);
  return own[0];
}

// -- the two kinds of lock -------------------------------------------------------------------------------------------------------

export type ReadLock = {
  owner: Role;
  record: Record_;
  controls: { as: Role; path: string }[];
  attacks: { as: Role; path: string }[];
  min: number;
};

async function read(ctx: Ctx, spec: ReadLock) {
  const roles = [spec.owner, ...spec.controls.map((c) => c.as), ...spec.attacks.map((a) => a.as), 'B' as Role];
  const people = await signInAll(ctx, roles);
  const others = [...new Set(['B' as Role, 'signed_out' as Role, ...spec.attacks.map((a) => a.as)])].filter((r) => r !== spec.owner);
  const id = await ownedRecord(ctx, people, spec.record, others);
  const fill = (p: string) => p.split('{' + spec.record.name + '}').join(encodeURIComponent(id));
  const control = async (when: string) => {
    let owned = new Set<string>();
    for (const c of spec.controls) {
      const path = fill(c.path);
      const a = await send(ctx, people, c.as, 'GET', path);
      if (a.status === 0) stop(`CONTROL FAILED ${when}: ${who(c.as)} got no answer from GET ${path}. Is your app running?`);
      if (a.status < 200 || a.status >= 300) {
        stop(`CONTROL FAILED ${when}: ${who(c.as)} could not open GET ${path} (${a.status}), so the app is down or locked down and this lock proves nothing. If you just fixed this route, the fix may also block the owner.`);
      }
      if (c.as === spec.owner && c.path === spec.controls[0].path) owned = interesting(a.text);
    }
    owned.delete(id);
    return owned;
  };
  const owned = await control('before the attack');
  if (owned.size < spec.min) {
    stop(`NOT CHECKED: ${who(spec.owner)}'s answer holds ${owned.size} value(s) Snare can look for and this lock needs ${spec.min} (an email, a number of 4 or more digits, or text of 6 or more characters), so a leak could not be seen.`);
  }
  const base = new Map<string, Set<string>>();
  for (const atk of spec.attacks) {
    if (!base.has(atk.as)) {
      const page = await send(ctx, people, atk.as, 'GET', '/'); // what this identity is shown anyway is shared text, not the owner's secret
      base.set(atk.as, page.status >= 200 && page.status < 300 ? interesting(page.text) : new Set());
    }
    const wanted = [...owned].filter((v) => !base.get(atk.as)!.has(v));
    if (wanted.length < spec.min) stop(`NOT CHECKED: ${who(atk.as)} is shown most of account A's values anyway, so a leak could not be told apart.`);
    const path = fill(atk.path);
    const a = await send(ctx, people, atk.as, 'GET', path);
    const leaked = a.status >= 200 && a.status < 300 ? wanted.filter((v) => a.text.includes(v)) : [];
    if (leaked.length >= spec.min) {
      stop(`BLOCK FAILED: ${who(atk.as)} received ${leaked.length} of account A's values from GET ${path} (${a.status}). This is the flaw this lock was made for, and it is back (or was never fixed). Make the route check that the record belongs to the signed-in account.`);
    }
    if (leaked.length) stop(`NOT CHECKED: ${who(atk.as)} received ${leaked.length} of account A's values, fewer than the ${spec.min} this lock needs, so it is neither blocked nor leaking.`);
    const why = unreal(atk.as, a);
    if (why) stop(`NOT CHECKED: the attack request as ${why}.`);
  }
  await control('after the attack'); // a ban or a crash during the run must not read as a fix
}

export type WriteLock = {
  weaker: Role;
  authorised: Role;
  write: { method: 'POST' | 'PUT' | 'PATCH'; path: string; json: unknown };
  readBack: { path: string };
};

const stamp = () => `snare-marker-${randomBytes(4).toString('hex')}`; // fresh every run
const put = (node: any, marker: string): any => (typeof node === 'string' ? node.split('{marker}').join(marker) : Array.isArray(node) ? node.map((v) => put(v, marker)) : node && typeof node === 'object' ? Object.fromEntries(Object.entries(node).map(([k, v]) => [k, put(v, marker)])) : node);

async function write(ctx: Ctx, spec: WriteLock) {
  if (!['yes', 'on', 'true', '1'].includes(String(process.env.SNARE_REQUEST_WRITES ?? '').toLowerCase())) {
    stop('NOT CHECKED: this lock writes one marked record to your test copy of the app, so it runs only when you turn writes on yourself: set SNARE_REQUEST_WRITES=yes in your shell or your own .snare/local.env. Nothing was sent.');
  }
  const { weaker, authorised: good, write: w, readBack } = spec;
  if (!loopback(appOrigin(ctx).hostname)) {
    const why = remoteProblem(appOrigin(ctx), true);
    if (why) stop(`NOT CHECKED: a write to a remote staging copy needs writes = true in the consent file as well as SNARE_REQUEST_WRITES=yes: ${why}`);
  }
  const people = await signInAll(ctx, [weaker, good]);
  const [m1, m2] = [stamp(), stamp()];
  const keyed = readBack.path.includes('{marker}');
  const look = async (marker: string) => send(ctx, people, good, 'GET', readBack.path.split('{marker}').join(marker));
  const readable = (a: Answer) => (a.status >= 200 && a.status < 300) || (keyed && a.status === 404);
  const before = await look(m1);
  const badBase = unreal(good, before);
  if (badBase || !readable(before)) stop(`CONTROL FAILED: the read before the write (as ${who(good)}, GET ${readBack.path}) ${badBase ?? `was answered ${before.status}`}, so there is no baseline to compare with.`);
  if (before.text.includes(m1) || before.text.includes(m2)) stop(`NOT CHECKED: GET ${readBack.path} repeats what it is asked, so Snare could not tell its own write from an echo.`);
  const at = (m: string) => w.path.split('{marker}').join(m);
  const first = await send(ctx, people, weaker, w.method, at(m1), put(w.json, m1));
  const after = await look(m1);
  const badAfter = unreal(good, after);
  if (badAfter || !readable(after)) stop(`NOT CHECKED: the write as ${who(weaker)} was answered ${first.status}, but the read back (as ${who(good)}, GET ${readBack.path}) ${badAfter ?? `was answered ${after.status}`}, so Snare cannot say if it took effect.`);
  if (after.text.includes(m1)) {
    stop(`BLOCK FAILED: as ${who(weaker)}, ${w.method} ${w.path} was answered ${first.status} and its marked record is now visible to ${who(good)} at ${readBack.path}. This is the flaw this lock was made for, and it is back (or was never fixed). Guard the route so only ${who(good)} can write.`);
  }
  const refused = first.status === 401 || first.status === 403 || first.status === 404 || (first.status >= 300 && first.status < 400 && SIGN_IN.test(first.headers.location ?? ''));
  if (!refused) {
    stop(`NOT CHECKED: the write as ${who(weaker)} was answered ${first.status}, which does not say it was refused for lack of permission (a bad request, a silent drop and a redirect elsewhere look the same). 401, 403 and 404 count as refused here. A lock does not call that blocked.`);
  }
  // The control: the authorised role can still do it, and the read back can see such a write at all.
  const control = await send(ctx, people, good, w.method, at(m2), put(w.json, m2));
  if (control.status < 200 || control.status >= 300) {
    stop(`CONTROL FAILED: ${who(good)} could not ${w.method} ${w.path} (${control.status || 'no answer'}), so the app is down or locked down and this lock proves nothing. If you just fixed this route, the fix may also block the person who is meant to write.`);
  }
  const seen = await look(m2);
  if (unreal(good, seen) || !seen.text.includes(m2)) {
    stop(`CONTROL FAILED: ${who(good)}'s own write (${control.status}) does not show up in the read back at ${readBack.path}, so this lock could not have seen ${who(weaker)}'s write either.`);
  }
}

export type RaceLock = {
  as: Role;
  method: 'POST' | 'PUT' | 'PATCH';
  path: string;
  json?: unknown;
  concurrency: number;
  maxSuccess: number;
  readBack?: { as: Role; path: string; jsonPath: string; maxIncrease: number } | null;
};

/** The number at a path like $.credits or $.a.b[0] in a JSON answer, or null. */
function numberAt(text: string, jsonPath: string): number | null {
  let node: any;
  try { node = JSON.parse(text); } catch { return null; }
  for (const m of jsonPath.matchAll(/\.([A-Za-z_][A-Za-z0-9_-]*)|\[(\d+)\]/g)) node = node == null ? undefined : m[1] !== undefined ? node[m[1]] : node[Number(m[2])];
  return typeof node === 'number' && Number.isFinite(node) ? node : null;
}

async function race(ctx: Ctx, spec: RaceLock) {
  if (!['yes', 'on', 'true', '1'].includes(String(process.env.SNARE_REQUEST_WRITES ?? '').toLowerCase())) {
    stop('NOT CHECKED: this lock sends a burst of writes to your test copy of the app, so it runs only when you turn writes on yourself: set SNARE_REQUEST_WRITES=yes in your shell or your own .snare/local.env. Nothing was sent.');
  }
  if (!Number.isInteger(spec.concurrency) || spec.concurrency < 2 || spec.concurrency > 20) stop('SNARE LOCK: a race sends between 2 and 20 requests at once. Nothing was sent.');
  const rb = spec.readBack ?? null;
  const people = await signInAll(ctx, rb ? [spec.as, rb.as] : [spec.as]);
  const look = async (when: string): Promise<number> => {
    const a = await send(ctx, people, rb!.as, 'GET', rb!.path);
    const bad = unreal(rb!.as, a);
    if (bad) stop(`NOT CHECKED: the read ${when} the burst (GET ${rb!.path}) ${bad}, so the state could not be compared.`);
    const value = a.status >= 200 && a.status < 300 ? numberAt(a.text, rb!.jsonPath) : null;
    if (value === null) stop(`NOT CHECKED: the read ${when} the burst (GET ${rb!.path}) answered ${a.status} with no number at ${rb!.jsonPath}, so the state could not be compared.`);
    return value;
  };
  const before = rb ? await look('before') : null;
  const answers = await Promise.all(Array.from({ length: spec.concurrency }, () => send(ctx, people, spec.as, spec.method, checkPath(spec.path), spec.json)));
  const success = answers.filter((a) => a.status >= 200 && a.status < 300 && unreal(spec.as, a) === null).length;
  const unusable = answers.map((a) => unreal(spec.as, a)).filter((w): w is string => w !== null);
  const after = rb ? await look('after') : null;
  const moved = rb && before !== null && after !== null ? after - before : null;
  if (success > spec.maxSuccess && (!rb || (moved !== null && moved > rb.maxIncrease))) {
    stop(`BLOCK FAILED: ${success} of ${spec.concurrency} identical ${spec.method} ${spec.path} requests as ${who(spec.as)} succeeded and the rule allows ${spec.maxSuccess}` +
      `${rb ? `; ${rb.jsonPath} went from ${before} to ${after}, past the ${rb.maxIncrease} the rule allows` : ''}. This is the flaw this lock was made for, and it is back (or was never fixed). ` +
      'Make the check and the change one step the database enforces, so two requests at the same instant cannot both pass.');
  }
  if (unusable.length) {
    stop(`NOT CHECKED: ${unusable.length} of ${spec.concurrency} answers were not usable (${[...new Set(unusable)].join('; ')}), so the lock cannot say whether the rule held. A lock does not call that blocked.`);
  }
  // The control: a normal request still succeeds, so a locked-down or broken app cannot pass. (A single request sent first would use up a once-only code and
  // hide the race, so the control is that at least one request of the burst got through.)
  if (success === 0 && spec.maxSuccess > 0) {
    stop(`CONTROL FAILED: no request of the burst succeeded (${[...new Set(answers.map((a) => a.status))].join(', ')}), so the feature is down, locked down, or its test data is used up (reset it) and this lock proves nothing. ` +
      'If you just fixed the route, the fix may also block the person who is meant to use it.');
  }
}

export const lock = { read, write, race };
