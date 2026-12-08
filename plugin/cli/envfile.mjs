// .snare/local.env: KEY=value lines that snare attack reads. snare init writes it only after you confirm the changes, with
// mode 600, never through a link and never when git tracks it. It holds the provider name, model id, endpoint and test
// accounts, and an API key only if you typed one. It never holds a login: e2e keeps those in its own store.
import { spawnSync as nodeSpawnSync } from "node:child_process";
import { chmodSync, lstatSync, readFileSync, renameSync, rmSync, writeFileSync } from "node:fs";
import path from "node:path";

export const ENV_FILE = ".snare/local.env";
export const MIN_PASSWORD = 8;
const LINE = /^\s*(?:export\s+)?([A-Z][A-Z0-9_]*)\s*=\s*(.*)$/;
const PLAIN = /^[A-Za-z0-9_@.:/+=,-]*$/;
const HEADER = "# Snare settings for snare attack. .snare/.gitignore keeps this file out of git. Never commit it.\n";

function kind(p) {
  try {
    const s = lstatSync(p);
    return s.isSymbolicLink() ? "link" : s.isDirectory() ? "folder" : s.isFile() ? "file" : "other";
  } catch {
    return "nothing";
  }
}

/** A value as the Python reader (local_settings._unquote) reads it back, or null when it cannot be written safely. */
export function quote(value) {
  const v = String(value);
  if (/[\r\n\0]/.test(v)) return null;
  if (PLAIN.test(v)) return v;
  if (!v.includes("'")) return `'${v}'`;
  if (!v.includes('"')) return `"${v}"`;
  return null;
}

function unquote(v) {
  if (v[0] === "'" || v[0] === '"') {
    const end = v.indexOf(v[0], 1);
    if (end > 0) return v.slice(1, end);
  }
  return v.split(/\s+#/)[0].trimEnd();
}

export function readEnvValues(repo) {
  const file = path.join(repo, ENV_FILE);
  if (kind(file) !== "file") return {};
  const out = {};
  for (const raw of readFileSync(file, "utf8").split(/\r?\n/)) {
    if (raw.trim().startsWith("#")) continue;
    const m = LINE.exec(raw);
    if (m) out[m[1]] = unquote(m[2].trim());
  }
  return out;
}

export function mergeEnv(text, updates) {
  const left = new Map(Object.entries(updates));
  const lines = [];
  for (const raw of text.split(/\r?\n/)) {
    const m = raw.trim().startsWith("#") ? null : LINE.exec(raw);
    if (m && Object.hasOwn(updates, m[1])) {
      if (left.has(m[1])) {
        lines.push(`${m[1]}=${quote(updates[m[1]])}`);
        left.delete(m[1]);
      }
      continue; // a later line for the same key would win in the reader, so it goes
    }
    lines.push(raw);
  }
  while (lines.length > 0 && lines[lines.length - 1] === "") lines.pop();
  for (const [k, v] of left) lines.push(`${k}=${quote(v)}`);
  return `${lines.join("\n")}\n`;
}

export function envFileProblem(repo, spawnSync = nodeSpawnSync) {
  const root = kind(path.join(repo, ".snare"));
  if (root !== "folder" && root !== "nothing") return ".snare is not a plain folder, so Snare will not write your settings there. Move it away and run snare init again.";
  const file = kind(path.join(repo, ENV_FILE));
  if (file !== "file" && file !== "nothing") return `${ENV_FILE} is not a plain file, so Snare will not write to it. Move it away and run snare init again.`;
  const git = spawnSync("git", ["-c", "core.fsmonitor=false", "-C", repo, "ls-files", "--error-unmatch", "--", ENV_FILE], { stdio: "ignore", timeout: 10000 });
  if (git?.status === 0) {
    return `${ENV_FILE} is tracked by git, so a password saved there would reach the history. Run git rm --cached ${ENV_FILE}, change the passwords stored there, and run snare init again.`;
  }
  return null;
}

/** Adds comment lines (a suggestion the person turns on by removing the #) to .snare/local.env, once. They are never read as settings.
 *  Null when written or already there, else the problem. The same safety as writeEnvValues: mode 600, never through a link. */
export function addEnvComments(repo, lines) {
  const file = path.join(repo, ENV_FILE);
  const before = kind(file) === "file" ? readFileSync(file, "utf8") : HEADER;
  const present = new Set(before.split(/\r?\n/).map((l) => l.trim()));
  const add = lines.filter((l) => /^# [A-Z][A-Z0-9_]*=|^# /.test(l) && !/[\r\n\0]/.test(l) && !present.has(l));
  if (add.length === 0) return null;
  const temp = `${file}.${process.pid}.tmp`;
  try {
    writeFileSync(temp, `${before.replace(/\n*$/, "\n")}${add.join("\n")}\n`, { mode: 0o600, flag: "wx" });
    chmodSync(temp, 0o600);
    renameSync(temp, file);
    chmodSync(file, 0o600);
  } catch (e) {
    rmSync(temp, { force: true });
    return `Snare could not write ${ENV_FILE} (${e?.code ?? "unknown error"}).`;
  }
  return null;
}

/** The comment lines that suggest the JSON sign-in settings for a POST route a project defines whose path says login, signin, sign-in, session,
 *  auth or token: [] when none, or when the person already set SNARE_SIGN_IN_API (in the file or the shell). Never enabled: always comments. */
export function signInSuggestion(routes, saved = {}, env = {}) {
  if (saved.SNARE_SIGN_IN_API || env.SNARE_SIGN_IN_API) return [];
  const hit = (routes ?? []).find((r) => r.method === "POST" && /login|signin|sign-in|session|auth|token/i.test(r.path) && !/:|logout|signout|sign-out/i.test(r.path));
  if (!hit) return [];
  const lines = [`# Your app seems to sign in through POST ${hit.path} (${hit.file}). To let Snare sign in the test accounts that way, remove the # on the next line.`,
    `# SNARE_SIGN_IN_API=${hit.path}`];
  const user = (hit.fields ?? []).find((f) => /^(email|e-mail|username|user|user_name|login|identifier)$/i.test(f));
  if (user && user !== "email") lines.push(`# SNARE_SIGN_IN_BODY='{"${user}":"{username}","password":"{password}"}'`);
  lines.push("# If the answer holds a token your app sends back as a Bearer header, also set SNARE_SIGN_IN_TOKEN=$.token (the path of the token in the answer).");
  return lines;
}

/** Merges the updates into .snare/local.env atomically with mode 600. Null when written, else the problem (never a value). */
export function writeEnvValues(repo, updates) {
  for (const [key, value] of Object.entries(updates)) {
    if (quote(value) === null) return `The value for ${key} cannot be saved in ${ENV_FILE} (it holds a line break, or both kinds of quote). Set it in your shell instead.`;
  }
  const file = path.join(repo, ENV_FILE);
  const before = kind(file) === "file" ? readFileSync(file, "utf8") : HEADER;
  const temp = `${file}.${process.pid}.tmp`;
  try {
    writeFileSync(temp, mergeEnv(before, updates), { mode: 0o600, flag: "wx" });
    chmodSync(temp, 0o600);
    renameSync(temp, file);
    chmodSync(file, 0o600);
  } catch (e) {
    rmSync(temp, { force: true });
    return `Snare could not write ${ENV_FILE} (${e?.code ?? "unknown error"}).`;
  }
  return null;
}
