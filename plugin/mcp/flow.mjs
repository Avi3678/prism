/**
 * The two local tools of the "run Snare after a change" playbook (early): snare_map_change (read-only: what a change touched, from git) and
 * snare_suspect (the agent's suspected flaws, kept in .snare/suspects.json). Local only, no network, no model. It never reads a .env file and
 * never prints a secret value. A suspect is the agent's say-so: Snare's verdict reads the file and treats an unresolved one as NOT CHECKED
 * (scanner/src/snare_scanner/suspects.py), so a run with one is INCOMPLETE and never CLEAR.
 */
import { execFileSync } from "node:child_process";
import { createHash, randomBytes } from "node:crypto";
import { lstatSync, mkdirSync, readdirSync, readFileSync, renameSync, writeFileSync } from "node:fs";
import path from "node:path";
import { routesIn as baseRoutesIn } from "./routes.mjs";

export const FLOW_LIMITS = { files: 300, fileBytes: 200_000, routes: 100, listed: 60, attackFiles: 50, attackBytes: 2000, suspects: 100,
  reason: 300, who: 80, route: 200, file: 200, resolution: 200, store: 1_000_000 };
export const SUSPECT_LABEL = "suspected by the agent, not proven";
export const SUSPECTS_FILE = path.join(".snare", "suspects.json");
export const SUSPECTS_SCHEMA = "snare-suspects-1";

const REF = /^[A-Za-z0-9_][A-Za-z0-9._/@^~{}-]{0,99}$/;
const METHODS = ["GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS"];
const SUSPECT_ID = /^s-[0-9a-f]{7}$/;
const text = (t, isError = false) => ({ content: [{ type: "text", text: t }], isError });

// Secret-looking text, masked wherever the tools write or print it: API keys, tokens, key=value pairs, long random strings.
const SECRETS = [
  /\b(?:sk|pk|rk)[-_](?:live|test|proj|ant)?[-_]?[A-Za-z0-9_-]{16,}/g,
  /\b(?:AKIA|ASIA)[A-Z0-9]{16}\b/g,
  /\bgh[pousr]_[A-Za-z0-9]{20,}/g,
  /\bxox[abprs]-[A-Za-z0-9-]{10,}/g,
  /\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}/g,
  /\b(?:Bearer|Basic)\s+[A-Za-z0-9._~+/=-]{12,}/gi,
  /\b((?:[A-Za-z0-9_]*(?:secret|token|password|passwd|pwd|api[_-]?key|apikey|credential|private[_-]?key)[A-Za-z0-9_]*)\s*[:=]\s*)["']?[^\s"',;]{4,}/gi,
  /\b[A-Fa-f0-9]{40,}\b/g,
];
export function maskSecrets(s) {
  let out = String(s ?? "");
  for (const re of SECRETS) out = out.replace(re, (m, key) => (typeof key === "string" && key ? `${key}****` : "****"));
  return out;
}

const CONTROL = /[\u0000-\u001f\u007f]/;
const clean = (v) => String(v).replace(/\s+/g, " ").trim();
const sensitive = (rel) => /(^|\/)\.env(\.|$)/i.test(rel) || /(^|\/)\.snare\//.test(rel) || /\.(pem|key|p12|pfx|keystore)$/i.test(rel) || /(^|\/)id_(rsa|ed25519|ecdsa)/.test(rel);

function git(top, args) {
  return execFileSync("git", ["-c", "core.fsmonitor=false", ...args], { cwd: top, encoding: "utf8", maxBuffer: 20_000_000, timeout: 20_000, stdio: ["ignore", "pipe", "ignore"] });
}
const tryGit = (top, args) => {
  try {
    return git(top, args);
  } catch {
    return null;
  }
};

function readSmall(top, rel, limit = FLOW_LIMITS.fileBytes) {
  if (sensitive(rel) || rel.includes("..") || path.isAbsolute(rel)) return null;
  const p = path.join(top, rel);
  try {
    const st = lstatSync(p);
    if (!st.isFile() || st.size > limit) return null;
    const buf = readFileSync(p);
    return buf.includes(0) ? null : buf.toString("utf8");
  } catch {
    return null;
  }
}

// ---- snare_map_change ----

const CODE = /\.(?:[mc]?[jt]sx?|py|rb|go|php|java|kt|cs|rs|ex|exs|vue|svelte)$/;
const AUTH = /(?:^|[/_.-])(auth|authn|authz|login|logout|signin|signup|sign-in|sign-up|session|sessions|jwt|oauth|csrf|cors|password|passwd|token|tokens|credential|credentials)(?:[/_.-]|$)/i;
const PERMISSION = /(?:^|[/_.-])(permission|permissions|role|roles|acl|rbac|policy|policies|guard|guards|ability|abilities|tenant|ownership|owner)(?:[/_.-]|$)/i;
const MIDDLEWARE = /(?:^|[/_.-])(middleware|middlewares|interceptor|interceptors|dependencies)(?:[/_.-]|$)/i;
const DATABASE = /(?:^|\/)(migrations?|prisma|drizzle|supabase|db|database|models?|entities|schemas?|seeds?)(?:\/|\.)|\.sql$|schema\.(?:prisma|ts|py)$/i;
const DB_CONTENT = /\b(?:create\s+policy|enable\s+row\s+level\s+security|disable\s+row\s+level\s+security|grant\s+|revoke\s+|alter\s+table|drop\s+table|drop\s+column)\b/i;

/** Routes and handlers recognised in one file's text (the one implementation, routes.mjs, also used by the route matrix). */
export function routesIn(rel, src) {
  return baseRoutesIn(rel, src).map(({ idx, recv, fields, ...r }) => ({ ...r, route: maskSecrets(r.route).slice(0, FLOW_LIMITS.route) }));
}

const packageDelta = (before, after) => {
  const out = { added: [], changed: [], removed: [] };
  for (const [name, v] of Object.entries(after)) {
    if (!(name in before)) out.added.push(`${name}@${v}`);
    else if (before[name] !== v) out.changed.push(`${name}: ${before[name]} -> ${v}`);
  }
  for (const name of Object.keys(before)) if (!(name in after)) out.removed.push(name);
  return out;
};

function jsonDeps(src) {
  try {
    const j = JSON.parse(src);
    return { ...(j.dependencies ?? {}), ...(j.devDependencies ?? {}), ...(j.optionalDependencies ?? {}) };
  } catch {
    return null;
  }
}
function requirements(src) {
  const out = {};
  for (const line of src.split("\n")) {
    const m = /^\s*([A-Za-z0-9][A-Za-z0-9._-]*)\s*(?:\[[^\]]*\])?\s*((?:==|>=|<=|~=|!=|<|>)[^\s#;]*)?/.exec(line);
    if (m && !line.trim().startsWith("#") && !line.trim().startsWith("-")) out[m[1].toLowerCase()] = m[2] ?? "*";
  }
  return out;
}

function attackCandidates(top, changedRoutes) {
  const dir = path.join(top, "attacks");
  let names = [];
  try {
    names = readdirSync(dir).filter((n) => /^[a-z0-9][a-z0-9-]*\.md$/.test(n) && n !== "README.md").sort().slice(0, FLOW_LIMITS.attackFiles);
  } catch {
    return { items: [], note: "No attacks/ folder, so there are no saved attack sentences to offer as paths." };
  }
  const words = new Set(changedRoutes.flatMap((r) => r.toLowerCase().split(/[^a-z]+/).filter((w) => w.length >= 4 && !["api", "route", "page"].includes(w)).map((w) => w.replace(/s$/, ""))));
  const items = [];
  for (const n of names) {
    const src = readSmall(top, `attacks/${n}`, FLOW_LIMITS.attackBytes);
    if (src === null) continue;
    let body = src.replace(/\r/g, "");
    if (body.startsWith("---\n")) body = body.slice(body.indexOf("\n---", 3) + 4);
    const lines = body.split("\n").map((l) => l.trim()).filter((l) => l && !l.startsWith("#"));
    const kind = (/^kind:\s*(access|abuse|works)\s*$/m.exec(src) ?? [])[1] ?? "access";
    const sentence = lines.filter((l) => !/^(kind|users|attackers|tags):/.test(l)).join(" ").slice(0, 200);
    const touched = [...words].some((w) => sentence.toLowerCase().includes(w));
    items.push({ source: `attacks/${n}`, kind: kind === "works" ? "journey" : kind, sentence: maskSecrets(sentence), maybe_touched: touched });
  }
  return { items, note: items.length ? "maybe_touched is only a word match between the sentence and the changed routes; decide for yourself which paths the change really touches." : "attacks/ holds no attack files." };
}

function savedExploits(top) {
  try {
    return readdirSync(path.join(top, "exploits")).filter((n) => /^[a-z0-9][a-z0-9-]*\.json$/.test(n)).sort().slice(0, FLOW_LIMITS.listed);
  } catch {
    return [];
  }
}

/** Read-only. What this change touched, from git, with plain notes about what could not be recognised. */
export function mapChange(top, args = {}) {
  if (args.base !== undefined && !(typeof args.base === "string" && REF.test(args.base) && !args.base.includes(".."))) {
    return text("base must be a branch, tag or commit, like main or origin/main.", true);
  }
  const notes = [];
  if (tryGit(top, ["rev-parse", "--git-dir"]) === null) return text("This folder is not a git repository, so there is no change to map. Run it inside the project's repository.", true);
  let base = null, how = "";
  const candidates = args.base ? [args.base] : ["origin/HEAD", "origin/main", "origin/master", "main", "master"];
  for (const c of candidates) {
    const mb = tryGit(top, ["merge-base", "HEAD", c])?.trim();
    if (mb) { base = mb; how = `merge base with ${c}`; break; }
  }
  if (!base) {
    if (args.base) return text(`Snare could not find ${args.base} in this repository. Check the name with git branch -a.`, true);
    base = tryGit(top, ["rev-parse", "HEAD"])?.trim() ?? null;
    how = "HEAD (no main branch found)";
    notes.push("No main branch or origin was found, so only changes not yet committed are listed. Pass base (a branch, tag or commit) to compare with a branch.");
  }
  let status = [];
  if (base) status = (tryGit(top, ["diff", "--name-status", "-M", base]) ?? "").split("\n").filter(Boolean).map((l) => l.split("\t"));
  else {
    notes.push("This repository has no commits yet, so every file is new.");
  }
  const untracked = (tryGit(top, ["ls-files", "--others", "--exclude-standard"]) ?? "").split("\n").filter(Boolean);
  const entries = new Map();
  for (const parts of status) entries.set(parts[parts.length - 1], parts[0][0]);
  for (const u of untracked) if (!entries.has(u)) entries.set(u, "A");
  let left = 0;
  const all = [];
  for (const [rel, s] of entries) {
    if (sensitive(rel)) { left += 1; continue; }
    all.push([rel, s]);
  }
  if (left) notes.push(`${left} file${left === 1 ? "" : "s"} (.env files, keys, .snare) left out on purpose: Snare never reads them.`);
  if (all.length > FLOW_LIMITS.files) notes.push(`${all.length} files changed; only the first ${FLOW_LIMITS.files} were read.`);
  const files = all.slice(0, FLOW_LIMITS.files);

  const routes = [], sensitiveCode = [], unrecognised = [], pages = [];
  const seen = new Set();
  let skipped = 0;
  for (const [rel, s] of files) {
    if (s === "D") continue;
    const src = CODE.test(rel) || DATABASE.test(rel) ? readSmall(top, rel) : null;
    if (CODE.test(rel) && src === null) { skipped += 1; continue; }
    const tags = [];
    if (AUTH.test(rel)) tags.push("auth");
    if (PERMISSION.test(rel)) tags.push("permission");
    if (MIDDLEWARE.test(rel) || /^(?:src\/)?middleware\.[tj]s$/.test(rel)) tags.push("middleware");
    if (DATABASE.test(rel) || (src && /\.sql$/i.test(rel))) tags.push("database");
    if (src && DB_CONTENT.test(src) && !tags.includes("database")) tags.push("database");
    if (src && /\b(?:create\s+policy|row\s+level\s+security)\b/i.test(src)) tags.push("row-level-security");
    if (tags.length) sensitiveCode.push({ file: rel, change: s, tags: [...new Set(tags)] });
    if (src === null) continue;
    const found = routesIn(rel, src);
    let any = false;
    for (const r of found) {
      const key = `${r.kind}|${r.method}|${r.route}|${r.file}`;
      if (seen.has(key)) continue;
      seen.add(key);
      any = true;
      (r.kind === "next-page" ? pages : routes).push(r);
    }
    if (!any && CODE.test(rel) && !/\.(?:test|spec)\./.test(rel) && /\.(?:py|rb|go|php|java|kt|cs|rs|ex|exs)$/.test(rel)) unrecognised.push(rel);
  }
  if (skipped) notes.push(`${skipped} changed code file${skipped === 1 ? " was" : "s were"} too large or not text and was not read.`);
  if (unrecognised.length) {
    notes.push(`${unrecognised.length} changed ${unrecognised.length === 1 ? "file is" : "files are"} in a language or framework Snare does not recognise for routes (it knows Express-style calls, Next.js route handlers and pages, FastAPI and Flask). Read these yourself.`);
  }
  notes.push("Routes come from the whole changed file, not only the changed lines, and only from the patterns above: a route built another way is not listed. Absence from this list is not evidence that a route is unchanged.");

  // Packages: package.json and requirements*.txt are compared with the base; other manifests are only named.
  const packages = [];
  const otherManifests = [];
  for (const [rel] of files) {
    const name = path.basename(rel);
    if (name === "package.json" || /^requirements[\w.-]*\.txt$/.test(name)) {
      const now = readSmall(top, rel);
      const before = base ? tryGit(top, ["show", `${base}:${rel}`]) : null;
      const parse = name === "package.json" ? jsonDeps : requirements;
      const a = now === null ? null : parse(now), b = before === null ? {} : parse(before);
      if (a === null || b === null) { otherManifests.push(rel); continue; }
      const d = packageDelta(b, a);
      if (d.added.length || d.changed.length || d.removed.length) packages.push({ file: rel, added: d.added.slice(0, 50), changed: d.changed.slice(0, 50), removed: d.removed.slice(0, 50) });
    } else if (/^(?:package-lock\.json|pnpm-lock\.yaml|yarn\.lock|poetry\.lock|uv\.lock|Pipfile(?:\.lock)?|pyproject\.toml|go\.(?:mod|sum)|Gemfile(?:\.lock)?|Cargo\.(?:toml|lock)|composer\.(?:json|lock))$/.test(name)) {
      otherManifests.push(rel);
    }
  }
  if (otherManifests.length) notes.push(`Changed manifests or lockfiles Snare did not compare: ${otherManifests.slice(0, 10).join(", ")}. A dependency may have changed there.`);

  const routeText = [...routes, ...pages].map((r) => r.route);
  const paths = attackCandidates(top, routeText);
  const exploits = savedExploits(top);
  if (!paths.items.length && !exploits.length) notes.push("No attack files or saved exploits were found, so the candidate paths come only from the changed routes and pages. Name the user paths yourself.");
  const out = {
    tool: "snare_map_change", note: "Read from git on this machine. Nothing was sent anywhere and no .env file was read.",
    base: { how, commit: base ? base.slice(0, 12) : null },
    changed_files: files.map(([f, s]) => ({ file: f, change: s })).slice(0, FLOW_LIMITS.listed * 2),
    changed_file_count: all.length,
    routes: routes.slice(0, FLOW_LIMITS.routes), pages: pages.slice(0, FLOW_LIMITS.routes),
    sensitive_code: sensitiveCode.slice(0, FLOW_LIMITS.listed),
    packages, unrecognised_code_files: unrecognised.slice(0, FLOW_LIMITS.listed),
    candidate_paths: { from_attack_files: paths.items, saved_exploits: exploits, note: paths.note },
    not_recognised: notes,
  };
  return text(maskSecrets(JSON.stringify(out, null, 2)));
}

// ---- snare_suspect ----

function readStore(top) {
  const p = path.join(top, SUSPECTS_FILE);
  let st;
  try {
    st = lstatSync(p);
  } catch (e) {
    if (e?.code === "ENOENT") return { suspects: [] };
    return { problem: "Snare could not read .snare/suspects.json." };
  }
  if (!st.isFile() || st.size > FLOW_LIMITS.store) return { problem: ".snare/suspects.json is a link, not a plain file, or too large, so Snare will not use it. Move it away." };
  try {
    const data = JSON.parse(readFileSync(p, "utf8"));
    if (data?.schemaVersion !== SUSPECTS_SCHEMA || !Array.isArray(data.suspects)) throw new Error("shape");
    return { suspects: data.suspects };
  } catch {
    return { problem: ".snare/suspects.json is not a file Snare wrote. Move it away or fix it; until then Snare's verdict will say it could not read it." };
  }
}

function writeStore(top, suspects) {
  const dir = path.join(top, ".snare");
  try {
    const st = lstatSync(dir);
    if (!st.isDirectory()) return ".snare is a link or not a folder, so nothing was saved.";
  } catch {
    mkdirSync(dir);
  }
  const target = path.join(dir, "suspects.json");
  try {
    if (!lstatSync(target).isFile()) return ".snare/suspects.json is a link, so nothing was saved.";
  } catch { /* not there yet */ }
  const tmp = path.join(dir, `.suspects-${randomBytes(4).toString("hex")}.tmp`);
  writeFileSync(tmp, `${JSON.stringify({ schemaVersion: SUSPECTS_SCHEMA, label: SUSPECT_LABEL, suspects }, null, 2)}\n`, { flag: "wx", mode: 0o600 });
  renameSync(tmp, target);
  return null;
}

function field(v, name, max, { required = false } = {}) {
  if (v === undefined || v === null || v === "") return required ? { error: `${name} is required.` } : { value: "" };
  if (typeof v !== "string") return { error: `${name} must be text.` };
  if (CONTROL.test(v.replace(/[\t\n\r]/g, " "))) return { error: `${name} must not hold control characters.` };
  const t = clean(v);
  if (!t && required) return { error: `${name} is required.` };
  if (t.length > max) return { error: `${name} must be at most ${max} characters.` };
  return { value: t };
}

const summarize = (s) => `${s.id} [${s.status}] ${s.method ? `${s.method} ` : ""}${s.route || "(route not named)"}${s.file ? ` at ${s.file}${s.line ? `:${s.line}` : ""}` : ""} | who: ${s.who || "not said"} | ${s.reason}${s.status === "resolved" ? ` | resolved: ${s.resolution}` : ""}${s.proof?.by === "snare_prove" ? " | PROVEN by Snare's own proof (snare_prove)" : s.proof?.by === "snare_matrix" ? " | PROVEN by Snare's own route matrix rules (snare matrix)" : ""}`;

export function suspect(top, args = {}) {
  const action = args.action ?? "list";
  if (!["add", "list", "resolve"].includes(action)) return text("action must be add, list or resolve.", true);
  const store = readStore(top);
  if (store.problem) return text(store.problem, true);
  const items = store.suspects;
  if (action === "list") {
    if (args.status !== undefined && !["open", "resolved", "all"].includes(args.status)) return text("status must be open, resolved or all.", true);
    const want = args.status ?? "all";
    const shown = items.filter((s) => want === "all" || s.status === want);
    const open = items.filter((s) => s.status !== "resolved").length;
    return text([`${items.length} suspect${items.length === 1 ? "" : "s"} recorded, ${open} open. Every one is ${SUSPECT_LABEL}. Snare's own replay is the only thing that proves a flaw.`,
      ...shown.map((s) => summarize(s))].join("\n"));
  }
  if (action === "resolve") {
    if (typeof args.id !== "string" || !SUSPECT_ID.test(args.id)) return text("id must be a suspect id like s-1a2b3c4, as snare_suspect list shows.", true);
    const why = field(args.resolution, "resolution", FLOW_LIMITS.resolution, { required: true });
    if (why.error) return text(why.error, true);
    const hit = items.find((s) => s.id === args.id);
    if (!hit) return text(`No suspect ${args.id}. Call snare_suspect with action list.`, true);
    hit.status = "resolved";
    hit.resolution = maskSecrets(why.value);
    hit.resolvedBy = "agent";
    const err = writeStore(top, items);
    if (err) return text(err, true);
    return text(`${hit.id} marked resolved by the agent: ${hit.resolution}\nResolved is the agent's word. Snare has not proven the fix unless snare_recheck or a Snare replay showed it. Say that in your report.`);
  }
  // add
  const reason = field(args.reason, "reason", FLOW_LIMITS.reason, { required: true });
  const who = field(args.who, "who", FLOW_LIMITS.who);
  const route = field(args.route, "route", FLOW_LIMITS.route);
  const file = field(args.file, "file", FLOW_LIMITS.file);
  for (const f of [reason, who, route, file]) if (f.error) return text(f.error, true);
  if (route.value && !/^\/\S*$/.test(route.value)) return text("route must start with / and hold no spaces, like /api/posts/:id.", true);
  if (file.value && (path.isAbsolute(file.value) || file.value.split(/[\\/]/).includes("..") || sensitive(file.value))) return text("file must be a path inside this repository, not absolute, not .., not an .env or key file.", true);
  let method = "";
  if (args.method !== undefined && args.method !== "") {
    method = typeof args.method === "string" ? args.method.toUpperCase() : "";
    if (!METHODS.includes(method)) return text(`method must be one of ${METHODS.join(", ")}.`, true);
  }
  let line = null;
  if (args.line !== undefined && args.line !== null) {
    if (!Number.isInteger(args.line) || args.line < 1 || args.line > 1_000_000) return text("line must be a whole number from 1 to 1000000.", true);
    line = args.line;
  }
  const masked = [reason.value, who.value, route.value, file.value].map(maskSecrets);
  const changed = masked.some((m, i) => m !== [reason.value, who.value, route.value, file.value][i]);
  const [r, w, rt, fl] = masked;
  const id = `s-${createHash("sha256").update([method, rt, fl, line ?? "", r].join("|")).digest("hex").slice(0, 7)}`;
  const same = items.find((s) => s.id === id);
  if (same) return text(`Already recorded as ${id}: ${summarize(same)}`);
  if (items.length >= FLOW_LIMITS.suspects) return text(`There are already ${FLOW_LIMITS.suspects} suspects. Resolve some, or tell the person.`, true);
  const entry = { id, route: rt, method, who: w, reason: r, file: fl, line, status: "open", resolution: "", label: SUSPECT_LABEL, createdAt: new Date().toISOString() };
  const err = writeStore(top, [...items, entry]);
  if (err) return text(err, true);
  return text(`Recorded ${id}, ${SUSPECT_LABEL}.${changed ? " Secret-looking text was masked." : ""}\n${summarize(entry)}\nUntil it is proven by Snare's own replay or resolved with a reason, the run is INCOMPLETE and never CLEAR.`);
}

/** The one reason every MCP tool gives for an address that is not on this machine. */
export const REMOTE_REFUSAL = "url must be an address on this machine, like http://localhost:3000. Remote addresses only from a command you type: snare ... --url ... --allow-remote (after snare staging allow, in your own terminal). No MCP tool reaches a remote address.";

/** True only for an http(s) address on this machine (localhost, *.localhost, 127.x.x.x, ::1) with no user name or password, at most 300 characters. */
export function loopbackUrl(v) {
  if (typeof v !== "string" || v.length > 300 || v.startsWith("-")) return false;
  try {
    const u = new URL(v);
    if ((u.protocol !== "http:" && u.protocol !== "https:") || u.username || u.password) return false;
    const h = u.hostname.toLowerCase().replace(/^\[|\]$/g, "");
    return h === "localhost" || h.endsWith(".localhost") || h === "::1" || /^127(\.\d{1,3}){3}$/.test(h);
  } catch {
    return false;
  }
}
