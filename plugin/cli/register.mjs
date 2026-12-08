// snare setup: registers Snare's MCP server and skills with the coding agents on THIS machine (Claude Code, Codex, Cursor), in the
// person's own user-level settings. It shows every change first and writes only after a yes in a terminal (or --yes with a named
// --client). It edits no repository, uses no network and starts no program. Early: written against each client's documented
// config format, tested with fake configs in a temporary HOME, not yet run against the real clients.
//   --dry-run  writes nothing at all        --undo  removes only what Snare added, from a backup made before each edit
import { createHash, randomBytes } from "node:crypto";
import { accessSync, chmodSync, closeSync, constants, existsSync, fsyncSync, lstatSync, mkdirSync, openSync, readFileSync, realpathSync, renameSync, rmdirSync, statSync, unlinkSync, writeSync } from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { extrasText } from "./extras.mjs";
import { onPath } from "./home.mjs";
import { VERSION } from "./names.mjs";
import { SKILLS, SKILLS_DIR } from "./scaffold.mjs";

const HERE = path.dirname(fileURLToPath(import.meta.url));
const MAX_CONFIG = 5_000_000;
const MARKER = "# snare-security: added by `snare setup` (remove it with `snare setup --undo`)";
export const SAY_TO_AGENT = "Run Snare after my change.";

export const REGISTER_USAGE = `Usage: snare setup [--client claude-code,codex,cursor] [--yes] [--dry-run] [--undo]

Registers Snare's MCP server and its skills (snare, snare-alerts, snare-after-change, snare-attack-files) with the coding agents on this machine, so
you can say "${SAY_TO_AGENT}" to your agent. Early: not yet run against the real agents.
It finds Claude Code, Codex and Cursor by their folders in your home folder, their program on PATH, and (macOS) the Cursor app, without running them.
It prints the exact files it will create or edit and the exact entries first, and writes only after you type yes. Before it edits a settings
file it saves a copy in ~/.snare/setup/backups/. It never puts a token, password or key in a file and never edits your repository.
  --client <ids>  only these agents (comma separated). Needed with --yes; an agent is used even if it was not detected.
  --yes           do not ask. Accepted only together with --client.
  --dry-run       print the plan and write nothing.
  --undo          remove what setup added: it restores the backup when the file is as setup left it, else removes only Snare's entry.
Run it again after you upgrade or move Snare: the entry points at the Snare that ran setup. It refuses a settings file that does not parse,
is a link, belongs to another user or is writable by others, and refuses to run as root. No network.`;

export const CLIENT_IDS = ["claude-code", "codex", "cursor"];

/** The agents setup knows. Paths are for the person's own HOME (Codex also honours an absolute CODEX_HOME). */
export function clientTable(home, env = {}) {
  const codexHome = env.CODEX_HOME && path.isAbsolute(env.CODEX_HOME) ? env.CODEX_HOME : path.join(home, ".codex");
  return [
    { id: "claude-code", name: "Claude Code", format: "json", config: path.join(home, ".claude.json"), skills: path.join(home, ".claude", "skills"),
      probes: [path.join(home, ".claude"), path.join(home, ".claude.json")], bins: ["claude"], apps: [] },
    { id: "codex", name: "Codex", format: "toml", config: path.join(codexHome, "config.toml"), skills: path.join(home, ".agents", "skills"),
      probes: [codexHome], bins: ["codex"], apps: [] },
    { id: "cursor", name: "Cursor", format: "json", config: path.join(home, ".cursor", "mcp.json"), skills: path.join(home, ".cursor", "skills"),
      probes: [path.join(home, ".cursor")], bins: ["cursor"], apps: ["Cursor.app"] },
  ];
}

class Refuse extends Error {}
const sha = (b) => createHash("sha256").update(b).digest("hex");
const lstatOrNull = (p) => { try { return lstatSync(p); } catch { return null; } };
const isPlain = (v) => v !== null && typeof v === "object" && !Array.isArray(v);
const same = (a, b) => JSON.stringify(a) === JSON.stringify(b);

/** Detects the agents without running any of them: their folder in HOME, their program on PATH, the Cursor app on macOS. */
export function detectClients(home, env, { apps = defaultAppDirs(home), platform = process.platform } = {}) {
  return clientTable(home, env).filter((c) => c.probes.some((p) => lstatOrNull(p))
    || c.bins.some((b) => onPath(b, env.PATH, platform)) || (platform === "darwin" && c.apps.some((a) => apps.some((d) => lstatOrNull(path.join(d, a))))));
}
const defaultAppDirs = (home) => ["/Applications", path.join(home, "Applications")];

/** The entry written for every client: this running copy of Snare, as absolute paths, with no environment and no secret. */
export function serverEntry({ node, script }) {
  return { command: node, args: [script, "mcp"] };
}

/** "current": exactly this copy. "old": one setup wrote earlier (a snare.mjs path, then mcp). "foreign": anything else, never touched. */
export function classifyEntry(entry, desired) {
  if (!isPlain(entry) || Object.keys(entry).some((k) => k !== "command" && k !== "args")) return "foreign";
  if (same(entry, desired)) return "current";
  const { command, args } = entry;
  if (typeof command === "string" && Array.isArray(args) && args.length === 2 && args[1] === "mcp" && typeof args[0] === "string"
    && path.isAbsolute(args[0]) && path.basename(args[0]) === "snare.mjs") return "old";
  return "foreign";
}

// ---- JSON configs (Claude Code, Cursor) ----

/** Strips whitespace outside strings, so two texts can be compared by content, not by layout. */
function squash(text) {
  let out = "", inStr = false;
  for (let i = 0; i < text.length; i++) {
    const c = text[i];
    if (inStr) { out += c; if (c === "\\") out += text[++i]; else if (c === '"') inStr = false; } else if (c === '"') { inStr = true; out += c; } else if (!/\s/.test(c)) out += c;
  }
  return out;
}

function parseJson(text) {
  if (text.charCodeAt(0) === 0xfeff) throw new Refuse("starts with a byte order mark, which setup will not rewrite");
  let json;
  try { json = JSON.parse(text); } catch { throw new Refuse("is not valid JSON, so setup will not touch it. Fix or move it, then run setup again"); }
  if (!isPlain(json)) throw new Refuse("is not a JSON object");
  if (json.mcpServers !== undefined && !isPlain(json.mcpServers)) throw new Refuse('has an "mcpServers" value that is not an object');
  if (squash(text) !== JSON.stringify(json)) throw new Refuse("holds values that would change spelling when rewritten (very large numbers, duplicate keys or escaped text), so setup will not rewrite it");
  const m = /^[ \t]+(?=\S)/m.exec(text);
  const indent = m ? (m[0][0] === "\t" ? "\t" : m[0].length) : 2;
  return { json, indent, eol: text.includes("\r\n") ? "\r\n" : "\n", finalNewline: /\n$/.test(text) };
}
function dumpJson(doc) {
  const body = JSON.stringify(doc.json, null, doc.indent).replace(/\n/g, doc.eol);
  return body + (doc.finalNewline || doc.fresh ? doc.eol : "");
}

// ---- TOML config (Codex): structure checked line by line, edits are whole-line splices so nothing else changes ----

const KEYPART = String.raw`(?:[A-Za-z0-9_-]+|"(?:[^"\\]|\\.)*"|'[^']*')`;
const KEYLINE = new RegExp(String.raw`^(${KEYPART}(?:\s*\.\s*${KEYPART})*)\s*=(.*)$`);
const normKey = (s) => [...s.matchAll(new RegExp(KEYPART, "g"))].map((m) => m[0].replace(/^["']|["']$/g, "")).join(".");

function scanValue(str, ml, depth) {
  for (let i = 0; i < str.length; i++) {
    if (ml) {
      if (ml === '"""' && str[i] === "\\") { i++; continue; }
      if (str.startsWith(ml, i)) { ml = null; i += 2; }
      continue;
    }
    const c = str[i];
    if (c === "#") break;
    if (c === '"' || c === "'") {
      if (str.startsWith(c.repeat(3), i)) { ml = c.repeat(3); i += 2; continue; }
      let j = i + 1;
      for (; j < str.length && str[j] !== c; j++) if (c === '"' && str[j] === "\\") j++;
      if (j >= str.length) throw new Refuse("has a string that does not end on its line");
      i = j;
    } else if (c === "[" || c === "{") depth++;
    else if (c === "]" || c === "}") { depth--; if (depth < 0) throw new Refuse("has a closing bracket with no opening one"); }
  }
  return { ml, depth };
}

/** Splits text into lines that keep their own line endings, so a splice and a re-join change nothing else. */
const toLines = (text) => text.match(/[^\n]*\n|[^\n]+$/g) ?? [];

/** Checks the file's structure (tables, key = value lines, strings, brackets). It does not check every value rule of TOML. */
function scanToml(text) {
  const lines = toLines(text), items = [];
  let ml = null, depth = 0, table = "";
  lines.forEach((raw, i) => {
    const line = raw.replace(/\r?\n$/, "");
    let value = line;
    if (!ml && depth === 0) {
      const t = line.trim();
      if (t === "" || t.startsWith("#")) return;
      if (t.startsWith("[")) {
        const h = /^(\[\[?)\s*([^[\]]+?)\s*\]\]?\s*(#.*)?$/.exec(t);
        if (!h || !new RegExp(String.raw`^${KEYPART}(?:\s*\.\s*${KEYPART})*$`).test(h[2])) throw new Refuse(`has a line setup cannot read as a table header (line ${i + 1})`);
        table = normKey(h[2]);
        items.push({ line: i, kind: "header", name: table, array: h[1] === "[[" });
        return;
      }
      const k = KEYLINE.exec(t);
      if (!k || !/^\s*("|'|\[|\{|[+\-0-9]|true\b|false\b|inf\b|nan\b)/.test(k[2])) throw new Refuse(`has a line setup cannot read as key = value (line ${i + 1})`);
      items.push({ line: i, kind: "key", table, key: normKey(k[1]), value: k[2].trim() });
      value = k[2];
    }
    ({ ml, depth } = scanValue(value, ml, depth));
  });
  if (ml || depth > 0) throw new Refuse("ends inside a string or bracket");
  return { lines, items };
}

const EOL = (text) => (text.includes("\r\n") ? "\r\n" : "\n");
const tomlBlock = (entry, eol) => [MARKER, "[mcp_servers.snare]", `command = ${JSON.stringify(entry.command)}`, `args = ${JSON.stringify(entry.args).replace(/","/g, '", "')}`].map((l) => l + eol).join("");

/** Finds Snare's table in a Codex config: { status, entry, range:[first,end) } over the lines. */
function findToml(text, desired) {
  const { lines, items } = scanToml(text);
  const headers = items.filter((i) => i.kind === "header");
  const mine = headers.filter((h) => h.name === "mcp_servers.snare");
  const nested = headers.some((h) => h.name.startsWith("mcp_servers.snare.") || (h.array && h.name === "mcp_servers.snare"));
  const dotted = items.some((i) => i.kind === "key" && ([i.table, i.key].filter(Boolean).join(".") === "mcp_servers.snare" || [i.table, i.key].filter(Boolean).join(".").startsWith("mcp_servers.snare.")) && i.table !== "mcp_servers.snare");
  if (mine.length > 1) throw new Refuse("defines [mcp_servers.snare] more than once");
  if (mine.length === 0) return nested || dotted ? { status: "foreign", lines } : { status: "add", lines };
  if (nested || dotted) return { status: "foreign", lines };
  const h = mine[0];
  const next = headers.find((x) => x.line > h.line);
  const end = next ? next.line : lines.length;
  const body = items.filter((i) => i.kind === "key" && i.line > h.line && i.line < end);
  let start = h.line;
  if (start > 0 && lines[start - 1].replace(/\r?\n$/, "") === MARKER) start--;
  let last = end;
  while (last > h.line + 1 && lines[last - 1].trim() === "") last--;
  const entry = {};
  for (const b of body) {
    try {
      if ((b.key === "command" && b.value.startsWith('"')) || (b.key === "args" && b.value.startsWith("["))) entry[b.key] = JSON.parse(b.value.replace(/\s*#[^"\]]*$/, ""));
      else return { status: "foreign", lines };
    } catch { return { status: "foreign", lines }; }
  }
  const status = body.length === 2 ? classifyEntry(entry, desired) : "foreign";
  return { status, entry, range: [start, last], lines };
}

function setToml(text, found, entry) {
  const eol = EOL(text), block = tomlBlock(entry, eol);
  if (found.status === "add") {
    let out = text;
    if (out !== "" && !out.endsWith("\n")) out += eol;
    if (out !== "" && !/\n\r?\n$/.test(out)) out += eol;
    return out + block;
  }
  const [a, b] = found.range;
  return found.lines.slice(0, a).join("") + block + found.lines.slice(b).join("");
}
function unsetToml(text, found) {
  const [a, b] = found.range;
  let head = found.lines.slice(0, a);
  if (head.length && head[head.length - 1].trim() === "") head = head.slice(0, -1);
  return head.join("") + found.lines.slice(b).join("");
}

// ---- reading what is there, deciding the plan (these two never write) ----

/** Reads one settings file safely. Returns { exists, text, mode } or throws Refuse with the reason. */
function readConfig(file, ctx) {
  const st = lstatOrNull(file);
  if (!st) return { exists: false, text: "", mode: 0o600 };
  if (st.isSymbolicLink()) throw new Refuse("is a link; setup will not edit through links");
  if (!st.isFile()) throw new Refuse("is not a plain file");
  if (st.size > MAX_CONFIG) throw new Refuse("is larger than 5 MB");
  if (ctx.uid !== undefined && st.uid !== ctx.uid) throw new Refuse("belongs to another user");
  if (st.mode & 0o002 || (st.mode & 0o020 && ctx.gid !== undefined && st.gid !== ctx.gid)) throw new Refuse("is writable by other users (mode " + (st.mode & 0o777).toString(8) + "); run chmod go-w on it first");
  try { accessSync(file, constants.R_OK | constants.W_OK); } catch { throw new Refuse("is read-only for you; setup cannot edit it"); }
  const buf = readFileSync(file);
  if (buf.includes(0)) throw new Refuse("is not a text file");
  return { exists: true, text: buf.toString("utf8"), mode: st.mode & 0o7777 };
}

function checkParent(file) {
  let dir = path.dirname(file);
  while (!lstatOrNull(dir)) dir = path.dirname(dir);
  const st = statSync(dir);
  if (!st.isDirectory()) throw new Refuse(`needs ${dir} to be a folder`);
  if (st.mode & 0o002 && !(st.mode & 0o1000)) throw new Refuse(`sits in ${dir}, which anyone can write to`);
  try { accessSync(dir, constants.W_OK); } catch { throw new Refuse(`sits in ${dir}, which you cannot write to`); }
}

/** What setup would do to one client's settings file. status: add | upgrade | current | foreign | refused. */
export function planConfig(client, ctx) {
  const out = { file: client.config, status: "refused", reason: "", exists: false, before: "", after: "", mode: 0o600, existing: null, note: "" };
  const desired = serverEntry(ctx);
  try {
    const cur = readConfig(client.config, ctx);
    Object.assign(out, { exists: cur.exists, before: cur.text, mode: cur.mode });
    if (!cur.exists) checkParent(client.config);
    if (client.format === "json") {
      const doc = cur.exists ? parseJson(cur.text) : { json: {}, indent: 2, eol: "\n", finalNewline: true, fresh: true };
      const there = doc.json.mcpServers?.snare;
      out.status = there === undefined ? "add" : classifyEntry(there, desired);
      out.existing = there ?? null;
      if (out.status === "add" || out.status === "old") {
        out.createdKey = doc.json.mcpServers === undefined;
        doc.json.mcpServers = { ...(doc.json.mcpServers ?? {}), snare: desired };
        out.after = dumpJson(doc);
      }
      if (cur.exists && (out.status === "add" || out.status === "old")) {
        const plain = JSON.stringify(JSON.parse(cur.text), null, doc.indent).replace(/\n/g, doc.eol) + (doc.finalNewline ? doc.eol : "");
        if (plain !== cur.text) out.note = "The file's spacing will be normalised to one layout (its content is not changed).";
      }
    } else {
      const found = findToml(cur.text, desired);
      out.status = found.status;
      out.existing = found.entry ?? null;
      if (found.status === "add" || found.status === "old") out.after = setToml(cur.text, found, desired);
      out.found = found;
    }
    if (out.status === "old") out.status = "upgrade";
    if (out.status === "foreign") out.reason = "has an entry named snare that setup did not write; it is left alone. Remove it yourself, then run setup again";
  } catch (e) {
    if (!(e instanceof Refuse)) throw e;
    out.status = "refused";
    out.reason = e.message;
  }
  return out;
}

/** What setup would do about each skill file of one client. */
export function planSkills(client, ctx, state) {
  const root = client.skills, items = [];
  let blocked = "";
  for (const p of [root, path.dirname(root)]) { const st = lstatOrNull(p); if (st && (st.isSymbolicLink() || !st.isDirectory())) blocked = `${p} is a link or not a folder, so no skill goes there`; }
  for (const name of SKILLS) {
    const file = path.join(root, name, "SKILL.md"), want = readFileSync(path.join(SKILLS_DIR, name, "SKILL.md"));
    const item = { name, file, want, status: "create", reason: "" };
    const dirSt = lstatOrNull(path.dirname(file)), st = lstatOrNull(file);
    if (blocked || (dirSt && (dirSt.isSymbolicLink() || !dirSt.isDirectory())) || (st && !st.isFile())) { item.status = "blocked"; item.reason = blocked || `${file} or its folder is a link or not a plain file`; } else if (st) {
      const have = readFileSync(file);
      if (have.equals(want)) item.status = "current";
      else if (state?.clients?.[client.id]?.skills?.[file]?.sha === sha(have)) item.status = "update";
      else { item.status = "differs"; item.reason = "differs from Snare's copy and was not written by setup, so it is left alone (delete it to let setup replace it)"; }
    }
    items.push(item);
  }
  return items;
}

// ---- state, backups, atomic writes ----

const stateDir = (home) => path.join(home, ".snare", "setup");
function readState(home) {
  const file = path.join(stateDir(home), "state.json");
  const st = lstatOrNull(file);
  if (!st) return { version: 1, clients: {} };
  try {
    if (st.isSymbolicLink() || !st.isFile()) throw new Error("not a file");
    const s = JSON.parse(readFileSync(file, "utf8"));
    if (!isPlain(s) || !isPlain(s.clients)) throw new Error("shape");
    return s;
  } catch { throw new Refuse(`${file} is damaged. Move it away to start fresh (setup then cannot undo earlier changes by itself; your backups are in ${path.join(stateDir(home), "backups")})`); }
}

function mkdirsRecording(dir, created, mode = 0o755) {
  if (lstatOrNull(dir)) return;
  mkdirsRecording(path.dirname(dir), created, mode);
  mkdirSync(dir, { mode });
  created.push(dir);
}

/** Writes beside the target, then renames over it. Refuses if the target changed since it was read (expect = its sha, or null for "absent"). */
export function atomicWrite(file, data, mode, expect) {
  const buf = Buffer.isBuffer(data) ? data : Buffer.from(data);
  const tmp = path.join(path.dirname(file), `.${path.basename(file)}.snare-${process.pid}-${randomBytes(4).toString("hex")}`);
  const fd = openSync(tmp, "wx", mode);
  try {
    writeSync(fd, buf);
    fsyncSync(fd);
    closeSync(fd);
    chmodSync(tmp, mode);
    const st = lstatOrNull(file);
    const now = st ? (st.isFile() ? sha(readFileSync(file)) : "other") : null;
    if (now !== expect) throw new Refuse(`${file} changed while setup was running; nothing was written there. Run setup again`);
    renameSync(tmp, file);
  } catch (e) {
    try { unlinkSync(tmp); } catch { /* already gone */ }
    throw e;
  }
}

function backup(home, ctx, label, buf) {
  const dir = path.join(stateDir(home), "backups", ctx.stamp);
  mkdirsRecording(dir, [], 0o700);
  let file = path.join(dir, label), n = 1;
  while (lstatOrNull(file)) file = path.join(dir, `${label}.${n++}`);
  const fd = openSync(file, "wx", 0o600);
  writeSync(fd, buf);
  fsyncSync(fd);
  closeSync(fd);
  return file;
}

function saveState(home, state) {
  const dir = stateDir(home);
  mkdirsRecording(dir, [], 0o700);
  const file = path.join(dir, "state.json");
  const st = lstatOrNull(file);
  atomicWrite(file, JSON.stringify(state, null, 2) + "\n", 0o600, st ? sha(readFileSync(file)) : null);
}

// ---- the plan the person reads ----

function entryText(client, entry) {
  return client.format === "toml" ? tomlBlock(entry, "\n").trimEnd() : JSON.stringify({ mcpServers: { snare: entry } }, null, 2);
}

function describePlan(plans, ctx) {
  const lines = [];
  for (const p of plans) {
    const { client, config: c, skills } = p;
    lines.push(`${client.name}${p.detected ? "" : " (not detected; you named it)"}`);
    if (c.status === "refused") lines.push(`  Settings file ${c.file}: not touched. It ${c.reason}.`);
    else if (c.status === "foreign") lines.push(`  Settings file ${c.file}: not touched. It ${c.reason}.`);
    else if (c.status === "current") lines.push(`  Settings file ${c.file}: already registers this copy of Snare. No change.`);
    else {
      lines.push(`  ${c.status === "add" ? (c.exists ? "Edit" : "Create") : "Edit (replace Snare's older entry)"} ${c.file}${c.exists ? " (a copy is saved first under ~/.snare/setup/backups/)" : ""}, writing this and nothing else:`);
      for (const l of entryText(client, serverEntry(ctx)).split("\n")) lines.push(`      ${l}`);
      if (c.note) lines.push(`  ${c.note}`);
    }
    const todo = skills.filter((s) => s.status === "create" || s.status === "update");
    for (const s of skills) if (s.status === "blocked" || s.status === "differs") lines.push(`  Skill ${s.name}: not written. ${s.file} ${s.reason}.`);
    if (todo.length) lines.push(`  ${todo.some((s) => s.status === "update") ? "Create or update" : "Create"} ${todo.map((s) => s.file).join(", ")}`);
    else if (skills.every((s) => s.status === "current")) lines.push(`  Skills: all ${skills.length} already installed and current.`);
  }
  return lines;
}

const PLAN_HEAD = (ctx) => [
  "Snare setup will change only your own user-level settings and skills folders, never a repository.",
  `The server entry runs this copy of Snare with node (no token, key or password is written): ${ctx.node} ${ctx.script} mcp`,
  ...(ctx.script.includes(`${path.sep}_npx${path.sep}`) ? ["This copy lives in npm's temporary npx cache, which npm may delete later. For a lasting registration, install Snare and run snare setup again."] : []),
  "What runs: nothing. Setup does not start your agents, Snare's server or any other program, and uses no network.",
  "",
];

const NEXT = (ids) => [
  "",
  `Next: restart ${ids}, then say to your agent: "${SAY_TO_AGENT}"`,
  "What that does, in plain words: your agent asks Snare which files your change touched, Snare attacks what it can prove from your own machine (as a visitor, as another user), and the answer says what held, what did not, and what could not be checked. It never says your app is secure.",
  "After you upgrade or move Snare, run snare setup again so the entry points at the new copy. snare doctor shows when it does not.",
];

// ---- applying ----

function applyClient(plan, home, ctx, state) {
  const { client, config: c, skills } = plan;
  const done = [];
  const rec = (state.clients[client.id] ??= { config: null, skills: {} });
  if (c.status === "add" || c.status === "upgrade") {
    const created = [];
    let backupFile = null;
    if (c.exists) backupFile = backup(home, ctx, `${client.id}-${path.basename(c.file)}`, Buffer.from(c.before));
    else mkdirsRecording(path.dirname(c.file), created, 0o700);
    atomicWrite(c.file, c.after, c.mode, c.exists ? sha(Buffer.from(c.before)) : null);
    const prev = rec.config;
    rec.config = { path: c.file, createdFile: prev ? prev.createdFile : !c.exists, createdDirs: [...(prev?.createdDirs ?? []), ...created], createdKey: prev ? prev.createdKey : Boolean(c.createdKey),
      origin: prev ? prev.origin : backupFile, originMode: prev ? prev.originMode : c.mode, last: backupFile, sha: sha(Buffer.from(c.after)), node: ctx.node, script: ctx.script, snare: VERSION, at: ctx.stamp };
    done.push(`${c.exists ? "Edited" : "Created"} ${c.file}`);
    saveState(home, state);
  }
  for (const s of skills) {
    if (s.status !== "create" && s.status !== "update") continue;
    const created = [];
    let b = null;
    if (s.status === "update") b = backup(home, ctx, `${client.id}-skill-${s.name}-SKILL.md`, readFileSync(s.file));
    else mkdirsRecording(path.dirname(s.file), created);
    atomicWrite(s.file, s.want, 0o644, s.status === "update" ? sha(readFileSync(s.file)) : null);
    rec.skills[s.file] = { sha: sha(s.want), createdDirs: [...(rec.skills[s.file]?.createdDirs ?? []), ...created], backup: b ?? rec.skills[s.file]?.backup ?? null };
    done.push(`${s.status === "update" ? "Updated" : "Created"} ${s.file}`);
    saveState(home, state);
  }
  return done;
}

// ---- undo ----

function planUndo(client, home, state) {
  const rec = state.clients?.[client.id];
  const out = { client, config: { action: "none", file: client.config, why: "" }, skills: [], rec };
  if (!rec) return out;
  const c = rec.config;
  if (c) {
    const cur = lstatOrNull(c.path);
    if (!cur) out.config = { action: "gone", file: c.path, why: "is already gone" };
    else if (cur.isSymbolicLink() || !cur.isFile()) out.config = { action: "refused", file: c.path, why: "is now a link or not a plain file; setup will not touch it" };
    else {
      const text = readFileSync(c.path);
      if (sha(text) === c.sha) {
        out.config = c.createdFile ? { action: "delete", file: c.path, why: "setup created this file and it is as setup left it" }
          : { action: "restore", file: c.path, why: `it is as setup left it, so the copy from before setup (${c.origin}) is put back, byte for byte` };
      } else {
        const found = c.path.endsWith(".toml") ? (() => { try { return findToml(text.toString("utf8"), serverEntry({ node: c.node, script: c.script })); } catch { return { status: "unreadable" }; } })() : null;
        const entry = found ? found.entry : (() => { try { return parseJson(text.toString("utf8")).json.mcpServers?.snare; } catch { return undefined; } })();
        const status = found ? found.status : entry === undefined ? "none" : classifyEntry(entry, serverEntry({ node: c.node, script: c.script }));
        if (status === "none" || status === "add") out.config = { action: "gone", file: c.path, why: "no longer has a snare entry" };
        else if (status === "foreign" || status === "unreadable") out.config = { action: "refused", file: c.path, why: "changed since setup and its snare entry is not the one setup wrote; left alone" };
        else out.config = { action: "remove", file: c.path, why: "changed since setup, so only Snare's entry is removed (a copy is saved first)", found };
      }
    }
  }
  for (const [file, s] of Object.entries(rec.skills ?? {})) {
    const st = lstatOrNull(file);
    if (!st) out.skills.push({ action: "gone", file, rec: s });
    else if (!st.isFile()) out.skills.push({ action: "keep", file, rec: s, why: "is not a plain file" });
    else out.skills.push(sha(readFileSync(file)) === s.sha ? { action: "delete", file, rec: s } : { action: "keep", file, rec: s, why: "was changed after setup wrote it, so it stays" });
  }
  return out;
}

const describeUndo = (plans) => plans.flatMap((p) => {
  const l = [`${p.client.name}`];
  if (!p.rec) return [...l, "  Nothing recorded: setup has not changed anything for this agent."];
  const { action, file, why } = p.config;
  if (p.rec.config) l.push(`  ${{ delete: "Delete", restore: "Restore", remove: "Remove Snare's entry from", gone: "Nothing to do for", refused: "Not touching" }[action]} ${file}: ${why}.`);
  for (const s of p.skills) l.push(`  ${s.action === "delete" ? "Delete" : s.action === "gone" ? "Already gone:" : "Keep"} ${s.file}${s.why ? ` (${s.why})` : ""}`);
  return l;
});

function rmEmptyDirs(dirs) {
  for (const d of [...dirs].reverse()) { try { rmdirSync(d); } catch { /* not empty or gone: leave it */ } }
}

function applyUndo(p, home, ctx, state) {
  const done = [], c = p.rec.config;
  if (c && ["delete", "restore", "remove"].includes(p.config.action)) {
    const cur = readFileSync(c.path);
    if (p.config.action === "delete") { atomicWriteDelete(c.path, sha(cur)); done.push(`Deleted ${c.path}`); } else if (p.config.action === "restore") {
      const orig = readFileSync(c.origin);
      backup(home, ctx, `undo-${p.client.id}-${path.basename(c.path)}`, cur);
      atomicWrite(c.path, orig, c.originMode, sha(cur));
      done.push(`Restored ${c.path} from ${c.origin}`);
    } else {
      backup(home, ctx, `undo-${p.client.id}-${path.basename(c.path)}`, cur);
      const text = cur.toString("utf8");
      let after;
      if (c.path.endsWith(".toml")) after = unsetToml(text, p.config.found);
      else {
        const doc = parseJson(text);
        delete doc.json.mcpServers.snare;
        if (c.createdKey && Object.keys(doc.json.mcpServers).length === 0) delete doc.json.mcpServers;
        after = dumpJson(doc);
      }
      atomicWrite(c.path, after, statSync(c.path).mode & 0o7777, sha(cur));
      done.push(`Removed Snare's entry from ${c.path}`);
    }
  }
  for (const s of p.skills) {
    if (s.action === "delete") { atomicWriteDelete(s.file, sha(readFileSync(s.file))); done.push(`Deleted ${s.file}`); }
  }
  rmEmptyDirs([...(c?.createdDirs ?? []), ...p.skills.flatMap((s) => s.rec.createdDirs ?? [])].sort((a, b) => a.length - b.length));
  const rec = state.clients[p.client.id];
  if (c && p.config.action !== "refused") rec.config = null;
  for (const s of p.skills) if (s.action === "delete" || s.action === "gone") delete rec.skills[s.file];
  if (!rec.config && Object.keys(rec.skills).length === 0) delete state.clients[p.client.id];
  return done;
}

function atomicWriteDelete(file, expectSha) {
  if (sha(readFileSync(file)) !== expectSha) throw new Refuse(`${file} changed while setup was running; nothing was removed`);
  unlinkSync(file);
}

// ---- the command ----

export function parseSetupArgs(args) {
  const f = { clients: null, yes: false, dryRun: false, undo: false };
  for (let i = 0; i < args.length; i++) {
    const a = args[i];
    if (a === "--yes") f.yes = true;
    else if (a === "--dry-run") f.dryRun = true;
    else if (a === "--undo") f.undo = true;
    else if (a === "--client" || a.startsWith("--client=")) {
      const v = a === "--client" ? args[++i] : a.slice(9);
      if (!v) return { error: "--client needs a name: claude-code, codex or cursor." };
      f.clients = [...(f.clients ?? []), ...v.split(",").map((s) => s.trim()).filter(Boolean)];
    } else return { error: `Unknown option ${a}.` };
  }
  const bad = (f.clients ?? []).filter((c) => !CLIENT_IDS.includes(c));
  if (bad.length) return { error: `Unknown client ${bad.join(", ")}. Setup knows: ${CLIENT_IDS.join(", ")}.` };
  if (f.clients) f.clients = [...new Set(f.clients)];
  if (f.yes && !f.clients) return { error: "--yes needs --client, so you name which agents to change (for example --yes --client claude-code)." };
  return f;
}

/** The context every plan uses. `script` is the real path of this copy's snare.mjs. */
export function makeContext({ env, uid = process.getuid?.(), gid = process.getgid?.(), now = new Date(), node = process.execPath, here = HERE } = {}) {
  let script = path.join(here, "snare.mjs");
  try { script = realpathSync(script); } catch { /* reported by doctor as a missing file */ }
  return { node, script, uid, gid, stamp: now.toISOString().replace(/[-:.]/g, ""), env };
}

function homeProblem(env) {
  const h = env.HOME || env.USERPROFILE;
  if (!h) return "Snare setup needs your home folder, and HOME is not set. Set HOME to your home folder and run it again.";
  if (!path.isAbsolute(h)) return `HOME is "${h}", which is not an absolute path. Set it to your home folder and run it again.`;
  try { if (!statSync(h).isDirectory()) throw new Error(); } catch { return `HOME is ${h}, which is not a folder you can use. Set HOME to your home folder and run it again.`; }
  return null;
}

/** snare setup. Returns { code, text }; `out` receives the plan and prompts (stderr in the program). */
export async function runSetup(args, { env, ask, isTTY, out = () => {}, now, uid = process.getuid?.(), gid = process.getgid?.(), node, here, apps, platform } = {}) {
  const f = parseSetupArgs(args);
  if (f.error) return { code: 2, text: `${f.error}\n\n${REGISTER_USAGE}` };
  if (uid === 0) return { code: 2, text: "Snare setup edits your own settings, so it will not run as root (or with sudo). Run it as your normal user." };
  const bad = homeProblem(env);
  if (bad) return { code: 2, text: bad };
  const home = env.HOME || env.USERPROFILE;
  const ctx = makeContext({ env, uid, gid, now, node, here });
  try {
    const all = clientTable(home, env);
    const found = detectClients(home, env, { apps, platform }).map((c) => c.id);
    const state = readState(home);
    if (f.undo) return await undo({ f, clients: all.filter((c) => (f.clients ?? Object.keys(state.clients)).includes(c.id)), home, ctx, state, ask, isTTY, out });
    const chosen = f.clients ?? found;
    if (chosen.length === 0) return { code: 1, text: ["Snare did not find Claude Code, Codex or Cursor in your home folder or on your PATH, so there is nothing to register.", "If one is installed somewhere unusual, name it: snare setup --client cursor", "", extrasText()].join("\n") };
    const clients = all.filter((c) => chosen.includes(c.id));
    const plans = clients.map((client) => {
      const config = planConfig(client, ctx);
      const skills = planSkills(client, ctx, state).map((s) => (config.status === "refused" ? { ...s, status: "blocked", reason: "is skipped because this agent's settings file was refused (nothing is changed for it)" } : s));
      return { client, detected: found.includes(client.id), config, skills };
    });
    const actionable = plans.some((p) => p.config.status === "add" || p.config.status === "upgrade" || p.skills.some((s) => s.status === "create" || s.status === "update"));
    const plan = [...PLAN_HEAD(ctx), ...describePlan(plans, ctx)].join("\n");
    const names = clients.map((c) => c.name).join(", ");
    if (!actionable) return { code: plans.some((p) => p.config.status === "refused" || p.config.status === "foreign") ? 1 : 0, text: `${plan}\n\nNothing to change.${plans.every((p) => p.config.status === "current") ? NEXT(names).join("\n") : ""}\n\n${extrasText(chosen)}` };
    if (f.dryRun) return { code: 0, text: `${plan}\n\nDry run: nothing was written.\n\n${extrasText(chosen)}` };
    if (!f.yes) {
      if (!isTTY) return { code: 2, text: `${plan}\n\nNothing was written. Run snare setup in a terminal to say yes, or name the agents: snare setup --yes --client ${clients.map((c) => c.id).join(",")}` };
      out(plan);
      if (!(await ask.confirm("Make these changes?", false))) return { code: 0, text: "No changes were made." };
    } else out(plan);
    const left = describePlan(plans, ctx).filter((l) => /: not touched|: not written|left alone|not written\./.test(l));
    const done = plans.flatMap((p) => applyClient(p, home, ctx, state));
    const refused = plans.filter((p) => p.config.status === "refused" || p.config.status === "foreign").length;
    return { code: refused ? 1 : 0, text: [...done, ...(left.length ? ["Left alone:", ...left] : []), ...NEXT(names), "", extrasText(chosen)].join("\n") };
  } catch (e) {
    if (e instanceof Refuse) return { code: 1, text: e.message };
    if (["EACCES", "EPERM", "EROFS"].includes(e?.code)) return { code: 1, text: `Snare setup could not write (${e.code}): ${e.path ?? "a settings file"} is read-only or protected. Nothing else was changed after that point; run snare setup --undo to see what was changed, or fix the permission and run setup again.` };
    throw e;
  }
}

async function undo({ f, clients, home, ctx, state, ask, isTTY, out }) {
  const target = clients;
  if (target.length === 0) return { code: 0, text: "Nothing to undo: setup has not recorded a change on this machine." };
  const plans = target.map((c) => planUndo(c, home, state));
  const plan = ["Snare setup --undo removes only what setup added. Nothing else is touched.", "", ...describeUndo(plans)].join("\n");
  if (f.dryRun) return { code: 0, text: `${plan}\n\nDry run: nothing was written.` };
  if (!f.yes) {
    if (!isTTY) return { code: 2, text: `${plan}\n\nNothing was written. Run snare setup --undo in a terminal to say yes, or: snare setup --undo --yes --client ${target.map((c) => c.id).join(",")}` };
    out(plan);
    if (!(await ask.confirm("Undo these changes?", false))) return { code: 0, text: "No changes were made." };
  }
  const done = [];
  for (const p of plans) if (p.rec) { done.push(...applyUndo(p, home, ctx, state)); saveState(home, state); }
  return { code: 0, text: [...(done.length ? done : ["Nothing needed to change."]), `Backups made by setup stay in ${path.join(stateDir(home), "backups")} until you delete them.`].join("\n") };
}

// ---- doctor ----

/** Rows for snare doctor: per detected client, is Snare registered and current, and are its skills there. Reads only. */
export function setupChecks({ env, here = HERE, node = process.execPath, uid = process.getuid?.(), gid = process.getgid?.(), apps, platform } = {}) {
  const home = env.HOME || env.USERPROFILE;
  const row = (id, name, status, detail, fix = "") => ({ id, name, required: false, status, detail, fix });
  if (!home || homeProblem(env)) return [row("setup", "Snare in your agents", "NOT NEEDED", "your home folder is not set, so the coding agents cannot be found.", "")];
  const ctx = makeContext({ env, uid, gid, node, here });
  const found = detectClients(home, env, { apps, platform });
  if (found.length === 0) return [row("setup", "Snare in your agents", "NOT NEEDED", "no Claude Code, Codex or Cursor was found in your home folder or on your PATH.", "If one is installed, snare setup --client <name> registers Snare with it.")];
  let state = { clients: {} };
  try { state = readState(home); } catch { /* damaged state: skills then read as not written by setup */ }
  return found.map((client) => {
    const c = planConfig(client, ctx), skills = planSkills(client, ctx, state);
    const have = skills.filter((s) => s.status === "current").length;
    const parts = [];
    let ok = true;
    if (c.status === "current") parts.push("Snare registered and current");
    else if (c.status === "add") { ok = false; parts.push("Snare not registered"); } else if (c.status === "upgrade") {
      ok = false;
      const reg = c.existing?.args?.[0], regNode = c.existing?.command;
      if (reg && reg !== ctx.script) {
        if (!existsSync(reg)) parts.push(`registered Snare is gone (${reg} no longer exists)`);
        else { let v = "unknown"; try { v = JSON.parse(readFileSync(path.join(path.dirname(reg), "package.json"), "utf8")).version; } catch { /* no package.json beside it */ } parts.push(`registered Snare ${v} at ${reg}; this copy is ${VERSION} at ${ctx.script}`); }
      } else parts.push(`registered with node at ${regNode}, but this run uses ${ctx.node}`);
    } else if (c.status === "foreign") parts.push("an entry named snare exists that setup did not write (left alone)");
    else { ok = false; parts.push(`settings file not usable: it ${c.reason}`); }
    if (have === skills.length) parts.push(`all ${skills.length} skills installed`);
    else {
      const stale = skills.filter((s) => s.status === "update" || s.status === "differs").length;
      if (have + stale < skills.length || stale) ok = false;
      parts.push(`${have} of ${skills.length} skills current${stale ? ` (${stale} older or changed: version skew)` : ""}`);
    }
    return row(`setup-${client.id}`, `Snare in ${client.name}`, ok ? "OK" : "MISSING", `${parts.join("; ")}.`, ok ? "" : `snare setup --client ${client.id} (shows every change and asks first; --dry-run shows it without writing).`);
  });
}

/** The one thing to do next, from the doctor's rows. */
export function nextStep(checks) {
  const need = checks.find((c) => c.required && c.status === "MISSING");
  if (need) return `Next step: ${need.fix}`;
  if (checks.some((c) => c.id.startsWith("setup-") && c.status === "MISSING")) return "Next step: run snare setup. It shows every change first and asks before writing.";
  if (checks.some((c) => c.id.startsWith("setup-") && c.status === "OK")) return `Next step: tell your coding agent "${SAY_TO_AGENT}" (it has Snare's tools and skills; Snare checks what the change touched and says what held, what did not, and what it could not check).`;
  return "Next step: run snare setup to register Snare with your coding agent, or snare attack --url <your running app> to attack an app yourself.";
}
