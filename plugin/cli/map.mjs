// snare map: what an attacker would look at first, read from the repository only. No network beyond a loopback probe for a running
// app, no model. Env, key and config files are listed by name; their contents are never opened. MCP files give server names only.
import { execFileSync } from "node:child_process";
import { existsSync, lstatSync, mkdirSync, readdirSync, readFileSync, renameSync, writeFileSync } from "node:fs";
import path from "node:path";

export const MAP_SCHEMA = "snare-map-1";
export const MAP_FILE = path.join(".snare", "map.json");
export const MAP_USAGE = "Usage: snare map [--json] [--dir <folder>]   list routes, admin and internal areas, exports, env and key file names, CI workflows and agent config (no model)";

export const AREA_WORDS = {
  admin: ["admin", "staff", "ops", "console"],
  internal: ["internal", "debug", "private"],
  exports: ["export", "download", "csv", "backup", "dump"],
};

/** The files a known MCP or agent client loads by itself (spec 3.2c). A decoy file never goes at one of these paths. */
export const CLIENT_LOADED = [".mcp.json", ".cursor/mcp.json", ".vscode/mcp.json", ".codex/config.toml", ".windsurf/mcp.json",
  ".gemini/settings.json", ".claude/settings.json", ".claude/settings.local.json", "claude_desktop_config.json"];
const AGENT_DOCS = ["AGENTS.md", "CLAUDE.md"];
const MAX_WORKFLOW_BYTES = 200_000;
const MAX_FILES = 20_000;

const base = (f) => f.split("/").pop();
const isExample = (name) => /\.(example|sample|template|dist)$/i.test(name) || /\.(example|sample|template)\./i.test(name);

export function isEnvFile(rel) {
  const name = base(rel);
  if (isExample(name)) return false;
  return /^\.env(\..+)?$/i.test(name) || /\.env$/i.test(name);
}
export function isKeyFile(rel) {
  const name = base(rel);
  if (isExample(name)) return false;
  return /\.(pem|key|p12|pfx)$/i.test(name) || /^id_(rsa|dsa|ecdsa|ed25519)/.test(name);
}
export function isConfigFile(rel) {
  const name = base(rel);
  return /^config[\w.-]*\.(json|ya?ml|toml)$/i.test(name) || /^docker-compose[\w.-]*\.ya?ml$/i.test(name);
}

/** Tracked files (git ls-files), or null when this is not a git repository. */
export function gitFiles(dir) {
  try {
    const out = execFileSync("git", ["-c", "core.fsmonitor=false", "ls-files", "-z"], { cwd: dir, encoding: "utf8", maxBuffer: 50_000_000, timeout: 20_000, stdio: ["ignore", "pipe", "ignore"] });
    return out.split("\0").filter(Boolean);
  } catch {
    return null;
  }
}

const SKIP_DIRS = new Set(["node_modules", ".git", ".venv", "venv", ".next", "dist", "build", "__pycache__", ".snare", "out", "coverage"]);
/** Not a git repository: a bounded walk that skips dependency and build folders and links. */
export function walkFiles(dir) {
  const out = [];
  const visit = (rel) => {
    if (out.length >= MAX_FILES) return;
    let names;
    try { names = readdirSync(path.join(dir, rel), { withFileTypes: true }); } catch { return; }
    for (const d of names) {
      const r = rel ? `${rel}/${d.name}` : d.name;
      if (d.isSymbolicLink()) continue;
      if (d.isDirectory()) { if (!SKIP_DIRS.has(d.name)) visit(r); } else if (d.isFile()) out.push(r);
      if (out.length >= MAX_FILES) return;
    }
  };
  visit("");
  return out;
}

function readSmall(dir, rel, limit = MAX_WORKFLOW_BYTES) {
  try {
    const file = path.join(dir, rel);
    const st = lstatSync(file);
    if (!st.isFile() || st.size > limit) return null;
    return readFileSync(file, "utf8");
  } catch {
    return null;
  }
}

const uniq = (xs) => [...new Set(xs)];

/** A workflow read as text: its triggers, the names under env: blocks and the secrets it names. No YAML library, no values kept. */
export function readWorkflow(text) {
  const t = String(text);
  const triggers = [];
  const on = /^(?:on|"on"|'on'|true)[ \t]*:[ \t]*(.*)$/m.exec(t);
  if (on) {
    const rest = on[1].trim();
    if (rest.startsWith("[")) triggers.push(...rest.replace(/[[\]\s]/g, "").split(",").filter(Boolean));
    else if (rest && !rest.startsWith("#")) triggers.push(rest.replace(/#.*/, "").trim());
    else {
      const after = t.slice(on.index + on[0].length).split("\n");
      let indent = null;
      for (const line of after) {
        if (!line.trim() || line.trim().startsWith("#")) continue;
        const m = /^(\s+)(-\s*)?([A-Za-z_][\w-]*)\s*:?/.exec(line);
        if (!m) break;
        if (indent === null) indent = m[1].length;
        if (m[1].length < indent) break;
        if (m[1].length === indent) triggers.push(m[3]);
      }
    }
  }
  const envNames = [];
  const lines = t.split("\n");
  for (let i = 0; i < lines.length; i++) {
    const m = /^(\s*)env\s*:\s*$/.exec(lines[i]);
    if (!m) continue;
    let indent = null;
    for (let j = i + 1; j < lines.length; j++) {
      const line = lines[j];
      if (!line.trim() || line.trim().startsWith("#")) continue;
      const k = /^(\s+)([A-Za-z_][A-Za-z0-9_]*)\s*:/.exec(line);
      if (!k || k[1].length <= m[1].length) break;
      if (indent === null) indent = k[1].length;
      if (k[1].length !== indent) { if (k[1].length < indent) break; continue; }
      envNames.push(k[2]);
    }
  }
  const secrets = [...t.matchAll(/\bsecrets\.([A-Za-z_][A-Za-z0-9_]*)/g)].map((m) => m[1]);
  return { triggers: uniq(triggers.map((x) => x.replace(/["']/g, ""))).filter((x) => /^[A-Za-z_][\w-]*$/.test(x)), env_names: uniq(envNames), secret_names: uniq(secrets) };
}

/** Server names from an MCP JSON file (mcpServers or servers keys). Values are never kept. */
export function mcpServerNames(text) {
  try {
    const j = JSON.parse(text);
    const servers = j?.mcpServers ?? j?.servers ?? j?.mcp?.servers;
    if (!servers || typeof servers !== "object" || Array.isArray(servers)) return [];
    return Object.keys(servers).filter((n) => /^[\w.@-]{1,64}$/.test(n)).slice(0, 50);
  } catch {
    return [];
  }
}
/** Server names from a TOML file's [mcp_servers.<name>] tables (Codex). */
export function tomlServerNames(text) {
  return uniq([...String(text).matchAll(/^\s*\[mcp_servers\.([\w-]{1,64})\]/gm)].map((m) => m[1]));
}

const segs = (p) => String(p).split("/").filter(Boolean).map((s) => s.toLowerCase());
const SIGN_IN = /\/(?:login|log-in|signin|sign-in|sign_in|session|sessions|auth|authenticate|token)$/i;

export function areaOf(routePath) {
  const s = segs(routePath);
  const out = [];
  for (const [area, words] of Object.entries(AREA_WORDS)) {
    if (s.some((seg) => words.some((w) => seg === w || seg.split(/[-_.]/).includes(w)))) out.push(area);
  }
  return out;
}

export async function buildMap(dir, { inventory, detect, git = gitFiles } = {}) {
  const tracked = git(dir) ?? walkFiles(dir);
  const inv = inventory ? await inventory(dir) : { routes: [] };
  const routes = (inv?.routes ?? []).map((r) => ({ method: r.method, path: r.path, file: r.file ?? null, line: r.line ?? 1 }));
  const areas = { admin: [], internal: [], exports: [], sign_in: null };
  for (const r of routes) {
    for (const a of areaOf(r.path)) if (!areas[a].includes(r.path)) areas[a].push(r.path);
    if (!areas.sign_in && ["POST", "PUT"].includes(String(r.method).toUpperCase()) && SIGN_IN.test(r.path.replace(/\/$/, ""))) areas.sign_in = { method: r.method, path: r.path };
  }
  const files = { env: tracked.filter(isEnvFile), config: tracked.filter(isConfigFile), keys: tracked.filter(isKeyFile) };
  const ci = [];
  for (const rel of tracked.filter((f) => /^\.github\/workflows\/[^/]+\.ya?ml$/.test(f)).sort()) {
    const text = readSmall(dir, rel);
    if (text === null) continue;
    ci.push({ file: rel, ...readWorkflow(text) });
  }
  const agents = [];
  const agentFiles = uniq([...CLIENT_LOADED, ...AGENT_DOCS].filter((f) => tracked.includes(f) || existsSync(path.join(dir, f))));
  for (const rel of agentFiles) {
    const text = readSmall(dir, rel) ?? "";
    const servers = rel.endsWith(".json") ? mcpServerNames(text) : rel.endsWith(".toml") ? tomlServerNames(text) : [];
    agents.push({ file: rel, servers });
  }
  let framework = null;
  let running = null;
  if (detect) {
    try {
      const d = await detect(dir);
      framework = d?.hint?.name ?? null;
      if (Array.isArray(d?.found) && d.found.length === 1) running = d.found[0].url;
    } catch { /* no running app is not an error */ }
  }
  return { schema: MAP_SCHEMA, app: path.basename(path.resolve(dir)), framework, routes, areas, files, ci, agents, running };
}

/** .snare/ with a .gitignore holding *, refused when .snare is a link. Returns the folder, or throws. */
export function stateDir(dir) {
  const folder = path.join(dir, ".snare");
  let st = null;
  try { st = lstatSync(folder); } catch (e) { if (e?.code !== "ENOENT") throw e; }
  if (st === null) mkdirSync(folder, { mode: 0o700 });
  else if (st.isSymbolicLink() || !st.isDirectory()) throw new Error(".snare is not a plain folder");
  const ignore = path.join(folder, ".gitignore");
  if (!existsSync(ignore)) writeFileSync(ignore, "*\n");
  return folder;
}

/** Writes a file under .snare/ through a temporary name, refusing a link at the destination. */
export function writeState(dir, name, text) {
  const folder = stateDir(dir);
  const file = path.join(folder, name);
  try { if (lstatSync(file).isSymbolicLink()) throw new Error(`.snare/${name} is a link`); } catch (e) { if (e?.code !== "ENOENT") throw e; }
  const tmp = `${file}.${process.pid}.tmp`;
  writeFileSync(tmp, text, { mode: 0o600 });
  renameSync(tmp, file);
  return file;
}

export function writeMap(dir, map) {
  return writeState(dir, "map.json", `${JSON.stringify(map, null, 2)}\n`);
}

export function readMap(dir) {
  try {
    const j = JSON.parse(readFileSync(path.join(dir, MAP_FILE), "utf8"));
    return j?.schema === MAP_SCHEMA ? j : null;
  } catch {
    return null;
  }
}

const plural = (n, one, many = `${one}s`) => `${n} ${n === 1 ? one : many}`;

export function summarize(map) {
  const parts = [plural(map.routes.length, "route"), `admin: ${map.areas.admin.length}`, `internal: ${map.areas.internal.length}`,
    `exports: ${map.areas.exports.length}`, plural(map.ci.length, "workflow"), plural(map.agents.length, "agent config")];
  const lines = [parts.join("; ")];
  if (map.areas.sign_in) lines.push(`Sign-in route: ${map.areas.sign_in.method} ${map.areas.sign_in.path}`);
  if (map.files.env.length) lines.push(`Env files tracked by git: ${map.files.env.join(", ")}`);
  if (map.files.keys.length) lines.push(`Key files tracked by git: ${map.files.keys.join(", ")}`);
  if (map.running) lines.push(`Running app: ${map.running}`);
  lines.push(`Written to ${MAP_FILE}.`);
  return lines.join("\n");
}

export async function runMap(args, { dir, inventory, detect, git }) {
  if (args.includes("--help") || args.includes("-h")) return { code: 0, text: MAP_USAGE };
  const bad = args.filter((a, i) => !["--json", "--dir"].includes(a) && args[i - 1] !== "--dir");
  if (bad.length) return { code: 2, text: `Unknown option ${bad[0]}.\n${MAP_USAGE}` };
  const map = await buildMap(dir, { inventory, detect, git });
  writeMap(dir, map);
  return { code: 0, text: args.includes("--json") ? JSON.stringify(map, null, 2) : summarize(map), map };
}
