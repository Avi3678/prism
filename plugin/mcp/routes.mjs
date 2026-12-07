/**
 * The route inventory (early): every route a project's source defines, read-only, with no network and no model.
 *   routesIn(rel, src)        what one file defines (the extractor prism_map_change in flow.mjs also uses: one implementation)
 *   inventory(top, options)   the whole project: Express-style calls with their mounted prefixes, Next.js route handlers and pages/api,
 *                             FastAPI, Flask, OpenAPI files, and the routes OWASP Noir lists when a `noir` program is on PATH.
 * It records the method, the path with parameters written :name, the file and line, and what it could not recognise. It never reads a .env
 * file, a key or .prism. A route built another way is not listed, and absence from the list is not evidence that a route does not exist.
 */
import { execFileSync } from "node:child_process";
import { lstatSync, mkdtempSync, readdirSync, readFileSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import path from "node:path";

export const ROUTE_LIMITS = { files: 3000, fileBytes: 300_000, routes: 1000, route: 200, depth: 10, notes: 20, listed: 15, noirMs: 60_000, noirBytes: 20_000_000 };
export const METHODS = ["GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS"];

const SKIP_DIRS = new Set(["node_modules", ".git", ".prism", ".next", ".nuxt", ".svelte-kit", "dist", "build", "out", "coverage", ".venv", "venv", "env",
  "__pycache__", "target", ".turbo", ".cache", ".tox", "site-packages", "vendor", "test", "tests", "__tests__", "spec", "e2e", "fixtures", "__mocks__", "security-tests"]);
const TEST_FILE = /\.(?:test|spec)\.[mc]?[jt]sx?$|(?:^|\/)test_[^/]+\.py$|_test\.py$/;
const SENSITIVE = (rel) => /(^|\/)\.env(\.|$)/i.test(rel) || /(^|\/)\.prism\//.test(rel) || /\.(pem|key|p12|pfx|keystore)$/i.test(rel) || /(^|\/)id_(rsa|ed25519|ecdsa)/.test(rel);
const NEXT_APP = /^(?:src\/)?app\/((?:[^/]+\/)*)route\.(?:[tj]sx?)$/;
const NEXT_PAGE_FILE = /^(?:src\/)?app\/((?:[^/]+\/)*)page\.(?:[tj]sx?|mdx)$/;
const NEXT_API = /^(?:src\/)?pages\/api\/(.+?)\.(?:[tj]sx?)$/;
const NEXT_PAGES = /^(?:src\/)?pages\/(?!api\/)(.+?)\.(?:[tj]sx?|mdx)$/;
const JS = /\.[mc]?[jt]sx?$/;
const OTHER_LANG = /\.(?:rb|go|php|java|kt|cs|rs|ex|exs)$/;
const ROUTEISH = /route|router|endpoint|controller|Mapping|handle|http\.|@Get|@Post/i;
const RECEIVER = "(?:app|router|api|server|r|route|routes|fastify|hono|\\w+Router|\\w+App|\\w+Routes)";

/** :name for every kind of parameter: [id], {id}, <int:id>, <id>, [...slug]. No trailing slash, one leading slash. */
export function normalize(p) {
  let s = String(p).trim().split("?")[0];
  s = s.replace(/\[\[\.\.\.(\w+)\]\]/g, ":$1").replace(/\[\.\.\.(\w+)\]/g, ":$1").replace(/\[(\w+)\]/g, ":$1")
    .replace(/\{(\w+)(?::[^}]*)?\}/g, ":$1").replace(/<(?:\w+:)?(\w+)>/g, ":$1");
  if (!s.startsWith("/")) s = `/${s}`;
  s = s.replace(/\/{2,}/g, "/");
  return s.length > 1 ? s.replace(/\/$/, "") : s;
}
export const paramsOf = (p) => [...String(p).matchAll(/:(\w+)/g)].map((m) => m[1]);

const nextRoute = (folder) => `/${folder.split("/").filter((p) => p && !/^\(.*\)$/.test(p) && !p.startsWith("@")).join("/")}`;
const routeFromFile = (name) => `/${name.split("/").filter((p, i, a) => !(p === "index" && i === a.length - 1)).join("/")}`.replace(/\/$/, "") || "/";

function lineMap(src) {
  const starts = [0];
  for (let i = 0; i < src.length; i++) if (src.charCodeAt(i) === 10) starts.push(i + 1);
  return (idx) => {
    let lo = 0, hi = starts.length - 1;
    while (lo < hi) {
      const mid = (lo + hi + 1) >> 1;
      if (starts[mid] <= idx) lo = mid; else hi = mid - 1;
    }
    return lo + 1;
  };
}

/** The top-level arguments of the call whose "(" is at idx: raw text each, at most 2000 characters read. */
function callArgs(src, open) {
  const out = [];
  let depth = 0, cur = "", quote = null;
  for (let i = open + 1; i < Math.min(src.length, open + 2000); i++) {
    const c = src[i];
    if (quote) { cur += c; if (c === "\\") { cur += src[++i] ?? ""; } else if (c === quote) quote = null; continue; }
    if (c === "'" || c === '"' || c === "`") { quote = c; cur += c; continue; }
    if ("([{".includes(c)) depth++;
    if (")]}".includes(c)) {
      if (depth === 0) { if (cur.trim()) out.push(cur.trim()); return out; }
      depth--;
    }
    if (c === "," && depth === 0) { out.push(cur.trim()); cur = ""; continue; }
    cur += c;
  }
  return out;
}

const TEXTY = /(?:title|name|body|text|content|description|message|note|label|comment|summary|subject)/i;

/** Field names a handler reads from the request body, from the text between this route and the next one. Never values. */
function bodyFields(region) {
  const found = new Set();
  for (const m of region.matchAll(/\b(?:req|request)\.body\.(\w+)/g)) found.add(m[1]);
  for (const m of region.matchAll(/\b(?:req|request)\.body\[\s*['"](\w+)['"]\s*\]/g)) found.add(m[1]);
  for (const m of region.matchAll(/\bconst\s*\{([^}]*)\}\s*=\s*(?:req|request)\.body/g)) for (const n of m[1].split(",")) { const k = n.split(":")[0].split("=")[0].trim(); if (/^\w+$/.test(k)) found.add(k); }
  for (const m of region.matchAll(/\b(?:req\.body|request\.(?:json|form)|request\.get_json\(\))(?:\.get\(|\[)\s*['"](\w+)['"]/g)) found.add(m[1]);
  for (const m of region.matchAll(/\b(?:body|data|payload)\.get\(\s*['"](\w+)['"]/g)) found.add(m[1]);
  found.delete("length");
  return [...found].slice(0, 12);
}

function pydanticFields(src, region) {
  const out = new Set();
  const params = /def\s+\w+\s*\(([^)]*)\)/.exec(region);
  if (!params) return [];
  for (const m of params[1].matchAll(/\w+\s*:\s*([A-Z]\w*)/g)) {
    const cls = new RegExp(`class\\s+${m[1]}\\s*\\([^)]*(?:BaseModel|Schema)[^)]*\\)\\s*:([\\s\\S]*?)(?=\\n\\S|$)`).exec(src);
    if (!cls) continue;
    for (const f of cls[1].matchAll(/^\s+(\w+)\s*:/gm)) out.add(f[1]);
  }
  return [...out].slice(0, 12);
}

/** Routes and handlers recognised in one file's text. Recognised means a known pattern matched, never that it is the whole picture. */
export function routesIn(rel, src) {
  const found = [];
  const at = lineMap(src);
  const add = (kind, method, route, via, idx, extra = {}) => found.push({ kind, method, route: String(route).slice(0, ROUTE_LIMITS.route), file: rel, via, line: idx === undefined ? 1 : at(idx), idx, ...extra });
  let m;
  if ((m = NEXT_APP.exec(rel))) {
    const route = nextRoute(m[1]);
    const verbs = [...src.matchAll(/export\s+(?:async\s+)?function\s+(GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS)\b|export\s+const\s+(GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS)\b/g)];
    const seen = new Set();
    for (const v of verbs.length ? verbs : [null]) {
      const name = v ? v[1] || v[2] : "unknown";
      if (seen.has(name)) continue;
      seen.add(name);
      add("next-route-handler", name, route, "path and exports", v?.index, { fields: bodyFields(src.slice(v?.index ?? 0, (v?.index ?? 0) + 1500)) });
    }
  } else if ((m = NEXT_API.exec(rel))) {
    const rest = routeFromFile(m[1]);
    add("next-pages-api", "any", `/api${rest === "/" ? "" : rest}`, "path", 0, { fields: bodyFields(src) });
  } else if ((m = NEXT_PAGE_FILE.exec(rel))) {
    add("next-page", "GET", nextRoute(m[1]), "path", 0);
  } else if ((m = NEXT_PAGES.exec(rel)) && !/^_/.test(path.basename(rel))) {
    add("next-page", "GET", routeFromFile(m[1]), "path", 0);
  }
  if (/^\s*['"]use server['"]/m.test(src.slice(0, 400)) || /^\s*['"]use server['"]/m.test(src)) add("next-server-actions", "POST", "(server action, no fixed route)", "'use server'", 0);
  const calls = [];
  if (JS.test(rel)) {
    const re = new RegExp(`\\b(${RECEIVER})\\s*\\.\\s*(get|post|put|patch|delete|all|use)\\s*\\(\\s*(['"\`])(\\/[^'"\`\\s]{0,199})\\3`, "g");
    for (const x of src.matchAll(re)) calls.push({ recv: x[1], verb: x[2], route: x[4], idx: x.index });
    const chain = new RegExp(`\\b(${RECEIVER})\\s*\\.\\s*route\\s*\\(\\s*(['"\`])(\\/[^'"\`\\s]{0,199})\\2\\s*\\)((?:\\s*\\.\\s*(?:get|post|put|patch|delete)\\s*\\([^)]*\\))*)`, "g");
    for (const x of src.matchAll(chain)) {
      const verbs = [...x[4].matchAll(/\.\s*(get|post|put|patch|delete)\s*\(/g)].map((v) => v[1]);
      for (const v of verbs.length ? verbs : ["all"]) calls.push({ recv: x[1], verb: v, route: x[3], idx: x.index, chain: true });
    }
    calls.sort((a, b) => a.idx - b.idx);
    for (const [i, c] of calls.entries()) {
      const region = src.slice(c.idx, Math.min(calls[i + 1]?.idx ?? src.length, c.idx + 2500));
      if (c.verb === "use") add("express-style", "USE", c.route, "app.use('/path', ...) style call", c.idx, { recv: c.recv });
      else add("express-style", c.verb === "all" ? "ANY" : c.verb.toUpperCase(), c.route, c.chain ? "router.route('/path').verb() chain" : "app.get('/path', ...) style call", c.idx,
        { recv: c.recv, fields: bodyFields(region) });
    }
  }
  if (/\.py$/.test(rel)) {
    const kind = /fastapi|APIRouter/.test(src) ? "fastapi" : /flask|Blueprint/i.test(src) ? "flask" : "python-decorator";
    const decos = [];
    for (const x of src.matchAll(/^\s*@\s*(\w+)\s*\.\s*(get|post|put|patch|delete|head|options)\s*\(\s*(['"])(\/[^'"\s]{0,199})\3/gm)) decos.push({ recv: x[1], verb: x[2].toUpperCase(), route: x[4], idx: x.index, kind });
    for (const x of src.matchAll(/^\s*@\s*(\w+)\s*\.\s*route\s*\(\s*(['"])(\/[^'"\s]{0,199})\2([^)]*)\)/gm)) {
      const verbs = /methods\s*=\s*[[(]([^\])]*)[\])]/.exec(x[4]);
      const list = verbs ? [...verbs[1].matchAll(/['"]([A-Za-z]+)['"]/g)].map((v) => v[1].toUpperCase()) : ["GET"];
      for (const v of list.length ? list : ["GET"]) decos.push({ recv: x[1], verb: v, route: x[3], idx: x.index, kind: "flask" });
    }
    decos.sort((a, b) => a.idx - b.idx);
    for (const [i, d] of decos.entries()) {
      const region = src.slice(d.idx, Math.min(decos[i + 1]?.idx ?? src.length, d.idx + 2500));
      add(d.kind, d.verb, d.route, d.kind === "flask" && d.verb !== "GET" ? "@app.route('/path') decorator" : "@app.get('/path') decorator", d.idx, { recv: d.recv, fields: [...new Set([...bodyFields(region), ...pydanticFields(src, region)])].slice(0, 12) });
    }
  }
  return found;
}

// ---- the whole project ----

function listFiles(top, notes) {
  const out = [];
  const walk = (dir, depth) => {
    if (depth > ROUTE_LIMITS.depth || out.length >= ROUTE_LIMITS.files) return;
    let entries = [];
    try { entries = readdirSync(dir, { withFileTypes: true }); } catch { return; }
    for (const e of entries.sort((a, b) => a.name.localeCompare(b.name))) {
      const full = path.join(dir, e.name);
      const rel = path.relative(top, full).split(path.sep).join("/");
      if (e.isSymbolicLink()) continue;
      if (e.isDirectory()) { if (!SKIP_DIRS.has(e.name) && !e.name.startsWith(".")) walk(full, depth + 1); continue; }
      if (!e.isFile() || SENSITIVE(rel) || TEST_FILE.test(rel)) continue;
      if (out.length >= ROUTE_LIMITS.files) { notes.add(`More than ${ROUTE_LIMITS.files} files: the rest were not read.`); return; }
      out.push(rel);
    }
  };
  walk(top, 0);
  return out;
}

function read(top, rel) {
  try {
    const p = path.join(top, rel);
    const st = lstatSync(p);
    if (!st.isFile() || st.size > ROUTE_LIMITS.fileBytes) return null;
    const buf = readFileSync(p);
    return buf.includes(0) ? null : buf.toString("utf8");
  } catch { return null; }
}

const EXTS = ["", ".js", ".mjs", ".cjs", ".ts", ".tsx", ".jsx", "/index.js", "/index.mjs", "/index.ts"];
function resolveImport(from, spec, known) {
  if (!spec.startsWith(".")) return null;
  const base = path.posix.normalize(path.posix.join(path.posix.dirname(from), spec));
  return EXTS.map((e) => base + e).find((c) => known.has(c)) ?? null;
}

function importsOf(src) {
  const map = new Map();
  for (const m of src.matchAll(/import\s+([\w$]+)?\s*,?\s*(?:\{([^}]*)\}|\*\s+as\s+([\w$]+))?\s*from\s*['"]([^'"]+)['"]/g)) {
    for (const n of [m[1], m[3]]) if (n) map.set(n, m[4]);
    for (const part of (m[2] ?? "").split(",")) { const n = part.split(/\s+as\s+/).pop().trim(); if (n) map.set(n, m[4]); }
  }
  for (const m of src.matchAll(/(?:const|let|var)\s+(?:([\w$]+)|\{([^}]*)\})\s*=\s*require\(\s*['"]([^'"]+)['"]\s*\)/g)) {
    if (m[1]) map.set(m[1], m[3]);
    for (const part of (m[2] ?? "").split(",")) { const n = part.split(":").pop().trim(); if (n) map.set(n, m[3]); }
  }
  return map;
}

/** Express-style mounts: app.use('/prefix', router) with the router a variable of this file or one imported from another file. */
function mountsOf(rel, src, known, notes) {
  const edges = [];
  const imports = importsOf(src);
  const at = lineMap(src);
  const re = new RegExp(`\\b(${RECEIVER})\\s*\\.\\s*use\\s*\\(`, "g");
  for (const x of src.matchAll(re)) {
    const open = x.index + x[0].length - 1;
    const args = callArgs(src, open);
    if (!args.length) continue;
    const first = args[0];
    const lit = /^(['"`])(\/[^'"`]*)\1$/.exec(first);
    const target = args[args.length - 1];
    let prefix = "";
    if (lit) prefix = lit[2];
    else if (/^(['"`])/.test(first) || /[+]|\$\{/.test(first)) { notes.add(`${rel}:${at(x.index)}: a router is mounted at a prefix that is not a plain string, so its routes may be listed without the prefix.`); continue; }
    else if (args.length !== 1) continue;
    let name = null, file = null;
    const req = /^require\(\s*['"]([^'"]+)['"]\s*\)(?:\.\w+)?$/.exec(target);
    if (req) file = resolveImport(rel, req[1], known);
    else if (/^[\w$]+$/.test(target)) {
      if (imports.has(target)) file = resolveImport(rel, imports.get(target), known);
      else name = target;
    } else continue;
    if (!file && !name) continue;
    edges.push({ parentFile: rel, parentRecv: x[1], prefix, childFile: file ?? rel, childRecv: file ? null : name });
  }
  return edges;
}

function pythonMounts(rel, src) {
  const decl = new Map();   // var -> prefix declared on APIRouter(prefix=...) or Blueprint(url_prefix=...)
  for (const m of src.matchAll(/^\s*(\w+)\s*(?::[^=]+)?=\s*(?:\w+\.)?(?:APIRouter|Blueprint)\s*\(([^)]*)\)/gm)) {
    const p = /(?:prefix|url_prefix)\s*=\s*['"]([^'"]*)['"]/.exec(m[2]);
    decl.set(m[1], p ? p[1] : "");
  }
  const include = [];
  for (const m of src.matchAll(/\.\s*(?:include_router|register_blueprint)\s*\(\s*([\w.]+)\s*(?:,([^)]*))?\)/g)) {
    const p = /(?:prefix|url_prefix)\s*=\s*['"]([^'"]*)['"]/.exec(m[2] ?? "");
    include.push({ name: m[1].split(".").pop(), prefix: p ? p[1] : "" });
  }
  return { decl, include };
}

function openapiRoutes(rel, src) {
  const out = [];
  if (/\.json$/i.test(rel)) {
    let doc;
    try { doc = JSON.parse(src); } catch { return out; }
    if (!doc || typeof doc !== "object" || (!doc.openapi && !doc.swagger) || typeof doc.paths !== "object") return out;
    const ref = (s) => (s && typeof s.$ref === "string" ? s.$ref.split("/").reduce((n, k) => (n && typeof n === "object" ? n[k] : undefined), { "#": doc })?.properties : s?.properties);
    for (const [p, item] of Object.entries(doc.paths)) {
      for (const verb of ["get", "post", "put", "patch", "delete"]) {
        const op = item?.[verb];
        if (!op) continue;
        const schema = op.requestBody?.content?.["application/json"]?.schema;
        const props = ref(schema) ?? (Array.isArray(op.parameters) ? Object.fromEntries(op.parameters.filter((x) => x?.in === "body").flatMap((x) => Object.entries(ref(x.schema) ?? {}))) : {});
        out.push({ method: verb.toUpperCase(), route: p, file: rel, line: 1, via: "OpenAPI file", fields: Object.keys(props ?? {}).slice(0, 12) });
      }
    }
    return out;
  }
  if (!/^\s*(?:openapi|swagger)\s*:/m.test(src)) return out;
  let inPaths = false, current = null, pathIndent = -1;
  const lines = src.split("\n");
  for (const [i, raw] of lines.entries()) {
    if (/^\s*#/.test(raw) || !raw.trim()) continue;
    const indent = raw.length - raw.trimStart().length;
    if (/^paths\s*:/.test(raw)) { inPaths = true; continue; }
    if (inPaths && indent === 0) inPaths = false;
    if (!inPaths) continue;
    const pm = /^(\s+)['"]?(\/[^'":\s]*)['"]?\s*:\s*$/.exec(raw);
    if (pm && (pathIndent < 0 || indent === pathIndent)) { pathIndent = indent; current = pm[2]; continue; }
    const vm = /^\s+(get|post|put|patch|delete)\s*:\s*$/.exec(raw);
    if (current && vm && indent > pathIndent) out.push({ method: vm[1].toUpperCase(), route: current, file: rel, line: i + 1, via: "OpenAPI file", fields: [] });
  }
  return out;
}

function onPath(name, env) {
  for (const dir of String(env.PATH ?? "").split(path.delimiter).filter(Boolean)) {
    try {
      const p = path.join(dir, name);
      if (lstatSync(p).isFile() || lstatSync(p).isSymbolicLink()) return p;
    } catch { /* not here */ }
  }
  return null;
}

/** OWASP Noir, when it is on PATH: `noir scan <dir> -f json --no-log`, nothing else. Its AI fallback stays off: no --ai flag is passed, and the
 *  program gets a throw-away home folder and an environment with no key, so no config file or provider can switch it on. */
function noirRoutes(top, env, notes, run) {
  const program = onPath("noir", env);
  if (!program) return [];
  const home = mkdtempSync(path.join(tmpdir(), "prism-noir-"));
  try {
    const clean = { PATH: env.PATH ?? "", HOME: home, XDG_CONFIG_HOME: home, NOIR_HOME: home, LANG: "C" };
    const text = (run ?? ((p, args, o) => execFileSync(p, args, o)))(program, ["scan", top, "-f", "json", "--no-log", "--no-color", "--no-spinner"],
      { env: clean, encoding: "utf8", timeout: ROUTE_LIMITS.noirMs, maxBuffer: ROUTE_LIMITS.noirBytes, stdio: ["ignore", "pipe", "ignore"], cwd: home });
    const data = JSON.parse(text);
    const rows = Array.isArray(data?.endpoints) ? data.endpoints : [];
    const out = [];
    for (const e of rows) {
      const method = String(e?.method ?? "").toUpperCase();
      if (typeof e?.url !== "string" || !METHODS.includes(method)) continue;
      let route = e.url;
      try { if (/^https?:/.test(route)) route = new URL(route).pathname; } catch { continue; }
      const where = e.details?.code_paths?.[0];
      const fields = (Array.isArray(e.params) ? e.params : []).filter((x) => ["json", "form"].includes(x?.param_type) && typeof x.name === "string").map((x) => x.name).slice(0, 12);
      out.push({ method, route, file: typeof where?.path === "string" ? path.relative(top, path.resolve(top, where.path)).split(path.sep).join("/").replace(/^\.\.\/.*$/, "") : "", line: Number.isInteger(where?.line) ? where.line : 1,
        via: `OWASP Noir (${e.details?.technology ?? "static analysis"})`, fields });
    }
    notes.add(`OWASP Noir listed ${out.length} route${out.length === 1 ? "" : "s"} (run with its AI features off).`);
    return out;
  } catch {
    notes.add("OWASP Noir is on PATH but its list could not be read, so it was not used.");
    return [];
  } finally {
    rmSync(home, { recursive: true, force: true });
  }
}

/** The inventory: {routes: [{method, path, source, file, line, via, fields}], unrecognised: [...], notes: [...]} */
export function inventory(top, options = {}) {
  const env = options.env ?? process.env;
  const notes = new Set();
  const files = listFiles(top, notes);
  const known = new Set(files);
  const found = [];
  const edges = [];
  const py = new Map();
  const pyIncludes = [];
  const unrecognised = [];
  const dynamic = [];
  for (const rel of files) {
    const isCode = JS.test(rel) || /\.py$/.test(rel) || OTHER_LANG.test(rel);
    const isSpec = /(?:^|\/)(?:openapi|swagger)[\w.-]*\.(?:json|ya?ml)$/i.test(rel);
    if (!isCode && !isSpec) continue;
    const src = read(top, rel);
    if (src === null) continue;
    if (isSpec) {
      for (const r of openapiRoutes(rel, src)) found.push({ ...r, source: "openapi", method: r.method, route: normalize(r.route) });
      continue;
    }
    const here = routesIn(rel, src);
    if (JS.test(rel)) {
      edges.push(...mountsOf(rel, src, known, notes));
      const at = lineMap(src);
      for (const x of src.matchAll(new RegExp(`\\b${RECEIVER}\\s*\\.\\s*(?:get|post|put|patch|delete)\\s*\\(\\s*([A-Za-z_$][\\w$.]*)\\s*,`, "g"))) dynamic.push(`${rel}:${at(x.index)}`);
    }
    if (/\.py$/.test(rel)) {
      const m = pythonMounts(rel, src);
      py.set(rel, m.decl);
      pyIncludes.push(...m.include);
    }
    if (!here.some((r) => r.kind !== "next-page") && OTHER_LANG.test(rel) && ROUTEISH.test(src)) unrecognised.push(rel);
    for (const r of here) found.push({ ...r, source: "code" });
  }
  // Mounted prefixes for Express-style calls.
  const prefixesOf = (file, recv, seen = new Set()) => {
    const key = `${file}|${recv}`;
    if (seen.has(key)) return [""];
    const next = new Set(seen).add(key);
    const direct = edges.filter((e) => e.childFile === file && e.childRecv === recv);
    const viaFile = edges.filter((e) => e.childFile === file && e.childRecv === null && e.parentFile !== file);
    const parents = [...direct, ...viaFile];
    if (!parents.length) return [""];
    const out = [];
    for (const e of parents) for (const p of prefixesOf(e.parentFile, e.parentRecv, next)) out.push(p + e.prefix);
    return [...new Set(out)];
  };
  const routes = [];
  const seenRoute = new Set();
  const push = (r) => {
    const p = normalize(r.route);
    r = { ...r, method: String(r.method).toUpperCase() };
    if (!METHODS.includes(r.method) && r.method !== "ANY") return;
    const key = `${r.method} ${p}`;
    if (seenRoute.has(key)) return;
    seenRoute.add(key);
    routes.push({ method: r.method, path: p, source: r.source, file: r.file, line: r.line ?? 1, via: r.via, kind: r.kind ?? null, fields: r.fields ?? [] });
  };
  for (const r of found) {
    if (r.method === "USE" || r.kind === "next-page" || r.kind === "next-server-actions") continue;
    if (r.kind === "express-style") {
      for (const prefix of prefixesOf(r.file, r.recv)) push({ ...r, route: prefix + r.route });
    } else if (r.kind === "fastapi" || r.kind === "flask" || r.kind === "python-decorator") {
      const declared = py.get(r.file)?.get(r.recv) ?? "";
      const includes = pyIncludes.filter((i) => py.get(r.file)?.has(i.name) && i.name === r.recv);
      const globals = pyIncludes.filter((i) => i.name === r.recv);
      for (const inc of (includes.length ? includes : globals).length ? (includes.length ? includes : globals) : [{ prefix: "" }]) push({ ...r, route: inc.prefix + declared + r.route });
    } else push(r);
  }
  const noir = options.noir === false ? [] : noirRoutes(top, env, notes, options.runNoir);
  for (const r of noir) push({ ...r, source: "noir" });
  if (unrecognised.length) notes.add(`${unrecognised.length} file${unrecognised.length === 1 ? "" : "s"} in a language Prism cannot read routes from (it knows Express-style calls, Next.js, FastAPI, Flask and OpenAPI files; Noir adds more when installed): ${unrecognised.slice(0, ROUTE_LIMITS.listed).join(", ")}.`);
  if (dynamic.length) notes.add(`${dynamic.length} route${dynamic.length === 1 ? " is" : "s are"} defined with a path that is not a plain string, so Prism cannot list ${dynamic.length === 1 ? "it" : "them"}: ${dynamic.slice(0, ROUTE_LIMITS.listed).join(", ")}.`);
  if (!routes.length) notes.add("No route was recognised. Absence from this list is not evidence that the app has no routes.");
  if (routes.length > ROUTE_LIMITS.routes) notes.add(`${routes.length} routes found; the first ${ROUTE_LIMITS.routes} are listed.`);
  return { routes: routes.slice(0, ROUTE_LIMITS.routes), unrecognised: unrecognised.slice(0, ROUTE_LIMITS.listed), dynamic: dynamic.slice(0, ROUTE_LIMITS.listed), notes: [...notes].slice(0, ROUTE_LIMITS.notes) };
}
