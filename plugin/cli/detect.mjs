// prism init: finds the app you are running on this machine. It reads only your project's own files, for the ports they name
// (package.json and framework config files, PORT in .env files, compose files, launch.json, the server's own listen line), in the
// project folder and the usual subfolders. Then it sends one GET to http://localhost:<port>/ per port (a second one only when the
// first was taken but not answered in time). It never contacts another host.
import { existsSync, readFileSync, statSync } from "node:fs";
import path from "node:path";

export const COMMON_PORTS = [3000, 5173, 8080, 4321, 8000, 4200, 3001, 5174, 8787, 5000, 4173, 3002, 3333, 4000, 5175, 5500, 8001, 8081,
  8888, 9000, 1234, 1313];
const FRAMEWORKS = [["next", "Next.js", 3000], ["astro", "Astro", 4321], ["@sveltejs/kit", "SvelteKit", 5173], ["nuxt", "Nuxt", 3000],
  ["@angular/core", "Angular", 4200], ["@remix-run/dev", "Remix", 5173], ["react-scripts", "Create React App", 3000], ["gatsby", "Gatsby", 8000],
  ["vite", "Vite", 5173]];
const SUBFOLDERS = ["frontend", "web", "client", "app", "ui", "site", "backend", "server", "api", "apps/web", "apps/app", "apps/frontend",
  "apps/client", "apps/server", "apps/api", "packages/web", "packages/app"];
const MAX_FILE = 200_000;
const SCRIPTS = /^(dev|start|serve|preview|develop)([:-].*)?$/;
// A port written on a command line: --port 4000, -p 4000, PORT=4000, --listen 4000, --bind host:4000, runserver [host:]4000.
const COMMAND_PORT = /(?:(?<![\w-])(?:--port|--listen|-p)(?:[ =]+)|(?<![\w-])PORT=|--bind[ =][^\s:]*:|\brunserver[ =]+(?:[\w.\[\]]+:)?)["']?(\d{2,5})\b/g;
// Config files whose "port: N" is the dev server's.
const CONFIGS = ["vite.config", "astro.config", "nuxt.config", "vue.config", "webpack.config", "svelte.config"]
  .flatMap((base) => ["js", "ts", "mjs", "cjs", "mts"].map((ext) => `${base}.${ext}`));
const CONFIG_PORT = /\bport["']?\s*:\s*(\d{2,5})\b/g;
const ENV_FILES = [".env", ".env.local", ".env.development", ".env.development.local"];
const ENV_PORT = /^[ \t]*(?:export[ \t]+)?PORT[ \t]*=[ \t]*["']?(\d{2,5})["']?[ \t]*(?:#.*)?\r?$/gm; // only the PORT line is looked at
const SOURCES = ["server.js", "server.mjs", "server.cjs", "server.ts", "index.js", "index.mjs", "index.ts", "app.js", "app.ts", "src/server.js",
  "src/server.ts", "src/index.js", "src/index.ts", "main.py", "app.py", "server.py"];
// The server's own listen line: listen(4000), PORT || 4000, PORT ?? 4000, uvicorn.run(..., port=4000), app.run(port=4000).
const SOURCE_PORT = /(?:\.listen\(\s*|\bPORT\b[\])"']*\s*(?:\|\||\?\?)\s*["']?|\.run\([^)\n]*?\bport\s*=\s*)(\d{2,5})\b/g;
const COMPOSE = ["docker-compose.yml", "docker-compose.yaml", "compose.yml", "compose.yaml"];
const COMPOSE_PORT = /^\s*-\s*["']?(?:\d{1,3}(?:\.\d{1,3}){3}:)?(\d{2,5}):\d{2,5}(?:\/tcp)?["']?\s*$/gm;

function readText(file) {
  try { return statSync(file).isFile() && statSync(file).size <= MAX_FILE ? readFileSync(file, "utf8") : ""; } catch { return ""; }
}

function readJson(file) {
  try { return JSON.parse(readText(file)); } catch { return null; }
}

/** { name, port } from the project's own files, or null. A --port N or -p N in the dev script wins over the framework's default. */
export function frameworkHint(dir) {
  const pkg = readJson(path.join(dir, "package.json"));
  if (pkg && typeof pkg === "object") {
    const deps = { ...(pkg.dependencies ?? {}), ...(pkg.devDependencies ?? {}) };
    const hit = FRAMEWORKS.find(([dep]) => Object.hasOwn(deps, dep));
    if (hit) {
      const m = /(?:--port[ =]|-p\s+)(\d{2,5})/.exec(String(pkg.scripts?.dev ?? ""));
      return { name: hit[1], port: m ? Number(m[1]) : hit[2] };
    }
  }
  if (existsSync(path.join(dir, "manage.py"))) return { name: "Django", port: 8000 };
  try {
    if (/\brails\b/.test(readFileSync(path.join(dir, "Gemfile"), "utf8"))) return { name: "Rails", port: 3000 };
  } catch { /* no Gemfile */ }
  return null;
}

const matches = (text, pattern) => [...text.matchAll(pattern)].map((m) => Number(m[1]));

/** The ports one folder's files name. */
function folderPorts(folder) {
  const out = [];
  const pkg = readJson(path.join(folder, "package.json"));
  for (const [name, script] of Object.entries(pkg?.scripts ?? {})) if (SCRIPTS.test(name)) out.push(...matches(String(script), COMMAND_PORT));
  for (const f of CONFIGS) out.push(...matches(readText(path.join(folder, f)), CONFIG_PORT));
  out.push(...matches(readText(path.join(folder, "angular.json")), CONFIG_PORT));
  for (const f of ENV_FILES) out.push(...matches(readText(path.join(folder, f)), ENV_PORT));
  const launch = readJson(path.join(folder, ".claude", "launch.json"));
  for (const c of Array.isArray(launch?.configurations) ? launch.configurations : []) if (Number.isInteger(c?.port)) out.push(c.port);
  out.push(...matches(readText(path.join(folder, "Procfile")), COMMAND_PORT));
  for (const f of SOURCES) out.push(...matches(readText(path.join(folder, f)), SOURCE_PORT));
  return out;
}

const usable = (ports) => [...new Set(ports)].filter((p) => Number.isInteger(p) && p >= 80 && p <= 65535);

/** { configured, others }: the ports the project's files name for its own app (a framework's default only where no file of that
 *  folder names one), and further candidates (the host side of compose ports, which may be a database). */
export function projectPorts(dir) {
  const configured = [], others = [];
  for (const folder of [dir, ...SUBFOLDERS.map((s) => path.join(dir, s))]) {
    if (!existsSync(folder)) continue;
    const named = usable(folderPorts(folder));
    const hint = named.length === 0 ? frameworkHint(folder) : null;
    configured.push(...named, ...(hint ? [hint.port] : []));
    for (const f of COMPOSE) others.push(...matches(readText(path.join(folder, f)), COMPOSE_PORT));
  }
  return { configured: usable(configured), others: usable(others) };
}

/** The ports that answer HTTP on this machine, in the order given: [{ port, url }]. macOS AirPlay (Server: AirTunes) is not an app, and
 *  neither is a port that only takes WebSockets (426). A dev server that builds on its first request gets a second, longer wait. */
export async function findRunningApps({ ports = COMMON_PORTS, host = "localhost", timeoutMs = 800, slowMs = 8000, fetchImpl = fetch } = {}) {
  const list = [...new Set(ports)];
  const ask = (port, ms) => fetchImpl(`http://${host}:${port}/`, { redirect: "manual", signal: AbortSignal.timeout(ms) });
  const tries = await Promise.all(list.map(async (port) => {
    try {
      const r = await ask(port, timeoutMs).catch((e) => {
        if (e?.name === "TimeoutError") return ask(port, slowMs);
        throw e;
      });
      await r.body?.cancel?.();
      return r.status === 426 || /airtunes/i.test(r.headers.get("server") ?? "") ? null : { port, url: `http://localhost:${port}` };
    } catch {
      return null;
    }
  }));
  return tries.filter(Boolean);
}

/** What prism init looks for: the project's own ports first, and only when none of them answers, the other candidates and the common
 *  dev ports. { found, hint, expected (the project's own first port, or null), tried }. */
export async function detectApps(dir, options = {}) {
  const hint = frameworkHint(dir);
  const { configured, others } = projectPorts(dir);
  const rest = usable([...(hint ? [hint.port] : []), ...others, ...COMMON_PORTS]).filter((p) => !configured.includes(p));
  let found = configured.length > 0 ? await findRunningApps({ ...options, ports: configured }) : [];
  if (found.length === 0) found = await findRunningApps({ ...options, ports: rest });
  return { found, hint, expected: configured[0] ?? hint?.port ?? null, tried: [...configured, ...rest] };
}
