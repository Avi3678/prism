// Builds the npm package in a separate folder: the CLI files, plus the engine's source and lock files under engine/ (the AI
// attacker's too, from vendor/strix), so the installed command needs no copy of the repository. Downloads and publishes nothing.
// Use: node pack.mjs <out folder>, then: npm pack <out folder>   (publishing is the founder's step, from that folder)
import { cpSync, existsSync, mkdirSync, readdirSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

const HERE = path.dirname(fileURLToPath(import.meta.url));
const ROOT = path.resolve(HERE, "..", "..");

/** What goes in engine/: [from, under the repository root; to, under engine/]. */
export const ENGINE = [
  ["scanner/pyproject.toml", "scanner/pyproject.toml"],
  ["scanner/uv.lock", "scanner/uv.lock"],
  ["scanner/src", "scanner/src"],
  // prism traps install copies the runtime from here. Two file entries, not the folder: the folder holds tests that must not ship.
  ["runtime/node/prism-traps.mjs", "runtime/node/prism-traps.mjs"],
  ["runtime/python/prism_traps.py", "runtime/python/prism_traps.py"],
  ["runner/e2e/package.json", "e2e/package.json"],
  ["runner/e2e/package-lock.json", "e2e/package-lock.json"],
  ["examples/invoices-app/server.py", "sample/server.py"],
  ["examples/invoices-app/openapi.json", "sample/openapi.json"],
  ["examples/invoices-app/attacks", "sample/attacks"],
  // prism mcp: the local MCP server, its change-map and suspect tools, and the one hook file it imports.
  ["plugin/mcp/server.mjs", "mcp/server.mjs"],
  ["plugin/mcp/loop-tools.mjs", "mcp/loop-tools.mjs"],
  ["plugin/mcp/request-tools.mjs", "mcp/request-tools.mjs"],
  ["plugin/mcp/lock-tools.mjs", "mcp/lock-tools.mjs"],
  ["plugin/mcp/traps-tools.mjs", "mcp/traps-tools.mjs"],
  ["plugin/mcp/matrix-tools.mjs", "mcp/matrix-tools.mjs"],
  ["plugin/mcp/race-tools.mjs", "mcp/race-tools.mjs"],
  // The route reader: flow.mjs imports routes.mjs, and the matrix lane (matrix.py) runs routes-cli.mjs from engine/mcp.
  ["plugin/mcp/routes.mjs", "mcp/routes.mjs"],
  ["plugin/mcp/routes-cli.mjs", "mcp/routes-cli.mjs"],
  // prism loop: the loop controller (the CLI and the MCP tools both import it).
  ["plugin/loop", "loop"],
  ["plugin/mcp/flow.mjs", "mcp/flow.mjs"],
  ["plugin/claude-code/hooks/stop.mjs", "claude-code/hooks/stop.mjs"],
  // The AI attacker, Prism's vendored copy: what `uv sync` installs it from (the build reads the readme and the hook), its licence and
  // Prism's change notices. Its tests, docs, benchmarks and containers are not listed, so they stay out.
  ...["pyproject.toml", "uv.lock", "LICENSE", "README.md", "PRISM-CHANGES.md", "PRISM-UPSTREAM.md", "scripts/tui_sidecar_hook.py", "strix"]
    .map((f) => [`vendor/strix/${f}`, `vendor/strix/${f}`]),
];

// Source inside vendor/strix/strix that the installed attacker never reads: the terminal UI's Go program (an install from source is
// editable and builds none of it) and the web viewer's source and built files (only `strix view` serves them; Prism runs `strix -n`).
const UNUSED = /[\\/]vendor[\\/]strix[\\/]strix[\\/]interface[\\/](tui[\\/](cmd|internal|go\.mod|go\.sum|osv-scanner\.toml)|viewer[\\/](frontend|static))$/;
const skip = (src) => !/(__pycache__|\.pyc$|\.pytest_cache|\.venv|\.DS_Store)/.test(src) && !UNUSED.test(src);

export function stage(out, { root = ROOT, here = HERE } = {}) {
  // It empties out first, so it refuses any folder that holds something other than an earlier staged package.
  if (existsSync(out) && readdirSync(out).length > 0 && !existsSync(path.join(out, "engine", "scanner", "pyproject.toml"))) {
    throw new Error(`${out} is not empty and is not a staged package; choose a new folder`);
  }
  rmSync(out, { recursive: true, force: true });
  mkdirSync(out, { recursive: true });
  const pkg = JSON.parse(readFileSync(path.join(here, "package.json"), "utf8"));
  delete pkg.private; // the source keeps "private": true so it is never published without its engine; the staged copy is the package
  writeFileSync(path.join(out, "package.json"), `${JSON.stringify(pkg, null, 2)}\n`);
  for (const f of pkg.files.filter((f) => !["engine", "examples", "LICENSE", "NOTICE"].includes(f))) cpSync(path.join(here, f), path.join(out, f), { recursive: true, filter: skip });
  cpSync(path.join(here, "README.md"), path.join(out, "README.md"));
  // The pull request and CI workflows the docs tell people to copy: they live at examples/github-actions in the package too.
  cpSync(path.join(root, "examples", "github-actions"), path.join(out, "examples", "github-actions"), { recursive: true, filter: skip });
  for (const f of ["LICENSE", "NOTICE"]) cpSync(path.join(root, f), path.join(out, f));
  for (const [from, to] of ENGINE) cpSync(path.join(root, from), path.join(out, "engine", to), { recursive: true, filter: skip });
  return out;
}

if (process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  if (!process.argv[2]) {
    console.error("Usage: node pack.mjs <out folder>");
    process.exit(2);
  }
  console.log(`Staged the package in ${stage(path.resolve(process.argv[2]))}`);
}
