// Builds the npm package in a separate folder: the CLI files, plus the engine's source and lock files under engine/ (the AI
// deep scan is NOT in it: it lives in its own repository and `snare scan --deep` installs it on demand, after a yes, pinned by commit and
// SHA-256 in engine/scanner/src/snare_scanner/deep_scan/pin.json), so the installed command needs no copy of the repository. Downloads and publishes nothing.
// Use: node pack.mjs <out folder>, then: npm pack <out folder>   (publishing is the founder's step, from that folder)
import { cpSync, existsSync, mkdirSync, readdirSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

const HERE = path.dirname(fileURLToPath(import.meta.url));
const ROOT = path.resolve(HERE, "..", "..");

/** Every non-test .mjs in plugin/mcp, so a new tool file (protect-tools.mjs and the like) ships without an edit here. */
export const MCP_FILES = readdirSync(path.join(ROOT, "plugin", "mcp")).filter((f) => f.endsWith(".mjs") && !f.endsWith(".test.mjs")).sort();

/** What goes in engine/: [from, under the repository root; to, under engine/]. */
export const ENGINE = [
  ["scanner/pyproject.toml", "scanner/pyproject.toml"],
  ["scanner/uv.lock", "scanner/uv.lock"],
  ["scanner/src", "scanner/src"],
  // snare traps install copies the runtime from here. Two file entries, not the folder: the folder holds tests that must not ship.
  ["runtime/node/snare-traps.mjs", "runtime/node/snare-traps.mjs"],
  ["runtime/python/snare_traps.py", "runtime/python/snare_traps.py"],
  ["runner/e2e/package.json", "e2e/package.json"],
  ["runner/e2e/package-lock.json", "e2e/package-lock.json"],
  ["examples/invoices-app/server.py", "sample/server.py"],
  ["examples/invoices-app/openapi.json", "sample/openapi.json"],
  ["examples/invoices-app/attacks", "sample/attacks"],
  // snare mcp: the local MCP server and every tool file beside it (see MCP_FILES; flow.mjs imports routes.mjs and the matrix lane runs
  // routes-cli.mjs from engine/mcp). The hook file it imports ships below.
  ...MCP_FILES.map((f) => [`plugin/mcp/${f}`, `mcp/${f}`]),
  // snare loop: the loop controller (the CLI and the MCP tools both import it).
  ["plugin/loop", "loop"],
  ["plugin/claude-code/hooks/stop.mjs", "claude-code/hooks/stop.mjs"],
];

const skip = (src) => !/(__pycache__|\.pyc$|\.pytest_cache|\.venv|\.DS_Store)/.test(src);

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
