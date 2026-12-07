#!/usr/bin/env node
/** Prints the route inventory of a folder as one JSON object (read-only; used by the engine's route matrix). Usage: routes-cli.mjs --dir <folder> [--no-noir] */
import path from "node:path";
import { fileURLToPath } from "node:url";
import { realpathSync } from "node:fs";
import { inventory } from "./routes.mjs";

export function run(argv, env = process.env) {
  const i = argv.indexOf("--dir");
  const dir = path.resolve(i >= 0 && argv[i + 1] ? argv[i + 1] : ".");
  return JSON.stringify(inventory(dir, { env, noir: !argv.includes("--no-noir") }));
}

let main = false;
try { main = realpathSync(process.argv[1]) === realpathSync(fileURLToPath(import.meta.url)); } catch { /* imported */ }
if (main) process.stdout.write(`${run(process.argv.slice(2))}\n`);
