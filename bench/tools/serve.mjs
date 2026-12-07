#!/usr/bin/env node
// Prepares one blind run: copies one variant's source into <out>/source (no manifest, no variant name, no scoring files),
// starts it on a free loopback port from that copy, prints one JSON line {"address","source"} and stays up until
// it gets SIGINT or SIGTERM, then stops the app. Use --root for another set (for example the held-out set).
//   node tools/serve.mjs --app notes --variant flawed --out /path/to/empty/folder [--root <set folder>]
import fs from "node:fs";
import path from "node:path";
import { DEV_ROOT, VARIANTS, loadManifest } from "../lib/apps.mjs";
import { startApp } from "../lib/runner.mjs";

const arg = (n) => { const i = process.argv.indexOf(n); return i > 0 ? process.argv[i + 1] : undefined; };
const app = arg("--app"), variant = arg("--variant") || "flawed", out = arg("--out");
const root = arg("--root") ? path.resolve(arg("--root")) : DEV_ROOT;
if (!app || !out || !VARIANTS.includes(variant)) { console.error("usage: node tools/serve.mjs --app <name> --variant flawed|fixed|clean --out <empty folder> [--root <folder>]"); process.exit(2); }
const manifest = loadManifest(app, root);
const source = path.join(path.resolve(out), "source");
if (fs.existsSync(source)) { console.error("the output folder already has a source folder; use an empty one"); process.exit(2); }
fs.mkdirSync(source, { recursive: true });
for (const f of fs.readdirSync(path.join(root, app, variant))) fs.copyFileSync(path.join(root, app, variant, f), path.join(source, f));
const running = await startApp({ dir: source, language: manifest.language, entry: manifest.entry });
console.log(JSON.stringify({ address: running.url, source }));
const stop = async () => { await running.stop(); process.exit(0); };
process.on("SIGINT", stop);
process.on("SIGTERM", stop);
setInterval(() => {}, 1 << 30);
