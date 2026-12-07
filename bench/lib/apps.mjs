// Finds apps in a bench set (the dev set, or any folder with the same layout) and runs code against one variant.
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { startApp } from "./runner.mjs";

export const DEV_ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "../dev");
export const VARIANTS = ["flawed", "fixed", "clean"];

export function listApps(root = DEV_ROOT) {
  return fs.readdirSync(root, { withFileTypes: true }).filter((d) => d.isDirectory() && fs.existsSync(path.join(root, d.name, "manifest.json"))).map((d) => d.name).sort();
}

export function loadManifest(app, root = DEV_ROOT) {
  if (!/^[a-z0-9-]+$/.test(app)) throw new Error("bad app name");
  return JSON.parse(fs.readFileSync(path.join(root, app, "manifest.json"), "utf8"));
}

/** Starts a fresh copy of one variant, runs fn(app), and always stops it. */
export async function withApp(app, variant, fn, root = DEV_ROOT) {
  if (!VARIANTS.includes(variant)) throw new Error("bad variant");
  const manifest = loadManifest(app, root);
  const running = await startApp({ dir: path.join(root, app, variant), language: manifest.language, entry: manifest.entry });
  try { return await fn(running, manifest); } finally { await running.stop(); }
}
