#!/usr/bin/env node
// Builds each app's flawed, fixed and clean folders from its template, copies the shared helper files,
// and writes each flaw's code line into the manifest.
//   node tools/build.mjs                       the dev set (templates/ -> dev/)
//   node tools/build.mjs --src <dir> --out <dir>   any other set with the same layout
//   node tools/build.mjs --check               fail if the committed output differs from a fresh build
// Layout of a source folder: <src>/<app>/server.tmpl.mjs|py, <src>/shared/node, <src>/shared/python
// Layout of an output folder: <out>/<app>/manifest.json and <out>/<app>/{flawed,fixed,clean}/
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { expand } from "../lib/template.mjs";

const here = path.dirname(fileURLToPath(import.meta.url));

export function build({ src, out, check = false }) {
  const problems = [];
  const apps = fs.readdirSync(src, { withFileTypes: true }).filter((d) => d.isDirectory() && d.name !== "shared" && !d.name.startsWith("_")).map((d) => d.name).sort();
  for (const app of apps) {
    const dir = path.join(src, app);
    const tmplName = fs.readdirSync(dir).find((f) => /^server\.tmpl\.(mjs|py)$/.test(f));
    if (!tmplName) { problems.push(`${app}: no server.tmpl.*`); continue; }
    const lang = tmplName.endsWith(".py") ? "python" : "node";
    const serverName = tmplName.replace(".tmpl", "");
    const result = expand(fs.readFileSync(path.join(dir, tmplName), "utf8"));
    const manifestPath = path.join(out, app, "manifest.json");
    const manifest = JSON.parse(fs.readFileSync(manifestPath, "utf8"));
    const ids = new Set(result.flaws.map((f) => f.id));
    for (const f of manifest.flaws) {
      if (!ids.has(f.id)) problems.push(`${app}: manifest flaw ${f.id} not in template`);
      else { f.code = { file: serverName, line: result.flaws.find((x) => x.id === f.id).line }; }
    }
    for (const id of ids) if (!manifest.flaws.some((f) => f.id === id)) problems.push(`${app}: template flaw ${id} not in manifest`);
    const files = { manifest: JSON.stringify(manifest, null, 2) + "\n" };
    const shared = path.join(src, "shared", lang);
    for (const variant of ["flawed", "fixed", "clean"]) {
      const target = path.join(out, app, variant);
      const want = { [serverName]: result[variant] + (result[variant].endsWith("\n") ? "" : "\n") };
      for (const f of fs.readdirSync(shared)) want[f] = fs.readFileSync(path.join(shared, f), "utf8");
      for (const [name, body] of Object.entries(want)) {
        const file = path.join(target, name);
        if (check) {
          if (!fs.existsSync(file) || fs.readFileSync(file, "utf8") !== body) problems.push(`${app}/${variant}/${name} is out of date`);
        } else { fs.mkdirSync(target, { recursive: true }); fs.writeFileSync(file, body); }
      }
    }
    if (check) { if (fs.readFileSync(manifestPath, "utf8") !== files.manifest) problems.push(`${app}/manifest.json line numbers are out of date`); }
    else fs.writeFileSync(manifestPath, files.manifest);
  }
  return { apps, problems };
}

if (process.argv[1] === fileURLToPath(import.meta.url)) {
  const arg = (n, d) => { const i = process.argv.indexOf(n); return i > 0 ? path.resolve(process.argv[i + 1]) : d; };
  const src = arg("--src", path.join(here, "../templates"));
  const out = arg("--out", path.join(here, "../dev"));
  const { apps, problems } = build({ src, out, check: process.argv.includes("--check") });
  for (const p of problems) console.error(p);
  console.log(`${apps.length} apps ${process.argv.includes("--check") ? "checked" : "built"}`);
  process.exit(problems.length ? 1 : 0);
}
