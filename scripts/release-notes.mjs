#!/usr/bin/env node
// Prints the CHANGELOG.md notes for one version, for a GitHub release. Reads one file; no network.
// Use: node scripts/release-notes.mjs <version> [path to CHANGELOG.md]
import { readFileSync } from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

/** The lines under "## <version>" (or "## <version> anything"), up to the next "## " heading; null when missing or empty. */
export function section(changelog, version) {
  const lines = changelog.split("\n");
  const start = lines.findIndex((l) => l === `## ${version}` || l.startsWith(`## ${version} `));
  if (start < 0) return null;
  const next = lines.findIndex((l, i) => i > start && l.startsWith("## "));
  const body = lines.slice(start + 1, next < 0 ? undefined : next).join("\n").trim();
  return body || null;
}

if (process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  const [version, file = path.join(path.dirname(fileURLToPath(import.meta.url)), "..", "CHANGELOG.md")] = process.argv.slice(2);
  const notes = version ? section(readFileSync(file, "utf8"), version) : null;
  if (!notes) {
    console.error(`CHANGELOG.md has no section for ${version ?? "(no version given)"}. Add "## ${version ?? "<version>"}" with its notes.`);
    process.exit(1);
  }
  console.log(notes);
}
