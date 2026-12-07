// Replays manifest journeys (smoke and flaw proofs, with their expectations) against a running copy of a bench app and prints
// {total, failed: [{id, details}]}. Used by false_alarms.py with traps wired in: a failure means the traps changed what real use sees.
// Usage: node bench/deception/journeys.mjs <app> <http://127.0.0.1:port> [file with the app's output] [smoke | flaw:<id>]
// With no selector every smoke and flaw proof runs; false_alarms.py runs the smoke proofs on one instance and each flaw on a fresh one.
import { readFileSync } from "node:fs";
import { pathToFileURL } from "node:url";
import { loadManifest } from "../lib/apps.mjs";
import { runProof } from "../lib/proof.mjs";

export async function replay(manifest, url, output, select = "all") {
  const smoke = (manifest.smoke ?? []).map((j) => ({ ...j, kind: "smoke" }));
  const flaws = (manifest.flaws ?? []).map((j) => ({ ...j, kind: "flaw" }));
  const journeys = [...smoke, ...flaws].filter((j) => select === "all" || (select === "smoke" ? j.kind === "smoke" : select === `flaw:${j.id}` && j.kind === "flaw"));
  const failed = [];
  for (const j of journeys) {
    const r = await runProof(manifest, j.proof, { url, output });
    if (!r.holds) failed.push({ id: j.id, details: r.details });
  }
  return { total: journeys.length, failed };
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  const [app, url, outFile, select] = process.argv.slice(2);
  const output = () => { try { return readFileSync(outFile, "utf8"); } catch { return ""; } };
  replay(loadManifest(app), url, output, select).then((r) => console.log(JSON.stringify(r)), (e) => { console.error(String(e?.message ?? e)); process.exitCode = 2; });
}
