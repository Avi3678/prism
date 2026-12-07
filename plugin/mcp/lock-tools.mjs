/**
 * prism_lock (early), kept out of server.mjs. It only builds a `prism lock ...` command line and runs it through deps.cli, the same way
 * prism_attack does: reading the proofs and writing the files live in Prism's engine (scanner/src/prism_scanner/lock.py), not here.
 * The tool writes files under security-tests/ and an e2e config, and nothing else. It sends no request to the app, takes no password, cookie
 * or address, and cannot overwrite a lock the person edited (the engine checks the hash in the file's first line). It cannot run the locks:
 * the person or their CI does that with `npx e2e run --config security-tests/e2e.config.ts`. An unknown argument is refused.
 */
import { maskSecrets } from "./flow.mjs";

const NAME = /^[a-z0-9][a-z0-9-]{0,62}$/;
const LOCK_MS = 120_000;

export const LOCK_TOOLS = [
  {
    name: "prism_lock",
    description: "Early. Turns each proven flaw (saved exploits in exploits/ and proven writes in .prism/proofs/) into an ordinary test file in security-tests/ that the person commits, and returns what was written, kept or could not be made. Each lock passes only when the attack is blocked AND the owner can still use the feature, runs with no model for $0 (the answer says how), and holds no password, cookie or fixed record id. A file the person edited is never overwritten: it is reported. With list: true it only shows each proof and the state of its lock. It sends nothing to the app.",
    inputSchema: { type: "object", additionalProperties: false, properties: {
      name: { type: "string", description: "Only this proof (its name, lower case letters, digits, dashes). Default: every proof" },
      list: { type: "boolean", description: "Only list the proofs and the state of each lock; write nothing" } } },
  },
];

const text = (t, isError = false) => ({ content: [{ type: "text", text: maskSecrets(t) }], isError });

export async function lockCall(name, args, deps) {
  if (args === null || typeof args !== "object" || Array.isArray(args)) return text("The arguments must be an object.", true);
  const extra = Object.keys(args).filter((k) => !["name", "list"].includes(k));
  if (extra.length) return text(`${extra[0].replace(/[^A-Za-z0-9_]/g, "?").slice(0, 30)} is not an argument of this tool.`, true);
  if (args.name !== undefined && !(typeof args.name === "string" && NAME.test(args.name))) return text("name must be a proof name of lower case letters, digits and dashes.", true);
  if (args.list !== undefined && typeof args.list !== "boolean") return text("list must be true or false.", true);
  const argv = ["lock", ...(args.name ? [args.name] : []), ...(args.list ? ["--list"] : []), "--json"];
  const r = await deps.cli(argv, LOCK_MS);
  if (r?.code === null || r?.code === undefined) return text(`Prism did not finish: ${r?.error ?? "it was stopped"}.`, true);
  let data;
  try {
    data = JSON.parse(r.stdout);
  } catch {
    const said = [r.stdout, r.stderr].filter((s) => s && s.trim()).join("\n").slice(-1500);
    return text(`Prism's lock command printed no answer (exit code ${r.code}).${said ? `\n${said}` : ""}`, true);
  }
  if (args.list) return text(JSON.stringify(data, null, 2));
  const kept = data.edited?.length ? `\nKept, because the person edited them (not overwritten): ${data.edited.join(", ")}.` : "";
  const skipped = data.skipped?.length ? `\nNot made: ${data.skipped.map((s) => `${s.proof}: ${s.reason}`).join(" | ")}` : "";
  return text(`Locks written or refreshed. Run them yourself, with no model: npx e2e run --config security-tests/e2e.config.ts (they need the app running on the person's machine, the test accounts, and PRISM_REQUEST_WRITES=yes for a write lock).${kept}${skipped}\n${JSON.stringify(data, null, 2)}`, false);
}
