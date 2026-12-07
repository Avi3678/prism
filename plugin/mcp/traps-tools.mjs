/**
 * prism_traps_plan, prism_traps_list, prism_traps_verify (early), kept out of server.mjs. Each builds a `prism traps ...` command line and runs
 * it through deps.cli, like prism_lock. plan writes prism.traps.toml only (the register the person commits) and sends nothing; list reads it;
 * verify sends requests to the person's own machine only, through Prism's request tool. No tool takes a secret, a sink address or a file path.
 */
import { REMOTE_REFUSAL, maskSecrets } from "./flow.mjs";

const PLAN_MS = 120_000;
const VERIFY_MS = 900_000;
const LOCAL = /^http:\/\/(localhost|127(?:\.(?:25[0-5]|2[0-4]\d|1?\d?\d)){3}|\[::1\])(?::\d{1,5})?\/?$/;

export const TRAPS_TOOLS = [
  {
    name: "prism_traps_plan",
    description: "Early. Plans traps beside the app's own routes (decoy routes, decoy documents with honey credentials, a rabbit hole, an AI checkpoint, breadcrumbs) and writes prism.traps.toml, which the person commits and may edit. With check: true it writes nothing and reports any trap that clashes with a real route. Sends nothing to the app. Next: prism traps install (the person or their agent runs it and applies the printed wiring).",
    inputSchema: { type: "object", additionalProperties: false, properties: { check: { type: "boolean", description: "Write nothing; only report clashes" } } },
  },
  {
    name: "prism_traps_list",
    description: "Early. The register of every planned trap: id, type, path, alert level, enabled, dates and ATT&CK technique ids. Reads prism.traps.toml; sends nothing.",
    inputSchema: { type: "object", additionalProperties: false, properties: {} },
  },
  {
    name: "prism_traps_verify",
    description: "Early. On the person's own machine only: sends one request to each trap of the running app (started by the person with PRISM_TRAPS_SINK=memory and PRISM_TRAPS_SECRET set; the process that runs this tool needs only PRISM_TRAPS_EVENTS_TOKEN, the derived token that reveals no honey value, never the secret), checks each alert, then runs Prism's surface attack and names the traps it found. Answers PASS, FAIL or NOT CHECKED per trap. The checkpoint and the honey login need PRISM_REQUEST_WRITES=yes from the person.",
    inputSchema: { type: "object", additionalProperties: false, properties: {
      url: { type: "string", description: "The app on this machine, like http://localhost:3000 (default: PRISM_APP_URL)" },
      no_attack: { type: "boolean", description: "Skip the surface attack after the checks" } } },
  },
];

const text = (t, isError = false) => ({ content: [{ type: "text", text: maskSecrets(t) }], isError });
const ALLOWED = { prism_traps_plan: ["check"], prism_traps_list: [], prism_traps_verify: ["url", "no_attack"] };

export async function trapsCall(name, args, deps) {
  if (args === null || typeof args !== "object" || Array.isArray(args)) return text("The arguments must be an object.", true);
  const extra = Object.keys(args).filter((k) => !(ALLOWED[name] ?? []).includes(k));
  if (extra.length) return text(`${extra[0].replace(/[^A-Za-z0-9_]/g, "?").slice(0, 30)} is not an argument of this tool.`, true);
  for (const k of ["check", "no_attack"]) if (args[k] !== undefined && typeof args[k] !== "boolean") return text(`${k} must be true or false.`, true);
  let argv;
  if (name === "prism_traps_plan") argv = ["traps", "plan", ...(args.check ? ["--check"] : [])];
  else if (name === "prism_traps_list") argv = ["traps", "list", "--json"];
  else {
    if (args.url !== undefined && !(typeof args.url === "string" && LOCAL.test(args.url))) return text(REMOTE_REFUSAL, true);
    argv = ["traps", "verify", ...(args.url ? ["--url", args.url] : []), ...(args.no_attack ? ["--no-attack"] : [])];
  }
  const r = await deps.cli(argv, name === "prism_traps_verify" ? VERIFY_MS : PLAN_MS);
  if (r?.code === null || r?.code === undefined) return text(`Prism did not finish: ${r?.error ?? "it was stopped"}.`, true);
  const said = [r.stdout, r.stderr].filter((s) => s && s.trim()).join("\n").slice(-6000);
  if (name === "prism_traps_list") {
    try {
      return text(JSON.stringify(JSON.parse(r.stdout), null, 2));
    } catch {
      return text(`Prism's traps list printed no answer (exit code ${r.code}).${said ? `\n${said}` : ""}`, true);
    }
  }
  return text(`${said || "(no output)"}\nExit code ${r.code}.`, r.code === 2);
}
