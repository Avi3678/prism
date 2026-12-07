/**
 * prism_race (early), kept out of server.mjs. It only builds a `prism race --json` command line and runs it through deps.cli: the rule files,
 * the burst, the requests, the masking, every limit and every rule that decides live in Prism's engine (scanner/src/prism_scanner/race.py), and
 * no model decides anything. The tool takes an optional rule NAME and nothing else a request could be built from: no method, path, body,
 * role, count, cookie, header, password or writes switch. The rule is a file the person (or the agent, as a file edit the person can read)
 * wrote in .prism/rules/, and only the person turns writes on, in their own untracked .prism/local.env. An unknown argument is refused.
 */
import { REMOTE_REFUSAL, loopbackUrl, maskSecrets } from "./flow.mjs";

const RACE_MS = 600_000;
const RULE_NAME = /^[a-z0-9][a-z0-9-]{0,62}$/;

export const RACE_TOOLS = [
  {
    name: "prism_race",
    description: "Early. Checks a rule the person stated in a file, like 'a coupon redeems once' or 'stock never goes below zero', saved as .prism/rules/<name>.toml. Prism sends that one request many times at the same instant (at most 20) to the person's own test copy, reads back the state the rule names, and decides by the rule with fixed code, no model. PROVEN only when more requests succeeded than the rule allows and the value read back moved past its limit. A rate limit (429), a server error, a timeout, a session that was not accepted or writes being off read NOT CHECKED, never blocked and never proven; 'held' means the rule did not break in that one burst, not that the app is protected. This sends writes, so it runs only when the PERSON turned writes on in their own untracked .prism/local.env. Loopback only, one rule at a time, no redirect followed, counted against the write cap. You choose only an optional rule name; you cannot write a request, name a role, cookie or credential, or use a shell. To add a rule, write the file for the person to read and commit.",
    inputSchema: { type: "object", additionalProperties: false, properties: {
      name: { type: "string", description: "Optional: one rule's name (the file name in .prism/rules/ without .toml). Default: every rule" },
      url: { type: "string", description: "Optional: an address on this machine, like http://localhost:3000. Without it Prism uses the saved PRISM_APP_URL only when that is on this machine. A remote address is refused: no MCP tool reaches one." } } },
  },
];

const text = (t, isError = false) => ({ content: [{ type: "text", text: maskSecrets(t) }], isError });

const httpUrl = loopbackUrl; // loopback only: no MCP tool ever reaches a remote address

export async function raceCall(name, args, deps) {
  if (args === null || typeof args !== "object" || Array.isArray(args)) return text("The arguments must be an object.", true);
  const extra = Object.keys(args).filter((k) => k !== "url" && k !== "name");
  if (extra.length) return text(`${extra[0].replace(/[^A-Za-z0-9_]/g, "?").slice(0, 30)} is not an argument of this tool. It cannot write a request, widen a limit or turn writes on.`, true);
  if (args.name !== undefined && (typeof args.name !== "string" || !RULE_NAME.test(args.name))) return text("name must be a rule's file name: lower case letters, digits and dashes.", true);
  if (args.url !== undefined && !httpUrl(args.url)) return text(REMOTE_REFUSAL, true);
  const r = await deps.cli(["race", "--json", ...(args.name ? [args.name] : []), ...(args.url ? ["--url", args.url] : [])], RACE_MS);
  if (r?.code === null || r?.code === undefined) return text(`Prism did not finish: ${r?.error ?? "it was stopped"}.`, true);
  let data;
  try {
    data = JSON.parse(r.stdout);
  } catch {
    const said = [r.stdout, r.stderr].filter((s) => s && s.trim()).join("\n").slice(-1500);
    return text(`Prism's race command printed no answer (exit code ${r.code}).${said ? `\n${said}` : ""}`, true);
  }
  if (data.sent === false) return text(`Nothing was sent. ${data.reason}`, true);
  const races = Array.isArray(data.races) ? data.races : [];
  const proven = races.filter((x) => x.verdict === "proven");
  const open = races.filter((x) => x.verdict === "not_checked");
  const head = proven.length ? `PROVEN: ${proven.length} rule${proven.length === 1 ? "" : "s"} broken by Prism's own count: ${proven.map((x) => x.name).join(", ")}.`
    : open.length ? `NOT CHECKED: ${open.length} rule${open.length === 1 ? "" : "s"} could not be checked (see reasons). This is not a pass.`
    : "Held: no rule broke in this one burst. That is not proof it never will.";
  return text(`${head}\n${JSON.stringify(data, null, 2)}`);
}
