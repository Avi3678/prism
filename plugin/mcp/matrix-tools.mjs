/**
 * snare_matrix (early), kept out of server.mjs. It only builds a `snare matrix --json` command line and runs it through deps.cli: the route
 * list, the requests, the masking, every limit and every proof rule live in Snare's engine (scanner/src/snare_scanner/matrix.py), and no
 * model decides anything. The tool has no argument for a role, a cookie, a header, a password or the writes switch: only the PERSON turns
 * writes on, in their own untracked .snare/local.env. An unknown argument is refused.
 */
import { REMOTE_REFUSAL, loopbackUrl, maskSecrets } from "./flow.mjs";

const MATRIX_MS = 600_000;

export const MATRIX_TOOLS = [
  {
    name: "snare_matrix",
    description: "Early. Snare lists every route of the person's project from its source (Express, Next.js, FastAPI, Flask, OpenAPI), tries each one as signed out, test account A, B and the member and admin accounts that are set, and returns a table of allowed or denied per role. A lower role that succeeds is flagged. Snare's fixed rules (no model) call a flaw PROVEN only when the owner's data came back to the wrong role or a marked write took effect; anything else is a suspect, recorded in .snare/suspects.json. Path parameters come only from record ids Snare has seen, never a guess. Only the person's own machine (loopback), no redirect followed, caps on reads and writes. Writes are tried only when the PERSON turned them on in their own untracked .snare/local.env; otherwise a write route reads 'not checked: writes off'. Routes meant to be open are listed by the person under [matrix] public in snare.scope.toml. You get no shell and you cannot name a role, cookie or credential.",
    inputSchema: { type: "object", additionalProperties: false, properties: {
      url: { type: "string", description: "Optional: an address on this machine, like http://localhost:3000. Without it Snare uses the saved SNARE_APP_URL only when that is on this machine. A remote address is refused: no MCP tool reaches one." } } },
  },
];

const text = (t, isError = false) => ({ content: [{ type: "text", text: maskSecrets(t) }], isError });

const httpUrl = loopbackUrl; // loopback only: no MCP tool ever reaches a remote address

export async function matrixCall(name, args, deps) {
  if (args === null || typeof args !== "object" || Array.isArray(args)) return text("The arguments must be an object.", true);
  const extra = Object.keys(args).filter((k) => k !== "url");
  if (extra.length) return text(`${extra[0].replace(/[^A-Za-z0-9_]/g, "?").slice(0, 30)} is not an argument of this tool. It cannot widen a limit or turn writes on.`, true);
  if (args.url !== undefined && !httpUrl(args.url)) return text(REMOTE_REFUSAL, true);
  const r = await deps.cli(["matrix", "--json", ...(args.url ? ["--url", args.url] : [])], MATRIX_MS);
  if (r?.code === null || r?.code === undefined) return text(`Snare did not finish: ${r?.error ?? "it was stopped"}.`, true);
  let data;
  try {
    data = JSON.parse(r.stdout);
  } catch {
    const said = [r.stdout, r.stderr].filter((s) => s && s.trim()).join("\n").slice(-1500);
    return text(`Snare's matrix command printed no answer (exit code ${r.code}).${said ? `\n${said}` : ""}`, true);
  }
  if (data.sent === false) return text(`Nothing was sent. ${data.reason}`, true);
  const head = data.proven?.length ? `PROVEN: ${data.proven.length} route${data.proven.length === 1 ? "" : "s"} where a lower role got through, by Snare's own rules.`
    : data.suspects?.length ? "No flaw proven. Some routes are suspects (not proven)." : "Nothing proven on the routes Snare could try. This is not a pass for routes it could not try; see not_checked.";
  return text(`${head}\n${JSON.stringify(data, null, 2)}`);
}
