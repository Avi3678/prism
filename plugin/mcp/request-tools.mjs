/**
 * snare_request and snare_prove (early), kept out of server.mjs. Both only build a `snare request ...` command line and run it through
 * deps.cli, the same way snare_attack does: the sending, the sign-in, the masking and every limit live in Snare's engine
 * (scanner/src/snare_scanner/request_tool.py and request_prove.py), not here. This file gives the agent no shell and no way to name an
 * address, a cookie, a header, a password, or to turn writes on: the tools have no argument for any of them. Writes are enabled only by the
 * PERSON, in their own untracked .snare/local.env (or their shell). A tool call that names an unknown argument is refused.
 */
import { REMOTE_REFUSAL, loopbackUrl, maskSecrets } from "./flow.mjs";

const ROLES = ["signed_out", "A", "B", "member", "admin"];
const METHODS = ["GET", "HEAD", "OPTIONS", "POST", "PUT", "PATCH", "DELETE"];
const MARKER = /^snare-marker-[0-9a-f]{8}$/;
const SUSPECT_ID = /^s-[0-9a-f]{7}$/;
const NAME = /^[a-z0-9][a-z0-9-]{0,62}$/;
const MAX_JSON = 4_096;
const MAX_CANDIDATE = 7_000;
const SEND_MS = 120_000;
const PROVE_MS = 300_000;

export const REQUEST_TOOLS = [
  {
    name: "snare_request",
    description: "Early. Snare sends ONE request to the person's own app as a role you name, and returns the status, a few headers and a size-limited body excerpt with secrets masked. You name a role (signed_out, A, B, member or admin), never a cookie or password: Snare signs in itself with the test accounts in the person's .snare/local.env, and no credential is ever returned. Only the person's own machine (loopback): a remote address is refused here. Remote staging copies are reached only from a command the person types in their own terminal (snare ... --url ... --allow-remote, after snare staging allow); no MCP tool reaches one. Only the app's own address, no redirect is followed, there is a cap on requests per session, and every request is logged in .snare/request-log.jsonl. GET, HEAD and OPTIONS are free. A write (POST, PUT, PATCH, DELETE) is refused unless the PERSON turned writes on in their own untracked .snare/local.env: you cannot turn it on, and you must not edit that file to do so. A write body must hold {marker} in a text value; Snare replaces it with its own marker and returns it. You get no shell.",
    inputSchema: { type: "object", additionalProperties: false, required: ["role", "path"], properties: {
      role: { type: "string", enum: ROLES, description: "Who sends it: signed_out, or a test account A, B, member or admin (set up by the person)" },
      method: { type: "string", enum: METHODS, description: "Default GET" },
      path: { type: "string", description: "A path on the app, starting with /, like /api/posts/7 (at most 500 characters). Not an address" },
      json: { type: "object", description: "A write's JSON body (at most 4096 bytes). It must hold {marker} in at least one text value" },
      marker: { type: "string", description: "A marker from an earlier write of this session, like snare-marker-1a2b3c4d: only for a DELETE of that record (put {marker} in the path) or a read back of it" },
      url: { type: "string", description: "Optional: an address on this machine, like http://localhost:3000. Without it Snare uses the saved SNARE_APP_URL only when that is on this machine. A remote address is refused: no MCP tool reaches one." } } },
  },
  {
    name: "snare_prove",
    description: "Early. Snare decides PROVEN, NOT PROVEN or NOT CHECKED for a suspect you recorded with snare_suspect, by its own rules and with no model. For a read (candidate kind read): a record is called account A's only when A's own list page shows it for A and not for B or signed out, then a role that should not gets it. For a write (kind write): Snare sends one marked write as the weaker role, and reads back as an authorised role; it is proven only when the marker appears there and was not there before. If the write is refused, it is called not proven only when the same write by the authorised role did show up in the read back. Anything that cannot be completed is NOT CHECKED with the reason, never a pass: say it stays suspected. Writes need the person to have turned them on in their own .snare/local.env. Snare deletes nothing: it names the marked records for the person to remove. Pass suspect and Snare marks it proven only when it proves it. save keeps a proven write as a test that runs again with no model.",
    inputSchema: { type: "object", additionalProperties: false, required: ["candidate"], properties: {
      candidate: { type: "object", description: "kind read: {kind:'read', as:'B'|'signed_out', path:'/api/invoices/4821', list_path:'/invoices', list_link:'/invoices/{id}' (or list_json:'invoices.0.id')}. kind write: {kind:'write', as:<the weaker role>, method:'POST'|'PUT'|'PATCH', path, json:{... '{marker}' ...}, read_back:{as:<authorised role>, path}}. read_back.path may hold {marker} when the app has a route per record" },
      suspect: { type: "string", description: "The suspect id from snare_suspect, like s-1a2b3c4" },
      save: { type: "string", description: "A name (lower case letters, digits, dashes) to keep a PROVEN write as .snare/proofs/<name>.json" },
      url: { type: "string", description: "Optional: an address on this machine, like http://localhost:3000. Without it Snare uses the saved SNARE_APP_URL only when that is on this machine. A remote address is refused: no MCP tool reaches one." } } },
  },
];

const text = (t, isError = false) => ({ content: [{ type: "text", text: maskSecrets(t) }], isError });

const httpUrl = loopbackUrl; // loopback only: no MCP tool ever reaches a remote address

function unknown(args, allowed) {
  const extra = Object.keys(args).filter((k) => !allowed.includes(k));
  return extra.length ? `${extra[0].replace(/[^A-Za-z0-9_]/g, "?").slice(0, 30)} is not an argument of this tool. It cannot widen a limit or turn writes on.` : null;
}

/** One id for this MCP server's life, so the request caps count per session. The agent cannot choose it. */
const sessionOf = (deps) => (deps.requestSession ??= `mcp-${process.pid}-${Date.now().toString(36)}`);

function parse(r) {
  if (r?.code === null || r?.code === undefined) return { error: `Snare did not finish: ${r?.error ?? "it was stopped"}.` };
  try {
    return { data: JSON.parse(r.stdout) };
  } catch {
    const said = [r.stdout, r.stderr].filter((s) => s && s.trim()).join("\n").slice(-1500);
    return { error: `Snare's request command printed no answer (exit code ${r.code}).${said ? `\n${said}` : ""}` };
  }
}

export async function requestCall(name, args, deps) {
  if (args === null || typeof args !== "object" || Array.isArray(args)) return text("The arguments must be an object.", true);
  if (name === "snare_request") {
    const bad = unknown(args, ["role", "method", "path", "json", "marker", "url"]);
    if (bad) return text(bad, true);
    if (!ROLES.includes(args.role)) return text(`role must be one of ${ROLES.join(", ")}.`, true);
    const method = args.method ?? "GET";
    if (!METHODS.includes(method)) return text(`method must be one of ${METHODS.join(", ")}.`, true);
    if (typeof args.path !== "string" || !args.path.startsWith("/") || args.path.length > 500) return text("path must be a path on the app, starting with / (not an address), at most 500 characters.", true);
    if (args.marker !== undefined && !(typeof args.marker === "string" && MARKER.test(args.marker))) return text("marker must be a value Snare made, like snare-marker-1a2b3c4d.", true);
    if (args.url !== undefined && !httpUrl(args.url)) return text(REMOTE_REFUSAL, true);
    let body;
    if (args.json !== undefined) {
      if (args.json === null || typeof args.json !== "object" || Array.isArray(args.json)) return text("json must be an object.", true);
      body = JSON.stringify(args.json);
      if (body.length > MAX_JSON) return text(`json is larger than ${MAX_JSON} bytes.`, true);
    }
    const argv = ["request", "send", "--as", args.role, "--method", method, "--path", args.path, "--session", sessionOf(deps),
      ...(body !== undefined ? ["--json", body] : []), ...(args.marker ? ["--marker", args.marker] : []), ...(args.url ? ["--url", args.url] : [])];
    const { data, error } = parse(await deps.cli(argv, SEND_MS));
    if (error) return text(error, true);
    if (data.sent === false) return text(`Nothing was sent. ${data.reason}`, true);
    return text(JSON.stringify(data, null, 2));
  }
  const bad = unknown(args, ["candidate", "suspect", "save", "url"]);
  if (bad) return text(bad, true);
  if (args.candidate === null || typeof args.candidate !== "object" || Array.isArray(args.candidate)) return text("candidate must be an object with kind read or write.", true);
  const candidate = JSON.stringify(args.candidate);
  if (candidate.length > MAX_CANDIDATE) return text(`candidate is larger than ${MAX_CANDIDATE} characters.`, true);
  if (args.suspect !== undefined && !(typeof args.suspect === "string" && SUSPECT_ID.test(args.suspect))) return text("suspect must be a suspect id like s-1a2b3c4, as snare_suspect list shows.", true);
  if (args.save !== undefined && !(typeof args.save === "string" && NAME.test(args.save))) return text("save must be a name of lower case letters, digits and dashes.", true);
  if (args.url !== undefined && !httpUrl(args.url)) return text(REMOTE_REFUSAL, true);
  const argv = ["request", "prove", "--candidate", candidate, "--session", sessionOf(deps),
    ...(args.suspect ? ["--suspect", args.suspect] : []), ...(args.save ? ["--save", args.save] : []), ...(args.url ? ["--url", args.url] : [])];
  const { data, error } = parse(await deps.cli(argv, PROVE_MS));
  if (error) return text(error, true);
  const head = { proven: "PROVEN by Snare's own proof.", not_proven: "NOT PROVEN: Snare's own proof did not get the flaw (this is not a pass for the whole app; other suspects stand).",
    not_checked: "NOT CHECKED: Snare could not complete the proof. The suspect stays suspected, not proven." }[data.state] ?? "NOT CHECKED.";
  return text(`${head}\n${JSON.stringify(data, null, 2)}`);
}
