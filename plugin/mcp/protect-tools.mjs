/**
 * snare_map, snare_drill, snare_protect_plan: the protect flow for a coding agent, kept out of server.mjs. Each builds a `snare ...`
 * command line and runs it through deps.cli. No tool reaches an address that is not on this machine, downloads anything, runs the deep
 * scan, sends to the person's alert sinks, adds a target or turns blocking on. snare_protect_plan writes Snare's own files only, and
 * its description tells the agent to get the person's yes first.
 */
import { maskSecrets } from "./flow.mjs";

const MAP_MS = 120_000;
const DRILL_MS = 600_000;
const PROTECT_MS = 900_000;
export const KINDS = ["decoy_admin", "callback_credential", "ci_canary", "mcp_decoy", "clone_beacon"];

/** Mirrors the engine's schema.origin_problem: https, a host name (no IP, not localhost), no path, query, user or port but 443. */
export function originProblem(url) {
  if (typeof url !== "string" || !url || url.length > 253) return "origin must be a web address like https://app.example.com.";
  let u;
  try { u = new URL(url); } catch { return "origin is not a valid web address."; }
  if (u.protocol !== "https:") return "origin must start with https://.";
  if (u.username || u.password || /@/.test(url.split("/")[2] ?? "")) return "origin must not carry a user name or password.";
  if (!["", "/"].includes(url.replace(/^https:\/\/[^/?#]*/i, ""))) return "origin must be only the site's address, with no path, query or fragment.";
  if (u.port && u.port !== "443") return "origin must use the standard https port.";
  const host = u.hostname.toLowerCase();
  if (!host || host === "localhost" || host.endsWith(".localhost") || host.startsWith("[")) return "origin must be a public host name, not localhost or an address.";
  if (/^\d{1,3}(\.\d{1,3}){3}$/.test(host)) return "origin must be a host name, not an IP address.";
  if (!/^(?:[a-z0-9-]{1,63}\.)+[a-z0-9-]{2,63}$/.test(host)) return "origin must be a host name like app.example.com.";
  return null;
}

export const PROTECT_TOOLS = [
  {
    name: "snare_map",
    description: "Read-only. Maps the repository the way an attacker would look at it first: routes, admin and internal areas, exports, env and key file names (never their contents), CI workflows and the secrets they name, and agent config (MCP server names only). Writes .snare/map.json; sends nothing.",
    inputSchema: { type: "object", additionalProperties: false, properties: {} },
  },
  {
    name: "snare_drill",
    description: "On this machine only: copies the repository as it is now (committed and uncommitted) to .snare/sandbox, starts the copy on 127.0.0.1 with a throwaway secret and no outbound alert sink, sends one harmless request to each trap and checks each alert. Answers PASS, FAIL or NOT CHECKED per trap and per channel, and writes .snare/drill.json. Never sends to the person's Slack, Discord, webhook or Splunk (that is snare drill --sinks, typed by the person).",
    inputSchema: { type: "object", additionalProperties: false, properties: { keep: { type: "boolean", description: "Keep the sandbox copy afterwards (snare sandbox clean removes it)" } } },
  },
  {
    name: "snare_protect_plan",
    description: "Writes files: ask the person first and call this only after they say yes in the chat. Maps the repository, lists weak points with no model, then plans and installs traps: it writes snare.traps.toml, the traps runtime file, an allowlist and decoy files (Snare's own files, never the app's) and returns the wiring for you to apply to the app. It does not drill (call snare_drill after the wiring is applied). origin is the person's deployed site, as they stated it.",
    inputSchema: { type: "object", additionalProperties: false, properties: {
      origin: { type: "string", description: "The person's deployed site, like https://app.example.com (https, a host name, nothing after it)" },
      add: { type: "array", items: { type: "string", enum: KINDS }, maxItems: 5, description: "Trap kinds to add to an existing plan" },
      near: { type: "string", maxLength: 80, description: "Plain words naming routes to place decoys beside, like billing" },
    } },
  },
];

const text = (t, isError = false) => ({ content: [{ type: "text", text: maskSecrets(String(t).replace(/[\x00-\x08\x0b-\x1f\x7f]/g, "")) }], isError });
const ALLOWED = { snare_map: [], snare_drill: ["keep"], snare_protect_plan: ["origin", "add", "near"] };

/** The argv each tool runs, or { error }. */
export function protectArgv(name, args) {
  if (args === null || typeof args !== "object" || Array.isArray(args)) return { error: "The arguments must be an object." };
  const extra = Object.keys(args).filter((k) => !(ALLOWED[name] ?? []).includes(k));
  if (extra.length) return { error: `${extra[0].replace(/[^A-Za-z0-9_]/g, "?").slice(0, 30)} is not an argument of this tool.` };
  if (name === "snare_map") return { argv: ["map", "--json"] };
  if (name === "snare_drill") {
    if (args.keep !== undefined && typeof args.keep !== "boolean") return { error: "keep must be true or false." };
    return { argv: ["drill", ...(args.keep ? ["--keep"] : [])] };
  }
  const argv = ["protect", "--yes", "--no-drill"];
  if (args.origin !== undefined) {
    const why = originProblem(args.origin);
    if (why) return { error: `origin: ${why}` };
    argv.push("--origin", args.origin);
  }
  if (args.add !== undefined) {
    if (!Array.isArray(args.add) || args.add.length === 0 || args.add.length > 5 || !args.add.every((k) => KINDS.includes(k))) return { error: `add must list kinds from: ${KINDS.join(", ")}.` };
    argv.push("--add", [...new Set(args.add)].join(","));
  }
  if (args.near !== undefined) {
    if (typeof args.near !== "string" || !/^[A-Za-z0-9 ,_-]{1,80}$/.test(args.near)) return { error: "near takes plain words, like billing." };
    argv.push("--near", args.near);
  }
  return { argv };
}

export async function protectCall(name, args, deps) {
  const built = protectArgv(name, args);
  if (built.error) return text(built.error, true);
  const r = await deps.cli(built.argv, name === "snare_drill" ? DRILL_MS : name === "snare_map" ? MAP_MS : PROTECT_MS);
  if (r?.code === null || r?.code === undefined) return text(`Snare did not finish: ${r?.error ?? "it was stopped"}.`, true);
  const said = [r.stdout, r.stderr].filter((s) => s && s.trim()).join("\n").slice(-8000);
  if (name === "snare_map") {
    try {
      return text(JSON.stringify(JSON.parse(r.stdout), null, 2));
    } catch {
      return text(`snare map printed no answer (exit code ${r.code}).${said ? `\n${said}` : ""}`, true);
    }
  }
  return text(`${said || "(no output)"}\nExit code ${r.code}.`, r.code === 1);
}
