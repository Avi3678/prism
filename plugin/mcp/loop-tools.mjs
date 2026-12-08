// The loop's two MCP tools, kept out of server.mjs. The core is plugin/loop (packaged as engine/loop, so ../loop works in both places).
import { loopApi } from "../loop/index.mjs";

const MAX_ROUNDS = 10;
const ID = /^[A-Za-z0-9][A-Za-z0-9._:-]{0,63}$/;
const STEPS = ["simulate", "fix_and_harden", "verify", "stop"];
const MAX_PAYLOAD_CHARS = 100_000;

export const LOOP_TOOLS = [
  {
    name: "snare_loop_next",
    description: "Where the Snare loop is, and exactly what to do next. The loop: simulate how an AI would attack or reverse engineer the person's own app, find the weak points, fix them and harden what ships, run the project's tests, repeat. With no loop yet and a start object, this starts one and Snare runs the project's tests as the baseline before any change. Local only; it calls no model. It never says the app is secure: it names the stop rule and what was NOT CHECKED. Early.",
    inputSchema: { type: "object", additionalProperties: false, properties: {
      start: { type: "object", additionalProperties: false, description: "Only to begin a new loop here",
        properties: {
          max_rounds: { type: "integer", minimum: 1, maximum: MAX_ROUNDS, description: `Round limit, 1 to ${MAX_ROUNDS}, default 5` },
          test_command: { type: "string", maxLength: 200, description: "The project's own test command in plain words, like npm test (no shell characters). Default: npm test if package.json has a test script" },
          e2e_command: { type: "string", maxLength: 200, description: "Optional e2e command, plain words" },
          client_code: { type: "boolean", description: "True if the project ships code to other people's machines (a web bundle, an app): turns on reverse engineering and hardening" },
          canaries: { type: "array", maxItems: 50, items: { type: "string", maxLength: 64 }, description: "Ids of canaries your build planted, never their values" } } } } },
  },
  {
    name: "snare_loop_record",
    description: "Reports one finished step to the Snare loop and returns the new state with the next steps. step is the one snare_loop_next asked for: simulate (attack and reverse results), fix_and_harden (the ids you fixed, and whether to harden), or verify (the re-run of the simulators; Snare runs the project's tests itself), or stop. Snare decides the stop rule; you cannot report tests as passing.",
    inputSchema: { type: "object", additionalProperties: false, required: ["step"], properties: {
      step: { type: "string", enum: STEPS },
      payload: { type: "object", description: "simulate and verify: {attack:{ran,findings:[{id,status:proven|suspected,title}]} or {fromSnareReport:true}, reverse:{ran,completed,limit,exposed:{kind:count},canaries:{id:recovered|partly|not}}}. fix_and_harden: {fixed:[ids],deferred:[ids],notes,harden:skip|dry_run|apply}. stop: {reason}" },
      rev: { type: "integer", minimum: 0, description: "Optional: the rev from the last state; a stale call is refused" } } },
  },
];

const text = (v) => ({ content: [{ type: "text", text: JSON.stringify(v, null, 2).slice(0, 60_000) }], isError: v.ok === false });
const err = (t) => text({ ok: false, error: t });

/** deps.loopDir is the project folder; deps.loopOver swaps adapters in tests. */
export async function loopCall(name, args, deps) {
  const api = loopApi(deps.loopDir, deps.loopOver ?? {});
  if (name === "snare_loop_next") {
    if (args.start === undefined) return text(await api.status());
    const s = args.start;
    if (s === null || typeof s !== "object" || Array.isArray(s)) return err("start must be an object.");
    const extra = Object.keys(s).filter((k) => !["max_rounds", "test_command", "e2e_command", "client_code", "canaries"].includes(k));
    if (extra.length) return err("start has fields Snare does not know.");
    if (s.max_rounds !== undefined && !(Number.isInteger(s.max_rounds) && s.max_rounds >= 1 && s.max_rounds <= MAX_ROUNDS)) return err(`max_rounds must be a whole number from 1 to ${MAX_ROUNDS}.`);
    for (const k of ["test_command", "e2e_command"]) if (s[k] !== undefined && !(typeof s[k] === "string" && s[k].length <= 200)) return err(`${k} must be a short string.`);
    if (s.canaries !== undefined && !(Array.isArray(s.canaries) && s.canaries.length <= 50 && s.canaries.every((c) => typeof c === "string" && ID.test(c)))) return err("canaries must be a list of ids, never secret values.");
    const cur = await api.status();
    if (cur.ok && cur.phase !== "stopped") return text(cur);
    return text(await api.start({ maxRounds: s.max_rounds, testCommand: s.test_command, e2eCommand: s.e2e_command, clientCode: s.client_code === true, canaries: s.canaries }));
  }
  if (!STEPS.includes(args.step)) return err(`step must be one of ${STEPS.join(", ")}.`);
  if (args.payload !== undefined && (args.payload === null || typeof args.payload !== "object" || Array.isArray(args.payload))) return err("payload must be an object.");
  if (args.rev !== undefined && !(Number.isInteger(args.rev) && args.rev >= 0)) return err("rev must be a whole number.");
  if (JSON.stringify(args.payload ?? {}).length > MAX_PAYLOAD_CHARS) return err("payload is too large.");
  if (args.step === "stop") return text(await api.stop(typeof args.payload?.reason === "string" ? args.payload.reason.slice(0, 200) : undefined));
  return text(await api.record(args.step, { ...(args.payload ?? {}), ...(args.rev !== undefined ? { rev: args.rev } : {}) }));
}
