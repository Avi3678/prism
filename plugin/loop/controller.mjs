// The loop controller: a state machine the person's coding agent drives by calling start / next / record / stop. It never calls a model.
// Steps per round: simulate, find (Snare's own code, automatic), fix_and_harden, verify; then it decides whether to go round again.
// Every call returns the whole current state and exactly what to do next ("nextSteps").
import { ID, LIMITS, LedgerError, cleanCheck, cleanFindings, cleanReverse, load, mask, save, setAside } from "./ledger.mjs";

export const DISCLAIMER = "Snare's loop never says your app is secure. It reports what was checked and what was not.";
const KEYS = {
  simulate: ["attack", "reverse"],
  fix_and_harden: ["fixed", "deferred", "notes", "harden"],
  verify: ["attack", "reverse"],
};

const bad = (error, extra = {}) => ({ ...extra, ok: false, error });
const isObj = (v) => v !== null && typeof v === "object" && !Array.isArray(v);

/** Weighted open items; lower is better. null when a part that should be checked was not, so a skipped check never looks like progress. */
export function score(sim, tests, settings) {
  if (!sim?.attack?.ran) return null;
  if (settings.clientCode && !sim.reverse?.ran) return null;
  if (tests?.status === "not_checked") return null;
  let s = 0;
  for (const f of sim.attack.findings) s += f.status === "proven" ? 10 : 1;
  if (tests?.status === "fail") s += 20;
  if (sim.reverse?.ran) {
    for (const v of Object.values(sim.reverse.canaries)) s += v === "recovered" ? 5 : v === "partly" ? 2 : 0;
    s += Object.values(sim.reverse.exposed).reduce((a, b) => a + b, 0);
    if (!sim.reverse.completed) s += 1;
  }
  return s;
}

function openIds(sim) {
  const f = sim?.attack?.ran ? sim.attack.findings : [];
  return { proven: f.filter((x) => x.status === "proven").map((x) => x.id), suspected: f.filter((x) => x.status === "suspected").map((x) => x.id) };
}

/** What the loop checked and did not, in plain words, for the stop result. */
export function summarize(led) {
  const last = led.rounds.at(-1);
  const sim = last?.verify?.sim ?? last?.sim ?? null;
  const checked = [], notChecked = led.notChecked.map((n) => `${n.what}${n.fix ? ` (${n.fix})` : ""}`);
  if (sim?.attack?.ran) checked.push(`attack simulation: ${openIds(sim).proven.length} proven, ${openIds(sim).suspected.length} suspected open findings`);
  else notChecked.push("attack simulation did not run");
  if (!led.settings.clientCode) checked.push("reverse engineering: not applicable, the project ships no client code");
  else if (sim?.reverse?.ran) checked.push(`reverse engineering: analyzer ${sim.reverse.completed ? "completed" : `stopped early (${sim.reverse.limit ?? "limit"})`}; canaries ${JSON.stringify(sim.reverse.canaries)}`);
  else notChecked.push("reverse engineering did not run");
  const t = last?.verify?.tests ?? led.baseline?.tests;
  if (t?.status === "pass" || t?.status === "fail") checked.push(`project tests: ${t.status}`);
  else notChecked.push("project tests were not run");
  const e = last?.verify?.e2e;
  if (e && e.status !== "not_checked") checked.push(`e2e paths: ${e.status}`);
  const h = last?.fix?.harden;
  if (h && h.status !== "not_requested") checked.push(`hardening: ${h.status}${h.detail ? ` (${h.detail})` : ""}`);
  return { checked, notChecked, open: openIds(sim), disclaimer: DISCLAIMER };
}

function note(led, now, kind, text) {
  led.events.push({ at: now, kind, text: mask(text) });
  if (led.events.length > LIMITS.events) led.events.splice(0, led.events.length - LIMITS.events);
}
function missing(led, step, what, fix) {
  if (!led.notChecked.some((n) => n.what === what)) led.notChecked.push({ step, what: mask(what), fix: mask(fix) });
}

function stopWith(led, now, rule, reason, also = []) {
  led.phase = "stopped";
  led.stop = { rule, reason: mask(reason, 400), at: now, also };
}

function instructions(led) {
  const n = led.round, s = led.settings;
  const sim = (extra) => [
    `Simulate: run Snare's attack against your own running app (snare attack --url <your app>), or walk the user paths with your e2e tests trying to abuse them.`,
    `List every flaw with a short id and status "proven" (you saw it work) or "suspected". If snare attack ran, you can send {"attack":{"fromSnareReport":true}} and Snare reads .snare/report/report.json itself.`,
    ...(s.clientCode ? [`This project ships client code: also analyze the release build (REA, if you have it) and report {"reverse":{"ran":true,"completed":true|false,"limit":null,"exposed":{"secrets":0,"endpoints":0},"canaries":{"<canary id>":"recovered"|"partly"|"not"}}}. Never put a canary value in the report, only its id.`] : []),
    `If a part could not run, say so: {"attack":{"ran":false,"notChecked":"why"}}. A part that did not run is NOT CHECKED, never a pass.`,
    ...extra,
  ];
  if (led.phase === "simulate") return sim([`Then call snare_loop_record with step "simulate" and that payload.`]);
  if (led.phase === "fix_and_harden") {
    const o = openIds(led.rounds[n - 1].sim);
    return [
      o.proven.length || o.suspected.length ? `Fix the flaws (proven first): proven ${o.proven.join(", ") || "none"}; suspected ${o.suspected.join(", ") || "none"}. Patch them in your own project.` : "Nothing is open from the simulation. Fix nothing, or fix what you judge worth fixing.",
      s.clientCode ? `Then, only if every proven flaw is fixed and the baseline tests passed, you may ask for hardening ("harden":"apply"). Snare does a dry run first, hardens a COPY, runs the project's tests on the copy, and restores it if they fail. Use "harden":"dry_run" to only preview, or "skip".` : `No client code ships, so there is nothing to harden.`,
      `Then call snare_loop_record with step "fix_and_harden" and {"fixed":[ids],"deferred":[ids],"notes":"...","harden":"skip"|"dry_run"|"apply"}.`,
    ];
  }
  if (led.phase === "verify") {
    return [`Verify: Snare itself will now run the project's tests${s.e2eCommand ? " and e2e paths" : ""}. You re-run the simulators on the changed build.`, ...sim([`Then call snare_loop_record with step "verify" and that payload.`])];
  }
  return [];
}

/** The view every call returns. */
export function view(led, extra = {}) {
  const v = { ok: true, loopId: led.id, rev: led.rev, phase: led.phase, round: led.round, maxRounds: led.settings.maxRounds, nextSteps: instructions(led), ...extra };
  if (led.phase === "stopped") {
    v.stop = { rule: led.stop.rule, reason: led.stop.reason, also: led.stop.also };
    v.result = summarize(led);
    v.nextSteps = [`The loop stopped: ${led.stop.rule}. ${led.stop.reason}`, `Tell the person what was and was not checked (result). ${DISCLAIMER}`];
  }
  if (led.notChecked.length) v.notChecked = led.notChecked.map((n) => `${n.what}${n.fix ? ` -> ${n.fix}` : ""}`);
  return v;
}

const finish = (project, led, now, extra) => { led.rev += 1; led.updatedAt = now; const s = save(project, led); return view(s, extra); };

function parseSim(p, { dir, readReport }) {
  if (!isObj(p)) return bad("The payload must be an object with attack and/or reverse.");
  const out = { attack: null, reverse: null, carried: false };
  if (p.attack !== undefined) {
    if (!isObj(p.attack)) return bad("attack must be an object.");
    if (p.attack.fromSnareReport === true) {
      const r = readReport(dir);
      if (!r) return bad("No readable .snare/report/report.json. Run snare attack first, or list the findings yourself.");
      out.attack = { ran: true, findings: r };
    } else if (p.attack.ran === true) {
      if (!Array.isArray(p.attack.findings)) return bad("attack.findings must be a list of {id, status, title}.");
      const f = cleanFindings(p.attack.findings);
      if (f.length < Math.min(p.attack.findings.length, LIMITS.findings)) return bad(`Every finding needs a unique id like f-1a2b3c4 (letters, digits, . _ : -, at most 64) and status "proven" or "suspected".`);
      if (p.attack.findings.some((x) => !isObj(x) || !["proven", "suspected"].includes(x.status))) return bad(`Every finding's status must be "proven" or "suspected".`);
      out.attack = { ran: true, findings: f };
    } else if (p.attack.ran === false) out.attack = { ran: false, notChecked: mask(p.attack.notChecked ?? "no reason given") };
    else return bad(`attack.ran must be true or false.`);
  }
  if (p.reverse !== undefined) {
    if (!isObj(p.reverse)) return bad("reverse must be an object.");
    if (p.reverse.ran === true && (typeof p.reverse.completed !== "boolean" || !isObj(p.reverse.canaries ?? {}))) return bad("reverse needs completed (true or false) and canaries as {id: recovered|partly|not}.");
    out.reverse = cleanReverse(p.reverse);
    if (!out.reverse) return bad("reverse.ran must be true or false.");
  }
  return out;
}

export async function start(project, opts, deps) {
  const now = deps.now();
  const cur = load(project);
  if (cur.ledger && cur.ledger.phase !== "stopped") return bad("A loop is already running here. Call status, or stop it first.", view(cur.ledger));
  let aside = null;
  if (cur.corrupt) aside = setAside(project, now);
  const maxRounds = opts.maxRounds === undefined ? LIMITS.defaultRounds : opts.maxRounds;
  if (!Number.isInteger(maxRounds) || maxRounds < 1 || maxRounds > LIMITS.maxRounds) return bad(`maxRounds must be a whole number from 1 to ${LIMITS.maxRounds}.`);
  const canaries = opts.canaries ?? [];
  if (!Array.isArray(canaries) || canaries.length > LIMITS.canaries || canaries.some((c) => typeof c !== "string" || !ID.test(c))) return bad("canaries must be a list of ids (letters, digits, . _ : -), never the secret values.");
  const led = { schemaVersion: "snare-loop-1", id: `l-${deps.rand()}`, rev: 0, createdAt: now, updatedAt: now,
    settings: { maxRounds, clientCode: opts.clientCode === true, testCommand: opts.testCommand ?? null, e2eCommand: opts.e2eCommand ?? null, canaries },
    phase: "simulate", round: 1, baseline: null, rounds: [{ n: 1 }], best: null, stale: 0, stop: null, notChecked: [], events: [] };
  if (aside) note(led, now, "corrupt_ledger", `An unreadable ledger was moved aside to ${aside}.`);
  // The baseline is taken before anything changes. Snare runs the tests itself; the agent cannot say they passed.
  const v = deps.verify;
  const chk = v.check();
  let tests = { status: "not_checked", detail: "no test command", fix: "give one with --test-command, like --test-command \"npm test\"" };
  let e2e = null;
  if (!chk.available) tests = { status: "not_checked", detail: chk.reason, fix: chk.fix };
  else tests = await v.runTests({ dir: project });
  if (opts.e2eCommand && chk.available) e2e = await v.runE2e({ dir: project });
  led.baseline = { tests: cleanCheck(tests), e2e: e2e ? cleanCheck(e2e) : null, at: now };
  note(led, now, "baseline", `tests ${tests.status}`);
  if (tests.status === "not_checked") {
    missing(led, "baseline", "project tests were not run, so nothing can be compared", tests.fix ?? "");
    stopWith(led, now, "blocked", `The baseline tests could not be run: ${tests.detail}`);
  } else if (tests.status === "fail") note(led, now, "baseline_fail", "Baseline tests fail: fixing is allowed, hardening is not.");
  led.rounds = [{ n: 1 }];
  return finish(project, led, now);
}

export function status(project) {
  const cur = load(project);
  if (cur.missing) return bad("No loop here. Start one with snare loop start.");
  if (cur.corrupt) return bad(`The loop ledger cannot be used (${cur.corrupt}). Snare did not change it. Start a new loop to move it aside.`);
  return view(cur.ledger);
}

export async function record(project, step, payload, deps) {
  const cur = load(project);
  if (cur.missing) return bad("No loop here. Start one with snare loop start.");
  if (cur.corrupt) return bad(`The loop ledger cannot be used (${cur.corrupt}). Snare did not change it.`);
  const led = cur.ledger;
  if (led.phase === "stopped") return bad("The loop has stopped.", view(led));
  if (step !== led.phase) return bad(`The loop is waiting for step "${led.phase}", not "${step}".`, view(led));
  if (!isObj(payload)) return bad("The payload must be a JSON object.", view(led));
  if (payload.rev !== undefined && payload.rev !== led.rev) return bad(`Stale call: the ledger is at rev ${led.rev}, you sent rev ${payload.rev}. Call status.`, view(led));
  const unknown = Object.keys(payload).filter((k) => k !== "rev" && !KEYS[step].includes(k));
  if (unknown.length) return bad(`Unknown field${unknown.length > 1 ? "s" : ""} for ${step}: ${unknown.map((k) => mask(k, 30)).join(", ")}. Allowed: ${KEYS[step].join(", ")}.`, view(led));
  const now = deps.now();
  const r = led.rounds[led.round - 1];

  if (step === "simulate") {
    const sim = parseSim(payload, deps);
    if (sim.ok === false) return { ...view(led), ok: false, error: sim.error };
    if (!sim.attack && !sim.reverse) return bad("Report attack and/or reverse.", view(led));
    r.sim = sim;
    r.found = openIds(sim); // the find step: Snare's code, not the agent's
    const none = !sim.attack?.ran && !(led.settings.clientCode && sim.reverse?.ran);
    if (!sim.attack?.ran) missing(led, "simulate", "attack simulation did not run", sim.attack?.notChecked ?? "report attack findings");
    if (none) {
      stopWith(led, now, "blocked", "No simulator could run, so nothing was checked.");
      return finish(project, led, now);
    }
    note(led, now, "find", `round ${led.round}: ${r.found.proven.length} proven, ${r.found.suspected.length} suspected`);
    if (led.best === null) { const s0 = score(sim, led.baseline.tests, led.settings); if (s0 !== null) led.best = s0; }
    led.phase = "fix_and_harden";
    return finish(project, led, now);
  }

  if (step === "fix_and_harden") {
    const open = new Set([...r.found.proven, ...r.found.suspected]);
    const fixed = [...new Set(payload.fixed ?? [])], deferred = [...new Set(payload.deferred ?? [])];
    for (const l of [fixed, deferred]) if (!Array.isArray(l) || l.some((x) => typeof x !== "string" || !open.has(x))) return bad("fixed and deferred must list ids from this round's findings.", view(led));
    const mode = payload.harden ?? "skip";
    if (!["skip", "dry_run", "apply"].includes(mode)) return bad(`harden must be "skip", "dry_run" or "apply".`, view(led));
    const fix = { fixed, deferred, notes: mask(payload.notes ?? ""), harden: { status: "not_requested", detail: "", changes: 0, dir: null } };
    if (mode !== "skip") {
      const h = fix.harden, hd = deps.harden;
      const unfixed = r.found.proven.filter((x) => !fixed.includes(x));
      const chk = hd.check();
      if (!led.settings.clientCode) { h.status = "not_offered"; h.detail = "this project ships no client code"; }
      else if (unfixed.length) { h.status = "refused"; h.detail = `fix the proven flaws first: ${unfixed.join(", ")}`; }
      else if (led.baseline.tests.status !== "pass") { h.status = "refused"; h.detail = "the baseline tests did not pass, so a hardened build cannot be compared"; }
      else if (!chk.available) { h.status = "not_checked"; h.detail = chk.reason; missing(led, "fix_and_harden", "hardening was not run", chk.fix); }
      else {
        const dry = await hd.dryRun({ dir: deps.dir });
        h.changes = dry.changes ?? 0;
        if (!dry.ok) { h.status = "failed"; h.detail = `dry run failed: ${dry.note ?? ""}`; }
        else if (mode === "dry_run") { h.status = "not_requested"; h.detail = `dry run only: ${h.changes} changes would be made`; }
        else {
          const ap = await hd.apply({ dir: deps.dir });
          if (!ap.ok) { h.status = "failed"; h.detail = `hardening failed: ${ap.note ?? ""}`; }
          else {
            h.dir = ap.dir;
            const t = await deps.verify.runTests({ dir: ap.dir });
            if (t.status === "pass") { h.status = "kept"; h.detail = "tests pass on the hardened copy; it is in a copy and is not promoted into your project"; }
            else {
              const rs = await hd.restore({ dir: ap.dir });
              h.status = rs.ok ? "restored" : "restore_failed";
              h.detail = `tests ${t.status} on the hardened copy; ${rs.ok ? "restored" : `restore failed: ${rs.note ?? ""}. Delete the copy by hand`}`;
            }
          }
        }
      }
      note(led, now, "harden", `${h.status}: ${h.detail}`);
    }
    r.fix = fix;
    led.phase = "verify";
    return finish(project, led, now);
  }

  // verify: Snare runs the project's tests and e2e itself; the agent re-runs the simulators.
  const sim = parseSim(payload, deps);
  if (sim.ok === false) return { ...view(led), ok: false, error: sim.error };
  if (!sim.attack && !sim.reverse) return bad("Report attack and/or reverse.", view(led));
  const tests = deps.verify.check().available ? await deps.verify.runTests({ dir: deps.dir }) : { status: "not_checked", detail: "tests cannot run" };
  const e2e = led.baseline.e2e ? await deps.verify.runE2e({ dir: deps.dir }) : null;
  r.verify = { tests: cleanCheck(tests), e2e: e2e ? cleanCheck(e2e) : null, sim };
  const sc = score(sim, r.verify.tests, led.settings);
  r.score = sc;
  if (sc !== null && (led.best === null || sc < led.best)) { led.best = sc; led.stale = 0; } else led.stale += 1;
  const fired = [];
  const o = openIds(sim);
  const canaryOk = !led.settings.clientCode || (sim.reverse?.ran && sim.reverse.completed && led.settings.canaries.length > 0 && led.settings.canaries.every((c) => sim.reverse.canaries[c] === "not"));
  if (sim.attack?.ran && o.proven.length === 0 && r.verify.tests.status === "pass" && (!e2e || e2e.status === "pass") && canaryOk) fired.push("converged");
  if (!sim.attack?.ran || r.verify.tests.status === "not_checked" || (led.settings.clientCode && !sim.reverse?.ran)) fired.push("blocked");
  if (led.stale >= 2) fired.push("not_improving");
  if (led.round >= led.settings.maxRounds) fired.push("round_limit");
  if (sim.attack && !sim.attack.ran) missing(led, "verify", "attack simulation did not run", sim.attack.notChecked);
  if (r.verify.tests.status === "not_checked") missing(led, "verify", "project tests were not run", "check --test-command");
  if (led.settings.clientCode && led.settings.canaries.length === 0) missing(led, "verify", "no canaries were planted, so canary recovery was not scored", "plant canaries and start the loop with --canary <id>");
  if (fired.length) {
    const why = { converged: "No proven findings, the project tests pass, and no canary was recovered.", blocked: "A step could not run, so this is NOT CHECKED, not a pass.",
      not_improving: "The score has not improved for 2 rounds.", round_limit: `The round limit of ${led.settings.maxRounds} was reached.` };
    r.decision = `stop: ${fired[0]}`;
    stopWith(led, now, fired[0], why[fired[0]], fired.slice(1));
  } else {
    r.decision = "go round again";
    led.round += 1;
    led.rounds.push({ n: led.round, sim: { ...sim, carried: true }, found: o });
    led.phase = "fix_and_harden";
  }
  return finish(project, led, now);
}

export function stop(project, reason, deps) {
  const cur = load(project);
  if (cur.missing) return bad("No loop here.");
  if (cur.corrupt) return bad(`The loop ledger cannot be used (${cur.corrupt}).`);
  if (cur.ledger.phase === "stopped") return view(cur.ledger);
  const now = deps.now();
  stopWith(cur.ledger, now, "stopped_by_you", reason || "You stopped the loop.");
  return finish(project, cur.ledger, now);
}
export { LedgerError };
