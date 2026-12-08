// snare "<words>": plain English, read by a fixed and tested intent table (no model), so the same words always do the same thing.
// Words never reach a shell: each intent builds an argv array for Snare's own dispatcher. An intent that writes, sends, rotates or
// downloads needs a yes. Nothing here reaches an address that is not on this machine, adds a target, or turns blocking on.

export const WORDS_USAGE = `Usage: snare "<what you want, in plain words>"   (or snare ask "<words>")
Examples: snare "protect this app", snare "put a trap on the billing API", snare "what fired this week?", snare "test my traps",
snare "find weak points", snare "rotate everything". Snare prints how it read the words and the command it will run; anything that
writes, sends or downloads asks first.`;

export function normalise(words) {
  return String(words ?? "").toLowerCase().replace(/['’]/g, "").replace(/[^a-z0-9]+/g, " ").replace(/\s+/g, " ").trim();
}

const GENERIC = new Set(["api", "the", "a", "an", "my", "our", "this", "that", "route", "routes", "endpoint", "endpoints", "page", "pages",
  "app", "on", "for", "near", "beside", "around", "to", "in", "at", "of", "next", "put", "add", "set", "trap", "traps", "decoy", "decoys", "please"]);
const has = (re) => (n) => re.test(n);

/** The route word the person named, if it is one of the map's route segments. */
function nearWord(n, segments) {
  const m = /\b(?:trap|traps|decoy|decoys)\b(.*)$/.exec(n);
  if (!m) return null;
  const segs = new Set((segments ?? []).map((s) => String(s).toLowerCase()).filter((s) => s && !s.startsWith(":") && !s.startsWith("[")));
  const words = m[1].split(" ").filter((w) => w && !GENERIC.has(w) && !/^v\d+$/.test(w));
  return words.find((w) => segs.has(w)) ?? null;
}

const KIND_WORDS = [
  [/\bcallback credential\b/, "callback_credential"],
  [/\b(ci canary|canary in ci|canary)\b/, "ci_canary"],
  [/\b(decoy mcp|mcp decoy|fake mcp)\b/, "mcp_decoy"],
  [/\b(admin decoy|decoy admin|fake admin)\b/, "decoy_admin"],
  [/\b(clone beacon|beacon)\b/, "clone_beacon"],
];

export const INTENTS = [
  { id: "traps-off", label: "turn the traps off (you set it; Snare changes nothing)", examples: ["turn traps off", "disable traps", "switch the traps off"],
    match: has(/\b(turn|switch|shut)\b.*\btraps?\b.*\boff\b|\b(disable|stop)\b.*\btraps?\b|\btraps? off\b/), argv: () => [], yes: false,
    print: "To turn every trap off, set SNARE_TRAPS=off in the app's environment and restart it: every trap path then answers as your app's normal 404. Snare changed nothing." },
  { id: "test-alert", label: "send one marked test alert to each sink set in your shell", examples: ["send a test alert", "test alert"],
    match: has(/\btest alert\b/), argv: () => ["traps", "test-alert"], yes: true },
  { id: "drill", label: "drill: prove every trap and alert channel in a sandbox copy", examples: ["test my traps", "drill", "do the traps still work", "check my traps"],
    match: has(/\bdrill\b|\b(test|check|try)\b.*\btraps?\b|\btraps?\b.*\bstill work/), argv: () => ["drill"], yes: false },
  { id: "alerts-week", label: "show what fired in the last 7 days", examples: ["what fired this week?", "alerts this week", "any alerts this week"],
    match: has(/\b(fired|alerts?|tripped|touched)\b.*\b(week|7 days)\b/), argv: () => ["traps", "alerts", "--since", "7d"], yes: false },
  { id: "alerts-day", label: "show what fired in the last 24 hours", examples: ["any alerts", "what fired today", "did anything fire"],
    match: has(/\bany alerts?\b|\bwhat fired\b|\bdid anything (fire|trip)\b|\balerts? today\b|\bfired today\b/), argv: () => ["traps", "alerts", "--since", "24h"], yes: false },
  { id: "list", label: "list your traps", examples: ["list my traps", "what traps do i have", "show my traps"],
    match: has(/\b(list|show)\b.*\btraps?\b|\bwhat traps\b/), argv: () => ["traps", "list"], yes: false },
  { id: "rotate", label: "rotate every honey value, then reprint the decoy files and CI values", examples: ["rotate everything", "new honey values", "rotate the honey values"],
    match: has(/\brotate\b|\bnew honey values?\b/), argv: () => ["traps", "rotate"], then: [["traps", "install"]], yes: true },
  { id: "deep-scan", label: "the deep scan (optional: downloads the pentesting engine, needs Docker and a model key)", examples: ["deep scan", "pentest it", "run a pentest"],
    match: has(/\bdeep scan\b|\bpen ?test\b/), argv: () => ["scan", "--deep"], yes: true, yesFlag: true },
  { id: "add-kind", label: "add one trap kind to your plan", examples: ["add a ci canary", "canary in ci", "decoy mcp", "admin decoy", "clone beacon"],
    match: (n) => { const k = KIND_WORDS.find(([re]) => re.test(n)); return k ? { kind: k[1] } : false; },
    argv: (m) => ["protect", "--add", m.kind], yes: true, yesFlag: true },
  { id: "trap-near", label: "plan decoys next to the routes you named", examples: ["put a trap on the billing api", "trap /api/billing"],
    match: (n, ctx) => { const w = nearWord(n, ctx.routeSegments); return w ? { near: w } : false; },
    argv: (m) => ["protect", "--near", m.near], yes: true, yesFlag: true },
  { id: "protect", label: "protect: map, weak points, traps and a drill", examples: ["protect this app", "set up traps", "defend"],
    match: has(/\bprotect\b|\bset ?up (the )?traps?\b|\bdefend\b|\bplant (some )?traps?\b/), argv: () => ["protect"], yes: true, yesFlag: true },
  { id: "scan", label: "find weak points with no model", examples: ["find weak points", "harden", "scan"],
    match: has(/\bweak points?\b|\bharden\b|^scan\b|\bscan (it|this|the app|my app)\b/), argv: () => ["scan"], yes: false },
  { id: "map", label: "map the app: routes, admin areas, CI and agent config", examples: ["map the app", "where could i be attacked"],
    match: has(/\bmap\b|\bwhere could (i|we|it) be attacked\b|\battack surface\b/), argv: () => ["map"], yes: false },
  { id: "check-access", label: "plan a plain-words access check (snare check --plan)", examples: ["check that account b cant see as invoices"],
    match: has(/\b(check|verify|make sure|ensure|confirm)\b.*\b(see|access|read|view|open|edit|delete)\b|\baccount [ab]\b/), argv: (m, raw) => ["check", raw, "--plan"], yes: false },
];

const STOP = new Set(["a", "an", "the", "my", "this", "that", "to", "of", "on", "in", "it", "i", "do", "is"]);
const tokens = (s) => new Set(normalise(s).split(" ").filter((w) => w && !STOP.has(w)));

function closest(n) {
  const mine = tokens(n);
  const scored = INTENTS.map((it) => {
    let best = 0;
    for (const ex of it.examples) {
      const theirs = tokens(ex);
      const both = [...mine].filter((w) => theirs.has(w)).length;
      const any = new Set([...mine, ...theirs]).size || 1;
      best = Math.max(best, both / any);
    }
    return { it, best };
  });
  return scored.sort((a, b) => b.best - a.best).slice(0, 3).map(({ it }) => `snare "${it.examples[0]}"  (${it.label})`);
}

export function understand(words, { routeSegments = [] } = {}) {
  const raw = String(words ?? "").replace(/[\x00-\x1f\x7f]/g, " ").trim().slice(0, 500);
  const n = normalise(raw);
  if (!n) return { none: true, closest: closest("") };
  for (const it of INTENTS) {
    const m = it.match(n, { routeSegments });
    if (!m) continue;
    const found = typeof m === "object" ? m : {};
    return { intent: it.id, label: it.label, argv: it.argv(found, raw), then: it.then ?? [], yes: it.yes, yesFlag: Boolean(it.yesFlag), print: it.print ?? null };
  }
  return { none: true, closest: closest(n) };
}

const shown = (argv) => argv.map((a) => (/^[A-Za-z0-9_./:,=@-]+$/.test(a) ? a : `"${a.replace(/(["\\$`])/g, "\\$1")}"`)).join(" ");

/** Runs the words: prints how they were read, asks for a yes where needed, then hands each argv to run (Snare's own dispatcher). */
export async function runWords(words, { routeSegments, isTTY = false, ask, run, out = console.log }) {
  const u = understand(words, { routeSegments });
  if (u.none) {
    out(`Snare could not read that. The closest things it understands:\n${u.closest.map((c) => `  ${c}`).join("\n")}`);
    return 2;
  }
  if (u.print) {
    out(`I read this as: ${u.label}.\n${u.print}`);
    return 0;
  }
  const commands = [u.argv, ...u.then];
  out(`I read this as: ${u.label}. Command: ${commands.map((c) => `snare ${shown(c)}`).join(", then ")}`);
  if (u.yes) {
    if (!isTTY) {
      const withYes = commands.map((c, i) => `snare ${shown(i === 0 && u.yesFlag ? [...c, "--yes"] : c)}`).join(", then ");
      out(`This needs your yes. Nothing was run. After you agree, run: ${withYes}`);
      return 0;
    }
    if (!(await ask.confirm("Run it?", false))) { out("Not run."); return 0; }
  }
  let code = 0;
  for (const [i, c] of commands.entries()) {
    code = await run(i === 0 && u.yes && u.yesFlag && c[0] === "protect" ? [...c, "--yes"] : c);
    if (code !== 0 && code !== 1) break;
  }
  return code;
}
