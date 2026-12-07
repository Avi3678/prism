// The loop's ledger: .prism/loop/ledger.json. Versioned JSON, written atomically, size-limited, with secrets masked, and read as hostile
// input: the file may be corrupted or planted, so it is rebuilt field by field from a schema and never trusted as written.
import { closeSync, existsSync, fsyncSync, lstatSync, mkdirSync, openSync, readFileSync, renameSync, unlinkSync, writeFileSync, writeSync } from "node:fs";
import path from "node:path";
import { randomBytes } from "node:crypto";

export const SCHEMA = "prism-loop-1";
export const LIMITS = {
  fileBytes: 1_000_000, string: 300, findings: 200, canaries: 50, rounds: 10, events: 200, ids: 200, exposedKinds: 20, count: 1_000_000, maxRounds: 10, defaultRounds: 5,
};
export const PHASES = ["simulate", "fix_and_harden", "verify", "stopped"];
export const RULES = ["converged", "not_improving", "blocked", "round_limit", "stopped_by_you"];
export const ID = /^[A-Za-z0-9][A-Za-z0-9._:-]{0,63}$/;
const FINDING_STATUS = ["proven", "suspected"];
const CANARY_STATE = ["recovered", "partly", "not"];
const CHECK_STATUS = ["pass", "fail", "not_checked"];

const MASKS = [
  [/-----BEGIN [A-Z ]*PRIVATE KEY-----[\s\S]*?(?:-----END[^-]*-----|$)/g, "[masked]"],
  [/\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]*/g, "[masked]"],
  [/\b(?:Bearer|Basic)\s+[A-Za-z0-9._~+/=-]{12,}/gi, "[masked]"],
  [/\b(?:sk|pk|rk|ghp|gho|ghs|ghu|github_pat|xox[abprs]|AKIA|ASIA|AIza)[-_A-Za-z0-9]{12,}/g, "[masked]"],
  [/((?:password|passwd|secret|token|api[_-]?key|apikey|authorization|cookie)["']?\s*[:=]\s*)(["']?)[^\s"',;]{4,}/gi, "$1$2[masked]"],
  [/\b[A-Za-z0-9]{40,}\b/g, "[masked]"],
];

/** Hides anything that looks like a key, token, password or private key, and cuts the text to one short line. */
export function mask(value, max = LIMITS.string) {
  let s = String(value ?? "").replace(/[\u0000-\u001f\u007f]+/g, " ");
  for (const [re, to] of MASKS) s = s.replace(re, to);
  return s.length > max ? `${s.slice(0, max - 1)}…` : s;
}

const isObj = (v) => v !== null && typeof v === "object" && !Array.isArray(v);
const own = (o, k) => Object.prototype.hasOwnProperty.call(o, k);
const int = (v, lo, hi, d = 0) => (Number.isInteger(v) && v >= lo && v <= hi ? v : d);
const oneOf = (v, list, d) => (list.includes(v) ? v : d);
const idList = (v) => (Array.isArray(v) ? [...new Set(v.filter((x) => typeof x === "string" && ID.test(x)))].slice(0, LIMITS.ids) : []);
const when = (v) => (typeof v === "string" && /^\d{4}-\d\d-\d\dT[\d:.]+Z$/.test(v) ? v : null);

export function cleanCheck(v) {
  if (!isObj(v)) return null;
  const c = { status: oneOf(v.status, CHECK_STATUS, "not_checked"), detail: mask(v.detail ?? "") };
  if (typeof v.fix === "string") c.fix = mask(v.fix);
  return c;
}

export function cleanFindings(v) {
  if (!Array.isArray(v)) return [];
  const seen = new Set(), out = [];
  for (const f of v) {
    if (!isObj(f) || typeof f.id !== "string" || !ID.test(f.id) || seen.has(f.id)) continue;
    seen.add(f.id);
    out.push({ id: f.id, status: oneOf(f.status, FINDING_STATUS, "suspected"), title: mask(f.title ?? "") });
    if (out.length >= LIMITS.findings) break;
  }
  return out;
}

export function cleanReverse(v) {
  if (!isObj(v) || v.ran !== true) return v?.ran === false ? { ran: false, notChecked: mask(v.notChecked ?? "") } : null;
  const exposed = {};
  if (isObj(v.exposed)) {
    for (const k of Object.keys(v.exposed).filter((k) => /^[a-z][a-z0-9_]{0,29}$/.test(k)).slice(0, LIMITS.exposedKinds)) exposed[k] = int(v.exposed[k], 0, LIMITS.count);
  }
  const canaries = {};
  if (isObj(v.canaries)) {
    for (const k of Object.keys(v.canaries).filter((k) => ID.test(k)).slice(0, LIMITS.canaries)) canaries[k] = oneOf(v.canaries[k], CANARY_STATE, "not");
  }
  return { ran: true, completed: v.completed === true, limit: v.limit ? mask(v.limit, 120) : null, exposed, canaries };
}

function cleanSim(v) {
  if (!isObj(v)) return null;
  const attack = isObj(v.attack) ? (v.attack.ran === true ? { ran: true, findings: cleanFindings(v.attack.findings) } : { ran: false, notChecked: mask(v.attack.notChecked ?? "") }) : null;
  return { attack, reverse: cleanReverse(v.reverse), carried: v.carried === true };
}

function cleanHarden(v) {
  if (!isObj(v)) return null;
  return { status: oneOf(v.status, ["not_requested", "not_offered", "refused", "not_checked", "kept", "restored", "restore_failed", "failed"], "not_checked"),
    detail: mask(v.detail ?? ""), changes: int(v.changes, 0, LIMITS.count), dir: typeof v.dir === "string" ? mask(v.dir, 200) : null };
}

function cleanRound(r, n) {
  if (!isObj(r)) return null;
  const out = { n, sim: cleanSim(r.sim) };
  out.found = isObj(r.found) ? { proven: idList(r.found.proven), suspected: idList(r.found.suspected) } : null;
  out.fix = isObj(r.fix) ? { fixed: idList(r.fix.fixed), deferred: idList(r.fix.deferred), notes: mask(r.fix.notes ?? ""), harden: cleanHarden(r.fix.harden) } : null;
  out.verify = isObj(r.verify) ? { tests: cleanCheck(r.verify.tests), e2e: cleanCheck(r.verify.e2e), sim: cleanSim(r.verify.sim) } : null;
  out.score = Number.isInteger(r.score) && r.score >= 0 && r.score <= 1e9 ? r.score : null;
  out.decision = typeof r.decision === "string" ? mask(r.decision, 200) : null;
  return out;
}

/** Rebuilds a ledger from untrusted JSON. Returns null when the shape is wrong; unknown fields are dropped, never copied. */
export function sanitize(raw) {
  if (!isObj(raw) || raw.schemaVersion !== SCHEMA || typeof raw.id !== "string" || !ID.test(raw.id)) return null;
  const s = isObj(raw.settings) ? raw.settings : {};
  const led = {
    schemaVersion: SCHEMA, id: raw.id, rev: int(raw.rev, 0, 1e9), createdAt: when(raw.createdAt), updatedAt: when(raw.updatedAt),
    settings: {
      maxRounds: int(s.maxRounds, 1, LIMITS.maxRounds, LIMITS.defaultRounds), clientCode: s.clientCode === true,
      testCommand: typeof s.testCommand === "string" ? mask(s.testCommand, 200) : null, e2eCommand: typeof s.e2eCommand === "string" ? mask(s.e2eCommand, 200) : null,
      canaries: idList(s.canaries).slice(0, LIMITS.canaries),
    },
    phase: oneOf(raw.phase, PHASES, null), round: int(raw.round, 0, LIMITS.rounds),
    baseline: isObj(raw.baseline) ? { tests: cleanCheck(raw.baseline.tests), e2e: cleanCheck(raw.baseline.e2e), at: when(raw.baseline.at) } : null,
    rounds: [], best: Number.isInteger(raw.best) && raw.best >= 0 ? raw.best : null, stale: int(raw.stale, 0, LIMITS.rounds),
    stop: null, notChecked: [], events: [],
  };
  if (!led.phase || !led.createdAt || !led.updatedAt) return null;
  if (!Array.isArray(raw.rounds) || raw.rounds.length > LIMITS.rounds) return null;
  for (const [i, r] of raw.rounds.entries()) {
    const c = cleanRound(r, i + 1);
    if (!c) return null;
    led.rounds.push(c);
  }
  if (isObj(raw.stop)) {
    led.stop = { rule: oneOf(raw.stop.rule, RULES, "blocked"), reason: mask(raw.stop.reason ?? "", 400), at: when(raw.stop.at),
      also: Array.isArray(raw.stop.also) ? raw.stop.also.filter((x) => RULES.includes(x)) : [] };
  }
  if ((led.phase === "stopped") !== (led.stop !== null)) return null;
  if (Array.isArray(raw.notChecked)) {
    for (const n of raw.notChecked.slice(0, 50)) if (isObj(n)) led.notChecked.push({ step: mask(n.step ?? "", 40), what: mask(n.what ?? ""), fix: mask(n.fix ?? "") });
  }
  if (Array.isArray(raw.events)) {
    for (const e of raw.events.slice(-LIMITS.events)) if (isObj(e)) led.events.push({ at: when(e.at), kind: mask(e.kind ?? "", 40), text: mask(e.text ?? "") });
  }
  return led;
}

const dirOf = (project) => path.join(project, ".prism", "loop");
export const ledgerPath = (project) => path.join(dirOf(project), "ledger.json");

function refuseLinks(project) {
  for (const p of [path.join(project, ".prism"), dirOf(project), ledgerPath(project)]) {
    let st;
    try { st = lstatSync(p); } catch { continue; }
    if (st.isSymbolicLink()) throw new LedgerError(`${p} is a link; Prism will not follow it`);
  }
}

export class LedgerError extends Error {}

/** { ledger } or { missing: true } or { corrupt: reason }. Never throws for a bad file. */
export function load(project) {
  const p = ledgerPath(project);
  try {
    refuseLinks(project);
  } catch (e) {
    return { corrupt: e.message };
  }
  if (!existsSync(p)) return { missing: true };
  try {
    const st = lstatSync(p);
    if (!st.isFile()) return { corrupt: "the ledger is not a plain file" };
    if (st.size > LIMITS.fileBytes) return { corrupt: `the ledger is larger than ${LIMITS.fileBytes} bytes` };
    const ledger = sanitize(JSON.parse(readFileSync(p, "utf8")));
    return ledger ? { ledger } : { corrupt: "the ledger is not in the shape Prism writes" };
  } catch {
    return { corrupt: "the ledger could not be read as JSON" };
  }
}

/** Writes the whole ledger to a new file in the same folder, flushes it, and renames it over the old one. */
export function save(project, ledger) {
  refuseLinks(project);
  const clean = sanitize(ledger);
  if (!clean) throw new LedgerError("refusing to write a ledger that does not pass its own checks");
  clean.events = clean.events.slice(-LIMITS.events);
  const text = `${JSON.stringify(clean, null, 2)}\n`;
  if (Buffer.byteLength(text) > LIMITS.fileBytes) throw new LedgerError("the ledger would be larger than its size limit");
  const dir = dirOf(project);
  mkdirSync(dir, { recursive: true, mode: 0o700 });
  const ignore = path.join(project, ".prism", ".gitignore");
  if (!existsSync(ignore)) writeFileSync(ignore, "*\n", { flag: "wx", mode: 0o644 }); // a ledger is never committed
  const tmp = path.join(dir, `.ledger-${randomBytes(6).toString("hex")}.tmp`);
  const fd = openSync(tmp, "wx", 0o600);
  try {
    writeSync(fd, text);
    fsyncSync(fd);
  } catch (e) {
    closeSync(fd);
    try { unlinkSync(tmp); } catch { /* already gone */ }
    throw e;
  }
  closeSync(fd);
  renameSync(tmp, ledgerPath(project));
  return clean;
}

/** Moves an unreadable ledger aside (never deletes it) so a new loop can start. */
export function setAside(project, now) {
  const p = ledgerPath(project);
  const to = `${p}.corrupt-${now.replace(/[^0-9]/g, "")}`;
  try { renameSync(p, to); } catch { /* nothing there, or it is a link: save() will refuse */ }
  return to;
}
