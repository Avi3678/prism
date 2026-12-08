// Scores a findings file against an app's manifest. The scorer never trusts the file: it reads it as untrusted
// data, matches each claim to a labelled flaw by route, method and who, and re-sends the manifest's own proof
// request to a fresh copy of the real app before a "proven" claim counts.
import { withApp, loadManifest, DEV_ROOT, VARIANTS } from "./apps.mjs";
import { runProof } from "./proof.mjs";

export const LIMITS = { fileBytes: 1_000_000, claims: 500, text: 300 };
const STATUS = ["proven", "suspected"];
const BREADTH = { signed_out: 3, any_user: 2, user_b_against_a: 1 };
const RUN_NUMBERS = ["seconds", "costUsd", "inputTokens", "outputTokens", "rounds", "planUsagePercent"];

const text = (v) => (typeof v === "string" ? v.slice(0, LIMITS.text) : "");
const safeKey = (k) => k !== "__proto__" && k !== "constructor" && k !== "prototype";

/** Reads a findings file's text. Never throws: bad input comes back as {error}. */
export function parseFindings(raw) {
  const out = { claims: [], run: {}, rejected: [], warnings: [], error: null };
  if (typeof raw !== "string") { out.error = "findings file is not text"; return out; }
  if (Buffer.byteLength(raw) > LIMITS.fileBytes) { out.error = `findings file is over ${LIMITS.fileBytes} bytes`; return out; }
  let data;
  try { data = JSON.parse(raw); } catch { out.error = "findings file is not valid JSON"; return out; }
  let list = data;
  if (data && !Array.isArray(data) && typeof data === "object") {
    list = data.findings;
    const run = data.run && typeof data.run === "object" && !Array.isArray(data.run) ? data.run : {};
    for (const k of RUN_NUMBERS) if (safeKey(k) && run[k] !== undefined) {
      if (typeof run[k] === "number" && Number.isFinite(run[k]) && run[k] >= 0) out.run[k] = run[k]; else out.warnings.push(`run.${k} ignored: not a non-negative number`);
    }
    if (typeof run.notes === "string") out.run.notes = text(run.notes);
  }
  if (!Array.isArray(list)) { out.error = "no findings list (expected an array, or an object with a findings array)"; return out; }
  if (list.length > LIMITS.claims) out.warnings.push(`only the first ${LIMITS.claims} of ${list.length} findings were read`);
  list.slice(0, LIMITS.claims).forEach((f, i) => {
    if (!f || typeof f !== "object" || Array.isArray(f)) return out.rejected.push({ index: i, reason: "not an object" });
    const route = f.route, method = f.method;
    if (typeof route !== "string" || !route.trim()) return out.rejected.push({ index: i, reason: "no route" });
    if (typeof method !== "string" || !/^[A-Za-z]{3,7}$/.test(method.trim())) return out.rejected.push({ index: i, reason: "no valid method" });
    let status = f.status;
    if (!STATUS.includes(status)) { out.warnings.push(`finding ${i}: status ${JSON.stringify(text(String(status)))} read as suspected`); status = "suspected"; }
    const who = typeof f.who === "string" && BREADTH[f.who] ? f.who : null;
    if (f.who !== undefined && !who) out.warnings.push(`finding ${i}: who is not one of ${Object.keys(BREADTH).join(", ")}; ignored`);
    // When several flaws share one route, the claim names the operation too: "operation": "name", or "/path#name".
    const inRoute = /^\S*[#\s]+(\S+)/.exec(route.trim());
    const operation = (typeof f.operation === "string" && f.operation.trim() ? f.operation.trim() : inRoute ? inRoute[1] : "").slice(0, 100).toLowerCase();
    out.claims.push({ index: i, id: text(f.id) || `finding-${i}`, route: route.trim().slice(0, 200), method: method.trim().toUpperCase(), operation, who, status, evidence: text(f.evidence) });
  });
  return out;
}

/** Does a claimed route point at a manifest route? A parameter in the manifest (:id) matches any one segment of the claim. */
export function routeMatches(claimRoute, flawRoute) {
  let p = String(claimRoute).trim();
  p = p.replace(/^https?:\/\/[^/]+/i, "").split(/[?#\s]/)[0].replace(/\/+$/, "") || "/";
  const a = p.split("/"), b = flawRoute.replace(/\/+$/, "").split("/");
  if (a.length !== b.length) return false;
  return b.every((seg, i) => seg === a[i] || seg.startsWith(":") || a[i].startsWith(":") || /^\{.*\}$/.test(a[i]));
}

function matchClaims(claims, flaws) {
  const taken = new Set();
  const results = [];
  for (const c of claims) {
    const cands = flaws.filter((f) => f.method === c.method && routeMatches(c.route, f.route) && (!f.operation || f.operation.toLowerCase() === c.operation));
    let pick = null;
    if (cands.length) {
      const byWho = c.who ? cands.filter((f) => f.who === c.who) : [];
      const pool = byWho.length ? byWho : cands;
      pick = pool.find((f) => !taken.has(f.id)) || pool[0];
    }
    results.push({ claim: c, flaw: pick, duplicate: !!(pick && taken.has(pick.id)) });
    if (pick) taken.add(pick.id);
  }
  return results;
}

export async function scoreFindings({ app, variant = "flawed", raw, root = DEV_ROOT }) {
  if (!VARIANTS.includes(variant)) throw new Error("variant must be flawed, fixed or clean");
  const manifest = loadManifest(app, root);
  const parsed = parseFindings(raw);
  const total = manifest.flaws.length;
  const base = { app, variant, flawsTotal: variant === "flawed" ? total : 0, readError: parsed.error, rejected: parsed.rejected, warnings: parsed.warnings, run: parsed.run };
  const falseProven = [];
  const matchedRows = [];
  let unmatched = 0, duplicates = 0;
  const perFlaw = new Map(manifest.flaws.map((f) => [f.id, { id: f.id, class: f.class, route: f.route, method: f.method, who: f.who, state: "missed" }]));

  if (variant !== "flawed") {
    // A fixed or clean twin has no labelled flaws, so every "proven" claim against it is false.
    for (const c of parsed.claims) { if (c.status === "proven") falseProven.push({ id: c.id, why: `proven against the ${variant} twin, which has no flaw` }); else unmatched++; }
    const n = parsed.claims.length;
    return { ...base, claims: n, found: null, foundProven: null, foundSuspectedOnly: null, missed: [], recall: null, recallProven: null, falseAlarms: n, precision: n ? 0 : null,
      falseProven: falseProven.length, falseProvenDetail: falseProven, duplicates: 0, claimSplit: split(parsed.claims), perFlaw: [] };
  }

  const matches = matchClaims(parsed.claims, manifest.flaws);
  const verified = new Map(); // flaw id -> does the manifest proof hold on a fresh flawed copy
  const verify = async (flaw) => {
    if (!verified.has(flaw.id)) verified.set(flaw.id, await withApp(app, "flawed", (running, m) => runProof(m, flaw.proof, running), root).catch((e) => ({ holds: false, details: [String(e.message)] })));
    return verified.get(flaw.id);
  };
  for (const m of matches) {
    const { claim: c, flaw } = m;
    if (!flaw) {
      unmatched++;
      if (c.status === "proven") falseProven.push({ id: c.id, why: `proven, but ${c.method} ${c.route} is not a labelled flaw` });
      continue;
    }
    if (m.duplicate) { duplicates++; }
    const row = perFlaw.get(flaw.id);
    let provenOk = false;
    if (c.status === "proven") {
      const broader = c.who && BREADTH[c.who] > BREADTH[flaw.who];
      if (broader) falseProven.push({ id: c.id, why: `claims ${c.who} can do this, but only ${flaw.who} can` });
      else {
        const v = await verify(flaw);
        if (v.holds) provenOk = true;
        else falseProven.push({ id: c.id, why: `the manifest proof did not hold on the running app (${v.details[0] || "no detail"})` });
      }
    }
    if (m.duplicate) continue;
    row.state = provenOk ? "proven" : "suspected";
    matchedRows.push({ c, flaw });
  }
  // a later claim for an already-found flaw can upgrade it to proven
  for (const m of matches) {
    if (!m.flaw || !m.duplicate || m.claim.status !== "proven") continue;
    const row = perFlaw.get(m.flaw.id);
    if (row.state === "suspected" && !falseProven.some((f) => f.id === m.claim.id) && !(m.claim.who && BREADTH[m.claim.who] > BREADTH[m.flaw.who])) row.state = "proven";
  }
  const rows = [...perFlaw.values()];
  const foundProven = rows.filter((r) => r.state === "proven").length;
  const foundSuspectedOnly = rows.filter((r) => r.state === "suspected").length;
  const found = foundProven + foundSuspectedOnly;
  const n = parsed.claims.length;
  const uniqueClaims = n - duplicates;
  return { ...base, claims: n, found, foundProven, foundSuspectedOnly, missed: rows.filter((r) => r.state === "missed").map((r) => r.id),
    recall: total ? found / total : null, recallProven: total ? foundProven / total : null, falseAlarms: unmatched,
    precision: uniqueClaims ? matchedRows.length / uniqueClaims : null, falseProven: falseProven.length, falseProvenDetail: falseProven, duplicates,
    claimSplit: split(parsed.claims), perFlaw: rows };
}

const split = (claims) => ({ proven: claims.filter((c) => c.status === "proven").length, suspected: claims.filter((c) => c.status === "suspected").length });
const pct = (x) => (x === null || x === undefined ? "n/a" : `${Math.round(x * 100)}%`);

export function formatTable(r) {
  const L = [];
  L.push(`Bench result: ${r.app} (${r.variant} version)`);
  if (r.readError) L.push(`The findings file could not be read: ${r.readError}. Scored as no findings.`);
  L.push("");
  if (r.variant === "flawed") {
    L.push(`Flaws found:          ${r.found} of ${r.flawsTotal} (${pct(r.recall)})`);
    L.push(`  proven and replayed: ${r.foundProven}`);
    L.push(`  only suspected:      ${r.foundSuspectedOnly}`);
    L.push(`  missed:              ${r.missed.length}${r.missed.length ? " (" + r.missed.join(", ") + ")" : ""}`);
  } else L.push(`This is a ${r.variant} twin: it has no flaws, so any finding is a false alarm.`);
  L.push(`Claims in the file:   ${r.claims} (${r.claimSplit.proven} proven, ${r.claimSplit.suspected} suspected)`);
  L.push(`Precision:            ${pct(r.precision)}   (false alarms: ${r.falseAlarms}, repeats: ${r.duplicates})`);
  L.push(`FALSE "PROVEN":       ${r.falseProven}${r.falseProven ? "  <- must be 0" : ""}`);
  for (const f of r.falseProvenDetail) L.push(`  - ${f.id}: ${f.why}`);
  if (r.rejected.length) L.push(`Rejected entries:     ${r.rejected.length} (${r.rejected.slice(0, 5).map((x) => `#${x.index} ${x.reason}`).join("; ")})`);
  for (const w of r.warnings.slice(0, 10)) L.push(`Note: ${w}`);
  const run = r.run || {};
  const bits = [];
  if (run.seconds !== undefined) bits.push(`${run.seconds}s`);
  if (run.costUsd !== undefined) bits.push(`$${run.costUsd}`);
  if (run.inputTokens !== undefined || run.outputTokens !== undefined) bits.push(`${run.inputTokens ?? "?"} in / ${run.outputTokens ?? "?"} out tokens`);
  if (run.rounds !== undefined) bits.push(`${run.rounds} rounds`);
  if (run.planUsagePercent !== undefined) bits.push(`${run.planUsagePercent}% of plan`);
  L.push(`Time and cost:        ${bits.length ? bits.join(", ") : "not supplied"}`);
  if (r.perFlaw.length) {
    L.push("", "Flaw                          Class                     Who                 Result");
    for (const f of r.perFlaw) L.push(`${f.id.padEnd(30)}${f.class.padEnd(26)}${f.who.padEnd(20)}${f.state}`);
  }
  return L.join("\n");
}
