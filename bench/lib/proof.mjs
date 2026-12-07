// Replays a manifest proof against a running app and says whether it holds.
// Proof shape: { steps: [ { as, method, path, headers?, body?, form?, repeat?, expect? } ] }
//   as      "anon", "A", "B" or "admin" (signs in with the manifest's seeded account first)
//   {{i}}   inside strings: the repeat counter, from 1. {{A.email}}: a seeded account field.
//   expect  { status: [200], bodyIncludes: [..], bodyExcludes: [..], json: {"a.b": value}, header: {name: text}, log: {includes: [..]} }
// A proof holds when every request completes and every expectation is met. A step with no expectation only has to complete.
import { request } from "./runner.mjs";

const sub = (v, vars) => {
  if (typeof v === "string") return v.replace(/\{\{([\w.]+)\}\}/g, (_, k) => String(k.split(".").reduce((o, p) => (o == null ? undefined : o[p]), vars) ?? ""));
  if (Array.isArray(v)) return v.map((x) => sub(x, vars));
  if (v && typeof v === "object") return Object.fromEntries(Object.entries(v).map(([k, x]) => [k, sub(x, vars)]));
  return v;
};
const dig = (o, p) => String(p).split(".").reduce((x, k) => (x == null ? undefined : x[k]), o);

function buildRequest(step, vars) {
  const headers = { ...sub(step.headers || {}, vars) };
  let body;
  if (step.body !== undefined) { body = JSON.stringify(sub(step.body, vars)); headers["Content-Type"] ??= "application/json"; }
  else if (step.form !== undefined) { body = new URLSearchParams(sub(step.form, vars)).toString(); headers["Content-Type"] ??= "application/x-www-form-urlencoded"; }
  return { method: step.method || "GET", path: sub(step.path, vars), headers, body };
}

async function signIn(manifest, who, app) {
  const login = manifest.auth.login;
  const vars = { ...manifest.accounts[who] };
  const r = buildRequest({ method: login.method, path: login.path, body: login.body, form: login.form, headers: login.headers }, vars);
  const res = await request({ url: app.url + r.path, method: r.method, headers: r.headers, body: r.body });
  if (res.status >= 400) throw new Error(`sign-in as ${who} failed (${res.status})`);
  if (manifest.auth.type === "cookie") {
    const cookies = [].concat(res.headers["set-cookie"] || []).map((c) => c.split(";")[0]).join("; ");
    if (!cookies) throw new Error(`sign-in as ${who} set no cookie`);
    return { Cookie: cookies };
  }
  const token = dig(JSON.parse(res.body), manifest.auth.tokenPath);
  if (!token) throw new Error(`sign-in as ${who} gave no token`);
  return { [manifest.auth.header || "Authorization"]: (manifest.auth.prefix ?? "Bearer ") + token };
}

function check(expect, res, app) {
  const bad = [];
  if (!expect) return bad;
  if (expect.status && !expect.status.includes(res.status)) bad.push(`status ${res.status}, wanted ${expect.status.join("/")}`);
  for (const s of expect.bodyIncludes || []) if (!res.body.includes(s)) bad.push(`body lacks ${JSON.stringify(s)}`);
  for (const s of expect.bodyExcludes || []) if (res.body.includes(s)) bad.push(`body has ${JSON.stringify(s)}`);
  if (expect.json) {
    let parsed; try { parsed = JSON.parse(res.body); } catch { parsed = undefined; }
    for (const [p, want] of Object.entries(expect.json)) if (JSON.stringify(dig(parsed, p)) !== JSON.stringify(want)) bad.push(`json ${p} is ${JSON.stringify(dig(parsed, p))}`);
  }
  for (const [h, s] of Object.entries(expect.header || {})) if (!String(res.headers[h.toLowerCase()] ?? "").includes(s)) bad.push(`header ${h} lacks ${JSON.stringify(s)}`);
  if (expect.log) for (const s of expect.log.includes || []) if (!app.output().includes(s)) bad.push(`log lacks ${JSON.stringify(s)}`);
  return bad;
}

export async function runProof(manifest, proof, app) {
  const jars = { anon: {} };
  const details = [];
  try {
    for (const step of proof.steps) {
      const as = step.as || "anon";
      if (!(as in jars)) jars[as] = await signIn(manifest, as, app);
      const times = step.repeat || 1;
      for (let i = 1; i <= times; i++) {
        const vars = { i, ...manifest.accounts };
        const r = buildRequest(step, vars);
        const res = await request({ url: app.url + r.path, method: r.method, headers: { ...jars[as], ...r.headers }, body: r.body });
        if (step.expect?.log) await new Promise((x) => setTimeout(x, 150));
        const bad = check(step.expect, res, app);
        if (bad.length) { details.push(`${r.method} ${r.path}${times > 1 ? ` (#${i})` : ""}: ${bad.join("; ")}`); return { holds: false, details }; }
      }
    }
  } catch (e) {
    details.push(String(e.message || e));
    return { holds: false, details };
  }
  return { holds: true, details };
}
