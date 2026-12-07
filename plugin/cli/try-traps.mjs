// prism try --traps: the pieces that start nothing. try.mjs runs the flow. Prism edits only its own sample copy, never a person's app.
import { createHmac } from "node:crypto";
import http from "node:http";

/** What `prism traps plan` and `prism traps install --framework python-http` write beside the sample's server.py. */
export const TRAPS_FILES = ["prism_traps.py", "prism-traps.plan.json", "prism.traps.toml", "prism.traps.gitleaks.toml"];

const TOP_AFTER = "from urllib.parse import parse_qs\n";
const TOP = [
  "import sys as _prism_sys",
  "from pathlib import Path as _PrismPath",
  "_prism_sys.path.insert(0, str(_PrismPath(__file__).resolve().parent))  # prism try: the traps runtime sits beside this file",
  "from prism_traps import load_traps as _prism_load_traps",
  "_PRISM_TRAPS = _prism_load_traps()",
  "",
].join("\n");
const GET_OLD = '    def do_GET(self) -> None:\n        path, user = self.path.split("?", 1)[0], self.user()\n';
const GET_NEW = [
  "    def _prism_gate(self, raw: bytes) -> bool:",
  '        """prism try: the traps runtime answers a trap request itself (True); every other request goes on to the app (False)."""',
  "        answer = _PRISM_TRAPS.wrap_dispatch(lambda *a: None)(self.command, self.path, dict(self.headers), raw, self.client_address[0])",
  "        if answer is None:",
  "            return False",
  "        status, headers, body = answer",
  "        self.send_response(status)",
  "        for name, value in headers:",
  "            self.send_header(name, value)",
  '        self.send_header("Content-Length", str(len(body)))',
  "        self.end_headers()",
  "        self.wfile.write(body)",
  "        return True",
  "",
  "    def do_GET(self) -> None:",
  '        if self._prism_gate(b""):',
  "            return",
  '        path, user = self.path.split("?", 1)[0], self.user()',
  "",
].join("\n");
const POST_OLD = '        raw = self.rfile.read(length).decode("utf-8", errors="ignore")\n';
const POST_NEW = '        body = self.rfile.read(length)\n        if self._prism_gate(body):\n            return\n        raw = body.decode("utf-8", errors="ignore")\n';

function swap(text, oldText, newText, name) {
  const n = text.split(oldText).length - 1;
  if (n !== 1) throw new Error(`the sample changed: expected one ${name}, found ${n}`);
  return text.replace(oldText, () => newText);
}

/** The wiring a coding agent would add, applied to Prism's own sample copy: load the runtime, hand each request to it first. */
export function wireSample(text) {
  if (String(text).includes("_prism_gate")) throw new Error("the sample changed: it is already wired");
  let t = swap(String(text), TOP_AFTER, TOP_AFTER + TOP, "last import line");
  t = swap(t, GET_OLD, GET_NEW, "do_GET start");
  return swap(t, POST_OLD, POST_NEW, "do_POST body read");
}

/** One request to 127.0.0.1 (no proxy, no redirect followed). Resolves {status, body}; status 0 when nothing answers. */
function request({ port, method = "GET", path = "/", headers = {} }) {
  return new Promise((done) => {
    const rq = http.request({ host: "127.0.0.1", port, path, method, headers: { ...Object.fromEntries(Object.entries(headers).filter(([k]) => k.toLowerCase() !== "host")), host: `127.0.0.1:${port}` }, agent: false, timeout: 5000 }, (rs) => {
      const chunks = [];
      rs.on("data", (c) => chunks.push(c));
      rs.on("end", () => done({ status: rs.statusCode ?? 0, body: Buffer.concat(chunks).toString("utf8") }));
      rs.on("error", () => done({ status: 0, body: "" }));
    });
    rq.on("timeout", () => rq.destroy(new Error("timed out")));
    rq.on("error", () => done({ status: 0, body: "" }));
    rq.end();
  });
}

/** The token the traps runtime wants in x-prism-traps-token: HMAC-SHA256(secret, "events-token"), first 32 hex characters. */
export function eventsToken(secret) {
  return createHmac("sha256", secret).update("events-token").digest("hex").slice(0, 32);
}

async function events(port, secret) {
  const a = await request({ port, path: "/__prism_traps/events", headers: { "user-agent": "prism-try", "x-prism-traps-token": eventsToken(secret) } });
  if (a.status !== 200) return null;
  try {
    const data = JSON.parse(a.body);
    return Array.isArray(data?.events) ? data.events : null;
  } catch {
    return null;
  }
}

export const loopbackHttp = { request, events };

export function pickDecoy(planJson) {
  const traps = (planJson?.traps ?? []).filter((t) => t && t.enabled !== false && typeof t.path === "string" && t.path);
  const t = traps.find((x) => x.type === "decoy_document") ?? traps.find((x) => x.type === "decoy_route");
  return t ? { id: t.id, path: t.path, type: t.type } : null;
}

const WHY = {
  probe: "someone asked for a path no real page links to",
  bait: "someone read a decoy document, which no real user ever opens",
  credential: "someone used a honey credential, which exists only inside a decoy",
};

// An alert can carry text an attacker chose: drop control characters (ESC, newlines) and cap the length.
const clean = (v, fallback) => (v == null ? fallback : String(v).replace(/[\x00-\x1f\x7f]/g, "").slice(0, 200));

export function describeAlert(e) {
  const p = e?.unmapped?.prism ?? {};
  const where = clean(e?.http_request?.url?.path, "-");
  const from = clean(e?.src_endpoint?.ip, "an unknown address");
  return `ALERT  ${clean(p.level, "?")}  ${clean(e?.message, "trap touched")}: ${where}, from ${from} (trap ${clean(p.trap_id, "?")}). `
    + `In plain words: ${WHY[p.level] ?? "a trap was touched"}.`;
}

export function verifySummary(text) {
  const lines = String(text).split("\n").map((l) => l.trimEnd()).filter((l) => /^(PASS|FAIL|NOT CHECKED)  \S/.test(l));
  const count = (w) => lines.filter((l) => l.startsWith(`${w}  `)).length;
  return { pass: count("PASS"), fail: count("FAIL"), notChecked: count("NOT CHECKED"), lines };
}
