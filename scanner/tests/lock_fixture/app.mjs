// A tiny loopback app for the lock tests: invoices (a read flaw), posts (a write flaw) and a coupon (a race), in three versions.
//   node app.mjs <port> flawed | fixed | overblock [salt]
// flawed: any signed-in account reads any invoice, and a visitor can publish. fixed: only the owner reads, only an admin publishes.
// overblock: the "fix" refuses everyone, the owner and the admin too. The coupon: flawed checks, waits, then writes (a burst gets several credits);
// fixed checks and writes in one step. The passwords are made up for the tests and appear only here.
import http from "node:http";
import crypto from "node:crypto";

const [port, mode] = [Number(process.argv[2]), process.argv[3] || "flawed"];
const USERS = { ana: { password: "fixture-pass-ana", role: "A" }, ben: { password: "fixture-pass-ben", role: "B" }, root: { password: "fixture-pass-root", role: "admin" } };
const INVOICES = { 4821: { owner: "ana", email: "ana@example.test", total: 120045 }, 7733: { owner: "ben", email: "ben@example.test", total: 987654 } };
const sessions = new Map();
const posts = [];
// /sso/<user> stands in for a single sign-on bounce: it signs the person in with no form and no password. Its session ids come from the user
// and the optional salt, so a restarted copy with the SAME salt still accepts a saved session, and one with another salt (the app "forgot" it) does not.
const salt = process.argv[4] || "";
let ssoVisits = 0;
for (const name of Object.keys(USERS)) sessions.set(crypto.createHash("sha256").update(`${salt}:${name}`).digest("hex").slice(0, 16), name);
const coupon = { redeemed: new Set(), credits: 0 };

// FIXTURE_AUTH=json-cookie | json-bearer: POST /api/login takes {username, password} as JSON (an app with no form). json-cookie answers with a session
// cookie; json-bearer answers with {"data": {"token": "fixture-token-<sid>"}} and sets no cookie, and the app then accepts ONLY that bearer token.
const AUTH = process.env.FIXTURE_AUTH || "";
const sidOf = (name) => crypto.createHash("sha256").update(`${salt}:${name}`).digest("hex").slice(0, 16);
const who = (req) => AUTH === "json-bearer"
  ? sessions.get(/^Bearer fixture-token-([a-f0-9]+)$/.exec(req.headers.authorization || "")?.[1] ?? "")
  : sessions.get(/sid=([a-f0-9]+)/.exec(req.headers.cookie || "")?.[1] ?? "");
const send = (res, status, body, type = "application/json", extra = {}) => {
  res.writeHead(status, { "content-type": type, ...extra });
  res.end(typeof body === "string" ? body : JSON.stringify(body));
};

http.createServer((req, res) => {
  const url = new URL(req.url, "http://x");
  const user = who(req);
  if (url.pathname === "/api/login" && req.method === "POST" && AUTH.startsWith("json-")) {
    let raw = "";
    req.on("data", (c) => (raw += c));
    return req.on("end", () => {
      let f = {};
      try { f = JSON.parse(raw); } catch { /* bad json */ }
      const u = USERS[f.username];
      if (!u || u.password !== f.password) return send(res, 401, { error: "bad login" });
      if (AUTH === "json-bearer") return send(res, 200, { data: { token: `fixture-token-${sidOf(f.username)}` } });
      send(res, 200, { ok: true }, "application/json", { "set-cookie": `sid=${sidOf(f.username)}; HttpOnly; Path=/` });
    });
  }
  if (url.pathname === "/login" && req.method === "GET") {
    return send(res, 200, '<form method="post" action="/login"><input name="username"><input type="password" name="password"><button type="submit">Sign in</button></form>', "text/html");
  }
  if (url.pathname === "/login" && req.method === "POST") {
    let raw = "";
    req.on("data", (c) => (raw += c));
    return req.on("end", () => {
      const f = new URLSearchParams(raw);
      const u = USERS[f.get("username")];
      if (!u || u.password !== f.get("password")) return send(res, 401, "bad login", "text/plain");
      const sid = crypto.randomBytes(8).toString("hex");
      sessions.set(sid, f.get("username"));
      send(res, 303, "", "text/plain", { location: "/invoices", "set-cookie": `sid=${sid}; HttpOnly; Path=/` });
    });
  }
  if (url.pathname.startsWith("/sso/")) {
    const name = url.pathname.slice(5);
    if (!USERS[name]) return send(res, 404, "no such user", "text/plain");
    ssoVisits += 1;
    const sid = crypto.createHash("sha256").update(`${salt}:${name}`).digest("hex").slice(0, 16);
    return send(res, 303, "", "text/plain", { location: "/invoices", "set-cookie": `sid=${sid}; HttpOnly; Path=/` });
  }
  if (url.pathname === "/__sso-visits") return send(res, 200, String(ssoVisits), "text/plain");
  if (url.pathname === "/") return send(res, 200, "<h1>Welcome to the fixture</h1>", "text/html");
  if (url.pathname === "/invoices") {
    if (!user) return send(res, 302, "", "text/plain", { location: "/login" });
    const mine = Object.entries(INVOICES).filter(([, v]) => v.owner === user).map(([id]) => `<a href="/invoices/${id}">Invoice ${id}</a>`);
    return send(res, 200, `<h1>Invoices</h1>${mine.join("<br>")}`, "text/html");
  }
  const inv = /^\/api\/invoices\/(\d+)$/.exec(url.pathname);
  if (inv) {
    const row = INVOICES[inv[1]];
    if (!row) return send(res, 404, { error: "no such invoice" });
    if (mode === "overblock") return send(res, 403, { error: "forbidden" });
    if (mode === "fixed" && row.owner !== user) return send(res, user ? 403 : 401, { error: "forbidden" });
    return send(res, 200, { id: Number(inv[1]), owner: row.owner, email: row.email, total: row.total });
  }
  if (url.pathname === "/api/posts" && req.method === "GET") return send(res, 200, posts);
  if (url.pathname === "/api/posts" && req.method === "POST") {
    let raw = "";
    req.on("data", (c) => (raw += c));
    return req.on("end", () => {
      const admin = user && USERS[user].role === "admin";
      if (mode === "overblock" || (mode === "fixed" && !admin)) return send(res, user ? 403 : 401, { error: "forbidden" });
      try { posts.push({ title: JSON.parse(raw).title }); } catch { return send(res, 400, { error: "bad json" }); }
      send(res, 201, { ok: true });
    });
  }
  if (url.pathname === "/api/me/credits" && req.method === "GET") return user === "ana" ? send(res, 200, { credits: coupon.credits }) : send(res, 401, { error: "sign in" });
  if (url.pathname === "/api/coupons/redeem" && req.method === "POST") {
    let raw = "";
    req.on("data", (c) => (raw += c));
    return req.on("end", async () => {
      if (user !== "ana" || mode === "overblock") return send(res, user ? 403 : 401, { error: "forbidden" });
      let code;
      try { code = JSON.parse(raw).code; } catch { return send(res, 400, { error: "bad json" }); }
      if (coupon.redeemed.has(code)) return send(res, 409, { error: "already redeemed" });
      if (mode === "flawed") await new Promise((r) => setTimeout(r, 60)); // the await between the check and the write
      coupon.redeemed.add(code);
      coupon.credits += 10;
      send(res, 200, { ok: true });
    });
  }
  send(res, 404, { error: "not found" });
}).listen(port, "127.0.0.1");
