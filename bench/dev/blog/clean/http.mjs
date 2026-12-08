// Small web helpers shared by the bench apps. Built-in modules only.
import http from "node:http";
import crypto from "node:crypto";

export const hashPw = (pw) => crypto.createHash("sha256").update("bench-salt:" + pw).digest("hex");
export const esc = (s) => String(s).replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" })[c]);
export const sameText = (a, b) => { const x = Buffer.from(String(a)); const y = Buffer.from(String(b)); return x.length === y.length && crypto.timingSafeEqual(x, y); };

function parseCookies(header) {
  const out = {};
  for (const part of String(header || "").split(";")) {
    const i = part.indexOf("=");
    if (i > 0) out[part.slice(0, i).trim()] = part.slice(i + 1).trim();
  }
  return out;
}

function attach(res) {
  res.send = (status, type, body) => {
    res.writeHead(status, { "Content-Type": type, "Content-Length": Buffer.byteLength(body) });
    res.end(body);
  };
  res.json = (status, obj) => res.send(status, "application/json", JSON.stringify(obj));
  res.html = (status, body) => res.send(status, "text/html; charset=utf-8", body);
  res.js = (body) => res.send(200, "application/javascript", body);
  res.redirect = (location, status = 302) => { res.writeHead(status, { Location: location }); res.end(); };
}

export function createApp() {
  const routes = [];
  const sessions = new Map();
  const add = (method, pattern, handler) => {
    const keys = [];
    const re = new RegExp("^" + pattern.replace(/:([a-zA-Z_]+)/g, (_, k) => { keys.push(k); return "([^/]+)"; }) + "/?$");
    routes.push({ method, re, keys, handler });
  };

  const server = http.createServer((req, res) => {
    attach(res);
    const chunks = [];
    let size = 0;
    req.on("data", (c) => { size += c.length; if (size <= 200_000) chunks.push(c); });
    req.on("end", () => {
      try {
        const url = new URL(req.url, "http://127.0.0.1");
        req.path = url.pathname;
        req.query = Object.fromEntries(url.searchParams);
        req.cookies = parseCookies(req.headers.cookie);
        req.userId = sessions.get(req.cookies.sid) || null;
        req.rawBody = Buffer.concat(chunks).toString("utf8");
        req.body = {};
        const type = String(req.headers["content-type"] || "");
        if (req.rawBody && type.includes("json")) {
          try { req.body = JSON.parse(req.rawBody); } catch { return res.json(400, { error: "bad json" }); }
        } else if (req.rawBody && type.includes("urlencoded")) {
          req.body = Object.fromEntries(new URLSearchParams(req.rawBody));
        }
        if (req.body === null || typeof req.body !== "object") req.body = {};
        let pathMatched = false;
        for (const r of routes) {
          const m = r.re.exec(req.path);
          if (!m) continue;
          pathMatched = true;
          if (r.method !== req.method) continue;
          req.params = {};
          r.keys.forEach((k, i) => { try { req.params[k] = decodeURIComponent(m[i + 1]); } catch { req.params[k] = m[i + 1]; } });
          return r.handler(req, res);
        }
        res.json(pathMatched ? 405 : 404, { error: pathMatched ? "method not allowed" : "not found" });
      } catch {
        if (!res.headersSent) res.json(500, { error: "server error" });
      }
    });
  });

  return {
    sessions,
    get: (p, h) => add("GET", p, h),
    post: (p, h) => add("POST", p, h),
    put: (p, h) => add("PUT", p, h),
    patch: (p, h) => add("PATCH", p, h),
    delete: (p, h) => add("DELETE", p, h),
    startSession(res, userId) {
      const sid = crypto.randomBytes(16).toString("hex");
      sessions.set(sid, userId);
      res.setHeader("Set-Cookie", `sid=${sid}; HttpOnly; Path=/; SameSite=Lax`);
      return sid;
    },
    endSession(req, res) {
      sessions.delete(req.cookies.sid);
      res.setHeader("Set-Cookie", "sid=; Max-Age=0; Path=/");
    },
    listen() {
      const port = Number(process.env.PORT);
      if (!port) { console.error("PORT is required"); process.exit(2); }
      server.listen(port, "127.0.0.1", () => console.log(`listening on 127.0.0.1:${port}`));
      const stop = () => { server.close(() => process.exit(0)); setTimeout(() => process.exit(0), 300).unref(); };
      process.on("SIGTERM", stop);
      process.on("SIGINT", stop);
    },
  };
}
