// Starts one bench app on a free loopback port, waits until it answers, and stops it cleanly.
import { spawn } from "node:child_process";
import fs from "node:fs";
import http from "node:http";
import net from "node:net";
import path from "node:path";

const live = new Set();
export const liveCount = () => live.size;
process.on("exit", () => { for (const child of live) { try { child.kill("SIGKILL"); } catch { /* already gone */ } } });

export function freePort() {
  return new Promise((resolve, reject) => {
    const s = net.createServer();
    s.once("error", reject);
    s.listen(0, "127.0.0.1", () => { const { port } = s.address(); s.close(() => resolve(port)); });
  });
}

/** One HTTP request, no redirects followed. Resolves {status, headers, body}; rejects on connection errors. */
export function request({ url, method = "GET", headers = {}, body, timeoutMs = 5000 }) {
  return new Promise((resolve, reject) => {
    const u = new URL(url);
    if (u.hostname !== "127.0.0.1") return reject(new Error("bench requests go to 127.0.0.1 only"));
    const data = body === undefined ? null : Buffer.from(body);
    const req = http.request({ host: u.hostname, port: u.port, path: u.pathname + u.search, method, agent: false, timeout: timeoutMs,
      headers: { ...headers, ...(data ? { "Content-Length": data.length } : {}) } }, (res) => {
      const chunks = [];
      res.on("data", (c) => chunks.push(c));
      res.on("end", () => resolve({ status: res.statusCode, headers: res.headers, body: Buffer.concat(chunks).toString("utf8") }));
    });
    req.on("timeout", () => req.destroy(new Error("request timed out")));
    req.on("error", reject);
    if (data) req.write(data);
    req.end();
  });
}

function command(language) {
  if (language === "node") return { cmd: process.execPath, args: [] };
  if (language === "python") {
    for (const c of [process.env.BENCH_PYTHON, "/opt/homebrew/bin/python3", "/usr/local/bin/python3", "/usr/bin/python3"]) if (c && fs.existsSync(c)) return { cmd: c, args: ["-B"] };
    return { cmd: "python3", args: ["-B"] };
  }
  throw new Error("unknown language " + language);
}

/** dir: the variant folder. Returns {url, port, pid, output(), stop()}. */
export async function startApp({ dir, language, entry, startupMs = 8000 }) {
  const { cmd, args } = command(language);
  for (let attempt = 0; attempt < 3; attempt++) {
    const port = await freePort();
    const child = spawn(cmd, [...args, entry], {
      cwd: dir, stdio: ["ignore", "pipe", "pipe"],
      env: { PATH: process.env.PATH, PORT: String(port), PYTHONDONTWRITEBYTECODE: "1", PYTHONUNBUFFERED: "1", LANG: "en_US.UTF-8" },
    });
    live.add(child);
    let out = "";
    const take = (c) => { if (out.length < 200_000) out += c.toString("utf8"); };
    child.stdout.on("data", take);
    child.stderr.on("data", take);
    const exited = new Promise((resolve) => child.once("exit", (code, sig) => { live.delete(child); resolve({ code, sig }); }));
    let died = null;
    exited.then((e) => { died = e; });
    const url = `http://127.0.0.1:${port}`;
    const deadline = Date.now() + startupMs;
    let ready = false;
    while (Date.now() < deadline && !died) {
      try { await request({ url: url + "/", timeoutMs: 800 }); ready = true; break; } catch { await new Promise((r) => setTimeout(r, 40)); }
    }
    const stop = async () => {
      if (died) return;
      child.kill("SIGTERM");
      const t = setTimeout(() => child.kill("SIGKILL"), 2000);
      await exited;
      clearTimeout(t);
    };
    if (ready) return { url, port, pid: child.pid, output: () => out, stop, dir: path.resolve(dir) };
    await stop();
    if (!/EADDRINUSE|Address already in use/.test(out)) throw new Error(`app did not start (${dir}): ${out.slice(-400)}`);
  }
  throw new Error("could not find a free port");
}
