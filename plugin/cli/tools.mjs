// Fetches pinned, checksum-checked release binaries of open-source tools into Snare's own per-user folder, and only after the person agreed
// (the Changes list and an explicit yes, or --yes). Nothing here runs a downloaded file: a download is hashed first, and it is thrown away
// unless its SHA-256 equals the one pinned in tools.lock.json. Snare never bundles a tool in its package. This is the only file in the
// CLI that uses the network, and it uses it for nothing but those release files.
import { createHash } from "node:crypto";
import { spawnSync as nodeSpawnSync } from "node:child_process";
import { chmodSync, copyFileSync, lstatSync, mkdirSync, readFileSync, renameSync, rmSync, writeFileSync, existsSync } from "node:fs";
import path from "node:path";
import { binDir, onPath, toolsDir } from "./home.mjs";

export { binDir, toolsDir };
export const LOCK = JSON.parse(readFileSync(new URL("./tools.lock.json", import.meta.url), "utf8"));
export const PINNED_HOSTS = ["github.com", "dl.k6.io"];
export const platformKey = (p = process.platform, a = process.arch) => `${p}-${a}`;

/** Tool names in the default set: pinned, on by default, never an opt-in one. */
export const defaultTools = (lock = LOCK) => Object.entries(lock.tools).filter(([, t]) => t.default && !t.optIn).map(([n]) => n);

function pinnedUrl(url) {
  try {
    const u = new URL(url);
    return u.protocol === "https:" && PINNED_HOSTS.includes(u.hostname);
  } catch {
    return false;
  }
}

/** One Changes line for a pinned tool. An opt-in tool says what its licence means for you. */
export function describeLine(t, dir) {
  const note = t.optIn ? `; downloaded unmodified from ${t.origin ?? "the project's own release"}; Snare does not change or ship it` : "";
  return `Download ${t.name} ${t.version} (${t.licence}, ${t.for ? `for ${t.for}, ` : ""}checksum checked) into ${dir}${note}`;
}

/**
 * What would be downloaded for these tool names: [{ name, version, licence, for, optIn, url, sha256, bin, line }].
 * A tool already on PATH or already in Snare's bin folder is left out; a name with no pinned download for this
 * platform comes back as { name, unsupported: true, reason } so the caller can say so.
 */
export function plan(names, { home, env = process.env, key = platformKey(), lock = LOCK, which = (n) => onPath(n, env.PATH) }) {
  const out = [];
  for (const name of names) {
    const t = lock.tools[name];
    if (!t) { out.push({ name, unsupported: true, reason: `${name} has no pinned download in this version of Snare.` }); continue; }
    if (which(name) || existsSync(path.join(binDir(home), name))) continue;
    const a = t.assets?.[key];
    if (!a) { out.push({ name, unsupported: true, reason: `${name} has no pinned download for ${key}.` }); continue; }
    const item = { name, version: t.version, licence: t.licence, for: t.for, optIn: Boolean(t.optIn), origin: t.origin, url: a.url, sha256: a.sha256, bin: a.bin };
    out.push({ ...item, line: describeLine(item, binDir(home)) });
  }
  return out;
}

const inside = (rel) => typeof rel === "string" && rel !== "" && !path.isAbsolute(rel) && !rel.split(/[\\/]/).includes("..");

/**
 * Downloads one planned tool, checks its SHA-256 against the pin, and only then unpacks it into bin/<name> (mode 755).
 * A mismatch, a failed download or a file missing from the archive throws and leaves nothing behind.
 */
export async function fetchTool(t, { home, fetchImpl = fetch, spawnSync = nodeSpawnSync }) {
  if (!pinnedUrl(t.url)) throw new Error(`${t.name}: ${t.url} is not a pinned download address`);
  const part = path.join(toolsDir(home), `.${t.name}-${t.version}.part`);
  const target = path.join(binDir(home), t.name);
  try {
    const res = await fetchImpl(t.url, { redirect: "follow" });
    if (!res.ok) throw new Error(`${t.name}: download failed (${res.status})`);
    const buf = Buffer.from(await res.arrayBuffer());
    if (createHash("sha256").update(buf).digest("hex") !== t.sha256) {
      throw new Error(`${t.name}: the download does not match its pinned SHA-256, so Snare threw it away`);
    }
    rmSync(part, { recursive: true, force: true });
    mkdirSync(part, { recursive: true });
    mkdirSync(binDir(home), { recursive: true });
    let source = path.join(part, "download");
    writeFileSync(source, buf); // verified bytes only
    if (/\.tar\.gz$|\.tgz$|\.zip$/.test(new URL(t.url).pathname)) {
      const out = path.join(part, "unpacked");
      mkdirSync(out);
      const zip = /\.zip$/.test(t.url);
      const r = zip ? spawnSync("unzip", ["-q", source, "-d", out], { stdio: "ignore" }) : spawnSync("tar", ["-xzf", source, "-C", out], { stdio: "ignore" });
      if (r?.status !== 0) throw new Error(`${t.name}: could not unpack the download (${zip ? "unzip" : "tar"} is needed)`);
      if (!inside(t.bin)) throw new Error(`${t.name}: ${t.bin} is not in the download`);
      source = path.join(out, t.bin);
      let stat;
      try { stat = lstatSync(source); } catch { stat = null; }
      if (!stat?.isFile()) throw new Error(`${t.name}: ${t.bin} is not in the download`);
    }
    const staged = `${target}.tmp`;
    copyFileSync(source, staged);
    chmodSync(staged, 0o755);
    renameSync(staged, target);
  } finally {
    rmSync(part, { recursive: true, force: true });
    rmSync(`${target}.tmp`, { force: true });
  }
}
