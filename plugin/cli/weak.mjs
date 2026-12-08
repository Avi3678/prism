// Weak points Snare can see in the repository itself, with no model and no network: tracked env and key files, risky workflows,
// literal tokens in agent config, and admin or internal routes with no sign of an auth check in the same file. Each item carries a
// plain reason and a fix the coding agent can apply. Values are never copied into an item.
import { createHash } from "node:crypto";
import { lstatSync, readFileSync } from "node:fs";
import path from "node:path";

export const CHECKS = ["tracked-env-file", "workflow-prt-head-checkout", "workflow-script-injection", "workflow-no-permissions",
  "agent-config-literal-token", "admin-route-no-auth-visible"];

export const itemId = (check, where) => `weak-${check}-${createHash("sha1").update(String(where)).digest("hex").slice(0, 8)}`;
const item = (check, where, why, fix) => ({ id: itemId(check, where), check, where, why, fix, status: "open" });

/** Reads a small text file inside the repository (no links), or null. */
export function readIn(dir, limit = 300_000) {
  return (rel) => {
    try {
      const file = path.join(dir, rel);
      const st = lstatSync(file);
      if (!st.isFile() || st.size > limit) return null;
      return readFileSync(file, "utf8");
    } catch {
      return null;
    }
  };
}

/** Shannon entropy in bits per character. */
export function entropy(s) {
  const counts = new Map();
  for (const ch of s) counts.set(ch, (counts.get(ch) ?? 0) + 1);
  let h = 0;
  for (const n of counts.values()) {
    const p = n / s.length;
    h -= p * Math.log2(p);
  }
  return h;
}

/** A value that looks like a literal token: 24+ characters, 3.5+ bits a character, no spaces, no template, not a URL or a path. */
export function looksLikeToken(v) {
  const s = String(v);
  if (s.length < 24 || /\s/.test(s) || /\$\{|\{\{|%\(|^\$[A-Z_]/.test(s)) return false;
  if (/^[a-z][a-z0-9+.-]*:\/\//i.test(s) || s.includes("/")) return false;
  return entropy(s) >= 3.5;
}

const lineAt = (text, index) => text.slice(0, index).split("\n").length;

function envAndKeys(map) {
  const out = [];
  for (const f of map.files?.env ?? []) {
    out.push(item("tracked-env-file", f, `${f} is tracked by git, so every value in it is in the repository's history and in every clone.`,
      `Remove ${f} from git (git rm --cached ${f}), add it to .gitignore, rotate every value it held, and commit a ${path.basename(f)}.example with empty values instead.`));
  }
  for (const f of map.files?.keys ?? []) {
    out.push(item("tracked-env-file", f, `${f} looks like a private key file and is tracked by git.`,
      `Remove ${f} from git (git rm --cached ${f}), add it to .gitignore, and replace the key, since its old value stays in the history.`));
  }
  return out;
}

const HEAD_REF = /\bref\s*:\s*['"]?\$\{\{\s*(?:github\.event\.pull_request\.head\.(?:sha|ref)|github\.head_ref|github\.event\.workflow_run\.head_(?:sha|branch))\s*\}\}/;
const UNTRUSTED = /\$\{\{\s*(github\.event\.[\w.*[\]'-]*?(?:title|body|message|name|label|email|head_ref|default_branch|page_name|ref)|github\.head_ref)\s*\}\}/;

/** Lines inside run: steps, with their line numbers. */
function runLines(text) {
  const lines = text.split("\n");
  const out = [];
  for (let i = 0; i < lines.length; i++) {
    const m = /^(\s*)(?:-\s*)?run\s*:\s*(.*)$/.exec(lines[i]);
    if (!m) continue;
    const rest = m[2].trim();
    if (rest && !/^[|>][-+]?\s*(#.*)?$/.test(rest)) { out.push({ line: i + 1, text: rest }); continue; }
    const indent = m[1].length;
    for (let j = i + 1; j < lines.length; j++) {
      if (!lines[j].trim()) continue;
      const lead = /^(\s*)/.exec(lines[j])[1].length;
      if (lead <= indent) break;
      out.push({ line: j + 1, text: lines[j] });
    }
  }
  return out;
}

function workflows(map, read) {
  const out = [];
  for (const wf of map.ci ?? []) {
    const text = read(wf.file);
    if (text === null) continue;
    const triggers = wf.triggers ?? [];
    if (triggers.some((t) => t === "pull_request_target" || t === "workflow_run")) {
      const m = HEAD_REF.exec(text);
      if (m) {
        const where = `${wf.file}:${lineAt(text, m.index)}`;
        out.push(item("workflow-prt-head-checkout", where,
          `${wf.file} runs on ${triggers.includes("pull_request_target") ? "pull_request_target" : "workflow_run"} with the repository's secrets and checks out the pull request's own code, so a stranger's pull request can run with those secrets.`,
          `In ${wf.file}, switch the trigger to pull_request, or keep the trusted trigger and do not check out or run the pull request's head ref in that job.`));
      }
    }
    for (const r of runLines(text)) {
      const m = UNTRUSTED.exec(r.text);
      if (!m) continue;
      out.push(item("workflow-script-injection", `${wf.file}:${r.line}`,
        `A run: step in ${wf.file} puts \${{ ${m[1]} }} straight into a shell script; anyone who controls that text (a pull request title, a branch name, a comment) can run commands in CI.`,
        `In ${wf.file}, pass the value through an env: entry (for example TITLE: \${{ ${m[1]} }}) and use "$TITLE" in the script, quoted.`));
    }
    if (!/^\s*permissions\s*:/m.test(text)) {
      out.push(item("workflow-no-permissions", wf.file,
        `${wf.file} has no permissions: block, so its token gets the repository's default scope, which may allow writes.`,
        `Add "permissions:\\n  contents: read" at the top of ${wf.file}, and grant more per job only where a job needs it.`));
    }
  }
  return out;
}

/** String values in a JSON or TOML file, with line numbers. The value itself never leaves this function. */
function literalTokens(text) {
  const hits = [];
  for (const m of text.matchAll(/(["'])((?:\\.|(?!\1)[^\\\n])*)\1/g)) {
    const after = text.slice(m.index + m[0].length).trimStart();
    if (after.startsWith(":")) continue; // a JSON key, not a value
    if (looksLikeToken(m[2])) hits.push(lineAt(text, m.index));
  }
  return hits;
}

function agentConfig(map, read) {
  const out = [];
  for (const a of map.agents ?? []) {
    if (!/\.(json|toml)$/.test(a.file)) continue;
    const text = read(a.file);
    if (text === null) continue;
    for (const line of literalTokens(text)) {
      out.push(item("agent-config-literal-token", `${a.file}:${line}`,
        `${a.file} line ${line} holds what looks like a literal token. Anyone who can read the repository, and any agent that loads this file, can use it.`,
        `Move the value out of ${a.file} into an environment variable the client reads (for example "\${env:NAME}" or the client's own env setting), rotate the old value, and keep ${a.file} free of literals.`));
    }
  }
  return out;
}

const AUTH_HINT = /\b(auth\w*|requireUser|require_user|requireAdmin|require_admin|isAdmin|is_admin|is_staff|session|jwt|passport|protect\w*|guard\w*|permission\w*|current_user|currentUser|login_required|Depends\(|verify\w*|middleware|clerk|getServerSession|withAuth|role)\b/i;

function adminRoutes(map, read) {
  const out = [];
  const wanted = new Set([...(map.areas?.admin ?? []), ...(map.areas?.internal ?? [])]);
  const seen = new Set();
  for (const r of map.routes ?? []) {
    if (!wanted.has(r.path) || !r.file || seen.has(`${r.method} ${r.path}`)) continue;
    seen.add(`${r.method} ${r.path}`);
    const text = read(r.file);
    if (text === null || AUTH_HINT.test(text)) continue;
    out.push(item("admin-route-no-auth-visible", `${r.method} ${r.path} (${r.file}:${r.line ?? 1})`,
      `${r.method} ${r.path} is an admin or internal route and ${r.file} shows no sign of an auth check. Check this: the check may live elsewhere (not proven).`,
      `Make sure ${r.method} ${r.path} requires a signed-in user with the right role (middleware or a check at the top of the handler), and add a test that a signed-out request gets 401 or 403.`));
  }
  return out;
}

export function staticWeakPoints(dir, map, { read = readIn(dir) } = {}) {
  return [...envAndKeys(map), ...workflows(map, read), ...agentConfig(map, read), ...adminRoutes(map, read)];
}
