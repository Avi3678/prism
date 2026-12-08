// The files snare init adds: attacks/ with starter attack files, snare.config.json, snare.scope.toml, snare.policy.toml and .snare/.gitignore. No network, and it
// never overwrites a file that is already there.
import { lstatSync, mkdirSync, readdirSync, readFileSync, writeFileSync } from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

const STARTERS = path.join(path.dirname(fileURLToPath(import.meta.url)), "starters");
export const SKILLS_DIR = path.join(path.dirname(fileURLToPath(import.meta.url)), "skills");
export const SKILLS = ["snare", "snare-alerts", "snare-after-change", "snare-attack-files"];
// Only what is true of any app with accounts is a starter: a file about something an app does not have would read as a check of it.
export const STARTER_FILES = ["private-data.md"];
const EXAMPLES = "README.md"; // in attacks/, where Snare never reads it: sentences to copy, none of them a check

/** What is at a path, without following a link: "folder", "other" or "nothing". */
export function kindOf(p) {
  try {
    return lstatSync(p).isDirectory() ? "folder" : "other";
  } catch {
    return "nothing";
  }
}

/** Writes a file only when nothing is there yet (a link counts as something). Returns true when it wrote. */
export function writeNew(file, text) {
  try {
    writeFileSync(file, text, { flag: "wx" });
    return true;
  } catch (e) {
    if (e?.code === "EEXIST") return false;
    throw e;
  }
}

export function init(dir) {
  const created = [], kept = [], notes = [];
  if (kindOf(dir) !== "folder") return { ok: false, created, kept, notes: [`${dir} is not a folder.`] };
  const attacks = path.join(dir, "attacks");
  const there = kindOf(attacks);
  if (there === "other") return { ok: false, created, kept, notes: ["attacks exists and is not a folder. Move it away, then run snare init again."] };
  if (there === "nothing") {
    mkdirSync(attacks);
    created.push("attacks/");
  }
  const own = readdirSync(attacks).filter((n) => n.toLowerCase().endsWith(".md") && n !== "README.md");
  if (own.length > 0) {
    notes.push("attacks/ already has attack files, so no starter files were added.");
  } else {
    for (const name of [...STARTER_FILES, EXAMPLES]) {
      const wrote = writeNew(path.join(attacks, name), readFileSync(path.join(STARTERS, "attacks", name), "utf8"));
      (wrote ? created : kept).push(`attacks/${name}`);
    }
  }
  const wrote = writeNew(path.join(dir, "snare.config.json"), readFileSync(path.join(STARTERS, "snare.config.json"), "utf8"));
  (wrote ? created : kept).push("snare.config.json");
  for (const name of ["snare.scope.toml", "snare.policy.toml"]) {
    const made = writeNew(path.join(dir, name), readFileSync(path.join(STARTERS, name), "utf8"));
    (made ? created : kept).push(name);
  }
  // .snare/ holds recordings and your test accounts' settings: ignore it before anything can be committed.
  const state = path.join(dir, ".snare");
  const stateKind = kindOf(state);
  if (stateKind === "other" || (stateKind === "folder" && lstatSync(state).isSymbolicLink())) {
    notes.push(".snare is not a plain folder, so no .gitignore was added there. Move it away and run snare init again.");
  } else {
    if (stateKind === "nothing") mkdirSync(state);
    const ignored = writeNew(path.join(state, ".gitignore"), "*\n");
    (ignored ? created : kept).push(".snare/.gitignore");
  }
  return { ok: true, created, kept, notes };
}

/** What init would create, as lines for the "Changes:" list. Writes nothing. */
export function planScaffold(dir) {
  const out = [];
  const attacks = path.join(dir, "attacks");
  const there = kindOf(attacks);
  const own = there === "folder" ? readdirSync(attacks).filter((n) => n.toLowerCase().endsWith(".md") && n !== "README.md") : [];
  if (there === "nothing" || (there === "folder" && own.length === 0)) out.push(`Create attacks/ with ${STARTER_FILES.length} starter attack file and a README of examples`);
  if (kindOf(path.join(dir, "snare.config.json")) === "nothing") out.push("Create snare.config.json");
  if (kindOf(path.join(dir, "snare.scope.toml")) === "nothing") out.push("Create snare.scope.toml (which hosts, accounts and lanes a run may use)");
  if (kindOf(path.join(dir, "snare.policy.toml")) === "nothing") out.push("Create snare.policy.toml (what a change must pass)");
  if (kindOf(path.join(dir, ".snare", ".gitignore")) === "nothing") out.push("Create .snare/.gitignore (keeps recordings and settings out of git)");
  return out;
}

export const SKILL_DIRS = [".agents/skills", ".claude/skills"];
const POINTER = { ".agents/skills": "AGENTS.md", ".claude/skills": "CLAUDE.md" };

export function pointerLine(target) {
  return `Security checks use Snare; read ${target}/snare/SKILL.md before running snare attack or writing attack files.`;
}

/** What --skills would create, as lines for the "Changes:" list. Writes nothing. */
export function planSkills(dir, targets) {
  const out = [];
  for (const t of targets) {
    const missing = SKILLS.filter((s) => kindOf(path.join(dir, t, s, "SKILL.md")) === "nothing");
    if (missing.length > 0) out.push(`Create ${missing.map((s) => `${t}/${s}/SKILL.md`).join(" and ")} (agent skills)`);
    if (kindOf(path.join(dir, POINTER[t])) === "nothing") out.push(`Create ${POINTER[t]} with one line that points your agent at the skill`);
  }
  return out;
}

/** Writes each skill only where nothing is there yet, never through a link, and never changes an AGENTS.md or CLAUDE.md that exists. */
export function installSkills(dir, targets) {
  const created = [], kept = [], notes = [];
  for (const t of targets) {
    const top = path.join(dir, t.split("/")[0]);
    if (kindOf(top) === "other" || kindOf(path.join(dir, t)) === "other") {
      notes.push(`${t} is a link or not a folder, so no skill was added there.`);
      continue;
    }
    for (const s of SKILLS) {
      const folder = path.join(dir, t, s);
      if (kindOf(folder) === "other") {
        notes.push(`${t}/${s} is a link or not a folder, so that skill was not added.`);
        continue;
      }
      mkdirSync(folder, { recursive: true });
      const wrote = writeNew(path.join(folder, "SKILL.md"), readFileSync(path.join(SKILLS_DIR, s, "SKILL.md"), "utf8"));
      (wrote ? created : kept).push(`${t}/${s}/SKILL.md`);
    }
    const file = POINTER[t], line = pointerLine(t);
    if (writeNew(path.join(dir, file), `${line}\n`)) created.push(file);
    else {
      let text = "";
      try { text = readFileSync(path.join(dir, file), "utf8"); } catch { /* a link or a folder: leave it */ }
      if (!text.includes(`${t}/snare/SKILL.md`)) notes.push(`${file} is already there, so Snare did not change it. To point your agent at the skill, add this line yourself: ${line}`);
    }
  }
  return { created, kept, notes };
}

const CLAUDE_HOOK = { hooks: { Stop: [{ hooks: [{ type: "command", command: "snare hook claude-code", timeout: 60 }] }] } };
const MCP_SERVER = { mcpServers: { snare: { command: "snare", args: ["mcp"] } } };
const LOOP_FILES = [
  { file: ".claude/settings.json", json: CLAUDE_HOOK, plan: "Create .claude/settings.json with a Stop hook that runs snare hook claude-code (only if the file does not exist)" },
  { file: ".mcp.json", json: MCP_SERVER, plan: "Create .mcp.json with the snare MCP server (only if the file does not exist)" },
];
const wantsLoop = (targets) => targets.includes(".claude/skills");

/** The agent loop files for Claude Code, as lines for the "Changes:" list. Writes nothing. A file that is already there is not listed. */
export function planAgentLoop(dir, targets) {
  if (!wantsLoop(targets)) return [];
  return LOOP_FILES.filter((f) => kindOf(path.join(dir, f.file)) === "nothing").map((f) => f.plan);
}

/** Writes .claude/settings.json and .mcp.json only when absent, never through a link, never into a file that exists: for those it
 *  returns the lines to add as notes. */
export function installAgentLoop(dir, targets) {
  const created = [], notes = [];
  if (!wantsLoop(targets)) return { created, notes };
  for (const f of LOOP_FILES) {
    const text = `${JSON.stringify(f.json, null, 2)}\n`;
    const folder = path.dirname(path.join(dir, f.file));
    const hint = `Add this to ${f.file} yourself:\n${text.trimEnd()}`;
    if (folder !== dir && kindOf(folder) === "other") {
      notes.push(`${path.relative(dir, folder)} is a link or not a folder, so ${f.file} was not written. ${hint}`);
      continue;
    }
    if (folder !== dir) mkdirSync(folder, { recursive: true });
    if (writeNew(path.join(dir, f.file), text)) created.push(f.file);
    else notes.push(`${f.file} is already there, so Snare did not change it. ${hint}`);
  }
  return { created, notes };
}
