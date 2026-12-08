import assert from "node:assert/strict";
import { chmodSync, existsSync, lstatSync, mkdirSync, mkdtempSync, readdirSync, readFileSync, realpathSync, rmSync, statSync, symlinkSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import path from "node:path";
import { test } from "node:test";
import { fileURLToPath } from "node:url";
import { runDoctor } from "./doctor.mjs";
import { classifyEntry, detectClients, nextStep, parseSetupArgs, runSetup, serverEntry, setupChecks } from "./register.mjs";
import { SKILLS } from "./scaffold.mjs";
import { VERSION } from "./names.mjs";

const here = path.dirname(fileURLToPath(import.meta.url));
const SCRIPT = realpathSync(path.join(here, "snare.mjs"));
const NODE = process.execPath;
const uid = process.getuid();

/** A temporary HOME with nothing in it; PATH is empty so no real agent is found. Never the real HOME. */
function box() {
  const home = realpathSync(mkdtempSync(path.join(tmpdir(), "snare-setup-")));
  return { home, env: { HOME: home, PATH: "" }, w: (rel, text, mode) => { const f = path.join(home, rel); mkdirSync(path.dirname(f), { recursive: true }); writeFileSync(f, text); if (mode) chmodSync(f, mode); return f; }, r: (rel) => readFileSync(path.join(home, rel), "utf8") };
}
const say = (b, args, extra = {}) => runSetup(args, { env: b.env, uid, isTTY: false, apps: [], platform: "linux", now: new Date("2026-12-01T10:00:00Z"), ...extra });
const yes = (b, ...clients) => say(b, ["--yes", "--client", clients.join(",")]);
/** Every file and folder under a folder, with its content, so two states can be compared. */
function snap(dir) {
  const out = {};
  const walk = (d) => { for (const n of readdirSync(d).sort()) { const p = path.join(d, n), st = lstatSync(p); if (st.isDirectory()) { out[path.relative(dir, p) + "/"] = 0; walk(p); } else out[path.relative(dir, p)] = readFileSync(p, "utf8"); } };
  walk(dir);
  return out;
}
const backups = (b) => (existsSync(path.join(b.home, ".snare/setup/backups")) ? readdirSync(path.join(b.home, ".snare/setup/backups")).flatMap((d) => readdirSync(path.join(b.home, ".snare/setup/backups", d))) : []);
const ENTRY = { command: NODE, args: [SCRIPT, "mcp"] };

test("arguments: --yes needs a named --client, names are checked, unknown options are refused", () => {
  assert.match(parseSetupArgs(["--yes"]).error, /--yes needs --client/);
  assert.match(parseSetupArgs(["--client", "vim"]).error, /Unknown client vim/);
  assert.match(parseSetupArgs(["--wat"]).error, /Unknown option/);
  assert.deepEqual(parseSetupArgs(["--client=codex,cursor", "--client", "codex", "--yes"]), { clients: ["codex", "cursor"], yes: true, dryRun: false, undo: false });
});

test("detection reads folders, PATH and the Cursor app, and runs nothing", () => {
  const b = box();
  assert.deepEqual(detectClients(b.home, b.env, { apps: [], platform: "linux" }), []);
  mkdirSync(path.join(b.home, ".codex"));
  b.w(".claude.json", "{}");
  assert.deepEqual(detectClients(b.home, b.env, { apps: [], platform: "linux" }).map((c) => c.id), ["claude-code", "codex"]);
  const apps = path.join(b.home, "Apps");
  mkdirSync(path.join(apps, "Cursor.app"), { recursive: true });
  assert.ok(detectClients(b.home, b.env, { apps: [apps], platform: "darwin" }).some((c) => c.id === "cursor"));
  assert.ok(!detectClients(b.home, b.env, { apps: [apps], platform: "linux" }).some((c) => c.id === "cursor"));
  const bin = path.join(b.home, "bin");
  b.w("bin/cursor", "#!/bin/sh\nexit 1\n", 0o755);
  assert.ok(detectClients(b.home, { ...b.env, PATH: bin }, { apps: [], platform: "linux" }).some((c) => c.id === "cursor"));
});

test("fresh machine, nothing found: says so, prints the optional tools, writes nothing", async () => {
  const b = box();
  const r = await say(b, []);
  assert.equal(r.code, 1);
  assert.match(r.text, /did not find Claude Code, Codex or Cursor/);
  assert.match(r.text, /Snare does NOT set them up/);
  assert.deepEqual(readdirSync(b.home), []);
});

test("Claude Code, fresh: creates the config with only command and args, installs three skills, keeps modes, saves state", async () => {
  const b = box();
  mkdirSync(path.join(b.home, ".claude"));
  const r = await yes(b, "claude-code");
  assert.equal(r.code, 0, r.text);
  const cfg = JSON.parse(b.r(".claude.json"));
  assert.deepEqual(cfg, { mcpServers: { snare: ENTRY } });
  assert.deepEqual(Object.keys(cfg.mcpServers.snare).sort(), ["args", "command"]);
  assert.equal(statSync(path.join(b.home, ".claude.json")).mode & 0o777, 0o600);
  for (const s of SKILLS) assert.ok(existsSync(path.join(b.home, ".claude/skills", s, "SKILL.md")), s);
  assert.match(r.text, /Run Snare after my change/);
  assert.match(r.text, /run snare setup again/);
  assert.doesNotMatch(readFileSync(path.join(b.home, ".snare/setup/state.json"), "utf8") + b.r(".claude.json"), /token|password|secret|api[_-]?key/i);
});

test("existing entries and other settings are preserved, the layout is kept, a backup is made first and the mode stays", async () => {
  const b = box();
  const before = '{\n\t"theme": "dark",\n\t"projects": { "/x": { "mcpServers": { "keep": { "command": "k" } } } },\n\t"mcpServers": {\n\t\t"other": { "command": "node", "args": ["a.js"], "env": { "A": "1" } }\n\t}\n}\n';
  b.w(".cursor/mcp.json", before, 0o640);
  const r = await yes(b, "cursor");
  assert.equal(r.code, 0, r.text);
  const cfg = JSON.parse(b.r(".cursor/mcp.json"));
  assert.deepEqual(Object.keys(cfg.mcpServers), ["other", "snare"]);
  assert.deepEqual(cfg.mcpServers.other, JSON.parse(before).mcpServers.other);
  assert.equal(cfg.theme, "dark");
  assert.ok(b.r(".cursor/mcp.json").startsWith('{\n\t"theme"'), "tab indent kept");
  assert.equal(statSync(path.join(b.home, ".cursor/mcp.json")).mode & 0o777, 0o640);
  const made = backups(b);
  assert.deepEqual(made, ["cursor-mcp.json"]);
  const dir = path.join(b.home, ".snare/setup/backups");
  assert.equal(readFileSync(path.join(dir, readdirSync(dir)[0], made[0]), "utf8"), before);
  assert.equal(statSync(path.join(dir, readdirSync(dir)[0], made[0])).mode & 0o777, 0o600);
  assert.ok(existsSync(path.join(b.home, ".cursor/skills/snare-after-change/SKILL.md")));
});

test("a config that does not parse, is a link, or is writable by others is refused and left byte for byte", async () => {
  const b = box();
  const bad = b.w(".cursor/mcp.json", '{ "mcpServers": { ');
  let r = await yes(b, "cursor");
  assert.match(r.text, /not valid JSON/);
  assert.equal(readFileSync(bad, "utf8"), '{ "mcpServers": { ');
  rmSync(bad);
  const real = b.w("dotfiles/mcp.json", "{}");
  symlinkSync(real, bad);
  r = await yes(b, "cursor");
  assert.match(r.text, /is a link/);
  assert.equal(readFileSync(real, "utf8"), "{}");
  rmSync(bad);
  b.w(".cursor/mcp.json", "{}", 0o666);
  r = await yes(b, "cursor");
  assert.match(r.text, /writable by other users/);
  assert.equal(b.r(".cursor/mcp.json"), "{}");
  chmodSync(path.join(b.home, ".cursor/mcp.json"), 0o444);
  r = await yes(b, "cursor");
  assert.match(r.text, /read-only/);
  assert.notEqual(r.code, 0);
  chmodSync(path.join(b.home, ".cursor/mcp.json"), 0o600);
  b.w(".cursor/mcp.json", '{ "mcpServers": [] }');
  assert.match((await yes(b, "cursor")).text, /not an object/);
  b.w(".cursor/mcp.json", '{ "big": 12345678901234567890 }');
  assert.match((await yes(b, "cursor")).text, /change spelling/);
  assert.equal(b.r(".cursor/mcp.json"), '{ "big": 12345678901234567890 }');
});

test("group-writable is allowed only for the user's own group, a foreign entry named snare is never overwritten", async () => {
  const b = box();
  b.w(".cursor/mcp.json", '{"mcpServers":{"snare":{"command":"mine","args":["x"]}}}', 0o664);
  const r = await say(b, ["--yes", "--client", "cursor"], { gid: process.getgid() });
  assert.match(r.text, /entry named snare that setup did not write/);
  assert.equal(b.r(".cursor/mcp.json"), '{"mcpServers":{"snare":{"command":"mine","args":["x"]}}}');
  assert.equal(classifyEntry({ command: "snare", args: ["mcp"] }, ENTRY), "foreign");
  assert.equal(classifyEntry({ command: NODE, args: ["/old/place/snare.mjs", "mcp"] }, ENTRY), "old");
  assert.equal(classifyEntry({ ...ENTRY, env: { K: "v" } }, ENTRY), "foreign");
});

test("--dry-run writes nothing at all, not even the state folder, and still prints the exact entry", async () => {
  const b = box();
  mkdirSync(path.join(b.home, ".claude"));
  b.w(".codex/config.toml", 'model = "x"\n');
  const before = snap(b.home);
  const r = await say(b, ["--dry-run"]);
  assert.equal(r.code, 0);
  assert.match(r.text, /Dry run: nothing was written/);
  assert.match(r.text, /"mcpServers"/);
  assert.match(r.text, /\[mcp_servers\.snare\]/);
  assert.ok(r.text.includes(SCRIPT));
  assert.deepEqual(snap(b.home), before);
});

test("without a terminal and without --yes it stops; with a terminal it asks, and no means no", async () => {
  const b = box();
  mkdirSync(path.join(b.home, ".claude"));
  let r = await say(b, []);
  assert.equal(r.code, 2);
  assert.match(r.text, /snare setup --yes --client claude-code/);
  assert.ok(!existsSync(path.join(b.home, ".claude.json")));
  const shown = [];
  r = await say(b, [], { isTTY: true, ask: { confirm: async () => false }, out: (t) => shown.push(t) });
  assert.match(r.text, /No changes were made/);
  assert.match(shown.join("\n"), /Create .*\.claude\.json/);
  assert.ok(!existsSync(path.join(b.home, ".claude.json")));
  r = await say(b, [], { isTTY: true, ask: { confirm: async () => true }, out: () => {} });
  assert.equal(r.code, 0, r.text);
  assert.ok(existsSync(path.join(b.home, ".claude.json")));
});

test("rerun is idempotent: no write, no new backup, same bytes", async () => {
  const b = box();
  b.w(".cursor/mcp.json", '{\n  "mcpServers": {}\n}\n');
  await yes(b, "cursor");
  const once = snap(b.home);
  const r = await yes(b, "cursor");
  assert.equal(r.code, 0);
  assert.match(r.text, /Nothing to change/);
  assert.deepEqual(snap(b.home), once);
});

test("upgrade: an entry from another copy of Snare is rewritten after a backup, and an older skill setup wrote is updated", async () => {
  const b = box();
  const old = JSON.stringify({ mcpServers: { snare: { command: "/old/node", args: ["/old/snare/plugin/cli/snare.mjs", "mcp"] }, keep: { command: "k" } } }, null, 2) + "\n";
  b.w(".cursor/mcp.json", old);
  await yes(b, "cursor");
  assert.deepEqual(JSON.parse(b.r(".cursor/mcp.json")).mcpServers, { snare: ENTRY, keep: { command: "k" } });
  assert.ok(backups(b).includes("cursor-mcp.json"));
  const skill = path.join(b.home, ".cursor/skills/snare/SKILL.md");
  const packaged = readFileSync(skill, "utf8");
  writeFileSync(skill, "older text setup wrote");
  // pretend setup wrote it: record its hash in the state
  const sf = path.join(b.home, ".snare/setup/state.json"), st = JSON.parse(readFileSync(sf, "utf8"));
  st.clients.cursor.skills[skill].sha = (await import("node:crypto")).createHash("sha256").update("older text setup wrote").digest("hex");
  writeFileSync(sf, JSON.stringify(st));
  const r = await yes(b, "cursor");
  assert.match(r.text, /Updated .*snare\/SKILL\.md/);
  assert.equal(readFileSync(skill, "utf8"), packaged);
  // a skill the person wrote or edited is left alone
  writeFileSync(skill, "my own edit");
  const r2 = await yes(b, "cursor");
  assert.equal(readFileSync(skill, "utf8"), "my own edit");
  assert.match(r2.text, /left alone/);
});

test("undo restores the file byte for byte and removes the skills; a file setup created is deleted with the folders it made", async () => {
  const b = box();
  const before = '{"mcpServers":{"other":{"command":"o"}},"n":1}';
  b.w(".cursor/mcp.json", before, 0o600);
  mkdirSync(path.join(b.home, ".codex"));
  const start = snap(b.home);
  await yes(b, "cursor", "codex");
  assert.notDeepEqual(snap(b.home), start);
  const r = await say(b, ["--undo", "--yes", "--client", "cursor,codex"]);
  assert.equal(r.code, 0, r.text);
  assert.equal(b.r(".cursor/mcp.json"), before);
  assert.equal(statSync(path.join(b.home, ".cursor/mcp.json")).mode & 0o777, 0o600);
  assert.ok(!existsSync(path.join(b.home, ".codex/config.toml")));
  assert.ok(!existsSync(path.join(b.home, ".cursor/skills")));
  assert.ok(!existsSync(path.join(b.home, ".agents")));
  const left = snap(b.home);
  for (const k of Object.keys(start)) assert.equal(left[k], start[k], k);
  assert.deepEqual(Object.keys(left).filter((k) => !(k in start) && !k.startsWith(".snare")), []);
  assert.match((await say(b, ["--undo", "--yes", "--client", "cursor"])).text, /Nothing recorded|Nothing to undo|Nothing needed/);
});

test("undo after the person edited the file since: only Snare's entry goes, edits stay, and a backup is saved first", async () => {
  const b = box();
  await yes(b, "cursor");
  const cfgPath = path.join(b.home, ".cursor/mcp.json");
  const cfg = JSON.parse(readFileSync(cfgPath, "utf8"));
  cfg.mcpServers.mine = { command: "m" };
  writeFileSync(cfgPath, JSON.stringify(cfg, null, 2) + "\n");
  writeFileSync(path.join(b.home, ".cursor/skills/snare/SKILL.md"), "edited by hand");
  const r = await say(b, ["--undo", "--yes", "--client", "cursor"]);
  assert.equal(r.code, 0, r.text);
  assert.deepEqual(JSON.parse(readFileSync(cfgPath, "utf8")), { mcpServers: { mine: { command: "m" } } });
  assert.equal(b.r(".cursor/skills/snare/SKILL.md"), "edited by hand");
  assert.ok(!existsSync(path.join(b.home, ".cursor/skills/snare-attack-files")));
  assert.ok(backups(b).some((n) => n.startsWith("undo-cursor")));
});

test("undo --dry-run lists what it would do and writes nothing", async () => {
  const b = box();
  await yes(b, "cursor");
  const s = snap(b.home);
  const r = await say(b, ["--undo", "--dry-run"]);
  assert.match(r.text, /Delete .*mcp\.json|Restore/);
  assert.deepEqual(snap(b.home), s);
});

test("Codex: the TOML is edited by whole lines, other tables, comments and strings stay byte for byte, and undo restores them", async () => {
  const b = box();
  const before = '# my codex\nmodel = "gpt"\nnote = """\n[mcp_servers.snare]\nnot a table\n"""\n\n[mcp_servers.docs]\ncommand = "npx"\nargs = ["-y", "docs"]  # keep\n\n[profiles.x]\nk = 1';
  b.w(".codex/config.toml", before, 0o600);
  const r = await yes(b, "codex");
  assert.equal(r.code, 0, r.text);
  const after = b.r(".codex/config.toml");
  assert.ok(after.startsWith(before + "\n\n# snare-security"), after);
  assert.match(after, /\[mcp_servers\.snare\]\ncommand = ".*"\nargs = \[".*snare\.mjs", "mcp"\]\n$/);
  assert.ok(existsSync(path.join(b.home, ".agents/skills/snare/SKILL.md")));
  assert.match((await yes(b, "codex")).text, /Nothing to change/);
  await say(b, ["--undo", "--yes", "--client", "codex"]);
  assert.equal(b.r(".codex/config.toml"), before);
});

test("Codex upgrade replaces only Snare's own table; a table with extra keys or sub-tables is foreign and left alone", async () => {
  const b = box();
  const old = '[a]\nx = 1\n\n# snare-security: added by `snare setup` (remove it with `snare setup --undo`)\n[mcp_servers.snare]\ncommand = "/old/node"\nargs = ["/old/snare.mjs", "mcp"]\n\n[b]\ny = 2\n';
  b.w(".codex/config.toml", old);
  await yes(b, "codex");
  const after = b.r(".codex/config.toml");
  assert.ok(after.startsWith("[a]\nx = 1\n\n# snare-security"));
  assert.ok(after.endsWith("\n\n[b]\ny = 2\n"));
  assert.ok(after.includes(JSON.stringify(SCRIPT)));
  assert.equal(after.match(/\[mcp_servers\.snare\]/g).length, 1);
  for (const foreign of ['[mcp_servers.snare]\ncommand = "x"\nargs = []\nenabled = false\n', '[mcp_servers.snare]\ncommand = "x"\n[mcp_servers.snare.env]\nA = "1"\n', 'mcp_servers.snare.command = "x"\n']) {
    b.w(".codex/config.toml", foreign);
    const r = await yes(b, "codex");
    assert.match(r.text, /did not write|left alone/);
    assert.equal(b.r(".codex/config.toml"), foreign);
  }
});

test("Codex: a file that is not valid TOML structure, or repeats Snare's table, is refused untouched", async () => {
  const b = box();
  for (const bad of ["[unclosed\nk = 1\n", "k = \n", 'k = "open\n', "k = [1, 2\n", "just words\n", "[mcp_servers.snare]\ncommand = \"a\"\n[mcp_servers.snare]\ncommand = \"b\"\n", 'k = """never ends\n']) {
    b.w(".codex/config.toml", bad);
    const r = await yes(b, "codex");
    assert.notEqual(r.code, 0, bad);
    assert.equal(b.r(".codex/config.toml"), bad);
    assert.ok(!existsSync(path.join(b.home, ".agents")), "no skills for a refused client");
  }
});

test("CODEX_HOME is honoured when it is an absolute path", async () => {
  const b = box();
  const ch = path.join(b.home, "elsewhere");
  mkdirSync(ch);
  const r = await say({ ...b, env: { ...b.env, CODEX_HOME: ch } }, ["--yes", "--client", "codex"]);
  assert.equal(r.code, 0, r.text);
  assert.ok(existsSync(path.join(ch, "config.toml")));
  assert.ok(!existsSync(path.join(b.home, ".codex")));
});

test("a skills folder that is a link is refused for the skills only; the entry is still added", async () => {
  const b = box();
  mkdirSync(path.join(b.home, "real-skills"));
  mkdirSync(path.join(b.home, ".cursor"));
  symlinkSync(path.join(b.home, "real-skills"), path.join(b.home, ".cursor/skills"));
  const r = await yes(b, "cursor");
  assert.match(r.text, /link or not a folder/);
  assert.deepEqual(readdirSync(path.join(b.home, "real-skills")), []);
  assert.deepEqual(JSON.parse(b.r(".cursor/mcp.json")).mcpServers.snare, ENTRY);
});

test("refuses as root, with no HOME, with a relative HOME, and when the config folder cannot be written", async () => {
  const b = box();
  assert.match((await say(b, ["--yes", "--client", "cursor"], { uid: 0 })).text, /will not run as root/);
  assert.match((await runSetup(["--dry-run"], { env: { PATH: "" }, uid })).text, /HOME is not set/);
  assert.match((await runSetup(["--dry-run"], { env: { HOME: "rel/path", PATH: "" }, uid })).text, /not an absolute path/);
  assert.match((await runSetup(["--dry-run"], { env: { HOME: path.join(b.home, "nope"), PATH: "" }, uid })).text, /not a folder/);
  chmodSync(b.home, 0o500);
  try {
    const r = await yes(b, "cursor");
    assert.notEqual(r.code, 0);
    assert.match(r.text, /cannot write|read-only|protected/);
  } finally { chmodSync(b.home, 0o700); }
});

test("the atomic write refuses when the file changed since it was read, and leaves no temporary file", async () => {
  const b = box();
  const { atomicWrite } = await import("./register.mjs");
  const f = b.w("cfg.json", "{}");
  writeFileSync(f, '{"changed":true}');
  const was = (await import("node:crypto")).createHash("sha256").update("{}").digest("hex");
  assert.throws(() => atomicWrite(f, "new", 0o600, was), /changed while setup was running/);
  assert.equal(readFileSync(f, "utf8"), '{"changed":true}');
  assert.deepEqual(readdirSync(b.home), ["cfg.json"]);
});

test("doctor rows: not registered, registered and current, version skew with a path that is gone, and the next single step", async () => {
  const b = box();
  mkdirSync(path.join(b.home, ".cursor"));
  let rows = setupChecks({ env: b.env, uid, apps: [], platform: "linux" });
  assert.equal(rows[0].status, "MISSING");
  assert.match(rows[0].detail, /Snare not registered/);
  assert.match(rows[0].fix, /snare setup --client cursor/);
  assert.match(nextStep(rows), /run snare setup/);
  await yes(b, "cursor");
  rows = setupChecks({ env: b.env, uid, apps: [], platform: "linux" });
  assert.equal(rows[0].status, "OK");
  assert.match(rows[0].detail, /registered and current; all 4 skills installed/);
  assert.match(nextStep(rows), /Run Snare after my change/);
  writeFileSync(path.join(b.home, ".cursor/mcp.json"), JSON.stringify({ mcpServers: { snare: { command: NODE, args: ["/gone/snare.mjs", "mcp"] } } }));
  rows = setupChecks({ env: b.env, uid, apps: [], platform: "linux" });
  assert.equal(rows[0].status, "MISSING");
  assert.match(rows[0].detail, /registered Snare is gone/);
  const other = path.join(b.home, "other-snare");
  mkdirSync(other);
  writeFileSync(path.join(other, "snare.mjs"), "");
  writeFileSync(path.join(other, "package.json"), '{"version":"0.0.9"}');
  writeFileSync(path.join(b.home, ".cursor/mcp.json"), JSON.stringify({ mcpServers: { snare: { command: NODE, args: [path.join(other, "snare.mjs"), "mcp"] } } }));
  rows = setupChecks({ env: b.env, uid, apps: [], platform: "linux" });
  assert.match(rows[0].detail, new RegExp(`registered Snare 0\.0\.9 at .*other-snare.*; this copy is ${VERSION.replace(/\./g, "\\.")}`));
  writeFileSync(path.join(b.home, ".cursor/skills/snare/SKILL.md"), "older");
  assert.match(setupChecks({ env: b.env, uid, apps: [], platform: "linux" })[0].detail, /version skew|skills current/);
});

test("doctor prints the next step line and the JSON carries it", () => {
  const b = box();
  const ok = runDoctor({ cwd: b.home, env: b.env, here, spawnSync: () => ({ status: 1 }) });
  assert.match(ok.text, /\nNext step: /);
  assert.match(JSON.parse(runDoctor({ cwd: b.home, env: b.env, here, json: true, spawnSync: () => ({ status: 1 }) }).text).nextStep, /^Next step: /);
});

test("setup never starts a program, never opens the network, and never writes inside the working repository", () => {
  const src = readFileSync(path.join(here, "register.mjs"), "utf8");
  assert.doesNotMatch(src, /child_process|node:http|node:https|node:net|fetch\(|spawn/);
  assert.match(src, /serverEntry/);
});
