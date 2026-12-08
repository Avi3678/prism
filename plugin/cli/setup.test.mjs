import assert from "node:assert/strict";
import { existsSync, mkdirSync, mkdtempSync, readFileSync, statSync, symlinkSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import path from "node:path";
import { test } from "node:test";
import { fileURLToPath } from "node:url";
import { readProviders } from "./harness.mjs";
import { AGENT_PROMPT, endpointProblem, INIT_USAGE as INIT_USAGE_TEXT, parseInitArgs, setup } from "./setup.mjs";

const here = path.dirname(fileURLToPath(import.meta.url));
const providers = readProviders(path.resolve(here, "..", "..", "scanner"));
const fresh = () => mkdtempSync(path.join(tmpdir(), "snare-setup-"));
const noHarness = "/nowhere/e2e";

/** Scripted answers, in order. Each entry: [method, answer]. Fails on a question it did not expect. */
function scripted(answers) {
  const asked = [];
  const next = (method, message) => {
    asked.push(`${method}: ${message}`);
    const a = answers.shift();
    assert.ok(a, `unexpected question: ${message}`);
    assert.equal(a[0], method, `asked ${method} "${message}"`);
    return Promise.resolve(a[1]);
  };
  return {
    asked,
    ask: {
      select: (m) => next("select", m),
      text: (m) => next("text", m),
      secret: (m) => next("secret", m),
      confirm: (m) => next("confirm", m),
      close: () => {},
    },
  };
}

// nodeVersion is pinned so the tests do not depend on the machine's Node (the founder's reported 22.22.0, below e2e's range).
const base = (over) => ({ env: {}, providers, harness: noHarness, isTTY: true, moreChecks: true, out: () => {}, spawn: () => assert.fail("no spawn"),
  spawnSync: () => ({ status: 1, stdout: "" }), nodeVersion: "24.8.0", ...over });

test("flags mirror e2e init: --yes, --model, --endpoint implies local, unknown values exit 2", () => {
  const ids = providers.order;
  assert.deepEqual(parseInitArgs(["--yes", "--model", "chatgpt"], ids).flags, { yes: true, accounts: false, model: "chatgpt" });
  assert.equal(parseInitArgs(["--endpoint", "http://127.0.0.1:11434/v1"], ids).flags.model, "local");
  assert.match(parseInitArgs(["--model", "gpt"], ids).error, /--model must be one of chatgpt, copilot/);
  assert.match(parseInitArgs(["--password", "x"], ids).error, /Unknown option --password/);
  assert.equal(parseInitArgs(["--no-install"], ids).flags.install, false);
});

test("the endpoint rule is e2e's: https, or http on this machine", () => {
  assert.equal(endpointProblem("http://127.0.0.1:11434/v1"), undefined);
  assert.equal(endpointProblem("https://llm.example.test/v1"), undefined);
  assert.match(endpointProblem("http://192.168.1.4/v1"), /HTTPS/);
  assert.match(endpointProblem("nope"), /base URL/);
});

test("the wizard asks in e2e's order and writes nothing before Apply", async () => {
  const dir = fresh();
  const { ask, asked } = scripted([
    ["select", "chatgpt"],
    ["confirm", true],
  ]);
  const shown = [];
  const r = await setup(base({ dir, flags: { yes: false, accounts: false, install: false }, ask, out: (t) => shown.push(t) }));
  assert.equal(r.code, 0);
  assert.deepEqual(asked.map((a) => a.split(":")[0]), ["select", "confirm"]);
  assert.match(asked[0], /Which model for agent steps\?/);
  assert.match(asked[1], /Apply these changes\?/);
  const env = readFileSync(path.join(dir, ".snare", "local.env"), "utf8");
  assert.match(env, /SNARE_MODEL_PROVIDER=chatgpt/);
  assert.equal(statSync(path.join(dir, ".snare", "local.env")).mode & 0o777, 0o600);
  assert.ok(existsSync(path.join(dir, "attacks", "private-data.md")));
  const all = shown.join("\n") + r.text;
  assert.doesNotMatch(all, /pw-aaaaaaaa|pw-bbbbbbbb/);
  assert.match(all, /Changes:/);
  assert.match(r.text, /snare login openai/); // the engine is not installed here, so the sign-in is a next step
});

test("cancelling writes nothing", async () => {
  const dir = fresh();
  const { ask } = scripted([["select", "anthropic"], ["secret", ""], ["confirm", false]]);
  const r = await setup(base({ dir, flags: { yes: false, accounts: false }, ask }));
  assert.equal(r.code, 0);
  assert.equal(r.text, "Cancelled; no changes were made");
  assert.equal(existsSync(path.join(dir, "attacks")), false);
  assert.equal(existsSync(path.join(dir, ".snare")), false);
});

test("--yes asks nothing, chooses no model unless told, never asks for accounts, and installs nothing", async () => {
  const dir = fresh();
  const { ask } = scripted([]);
  const r = await setup(base({ dir, flags: { yes: true, accounts: false }, ask, isTTY: false }));
  assert.equal(r.code, 0);
  assert.doesNotMatch(r.text, /snare init --model|snare init --accounts/);
  const r2 = await setup(base({ dir, flags: { yes: true, accounts: false, model: "local", endpoint: "http://127.0.0.1:11434/v1", modelId: "qwen3:8b" }, ask, isTTY: false }));
  assert.equal(r2.code, 0);
  assert.match(readFileSync(path.join(dir, ".snare", "local.env"), "utf8"), /SNARE_MODEL=qwen3:8b/);
});

test("no terminal without --yes, and --accounts without a terminal, are refused with exit 2", async () => {
  const dir = fresh();
  const { ask } = scripted([]);
  assert.equal((await setup(base({ dir, flags: { yes: false, accounts: false }, ask, isTTY: false }))).code, 2);
  const r = await setup(base({ dir, flags: { yes: true, accounts: true }, ask, isTTY: false }));
  assert.equal(r.code, 2);
  assert.match(r.text, /your own terminal/);
});

test("a subscription with the engine installed offers e2e's sign-in, then verifies it", async () => {
  const dir = fresh();
  const harness = mkdtempSync(path.join(tmpdir(), "snare-h-"));
  // apply the changes, then yes to the sign-in
  const { ask, asked } = scripted([["confirm", true], ["confirm", true]]);
  const spawned = [];
  let signedIn = false;
  const r = await setup(base({
    dir, harness, isTTY: true, ask, flags: { yes: false, accounts: false, model: "grok" },
    env: { SNARE_A_USERNAME: "ana@example.test", SNARE_B_USERNAME: "ben@example.test" },
    // pretend everything is installed and the login works after the sign-in
    installed: { engine: true, packages: [], browser: true },
    login: { run: async (args) => { spawned.push(args); signedIn = true; return 0; }, verify: () => ({ ok: signedIn, models: 3 }) },
  }));
  assert.equal(r.code, 0);
  assert.match(asked[1], /Sign in to SuperGrok subscription now\? This runs e2e's sign-in \(npx e2e login spacexai\)/);
  assert.deepEqual(spawned, [["spacexai"]]);
  assert.doesNotMatch(r.text, /snare login/);
});

const claude = () => providers.providers["claude-code"];

test("the wizard offers Claude Code and Codex after the subscriptions and before the key options", async () => {
  let options;
  const ask = { select: async (m, o) => { options = o.map((x) => x.value); return "none"; }, text: async () => "x", secret: async () => "x", confirm: async () => false, close() {} };
  await setup(base({ dir: fresh(), flags: { yes: false, accounts: false }, ask: { ...ask, confirm: async () => false },
    env: { SNARE_A_USERNAME: "a", SNARE_B_USERNAME: "b" } }));
  assert.deepEqual(options.slice(0, 7), ["chatgpt", "copilot", "opencode-console", "grok", "claude-code", "codex", "anthropic"]);
  assert.match(providers.providers.codex.label, /^Codex sign-in/);
  assert.match(claude().label, /^Claude Code sign-in/);
});

test("--yes never picks a model, and --yes --model claude-code writes only the choice", async () => {
  const dir = fresh();
  const { ask } = scripted([]);
  await setup(base({ dir, flags: { yes: true, accounts: false }, ask, isTTY: false }));
  assert.equal(existsSync(path.join(dir, ".snare", "local.env")), false); // no model, no accounts: nothing to save
  const r = await setup(base({ dir, flags: { yes: true, accounts: false, model: "claude-code" }, ask, isTTY: false }));
  assert.match(readFileSync(path.join(dir, ".snare", "local.env"), "utf8"), /SNARE_MODEL_PROVIDER=claude-code/);
  assert.match(r.text, /claude auth login/); // not installed here: the tool's own login is a next step
});

test("Claude Code and Codex: ready when the tool says it is signed in, with no question asked", async () => {
  for (const [id, label] of [["claude-code", /Claude Code sign-in.*ready/], ["codex", /Codex sign-in.*ready/]]) {
    const shown = [];
    const { ask } = scripted([["confirm", true]]);
    const r = await setup(base({ dir: fresh(), flags: { yes: false, accounts: false, model: id }, ask, out: (t) => shown.push(t),
      env: { SNARE_A_USERNAME: "a@example.test", SNARE_B_USERNAME: "b@example.test" }, installed: { engine: true, packages: [], browser: true },
      agent: { verify: () => ({ ok: true }), run: () => assert.fail("must not sign in again") } }));
    assert.equal(r.code, 0);
    assert.match(shown.join("\n"), label);
    assert.doesNotMatch(r.text, /auth login|codex login/);
  }
});

test("a signed-out tool: the wizard says its own login command, waits for it in this terminal, then checks again", async () => {
  const { ask, asked } = scripted([["confirm", true], ["confirm", true]]);
  const ran = [];
  let signedIn = false;
  const r = await setup(base({ dir: fresh(), flags: { yes: false, accounts: false, model: "codex" }, ask,
    env: { SNARE_A_USERNAME: "a@example.test", SNARE_B_USERNAME: "b@example.test" }, installed: { engine: true, packages: [], browser: true },
    agent: { verify: () => ({ ok: signedIn }), run: async (p) => { ran.push(p.login_command); signedIn = true; return 0; } } }));
  assert.match(asked[1], /Sign in to Codex sign-in.* now\? This runs codex login in this terminal/);
  assert.deepEqual(ran, ["codex login"]);
  assert.doesNotMatch(r.text, /codex login/);
  // declining prints the command as the next step
  const second = scripted([["confirm", true], ["confirm", false]]);
  const r2 = await setup(base({ dir: fresh(), flags: { yes: false, accounts: false, model: "claude-code" }, ask: second.ask,
    env: { SNARE_A_USERNAME: "a@example.test", SNARE_B_USERNAME: "b@example.test" }, installed: { engine: true, packages: [], browser: true },
    agent: { verify: () => ({ ok: false }), run: () => assert.fail("declined") } }));
  assert.match(r2.text, /claude auth login/);
});

test("the install list for Claude Code names the pinned packages and nothing of Snare's repository", () => {
  assert.deepEqual(Object.entries(claude().packages), [["@e2e-dev/acp", "0.1.4"], ["@agentclientprotocol/claude-agent-acp", "0.108.0"]]);
  assert.match(INIT_USAGE_TEXT, /claude-code, codex/);
});

test("None is offered in the model list as a crawl that needs no model or key, with an honest one-line hint", () => {
  const none = providers.providers.none;
  assert.equal(none.label, "None (no sign-in: signed-out checks now, the crawl once you add test accounts)");
  assert.match(none.hint, /needs no model or key/);
  assert.match(none.hint, /pages it reaches by links/);
  assert.match(none.hint, /finds less/);
  assert.ok(providers.order.includes("none"));
  assert.doesNotMatch(JSON.stringify(none), /no AI|without AI|[\u2013\u2014]/);
});

test("--yes --model none writes the choice and says what the crawl is, not that a model is required", async () => {
  const dir = fresh();
  const printed = [];
  const { ask } = scripted([]);
  const r = await setup(base({ dir, flags: { yes: true, accounts: false, model: "none" }, ask, isTTY: false, out: (t) => printed.push(t) }));
  assert.equal(r.code, 0);
  assert.match(readFileSync(path.join(dir, ".snare", "local.env"), "utf8"), /SNARE_MODEL_PROVIDER=none/);
  const all = printed.join("\n");
  assert.match(all, /crawl/);
  assert.match(all, /needs no model or key/);
  assert.match(all, /finds less/);
  assert.doesNotMatch(all, /need a model to sign in and record/);
  assert.doesNotMatch(all + r.text, /no AI|without AI/);
});

test("the usage text, the agent prompt and the attack usage describe the crawl and --click", async () => {
  const { ATTACK_USAGE } = await import("./attack.mjs");
  for (const text of [INIT_USAGE_TEXT, AGENT_PROMPT]) {
    assert.match(text, /none/);
    assert.match(text, /crawl|checks the pages it reaches by links/);
    assert.doesNotMatch(text, /no AI|without AI|[\u2013\u2014]/);
  }
  assert.match(INIT_USAGE_TEXT, /no model: signs in by filling the form and checks the pages it reaches by links/);
  assert.match(AGENT_PROMPT, /needs no model or key/);
  assert.match(ATTACK_USAGE, /--click/);
  assert.match(ATTACK_USAGE, /test accounts/);
  assert.match(ATTACK_USAGE, /may trigger actions/);
});

test("init --install checks the browser again after installing, with the same check the attack makes", async () => {
  const { EventEmitter } = await import("node:events");
  const spawn = () => { const c = new EventEmitter(); setImmediate(() => c.emit("exit", 0)); return c; };
  const r = await setup(base({ dir: fresh(), flags: { yes: true, accounts: false, model: "none", install: true }, spawn }));
  assert.equal(r.code, 2); // the fake install changed nothing, so the shell is still missing
  assert.match(r.text, /Install it by hand: cd .*npx playwright-core install chromium-headless-shell/);
});

test("init ends with one Next line that names only local steps, never a hosted workspace", async () => {
  const dir = fresh();
  const shown = [];
  const r = await setup(base({ dir, flags: { yes: true, accounts: false, model: "none", install: false }, ask: scripted([]).ask, out: (t) => shown.push(t),
    installed: { engine: true, packages: [], browser: true } }));
  assert.equal(r.code, 0);
  assert.equal(r.text.split("\n").length, 1);
  assert.match(r.text, /^Next: .*snare attack --url <your app>$/);
  assert.doesNotMatch(shown.join("\n") + r.text, /workspace|hosted|Connect GitHub|GitHub app|dry-run/i);
  assert.doesNotMatch(r.text, /[\u2013\u2014]/);
});

test("--skills takes .agents/skills, .claude/skills, both, or none; anything else exits 2", () => {
  const ids = providers.order;
  assert.deepEqual(parseInitArgs(["--skills", ".agents/skills,.claude/skills"], ids).flags.skills, [".agents/skills", ".claude/skills"]);
  assert.deepEqual(parseInitArgs(["--skills", "none"], ids).flags.skills, ["none"]);
  assert.match(parseInitArgs(["--skills", "../x"], ids).error, /--skills must be/);
  assert.match(parseInitArgs(["--skills", "none,.claude/skills"], ids).error, /--skills must be/);
  assert.match(INIT_USAGE_TEXT, /--skills <dirs>/);
});

test("--yes adds skills only with --skills, as new files, and never changes an AGENTS.md or CLAUDE.md that is there", async () => {
  const { ask } = scripted([]);
  const plain = fresh();
  await setup(base({ dir: plain, flags: { yes: true, accounts: false }, ask, isTTY: false }));
  assert.equal(existsSync(path.join(plain, ".claude")), false);
  assert.equal(existsSync(path.join(plain, ".agents")), false);

  const dir = fresh();
  writeFileSync(path.join(dir, "CLAUDE.md"), "# House rules\n");
  const shown = [];
  const r = await setup(base({ dir, flags: { yes: true, accounts: false, skills: [".agents/skills", ".claude/skills"] }, ask, isTTY: false, out: (t) => shown.push(t) }));
  assert.equal(r.code, 0);
  for (const t of [".agents/skills", ".claude/skills"]) {
    for (const s of ["snare", "snare-attack-files"]) assert.match(readFileSync(path.join(dir, t, s, "SKILL.md"), "utf8"), new RegExp(`^---\\nname: ${s}\\n`));
  }
  assert.equal(readFileSync(path.join(dir, "CLAUDE.md"), "utf8"), "# House rules\n");
  assert.match(readFileSync(path.join(dir, "AGENTS.md"), "utf8"), /read \.agents\/skills\/snare\/SKILL\.md/);
  const all = shown.join("\n");
  assert.match(all, /Create \.agents\/skills\/snare\/SKILL\.md and \.agents\/skills\/snare-alerts\/SKILL\.md and \.agents\/skills\/snare-after-change\/SKILL\.md and \.agents\/skills\/snare-attack-files\/SKILL\.md/);
  assert.match(all, /CLAUDE\.md is already there, so Snare did not change it\. To point your agent at the skill, add this line yourself: /);

  writeFileSync(path.join(dir, ".claude", "skills", "snare", "SKILL.md"), "mine\n");
  await setup(base({ dir, flags: { yes: true, accounts: false, skills: [".claude/skills"] }, ask, isTTY: false }));
  assert.equal(readFileSync(path.join(dir, ".claude", "skills", "snare", "SKILL.md"), "utf8"), "mine\n"); // kept, never overwritten
});

test("in a terminal the skills are in the Changes list and are written only after Apply", async () => {
  const dir = fresh();
  const shown = [];
  const { ask } = scripted([["select", "none"], ["confirm", false]]);
  const r = await setup(base({ dir, flags: { yes: false, accounts: false }, ask, out: (t) => shown.push(t) }));
  assert.equal(r.text, "Cancelled; no changes were made");
  assert.match(shown.join("\n"), /Create \.claude\/skills\/snare\/SKILL\.md and \.claude\/skills\/snare-alerts\/SKILL\.md and \.claude\/skills\/snare-after-change\/SKILL\.md and \.claude\/skills\/snare-attack-files\/SKILL\.md \(agent skills\)/);
  assert.equal(existsSync(path.join(dir, ".claude")), false);
  assert.equal(existsSync(path.join(dir, "CLAUDE.md")), false);
});

import { describeLine, plan as planTools } from "./tools.mjs";

const ITEMS = [
  { name: "gitleaks", version: "8.30.1", line: "Download gitleaks 8.30.1 (MIT, for the secrets lane, checksum checked) into /tools/bin" },
  { name: "trivy", version: "0.76.2", line: "Download trivy 0.76.2 (Apache-2.0, for the config lane, checksum checked) into /tools/bin" },
];
const fakeTools = (fetched = [], fail = []) => ({
  plan: (names) => { fakeTools.asked = names; return ITEMS.filter((i) => names.includes(i.name)); },
  fetch: async (t) => { fetched.push(t.name); if (fail.includes(t.name)) throw new Error(`${t.name}: the download does not match its pinned SHA-256, so Snare threw it away`); },
});

test("--tools takes default, none, or a list of pinned tool names; --url takes an http(s) address", () => {
  const ids = providers.order;
  assert.deepEqual(parseInitArgs(["--tools", "gitleaks,trivy"], ids).flags.tools, ["gitleaks", "trivy"]);
  assert.equal(parseInitArgs(["--tools", "none"], ids).flags.tools, "none");
  assert.equal(parseInitArgs(["--tools", "default"], ids).flags.tools, "default");
  assert.deepEqual(parseInitArgs(["--tools", "k6"], ids).flags.tools, ["k6"]); // accepted: it is opt-in, and said so when planned
  assert.match(parseInitArgs(["--tools", "nope"], ids).error, /--tools must be default, none, or a list of: .*gitleaks/);
  assert.match(parseInitArgs(["--tools"], ids).error, /--tools needs a value/);
  assert.equal(parseInitArgs(["--url", "http://localhost:3000"], ids).flags.url, "http://localhost:3000");
  assert.match(parseInitArgs(["--url", "localhost:3000"], ids).error, /--url/);
  assert.match(parseInitArgs(["--url", "http://u:p@localhost:3000"], ids).error, /user name and password/);
});

test("in a terminal the default tools are in the Changes list and nothing is downloaded before Apply", async () => {
  const dir = fresh(), fetched = [], shown = [];
  const { ask } = scripted([["select", "none"], ["confirm", false]]);
  const r = await setup(base({ dir, flags: { yes: false, accounts: false }, ask, tools: fakeTools(fetched), out: (t) => shown.push(t) }));
  assert.equal(r.text, "Cancelled; no changes were made");
  assert.deepEqual(fakeTools.asked, ["uv", "gitleaks", "osv-scanner"]); // what the first run uses; trivy, katana and k6 only when named
  assert.match(shown.join("\n"), /- Download gitleaks 8\.30\.1 \(MIT, for the secrets lane, checksum checked\) into/);
  assert.doesNotMatch(shown.join("\n"), /Download trivy/);
  assert.deepEqual(fetched, []);
  const named = [];
  await setup(base({ dir: fresh(), flags: { yes: true, accounts: false, tools: ["trivy"] }, ask: scripted([]).ask, isTTY: false, tools: fakeTools(named), out: () => {} }));
  assert.deepEqual(fakeTools.asked, ["trivy"]); // --tools trivy still plans it
  assert.deepEqual(named, ["trivy"]);
});

test("after Apply each planned tool is downloaded once; --tools none downloads nothing", async () => {
  const dir = fresh(), fetched = [], shown = [];
  const { ask } = scripted([["select", "none"], ["confirm", true]]);
  const r = await setup(base({ dir, flags: { yes: false, accounts: false, install: false }, ask, tools: fakeTools(fetched), out: (t) => shown.push(t) }));
  assert.equal(r.code, 0);
  assert.deepEqual(fetched, ["gitleaks"]);
  assert.match(shown.join("\n"), /gitleaks 8\.30\.1/);
  const none = [];
  const { ask: ask2 } = scripted([]);
  await setup(base({ dir: fresh(), flags: { yes: true, accounts: false, tools: "none" }, ask: ask2, isTTY: false, tools: fakeTools(none) }));
  assert.deepEqual(none, []);
});

test("--yes downloads tools only when --tools names them, and then --yes is the explicit yes", async () => {
  const { ask } = scripted([]);
  const fetched = [], shown = [];
  await setup(base({ dir: fresh(), flags: { yes: true, accounts: false }, ask, isTTY: false, tools: fakeTools(fetched), out: (t) => shown.push(t) }));
  assert.deepEqual(fetched, []);
  assert.doesNotMatch(shown.join("\n"), /Download /);
  const r = await setup(base({ dir: fresh(), flags: { yes: true, accounts: false, tools: ["gitleaks"] }, ask, isTTY: false, tools: fakeTools(fetched), out: (t) => shown.push(t) }));
  assert.equal(r.code, 0);
  assert.deepEqual(fakeTools.asked, ["gitleaks"]);
  assert.deepEqual(fetched, ["gitleaks"]);
  assert.match(shown.join("\n"), /- Download gitleaks 8\.30\.1/);
});

test("a download that fails its checksum is reported, the other tools still go ahead, and init exits 2", async () => {
  const { ask } = scripted([]);
  const fetched = [], shown = [];
  const r = await setup(base({ dir: fresh(), flags: { yes: true, accounts: false, tools: ["gitleaks", "trivy"] }, ask, isTTY: false, tools: fakeTools(fetched, ["gitleaks"]), out: (t) => shown.push(t) }));
  assert.equal(r.code, 2);
  assert.deepEqual(fetched, ["gitleaks", "trivy"]);
  assert.match(shown.join("\n"), /gitleaks: the download does not match its pinned SHA-256, so Snare threw it away/);
  assert.match(r.text, /Not installed: gitleaks\./);
  assert.match(r.text, /snare doctor/);
});

test("k6 is offered only when named, with its AGPL wording, and a tool with no pinned download is skipped with the manual way", async () => {
  const lock = { version: 1, tools: { k6: { version: "9.9.9", licence: "AGPL-3.0", for: "snare crowd", default: false, optIn: true, origin: "Grafana's release",
    assets: { "darwin-arm64": { url: "https://github.com/grafana/k6/releases/download/v9.9.9/k6.tgz", sha256: "a".repeat(64), bin: "k6" } } } } };
  const tools = { plan: (names) => planTools(names, { home: "/h/snare-security/1", env: {}, key: "darwin-arm64", lock, which: () => false }), fetch: async () => {} };
  const shown = [];
  const { ask } = scripted([]);
  await setup(base({ dir: fresh(), flags: { yes: true, accounts: false, tools: ["k6"] }, ask, isTTY: false, tools, out: (t) => shown.push(t) }));
  assert.match(shown.join("\n"), /- Download k6 9\.9\.9 \(AGPL-3\.0, for snare crowd, checksum checked\) into .*; downloaded unmodified from Grafana's release; Snare does not change or ship it/);
  // the real lock has no k6 pin yet: the name is accepted, then skipped with a plain line, and nothing is fetched
  const real = { plan: (names) => planTools(names, { home: "/h/snare-security/1", env: {}, which: () => false }), fetch: () => assert.fail("nothing pinned") };
  const said = [];
  const r = await setup(base({ dir: fresh(), flags: { yes: true, accounts: false, tools: ["k6"] }, ask, isTTY: false, tools: real, out: (t) => said.push(t) }));
  assert.equal(r.code, 0);
  assert.match(said.join("\n"), /Skipping k6: k6 has no pinned download in this version of Snare\. Install it yourself \(snare doctor says how\)\./);
  assert.match(describeLine({ name: "x", version: "1", licence: "MIT", for: "y" }, "/b"), /checksum checked\) into \/b$/);
});

test("--url is written to .snare/local.env as SNARE_APP_URL only after Apply, and is in the Changes list", async () => {
  const dir = fresh(), shown = [];
  const { ask } = scripted([]);
  const r = await setup(base({ dir, flags: { yes: true, accounts: false, url: "http://localhost:3000" }, ask, isTTY: false, out: (t) => shown.push(t) }));
  assert.equal(r.code, 0);
  assert.match(shown.join("\n"), /Set the app address in \.snare\/local\.env: http:\/\/localhost:3000/);
  assert.match(readFileSync(path.join(dir, ".snare", "local.env"), "utf8"), /^SNARE_APP_URL=http:\/\/localhost:3000$/m);
  const { ask: ask2 } = scripted([["select", "none"], ["confirm", false]]);
  const other = fresh();
  await setup(base({ dir: other, flags: { yes: false, accounts: false, url: "http://localhost:3000" }, ask: ask2 }));
  assert.equal(existsSync(path.join(other, ".snare", "local.env")), false);
});

test("the usage text describes --tools and --url without naming a competitor or using a dash", () => {
  assert.match(INIT_USAGE_TEXT, /--tools/);
  assert.match(INIT_USAGE_TEXT, /--url/);
  assert.match(INIT_USAGE_TEXT, /pinned SHA-256/);
  assert.doesNotMatch(INIT_USAGE_TEXT, /[–—]/);
});

const HOOK = { hooks: { Stop: [{ hooks: [{ type: "command", command: "snare hook claude-code", timeout: 60 }] }] } };
const MCP = { mcpServers: { snare: { command: "snare", args: ["mcp"] } } };

test("with .claude/skills, init lists and then writes .claude/settings.json and .mcp.json, as new files only", async () => {
  const { ask } = scripted([]);
  const dir = fresh();
  const shown = [];
  const r = await setup(base({ dir, flags: { yes: true, accounts: false, skills: [".claude/skills"] }, ask, isTTY: false, out: (t) => shown.push(t) }));
  assert.equal(r.code, 0);
  assert.deepEqual(JSON.parse(readFileSync(path.join(dir, ".claude", "settings.json"), "utf8")), HOOK);
  assert.deepEqual(JSON.parse(readFileSync(path.join(dir, ".mcp.json"), "utf8")), MCP);
  const all = shown.join("\n");
  assert.match(all, /Create \.claude\/settings\.json with a Stop hook that runs snare hook claude-code \(only if the file does not exist\)/);
  assert.match(all, /Create \.mcp\.json with the snare MCP server \(only if the file does not exist\)/);
  assert.match(all, /Created \.claude\/settings\.json/);
});

test("an existing .claude/settings.json or .mcp.json is never edited: the lines to add are printed instead", async () => {
  const { ask } = scripted([]);
  const dir = fresh();
  mkdirSync(path.join(dir, ".claude"));
  writeFileSync(path.join(dir, ".claude", "settings.json"), '{"mine":true}\n');
  writeFileSync(path.join(dir, ".mcp.json"), '{"mcpServers":{}}\n');
  const shown = [];
  await setup(base({ dir, flags: { yes: true, accounts: false, skills: [".claude/skills"] }, ask, isTTY: false, out: (t) => shown.push(t) }));
  assert.equal(readFileSync(path.join(dir, ".claude", "settings.json"), "utf8"), '{"mine":true}\n');
  assert.equal(readFileSync(path.join(dir, ".mcp.json"), "utf8"), '{"mcpServers":{}}\n');
  const all = shown.join("\n");
  assert.match(all, /Add this to \.claude\/settings\.json yourself:/);
  assert.match(all, /snare hook claude-code/);
  assert.match(all, /Add this to \.mcp\.json yourself:/);
  assert.match(all, /"args": \[\s*"mcp"\s*\]/);
  assert.doesNotMatch(all, /Create \.claude\/settings\.json/);
});

test("nothing is written through a link, and --skills none or --yes alone write neither file", async () => {
  const { ask } = scripted([]);
  const linked = fresh();
  const elsewhere = fresh();
  symlinkSync(elsewhere, path.join(linked, ".claude"));
  symlinkSync(path.join(elsewhere, "target.json"), path.join(linked, ".mcp.json"));
  await setup(base({ dir: linked, flags: { yes: true, accounts: false, skills: [".claude/skills"] }, ask, isTTY: false }));
  assert.equal(existsSync(path.join(elsewhere, "settings.json")), false);
  assert.equal(existsSync(path.join(elsewhere, "target.json")), false);

  for (const flags of [{ yes: true, accounts: false, skills: ["none"] }, { yes: true, accounts: false }, { yes: true, accounts: false, skills: [".agents/skills"] }]) {
    const dir = fresh();
    await setup(base({ dir, flags, ask, isTTY: false }));
    assert.equal(existsSync(path.join(dir, ".claude", "settings.json")), false);
    assert.equal(existsSync(path.join(dir, ".mcp.json")), false);
  }
});

test("in a terminal the two files are in the Changes list and written only after Apply", async () => {
  const dir = fresh();
  const shown = [];
  const { ask } = scripted([["select", "none"], ["confirm", false]]);
  await setup(base({ dir, flags: { yes: false, accounts: false }, ask, out: (t) => shown.push(t) }));
  assert.match(shown.join("\n"), /Create \.mcp\.json with the snare MCP server/);
  assert.equal(existsSync(path.join(dir, ".mcp.json")), false);
  assert.equal(existsSync(path.join(dir, ".claude")), false);
});

import { realDeps } from "./hook.mjs";

test("the address snare init --url saves is the one the Claude Code hook reads, and an attack with no --url reads, so all three agree", async () => {
  const dir = fresh();
  const { ask } = scripted([]);
  await setup(base({ dir, flags: { yes: true, accounts: false, url: "http://localhost:3123" }, ask, isTTY: false }));
  assert.equal(realDeps(dir, "s1", {}).appUrl(), "http://localhost:3123"); // the hook's lookup, from the file init wrote
  assert.equal(realDeps(dir, "s1", { SNARE_APP_URL: "http://localhost:9" }).appUrl(), "http://localhost:9"); // the shell wins in both
});

test("in a terminal init asks only the model (None first choice) and the one Apply; no account question", async () => {
  const dir = fresh();
  const { ask, asked } = scripted([["select", "none"], ["confirm", true]]);
  const r = await setup(base({ dir, flags: { yes: false, accounts: false, install: false, tools: "none", skills: ["none"] }, ask }));
  assert.equal(r.code, 0);
  assert.deepEqual(asked.map((a) => a.split(":")[0]), ["select", "confirm"]);
  const env = readFileSync(path.join(dir, ".snare", "local.env"), "utf8");
  assert.match(env, /SNARE_MODEL_PROVIDER=none/);
  assert.doesNotMatch(env, /SNARE_A_|SNARE_SIGN_IN_URL/);
});

test("the model question starts on None when nothing is saved", async () => {
  const seen = [];
  const ask = { select: async (m, options, initial) => { seen.push(options[initial].value); return "none"; }, confirm: async () => true, close() {} };
  await setup(base({ dir: fresh(), flags: { yes: false, accounts: false, install: false, tools: "none", skills: ["none"] }, ask }));
  assert.deepEqual(seen, ["none"]);
});

test("with no accounts and no model, init installs no browser engine and asks nothing about it", async () => {
  const { ask, asked } = scripted([["select", "none"], ["confirm", true]]);
  const r = await setup(base({ dir: fresh(), flags: { yes: false, accounts: false, tools: "none", skills: ["none"] }, ask,
    installed: { engine: false, packages: [], browser: false } }));
  assert.equal(r.code, 0);
  assert.equal(asked.length, 2);
  assert.doesNotMatch(r.text, /--install/);
});

test("--accounts still asks for both accounts and the sign-in path, hidden, in a terminal", async () => {
  const dir = fresh();
  const { ask, asked } = scripted([["select", "none"], ["text", "ana@example.test"], ["secret", "pw-aaaaaaaa"],
    ["text", "ben@example.test"], ["secret", "pw-bbbbbbbb"], ["text", "/login"], ["confirm", true]]);
  const r = await setup(base({ dir, flags: { yes: false, accounts: true, install: false, tools: "none", skills: ["none"] }, ask }));
  assert.equal(r.code, 0);
  assert.equal(asked.length, 7);
  assert.match(readFileSync(path.join(dir, ".snare", "local.env"), "utf8"), /SNARE_A_USERNAME=ana@example.test/);
});

test("with no accounts the Next line has no account or model step, and the accounts hint is said once", async () => {
  const shown = [];
  const r = await setup(base({ dir: fresh(), flags: { yes: true, accounts: false }, ask: scripted([]).ask, isTTY: false, out: (t) => shown.push(t) }));
  assert.equal(r.code, 0);
  assert.doesNotMatch(r.text, /snare init --accounts|snare init --model/);
  assert.match(shown.join("\n"), /Cross-account checks need two test accounts: snare init --accounts, in your own terminal\./);
});

const found = (urls, hint = null) => async () => ({ found: urls.map((url) => ({ url, port: Number(new URL(url).port) })), hint });

test("one running app is found, listed in the Changes, saved and attacked after the one yes", async () => {
  const dir = fresh(), shown = [], runs = [];
  const { ask } = scripted([["select", "none"], ["confirm", true]]);
  const r = await setup(base({ dir, flags: { yes: false, accounts: false, tools: "none", skills: ["none"] }, ask, out: (t) => shown.push(t),
    installed: { engine: true, packages: [], browser: true },
    detect: found(["http://localhost:5173"], { name: "Vite", port: 5173 }),
    attack: async (args, o) => { runs.push([args, o.cwd]); mkdirSync(path.join(o.cwd, ".snare", "report"), { recursive: true }); writeFileSync(path.join(o.cwd, ".snare", "report", "report.json"), "{}"); return 3; } }));
  const all = shown.join("\n");
  assert.match(all, /Found your app at http:\/\/localhost:5173 \(Vite\)\./);
  assert.match(all, /- Run a first attack on http:\/\/localhost:5173: signed out, GET requests only/);
  assert.match(readFileSync(path.join(dir, ".snare", "local.env"), "utf8"), /SNARE_APP_URL=http:\/\/localhost:5173/);
  assert.deepEqual(runs, [[["--url", "http://localhost:5173", "--no-attacker"], dir]]);
  assert.equal(r.code, 0); // D1: a verdict was printed, so setup succeeded
});

test("a first attack in a terminal asks before installing the browser engine it uses, with no account and no model", async () => {
  const { ask, asked } = scripted([["select", "none"], ["confirm", true], ["confirm", false]]);
  const runs = [];
  const r = await setup(base({ dir: fresh(), flags: { yes: false, accounts: false, tools: "none", skills: ["none"] }, ask,
    installed: { engine: false, packages: [], browser: false }, detect: found(["http://localhost:5173"]),
    attack: async (args, o) => { runs.push(args); wroteReport(o.cwd); return 3; } }));
  assert.match(asked[2], /Install the browser engine.*headless Chromium shell.*Nothing is added to your repository/);
  assert.equal(runs.length, 1); // a no still runs the first attack, which says what it could not explore
  assert.match(r.text, /snare init --yes --install/);
});

test("a browser engine install that fails does not stop the signed-out first attack", async () => {
  const { ask } = scripted([["select", "none"], ["confirm", true], ["confirm", true]]);
  const runs = [], shown = [];
  const spawn = () => ({ on(event, fn) { if (event === "exit") queueMicrotask(() => fn(1)); } });
  const r = await setup(base({ dir: fresh(), flags: { yes: false, accounts: false, tools: "none", skills: ["none"] }, ask, spawn, out: (t) => shown.push(t),
    installed: { engine: true, packages: [], browser: false }, detect: found(["http://localhost:5173"]),
    attack: async (args, o) => { runs.push(args); wroteReport(o.cwd); return 3; } }));
  assert.equal(runs.length, 1);
  assert.match(shown.join("\n"), /The install did not finish/);
  assert.match(r.text, /snare init --yes --install/);
});

test("--yes never installs the browser engine without --install, even with a first attack", async () => {
  const r = await setup(base({ dir: fresh(), flags: { yes: true, accounts: false }, ask: scripted([]).ask, isTTY: false,
    installed: { engine: false, packages: [], browser: false }, detect: found(["http://localhost:3000"]),
    attack: async (args, o) => { wroteReport(o.cwd); return 3; } }));
  assert.equal(r.code, 0); // base's spawn fails the test if anything is installed
});

test("nothing running: init asks once for the address; an empty answer skips the first attack", async () => {
  const runs = [];
  const { ask, asked } = scripted([["text", ""], ["select", "none"], ["confirm", true]]);
  const r = await setup(base({ dir: fresh(), flags: { yes: false, accounts: false, tools: "none", skills: ["none"] }, ask,
    detect: found([], { name: "Next.js", port: 3000 }), attack: async () => { runs.push(1); return 0; } }));
  assert.match(asked[0], /Address of your running app/);
  assert.match(asked[0], /localhost:3000/);
  assert.deepEqual(runs, []);
  assert.match(r.text, /start your app, then run snare attack --url http:\/\/localhost:3000/);
});

test("--yes with no running app says so and prints the exact command, with the project's own port", async () => {
  const shown = [], runs = [];
  const r = await setup(base({ dir: fresh(), flags: { yes: true, accounts: false }, ask: scripted([]).ask, isTTY: false, out: (t) => shown.push(t),
    detect: async () => ({ found: [], hint: null, expected: 4406, tried: [4406, 3000, 5173] }), attack: async () => { runs.push(1); return 0; } }));
  assert.deepEqual(runs, []);
  assert.match(shown.join("\n"), /No running app was found on this machine \(tried localhost ports 4406, 3000, 5173\)\. No first attack was run\./);
  assert.match(shown.join("\n"), /Start your app, then run: snare attack --url http:\/\/localhost:4406\n/);
  assert.match(r.text, /start your app, then run snare attack --url http:\/\/localhost:4406/);
});

test("with no port to go on, the command says which part to change", async () => {
  const shown = [];
  await setup(base({ dir: fresh(), flags: { yes: true, accounts: false }, ask: scripted([]).ask, isTTY: false, out: (t) => shown.push(t),
    detect: async () => ({ found: [], hint: null, expected: null, tried: [3000] }) }));
  assert.match(shown.join("\n"), /snare attack --url http:\/\/localhost:3000\n.*Change 3000 to the port your app prints when it starts\./s);
});

test("two running apps: init asks which one", async () => {
  const { ask, asked } = scripted([["select", "http://localhost:3000"], ["select", "none"], ["confirm", true]]);
  await setup(base({ dir: fresh(), flags: { yes: false, accounts: false, tools: "none", skills: ["none"] }, ask,
    installed: { engine: true, packages: [], browser: true }, detect: found(["http://localhost:3000", "http://localhost:5173"]), attack: async () => 0 }));
  assert.match(asked[0], /Which app should Snare attack\?/);
});

test("--no-run, --yes without a found app, and a remote address never start an attack", async () => {
  const runs = [];
  const attack = async () => { runs.push(1); return 0; };
  await setup(base({ dir: fresh(), flags: { yes: true, accounts: false, run: false }, ask: scripted([]).ask, isTTY: false, detect: found(["http://localhost:3000"]), attack }));
  await setup(base({ dir: fresh(), flags: { yes: true, accounts: false }, ask: scripted([]).ask, isTTY: false, detect: found([]), attack }));
  const r = await setup(base({ dir: fresh(), flags: { yes: true, accounts: false, url: "https://staging.example.test" }, ask: scripted([]).ask, isTTY: false, attack }));
  assert.deepEqual(runs, []);
  assert.match(r.text, /--allow-remote/);
});

test("--yes with a found app runs the first attack (agents see the screen); a run that cannot start is exit 2", async () => {
  const r = await setup(base({ dir: fresh(), flags: { yes: true, accounts: false }, ask: scripted([]).ask, isTTY: false,
    detect: found(["http://localhost:3000"]), attack: async () => 2 }));
  assert.equal(r.code, 2);
  assert.match(r.text, /The first attack could not start/);
});

test("Ctrl+C during the first attack is exit 130", async () => {
  const r = await setup(base({ dir: fresh(), flags: { yes: true, accounts: false }, ask: scripted([]).ask, isTTY: false,
    detect: found(["http://localhost:3000"]), attack: async () => 130 }));
  assert.equal(r.code, 130);
});

test("a saved address is used without looking for a running app", async () => {
  const dir = fresh();
  mkdirSync(path.join(dir, ".snare"));
  writeFileSync(path.join(dir, ".snare", "local.env"), "SNARE_APP_URL=http://localhost:4000\n");
  const runs = [];
  await setup(base({ dir, flags: { yes: true, accounts: false }, ask: scripted([]).ask, isTTY: false,
    detect: () => assert.fail("must not look"), attack: async (args) => { runs.push(args); return 0; } }));
  assert.deepEqual(runs, [["--url", "http://localhost:4000", "--no-attacker"]]);
});

test("--no-run is a flag; --url still wins over detection", () => {
  assert.equal(parseInitArgs(["--no-run"], providers.order).flags.run, false);
  assert.match(INIT_USAGE_TEXT, /--no-run/);
});

const wroteReport = (dir) => { mkdirSync(path.join(dir, ".snare", "report"), { recursive: true }); writeFileSync(path.join(dir, ".snare", "report", "report.json"), "{}"); };

test("init exits 0 only when the attack printed a verdict (exit 0, 1 or 3 with a fresh report); any other end is exit 2", async () => {
  const yes = { yes: true, accounts: false };
  for (const [code, writes, want] of [[0, true, 0], [1, true, 0], [3, true, 0], [1, false, 2], [3, false, 2], [137, true, 2], [127, false, 2]]) {
    const dir = fresh();
    const r = await setup(base({ dir, flags: yes, ask: scripted([]).ask, isTTY: false, detect: found(["http://localhost:3000"]),
      attack: async (args, o) => { if (writes) wroteReport(o.cwd); return code; } }));
    assert.equal(r.code, want, `attack exit ${code}, report ${writes}`);
    if (want === 2) assert.match(r.text, /first attack/);
  }
});

test("an old report.json from an earlier run is not a verdict for this run", async () => {
  const dir = fresh();
  wroteReport(dir);
  const old = new Date(Date.now() - 3600_000);
  (await import("node:fs")).utimesSync(path.join(dir, ".snare", "report", "report.json"), old, old);
  const r = await setup(base({ dir, flags: { yes: true, accounts: false }, ask: scripted([]).ask, isTTY: false, detect: found(["http://localhost:3000"]), attack: async () => 1 }));
  assert.equal(r.code, 2);
});

test("an address that only starts like 127 or ends in localhost is not this machine, so no first attack", async () => {
  const runs = [];
  for (const url of ["http://127.0.0.1.evil.example", "http://127.1.2.3.4", "http://localhost.evil.example", "http://127.0.0.256"]) {
    await setup(base({ dir: fresh(), flags: { yes: true, accounts: false, url }, ask: scripted([]).ask, isTTY: false, attack: async () => { runs.push(url); return 0; } }));
  }
  assert.deepEqual(runs, []);
  for (const url of ["http://127.0.0.1:3000", "http://[::1]:3000", "http://localhost:3000", "http://app.localhost:3000"]) {
    await setup(base({ dir: fresh(), flags: { yes: true, accounts: false, url }, ask: scripted([]).ask, isTTY: false, attack: async (a, o) => { runs.push(url); wroteReport(o.cwd); return 3; } }));
  }
  assert.equal(runs.length, 4);
});

test("--yes with several apps found picks none: no first attack, no saved address, and it says to pass --url", async () => {
  const runs = [], shown = [];
  const dir = fresh();
  const r = await setup(base({ dir, flags: { yes: true, accounts: false }, ask: scripted([]).ask, isTTY: false, out: (t) => shown.push(t),
    detect: found(["http://localhost:3000", "http://localhost:5173"]), attack: async () => { runs.push(1); return 0; } }));
  assert.deepEqual(runs, []);
  assert.equal(r.code, 0);
  assert.match(shown.join("\n"), /Found 2 apps/);
  assert.match(shown.join("\n"), /--url/);
  assert.equal(existsSync(path.join(dir, ".snare", "local.env")), false);
  // --url (or a saved address) still wins and runs
  await setup(base({ dir: fresh(), flags: { yes: true, accounts: false, url: "http://localhost:5173" }, ask: scripted([]).ask, isTTY: false,
    detect: found(["http://localhost:3000", "http://localhost:5173"]), attack: async (a, o) => { runs.push(a[1]); wroteReport(o.cwd); return 3; } }));
  assert.deepEqual(runs, ["http://localhost:5173"]);
});

test("the agent prompt says init also runs a first attack on a running app, and how to skip or choose", () => {
  assert.match(AGENT_PROMPT, /first (signed-out )?attack/);
  assert.match(AGENT_PROMPT, /--no-run/);
  assert.match(AGENT_PROMPT, /--url/);
});

test("in a terminal, init asks once whether to turn on the AI attacker: the default is no, a no writes nothing about it", async () => {
  const dir = fresh();
  const shown = [], defaults = [];
  const { ask, asked } = scripted([["select", "none"], ["confirm", false], ["confirm", true]]);
  const r = await setup(base({ dir, flags: { yes: false, accounts: false, tools: "none", skills: ["none"] }, ask: { ...ask, confirm: (m, d) => { defaults.push(d); return ask.confirm(m, d); } },
    offerAttacker: true, out: (t) => shown.push(t), attackerStatus: () => assert.fail("not turned on") }));
  assert.equal(r.code, 0);
  assert.match(asked[1], /Turn on the AI attacker\?/);
  assert.equal(defaults[0], false);
  assert.match(shown.join("\n"), /costs money at your model provider/);
  assert.doesNotMatch(readFileSync(path.join(dir, ".snare", "local.env"), "utf8"), /SNARE_ATTACKER/);
});

test("a yes in init is listed in the Changes, saved only after Apply, and followed by what is still missing", async () => {
  const dir = fresh();
  const shown = [], looked = [];
  const { ask } = scripted([["select", "anthropic"], ["secret", "sk-ant-typed-here-123456"], ["confirm", true], ["text", "3"], ["text", "3"], ["text", "15"], ["confirm", false], ["confirm", true], ["confirm", false]]);
  const r = await setup(base({ dir, flags: { yes: false, accounts: false, tools: "none", skills: ["none"], install: false }, ask, offerAttacker: true,
    out: (t) => shown.push(t), attackerStatus: async (d) => { looked.push(d); return 0; } }));
  const all = shown.join("\n");
  assert.match(all, /- Turn on the AI attacker in \.snare\/local\.env: up to \$3 a run at your model provider, your app's pages and answers sent to it, your source code not sent/);
  assert.match(readFileSync(path.join(dir, ".snare", "local.env"), "utf8"), /SNARE_ATTACKER=on\nSNARE_ATTACKER_BUDGET_USD=3\nSNARE_ATTACKER_SOURCE=no/);
  assert.deepEqual(looked, [dir]);
  assert.ok(!all.includes("sk-ant-typed-here-123456"));
});

test("init never asks about the attacker with --yes, or again once it is chosen", async () => {
  await setup(base({ dir: fresh(), flags: { yes: true, accounts: false, tools: "none" }, ask: scripted([]).ask, isTTY: true, offerAttacker: true }));
  const dir = fresh();
  mkdirSync(path.join(dir, ".snare"));
  writeFileSync(path.join(dir, ".snare", "local.env"), "SNARE_ATTACKER=on\n");
  const { ask, asked } = scripted([["select", "none"], ["confirm", true]]);
  await setup(base({ dir, flags: { yes: false, accounts: false, tools: "none", skills: ["none"] }, ask, offerAttacker: true }));
  assert.equal(asked.length, 2);
});

test("init shows a login route as a commented suggestion, writes it only after Apply, and never turns it on", async () => {
  const dir = fresh();
  const shown = [];
  const routes = [{ method: "POST", path: "/api/login", file: "server.mjs", fields: ["email", "password"] }];
  const r = await setup(base({ dir, flags: { yes: true, accounts: false }, ask: scripted([]).ask, isTTY: false, out: (t) => shown.push(t), signInRoutes: async () => routes }));
  assert.equal(r.code, 0);
  assert.match(shown.join("\n"), /commented suggestion .*SNARE_SIGN_IN_API=\/api\/login/);
  const text = readFileSync(path.join(dir, ".snare", "local.env"), "utf8");
  assert.match(text, /^# SNARE_SIGN_IN_API=\/api\/login$/m);
  assert.doesNotMatch(text, /^SNARE_SIGN_IN_API=/m);
  const failing = await setup(base({ dir: fresh(), flags: { yes: true, accounts: false }, ask: scripted([]).ask, isTTY: false, signInRoutes: async () => { throw new Error("boom"); } }));
  assert.equal(failing.code, 0, "the route reader failing never stops setup");
});

test("init --yes ends with snare protect, passing --yes and --origin", async () => {
  const dir = fresh();
  const seen = [];
  const r = await setup(base({ dir, flags: { yes: true, accounts: false, tools: "none", origin: "https://app.example.com" }, ask: scripted([]).ask, isTTY: false,
    protect: async (args) => { seen.push(args); return { code: 0, text: "protected" }; } }));
  assert.deepEqual(seen, [["--yes", "--origin", "https://app.example.com"]]);
  assert.equal(r.code, 0);
  assert.match(r.text, /^Next: /);
  assert.ok(existsSync(path.join(dir, "snare.config.json")), "the setup steps ran first");
  assert.equal(parseInitArgs(["--origin", "https://app.example.com", "--checks"], providers.order).flags.checks, true);
});

test("without --checks, init no longer asks the model or attacker questions; --model still works", async () => {
  const dir = fresh();
  const { ask, asked } = scripted([["confirm", true]]);
  const r = await setup(base({ dir, moreChecks: undefined, flags: { yes: false, accounts: false, tools: "none", skills: ["none"] }, ask, offerAttacker: true }));
  assert.equal(r.code, 0);
  assert.deepEqual(asked.map((a) => a.split(":")[0]), ["confirm"]);
  const dir2 = fresh();
  await setup(base({ dir: dir2, moreChecks: undefined, flags: { yes: true, accounts: false, tools: "none", model: "none" }, ask: scripted([]).ask, isTTY: false }));
  assert.match(readFileSync(path.join(dir2, ".snare", "local.env"), "utf8"), /SNARE_MODEL_PROVIDER=none/);
});

test("a cancelled or failed init does not go on to protect", async () => {
  const dir = fresh();
  const { ask } = scripted([["confirm", false]]);
  const r = await setup(base({ dir, moreChecks: undefined, flags: { yes: false, accounts: false, tools: "none", skills: ["none"] }, ask,
    protect: async () => assert.fail("protect must not run") }));
  assert.match(r.text, /^Cancelled/);
});
