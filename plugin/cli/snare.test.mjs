import assert from "node:assert/strict";
import { execFileSync, spawnSync } from "node:child_process";
import { existsSync, mkdirSync, mkdtempSync, readFileSync, readdirSync, symlinkSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import path from "node:path";
import { test } from "node:test";
import { fileURLToPath } from "node:url";
import { STARTER_FILES, USAGE, init, main, nodeGate, report } from "./snare.mjs";

const here = path.dirname(fileURLToPath(import.meta.url));
const fresh = () => mkdtempSync(path.join(tmpdir(), "snare-init-"));

test("a fresh repository gets one attack file that fits any app, a page of examples and a config file", () => {
  const dir = fresh();
  const r = init(dir);
  assert.equal(r.ok, true);
  assert.deepEqual(r.created, ["attacks/", "attacks/private-data.md", "attacks/README.md", "snare.config.json", "snare.scope.toml", "snare.policy.toml", ".snare/.gitignore"]);
  assert.equal(readFileSync(path.join(dir, ".snare", ".gitignore"), "utf8"), "*\n"); // recordings and settings never reach git
  assert.deepEqual(readdirSync(path.join(dir, "attacks")).sort(), [...STARTER_FILES, "README.md"].sort());
  assert.deepEqual(JSON.parse(readFileSync(path.join(dir, "snare.config.json"), "utf8")), { version: 1, attacks: "attacks" });
});

test("running it twice changes nothing", () => {
  const dir = fresh();
  init(dir);
  writeFileSync(path.join(dir, "snare.config.json"), '{"mine": true}');
  const r = init(dir);
  assert.deepEqual(r.created, []);
  assert.deepEqual(r.kept, ["snare.config.json", "snare.scope.toml", "snare.policy.toml", ".snare/.gitignore"]);
  assert.match(r.notes.join(" "), /already has attack files/);
  assert.equal(readFileSync(path.join(dir, "snare.config.json"), "utf8"), '{"mine": true}');
});

test("attacks someone already wrote are left alone and no starters are added", () => {
  const dir = fresh();
  mkdirSync(path.join(dir, "attacks"));
  writeFileSync(path.join(dir, "attacks", "mine.md"), "My own attack sentence");
  const r = init(dir);
  assert.deepEqual(readdirSync(path.join(dir, "attacks")), ["mine.md"]);
  assert.equal(readFileSync(path.join(dir, "attacks", "mine.md"), "utf8"), "My own attack sentence");
  assert.deepEqual(r.created, ["snare.config.json", "snare.scope.toml", "snare.policy.toml", ".snare/.gitignore"]);
});

test("an attacks path that is a file or a link is refused", () => {
  const a = fresh();
  writeFileSync(path.join(a, "attacks"), "not a folder");
  assert.equal(init(a).ok, false);
  assert.equal(existsSync(path.join(a, "snare.config.json")), false);
  const b = fresh(), elsewhere = fresh();
  symlinkSync(elsewhere, path.join(b, "attacks"));
  assert.equal(init(b).ok, false);
  assert.deepEqual(readdirSync(elsewhere), []);
});

test("init never writes .snare/.gitignore through a link or over a file that is there", () => {
  const a = fresh(), elsewhere = fresh();
  symlinkSync(elsewhere, path.join(a, ".snare"));
  const r = init(a);
  assert.ok(!r.created.includes(".snare/.gitignore") && r.notes.join(" ").includes(".snare"));
  assert.deepEqual(readdirSync(elsewhere), []);
  const b = fresh();
  mkdirSync(path.join(b, ".snare"));
  writeFileSync(path.join(b, ".snare", ".gitignore"), "mine\n");
  assert.ok(init(b).kept.includes(".snare/.gitignore"));
  assert.equal(readFileSync(path.join(b, ".snare", ".gitignore"), "utf8"), "mine\n");
});

test("a config path that is a dangling link is not written through", () => {
  const dir = fresh(), outside = path.join(fresh(), "target.json");
  symlinkSync(outside, path.join(dir, "snare.config.json"));
  const r = init(dir);
  assert.ok(r.kept.includes("snare.config.json"));
  assert.equal(existsSync(outside), false);
});

test("the report lists what happened and ends with one true local Next line", () => {
  const text = report(init(fresh()));
  assert.match(text, /Created attacks\/private-data\.md/);
  assert.equal(text.split("\n").filter((l) => l.startsWith("Next:")).length, 1);
  assert.match(text, /Next: .*snare attack --url <your app>/);
  assert.doesNotMatch(text, /workspace|hosted|Connect GitHub|GitHub app|Install the hook|verified/i);
  assert.doesNotMatch(text + USAGE, /[–—]|\p{Extended_Pictographic}/u);
});

test("main routes each command and prints the agent instruction block", () => {
  const dir = fresh();
  assert.deepEqual(main(["node", "snare", "init", "--yes"], dir), { init: { args: ["--yes"] } });
  assert.deepEqual(main(["node", "snare", "login", "openai"], dir), { e2e: { command: "login", args: ["openai"] } });
  assert.deepEqual(main(["node", "snare", "models"], dir), { e2e: { command: "models", args: [] } });
  assert.deepEqual(main(["node", "snare", "attack", "--url", "x"], dir), { attack: ["--url", "x"] });
  assert.deepEqual(main(["node", "snare", "doctor", "--json"], dir), { doctor: ["--json"] });
  assert.deepEqual(main(["node", "snare", "race", "coupon-once", "--json"], dir), { race: ["coupon-once", "--json"] });
  assert.match(USAGE, /snare race \[name\] \[--list\] \[--json\]/);
  assert.match(USAGE, /snare doctor \[--json\]/);
  const prompt = main(["node", "snare", "agent-prompt"], dir);
  assert.equal(prompt.code, 0);
  assert.match(prompt.text, /Ask me which model to use for agent steps: a ChatGPT, GitHub Copilot, OpenCode Console, or SuperGrok subscription, my own Claude Code or Codex sign-in, an API key, a local model, or none \(a crawl that needs no model or key/);
  assert.match(prompt.text, /give me the `snare login <provider>` command \(for Claude Code or Codex, the tool's own login: `claude auth login` or `codex login`\) and wait until I confirm/);
  assert.match(prompt.text, /Never ask for the passwords in chat/);
  assert.doesNotMatch(prompt.text, /[\u2013\u2014]/);
  assert.deepEqual(main(["node", "snare"], dir), { code: 1, text: USAGE });
  assert.deepEqual(main(["node", "snare", "--help"], dir), { code: 0, text: USAGE });
});

test("package.json ships every module the command imports", () => {
  const pkg = JSON.parse(readFileSync(path.join(here, "package.json"), "utf8"));
  for (const f of ["snare.mjs", "attack.mjs", "scaffold.mjs", "setup.mjs", "ask.mjs", "envfile.mjs", "harness.mjs", "login.mjs", "doctor.mjs", "names.mjs", "home.mjs", "try.mjs", "try-traps.mjs", "starters", "engine"]) {
    assert.ok(pkg.files.includes(f), f);
  }
  assert.equal(pkg.private, true);
  assert.equal(pkg.license, "Apache-2.0");
});

test("it runs as a program: init --yes writes the files and installs nothing", () => {
  const dir = fresh();
  const r = spawnSync(process.execPath, [path.join(here, "snare.mjs"), "init", "--yes", "--no-install"], { cwd: dir, encoding: "utf8" });
  assert.equal(r.status, 0);
  assert.match(r.stderr, /Created snare\.config\.json/);
  assert.match(r.stdout, /^Next: /);
  assert.equal(existsSync(path.join(dir, ".snare", "local.env")), false); // --yes chose no model and asked for no accounts
  assert.equal(spawnSync(process.execPath, [path.join(here, "snare.mjs"), "init", "--model", "gpt"], { cwd: dir, encoding: "utf8" }).status, 2);
});

test("the scaffold has no way to reach the network or run commands, and snare.mjs itself imports none of that", () => {
  const forbidden = /node:(http|https|http2|net|tls|dgram|dns|child_process|worker_threads)|\bfetch\s*\(|XMLHttpRequest|WebSocket/;
  const scaffold = readFileSync(path.join(here, "scaffold.mjs"), "utf8");
  assert.doesNotMatch(scaffold, forbidden);
  assert.deepEqual([...scaffold.matchAll(/from "([^"]+)"/g)].map((m) => m[1]).sort(), ["node:fs", "node:path", "node:url"]);
  assert.doesNotMatch(readFileSync(path.join(here, "snare.mjs"), "utf8"), forbidden);
});

test("attack is handed to the engine launcher with its arguments", () => {
  assert.deepEqual(main(["node", "snare", "attack", "--url", "http://localhost:3000"], "/"), { attack: ["--url", "http://localhost:3000"] });
});

test("the starter files are short, plain and free of dashes", () => {
  for (const name of STARTER_FILES) {
    const text = readFileSync(path.join(here, "starters", "attacks", name), "utf8");
    assert.ok(text.length < 2000);
    assert.doesNotMatch(text, /[–—]|\p{Extended_Pictographic}/u);
    assert.match(name, /^[a-z0-9][a-z0-9-]{0,62}\.md$/);
  }
});

test("the one starter names nothing an app may not have: no invoices, no AI feature, no journey", () => {
  assert.deepEqual(STARTER_FILES, ["private-data.md"]);
  const lines = readFileSync(path.join(here, "starters", "attacks", "private-data.md"), "utf8").split("\n");
  const sentence = lines.filter((l) => l.trim() && !l.startsWith("#")).join(" ");
  assert.doesNotMatch(sentence, /invoice|order|\bAI\b|assistant|bill|kind:/i);
  assert.match(sentence, /another account's private data/);
});

test("the examples live in attacks/README.md, which Snare never reads as an attack, and say they are not checks of this app", () => {
  const text = readFileSync(path.join(here, "starters", "attacks", "README.md"), "utf8");
  assert.match(text, /Snare does not read this file/);
  assert.match(text, /none of them is a check of your app/);
  for (const word of ["invoices", "kind: abuse", "kind: works", "record id", "NOT CHECKED"]) assert.ok(text.includes(word), word);
  assert.doesNotMatch(text, /[\u2013\u2014]|\p{Extended_Pictographic}/u);
});

test("a person's own attacks/README.md is never overwritten", () => {
  const dir = fresh();
  mkdirSync(path.join(dir, "attacks"));
  writeFileSync(path.join(dir, "attacks", "README.md"), "mine");
  const r = init(dir);
  assert.ok(r.created.includes("attacks/private-data.md"));
  assert.equal(readFileSync(path.join(dir, "attacks", "README.md"), "utf8"), "mine");
});


import { planScaffold } from "./scaffold.mjs";

test("the scaffold plan lists what init would create and writes nothing", () => {
  const dir = fresh();
  assert.deepEqual(planScaffold(dir), ["Create attacks/ with 1 starter attack file and a README of examples", "Create snare.config.json",
    "Create snare.scope.toml (which hosts, accounts and lanes a run may use)", "Create snare.policy.toml (what a change must pass)",
    "Create .snare/.gitignore (keeps recordings and settings out of git)"]);
  assert.deepEqual(readdirSync(dir), []);
  init(dir);
  assert.deepEqual(planScaffold(dir), []);
});

test("rerun is routed to the engine, and the starters name every lane plainly", () => {
  assert.deepEqual(main(["node", "snare", "rerun", "f-1a2b3c4"], "/"), { rerun: ["f-1a2b3c4"] });
  assert.match(USAGE, /snare rerun <finding id>/);
  const scope = readFileSync(path.join(here, "starters", "snare.scope.toml"), "utf8");
  for (const word of ["gitleaks (MIT)", "OSV-Scanner (Apache-2.0)", "Trivy (Apache-2.0)", "Nuclei (MIT)", "ZAP baseline (Apache-2.0)", "--allow-remote", "MEMBER", "ADMIN", "intended_refusals"]) {
    assert.ok(scope.includes(word), word);
  }
  const policy = readFileSync(path.join(here, "starters", "snare.policy.toml"), "utf8");
  assert.match(policy, /crawl_counts = true/);
  assert.match(policy, /"secrets"/);
  for (const text of [scope, policy]) assert.doesNotMatch(text, /[\u2013\u2014]|\p{Extended_Pictographic}/u);
});

test("snare crowd is passed to the engine and named in the usage with its headline", () => {
  assert.deepEqual(main(["node", "snare", "crowd", "--users", "20", "--dry-run"], "/"), { crowd: ["--users", "20", "--dry-run"] });
  assert.match(USAGE, /snare crowd .*a swarm of attackers against your running app/);
});

test("snare doctor runs as a program: a table, an exit code of 0 or 2, and JSON on request", () => {
  const dir = fresh();
  const bin = spawnSync(process.execPath, [path.join(here, "snare.mjs"), "doctor", "--json"], { cwd: dir, encoding: "utf8", env: { ...process.env, PATH: "/nonexistent-snare-bin" } });
  const parsed = JSON.parse(bin.stdout);
  assert.equal(bin.status, parsed.code);
  assert.equal(parsed.checks.find((c) => c.id === "uv").status, "MISSING"); // a PATH with no uv
  assert.equal(parsed.code, 2);
  const bad = spawnSync(process.execPath, [path.join(here, "snare.mjs"), "doctor", "--fix"], { cwd: dir, encoding: "utf8" });
  assert.equal(bad.status, 2);
  assert.match(bad.stderr, /Unknown option --fix/);
});

test("the commands that start the browser engine check Node first; help, agent-prompt, doctor and init do not", () => {
  for (const c of ["try", "attack", "rerun", "crowd", "login", "logout", "models"]) assert.match(nodeGate(c, "22.22.0"), /This is 22\.22\.0\. Install Node\.js 24 LTS/);
  for (const c of [undefined, "--help", "-h", "agent-prompt", "doctor", "init"]) assert.equal(nodeGate(c, "22.22.0"), null);
  assert.equal(nodeGate("try", "24.8.0"), null);
});

test("try is routed to the sample run and listed first in the usage", () => {
  assert.deepEqual(main(["node", "snare", "try", "--yes"], "/"), { try: ["--yes"] });
  assert.match(USAGE, /\n {7}snare try \[--traps\] \[--yes\]/);
  assert.deepEqual(main(["node", "snare", "map", "--json"], "/"), { map: ["--json"] });
  assert.match(USAGE, /^Usage: snare protect \[--origin https:\/\/<your site>\]/);
  assert.deepEqual(main(["node", "snare", "protect", "--yes"], "/"), { protect: ["--yes"] });
  assert.match(USAGE, /\n {7}snare map \[--json\]/);
  assert.deepEqual(main(["node", "snare", "protect this app"], "/"), { words: "protect this app" });
  assert.deepEqual(main(["node", "snare", "ask", "any", "alerts"], "/"), { words: "any alerts" });
  assert.equal(main(["node", "snare", "ask"], "/").code, 2);
  assert.match(USAGE, /\n {7}snare "<words>"/);
  assert.deepEqual(main(["node", "snare", "scan", "--deep"], "/"), { scan: ["--deep"] });
  assert.match(USAGE, /snare scan \[--url <address>\] \[--deep\]/);
  assert.deepEqual(main(["node", "snare", "sandbox", "clean"], "/"), { sandbox: ["clean"] });
  assert.match(USAGE, /snare sandbox list \| clean/);
  assert.deepEqual(main(["node", "snare", "drill", "--keep"], "/"), { drill: ["--keep"] });
  assert.match(USAGE, /snare drill \[--keep\] \[--sinks\]/);
});

test("snare guide lists the docs pages and prints one, on any Node", () => {
  const list = main(["node", "snare", "guide"], process.cwd());
  assert.equal(list.code, 0);
  assert.match(list.text, /quick-start/);
  const page = main(["node", "snare", "guide", "quick-start"], process.cwd());
  assert.equal(page.code, 0);
  assert.match(page.text, /^# Quick start/);
  assert.equal(nodeGate("guide", "18.0.0"), null);
  assert.match(USAGE, /snare guide \[page\]/);
});

test("snare mcp is a command and the usage lists it", () => {
  assert.deepEqual(main(["node", "snare", "mcp"], "/x"), { mcp: [] });
  assert.match(USAGE, /snare mcp {16}run Snare's MCP server for your coding agent \(stdio\)/);
  assert.deepEqual(main(["node", "snare", "hook", "claude-code"], "/x"), { hook: ["claude-code"] });
  assert.match(USAGE, /snare hook claude-code/);
});

test("snare check is routed to the engine and named in the usage with its flags", () => {
  assert.deepEqual(main(["node", "snare", "check", "x"], "/"), { check: ["x"] });
  assert.deepEqual(main(["node", "snare", "check", "try it", "--plan", "--yes"], "/"), { check: ["try it", "--plan", "--yes"] });
  assert.match(USAGE, /snare check \["<what to check>"\]/);
  for (const flag of ["--plan", "--yes", "--max-model-calls", "--budget", "--swarm", "--deep", "--approve", "--format pr-comment"]) assert.ok(USAGE.includes(flag), flag);
  assert.equal(nodeGate("check", "22.22.0"), null); // a plan with no browser lane needs no new Node
});

test("snare report is routed to the engine and named in the usage", () => {
  assert.deepEqual(main(["node", "snare", "report", "--open"], "/"), { report: ["--open"] });
  assert.match(USAGE, /snare report \[--open\]/);
  assert.match(USAGE, /--limit N/);
});

test("snare recheck is routed to the engine, named in the usage and needs no new Node", () => {
  assert.deepEqual(main(["node", "snare", "recheck", "--yes"], "/"), { recheck: ["--yes"] });
  assert.match(USAGE, /snare recheck \[--url <address>\] \[--yes\] \[--max-model-calls N\]/);
  assert.equal(nodeGate("recheck", "22.22.0"), null);
});

test("snare exploit save, run and list are routed to the engine, named in the usage and need no new Node", () => {
  assert.deepEqual(main(["node", "snare", "exploit", "save", "f-1234567"], "/"), { exploit: ["save", "f-1234567"] });
  assert.deepEqual(main(["node", "snare", "exploit", "run", "--url", "http://localhost:3000"], "/"), { exploit: ["run", "--url", "http://localhost:3000"] });
  assert.deepEqual(main(["node", "snare", "exploit", "list"], "/"), { exploit: ["list"] });
  assert.match(USAGE, /snare exploit save <finding id> \| run \[name\] \| list/);
  assert.equal(nodeGate("exploit", "22.22.0"), null); // replaying an exploit file needs no browser engine
});

test("snare request is passed to the engine, named in the usage, and has its own help", async () => {
  assert.deepEqual(main(["node", "snare", "request", "send", "--as", "A", "--path", "/x"], "/"), { request: ["send", "--as", "A", "--path", "/x"] });
  assert.match(USAGE, /snare request send \| prove \| replay/);
  const { REQUEST_USAGE } = await import("./attack.mjs");
  assert.match(REQUEST_USAGE, /SNARE_REQUEST_WRITES=yes/);
  assert.match(REQUEST_USAGE, /no redirect is followed/);
  assert.doesNotMatch(REQUEST_USAGE, /[–—]/);
});

test("snare signin is passed to the engine, named in the usage, needs a recent Node, and has its own help", async () => {
  assert.deepEqual(main(["node", "snare", "signin", "A"], "/"), { signin: ["A"] });
  assert.deepEqual(main(["node", "snare", "signin", "--status"], "/"), { signin: ["--status"] });
  assert.match(USAGE, /snare signin <A\|B\|member\|admin>/);
  assert.match(nodeGate("signin", "20.0.0") ?? "", /Node\.js/);
  const { SIGNIN_USAGE } = await import("./attack.mjs");
  assert.match(SIGNIN_USAGE, /own terminal/);
  assert.match(SIGNIN_USAGE, /never given to a model/);
  assert.match(SIGNIN_USAGE, /NOT CHECKED/);
  assert.doesNotMatch(SIGNIN_USAGE, /[–—]/);
});

test("snare suspects import is passed to the engine and named in the usage", () => {
  assert.deepEqual(main(["node", "snare", "suspects", "import", ".snare/sarif/semgrep.sarif"], "/"), { suspects: ["import", ".snare/sarif/semgrep.sarif"] });
  assert.match(USAGE, /snare suspects import <file\.sarif>/);
  assert.equal(nodeGate("suspects", "22.22.0"), null); // reading a file needs no browser engine
});

test("snare staging is passed to the engine and named in the usage", () => {
  assert.deepEqual(main(["node", "snare", "staging", "allow", "https://staging.example.com"], "/"), { staging: ["allow", "https://staging.example.com"] });
  assert.deepEqual(main(["node", "snare", "staging", "status"], "/"), { staging: ["status"] });
  assert.match(USAGE, /snare staging allow <https:\/\/host> \| status \| revoke/);
});

test("snare traps goes to the engine", () => {
  const dir = fresh();
  assert.deepEqual(main(["node", "snare", "traps", "plan", "--check"], dir), { traps: ["plan", "--check"] });
  assert.match(USAGE, /snare traps plan\|install\|verify\|lock\|list\|rotate\|test-alert/);
});
