import assert from "node:assert/strict";
import { readdirSync, readFileSync } from "node:fs";
import path from "node:path";
import { test } from "node:test";
import { ATTACK_USAGE, CHECK_USAGE, CROWD_USAGE, RECHECK_USAGE, REPORT_USAGE, RERUN_USAGE, TRAPS_USAGE } from "./attack.mjs";
import { DOCTOR_USAGE } from "./doctor.mjs";
import { GUIDE_USAGE, readPages } from "./guide.mjs";
import { USAGE } from "./prism.mjs";
import { SKILLS, SKILLS_DIR } from "./scaffold.mjs";
import { INIT_USAGE } from "./setup.mjs";
import { TRY_USAGE } from "./try.mjs";

const COMMANDS = ["try", "init", "login", "logout", "models", "agent-prompt", "doctor", "attack", "check", "recheck", "report", "rerun", "crowd", "guide", "mcp", "hook", "exploit", "traps"];
const USAGES = [USAGE, ATTACK_USAGE, CHECK_USAGE, RECHECK_USAGE, REPORT_USAGE, CROWD_USAGE, RERUN_USAGE, INIT_USAGE, DOCTOR_USAGE, TRY_USAGE, GUIDE_USAGE, TRAPS_USAGE].join("\n");
const PAGES = readPages().map((p) => p.slug);

test("the package ships exactly the skills prism init installs, one folder with a SKILL.md each", () => {
  assert.deepEqual(readdirSync(SKILLS_DIR).sort(), [...SKILLS].sort());
});

for (const name of SKILLS) {
  const md = readFileSync(path.join(SKILLS_DIR, name, "SKILL.md"), "utf8");

  test(`${name}: the front matter holds its name and a one-line description that says when to use it`, () => {
    const m = md.match(/^---\nname: ([a-z0-9-]+)\ndescription: (.+)\n---\n/);
    assert.ok(m, "SKILL.md must start with --- name: ... description: ... ---");
    assert.equal(m[1], name);
    assert.match(m[2], /^Use when /);
    assert.ok(m[2].length <= 1024, `description is ${m[2].length} characters`);
  });

  test(`${name}: every prism command, option and guide page it names is real, and it keeps the copy rules`, () => {
    for (const [, cmd] of md.matchAll(/\bprism ([a-z][a-z-]*)/g)) assert.ok(COMMANDS.includes(cmd), `names "prism ${cmd}"`);
    for (const [flag] of md.matchAll(/(?<![\w-])--[a-z][a-z-]+/g)) assert.ok(USAGES.includes(flag), `names ${flag}`);
    for (const [, slug] of md.matchAll(/prism guide ([a-z0-9-]+)/g)) assert.ok(PAGES.includes(slug), `names prism guide ${slug}`);
    assert.doesNotMatch(md, /[–—]/, "no em or en dashes");
    if (name !== "prism-after-change") assert.doesNotMatch(md, /\be2e\b/i); // the playbook must tell the agent which browser tools to use
    assert.doesNotMatch(md, /Strix|Nuclei|\bZAP\b|garak|\bk6\b|katana|Schemathesis|gitleaks|OSV-Scanner|Trivy|Playwright/i, "no names of the tools Prism is built on");
    assert.match(md, /prism guide/);
  });
}

test("the prism skill leads with prism check, plan first, a stated budget, recheck after a fix, and says proven from reported", () => {
  const md = readFileSync(path.join(SKILLS_DIR, "prism", "SKILL.md"), "utf8");
  assert.match(md, /prism check "<their words>" --plan/);
  assert.match(md, /prism check "<their words>" --yes --max-model-calls <budget the person agreed>/);
  assert.match(md, /prism recheck/);
  assert.match(md, /Report proven findings as proven and reported ones as reported\. Never say an app is secure\./);
  assert.match(md, /prism report/);
  assert.doesNotMatch(md, /--approve|--swarm|--deep/, "planned or opt-in flags are not offered to the agent");
});

test("the after-change playbook has its rules first, names the real tools and keeps suspected apart from proven", () => {
  const md = readFileSync(path.join(SKILLS_DIR, "prism-after-change", "SKILL.md"), "utf8");
  const at = (h) => md.indexOf(h);
  assert.ok(at("## Rules") > 0 && at("## Rules") < at("## 0.") && at("## 0.") < at("## 1. Map") && at("## 1. Map") < at("## 2. Walk") && at("## 2. Walk") < at("## 3. Audit")
    && at("## 3. Audit") < at("## 4. Prove") && at("## 4. Prove") < at("## 5. Fix and save") && at("## 5. Fix and save") < at("## Report"));
  for (const need of ["prism_map_change", "prism_suspect", "prism_prove", "prism_request", "Writes are off until the PERSON turns them on", "Never turn NOT CHECKED into a pass", "prism_plan", "prism_run", "npx e2e mcp", "prism doctor", "prism recheck", "prism exploit save",
    "Never ask for a password in chat", "Never say an app is secure", "Test data only", "only `localhost`", "\"Suspected\" is not \"proven\"",
    "Prism cannot prove this yet, so it stays suspected", "INCOMPLETE (exit 3), never CLEAR", "Do not run an install yourself"]) assert.ok(md.includes(need), `missing: ${need}`);
  assert.ok(md.split("\n").length < 100, "short");
});
