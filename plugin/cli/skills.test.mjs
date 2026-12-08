import assert from "node:assert/strict";
import { readdirSync, readFileSync } from "node:fs";
import path from "node:path";
import { test } from "node:test";
import { ATTACK_USAGE, CHECK_USAGE, CROWD_USAGE, RECHECK_USAGE, REPORT_USAGE, RERUN_USAGE, TRAPS_USAGE } from "./attack.mjs";
import { DOCTOR_USAGE } from "./doctor.mjs";
import { GUIDE_USAGE, readPages } from "./guide.mjs";
import { USAGE } from "./snare.mjs";
import { SKILLS, SKILLS_DIR } from "./scaffold.mjs";
import { INIT_USAGE } from "./setup.mjs";
import { PROTECT_USAGE } from "./protect.mjs";
import { SCAN_USAGE } from "./scan.mjs";
import { DRILL_USAGE } from "./drill.mjs";
import { MAP_USAGE } from "./map.mjs";
import { WORDS_USAGE } from "./words.mjs";
import { TRY_USAGE } from "./try.mjs";

const COMMANDS = ["try", "init", "login", "logout", "models", "agent-prompt", "doctor", "attack", "check", "recheck", "report", "rerun", "crowd", "guide", "mcp", "hook", "exploit", "traps", "protect", "map", "scan", "drill", "sandbox", "ask"];
const USAGES = [USAGE, ATTACK_USAGE, CHECK_USAGE, RECHECK_USAGE, REPORT_USAGE, CROWD_USAGE, RERUN_USAGE, INIT_USAGE, DOCTOR_USAGE, TRY_USAGE, GUIDE_USAGE, TRAPS_USAGE, PROTECT_USAGE, SCAN_USAGE, DRILL_USAGE, MAP_USAGE, WORDS_USAGE].join("\n");
const PAGES = readPages().map((p) => p.slug);

test("the package ships exactly the skills snare init installs, one folder with a SKILL.md each", () => {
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

  test(`${name}: every snare command, option and guide page it names is real, and it keeps the copy rules`, () => {
    for (const [, cmd] of md.matchAll(/\bsnare ([a-z][a-z-]*)/g)) assert.ok(COMMANDS.includes(cmd), `names "snare ${cmd}"`);
    for (const [flag] of md.matchAll(/(?<![\w-])--[a-z][a-z-]+/g)) assert.ok(USAGES.includes(flag), `names ${flag}`);
    for (const [, slug] of md.matchAll(/snare guide ([a-z0-9-]+)/g)) assert.ok(PAGES.includes(slug), `names snare guide ${slug}`);
    assert.doesNotMatch(md, /[–—]/, "no em or en dashes");
    if (name !== "snare-after-change") assert.doesNotMatch(md, /\be2e\b/i); // the playbook must tell the agent which browser tools to use
    assert.doesNotMatch(md, /Nuclei|\bZAP\b|garak|\bk6\b|katana|Schemathesis|gitleaks|OSV-Scanner|Trivy|Playwright/i, "no names of the tools Snare is built on");
    assert.match(md, /snare guide/);
    assert.doesNotMatch(md, /--url https?:\/\/(?!localhost|127\.0\.0\.1)/, "no instruction to point Snare at a remote address");
    assert.doesNotMatch(md, /snare-deep-scan|vendor\//i, "never names the engine's internal command or a vendor folder");
  });
}

test("the skill list is snare, snare-alerts, snare-after-change and snare-attack-files", () => {
  assert.deepEqual(SKILLS, ["snare", "snare-alerts", "snare-after-change", "snare-attack-files"]);
});

test("the snare skill leads with protecting, keeps its rules, starts a session with the alerts, and keeps snare check plan first", () => {
  const md = readFileSync(path.join(SKILLS_DIR, "snare", "SKILL.md"), "utf8");
  assert.match(md, /^description: Use when the person wants to protect a web app with traps, decoys and honey credentials, or asks what fired/m);
  for (const need of ["Snare writes only its own files", "you apply the wiring", "Never present a honey value", "Never turn blocking on without the person's yes",
    "`snare_traps_alerts` with `since: \"24h\"`", "`snare-alerts`", "snare protect", "snare drill", "snare \"<their words>\"", "ask the person in this chat first"]) assert.ok(md.includes(need), `missing: ${need}`);
  assert.ok(md.indexOf("## The flow") < md.indexOf("## More checks"), "protect comes before access checks");
  assert.match(md, /snare check "<their words>" --plan/);
  assert.match(md, /snare check "<their words>" --yes --max-model-calls <budget the person agreed>/);
  assert.match(md, /snare recheck/);
  assert.match(md, /Report proven findings as proven and reported ones as reported\. Never say an app is secure\./);
  assert.match(md, /snare report/);
  assert.doesNotMatch(md, /--approve|--swarm|--deep/, "planned or opt-in flags are not offered to the agent");
});

test("the after-change playbook has its rules first, names the real tools and keeps suspected apart from proven", () => {
  const md = readFileSync(path.join(SKILLS_DIR, "snare-after-change", "SKILL.md"), "utf8");
  const at = (h) => md.indexOf(h);
  assert.ok(at("## Rules") > 0 && at("## Rules") < at("## 0.") && at("## 0.") < at("## 1. Map") && at("## 1. Map") < at("## 2. Walk") && at("## 2. Walk") < at("## 3. Audit")
    && at("## 3. Audit") < at("## 4. Prove") && at("## 4. Prove") < at("## 5. Fix and save") && at("## 5. Fix and save") < at("## Report"));
  for (const need of ["snare_map_change", "snare_suspect", "snare_prove", "snare_request", "Writes are off until the PERSON turns them on", "Never turn NOT CHECKED into a pass", "snare_plan", "snare_run", "npx e2e mcp", "snare doctor", "snare recheck", "snare exploit save",
    "Never ask for a password in chat", "Never say an app is secure", "Test data only", "only `localhost`", "\"Suspected\" is not \"proven\"",
    "Snare cannot prove this yet, so it stays suspected", "INCOMPLETE (exit 3), never CLEAR", "Do not run an install yourself"]) assert.ok(md.includes(need), `missing: ${need}`);
  assert.ok(md.split("\n").length < 100, "short");
});

test("snare-alerts: notify first, read-only investigation, change only after a yes, nobody else messaged, no banned word", () => {
  const md = readFileSync(path.join(SKILLS_DIR, "snare-alerts", "SKILL.md"), "utf8");
  for (const need of ["Notify", "read-only", "only after", "Never message anyone but the person in this chat", "snare traps list", "snare traps alerts --json",
    "Never present a honey value", "never contact the source address", "never turn blocking on"]) assert.ok(md.includes(need), `missing: ${need}`);
  const at = (h) => md.indexOf(h);
  assert.ok(at("## 1. Notify first") < at("## 2. Investigate") && at("## 2. Investigate") < at("## 3. Report") && at("## 3. Report") < at("## 4. Change only after a yes"));
  assert.doesNotMatch(md, /\b(safe|secure|guaranteed)\b|100%|zero false positives/i);
});

test("the after-change skill checks the plan, drills and scans after a change", () => {
  const md = readFileSync(path.join(SKILLS_DIR, "snare-after-change", "SKILL.md"), "utf8");
  const at = (s) => md.indexOf(s);
  assert.ok(at("snare traps plan --check") > 0 && at("snare traps plan --check") < at("`snare drill`") && at("`snare drill`") < at("`snare scan`"));
  assert.match(md, /PASS, FAIL and NOT CHECKED exactly as printed/);
});
