import assert from "node:assert/strict";
import { readFileSync, readdirSync } from "node:fs";
import path from "node:path";
import { test } from "node:test";
import { fileURLToPath } from "node:url";
import { ATTACK_USAGE, CHECK_USAGE, CROWD_USAGE, EXPLOIT_USAGE, REPORT_USAGE, RERUN_USAGE, TRAPS_USAGE } from "./attack.mjs";
import { DOCTOR_USAGE } from "./doctor.mjs";
import { DRILL_USAGE } from "./drill.mjs";
import { PROTECT_USAGE } from "./protect.mjs";
import { SCAN_USAGE } from "./scan.mjs";
import { LOOP_USAGE } from "../loop/index.mjs";
import { GUIDE_DIR, GUIDE_USAGE, readPages } from "./guide.mjs";
import { USAGE } from "./snare.mjs";
import { INIT_USAGE } from "./setup.mjs";
import { TRY_USAGE } from "./try.mjs";

const here = path.dirname(fileURLToPath(import.meta.url));
const SELF_HOST = readFileSync(path.join(here, "..", "..", "docs", "self-host.md"), "utf8");
// snare traps runs in the Python engine: its options are the add_argument lines of its argparse parser.
const TRAPS_CLI = readFileSync(path.join(here, "..", "..", "scanner", "src", "snare_scanner", "traps", "cli.py"), "utf8");
const TRAPS_FLAGS = [...TRAPS_CLI.matchAll(/add_argument\("(--[a-z-]+)"/g)].map((m) => m[1]);
const pages = readPages();
const bySlug = Object.fromEntries(pages.map((p) => [p.slug, p]));

const COMMANDS = ["protect", "drill", "scan", "map", "ask", "setup", "try", "init", "login", "logout", "models", "agent-prompt", "doctor", "attack", "check", "report", "rerun", "crowd", "guide", "mcp", "hook", "exploit", "loop", "traps"];
// Options of other programs that a page names: the browser engine's sign-in (snare login passes them through), gitleaks, Trivy and npm.
const OTHER_FLAGS = ["--device", "--from-gh", "--redact", "--skip-check-update", "--global", "--prefix", "--package", "--paginate", "--jq"];

/** The table that first follows a heading line, as text. */
function tableAfter(md, heading) {
  const lines = md.split("\n");
  const start = lines.findIndex((l) => l.trim() === heading);
  assert.notEqual(start, -1, `no heading "${heading}"`);
  const first = lines.findIndex((l, i) => i > start && l.startsWith("|"));
  assert.notEqual(first, -1, `no table after "${heading}"`);
  const rows = [];
  for (let i = first; i < lines.length && lines[i].startsWith("|"); i++) rows.push(lines[i]);
  return rows.join("\n");
}

/** [page, heading on the page, heading in docs/self-host.md]: these tables are copied word for word. */
const SAME = [
  ["lanes", "## The lanes", "## Lanes"],
  ["lane-access", "## The fix check", "## Fix verification: the attacker is blocked and the owner still gets in"],
  ["verdict", "## Exit codes", "## Exit codes"],
  ["self-host", "## Settings", "## Settings"],
  ["faq", "## When something goes wrong", "## When something goes wrong"],
];

test("every file in guide/ is listed in pages.json once, and every listed page exists", () => {
  const files = readdirSync(GUIDE_DIR).filter((f) => f.endsWith(".md")).map((f) => f.slice(0, -3)).sort();
  const slugs = pages.map((p) => p.slug);
  assert.deepEqual([...slugs].sort(), files);
  assert.equal(new Set(slugs).size, slugs.length);
  for (const s of slugs) assert.match(s, /^[a-z0-9-]+$/);
  assert.ok(!slugs.includes("index"), "index names the docs list, so no page may use it");
});

test("each description is one plain line, short enough for llms.txt", () => {
  for (const p of pages) {
    assert.ok(p.description.length <= 200, `${p.slug}: description is ${p.description.length} characters`);
    assert.doesNotMatch(p.description, /\]\(/, `${p.slug}: description holds a link`);
  }
});

test("every /docs link points at a page that exists, and none uses .md", () => {
  for (const p of pages) {
    for (const [, slug] of p.markdown.matchAll(/\]\(\/docs\/([a-z0-9.-]+)\)/g)) assert.ok(bySlug[slug], `${p.slug} links to /docs/${slug}`);
  }
});

test("every snare command a page names is a real command", () => {
  for (const p of pages) {
    // A shell echo line (the CI step prints "snare exit code") is output, not a command.
    const text = p.markdown.split("\n").filter((l) => !/^\s*echo /.test(l)).join("\n");
    for (const [, cmd] of text.matchAll(/\bsnare ([a-z][a-z-]*)/g)) assert.ok(COMMANDS.includes(cmd), `${p.slug} names "snare ${cmd}"`);
  }
});

test("every option a page names is in a usage text, or belongs to another program", () => {
  const usage = [USAGE, ATTACK_USAGE, EXPLOIT_USAGE, CHECK_USAGE, REPORT_USAGE, CROWD_USAGE, RERUN_USAGE, INIT_USAGE, DOCTOR_USAGE, TRY_USAGE, GUIDE_USAGE, LOOP_USAGE, TRAPS_USAGE, PROTECT_USAGE, DRILL_USAGE, SCAN_USAGE, ...TRAPS_FLAGS].join("\n");
  for (const p of pages) {
    for (const [flag] of p.markdown.matchAll(/(?<![\w-])--[a-z][a-z-]+/g)) assert.ok(usage.includes(flag) || OTHER_FLAGS.includes(flag), `${p.slug} names ${flag}`);
  }
});

test("no page uses indented code or nests a block in a list", () => {
  for (const p of pages) {
    let fenced = false;
    for (const line of p.markdown.split("\n")) {
      if (line.startsWith("```")) fenced = !fenced;
      else if (!fenced) assert.doesNotMatch(line, /^\s+(```|- |\d+\. |\||    \S)/, `${p.slug}: "${line}"`);
    }
    assert.equal(fenced, false, `${p.slug}: a code fence is not closed`);
  }
});

for (const [slug, mine, theirs] of SAME) {
  test(`${slug}: the table under "${mine}" matches docs/self-host.md "${theirs}"`, () => {
    assert.ok(bySlug[slug], `no page ${slug}`);
    assert.equal(tableAfter(bySlug[slug].markdown, mine), tableAfter(SELF_HOST, theirs));
  });
}

test("the guide has the fifteen pages, in order", () => {
  assert.deepEqual(pages.map((p) => p.slug), ["quick-start", "install", "attack-files", "lanes", "lane-surface", "lane-access", "lane-crawl",
    "lane-scanners", "lane-abuse", "verdict", "rerun", "traps", "ci", "self-host", "faq"]);
});

test("quick start leads with the coding agent, and names npx snare-security only as once published", () => {
  const md = bySlug["quick-start"].markdown;
  const agent = md.indexOf("protect this app"), first = md.search(/```bash\n/);
  assert.ok(agent > 0 && agent < first, "the plain-English request comes before any command");
  for (const m of md.matchAll(/npx snare-security/g)) assert.match(md.slice(Math.max(0, m.index - 40), m.index), /once published/i);
  assert.doesNotMatch(md, /snare-deep-scan|deep_scan/i);
});
