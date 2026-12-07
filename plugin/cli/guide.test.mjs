import assert from "node:assert/strict";
import { mkdtempSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import path from "node:path";
import { test } from "node:test";
import { GUIDE_USAGE, forTerminal, guide, parsePage, readPages } from "./guide.mjs";

function fixture(pages) {
  const dir = mkdtempSync(path.join(tmpdir(), "prism-guide-"));
  writeFileSync(path.join(dir, "pages.json"), JSON.stringify(pages.map(({ slug, group }) => ({ slug, group }))));
  for (const p of pages) writeFileSync(path.join(dir, `${p.slug}.md`), p.body);
  return dir;
}
const PAGE = (title, description, rest = "") => `# ${title}\n\n> ${description}\n${rest}`;

test("a page starts with its title, a blank line and a one-line description", () => {
  assert.deepEqual(parsePage(PAGE("Quick start", "Run prism try.")), { title: "Quick start", description: "Run prism try." });
  assert.equal(parsePage("Quick start\n\n> x"), null);
  assert.equal(parsePage("# Quick start\n> x"), null);
  assert.equal(parsePage("# Quick start\n\nno description"), null);
});

test("pages come back in the order pages.json gives, with their group", () => {
  const dir = fixture([{ slug: "b", group: "two", body: PAGE("Bee", "Second.") }, { slug: "a", group: "one", body: PAGE("Ay", "First.") }]);
  assert.deepEqual(readPages(dir).map((p) => [p.slug, p.group, p.title, p.description]), [["b", "two", "Bee", "Second."], ["a", "one", "Ay", "First."]]);
});

test("a page without a title and description stops the reader and names the file", () => {
  const dir = fixture([{ slug: "bad", group: "g", body: "no title" }]);
  assert.throws(() => readPages(dir), /guide\/bad\.md must start with/);
});

test("prism guide lists the pages by group, and prints one page", () => {
  const dir = fixture([{ slug: "quick-start", group: "get started", body: PAGE("Quick start", "Run prism try.", "\nSee [the verdict](/docs/verdict).\n") }]);
  const list = guide([], { dir });
  assert.equal(list.code, 0);
  assert.match(list.text, /get started\n  quick-start\s+Run prism try\./);
  assert.match(list.text, /prism guide <page>/);
  const page = guide(["quick-start"], { dir });
  assert.equal(page.code, 0);
  assert.match(page.text, /^# Quick start/);
  assert.match(page.text, /See the verdict \(prism guide verdict\)\./);
});

test("an unknown page or a second argument exits 2", () => {
  const dir = fixture([{ slug: "a", group: "g", body: PAGE("Ay", "First.") }]);
  const r = guide(["nope"], { dir });
  assert.equal(r.code, 2);
  assert.match(r.text, /No page called nope/);
  assert.match(r.text, /\n  a\s+First\./);
  assert.equal(guide(["a", "b"], { dir }).code, 2);
  assert.deepEqual(guide(["--help"], { dir }), { code: 0, text: GUIDE_USAGE });
});

test("a missing guide folder exits 2 and says where it looked", () => {
  const missing = path.join(tmpdir(), "prism-no-guide-here");
  const r = guide([], { dir: missing });
  assert.equal(r.code, 2);
  assert.match(r.text, /Prism could not read its docs in .*prism-no-guide-here/);
});

test("links to the site become prism guide commands; other links stay", () => {
  assert.equal(forTerminal("[lanes](/docs/lanes) and [uv](https://docs.astral.sh/uv/)"), "lanes (prism guide lanes) and [uv](https://docs.astral.sh/uv/)");
});

test("the usage has no dashes or emoji", () => {
  assert.doesNotMatch(GUIDE_USAGE, /[–—]|\p{Extended_Pictographic}/u);
});
