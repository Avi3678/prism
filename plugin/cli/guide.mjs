// prism guide: prints Prism's docs from guide/, the same files the site serves at /docs. It reads files only: no network.
import { readFileSync } from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { BIN_NAME } from "./names.mjs";

export const GUIDE_DIR = path.join(path.dirname(fileURLToPath(import.meta.url)), "guide");

export const GUIDE_USAGE = `Usage: ${BIN_NAME} guide [page]

Prints Prism's docs on this machine, with no network. With no page it lists the pages. The same pages are on the site at /docs.`;

/** "# title", a blank line, "> description". app/src/lib/docs/guide.ts follows the same rule. */
export function parsePage(md) {
  const [h = "", blank, d = ""] = md.split("\n");
  if (!/^# \S/.test(h) || blank !== "" || !/^> \S/.test(d)) return null;
  return { title: h.slice(2).trim(), description: d.slice(2).trim() };
}

/** The pages in pages.json order, each with its group, title, description and markdown. */
export function readPages(dir = GUIDE_DIR) {
  const order = JSON.parse(readFileSync(path.join(dir, "pages.json"), "utf8"));
  return order.map(({ slug, group }) => {
    const markdown = readFileSync(path.join(dir, `${slug}.md`), "utf8");
    const head = parsePage(markdown);
    if (!head) throw new Error(`guide/${slug}.md must start with "# title", a blank line and "> description"`);
    return { slug, group, ...head, markdown };
  });
}

/** A link to another docs page reads as the command that prints it. */
export function forTerminal(markdown) {
  return markdown.replace(/\[([^\]]+)\]\(\/docs\/([a-z0-9-]+)\)/g, `$1 (${BIN_NAME} guide $2)`);
}

function list(pages) {
  const width = Math.max(...pages.map((p) => p.slug.length));
  const lines = [`Prism docs, also on the site at /docs. Print one with: ${BIN_NAME} guide <page>`];
  for (const group of [...new Set(pages.map((p) => p.group))]) {
    lines.push("", group);
    for (const p of pages.filter((x) => x.group === group)) lines.push(`  ${p.slug.padEnd(width)}  ${p.description}`);
  }
  return lines.join("\n");
}

export function guide(args, { dir = GUIDE_DIR } = {}) {
  if (args.includes("--help") || args.includes("-h")) return { code: 0, text: GUIDE_USAGE };
  let pages;
  try {
    pages = readPages(dir);
  } catch (e) {
    return { code: 2, text: `Prism could not read its docs in ${dir} (${e?.code ?? e?.message ?? "unknown error"}).` };
  }
  if (args.length === 0) return { code: 0, text: list(pages) };
  if (args.length > 1) return { code: 2, text: GUIDE_USAGE };
  const page = pages.find((p) => p.slug === args[0]);
  if (!page) return { code: 2, text: `No page called ${args[0]}.\n\n${list(pages)}` };
  return { code: 0, text: forTerminal(page.markdown).trimEnd() };
}
