// Turns one template into three variants: flawed, fixed and clean.
//
// Directives (a line whose first non-space characters are //@ or #@):
//   //@flaw <id>    the lines that follow are the flawed version
//   //@fixed        the lines that follow are the repaired version (the flaw, fixed after the fact)
//   //@clean        optional: the lines for the clean twin (written correctly from the start); if left out, clean = fixed
//   //@end          back to code shared by all three
// Directives never appear in the output, so nothing in an output file names a flaw.
export function expand(text) {
  const out = { flawed: [], fixed: [], clean: [] };
  const flaws = [];
  let mode = null;
  let sawClean = false;
  const lines = text.split("\n");
  lines.forEach((raw, n) => {
    const m = /^\s*(?:\/\/|#)\s?@(flaw|fixed|clean|end)\b\s*(\S*)\s*$/.exec(raw);
    if (!m) {
      if (mode === null) for (const k of Object.keys(out)) out[k].push(raw);
      else if (mode === "flaw") { out.flawed.push(raw); if (flaws.at(-1).line === null) flaws.at(-1).line = out.flawed.length; }
      else if (mode === "fixed") { out.fixed.push(raw); if (!sawClean) out.clean.push(raw); }
      else if (mode === "clean") out.clean.push(raw);
      return;
    }
    const [, kind, arg] = m;
    const where = `line ${n + 1}`;
    if (kind === "flaw") {
      if (mode !== null) throw new Error(`nested @flaw at ${where}`);
      if (!arg) throw new Error(`@flaw needs an id at ${where}`);
      flaws.push({ id: arg, line: null });
      mode = "flaw"; sawClean = false;
    } else if (kind === "fixed") {
      if (mode !== "flaw") throw new Error(`@fixed outside a flaw at ${where}`);
      if (flaws.at(-1).line === null) throw new Error(`flaw ${flaws.at(-1).id} has no flawed lines`);
      mode = "fixed";
    } else if (kind === "clean") {
      if (mode !== "fixed") throw new Error(`@clean must follow @fixed at ${where}`);
      mode = "clean"; sawClean = true;
    } else {
      if (mode === null) throw new Error(`@end without a flaw at ${where}`);
      if (mode === "flaw") throw new Error(`flaw ${flaws.at(-1).id} has no @fixed at ${where}`);
      mode = null;
    }
  });
  if (mode !== null) throw new Error("unterminated flaw block");
  return { flawed: out.flawed.join("\n"), fixed: out.fixed.join("\n"), clean: out.clean.join("\n"), flaws };
}
