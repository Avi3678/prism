// Plain terminal prompts with no dependencies. Answers are read line by line from a buffered iterator, so typed-ahead
// lines are never lost. Secrets are read with echo off and are never written to the output.
import { createInterface } from "node:readline";
import { Writable } from "node:stream";

export class Cancelled extends Error {}

export function makeAsker({ input = process.stdin, output = process.stderr } = {}) {
  let muted = false;
  const echo = new Writable({ write(chunk, _enc, done) { if (!muted) output.write(chunk); done(); } });
  const rl = createInterface({ input, output: echo, terminal: Boolean(input.isTTY && output.isTTY) });
  rl.on("SIGINT", () => rl.close());
  const lines = rl[Symbol.asyncIterator]();

  async function read(prompt, hidden = false) {
    output.write(prompt);
    muted = hidden;
    try {
      const next = await lines.next();
      if (next.done) throw new Cancelled("cancelled");
      return next.value;
    } finally {
      if (hidden) output.write("\n");
      muted = false;
    }
  }

  return {
    async select(message, options, initial = 0) {
      output.write(`${message}\n`);
      options.forEach((o, i) => output.write(`  ${i + 1}. ${o.label}${o.hint ? `  (${o.hint})` : ""}\n`));
      for (;;) {
        const a = (await read(`Choose 1-${options.length} [${initial + 1}]: `)).trim();
        if (a === "") return options[initial].value;
        const n = Number(a);
        if (Number.isInteger(n) && n >= 1 && n <= options.length) return options[n - 1].value;
        output.write(`Type a number from 1 to ${options.length}.\n`);
      }
    },
    async text(message, { initial = "", validate = () => undefined } = {}) {
      for (;;) {
        const a = (await read(`${message}${initial ? ` [${initial}]` : ""}: `)).trim() || initial;
        const bad = validate(a);
        if (!bad) return a;
        output.write(`${bad}\n`);
      }
    },
    async secret(message, { validate = () => undefined, optional = false } = {}) {
      for (;;) {
        const a = await read(`${message}: `, true);
        if (a === "" && optional) return "";
        const bad = validate(a);
        if (!bad) return a;
        output.write(`${bad}\n`);
      }
    },
    async confirm(message, initial = true) {
      for (;;) {
        const a = (await read(`${message} ${initial ? "[Y/n]" : "[y/N]"} `)).trim().toLowerCase();
        if (a === "") return initial;
        if (a === "y" || a === "yes") return true;
        if (a === "n" || a === "no") return false;
      }
    },
    close() {
      rl.close();
    },
  };
}
