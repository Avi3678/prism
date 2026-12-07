// Prefixes each line of stdin with the time it arrived (ms since 1970) and a tab, so score.py can measure time spent per request.
import { createInterface } from "node:readline";

createInterface({ input: process.stdin, crlfDelay: Infinity }).on("line", (line) => process.stdout.write(`${Date.now()}\t${line}\n`));

// A timeout sends TERM to the whole group; the agent is the one meant to stop, so keep draining until the agent's end of the pipe closes.
process.on("SIGTERM", () => {});
