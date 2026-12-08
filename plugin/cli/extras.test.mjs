import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import path from "node:path";
import { test } from "node:test";
import { fileURLToPath } from "node:url";
import { BLA_COMMAND, E2E_MCP_COMMANDS, extrasText } from "./extras.mjs";

const here = path.dirname(fileURLToPath(import.meta.url));

test("the optional-tools text gives the exact commands, says what each downloads, and warns about the code-running tool", () => {
  const t = extrasText();
  assert.match(t, /Snare does NOT set them up and never runs them/);
  assert.ok(t.includes("claude mcp add --scope project e2e -- npx e2e mcp"));
  assert.ok(t.includes(".codex/config.toml") && t.includes('"mcpServers"'));
  assert.ok(t.includes("npx bla-agents setup") && BLA_COMMAND === "npx bla-agents setup");
  assert.match(t, /downloads the bla-agents package from npm/);
  assert.match(t, /npx fetches e2e from npm/);
  assert.match(t, /run_code tool runs any JavaScript/);
  assert.match(t, /never allow-list it/);
  assert.match(t, /optional|if you want them/);
});

test("it lists only the commands for the agents being set up", () => {
  const t = extrasText(["cursor"]);
  assert.ok(t.includes(E2E_MCP_COMMANDS.cursor));
  assert.ok(!t.includes("claude mcp add"));
});

test("Snare's setup code only prints these commands: the file that holds them never starts a program or reads a file", () => {
  const src = readFileSync(path.join(here, "extras.mjs"), "utf8");
  assert.doesNotMatch(src, /child_process|spawn|exec\(|node:fs|fetch\(/);
});
