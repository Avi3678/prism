import assert from "node:assert/strict";
import { test } from "node:test";
import { REQUIRED_FILES, mcpInitialize, missingFromTarball } from "./smoke-package.mjs";
import path from "node:path";
import { mkdtempSync, writeFileSync, chmodSync } from "node:fs";
import { tmpdir } from "node:os";

test("the smoke test names what is missing from a tarball", () => {
  assert.deepEqual(missingFromTarball(REQUIRED_FILES), []);
  assert.deepEqual(missingFromTarball(REQUIRED_FILES.filter((f) => f !== "hook.mjs" && f !== "tools.lock.json")), ["hook.mjs", "tools.lock.json"]);
});

test("the required list covers skills, guide, tools, hook and the MCP server with its stop hook", () => {
  for (const need of ["skills/prism/SKILL.md", "guide/pages.json", "tools.mjs", "tools.lock.json", "hook.mjs", "engine/mcp/server.mjs", "engine/claude-code/hooks/stop.mjs"]) assert.ok(REQUIRED_FILES.includes(need), need);
});

test("mcpInitialize reads one JSON reply from a stdio server", async () => {
  const dir = mkdtempSync(path.join(tmpdir(), "prism-mcp-"));
  const fake = path.join(dir, "fake");
  writeFileSync(fake, `#!/bin/sh\nread line\necho '{"jsonrpc":"2.0","id":1,"result":{"serverInfo":{"name":"fake"}}}'\nsleep 5\n`);
  chmodSync(fake, 0o755);
  const reply = await mcpInitialize(fake, process.env, dir, 5000);
  assert.equal(reply.result.serverInfo.name, "fake");
});

test("the required list covers the AI attacker the package carries", () => {
  for (const need of ["pyproject.toml", "uv.lock", "LICENSE", "README.md", "PRISM-CHANGES.md", "scripts/tui_sidecar_hook.py", "strix/interface/main.py", "strix/report/prism_evidence.py"]) {
    assert.ok(REQUIRED_FILES.includes(`engine/vendor/strix/${need}`), need);
  }
});
