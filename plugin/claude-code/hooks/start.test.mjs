import assert from "node:assert/strict";
import { test } from "node:test";
import { briefingUrl, sessionOutput } from "./start.mjs";

test("nothing to say means no output", () => {
  assert.equal(sessionOutput(""), "");
  assert.equal(sessionOutput(null), "");
  assert.equal(sessionOutput("   "), "");
});

test("the briefing goes into the agent's context on session start", () => {
  const out = JSON.parse(sessionOutput("Your past mistakes in this repository."));
  assert.equal(out.hookSpecificOutput.hookEventName, "SessionStart");
  assert.equal(out.hookSpecificOutput.additionalContext, "Your past mistakes in this repository.");
});

test("a very long briefing is cut", () => {
  const out = JSON.parse(sessionOutput("x".repeat(20_000)));
  assert.ok(out.hookSpecificOutput.additionalContext.length <= 8_000);
});

test("the briefing address carries the repository and agent", () => {
  assert.equal(briefingUrl("https://snare.example", "acme/app"), "https://snare.example/api/agent/briefing?repository=acme%2Fapp&agent=claude-code");
});
