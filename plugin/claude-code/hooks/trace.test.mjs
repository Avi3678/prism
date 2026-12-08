import assert from "node:assert/strict";
import { test } from "node:test";
import { modelFromTranscript, update } from "./trace.mjs";

test("the first edit starts a record; later edits add files once", () => {
  const a = update(null, { session_id: "s1", cwd: "/repo", tool_input: { file_path: "/repo/src/a.ts" } }, "2026-11-11T00:00:00Z", "claude-opus-5-5");
  assert.deepEqual(a, { version: "0.1", agent: "claude-code", model: "claude-opus-5-5", session_id: "s1", files: ["src/a.ts"],
    started_at: "2026-11-11T00:00:00Z", updated_at: "2026-11-11T00:00:00Z" });
  const b = update(a, { session_id: "s1", cwd: "/repo", tool_input: { file_path: "/repo/src/a.ts" } }, "2026-11-11T00:01:00Z", null);
  assert.deepEqual(b.files, ["src/a.ts"]);
  assert.equal(b.model, "claude-opus-5-5");
  assert.equal(b.updated_at, "2026-11-11T00:01:00Z");
});

test("files outside the repository and trace files themselves are not recorded", () => {
  const r = update(null, { session_id: "s1", cwd: "/repo", tool_input: { file_path: "/etc/passwd" } }, "t", null);
  assert.deepEqual(r.files, []);
  const t = update(null, { session_id: "s1", cwd: "/repo", tool_input: { file_path: "/repo/.agent-trace/s1.json" } }, "t", null);
  assert.deepEqual(t.files, []);
});

test("the model is read from the last assistant line of the transcript", () => {
  const text = ['{"type":"user"}', '{"message":{"model":"claude-sonnet-5-5","role":"assistant"}}', '{"message":{"model":"claude-opus-5-5","role":"assistant"}}'].join("\n");
  assert.equal(modelFromTranscript(text), "claude-opus-5-5");
  assert.equal(modelFromTranscript("not json"), null);
});
