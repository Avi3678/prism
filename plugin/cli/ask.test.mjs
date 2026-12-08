import assert from "node:assert/strict";
import { PassThrough } from "node:stream";
import { test } from "node:test";
import { Cancelled, makeAsker } from "./ask.mjs";

function io(text) {
  const input = new PassThrough();
  const output = new PassThrough();
  let shown = "";
  output.on("data", (c) => { shown += String(c); });
  input.end(text);
  return { ask: makeAsker({ input, output }), shown: () => shown };
}

test("select takes a number or Enter for the default, and asks again on nonsense", async () => {
  const { ask, shown } = io("\n9\n2\n");
  const opts = [{ value: "a", label: "First" }, { value: "b", label: "Second", hint: "the hint" }];
  assert.equal(await ask.select("Which model for agent steps?", opts, 0), "a");
  assert.equal(await ask.select("Again?", opts, 0), "b");
  assert.match(shown(), /2\. Second {2}\(the hint\)/);
  assert.match(shown(), /Type a number from 1 to 2/);
});

test("text validates and keeps the default on Enter; confirm reads y and n", async () => {
  const { ask, shown } = io("\nnot a url\nhttps://x.example.test/v1\nn\n\n");
  assert.equal(await ask.text("Sign-in page", { initial: "/login" }), "/login");
  assert.equal(await ask.text("Base URL", { validate: (v) => v.startsWith("https://") ? undefined : "Must use HTTPS" }), "https://x.example.test/v1");
  assert.match(shown(), /Must use HTTPS/);
  assert.equal(await ask.confirm("Apply these changes?", true), false);
  assert.equal(await ask.confirm("Install?", true), true);
});

test("passwords are read hidden and never echoed", async () => {
  const { ask, shown } = io("short\npw-very-secret\n");
  const got = await ask.secret("Test account A: password (hidden)", { validate: (v) => v.length >= 8 ? undefined : "Use at least 8 characters." });
  assert.equal(got, "pw-very-secret");
  assert.doesNotMatch(shown(), /pw-very-secret|short/);
});

test("end of input cancels", async () => {
  const { ask } = io("");
  await assert.rejects(ask.text("Anything"), Cancelled);
});
