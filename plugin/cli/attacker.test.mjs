import assert from "node:assert/strict";
import { existsSync, mkdirSync, mkdtempSync, readFileSync, statSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import path from "node:path";
import { test } from "node:test";
import { fileURLToPath } from "node:url";
import { attackerSetup, STATEMENT } from "./attacker.mjs";
import { readProviders } from "./harness.mjs";
import { main, USAGE } from "./snare.mjs";

const here = path.dirname(fileURLToPath(import.meta.url));
const providers = readProviders(path.resolve(here, "..", "..", "scanner"));
const fresh = () => mkdtempSync(path.join(tmpdir(), "snare-attacker-"));
const KEY = "sk-ant-typed-by-the-person-123456";

function scripted(answers) {
  const asked = [], defaults = [];
  const next = (method, message, extra) => {
    asked.push(`${method}: ${message}`);
    defaults.push(extra);
    const a = answers.shift();
    assert.ok(a, `unexpected question: ${message}`);
    assert.equal(a[0], method, `asked ${method} "${message}"`);
    return Promise.resolve(a[1]);
  };
  return { asked, defaults, ask: { select: (m) => next("select", m), text: (m, o) => next("text", m, o), secret: (m) => next("secret", m),
    confirm: (m, d) => next("confirm", m, d), close() {} } };
}

const run = (dir, ask, over = {}) => {
  const said = [], looked = [];
  return attackerSetup({ dir, ask, env: {}, providers, isTTY: true, out: (t) => said.push(t), spawnSync: () => ({ status: 1 }),
    status: async (d) => { looked.push(d); return 0; }, ...over }).then((r) => ({ ...r, said: said.join("\n"), looked }));
};
const saved = (dir) => readFileSync(path.join(dir, ".snare", "local.env"), "utf8");
const PRICES = [["text", "3"], ["text", "15"]]; // sample numbers, not real prices
const YES = [["confirm", true], ["text", "2"], ...PRICES, ["confirm", false], ["select", "anthropic"], ["secret", KEY]];

test("it says what it costs and sends before the yes, and the yes defaults to no", async () => {
  const dir = fresh();
  const { ask, asked, defaults } = scripted([["confirm", false]]);
  const shownFirst = [];
  const r = await run(dir, { ...ask, confirm: (m, d) => { shownFirst.push(true); return ask.confirm(m, d); } });
  assert.equal(r.code, 0);
  for (const words of [/costs money at your model provider/, /up to a cap \(2 dollars a run unless you change it\)/,
    /your app's pages and answers.*go to that provider/is, /Docker/, /model key/, /source code is not sent unless you say yes to that separately/, /--no-attacker/]) {
    assert.match(STATEMENT, words);
  }
  assert.ok(r.said.includes(STATEMENT));
  assert.match(asked[0], /Turn on the AI attacker\?/);
  assert.equal(defaults[0], false);
  assert.equal(existsSync(path.join(dir, ".snare", "local.env")), false);
  assert.deepEqual(r.looked, []);
});

test("a yes saves the switch, the cap and a hidden key in a git-ignored file, never prints the key, then lists what is missing", async () => {
  const dir = fresh();
  const { ask, asked, defaults } = scripted([...YES]);
  const r = await run(dir, ask);
  assert.equal(r.code, 0);
  const text = saved(dir);
  for (const line of ["SNARE_ATTACKER=on", "SNARE_ATTACKER_BUDGET_USD=2", "SNARE_ATTACKER_SOURCE=no", "SNARE_ATTACKER_PROVIDER=anthropic", `ANTHROPIC_API_KEY=${KEY}`, "SNARE_ATTACKER_INPUT_USD_PER_MTOK=3", "SNARE_ATTACKER_OUTPUT_USD_PER_MTOK=15"]) {
    assert.ok(text.split("\n").includes(line), line);
  }
  assert.ok(text.includes("SNARE_MODEL_PROVIDER=none"), "the other checks stay free of model calls");
  assert.equal(statSync(path.join(dir, ".snare", "local.env")).mode & 0o777, 0o600);
  assert.equal(readFileSync(path.join(dir, ".snare", ".gitignore"), "utf8"), "*\n");
  assert.ok(!(r.said + r.text + asked.join(" ")).includes(KEY));
  assert.match(asked[4], /source code/);
  assert.equal(defaults[4], false, "reading source is its own yes, and the default is no");
  assert.deepEqual(r.looked, [dir]);
});

test("a model the attacker can use is reused: no second model or key question", async () => {
  const dir = fresh();
  mkdirSync(path.join(dir, ".snare"));
  writeFileSync(path.join(dir, ".snare", ".gitignore"), "*\n");
  writeFileSync(path.join(dir, ".snare", "local.env"), `SNARE_MODEL_PROVIDER=openrouter\nOPENROUTER_API_KEY=${KEY}\n`);
  const { ask, asked } = scripted([["confirm", true], ["text", "5"], ...PRICES, ["confirm", true]]);
  const r = await run(dir, ask);
  assert.equal(r.code, 0);
  assert.equal(asked.length, 5);
  assert.match(saved(dir), /SNARE_ATTACKER_BUDGET_USD=5\nSNARE_ATTACKER_SOURCE=yes/);
  assert.doesNotMatch(saved(dir), /SNARE_ATTACKER_PROVIDER|SNARE_MODEL_PROVIDER=none/);
});

test("the cap is checked as it is typed", async () => {
  let check;
  const { ask } = scripted([...YES]);
  await run(fresh(), { ...ask, text: (m, o) => { check ??= o.validate; return ask.text(m, o); } });
  for (const bad of ["0", "51", "lots", "", "Infinity"]) assert.ok(check(bad), bad);
  for (const good of ["0.5", "2", "50"]) assert.equal(check(good), undefined, good);
});

test("it asks for both model prices, with no guessed default, and refuses one it cannot use", async () => {
  const seen = [];
  const { ask, asked } = scripted([...YES]);
  await run(fresh(), { ...ask, text: (m, o) => { seen.push({ m, o }); return ask.text(m, o); } });
  assert.match(asked[2], /input.*US dollars per million tokens/i);
  assert.match(asked[3], /output.*US dollars per million tokens/i);
  for (const { o } of seen.slice(1)) {
    assert.equal(o.initial, undefined, "Snare does not guess a price");
    for (const bad of ["", "0", "-1", "free", "Infinity", "10001"]) assert.ok(o.validate(bad), bad);
    for (const good of ["0.1", "3", "10000"]) assert.equal(o.validate(good), undefined, good);
  }
});

test("answering no later turns it off", async () => {
  const dir = fresh();
  await run(dir, scripted([...YES]).ask);
  const r = await run(dir, scripted([["confirm", false]]).ask);
  assert.match(r.text, /turned off/);
  assert.match(saved(dir), /SNARE_ATTACKER=off/);
});

test("it needs the person's own terminal, and refuses a local.env that git tracks", async () => {
  const none = await run(fresh(), scripted([]).ask, { isTTY: false });
  assert.equal(none.code, 2);
  assert.match(none.text, /your own terminal.*SNARE_ATTACKER=on/s);
  const dir = fresh();
  const tracked = await run(dir, scripted([]).ask, { spawnSync: () => ({ status: 0 }) });
  assert.equal(tracked.code, 2);
  assert.match(tracked.text, /tracked by git/);
});

test("a .snare/.gitignore that would let the key be committed stops it before the key is saved", async () => {
  const dir = fresh();
  mkdirSync(path.join(dir, ".snare"));
  writeFileSync(path.join(dir, ".snare", ".gitignore"), "cache/\n");
  const r = await run(dir, scripted([...YES]).ask);
  assert.equal(r.code, 2);
  assert.match(r.text, /\.snare\/\.gitignore must hold a line with only \*/);
  assert.equal(existsSync(path.join(dir, ".snare", "local.env")), false);
});

test("snare attacker setup and status are commands, listed in the usage", () => {
  assert.deepEqual(main(["node", "snare", "attacker", "setup"], "."), { attacker: ["setup"] });
  assert.deepEqual(main(["node", "snare", "attacker", "status"], "."), { attacker: ["status"] });
  assert.equal(main(["node", "snare", "attacker"], ".").code, 1);
  assert.match(USAGE, /snare attacker setup \| status/);
  assert.doesNotMatch(STATEMENT + USAGE, /snare-deep-scan|deep_scan|[–—]/i);
});
