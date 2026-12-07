// prism attacker setup: the one-time yes that turns the AI attacker on (prism init asks the same question). It says what the attacker costs
// and sends before the yes, and saves the answer only in .prism/local.env, which git ignores: a committed file can never turn it on or
// raise its cap. It installs and downloads nothing; the engine then prints what is still missing with the command for each.
import { lstatSync, mkdirSync, readFileSync } from "node:fs";
import path from "node:path";
import { envFileProblem, readEnvValues, writeEnvValues } from "./envfile.mjs";
import { kindOf, writeNew } from "./scaffold.mjs";

export const CAP_DEFAULT = "2";
const CAP_MIN = 0.5, CAP_MAX = 50;
const KEY_PROVIDERS = ["anthropic", "openrouter"];

export const STATEMENT = `The AI attacker: an AI that attacks your running app the way an attacker would. Before you turn it on:
  - Each run costs money at your model provider, up to a cap (2 dollars a run unless you change it).
    Prism counts the cost with the prices you enter. The cap is checked between model calls, so a run can go a little over:
    also set a spending limit at your provider.
  - Your app's pages and answers, your attack files' sentences and your prism check sentence go to that provider.
  - It needs Docker and a model key (Anthropic or OpenRouter, or a local model). A subscription sign-in cannot be used.
  - Once on, prism attack and prism check include it for an app on this machine. --no-attacker skips one run.
  - Your source code is not sent unless you say yes to that separately.`;

export const SETUP_USAGE = `Usage: prism attacker setup [--dir <folder>]    turn the AI attacker on (or off), in your own terminal
       prism attacker status [--dir <folder>]   what it still needs, with the command for each; it starts and downloads nothing

${STATEMENT}

Your answers are saved in .prism/local.env (git ignores it): PRISM_ATTACKER, PRISM_ATTACKER_BUDGET_USD (0.5 to 50),
PRISM_ATTACKER_INPUT_USD_PER_MTOK, PRISM_ATTACKER_OUTPUT_USD_PER_MTOK, PRISM_ATTACKER_SOURCE and, when needed,
PRISM_ATTACKER_PROVIDER. In CI set PRISM_ATTACKER=on, the cap and both prices as variables.
A committed file, such as prism.scope.toml, can only lower the cap or turn the attacker off. The hook, prism recheck,
prism exploit run and the MCP server never start it.`;

export function capProblem(value) {
  const n = Number(String(value ?? "").trim() || NaN);
  return Number.isFinite(n) && n >= CAP_MIN && n <= CAP_MAX ? undefined : `Enter a number of US dollars from ${CAP_MIN} to ${CAP_MAX}`;
}

const PRICE_MAX = 10000;

export function priceProblem(value) {
  const n = Number(String(value ?? "").trim() || NaN);
  return Number.isFinite(n) && n > 0 && n <= PRICE_MAX ? undefined : "Enter the price from your model provider's pricing page, in US dollars per million tokens";
}

/** The questions. Null when the answer to "turn it on?" is no, else the lines to save. pending: what this setup is about to save already. */
export async function askAttacker({ ask, out, env, saved, providers, pending = {} }) {
  out(STATEMENT);
  if (!(await ask.confirm("Turn on the AI attacker?", false))) return null;
  const cap = String(await ask.text("Spend cap for each run, in US dollars", { initial: saved.PRISM_ATTACKER_BUDGET_USD ?? CAP_DEFAULT, validate: capProblem })).trim();
  const price = async (kind, key) => String(await ask.text(`Your model's ${kind} price, in US dollars per million tokens (from your provider's pricing page)`,
    { initial: saved[key], validate: priceProblem })).trim();
  const inputPrice = await price("input", "PRISM_ATTACKER_INPUT_USD_PER_MTOK");
  const outputPrice = await price("output", "PRISM_ATTACKER_OUTPUT_USD_PER_MTOK");
  const source = await ask.confirm("Also let it read your source code? A filtered copy of it goes to your model provider.", false);
  const updates = { PRISM_ATTACKER: "on", PRISM_ATTACKER_BUDGET_USD: cap, PRISM_ATTACKER_SOURCE: source ? "yes" : "no",
    PRISM_ATTACKER_INPUT_USD_PER_MTOK: inputPrice, PRISM_ATTACKER_OUTPUT_USD_PER_MTOK: outputPrice };
  const value = (k) => pending[k] ?? env[k] ?? saved[k];
  const table = providers.providers;
  const usable = (id) => ["key", "endpoint"].includes(table[id]?.kind);
  const general = value("PRISM_MODEL_PROVIDER");
  if (usable(general) && !saved.PRISM_ATTACKER_PROVIDER) return updates; // the model for agent steps works for the attacker too
  const initial = Math.max(0, KEY_PROVIDERS.indexOf(saved.PRISM_ATTACKER_PROVIDER ?? (value("OPENROUTER_API_KEY") && !value("ANTHROPIC_API_KEY") ? "openrouter" : "anthropic")));
  const provider = await ask.select("Which model provider should the AI attacker use?", KEY_PROVIDERS.map((id) => ({ value: id, label: table[id].label })), initial);
  updates.PRISM_ATTACKER_PROVIDER = provider;
  // With no model chosen and no key anywhere, a key saved here must not turn the other checks into model runs.
  if (!general && !KEY_PROVIDERS.some((id) => value(table[id].key_env))) updates.PRISM_MODEL_PROVIDER = "none";
  const keyName = table[provider].key_env;
  if (!value(keyName)) {
    const key = await ask.secret(`${keyName} (hidden; press Enter to set it in your shell instead)`, { optional: true });
    if (key) updates[keyName] = key;
  }
  return updates;
}

/** One Changes line for what askAttacker returned. */
export function describeAttacker(updates) {
  return `Turn on the AI attacker in .prism/local.env: up to $${updates.PRISM_ATTACKER_BUDGET_USD} a run at your model provider, your app's pages and answers sent to it, your source code ${updates.PRISM_ATTACKER_SOURCE === "yes" ? "sent too, as a filtered copy" : "not sent"}`;
}

/** .prism/ with a .gitignore holding *, made before a key is saved there. Null when it is ready, else the plain problem. */
function ignoredFolder(dir) {
  const folder = path.join(dir, ".prism");
  if (kindOf(folder) === "nothing") mkdirSync(folder);
  const ignore = path.join(folder, ".gitignore");
  writeNew(ignore, "*\n");
  const ok = lstatSync(ignore).isFile() && readFileSync(ignore, "utf8").split(/\r?\n/).some((l) => l.trim() === "*");
  return ok ? null : ".prism/.gitignore must hold a line with only *, so your key and settings are never committed. Fix it, then run prism attacker setup again. Nothing was saved.";
}

export async function attackerSetup({ dir, ask, env, providers, isTTY, out, spawnSync, status }) {
  if (kindOf(dir) !== "folder") return { code: 1, text: `${dir} is not a folder.` };
  if (!isTTY) {
    return { code: 2, text: "prism attacker setup asks questions and can take your model key, so run it in your own terminal. In CI set PRISM_ATTACKER=on, PRISM_ATTACKER_BUDGET_USD for the cap and both PRISM_ATTACKER_..._USD_PER_MTOK prices as variables of the job." };
  }
  const blocked = envFileProblem(dir, spawnSync);
  if (blocked) return { code: 2, text: blocked };
  const saved = readEnvValues(dir);
  const updates = await askAttacker({ ask, out, env, saved, providers });
  if (updates === null && saved.PRISM_ATTACKER !== "on") return { code: 0, text: "The AI attacker stays off. No changes were made." };
  const unready = ignoredFolder(dir);
  if (unready) return { code: 2, text: unready };
  const problem = writeEnvValues(dir, updates ?? { PRISM_ATTACKER: "off" });
  if (problem) return { code: 2, text: problem };
  if (updates === null) return { code: 0, text: "The AI attacker is turned off in .prism/local.env." };
  out(`Saved. ${describeAttacker(updates)}.\n`);
  await status(dir);
  return { code: 0, text: "Run prism attacker status any time to check again. Prism installs and downloads nothing for it: run each command yourself." };
}
