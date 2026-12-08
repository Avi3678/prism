// snare init: the setup wizard. Same order as e2e's own `e2e init`: the model for agent steps (and, for a local model, its
// address), then Snare's own question, the two test accounts. Every change is listed and confirmed before anything is
// written. Then the installs (in Snare's engine folder, never your repository) and, for a subscription, e2e's sign-in.
import { statSync } from "node:fs";
import path from "node:path";
import { browserStatus, engineInstalled, installSteps, missingPackages, NODE_RANGE, nodeSupported, runSteps } from "./harness.mjs";
import { addEnvComments, envFileProblem, MIN_PASSWORD, readEnvValues, signInSuggestion, writeEnvValues } from "./envfile.mjs";
import { askAttacker, describeAttacker } from "./attacker.mjs";
import { runAgentLogin, runE2e, verifyAgent, verifyLogin } from "./login.mjs";
import { defaultTools, LOCK } from "./tools.mjs";
import { init as scaffold, installAgentLoop, installSkills, planAgentLoop, kindOf, planScaffold, planSkills, SKILL_DIRS } from "./scaffold.mjs";

// The first run's lanes need uv (the engine), gitleaks (secrets) and osv-scanner (deps). trivy (config) is fetched when named: --tools trivy.
const INIT_TOOLS = () => defaultTools().filter((n) => n !== "trivy");

/** This machine only: localhost, *.localhost, ::1, or a dotted IPv4 address from 127.0.0.0/8 (four numbers, each 0 to 255). */
export function isThisMachine(hostname) {
  const h = String(hostname).replace(/^\[|\]$/g, "").toLowerCase().replace(/\.$/, "");
  if (h === "localhost" || h.endsWith(".localhost") || h === "::1") return true;
  const m = /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/.exec(h);
  return Boolean(m) && m[1] === "127" && m.slice(2).every((x) => Number(x) <= 255);
}

/** True when this run's report.json was written at or after `since`: the attack printed a verdict and saved it. */
function reportSince(dir, since) {
  try { return statSync(path.join(dir, ".snare", "report", "report.json")).mtimeMs >= since - 1000; } catch { return false; }
}

export const DEFAULT_ENDPOINT = "http://127.0.0.1:11434/v1";
const MODEL_ID = /^[A-Za-z0-9][A-Za-z0-9._:/@+-]{0,99}$/;

export const INIT_USAGE = `Usage: snare init [--dir <folder>] [--yes] [--origin https://<your site>] [--checks] [--model <id>] [--model-id <id>] [--endpoint <url>]
                  [--accounts] [--sign-in-url <path>] [--url <address of your app>] [--install | --no-install] [--skills <dirs>]
                  [--tools <default|none|names>] [--no-run]

Ends with snare protect: map the repository, list weak points (no model), plan and install traps (after a yes, or --yes), and print
the wiring for your coding agent. --origin is passed to it.
More checks: --checks also asks which model to use for agent steps and whether to turn on the AI attacker; --model and --accounts
still work on their own.

Finds your running app from the ports your project's own files name, then the usual dev ports (or pass --url).
Asks which model to use for agent steps (None needs no sign-in), shows every change, writes nothing until you confirm, then runs a
first attack. Test accounts are asked only with --accounts. --no-run skips the first attack that init runs on a running app on this machine. That first attack opens your app signed out in the browser
engine, so in a terminal init asks to install it when it is missing; with --yes it is installed only with --install, and without it the attack
says what it could not explore. Model ids: chatgpt, copilot, opencode-console, grok (subscriptions, signed in with snare login), claude-code, codex (your own
Claude Code or Codex sign-in, on this machine only; Snare runs the tool's own login: claude auth login, codex login), anthropic,
openrouter (API keys), local (an OpenAI-compatible endpoint: add --endpoint <url> and --model-id <id>), none
(no model: signs in by filling the form and checks the pages it reaches by links; needs no model or key and finds less than a model).
--yes skips the questions: it never asks for passwords and chooses no model unless --model is given.
--accounts asks for the test accounts again, in your own terminal only. Passwords are never taken from the command line.
--install installs the browser engine, the model's package and the headless Chromium shell in Snare's own folder, never in your repository.
--skills .agents/skills,.claude/skills adds Snare's agent skills there (snare, snare-alerts, snare-after-change and snare-attack-files) as new files, and AGENTS.md or CLAUDE.md with one line pointing
at them only when that file does not exist yet; an existing file is never changed. In a terminal both folders are in the Changes list
unless you pass --skills none; with --yes skills are added only when you pass --skills.
--url saves your app's address as SNARE_APP_URL in .snare/local.env, so snare attack needs no --url. Only localhost is attacked unless you
add --allow-remote to the attack command itself; that is never read from the file.
--tools downloads open-source programs that Snare's lanes can use (uv, gitleaks, osv-scanner, trivy, katana, k6) into Snare's own folder,
never your repository. Each is a pinned release, listed in the Changes list first, and the download is checked against a pinned SHA-256 and
thrown away if it differs; nothing downloaded runs before that check. In a terminal the default set (uv, gitleaks and osv-scanner; trivy when you name it) is in
the Changes list unless you pass --tools none; with --yes tools are downloaded only when you pass --tools, and --yes is then your yes. katana
and k6 are only downloaded when you name them; k6 is AGPL-3.0, downloaded unmodified, never changed or shipped by Snare. Docker, the AI attacker,
ZAP and garak stay yours to install (snare doctor says how). A tool already on your PATH is left alone.
In a terminal (not with --yes) it also asks once whether to turn on the AI attacker, after saying that each run costs money at your model
provider up to a cap and that your app's pages and answers go to it. The default is no; snare attacker setup asks again any time.
With .claude/skills it also adds .claude/settings.json (a Stop hook that runs snare hook claude-code) and .mcp.json (the snare MCP server),
each only when absent; for a file that exists it prints the lines to add instead.`;

export function endpointProblem(value) {
  let u;
  try {
    u = new URL(String(value ?? "").trim());
  } catch {
    return `Enter a base URL, like ${DEFAULT_ENDPOINT}`;
  }
  if (!["http:", "https:"].includes(u.protocol)) return `Enter a base URL, like ${DEFAULT_ENDPOINT}`;
  if (u.username || u.password) return "Leave the user name and password out of the address";
  if (u.protocol === "https:") return undefined;
  const host = u.hostname.replace(/^\[|\]$/g, "");
  if (host === "localhost" || host === "::1" || /^127\./.test(host)) return undefined;
  return "Must use HTTPS unless the host is this machine";
}

/** The address of your running app: http or https, no user name or password. Remote use is decided by --allow-remote on the command, never here. */
export function appUrlProblem(value) {
  let u;
  try {
    u = new URL(String(value ?? "").trim());
  } catch {
    return "Enter the address of your running app, like http://localhost:3000";
  }
  if (!["http:", "https:"].includes(u.protocol)) return "Enter the address of your running app, like http://localhost:3000";
  if (u.username || u.password) return "Leave the user name and password out of the address";
  return undefined;
}

export function modelIdProblem(value) {
  return MODEL_ID.test(String(value ?? "")) ? undefined : "Use only letters, numbers and . _ : / @ + - (up to 100 characters)";
}

export function parseInitArgs(args, ids) {
  const flags = { yes: false, accounts: false };
  const toolNames = Object.keys(LOCK.tools);
  const takes = { "--dir": "dir", "--model": "model", "--model-id": "modelId", "--endpoint": "endpoint", "--sign-in-url": "signInUrl", "--url": "url" };
  for (let i = 0; i < args.length; i++) {
    const a = args[i];
    if (a === "--yes" || a === "-y") flags.yes = true;
    else if (a === "--accounts") flags.accounts = true;
    else if (a === "--install") flags.install = true;
    else if (a === "--no-install") flags.install = false;
    else if (a === "--no-run") flags.run = false;
    else if (a === "--checks") flags.checks = true;
    else if (a === "--origin") {
      if (i + 1 >= args.length) return { error: "--origin needs a value." };
      flags.origin = args[++i];
    }
    else if (a === "--skills") {
      if (i + 1 >= args.length) return { error: "--skills needs a value." };
      const list = args[++i].split(",").map((x) => x.trim()).filter(Boolean);
      const ok = list.length > 0 && (list.join() === "none" || list.every((x) => SKILL_DIRS.includes(x)));
      if (!ok) return { error: "--skills must be .agents/skills, .claude/skills, both separated by a comma, or none." };
      flags.skills = [...new Set(list)];
    } else if (a === "--tools") {
      if (i + 1 >= args.length) return { error: "--tools needs a value." };
      const value = args[++i].trim();
      const list = value.split(",").map((x) => x.trim()).filter(Boolean);
      if (value === "default" || value === "none") flags.tools = value;
      else if (list.length > 0 && list.every((x) => toolNames.includes(x) || x === "k6")) flags.tools = [...new Set(list)];
      else return { error: `--tools must be default, none, or a list of: ${[...new Set([...toolNames, "k6"])].join(", ")}.` };
    } else if (Object.hasOwn(takes, a)) {
      if (i + 1 >= args.length) return { error: `${a} needs a value.` };
      flags[takes[a]] = args[++i];
    } else return { error: `Unknown option ${a}.` };
  }
  if (flags.url !== undefined) {
    const bad = appUrlProblem(flags.url);
    if (bad) return { error: `--url: ${bad}.` };
  }
  if (flags.endpoint !== undefined && flags.model === undefined) flags.model = "local"; // as e2e: --endpoint implies it
  if (flags.model !== undefined && !ids.includes(flags.model)) return { error: `--model must be one of ${ids.join(", ")}.` };
  return { flags };
}

function describe(updates) {
  const out = [];
  if (updates.SNARE_ATTACKER) out.push(describeAttacker(updates));
  const env = ".snare/local.env";
  if (updates.SNARE_MODEL_PROVIDER) out.push(`Set the model for agent steps in ${env}: ${updates.SNARE_MODEL_PROVIDER}${updates.SNARE_MODEL ? ` (${updates.SNARE_MODEL})` : ""}`);
  if (updates.SNARE_MODEL_ENDPOINT) out.push(`Set the endpoint in ${env}: ${updates.SNARE_MODEL_ENDPOINT}`);
  for (const k of Object.keys(updates).filter((k) => k.endsWith("_API_KEY"))) out.push(`Save ${k} in ${env} (hidden, file mode 600)`);
  if (updates.SNARE_A_USERNAME) out.push(`Save test accounts A (${updates.SNARE_A_USERNAME}) and B (${updates.SNARE_B_USERNAME}) in ${env}, passwords hidden, file mode 600`);
  if (updates.SNARE_SIGN_IN_URL) out.push(`Set the sign-in page in ${env}: ${updates.SNARE_SIGN_IN_URL}`);
  if (updates.SNARE_APP_URL) out.push(`Set the app address in ${env}: ${updates.SNARE_APP_URL}`);
  return out;
}

/** snare init: the setup steps below, then snare protect (map, weak points, traps, drill) with the same --yes. */
export async function setup(o) {
  const r = await setupSteps(o);
  if (!o.protect || r.code !== 0 || /^Cancelled/.test(r.text ?? "")) return r;
  const args = [...(o.flags.yes ? ["--yes"] : []), ...(o.flags.origin ? ["--origin", o.flags.origin] : [])];
  o.out?.("\nProtect: map, weak points, traps, drill");
  const p = await o.protect(args); // it prints each step as it goes
  return { code: p.code, text: r.text };
}

async function setupSteps({ dir, flags, ask, env, providers, harness, source, isTTY, out, spawn, spawnSync, installed, login, agent, tools, detect, attack, signInRoutes,
                              offerAttacker = false, attackerStatus, nodeVersion = process.versions.node, moreChecks }) {
  // More checks: the model question and the AI attacker offer are asked only with --checks (or --model / --accounts given). The
  // first run of init is about traps; snare init --checks asks the rest.
  const more = moreChecks ?? Boolean(flags.checks);
  const table = providers.providers;
  const ids = providers.order;
  if (kindOf(dir) !== "folder") return { code: 1, text: `${dir} is not a folder.` };
  if (flags.accounts && !isTTY) return { code: 2, text: "snare init --accounts asks for the test account passwords, so run it in your own terminal. Never put a password on the command line." };
  if (!flags.yes && !isTTY) return { code: 2, text: "snare init asks questions, and this is not a terminal. Run it in a terminal, or add --yes." };
  const blocked = envFileProblem(dir, spawnSync);
  if (blocked) return { code: 2, text: blocked };
  const saved = readEnvValues(dir);
  const updates = {};

  // 0. Your running app: --url wins, then the saved address, then the dev server on this machine, else one question.
  let appUrl = flags.url?.trim() ?? saved.SNARE_APP_URL ?? env.SNARE_APP_URL;
  let manyApps = 0;
  let missing; // the command to run once the app is started, when none was found
  if (appUrl === undefined && detect) {
    const { found, hint, expected, tried } = await detect(dir);
    if (found.length === 1) {
      appUrl = found[0].url;
      out(`Found your app at ${appUrl}${hint && hint.port === found[0].port ? ` (${hint.name})` : ""}.`);
    } else if (found.length > 1 && !flags.yes) {
      appUrl = await ask.select("Which app should Snare attack?", found.map((f) => ({ value: f.url, label: f.url })), 0);
    } else if (found.length > 1) {
      manyApps = found.length;
      out(`Found ${found.length} apps (${found.map((f) => f.url).join(", ")}). Snare will not guess: pass --url <address> to choose one. No first attack was run.`);
    } else if (!flags.yes) {
      const like = hint ? `http://localhost:${hint.port}` : "http://localhost:3000";
      const typed = await ask.text(`Address of your running app, like ${like} (start it first; leave empty to skip the first attack)`,
        { initial: "", validate: (v) => (v.trim() === "" ? undefined : appUrlProblem(v)) });
      appUrl = typed.trim() || undefined;
    }
    if (found.length === 0 && appUrl === undefined) {
      const port = expected ?? hint?.port;
      missing = `snare attack --url http://localhost:${port ?? 3000}`;
      out([`No running app was found on this machine${tried?.length ? ` (tried localhost ports ${tried.slice(0, 12).join(", ")}${tried.length > 12 ? " and more" : ""})` : ""}. No first attack was run.`,
        `Start your app, then run: ${missing}`,
        ...(port ? [] : ["Change 3000 to the port your app prints when it starts."])].join("\n"));
    }
    if (appUrl !== undefined && appUrl !== saved.SNARE_APP_URL) updates.SNARE_APP_URL = appUrl;
  }

  // 1. The model for agent steps (e2e: "Which model gateway for agent steps?").
  let provider = flags.model;
  if (provider === undefined && !flags.yes && more) {
    const initial = Math.max(0, ids.indexOf(saved.SNARE_MODEL_PROVIDER ?? "none"));
    provider = await ask.select("Which model for agent steps?", ids.map((id) => ({ value: id, label: table[id].label, hint: table[id].hint })), initial);
  }
  if (provider !== undefined) {
    const p = table[provider];
    updates.SNARE_MODEL_PROVIDER = provider;
    if (p.kind === "endpoint") {
      const endpoint = flags.endpoint ?? (flags.yes ? DEFAULT_ENDPOINT
        : await ask.text("Base URL of the OpenAI-compatible API", { initial: saved.SNARE_MODEL_ENDPOINT ?? DEFAULT_ENDPOINT, validate: endpointProblem }));
      const badEndpoint = endpointProblem(endpoint);
      if (badEndpoint) return { code: 2, text: `--endpoint: ${badEndpoint}.` };
      updates.SNARE_MODEL_ENDPOINT = endpoint.trim();
      const id = flags.modelId ?? (flags.yes ? undefined : await ask.text("Model id the endpoint serves", { initial: saved.SNARE_MODEL ?? "", validate: modelIdProblem }));
      if (id === undefined) return { code: 2, text: "A local model needs its id: add --model-id <id>." };
      updates.SNARE_MODEL = id;
    } else if (flags.modelId !== undefined) {
      updates.SNARE_MODEL = flags.modelId;
    }
    if (updates.SNARE_MODEL !== undefined && modelIdProblem(updates.SNARE_MODEL)) return { code: 2, text: `--model-id: ${modelIdProblem(updates.SNARE_MODEL)}.` };
    if (p.kind === "key" && !env[p.key_env] && !saved[p.key_env] && !flags.yes) {
      const key = await ask.secret(`${p.key_env} (hidden; press Enter to set it in your shell later)`, { optional: true });
      if (key) updates[p.key_env] = key;
    }
  }

  // 2. The two test accounts (Snare's own question). Typed hidden; never taken from the command line.
  const have = Boolean((saved.SNARE_A_USERNAME || env.SNARE_A_USERNAME) && (saved.SNARE_B_USERNAME || env.SNARE_B_USERNAME));
  const askAccounts = flags.accounts; // asked only when you want cross-account checks: snare init --accounts
  if (askAccounts) {
    const roles = { A: "the account whose data must stay private", B: "the account that must not see A's data" };
    for (const label of ["A", "B"]) {
      updates[`SNARE_${label}_USERNAME`] = await ask.text(`Test account ${label} (${roles[label]}): user name or email`,
        { validate: (v) => (v.trim() ? undefined : "Enter a user name") });
      updates[`SNARE_${label}_PASSWORD`] = await ask.secret(`Test account ${label}: password (hidden)`,
        { validate: (v) => (v.length >= MIN_PASSWORD ? undefined : `Use a test password of at least ${MIN_PASSWORD} characters`) });
    }
    if (updates.SNARE_A_USERNAME === updates.SNARE_B_USERNAME) return { code: 2, text: "Test accounts A and B must be two different accounts. Nothing was written." };
    const signIn = flags.signInUrl ?? await ask.text("Sign-in page, as a path", { initial: saved.SNARE_SIGN_IN_URL ?? "/login" });
    updates.SNARE_SIGN_IN_URL = signIn.trim() || "/login";
  } else if (flags.signInUrl !== undefined) {
    updates.SNARE_SIGN_IN_URL = flags.signInUrl;
  }

  if (flags.url !== undefined) updates.SNARE_APP_URL = flags.url.trim();

  // A POST route that looks like a login: only a commented suggestion goes in .snare/local.env, never a setting that is on.
  let suggestion = [];
  try {
    suggestion = signInSuggestion(await signInRoutes?.(dir), saved, env);
  } catch {
    suggestion = []; // the route reader failing must never stop setup
  }

  // The AI attacker (attacker.mjs): asked once, in a terminal only, default no. --yes never turns it on.
  if (offerAttacker && more && !flags.yes && isTTY && !saved.SNARE_ATTACKER && !env.SNARE_ATTACKER) {
    Object.assign(updates, await askAttacker({ ask, out, env, saved, providers, pending: updates }) ?? {});
  }

  // Pinned tool downloads (see tools.mjs): in a terminal the default set is listed unless --tools none; with --yes only when --tools names them.
  const wanted = flags.tools ?? (flags.yes ? "none" : "default");
  const toolPlan = tools && wanted !== "none" ? tools.plan(wanted === "default" ? INIT_TOOLS() : wanted) : [];
  for (const t of toolPlan.filter((x) => x.unsupported)) out(`Skipping ${t.name}: ${t.reason} Install it yourself (snare doctor says how).`);
  const downloads = toolPlan.filter((x) => !x.unsupported);

  // 3. Every change, then one confirm. Nothing is written before it.
  // Agent skills: listed here and written only after Apply. With --yes they are added only when --skills names a folder.
  const local = appUrl !== undefined && (() => { try { return isThisMachine(new URL(appUrl).hostname); } catch { return false; } })();
  const firstRun = Boolean(attack && appUrl && local && flags.run !== false);
  const skillTargets = (flags.skills ?? (flags.yes ? [] : SKILL_DIRS)).filter((t) => t !== "none");
  const changes = [...planScaffold(dir), ...planSkills(dir, skillTargets), ...planAgentLoop(dir, skillTargets), ...describe(updates),
    ...(suggestion.length ? [`Add a commented suggestion to .snare/local.env, off until you remove the #: ${suggestion[1].replace(/^# /, "")}`] : []), ...downloads.map((t) => t.line),
    ...(firstRun ? [`Run a first attack on ${appUrl}: signed out, GET requests only, at most 10 a second from Snare itself (with the browser engine, a browser also opens up to 30 pages as a visitor would, with no click and no form, and sends only GET and HEAD to that address)${have || updates.SNARE_A_USERNAME ? ", then as test accounts A and B" : ""}`] : [])];
  if (changes.length > 0) {
    out(["Changes:", ...changes.map((c) => `  - ${c}`)].join("\n"));
    if (!flags.yes && !(await ask.confirm("Apply these changes?", true))) return { code: 0, text: "Cancelled; no changes were made" };
  }
  const made = scaffold(dir);
  if (!made.ok) return { code: 1, text: made.notes.join("\n") };
  for (const f of made.created) out(`Created ${f}`);
  for (const n of made.notes) out(n);
  if (skillTargets.length > 0) {
    const s = installSkills(dir, skillTargets);
    for (const f of s.created) out(`Created ${f}`);
    for (const n of s.notes) out(n);
    const loop = installAgentLoop(dir, skillTargets);
    for (const f of loop.created) out(`Created ${f}`);
    for (const n of loop.notes) out(n);
  }
  if (Object.keys(updates).length > 0) {
    const problem = writeEnvValues(dir, updates);
    if (problem) return { code: 1, text: problem };
    out("Updated .snare/local.env");
  }
  if (suggestion.length) {
    const problem = addEnvComments(dir, suggestion);
    if (problem) return { code: 1, text: problem };
  }
  if (updates.SNARE_ATTACKER) await attackerStatus?.(dir); // what it still needs, with the command for each; nothing is installed

  // Pinned tools: each is hashed and compared with its pin before anything is unpacked; a mismatch is thrown away and said plainly.
  const failed = [];
  for (const t of downloads) {
    out(`Downloading ${t.name} ${t.version}, checking its SHA-256...`);
    try {
      await tools.fetch(t);
      out(`Installed ${t.name} ${t.version} (the download matched its pinned SHA-256).`);
    } catch (e) {
      failed.push(t.name);
      out(e?.message ?? `${t.name}: the download failed`);
    }
  }

  // 4. Installs, in Snare's engine folder. With no test accounts and no model, the browser engine is installed only for a first attack in a
  // terminal (asked first: the signed-out checks use it to see pages that only a browser shows) or with --install. They run without it too.
  const chosen = provider ?? saved.SNARE_MODEL_PROVIDER ?? env.SNARE_MODEL_PROVIDER;
  const p = table[chosen];
  const accounts = Boolean(have || updates.SNARE_A_USERNAME);
  const aiModel = Boolean(p && p.kind !== "none");
  const required = accounts || aiModel || flags.install === true;
  const browserNeeded = required || (firstRun && !flags.yes && isTTY);
  const next = [];
  let ready = false;
  if (!nodeSupported(nodeVersion)) {
    next.push(`install Node.js ${NODE_RANGE} (this is ${nodeVersion})`);
  } else if (browserNeeded) {
    const state = installed ?? { engine: engineInstalled(harness), packages: missingPackages(harness, p), browser: browserStatus(harness, spawnSync).ok };
    const steps = installSteps({ harness, source, engine: !state.engine, packages: state.packages, browser: !state.browser });
    if (steps.length === 0) ready = true;
    else {
      if (!required) out("The first attack uses a browser to see pages and data requests that appear only after JavaScript runs (about 460 MB on disk).");
      const yes = flags.install ?? (flags.yes ? false
        : await ask.confirm(`Install ${steps.map((s) => s.what).join(", ")} with npm in ${harness}? Nothing is added to your repository.`, true));
      if (yes) {
        let failure;
        if ((await runSteps(steps, { spawn, out })) !== 0) failure = "The install did not finish. Fix the error above, then run snare init --yes --install.";
        else if (!installed && steps.some((x) => x.what.includes("Chromium"))) {
          const after = browserStatus(harness, spawnSync); // the same check the attack makes, so init and attack agree
          if (!after.ok) failure = `${after.reason} Install it by hand: ${after.install}`;
        }
        if (failure === undefined) ready = true;
        else if (required) return { code: 2, text: failure };
        else {
          out(`${failure} The first attack runs without it and says what it could not explore.`);
          next.push("snare init --yes --install");
        }
      } else next.push("snare init --yes --install");
    }
  }

  // 5. The sign-in, for a subscription: e2e's own login, in this terminal, with your yes.
  const check = login?.verify ?? ((name) => verifyLogin(name, { harness, env, spawnSync }));
  const run = login?.run ?? ((args) => runE2e("login", args, { harness, env, spawn }));
  if (p?.kind === "subscription") {
    const keyed = p.key_env && (env[p.key_env] || saved[p.key_env]);
    if (keyed || (ready && check(p.login).ok)) out(`${p.label}: ready.`);
    else if (ready && !flags.yes && await ask.confirm(`Sign in to ${p.label} now? This runs e2e's sign-in (npx e2e login ${p.login}) in this terminal.`, true)) {
      await run([p.login]);
      if (check(p.login).ok) out(`Signed in to ${p.label}.`);
      else next.push(`snare login ${p.login}`);
    } else next.push(`snare login ${p.login}`);
  }
  if (p?.kind === "agent") {
    // Claude Code or Codex: the tool's own sign-in, run by you in this terminal. Snare only asks the tool whether you are signed in.
    const checkAgent = agent?.verify ?? ((q) => verifyAgent(q, { harness, env }));
    const runAgent = agent?.run ?? ((q) => runAgentLogin(q, { harness, env, spawn }));
    if (ready && checkAgent(p).ok) out(`${p.label}: ready.`);
    else if (ready && !flags.yes && await ask.confirm(`Sign in to ${p.label} now? This runs ${p.login_command} in this terminal. Snare never sees your sign-in.`, true)) {
      await runAgent(p);
      if (checkAgent(p).ok) out(`Signed in to ${p.label}.`);
      else next.push(p.login_command);
    } else next.push(p.login_command);
  }
  if (p?.kind === "key" && !env[p.key_env] && !saved[p.key_env] && !updates[p.key_env]) next.push(`set ${p.key_env} in your shell or in .snare/local.env`);
  if (p?.kind === "none") out("None: needs no model or key, and no sign-in. snare attack runs Snare's signed-out checks now, and once you add test accounts it also crawls your app as one account and replays what it saw as the other and signed out, a crawl that finds less than a model. Choose a model any time with snare init.");
  if (!chosen && accounts) next.push("snare init --model <id> (snare init --help lists them)");
  if (!accounts) out("Cross-account checks need two test accounts: snare init --accounts, in your own terminal.");
  const hasUrl = Boolean(updates.SNARE_APP_URL || saved.SNARE_APP_URL || env.SNARE_APP_URL);
  if (firstRun) next.push("run snare attack again after each change");
  else if (manyApps) next.push("run snare attack --url <your app> (init found more than one app)");
  else if (appUrl && !local) next.push("run snare attack --allow-remote (only for an app you own or have written permission to test)");
  else next.push("start your app", hasUrl ? "run snare attack" : `run ${missing ?? "snare attack --url <your app>"}`);
  const text = `Next: ${next.join(", then ")}`;
  if (firstRun) {
    out(`\nFirst attack on ${appUrl}`);
    const began = Date.now();
    // The first run never starts the AI attacker: the Changes list promised a signed-out look, which costs nothing.
    const code = await attack(["--url", appUrl, "--no-attacker"], { cwd: dir, env, ask });
    if (code === 130) return { code: 130, text: "Stopped." };
    if (code === 2) return { code: 2, text: `The first attack could not start (see above). Fix it, then run snare attack.\n${text}` };
    // Only a real verdict (exit 0, 1 or 3, with the report written by this run) counts as a first attack that ran.
    if (![0, 1, 3].includes(code) || !reportSince(dir, began)) {
      return { code: 2, text: `The first attack did not finish (exit code ${code}, and no verdict was saved; see above). Fix it, then run snare attack.\n${text}` };
    }
    // D1: setup succeeded and a verdict was printed. snare attack keeps its own exit codes (0 clear, 1 hold, 3 incomplete).
    return failed.length > 0 ? { code: 2, text: `Not installed: ${failed.join(", ")}. Nothing unverified was kept. Run snare doctor for the by-hand way.\n${text}` } : { code: 0, text };
  }
  return failed.length > 0 ? { code: 2, text: `Not installed: ${failed.join(", ")}. Nothing unverified was kept. Run snare doctor for the by-hand way.\n${text}` } : { code: 0, text };
}


export const AGENT_PROMPT = `Set up Snare attacks in this project. Docs: docs/self-host.md in your copy of Snare.

1. Run \`snare init --yes\`. It adds attacks/ with one starter attack file (true of any app with accounts) and a README of examples, snare.config.json, snare.scope.toml, snare.policy.toml and .snare/.gitignore, and installs nothing yet. If it finds my app running on this machine, it also runs a first signed-out attack and prints the screen (add \`--no-run\` to skip that; if it finds several apps it runs none, so pass \`--url <address>\`).
2. Write attack files in attacks/ for this app, one sentence each, naming data that each account keeps to itself, like its invoices or orders. The examples in attacks/README.md are not checks: copy only what this app really has.
3. Ask me which model to use for agent steps: a ChatGPT, GitHub Copilot, OpenCode Console, or SuperGrok subscription, my own Claude Code or Codex sign-in, an API key, a local model, or none (a crawl that needs no model or key and finds less: it signs in by filling the form and checks the pages it reaches by links). Configure it with \`snare init --yes --model <chatgpt|copilot|opencode-console|grok|claude-code|codex|anthropic|openrouter|local|none>\` (a local model also needs \`--endpoint <url> --model-id <id>\`). If it needs a sign-in, give me the \`snare login <provider>\` command (for Claude Code or Codex, the tool's own login: \`claude auth login\` or \`codex login\`) and wait until I confirm. For an API key, ask me to set it in my shell or in .snare/local.env myself.
4. Only if I want cross-account checks (one account reading another's data): ask me to run \`snare init --accounts\` in my own terminal. Never ask for the passwords in chat, and never put them in a command.
5. Run \`snare init --yes --install\` to install the browser engine and the model's package in Snare's own folder, after I agree.
6. Start the app and run \`snare attack --url <its address>\`; show me the screen.`;
