// snare attack: runs attacks/*.md against your running app from this machine, through Snare's engine in scanner/ (run with uv).
// This file only finds the engine and starts it; every rule about what may be attacked lives in the engine.
import { spawn as nodeSpawn } from "node:child_process";
import { existsSync, readdirSync } from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { browserStatus, engineInstalled, harnessDir, installSteps, missingPackages, NODE_RANGE, nodeSupported, readProviders, runSteps } from "./harness.mjs";
import { readEnvValues } from "./envfile.mjs";
import { makeAsker } from "./ask.mjs";
import { bundled, engineEnv, harnessSource, withTools } from "./home.mjs";

const HERE = path.dirname(fileURLToPath(import.meta.url));

export const ATTACK_USAGE = `Usage: snare attack --url <address of your running app> [--dir <folder>] [--lanes <names>] [--changed-since <ref>] [--tags <list>] [--verbose] [--approve] [--format pr-comment] [--limit <1-5>] [--dry-run] [--allow-remote] [--click] [--no-attacker]
       snare rerun <finding id> [--url <address>] [--dir <folder>] [--allow-remote]

Runs every attack in attacks/ against your app from this machine. With no test accounts it runs Snare's signed-out checks, which open your app in the browser engine when it is installed (snare init --yes --install) and otherwise say what was not explored (the surface lane, plus secrets and deps in a project folder, plus web when Nuclei is installed) and says that cross-account checks did not run; the verdict is then INCOMPLETE, or HOLD on a high finding, never CLEAR.
With test accounts (snare init --accounts) it also attacks as those accounts, with the model you chose. snare init sets them up in .snare/local.env. You can also set SNARE_A_USERNAME, SNARE_A_PASSWORD, SNARE_B_USERNAME,
SNARE_B_PASSWORD and SNARE_MODEL_PROVIDER (or ANTHROPIC_API_KEY or OPENROUTER_API_KEY) in your shell.
Optional: SNARE_SIGN_IN_URL (default /login), SNARE_HEADER ("Name: value"), and SNARE_MEMBER_* and SNARE_ADMIN_* for a member and an admin of A's workspace.
Only localhost is attacked. A remote address is refused even with --allow-remote: against a staging copy only snare request, snare matrix and locks run (see snare staging --help).
With no --url, SNARE_APP_URL (in your shell or in .snare/local.env, which snare init --url writes) is used and printed; --allow-remote is never read from a file.
--dry-run shows what would run and sends nothing.
Once you turn the AI attacker on (snare attacker setup), a run without --lanes against an app on this machine includes it: it costs money at your model
provider up to your cap and sends it your app's pages and answers. --no-attacker skips one run. If it is on and cannot run, the other checks still run,
the screen says why with the command to fix it, and the run is not CLEAR. Only .snare/local.env or your shell can turn it on or set its cap.
--approve shows each request an AI attacker causes Snare to send and waits for your answer (y send, n skip, e edit the path, a send the rest, q stop); it needs a terminal, does not cover the AI attacker lane's own requests or a model agent's own browser steps, and a skipped request reads NOT CHECKED.
The default screen is compact: one block per attack file, crawl and lane, a summary (attacks, attackers, model calls, duration), then the verdict. --verbose prints the full report here instead; summary.md always holds it.
--format pr-comment prints a pull request comment on stdout instead of the screen (the screen goes to stderr): the verdict, at most three proven findings (what Snare sent, what came back masked, how an attacker uses it, the fix) and a count of the rest; --limit sets how many (1 to 5). Its first line is a marker so a workflow can update one comment.
--tags billing runs only the attack files whose front matter lists that tag (the crawl and the lanes still run).
With no model (snare init, model none) Snare crawls instead: it signs in by filling your sign-in form, follows links on the same address,
and checks what it saw as account B and signed out. It needs no model or key and finds less than a model. --click also presses buttons and
submits GET forms that already hold a value, never a POST form. It may trigger actions in your app, so use it only against test accounts.
--lanes picks what runs, as a comma list: surface is Snare's own signed-out checks (the default with no test accounts); access, crawl and works are Snare's own replays (the default with test accounts); abuse is Snare's own sign-in and
flood checks (no model, no browser, account A only); secrets (gitleaks), deps (OSV-Scanner), config (Trivy), web (Nuclei), ai_feature
(garak, prompt injection on the chat route under [ai_feature] in snare.scope.toml), zap (ZAP baseline, needs Docker), spider (katana: more start paths for the crawl, with the crawl lane and no model), api (Schemathesis on the OpenAPI file under [api] in snare.scope.toml, as accounts A and B) and pentest (Snare's pentesting engine,
an AI attacker: needs Docker and an API key model) run scanners that are on your PATH or that snare init --tools fetched into Snare's own folder. snare.scope.toml can set the default.
--changed-since <ref> reads which files changed since a branch, tag or commit (this branch's changes, uncommitted edits and new files;
git on this machine, never a fetch). Changed routes of a file-based router (Next.js, SvelteKit, Nuxt, Astro) become the crawl's first
start paths, and the pentest lane is told what changed. Nothing else is narrowed: every attack file and every other lane still checks the
whole app, so the verdict is for the whole run.
When a change deletes a file in exploits/, snare attack names it (since --changed-since; with none, since the merge base with origin/HEAD, else only uncommitted deletions). It does not change the verdict. A shallow checkout has no history to compare with, so there a committed deletion is not seen: in CI check out the full history and pass --changed-since. A repository with saved exploits and no attack file needs no browser engine.
--url is optional only when every lane you choose just reads your folder (secrets, deps, config).
Snare prints one verdict of two lines: Attackers blocked, and The fix did not break your app. A line that did not run reads NOT CHECKED.
Older snare.policy.toml files that name load or experience budgets still work: those settings are ignored.
Exit codes: 0 clear (every required line passed), 1 hold (a required line failed), 2 could not start, 3 incomplete (not everything was checked).`;

export const RERUN_USAGE = `Usage: snare rerun <finding id> [--url <address>] [--dir <folder>] [--allow-remote]

Checks one finding from the last snare attack again: only its lane, and for an attack file only that file. Ids look like f-1a2b3c4 and are
printed under each finding. Exit codes: 0 no longer reproduces, 1 still reproduces, 2 could not start, 3 could not be checked.`;

export const EXPLOIT_USAGE = `Usage: snare exploit save <finding id> [--name <name>] [--url <address>] [--dir <folder>] [--allow-remote]
       snare exploit run [name] --url <address of your running app> [--dir <folder>] [--allow-remote]
       snare exploit list [--dir <folder>]

An attack that worked is kept as a file, exploits/<name>.json, that you commit with your code. It is replayed with Snare's own requests: no model, no browser and no outside program.
save takes an id printed under a finding of the last run, replays it live, and writes the file only if it works right now. The file holds who sends each request (account A, account B or signed out), the paths and the record id. It holds no password, user name, cookie, header value, address of your app or value from an answer, and Snare refuses to write one that would. It never overwrites a file (use --name) and never commits.
run replays every file in exploits/, or the one you name. snare attack and snare check also replay them on every run. In CI, snare attack --lanes exploits gives the same replay with the reports and, with --format pr-comment, each file's answer. Test accounts come from your shell or .snare/local.env (SNARE_A_USERNAME, SNARE_A_PASSWORD, SNARE_B_USERNAME, SNARE_B_PASSWORD, and SNARE_SIGN_IN_URL if the form is not at /login), never from the file. SNARE_EXPLOIT_VAR_<NAME> sets a record id that differs in your environment. With no --url, run uses SNARE_APP_URL.
Each file reads WORKS (the attack still works), blocked again (the attack was refused and the owner could still get in, checked before and after) or NOT CHECKED (anything else: a failed sign-in, the owner refused, the app down). NOT CHECKED is never a fix.
Treat a file in a pull request like code: only GET requests are sent (a chat exploit also posts one of Snare's fixed prompts to the route under [ai_feature]), only to --url, and redirects are not followed.
Only localhost is replayed; a remote address is refused even with --allow-remote (see snare staging --help). A remote address would also need consent = "<host>" under [exploits] in snare.scope.toml.
Exit codes: 0 every exploit blocked (or the file was written), 1 an exploit works, 2 could not start, 3 not checked (or the finding did not reproduce now).`;

export const MATRIX_USAGE = `Usage: snare matrix [--url <address of your running app>] [--dir <folder>] [--json]

Early. Reads every route from your source (Express with routers and mounted prefixes, Next.js app and pages routes, FastAPI, Flask, OpenAPI files, and Noir's JSON when a noir program is already on your PATH), then sends each one as signed out, account A, account B and the member and admin accounts that are set, through Snare's own request tool (this machine only, no redirect followed, at most 300 reads and 25 writes, every request logged). No model decides anything.
Path parameters use only record ids Snare has seen in answers. Writes are tried only when you turned them on in .snare/local.env (SNARE_REQUEST_WRITES=yes, for a test copy of your app); otherwise a write route reads "not checked: writes off". A lower role that succeeds is a suspect, and PROVEN only by Snare's fixed rules (the owner's data came back to the wrong role, or a marked write took effect).
Routes meant to be open: add a line [matrix] with public = ["/api/health", "POST /api/contact"] to snare.scope.toml. Patterns added in the current change are reported as public_changed, and a proven write on a route the base branch did not list as public still counts. With no list yet, Snare asks you to confirm which signed-out writes are public.
It writes .snare/matrix.json and, when .snare/report/report.json exists, adds the matrix key to it. snare attack and snare check run it as the matrix lane when test accounts are set and routes are found.
Exit codes: 0 nothing proven, 1 proven, 2 refused (nothing sent), 3 nothing could be checked or suspects remain.`;

export const RACE_USAGE = `Usage: snare race [name] [--url <address of your running app>] [--dir <folder>] [--list] [--json]

Early. Checks a rule YOU state, like "a coupon redeems once", "an invite link works once" or "stock never goes below zero". The rule is a small file, .snare/rules/<name>.toml, that you (or your coding agent) write and you commit:
  name = "coupon-once"
  as = "A"                       # signed_out, A, B, member or admin: your test accounts (.snare/local.env) or a saved sign-in
  concurrency = 10               # identical requests sent at the same instant, at most 20
  request = { method = "POST", path = "/api/coupons/redeem", json = { code = "SAVE10" } }
  expect = { max_success = 1 }   # at most this many may succeed (2xx)
  read_back = { method = "GET", path = "/api/me/credits", json_path = "$.credits", max_increase = 10 }   # optional
Snare's own code fires the burst through its request tool (this machine only, no redirect followed, every request logged), reads the state back and decides by your rule, with no model. A rule file holds no password, cookie or header: an unknown key is refused.
PROVEN only when more requests succeeded than max_success allows and, when you gave read_back, the value read back rose by more than max_increase. A rate limit (429), a server error, a timeout, a session the app did not accept, or no request that succeeded at all reads NOT CHECKED, never "blocked". "held" means the rule did not break in this one burst; it is not a pass for the feature.
A burst is a write to your app, so it runs only when you set SNARE_REQUEST_WRITES=yes in your own untracked .snare/local.env (a test copy of your app), and its requests count against the write cap (SNARE_WRITE_CAP, default 5, at most 25: a burst of 10 needs a cap of at least 10). Only one rule runs at a time. Snare deletes nothing: reset your test data.
A proven break is kept in .snare/race-proofs/<name>.json, and snare lock turns it into security-tests/<name>.e2e.ts, which passes only when a burst breaks none of the rule and at least one request still succeeds. snare attack and snare check run the rules as the race lane when rule files exist and writes are on; report.json gains a races key.
--list shows the rules and sends nothing. Exit codes: 0 every rule held, 1 a rule is broken (proven), 2 refused (nothing sent), 3 something could not be checked.`;

export const SUSPECTS_USAGE = `Usage: snare suspects import <file.sarif> [--dir <folder>]

Early. Reads one SARIF 2.1.0 report from Semgrep, CodeQL, Opengrep or any tool that writes SARIF, and records each result as a suspect in .snare/suspects.json: "reported by <tool>, not proven", with the file, line, rule id and message (masked, cut short). Nothing in the file is run or fetched.
The file must be inside the repository and a plain file (no link), at most 5 MB and 2000 results; a path in it that points outside the repository is dropped. A file that is not SARIF 2.1.0 is refused with the reason and nothing is written. The same result imported twice is recorded once, and at most 100 suspects are kept.
To read a folder of reports on every snare check and snare attack, set SNARE_SARIF_DIR=<folder inside the repository> in your shell or .snare/local.env. A report there that cannot be read makes the run INCOMPLETE.
Every open suspect keeps a run from CLEAR until Snare proves it (snare request prove) or you resolve it with a reason (snare_suspect). A scanner that reports something is not proof, and one that reports nothing is not proof of safety.
Exit codes: 0 imported, 2 refused.`;

export const STAGING_USAGE = `Usage: snare staging allow <https://host> [--days 1-30] [--dir <folder>]
       snare staging status [--dir <folder>]
       snare staging revoke [--dir <folder>]

Staging mode (early): lets Snare's request tool, route matrix, write proof and locks send to ONE remote test copy of your own app. Never point Snare at production.
allow needs your own terminal: you type the sentence "I own or am authorised to test <host>, and it is not a production system" yourself. It saves the consent outside the repository, at ~/.config/snare/staging/<hash of the repository path>.toml (mode 0600), with the host, your name, the date and an end date at most 30 days away. A file inside the repository grants nothing, and Snare's MCP tools never reach a remote address. The terminal check catches mistakes; it does not stop a program running as you with a shell, so do not give a coding agent a shell where you use staging mode.
Only an https host name that has a label like staging, dev, qa, test, preview, sandbox or uat (not example.com) is accepted, and it must resolve only to public addresses. Redirects are not followed. Locks are not pinned yet: they use ordinary name lookup and their browser sign-in follows redirects.
Remote limits: 100 reads and 10 writes at most. A remote write needs writes = true in the consent file (you edit it) AND SNARE_REQUEST_WRITES=yes. Every remote request is logged in .snare/staging-log.jsonl (time, method, path without its query, status; never a body or a secret).
To use it, name the host: snare request send --url https://<host> --allow-remote ..., snare matrix --url https://<host> --allow-remote.`;

export const REQUEST_USAGE = `Usage: snare request send --as <signed_out|A|B|member|admin> [--method GET] --path </route> [--json '<body>'] [--url <address>] [--dir <folder>]
       snare request prove --candidate '<json>' [--suspect <id>] [--save <name>] [--url <address>] [--dir <folder>]
       snare request replay <name> [--url <address>] [--dir <folder>]

Early. Snare sends ONE request to your own app as a role you name, and prints the status, a few headers and a masked, size-limited body. It signs in with the test accounts from .snare/local.env itself: no cookie, token or password is ever printed. Only your own machine (127.0.0.1, ::1 or localhost, checked after name lookup), only your app's address, no redirect is followed, and every request is logged in .snare/request-log.jsonl. There is a cap on requests per session.
GET, HEAD and OPTIONS are free. POST, PUT, PATCH and DELETE are refused unless YOU add SNARE_REQUEST_WRITES=yes to .snare/local.env (an untracked file; a tracked file is ignored) or set it in your shell, for a test copy of your app. A write body must hold {marker}, which Snare replaces with its own value, and SNARE_WRITE_CAP limits writes. Snare never deletes a record it did not write.
prove decides with no model. A read uses the ownership rules of saved exploits (a record is called account A's only when A's own list page shows it). A write is proven only when the marked record appears for an authorised role and was not there before; a refused write is called not proven only when the same write by the authorised role did show up. Anything else is NOT CHECKED. --save keeps a proven write as .snare/proofs/<name>.json, and replay runs it again.
Remote staging copy (early): add --allow-remote and --url https://<host> only after you ran snare staging allow in your own terminal for that exact host (see snare staging --help). The flag alone allows nothing.
Exit codes: send 0 answered, 3 no answer, 2 refused (nothing sent); prove and replay 1 proven, 0 not proven, 3 not checked.`;

export const FIX_USAGE = `Usage: snare fix-brief [--json] [--finding <id>] [--dir <folder>]
       snare fix-guard --base <ref> [--snapshot-file <path>] [--dir <folder>]
       snare fix-guard --snapshot --snapshot-file <path> [--dir <folder>]
       snare fix-check --branch <branch> [--locks-code <n>] [--no-locks]

Early. For CI: Snare never writes a fix and calls no model. Your own coding agent, with your own key, writes it; Snare checks it.
fix-brief reads .snare/report/report.json and writes .snare/fix-brief.md: for each PROVEN finding only (never a suspect), the route, the role that got in, the role that should have, a short masked piece of evidence, the lock in security-tests/ that reproduces it and the rule "change the code so the lock passes and the owner can still use the feature; do not edit security-tests/ or weaken the lock". No cookie, token, password or response body is written, and the file has a size limit. Exit 0 written, 1 nothing proven to fix, 2 no readable report.
fix-guard compares your working tree and commits with <ref> and refuses (exit 1) when security-tests/, snare.scope.toml, .snare/, exploits/, anything in .github/, package.json, a lockfile, .npmrc/.yarnrc, tsconfig/jsconfig, an e2e/playwright/vitest/jest config, .gitattributes, .gitmodules, a submodule, a symlink or a nested git repository changed, or a git hook appeared. With --snapshot-file it also refuses a changed .git/config (record it right after checkout with --snapshot). It does not read the content of the app files the fix changed. Exit 2 when git could not tell: never a pass.
fix-check prints the line a pull request from branch snare-fix/<finding> gets: the lock "now PASSES (attack blocked, owner still works)" or "still FAILS". Any other branch prints nothing.
The workflow is examples/github-actions/snare-fix.yml. It does nothing unless the repository variable SNARE_FIX_AGENT is claude or codex.`;

export const LOCK_USAGE = `Usage: snare lock [name ...] [--list] [--json] [--dir <folder>]

Early. Turns every proven flaw into an ordinary e2e test file you commit: security-tests/<name>.e2e.ts, one per saved exploit (exploits/*.json) and per proven write (.snare/proofs/*.json), plus security-tests/support/snare-lock.ts and an e2e config. Run them with no model, for $0, on every change: npx e2e run --config security-tests/e2e.config.ts
Each lock passes only when the attack is BLOCKED and the control still WORKS (account A still reads its record; the authorised role's write still shows up), so a broken or locked-down app never passes. A check that cannot run fails with a plain message.
A file holds no password, cookie or fixed record id. The accounts come from your shell or your own untracked .snare/local.env (SNARE_A_USERNAME, SNARE_A_PASSWORD, ...), or from a session file in .snare/sessions/<role>.json. Requests go to your own machine only: a remote address needs SNARE_LOCK_ALLOW_REMOTE=yes in YOUR shell. A write lock needs SNARE_REQUEST_WRITES=yes from you and adds two marked records to your test copy per run. The config sets E2E_TELEMETRY_DISABLED=1 and DO_NOT_TRACK=1, so no run sends e2e's usage data.
A file Snare wrote carries a hash of its own text. If you edit it, snare lock leaves it alone and says so. --list shows each proof and the state of its lock and writes nothing.
Exit codes: 0 done, 1 a lock was kept because you edited it or a proof could not be made into one, 2 refused.
`;

export const TRAPS_USAGE = `Usage: snare traps plan [--check] [--app <name>] [--origin https://<your site>] [--near <words>] [--add <kind,...>] | install [--framework <next|express|node|asgi|wsgi|python-http>] | verify [--url <address>] [--no-attack] | lock | list [--json] | alerts [--since <24h|7d>] [--json] [--trap <id>] | rotate | test-alert   [--dir <folder>]

Early. Plants traps in your own app that a real user never touches and an attacker (a person or an AI agent) finds while looking around: decoy routes, decoy documents holding honey credentials, a honey login, a rabbit hole that pages forever, and an AI checkpoint. Each one raises an alert when touched.
plan reads your routes and writes snare.traps.toml (commit it; edit or remove any trap). --check writes nothing and exits 1 when a trap clashes with a real route: run it in CI.
install copies one runtime file with no dependencies into your repository and prints the lines your coding agent adds to wire it and the breadcrumbs it places. Snare never edits your app's own files.
verify sends one request to each trap on your own machine (the app running with SNARE_TRAPS_SINK=memory), checks each alert, then runs Snare's surface attack and says which traps it found.
Under Next.js, verify and lock need SNARE_TRAPS_CLIENT_IP_HEADER (with SNARE_TRAPS_TRUSTED_PROXIES or SNARE_TRAPS_PLATFORM) and read alerts from SNARE_TRAPS_EVENTS_URL; see docs/self-host.md.
lock writes security-tests/traps.e2e.ts: each trap fires, real pages never point at a trap except the planned breadcrumbs, and the limits hold.
list is the register of every trap (id, type, path, level, dates, ATT&CK technique ids). rotate changes every honey value. test-alert sends one marked test alert to each sink you set.
The runtime reads SNARE_TRAPS_SECRET (at least 32 bytes, from your own secret store; Snare never makes or prints one). verify and lock need only SNARE_TRAPS_EVENTS_TOKEN, the first 32 hex characters of HMAC-SHA256 of the text events-token keyed with that secret (it reveals no honey value); they derive it from SNARE_TRAPS_SECRET only when that is set. SNARE_TRAPS=off turns every trap off.
Exit codes: 0 done, 1 a trap failed or clashes, 2 refused.`;

export const SIGNIN_USAGE = `Usage: snare signin <A|B|member|admin> [--path </sign-in page>] [--url <address>] [--dir <folder>] [--allow-remote]
       snare signin --status [--url <address>] [--dir <folder>]
       snare signin --forget <A|B|member|admin> [--dir <folder>]

Early. For an app with single sign-on, MFA, Okta, Auth0, Clerk or magic links, where Snare cannot type a password. YOU sign in once per role, by hand, in a browser window Snare opens at your app's sign-in page (--path, default /login); you may go through your identity provider on the way. When you can see you are signed in, press Enter in this terminal. Snare then saves the cookies of your app's own address, and no other site's, to .snare/sessions/<role>.json (kept out of git by .snare/.gitignore, mode 0600, refused if .snare or the file is a link).
While you sign in, Snare adds no header, cookie or password of its own to anything the browser sends. It needs your own terminal (it refuses without one), and runs only for an app on this machine: a remote address is refused even with --allow-remote (see snare staging --help).
Later runs (snare request, the crawl, attack files, replays) use the saved session instead of a password, only on your app's own address, with every value hidden in any output. It is never given to a model. When the app sends Snare to its sign-in page or answers 401, the result is NOT CHECKED with "run snare signin <role> again", never a pass. A saved session wins over a password only when none is set, or when you add SNARE_PREFER_SESSION=yes to .snare/local.env.
--status lists which roles have a session, how old it is and whether it still works, without printing a value. --forget deletes one.`;

export const CROWD_USAGE = `a swarm of attackers against your running app

Usage: snare crowd [--url <address of your running app>] [--users <2-20>] [--minutes <1-5>] [--seed <hex>] [--dry-run] [--dir <folder>] [--allow-remote]

Background traffic walks account A's pages while one hidden attacker, chosen by a seed, tries to read what it should not.
It reports whether the attack worked, whether the regular users finished, and whether the app held while it was attacked (its own line, "The app held while attacked").
The hostile user's slot number is timing only until a pool of test accounts exists.
--dry-run prints the plan and sends nothing; the same --seed always gives the same plan. A real run needs k6, a separate program you
install yourself (on a Mac: brew install k6), and account A's pages saved by one snare attack crawl with no model.
Only localhost is used; a remote address is refused even with --allow-remote (see snare staging --help).
Exit codes: 0 clear, 1 hold, 2 could not start, 3 incomplete.`;

export const CHECK_USAGE = `Usage: snare check ["<what you want checked>"] [--url <address of your running app>] [--since <ref>] [--plan] [--yes] [--plan-id <id>]
                    [--max-model-calls <n>] [--budget <10m>] [--swarm] [--deep] [--no-attacker] [--approve] [--format pr-comment] [--limit <1-5>] [--verbose] [--dir <folder>] [--allow-remote]

Say what you want checked in plain words, like "check my login flow on all fronts" or "try to read another customer's orders". Snare reads your words and the
files changed in this folder (since the merge base with origin/HEAD, else only uncommitted files), prints a plan (what is on, what is off and why, the most model
calls it could use, the time), and runs only those lanes. snare attack is unchanged and still runs everything in attacks/.
--plan prints the plan and stops: it sends nothing and calls no model. Every plan has an id; --plan-id <id> runs only if the plan is still that one.
Snare asks before a plan that could use model calls (not on a terminal: pass --yes, or the id with --plan-id). --max-model-calls caps them (default 40 with a model, 0 with none; 0 runs only
lanes that use no model). --budget caps the time (default 15m); a lane that would not fit is left off, with the reason.
--swarm runs snare crowd after the attacks (needs the load tool snare crowd names and a saved crawl of account A). --deep asks for the AI attacker lane in this run (Docker and your own API-key model).
Once you turn the AI attacker on (snare attacker setup), every check of an app on this machine includes it. The plan shows it, its spend cap and what it
sends before anything runs. --no-attacker or --max-model-calls 0 leaves it out of one run. If it is on and cannot run, the plan and the screen say why
with the command to fix it, and the run is not CLEAR.
--approve shows each request an AI attacker causes Snare to send (the target, the payload and why) and you answer y to send, n to skip, e to edit the path on the same address, a to send the rest, q to stop (the run is then INCOMPLETE, never CLEAR). It needs a terminal, and a skipped request reads NOT CHECKED, skipped by you. It does not cover the AI attacker lane's own requests inside its container or a model agent's own browser steps. --format pr-comment prints a pull request comment on stdout (--limit sets how many findings it shows) and the plan and screen on stderr.
snare.scope.toml can ask for the HTML page after every check: a line [report] with html = true (snare report writes it on demand).
Only localhost is attacked. A remote address is refused even with --allow-remote: against a staging copy only snare request, snare matrix and locks run (see snare staging --help). Test accounts and the model are set by snare init, as for snare attack.
A plan with no attack lane never reads CLEAR. Exit codes: 0 clear, 1 hold, 2 could not start, 3 incomplete.`;

export const RECHECK_USAGE = `Usage: snare recheck [--url <address of your running app>] [--yes] [--max-model-calls <n>] [--dir <folder>] [--allow-remote]

It never starts the AI attacker. After you fix a finding, checks every open finding from the last snare check or snare attack again, one line each ("f-3c9e1a2 no longer reproduces",
"still reproduces" or "could not be checked"), then prints the verdict and whether the fix broke your app's regular use. Each round is saved to .snare/runs/history.jsonl,
so snare report can show the fix-and-recheck timeline. Snare says "Converged after N rounds" when nothing from round one still reproduces and nothing new appeared.
It stops and says so when the same finding survives 3 fixes. --yes runs without asking when the recheck could use model calls; --max-model-calls caps them (0 uses none).
Only localhost is attacked. A remote address is refused even with --allow-remote: against a staging copy only snare request, snare matrix and locks run (see snare staging --help).
Exit codes: 0 clear (converged), 1 hold (a finding still reproduces), 2 could not start, 3 incomplete.`;

/** Printed instead of a usage error when the engine in use is older than this command. */
export const NEWER_SNARE = "snare recheck needs a newer Snare: the engine here does not have it. Update Snare (reinstall the package, or pull this repository) and run snare recheck again. Nothing was sent.";

export const REPORT_USAGE = `Usage: snare report [--open] [--dir <folder>]

Writes the last run as one static page you can show your team, .snare/report/index.html: a plain verdict, the proven issues with masked evidence, the suspects and who reported them, the fix-and-recheck timeline, the locks in security-tests/ (count and names), the route matrix when the run has one (rows where a lower role was allowed are marked, and any change to the public-by-design list is shown first), what was not checked and the run details. The plan and each attacker's steps come last, for engineers. The page has no script and no network use; print it or save it as a PDF from your browser.
It reads .snare/report/report.json from the last snare check or snare attack and sends nothing. --open opens the page in your browser.
Exit codes: 0 written, 2 no report to build from, or Snare refused because the page would have held a secret.`;

export const REPLAY_LANES = ["access", "crawl", "works"];

const NO_UV = "Snare needs uv to run its engine. Install it from https://docs.astral.sh/uv/ and run the command again.";

/** The engine folder: SNARE_SCANNER_DIR; else engine/scanner in an installed package; else scanner/ in this copy of the repository. */
export function scannerDir(env, here = HERE) {
  if (env.SNARE_SCANNER_DIR) return path.resolve(env.SNARE_SCANNER_DIR);
  return bundled(here) ? path.join(here, "engine", "scanner") : path.resolve(here, "..", "..", "scanner");
}

// -P keeps the current folder (your repository) off the module path, so a file there like argparse.py can never run inside Snare.
export function engineArgv(command, args, scanner) {
  return ["run", "--frozen", "--quiet", "--project", scanner, "python", "-P", "-m", "snare_scanner.local", command, ...args];
}

export function attackArgv(args, scanner) {
  return engineArgv("attack", args, scanner);
}

/** --help or -h anywhere, unless it is the value of --url or --dir. */
export function asksForHelp(args) {
  for (let i = 0; i < args.length; i++) {
    if (["--url", "--dir", "--lanes", "--users", "--minutes", "--seed", "--changed-since", "--since", "--plan-id", "--max-model-calls", "--budget", "--format", "--limit", "--name", "--path", "--forget"].includes(args[i])) i++;
    else if (args[i] === "--help" || args[i] === "-h") return true;
  }
  return false;
}

function valueOf(args, flag) {
  const joined = args.find((a) => a.startsWith(`${flag}=`));
  if (joined !== undefined) return joined.slice(flag.length + 1);
  const i = args.indexOf(flag);
  return i >= 0 ? args[i + 1] : undefined;
}

/** True when test account A or B is named in the shell or in .snare/local.env. With neither, snare attack runs only the signed-out lanes.
 *  They use the browser engine when it is there and say so when it is not, so nothing is installed or asked here. */
export function hasAccounts(env, repo) {
  const saved = readEnvValues(repo);
  const bySignin = ["A", "B"].some((r) => existsSync(path.join(repo, ".snare", "sessions", `${r}.json`))); // snare signin: a session, no password
  return Boolean(env.SNARE_A_USERNAME || env.SNARE_B_USERNAME || saved.SNARE_A_USERNAME || saved.SNARE_B_USERNAME || bySignin);
}

/** The same case in which the engine drops the browser replays (local.py): no --lanes, no attack file, and at least one file in exploits/.
 *  Replaying saved exploits is Snare's own HTTP requests, so a CI job that only does that installs no browser engine. */
export function onlyExploits(args, repo) {
  if (valueOf(args, "--lanes") !== undefined) return false; // the lanes named decide it, below in preflight
  const names = (folder) => {
    try {
      return readdirSync(path.join(repo, folder)).filter((n) => !n.startsWith("."));
    } catch {
      return [];
    }
  };
  return names("exploits").some((n) => n.toLowerCase().endsWith(".json"))
    && !names("attacks").some((n) => n !== "README.md" && n.toLowerCase().endsWith(".md"));
}

/** Before the engine starts: Node, the browser engine, the model's package and Chromium. Installs only with a yes, on a terminal. */
export async function preflight(args, { cwd, env, here = HERE, isTTY, ask, spawn = nodeSpawn, spawnSync, out = console.error, state, extra,
                                          nodeVersion = process.versions.node, needsBrowser = true }) {
  if (args.includes("--dry-run")) return 0; // a dry run installs nothing; the engine lists what is missing
  const lanes = valueOf(args, "--lanes");
  if (lanes !== undefined && !lanes.split(",").map((x) => x.trim()).some((x) => REPLAY_LANES.includes(x))) return 0; // scanners only: no browser
  if (!needsBrowser) return 0; // no test accounts: only signed-out lanes run, and they need no browser engine
  if (!nodeSupported(nodeVersion)) {
    out(`Snare needs Node.js ${NODE_RANGE}. This is ${nodeVersion}.`);
    return 2;
  }
  const harness = harnessDir(env, here);
  let s = state;
  if (!s) {
    const repo = path.resolve(cwd, valueOf(args, "--dir") ?? ".");
    const name = env.SNARE_MODEL_PROVIDER || readEnvValues(repo).SNARE_MODEL_PROVIDER;
    let provider;
    try {
      provider = readProviders(scannerDir(env, here)).providers[name];
    } catch {
      provider = undefined; // the engine reports a missing scanner folder itself
    }
    const browser = browserStatus(harness, spawnSync);
    s = { engine: engineInstalled(harness), packages: missingPackages(harness, provider), browser: browser.ok, browserDetail: browser };
  }
  const steps = installSteps({ harness, source: harnessSource(here), engine: !s.engine, packages: s.packages, browser: !s.browser });
  // extra: { changes: [Changes lines], run } is the caller's pinned tool downloads. They share the one Changes list and the one question.
  const downloads = extra?.changes ?? [];
  if (steps.length === 0 && downloads.length === 0) return 0;
  const list = [...downloads, ...steps.map((x) => x.what)].join(downloads.length > 0 ? "; " : ", ");
  if (!isTTY || !ask) {
    const d = s.browserDetail;
    const why = !s.browser && d?.reason && s.engine ? ` ${d.reason}` : "";
    const exact = !s.browser && d?.install && s.engine ? ` (or by hand: ${d.install})` : "";
    out(`Snare needs ${list} before it can attack.${why} Run: snare init --yes --install${exact}`);
    return 2;
  }
  if (downloads.length > 0) {
    out(["Changes (first run only, in Snare's own folders, never in your repository):", ...downloads.map((c) => `  - ${c}`),
      ...steps.map((x) => `  - Install ${x.what} with npm in ${harness}`)].join("\n"));
  }
  const question = downloads.length > 0 ? "Apply these changes?"
    : `Snare needs ${list}, installed with npm in ${harness} (not in your repository). Install now?`;
  if (!(await ask.confirm(question, true))) {
    out("Nothing was installed. Run snare init --yes --install when you are ready.");
    return 2;
  }
  if (downloads.length > 0 && (await extra.run()) !== 0) return 2;
  if ((await runSteps(steps, { spawn, out })) !== 0) return 2;
  if (!state && steps.some((x) => x.what.includes("Chromium"))) {
    const after = browserStatus(harness, spawnSync); // the same check, after the install: never say ready on a hope
    if (!after.ok) {
      out(`${after.reason} Install it by hand: ${after.install}`);
      return 2;
    }
  }
  return 0;
}

/** Starts the engine with the terminal attached and resolves with its exit code. Secrets travel only in the environment. */
/** No --url given: use SNARE_APP_URL from your shell, else from .snare/local.env (saved by snare init --url), and say which. Only the address is
 *  taken from there; --allow-remote is never read from a file, so a remote address still needs it on the command line. */
/** True only for an http(s) address on this machine: localhost, *.localhost, 127.x.x.x or ::1. Anything else, or anything unparseable, is not. */
export function isLoopbackUrl(value) {
  try {
    const u = new URL(value);
    if (u.protocol !== "http:" && u.protocol !== "https:") return false;
    const h = u.hostname.toLowerCase().replace(/^\[|\]$/g, "");
    return h === "localhost" || h.endsWith(".localhost") || h === "::1" || /^127(\.\d{1,3}){3}$/.test(h);
  } catch {
    return false;
  }
}

function withSavedUrl(args, { cwd, env, log }) {
  if (valueOf(args, "--url") !== undefined) return args;
  const fromShell = env.SNARE_APP_URL;
  const saved = fromShell || readEnvValues(path.resolve(cwd, valueOf(args, "--dir") ?? ".")).SNARE_APP_URL;
  if (!saved) return args;
  if (!isLoopbackUrl(saved)) { // a remote address must be typed by the person on this run, never taken from a saved default
    log("A saved SNARE_APP_URL is a remote address, so Snare did not use it. Pass --url <address> on this command if you mean it.");
    return args;
  }
  log(`Using ${saved} from ${fromShell ? "your environment" : ".snare/local.env"}`);
  return [...args, "--url", saved];
}

export async function runAttack(args, { cwd, env, spawn = nodeSpawn, log = console.error, out = console.log, here = HERE, command = "attack", collect, errWrite = (t) => process.stderr.write(t), ...options }) {
  if (asksForHelp(args)) {
    out(command === "suspects" ? SUSPECTS_USAGE : command === "lock" ? LOCK_USAGE : command === "traps" ? TRAPS_USAGE : command.startsWith("fix-") ? FIX_USAGE : command === "exploit" ? EXPLOIT_USAGE : command === "request" ? REQUEST_USAGE : command === "staging" ? STAGING_USAGE : command === "signin" ? SIGNIN_USAGE : command === "matrix" ? MATRIX_USAGE : command === "race" ? RACE_USAGE : command === "rerun" ? RERUN_USAGE : command === "crowd" ? CROWD_USAGE : command === "check" ? CHECK_USAGE : command === "report" ? REPORT_USAGE : command === "recheck" ? RECHECK_USAGE : ATTACK_USAGE);
    return 0;
  }
  const scanner = scannerDir(env, here);
  if (!existsSync(path.join(scanner, "pyproject.toml"))) {
    log(`Snare's engine was not found at ${scanner}. Reinstall the package, or set SNARE_SCANNER_DIR to the scanner folder of a copy of the Snare repository.`);
    return 2;
  }
  if (command !== "attacker-status" && command !== "lock" && command !== "staging" && command !== "traps" && !command.startsWith("fix-") && command !== "suspects" && (command !== "exploit" || args[0] === "run")) args = withSavedUrl(args, { cwd, env, log }); // save keeps the last run's address; list has none
  if (!options.skipPreflight && command === "attack") {
    const own = !options.ask;
    const ask = options.ask ?? (process.stdin.isTTY ? makeAsker() : null);
    try {
      const repo = path.resolve(cwd, valueOf(args, "--dir") ?? ".");
      const needsBrowser = hasAccounts(env, repo) && !onlyExploits(args, repo);
      const ready = await preflight(args, { cwd, env, here, isTTY: Boolean(process.stdin.isTTY), ask, spawn, out: log, needsBrowser });
      if (ready !== 0) return ready;
    } finally {
      if (own) ask?.close?.();
    }
  }
  return new Promise((resolve) => {
    let done = false;
    const ignore = () => {}; // Ctrl+C reaches the engine too; it stops, says what was kept and exits 130.
    const finish = (code) => {
      if (done) return;
      done = true;
      process.off("SIGINT", ignore);
      resolve(code);
    };
    process.on("SIGINT", ignore);
    let child;
    // recheck: an engine without the command prints an argparse usage error. Hold that one back (it starts with "usage:") and swap it for one plain line.
    let held = null;
    const errChunk = (t) => {
      if (held === null && !t.startsWith("usage:")) return errWrite(t);
      held = (held ?? "") + t;
    };
    const flushHeld = (code) => {
      if (held === null) return;
      if (code === 2 && /invalid choice: 'recheck'/.test(held)) log(NEWER_SNARE);
      else errWrite(held);
      held = null;
    };
    try {
      child = spawn("uv", engineArgv(command, args, scanner), { cwd, env: withTools({ ...engineEnv(env, here, harnessDir(env, here)), UV_NO_PROGRESS: "1" }), stdio: collect ? ["inherit", "pipe", "pipe"] : command === "recheck" ? ["inherit", "inherit", "pipe"] : "inherit" });
      for (const stream of [child.stdout, child.stderr]) stream?.on("data", (d) => (collect ? collect(String(d)) : errChunk(String(d))));
    } catch (e) {
      log(e?.code === "ENOENT" ? NO_UV : `Snare could not start its engine (${e?.code ?? "unknown error"}).`);
      return finish(2);
    }
    child.on("error", (e) => {
      log(e?.code === "ENOENT" ? NO_UV : `Snare could not start its engine (${e?.code ?? "unknown error"}).`);
      finish(2);
    });
    child.on("exit", (code, signal) => {
      const end = () => { flushHeld(code); finish(code ?? (signal === "SIGINT" ? 130 : 2)); };
      // a real piped stderr may still hold its last chunk when the process has exited
      if (child.stderr?.readable === true) { child.stderr.once("close", end); setTimeout(end, 1000).unref(); } else end();
    });
  });
}
