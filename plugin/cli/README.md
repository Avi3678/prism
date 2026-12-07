# prism init, prism login and prism attack

Sets up plain-English attack files in a repository, so the attacks live next to the code they protect, and runs them against your app.

```
npm install --global ./prism/plugin/cli    # from a copy of the Prism repository; links the command, downloads nothing
cd your-repository
prism doctor
prism init
```

Try it first: `prism try` starts a small sample invoices app on 127.0.0.1 and attacks it three times with the crawl, with no account,
no key and no model: as shipped, where account B can read account A's invoice (HOLD); with the correct fix (CLEAR); and with a fix
that refuses the owner too (HOLD). It works in a temporary folder and writes nothing where you run it. Exit code 0 means the three runs
behaved as expected, so it also checks your install.

`prism doctor [--json]` checks this machine first and prints one table: Node.js, uv, Prism's Python engine and the headless Chromium shell are required; the scanners, k6, your model choice, test accounts A and B and keeping `.prism/local.env` out of git are optional. Each row is OK, MISSING or NOT NEEDED with the fix on the same line. It sends nothing over the network and installs nothing, and exits 0 when every required row is OK or 2 when one is missing.

`prism init` finds your running app (the ports your project's own files name, then the usual local ports; it asks once for the address if it finds none) and works in these steps:

1. Asks which model to use for agent steps: a ChatGPT, GitHub Copilot, OpenCode Console or SuperGrok subscription, your own Claude Code or Codex sign-in on this machine (early access), an Anthropic or OpenRouter API key, a local model, or None (no sign-in: signed-out checks now, the crawl once you add test accounts).
2. Only with `--accounts`: asks for test accounts A and B (passwords typed hidden) and the sign-in page.
3. Lists every change and asks "Apply these changes?". It writes nothing before you say yes. It adds `attacks/` with one starter file and a README of examples, `prism.config.json` and `.prism/.gitignore`, and writes `.prism/local.env` (file mode 600).
4. Offers to install the browser engine, the model's package and the headless Chromium shell in Prism's own folder, never in your repository. With no test accounts and no model, it asks to install the browser engine only when a first attack is about to run in a terminal (with `--yes`, only with `--install`).
5. For a subscription, offers to run the browser engine's own sign-in in your terminal. For Claude Code or Codex, offers to run the tool's own login (`claude auth login`, `codex login`) in your terminal and then asks the tool whether you are signed in; Prism never reads the tool's sign-in. See `docs/self-host.md` for the rules.

`prism init --yes` skips the questions (no passwords, no model unless `--model` is given). `prism init --help` lists every option.
It never overwrites a file that is already there. If `attacks` already holds attack files, no starter files are added.

With None, `prism attack` needs no model or key: it signs in by filling your sign-in form, follows links on your app's address as account A
(30 pages, 3 links deep, never leaving that address, never submitting a form), and replays what it saw as account B and signed out. It
finds less than a model: no pages behind buttons, menus or search, no single-page routes that are not links, no sign-in form it cannot
fill, and it does not read your attack sentences. A clean result means no leak was found on the pages it reached.
`prism attack --click` also presses buttons and submits GET forms that hold a value; it may trigger actions in your app, so use it only
against test accounts. See `docs/self-host.md`, "No model: the crawl".

`prism login [provider]`, `prism logout [provider]` and `prism models [provider]` run the browser engine's own sign-in commands from Prism's
engine folder. `prism agent-prompt` prints setup instructions to paste into a coding agent.

When an init run finds a POST route in your source whose path says login, signin, sign-in, session, auth or token, it adds a commented
`# PRISM_SIGN_IN_API=/that/path` line to `.prism/local.env` (listed in the Changes, written after your yes, and off until you remove the `#`).

`prism guide` lists Prism's docs pages and `prism guide <page>` prints one, with no network. They are the files in `guide/`, the same
pages the site shows at /docs; edit them there and both change.

## Attack files

One attack per file, in `attacks/<name>.md`. The name uses lower case letters, numbers and dashes.

```
# Notes start with a hash sign and are ignored.

A signed-in user cannot open another account's invoices
```

- The sentence says what must stay true. It can be 8 to 200 characters and may wrap over several lines.
- Prism works out the kind of attack from the sentence. To set it yourself, add a line `kind: access`, `kind: abuse`
  or `kind: works` (early access, a signed-in journey) under the sentence.
- A file can be at most 2,000 bytes, and Prism reads at most 50 files, directly inside `attacks` (not in subfolders).

Prism reads the folder on every push to your default branch. A new file becomes a check, an edited sentence is
recorded again on the next attack, and a deleted file removes its check. Attack files in a pull request take effect
once they reach the default branch; until then Prism only lists any mistake in them on the pull request. If a file
cannot be used, the Checks page says why, and the last good version of that check keeps running.

## prism attack

Runs the attack files against your app from your own machine, with no account and no hosted service:

```
prism attack --url http://localhost:3000 --dry-run
prism attack --url http://localhost:3000
```

It needs uv, Node.js 22.22.3 or newer on Node.js 22 (or 24.8 or newer), two test accounts and a model. `prism init` sets all of
that up; the settings it writes are described in [`docs/self-host.md`](../../docs/self-host.md). This file only finds the
engine in `scanner/` and starts it with uv; the engine decides what may be attacked. Only `localhost` is attacked unless you
add `--allow-remote`. Access attacks run; abuse files are listed as skipped. Recordings are kept in `.prism/cache/`.
See the same page for the safety rules and the exit codes.

A `kind: works` file is a journey that reaches a deep state of your app, like "A signed-in user can create an invoice and see it in their list". It needs a
model (with none chosen it shows NOT CHECKED: "needs a model: choose one with prism init"), signs in as account A, acts the sentence out
and asserts it completed. It ends in PASS or FAIL ("Regular use broken: ..." naming the failing step, exit 1). Early access: it has been tested with fakes only and never run end to end against a real model, it may create data, and it runs only on your machine. `attacks/README.md`, which `prism init` adds, has an example.
See [`docs/self-host.md`](../../docs/self-host.md), "Journeys: `kind: works`".

### Fix verification: attackers blocked, owner still gets in

Every access attack also replays account A's own reads in a fresh signed-in session and compares them with what A got when
recording. The report prints one line per attack:

```
Regular use: account A's own pages still load (2 of 2).
```

If one of A's own requests now fails, is redirected or loses its data, the row reads `BREAKS REGULAR USE` with the request and its
status before and after, and the run exits with 1: the fix blocks the attacker and your real users too. If Prism could not replay as
account A, the row is NOT CHECKED, never PASS. The closing line says "Attackers blocked, regular use intact." only when no leak was
found and the control passed. To verify a fix, run `prism attack` again after the fix and expect both sides green.
The sample app in `examples/invoices-app` has three modes: as shipped (a leak), `FIXED=1` (the correct fix) and `OVERBLOCK=1` (the bad fix).
Details are in [`docs/self-host.md`](../../docs/self-host.md), "Fix verification".

Run the tests with `node --test` in this folder.

## Lanes, the verdict and prism rerun

`prism attack --lanes access,secrets` picks what runs (default: `access,crawl,works`). Scanner lanes (`secrets`, `deps`, `config`, `web`,
`zap`) run programs that are on your PATH or that `prism init --tools` fetched; Prism fetches only pinned, checksum-checked releases, only after you agree, and never bundles them. `--url` is optional only when every lane you pick just reads your
folder. Every run prints one verdict, with a line for each check, and exits 0 (clear), 1 (hold), 2 (could not start) or 3 (incomplete). Each finding
has an id; the `secrets` and `config` lanes skip generated and vendored folders (`node_modules`, `.next`, `.vercel`, `dist`, `build`, `out`, `coverage`,
`vendor`, `target` and similar), and `exclude_paths = ["docs/fixtures"]` in `prism.scope.toml` adds your own; `prism rerun <id>` checks that one finding again. `prism init` writes `prism.scope.toml` and `prism.policy.toml` with every
option commented, including `intended_refusals` for a fix that is meant to refuse a member or admin; details are in
[`docs/self-host.md`](../../docs/self-host.md).

## prism crowd: a swarm of attackers against your running app

Early access. `prism crowd --users 20 --dry-run` prints a seeded plan; with --url and k6 installed (brew install k6) it runs background traffic with one hidden hostile user. It ran once for real with k6 2.4.0 on the sample app (a crowd of 5 for 1 minute). See docs/self-host.md, "Attacker swarm".

## prism setup: register Prism with your coding agents (early)

`prism setup` finds Claude Code, Codex and Cursor on your machine (their folder in your home folder, their program on PATH, the Cursor app on macOS; it runs none of them), then shows the exact files it will create or edit and the exact entries, and asks before writing. `--dry-run` shows the plan and writes nothing. `--yes` is accepted only with named agents: `prism setup --yes --client cursor`. `--undo` removes only what setup added.

- Files touched, all in your own home folder, never a repository: Claude Code `~/.claude.json` and `~/.claude/skills/`; Codex `~/.codex/config.toml` (or `$CODEX_HOME`) and `~/.agents/skills/`; Cursor `~/.cursor/mcp.json` and `~/.cursor/skills/`. The skills are `prism`, `prism-attack-files` and `prism-after-change`. Setup's own record and the backups are in `~/.prism/setup/`.
- The entry is the absolute path of node and of the `prism.mjs` that ran setup, then `mcp`. It holds no token, password or key. It works from an installed package and from a checkout. After you upgrade or move Prism, run `prism setup` again; `prism doctor` shows "version skew" when the entry points at another copy, or one that is gone.
- Before editing a settings file it saves a copy (mode 0600) under `~/.prism/setup/backups/`. It writes beside the file and renames over it, keeps the file's mode, and refuses if the file changed while it ran. It refuses a file that does not parse, is a link, belongs to another user or is writable by others, and refuses to run as root. An entry named `prism` that setup did not write is left alone. A skill file you changed is left alone. No network.
- `--undo` puts the saved copy back byte for byte when the file is still as setup left it; if you changed it since, it removes only Prism's entry (after saving a copy again).
- Then say to your agent: "Run Prism after my change." `prism doctor` shows, per agent, whether Prism is registered and current and the skills are there, and prints the next step.
- e2e's MCP server and BLA are separate tools. Setup does not register or run them. It prints the commands for you to run yourself, what each downloads, and a warning that e2e's code-running tool runs any JavaScript.
- Not built or not tested: Claude Desktop, Windsurf, Gemini CLI, VS Code, OpenCode and Copilot CLI; Windows; checking Codex's TOML beyond its structure (setup edits it by whole lines and refuses what it cannot read). Tested only with fake settings files in a temporary home folder, never against the real agents' settings.

## prism lock: proven flaws as test files (early)

`prism lock` turns every proof Prism holds into an ordinary e2e test file in `security-tests/`: each saved exploit in `exploits/` (a read of another account's record) and each proven write in `.prism/proofs/`. You commit the files. They run with `npx e2e run --config security-tests/e2e.config.ts`: no model, no Prism account, $0, on every change.

Each file checks two things, so a broken app never passes. The attack is blocked (account B cannot read A's record; the weaker role's marked write does not show up for the authorised role) AND the control still works (account A still reads its record; the authorised role's write still shows up). A check that cannot run fails with a plain message, never a pass. The files hold no password, cookie or fixed record id: the record is found at run time on account A's own list page, with the same ownership rule as `prism exploit run`.

- `prism lock` makes all, `prism lock <name>` one, `prism lock --list` shows each proof and the state of its lock. The MCP tool `prism_lock` does the same for your coding agent; it cannot run the tests.
- Accounts come from your shell or your own untracked `.prism/local.env` (`PRISM_A_USERNAME`, `PRISM_A_PASSWORD`, `PRISM_B_...`, `PRISM_ADMIN_...`); the test signs in with e2e's credentials handle and keeps the session in memory for the run. A session file in `.prism/sessions/<role>.json` (browser storage format, a `cookies` list) is used instead when one exists. In CI, set the same variables from your secret store.
- Requests go to your own machine only (`PRISM_APP_URL`, default `http://localhost:3000`). A remote address is refused unless you set `PRISM_LOCK_ALLOW_REMOTE=yes` in your own shell; no file can set it.
- A write lock sends two marked writes (fresh markers every run) to your test copy and deletes nothing, so it runs only when you set `PRISM_REQUEST_WRITES=yes`.
- The generated config sets `E2E_TELEMETRY_DISABLED=1` and `DO_NOT_TRACK=1`, so these runs send no e2e usage data. The config is always written to `security-tests/e2e.config.ts`, next to a `security-tests/tsconfig.json` with no `extends`, `baseUrl` or `paths`, so that no file elsewhere in the repository can stand in for e2e's own packages; Prism never edits an e2e config you keep at the root, and the locks do not use it.
- Each file Prism wrote has a hash of its own text in its first line. If you edit a file, `prism lock` leaves it alone and says so. Add `.e2e/` (e2e's output folder) to `.gitignore`.
- Not built yet: locks for the other saved classes (reflected input, SQL error, exposed file, chat leak); sign-in that is not a plain form (a script-driven form may work, other flows need a session file); a proven write whose route takes no text value to carry the marker. Your own ids must look like an id to Prism's ownership rule (numbers, UUIDs, long tokens): ids like `n1` or `o1` are reported NOT CHECKED. A write is called refused on 401, 403, 404 or a redirect to a sign-in page; any other answer is NOT CHECKED. Early: run against small test apps only.

## prism fix-brief, fix-guard, fix-check: fix pull requests from your own agent (early)

For CI, with the workflow `examples/github-actions/prism-fix.yml`. Prism writes no fix and calls no model: your own coding agent, with your own key, writes it; Prism briefs it, guards the change and checks the result. Nothing has run on GitHub yet.

- `prism fix-brief [--json] [--finding <id>]` reads `.prism/report/report.json` and writes `.prism/fix-brief.md`: for each PROVEN finding only (never a suspect), the route, the role that got in, the role that should have, masked evidence, the lock in `security-tests/` that reproduces it, and the rule to change the code so the lock passes without editing `security-tests/` or weakening the lock. No cookie, token, password or response body; at most 3 findings and 12,000 bytes. Exit 0 written, 1 nothing proven, 2 no readable report.
- `prism fix-guard --base <ref> [--snapshot-file <path>]` exits 1 and names the files when the change since `<ref>` touches `security-tests/`, `prism.scope.toml`, `.prism/`, `exploits/`, anything in `.github/`, `package.json`, a lockfile, `.npmrc`/`.yarnrc`, `tsconfig*`/`jsconfig*`, an e2e/playwright/vitest/jest config, `.gitattributes`, `.gitmodules`, a submodule, a symlink or a nested git repository, when a git hook appears, or (with `--snapshot-file`) when `.git/config` changed since `prism fix-guard --snapshot --snapshot-file <path>`; exit 2 when git cannot tell (never a pass). It does not read the content of the app files the fix changed.
- `prism fix-check --branch <branch> [--locks-code <n>]` prints the line a pull request from `prism-fix/<finding>` gets: the lock "now PASSES" or "still FAILS"; nothing for any other branch. The gate workflow calls it.
- The workflow does nothing unless the repository variable `PRISM_FIX_AGENT` is `claude` or `codex`. Details: `docs/self-host.md`, "Fix pull requests from your own agent (early)".

## After a change: the agent playbook (early)

Your own coding agent (Claude Code, Codex, Cursor) can run Prism after a pull request, an update or a finished feature, on its own plan, with no Docker. `prism init --yes --skills .claude/skills` (or `.agents/skills`) adds the skill `prism-after-change`; `prism doctor` says whether it and e2e's MCP (`npx e2e mcp`) are set up for the agents it finds, and prints the one command for each without running it. The playbook: `prism_map_change` (read-only, from git: changed files, routes, auth and database code, packages, candidate paths, and what it could not recognise), a walk of each path with e2e, an audit in which the agent records each flaw it suspects with `prism_suspect`, Prism's own replay for what it can prove, a fix, `prism recheck`, and `prism exploit save`.

A suspect is "suspected by the agent, not proven", kept in `.prism/suspects.json`. While one is unresolved the run is INCOMPLETE (exit 3), never CLEAR, and the screen, `summary.md`, `report.json` and the pull request comment list it as "suspected, not proven". Prism proves only reads today; writes stay suspected. Not built: an automatic follow-up of a suspect through `prism recheck` (TODO), proving writes on a local test copy, and hardening of shipped code. Details: `docs/self-host.md`, "After a change".

## prism matrix: every route as every role (early)

`prism matrix [--url <address>] [--json]` reads every route from your source, tries each as signed out, A, B and the member and admin accounts you set, and shows a table of allowed and denied. A lower role that succeeds is a suspect, and PROVEN only by Prism's fixed rules (no model). Writes are tried only when you turned them on in `.prism/local.env`; otherwise they read "not checked: writes off". Routes meant to be open go under `[matrix] public` in `prism.scope.toml`. `prism attack` and `prism check` run it as the `matrix` lane when test accounts are set and routes are found. See `prism matrix --help` and `docs/self-host.md`, "The route matrix".

## prism race: abuse checks against a rule you state (early)

`prism race [name] [--list] [--json]` fires the same request many times at the same instant (at most 20) at your test copy and checks a rule you wrote in `.prism/rules/<name>.toml`, like "a coupon redeems once". Prism's own code decides, with no model: PROVEN only when more requests succeeded than the rule allows and the value you named to read back moved past its limit; a rate limit, server error, timeout, a session the app did not accept, or writes being off reads NOT CHECKED, never "blocked". "held" means the rule did not break in that one burst. A burst is a write, so it needs `PRISM_REQUEST_WRITES=yes` in your own untracked `.prism/local.env` and counts against `PRISM_WRITE_CAP`. `prism attack` and `prism check` run the rules as the `race` lane when rule files exist and writes are on, `prism_race` is the MCP tool (an optional rule name only), `report.json` gets a `races` key, and `prism lock` turns a proven break into `security-tests/<name>.e2e.ts`. See `prism race --help` and `docs/self-host.md`, "Race and rule checks (early)".

## prism signin: sign in once by hand (early)

For SSO, MFA, Okta, Auth0, Clerk or magic links. `prism signin A` (also `B`, `member`, `admin`) opens a browser at your app's sign-in page; you sign in, then press Enter in your terminal. Prism saves the cookies of your app's own address, and no other site's, to `.prism/sessions/<role>.json` (git-ignored, mode 0600, refused through a link) and uses them where it would otherwise type a password: `prism request`, the crawl, attack files and replays. It runs only in your own terminal, only for an app on this machine unless you add `--allow-remote`, and adds no header or cookie of its own while you sign in. A saved session is hidden in every output and never given to a model; one that no longer works is NOT CHECKED with "run prism signin <role> again". `prism signin --status` shows which roles have a session, its age and whether it still works; `prism signin --forget <role>` deletes one. Details and what is not built: `docs/self-host.md`, "prism signin".

## Apps that sign in through an API or keep a token (early)

No sign-in form? Set `PRISM_SIGN_IN_API=/api/login` (a POST on your app's own address), `PRISM_SIGN_IN_BODY` (a JSON template that holds only `{username}` and `{password}`, default `{"email":"{username}","password":"{password}"}`) and, when the answer holds a token, `PRISM_SIGN_IN_TOKEN=$.token` (the path of the token; `PRISM_SIGN_IN_HEADER` and `PRISM_SIGN_IN_PREFIX` change the header, default `Authorization: Bearer <token>`). With no token setting Prism uses the cookies the answer sets. The request tool, the matrix (every role), the race runner, replays and `prism lock` tests sign in this way, in this order of choice: a saved session when `PRISM_PREFER_SESSION=yes`, then the API sign-in, then the form. The token is a secret from the moment it is read: hidden in every output, never in a report, a log line, a lock file or an MCP answer. A failed sign-in names the method, the status code and the one setting to change, never a value.

`prism signin <role>` also saves a bearer token your app keeps in local storage or session storage (a JWT, or a value under a name with token, auth, session or jwt, including Supabase's `sb-<ref>-auth-token`, whose `access_token` it takes) in the same mode 0600 file, and sends it as `Authorization: Bearer`. A JWT past its `exp` time is "not checked: run prism signin <role> again". The browser crawl carries cookies only, so an account that signs in with a token is left out of the browser steps with a note. A Supabase preset is not built (its sign-in route is on another host than your app). Details: `docs/self-host.md`, "Apps that sign in through an API or keep a token".

## Pilot gate: scanner reports in, a pull request gate, a one-page report (early)

- `prism suspects import <file.sarif>` reads a SARIF 2.1.0 report from Semgrep, CodeQL, Opengrep or any tool that writes SARIF and records each result as a suspect, "reported by <tool>, not proven", with the file, line, rule id and message (masked, shortened). Save the report inside your repository first (for example `semgrep --sarif -o .prism/sarif/semgrep.sarif`). Set `PRISM_SARIF_DIR=.prism/sarif` in your shell or `.prism/local.env` to read every report in that folder on each `prism check` and `prism attack`. The file is untrusted: at most 5 MB, 20 runs and 2000 results, nothing in it is run or fetched, a path outside the repository is dropped, the same result twice is recorded once, and a file that is not SARIF 2.1.0 is refused with the reason. An open suspect keeps a run from CLEAR until Prism proves it or you resolve it with a reason.
- `examples/github-actions/prism-pr.yml` is a pull request gate: Prism's keyless checks, `npx e2e run --config security-tests/e2e.config.ts` when that folder exists, the suspects gate, `findings.sarif` to code scanning and one comment. Locks are real requests to your app, so the job must start a running test copy of your app and a test database (a marked block you change). A failing lock, or one that cannot run, fails the job. It never runs on `pull_request_target`.
- `prism report` writes one static page, `.prism/report/index.html`, that you can show a buyer or your team (print it or save it as a PDF from a browser): a plain verdict, proven issues, suspects and who reported them, fixes rechecked, the locks in `security-tests/`, the route matrix if the run has one, what was not checked and the run details.
- Not built: the matrix itself (the finder writes the `matrix` key; the report shows it when present), reading Semgrep or CodeQL results as proven findings, and any run of the workflow on GitHub itself. Details: `docs/self-host.md`, "Pilot gate".

## Limits

- The model-driven mode and `kind: works` journeys have never been run with a real model.
- The swarm needs k6. It ran once for real with k6 2.4.0 on the sample app (a crowd of 5 for 1 minute); the app-held line was NOT CHECKED there, too few requests.
- The Nuclei and ZAP lanes are built but not yet tested for real.
- Abuse files run in the abuse lane (`--lanes abuse`). The pentest, api, spider and ai_feature lanes are opt-in and tested with stand-ins, not run for real. Login and session attacks are planned, not built.
- A clean run means no findings on what Prism could reach. The report says what it did not check.

## prism staging: a remote test copy (early)

`prism staging allow https://staging.example.com` lets Prism's request tool, route matrix, write proof and locks send to one remote test copy of your own app. Never point Prism at production. It needs your own terminal, where you type the consent sentence yourself, and saves the consent outside the repository, at `~/.config/prism/staging/<hash of the repository path>.toml` (mode 0600; one exact host, an end date at most 30 days away, `writes = false`). `prism staging status` and `prism staging revoke` show and delete it. The host must be https, have a label like staging, dev or qa, and resolve only to public addresses; the connection is pinned to the checked address, no redirect is followed, and every remote request is logged in `.prism/staging-log.jsonl` (no bodies, no secrets). Remote caps are 100 reads and 10 writes; a remote write needs `writes = true` in the consent file and `PRISM_REQUEST_WRITES=yes`. Use it with `prism request send --url https://<host> --allow-remote ...` or `prism matrix --url https://<host> --allow-remote`, typed by you: Prism's MCP tools refuse every address that is not on this machine, and the consent is created only by the typed command with a terminal. `prism attack`, `check`, `crowd`, `exploit`, `rerun`, `recheck`, `race` and `signin` refuse a remote address (NOT CHECKED). A saved `PRISM_APP_URL` that is remote is never used: pass `--url` each time. Details: `docs/self-host.md`, "Staging mode (early)".
