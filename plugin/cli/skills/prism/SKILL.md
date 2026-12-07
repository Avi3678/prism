---
name: prism
description: Use when checking a web app's access control with Prism, an open-source command that attacks the person's own running app as another account. Covers setup, saying what to check in plain words with prism check, reading the verdict, and fixing a finding then checking it again with prism recheck.
---

# Prism

Prism attacks the person's own running app from this machine. Each attack is one plain-English sentence in `attacks/<name>.md`. Prism signs in as two test accounts, tries to read account A's data as account B and signed out, and prints one verdict with two lines: "Attackers blocked" and "The fix did not break your app". The full docs are on this machine: `prism guide` lists the pages and `prism guide <page>` prints one.

## Rules

- Attack only an app the person owns or may test. Prism attacks only `localhost`; a remote address is refused even with `--allow-remote`. Never try to reach a remote address on your own.
- Never ask for a password in chat and never put one in a command. The person types the test accounts with `prism init --accounts` in their own terminal.
- Use test accounts and test data only.
- Report what Prism printed. CLEAR means no findings on what Prism could reach, not that the app is secure. A line that reads NOT CHECKED was not checked: say so.
- Report proven findings as proven and reported ones as reported. Never say an app is secure.

## Set up once

1. `prism doctor` checks this machine and prints the fix for anything missing. See `prism guide install`.
2. `prism init --yes` adds `attacks/` with a starter file and a README of examples, `prism.scope.toml`, `prism.policy.toml` and `.prism/.gitignore`. It never changes a file that is already there.
3. Rewrite each file in `attacks/` for this app, with the `prism-attack-files` skill or `prism guide attack-files`.
4. Ask the person which model to use, or none (a crawl that needs no model or key and finds less), then `prism init --yes --model <id>`. See `prism guide self-host`.
5. Ask the person to run `prism init --accounts` in their own terminal.

## Run

- When the person asks to check or attack something, run `prism check "<their words>" --plan`. It reads their words and the files changed in this folder, prints which checks are on and off and why, the most model calls it could use and the time, and sends nothing. Show the person that plan.
- Ask the person for a model-call budget (0 uses no model and runs only the checks that need none), then run `prism check "<their words>" --yes --max-model-calls <budget the person agreed>`. Never pick a budget for them and never raise it on your own.
- The address comes from `prism init --url` or `PRISM_APP_URL`; add `--url http://localhost:3000` if it is not saved. `--since main` (or your base branch) compares with that branch.
- To run the plan exactly as shown, add `--plan-id <the id the plan printed>`: Prism refuses and sends nothing if the plan has changed since.
- `prism attack --url http://localhost:3000` still runs every file in `attacks/`; `--dry-run` lists what it would run first. More checks are lanes, picked with `--lanes`. See `prism guide lanes`.
- After each change, rely on the Stop hook if `.claude/settings.json` has it: it runs `prism check` with no model. Report the verdict lines as printed.
- Through MCP: `prism_plan` with their words, show the plan, then `prism_run` with its `plan_id` and the budget they agreed. See `prism guide ci`.

### Traps (early)

After the flaws are locked, plant traps so an attacker who gets in is caught in the act.

1. Run `prism traps plan` (or the `prism_traps_plan` tool). Read the printed plan to the person; they may edit `prism.traps.toml`.
2. Run `prism traps install`. Apply the printed wiring lines and breadcrumbs to the app yourself. Prism never edits the app's files. The wiring is fail-open: if the traps cannot load, the app runs as before.
3. Ask the person to set `PRISM_TRAPS_SECRET` in the app's environment from their own secret store (`openssl rand -hex 32`). Never ask for it in chat and never write it to a file. Give your own process (the one that runs `prism traps verify` and the lock) only `PRISM_TRAPS_EVENTS_TOKEN`, the derived token, never the secret: the person prints it with `printf %s events-token | openssl dgst -sha256 -hmac "$PRISM_TRAPS_SECRET" -r | cut -c1-32`.
4. Start the app on this machine with `PRISM_TRAPS_SINK=memory`, run `prism traps verify` (or `prism_traps_verify`), fix any FAIL, then `prism traps lock` and run the locks.
5. Tell the person to set `PRISM_TRAPS_WEBHOOK` (Slack, Discord or any webhook) or the Splunk pair in production and run `prism traps test-alert`.
6. Put `prism traps plan --check` in CI so a new route that clashes with a trap path is caught.

## Read the verdict

Exit codes: 0 CLEAR, 1 HOLD (a finding, or the fix locked account A out of its own pages), 2 could not start, 3 INCOMPLETE (not everything was checked). Each finding has an id like `f-1a2b3c4`, the request that worked and a rerun command. `.prism/report/report.json` holds the same run as JSON and `.prism/report/summary.md` as markdown. See `prism guide verdict`.

## Fix and check again

1. Fix the cause in the app's server code: check that the signed-in user owns the record before returning it, never only in the page.
2. `prism recheck` checks every open finding from the last run again and prints one line each: no longer reproduces, still reproduces or could not be checked. Then it prints the verdict and whether the fix broke regular use. `prism rerun f-1a2b3c4` checks just one finding. See `prism guide rerun`.
3. Repeat until Prism says it converged. If the same finding survives three fixes, stop and tell the person it needs a look.
4. `prism report --open` writes the whole run as one page the person can read.
