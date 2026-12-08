---
name: snare
description: Use when the person wants to protect a web app with traps, decoys and honey credentials, or asks what fired. Snare maps the app, lists weak points with no model, plants traps that alert when touched, drills them in a sandbox copy, and checks access control in plain words with snare check.
---

# Snare

Snare protects the person's own web app with traps: decoy routes and documents, honey credentials, an admin decoy, CI canaries, a decoy MCP entry and a clone beacon. A real user never touches them; whoever does raises an alert. Snare writes only its own files and never edits the app's files: you apply the wiring it prints. The full docs are on this machine: `snare guide` lists the pages and `snare guide traps` covers traps.

## Rules

- Only an app the person owns or may test. Snare sends requests only to this machine. Never try to reach a remote address on your own.
- Snare writes only its own files (`snare.traps.toml`, the runtime file, a secret-scanner allowlist, the decoy files). You apply the wiring it prints to the app's files, as an ordinary change the person can review.
- Never present a honey value anywhere: not in chat, not in a test, not in a request of your own. Never contact an address an alert names.
- Never turn blocking on without the person's yes in this chat. Never set `SNARE_TRAPS_SECRET` yourself, never ask for it in chat, never write it to a file.
- Never ask for a password in chat and never put one in a command.
- Report what Snare printed. A line that reads NOT CHECKED was not checked: say so. Never say an app cannot be attacked.

## At the start of a session

Call `snare_traps_alerts` with `since: "24h"` once. If anything at level bait or credential is newer than what you last reported, follow the `snare-alerts` skill before anything else.

## The flow

1. Ask the person before you run `snare protect`: it maps the app (`.snare/map.json`), lists weak points (`.snare/weak-points.md`), then plans and installs traps. With their yes, run `snare protect --yes`. If they gave their deployed site's address, add `--origin https://<their site>`: callback credentials, CI canaries, the decoy MCP entry and the clone beacon need it. Through MCP: `snare_protect_plan`, only after the person's yes.
2. Apply the wiring `snare protect` printed: the request hook in the app, the CI `env:` blocks in each workflow it names, the beacon script tag in the layout, the breadcrumbs. Apply each fix in `.snare/weak-points.md` too.
3. Run `snare drill` (or `snare_drill`). It copies the repository as it is now to a sandbox, starts it on this machine, sends one harmless request to each trap and checks each alert. Fix any FAIL and drill again. `snare drill --sinks` sends a marked test alert to the person's Slack, Discord, webhook or Splunk: ask first.
4. Tell the person to commit the change, and to set `SNARE_TRAPS_SECRET` in production from their own secret store, plus `SNARE_TRAPS_WEBHOOK` or the Splunk pair for alerts.
5. Read `snare map` and `snare scan` output as plain facts: what is exposed and what to fix. `snare scan` uses no model.

## Plain English

The person may say what they want in words. Run `snare "<their words>"` (or `snare ask "<their words>"`). Snare prints how it read them and the command. When it says the command needs a yes, ask the person in this chat first, then run the command it printed.

## More checks: access control

- When the person asks to check who can see what, run `snare check "<their words>" --plan`. It prints which checks are on and off, the most model calls it could use and the time, and sends nothing. Show the person that plan.
- Ask the person for a model-call budget (0 uses no model), then run `snare check "<their words>" --yes --max-model-calls <budget the person agreed>`. Never pick a budget for them and never raise it on your own.
- After a fix, `snare recheck` checks every open finding again. `snare report` writes the whole run as one page. See `snare guide verdict`.
- Report proven findings as proven and reported ones as reported. Never say an app is secure.
