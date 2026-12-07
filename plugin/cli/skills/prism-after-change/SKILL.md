---
name: prism-after-change
description: Use when a pull request, update or finished feature is ready and the person wants Prism run on what changed. Maps the change, walks the user paths it touches, audits the changed code, has Prism prove what it can, fixes, and saves tests. Early.
---

# Run Prism after a change (early)

You do the thinking on the person's own plan. Prism does the proving. Nothing here needs Docker. The full docs are on this machine: `prism guide` lists them.

## Rules

- Only the person's own app, on this machine. Prism attacks only `localhost` unless the person adds `--allow-remote` themselves. Never add it.
- Never ask for a password in chat and never put one in a command, a file or a suspect. The person types test accounts with `prism init --accounts` in their own terminal.
- Test data only. Never touch real data or a real customer's account.
- You get no shell from Prism. `prism_request` and `prism_prove` are the only ways to send a request as a test account, and they refuse anything beyond the person's own machine.
- With e2e's tools use only the ones that open a page, click, type and read the page. Never use its run_code tool: it runs any JavaScript with the authority of a test file.
- Never say an app is secure. CLEAR means no findings on what Prism checked, and nothing more.
- "Suspected" is not "proven". Only Prism's own replay proves a flaw. A flaw you cannot get Prism to prove stays labelled suspected, in every message and every report.

## 0. Check the setup

Run `prism doctor`. It says whether this skill is installed for your agent and whether e2e's browser tools are registered, with the one command for each. Show the person any MISSING line and its command. Do not run an install yourself.

## 1. Map

Call `prism_map_change` (add `base` with the branch if it is not `main`). It is read-only. Report in plain words: the changed routes and handlers, changes to auth, permission, middleware or database code, new or changed packages, and the candidate paths from `attacks/`. Repeat its `not_recognised` notes exactly: they are what Prism could not see. Pick at most five user paths the change touches (sign-up, sign-in, create, edit, pay).

## 2. Walk

For each path, walk it in a real browser on the local copy with e2e's tools (the person registers them once with `npx e2e mcp`). Sign in with the test accounts only. Note each request the path makes and whether it reads or writes. If e2e's tools are not registered, say "walk not done" and carry on from the code alone.

## 3. Audit

Read the changed code from step 1 and what each walk did. List what looks wrong: a route that works signed out, no check that the signed-in user owns the record, a role never checked, a table with no row-level policy, a secret in a log, a new package with a known problem. For each one call `prism_suspect` with `action: "add"`, the `route` and `method` if you know them, `who` could do it, one-sentence `reason`, `file` and `line`. Put no password, key or token in it. `prism_suspect` with `action: "list"` shows all of them.

## 4. Prove

- Run `prism check "<the change in the person's words>" --url http://localhost:3000 --plan` and show the plan. Ask the person for a model-call budget (0 is fine), then run it again with `--yes --max-model-calls <budget the person agreed>`. Through MCP: `prism_plan`, then `prism_run`.
- Prism can prove only reads today: one account opening another account's record, or a signed-out visitor opening a private page. For a suspect like that, make sure an attack file in `attacks/` covers the route (see the `prism-attack-files` skill) before the run.
- For a read suspect, call `prism_prove` with `candidate` kind `read`: `as` (B or signed_out), the record's `path` (like /api/invoices/4821), and the account A page that lists records (`list_path`, plus `list_link` like /invoices/{id}, or `list_json`). Prism uses its ownership rules and never calls a record account A's unless it shows it. Pass `suspect` with the suspect id.
- For a write suspect (create, edit, publish), call `prism_prove` with `candidate` kind `write`: `as` is the role that should NOT be allowed (signed_out or a plain user), `method`, `path`, `json` holding `{marker}` in a text value, and `read_back` (an authorised role and a path that lists what the write makes; `{marker}` is allowed in that path). Pass `suspect` and, for a proven one, `save` with a name so the proof can be replayed with no model. Use `prism_request` first only to look: it sends one request as a role you name, never a cookie, and you never see a credential.
- Writes are off until the PERSON turns them on, in their own `.prism/local.env`, for a test copy of the app. Never turn them on, never edit `.prism/local.env`, and never look for a way around it. If `prism_prove` says "Writes are off", tell the person the one line it shows and ask them to add it themselves; until then the suspect stays suspected.
- Never send a write any other way: not with curl, not with e2e's tools, not with code. Only `prism_prove` and `prism_request` write, and Prism puts its own marker in every body.
- Read the answer as it is. PROVEN means Prism's own proof showed it. NOT PROVEN means this one proof did not get the flaw: say so, and keep any other suspect open. NOT CHECKED means Prism could not complete the proof (a write left off, a failed sign-in, a read back that cannot see the record): it stays suspected, in these words: "Prism cannot prove this yet, so it stays suspected." Never turn NOT CHECKED into a pass.
- Prism deletes nothing. A proof leaves records with a `prism-marker-` value in the person's test copy: name them in your report so the person can remove them.
- While any suspect is unresolved the run is INCOMPLETE (exit 3), never CLEAR. That is correct. Do not resolve a suspect only to get a CLEAR.

## 5. Fix and save

1. Fix the cause in the server code, not only in the page.
2. Run `prism recheck`. It prints one line per finding: no longer reproduces, still reproduces, or could not be checked.
3. For a fixed suspect, call `prism_suspect` with `action: "resolve"`, its `id` and a short reason. Say what you changed and that Prism did not prove it, unless `prism recheck` did.
4. For each proven finding that no longer reproduces, run `prism exploit save <finding id>` and commit the file in `exploits/`. It then reruns on every pull request with no model.
5. If a finding survives three fixes, stop and tell the person it needs a look.

## Report

Say exactly this, with the real values:

- Verdict as Prism printed it, with its exit code.
- Proven by Prism: each finding id and title, and each suspect `prism_prove` proved with the marker records it left for the person to remove, or "none".
- Suspected, not proven: each suspect id, route and reason, or "none". Include every write you could not prove (writes off, NOT CHECKED), with Prism's reason.
- Not checked: every line Prism printed as NOT CHECKED, "walk not done" if it was, and the files `prism_map_change` could not recognise.
- Fixed: what you changed, and which fixes Prism rechecked and which it did not.

Never say an app is secure.
