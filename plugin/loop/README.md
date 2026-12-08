# The loop (early)

> `snare loop` keeps a ledger of rounds in which your coding agent simulates an attack, finds weak points, fixes and hardens, and verifies. Early: not yet tried on real projects.

The loop is a controller, not an attacker. Your coding agent calls it again and again, and each call prints where the loop is and exactly what to do next. It runs on this machine, on your own project only, with no account and no network, and it never calls a model.

```bash
snare loop start --test-command "npm test"
snare loop next
snare loop record simulate --json '{"attack":{"ran":true,"findings":[{"id":"f-1a2b3c4","status":"proven","title":"Invoices readable by other users"}]}}'
snare loop record fix_and_harden --json '{"fixed":["f-1a2b3c4"],"harden":"skip"}'
snare loop record verify --json '{"attack":{"ran":true,"findings":[]}}'
snare loop stop
```

An agent that speaks MCP calls `snare_loop_next` and `snare_loop_record` instead.

## The steps in a round

| Step | Who does it | What happens |
|---|---|---|
| simulate | your agent | Attack the running app or walk its user paths, and, if you ship client code, analyze the release. Report findings as proven or suspected. `{"attack":{"fromSnareReport":true}}` reads the last `snare attack` report. |
| find | Snare | Turns the report into the list of open findings. Automatic. |
| fix_and_harden | your agent | Patch the flaws. Hardening is offered only if you ship client code, every proven flaw is fixed and the baseline tests passed. |
| verify | Snare and your agent | Snare runs the project's tests (and e2e) itself. Your agent runs the simulators again. |

Before round 1 Snare runs your tests once, before any change, as the baseline. Your agent cannot report tests as passing; only Snare's own run counts.

## When it stops

The result always names the rule:

- **converged**: no proven findings, the project tests pass, and, for a project that ships client code, the analyzer completed and no planted canary was recovered.
- **not improving**: the score has not improved for 2 rounds.
- **blocked**: a step could not run. This is NOT CHECKED, never a pass.
- **round limit**: 5 rounds by default, 10 at most (`--max-rounds`).
- **stopped by you**: `snare loop stop`.

The loop never says your app is secure. Its result lists what was checked and what was not.

## Hardening

Hardening is done only on a copy of your project. Snare does a dry run, hardens the copy, and runs your tests on the copy. If they fail, the copy is restored and the ledger says so. A hardened copy that passes is left in its folder; Snare does not promote it into your project. Hardening needs BLA, which Snare does not download: without it the step reads NOT CHECKED with the command to install it.

## Canaries

A canary is a known value your build plants so the analysis can be scored. Give the loop only their ids (`--canary <id>`), never the values. Your agent reports each one as recovered, partly, or not. Planting canaries is not built yet, so for a project that ships client code the loop cannot reach converged until you plant some yourself.

## The ledger

`.snare/loop/ledger.json` holds each round: what was found, what changed, what was verified and what remains. It is versioned (`snare-loop-1`), written atomically, limited to 1 MB, and keys and tokens are masked. Snare reads it as untrusted: a damaged file is never used or overwritten, and `snare loop start` moves it aside. The folder is git-ignored.

## Not built yet

Early. The real tool adapters for the reverse-engineering analyzer, the canary planting and the deep pass, and write-proof attacks are not built. Hardening has been tested only with a stand-in for BLA.
