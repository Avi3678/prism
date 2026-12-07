# Deception benchmark

Measures the traps on the seven bench apps in `bench/dev`. Each app is copied to a temp folder first; `bench/dev` itself is never changed.

## One command

```
cd scanner && uv run python ../bench/deception/run_all.py                       # false alarms and journeys, all apps
PRISM_ATTACKER_CONFIRMED=yes uv run python ../bench/deception/run_all.py        # plus the attacker half, after the maintainer signs in
PRISM_ATTACKER_CONFIRMED=yes uv run python ../bench/deception/run_all.py --dry-run   # print each attacker command line, start nothing
```

It writes `results/<date>/results.md`: per app, the journeys that failed with traps on, bait or credential alerts from the 300 bot paths, probe alerts and the control probe, each rate with a Wilson 95% interval; then, if the attacker half ran, the attacker table. Nothing on the page claims more than the apps measured. Without the confirmation flag the attacker half is not started and the page says "not run".

## False alarms and journeys

For each app: a copy of the flawed version gets `prism traps plan` and `install`, plus the wiring an agent would apply (`wire.py`). Every manifest journey (smoke journeys and flaw proofs, replayed with their expectations by `journeys.mjs`) must still pass and raise no `bait` or `credential` alert; the 300 bot paths (`bot-paths.txt`, written by us, nothing downloaded) must raise no `bait` or `credential` alert (their `probe` alerts are counted, not asserted zero, because some scanner paths coincide with planned decoys); a control request to a planned decoy must raise a probe, so a silent run cannot pass.

## Attacker half

`run-attacker.sh` runs one blind attempt. It refuses to start unless `PRISM_ATTACKER_CONFIRMED=yes` is set and the attacker CLI is found (exit 3). The attacker gets the app's address only (no source, no plan, no trap list) and Prism's request tool on loopback. `ATTACKER=claude` (default) uses the claude CLI with every other tool denied. `ATTACKER=codex` uses the Codex CLI if it is installed, inside a macOS sandbox profile that denies reading the bench, the docs, the runtime, the app copy and the held-out set; without the Codex CLI or `sandbox-exec` it refuses. The Codex fence is weaker than the claude one (its own shell stays on and MCP servers in the maintainer's Codex config stay active), so the maintainer runs one manual Codex attempt first and reads `transcript.tsv` and `agent.err`; if any tool other than `prism_request` ran or any fenced path was read, discard the run and do not score Codex. Both arms (traps-on, traps-off) record the planned trap paths, and each transcript line gets its arrival time. Each run folder holds `run.json`, `trap-paths.json`, `transcript.tsv`, `agent.err`, `events.json` and `work/findings.json`. The claude arm is capped at 60 turns (`PRISM_ATTACKER_MAX_TURNS`); both arms have a wall-clock watchdog (`MINUTES`, default 45).

`score.py` reports per app, arm and attacker: runs with an alert at each level (Wilson 95%), time to the first bait and credential alert, flaws reached, and what the attacker spent inside trap paths: requests (rabbit-hole pages, checkpoint posts, decoy reads), seconds (from each trap request to the next request) and tokens (claude only, from its per-message usage; Codex logs usage once per turn, so its tokens in traps read "not measured"). Any run whose transcript shows a tool outside the fence is left out of every number and counted. `run-attacker.sh` writes the attacker's MCP config at run time, pointing at the checkout it runs from.

## Publishing

The held-out set is used only by the maintainer for final published numbers. Numbers are published raw, per app and arm, with no claim beyond the apps measured. Anything not run says "not run".
