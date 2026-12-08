# Notes for coding agents working on Snare

Snare is open-source traps and tripwires for web apps. In a user's own app it maps the repository, lists weak points with no
model, plants decoys and honey credentials, drills them in a sandbox copy, and alerts the user and their coding agent when one
is touched. Snare writes only its own files and never edits the app's files: it prints the wiring for the user's coding agent.
Blocking is off by default. Access-control checks (`snare check`) and the optional deep scan are hardening, not the lead.

## Layout

- `plugin/cli/` the `snare` command (`protect`, `map`, `scan`, `drill`, `snare "<words>"`, `traps`, `check`, ...), its guide
  pages in `plugin/cli/guide/` and its skills in `plugin/cli/skills/` (published at the top-level `skills/`).
- `plugin/mcp/` the MCP server and its tool files, `plugin/claude-code/` the Claude Code plugin, `plugin/loop/` the loop controller.
- `runtime/` the traps runtime, Node (`runtime/node/snare-traps.mjs`) and Python (`runtime/python/snare_traps.py`), no
  dependencies; `runtime/vectors.json` and `runtime/fixtures/` are shared by both test suites.
- `scanner/` the Python engine (uv). The trap planner, installer, verifier, lock writer and alert reader are in
  `scanner/src/snare_scanner/traps/`; the deep scan's pin and on-demand install are in `scanner/src/snare_scanner/deep_scan/`.
- `runner/` the browser engine package, `examples/` sample apps and CI workflows, `bench/` benchmarks and their results.

## Contracts

Change one only with its tests and its docs in the same change.

| Contract | Where | Held by |
| --- | --- | --- |
| Committed register `snare.traps.toml` (schema `snare-traps-1`) | `scanner/src/snare_scanner/traps/schema.py` | `scanner/tests/test_traps_schema.py` |
| Runtime plan JSON (schema `snare-traps-plan-2`; the runtime also reads `-1`) | `runtime/fixtures/plan-2.json` | `runtime/node/snare-traps.test.mjs`, `runtime/python/test_snare_traps.py` |
| Static token format (Snare's own, never a third-party key shape) | `runtime/fixtures/static-tokens.json` | both runtime suites, `scanner/tests/test_traps_schema.py` |
| Alert log line (`snare-alert-1`, OCSF Detection Finding) | `runtime/alert-event.schema.json`, `runtime/fixtures/alert-valid.jsonl`, `alert-invalid.jsonl` | both runtime suites |
| `snare drill --json` and `.snare/drill.json`: PASS, FAIL or NOT CHECKED per trap and per channel | `plugin/cli/drill.mjs` | `plugin/cli/drill.test.mjs` |
| Plain-English intent table | `plugin/cli/words.mjs` | `plugin/cli/words.test.mjs` |

Exit codes:

| Command | 0 | 1 | 2 | 3 |
| --- | --- | --- | --- | --- |
| `snare scan` | no open weak points | error | at least one open weak point | the deep scan is not available (`--deep`) |
| `snare drill` | no trap failed | the copy could not be made or started | a trap failed or could not be checked | |
| `snare traps alerts` | no bait or credential alert in the window | error | at least one bait or credential alert | |
| `snare scan --deep` (the `deep-scan` engine command) | clean | error | findings | not installed or not published |
| `snare attack`, `snare check` | CLEAR | HOLD | could not start | INCOMPLETE |

## Security invariants

| Invariant | Test |
| --- | --- |
| Node and Python runtimes behave the same | `runtime/vectors.json` in both runtime suites |
| A decoy file never lands on a path an MCP or agent client loads, or one a source file names | `scanner/tests/test_traps_planner.py` (`test_a_client_loaded_path_is_always_refused`), `scanner/tests/test_traps_install.py` (`test_a_decoy_file_at_a_client_loaded_path_or_named_in_source_is_refused_at_install`) |
| Install never follows a link and never overwrites a file it did not write | `scanner/tests/test_traps_install.py` |
| Visitor-chosen text is stripped of control characters and capped before it reaches a person or an agent | `scanner/tests/test_traps_alerts.py`, `plugin/mcp/traps-tools.test.mjs` |
| No plain-English intent reaches a remote address, adds a target or turns blocking on | `plugin/cli/words.test.mjs` |
| No MCP tool drills with outbound sinks, takes a remote address or starts the AI attacker | `plugin/mcp/protect-tools.test.mjs`, `plugin/mcp/server.test.mjs` |
| The decoy admin panel never records a password or a full name | `runtime/node/snare-traps.test.mjs`, `runtime/python/test_snare_traps.py` |
| The clone beacon's alert carries the clone's host name only, cleaned and capped | the same runtime suites |
| The deep scan installs only after a yes, refuses a wrong SHA-256 and an unsafe archive, and uses no network in tests | `scanner/tests/test_deep_scan.py` |
| Every suite passes with no deep scan installed; the package carries no engine file | `scanner/tests/test_no_vendor.py`, `plugin/cli/pack.test.mjs` |

## Working rules

- **Before you finish:** run the tests for what you touched; the commands are in CONTRIBUTING.md.
- **Tests first:** add a test that fails without your change.
- **Secrets:** never print or commit keys, passwords or `.env` files. Test files with fake keys are listed in `.gitleaks.toml`.
  Never print `SNARE_TRAPS_SECRET`: every derived honey value comes from it. Fixtures use Snare's own token format and
  `example.test` addresses.
- **Attacks:** never point Snare, or any test, at an app the user has not confirmed they own.
- **Copy:** plain words, no dashes as punctuation, no emoji, no numbers that were not measured. Never call anything safe, secure,
  guaranteed, legal, 100% or free of false positives. The README names no attack tool and no competitor, and calls the
  optional AI attacker "the deep scan" or "the pentesting engine". Label unfinished work early.
