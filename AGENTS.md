# Notes for coding agents working on Prism

Prism is open-source deception for web apps. It places traps (decoys and honey credentials) inside a user's own app, alerts when
they are touched, checks each trap and locks most of them as a CI test (the honey login only `prism traps verify` checks). It also
attacks the running app on the user's machine, signed out and as two test accounts, proves each hole with the request that
worked, writes a fix brief for the user's coding agent (Prism writes no fix itself) and attacks again after the fix. Prism adds
no link to a decoy, decoys answer with `x-robots-tag: noindex, nofollow`, and blocking is off by default.

- **Layout:** `plugin/cli/` the `prism` command, `plugin/mcp/` the MCP server, `plugin/claude-code/` the Claude Code plugin,
  `plugin/loop/` the loop controller, `runtime/` the traps runtime (Node and Python, no dependencies), `scanner/` the Python engine
  (uv; the trap planner is in `scanner/src/prism_scanner/traps/`), `runner/` the browser engine package and an optional runner
  image, `examples/` sample apps with deliberate flaws, `bench/` benchmarks, `vendor/` third-party code under its own licence
  (change it only with a note in its PRISM-CHANGES.md).
- **Before you finish:** run the tests for what you touched; the commands are in CONTRIBUTING.md.
- **Tests first:** add a test that fails without your change.
- **Secrets:** never print or commit keys, passwords or `.env` files. Test files with fake keys are listed in `.gitleaks.toml`.
  Never print `PRISM_TRAPS_SECRET`: every honey value is derived from it.
- **Attacks:** never point Prism, or any test, at an app the user has not confirmed they own.
- **Copy:** plain words, no dashes as punctuation, no emoji, no numbers that were not measured. Never call anything safe, secure,
  guaranteed, legal, 100% or free of false positives. The README names no attack tool and no competitor. Label unfinished work early.
