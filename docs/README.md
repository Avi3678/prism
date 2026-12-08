# Snare documentation

Snare is open-source traps and tripwires for web apps. It maps your app, lists weak points with no model, plants decoys and
honey credentials beside your real routes, drills them in a sandbox copy, and alerts you and your coding agent when one is
touched. Snare writes only its own files and never edits your app's files.

| Page | What it covers |
| --- | --- |
| [Quick start](../plugin/cli/guide/quick-start.md) | "Protect this app" from your coding agent, or the same flow by hand |
| [Self-host guide, traps](self-host.md#traps-early) | Plan, install, verify, lock and alert, and every trap setting |
| [Self-host guide](self-host.md) | Every command, setting, exit code and limit |
| [Try it yourself](try-it-yourself.md) | The bundled sample, by hand |
| [Open-source reuse](open-source-reuse.md) | Which open-source code Snare uses and how |
| [The snare command](../plugin/cli/README.md) | Command reference |
| [MCP server](../plugin/mcp/README.md) | Using Snare from any coding agent that speaks MCP |
| [Skills](../skills) | The skills `npx skills add Avi3678/snare` installs |
| [Alert log schema](../runtime/alert-event.schema.json) | One JSON line per alert, with valid and invalid fixtures in `runtime/fixtures/` |
| [Claude Code plugin](../plugin/claude-code/README.md) | Hooks for Claude Code |
| [Benchmarks](../bench/README.md) | How Snare is measured, and the results |

`snare try --traps` shows one trip on a sample app. [SECURITY.md](../SECURITY.md) has the trust model: what Snare trusts, what
it sends where, and its known limits. `snare guide` prints Snare's docs on your machine with no network.
