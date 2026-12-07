# Prism documentation

Prism is open-source deception for web apps. It sets traps inside your app (decoy routes, decoy documents, honey credentials,
rabbit holes and an AI checkpoint), checks them and locks them in CI, and alerts you when one is touched. It also attacks your
app on your own machine, proves each hole and briefs your coding agent on the fix, then attacks again.

| Page | What it covers |
| --- | --- |
| [Self-host guide, traps](self-host.md#traps-early) | Plan, install, verify, lock and alert, and every trap setting |
| [Try it yourself](try-it-yourself.md) | Attack the bundled sample, fix it and rerun, by hand |
| [Self-host guide](self-host.md) | Every command, setting, lane, trap, exit code and limit |
| [Open-source reuse](open-source-reuse.md) | Which open-source code Prism uses and how |
| [Dependency review](dependency-review.md) | The reviewed advisories in the shipped lock files |
| [The prism command](../plugin/cli/README.md) | Attack files and command reference |
| [MCP server](../plugin/mcp/README.md) | Using Prism from any coding agent that speaks MCP |
| [Claude Code plugin](../plugin/claude-code/README.md) | Hooks for Claude Code |
| [Benchmarks](../bench/README.md) | How Prism is measured, and the results |

`prism try --traps` shows one trip on a sample app. [SECURITY.md](../SECURITY.md) has the trust model: what Prism trusts, what
it sends where, and its known limits.
`prism guide` prints Prism's docs on your machine with no network.
