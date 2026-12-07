# Changelog

Prism's public releases. Each version matches `version` in `plugin/cli/package.json` and a `v<version>` tag. A release attaches
the package tarball and its SHA-256 sums. Prism is not published to npm.

## Unreleased

- Repository: the README leads with traps, SECURITY.md sets out the trust model, and the repository has issue forms and a pull request template.

## 0.2.0

The first public release.

- Traps (early): `prism traps plan | install | verify | lock | list | rotate | test-alert`, and `prism try --traps` to see one trip on a sample app. Decoy routes, decoy documents, a honey API key and a honey login derived from one secret, rabbit holes and an AI checkpoint. Alerts at three levels (probe, bait, credential); bait and credential alerts go to Slack, Discord, any webhook or Splunk. Blocking is off unless you turn it on.
- Attacks as another account: two test accounts and a signed-out visitor replay each other's reads; findings only when the data comes back.
- Committed exploits: `prism exploit save` keeps a replayed attack in `exploits/`; `prism attack` and `prism check` replay it with no model call and no browser engine, and `examples/github-actions/prism-exploits.yml` runs the saved files in CI.
- Re-attack after a fix: `prism rerun`, `prism recheck`, saved exploits (`prism exploit`) and locks (`prism lock`, early).
- The route matrix, race and rule checks, the request tool and write proof, sign-in through an API or a saved session, and staging mode (all early).
- The AI attacker (early): off until `prism attacker setup`, on your own model key, up to the spending cap you set.
- The MCP server (`prism mcp`), the Claude Code plugin, agent setup (`prism setup`, early) and the loop (`prism loop`, early).
- One verdict per run with exit codes, `report.json`, `findings.sarif`, `summary.md` and `prism report`.
