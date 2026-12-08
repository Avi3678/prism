# Changelog

Snare's public releases. Each version matches `version` in `plugin/cli/package.json` and a `v<version>` tag. A release attaches
the package tarball and its SHA-256 sums. Snare is not published to npm.

## Unreleased

- One flow: `snare protect` maps the repository (`snare map`), lists weak points with no model (`snare scan`), plans and installs every trap kind that fits and prints the wiring; `snare drill` proves each trap and alert channel in a sandbox copy on this machine.
- New trap kinds: decoy service keys, CI decoy tokens, a decoy MCP server entry, a decoy admin panel and a clone beacon. Values that must sit in a file or a workflow use Snare's own token format.
- Alerts reach your coding agent: a local alert log (`SNARE_TRAPS_LOG`), `snare traps alerts` and the MCP tool `snare_traps_alerts`, plus the `snare-alerts` skill (tell the person first, look read-only, change nothing without a yes).
- Plain English: `snare "<words>"` maps a request to one command from a fixed, tested table, and asks before anything that writes.
- The deep scan (the optional AI attacker) is no longer in this repository or the package: `snare scan --deep --install` installs it after a yes, pinned by commit and SHA-256. It is not published yet.
- Repository: the README leads with the flow and the trap kinds, a top-level `skills/` folder for `npx skills add Avi3678/snare`, SECURITY.md sets out the trust model, and a release workflow for npm trusted publishing that stays off until it is set up.

## 0.2.1

- Fixed: `npx snare-security init` and the other commands failed after install, because the package shipped without the engine folder and the MCP files it imports. The published package is now the full bundle that `plugin/cli/pack.mjs` builds.

## 0.2.0

The first public release.

- Traps (early): `snare traps plan | install | verify | lock | list | rotate | test-alert`, and `snare try --traps` to see one trip on a sample app. Decoy routes, decoy documents, a honey API key and a honey login derived from one secret, rabbit holes and an AI checkpoint. Alerts at three levels (probe, bait, credential); bait and credential alerts go to Slack, Discord, any webhook or Splunk. Blocking is off unless you turn it on.
- Attacks as another account: two test accounts and a signed-out visitor replay each other's reads; findings only when the data comes back.
- Committed exploits: `snare exploit save` keeps a replayed attack in `exploits/`; `snare attack` and `snare check` replay it with no model call and no browser engine, and `examples/github-actions/snare-exploits.yml` runs the saved files in CI.
- Re-attack after a fix: `snare rerun`, `snare recheck`, saved exploits (`snare exploit`) and locks (`snare lock`, early).
- The route matrix, race and rule checks, the request tool and write proof, sign-in through an API or a saved session, and staging mode (all early).
- The AI attacker (early): off until `snare attacker setup`, on your own model key, up to the spending cap you set.
- The MCP server (`snare mcp`), the Claude Code plugin, agent setup (`snare setup`, early) and the loop (`snare loop`, early).
- One verdict per run with exit codes, `report.json`, `findings.sarif`, `summary.md` and `snare report`.
