<p align="center">
  <img src=".github/assets/readme-banner.png" alt="Prism">
</p>

<p align="center">
  <a href="LICENSE"><img alt="License: Apache-2.0" src="https://img.shields.io/badge/license-Apache--2.0-ff3131.svg?labelColor=0b0b0b"></a>
  <a href="https://github.com/Avi3678/prism/actions/workflows/ci.yml"><img alt="CI" src="https://github.com/Avi3678/prism/actions/workflows/ci.yml/badge.svg"></a>
  <a href="https://github.com/Avi3678/prism/releases"><img alt="Release" src="https://img.shields.io/github/v/release/Avi3678/prism?labelColor=0b0b0b"></a>
</p>

# Prism

**Detect, delay, disrupt AI attackers.** Open-source deception for web apps.

Prism sets traps inside your web app, whether your AI just built it or it is already running. Your coding agent (through
Prism's skills, or its MCP tools, which are early) or the `prism` command plans the traps beside your real routes: decoy routes named like your own,
decoy documents, a honey API key and a honey login derived from one secret, rabbit holes that never end, and an AI checkpoint
puzzle. Nobody who uses your app for real has a reason to touch them, so a touch is a signal. Alerts come at three levels (probe,
bait or credential); bait and credential alerts go to Slack, Discord, any webhook or Splunk when you set one. Prism checks each
trap on your machine (the honey login and the checkpoint need writes turned on) and writes a test your CI runs that keeps the
traps it covers working; the honey login is checked only by `prism traps verify`. The traps go live with your app's next deploy.

Prism also attacks your running app on your own machine (`localhost` only; a remote address is refused), signed out and as two
test accounts, the way automated attackers work. It proves each hole with the request that worked and writes a fix brief your
coding agent applies. Prism writes no fix itself. Then it attacks again, and a fix counts only when the attack no longer
reproduces.

Good bots are left alone by design. Prism adds no link to a decoy: a breadcrumb is an HTML comment, an unused string in a script,
or a robots.txt Disallow line that Prism prints for you to add. Decoys answer with `x-robots-tag: noindex, nofollow`. Probes are
only logged. Blocking is off by default; when you turn it on it acts only on bait or credential alerts, and on a shared address
(a proxy or CDN) it blocks only the honey key that was used, not the address. The AI checkpoint answers every caller; with
blocking set to `bait`, a solved checkpoint counts as a bait alert and can lead to a block. In our measurement
([`bench/deception/results/2026-12-04`](bench/deception/results/2026-12-04)), 63 scripted journeys through seven sample apps
raised no alert, and 2,100 scanner-style requests raised no bait or credential alert (21 were logged as probes).
Prism does not check who a crawler is.

```text
$ prism try --traps
Step 2  check every trap on http://127.0.0.1:62193, one request each, on this machine only
  PASS  route-internal-export
  PASS  cred-key
  NOT CHECKED  cred-login  (the plan has no sign-in route)
  PASS  doc-config
  PASS  rabbit-archive
  PASS  check-reconcile

Step 3  one request like an attacker's: GET /api/internal/config
  The sample answered 200, as a real file would.
  ALERT  bait  decoy document fetched: /api/internal/config, from 127.0.0.1 (trap doc-config). In plain words: someone read a decoy document, which no real user ever opens.
```

That is real output from the bundled sample, with some lines left out. Prism runs on your own machine, against your own app,
with no account. The traps, the bundled sample and the first attack pass (a crawl) need no key; the full attack uses a model you
choose.

## Quick start

Prism needs Node.js 22.22.3 or newer (or 24.8 or newer) and [uv](https://docs.astral.sh/uv/). It is not on npm. Install it
from a release, after checking the file:

```bash
sha256sum -c SHA256SUMS          # on macOS: shasum -a 256 -c SHA256SUMS
npm install --global ./prism-security-<version>.tgz
```

Or from a clone of this repository:

```bash
git clone https://github.com/Avi3678/prism
npm install --global ./prism/plugin/cli
```

Then:

```bash
prism try --traps     # plant traps in a bundled sample app, check them, trip one, and read the alert
prism doctor          # check this machine, with the fix for anything missing
cd your-app
prism traps plan      # plan traps beside your own routes in prism.traps.toml (early)
prism traps install   # copy the traps runtime into your repository and print the wiring (early)
prism traps verify    # check each trap on your machine, with your app running with traps on (early)
prism traps lock      # write a test file your CI runs to keep the traps working (early)
prism init --url http://localhost:3000   # set up attacks; writes nothing until you confirm
prism attack          # attack your running app and print one verdict
```

`prism try --traps` works in a temporary folder, never in your files, and needs no account, no key and no Docker.
`prism traps verify` needs your app running with `PRISM_TRAPS_SECRET` and `PRISM_TRAPS_SINK=memory` set; the
[self-host guide](docs/self-host.md) has the steps.

## How it works

1. **Plan.** `prism traps plan` reads your routes and writes `prism.traps.toml`, the register you commit and may edit. It sends
   nothing.
2. **Install.** `prism traps install` copies one runtime file with no dependencies (Node or Python) and the plan into your
   repository, and prints the wiring lines and breadcrumbs. You or your coding agent apply them. The wiring is fail-open: if the
   traps cannot load, the app runs as before.
3. **Verify.** `prism traps verify` sends one request to each trap of your app on this machine and answers PASS, FAIL or NOT
   CHECKED for each.
4. **Lock.** `prism traps lock` writes a test file that keeps the traps it covers working in CI, and `prism traps plan --check`
   fails CI when a new route clashes with a trap.
5. **Alert.** In production, set `PRISM_TRAPS_WEBHOOK` (Slack, Discord or any webhook) or a Splunk collector, then run
   `prism traps test-alert` to send one marked test alert.

Honey values are derived at run time from `PRISM_TRAPS_SECRET` and are never written to your repository.
`prism traps rotate` changes them all; old values still raise an alert.

## Features

| Part | What happens |
| --- | --- |
| Traps (early) | `prism traps plan` reads your routes and plans traps named like them: decoy routes, decoy documents holding honey credentials, a honey API key and a honey login, rabbit holes and an AI checkpoint puzzle. Honey values are derived at run time from one secret you set, and `prism traps rotate` changes them all. `prism traps install` copies one runtime file with no dependencies (Node or Python) into your repository and prints the wiring; it never edits your app's files. |
| Alerts at three levels | A probe (a decoy route, the first page of a rabbit hole) is logged. Bait (a decoy document, a deep rabbit hole page, a solved checkpoint) and credential (a honey key or honey login used) alerts also go to Slack, Discord, any webhook or Splunk. `prism traps test-alert` sends one marked test alert. Blocking is off unless you turn it on. |
| Traps checked and locked | `prism traps verify` sends one request to each trap on your machine and answers PASS, FAIL or NOT CHECKED. `prism traps lock` writes a test file that keeps the traps it covers true in CI (the honey login is checked only by verify, with writes on), and `prism traps plan --check` fails CI when a new route clashes with a trap. |
| Traps from your coding agent | `prism mcp` gives any coding agent that speaks MCP the tools to plan, list and verify traps, and `prism setup` registers those tools and Prism's skills with Claude Code, Codex and Cursor (early). |
| Good bots left alone | Prism adds no link to a decoy (breadcrumbs are HTML comments, unused script strings or robots.txt lines you add), decoys answer with `x-robots-tag: noindex, nofollow`, probes are only logged, and blocking is off by default and acts only on bait or credential alerts. |
| Attacks as another account | On your own machine, Prism signs in as two test accounts and replays what one can read as the other and as a signed-out visitor. A finding appears only when the data comes back, with the request that worked. |
| Fix briefs (early) | `prism fix-brief` writes a brief for each proven finding: the route, the role that got in, masked evidence and the lock that reproduces it. Your coding agent writes the fix; its guard step (`fix-guard`) refuses a change that edits the locks, and `examples/github-actions/prism-fix.yml` opens the result as a draft pull request for a person to read. |
| Fixes you can check | `prism rerun <id>` resends the request that worked, and `prism recheck` checks every open finding again. Your own account's pages are checked too, so a fix that locks the owner out does not pass. |
| Committed exploits | `prism exploit save` keeps an attack Prism replayed as a file in `exploits/` that you commit. `prism attack` and `prism check` replay it on every run with no model call and no browser engine, and each file reads WORKS, blocked again or NOT CHECKED. Review a saved file like a test. |
| Locks for findings (early) | `prism lock` turns each proven flaw into an ordinary test file you commit and run with no model. |
| The AI attacker (early) | Off until you turn it on with `prism attacker setup`. It runs on your own model (your key, or a model on your own machine) and stops at a spending cap per run (default 2 US dollars). |
| One verdict | CLEAR, HOLD or INCOMPLETE, with exit codes 0, 1 and 3 (2 means Prism could not start). Checks that did not run read NOT CHECKED, never PASS. |
| Reports | `report.json`, `findings.sarif`, `summary.md`, and `prism report` for a one-page HTML report. |

## Ways to run

| | What you get |
| --- | --- |
| **The `prism` command** | Everything on this page, on your own machine. Free under Apache-2.0. |
| **Your coding agent** | `prism mcp` runs Prism's MCP server over stdio (early); see below. |
| **CI** | Ready-to-copy GitHub Actions workflows in [`examples/github-actions`](examples/github-actions). |
| **Hosted** | Not live. |
| **Enterprise** | The people who build Prism set it up with your team, plan traps or write attack files for your stack. Ask through the same issue form. |

## Use from your coding agent (early)

`prism mcp` is a [Model Context Protocol](https://modelcontextprotocol.io) server over stdio. It gives a coding agent tools to
plan, list and verify traps, attack your app on this machine, check one finding again, read the findings and turn proven flaws
into locks. Every tool that takes an address refuses one that is not on this machine, and no tool starts the AI attacker.

```json
{
  "mcpServers": {
    "prism": { "command": "prism", "args": ["mcp"] }
  }
}
```

`prism setup` writes that entry for Claude Code, Codex and Cursor in your own user settings, with absolute paths to the copy of
Prism that ran it, and installs Prism's skills (early: tested with fake settings files). It shows every change first and
`prism setup --undo` removes what it added. `prism agent-prompt` prints setup steps to paste into any agent. The tool list is in
[`plugin/mcp/README.md`](plugin/mcp/README.md), and the Claude Code plugin is in [`plugin/claude-code`](plugin/claude-code).
Contributors' agents should read [AGENTS.md](AGENTS.md).

## In CI

`prism traps plan --check` exits 1 when a new route clashes with a trap, and `prism attack` exits 1 on a proven finding, so a CI
job can stop on either. Prism is not on npm, so a job installs it from a copy at a fixed commit:

```yaml
      - name: Get Prism # your copy of Prism, at a fixed commit
        run: |
          git clone https://github.com/OWNER/prism "$RUNNER_TEMP/prism"
          git -C "$RUNNER_TEMP/prism" checkout COMMIT_SHA
          npm install --global "$RUNNER_TEMP/prism/plugin/cli"
      - name: No route clashes with a trap
        run: prism traps plan --check
```

Ready-to-copy workflows, each with the setup steps it needs:

| File | What it runs |
| --- | --- |
| [`prism-attack.yml`](examples/github-actions/prism-attack.yml) | `prism attack` on every pull request, with the verdict in the job summary and findings sent to code scanning |
| [`prism-exploits.yml`](examples/github-actions/prism-exploits.yml) | The saved exploits in `exploits/`, with no model and no browser engine |
| [`prism-pr.yml`](examples/github-actions/prism-pr.yml) | The pull request gate (early): keyless checks, your locks and one comment |
| [`prism-pr-comment.yml`](examples/github-actions/prism-pr-comment.yml) | `prism check` with one comment kept up to date |
| [`prism-fix.yml`](examples/github-actions/prism-fix.yml) | Fix briefs handed to your own coding agent, opened as draft pull requests (early, not yet run on GitHub) |
| [`prism-ai-attacker.yml`](examples/github-actions/prism-ai-attacker.yml) | The AI attacker, started by hand only (early, not yet run for real) |

This repository runs Prism on itself in [`.github/workflows/prism.yml`](.github/workflows/prism.yml).

## Output files and exit codes

| File | Written by | Commit it? |
| --- | --- | --- |
| `prism.traps.toml` | `prism traps plan` | Yes: the register of every trap, with no honey value |
| `prism-traps/prism-traps.mjs` and `prism-traps/prism-traps.plan.json` (Node), or `prism_traps.py` and `prism-traps.plan.json` (Python) | `prism traps install` | Yes |
| A test file in `security-tests/` | `prism traps lock` and `prism lock` | Yes |
| `exploits/` | `prism exploit save` | Yes, reviewed like a test |
| `.prism/report/report.json`, `findings.sarif`, `summary.md` | `prism attack` | No: `.prism/` is git-ignored |
| `.prism/report/index.html` | `prism report` | No |
| `.prism/fix-brief.md` | `prism fix-brief` | No |
| `.prism/local.env` | `prism init` (mode 600) | Never: it holds test account passwords |

| Code | `prism attack` and `prism check` | `prism traps` |
| --- | --- | --- |
| 0 | CLEAR: every required line passed | Done |
| 1 | HOLD: a required line failed, such as a proven leak or a fix that locks the owner out | Something needs attention: a clash, a failed check, an edited lock, or a test alert that could not be sent |
| 2 | Prism could not start (a refused address, a bad setting, the app not answering). Nothing was attacked | Prism could not start (no routes, a bad `prism.traps.toml`, no runtime installed) |
| 3 | INCOMPLETE: nothing failed, but a required line was not checked | |
| 130 | Stopped with Ctrl+C | |

## Configuration

Traps read their settings from your app's own environment:

| Setting | What it does |
| --- | --- |
| `PRISM_TRAPS_SECRET` | At least 32 bytes (`openssl rand -hex 32`). Every honey value is derived from it. Without it traps stay off. |
| `PRISM_TRAPS=off` | Turns traps off. |
| `PRISM_TRAPS_WEBHOOK` | A Slack, Discord or any webhook address for bait and credential alerts. |
| `PRISM_TRAPS_SPLUNK_URL`, `PRISM_TRAPS_SPLUNK_TOKEN` | A Splunk HTTP collector. |
| `PRISM_TRAPS_BLOCK` | `credential` or `bait`. Off when not set. `PRISM_TRAPS_BLOCK_MINUTES` sets how long (default 60). |
| `PRISM_TRAPS_TRUSTED_PROXIES`, `PRISM_TRAPS_CLIENT_IP_HEADER`, `PRISM_TRAPS_PLATFORM` | How to find the visitor's address behind a proxy you trust. Off by default, because a visitor can write a header. |
| `PRISM_TRAPS_SINK=memory` | Keeps alerts in memory for `prism traps verify` on your own machine. Never set it on a deployed app. |

Attacks read `prism.scope.toml` (what a run may touch, and its caps) and `prism.policy.toml` (what a change must pass). Both
are optional, committed with your code and hold no secret. Test accounts and the model choice live in your untracked
`.prism/local.env`, written by `prism init`. Every setting is in the [self-host guide](docs/self-host.md).

## Documentation

Start with [`docs/README.md`](docs/README.md). Traps are covered in the [self-host guide](docs/self-host.md), which lists every
command, setting, exit code and limit. `prism guide` prints Prism's docs on your machine with no network.

## Roadmap

Planned and not built:

- **Run your app from source in a sandbox**, so Prism can start the app it attacks instead of needing it running on this machine.
- **Verified remote targets**: prove you control an address with a DNS record or a token file under a well-known path before
  Prism attacks it. Today every attack refuses a remote address.
- **Docker isolation for the attacks.** The fence for the AI attacker's sandbox is written and tested with a stand-in for Docker
  only; it has not been run against a real Docker.
- **Hosted Prism.** Not live.

## Contributing

Bugs and ideas go in [issues](https://github.com/Avi3678/prism/issues), using a template. Please open an issue and agree on the
approach before a large pull request, and read [CONTRIBUTING.md](CONTRIBUTING.md). Issues are for bugs and feature
requests. The maintainer is `@Avi3678`.

## Reporting a security problem

Please do not open a public issue. Follow [SECURITY.md](SECURITY.md) to report it privately through GitHub. SECURITY.md also
sets out what Prism trusts, what it sends and where, and what it does not try to do.

## Telemetry

Prism itself sends no usage data to its authors. Of the third-party tools it runs, it switches off the usage reports or update
checks of the browser engine, the AI attacker, the load test tool and the template scanner. The optional config scanner keeps its
own update and usage checks: Prism does not switch those off yet.

Prism uses the network only when you ask it to: first-run downloads (Python packages and the headless browser), optional pinned
tools after you agree, the sign-in to a model subscription you choose, model calls to the model you choose (for agent steps, and
for the AI attacker once you turn it on, with a spending cap), and trap alerts to the webhook or Splunk address you set.

## Status

Prism is at version 0.x, before 1.0. Commands, settings and file formats can still change between minor releases, and parts
marked early have been tested less than the rest. The [CHANGELOG](CHANGELOG.md) lists every release.

## Authorized use only

Run Prism only against apps you own or have written permission to test. Prism attacks only this machine (`localhost`,
`127.0.0.1`, `::1`) and refuses any other address before anything is sent, even with `--allow-remote`. The one exception is a
staging copy you own: `prism staging allow` lets the request tool, the route matrix and locks reach one staging copy you own,
after a typed consent that expires. Prism never replays a recorded write. Use test accounts, never real ones.
Traps go only into your own app.

## Repository

| Path | What it is |
| --- | --- |
| [`runtime`](runtime) | The traps runtime for Node and Python |
| [`plugin/cli`](plugin/cli) | The `prism` command |
| [`plugin/mcp`](plugin/mcp) | The MCP server |
| [`plugin/claude-code`](plugin/claude-code) | The Claude Code plugin |
| [`plugin/loop`](plugin/loop) | The loop controller |
| [`scanner`](scanner) | The Python engine that plans traps and runs the attacks |
| [`runner`](runner) | The browser engine package and an optional attack runner image |
| [`examples`](examples) | Sample apps with deliberate flaws, and CI workflows |
| [`bench`](bench) | Benchmarks and their results |
| [`vendor`](vendor) | Third-party code Prism ships, under its own licence |

## License

Apache License 2.0. See [LICENSE](LICENSE) and [NOTICE](NOTICE). Third-party programs keep their own licences, listed in NOTICE.
