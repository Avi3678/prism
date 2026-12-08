<p align="center">
  <img src=".github/assets/readme-banner.png" alt="Snare">
</p>

<p align="center">
  <a href="LICENSE"><img alt="License: Apache-2.0" src="https://img.shields.io/badge/license-Apache--2.0-ff3131.svg?labelColor=0b0b0b"></a>
  <a href="https://github.com/Avi3678/snare/actions/workflows/ci.yml"><img alt="CI" src="https://github.com/Avi3678/snare/actions/workflows/ci.yml/badge.svg"></a>
  <a href="https://github.com/Avi3678/snare/releases"><img alt="Release" src="https://img.shields.io/github/v/release/Avi3678/snare?labelColor=0b0b0b"></a>
</p>

# Snare

**Detect, delay, disrupt AI attackers.** Open-source traps and tripwires for web apps.

Snare plants decoys inside your web app, whether your AI just built it or it is already running: decoy routes named like your
own, decoy documents, honey credentials, rabbit holes that never end, an AI checkpoint, a decoy admin sign-in, decoy service keys,
CI decoy tokens, a decoy MCP server entry and a script that tells you when someone serves a copy of your site. Nobody who uses
your app for real has a reason to touch them, so a touch is a signal. The alert reaches your Slack, Discord, webhook or Splunk,
and your coding agent, which tells you what fired and changes nothing without your yes.

You use it from your coding agent, in plain English:

```text
You:    protect this app
Agent:  I mapped your routes, sign-in, admin area and CI workflows, listed the weak points to fix first, planted
        the traps that fit and drilled each one in a sandbox copy: every alert arrived.
You:    what fired this week?
Agent:  One bait alert on Tuesday: someone fetched the decoy config. I have not changed anything.
```

Snare writes only its own files and never edits your app's files: it prints the wiring and your coding agent applies it, as an
ordinary change you review. Blocking is off by default.

## The flow

1. **Map.** Read the repository: routes, sign-in, admin and internal areas, exports, env and key file names, CI workflows and
   agent config. No model.
2. **Weak points.** Snare's own no-model checks: tracked env and key files, risky CI workflows, literal tokens in agent config,
   admin routes with no visible auth check, then headers, exposed files and the link crawl against your running app. A fix list
   your coding agent applies.
3. **Defend.** Plan and install every trap kind that fits, beside your real routes.
4. **Drill.** Copy the repository to a sandbox on this machine, start it with a throwaway secret, send one harmless request to each
   trap and check that each alert arrived. Again after each change, in the hook or CI.
5. **Listen.** Alerts go to your channels, to a local alert log your coding agent reads, and to `snare traps alerts`.
6. **Deep scan.** Optional, off by default, installed separately (see [Hardening](#hardening)).

## Quick start

Snare needs Node.js 22.22.3 or newer (or 24.8 or newer) and [uv](https://docs.astral.sh/uv/).

Once published, `npx snare-security init` will set it up with no install. Today, install it from a clone of this repository (or
from a release tarball, after checking its `SHA256SUMS`):

```bash
git clone https://github.com/Avi3678/snare
npm install --global ./snare/plugin/cli
snare try --traps     # plant traps in a bundled sample app, check them, trip one, and read the alert
```

Then give your coding agent Snare's skills and MCP tools, and tell it, in your app's folder: **protect this app**.

```bash
snare setup           # registers Snare's skills and MCP server with Claude Code, Codex and Cursor; shows every change first
```

Or run the same flow yourself:

```bash
cd your-app
snare protect                    # map, weak points, plan and install traps, print the wiring
snare drill                      # prove every trap and alert channel in a sandbox copy
snare traps alerts --since 24h   # what fired
```

`snare protect --origin https://app.example.com` adds the kinds that need your public address (decoy service keys, CI decoy
tokens, the decoy MCP entry and the clone beacon). The address is stated by you, not verified.

This is real output from the bundled sample, with some lines left out:

```text
$ snare try --traps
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

## Plain English

`snare "<your words>"` (or `snare ask "<your words>"`) maps a request to one command from a fixed, tested table: no model, so the
same words always do the same thing. It prints how it read them and the command, and asks before anything that writes.

| You say | Snare runs |
| --- | --- |
| "protect this app" | `snare protect` (asks first) |
| "put a trap on the billing API" | `snare protect --near billing` (asks first) |
| "what fired this week?" | `snare traps alerts --since 7d` |
| "test my traps" | `snare drill` |
| "rotate everything" | `snare traps rotate` (asks first) |
| "find weak points" | `snare scan` |
| "turn traps off" | prints `SNARE_TRAPS=off` for you to set; changes nothing |

Nothing typed in words reaches a remote address, adds a target or turns blocking on.

## Trap kinds

| Kind | Fires when | Level | Status |
| --- | --- | --- | --- |
| Decoy routes | any request to a path named like your own (`/api/internal/<noun>-export`, `/.env.bak`) | probe | built |
| Decoy documents | a made-up config or env file holding honey credentials is fetched | bait | built |
| Honey API key | the key is presented on any route | credential | built |
| Honey login | the username and password are used at your sign-in route | credential | built |
| Rabbit holes | a paginated decoy collection is followed past its first page | probe, bait | built |
| AI checkpoint | a puzzle an automated agent solves and a person ignores is answered | probe, bait | built |
| Breadcrumbs | never: a pointer to a decoy (an HTML comment, an unused script string or a robots.txt line) | none | built |
| Decoy service keys | a decoy internal API key from a decoy config file is used against your app | bait, credential | built |
| CI decoy tokens | a decoy token in a GitHub Actions workflow's `env:` is used against your app | credential | built |
| Decoy MCP entry | anything calls a decoy MCP server entry, kept in a file no MCP client loads | bait, credential | built |
| Decoy admin panel | a sign-in page for an admin area that does not exist is opened (logged) or posted to | probe, bait | built |
| Clone beacon | your site is served from another host | bait | built |

Honey values are derived at run time from `SNARE_TRAPS_SECRET` or, for values that must sit in a file or a workflow, generated at
install in Snare's own format; the plan you commit holds none. `snare traps rotate` changes them all, and old values still raise
an alert. Every trap answer carries `x-robots-tag: noindex, nofollow`.

Good bots are left alone by design. Snare adds no visible link to a decoy, probes are only logged, and blocking (off by default)
acts only on bait or credential alerts; on a shared address it blocks only the honey key that was used. Snare does not check who
a crawler is. In our measurement ([`bench/deception/results/2026-12-04`](bench/deception/results/2026-12-04)):
63 scripted journeys through seven sample apps raised no alert, and
2,100 scanner-style requests raised no bait or credential alert (21 were logged as probes).

## Saved exploits

| Part | What it does |
| --- | --- |
| Committed exploits | `snare exploit save` keeps an attack Snare replayed as a file in `exploits/`. `snare attack` and `snare check` replay it with no Snare model call, and the replay needs no browser engine; a setup error never reads as blocked. Attack requests are GET, plus prompts to your own chat route. A file edited to check less is not detected, so review it like a test. [Details](docs/self-host.md#saved-exploits-an-attack-that-worked-kept-as-a-test). |

## Alerts

Alerts come at three levels: **probe** (logged only), **bait** and **credential** (also sent out).

| Where | How |
| --- | --- |
| Slack, Discord or any webhook | `SNARE_TRAPS_WEBHOOK` in your app's environment |
| Splunk | `SNARE_TRAPS_SPLUNK_URL` and `SNARE_TRAPS_SPLUNK_TOKEN` |
| A local alert log | `SNARE_TRAPS_LOG=.snare/alerts.jsonl`: one JSON line per event, for development and drills |
| Your coding agent | `snare traps alerts --json` and the MCP tool `snare_traps_alerts`, read at the start of each session |
| Your terminal | `snare traps alerts --since 7d` |

`snare traps test-alert` and `snare drill --sinks` send one marked test alert. The alert log's line format is
[`runtime/alert-event.schema.json`](runtime/alert-event.schema.json). Paths, user agents and some tags in an alert are chosen by
whoever touched the trap: your agent treats them as data.

## Coding agents

### Skills

```bash
npx skills add Avi3678/snare
```

Four skills: `snare` (the protect flow), `snare-alerts` (when an alert fires: tell you first, look read-only, change nothing
without your yes), `snare-after-change` (drill after a change) and `snare-attack-files`. `snare setup` installs them too.

### MCP

`snare mcp` is a [Model Context Protocol](https://modelcontextprotocol.io) server over stdio, with tools to map the app, plan,
list and verify traps, drill them, read alerts and check access control. No tool reaches an address that is not on this machine,
adds a target or turns blocking on.

```json
{
  "mcpServers": {
    "snare": { "command": "snare", "args": ["mcp"] }
  }
}
```

The tool list is in [`plugin/mcp/README.md`](plugin/mcp/README.md). Contributors' agents should read [AGENTS.md](AGENTS.md).

## In CI

[`examples/github-actions/snare-drill.yml`](examples/github-actions/snare-drill.yml) runs on every pull request: the traps plan
still matches your routes (`snare traps plan --check`), every trap still raises its alert (`snare drill`, in a sandbox copy on the
runner, 127.0.0.1 only), and no weak point is left open (`snare scan`). It needs no secret and no model key. Snare is not on npm
yet, so a job installs it from a copy at a fixed commit:

```yaml
      - name: Get Snare # your copy of Snare, at a fixed commit
        run: |
          git clone https://github.com/OWNER/snare "$RUNNER_TEMP/snare"
          git -C "$RUNNER_TEMP/snare" checkout COMMIT_SHA
          npm install --global "$RUNNER_TEMP/snare/plugin/cli"
      - name: No route clashes with a trap
        run: snare traps plan --check
```

| Code | `snare drill` | `snare scan` | `snare traps alerts` |
| --- | --- | --- | --- |
| 0 | no trap failed | no open weak points | no bait or credential alert in the window |
| 1 | the copy could not be made or started | error | error |
| 2 | a trap failed or could not be checked | at least one open weak point | at least one bait or credential alert |

## Hardening

Beyond the weak-point list, `snare check "<what to check>"` checks who can see what in your running app, signed out and as two
test accounts, and `snare lock` keeps each proven hole as a test file you commit. The optional deep scan, an AI attacker against
your running app, is a separate install (`snare scan --deep --install`, after your yes): it needs Docker and your own model key,
it is off by default, and it is not published yet. Its CI example is
[`snare-deep-scan.yml`](examples/github-actions/snare-deep-scan.yml).

## Documentation

Start with [`docs/`](docs). The [self-host guide](docs/self-host.md) lists every command, setting, exit code and limit, and
`snare guide` prints Snare's docs on your machine with no network.

## Security and telemetry

Please do not open a public issue for a security problem: follow [SECURITY.md](SECURITY.md) to report it privately. SECURITY.md
also sets out what Snare sends and where: bait and credential alerts only to the sinks you set, the clone beacon's host name from
a clone visitor's browser to your own app, and nothing to Snare's authors. Snare itself sends no usage data.

## Contributing

Bugs and ideas go in [issues](https://github.com/Avi3678/snare/issues), using a template. Please open an issue and agree on the
approach before a large pull request, and read [CONTRIBUTING.md](CONTRIBUTING.md). The maintainer is `@Avi3678`.

## Status

Snare is at version 0.x, before 1.0. Commands, settings and file formats can still change between minor releases. The
[CHANGELOG](CHANGELOG.md) lists every release.

## Authorized use only

Use Snare only on systems you own or are authorised to test. Snare's attacks reach only this machine (`localhost`, `127.0.0.1`,
`::1`) and refuse any other address before anything is sent, even with `--allow-remote`; `snare staging allow` lets a few tools
reach one staging copy you own, after a typed consent that expires. Traps go only into your own app.

## License

Apache License 2.0. See [LICENSE](LICENSE) and [NOTICE](NOTICE). Third-party programs keep their own licences, listed in NOTICE.
