# Security policy

Prism is a security tool, so a problem in Prism itself matters a great deal. This page says how to report one, which versions get
fixes, and the trust model: what Prism trusts, what it treats as hostile, what it sends where, and what it does not try to do.
Every rule below is what the code does today; where this page and the code disagree, the code wins and this page is a bug.

## Reporting a vulnerability

Please do not open a public issue. Report it privately through GitHub: open this repository's **Security** tab and choose
**Report a vulnerability** (https://github.com/Avi3678/prism/security/advisories/new). Include what you found, how to reproduce
it, the version or commit, and what an attacker could do with it. Anything that lets a page, a visitor, a model or a committed
file act with more authority than this page grants it is in scope.

You get an acknowledgement within 5 business days and a fix or a written plan within 30 days. We keep you updated while we work
on it and credit you in the advisory unless you ask us not to.

## Supported versions

Prism is before 1.0. Only the latest release gets fixes; a fix ships as a new release, and older releases are not patched. Please
check that the problem still happens on the latest release, or on `main`, before you report it.

## Scope

In scope: the code in this repository: the `prism` command (`plugin/cli`), the MCP server (`plugin/mcp`), the Claude Code plugin
(`plugin/claude-code`), the loop (`plugin/loop`), the traps runtime (`runtime/`), the engine (`scanner/`), the runner image files
(`runner/`), the CI workflows in `examples/github-actions` and the benchmark harness.

Out of scope: the third-party programs Prism runs and the vendored copy in `vendor/` (report those to their own projects as
well, and tell us if Prism's use of them makes the problem worse), the deliberate flaws in the sample apps under `examples/`, and
findings that need access an attacker would not have.

## Trust model

### What Prism trusts

Everything in your repository and your shell runs with your own authority, with no sandbox in between:

- **Your settings and attack files:** `prism.scope.toml`, `prism.policy.toml`, `prism.traps.toml` and the files in `attacks/`.
  They narrow what a run may touch. No file in the repository can allow a remote address.
- **Saved exploits and locks:** the files in `exploits/` and `security-tests/` are replayed or run as written. Review a change to
  them like a change to a test. `fix-guard` refuses a fix that edits them, but it does not read what the fix does to your app code.
- **The traps runtime:** `prism traps install` copies `prism-traps/prism-traps.mjs` (Node) or `prism_traps.py` (Python) into your
  repository. Once wired, it runs inside your app with your app's authority. It has no dependencies, and the wiring is fail-open:
  if it cannot load, your app runs as before.
- **Your environment:** `PRISM_TRAPS_SECRET`, sink addresses, `PRISM_REQUEST_WRITES` and `.prism/local.env` (written by
  `prism init` with mode 600, never through a link and never when git tracks it) are set by you and trusted as set.

### What Prism treats as untrusted

- **Your app's answers.** Pages and responses are evidence, never instructions. A finding is proven only by Prism's own replay,
  when the data comes back to the wrong account. A suspect from a model or an imported report stays "suspected, not proven" and
  keeps the run INCOMPLETE, never CLEAR.
- **Coding agents and models.** The traps, request, matrix, race and lock tools refuse a call with an unknown argument. Every MCP tool that takes an address refuses
  one that is not on this machine, no MCP tool passes `--allow-remote`, and no MCP tool starts the AI attacker. A write through the
  request tool is refused unless the person set `PRISM_REQUEST_WRITES=yes` in their own shell or untracked `.prism/local.env`;
  no tool argument can turn it on. Prism signs in itself and never returns a cookie, token or password to the agent.
- **Visitors who reach a trap.** A trap answers with inert text and JSON holding made-up values: at most 16 KB per answer, at
  most 200 trap answers per visitor per hour and 50 per instance per second. Nothing is run on or sent to a visitor's machine
  beyond the HTTP answer. A request header is not read for the visitor's address unless you name a trusted proxy or platform.

### Which addresses Prism may reach

- Every attack command (`attack`, `check`, `rerun`, `recheck`, `crowd`, `exploit`, `signin`, every lane and the browser inside
  them) refuses any address that is not on this machine (`localhost`, names ending in `.localhost`, `127.0.0.1`, `::1`) before
  anything is sent, even with `--allow-remote`. The check is in `scanner/src/prism_scanner/local_target.py`.
- Only `prism request`, `prism matrix` and locks may reach one remote staging copy, after `prism staging allow`. That command
  needs your own terminal and a sentence you type word for word. It saves the consent outside the repository, in
  `~/.config/prism/staging/` with mode 600, with an end date at most 30 days away.
- Prism never replays a recorded write. While an attack is recorded, the model uses your app as account A would and may submit
  forms, so use test accounts and test data.

### Secrets

- Test account passwords are typed hidden in your own terminal (`prism init --accounts` refuses without one), so they never pass
  through a chat.
- Reports, fix briefs, MCP answers and the screen never hold a password, key or header value: Prism masks every value it knows,
  and skips writing a report that would hold one.

### Honey values

- Every honey value is derived at run time with HMAC-SHA256 keyed by `PRISM_TRAPS_SECRET` (at least 32 bytes; traps stay off
  without it). The honey API key, the honey login's name and password, and the checkpoint's sealed cursors all come from it.
- No honey value is stored in the repository. `prism.traps.toml` and the installed plan hold trap ids, paths, a key prefix and a
  version, never a value. `prism traps rotate` raises the version, which changes every value; honey API keys from older versions
  still raise an alert.
- `prism traps verify` and the trap lock need only `PRISM_TRAPS_EVENTS_TOKEN`: the first 32 hex characters of HMAC-SHA256 of the
  text `events-token` keyed with the secret. It reveals no honey value. Give a coding agent that token, never the secret.
- Without that token, the local alerts endpoint answers exactly as a path your app does not have, so a visitor cannot tell the
  traps are installed.

### What traps send, and where

- **Every alert** is printed to your app's stdout as one JSON line in the OCSF Detection Finding shape: the trap id, level,
  method, path, the visitor's address when known, the user agent (up to 256 characters), a session hash, tags and ATT&CK
  technique ids. Your logs therefore hold visitor addresses and user agents. The alert line holds no honey value and never your
  secret.
- **Probes** go to stdout only.
- **Bait and credential alerts** also go to the sinks you set: `PRISM_TRAPS_WEBHOOK` (Slack and Discord get one line of text with
  the level, what happened, the trap id, the path and the address; any other webhook gets the full event as JSON) and the Splunk
  collector at `PRISM_TRAPS_SPLUNK_URL` with `PRISM_TRAPS_SPLUNK_TOKEN`.
- A sink must be `http` or `https`. A sink on a private or loopback address is refused unless you set
  `PRISM_TRAPS_ALLOW_PRIVATE_SINK=yes`. Redirects are not followed, each send gives up after 2 seconds, the same alert from the
  same visitor is dropped for 10 minutes, and at most 60 alerts go out a minute.
- `PRISM_TRAPS_SINK=memory` keeps alerts in memory for checks on your own machine. Its endpoint answers only a raw loopback
  connection with no forwarding header and the events token. Never set it on a deployed app.
- **Blocking** is off unless you set `PRISM_TRAPS_BLOCK` to `credential` or `bait`. Then it acts only on alerts at that level or
  above. On a shared address (a proxy or CDN) it blocks only the honey key that was used, not the address. With `bait`, a solved
  AI checkpoint counts as a bait alert and can lead to a block.

### Outbound connections

Prism sends no telemetry and no crash reports. The `prism` command connects to:

- the app under test on this machine, and one staging copy only as described above;
- Python packages and the headless browser, downloaded on first run;
- pinned, checksum-checked releases of optional tools, only after you agree;
- the model provider you choose, for agent steps and, once you turn it on with a spending cap, the AI attacker; your app's pages
  and answers go to that provider;
- an online advisory database, when you run the dependency lane: your dependency names and versions leave this machine (Prism
  prints a line saying so first), and `offline = true` in `prism.scope.toml` stops it;
- the sign-in page of a model subscription you choose.

The traps runtime connects only to the sinks you set. Of the third-party tools Prism runs, the config scanner keeps its own
update and usage checks.

## Known non-goals and limits

- Prism does not check who a crawler is. The AI checkpoint is a heuristic on the answers, not proof of what the caller is.
- A CLEAR verdict means no finding on what Prism could reach. It is not a statement that the app has no holes. There are no
  results of Prism against real AI attackers yet.
- A direct visitor can add an `X-Forwarded-For` header to count as shared and so escape address and session blocks; the honey-key
  block still applies. Blocks are per instance: on hosting with several instances, send alerts to your own firewall rule.
- Under Next.js without `PRISM_TRAPS_CLIENT_IP_HEADER`, alerts carry no visitor address and address blocks never apply.
- The runtime cannot see your routes at run time. Run `prism traps plan --check` in CI to catch a new route that clashes with a
  trap.
- The staging consent's terminal check catches mistakes. It does not stop a program running as you with a shell, so do not give
  a coding agent a shell where you use staging mode.
- A name ending in `.localhost` is treated as this machine, but a resolver can still point it elsewhere.
- The fence around the AI attacker's sandbox has been tested only with a stand-in for Docker, never against a real Docker.
- Prism does not redact your app's own logs.

## Testing rules

Only test Prism on machines and apps you own or have written permission to test.
