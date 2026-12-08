# Traps

> Plant decoys and honey credentials inside your own app, check and lock them, and get an alert at three levels when someone touches one.

A trap is a decoy Snare plants inside your own app: a route, a document, a key or login, a rabbit hole or a puzzle that no real user has a reason to touch. When someone touches one, it raises an alert while it is happening. Traps catch, slow down and throw off attackers, human or automated. A trap is an alarm, not a promise that an attacker is stopped.

## Try it on the sample

```bash
snare try --traps
```

Snare plans traps beside the routes of its own sample app, installs its runtime and wires it into a copy in a temporary folder (never your files). It checks each trap, sends one request to a decoy document and shows the alert that request raised, in plain words. No account, no key, no Docker. Add `--keep` to keep the trapped sample running in `./snare-sample`, so you can trip the traps yourself.

## The six kinds

| Kind | Level | What it is |
| --- | --- | --- |
| `decoy_route` | probe | A path named after your own API prefix and resources, like an old export or a backup, that no real page links to. |
| `decoy_document` | bait | A made-up config or env file, or a `.git/config`, holding honey credentials. |
| `honey_credential` | credential | An API key or a login that exists only as a decoy. Presenting the key, or signing in with the honey login name, raises a credential alert. |
| `rabbit_hole` | probe, then bait | Made-up 20-record pages behind a next cursor that never ends. The first page is a probe; page `bait_after` (default 5) is bait. It does not slow the answer. |
| `ai_checkpoint` | probe, then bait | A reconciliation puzzle. A GET returns instructions, records and a sealed cursor; the caller must POST a computed answer back, page after page. After `bait_after` correct answers (default 3) a bait alert tagged `ai_suspected` fires, with the time taken. It is a heuristic on the answers, not proof of what the caller is; like any bait alert, it can lead to a block when `SNARE_TRAPS_BLOCK=bait`. |
| `breadcrumb` | none of its own | A hint in an HTML comment, a script string or `robots.txt` that points at a decoy. |

Every honey value is derived at run time from one secret, `SNARE_TRAPS_SECRET`, and is not stored in your repository.

## Plant traps in your app

This works on whatever your AI just built or an app you already run, as long as its code is in the repository. Your coding agent can run these commands for you: the `snare` skill that `snare init` can add walks it through plan, install, verify and lock. Every `snare traps` command takes `--dir` (the repository; default this folder).

### snare traps plan

```bash
snare traps plan
```

Reads your routes and writes `snare.traps.toml`, with each trap named after your own API prefix and resources. Commit it and edit it if you like. It sends nothing over the network. `--app <name>` sets the app's name in alerts (default: the folder name). Run it again and it keeps the file you have.

`snare traps plan --check` writes nothing and exits 1 when a trap in the file clashes with a real route. Run it in CI, because the runtime cannot see your routes while the app runs.

### snare traps install

```bash
snare traps install
```

Copies one runtime file with no dependencies into your repository (Node: `snare-traps/snare-traps.mjs`; Python: `snare_traps.py`) and prints the lines to add. Snare does not edit your app's own files: ask your coding agent to add the lines. It detects your framework; `--framework` skips detection and takes `next`, `express`, `node`, `asgi`, `wsgi` or `python-http`. It also prints the breadcrumbs to place, and for a breadcrumb in `robots.txt` the `Disallow:` line to add.

Then set `SNARE_TRAPS_SECRET` in the app's environment from your own secret store: at least 32 bytes, for example the output of `openssl rand -hex 32`. Snare does not make or print one. Without it the traps stay off. The wiring is fail-open, so a broken trap setup does not take your app down.

### snare traps verify

```bash
SNARE_TRAPS_SECRET=<from your secret store> SNARE_TRAPS_SINK=memory npm run dev
snare traps verify --url http://localhost:3000
```

Checks every trap against the app running on your own machine, started with `SNARE_TRAPS_SINK=memory` and `SNARE_TRAPS_SECRET` set. It sends requests to each trap and reads the alert each one raised. Each trap reads PASS, FAIL or NOT CHECKED, with its reason. Without `--url` it reads `SNARE_APP_URL`. After the checks it runs the surface attack; `--no-attack` skips it.

Writes: the AI checkpoint and the honey login need POST requests, so they read NOT CHECKED until you set `SNARE_REQUEST_WRITES=yes` in your shell, for a test copy of your app. The honey login also needs a sign-in route in the plan. Run verify with blocking off: with blocking on, the honey key check blocks the verify session and the honey login check then fails.

To keep the secret from a coding agent, give it `SNARE_TRAPS_EVENTS_TOKEN` instead, the derived token that reveals no honey value. Under Next.js, verify needs a few more settings; see "Next.js and apps behind a proxy" in [self-hosting](self-host.md).

### snare traps lock

```bash
snare traps lock
```

Writes a test in `security-tests/` that keeps three things true: each trap fires; real pages point at no trap except the breadcrumbs in your plan, and walking them raises no bait or credential alert; and the limits hold. It holds no honey value. Commit it and run it in CI with the command `snare traps lock` prints, against a local copy started with `SNARE_TRAPS_SINK=memory` and `SNARE_TRAPS_SECRET` set. If you edit the test, `snare traps lock` leaves it alone and tells you.

What the lock does not cover: the honey login, and `SNARE_TRAPS=off`. `snare traps verify` checks the honey login, with writes on.

### snare traps list, rotate and test-alert

- `snare traps list` prints every trap: id, kind, level, path, on or off, and the technique ids it maps to. `--json` prints one JSON object.
- `snare traps rotate` changes every honey value by raising the version in `snare.traps.toml`. The new values apply after you run `snare traps install` again and redeploy. Old values still raise an alert if anyone uses them.
- `snare traps test-alert` sends one marked test alert to each outbound sink set in your shell (`SNARE_TRAPS_WEBHOOK`, or `SNARE_TRAPS_SPLUNK_URL` with `SNARE_TRAPS_SPLUNK_TOKEN`). It exits 1 when no outbound sink is set or a send fails.

Exit codes for `snare traps`: 0 done, 1 something needs attention (a clash, a failed check, an edited lock), 2 Snare could not start (no routes, a bad `snare.traps.toml`, no runtime installed).

## Alerts

Every alert names the trap, its level, the path and the visitor's address when it is known.

| Level | Raised when | Where it goes |
| --- | --- | --- |
| probe | Someone asked for a decoy path, the first rabbit hole page or the checkpoint | Your app's logs only |
| bait | Someone read a decoy document, followed a rabbit hole to page `bait_after`, or answered the checkpoint `bait_after` times | Your sinks |
| credential | Someone presented a honey key or signed in with the honey login | Your sinks |

The sinks, set in the app's own environment:

- `SNARE_TRAPS_WEBHOOK`: a Slack, Discord or any webhook address.
- `SNARE_TRAPS_SPLUNK_URL` and `SNARE_TRAPS_SPLUNK_TOKEN`: a Splunk HTTP collector.
- `SNARE_TRAPS_SINK=memory`: keeps alerts in memory, for checks on your own machine only. Do not set it on a deployed app.

Duplicates are dropped for 10 minutes, and at most 60 alerts go out a minute.

## Blocking

Blocking is off by default. `SNARE_TRAPS_BLOCK=bait` or `SNARE_TRAPS_BLOCK=credential` turns it on, and it then acts only on alerts at that level or above. `SNARE_TRAPS_BLOCK_MINUTES` sets how long a block lasts (default 60).

A shared address, such as a proxy or a CDN that many visitors sit behind, is not blocked by address or session: only the honey key used from it is. Blocks are kept per instance; on hosting with several instances, send the webhook alerts to your own firewall rule so one alert blocks everywhere. See [self-hosting](self-host.md) for `SNARE_TRAPS_TRUSTED_PROXIES`, `SNARE_TRAPS_CLIENT_IP_HEADER` and `SNARE_TRAPS_PLATFORM`.

## Good bots

The traps are built to leave search engines and other good bots alone. These are the mechanisms:

- Your pages do not link to decoys. The lock checks that real pages point at no trap except the breadcrumbs in your plan, which sit in an HTML comment, a script string or `robots.txt`.
- Every trap answer carries `x-robots-tag: noindex, nofollow`.
- For a breadcrumb in `robots.txt`, `snare traps install` prints the `Disallow:` line to add, which well-behaved crawlers follow.
- Probe alerts are only written to your logs: they are not sent out and do not block.
- Blocking is off by default; when on, it acts only on bait or credential alerts, and it does not block a shared address, only the honey key used from it.
- The AI checkpoint adds context to an alert (the tag `ai_suspected`, the time taken and the number of answers). It is a heuristic, not a verdict.

Snare does not check who a crawler is. In seven small test apps, the 63 scripted user flows those apps already had raised no alert with traps on, and 2,100 scanner-style requests raised no bait or credential alert (21 were logged as probes). The results are in the repository under `bench/deception/results/2026-12-04`.
