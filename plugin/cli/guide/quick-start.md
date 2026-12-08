# Quick start

> Tell your coding agent "protect this app": Snare maps your app, lists weak points with no model, plants traps that alert when touched, and drills them.

Snare sets [traps](traps.md) inside whatever your AI builds, or the app you already run: decoy routes and documents, honey credentials, rabbit holes, an AI checkpoint and breadcrumbs. A real user never touches them; whoever does raises an alert in your channels and in your coding agent. Snare writes only its own files and never edits your app's files: your coding agent applies the wiring it prints.

## Protect your app

Tell your coding agent, in plain words:

```text
protect this app
```

The agent asks you first, then runs `snare protect`: it maps your routes, sign-in, admin area, config files and CI workflows, writes a list of weak points with no model (`.snare/weak-points.md`), plans and installs the traps that fit, and prints the wiring. The agent applies the wiring and the fixes, then runs `snare drill`, which starts a sandbox copy of your app on this machine, sends one harmless request to each trap and checks that each alert arrived. Later, ask it "what fired this week?": it reads `snare traps alerts` and changes nothing without your yes.

To give your coding agent Snare's skills, run `snare setup`: it registers them with Claude Code, Codex and Cursor and shows every change first. The MCP tools are coming soon. Once published, `npx snare-security init` will set Snare up with no install; today, [install the command](install.md) from a copy of the repository or the tarball you were given.

By hand, the same flow is:

```bash
cd your-app
snare protect
snare drill
snare traps alerts --since 24h
```

`snare "<your words>"` reads a plain-English request, such as `snare "put a trap on the billing API"`, prints the command it maps to and asks before anything that writes.

## See a trap fire

```bash
snare try --traps
```

This plants traps in Snare's own sample app, checks each one and shows the alert one request to a decoy raises. It writes nothing where you run it.

## Access-control checks (optional)

Snare also checks who can see what in your running app, with no model by default.

### Try it

[Install the command](install.md) first, then run:

```bash
snare try
```

If you were given the file `snare-security-0.2.0.tgz`, you need no install: `npx ./snare-security-0.2.0.tgz try`, from the folder that holds the file.

`snare try` starts a small sample invoices app on 127.0.0.1 and attacks it three times with the crawl, with no account, no key and no model:

| Run | The sample app | Expected verdict |
| --- | --- | --- |
| 1 | As shipped: account B can read account A's invoice | HOLD |
| 2 | With the correct fix | CLEAR |
| 3 | With a fix that refuses the owner too | HOLD |

It works in a temporary folder and writes nothing where you run it. Nothing leaves this machine except the one-time downloads: it installs the browser engine on its first run (about 460 MB on disk on macOS arm64). `--yes` installs what is missing without asking. Exit code 0 means the three runs behaved as expected, so it also checks your install; 1 means they did not, and 2 means it could not start.

### Keep the sample and drive it yourself

```bash
snare try --keep
```

After a Changes list and your yes, this copies the sample into `./snare-sample`, starts it on a free port and keeps it running until you press Ctrl+C. It writes the sample's two test accounts and its address into `./snare-sample/.snare/local.env`, which stays out of git. In a second terminal:

```bash
cd snare-sample
snare attack
```

Snare uses the saved address, finds the leak and prints a finding id such as `f-9426aaa`. Open `server.py`, find the line that checks `invoice["owner"]`, make it check the owner (the comment above it says how), and save: the sample restarts by itself. Then `snare rerun f-9426aaa` should say the finding no longer reproduces, and `snare attack` should say CLEAR. A fix that refuses the owner too makes `snare attack` say HOLD with "Breaks regular use". See [rerun](rerun.md).

## Your own app

Start your app, then in its folder run the one command:

```bash
cd your-app
snare init
```

`snare init` looks for your running app (first on the ports your project's own files name, then on the usual local ports; it asks once for the address if it finds none, and with `--yes` prints the exact command to run once the app is started), asks which model to use (keep None, which is preselected and needs no sign-in; model choices are coming soon), lists every change including "Run a first attack", and takes one yes. It then writes the files, fetches the pinned tools it needs and attacks your app signed out. It asks no account question. In a terminal it asks before installing the browser engine, which the signed-out checks use to open your app like a visitor and see the pages and data requests that appear only after JavaScript runs. If you say no, the attack still runs and says what it could not explore; `snare init --yes --install` installs it later.

The first screen ends in INCOMPLETE (or HOLD if something serious is exposed), because the cross-account checks need test accounts. Add them later in your own terminal with `snare init --accounts`. `snare init --no-run` skips the first attack. If your app signs in through a JSON route instead of a form, or keeps a token, see "Apps that sign in through an API or keep a token" in `snare guide self-host`.

## Attack your own app

```bash
cd your-app
snare doctor
snare init --url http://localhost:3000 --accounts
snare attack
```

1. `snare doctor` checks this machine and prints the fix for anything missing. It sends nothing over the network and installs nothing.
2. `snare init` asks for a model (keep None; model choices are coming soon), lists every change and writes nothing until you say yes. Add `--accounts` to type two test accounts, A and B, in your own terminal. It can also save your app's address (`--url`) and fetch pinned tools (`--tools`).
3. `snare attack` attacks your app from this machine and prints a compact screen, then one [verdict](verdict.md). `snare init --url` saves your app's address so you do not type it each time; you can still pass `--url` yourself.

With no model, `snare attack` runs the [crawl](lane-crawl.md): a limited first pass that needs no key. `snare attack --dry-run` shows what would run and sends nothing.

## With a coding agent

Run `snare agent-prompt` and paste what it prints into your coding agent. The agent runs `snare init --yes` and, only if you want cross-account checks, asks you to type the test accounts in your own terminal, so passwords never pass through the chat. To give your agent Snare's skills as well, run `snare init` with `--skills`; with `.claude/skills` it also writes a Claude Code hook (coming soon) and an MCP entry (coming soon). See [install](install.md) and [CI and agents](ci.md).
