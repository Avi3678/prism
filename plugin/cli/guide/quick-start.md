# Quick start

> Run `prism try` to watch Prism find a leak, pass the right fix and catch a fix that locks the owner out, with no account, key or setup.

Prism sets [traps](traps.md) inside whatever your AI builds, or the app you already run: your coding agent or you plan them from your routes, install, verify and lock them. It also attacks your running app on this machine the way an attacker would, and checks the fix. `prism try --traps` shows a trap fire on a sample app; `prism try` shows the attack.

## Try it

[Install the command](install.md) first, then run:

```bash
prism try
```

If you were given the file `prism-security-0.2.0.tgz`, you need no install: `npx ./prism-security-0.2.0.tgz try`, from the folder that holds the file.

`prism try` starts a small sample invoices app on 127.0.0.1 and attacks it three times with the crawl, with no account, no key and no model:

| Run | The sample app | Expected verdict |
| --- | --- | --- |
| 1 | As shipped: account B can read account A's invoice | HOLD |
| 2 | With the correct fix | CLEAR |
| 3 | With a fix that refuses the owner too | HOLD |

It works in a temporary folder and writes nothing where you run it. Nothing leaves this machine except the one-time downloads: it installs the browser engine on its first run (about 460 MB on disk on macOS arm64). `--yes` installs what is missing without asking. Exit code 0 means the three runs behaved as expected, so it also checks your install; 1 means they did not, and 2 means it could not start.

## Keep the sample and drive it yourself

```bash
prism try --keep
```

After a Changes list and your yes, this copies the sample into `./prism-sample`, starts it on a free port and keeps it running until you press Ctrl+C. It writes the sample's two test accounts and its address into `./prism-sample/.prism/local.env`, which stays out of git. In a second terminal:

```bash
cd prism-sample
prism attack
```

Prism uses the saved address, finds the leak and prints a finding id such as `f-9426aaa`. Open `server.py`, find the line that checks `invoice["owner"]`, make it check the owner (the comment above it says how), and save: the sample restarts by itself. Then `prism rerun f-9426aaa` should say the finding no longer reproduces, and `prism attack` should say CLEAR. A fix that refuses the owner too makes `prism attack` say HOLD with "Breaks regular use". See [rerun](rerun.md).

## Your own app

Start your app, then in its folder run the one command:

```bash
cd your-app
prism init
```

`prism init` looks for your running app (first on the ports your project's own files name, then on the usual local ports; it asks once for the address if it finds none, and with `--yes` prints the exact command to run once the app is started), asks which model to use (keep None, which is preselected and needs no sign-in; model choices are coming soon), lists every change including "Run a first attack", and takes one yes. It then writes the files, fetches the pinned tools it needs and attacks your app signed out. It asks no account question. In a terminal it asks before installing the browser engine, which the signed-out checks use to open your app like a visitor and see the pages and data requests that appear only after JavaScript runs. If you say no, the attack still runs and says what it could not explore; `prism init --yes --install` installs it later.

The first screen ends in INCOMPLETE (or HOLD if something serious is exposed), because the cross-account checks need test accounts. Add them later in your own terminal with `prism init --accounts`. `prism init --no-run` skips the first attack. If your app signs in through a JSON route instead of a form, or keeps a token, see "Apps that sign in through an API or keep a token" in `prism guide self-host`.

## Attack your own app

```bash
cd your-app
prism doctor
prism init --url http://localhost:3000 --accounts
prism attack
```

1. `prism doctor` checks this machine and prints the fix for anything missing. It sends nothing over the network and installs nothing.
2. `prism init` asks for a model (keep None; model choices are coming soon), lists every change and writes nothing until you say yes. Add `--accounts` to type two test accounts, A and B, in your own terminal. It can also save your app's address (`--url`) and fetch pinned tools (`--tools`).
3. `prism attack` attacks your app from this machine and prints a compact screen, then one [verdict](verdict.md). `prism init --url` saves your app's address so you do not type it each time; you can still pass `--url` yourself.

With no model, `prism attack` runs the [crawl](lane-crawl.md): a limited first pass that needs no key. `prism attack --dry-run` shows what would run and sends nothing.

## With a coding agent

Run `prism agent-prompt` and paste what it prints into your coding agent. The agent runs `prism init --yes` and, only if you want cross-account checks, asks you to type the test accounts in your own terminal, so passwords never pass through the chat. To give your agent Prism's skills as well, run `prism init` with `--skills`; with `.claude/skills` it also writes a Claude Code hook (coming soon) and an MCP entry (coming soon). See [install](install.md) and [CI and agents](ci.md).

## Set traps

`prism try --traps` plants traps in Prism's own sample app, checks each one and shows the alert one request to a decoy raises. To plant them in your own app, see [traps](traps.md).
