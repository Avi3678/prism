# Install

> Install the `prism` command from the tarball you were given or a copy of the Prism repository, then check this machine with `prism doctor`.

Everything runs on your machine. A hosted version is coming soon.

Node check: `node -v` must print v22.22.3 or newer on 22, or v24.8 or newer. On a Mac with an older Node first on PATH, run `export PATH=/usr/local/bin:$PATH` in that terminal if Node 24 is installed there.

## What you need

- Node.js 22.22.3 or newer on Node.js 22, or 24.8 or newer, with npm. This is the browser engine's own requirement. On Windows, use WSL.
- [uv](https://docs.astral.sh/uv/) for Prism's Python engine. The first run sets up its packages from the engine's lock file.
- A copy of the Prism repository, or the `prism-security-0.2.0.tgz` file. The command runs the engine from the same copy.
- Your app running, usually on `localhost`. Two test accounts in it, A and B, that hold different data, are needed only for cross-account checks.

## Install the command

From the folder that holds your copy of the repository:

```bash
npm install --global ./prism/plugin/cli
```

This links the `prism` command to your copy and downloads nothing. An alias works too:

```bash
alias prism="node /path/to/prism/plugin/cli/prism.mjs"
```

## From a file you were given

If you were given `prism-security-0.2.0.tgz`, you do not need the repository. Install it:

```bash
npm install --global ./prism-security-0.2.0.tgz
```

On a Mac whose npm folder needs an administrator password, install into a folder of your own instead, and put its `bin` folder on your PATH:

```bash
npm install --global --prefix ~/prism-cli ./prism-security-0.2.0.tgz
export PATH=$HOME/prism-cli/bin:$PATH
```

or run it once without installing:

```bash
npx ./prism-security-0.2.0.tgz try
```

From your app's folder, set it up and run a first attack in one command, with no install. `npx` takes a path that starts with `./` only from the folder that holds the file, so from any other folder name the package explicitly:

```bash
cd your-app
npx --package /full/path/to/prism-security-0.2.0.tgz prism init
```

## What the first run downloads

On a Mac with Apple silicon and nothing cached, `prism init` in a small app folder (no test accounts, no model) downloads about 230 MB, nothing in your repository: gitleaks and osv-scanner (74 MB together), Prism's engine packages (44 MB), and a Python with its package cache, fetched by uv (about 112 MB). That figure is without the browser engine, which is about 460 MB. `prism try` and test accounts need it, and the signed-out checks use it to open your app like a visitor: for a first attack in a terminal `prism init` asks before installing it, and you can say no. With `--yes` it is installed only with `--install`. A tool already on your PATH is not downloaded again.

## Check this machine

```bash
prism doctor
```

`prism doctor` prints one table. Required rows: Node.js, uv, Prism's Python engine and the headless Chromium shell. Optional rows: gitleaks, osv-scanner and trivy, the programs for lanes that are coming soon, your model choice (none is fine), test accounts A and B (names only, never values), and whether git tracks `.prism/local.env`. Each row is OK, MISSING or NOT NEEDED, with the fix on the same line.

It sends nothing over the network and installs nothing. It exits 0 when every required row is OK and 2 when one is missing. `prism doctor --json` prints the same result as JSON; it holds names and never values, so you can paste it into a bug report.

## What Prism installs, and only after you agree

`prism init` offers to install the browser engine, the headless Chromium shell and, for a model choice (coming soon), the model's package, in Prism's own folder, never in your repository. Each install happens only after you agree, and `prism attack` offers the same installs on its first run. Prism never installs a scanner without your yes (see [scanner lanes](lane-scanners.md)).

Prism can also fetch a few open-source programs for you, into its own per-user folder (never your repository), and only after the Changes list and an explicit yes (`--yes` is that yes): `uv` (offered by `prism try` when it is missing), and, with `prism init`, gitleaks and osv-scanner by default in a terminal (the two lanes its first attack uses), or any of uv, gitleaks, osv-scanner and trivy you name with `--tools`. Each is a pinned release. Prism downloads it, computes its SHA-256 and compares it with the one pinned in `tools.lock.json`; a file that differs is thrown away, and nothing downloaded runs before that check. A program already on your PATH is left alone, and one you installed yourself always wins.

## Agent skills

`prism init` can add two skills for your coding agent: `prism` (run Prism, read the verdict, fix and rerun) and `prism-attack-files` (write attack files for your app from its routes). Both point to `prism guide` for detail. In a terminal they are in the Changes list for `.agents/skills` (Codex, Cursor and other agents) and `.claude/skills` (Claude Code), written only after you answer yes; `--skills none` leaves them out. With `--yes`, add `--skills .agents/skills,.claude/skills` to get them. They are new files: `prism init` never changes a file that is already there. If `AGENTS.md` or `CLAUDE.md` exists, Prism prints the one line to add to it yourself.

## Claude Code hook and MCP (coming soon)

With `--skills .claude/skills`, `prism init` also writes `.claude/settings.json` (a Claude Code Stop hook, coming soon) and `.mcp.json` (an MCP entry, coming soon), each only when the file does not exist. Set `PRISM_LOOP=off` to turn the hook off.

## Read these docs offline

`prism guide` lists these pages and `prism guide <page>` prints one, with no network.
