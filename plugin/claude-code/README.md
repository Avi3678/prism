# Snare for Claude Code

Records which files each Claude Code session changes in `.agent-trace/<session>.json`. Commit the folder with your
changes; Snare reads it on the pull request and attributes the change to Claude Code and the exact model.

Install from this repository's folder with Claude Code's plugin commands. The record hook only writes the record file in your repository;
the Snare check below sends your changed files to your Snare, and only once you set it up.

## The local loop

Until the hosted check is live, use the local loop: `snare init --skills .claude/skills` writes a Stop hook (`.claude/settings.json`) that runs `snare hook claude-code` when the agent finishes, and `.mcp.json` for `snare mcp`, each only when the file is absent. The hook runs `snare check` on what changed against the address saved with `snare init --url`, with no model unless `SNARE_LOOP_MODEL_CALLS` raises it, holds the agent only on HOLD (3 rounds at most), and never when Snare could not run. It is built and tested with stand-ins, and has not been run inside Claude Code itself yet (see `snare guide ci`).

## The Snare check

This check calls a Snare server. The hosted one is not live yet, so the check stays off. Until then, run `snare attack` yourself.

When the agent tries to finish, Snare checks only what it changed (secrets, risky packages, your house rules) and, if something is
wrong, tells the agent what to fix before it can finish. It never blocks for more than 3 rounds, never blocks when Snare cannot be
reached, and only the changed files leave your machine.

1. Create a token in Snare (Setup) and save it to `~/.snare/token` or set `SNARE_TOKEN`.
2. Save your Snare address to `~/.snare/url` or set `SNARE_URL`. The Setup page gives you both commands. Without an address the check stays off.
3. Turn the check off for one repository with `{"loop": false}` in `.snare.json`, or everywhere with `SNARE_LOOP=off`.

The round counter for each session lives in `~/.snare/loops/`, outside your repository.

## When a session starts

The plugin asks Snare what this agent should know before it writes code: the house rules your team turned on, and the
agent's own past mistakes in this repository with the fix for each. Claude Code adds that to the agent's context. An
agent that has never slipped here gets only the rules; with no rules and no history, nothing is added. If Snare cannot
be reached within 4 seconds, the session starts as normal.

## Risky commands

Before Claude Code runs a command or writes a file, the plugin blocks a short, fixed list and tells the agent why:
deleting tables on a database that is not local, deleting outside the project (or the whole project), force pushing to
main or master, writing an environment file (`.env.example` is fine), and commands containing a live key (`sk_live_`,
`AKIA`, a Supabase service-role key). It runs on your machine with no network. Turn it off with `SNARE_GUARD=off` or
`"guard": false` in `.snare.json`.
