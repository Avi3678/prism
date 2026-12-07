# Prism for Claude Code

Records which files each Claude Code session changes in `.agent-trace/<session>.json`. Commit the folder with your
changes; Prism reads it on the pull request and attributes the change to Claude Code and the exact model.

Install from this repository's folder with Claude Code's plugin commands. The record hook only writes the record file in your repository;
the Prism check below sends your changed files to your Prism, and only once you set it up.

## The local loop

Until the hosted check is live, use the local loop: `prism init --skills .claude/skills` writes a Stop hook (`.claude/settings.json`) that runs `prism hook claude-code` when the agent finishes, and `.mcp.json` for `prism mcp`, each only when the file is absent. The hook runs `prism check` on what changed against the address saved with `prism init --url`, with no model unless `PRISM_LOOP_MODEL_CALLS` raises it, holds the agent only on HOLD (3 rounds at most), and never when Prism could not run. It is built and tested with stand-ins, and has not been run inside Claude Code itself yet (see `prism guide ci`).

## The Prism check

This check calls a Prism server. The hosted one is not live yet, so the check stays off. Until then, run `prism attack` yourself.

When the agent tries to finish, Prism checks only what it changed (secrets, risky packages, your house rules) and, if something is
wrong, tells the agent what to fix before it can finish. It never blocks for more than 3 rounds, never blocks when Prism cannot be
reached, and only the changed files leave your machine.

1. Create a token in Prism (Setup) and save it to `~/.prism/token` or set `PRISM_TOKEN`.
2. Save your Prism address to `~/.prism/url` or set `PRISM_URL`. The Setup page gives you both commands. Without an address the check stays off.
3. Turn the check off for one repository with `{"loop": false}` in `.prism.json`, or everywhere with `PRISM_LOOP=off`.

The round counter for each session lives in `~/.prism/loops/`, outside your repository.

## When a session starts

The plugin asks Prism what this agent should know before it writes code: the house rules your team turned on, and the
agent's own past mistakes in this repository with the fix for each. Claude Code adds that to the agent's context. An
agent that has never slipped here gets only the rules; with no rules and no history, nothing is added. If Prism cannot
be reached within 4 seconds, the session starts as normal.

## Risky commands

Before Claude Code runs a command or writes a file, the plugin blocks a short, fixed list and tells the agent why:
deleting tables on a database that is not local, deleting outside the project (or the whole project), force pushing to
main or master, writing an environment file (`.env.example` is fine), and commands containing a live key (`sk_live_`,
`AKIA`, a Supabase service-role key). It runs on your machine with no network. Turn it off with `PRISM_GUARD=off` or
`"guard": false` in `.prism.json`.
