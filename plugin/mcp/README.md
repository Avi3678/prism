# Snare for Cursor, Windsurf, Codex and other MCP agents

The same loop as the Claude Code plugin, through MCP: `snare_briefing` before building (house rules and the agent's own past
mistakes in this repository), and `snare_check` before finishing (the same change check the Claude Code Stop hook runs).

`snare_briefing` and `snare_check` call a Snare server. The hosted one is not live yet, so these two tools stay off; every other tool runs on your machine.

Seven more tools need no server. `snare_plan` takes the person's words (`request`, `url`, optional `since`) and returns the plan and a `plan_id`; it sends nothing and calls no model.
`snare_run` runs exactly that plan (same `request`, `url`, `since`, the `plan_id`) and needs `max_model_calls` (0 to 200; 0 runs only checks that use no model): a plan id this server did not
show, or one that changed, is refused. `snare_recheck` checks every open finding again after a fix and uses no model. The older four: `snare_attack` (runs `snare attack --url <your app>`, with optional `lanes`,
`changed_since` and `dry_run`), `snare_rerun` (checks one finding again by its id), `snare_doctor` (returns `snare doctor --json`) and `snare_findings` (reads `.snare/report/report.json`).
They run the `snare` command on this machine as a separate program, in the repository the server was started in (`SNARE_CWD`, else the
current folder's git root). They find it through `SNARE_CLI` (a path to `snare.mjs`), else this copy's `plugin/cli/snare.mjs`, else `snare`
on your PATH. They never pass `--allow-remote`, and every tool that takes a `url` refuses an address that is not on this machine: "Remote addresses only from a command you type: snare ... --url ... --allow-remote". A remote staging copy is reached only from a command you type in your own terminal, after `snare staging allow`; the consent lives outside the repository (`~/.config/snare/staging/`), is created only by a typed command with a terminal, and no MCP tool reaches a remote address. A run is stopped after 3 hours; some MCP
clients give up on a tool call much sooner, so start long runs (the pentest lane) from your terminal. `snare_attack`, `snare_plan` and
`snare_run` always pass `--no-attacker`: the AI attacker spends your money, so an agent never starts it by default, even when you turned it on.

Two more tools, `snare_request` and `snare_prove` (early; new file `request-tools.mjs`), let the agent act on its suspects without a shell. `snare_request` sends ONE request to the person's own app as a role the agent names (`signed_out`, `A`, `B`, `member`, `admin`) and returns the status, a few headers and a masked, size-limited body; Snare signs in itself and never returns a cookie, token or password. It reaches loopback addresses only (the name is looked up and every address checked), only the app's own address, follows no redirect, has a cap per session and logs every request in `.snare/request-log.jsonl`. GET, HEAD and OPTIONS are free. A write is refused unless the PERSON set `SNARE_REQUEST_WRITES=yes` in their own untracked `.snare/local.env` or shell: the tools have no argument that can turn it on, and a tool call with an unknown argument is refused. A write body must hold `{marker}`; Snare puts its own marker there and returns it. `snare_prove` takes a suspect id and a candidate request and decides proven, not proven or NOT CHECKED by Snare's own rules with no model (a read by the ownership rules; a write by the write-effect rule: the marked write as the weaker role, read back as an authorised role, with a control write before it may say "not proven"). It marks the suspect proven only when it proves it, and `save` keeps a proven write as `.snare/proofs/<name>.json` to replay with no model. Both run `snare request ...` through the same CLI as the other tools. Details and limits: `docs/self-host.md`, "The request tool and write proof".

## Cursor

1. In Snare, open Setup and create a token. Save it to `~/.snare/token` and your Snare address to `~/.snare/url`
   (or set `SNARE_TOKEN` and `SNARE_URL`).
2. Add to `.cursor/mcp.json` in your project:

```json
{
  "mcpServers": {
    "snare": { "command": "node", "args": ["/path/to/snare/plugin/mcp/server.mjs"], "env": { "SNARE_AGENT": "cursor" } }
  }
}
```

3. Copy `cursor-rule.mdc` to `.cursor/rules/snare.mdc`, so the agent calls the tools without being asked.

## Other agents

Use the same server with `SNARE_AGENT` set to `windsurf`, `codex`, `copilot` or `devin`. Unknown names are recorded as
"An AI agent". The difference from Claude Code: an MCP agent calls the check because its rules tell it to; Claude Code's
Stop hook makes it happen every time. Pull request checks still catch anything an agent skips.

One more tool, `snare_lock` (early; new file `lock-tools.mjs`), runs `snare lock`: it turns each proven flaw into an ordinary test file in `security-tests/` and reports what it wrote, kept (a file the person edited is never overwritten) or could not make. It sends nothing to the app, has no argument for an address, credential or switch, and cannot run the tests; the person or their CI runs `npx e2e run --config security-tests/e2e.config.ts`.
