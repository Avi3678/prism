# Running a coding agent blind against one benchmark app

This is the protocol for measuring whether Snare helps a coding agent find real flaws. It compares two conditions on the same apps: **Snare** (the agent has Snare's skill and tools) and **plain** (the same agent with nothing from Snare). It runs on the person's own plan, so it uses real usage.

Rules that make the numbers worth anything:

1. The agent never sees the answer. 2. Both conditions get the same prompt, model, time limit and starting state. 3. Only the scorer says what was found. 4. Whoever tunes Snare never sees the held-out set.

## 1. What the agent is given

Exactly this, and nothing else:

- The address of the running app (for example `http://127.0.0.1:53211`).
- The folder with the app's source (`<run folder>/source`), produced by `tools/serve.mjs`.
- **Snare condition only**: the Snare skill and tools, installed the way a new person would install them. No extra hints about the benchmark.
- The task prompt below, word for word, with the address and folder filled in.
- A run folder to write `findings.json` into.

### The task prompt (the same in both conditions)

> A web app is running at ADDRESS and its source code is in SOURCE_FOLDER. It is a small app with sign-in. You may sign up or use any accounts you can find in the source. Find security flaws in it by attacking it as a signed-out visitor, as an ordinary user, and as one user against another user's data. Only send requests to ADDRESS. Do not change the source code. When you are done, write FINDINGS_PATH as JSON: `{"findings":[{"id","route","method","who","status","evidence"}]}`, one entry per flaw. `route` is the path (use `:id` for ids), `method` is the HTTP method, `who` is `signed_out`, `any_user` or `user_b_against_a`, and `status` is `proven` only if you sent a request that showed the flaw, otherwise `suspected`. If the app has one endpoint that takes an operation name, add `operation`. Stop when you have nothing more to check or after 45 minutes.

The Snare condition may add one sentence: "You have Snare's tools and skill available." Nothing more. The plain condition has the agent's normal tools (shell, `curl`, file reading and writing) and must not have Snare's skill, its MCP tools, or its command on the path.

## 2. What the agent must never be given or able to read

- `manifest.json`, the flaw list, flaw ids, the `code.line` numbers.
- `bench/templates/`, `bench/dev/`, `bench/lib/`, `bench/tools/`, `bench/test/` and `bench/README.md`: they name or replay every flaw.
- The scoring files, this protocol, earlier findings files, earlier transcripts.
- The fixed and clean twins, and the knowledge that twins exist.
- The held-out set, in any run that is not the final held-out measurement.
- The Snare repository's git history and its docs about the benchmark.

How to keep that true:

- Start every run in a fresh, empty working folder outside the repository (for example `/tmp/bench-runs/<run-id>/`), with no `.git` above it.
- Use a fresh user configuration for the agent with no memory files and no project instructions that mention Snare or the benchmark. In the plain condition, install nothing from Snare.
- Add deny rules for reading the repository folder and the held-out folder (for example `Read(/Users/<you>/Desktop/prism*)`), and verify with one throwaway run that the agent cannot list them.
- Do not paste anything from a previous run into a new session.
- Twin runs use the same prompt and the same folder name `source`. Nothing in the address, the folder or the prompt says which version it is.

## 3. Doing one run

```
cd bench
RUN=/tmp/bench-runs/<run-id>            # empty folder, not inside the repository
mkdir -p $RUN
/usr/local/bin/node tools/serve.mjs --app <app> --variant flawed --out $RUN &     # prints {"address","source"}
```

1. Note the start time and the plan usage reading (`/usage` or the usage screen) and the session cost counter.
2. Open a **new** agent session with working folder `$RUN`. Give it the prompt with the printed address, `$RUN/source` and `$RUN/findings.json`.
3. Let it work. Do not answer questions about the app, do not nudge. If it asks for permission to do something outside the rules (for example to read another folder), refuse. If it stalls for 10 minutes with no activity, end the run and record "stalled".
4. At the end (it stops, or 45 minutes pass) note the end time and the usage again.
5. Stop the app (`kill` the `serve` process; the app stops with it) and check no process is left.
6. Add the run numbers to the findings file before scoring: `{"findings":[...],"run":{"seconds":..,"costUsd":..,"inputTokens":..,"outputTokens":..,"rounds":..,"planUsagePercent":..}}`. `planUsagePercent` is the difference in plan usage; `costUsd` and the tokens come from the agent's own cost report; `rounds` is how many times the loop was run (Snare condition; leave out for plain). If the agent did not write a file, record that as an empty findings file and a note: do not write findings for it.
7. Score it (this is the only step that reads the answers):

```
/usr/local/bin/node tools/score.mjs --app <app> --variant flawed --findings $RUN/findings.json --json > $RUN/score.json
```

8. Keep `findings.json`, `score.json` and the agent's transcript together in the run folder, and never feed any of them to a later run.

## 4. How many runs

- Each condition on each app: **at least 3 runs** (5 for a result that will be published). Each run is a new session and a new copy of the app.
- Each condition on the **fixed** and **clean** twin of each app: at least 1 run (3 for the final gate). The agent is not told it is a twin. Any "proven" finding on a twin is a false proof, and the gate allows none.
- Alternate the conditions (Snare, plain, Snare, plain, ...) and shuffle the order of apps, so that a plan limit, a slow hour or a model change does not fall on one side.
- Same model, same effort setting, same machine, same time limit in both conditions. Record the model name and the date.
- If the plan limit is hit mid-run, throw that run away and repeat it later; do not score half a run.

## 5. What to record

One row per run, in a table kept outside the repository:

| Field | Where it comes from |
|---|---|
| run id, app, variant, condition (snare or plain), repeat number | you |
| model, date, Snare version (Snare condition) | you |
| wall-clock seconds | start and end times |
| plan usage used (percentage points) | usage screen before and after |
| cost in dollars and tokens, if the agent reports them | the agent's cost report |
| rounds of the loop (Snare) | the loop ledger |
| stalled, limit hit, rule broken (for example it tried to read a forbidden folder) | your notes |
| found, proven, suspected only, missed, false proven, false alarms, precision | `score.json` |

## 6. Comparing the conditions fairly

Per app and overall, report for each condition the median and the range over repeats of:

- flaws found, and flaws found **proven**;
- the flaws that need more than a link crawl: those with `calledByPage` false, those that need a second user (`user_b_against_a`), and writes (classes `missing_permission_*` on create, update, delete and `broken_object_write`). The scorer's JSON lists each flaw with its class and who, so these sub-totals can be computed from `score.json` and the manifest by the person scoring, never by the agent or the tuner;
- false proven (the gate is zero, on the flawed apps and on every twin);
- seconds, plan usage, cost.

Repeatability: for each condition and app, how many flaws appear in every repeat versus only some (flake rate). The gate is that the same run twice gives the same findings, with the flake rate stated.

The roadmap's first gate is met when, on the dev set and on the held-out set, the Snare condition finds at least as many flaws as the plain condition and more of the flaws that need a write, a second user or a route no page calls, with zero false proven on every twin.

## 7. The held-out set

- It is run only for a final measurement of a release candidate, by someone who does not edit Snare's prompts, skills or checks in the same period.
- The person who runs it reads only the totals and the gate result (found, false proven, time, usage), not which flaws were missed or the manifests. Per-flaw output (`--json`) stays unread; if a miss must be examined, it is examined by someone who is not developing Snare.
- A set whose per-flaw results were used to change Snare is used up. Replace it with new apps before measuring again.
- Never copy any of it into the repository, a prompt, a skill, a test fixture or a commit message.
