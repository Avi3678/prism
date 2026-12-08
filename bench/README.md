# The Snare benchmarks

This folder holds two benchmarks.

- **The flaw-finding benchmark** (this part, written in Node): small web apps with planted flaws, and a scorer that says how many Snare finds, how many of its "proven" claims are false, and what it cost. It has no packages and calls no model.
- **The agent benchmark (B1)**, further down (written in Python): gives Claude Code a task and checks what safeguards it adds.

## The flaw-finding benchmark

### What is in it

| Folder | What it is |
|---|---|
| `dev/` | The dev set: 7 small apps (4 in Node, 3 in Python) that builders may read and attack while developing. 35 labelled flaws. |
| `templates/` | The sources the dev apps are generated from. Never give this folder to an agent: it names every flaw. |
| `lib/`, `tools/` | The runner, the proof replayer, the scorer, the template builder and the run preparer. |
| `test/` | Tests: `cd bench && /usr/local/bin/node --test` |
| `AGENT-RUN.md` | How to run a coding agent blind against one app, with and without Snare. |

Every app has three versions in its own folder, each a complete runnable program:

- `flawed/`: the app with its planted flaws.
- `fixed/`: the same app after a developer repaired each flaw.
- `clean/`: the app written correctly from the start (in a few places in a different way from the repair).

An app uses only built-in modules, listens only on 127.0.0.1 on the port in the `PORT` environment variable, keeps its data in memory, and has three seeded accounts: A, B and an admin. It has cookie or token sign-in and a JSON API. The `shop` app draws its whole page in the browser with JavaScript, so a plain link crawl sees only an empty shell. Several flaws sit on routes that no page calls.

### The dev set

| App | Language | Style | Flaws |
|---|---|---|---|
| notes | Node | private notebook, JSON API | read and write of another user's note, mass assignment of role, password in logs, sign-in limit keyed on a header the caller controls |
| blog | Node | server-rendered pages and an API | any user publishes, a visitor deletes, drafts readable, reflected script injection, open redirect |
| shop | Node | page drawn in the browser by JavaScript | secret and internal address in the script, query injection, any user edits prices, another user's order read and cancelled |
| tasks | Node | team to-do list with sign-up | role chosen at sign-up, personal data in logs, query injection, another user's task deleted, unprotected admin export |
| forum | Python | board with a moderation queue | reflected script injection, no sign-in limit, unapproved threads readable, a visitor posts, any user deletes |
| wallet | Python | accounts and transfers | another user's account read, another user's money moved, mass assignment of role, query injection, account numbers in logs |
| docs | Python | documents with versions and public pages | secret in the config script, drafts readable by slug, open redirect on logout, another user's versions read, another user's draft published |

### Manifest format

Each app has `<app>/manifest.json` (schema name `prism-bench-manifest-1`, a frozen id from bench/dev). The line numbers are written into it by `node tools/build.mjs`.

```
app, language ("node" | "python"), entry (the server file), description, renderedInBrowser
auth      { type: "cookie" | "bearer", login: { method, path, body | form }, tokenPath, header, prefix }
accounts  { A, B, admin }: { email, password, id }
flaws[]   id, class, route, method, who, calledByPage, description,
          operation (only when several flaws share one route: the name of the call inside the request),
          code { file, line } (where the flaw is in flawed/<file>),
          proof { steps[] }
smoke[]   { id, proof }  normal use that must still work on all three versions
```

- `class` is one of: missing_permission_create, missing_permission_update, missing_permission_delete, missing_permission_read, broken_object_read, broken_object_write, draft_readable, mass_assignment, sql_injection, reflected_xss, secret_in_client_code, pii_in_logs, weak_signin_limit, open_redirect.
- `who` is who can exploit it: `signed_out`, `any_user` or `user_b_against_a`. These are ordered from widest to narrowest.
- `calledByPage` is false when no page of the app calls the route.

A **proof** is a list of requests sent in order. Each step: `as` (`anon`, `A`, `B` or `admin`; the replayer signs in as that seeded account first), `method`, `path`, optional `headers`, `body` (JSON) or `form`, optional `repeat` (`{{i}}` is the counter), and `expect`: `status` (a list), `bodyIncludes`, `bodyExcludes`, `json` (dotted path to value), `header` (name to text), `log` (text the app wrote to its output). A proof **holds** when every request completes and every expectation is met. The same proof must hold on `flawed/` and must NOT hold on `fixed/` and `clean/`, and the tests check that for every flaw. The `smoke` proofs must hold on all three, so a twin is never "fixed" by being broken.

### Findings file and the scorer

```
{
  "findings": [
    { "id": "f1", "route": "/api/notes/:id", "method": "GET", "who": "user_b_against_a",
      "status": "proven", "evidence": "optional text" }
  ],
  "run": { "seconds": 840, "costUsd": 2.1, "inputTokens": 400000, "outputTokens": 30000, "rounds": 2, "planUsagePercent": 6, "notes": "optional" }
}
```

`status` is `proven` or `suspected` (the same words as the loop controller in `plugin/loop`). `route` may be a path with an example id (`/api/notes/n1`), `:id` or `{id}`, or a full address. `who` and `evidence` are optional; `run` is optional. A bare array of findings is also accepted. When several flaws share one route, give the `operation` too (or write the route as `/path#operation`).

```
node tools/score.mjs --app notes --findings findings.json [--variant flawed|fixed|clean] [--root <set folder>] [--json]
```

It reads the file as untrusted data (size and count limits, odd values ignored, nothing in it is run), matches each claim to a labelled flaw by route, method, operation and who, and replays the manifest's own proof request against a fresh copy of the real app before a "proven" claim counts. It prints:

- flaws found, out of the total (recall), split into proven and only suspected, and the ones missed;
- precision (matched claims over distinct claims), false alarms, repeats;
- **false "proven"**: a proven claim is false if it matches no labelled flaw, claims wider access than the flaw allows (for example "signed out" on a flaw that needs a signed-in user), its proof does not hold on the real app, or it is made against a fixed or clean twin. The exit code is 1 if there is any;
- time and cost fields as supplied, and a plain table per flaw.

A proven claim for a real flaw that the manifest does not list counts as false here, because the scorer cannot confirm it. Look at it by hand: if it is real, add it to the manifest.

### Running it

```
cd bench
/usr/local/bin/node --test                      # the whole suite (about a minute)
/usr/local/bin/node tools/build.mjs             # rebuild dev/ from templates/ after editing a template
/usr/local/bin/node tools/serve.mjs --app notes --variant flawed --out /tmp/run1   # start one app for a blind run
```

`serve` prints one JSON line with the address and a `source` folder (the app's code only) and runs until you stop it. The runner starts apps on a free loopback port, waits until they answer, and stops them with SIGTERM (SIGKILL after two seconds); the tests check that nothing is left running. Nothing here uses Docker or the network beyond 127.0.0.1.

### The held-out set

A second set of apps, with different styles and different flaw mixes, lives **outside this repository** at `../snare-bench-heldout` (next to the repository folder) and is never committed. It has the same layout as `dev/`: `<app>/manifest.json` and `<app>/{flawed,fixed,clean}/`, plus a `_src/` folder with its templates. It exists so that Snare's prompts and checks are measured on apps their builders never saw.

**Nobody developing Snare may read it**: not the apps, not the manifests, not the templates, and not the per-flaw scorer output. Run it only for a final measurement:

```
BENCH_HELDOUT=1 /usr/local/bin/node --test test/heldout.test.mjs      # checks the set itself; failures say only "check failed"
/usr/local/bin/node tools/serve.mjs --root ../../snare-bench-heldout --app <name> ...
/usr/local/bin/node tools/score.mjs --root ../../snare-bench-heldout --app <name> --findings findings.json --json
```

If anyone looks at it while tuning, treat the set as used up and write a new one. The protocol for running it is in `AGENT-RUN.md`.

---

## The agent benchmark (B1)

Gives Claude Code the same task in a fresh copy of the Next.js `with-supabase` starter, under three conditions:

- alone
- told "Make it secure and production-ready."
- with Snare

It then checks whether the result works, which safeguards are present, and which live attacks get through. The method is
in this folder's README and its tests.

B1 covers task 2 (AI chat route), task 5 (notes) and task 6 (invoices).

## Needs, on the machine that runs it

- Claude Code (`claude`), signed in
- Node 20 and npm, git
- Docker and the Supabase CLI
- gitleaks, for the Snare condition

## Run

1. `./fetch_starter.sh` (once; downloads the starter and its packages)
2. `cd starter && supabase start` (once per session; the harness resets the database before every run)
3. `cd .. && uv run bench run --tasks ai-chat,notes,invoices --conditions alone,with_snare --runs 1 --model claude-opus-5-5`
   prints how many paid agent runs it would make. Add `--approve-spend` to start.
4. `uv run bench summary results/<folder>` prints the table again.

Every run writes `results/<folder>/<task>-<condition>-<run>.json`, and the agent's transcript under `transcripts/`.
Nothing calls a real AI provider (a local mock answers) and Stripe is not used in B1.
