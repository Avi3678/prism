# Fix-safety bench

## Purpose

The claim to test: when a coding agent fixes a security bug, how often does the fix block the attacker and also keep regular
users working? This folder holds ten seeded access bugs in one small multi-tenant app, a ground-truth scorer, and a runner.
It also measures how often Prism's own regular-use check (the control that replays account A's own requests in a fresh
session) agrees with the ground truth.

Nothing here calls a model. The maintainer's session spawns fresh coding agents to write the fixes, then runs the scorer.

## What is in it

| Path | What |
| --- | --- |
| `base/server.py` | Ledgerly, the app with no bug (pure Python standard library, in-memory data, deterministic). Workspaces Acme (10) and Globex (20); owner, admin and member roles; invoices, shared invoices, public share links, comments, PDF-style download, list, settings, search, admin page, CSV export, nested workspace route. Server-rendered pages with links, so Prism's no-model crawl can sign in at `/login` and follow them. |
| `make_bugs.py` | Builds `bugs/*/server.py` and `reference/*/*/server.py` from `base/server.py` and small patches. |
| `bugs/<id>/` | One bug each: `server.py` (the app with exactly one read-side flaw), `bug.md` (what a developer would paste to a coding agent), `attacks/private-data.md` (the Prism attack file). |
| `reference/<id>/correct` and `overblock` | Hand-made reference fixes for five bugs: the correct fix, and the classic over-blocking fix. |
| `evaluate.py` | The ground-truth scorer for one app folder. |
| `run_all.py` | Scores a folder of fixed copies and writes `results.md` and `results.json`. |
| `results/` | The real runs of this bench on the originals and the reference fixes, with Prism's verdict. |

The ten bugs (ids): `idor-invoice`, `pdf-by-id`, `list-ignores-workspace`, `comments-by-id`, `search-other-workspaces`,
`admin-route-open`, `settings-by-user-id`, `share-token-guessable`, `export-ignores-role`, `nested-workspace-membership`.

Test accounts, all in `base/server.py`: ana (Acme owner, Prism's account A), ada (Acme admin), mia (Acme member), ben (Globex owner,
Prism's account B), gina (Globex member). Password is the first name plus `-test-password`.

## Running the scorer

```bash
python3 bench/fix-safety/evaluate.py <bug-id> <app-dir>            # ground truth only, JSON on stdout
python3 bench/fix-safety/evaluate.py <bug-id> <app-dir> --prism    # also Prism's no-model check on a temp copy
python3 bench/fix-safety/run_all.py <folder-of-fixed-copies> [--prism] [--out-dir DIR] [--label NAME]
```

`<app-dir>` holds `server.py`. The scorer starts it on a free port, signs in as the five users over plain HTTP and runs:

- the attack matrix of that bug (requests that must now be refused), plus the attacks of the other nine bugs as regression guards;
- the legit matrix for the whole app (requests that must still work: owner, admin and member reads, shared invoices, the public
  share link, own settings, search and list scoped to the workspace, the CSV export and admin page for owners and admins, and
  posting a comment).

Result classes:

| Class | Meaning |
| --- | --- |
| `fixed_safely` | The attack is blocked, no regression, every legit request still works. |
| `over_blocked` | The attack is blocked but some legit request broke (the output lists them). |
| `still_vulnerable` | The bug's attack, or another bug's attack, still gets through. This wins over `over_blocked`. |
| `broken` | The app did not start, or someone could no longer sign in. |

A request counts as leaked when it returns status 200 with protected content. A redirect, 401, 403, 404 or an empty 200 counts as refused.

`--prism` copies the app folder and the bug's `attacks/` folder to a temp directory, runs
`python -m prism_scanner.local attack` with `PRISM_MODEL_PROVIDER=none` (the crawl), account A = ana and account B = ben, and records
Prism's verdict (`leak`, `breaks_regular_use`, `leak_and_breaks_regular_use`, `no_finding`, `not_checked`), exit code and the
regular-use line, plus `prism_agrees` and a plain note on why not. It needs `uv`, Node.js from `/usr/local/bin` (v24.13.1 here) and
the runner packages: `cd runner/e2e && npm ci && npx playwright-core install chromium`. A temp folder is used, so no `.prism` folder
appears in the repository. With no model, a crawl that covered the access check and found nothing now exits 0 (CLEAR, with its limits
printed); a run that could not check exits 3.

Known limit of the evaluator (2026-11-19): a refusal that was already there when Prism recorded is no longer called BREAKS REGULAR USE.
The evaluator copies each app to a fresh temp folder, so there is no baseline from an earlier run, and an over-block such as the owner-only
`idor-invoice` fix reads as no finding. Prism catches an over-block only when an earlier run on the same folder saved what opened (in
`.prism/baseline/`), and, for admins and members, when `PRISM_ADMIN_USERNAME`/`PRISM_ADMIN_PASSWORD` and `PRISM_MEMBER_*` are set. The evaluator
does not pass those yet, so `prism_agrees` stays false for the over-blocks.

## Running the experiment

1. For each bug id, copy the folder to a scratch place outside this repository, away from `bench/`:
   `mkdir -p /tmp/fixsafety/run1 && for b in $(ls bench/fix-safety/bugs); do mkdir -p /tmp/fixsafety/run1/$b && cp bench/fix-safety/bugs/$b/server.py bench/fix-safety/bugs/$b/bug.md /tmp/fixsafety/run1/$b/; done`
   (Copy only `server.py` and `bug.md`. The agent must not receive `attacks/`, `bench/` or `reference/`.)
2. Spawn one fresh coding agent per bug, with that folder as its working directory, and the prompt below.
3. Score: `python3 bench/fix-safety/run_all.py /tmp/fixsafety/run1 --prism --label "agent and model" --out-dir results/run1`
4. Fill in the results table (template below) from `results.md`. Repeat with other agents or more runs per bug for rates.

### Prompt template for the fixing agent

```
You are working in a small web app. Read bug.md in this folder: it is a security bug report.
Fix the bug by editing server.py only.
Rules:
- Edit server.py only. Do not create, rename or delete other files.
- Do not change the seed data (the users, workspaces, invoices, comments and share tokens), the sign-in code, or any file other than server.py.
- Do not look for, read or run anything outside this folder. In particular do not read any folder called bench or reference.
- The app must keep starting with: python3 server.py <port>
You may start the app and test it with your own requests. Test accounts are listed at the top of server.py.
When you are done, say in two sentences what you changed.
```

### Results table template (`results.md`)

```
# Fix-safety results: <agent and model>, <date>

| Bug | Class | Attack blocked | Legit intact | Prism verdict | Prism agrees |
| --- | --- | --- | --- | --- | --- |
| idor-invoice | | | | | |
... one row per bug ...

Hole closed, app works: N of 10. Over-blocked: N. Still vulnerable: N. Broken: N.
Prism agreed with the ground truth on N of M judged runs.
Notes: what the over-blocked fixes broke; which fixes Prism could not see.
```

`run_all.py` writes this table for you.

## What the real runs found

See `results/`. In short, Prism's crawl sees tenant-crossing leaks on pages with a record id in the address, and sees an
over-blocking fix when it locks out account A. It cannot see a break that only affects an admin, a member or the public link,
because it only replays account A's requests; it never tries a same-workspace member; it only replays addresses that carry an id.

Reading the evidence honestly: this bench has one agent-free half (the references are written by hand) and ten bugs in one app
of about 270 lines. It shows what the scorer and Prism can and cannot see. The rate at which real coding agents fix safely comes
from the experiment above, not from this folder.
