# The verdict and exit codes

> Every run prints one verdict, CLEAR, HOLD or INCOMPLETE, with a line for each check and its reason, and exits 0, 1, 2 or 3.

## What a run prints

`prism attack` prints a compact screen: one block per attack file, crawl and lane, with a line for each named attacker (another customer, signed-out visitor, credential stuffer and the rest, see [attack files](attack-files.md)), then a summary, then the verdict.

```text
PRISM 0.2.0  http://127.0.0.1:53717  model: none

 crawl (no model)  3 pages, 2 links deep                                          8.6s
   ✓ owner still gets in           2 of 2 pages
   ✗ another customer (account B)  1 leak  GET /api/invoices/4821  f-9426aaa
   ✓ signed-out visitor            nothing leaked
 attacks/private-data.md  not read with no model; the crawl covers it

 Attacks    1 file · 0 replayed · 0 recorded · 1 crawl
 Attackers  2 tried · 1 got through
 Model      0 calls (no model chosen)
 Duration   8.6s
```

followed by the verdict itself:

```text
Prism verdict for a1b2c3d on http://localhost:3000   HOLD
  Attackers blocked              FAIL         Another account's data is readable by account B: /api/invoices/4821 (replayed, prism rerun f-1a2b3c4).
  The fix did not break your app PASS         Account A's own pages still load (2 of 2).
```

The verdict has two security lines, "Attackers blocked" and "The fix did not break your app", each PASS, FAIL or NOT CHECKED with its reason. A line for a check that did not run reads NOT CHECKED, so it never counts as a pass. The screen ends with `Exit code N.` and where the reports are. `prism attack --verbose` prints the full report (the long reasons, each lane's block) instead of the compact screen, and `.prism/report/summary.md` always holds the full form.

## How the summary is counted

- `Duration` and each block's seconds are wall-clock time measured in this run.
- `Model` is the sum of the model calls the browser engine reports in this run (model choices are coming soon). With no model chosen and nothing counted it reads `0 calls (no model chosen)`. If an engine report could not be read it says so (`not counted`, or `at least N calls`) and never claims zero. A replay costs less than a recording, not nothing.
- `Attackers` counts the named attackers that were tried, and those that got through: an attacker counts as got through only when Prism itself saw its leak. A finding a scanner reported is shown as reported by that tool and is not counted.
- An attack file is `replayed` only when every step came from a recording (recording with a model is coming soon).
- Symbols are `✓` pass, `✗` fail, `-` skipped and `?` not checked. `PRISM_ASCII=1`, or a terminal that is not UTF-8, prints `ok`, `FAIL`, `skip` and `?`; no colour is used.
- `report.json` gains `attackers`, `model_calls` and `duration_seconds` (additive; its `schemaVersion` is unchanged).

## The three words

| Verdict | Meaning |
| --- | --- |
| CLEAR | Every required line passed. The note under it reads "Clear means no findings on what Prism could reach." It is not a promise that nothing else is wrong. |
| HOLD | A required line failed. |
| INCOMPLETE | Nothing failed, but a required line was not checked. |

A scanner that finds nothing never makes a line pass. A crawl that signed in, reached at least two pages and replayed at least one of account A's records as B and signed out can pass the attackers line; the reason says what it could not reach. A possible cross-account read Prism could not confirm is listed as not confirmed and keeps that line from passing: it reads NOT CHECKED, whatever your policy says, so the run is never CLEAR. Every finding prints `Id: f-1a2b3c4 (replayed)` or `(tool-reported)`, or another label saying how it was seen, and a `Rerun:` line (see [rerun](rerun.md)).

## Exit codes

| Code | Meaning |
| --- | --- |
| 0 | CLEAR: every required verdict line passed. |
| 1 | HOLD: a required line failed: a leak, a page an account could open before and cannot now (BREAKS REGULAR USE), or a tool-reported finding in a lane your policy fails on. |
| 2 | Prism could not start: a refused address, a missing setting, a bad `prism.scope.toml` or `prism.policy.toml`, the app not answering, the engine not installed, or an unexpected error before the first file ran. Nothing was attacked. |
| 3 | INCOMPLETE: nothing failed, but a required line was not checked: an attack could not be completed (including an unexpected error in one file, which does not stop the other files), a file has a mistake, every file was skipped, only scanners ran, or a selected scanner is not installed or did not finish. |
| 130 | Stopped with Ctrl+C. Recordings of the attacks that finished are kept. |

## What a run must pass

`prism.policy.toml` says what a change must pass: `required` (`"auto"` or a list of lines), `[attackers_blocked]` with `fail_on`, `severity_at_least` and `crawl_counts`, and `[regular_use] journeys = "all"` (journeys are coming soon). `prism.scope.toml` narrows what a run may touch: `hosts`, `accounts`, `public`, `paths`, `exclude_paths`, `intended_refusals`, `lanes`, `offline`, `[abuse]`, `[ai_feature]` (coming soon) and `[caps]`. It never replaces `--allow-remote`.

Both files are optional, plain TOML, committed with your code, and hold no secret; `prism init` writes commented starters. An unknown key or a wrong value stops the run with exit code 2 and the line to fix.

## Outside what a run checks

The report states these:

- A same-workspace member acting as the attacker (a member opening an admin page). MEMBER and ADMIN are controls for the fix check, not attackers.
- A list that loses entries but still answers 200 (an over-block that hides the owner's own rows).
- Share links Prism is not told about. Declare a test one under `public` in `prism.scope.toml` to have it checked.
- Over-block detection needs a baseline from an earlier run on the app, or MEMBER and ADMIN accounts, to compare with.
