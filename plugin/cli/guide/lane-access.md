# Access lane

> Snare records what account A can read, then replays it as account B and signed out; a finding appears only when A's data comes back.

With no model, the [crawl](lane-crawl.md) records what account A reads. Recording an attack file with a model is coming soon.

## What happens on a run

1. Snare signs in as account A and records the reads your app answers, the way a normal user would use it.
2. It replays the recorded reads that carry a record id (GET and HEAD only, at most 40) as account A, as account B and signed out, and compares the answers. Pages with no id in the address, like `/settings`, are not replayed: a file about only those shows NOT CHECKED, never PASS.
3. If B, or a visitor who is not signed in, gets A's data back, that is a finding. It is proven only when Snare can show the record is account A's: a page of A's lists it for A, and not for B or a signed-out visitor. Otherwise it is listed as not confirmed, with the reason, and the run is never CLEAR. The report shows the request and a short excerpt with the leaked values masked.
4. Snare replays the same reads once more as account A, in a fresh signed-in session, and compares them with what A got when recording. This is the fix check below.

Attack file recordings (model choices are coming soon) are saved in `.snare/cache/`, keyed to the sentence, the app's address and account A, so one is never replayed on another app or account. Editing the sentence records it again. Sign-in and the final page check call the model on every run, so with a model (coming soon) a replay costs less, not nothing.

## The fix check

After a fix, Snare replays account A's own pages and checks they still open, so a fix that stops the attacker cannot quietly lock out the owner. The report prints one line per attack:

```
Regular use: account A's own pages still load (2 of 2).
```

| What you see | Meaning | Exit code |
| --- | --- | --- |
| `Regular use: account A's own pages still load (N of N).` and no finding | Both sides hold. The closing line reads "Attackers blocked, regular use intact." | 0 |
| `BREAKS REGULAR USE` and a finding "Breaks regular use: ..." naming the request, its status when recorded and its status now | One of A's own requests now fails, is redirected, or lost its data. This is the signature of a fix that blocks everyone. | 1 |
| NOT CHECKED, "Snare could not replay as account A" | The control could not run, so Snare does not claim the owner still gets in. Never a PASS. | 3 |
| A leak finding | Attackers got in. The control line still prints, so you can see whether the owner is fine. | 1 |

To verify a fix, run `snare rerun <id>` for the finding (see [rerun](rerun.md)), then `snare attack` again, and expect both sides to pass. If the report says BREAKS REGULAR USE, the fix is too broad: let the signed-in owner read their own record and refuse only other accounts and signed-out visitors.

The check covers the reads that carry a record id, not every page. A page that was refused when recorded too is not counted as a break, so over-block detection needs a baseline from an earlier run on the app (run once before the fix, then after it) or the MEMBER and ADMIN accounts below.

## Extra controls: MEMBER and ADMIN

Set `SNARE_MEMBER_USERNAME` and `SNARE_MEMBER_PASSWORD` (a member of account A's workspace) and `SNARE_ADMIN_USERNAME` and `SNARE_ADMIN_PASSWORD` (an admin of it) to have the crawl replay its pages as them too, as extra checks that a fix did not lock out the owner's own team. Each compares with its own last finished run, kept in `.snare/baseline/` (status and JSON key shape only, never a body). The first run only saves.

If the fix is meant to refuse a member or admin (say the bug let a member open `/admin/users`), list the path in `snare.scope.toml`:

```toml
intended_refusals = ["/admin", "/export/invoices.csv"]
```

Each entry is a path prefix on your app (it starts with `/`, at most 20 entries). A refusal of a listed path for MEMBER or ADMIN is counted separately and is not a break. It never hides a refusal of account A's own pages, a refusal of a path you did not list, a server error, or a page that lost its data.

## Rules

- Only reads are replayed. Snare never resends a recorded write. While a model records (coming soon) it uses your app as account A would, so it may submit forms: use test accounts and test data.
- Snare attacks only this machine (`localhost`, names ending in `.localhost`, `127.0.0.1` and `::1`). Any other address is refused before anything is sent, even with `--allow-remote`.
