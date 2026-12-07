# Rerun one finding

> `prism rerun <id>` checks one finding from the last `prism attack` again: only its lane, and for an attack file only that file.

```bash
prism rerun f-1a2b3c4
```

It prints one line and exits 0 (no longer reproduces), 1 (still reproduces), 2 (could not start) or 3 (could not be checked).

The ids come from `.prism/runs/latest.json`, which holds ids, lanes, titles and attack file paths only, never evidence. A rerun never rewrites it. `prism rerun <id> --url <address>` checks against another address. A rerun, like an attack, sends requests only to an app on this machine.

## Verify a fix

1. Run `prism attack` and note the finding's id.
2. Fix the code.
3. Run `prism rerun <id>` and expect exit code 0.
4. Run `prism attack` again and expect CLEAR, with both verdict lines passing: the attacker is blocked and account A's own pages still load.

If the second run says BREAKS REGULAR USE, the fix is too broad; see [the fix check](lane-access.md). `prism rerun` always refers to the last `prism attack`.
