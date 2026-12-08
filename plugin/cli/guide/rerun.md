# Rerun one finding

> `snare rerun <id>` checks one finding from the last `snare attack` again: only its lane, and for an attack file only that file.

```bash
snare rerun f-1a2b3c4
```

It prints one line and exits 0 (no longer reproduces), 1 (still reproduces), 2 (could not start) or 3 (could not be checked).

The ids come from `.snare/runs/latest.json`, which holds ids, lanes, titles and attack file paths only, never evidence. A rerun never rewrites it. `snare rerun <id> --url <address>` checks against another address. A rerun, like an attack, sends requests only to an app on this machine.

## Verify a fix

1. Run `snare attack` and note the finding's id.
2. Fix the code.
3. Run `snare rerun <id>` and expect exit code 0.
4. Run `snare attack` again and expect CLEAR, with both verdict lines passing: the attacker is blocked and account A's own pages still load.

If the second run says BREAKS REGULAR USE, the fix is too broad; see [the fix check](lane-access.md). `snare rerun` always refers to the last `snare attack`.
