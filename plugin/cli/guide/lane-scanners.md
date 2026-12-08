# Scanner lanes

> `secrets`, `deps` and `config` run open-source scanners on your folder, and Snare reports what they find as each tool reports it.

Snare never bundles a scanner. A scanner runs only when you name its lane or Snare's defaults call for it, only if it is on your PATH or in Snare's own tool folder, as a separate program with no password or header in its environment (the `pentest` lane, coming soon, also gets your model key), within the caps in `snare.scope.toml`. A scanner that is not installed reads NOT CHECKED with its install line.

```bash
brew install osv-scanner gitleaks trivy
snare attack --lanes secrets,deps,config
```

Or let Snare fetch pinned copies into its own folder: `snare init --tools gitleaks,osv-scanner,trivy` lists each download in the Changes list first, then checks every file against a pinned SHA-256 and throws away one that differs. `--yes` is your yes.

These three lanes read your folder only, so they need no `--url`, no running app and no test accounts.

| Lane | Scanner |
| --- | --- |
| `secrets` | gitleaks 8.19 or newer |
| `deps` | OSV-Scanner |
| `config` | Trivy `config` |

The `web`, `zap`, `spider`, `api` and `pentest` lanes are coming soon. What each one sends is listed under [lanes](lanes.md).

## What to know about each

- **secrets and config** skip generated and vendored folders at any depth, such as `node_modules`, `.next`, `dist`, `build`, `coverage`, `vendor` and `target`. Add your own with `exclude_paths = ["docs/fixtures", "tests/data"]` in `snare.scope.toml` (plain relative folders or files, at most 20). A real secret inside an excluded folder is not reported, so keep this list to fakes and generated code.
- **deps** sends your dependency names and versions to look up advisories, and Snare prints one line saying so before it runs. Your code does not leave. Set `offline = true` in `snare.scope.toml` to use only advisory databases already on this machine.

## How findings count

Findings from a scanner are shown as the tool reports them and are never called replayed. A scanner that finds nothing never makes a verdict line pass. The default policy fails the attackers line on `secrets` findings at high or above; add `deps` or `config` to `fail_on` in `snare.policy.toml` to hold on those too. To run these lanes in CI, see [CI](ci.md).
