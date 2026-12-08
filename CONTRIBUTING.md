# Contributing to Snare

Snare is open source under Apache-2.0, and contributions of every size are welcome. Bug reports and docs fixes count as much as
features.

## Licence and contribution terms

The code is under the Apache License 2.0 (see [`LICENSE`](LICENSE)). There is no CLA. Inbound equals outbound: by opening a pull
request you agree that your contribution is licensed under the same Apache-2.0 terms as the project (section 5 of the licence).
Only submit work you have the right to license that way. Everyone follows the [code of conduct](CODE_OF_CONDUCT.md).

## Issues

- **Bugs:** use the bug form. It needs the steps to reproduce on a sample app in `examples/` or a public repository, and the
  output of `snare doctor --json`. A report without a reproduction may be closed.
- **Features:** use the feature form, with the interface you propose, its upsides and its downsides. Wait for the maintainer to
  agree on the approach before you write code; a feature pull request nobody agreed to may be closed.
- **Working on an issue:** comment on it first so nobody else picks it up.
- **Security problems:** never in a public issue. See [SECURITY.md](SECURITY.md).
- **Questions:** issues are for bugs and feature requests; the docs index is [docs/README.md](docs/README.md).

## Set up

You need Node.js 22.22.3 or newer (or 24.8 or newer), [uv](https://docs.astral.sh/uv/) and git. Optional:
`pip install pre-commit && pre-commit install` runs the secret scan before each commit.

## Run the tests

These are the commands CI runs ([`.github/workflows/ci.yml`](.github/workflows/ci.yml)), from the repository root unless a folder is named.

| Part | Folder | Command |
| --- | --- | --- |
| The `snare` command | `plugin/cli` | `node --test` |
| The MCP server | root | `node --test plugin/mcp/*.test.mjs` |
| The Claude Code plugin hooks | root | `node --test plugin/claude-code/hooks/*.test.mjs` |
| The traps runtime (Node) | root | `node --test runtime/node/*.test.mjs` |
| The benchmark harness (Node) | `bench` | `node --test` |
| The engine | `scanner` | `uv run pytest -q` |
| The benchmark harness (Python) | `bench` | `uv run pytest -q` |
| The traps runtime (Python) | `runtime/python` | `uv run --no-project --python 3.12 --with pytest pytest -q` |

To try a change by hand: `node plugin/cli/snare.mjs try --traps` and `node plugin/cli/snare.mjs try`, or attack the sample in
`examples/invoices-app` with `node plugin/cli/snare.mjs attack --url http://localhost:3000 --dry-run`.

## Traps

The traps runtime lives in `runtime/node` and `runtime/python`, with no dependencies, and the planner, installer, verifier and
lock writer in `scanner/src/snare_scanner/traps`. A change to how a trap answers or alerts belongs in both runtimes, with a test
in each. The traps section of [docs/self-host.md](docs/self-host.md) is the reference.

## Attack files

An attack file is one plain-English sentence in `attacks/<name>.md` in the app's own repository (format in
[plugin/cli/README.md](plugin/cli/README.md)). To propose a new starter attack, try it against `examples/invoices-app` and say in
the pull request what it found.

## Pull requests

The description follows the [pull request template](.github/pull_request_template.md): **Why** (the problem, in plain words),
**What** (what behaves differently), **How it works** (a `file:line` for each moving part) and **Verified** (what you ran and
saw). Keep it short and true to the latest commit.

- One change per pull request, with a test that fails without it.
- Run the tests for every part you touched; they must pass.
- Plain, short copy in anything people read; follow the copy rules in [AGENTS.md](AGENTS.md).
- Never commit keys or `.env` files.

## Releasing (maintainers)

1. Set `version` in `plugin/cli/package.json` and move the lines under `## Unreleased` in `CHANGELOG.md` into a new
   `## <version>` section. `cd plugin/cli && node --test` checks that the section exists.
2. Merge to `main`, then tag the merge commit and push the tag: `git tag v<version> && git push origin v<version>`.
3. [`.github/workflows/release.yml`](.github/workflows/release.yml) checks the tag against the version, builds the package
   tarball with `plugin/cli/pack.mjs` and `npm pack`, writes `SHA256SUMS`, and creates the GitHub release with the changelog notes.
4. To install a release: download the `.tgz` and `SHA256SUMS`, run `sha256sum -c SHA256SUMS` (on macOS `shasum -a 256 -c SHA256SUMS`), then `npm install --global ./<file>.tgz`.

Publishing to npm: [`.github/workflows/npm-publish.yml`](.github/workflows/npm-publish.yml) publishes `snare-security` on the
same version tag with npm trusted publishing (OIDC, provenance, no npm token). It stays off, and skips every run, until a
maintainer adds the trusted publisher on npmjs.com and sets the repository variable `NPM_PUBLISH_ENABLED` to `true`.

