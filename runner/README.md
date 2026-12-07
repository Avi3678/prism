# Runner files

| Path | What it is |
| --- | --- |
| `e2e/` | The pinned browser engine package Prism installs for sign-in, the crawl and locks (`package.json` and `package-lock.json`). The `prism` package carries it as `engine/e2e`. |
| `strix.Dockerfile`, `strix-entry.sh` | An optional image for running attack runs in a container, with the AI attacker and a Docker daemon for its sandbox. Build it from the repository root: `docker build -f runner/strix.Dockerfile -t prism-attack-runner .` |

You do not need either to run `prism` on your own machine: `prism doctor` says what is missing and how to get it.
