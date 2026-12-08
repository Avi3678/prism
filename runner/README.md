# Runner files

| Path | What it is |
| --- | --- |
| `e2e/` | The pinned browser engine package Snare installs for sign-in, the crawl and locks (`package.json` and `package-lock.json`). The `snare` package carries it as `engine/e2e`. |

You do not need it to run `snare` on your own machine: `snare doctor` says what is missing and how to get it. The optional deep scan is a
separate install (`snare scan --deep --install`, after your yes); it is not in this repository.
