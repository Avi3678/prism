# Lanes

> A lane is one kind of check. `--lanes` picks which run; with no choice, `access`, `crawl` and `works` (coming soon) run.

```bash
prism attack --url http://localhost:3000 --lanes access,secrets
```

Without `--lanes` and without `lanes` in `prism.scope.toml`, only `access`, `crawl` and `works` (coming soon) run, plus `exploits` when `exploits/` has a file. With a `lanes` list in `prism.scope.toml`, `--lanes` can only pick lanes from that list. A scanner that is not installed reads NOT CHECKED with its install line, and the verdict is INCOMPLETE until you install it or leave its lane out. `--url` is optional only when every lane you pick just reads your folder (`secrets`, `deps`, `config`).

## The lanes

| Lane | What runs | Licence | Sends |
| --- | --- | --- | --- |
| `surface` | Prism's own signed-out checks (no model, no account): when the browser engine is installed, a signed-out look in a browser that follows your app's links, so pages and data requests that appear only after JavaScript runs are found; then pages, scripts and data routes read with plain GET requests (at most 103 of Prism's own in all), security headers, exposed files, secrets in pages (gitleaks), open redirects, CORS; debug pages and source maps on remote addresses only | Apache-2.0 (gitleaks: MIT) | Requests to `--url` only: GET from Prism, and GET and HEAD from the browser |
| `exploits` | Prism's replay of the attacks saved in `exploits/` (on by default when that folder has a file): plain HTTP as your test accounts and signed out, no browser, no outside program, and Prism calls no model. Each file reads WORKS, BLOCKED or NOT CHECKED | Apache-2.0 | GET requests to `--url`; for a chat exploit, one of Prism's fixed prompts to your chat route, answered by your feature's model |
| `access` | Prism's replay of each access attack file as account B and signed out; recording a file needs a model (coming soon) | Apache-2.0 | Requests to `--url`, model calls |
| `crawl` | Prism's no-model crawl (the default when the model is None) | Apache-2.0 | Requests to `--url` |
| `works` | Journeys, coming soon | Apache-2.0 | Requests to `--url`, model calls |
| `abuse` | Prism's own sign-in and flood checks over plain HTTP (no model, no browser, account A only) | Apache-2.0 | Requests to `--url` only |
| `matrix` | Prism's own route matrix (early): every route in your source tried as every role, no model, no browser; writes only when you turned them on | Apache-2.0 | Requests to `--url` only |
| `race` | Prism's own race checks (early): for each rule you wrote in `.prism/rules/`, a burst of identical requests at the same instant (at most 20), judged by your rule, no model, no browser; only when you turned writes on | Apache-2.0 | Requests to `--url` only |
| `inject` | Prism's own check of GET parameters over plain HTTP (opt-in, no model, no browser, no account): a harmless marker and a single quote on parameters the crawl found (at most 20 parameters and 40 requests; a clean parameter takes 2), each hit confirmed a second time. It reports input that comes back unescaped in a page and a database error message. It does not see stored, DOM, blind or time-based injection, POST bodies, JSON APIs, or anything in source code | Apache-2.0 | GET requests to `--url` only |
| `chat_leak` | Prism's own chat checks over plain HTTP (no model of Prism's): 12 fixed prompts to your chat route as account B and signed out, looking for account A's data in the answers; account A must still get answers | Apache-2.0 | Requests to `--url` only; your feature's own model answers the prompts, at your cost |
| `secrets` | gitleaks 8.19 or newer, with `--redact` | MIT | Nothing |
| `deps` | OSV-Scanner | Apache-2.0 | Dependency names and versions (unless `offline = true`) |
| `config` | Trivy `config`, with `--skip-check-update` | Apache-2.0 | Nothing during a run |
| `web` | Web scanner lane, coming soon | MIT | Requests to `--url` only |
| `ai_feature` | Prompt-injection lane, coming soon | Apache-2.0 | Prompts to the chat route under `[ai_feature]` on `--url` |
| `zap` | Baseline web scanner lane, coming soon | Apache-2.0 | Requests to `--url` only |
| `spider` | Spider lane (more start paths for the crawl), coming soon | MIT | Requests to `--url` only |
| `api` | API lane (the OpenAPI file under `[api]`, GET only unless `writes = true`), coming soon | MIT | Requests built from your OpenAPI file to `--url` only |
| `pentest` | Opt-in agent-driven lane, coming soon | Apache-2.0 | Your app's pages and answers, your attack files' sentences and, with `--deep`, the sentence you gave `prism check`, to your model provider; with `source = true` also a filtered copy of your source |

## One page each

- [access](lane-access.md): replay as another account and signed out, and the fix check.
- [crawl](lane-crawl.md): the first pass with no model and no key.
- [surface](lane-surface.md): signed-out checks.
- [secrets, deps and config](lane-scanners.md): open-source scanners you install or let Prism fetch.
- [abuse](lane-abuse.md): sign-in limits, account enumeration and route limits.
