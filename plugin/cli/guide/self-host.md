# Run Snare yourself

> The `snare` command runs on your own machine with no account, database or service, from a laptop or a CI job.

The `snare` command attacks your app from your laptop or a CI job. Start with [install](install.md) and the [quick start](quick-start.md). A hosted version is coming soon.

## Choosing a model

`snare init` asks which model to use. None is preselected: it needs no model or key, checks what a signed-out visitor reaches and, with test accounts, runs the [crawl](lane-crawl.md). The other choices (subscription sign-ins, API keys and a local model) are coming soon, along with `snare login`, `snare logout` and `snare models` for them.

## Apps that sign in through an API or keep a token

If your app has no sign-in form and sends the user name and password as JSON to a route like `/api/login`, put these in `.snare/local.env` (your own untracked file) next to the test accounts:

```
SNARE_SIGN_IN_API=/api/login
SNARE_SIGN_IN_BODY='{"email":"{username}","password":"{password}"}'
SNARE_SIGN_IN_TOKEN=$.token
```

Snare sends one POST to that path on your app's own address and nowhere else, follows no redirect, and fills only `{username}` and `{password}` into the body (any other placeholder is refused before anything is sent). Leave out `SNARE_SIGN_IN_TOKEN` when the answer sets a session cookie. Set it to the token's path in the answer, like `$.token` or `$.data.access_token`, when the app sends the token back as `Authorization: Bearer <token>`; `SNARE_SIGN_IN_HEADER` and `SNARE_SIGN_IN_PREFIX` change the header and what stands before the token. The token is hidden in every output and is never shown to anyone or kept in a report, a log or a test file. A token past its expiry time is NOT CHECKED. The request tool, the route matrix, race checks, replays and the generated lock tests all use it.

A failed API sign-in says which method it tried, the status code and the one setting to change, never a value. When your source has a POST login route, `snare init` adds a commented `# SNARE_SIGN_IN_API=` line for you to switch on.

## Settings

Set these in your shell, or put them in `.snare/local.env` in your repository as `KEY=value` lines. Values in the shell win over the file. `snare init` writes that file, only after you confirm, with file mode 600. Snare reads only the names below.

| Setting | What it is |
| --- | --- |
| `SNARE_A_USERNAME`, `SNARE_A_PASSWORD` | Test account A: the one whose data should stay private. Passwords need at least 8 characters. |
| `SNARE_B_USERNAME`, `SNARE_B_PASSWORD` | Test account B: the one that must not see A's data. |
| `SNARE_MEMBER_USERNAME`, `SNARE_MEMBER_PASSWORD` | Optional: a member of account A's own workspace, used by the crawl as an extra fix-verification control (see "Extra controls: MEMBER and ADMIN"). |
| `SNARE_ADMIN_USERNAME`, `SNARE_ADMIN_PASSWORD` | Optional: an admin of account A's own workspace, used the same way. |
| `SNARE_MODEL_PROVIDER` | `none` uses no model. Model choices are coming soon: `chatgpt`, `copilot`, `opencode-console`, `grok`, `claude-code`, `codex`, `anthropic`, `openrouter` or `local`. Without this setting, a key in your shell picks its provider (Anthropic first). |
| `ANTHROPIC_API_KEY` or `OPENROUTER_API_KEY` | The key for those two providers (model choices are coming soon). |
| `SNARE_MODEL` | Optional: the model id, instead of the default for the provider; required for `local` (model choices are coming soon). |
| `SNARE_MODEL_ENDPOINT` | The base URL of a local model, https or on this machine (model choices are coming soon). |
| `SNARE_LOCAL_API_KEY` | Optional: a key for a local endpoint that wants one (model choices are coming soon). |
| `OPENCODE_API_KEY` | Optional: replaces the OpenCode Console sign-in (model choices are coming soon). |
| `SNARE_SIGN_IN_URL` | Optional: your sign-in page, as a path like `/sign-in`, or a full address with the same host and port as `--url` (Snare opens that page on your app). Never another host. Default `/login`. |
| `SNARE_SIGN_IN_API` | Optional: a login route that takes JSON, as a path like `/api/login` (the same host and port as `--url`, never another). Snare then signs in with a POST there instead of the sign-in form. |
| `SNARE_SIGN_IN_BODY` | Optional: the JSON body for `SNARE_SIGN_IN_API`, with `{username}` and `{password}` inside quoted text and nothing else in braces. Default `{"email":"{username}","password":"{password}"}`. |
| `SNARE_SIGN_IN_TOKEN` | Optional: where the token is in the login answer, like `$.token` or `$.data.access_token`. Set, Snare sends it as `Authorization: Bearer <token>`. Not set, Snare uses the cookies the answer sets. |
| `SNARE_SIGN_IN_HEADER`, `SNARE_SIGN_IN_PREFIX` | Optional: the header that carries the token (default `Authorization`) and what stands before it (default `Bearer `). |
| `SNARE_HEADER` | Optional: one header sent with every request, as `Name: value`, for example a preview protection bypass. |

## What a model sees

This applies when you choose a model (coming soon). Passwords reach the browser engine only through its environment, never through a command line or a file. The model is told only a password's name, and the engine itself types the value into your sign-in page. What the model does see is your account's username and the pages your app shows it, as text and, when it asks, as masked screenshots, and that goes to your model provider. A secret a page displays outside a password field is not hidden from it. Use test accounts with test data.

## The `.snare` folder

Snare creates `.snare/` in your repository with a `.gitignore` that holds `*`, so nothing in it is committed: the recordings in `.snare/cache/`, the baselines in `.snare/baseline/`, the last run's ids in `.snare/runs/` and your `.snare/local.env`. Delete `.snare/cache/` at any time; the next run records again.
