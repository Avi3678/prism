# Run Prism yourself

> The `prism` command runs on your own machine with no account, database or service, from a laptop or a CI job.

The `prism` command attacks your app from your laptop or a CI job. Start with [install](install.md) and the [quick start](quick-start.md). A hosted version is coming soon.

## Choosing a model

`prism init` asks which model to use. None is preselected: it needs no model or key, checks what a signed-out visitor reaches and, with test accounts, runs the [crawl](lane-crawl.md). The other choices (subscription sign-ins, API keys and a local model) are coming soon, along with `prism login`, `prism logout` and `prism models` for them.

## Apps that sign in through an API or keep a token

If your app has no sign-in form and sends the user name and password as JSON to a route like `/api/login`, put these in `.prism/local.env` (your own untracked file) next to the test accounts:

```
PRISM_SIGN_IN_API=/api/login
PRISM_SIGN_IN_BODY='{"email":"{username}","password":"{password}"}'
PRISM_SIGN_IN_TOKEN=$.token
```

Prism sends one POST to that path on your app's own address and nowhere else, follows no redirect, and fills only `{username}` and `{password}` into the body (any other placeholder is refused before anything is sent). Leave out `PRISM_SIGN_IN_TOKEN` when the answer sets a session cookie. Set it to the token's path in the answer, like `$.token` or `$.data.access_token`, when the app sends the token back as `Authorization: Bearer <token>`; `PRISM_SIGN_IN_HEADER` and `PRISM_SIGN_IN_PREFIX` change the header and what stands before the token. The token is hidden in every output and is never shown to anyone or kept in a report, a log or a test file. A token past its expiry time is NOT CHECKED. The request tool, the route matrix, race checks, replays and the generated lock tests all use it.

A failed API sign-in says which method it tried, the status code and the one setting to change, never a value. When your source has a POST login route, `prism init` adds a commented `# PRISM_SIGN_IN_API=` line for you to switch on.

## Settings

Set these in your shell, or put them in `.prism/local.env` in your repository as `KEY=value` lines. Values in the shell win over the file. `prism init` writes that file, only after you confirm, with file mode 600. Prism reads only the names below.

| Setting | What it is |
| --- | --- |
| `PRISM_A_USERNAME`, `PRISM_A_PASSWORD` | Test account A: the one whose data should stay private. Passwords need at least 8 characters. |
| `PRISM_B_USERNAME`, `PRISM_B_PASSWORD` | Test account B: the one that must not see A's data. |
| `PRISM_MEMBER_USERNAME`, `PRISM_MEMBER_PASSWORD` | Optional: a member of account A's own workspace, used by the crawl as an extra fix-verification control (see "Extra controls: MEMBER and ADMIN"). |
| `PRISM_ADMIN_USERNAME`, `PRISM_ADMIN_PASSWORD` | Optional: an admin of account A's own workspace, used the same way. |
| `PRISM_MODEL_PROVIDER` | `none` uses no model. Model choices are coming soon: `chatgpt`, `copilot`, `opencode-console`, `grok`, `claude-code`, `codex`, `anthropic`, `openrouter` or `local`. Without this setting, a key in your shell picks its provider (Anthropic first). |
| `ANTHROPIC_API_KEY` or `OPENROUTER_API_KEY` | The key for those two providers (model choices are coming soon). |
| `PRISM_MODEL` | Optional: the model id, instead of the default for the provider; required for `local` (model choices are coming soon). |
| `PRISM_MODEL_ENDPOINT` | The base URL of a local model, https or on this machine (model choices are coming soon). |
| `PRISM_LOCAL_API_KEY` | Optional: a key for a local endpoint that wants one (model choices are coming soon). |
| `OPENCODE_API_KEY` | Optional: replaces the OpenCode Console sign-in (model choices are coming soon). |
| `PRISM_SIGN_IN_URL` | Optional: your sign-in page, as a path like `/sign-in`, or a full address with the same host and port as `--url` (Prism opens that page on your app). Never another host. Default `/login`. |
| `PRISM_SIGN_IN_API` | Optional: a login route that takes JSON, as a path like `/api/login` (the same host and port as `--url`, never another). Prism then signs in with a POST there instead of the sign-in form. |
| `PRISM_SIGN_IN_BODY` | Optional: the JSON body for `PRISM_SIGN_IN_API`, with `{username}` and `{password}` inside quoted text and nothing else in braces. Default `{"email":"{username}","password":"{password}"}`. |
| `PRISM_SIGN_IN_TOKEN` | Optional: where the token is in the login answer, like `$.token` or `$.data.access_token`. Set, Prism sends it as `Authorization: Bearer <token>`. Not set, Prism uses the cookies the answer sets. |
| `PRISM_SIGN_IN_HEADER`, `PRISM_SIGN_IN_PREFIX` | Optional: the header that carries the token (default `Authorization`) and what stands before it (default `Bearer `). |
| `PRISM_HEADER` | Optional: one header sent with every request, as `Name: value`, for example a preview protection bypass. |

## What a model sees

This applies when you choose a model (coming soon). Passwords reach the browser engine only through its environment, never through a command line or a file. The model is told only a password's name, and the engine itself types the value into your sign-in page. What the model does see is your account's username and the pages your app shows it, as text and, when it asks, as masked screenshots, and that goes to your model provider. A secret a page displays outside a password field is not hidden from it. Use test accounts with test data.

## The `.prism` folder

Prism creates `.prism/` in your repository with a `.gitignore` that holds `*`, so nothing in it is committed: the recordings in `.prism/cache/`, the baselines in `.prism/baseline/`, the last run's ids in `.prism/runs/` and your `.prism/local.env`. Delete `.prism/cache/` at any time; the next run records again.
