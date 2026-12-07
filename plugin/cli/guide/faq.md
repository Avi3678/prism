# FAQ

> What Prism checks, what a CLEAR verdict means, what leaves your machine and what to do when something goes wrong.

Prism sets [traps](traps.md) inside your app, attacks your running app, and attacks again after your fix. Each run says what it checked and what it did not.

## What Prism checks

- Replay as another account and signed out, with the [crawl](lane-crawl.md).
- The fix check: account A's own pages still open, with optional MEMBER and ADMIN controls.
- One verdict per run (CLEAR, HOLD or INCOMPLETE), `prism rerun`, and saved exploits replayed with `prism exploit`.
- Signed-out checks: the [surface lane](lane-surface.md).
- Opt-in: the sign-in limit, account enumeration and route limits ([abuse](lane-abuse.md)), a chatbot leaking one account's data (`chat_leak`) and GET parameters (`inject`). See [lanes](lanes.md).
- Secrets, dependencies and config, with [scanners](lane-scanners.md) you install or let Prism fetch.

## Questions

### What does CLEAR mean?

CLEAR means every required line passed, and the note under it reads "Clear means no findings on what Prism could reach." A run that did not check something says so, line by line. See [the verdict](verdict.md).

### Is a hosted version coming soon?

Yes, a hosted version is coming soon. Today the `prism` command runs on your machine (see [self-host](self-host.md)).

### Do I need test accounts?

No for the signed-out checks, yes for cross-account checks. The signed-out checks also open your app in the browser engine when it is installed (`prism init --yes --install`); without it they say what they could not explore. With no test accounts, `prism attack` runs the [surface lane](lane-surface.md) (plus secrets and deps in a project folder) and says "Cross-account checks not run: no test accounts". That run ends INCOMPLETE, or HOLD when a signed-out finding is high, and never CLEAR. To check whether one account can read another's data, run `prism init --accounts` in your own terminal.

### Do I need a model or an API key?

No. `prism try`, the [crawl](lane-crawl.md) and saved exploits need no model of Prism's and no key. Model choices are coming soon.

### What leaves my machine?

- Requests to the address you give with `--url`, which must be on this machine, and nothing to any other address.
- If you choose a model (coming soon): your test account's username and the pages your app shows it, as text and masked screenshots, go to your model provider. Passwords are typed by the browser engine, not the model.
- With the `deps` lane: your dependency names and versions, unless you set `offline = true`.
- Source code is not stored.

### Does Prism write to my app?

Prism never resends a recorded write: only reads are replayed. `--click` may trigger actions. While a model records (coming soon), it uses your app as account A would and may submit forms or create data. Use test accounts and test data.

### Is it open source?

Yes, under Apache-2.0. The public source repository is coming soon.

## When something goes wrong

| Message | What to do |
| --- | --- |
| `... is not on this machine, so Prism did not send it anything` | Use a `localhost` address. Attacks refuse a remote address even with `--allow-remote`. |
| `Set PRISM_A_USERNAME and PRISM_A_PASSWORD ...` | Add the named setting in your shell or in `.prism/local.env`. |
| `Prism could not reach ...` | Start your app, or check the address and port. |
| `The browser engine is not installed` | Run `prism init --yes --install`. |
| `No ... sign-in found` | Run the `prism login` command it prints (model choices are coming soon). |
| `Prism needs Node.js 22.22.3 ...` | Install a newer Node.js. |
| `The ... model needs @ai-sdk/...` | Run `prism init --yes --install` (model choices are coming soon). |
| `No model is chosen` | Run `prism init` and choose `none` for the limited crawl. Model choices are coming soon. |
| `NOT CHECKED ... could not fill in the sign-in form` | The crawl handles a plain form only. Set `PRISM_SIGN_IN_URL` if the form is not at `/login`. |
| `MODEL_PROVIDER_FAILED` in the details | The sign-in expired: run `prism login <provider>` again (model choices are coming soon). |
| `MODEL_UNAVAILABLE` in the details | The plan does not serve that model id. Pick another with `prism models <provider>` and set `PRISM_MODEL` (model choices are coming soon). |
| `Prism needs uv` | Install uv, then run again. |
| `Prism could not sign in with a test account` | Check the accounts and `PRISM_SIGN_IN_URL`, and that sign-in has no captcha. |
| `Prism found no records of account A to try as account B` | Make sure account A has records of its own, like invoices or orders, on pages it reaches by links. |
| `unexpected error` | Run again with `PRISM_DEBUG=1` to see the details, and open an issue without your keys in it. |
