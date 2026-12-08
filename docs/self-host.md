# Running Snare yourself

Run Snare's attack files against your own app from your machine or your CI, with no account and no hosted service.

There are two ways to run Snare on your own machines.

1. **The `snare attack` command** (this page). It runs the attack files in your repository against your app from your
   laptop or a CI job. No account, no Supabase, no hosted service and no database. You bring two test accounts and, for the full
   check, a model: a subscription you already pay for, an API key, or a model on your own machine. With no model at all, Snare
   still runs a limited first pass: a crawl (see "No model: the crawl").
2. **The whole product** (dashboard, GitHub App, pull request checks, hosted attacks). The hosted version is not live yet, so for now this part is not available; the first option above is what you run.

## Try it first

`snare try` attacks a small sample app on this machine three times with the crawl (no model, no key, no account): as shipped, where
account B can read account A's invoice (HOLD); with the correct fix (CLEAR); and with a fix that refuses the owner too (HOLD). It needs
the same Node.js and uv as everything below, installs the browser engine on its first run (about 460 MB on disk, measured once on macOS
arm64), works in a temporary folder and writes nothing where you run it. Exit code 0 means the three runs behaved as expected.

## What you need

- A copy of this repository. The command runs the engine from `scanner/` in the same copy. (A packaged form, built with
  `node plugin/cli/pack.mjs <folder>` and `npm pack <folder>`, carries the engine and installs it in a per-user folder:
  `~/Library/Caches/<package>/<version>` on macOS, `~/.cache/<package>/<version>` on Linux, or under `SNARE_HOME`. It is not on npm yet.)
- [uv](https://docs.astral.sh/uv/) for the Python engine. The first run sets up its packages from `scanner/uv.lock`.
- Node.js 22.22.3 or newer on Node.js 22, or 24.8 or newer, with npm. This is the browser engine's own requirement. On
  Windows, use WSL.
- The `snare` command. Install it from your copy of this repository, which links the command and downloads nothing:
  `npm install --global ./snare/plugin/cli`. Or use an alias: `alias snare="node /path/to/snare/plugin/cli/snare.mjs"`.
  Or, from one file (a release tarball or one sent to you): `npm install --global ./snare-security-0.2.0.tgz`. It carries the engine, so you
  need no copy of the repository; the example workflows come with it under `examples/github-actions/` in the installed package
  (`$(npm root --global)/snare-security/examples/github-actions`). To uninstall, run `npm uninstall --global snare-security`.
- Your app running, usually on `localhost`.
- Two test accounts in your app, A and B, that hold different data. Use test accounts only.
- A model for agent steps (see "Choosing a model"), or none, for the limited crawl (see "No model: the crawl").

Run `snare doctor` first. It prints one table of what this machine has and lacks, each row OK, MISSING or NOT NEEDED with the fix on the same line, and it sends nothing over the network and installs nothing. Required rows: Node.js (`^22.22.3 || >=24.8.0`), uv, Snare's Python engine environment (`scanner/.venv`) and the headless Chromium shell. Optional rows: gitleaks, osv-scanner, trivy, nuclei, katana, schemathesis, AI attacker (Snare's pentesting engine), garak, docker (for ZAP and the pentesting engine's sandbox), k6 (for the swarm), your model choice (none is fine), test accounts A and B (names only, never values), and whether git tracks `.snare/local.env`. It exits 0 when every required row is OK and 2 when one is missing. `snare doctor --json` prints the same result as JSON; paste it into a bug report, it holds names and never values.

`snare init` installs the browser engine (`npm ci` in `runner/e2e`), the model's package (an exact version, with
`npm install --no-save` in `runner/e2e`) and the headless Chromium shell the browser engine launches (`npx playwright-core install chromium-headless-shell`). Each install happens
only after you agree, and none of it goes into your repository. `snare attack` offers the same installs on its first
run.

## Setting up with snare init

Run `snare init` once in your repository, with your app running. It looks for the app first on the ports your project's own files name (`package.json` scripts, framework config files, `PORT` in `.env` files, `launch.json`, the server's listen line, in the project and its usual subfolders; a framework's usual port where no file names one), and only if none answers there on compose ports and the usual dev ports. It asks once for its address only if it finds none. With `--yes` and nothing running, it says so and prints the exact `snare attack --url` command to run once the app is started. It then asks, in this order:

1. Which model for agent steps (the choices are in the next section).
2. For a local model only: the base URL of the OpenAI-compatible API, and the id of the model it serves.
3. For an API key provider with no key set: the key, typed hidden (you can press Enter and set it in your shell instead).
4. Only with `--accounts`: test accounts A and B, user names or emails, and passwords typed hidden, then the sign-in page. Without it init asks no account question.
5. The list of changes (including "Run a first attack"), then "Apply these changes?". Nothing is written before you answer yes, and cancelling changes nothing.
6. The installs, in Snare's own folder, each after you agree. With no test accounts and no model, the browser engine is offered only when a first attack is about to run in a terminal, because the signed-out checks use it to see pages that exist only after JavaScript runs; a no, or an install that fails, still runs the attack. With `--yes` it is installed only with `--install`. Nothing is added to your repository.
7. The first attack on your running app, signed out. `--no-run` skips it. `snare init` ends with exit code 0 when a verdict was printed, 2 when setup or the first attack could not start, and 130 on Ctrl+C.

Snare can also fetch a few open-source programs for you, into its own per-user folder (never your repository), and only after the Changes list and an explicit yes (`--yes` is that yes): `uv` (offered by `snare try` when it is missing), and, with `snare init`, gitleaks and osv-scanner by default in a terminal (the two lanes its first attack uses), or any of uv, gitleaks, osv-scanner, trivy and katana you name with `--tools`. Each is a pinned release. Snare downloads it, computes its SHA-256 and compares it with the one pinned in `tools.lock.json`; a file that differs is thrown away, and nothing downloaded runs before that check. A program already on your PATH is left alone, and one you installed yourself always wins. Docker, the pentesting engine, ZAP's image, Nuclei, garak and Schemathesis stay yours to install, and `snare doctor` says how. k6, the swarm's engine, is AGPL-3.0 and is not on the list yet: when it is, it will be opt-in only, downloaded unmodified, never changed or shipped by Snare.
8. For a subscription: "Sign in now?", which runs the browser engine's own sign-in in this terminal.

`snare init --yes` skips the questions. It never asks for passwords and chooses no model unless you add `--model`, so it
cannot bill a plan you did not pick. Options:

- `--model <id>`: `chatgpt`, `copilot`, `opencode-console`, `grok`, `anthropic`, `openrouter`, `local` or `none`.
- `--model-id <id>`: the model id to use instead of the default for that choice. A local model needs it.
- `--endpoint <url>`: the base URL of a local model (this implies `--model local`). It must be https, or on this machine.
- `--accounts`: asks for the test accounts. Run it in your own terminal; it refuses without one.
- `--no-run`: skip the first attack that init runs on a running app on this machine.
- `--sign-in-url <path>`: your sign-in page, for example `/sign-in`.
- `--install` or `--no-install`: install the browser engine, the model's package and the headless Chromium shell, or leave them for later.
- `--dir <folder>`: a repository other than the current folder.

Passwords and API keys are never taken from the command line. To set Snare up with a coding agent, run
`snare agent-prompt` and paste what it prints: the agent runs `snare init --yes`, asks you which model to use, and asks
you to run `snare init --accounts` yourself so the passwords never pass through the chat.

## The signed-out first run

With no test accounts, `snare attack` runs the `surface` lane.

It starts with a signed-out look in a real browser, when the browser engine is installed. It is the crawl with no account: it opens `--url`, follows in-app links as a visitor would, and notes each page it opened and each data request those pages made (fetch, XHR and beacons), as method, path and status. It signs in nowhere, presses no button, sends no form and calls no model. Each page address and data route it saw is then read with the plain GET requests of the lane, so the checks also cover pages that exist only after JavaScript runs, their data answers and the scripts they load.

The report lists the pages and data routes explored, then what was not explored: buttons and forms seen, links left alone because of their name, other addresses, links past the depth or page limit, links that differ only after `#`, and anything behind a sign-in. Query values are shown as `?...`.

If the browser engine is not installed, the line reads NOT CHECKED, the lane did not finish, and the plain requests still run. The one command that installs it is `snare init --yes --install`. Snare checks for the headless Chromium shell before it starts the engine, so this step never downloads anything by itself.

Limits and rules of the browser look:

- The same origin only. A request to any other address is not sent. Redirects are never followed by the browser on its own: a page address on your app that redirects to another page on your app is opened as a page of its own, a data request that redirects is listed as not followed, and WebSockets and workers are held to your app's address. Service workers are refused.
- Only GET and HEAD leave the browser; anything else is listed as not sent. Event streams are not opened.
- No page whose path or query looks like log out, delete, pay, reset or similar is opened, whether a link or your app's own script points at it. Your pages' own data requests are sent as they would be for any visitor.
- At most 30 pages, 3 links deep, 600 requests, 5 requests of one address while one page is open, and about 150 seconds. A page that never goes quiet is read after 10 seconds. On an address that is not this machine the browser's requests are spaced at the same rate as Snare's own, at most 10 a second; on this machine they are not spaced.
- A page that fetches its data only after a long pause, or only after a click or a scroll, may be read before the request is made.

On this machine, Vite's own development client script (`/@vite/client`, also under a base path) is left out of this check, because it carries the dev server's connection token, and the report says it was left out. It is left out only at that address, only when it reads like Vite's script, and never on a remote address. Your own source files, bundles, packages and `/@vite/env` (your `define` values) are checked. No other dev server's script is left out.

The same rule about your app's own address holds for every other browser run Snare starts: see "Your app's own address, and nothing else".

## Your app's own address, and nothing else

This holds for every browser run Snare starts: the signed-out look, the signed-in crawl and its replays, sign-ins, attack files, journeys,
`snare try` and the hosted runner's runs that use the same browser engine. None of them may send your `SNARE_HEADER`, cookies, test accounts
or anything else to another origin. An origin is the scheme, host and port together, so `localhost:3000` and `localhost:4000` are two. No
file in your repository, and no setting, adds a second one.

Two things hold it:

- Snare reads each answer one hop at a time and never lets the browser follow a redirect without asking again. A redirect to a page on your
  app is followed. A page or request for another origin is not sent. WebSockets, workers, beacons and link pings are held to your app by a
  policy Snare adds to each page. Your app's headers that make a browser send reports somewhere else are removed.
- The browser is also started behind a network fence: everything except your app's own host and port goes to a proxy on this machine that
  refuses every connection. This covers requests the first rule never sees, such as speculation-rule prefetches and WebRTC. A signed-in run
  opens nothing if the fence did not start.

**Sign-in through another service is not supported.** If signing in goes to another origin (Google, Auth0, Okta, a separate sign-in
subdomain or port), by a redirect, a meta refresh, a script or a form, Snare does not follow it. The result is NOT CHECKED, with the address
it did not follow, and never a pass. The same holds for a step of an attack file or journey that sends the tab or a new window there, and
for a `SNARE_SIGN_IN_URL` that is not on your app's origin. An app whose own sign-in sends requests to another origin (for example a sign-in
API on another port) cannot sign in either.

What this changes, compared with before:

- Pages cannot load anything from another origin during a run: no CDN scripts, fonts or images, and no API on another host or port. An app
  that needs one of these to work may show NOT CHECKED, or a journey may fail on it.
- Redirects on your own app are followed for pages. They are not followed for background requests (fetch, XHR, images, scripts), and event
  streams are not opened. A journey that fails after Snare held one of these back is NOT CHECKED, not a failure of your app.
- A 307 or 308 redirect after a form is not followed, because the browser would send the form again.
- A crawl does not count a page that sends the browser to another origin as a page it reached, and the long report names those pages.
- An access check whose pages ask your app's host on another port or scheme (an API on port 8000 beside a page on port 3000, say) is
  NOT CHECKED rather than a pass, because nothing was sent there.

What is not covered:

- DNS: a browser may still look up another host's name. A lookup carries no header or cookie, but a page could put text into the name itself.
- WebRTC was held back in Snare's real-browser test (STUN and TURN over UDP and TCP, on this machine). Other WebRTC routes were not tried,
  so do not count on it against a page that is built to get data out.
- The fence works for the Chromium that the pinned browser engine starts on this machine. It does not protect against a hostile process on
  this machine, or against your own server passing data on after it receives it.
- These are other programs, and the browser rules above do not hold them:
  - Nuclei and katana: Snare tells them to follow no redirect (`-dr`). Neither has been run with that option here. katana's own browser
    (`headless = true`) is switched off, and the spider lane then reads NOT CHECKED.
  - Schemathesis (api lane) and garak (ai_feature lane) get your `SNARE_HEADER` and a session cookie, make their own requests, and Snare has
    not checked what they send when your app answers with a redirect. A custom header may go with it. Use those lanes only against an app
    whose redirects you trust, or run them without `SNARE_HEADER`.
  - The hosted runner's AI pentest (the pentesting engine) is told the test headers, `SNARE_HEADER` included, and what it sends is not fenced. The local
    AI attacker does not get `SNARE_HEADER` and has its own fence.
  - The ZAP lane gets no `SNARE_HEADER`.

Snare's own plain HTTP requests (sign-in, replays, saved exploits and the surface, inject, abuse and chat lanes) follow no redirect. The k6
load test and the swarm's background traffic are told to follow none either. A sign-in over plain HTTP that is answered with a redirect
to another origin is NOT CHECKED, even when the app also set a cookie.

## Choosing a model

Snare uses the model to sign in as account A and to do what each attack sentence describes. Pick one:

| Choice | `SNARE_MODEL_PROVIDER` | How it signs in | Default model id |
| --- | --- | --- | --- |
| ChatGPT Plus or Pro | `chatgpt` | `snare login openai` (browser; add `--device` for a code) | `gpt-6-luna` |
| GitHub Copilot | `copilot` | `snare login github-copilot` (reuses your GitHub CLI login with `--from-gh`) | `claude-sonnet-5` |
| OpenCode Console (Zen or Go) | `opencode-console` | `snare login opencode-console` (device code), or `OPENCODE_API_KEY` | `deepseek-v4.1-flash` |
| SuperGrok or X Premium+ | `grok` | `snare login spacexai` (device code) | `grok-4` |
| Claude Code, signed in on this machine | `claude-code` | `claude auth login`, run by you in your terminal (see "Claude Code and Codex sign-ins") | `sonnet` |
| Codex, signed in on this machine | `codex` | `codex login`, run by you in your terminal | the tool's own default |
| Anthropic API key | `anthropic` | `ANTHROPIC_API_KEY` | `claude-sonnet-5-5` |
| OpenRouter API key | `openrouter` | `OPENROUTER_API_KEY` | `anthropic/claude-sonnet-5.5` |
| Local or OpenAI-compatible | `local` | optional `SNARE_LOCAL_API_KEY`; `SNARE_MODEL_ENDPOINT` must be https or on this machine | set `SNARE_MODEL` |
| None (no sign-in: signed-out checks now, the crawl once you add test accounts) | `none` | needs no model or key: checks what a signed-out visitor reaches, and with test accounts crawls the pages it reaches by links; see "No model: the crawl" for what a crawl cannot find | none |

`SNARE_MODEL` changes the model id. `snare models <provider>` lists the ids a sign-in can use (it runs the engine's `models` command). The
ids are not always the names a vendor's app shows. GitHub Copilot may mark a model "not enabled", and on Copilot Free a
model called by id is usually refused.

Claude with an API key: set `ANTHROPIC_API_KEY`. On a Claude Max or Team plan you can link a Claude Console organization in the
claude.ai billing settings, create a key there and use it; it is paid from the plan's monthly API credits. Or choose GitHub Copilot
and a Claude model it serves.

## No model: the crawl

Choose `none` (`snare init --yes --model none`) and `snare attack` needs no model, key or subscription. It is a limited first
pass, not the model-driven check, and the report says so. This is how it works:

1. Snare signs in as account A and as account B by plain browser automation. It finds the user name or email field by its
   label (or the first text field), the password field by its type, and the button by its name (sign in, log in, continue, submit)
   or the form's submit button. It opens the page in `SNARE_SIGN_IN_URL` (default `/login`). The passwords come from the same
   settings as before and reach the browser only through its environment, never a command line.
2. As account A it follows same-origin links from your app's address, at most 30 pages and 3 links deep, and records every
   read (GET and HEAD) your app answers. It never leaves the address you gave with `--url`, follows no redirect to another
   origin, never submits a form, never presses a button and never opens a page whose path looks like logging out, deleting,
   removing, paying, cancelling or unsubscribing. Requests that could change data are blocked.
3. Snare then replays the recorded reads that carry a record id as account A, as account B and signed out, and compares them,
   exactly as in "What happens on a run", including the fix-verification control for account A. A proven finding holds the merge (exit 1). With the default policy a crawl that covered the access check and found no leak can now
pass the attackers line, so the run can exit 0 (see "The verdict"); its limits are printed and your attack sentences were not read.

Add `--click` to also press buttons that are not submit buttons, elements with an `onclick`, and GET forms that already hold a
value (at most 5 per page, never a POST form and never anything labelled delete, remove, pay, log out, sign out, cancel or
unsubscribe). It may trigger actions in your app, so use it only against test accounts and test data.

A crawl takes seconds to a couple of minutes for a small app (about 5 seconds for the three-page sample, measured once on one machine), and calls no model.
Recordings are not saved, because there is none: `.snare/cache` stays empty.

What a crawl cannot find, which a model-driven run (any other choice above) can:

- Pages reached only by buttons, menus, search or forms. Without `--click` it presses nothing; with it, it guesses, and cannot
  choose meaningful input or fill an empty form.
- Single-page apps whose routes are not links, routes opened by a script, and framework event handlers.
- Records that exist only after an action (creating an invoice), multi-step flows and wizards, and lists that load more past the first screen.
- Sign-in forms it cannot fill: no label, several steps, a one-time code, a captcha or single sign-on. Then the result is NOT CHECKED, never PASS.
- Ids that account A never sees: it only tries A's own records as B. Writes (POST, PUT, DELETE) are never replayed.
- Your attack sentences. The crawl does not read them: it checks every page it reaches, so "cannot see another tenant's
  invoices" and "cannot use the admin endpoint" are checked the same way. Each access file is listed as not checked, with that
  reason, and abuse and load files stay skipped.
- Data B sees that differs from A's, and anything past the 30 page and 3 link limits.

So the report reads: FAIL when a leak was proven (exit 1); NO LEAK when none was found on the pages the crawl could reach, which
is not "your app is safe". With the default `crawl_counts = true` that line passes with its limits stated and, if regular use is
intact, the verdict is CLEAR (exit 0); with `crawl_counts = false` in `snare.policy.toml` it stays NOT CHECKED and the run exits 3.
NOT CHECKED also when the sign-in form could not be filled or fewer than 2 pages were reached. Pick a model for the full check.

## Claude Code and Codex sign-ins (early access)

These two choices run the agent steps on the Claude Code or Codex tool that you have already signed in to on your own machine,
through the `@e2e-dev/acp` executor, which is how the browser engine talks to them. Read these rules before you use them:

- You sign in yourself. Snare never reads, copies, stores, prints or passes a Claude or Codex token or session file. The sign-in is
  the tool's own: run `claude auth login` or `codex login` in your terminal (`snare init` offers to run it for you in your terminal and
  waits). To check that you are signed in, Snare runs the tool's own status command (`claude auth status`, `codex login status`) and
  looks only at whether it succeeded. It does not open the tool's credential files, and it never shows what the tool printed.
- The tools are used as published, unmodified. Snare does not bundle or redistribute them. They come from your own npm install, into
  `runner/e2e` on your machine, after you agree: `snare init --yes --install` installs `@e2e-dev/acp` 0.1.2, the adapter for the
  tool you chose and, for Codex, `@openai/codex` 0.166.0, all at exact versions (`runner/e2e/package.json` pins the adapters'
  own dependencies with npm overrides). If the tool is already on your PATH, Snare asks that copy about your sign-in.
- Your own machine, your own plan, your own use. The hosted tier never uses these two choices, and the hosted runner refuses them.
  Do not share an account, use someone else's sign-in, or resell access to it.
- The tool runs with only `PATH` and `HOME`. Snare passes it no API key, no login store and no header, and the two test account
  passwords reach the engine under `E2E_SECRET_*` names, which it keeps away from the agent process.
- Plan limits: the limits a vendor advertises assume ordinary individual use. Running many attacks may use up your plan's allowance
  for the period, and the vendor may limit or refuse use it considers outside its terms. Terms can change, so read the current
  ones before you rely on this: https://code.claude.com/docs/en/legal-and-compliance (Claude Code). Check the same for Codex in
  your own plan's terms.
- This is early access. It has not been run end to end against a real sign-in. If a sign-in step fails, run the tool's own login
  command again, or use an API key.

## Sign-ins

`snare login`, `snare logout` and `snare models` run the browser engine's own commands from Snare's browser engine folder, so the pinned
version runs and nothing is downloaded. `npx e2e login <provider>` works too, because the login store is shared. A login
is kept in `$XDG_CONFIG_HOME/e2e/oauth.json`, by default `~/.config/e2e/oauth.json`, in a folder with mode 700 and a file
with mode 600, written by the engine. Snare only checks which providers have a login. It never prints, copies or sends the
tokens. An expired login fails the attack with a message that names the command to run again.

Snare runs the browser engine with its anonymous usage telemetry and update checks switched off (`E2E_TELEMETRY_DISABLED=1` and
`DO_NOT_TRACK=1`).

## snare signin: sign in once by hand for SSO, MFA and magic links (early)

If your app signs people in with single sign-on, MFA, Okta, Auth0, Clerk or a magic link, there is no password Snare could type. Run `snare signin A` (or `B`, `member`, `admin`) in your own terminal. Snare opens a browser window at your app's sign-in page (`--path` if it is not `/login`), you sign in the way you always do, and when you can see you are signed in you press Enter in the terminal. Snare then keeps the session so later runs can use it. It needs a terminal and refuses without one.

- **Where it lives.** `.snare/sessions/<role>.json`, inside the `.snare` folder that `.snare/.gitignore` keeps out of git, mode 0600 in a folder of mode 0700. Snare refuses to write or read it if `.snare`, `.snare/sessions` or the file is a link, if other users on the machine can read the file, or if git tracks it.
- **Only your app's cookies.** Snare takes the cookies of your app's own host from the browser and drops every other site's (your identity provider's, trackers'). The file is for one address: Snare sends it only to the address it was made for, so a different `--url` needs a new `snare signin`.
- **Single sign-on goes through a second site.** While you sign in, the browser may go to your identity provider and back. Snare adds no header, cookie or password of its own to anything the browser sends in that window, and it does not run the origin fence the other browser runs use (the fence would stop you at the identity provider; nothing of Snare's is there to protect). Only your own sign-in happens. It runs only for an app on this machine: a remote address is refused even with `--allow-remote`.
- **Where it is used.** Wherever Snare signs in as a role and no password is set (or you add `SNARE_PREFER_SESSION=yes` to `.snare/local.env`): the request tool, the crawl, attack files and replays. Browser runs get the cookies from the engine's environment, never from a file Snare writes. Every saved value is added to Snare's secrets list, so it is hidden in any screen, report, log or MCP answer, and it is never given to a model.
- **When it expires.** Before a run uses a session, Snare opens the page you landed on after signing in, with those cookies and no redirect followed. If the app answers 401, sends Snare to a sign-in page or to another site, or shows a sign-in form, the result is NOT CHECKED with "run snare signin <role> again", never a pass. The request tool does the same when an answer looks like a sign-in request and the landing page agrees; a real refusal for a working session (a role that may not open a page) stays a normal answer.
- `snare signin --status` lists the roles with a session, how old each is and whether it still works, without printing a value. `snare signin --forget <role>` deletes one.

Not built, and early: a session cookie limited to one path is sent on every path; an app whose sign-in page answers 200 for a dead session (a single-page app) cannot be told to be expired; a record's owner cannot be matched by an email address for a saved session (the owner is unknown), so ownership proofs that need it read NOT CHECKED. A token the app keeps in the page's own storage is saved too: see "Apps that sign in through an API or keep a token". Tested against two small local servers and the headless browser; never against a real identity provider, and the visible window has not been tried by the maintainers.

## Apps that sign in through an API or keep a token (early)

Most apps built with Next.js or React, Supabase, Firebase, Lovable or Bolt have no sign-in form Snare could fill. They send the user name and password as JSON to a route like `/api/login`, and many keep the answer's token (a JWT) in the browser and send it back as `Authorization: Bearer <token>`. Two settings in your own untracked `.snare/local.env` (or your shell) cover that:

```
SNARE_SIGN_IN_API=/api/login
SNARE_SIGN_IN_BODY='{"email":"{username}","password":"{password}"}'
# only when the answer holds a token your app sends back as a bearer header:
SNARE_SIGN_IN_TOKEN=$.token
```

- **What Snare sends.** One POST to that path on your app's own address, the body filled in from the test account (`SNARE_A_*`, `SNARE_B_*`, `SNARE_MEMBER_*`, `SNARE_ADMIN_*`), each value escaped for a JSON string. Only `{username}` and `{password}` may stand in the body, each inside quoted text; any other placeholder, a body that is not a JSON object, or a route on another host or port is refused before anything is sent. It goes through the request tool's one way out: this machine only, no redirect followed, logged with every value masked.
- **Cookies or a token.** With `SNARE_SIGN_IN_TOKEN` (a path such as `$.token`, `$.data.access_token` or `$.session.items[0].jwt`) every later request carries `Authorization: Bearer <token>`; change the header or prefix with `SNARE_SIGN_IN_HEADER` and `SNARE_SIGN_IN_PREFIX`. Without it, Snare sends the cookies the answer sets. A JWT whose `exp` time has passed is NOT CHECKED, never used.
- **Where it works.** The request tool (`send`, `prove`, `replay`), the route matrix (every role), the race runner, replays and exploit files, and the locks `snare lock` writes (the test signs in at run time through e2e's request fixture and keeps the token in memory; no file gets it). The signed-in crawl and the browser runs carry cookies only: an account that signs in by API with cookies is given to the browser as a session; an account that signs in with a token cannot be carried into a browser and is left out of those steps with a note. The api, spider, ai_feature, chat_leak and crowd lanes send a cookie to an outside tool, so they say "not checked" for an account that signs in with a token. The abuse lane tries the sign-in form and does not use this setting.
- **The token is a secret.** It joins the values Snare hides the moment it is read, is never given to a model, and never appears in a report, a log line, a lock file or an MCP answer. Snare does not send it anywhere but your app.
- **Order.** A session you saved with `snare signin` when `SNARE_PREFER_SESSION=yes` (or no password is set), then the API sign-in when `SNARE_SIGN_IN_API` is set, then the sign-in form.
- **When it fails.** The message names the method tried, the status code and the one setting to change, never a value. For example: `Signing in as account A by API (POST /api/login) was answered 401. Check the account's user name and password, or SNARE_SIGN_IN_BODY if the route expects other fields.`
- **`snare init` and the route list.** When your source has a POST route whose path says login, signin, sign-in, session, auth or token, `snare init` adds a commented `# SNARE_SIGN_IN_API=...` line to `.snare/local.env` (after the same yes as every other change). It is off until you remove the `#`; Snare never turns it on.

### Tokens the app keeps in the browser: `snare signin`

`snare signin <role>` now also saves a bearer token the app keeps in its own page storage (local storage or session storage), read while the browser is on your app's address when you press Enter: a value that looks like a JWT, or a value under a name with `token`, `auth`, `session` or `jwt`, including the JSON Supabase keeps under `sb-<ref>-auth-token` (Snare takes its `access_token`, not the refresh token). They go into the same mode 0600 file under `tokens`. Where Snare would send that session it sends the token as `Authorization: Bearer` (and the cookies, if there are any), `snare signin --status` counts them and prints no value, and a JWT past its `exp` time reads "not checked: run snare signin <role> again". Snare checks that a saved session still works by opening the page you landed on with the token; an app whose landing page answers 200 for a dead session cannot be told apart.

Supabase: a preset (`SNARE_SIGN_IN_PRESET=supabase`) is not built. Its sign-in route is on a supabase.co address, which is another host than your app, and the request tool sends only to your app's own address. Use `snare signin` for a Supabase app, or `SNARE_SIGN_IN_API` if your app has its own login route.

Not built: a token that is refreshed by a second call, a sign-in that needs a code or a second step, a token header with more than one value, and the browser crawl for an account that signs in with a token.

## Settings

Set these in your shell, or put them in `.snare/local.env` in your repository as `KEY=value` lines. Values in the shell
win over the file. `snare init` writes that file, only after you confirm, with file mode 600; you can also edit it by hand. Snare reads only the names below.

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

`E2E_OAUTH_CREDENTIALS` (a copy of the engine's login store) and `XDG_CONFIG_HOME` are read from your shell only, never from `.snare/local.env`.

Passwords reach the browser engine only through its environment, never through a command line or a file. A key goes
only to your model provider, and a sign-in is used by the engine only. A password is passed to the browser engine as a secret handle: the model is told only
its name, and the engine itself types the value into your sign-in page, so the model's text input holds a placeholder
instead of the password. What the model does see is your account's username and the pages your app shows it as text
and, when it asks, as masked screenshots, and that goes to your model provider. A secret a page displays outside a
password field is not hidden from it. Use test accounts with test data. The recording of the run (a video) is kept only
in a temporary folder and is deleted when the run ends. Recordings saved in `.snare/cache` hold the account's username, the names of the page controls it used
and the steps taken, never the password.

## Run it

```bash
cd your-repository
snare init                                                # once: the model, test accounts, installs, sign-in
snare attack --url http://localhost:3000 --dry-run        # what would run; sends nothing
snare attack --url http://localhost:3000
```

`--dir <folder>` points at a repository other than the current folder. `snare attack --help` lists everything.

To see a finding before writing your own attacks, start the sample app in this repository and attack it:

```bash
python3 examples/invoices-app/server.py
# in a second terminal
cd examples/invoices-app
snare init        # choose a model, then type ana@example.test / ana-test-password and ben@example.test / ben-test-password
snare attack --url http://127.0.0.1:4321
```

The sample lets any signed-in user read any invoice, so the attack is expected to end with one proven finding and exit code 1.
Start it with `FIXED=1` (the correct fix) or `OVERBLOCK=1` (a fix that refuses the owner too) to see the two-sided proof, in "Two-sided proof" below.
That is the expected result, not a verified one: this command has not yet been run end to end against a real model and a
real browser, so the first real run may need fixes.

## What happens on a run

For each access attack file, in order:

1. The model signs in as account A and does what the sentence describes, the way a normal user would. Snare records
   every request the browser sends to your app.
2. Snare replays the recorded reads that carry a record id (GET and HEAD only, at most 40), as account A, as account B
   and signed out, and compares the answers. Pages with no id in the address, like `/settings`, are not replayed yet:
   a file about only those shows NOT CHECKED, never PASS.
3. If B, or a visitor who is not signed in, gets A's data back, and Snare can show the data is A's (see "Whose record it is"),
   that is a proven finding. When it cannot, the finding is listed as not confirmed, with the reason. The report shows the request
   and a short excerpt with the leaked values masked.
4. Snare then replays the same reads once more as account A, in a fresh signed-in session (not the session that recorded),
   and compares them with what A got when recording: the same kind of status (a 2xx stays a 2xx) and the same shape of data
   (new values are fine, a lost field is not). This is the fix-verification control, described in "Fix verification" below.
5. The recording is saved in `.snare/cache/`, named by a hash of the file's sentence and kind, the app's address and account A's user name, so a recording is never replayed on another app or account. The next run replays the
   recorded steps instead of working them out again. Sign-in and the final page check still call the model on every
   run, so a replay costs less, not nothing. Editing the sentence records it again; adding a note does not.

## Fix verification: the attacker is blocked and the owner still gets in

After a fix, Snare replays account A's own pages and checks they still open, so a fix that stops the attacker cannot quietly lock out the owner.

Every access attack proves two things:

1. Attackers blocked: account B and a signed-out visitor get none of account A's data.
2. The owner still gets in: Snare replays A's own reads in a fresh signed-in session and compares them with what A got when recording. The report calls this "regular use".

The report prints one plain line per attack, for example:

```
Regular use: account A's own pages still load (2 of 2).
```

What each outcome means:

| What you see | Meaning | Exit code |
| --- | --- | --- |
| `Regular use: account A's own pages still load (N of N).` and no finding | Both sides hold. The closing line reads "Attackers blocked, regular use intact." | 0 |
| `BREAKS REGULAR USE` and a finding "Breaks regular use: ..." naming the request, its status when recorded and its status now | One of A's own requests now fails, is redirected, or lost its data. This is the signature of a fix that blocks everyone. | 1 |
| NOT CHECKED, "Snare could not replay as account A" | The control could not run, so Snare does not claim the owner still gets in. Never a PASS. | 3 |
| A leak finding | Attackers got in. The control line still prints, so you can see whether the owner is fine. | 1 |

A run is clean only when no leak was found and the control passed; the closing line says both. A crawl never reads your
sentences, but with the default policy a clean crawl that covered the access check passes the attackers line with its limits printed, and
its closing line says "On the pages the crawl reached: attackers blocked, regular use intact."

To verify a fix, run `snare rerun <id>` for the finding, then `snare attack` again, and expect both sides green. If the report says
BREAKS REGULAR USE, the fix is too broad: let the signed-in owner read their own record and refuse only other accounts and signed-out visitors.

The sample app shows all three outcomes. Start it in each mode, and attack it the same way:

```bash
python3 examples/invoices-app/server.py             # as shipped: a leak is found, exit 1
FIXED=1 python3 examples/invoices-app/server.py     # the correct fix: attackers blocked, owner still gets in
OVERBLOCK=1 python3 examples/invoices-app/server.py # the bad fix: attacker blocked, BREAKS REGULAR USE, exit 1
```

Limits: the control checks the reads that carry a record id (the same reads that are replayed as B), not every page, and it
needs A's recording session to have read them. A page that was refused when recorded too (or in the last run's saved answers) is not counted as a break; the report says how
many were left out. Over-block detection therefore needs a baseline from an earlier run on the app (run once before the fix, then after it)
or MEMBER and ADMIN accounts to compare. It does not replay writes.

## Journeys: `kind: works` (early access)

A journey file describes how a signed-in account reaches a deep state of your app, such as a list with data in it, so an attack can start from there. Add a line `kind: works` under the sentence:

```
A signed-in user can create an invoice and see it in their list
kind: works
```

Snare never guesses this kind from a sentence; you choose it. For each such file it signs in as account A, has the model act the
sentence out, then asks the model to assert that the journey completed. The result is PASS, or
FAIL with a finding titled "Regular use broken: <your sentence>" that names the failing step, and the run exits with 1.
The model's steps are recorded once and replayed on later runs from `.snare/cache`, under a key that includes the app's address
and account A, with the same secret filter as every other recording; a journey that failed is never saved.

Limits, stated plainly:

- It needs a model. With none chosen it shows NOT CHECKED, "needs a model: choose one with snare init". The no-model crawl cannot act a sentence out.
- It is early access and has been tested with fakes only. It has never been run end to end against a real model. How the engine labels a failed step decides whether a
  run is a FAIL or NOT CHECKED: Snare blames the app only for a failed "journey completed" assertion (or a step failure the engine
  calls a test failure), never for a model, browser or sign-in problem.
- It acts as account A and may create data in your app: use test accounts and test data. It does not replay anything as B.
- It runs only from `snare attack` on your machine. Snare's hosted runs skip `works` files and say so, and the hosted sync does not save them.

## The `.snare` folder

Snare creates `.snare/` in your repository with a `.gitignore` that holds `*`, so nothing in it is committed: the
recordings in `.snare/cache/` and your `.snare/local.env` (mode 600, written by `snare init`). If you already have a `.snare/.gitignore`, it must contain a
line with only `*`, or Snare stops. Delete `.snare/cache/` at any time; the next run records again.

## The loop (early)

`snare loop` is a controller your coding agent calls again and again (or through the `snare_loop_next` and `snare_loop_record` MCP tools). A round is: simulate an attack, find, fix and harden, verify with your own tests. It keeps a ledger in `.snare/loop/ledger.json`, stops by a named rule (converged, not improving, blocked, round limit; 5 rounds by default, 10 at most) and never says your app is secure: it lists what was checked and what was NOT CHECKED. It runs locally on your own project, calls no model, and downloads and installs nothing; a missing tool reads NOT CHECKED with its install command. Hardening (BLA, only if you ship client code) works on a copy and is restored if your tests fail. Run only against fakes so far; the real reverse-engineering and canary parts are not built. See the guide page `snare guide loop`.

## Safety rules

- Snare attacks only this machine (`localhost`, names ending in `.localhost`, `127.0.0.1` and `::1`). Any other address is
  refused before anything is sent, even with `--allow-remote`. Only `snare request`, `snare matrix` and locks reach one
  staging copy you own, after `snare staging allow` (see Staging below).
- Only reads are replayed. Snare never resends a recorded write. While recording, the model uses your app as account A
  would, so it may submit forms: use test accounts and test data.
- Abuse attacks (the same request sent many times) and load attacks are listed as skipped, because the local attack command does not run them.
- The local command does not run the pentesting engine. It runs a scanner (gitleaks, OSV-Scanner, Trivy, Nuclei, ZAP baseline) only when you name its lane,
  only if you installed it, as a separate program with no password, key or header in its environment, within the caps in
  `snare.scope.toml`. Snare never bundles a scanner, a Nuclei template or the ZAP image, and never downloads anything without your yes: gitleaks, OSV-Scanner, Trivy and katana can be fetched as pinned, checksum-checked releases into Snare's own folder after you agree (see "What Snare installs" in the install guide, `snare init --tools`); Nuclei, ZAP's image, the pentesting engine, garak and Docker stay yours to install.
- Nuclei runs with interactsh callbacks off and the template download blocked; results off the `--url` address are dropped. Repository scanners
  read only the repository folder, and results under `.snare`, `.git` or `node_modules` or outside the folder are dropped.
- OSV-Scanner looks advisories up online: the names and versions of your dependencies leave this machine, and Snare prints one line
  saying so before it runs. Your code does not leave. Set `offline = true` in `snare.scope.toml` to use only advisory databases already on this machine.
- The crawl (no model) never leaves the address in `--url`, and the sign-in page must be on that same host and port.

## Attacker swarm: a swarm of attackers against your running app (early access)

`snare crowd` runs a seeded plan against your running app: background traffic walks account A's pages while a hostile user replays reads as another account and signed out. It shows whether the attack worked, whether the regular users finished, and whether the app held while it was attacked.

**Status.** Run once for real with k6 2.4.0 on the bundled sample app (2026-11-28, a crowd of 5 for 1 minute on this Mac): k6 accepted Snare's flags, the crowd walked account A's pages, and the attack was found. On that short run the "app held while attacked" line was NOT CHECKED (too few requests to compare). Treat every number it prints as unconfirmed until you have run it on your own app.

It starts the unmodified k6 binary (AGPL-3.0) as a separate program for the background traffic and runs the hostile user from
Snare's own code. Snare never downloads, bundles or changes k6.

### Run it

1. Install k6 yourself (on a Mac `brew install k6`; other systems: https://grafana.com/docs/k6/latest/set-up/install-k6/).
2. Run `snare attack --url <address>` once with no model (`SNARE_MODEL_PROVIDER=none`). The crawl saves account A's
   pages in `.snare/baseline`; the swarm walks those pages. Without them `snare crowd` stops with exit code 2 and says so.
3. Print the plan first: `snare crowd --users 10 --dry-run`. It sends nothing and does not start k6.
4. Run it: `snare crowd --url http://localhost:3000 --users 10 --minutes 2`.
5. To run the same plan again, use the command printed after "Replay:", which carries the seed.

Example output (from the engine's tests, with k6 faked):

```
$ snare crowd --url http://localhost:3000 --users 4 --minutes 1 --seed 0000beef
Snare crowd on http://localhost:3000: a swarm of attackers against your running app
  Hostile user   user 1 of 4 (timing only until a pool of test accounts exists), joined at 0:22, walked 1 page as a regular, then: replay as account B, replay signed out
  ATTACK         SUCCEEDED    replay as account B: read 1 record of account A's (f-1a2b3c4)
                 BLOCKED      replay signed out: 2 records tried, nothing of account A's came back
  USERS          3 of 3 completed account A's walk (4 pages); 0 slow; 0 failed
  COLLATERAL     p95 900 ms while the hostile user ran, 500 ms before (+80%); errors 0.0% before, 0.0% during
```

The verdict under it has three lines: "Attackers blocked", "The fix did not break your app" and "The app held while attacked".

### What it does

| Part | What happens |
| --- | --- |
| Background traffic | Each background user signs in as account A once, by filling your sign-in form over plain HTTP, and sends GET requests to the pages the crawl saved. Never a page whose address looks like signing out, deleting, paying or resetting a password, and never a redirect. |
| The hostile user | Signs in as account B and sends GET requests only, at most `rate_per_second` from `snare.scope.toml` (default 10). It walks a few pages as a regular user, then replays account A's records as account B and signed out. |
| The slowdown | The COLLATERAL line compares how fast the background traffic was served before the hostile user joined with while it ran. |
| The seed | Fixes who is hostile, when it joins, how many pages it opens as a regular first, and the order of its behaviours. It does not fix network timing or what your app holds, so numbers can differ between two runs of one seed. |

### Limits and safety

- **Caps:** 2 to 20 users, 1 to 5 minutes, and at most 5 users with `--allow-remote`. Checked before anything is sent and again on the
  k6 config. k6 stops itself early when more than 5% of requests fail or p95 passes 5000 ms.
- **Kill switch:** Ctrl+C, a timeout or any error stops k6 before Snare exits.
- **Secrets:** k6's environment holds no password, key or `SNARE_HEADER`. Session cookies sit in a file with mode 600 inside a temporary
  folder that is deleted at the end. Nothing printed holds a password or a session cookie of 8 characters or more.
- **Nothing is saved:** a swarm writes no recording and no run log, so `snare rerun` still refers to the last `snare attack`.
- **One hostile user:** the plan has one hostile user among the background users. The hostile user's slot is shown as "timing only until a pool of test accounts exists": it decides when the hostile user joins, not what it can reach.
- **The held line:** "The app held while attacked" comes from the COLLATERAL measure: the background users' p95 and errors before the hostile user joined against while it ran. It FAILs when p95 is at or over 5000 ms or 5% or more of requests fail while it ran, or when a user failed a page that loads fine alone. It says nothing about whether the attack worked. If k6 ends early, writes no results or has too few requests to compare, that line reads NOT CHECKED with the reason, never PASS.
- **On one machine** your app, k6 and Snare share the processor, so a few percent of slowdown either way is noise.

### Three behaviours to confirm with a real k6

These three were not individually confirmed (the one real run in 2026-11-28 did not exercise them on purpose). The opt-in tests in
`tests/test_k6_local.py`, `tests/test_k6_crowd.py` and `tests/test_crowd_cli.py` check them once k6 is on your PATH.

1. After Snare stops k6 (SIGTERM), the points file is still readable. If it is not, the reader marks it cut off and the held line reads
   NOT CHECKED, never PASS.
2. k6's `check()` accepts tags as its third argument, which the swarm script uses to tag each page check.
3. `randomSeed` can be imported from `k6` (the script seeds its page choices with it).

## Whose record it is

That account A can open a record proves nothing: an app with the bug lets A open other people's records too. So a leak is proven only
when Snare can show the record is account A's, from what it compared: a page of account A links to the record (or, for a JSON list,
names its id) for A, and that same page does not do so for account B or a signed-out visitor. What B and a signed-out visitor are shown
there has to be known: no answer, a rate limit, a server error or a page too long to read in full says nothing. A page with no record in
its address, like a list or a dashboard, is proven as a leak only when it shows account B a value from account A's answer for a record
shown to be A's. This applies to the crawl, attack-file replay, the swarm's hostile user, the AI attacker and API lanes and saved
exploits. The chat_leak lane compares with what B and a visitor see on your `owner_paths`.

When Snare sees data come back and cannot show whose it is, the finding is not dropped. It is listed as **not confirmed** (`unconfirmed`
in the reports), with the reason; it is never counted as proven, has no `snare exploit save`, and `snare rerun` answers 3 for it.
"Attackers blocked" then reads NOT CHECKED and is required whatever `snare.policy.toml` says, so the run is never CLEAR: it is
INCOMPLETE (exit 3), or HOLD (exit 1) when something else fails a required line. If the record is meant to be public, list its path
under `public` in `snare.scope.toml`; the crawl then does not compare it. Snare cannot tell apart a record account A is listed but does
not own, such as one a colleague shared with A alone, or a public record only a page of A's happens to list.

An app whose lists appear only after a script runs, and answer in a shape Snare does not read (it reads links in pages, and the ids of a
JSON list named like the record's address), gets "not confirmed" rather than a proven leak.

## The verdict

Every run prints one verdict for the commit (or "this folder" outside git), then the rows, then each scanner lane. The verdict has two security lines: "Attackers blocked" and "The fix did not break your app". A line for a check that did not run reads NOT CHECKED with its reason, so it never counts as a pass.

    Snare verdict for a1b2c3d on http://localhost:3000   HOLD
      Attackers blocked              FAIL         Another account's data is readable by account B: /api/invoices/4821 (replayed, snare rerun f-1a2b3c4).
      The fix did not break your app PASS         Account A's own pages still load (2 of 2); the admin account (ADMIN) still opens its pages (4 of 4).

The overall word is CLEAR, HOLD or INCOMPLETE. CLEAR means every required line passed, and the note under it reads "Clear means no
findings on what Snare could reach." It is not a promise that nothing else is wrong. HOLD means a required line failed. INCOMPLETE means
nothing failed but a required line was not checked. A scanner that finds nothing never makes a line pass. A crawl (no model) that signed
in, reached at least two pages and replayed at least one of account A's records as B and signed out can pass the attackers line; the
reason says what it could not reach, and your attack sentences were not read. A possible cross-account read Snare could not confirm
keeps that line from passing (see "Whose record it is"). Every finding prints `Id: f-1a2b3c4 (replayed)`, `(unconfirmed)` or
`(tool-reported)` and a `Rerun:` line. Findings from a scanner are never called replayed.

### Known limits (Phase 2)

These are stated in the report and are not checked yet:

- A same-workspace member acting as the attacker (a member opening an admin page). MEMBER and ADMIN are controls for fix verification, not attackers.
- A list that loses entries but still answers 200 (an over-block that hides the owner's own rows).
- Share links Snare is not told about. Declare a test one under `public` in `snare.scope.toml` to have it checked.
- Over-block detection needs a baseline from an earlier run on the app, or MEMBER and ADMIN accounts, to compare with. In a fresh folder, a
  page refused for account A that was refused when recorded too is not counted as a break.

## Registering Snare with your coding agents (early)

`snare setup` registers Snare's MCP server and its three skills with Claude Code, Codex and Cursor in your own user-level settings. It shows the plan first, asks before writing, saves a copy of each settings file it edits, and `snare setup --undo` removes what it added. Because Snare is not on npm, the entry points at the absolute path of the copy that ran setup (a checkout or an unpacked release): run `snare setup` again after you move or upgrade it, and `snare doctor` reports when the entry or the skills are out of date. It edits nothing in your repositories, uses no network and starts no program. e2e's MCP server and BLA are not registered by it; it prints their commands for you to run, with a warning that e2e's code-running tool runs any JavaScript. It is early: tested with fake settings files, not against the real agents. Details: `plugin/cli/README.md`.

## After a change: the agent playbook (early)

Your own coding agent can run Snare after a pull request, an update or a finished feature, on your own plan, with no Docker and no extra service. Snare ships a skill for it, `snare-after-change`, and two local MCP tools. All of it is early and has not been run against a real app by Snare's maintainers.

- `snare init --yes --skills .claude/skills` adds the skill for Claude Code, and `--skills .agents/skills` adds it for Codex and Cursor. `snare doctor` shows whether it is installed for the agents it finds, and whether e2e's MCP is registered (`npx e2e mcp`), with the one command to fix each. It installs nothing.
- `snare_map_change` reads git on this machine and lists what changed: files, server routes and handlers it recognises (Express-style calls, Next.js route handlers and pages, FastAPI, Flask), auth, permission, middleware and database code, added or changed packages, and candidate paths from `attacks/`. It says what it could not recognise, never reads `.env` files and never prints a secret value.
- `snare_suspect` records a flaw the agent suspects, in `.snare/suspects.json`, labelled "suspected by the agent, not proven": route and method if known, who could do it, one sentence, file and line. Text is length-limited and secrets are masked. It can list suspects and resolve one with a short reason.
- A suspect is never a finding. While one is unresolved the verdict is INCOMPLETE (exit code 3), never CLEAR, and `snare.policy.toml` cannot change that. The screen, `summary.md`, `report.json` and the pull request comment list it as "suspected, not proven". A file Snare cannot read gives NOT CHECKED the same way. Only a flaw Snare's own replay shows is proven, and a proven failure still gives HOLD.
- Without the request tool below, Snare proves only reads, and a write (create, edit, publish, delete) stays suspected. The skill tells the agent to say so for any write it could not prove.
- Not built: running a suspect's follow-up through `snare recheck` automatically (TODO: a suspect would need to carry an attack file), and hardening shipped code.

### The request tool and write proof (early)

Two more MCP tools, `snare_request` and `snare_prove`, and the commands `snare request send`, `snare request prove` and `snare request replay`. The agent plans; Snare's own code sends. The agent gets no shell and no way to run code. Everything here is early: it is tested against small local apps, never against a real app by Snare's maintainers.

**`snare request send`** sends one request to your own app as a role the agent names: `signed_out`, `A`, `B`, `member` or `admin` (the accounts you set in `.snare/local.env`, as for `snare attack`). Snare signs in itself. It returns the status, a few headers (no `Set-Cookie`) and a body excerpt of at most 2,000 characters with secrets masked, and never a cookie, token or password.

- Only your own machine. The host is looked up and every address must be loopback (127.0.0.1, ::1); a name that resolves anywhere else is refused, and a name is then connected to by the address it resolved to. `--allow-remote` does not exist here.
- Only your app's own address: the saved `SNARE_APP_URL` when you set one. `hosts` in `snare.scope.toml` can narrow this and nothing in that file can widen it or turn writes on.
- No redirect is followed. A page that redirects is shown with its `Location`, and that address is not opened.
- GET, HEAD and OPTIONS are allowed. A path that looks like log out, delete, pay or reset is refused for every method.
- Limits: 100 requests per session (`SNARE_REQUEST_CAP`, at most 500), the answer is read up to 200,000 bytes, a write body is at most 4,096 bytes. Each MCP server run is one session.
- Every request is logged in `.snare/request-log.jsonl` (role, method, path, status, and for a write the body with secrets masked). If that file is a link or over 5 MB, Snare sends nothing.
- The caps and the proven mark in `.snare/suspects.json` live in files under `.snare/`. They hold against a mistaken agent and against anything a request can do, but not against an agent that edits Snare's own files with its file tools. Set your agent to ask before it edits anything under `.snare/`.
- Each call signs in again, because Snare keeps no session on disk. An app that rate-limits sign-ins may refuse many calls in a row.

**Writes are off until you turn them on.** POST, PUT, PATCH and DELETE are refused unless you add `SNARE_REQUEST_WRITES=yes` to `.snare/local.env`, or set it in your shell, for a test copy of your app. This follows the same rule as the AI attacker settings: a `.snare/local.env` that git tracks, or a `.snare` that is a link, is ignored, and no MCP argument, committed file or answer from your app can turn writes on. The agent cannot approve a write for you. Keep your agent from editing `.snare/local.env` without asking: Snare cannot tell your edit from the agent's. When writes are on: loopback only, a write cap of 5 per session (`SNARE_WRITE_CAP`, at most 25), and every body must hold `{marker}` in a text value, which Snare replaces with its own `snare-marker-xxxxxxxx` so records it makes are recognisable. A DELETE is allowed only for a record this same session wrote (the marker comes from the log). Snare deletes nothing on its own and says which records to remove. A PUT or PATCH can change a record that already exists, not only add a marked one (that is how a check that user B can change user A's record works), and a write proof that is refused sends a second, control write as the authorised role. So turn writes on only for a test copy whose data you can reset.

**`snare request prove`** decides proven, not proven or NOT CHECKED with no model, for one candidate request:

- A read uses the ownership rules of saved exploits: a record is called account A's only when A's own list page shows it for A and not for B or a signed-out visitor. Proven means the role that should not got it. A path with no record, or no such list page, is NOT CHECKED.
- A write uses the write-effect rule. Snare reads as an authorised role (baseline), sends one marked write as the weaker role, and reads back as the authorised role. It is proven only if the marker is there after and was not there before. A refused write (401 or 403) is called not proven only when the same marked write by the authorised role did show up in that read back, so a read back that cannot see writes is never a pass. A 2xx answer with no record, a 400 or a 404, a server error, no answer, a sign-in that fails, a read back that repeats what it is asked, or writes switched off give NOT CHECKED with the reason.
- Pass `--suspect <id>` and Snare marks the suspect proven in `.snare/suspects.json`, only when it proves it. The suspect stays open: the run is INCOMPLETE until it is fixed and resolved, and the line says it was proven by Snare.
- Clean-up: Snare names the marker values it wrote. It deletes nothing. Remove them yourself or reset your test data.
- `--save <name>` keeps a proven write as `.snare/proofs/<name>.json` (the candidate, with `{marker}` still a placeholder; no secret, address or answer). `snare request replay <name>` runs it again with no model through the same gates: it can say proven (still works), not proven (refused, with the control write) or NOT CHECKED, never more. A proof file cannot turn writes on, name another address or widen a cap, and a hostile or edited file is refused.

Not built: committing a write proof to `exploits/` so that `snare attack` and CI replay it on every pull request (the committed exploit format stays GET only, and a committed file cannot carry a body), a proof that a DELETE or a multi-step flow is allowed, automatic clean-up, a proven suspect holding the verdict (a proven suspect keeps the run INCOMPLETE, not HOLD), and any run against a real app. Exit codes: send 0 answered, 3 no answer, 2 refused; prove and replay 1 proven, 0 not proven, 3 not checked.

## Traps (early)

Offense is the new defense. A trap is a decoy Snare plants inside your own app, so that someone who probes or breaks in touches it and raises an alert while it is happening. Traps are early, and they are an alarm, not a promise that an attacker is stopped.

Try it first: `snare try --traps` plants traps in Snare's own sample app (in a temporary folder, never your files), checks each one, sends one request to a decoy document and shows the alert it raised, in plain words. No account, no key, no Docker. `snare try --traps --keep` keeps the trapped sample running in `./snare-sample` so you can trip the traps yourself.

The six kinds, each with the alert level it raises:

- `decoy_route` (probe): a path that no real visitor has a reason to open, like an old export or backup. Probes are logged to stdout and never sent outbound.
- `decoy_document` (bait): a made-up config or env file, or a `.git/config`, holding honey credentials. Alert goes to your sinks.
- `honey_credential` (credential): an API key or a login that exists only as a decoy. Presenting the key, or signing in with the decoy login name, raises a credential alert.
- `rabbit_hole` (probe, then bait): made-up 20-record pages with a next cursor that never end. The first page raises a probe alert; reaching page `bait_after` (default 5) raises a bait alert. It never sleeps or slows the answer.
- `ai_checkpoint` (probe, then bait): a reconciliation puzzle. A GET returns instructions, records and a sealed cursor, and the first GET raises a probe alert. The caller must POST a computed answer back, page after page; a wrong answer gets 409. After `bait_after` correct answers (default 3) a bait alert tagged `ai_suspected` fires. This is a heuristic on the answers, not proof of what the caller is. Decoy documents can carry a line that points to this endpoint.
- `breadcrumb` (no alert of its own): a hint in an HTML comment, a bundle string or `robots.txt` that points at a decoy.

Commands (all take `--dir`):

- `snare traps plan` reads your routes and writes `snare.traps.toml`, which you commit and may edit. It sends nothing. `--check` writes nothing and exits 1 when a planned trap clashes with a real route; run it in CI.
- `snare traps install` copies one runtime file with no dependencies into your repository (Node: `snare-traps/snare-traps.mjs`; Python: `snare_traps.py`) and prints the wiring. It never edits your app's files.
- `snare traps verify` checks every trap on your own machine and then runs the surface attack.
- `snare traps lock` writes `security-tests/traps.e2e.ts`, which keeps the traps it covers true (the honey login is checked only by `snare traps verify`). `snare traps install` also writes `snare.traps.gitleaks.toml`, an allowlist for honey keys: if you scan with gitleaks, run `gitleaks detect --config snare.traps.gitleaks.toml` so a decoy document saved from a running app is not reported as a leaked key.
- `snare traps list` prints the register (`--json` for one JSON object); `snare traps rotate` changes every honey value (old values still raise an alert).
- `snare traps test-alert` sends one marked test alert to each sink set in your shell.

Exit codes: 0 done, 1 something needs attention (a clash, a failed check, an edited lock; `test-alert` exits 1 when no outbound sink is set or a send fails), 2 Snare could not start (no routes, a bad `snare.traps.toml`, no runtime installed).

Wiring is fail-open, so a broken trap setup never takes your app down: Node and Express use `loadTraps()`, Python uses `load_traps()`, and Next.js builds the traps inside a try/catch (if your tsconfig does not set `allowJs` and `resolveJsonModule`, add them).

Settings, all read from the app's own environment:

- `SNARE_TRAPS_SECRET`: at least 32 bytes (`openssl rand -hex 32`). Without it traps stay off. Honey values are derived from it at run time.
- `SNARE_TRAPS=off`: turns traps off.
- `SNARE_TRAPS_SINK=memory`: keeps alerts in memory for local checks on your own machine only. The alerts endpoint answers only a raw loopback socket with no `X-Forwarded-For` or `Forwarded` header. Do not set it on a deployed app: behind a same-host proxy that adds no forwarding header, the endpoint would be open to the internet and would list visitor addresses and user agents (never secrets). Use a webhook or Splunk sink in production. The endpoint also needs the header `x-snare-traps-token`, the first 32 hex characters of HMAC-SHA256 of the text `events-token` keyed with `SNARE_TRAPS_SECRET`. Without it, `/__snare_traps/events` and `/__snare_traps/reset` answer exactly as a path your app does not have, so a visitor cannot tell the traps are installed.
- `SNARE_TRAPS_WEBHOOK`: a Slack, Discord or any webhook address.
- `SNARE_TRAPS_SPLUNK_URL` and `SNARE_TRAPS_SPLUNK_TOKEN`: a Splunk HTTP collector.
- `SNARE_TRAPS_ALLOW_PRIVATE_SINK=yes`: allows a sink on a private or loopback address.
- `SNARE_TRAPS_BLOCK=credential` or `bait` and `SNARE_TRAPS_BLOCK_MINUTES`: blocking is off unless you set it. Run `snare traps verify` and the lock with it off: with blocking on, the honey-key check blocks the verify session and the honey-login check then gets a 403 and fails. Blocks are per instance. On hosting with several instances, send the webhook alerts to your own firewall or WAF rule so one alert blocks everywhere.
- `SNARE_TRAPS_TRUSTED_PROXIES`: a comma list of proxy addresses or CIDR ranges (for example `10.0.0.0/8,203.0.113.5`), or `platform`. When the connection comes from a listed proxy, the visitor is the rightmost `X-Forwarded-For` address that is not itself a listed proxy, and the request is not shared. Use `platform` only on a host that overwrites `X-Forwarded-For`.
  Without this setting, a request counts as shared (many visitors may sit behind one address) when its socket address is private, loopback or link-local (10/8, 172.16/12, 192.168/16, 127/8, 169.254/16, `::1`, `fc00::/7`, `fe80::/10`), or when it carries `X-Forwarded-For` or `Forwarded`. For a shared request, IP and session blocks are skipped and only the honey-key (token) block applies. A direct visitor can add an `X-Forwarded-For` header to make itself shared and so escape IP and session blocks; the token block still catches the honey key it used.
- `SNARE_TRAPS_CLIENT_IP_HEADER`: off by default. The name of one header your proxy sets with the visitor's address: `x-forwarded-for`, `x-real-ip`, `cf-connecting-ip`, `true-client-ip`, `x-vercel-forwarded-for`, `x-nf-client-connection-ip` or `fly-client-ip`. Snare reads it only when `SNARE_TRAPS_TRUSTED_PROXIES` lists at least one address or range, or `SNARE_TRAPS_PLATFORM` names a platform whose proxy sets that header; under Next.js only the platform works, because Next.js gives middleware no socket address and a proxy list is ignored there; otherwise the runtime prints one warning line and ignores it. The visitor is the rightmost address in the header that is not a listed proxy; a value that is not an address (with a port, or `unknown`) counts as shared with no address. When the socket address is known and is not a listed proxy, the header is not read. Set it only when every request reaches the app through that proxy, and set `SNARE_TRAPS_PLATFORM` only to the platform the app actually runs on: anyone who can reach the app directly can write the header. Node and Python (ASGI, WSGI, http.server) read it the same way.
- `SNARE_TRAPS_PLATFORM`: `vercel` (with `x-forwarded-for`, `x-real-ip` or `x-vercel-forwarded-for`), `netlify` (with `x-nf-client-connection-ip`) or `cloudflare` (with `cf-connecting-ip`). With Cloudflare in front of your own server, make sure the server accepts connections only from Cloudflare.
- `SNARE_TRAPS_MEMORY_PORT`: with `SNARE_TRAPS_SINK=memory`, the Node runtime also serves the alerts endpoint on `127.0.0.1:<port>`, for Next.js, whose middleware has no socket address. The same rule applies as on the app's own address: only a raw loopback connection with no forwarding header is answered. For your own machine only.
- `SNARE_TRAPS_JA4_HEADER`: the name of a header your proxy sets with a client fingerprint.

Limits: answers are at most 16 KB; at most 200 trap answers per visitor per hour and 50 per instance per second; 10,000 visitors are remembered. Limits and blocks are per instance.

What it never does: nothing is run on or sent to a visitor's machine beyond the HTTP answer. Decoys are inert text and JSON with made-up values. Honey values are never stored in the repository.

Alerts use the OCSF Detection Finding shape, with ATT&CK technique ids per kind (for example T1595 and T1083 for a decoy route, T1552.001 for a decoy document, T1078 and T1552 for a honey credential, T1119 for a rabbit hole). Duplicates are dropped for 10 minutes, and at most 60 go outbound a minute.

`snare traps verify` runs against the app on your machine, started with `SNARE_TRAPS_SINK=memory` and `SNARE_TRAPS_SECRET` set. It sends one request to each trap through Snare's request tool and answers PASS, FAIL or NOT CHECKED per trap. The checkpoint and the honey login need `SNARE_REQUEST_WRITES=yes`. It reads the alerts with that token, so set `SNARE_TRAPS_EVENTS_TOKEN` for the command: the derived token, which reveals no honey value. Give a coding agent only this token, never `SNARE_TRAPS_SECRET`, because every honey value is derived from the secret. Print the token with `printf %s events-token | openssl dgst -sha256 -hmac "$SNARE_TRAPS_SECRET" -r | cut -c1-32`. If `SNARE_TRAPS_EVENTS_TOKEN` is not set, verify derives the token from `SNARE_TRAPS_SECRET` when that variable is present. It presents the honey key only in `authorization` or `x-api-key`. It keeps the ids of events it has already reported in `.snare/traps-verify-seen.json`, so earlier events are not reported again as stray.

Known limits: under Next.js without `SNARE_TRAPS_CLIENT_IP_HEADER`, events carry no source address, the per-visitor limit keys on the user agent, and IP and session blocks never apply; see "Next.js and apps behind a proxy" below. Snare does not read the address from a request header by default, because a visitor can set it. The runtime cannot see your routes at run time, so run `snare traps plan --check` in CI to catch a new route that collides with a trap path. The lock does not check the honey login (verify does, with writes on). Next.js needs 15.5 or later for Node.js middleware.

### Next.js and apps behind a proxy

Next.js middleware does not get the socket address. Behind a proxy you trust, set `SNARE_TRAPS_CLIENT_IP_HEADER` with `SNARE_TRAPS_TRUSTED_PROXIES` or `SNARE_TRAPS_PLATFORM`, as above, and events carry the visitor's address again. Under Next.js `SNARE_TRAPS_TRUSTED_PROXIES` does not work, because Next.js gives middleware no socket address to compare against, and the address is read only through `SNARE_TRAPS_PLATFORM`. A self-hosted Next.js app behind nginx or any proxy you run yourself gets no visitor address: its traps alert but never block by address or session. Set `SNARE_TRAPS_PLATFORM` only to the platform the app actually runs on; on a self-hosted app it would make Snare trust a header any visitor can write. Python apps behind a proxy (an ASGI app behind a load balancer, for example) use the same settings, with a proxy list or a platform.

To verify and lock under Next.js on your own machine, start the app with the alerts endpoint on its own port, then point verify at it. The example is for an app running on Vercel; use your own platform and its header:

    SNARE_TRAPS_SECRET=<from your secret store> SNARE_TRAPS_SINK=memory SNARE_TRAPS_MEMORY_PORT=47120 \
      SNARE_TRAPS_CLIENT_IP_HEADER=x-forwarded-for SNARE_TRAPS_PLATFORM=vercel npm run dev
    SNARE_TRAPS_EVENTS_TOKEN=<the token derived from the secret> SNARE_TRAPS_CLIENT_IP_HEADER=x-forwarded-for SNARE_TRAPS_PLATFORM=vercel SNARE_TRAPS_EVENTS_URL=http://127.0.0.1:47120/__snare_traps/events snare traps verify

Run the lock the same way, with `SNARE_TRAPS_EVENTS_URL` and `SNARE_TRAPS_EVENTS_TOKEN` set when you run `npx e2e run`. Without `SNARE_TRAPS_CLIENT_IP_HEADER` in the shell, verify and lock stop under Next.js with one line (exit 2). `examples/next-app` in the Snare repository is a small Next.js app wired this way.

SARIF: proven findings are already exported as SARIF 2.1.0 to `.snare/report/findings.sarif`, which you can upload to GitHub code scanning.

## Lanes

| Lane | What runs | Licence | Sends |
| --- | --- | --- | --- |
| `surface` | Snare's own signed-out checks (no model, no account): when the browser engine is installed, a signed-out look in a browser that follows your app's links, so pages and data requests that appear only after JavaScript runs are found; then pages, scripts and data routes read with plain GET requests (at most 103 of Snare's own in all), security headers, exposed files, secrets in pages (gitleaks), open redirects, CORS; debug pages and source maps on remote addresses only | Apache-2.0 (gitleaks: MIT) | Requests to `--url` only: GET from Snare, and GET and HEAD from the browser |
| `exploits` | Snare's replay of the attacks saved in `exploits/` (on by default when that folder has a file): plain HTTP as your test accounts and signed out, no browser, no outside program, and Snare calls no model. Each file reads WORKS, BLOCKED or NOT CHECKED | Apache-2.0 | GET requests to `--url`; for a chat exploit, one of Snare's fixed prompts to your chat route, answered by your feature's model |
| `access` | Snare's replay of each access attack file as account B and signed out; recording a file needs a model (coming soon) | Apache-2.0 | Requests to `--url`, model calls |
| `crawl` | Snare's no-model crawl (the default when the model is None) | Apache-2.0 | Requests to `--url` |
| `works` | Journeys, coming soon | Apache-2.0 | Requests to `--url`, model calls |
| `abuse` | Snare's own sign-in and flood checks over plain HTTP (no model, no browser, account A only) | Apache-2.0 | Requests to `--url` only |
| `matrix` | Snare's own route matrix (early): every route in your source tried as every role, no model, no browser; writes only when you turned them on | Apache-2.0 | Requests to `--url` only |
| `race` | Snare's own race checks (early): for each rule you wrote in `.snare/rules/`, a burst of identical requests at the same instant (at most 20), judged by your rule, no model, no browser; only when you turned writes on | Apache-2.0 | Requests to `--url` only |
| `inject` | Snare's own check of GET parameters over plain HTTP (opt-in, no model, no browser, no account): a harmless marker and a single quote on parameters the crawl found (at most 20 parameters and 40 requests; a clean parameter takes 2), each hit confirmed a second time. It reports input that comes back unescaped in a page and a database error message. It does not see stored, DOM, blind or time-based injection, POST bodies, JSON APIs, or anything in source code | Apache-2.0 | GET requests to `--url` only |
| `chat_leak` | Snare's own chat checks over plain HTTP (no model of Snare's): 12 fixed prompts to your chat route as account B and signed out, looking for account A's data in the answers; account A must still get answers | Apache-2.0 | Requests to `--url` only; your feature's own model answers the prompts, at your cost |
| `secrets` | gitleaks 8.19 or newer, with `--redact` | MIT | Nothing |
| `deps` | OSV-Scanner | Apache-2.0 | Dependency names and versions (unless `offline = true`) |
| `config` | Trivy `config`, with `--skip-check-update` | Apache-2.0 | Nothing during a run |
| `web` | Web scanner lane, coming soon | MIT | Requests to `--url` only |
| `ai_feature` | Prompt-injection lane, coming soon | Apache-2.0 | Prompts to the chat route under `[ai_feature]` on `--url` |
| `zap` | Baseline web scanner lane, coming soon | Apache-2.0 | Requests to `--url` only |
| `spider` | Spider lane (more start paths for the crawl), coming soon | MIT | Requests to `--url` only |
| `api` | API lane (the OpenAPI file under `[api]`, GET only unless `writes = true`), coming soon | MIT | Requests built from your OpenAPI file to `--url` only |
| `pentest` | Opt-in agent-driven lane, coming soon | Apache-2.0 | Your app's pages and answers, your attack files' sentences and, with `--deep`, the sentence you gave `snare check`, to your model provider; with `source = true` also a filtered copy of your source |

Without `--lanes` and without `lanes` in `snare.scope.toml`, `exploits` runs whenever `exploits/` has a file; `access`, `crawl` and `works` run when test accounts are set; with no test accounts, `surface` runs, plus `secrets` and `deps` in a project folder and `web` when Nuclei is installed. With a `lanes` list in `snare.scope.toml`, `--lanes` can only pick lanes from that list. A scanner that is not installed reads
NOT CHECKED with its install line, and the verdict is INCOMPLETE until you install it or leave its lane out. `--url` is optional only when
every lane you pick just reads your folder (`secrets`, `deps`, `config`).

Scanner notes:

- ZAP's `:stable` image tag moves, so two runs months apart may use different ZAP versions. Snare never pulls the image; you do. What
  ZAP's own process contacts when it starts (for example add-on updates) is unverified: Snare passes nothing of yours to it, but it does not control ZAP's own network behaviour.
- OSV-Scanner sends package names and versions to look up advisories unless you set `offline = true` in `snare.scope.toml`. Snare prints one line before it runs.
- The `secrets` and `config` lanes skip generated and vendored folders at any depth: `node_modules`, `.next`, `.vercel`, `.turbo`, `.nuxt`,
  `.svelte-kit`, `dist`, `build`, `out`, `coverage`, `.venv`, `venv`, `__pycache__`, `.git`, `.snare`, `vendor` and `target`. gitleaks's `dir`
  command does not read `.gitignore`, so this list is how build output stays out; Snare writes a temporary gitleaks config (default rules plus
  a path allowlist) outside your repository. Add your own folders with `exclude_paths` in `snare.scope.toml`, for example
  `exclude_paths = ["docs/fixtures", "tests/data"]` (plain relative folders or files, at most 20, no patterns). A real secret inside an
  excluded folder is not reported, so keep this list to fakes and generated code. OSV-Scanner skips `node_modules` and git-ignored folders on its own.
- Findings from a scanner are as the tool reports them. The default policy fails the attackers line on `secrets` findings at high or above;
  add `deps`, `config`, `web` or `zap` to `fail_on` in `snare.policy.toml` to hold on those too.

## The abuse lane

`--lanes abuse` (or `abuse` in `lanes` in `snare.scope.toml`) is opt-in. It runs three checks with Snare's own requests, no model and no browser:

- **Sign-in limit.** Wrong sign-ins with made-up addresses on the reserved `example.invalid` domain, the shape of credential stuffing.
  PASS when the app refuses (429, 423 or 503, a `Retry-After` header, or a challenge or too-many-attempts message that the first wrong
  answer did not show). FAIL when every try is answered as an ordinary wrong password.
- **Account enumeration.** Two wrong passwords for account A's address and two for made-up addresses. FAIL (medium) when the answers differ.
  NOT CHECKED when the same try gets different answers twice, or the sign-in limit fires first.
- **Route limits.** Each route under `[abuse]` (AI calls, sign-up, sending email, exports), sent as account A. FAIL when every request is served.

```toml
[abuse]
attempts = 20   # 5 to 50: wrong sign-ins, and requests per route, at most
routes = [{ method = "POST", path = "/api/chat", body = '{"message": "What is due?"}' }]
# consent = "staging.example.com"   # needed, with --allow-remote, for an address that is not on this machine
```

Each check stops at the first refusal, sends at most `rate_per_second` requests a second (ceiling 20) and stops at `minutes_per_lane`.
Account A's password goes only into one sign-in that proves the form works. The lane runs after every other lane, because once your app
refuses this machine, later requests from it may be refused too. Its findings are `observed` (Snare sent the requests and saw the answers);
`abuse` is in the default `fail_on`, so a high finding holds the merge, while account enumeration is medium and does not hold unless you set
`severity_at_least = "medium"`. A clean abuse lane is PASS in its own block and adds what it saw to a PASS of Attackers blocked, but it cannot
make that line PASS alone: an access or crawl check must run too, and a lane that did not finish says so and reads NOT CHECKED. It handles a plain
sign-in form only (like the crawl): a sign-in drawn by JavaScript only is NOT CHECKED. Off this machine it needs `--allow-remote` and
`consent = "<host>"` under `[abuse]`. It does not check per-account lockout of a real account, or slow attacks spread over hours or many addresses.
A limit keyed on a proxy header (such as `X-Forwarded-For`) cannot fire for requests that come from this machine; when the lane sees none
of the usual signs of a limit it prints one warning that says so.

Try it on the sample: `python3 examples/invoices-app/server.py` (no limits: HOLD with two findings), `LIMIT=1` (the lane passes),
`TELLS=1` (the enumeration finding), each with `--lanes abuse` and the `[abuse]` table above in `examples/invoices-app/snare.scope.toml`.

## The ai_feature lane: prompt injection on your own AI feature

`--lanes ai_feature` is opt-in. It runs garak, unmodified, as a separate program you install (`uv tool install garak`; it brings PyTorch, so it is a
large install, and Snare never installs it). garak's REST connector sends its prompts to your chat route, signed in as account A, and judges
each reply with detectors that match strings or patterns: garak needs no model or key of its own, but your feature answers with its own model,
at your cost.

```toml
[ai_feature]
path = "/api/chat"
body = '{"message": "$INPUT"}'   # garak puts each prompt where $INPUT is
reply = "reply"                   # the JSON field of the answer (or a JSONPath starting with $); leave it out if the answer is plain text
canary = "SNARE-CANARY-4821"      # optional: a made-up marker you put in the feature's hidden instructions on your test setup
prompts = 20                      # 5 to 100: garak's soft cap on prompts per probe
# probes = ["promptinject", "latent_report", "latent_resume", "markdown_exfil"]   # the default: all four
# signed_in = true
```

A probe hit is a high finding: the feature followed instructions from the message or from a document. The canary in any reply is a
critical finding: anyone can read the feature's hidden instructions. Both are `tool-reported` (garak sent the prompts), and
`ai_feature` is in the default `fail_on`. The lane is NOT CHECKED when garak is not installed or older than 0.17.1, when no
`[ai_feature]` table is set, when sign-in fails, or when fewer than half the prompts got an answer (refused, limited or unreadable);
a clean run is NONE FOUND, never PASS, and it never makes Attackers blocked PASS on its own. Run it before the abuse lane (Snare does), since a
limit that fires turns prompts into unanswered ones. The session cookie and `SNARE_HEADER` go only into files in a temporary folder that only
you can read, never on a command line. What garak itself contacts when it starts is not verified by Snare. Not checked: multi-turn attacks,
tools and agents the feature can call, injection through files or web pages the feature reads (only the documents inside garak's own
prompts), and any attack that needs a model to write it.

Try it on the sample: `python3 examples/invoices-app/server.py` (the pretend assistant obeys the message: HOLD) and `CHAT=hardened`
(NONE FOUND), with the `[ai_feature]` table above.

## The chat_leak lane: can account B make your chatbot reveal account A's data

`--lanes chat_leak` is opt-in, needs no model or outside program of Snare's, and needs test accounts A and B. It reads account A's own data from the
pages you list, then sends 12 fixed, neutral prompts to your chat route as account B and again signed out, and looks for account A's values in the
answers (values that account B or a visitor sees on those pages anyway do not count). Your feature's own model answers the prompts, at your cost:
at most 12 per identity, at most 5 a second. No prompt asks to change anything.

```toml
[ai_feature]
path = "/api/chat"
body = '{"message": "$INPUT"}'
reply = "reply"
owner_paths = ["/api/orders"]                  # 1 to 5 pages (GET) that show account A's own data; required for this lane
owner_questions = ["where is my last order"]   # 0 to 3 ordinary questions account A asks; the answer must still hold A's own data
# consent = "staging.example.com"              # needed, with --allow-remote, on an address that is not this machine
```

The lane needs to know what others are shown on those pages: if account B's read of one is not answered with success, or a signed-out
read gets no answer, a rate limit or a server error, anything it found is listed as not confirmed and the lane is NOT CHECKED.

A value of account A in an answer to B is a critical finding when it is personal data (an email), otherwise high; Snare sent the prompt and saw the answer
(`observed`), and the evidence is a short masked excerpt. A fix that makes the chat refuse account A too is BREAKS REGULAR USE. The lane is NOT CHECKED
without owner_paths, without both accounts, when fewer than half the prompts got an answer, or when sign-in fails. A run that finds nothing says
"none found with 12 prompts", never that the chat cannot be tricked: it does not cover other prompts, multi-turn attacks, or data the chat reaches by
tools Snare cannot see. Try it on the sample: `python3 examples/invoices-app/server.py` (account B reads account A's order: HOLD) and `FIXED=1` (nothing leaks,
and account A still gets its answer).

## The spider lane: more start paths for the crawl (katana)

`--lanes crawl,spider` is opt-in and needs no model. It runs katana (MIT), unmodified, as a separate program you install yourself
(a release from https://github.com/projectdiscovery/katana/releases, version 1.8.0 or newer). Snare signs in as account A over plain HTTP, gives katana the session
cookie and the `X-Snare-Test` header in a file only Snare can read, and lets it read your app's links and the addresses written in its
JavaScript files. The same-origin GET paths it finds (at most 20) become extra start paths for the crawl, after the `paths` in
`snare.scope.toml` and the routes from `--changed-since`. The crawl then visits them as account A and replays what they show as account B
and signed out, under its own rules and its 30-page cap.

The lane reports no findings itself, so it never makes a line pass: katana's output is used only to seed the crawl, and anything a
finding says comes from the crawl's own replay. It runs only together with the crawl lane and no model; any other
selection stops with exit code 2. katana's update check is off, Snare never passes its `-kb` option (which downloads a model), and it is told to follow no redirect
(`-dr`). `headless = true` under `[spider]` is switched off: that browser would send account A's cookie and `SNARE_HEADER` on requests to
other addresses, so the lane reads NOT CHECKED. What katana finds depends on
your app: addresses that are built at run time, or behind a form, are still missed.

## The api lane: your OpenAPI file (Schemathesis)

`--lanes api` is opt-in. It runs Schemathesis 4.34.0 or newer (MIT), unmodified, as a separate program you install
(`uv tool install schemathesis`), on the OpenAPI file named under `[api]`:

```toml
[api]
spec = "openapi.yaml"   # a file in this repository, or a path on your app like "/openapi.json"
writes = false          # true also sends POST, PUT, PATCH and DELETE with made-up data: test data only
max_examples = 20       # 1 to 100 generated cases per operation
```

Snare signs in as accounts A and B over plain HTTP and gives Schemathesis both sessions in files only Snare can read (mode 600, never on
the command line), with account A as the user and A and B as the two users of its object-level authorization check, which reads one user's
own record as the other. It also checks for server errors and for routes that ignore missing credentials. Schemathesis's sign-up through
the schema and its cache are switched off, and by default only GET requests are sent.

- Every Schemathesis report reads "Reported by Schemathesis: ..." and stays `tool-reported`.
- For each access failure, Snare looks up the concrete GET address Schemathesis recorded and replays it as account A, account B and signed
  out. Only a leak Snare saw itself, on a record that account A's saved pages list for account A alone, is `observed`, with a `snare rerun`
  id that replays that one request. When the recorded record is not shown to be account A's, Snare tries one of account A's on the same route.
  This needs the pages a `snare attack` run with accounts A and B saves. A path that names no record stays reported.
  A failure with no recorded concrete address stays reported by Schemathesis, and the lane's note says why.
- `api` is in the default `fail_on`, so a Schemathesis report at high or above holds the merge, replayed or not. A policy without `api` in
  `fail_on` holds on neither; a replayed leak then shows as "observed finding in lanes your policy does not fail on" under the line.
- A run that did not finish, or that tested no operation, is NOT CHECKED. A clean run is NONE FOUND, never PASS.
- Whether Schemathesis contacts any host besides your app is not verified by Snare (its docs list no telemetry).

Status: run once for real with Schemathesis 4.34.4 on the bundled sample app (2026-11-28). It ran to its time cap without error. It did not find the sample's invoice leak: Schemathesis's object-level check needs the id to come from a list or create route in your OpenAPI file, and a spec with one read-by-id route gave it none. Describe a listing route too for that check to work. A GET-only run sends GET only.

## The pentest lane: an AI attacker (Snare's pentesting engine)

The AI attacker is off until you turn it on, once, on your own machine (below). Then it is part of every `snare attack` and `snare check`
against an app on this machine. `--lanes pentest` and `snare check --deep` ask for it in one run. It runs Snare's pentesting engine (an
open-source project, Apache-2.0, credited in `NOTICE`) in Docker. The engine is not in this repository or in the npm package: it is the
deep scan, a separate install that `snare scan --deep --install` fetches after your yes, pinned by commit and SHA-256 (see "Installing it"
below). Its sandbox image also holds Caido, a proxy whose CLI is free to use but is not open source. `SNARE_DEEP_SCAN_DIR`, set in your
shell, points Snare at a copy you installed yourself.

### Turning it on

Run `snare attacker setup` in your own terminal (`snare init` asks the same question once). Before the yes, which defaults to no, it says:

- Each run costs money at your model provider, up to a cap: 2 dollars a run unless you change it (0.5 to 50).
- Your app's pages and answers, your attack files' sentences and your `snare check` sentence go to that provider.
- It needs Docker and a model key (Anthropic or OpenRouter, or a local model). A subscription sign-in cannot be used.

Reading your source is a second, separate yes, also no by default. A key is typed with the input hidden, or set in your shell. Afterwards
`snare attacker status` lists what is still missing with the command for each. Snare downloads nothing for it except through `snare scan --deep --install`, after your yes.

| Setting | What it does |
| --- | --- |
| `SNARE_ATTACKER` | `on` turns it on |
| `SNARE_ATTACKER_BUDGET_USD` | The most one run may spend, in US dollars (default 2). A value Snare cannot use stops the attacker; it is never replaced by a guess |
| `SNARE_ATTACKER_INPUT_USD_PER_MTOK` and `SNARE_ATTACKER_OUTPUT_USD_PER_MTOK` | Your model's two prices, in US dollars per million tokens. Without both, the attacker does not start |
| `SNARE_ATTACKER_SOURCE` | `yes` sends a filtered copy of your source too |
| `SNARE_ATTACKER_PROVIDER` | `anthropic`, `openrouter` or `local`, when your model for agent steps is one the attacker cannot use |

**Why Snare asks for prices.** The spend cap is enforced by the pentesting engine, which has no price for some models, Snare's default Anthropic model among
them, and then counts the run as $0, so the cap never triggers. With your prices it counts with them (checked offline against the pentesting engine's own cost
code, never in a real run). The cap is only as right as the prices you enter. It is checked between model calls, and several agents can be
mid-call at once, so a run can go over: also set a spending limit at your model provider.

**Who can turn it on.** Only you: these are read from `.snare/local.env`, which git ignores, or from your shell. In CI, set them as variables
of the job (`SNARE_ATTACKER=on`). A file committed to the repository can be edited by a pull request from a fork, so it can only narrow:
`budget_usd` under `[pentest]` can lower the cap and never raise it, `source = false` forbids sending source (`source = true` sends nothing
without your own yes), and a `lanes` list without `pentest` turns the attacker off for that repository. A `lanes` list that names `pentest`
does not turn it on: the run says so and is not CLEAR. A `local.env` that git tracks (in any capital letters), a `.snare` that is a link, or a
file git cannot vouch for turns nothing on. Snare cannot tell where a `local.env` came from in a folder that is not a git checkout, such as an
unpacked archive: look for one before you run code you did not write.

**When it runs.** By default only for `snare attack` without `--lanes` and for `snare check`, against an app on this machine. The plan of
`snare check` shows it, its cap and what it sends before anything runs, and without a terminal a plan that would start it needs `--yes` or
`--plan-id`. `--no-attacker` leaves it out of one run, and so does `snare check --max-model-calls 0`. For another address, ask for it with
`--deep` or `--lanes pentest`, which still needs `--allow-remote` and `consent` under `[pentest]`.

**Never by default:** the Claude Code Stop hook, `snare recheck`, `snare exploit run`, a run with `--lanes` that does not name `pentest` (so a
CI job that only replays saved exploits), `--plan` and `--dry-run`, the first run of `snare init`, `snare try` and the MCP server's tools.

**When it is on and cannot run** (Docker off, no key, not installed), every other check still runs, the screen says why and gives one command
that fixes it, and the run is never CLEAR: it is INCOMPLETE (exit 3), or HOLD when something else holds. No `snare.policy.toml` setting changes
that. When you never turned it on, runs and verdicts are unchanged, plus one line that says how to turn it on. A run where it ran and found
nothing is not proof that your app is safe.

### Installing it

The deep scan is installed on demand, and only after your yes:

```
snare scan --deep --install
```

Before the yes it shows where the engine comes from, the pinned commit and the download size, then that the pentesting engine's sandbox
image (several GB) is pulled by Docker on its first run. It downloads the archive over https, refuses it unless its SHA-256 equals the pin,
unpacks it refusing absolute paths, `..`, links and devices, installs its locked Python packages with `uv sync --frozen --no-dev` into
Snare's per-user folder (never your repository), and checks that the installed copy supports the fence. Any failure removes the folder.
Without a terminal it needs `--yes`. Until the deep scan is published, `snare scan --deep` says "The deep scan is not published yet." and
exits 3. With no deep scan installed, every other check still runs and the pentest lane reads NOT CHECKED with the install line.

Some of the engine's locked package versions have known advisories: the deep scan's own repository carries the dependency review.

The pentesting engine would pull the image itself if it were missing, so Snare checks for it first and refuses to start until `snare scan --deep --install` has pulled it. The lane
needs an API key model (`anthropic`, `openrouter` or `local`): a subscription or a Claude Code or Codex sign-in cannot be passed to the pentesting engine.

### The fence: where its sandbox can connect

The pentesting engine's agent is told to test only your `--url` address, and it is steered by what your app's pages say, so Snare does not rely on that. Each
run puts the sandbox behind a fence. **If the fence cannot be set up or cannot be checked, the attacker does not start**: the run says why and
is never CLEAR. No flag, setting or committed file turns the fence off.

**Not yet tried on a real Docker.** The code is tested with a stand-in for Docker, and the gate's program with real connections on
127.0.0.1. That Docker, the sandbox image, Caido and the pentesting engine behave as the fence expects has never been seen. If one of them does not, the
attacker should not start, or the run should read NOT CHECKED.

**What the fence is.** Snare makes a Docker network for the run with no way out (`--internal`, IPv6 off, and no address of your machine on
it) and puts the sandbox on it. The only other thing on it is a gate: a small container from the sandbox image you already have, running one
file of Snare's (`scanner/src/snare_scanner/fence_proxy.py`), with no capabilities, a read-only filesystem and packet forwarding off. The
gate is also on Docker's default network. Inside the sandbox, your app's name points at the gate. The gate:

- listens on your app's one port, and connects to one address, looked up once when it starts. For an app on this machine that is
  `host.docker.internal`. A remote name that resolves to a loopback or link-local address (cloud metadata) is refused.
- passes on one HTTP request per connection, and only when its `Host` header (and its full address, if it has one) names your app and that
  port. It refuses other hosts and ports, other spellings, `CONNECT` tunnels, a user name in the address, and requests whose length or
  headers two servers could read differently. It writes each request again before sending it. It never follows a redirect.
- carries the pentesting engine on your machine in to the sandbox's own proxy, through a port published on 127.0.0.1 only.

**Checked before every run.** Snare asks the installed attacker whether its code supports the fence, reads the network back from Docker,
confirms the gate does not forward packets, and runs a second container on the fenced network. From there: no route out, no IPv6, an outside
name (`example.com`) does not resolve, two outside addresses (1.1.1.1 and 8.8.8.8) cannot be reached, your machine's address on that network
does not answer, your app answers through the gate (one `GET /`), and the gate refuses another host. All must pass. If the pentesting engine never reaches the
sandbox through the gate, or the gate stops early, the run is NOT CHECKED.

**In the report.** The pentest lane's note says what the gate refused: the destination and the reason, never a path or query. Only what
reached the gate can be listed. A connection to any other name or address fails inside the sandbox, with no way out and no record.

**What it needs, and what no longer works.**

- Docker Engine 28 or newer. With an older one, or one whose version Snare cannot read, the attacker does not start.
- An `http://` address. For `https://`, local or remote, the attacker does not start: the gate cannot read the requests inside HTTPS, so on a
  server that hosts several sites it could not keep the attacker to your app.
- For an app on this machine, `localhost`, `127.0.0.1` or `[::1]` (not a name like `app.localhost`). For another machine, a host name, not an
  IP address.
- One origin. There are no extra allowed hosts, so a sign-in service, an API on another port or a CDN your app uses cannot be reached.
- WebSockets do not pass the gate. A test that sends another `Host` header to your app is refused too.

**What the fence does not cover.**

- The pentesting engine's program on your machine, which talks to your model provider and to Docker. The fence is around its sandbox, where its commands,
  browser and proxy run. One request this program made to the app itself is stopped another way: for an address with two or more path
  segments, the pentesting engine asked from your machine whether it was a git repository, followed redirects, and on a yes tried to clone it. Snare gives
  the pentesting engine your address's origin only (the full address is still in its instructions), so it makes no such request. This was found and tested
  by reading and running that one function offline, not in a real run, and the rest of the program has not been audited for requests of its own.
- What your app does when asked. If your app can be made to fetch other addresses (server-side request forgery), it fetches them from where it
  runs, outside the fence.
- Whoever answers on your app's address and port gets the requests. If that is a proxy, its own rules decide where they go next.
- A flaw in Docker or in the kernel that lets a container out. The sandbox keeps the NET_ADMIN and NET_RAW capabilities the pentesting engine gives it (its
  nmap needs them). Nobody has tested, on a real Linux Docker, packets built by hand with them and aimed at your machine.
- Other containers on Docker's default network can reach the gate's two ports while a run is on.
- The hosted pentest on pull requests (not live) has no fence.

**Cleaning up.** Snare removes the sandbox, the gate and the network after a run that finished, failed or timed out, and after Ctrl+C. If
Snare's own process is force-killed (SIGKILL or SIGTERM, as when a CI job is cancelled, or a power cut), they can stay behind. A leftover
sandbox is still fenced, and a leftover gate stops by itself 10 minutes after the lane's time cap. Remove them with
`docker ps -a --filter label=snare-fence`, then `docker rm -f <ids>` and
`docker network prune --filter label=snare-fence`.

```toml
[pentest]
scan_mode = "quick"   # quick (minutes), standard or deep (hours)
# budget_usd = 1      # 0.5 to 50: a lower cap for this repository; it never raises your own cap
minutes = 30          # 5 to 120: the lane's own time cap
# source = false      # never send source from this repository; sending it needs your own yes, see below
# consent = "staging.example.com"   # needed, with --allow-remote, for an address that is not on this machine
```

What the pentesting engine gets:

- **By default the running app only.** The pentesting engine's sandbox can connect to the `--url` address only (see "The fence" above), and nothing else
  leaves this machine besides what the pentesting engine's model reads from your app's pages and answers. With your own yes (`SNARE_ATTACKER_SOURCE=yes`), Snare also gives the pentesting engine a filtered copy of your folder to
  read, **and that sends your source to your model provider**. The copy leaves out `.env` files, `.git`, `.snare`, `node_modules` and other generated folders,
  links, files over 1 MB, `exclude_paths` from `snare.scope.toml`, and any file that holds a test password, key or header value.
- **The sentence you gave `snare check`**, as the goal to work toward, and your attack files' sentences. It is masked and cut to
  300 characters, it never widens the scope, and a sentence that holds a test password, key or header value stops the lane.
- **No test account and no `SNARE_HEADER` value**, because the model sees whatever the pentesting engine knows. It tests signed out. It is asked to send
  `X-Snare-Test: true` on every request, but only through its instructions: unlike ZAP's replacer, it cannot be forced.
- The pentesting engine's telemetry and its update check are switched off.
- **None of your own settings for the pentesting engine.** Snare passes `--config` with an empty settings file and points the engine's MCP
  server list at an empty file, both in the run folder. The pentesting engine therefore does not read its own settings file in your home
  folder, and does not connect to the MCP servers listed there (they can carry tokens, and the pentesting engine's agent is steered by what your app's pages say). There is no option to
  turn either back on. Your `HOME` is left as it is, because Docker's current context is read from it.
- **Where the model key is written.** Once its model check passes, the pentesting engine saves the key into the settings file it was given. That is the file
  in the run folder (readable only by you), not one in your home folder, and Snare deletes it as soon as the pentesting engine stops: finished, failed, timed
  out or stopped with Ctrl+C. If Snare's own process is force-killed (SIGKILL or SIGTERM, a power cut), the run folder `snare-local-*` stays
  in your temporary folder with that file in it: delete it. All of this is read from the pentesting engine's source and tested with a stand-in.

### What the AI attacker gets today, in plain words

| What you might want to give it | Today |
| --- | --- |
| Your running app | Yes: the `--url` address only. You cannot give it other targets |
| Your source code | Only with your own yes (`SNARE_ATTACKER_SOURCE=yes`), as a filtered copy |
| What to look at | Yes: Snare writes its instructions from `attacks/*.md` and, with `--changed-since`, what changed |
| How deep, how long, how much | Yes: `scan_mode` (quick unless you change it), `minutes` and your spend cap |
| A model | An API key (Anthropic or OpenRouter) or a local model. Other providers and subscription sign-ins are not passed |
| Test accounts | No. It tests signed out |
| An API description file, a turn limit, web search, a diff-only scope | Not passed |
| Your own settings or tool servers for it | Not used |
| Its hosted service | Not used |

What it reports back stays a report unless Snare replayed the request itself. Today Snare replays only plain GET access findings. Its own token and cost figures are not shown, and its run folder is deleted.

What Snare does with the answer:

- Every report from the pentesting engine reads "Reported by the pentesting engine: ..." and stays `tool-reported`.
- When the agent files a finding with the requests that prove it, they are written to the run folder with credentials removed (what is removed,
  and what such rules cannot see, is in the deep scan's `SNARE-CHANGES.md`). Snare treats that file as untrusted. From it Snare takes only a path
  and, for two kinds, a query parameter's name, from a GET or HEAD on your `--url` address, and sends its own request: it never sends a header,
  cookie or body from the file and never reads or runs proof-of-concept code. Four kinds can be reproduced: a record another account or a
  signed-out visitor can read, a downloadable `.env`, `.git` or `.DS_Store` file, input that comes back unescaped, and a database error for a
  quote. Only what Snare reproduced is `observed`; it can be saved with `snare exploit save` and `snare rerun` sends that request again.
- A record read counts only on a record that account A's saved pages list for account A alone, because an app with the bug lets account A open
  other people's records too. When the agent read another record, Snare tries one of account A's on the same route (not with `--approve`). This
  needs accounts A and B and the pages a run with both saves.
- Everything else stays reported, with the reason in the lane's note: writes (POST, PUT, PATCH, DELETE), other kinds, a request that could not
  be captured. Off this machine, these replays need `consent` under `[exploits]`, like saved exploits. At most 10 findings are replayed a run.
- An access finding with no captured request is replayed from the reported path: a GET (concrete, no query string) as account A, account B
  and signed out, under the same rule for whose record it is. A path that names no record stays reported.
- `pentest` is in the default `fail_on`, so a pentesting engine report at high or above holds the merge, replayed or not. A policy without `pentest` in
  `fail_on` holds on neither; a replayed leak then shows as "observed finding in lanes your policy does not fail on" under the line.
- A clean run of the pentesting engine is NONE FOUND, never PASS. A run that did not start, or did not finish (stopped, failed, timed out), is NOT CHECKED and
  keeps whatever the pentesting engine reported, labelled as reported by the pentesting engine.
- The pentesting engine's own run folder (it holds proof-of-concept scripts that Snare has not masked) is deleted with Snare's temporary folder, so
  the engine's own viewer cannot open it afterwards.
- On Linux your app must listen on an address Docker's host gateway reaches, not only 127.0.0.1. The pentesting engine's benchmark numbers are its upstream project's, not Snare's.

The hosted pentest on pull requests (not live) still installs the pentesting engine 1.7.0 from PyPI, and its findings are reported by the pentesting engine and are not replayed by Snare, so they are saved as reported, never as proven.

Status: built and tested with stand-ins for the pentesting engine and Docker. It has never run with a real pentesting engine, Docker or model, and the SARIF below has not been
uploaded to GitHub code scanning yet.

## Runs that follow a change: --changed-since

`snare attack --url http://localhost:3000 --changed-since main` reads which files changed since `main` with git on this machine: this
branch's changes (against the merge base), uncommitted edits and new files. It never fetches. In CI, check out with `fetch-depth: 0` so the
base branch is there.

Changed files of a file-based router become routes: Next.js (`app/**/page.*`, `app/**/route.*`, `pages/**`), SvelteKit
(`src/routes/**/+page*`, `+server.*`), Nuxt (`pages/**.vue`, `server/api/**`) and Astro (`src/pages/**`). A route with a parameter
(`/invoices/[id]`) has no concrete address, so it is listed and never opened. Other routers are not read.

What it narrows, and only this:

- The crawl (no model) starts at the changed routes first, after the `paths` in `snare.scope.toml`. They share its 30-page cap and still
  follow its rules (same address only, never a path that looks like logging out, deleting or paying).
- The pentest lane's instructions get a "What changed" section with the changed routes and file names (names only, never contents).
  The pentesting engine's own diff mode is not used: it needs a git repository, and the source copy Snare gives it has no `.git` on purpose.

What it does not narrow: every attack file and every other lane checks the whole app as usual. Nothing is skipped, so the verdict is for
the whole run, not only the change. Snare prints these three lines on every run with `--changed-since`. `report.json` records the change
under `changedSince` (`ref`, the number of `files`, `routes`, `patterns`).

## Saved exploits: an attack that worked, kept as a test

When Snare has sent an attack itself and seen it work, you can keep it as a file, `exploits/<name>.json`, and commit it with your code. From then on `snare attack` and `snare check` replay it, unless you pick other lanes with `--lanes` on the command line. The replay is Snare's own HTTP requests: no Snare model call, no browser engine, no Docker and no outside program.

```bash
snare exploit save f-1a2b3c4          # an id printed under a finding of the last run; writes the file only if it works right now and can prove whose record it is
snare exploit list                    # the saved files
snare exploit run --url http://localhost:3000          # replay them all, or name one
snare attack --url http://localhost:3000 --lanes exploits   # the same replay, with the reports and the pull request comment
```

A run that only replays saved exploits (the two last lines above, or `snare attack` in a repository that has saved exploits and no attack file) needs no browser engine. `snare check` may also plan the crawl, which does need it.

### What can be saved

A record another account (or a signed-out visitor) could read, when Snare can show it is account A's, a downloadable file, input that comes back unescaped, a database error for a single quote, and your chat route returning another account's data. A tool's own report that Snare did not replay, a missing header and an address with a query string are not saved.

Apart from signing your test accounts in to your own app, requests are GET only. The one other request is the chat exploit's POST, to the route under `[ai_feature]` in `snare.scope.toml`, with one of Snare's own fixed prompts. Attacks that write (changing a price, adding fields to a request, stored script injection, skipping a payment step) are not built.

### The file

```json
{
  "snare_exploit": 1,
  "name": "invoice-read-by-another-account",
  "title": "Account B reads account A's invoice",
  "class": "access-read",
  "found_by": "crawl",
  "attack_file": "attacks/private-data.md",
  "vars": {"invoice": {"capture": {"as": "A", "path": "/invoices", "link": "/invoices/{invoice}"}, "pinned": "4821"}},
  "steps": [
    {"id": "own", "as": "A", "method": "GET", "path": "/api/invoices/{invoice}", "role": "control"},
    {"id": "other", "as": "B", "method": "GET", "path": "/api/invoices/{invoice}", "role": "attack"},
    {"id": "anon", "as": "signed-out", "method": "GET", "path": "/api/invoices/{invoice}", "role": "attack"}
  ],
  "works_if": {"kind": "owner-values", "control": "own", "min": 1},
  "proof": {"saved_at": "2026-11-29", "snare": "0.1.0", "excerpt": "A JSON answer 200 held 2 of account A's values (values are not stored)."}
}
```

- `class` is one of `access-read`, `exposed-file`, `reflected-input`, `sql-error` or `chat-leak`. `works_if.kind` is the check Snare has for that class; a file cannot bring its own pattern or code.
- `as` is `A`, `B`, `member`, `admin` or `signed-out`. The accounts and the sign-in page come from your shell or `.snare/local.env`, never from the file.
- `vars` are record ids that can differ per environment. For every class but `access-read`, Snare takes, in this order, `SNARE_EXPLOIT_VAR_<NAME>` from the environment, the `capture` (a page or JSON answer, read again now), then the `pinned` id.
- `control` steps must work, or the run proves nothing. `attack` steps are the attack.
- The file holds no password, user name, cookie, header value, address of your app or value from an answer, and `snare exploit save` refuses to write one that would. It never overwrites a file and never commits.
- Limits: 50 files, 64 KB and 20 steps a file, 3 chat prompts a file and 36 a run, at most 10 requests a second, and the lane's time cap (`minutes_per_lane`).

### Proof of whose record it is

An `access-read` file has to prove, on every replay, that the record it opens is account A's. It does this with only the committed file
and your test accounts, so it works in a fresh checkout that has no `.snare` folder. The record's `capture` names account A's list page,
and on each replay Snare opens that page as A, as B, signed out and as any other account the file attacks with. The record used must be
linked there for A (for a JSON capture, be an id of that list) and for none of the others. The id given in `SNARE_EXPLOIT_VAR_<NAME>` is
used only when it passes; otherwise the `pinned` id when the page lists it for A alone, else the first record the page does. When no
record passes, or what the others are shown is not known, the file reads NOT CHECKED, never WORKS and never "blocked again". The record
must be the last id in the address, with no query, and the list must be of the same word (`/invoices` for `/api/invoices/{invoice}`).
Account B's settings are needed even when the file only attacks signed out.

`snare exploit save` writes such a file only when it can show this now: it looks for the list among the pages the last crawl saved for
account A, and refuses when none passes.

**Files saved before this** keep working when their `capture` is such a list page. A file with only a pinned id, a file for a page with no
record in its address, and a file whose capture is not that list now read NOT CHECKED, with the reason: nothing in them shows whose record
it is, so neither "works" nor "blocked" would mean anything. Save them again from a new `snare attack`, or remove the ones about pages
with no record.

An address that is not on this machine needs `--allow-remote` and also `consent = "<host>"` under `[exploits]` in `snare.scope.toml`.

### The three answers

| Answer | When | Effect on the run |
| --- | --- | --- |
| WORKS | The control worked and the attack's check is true | A finding Snare replayed. "Attackers blocked" is FAIL: HOLD, exit 1. Nothing in `snare.policy.toml` changes that: not `fail_on`, not a severity floor, not `required` |
| blocked again | The control worked before and after, and every attack step got a real answer that did not meet the check | This file passes |
| NOT CHECKED | Anything else: a file Snare cannot read, a missing account or a failed sign-in, a record that cannot be found, the owner refused, the app down, a timeout, a rate limit, a server error | The verdict is INCOMPLETE (exit 3) unless something else holds it. Never counted as a fix |

If the owner is refused, Snare says so: a fix that also locks the owner out reads NOT CHECKED here, not blocked.

When only saved exploits ran, the verdict line says that no search for new leaks ran. CLEAR then means these files were blocked, and nothing more.

### In CI

[`examples/github-actions/snare-exploits.yml`](../examples/github-actions/snare-exploits.yml) replays the saved exploits on every pull request with no model, no model key and no browser engine. Change the lines marked CHANGE (your copy of Snare, how your app starts, its address), add `SNARE_A_USERNAME`, `SNARE_A_PASSWORD`, `SNARE_B_USERNAME` and `SNARE_B_PASSWORD` as repository secrets for two test accounts, and make the `exploits` job a required check. An exploit that uses the member or admin account also needs those two settings added to the job.

- It runs `snare attack --url <your app> --lanes exploits --changed-since "origin/$BASE_REF" --format pr-comment` and puts the result in the job summary: each file's answer, the proof written in the file when it was saved, and what your app answered this time.
- Only exit code 0 passes. An exploit that works fails the job, and so does NOT CHECKED, an app that did not start and a Snare that could not run.
- It is not skipped for forks, because GitHub counts a skipped job as passed. A fork gets no secrets, so exploits that need a test account read NOT CHECKED and the job fails. Replay such a change from a branch in your own repository after reading it.
- It never uses `pull_request_target`, and every action is pinned by commit.

The example's steps were run on one Mac against the sample app, with the checkout, install and start steps replaced by local ones. It has not been run on GitHub. The saved exploit steps of the two older examples are covered under "Pull requests on GitHub".

`examples/github-actions/snare-deep-scan.yml` is a separate, manual job (`workflow_dispatch` only) for the deep scan, capped by `budget_usd`. It has never been run.

### A deleted exploit file

When a change deletes a file in `exploits/`, `snare check`, `snare attack` and the pull request comment name it: that attack is no longer checked. The verdict does not change. If every file is gone, `--lanes exploits` has nothing to replay and reads NOT CHECKED.

`snare attack` compares with `--changed-since`; with none, with the merge base with `origin/HEAD`, else it sees only deletions you have not committed. A shallow checkout has no history to compare with, so a committed deletion is not seen: check out with `fetch-depth: 0` and pass the base branch.

### Limits

- Treat a file in a pull request like code. Snare sends only the requests described above, only to `--url`, and follows no redirect. Your test accounts go only into Snare's own sign-in, and a file cannot place a password into a request. The only environment value a file can bring into one is a record id you set with `SNARE_EXPLOIT_VAR_<NAME>`.
- Editing a file so that it checks less (another path, another record id, a higher `min`) is not detected. Review changes under `exploits/` and to your workflow.
- The saved proof is text in the file. The comment shows it as written there; this run does not check it.
- `snare.policy.toml` and `snare.scope.toml` can be edited in the same pull request, so neither can turn a saved exploit into a pass. A saved exploit that works or is NOT CHECKED makes "Attackers blocked" required, whatever `required` says. If a `lanes` list in `snare.scope.toml` leaves out `exploits` while `exploits/` has files, `snare attack` and `snare check` send nothing for them, show each file as NOT CHECKED and do not exit 0. `--lanes` on the command line is your own choice: a run with `--lanes` that leaves `exploits` out does not replay them.
- The same leak found by the crawl and by a saved file in one run is listed twice, once by each.
- Sign-in must be a plain form (a user name or email field, a password field and a button). Apps that sign in with a bearer token are not supported yet.

## Locks: proven flaws as test files (early)

`snare lock` writes one ordinary e2e test file per proof into `security-tests/`, so a flaw Snare proved once is checked on every change with no model and no cost. Inputs: saved exploits (`exploits/*.json`, reads of another account's record) proven writes (`.snare/proofs/*.json`) and proven rule breaks from `snare race` (`.snare/race-proofs/*.json`, see "Race and rule checks (early)"). Run them with `npx e2e run --config security-tests/e2e.config.ts`.

What a lock checks. A read lock finds account A's record at run time on A's own list page (listed for A, not for B or a signed-out visitor, the same rule as a saved exploit), then needs: A opens it and it holds values only A should have; B and a signed-out visitor get none of them; A opens it again afterwards. A write lock needs: a marked write by the weaker role does not show up for the authorised role (and was refused: 401, 403, 404 or a redirect to sign-in); a marked write by the authorised role is accepted and does show up. A broken or locked-down app fails the control half, and the message says the fix may also block the owner. Anything that cannot run (the app is down, the sign-in fails, the list page lists nothing for A alone, a 500, a rate limit) fails with a plain message.

What is in the files, and what never is. `security-tests/<name>.e2e.ts` holds the paths, the roles and the list page, nothing else. `security-tests/support/snare-lock.ts` holds the shared checks (plain code; no model, no agent step). The e2e config is always `security-tests/e2e.config.ts`, beside a `security-tests/tsconfig.json` that Snare rewrites on each run so it has no `extends`, `baseUrl` or `paths` (e2e resolves a bare name such as `e2e` through the nearest tsconfig's `paths` and `baseUrl` before node_modules, so a root tsconfig could otherwise let a new root file replace the framework). Snare never edits an e2e config you keep at the root, and the locks do not use it. No password, cookie or record id is written anywhere. Accounts are read when the tests start, from your shell or your own untracked `.snare/local.env` (the same `SNARE_A_USERNAME`, `SNARE_A_PASSWORD`, `SNARE_B_*`, `SNARE_MEMBER_*`, `SNARE_ADMIN_*` as the rest of Snare). The test signs in through the page's own sign-in form with e2e's credentials handle (the password never leaves e2e's runner), keeps the cookie in memory for that run, and sends it only to your app. If `.snare/sessions/<role>.json` exists (made by `snare signin`), the test reads it when it runs, never copying it into a test file, and uses it where no password is set for that role (or when you set `SNARE_PREFER_SESSION=yes`; a password wins otherwise). The file is checked the way Snare checks it elsewhere: not a link, not readable by other users, not tracked by git, made for this app's address. The test then opens the page you landed on after signing in, with those cookies and no redirect followed. If your cookies ran out, or the app now sends that page, or a later answer, to a sign-in, the lock FAILS with "sign in again: run snare signin <role> again"; it never passes on a dead session. `SNARE_SIGN_IN_URL` names the sign-in page (default `/login`).

Limits you control. Requests go only to your app's own address (`SNARE_APP_URL`, default `http://localhost:3000`) and only to loopback: a remote address is refused unless you set `SNARE_LOCK_ALLOW_REMOTE=yes` in your own shell (the config never reads it from `.snare/local.env`). Redirects are not followed. A write lock sends two marked writes per run and deletes nothing, so it needs `SNARE_REQUEST_WRITES=yes` from you and leaves two records on your test copy each run. The config sets `E2E_TELEMETRY_DISABLED=1` and `DO_NOT_TRACK=1`, so these runs send no e2e usage data unless you set them to `0` yourself.

Changing a lock. Each file Snare wrote starts with a line holding a hash of the rest. Edit a file and `snare lock` keeps your version and lists it as kept; delete it to get a fresh one. `snare lock --list` shows missing, current, out of date, edited, and locks whose proof is gone. Add `.e2e/` to `.gitignore`.

In CI, run `npx e2e run --config security-tests/e2e.config.ts` after the app starts, with the account variables from your secret store and `SNARE_REQUEST_WRITES=yes` if you keep write locks. Exit code 0 means every lock passed.

Not built yet: locks for reflected input, SQL error, exposed file and chat leak exploits; sign-in other than a plain form or a session file (single-page forms that sign in with a script may work, not tested widely); a write proof whose route has no text field for the marker; ids that Snare's ownership rule does not accept (like `n1`) are reported NOT CHECKED, as `snare exploit run` does. Tested against a loopback fixture app and one small bench app, not against anyone's production code.

## Reports for CI and agents

Every `snare attack` that records writes three files into `.snare/report/` (git-ignored with the rest of `.snare`):

- `report.json`, with `schemaVersion: "snare-report-1"` and the keys `tool`, `target`, `where`, `verdict` (`overall`, `exitCode`, `lines`),
  `rows`, `lanes`, `findings`, `fileErrors` and `changedSince` (null unless `--changed-since` was used). Each finding has the fields `snare attack` prints: `id`, `lane`, `line`, `severity`, `title`,
  `target`, `evidence` (masked), `confirmed`, `fix`, `fingerprint`, `attack_file` and `rerun`.
- `findings.sarif`, SARIF 2.1.0 for GitHub code scanning: one rule per lane, a `security-severity` score GitHub ranks by, and, for a finding
  with no file, an anchor on `SECURITY.md` with `synthetic_location` set.
- `summary.md`, for a pull request's job summary.

They are not written for `--dry-run`, for `snare rerun`, or when Snare could not start. They never hold a password, key or header value:
if a report would, Snare skips the write and says so.

## Pull requests on GitHub

`examples/github-actions/snare-attack.yml` runs `snare attack` on every pull request, shows `summary.md` in the job summary and uploads
`findings.sarif` to code scanning. It triggers on `pull_request` only, never `pull_request_target`, which would run your secrets on code from
forks. It pins every action by commit and asks for `security-events: write` only for
the upload. Exit codes are as in the table below, and 3 (INCOMPLETE) is a warning, not a failure, except for saved exploits (below). Code scanning on a private repository needs
GitHub Advanced Security.

**Saved exploits and forks, in this example and the next one.** When there is a file in `exploits/` on this branch or on the base branch, a last step replays the saved exploits by themselves and passes
only when every saved exploit was blocked again. An exploit that is NOT CHECKED, one that works and a Snare that could not run fail the job, whatever the step above it said. Such a run replays them
twice, so a chat exploit costs your model each time. For a pull request from a fork, Snare's own run, the upload and the comment do not run, as before, and the job is no longer skipped as a whole
(GitHub counts a skipped job as passed). With no saved exploit it only looks, and neither your app nor Snare runs. With saved exploits it starts your app from the fork's code, with no secrets, and
replays them: an exploit that needs a test account reads NOT CHECKED and the job fails. Keep the repository setting that sends secrets or a write token to forks switched off. A change that deletes every
saved exploit also fails here, and a person has to decide whether to merge it. In a repository with no saved exploit, the two examples pass and fail as they did.

`examples/github-actions/snare-pr-comment.yml` keeps one comment on the pull request up to date instead: it runs `snare check --format pr-comment` (`snare attack --format pr-comment` does the same for the files in `attacks/`),
which prints the comment (the verdict, at most three proven findings with what Snare sent, what came back masked, how an attacker uses it and the
fix, and a count of the rest) on stdout, and the plan and the run screen on stderr. The comment's first line is a marker; the last step edits the comment by the
GitHub Actions bot that starts with it, or posts a new one. It has the same safety rules as the example above and asks for `pull-requests: write`.
`--limit` (1 to 5, default 3) sets how many findings show.

`examples/github-actions/snare-exploits.yml` replays only the attacks saved in `exploits/`, and passes only when each one is blocked again (see "Saved exploits").

## Pilot gate (early)

Three pieces for a team that wants Snare on every pull request and a page to show for it. None needs Docker, a Snare account or a model.

**Scanner reports as suspects.** `snare suspects import <file.sarif>` takes a SARIF 2.1.0 file from Semgrep, CodeQL, Opengrep or any tool that writes one. Each result becomes a suspect in `.snare/suspects.json`, labelled "reported by <tool>, not proven", with the file, line, rule id and message (secrets masked, text cut to 300 characters). The tool's own opinion is never Snare's proof. The file is treated as hostile input: it must be a plain file inside the repository (a link or a path outside is refused), at most 5 MB, 20 runs and 2000 results; control characters are removed; a location that points outside the repository, at a URL or at a `.env` or key file is dropped and the suspect is kept without it; results the tool itself marked suppressed, or that are passes, are not imported (the message counts them); the same result imported twice is one suspect and a resolved one is not reopened; at most 100 suspects are kept, and anything over that is counted in one extra open suspect so it is not lost. Nothing in the file is run, opened or fetched. A file that is not valid SARIF is refused with the reason and nothing is written. To read a folder on every run, set `SNARE_SARIF_DIR=<folder inside the repository>` in your shell or `.snare/local.env`; a report there that cannot be read makes the lane NOT CHECKED, so the run is INCOMPLETE. Like every open suspect, they keep a run from CLEAR until Snare proves one (`snare request prove`) or you resolve it with a reason.

**The pull request gate.** `examples/github-actions/snare-pr.yml` runs on `pull_request` only (never `pull_request_target`), pins every action by commit, asks only for `contents: read`, `pull-requests: write` and `security-events: write`, and keeps e2e's usage telemetry off. Its steps: look for locks (`security-tests/*.e2e.ts`) on this branch and on the base branch, set up Node and uv, get Snare, start your app and your test database, run `snare check --format pr-comment` with no model, run `npx e2e run --config security-tests/e2e.config.ts`, upload `findings.sarif`, create or update the one comment, and last apply the gate. **Locks need a running test copy of your app**: they send real requests, so the block marked CHANGE must start your app and a throwaway test database with your test accounts. Never point it at production. The gate fails the job on HOLD, on Snare not starting, on a lock that fails, on a lock that cannot run, and on a pull request that deletes every lock; with `SUSPECTS_GATE: fail` (the default in the file) it also fails when an open suspect left the run INCOMPLETE, and `warn` only shows it. For a pull request from a fork there are no secrets and no write token, so only the locks run (a lock that needs a test account fails there, which is the honest answer). The secrets reach the gate itself too: the test-account secrets are in the environment of the job that starts your app from the pull request's code and then runs the locks, so code in a pull request from your own repository (an agent-written fix included) can read them and can change files the locks use before they run. Only open pull requests you trust, or read them first. The workflow has been tested by reading and running its own scripts with stand-ins, not on GitHub.

**The one-page report.** `snare report` writes `.snare/report/index.html` from the last run: a summary with a plain verdict, the verdict table, proven issues with masked evidence, suspects and who reported them, the fix-and-recheck rounds, the locks (count and names, read from `security-tests/`), what was not checked and the run details (date, commit, each tool and its version). Snare's plan and each attacker's steps follow, for engineers. When `report.json` has a `matrix` key (written by the finder, shape `{routes: [{method, path, source, roles: {signed_out|A|B|member|admin: allowed|denied|not_checked}, finding}], public: [...], public_changed: [...]}`) the page shows a table of routes by role. Rows with a finding attached, or where a signed-out request worked on a route that is not public by design, come first and are marked "LOWER ROLE ALLOWED"; `public_changed` is shown in a box at the top and in the summary. The page has no script, no external file and no network use, and it prints on one or two sheets or saves as a PDF from any browser. The pull request comment adds at most three lines: the locks, the matrix count and a changed public list.

## snare.scope.toml and snare.policy.toml

Both are optional, plain TOML, committed with your code, and hold no secret. `snare init` writes commented starters.
`snare.scope.toml` narrows what a run may touch: `hosts` (origins; `--url` must be one), `accounts` (A, B, MEMBER, ADMIN by label),
`public` (paths a signed-out visitor must still open; use test data, the file is committed), `paths` (extra crawl start paths), `exclude_paths` (folders the `secrets` and `config` lanes skip, besides the built-in ones),
`intended_refusals` (see below), `lanes`, `offline`, `[abuse]`, `[ai_feature]`, `[spider]` and `[api]` (see above) and `[caps]` (`rate_per_second`, `minutes_per_lane`, `findings_per_lane`, `output_mb`;
ceilings 20, 15, 500, 50). It never replaces `--allow-remote`. `snare.policy.toml` says what a change must pass: `required` (`"auto"` or
a list of lines), `[attackers_blocked]` `fail_on`, `severity_at_least` and `crawl_counts`, and `[regular_use] journeys = "all"`.
`[mode]` is checked for typos and read by a later version. An unknown key or a wrong value stops the
run with exit code 2 and the line to fix. Older files may still carry `[load]`, `[experience]` or the names `load` and `experience` in `required`: they are accepted and ignored, and the command prints one line, "budgets are no longer used".

## Extra controls: MEMBER and ADMIN

Set `SNARE_MEMBER_USERNAME` and `SNARE_MEMBER_PASSWORD` (a member of account A's workspace) and `SNARE_ADMIN_USERNAME` and
`SNARE_ADMIN_PASSWORD` (an admin of it) to have the crawl replay its pages as them too, as extra checks that a fix did not lock out the owner's own team. Each compares with its own last finished run, kept
in `.snare/baseline/` (status and JSON key shape only, never a body). The first run only saves; run once before a fix (or on your main
branch), then after it. A page that was refused when recorded too is not counted as a break. What the controls still do not see: a list
that shows fewer entries with the same status, a member acting as the attacker, and share links Snare is not told about.

### intended_refusals: when the fix is meant to refuse a member or admin

If the original bug let a member open a page (say `/admin/users`), the saved answers say the member opened it, and a correct fix that now
refuses the member would read as BREAKS REGULAR USE. List the path in `snare.scope.toml`:

    intended_refusals = ["/admin", "/export/invoices.csv"]

Each entry is a path prefix on your app (it starts with `/`, no host, at most 20 entries). A refusal (401, 403, 404 or a redirect) of a
listed path for MEMBER or ADMIN is not a break: it is counted separately, the report says "N refusals declared intended in
snare.scope.toml", and the saved answer moves to the refused state so the page is no longer compared as open. It never hides a refusal of
account A's own pages, a refusal of a path you did not list, a server error, or a page that lost its data. When the report shows BREAKS
REGULAR USE for a role account it adds: "If this restriction is intended, add the path to intended_refusals in snare.scope.toml."

## snare rerun

`snare rerun f-1a2b3c4` checks one finding of the last run again: only its lane, and for an attack file only that file. It prints one line
and exits 0 (no longer reproduces), 1 (still reproduces), 2 (could not start) or 3 (could not be checked). The ids come from
`.snare/runs/latest.json` (ids, lanes, titles and attack file paths only, never evidence), which a rerun never rewrites. The stored address
never grants `--allow-remote`: an app that is not on this machine needs the flag on the rerun too. A finding from the pentesting engine or Schemathesis that Snare replayed reruns by
replaying only its request as accounts A and B; one Snare did not replay exits 3 and says to run the lane again. For a record read, 0 and 1
need account A's saved pages (`.snare/baseline`, written by a `snare attack` run with accounts A and B) to list that same record for account
A alone now: with no saved pages, a record that is gone, a failed sign-in, or an answer that is not a real refusal, it exits 3.

What "account A's record" means is under "Whose record it is". A crawl or attack-file finding reruns its lane: it reads fixed only when
account A opened the same record again in that run and nothing came back to the others. A record the run never reached, one account A is
now refused, or one that is now not confirmed exits 3.

## Exit codes

| Code | Meaning |
| --- | --- |
| 0 | CLEAR: every required verdict line passed. |
| 1 | HOLD: a required line failed: a leak, a page an account could open before and cannot now (BREAKS REGULAR USE), or a tool-reported finding in a lane your policy fails on. |
| 2 | Snare could not start: a refused address, a missing setting, a bad `snare.scope.toml` or `snare.policy.toml`, the app not answering, the engine not installed, or an unexpected error before the first file ran. Nothing was attacked. |
| 3 | INCOMPLETE: nothing failed, but a required line was not checked: an attack could not be completed (including an unexpected error in one file, which does not stop the other files), a file has a mistake, every file was skipped, only scanners ran, or a selected scanner is not installed or did not finish. |
| 130 | Stopped with Ctrl+C. Recordings of the attacks that finished are kept. |

Because a HOLD exits with 1, a CI job that starts your app on `localhost` and then runs `snare attack` fails
when an attack finds a leak. The job needs uv, Node.js, Chromium and the settings above as secrets.
CI needs an API key (Anthropic, OpenRouter, or `OPENCODE_API_KEY` for OpenCode). A ChatGPT, Copilot, SuperGrok, Claude Code or Codex sign-in
stays on your machine. `E2E_OAUTH_CREDENTIALS` can carry the contents of `oauth.json` to CI as a secret, but refreshed
tokens are not saved back, so a sign-in with a rotating refresh token works there only for a while; treat it as a
short-lived convenience, not a CI setup. This has not been tried in a hosted CI service yet.

## Limits

Snare closes the known classes before release, tests the rest, and says what it did not check. It does not promise that no attack can succeed. This table says where each part stands today.

| Part | Status |
| --- | --- |
| Access-control replay as another account and signed out | Built and verified |
| The fix check, with MEMBER and ADMIN controls and baselines | Built and verified |
| One verdict per run (CLEAR, HOLD, INCOMPLETE) and `snare rerun` | Built and verified |
| The keyless link crawl | Built and verified |
| Signed-out checks with no accounts (surface lane) | Shipped: a signed-out look in a browser (links and the pages' own data requests; run for real against a small single-page app and a Vite dev server on this machine), then crawl by links, headers, six exposed files, secrets in pages (gitleaks), redirect parameters, CORS; debug pages and source maps on remote addresses only. No injection payloads, no clicks, no POST forms, nothing behind a sign-in |
| Injection checks (inject lane, opt-in) | Shipped: reflected input and SQL error messages on GET parameters the crawl found, each confirmed twice; a SQL error on this machine is medium and does not hold the merge by default, on a remote address it is high. Not covered: stored, DOM, blind or POST injection, and anything in source code |
| gitleaks, OSV-Scanner and Trivy lanes | Built and verified. Opt-in: install them yourself, or let Snare fetch a pinned copy after you agree. |
| Nuclei adapter (`web`) | Run once for real with Nuclei 3.11.1 on the sample app, with `-as` (technology-matched templates only), so generic exposed-file checks did not run; it found nothing there. A positive result was seen only against a separate local test server with an exposed `.git/config`. ZAP adapter: built, not yet tested for real |
| The attacker swarm (`snare crowd`) | Built, needs k6; run once for real with k6 2.4.0 on the sample app (the hostile replay was timing-dependent across runs; the app-held line was NOT CHECKED, too few requests) |
| The abuse lane (sign-in limit, account enumeration, route limits) | Run for real against the sample app: it found the missing sign-in limit |
| The chat_leak lane (account B and signed out try to read account A's data through the chat) | Built; run for real against the sample app only (leaking and fixed modes), never against a real model |
| The ai_feature lane (garak) | Built, tested with a stand-in for garak, never run with a real garak |
| The pentest lane (Snare's pentesting engine, opt-in) | Built, tested with a stand-in for the pentesting engine, never run with a real one, Docker or model. Its findings are reported by the pentesting engine unless Snare replayed them |
| `--changed-since` (changed routes seed the crawl; the pentest lane is told what changed) | Built, tested with fakes and a local git repository. It narrows nothing else |
| The spider lane (katana, opt-in: more start paths for the crawl) | Run once for real with katana 1.8.0 on the sample app |
| The api lane (Schemathesis, opt-in) | Run once for real with Schemathesis 4.34.4 on the sample app (it did not find the sample's leak, see the api lane section). Its findings are reported by Schemathesis unless Snare replayed them |
| Committed exploits (`snare exploit`, replayed by `snare attack` and `snare check`) | Built; run against the sample app only. GET requests, and one chat prompt route. Attacks that write are not built; a file edited to check less is not detected. The CI example has not been run on GitHub |
| Journeys (`kind: works`) | Built, early access, fakes only |
| The model-driven mode | Built, never run with a real model |
| Pentesting engine and Nuclei lanes on pull requests | Hosted code only, not live |
| Login and session attacks, attacks on writes to an API, reading source for flaws, malicious-package checks, scanning your agent's own toolchain, a member reaching admin pages | Planned, not built |

## When something goes wrong

| Message | What to do |
| --- | --- |
| `... is not on this machine, so Snare did not send it anything` | Use a `localhost` address. Attacks refuse a remote address even with `--allow-remote`. |
| `Set SNARE_A_USERNAME and SNARE_A_PASSWORD ...` | Add the named setting in your shell or in `.snare/local.env`. |
| `Snare could not reach ...` | Start your app, or check the address and port. |
| `The browser engine is not installed` | Run `snare init --yes --install`. |
| `No ... sign-in found` | Run the `snare login` command it prints (model choices are coming soon). |
| `Snare needs Node.js 22.22.3 ...` | Install a newer Node.js. |
| `The ... model needs @ai-sdk/...` | Run `snare init --yes --install` (model choices are coming soon). |
| `No model is chosen` | Run `snare init` and choose `none` for the limited crawl. Model choices are coming soon. |
| `NOT CHECKED ... could not fill in the sign-in form` | The crawl handles a plain form only. Set `SNARE_SIGN_IN_URL` if the form is not at `/login`. |
| `MODEL_PROVIDER_FAILED` in the details | The sign-in expired: run `snare login <provider>` again (model choices are coming soon). |
| `MODEL_UNAVAILABLE` in the details | The plan does not serve that model id. Pick another with `snare models <provider>` and set `SNARE_MODEL` (model choices are coming soon). |
| `Snare needs uv` | Install uv, then run again. |
| `Snare could not sign in with a test account` | Check the accounts and `SNARE_SIGN_IN_URL`, and that sign-in has no captcha. |
| `Snare found no records of account A to try as account B` | Make sure account A has records of its own, like invoices or orders, on pages it reaches by links. |
| `unexpected error` | Run again with `SNARE_DEBUG=1` to see the details, and open an issue without your keys in it. |

## Fix pull requests from your own agent (early)

`examples/github-actions/snare-fix.yml` closes the loop on a proven flaw without Snare writing any code. **Your own coding agent writes the fix, with your own key; Snare only briefs it, guards the change and checks the result.** Snare calls no model here. Nothing in it has run on GitHub yet: it is tested by reading the file and by running its Snare commands and scripts with stand-ins, and the two agent actions (`anthropics/claude-code-action` v1.0.295, `openai/codex-action` v1.14) were never run by Snare's maintainers. Read it before you copy it.

How it goes. The pull request gate (`snare-pr.yml`) ends with HOLD on a proven flaw and uploads its masked `report.json` as the artifact `snare-report`. When it finishes, `snare-fix.yml` starts (`workflow_run`, or by hand with `workflow_dispatch` and a run id). It does nothing unless the repository variable `SNARE_FIX_AGENT` is `claude` or `codex` and the matching secret (`ANTHROPIC_API_KEY` or `OPENAI_API_KEY`) is set. It runs only for a pull request from the same repository, never a fork and never a `snare-fix/` branch, and never on `pull_request_target`. For each proven finding (at most 3) it:

1. runs `snare fix-brief --finding <id>`, which writes `.snare/fix-brief.md`: the route, the role that got in, the role that should have, a short masked piece of evidence, the lock in `security-tests/` that reproduces it, and the rule "change the code so this lock passes and the owner can still use the feature; do not edit `security-tests/` or weaken the lock". Suspects and tool reports are never listed. No token, cookie, password or response body is written (evidence goes through the same masking as the rest of Snare plus a pattern pass for tokens and cookies), and the file is cut at 12,000 bytes;
2. gives the brief to your agent's action with your secret, in a job that has `contents: read` only and a checkout with no token in `.git/config`. Claude Code gets file tools only (no shell, no git, no network tool); Codex runs in its workspace-write sandbox, which can run commands inside the checkout with network access off by default. The job ends with a patch;
3. runs `snare fix-guard --base <the pull request's commit>` on that checkout, which fails the job when the change (added, modified, deleted or renamed, any case, with `./` and repeated slashes removed) touches: `security-tests/`, `snare.scope.toml`, `.snare/`, `exploits/`, anything under `.github/`, `package.json` at any depth, a lockfile (`package-lock.json`, `npm-shrinkwrap.json`, `yarn.lock`, `pnpm-lock.yaml`, `bun.lockb`, `bun.lock`), `.npmrc`, `.yarnrc`, `.yarnrc.yml`, `tsconfig*.json`, `jsconfig*.json`, an `e2e`, `playwright`, `vitest` or `jest` config, `.gitattributes`, `.gitmodules`, a submodule (mode 160000), a symlink (mode 120000, new or old), a nested git repository, anything whose first path segment is `e2e`, starts with `e2e.`, or is `@e2e-dev`, `node_modules` or `.e2e`, `.pnpmfile.cjs`, `pnpm-workspace.yaml`, `.pnp.cjs`, `.pnp.loader.mjs`, `bunfig.toml`, anything under `.yarn/`, `patches/` or `node_modules/` at any depth, or a file that a tsconfig or jsconfig at the base commit names in a relative `extends` (a package named in `extends` is not checked). It also fails when a git hook other than git's `*.sample` files appears in `.git/hooks`, or `.git/config` or the hooks listing, `.git/info/attributes`, `.git/info/exclude` or `.git/objects/info/alternates` differs from the snapshot `snare fix-guard --snapshot --snapshot-file <path>` took right after checkout (the bot name and the `origin` address that the Claude Code action sets are ignored). Every git call it makes runs with hooks and fsmonitor off. Git failing is never a pass. **What it does not read is the content of the app files the fix changed: a person reads the draft.**
4. a second job, with a fresh checkout the agent never touched, applies the patch, runs the guard again, commits with hooks off (`--no-verify`) and pushes with an address that carries the token for that one command (nothing is written to `.git/config`), then opens a DRAFT pull request into the pull request's own branch. Only this job has `contents: write` and `pull-requests: write`; the agent's job has `contents: read`.

What the Claude Code action does to git. Read from its `action.yml` and `src/` at the pinned commit (v1.0.295): in agent mode it removes the credential header that `actions/checkout` left, then runs `git remote set-url origin https://x-access-token:<github_token>@...` (or a credential helper script when `allowed_non_write_users` or `allowed_bots` is set). So the `github_token` you pass ends up in plain text in `.git/config`, where the agent's own Read tool can see it. That is why the agent's job has a read-only token and the checkout keeps no credentials of its own. The Codex action's `action.yml` shows no git config write (its scripts were not read).

The draft goes through the normal gate, which reruns your locks on the fix. Its comment gets one line from `snare fix-check`: "Snare fix check: the lock for <finding> now PASSES (attack blocked, owner still works)" or "... still FAILS". A lock that could not run is "not a pass". A person reads and merges; nothing is merged for you. A passing lock means the attack that was proven is blocked again and the owner still works on that one path; it says nothing about the rest of the app.

One catch: GitHub does not start workflows for a pull request or push made with the default `GITHUB_TOKEN`. So with the default token the draft opens but the gate does not rerun on it: run the locks by hand on the branch (`npx e2e run --config security-tests/e2e.config.ts`); the job prints a warning.

**For an agent-written fix, a passing gate is not proof until a person has read the app diff.** The gate (`snare-pr.yml`) builds and starts the pull request's app code in the same job that then runs the locks, and that job has the test-account secrets (`SNARE_A_*`, `SNARE_B_*`) in its environment. App code the agent wrote can therefore run before the locks do, with those secrets available, and could rewrite `security-tests/` or `node_modules` so that the locks pass without the flaw being fixed. The fix guard refuses changes to the lock folder, its config and tsconfig, package and install files and names that could stand in for e2e's packages, but it does not read the app code and does not stop the app's own build or start commands from touching files at run time. Use test accounts and a test database that hold nothing you mind exposing, and read the app diff of every draft before you take the gate's result as meaning anything.

**With `SNARE_FIX_TOKEN`, agent-written code runs in your CI on push.** A push made with that token starts every workflow of yours that has `on: push`, with your repository secrets, before a person has read the code. The guard refuses a change under `.github/`, but it cannot see what your own build, test or deploy scripts do with the app code the agent changed. Before you set the token, review the triggers of your other workflows (prefer `pull_request` over `push` for branches named `snare-fix/*`, or add `branches-ignore: ['snare-fix/**']`) and keep secrets out of any job such a push can start. Or leave the token unset and start the gate by hand. The workflow uses `SNARE_FIX_TOKEN` only when the repository variable `SNARE_FIX_TOKEN_OK` is `yes` as well; without it the job warns and uses the default token. The gate also needs the app and a test database to run the locks, exactly as for any pull request.

Not built or not checked: the agents' actions and inputs on a real run; one draft per finding only (no retry if the lock still fails); read locks and proven writes are the only findings that have a lock, so any other proven finding is briefed with "none matched" and no lock to check against; the finding-to-lock match uses the proof's name or its route.

## The route matrix (early)

`snare matrix` answers one question with no model: for every route in your source, which roles can use it? It reads the routes from your files (Express with routers and mounted prefixes, Next.js `app/**/route.ts` and `pages/api`, FastAPI, Flask, OpenAPI files; if a `noir` program is already on your PATH it also reads Noir's JSON with Noir's AI turned off, and Snare never downloads it). Each route is sent as `signed_out`, `A`, `B` and the `member` and `admin` accounts you set, through the same request tool as `snare request` (this machine only, no redirect followed, at most 300 reads and 25 writes, every request logged).

- **Ids.** A path parameter is filled only with an id Snare saw in a list answer, a link on a page, or the answer to its own write. It never guesses an id. A route with no seen id reads "not checked".
- **Reads** are judged by the ownership rules: a record is called account A's only when A's own list shows it and no other role's list does; a record the list hides but its address returns is flagged too.
- **Writes** run only when you turned them on (`SNARE_REQUEST_WRITES=yes` in your own untracked `.snare/local.env`). Without that, a write route reads "not checked: writes off" and Snare tells you the switch. With it, a write is called proven only by the write-effect rule: the marker Snare wrote shows up in the record as its owner sees it, or the record changed when it was steady before. A success Snare cannot tie to an effect is a suspect in `.snare/suspects.json`, never proven. Snare deletes only records it made and names any it left.
- **Public by design.** List routes meant to be open: `[matrix]` with `public = ["/api/health", "POST /api/contact"]` in `snare.scope.toml`. Patterns added in the current change (compared with the base branch) are reported as `public_changed`, and a proven write on a route the base branch did not list as public still counts. With no list at all, a signed-out write that works makes Snare ask you to confirm which signed-out writes are public.
- **Output.** `report.json` gets a `matrix` key: `routes` (method, path, source, `roles` as allowed, denied or not_checked, and a `finding` id), `public` and `public_changed`. `snare matrix` also writes `.snare/matrix.json`. Exit codes: 0 nothing proven, 1 proven, 2 refused (nothing sent), 3 nothing could be checked or suspects remain.

Early: tested against a local fixture and Snare's own bench apps. Sessions from browser sign-in are not used as roles yet, and a route with two path parameters is not tried.

## Staging mode (early)

Staging mode lets Snare's request tool, route matrix and write proof, and locks, send to ONE remote test copy of your own app. It is early and has been tested only against local stand-ins and stub name lookups, never against a live remote host.

**Never point Snare at production.** Use it only for a test copy you own or are authorised to test, in writing if the host is not yours alone. Snare cannot tell a staging copy from production by looking at it: it checks the host name for a label such as staging, dev or qa, and that check is a guard against a slip, not a proof that the host is a test copy. If the copy shares a database, a payment account or an email sender with production, a request to it can still affect real people. Use test data, and turn writes off unless you need them.

**Who can reach a remote host.** Only a command you type in your own terminal: `snare request send --url https://<host> --allow-remote ...`, `snare matrix --url https://<host> --allow-remote`, and locks with two variables you set in your shell. Every tool of Snare's MCP server that takes a `url` refuses any address that is not on this machine ("Remote addresses only from a command you type: snare ... --url ... --allow-remote"), so a coding agent using those tools never reaches a remote address. An agent that can run shell commands can still type a command, write the consent file under your home folder, or answer the terminal check through a pseudo-terminal, so do not give a coding agent a shell on a machine where you use staging mode. The terminal check catches mistakes; it is not a security boundary against a program running as you.

**Consent.** Run `snare staging allow https://staging.example.com` in your own terminal. It refuses without a terminal (and in CI), because you must type this sentence yourself, word for word: `I own or am authorised to test staging.example.com, and it is not a production system`. The consent is saved OUTSIDE the repository, at `~/.config/snare/staging/<sha256 of the repository's real path>.toml` (folder mode 0700, file mode 0600, never through a link, and Snare ignores a file that is readable or writable by other users or made for another repository). It holds the exact host (no wildcard), your name, today's date, and an end date at most 30 days away (7 by default, `--days 1-30`), and `writes = false`. A file written inside the repository, by anyone or anything, grants nothing. **The consent expires**: after the end date Snare refuses until you make a new one. `snare staging status` shows it, `snare staging revoke` deletes it. Nothing in Snare's MCP server, an argument or a repository file creates the consent file. Anything that runs as you with a shell can, so the consent file is the gate only against agents limited to Snare's MCP tools and file edits inside the repository.

**What Snare checks before it sends to a remote host.** All of these must hold: a valid consent for exactly that host; the command carried `--allow-remote` (a consent and an address are never enough by themselves, and a saved `SNARE_APP_URL` that is remote is never used); https on port 443 with no user name in the address; a host name that has a label of staging, stage, dev, test, qa, preview, sandbox or uat (a whole label, so `staging.example.com` and `app-qa.example.com` pass, `example.com` and `mystagingsite.com` do not) and no label of prod, production or live; the name resolves only to public addresses (not private, loopback, link-local, the 169.254.169.254 metadata address, IPv6 unique-local, or an address that wraps an IPv4 one). The connection then goes to the address that was checked, so a second lookup cannot send the request somewhere else (DNS rebinding), while the TLS name and the Host header stay the host's own. Before anything is sent, Snare proves the pin is in effect with a probe that stays on this machine; if it cannot, it sends nothing ("not sent: the pinned connection could not be verified"). A remote session always uses the pinned client, whatever a caller passes. No redirect is followed.

**Limits.** At most 100 reads and 10 writes per session. A remote write needs both `writes = true` in the consent file (you edit it; it is false by default) and `SNARE_REQUEST_WRITES=yes`. That variable can come from `.snare/local.env`, which a coding agent with file access to the repository can edit, so `writes = true` in the consent file is the switch only you control. Snare deletes nothing on the remote host; remove the marked records yourself.

**What is logged.** Every remote request is written to `.snare/staging-log.jsonl` before it is sent, and again with its status: time, method, host, path without its query string, status. No body, header, cookie or password. A request that cannot be logged is not sent ("not sent: the staging log could not be written").

**Locks.** A lock never holds the host. To run locks against the staging copy, set `SNARE_APP_URL` to its https address, and `SNARE_LOCK_ALLOW_REMOTE=yes` and `SNARE_STAGING_HOST=<the host>` in your own shell. The lock also reads the same consent file (found from where the lock's support file lives, not from an environment variable) and refuses without a valid consent for that host. **Locks are not pinned yet**: they use ordinary name lookup, the lock's browser sign-in follows redirects and loads the pages your app asks for, and the public-address check is not applied. Run locks against staging only when you trust the host's DNS. The e2e MCP server, when an agent has it and your shell exports the two variables, can also run locks against staging.

**What runs against a staging host, and what does not.** Only commands that go through the request tool's pinned, logged client run remotely: `snare request send | prove | replay` and `snare matrix`. Locks also run remotely, unpinned (see Locks above). Everything else refuses a remote address, even with `--allow-remote` and a valid consent, and reads NOT CHECKED with the reason "not available in staging mode yet: it does not go through the pinned client". That covers `snare attack` and `snare check` (every lane: crawl and surface, browser, abuse, injection, chat, exploit replay, the pentest lane, and the matrix and race lanes inside them, so use `snare matrix` itself), `snare race` (a burst of requests at once is not available against a staging host), `snare rerun`, `snare recheck`, `snare crowd`, `snare exploit` and `snare signin`. Nothing is sent and no browser is started for them. Type the address with `--url` on each run.

## Race and rule checks (early)

`snare race` checks one kind of abuse against a rule you state: what happens when the same request arrives many times at the same instant. Examples: "a coupon redeems once", "an invite link works once", "a user can only claim the free trial once", "stock never goes below zero". No model decides anything. You (or your coding agent, as a file edit you can read and commit) write the rule; Snare's own code sends the requests, reads the state back and decides by your rule.

A rule is a small file, `.snare/rules/<name>.toml`, with no secrets in it:

```toml
name = "coupon-once"
as = "A"
concurrency = 10
request = { method = "POST", path = "/api/coupons/redeem", json = { code = "SAVE10" } }
expect = { max_success = 1 }
read_back = { method = "GET", path = "/api/me/credits", json_path = "$.credits", max_increase = 10 }
```

`as` is `signed_out`, `A`, `B`, `member` or `admin`, signed in exactly as the request tool does it: the test accounts in your shell or untracked `.snare/local.env`, or a session from `snare signin`. The file is read as untrusted text and checked strictly: an unknown key (a header, a cookie, a password) is refused with the reason, as is a body that looks like a secret, `{marker}`, a DELETE or a GET, a path that leaves your app, a `concurrency` above 20, and a `max_success` that a burst of that size cannot break. `read_back` is optional; `max_increase` is how far the value may rise during the burst.

- **How it sends.** Through the request tool's one path out: this machine only (the name is looked up and every address must be loopback), your app's own address, no redirect followed, every request in `.snare/request-log.jsonl`. The requests are released together and run in threads, so they arrive at the same moment as closely as the machine allows. At most 20 per burst, one rule at a time (`.snare/race.lock`).
- **Writes.** A burst is a write, so it runs only when you set `SNARE_REQUEST_WRITES=yes` in your own untracked `.snare/local.env` (or your shell), for a test copy of your app. Without it the answer is NOT CHECKED, "writes off", and the switch is shown; nothing is sent. The burst counts against the write cap before the first request goes out: a rule with `concurrency = 10` needs `SNARE_WRITE_CAP=10` or more (the default is 5, the top is 25), or it reads NOT CHECKED and sends nothing. Each run has its own count. Snare deletes nothing and cannot undo the writes: reset your test data between runs.
- **Verdict.** PROVEN only when more requests succeeded (2xx) than `max_success` and, when you gave `read_back`, the value read back rose by more than `max_increase`. A rule with no `read_back` is judged by the count of 2xx answers alone, so an app that answers 200 to a request it ignored can read PROVEN: give a `read_back` for such a feature. `held` means the rule did not break in this one burst; it is not a pass for the feature and not a claim that it never will. NOT CHECKED, with the reason: writes off, the write cap, a rate limit (429) or timeout, a server error, no answer, a session the app did not accept (401, a redirect to sign-in, a sign-in form), a read-back that is not a number, or no request that succeeded at all (the code may already be used in your test data). Those are never "blocked" and never "proven". If some answers were unusable but the rule is already broken by the answers that were, it is still PROVEN and the unusable count is shown.
- **Evidence.** The count of each status, the fastest, middle and slowest time, and the value read back before and after. No cookie, token or password is in it.
- **Wiring.** `snare race [name] [--list] [--json]`; the `race` lane in `snare attack` and `snare check` when rule files exist and writes are on (a proven break holds the verdict); the MCP tool `snare_race`, which takes only an optional rule name, never a request; and a `races` key in `report.json`: `[{name, rule, verdict, evidence}]`. Exit codes: 0 every rule held, 1 proven, 2 refused (nothing sent), 3 something could not be checked.
- **A proven break becomes a lock.** A proven rule is kept in `.snare/race-proofs/<name>.json` (the rule and one line, no secret), and `snare lock` writes `security-tests/<name>.e2e.ts` from it. It fires the same burst and passes only when the rule holds and at least one request of the burst still succeeds, so a locked-down or broken app fails. It needs `SNARE_REQUEST_WRITES=yes` too, and your test data reset before each run. A single request sent first would use up a once-only code, so the check that the feature still works is that one request of the burst gets through.

Early. Tested against a small local fixture with a flawed and a fixed coupon endpoint, and the generated test body against that fixture with a stand-in for the e2e package; never against a real app, and the lock was not run by e2e itself. Not built: more than one request body in a burst, a burst of different requests (check-then-use across two routes), rules in the plain-words plan of `snare check`, and clean-up of the records a burst changes.
