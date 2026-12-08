# The surface lane

> Snare's own signed-out checks, with no model and no account: what a visitor who is not signed in can reach on your app.

It is the default when you have set no test accounts, and you can add it with `--lanes surface` at any time. It needs `--url`.

## The browser look

It starts with a signed-out look in a real browser, when the browser engine is installed. It is the crawl with no account: it opens `--url`, follows in-app links as a visitor would, and notes each page it opened and each data request those pages made (fetch, XHR and beacons), as method, path and status. It signs in nowhere, presses no button, sends no form and calls no model. Each page address and data route it saw is then read with the plain GET requests below, so the checks also cover pages that exist only after JavaScript runs, their data answers and the scripts they load.

The report lists the pages and data routes explored, then what was not explored: buttons and forms seen, links left alone because of their name, other addresses, links past the depth or page limit, links that differ only after `#`, and anything behind a sign-in. Query values are shown as `?...`.

If the browser engine is not installed, the line reads NOT CHECKED, the lane did not finish, and the plain requests still run. The one command that installs it is `snare init --yes --install`. Snare checks for the headless Chromium shell before it starts the engine, so this step never downloads anything by itself.

Limits and rules of the browser look:

- The same origin only. A request to any other address is not sent. Redirects are never followed by the browser on its own: a page address on your app that redirects to another page on your app is opened as a page of its own, a data request that redirects is listed as not followed, and WebSockets and workers are held to your app's address. Service workers are refused.
- Only GET and HEAD leave the browser; anything else is listed as not sent. Event streams are not opened.
- No page whose path or query looks like log out, delete, pay, reset or similar is opened, whether a link or your app's own script points at it. Your pages' own data requests are sent as they would be for any visitor.
- At most 30 pages, 3 links deep, 600 requests, 5 requests of one address while one page is open, and about 150 seconds. A page that never goes quiet is read after 10 seconds. On an address that is not this machine the browser's requests are spaced at the same rate as Snare's own, at most 10 a second; on this machine they are not spaced.
- A page that fetches its data only after a long pause, or only after a click or a scroll, may be read before the request is made.

## What it sends

Besides what the browser look sends (above), Snare's own requests are only GET requests to your `--url` origin, signed out, at most 103 in all and at most 10 a second, inside the lane's time cap. The crawl is at most 80 requests (every answer counts, redirects included) for up to 30 pages and 30 scripts reached by links and script tags, 2 links deep, plus the pages, scripts and at most 20 GET data routes the browser look saw, inside the same 80. It never follows a link to another address, and never one whose path or query looks like log out, delete, pay, reset or similar. Then six well-known file paths, one request with a foreign `Origin` header, at most 10 redirect tries and at most 5 source-map tries on remote addresses. Bodies are read only up to 2 MB. [gitleaks](lane-scanners.md) then reads the fetched pages on this machine; nothing is sent to anyone else.

## The checks

| Check | What it reports | Severity |
| --- | --- | --- |
| Browser | The pages it opened signed out and the data requests they made | Not a finding |
| Pages | The pages, scripts and data answers it read signed out | Not a finding |
| Security headers | Content-Security-Policy, X-Content-Type-Options, X-Frame-Options (or CSP frame-ancestors), Referrer-Policy, and Strict-Transport-Security on https only | Low each; they hold the merge only if you set `severity_at_least = "low"` in `snare.policy.toml` (the default is high) |
| Exposed files | `/.env`, `/.env.local`, `/.env.production`, `/.git/HEAD`, `/.git/config`, `/.DS_Store`, only when the answer has the real shape of that file and differs from the answer for a path that cannot exist | High for env and git files, low for .DS_Store |
| Secrets in pages | A key or token in a fetched page or script, found by gitleaks with `--redact` so the value never reaches Snare | High, or medium for rules that often match keys public by design (generic keys, JWTs, Firebase web keys, Algolia and Mapbox public tokens). To stop reporting a rule, list its id under `[surface] ignore_rules` in `snare.scope.toml` (at most 20) |
| Open redirects | A redirect parameter (next, redirect, return_to and similar) on a link the crawl found that sends visitors to a foreign address | Medium |
| CORS | A foreign `Origin` that is allowed, with or without cookies | High with cookies, low without |
| Debug pages and source maps | A stack trace or debug page, and published `.map` files, on an address that is not this machine | Medium and low |

On this machine, Vite's own development client script (`/@vite/client`, also under a base path) is left out of this check, because it carries the dev server's connection token, and the report says it was left out. It is left out only at that address, only when it reads like Vite's script, and never on a remote address. Your own source files, bundles, packages and `/@vite/env` (your `define` values) are checked. No other dev server's script is left out.

## What the verdict says

With no test accounts the lane cannot show that one account is blocked from another's data. The line reads NOT CHECKED with "Cross-account checks not run: no test accounts", and the run ends INCOMPLETE (exit code 3), or HOLD (exit code 1) when a signed-out finding is high. It is never CLEAR. Add accounts with `snare init --accounts` in your own terminal to check cross-account access.

## What it does not check

- Cross-account access, abuse and enumeration: these need test accounts.
- Anything behind a sign-in, routes no opened page links to or asks for, anything that opens only through a button, menu or search, and POST forms.
- Injection payloads: Snare sends none in this lane. The `inject` lane is opt-in.
- Debug pages and source maps on this machine: development servers show them by design, so they are NOT CHECKED here. The attack commands refuse a remote address, even with `--allow-remote`.
- Backup archives and other file names: only the six listed paths are tried.
