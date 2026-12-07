# Crawl lane

> With no model, Prism signs in by filling your sign-in form, follows links as account A and replays what it saw as account B and signed out.

Choose `none` (`prism init --yes --model none`) and `prism attack` needs no model, key or subscription. It is a limited first pass, and the report says so. `prism try` uses it.

## How it works

1. Prism signs in as account A and as account B by plain browser automation. It opens the page in `PRISM_SIGN_IN_URL` (default `/login`), finds the user name or email field by its label (or the first text field), the password field by its type, and the button by its name (sign in, log in, continue, submit) or the form's submit button.
2. As account A it follows same-origin links from your app's address, at most 30 pages and 3 links deep, and records every read (GET and HEAD). It never leaves the address you gave with `--url`, never submits a form, never presses a button and never opens a page whose path looks like logging out, deleting, removing, paying, cancelling or unsubscribing. With `--changed-since`, routes a change touched are opened first; see [CI](ci.md).
3. Prism replays the recorded reads that carry a record id as account A, as account B and signed out, and compares them, including the [fix check](lane-access.md) for account A. A finding holds the merge (exit 1).

A crawl takes seconds to a couple of minutes for a small app and calls no model. Nothing is recorded in `.prism/cache`.

## Pressing buttons: `--click`

`prism attack --click` also presses buttons that are not submit buttons, elements with an `onclick`, and GET forms that already hold a value (at most 5 per page, never a POST form and never anything labelled delete, remove, pay, log out, sign out, cancel or unsubscribe). It may trigger actions in your app, so use it only against test accounts and test data.

## What a crawl cannot find

The crawl does not reach these:

- Pages reached only by buttons, menus, search or forms.
- Single-page apps whose routes are not links, routes opened by a script, and framework event handlers.
- Records that exist only after an action (creating an invoice), multi-step flows, and lists that load more past the first screen.
- Sign-in forms it cannot fill: no label, several steps, a one-time code, a captcha or single sign-on. Then the result is NOT CHECKED, never PASS.
- Ids that account A never sees: it only tries A's own records as B. Writes are never replayed.
- Your attack sentences. The crawl does not read them; each access file is listed as not checked, with that reason.
- Anything past the 30 page and 3 link limits.

## How it reads in the verdict

FAIL when a leak was found (exit 1). NO LEAK when none was found on the pages the crawl could reach. With the default `crawl_counts = true` in `prism.policy.toml` that line passes with its limits stated and, if regular use is intact, the verdict is CLEAR (exit 0). With `crawl_counts = false` it stays NOT CHECKED and the run exits 3. It is also NOT CHECKED when the sign-in form could not be filled or fewer than 2 pages were reached.
