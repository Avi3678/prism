# Abuse lane

> Opt-in checks with Snare's own requests, no model and no browser: a sign-in limit, account enumeration and limits on the routes you list.

Add it with `--lanes abuse`, or `abuse` in `lanes` in `snare.scope.toml`. It needs `--url`.

## The three checks

- **Sign-in limit.** Wrong sign-ins with made-up addresses on the reserved `example.invalid` domain, the shape of credential stuffing. PASS when the app refuses (429, 423 or 503, a `Retry-After` header, or a challenge or too-many-attempts message that the first wrong answer did not show). FAIL when every try is answered as an ordinary wrong password.
- **Account enumeration.** Two wrong passwords for account A's address and two for made-up addresses. FAIL (medium) when the answers differ. NOT CHECKED when the same try gets different answers twice, or the sign-in limit fires first.
- **Route limits.** Each route under `[abuse]` (AI calls, sign-up, sending email, exports), sent as account A. FAIL when every request is served.

## Settings

```toml
[abuse]
attempts = 20   # 5 to 50: wrong sign-ins, and requests per route, at most
routes = [{ method = "POST", path = "/api/chat", body = '{"message": "What is due?"}' }]
# consent = "staging.example.com"   # needed, with --allow-remote, for an address that is not on this machine
```

Each check stops at the first refusal, sends at most `rate_per_second` requests a second (ceiling 20) and stops at `minutes_per_lane`. Account A's password goes only into one sign-in that proves the form works.

## How it counts

- The lane runs after every other lane, because once your app refuses this machine, later requests from it may be refused too.
- Its findings are `observed`: Snare sent the requests and saw the answers. `abuse` is in the default `fail_on`, so a high finding holds the merge; account enumeration is medium and does not hold unless you set `severity_at_least = "medium"`.
- A clean abuse lane cannot make Attackers blocked pass on its own: an access or crawl check must run too.

## Limits

- It handles a plain sign-in form only, like the crawl: a sign-in drawn by JavaScript only is NOT CHECKED.
- It runs only against an app on this machine: the attack commands refuse a remote address, even with `--allow-remote`.
- It does not check per-account lockout of a real account, or slow attacks spread over hours or many addresses.
- A limit keyed on a proxy header (such as `X-Forwarded-For`) cannot fire for requests that come from this machine; the lane prints one warning when it sees none of the usual signs of a limit.

## Try it on the sample

In a copy of the Snare repository, start `python3 examples/invoices-app/server.py` (no limits: HOLD with two findings), or the same with `LIMIT=1` (the lane passes) or `TELLS=1` (the enumeration finding). Put the `[abuse]` table above in `examples/invoices-app/snare.scope.toml` and run `snare attack --url http://127.0.0.1:4321 --lanes abuse` from that folder.
