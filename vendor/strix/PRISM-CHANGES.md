# Added by Prism (2026). Copyright 2026 Prism AI. Licensed under the Apache License, Version 2.0.

Prism's changes to the upstream copy pinned in PRISM-UPSTREAM.md. To see them all:
`git diff <import commit> -- vendor/strix`.

## P1: redacted HTTP evidence when a finding is filed

**Why.** Upstream stores only proxy request ids with a finding (`strix/report/state.py`), and the proxy project is removed
with the sandbox when the run ends. Without the request itself, Prism cannot send it again and so cannot prove anything.

**Files.**

| File | Change |
|---|---|
| `strix/tools/reporting/tool.py` | Modified: 7 added lines, no other change. Line 1: the change notice. In `create_vulnerability_report`, 3 lines before its last `return` (upstream v1.7.1 line 1460): when the report was filed and has exchange ids, call `capture`. In `update_vulnerability_report`, 3 lines before its last `return` (upstream line 1629): when the update succeeded and passed `http_exchange_ids` (an empty list included), call `capture`. |
| `strix/report/prism_evidence.py` | Added: `capture()` and the redaction helpers. Standard library only. |
| `tests/test_prism_evidence.py` | Added: the tests. |

**Behaviour.** `capture` does nothing unless `STRIX_PRISM_EVIDENCE` is exactly `1`. It never raises into the agent. Reading
the proxy is cut off after 20 seconds (what was read by then is kept), each call goes through upstream's own helpers under
`_CAIDO_CALL_LOCK`, at most 10 ids are read, and the file is at most 64 KB, written through a temporary file. Logs name
only the type of an error, never its text. Deleting a report does not touch its file: report ids are never reused, and a
reader must read evidence only for reports still in `vulnerabilities.json`.

**Tests.** `uv run --frozen pytest -q tests/test_prism_evidence.py`. The same file also runs where this project's
dependencies are not installed: it then replaces the agent SDK's and proxy SDK's imported names with small stand-ins and
runs the real upstream proxy helpers and the real reporting tool source.

**Not yet run:** with this project's own environment (the locked dependencies were not downloaded), so also none of
upstream's tests, ruff or strict mypy; and never against a real proxy or model. That the real SDK object has
`request.raw`, `request.host`, `request.port`, `request.is_tls` and `response.raw` is read from upstream's code, not seen.

**P2 and P3: no change here.** Prism's own instruction file asks the agent to attach exchange ids, and its launcher sets
the flags (`scanner/src/prism_scanner/engines/strix.py` in the repository).

## P4: the sandbox can sit inside Prism's fence

**Why.** Upstream only tells the agent which address to test. Its sandbox runs on Docker's default network. Prism puts it on a
network with no way out, with one gate container (`scanner/src/prism_scanner/lanes/fence.py` and `fence_proxy.py`). Upstream's
`STRIX_DOCKER_SANDBOX_NETWORK` is not enough for that: it still maps `host.docker.internal` to the host's gateway, and it has
Strix connect to the sandbox's address on that network, which Docker Desktop does not let this machine reach and which an
internal network with no host address does not allow on Linux either.

**Files.**

| File | Change |
|---|---|
| `strix/runtime/docker_client.py` | Modified. Line 1: the change notice. `import ipaddress`. Added `PRISM_FENCE = 1`, `_prism_fence()` and `_apply_prism_fence()`. One call in `_create_container`, after upstream's network step. Four lines at the top of `_resolve_exposed_port`. |

**Behaviour.** With none of `STRIX_PRISM_FENCE_HOSTS`, `STRIX_PRISM_FENCE_CAIDO` and `STRIX_PRISM_FENCE_SANDBOX` set, nothing
changes. With all three and `STRIX_DOCKER_SANDBOX_NETWORK`: the sandbox's `extra_hosts` is only the app's name pointing at the
gate (it replaces upstream's `host.docker.internal: host-gateway`), the container gets the name the gate forwards to, IPv6 is
switched off in it, and Strix reaches Caido at the gate's port on 127.0.0.1. Part of the settings, or a value of another shape,
raises before any container is made. Capabilities are unchanged (NET_ADMIN and NET_RAW stay, because the image's nmap has them
as file capabilities): the fence does not rely on the sandbox leaving its routes alone.

**Prism checks the installed copy.** Before each run it runs `python -c` in the attacker's environment and reads `PRISM_FENCE`
from the module that would really be loaded. Anything but `1` and the attacker does not start. A merge from upstream must keep
the constant only if it keeps the behaviour.

**Tests.** `scanner/tests/test_fence_vendor.py` in the repository runs this file with small stand-ins for the agent SDK and the
Docker SDK. **Not yet run:** with the real SDKs or a real Docker.

## Added files that change no code

`osv-scanner.toml` here, in `strix/interface/tui/` and in `strix/interface/viewer/frontend/`: they tell this repository's own
dependency check (OSV-Scanner) which advisories in the three copied lockfiles are already known. Each entry names one advisory
and the package and version, so an advisory published later is reported. The npm package carries none of these three files.

## Known advisories in the locked dependencies

Read with OSV-Scanner 2.7.1 on 2026-11-29 and again on 2026-11-30 against upstream's `uv.lock` at v1.7.1. Prism does not edit
that lockfile, so the attacker's one-time install puts these versions on your machine. What is known about reaching each one in
Prism's run, and how to upgrade them, is in `docs/dependency-review.md` in the repository. "Entries" counts OSV records, which
can name the same flaw more than once; "max" is the highest score OSV-Scanner gave.

**One host-side request, closed without a patch here.** `infer_target_type` (`strix/interface/utils.py`) asks, from your
machine and outside the sandbox, whether a target with two or more path segments is a git repository, and follows redirects. Two
urllib3 advisories sit behind it. Prism's local lane passes `--target` as the app's origin only, so that request is not made and
nothing is cloned (`pentest.origin_only`, tested in `scanner/tests/test_strix_target.py`). A merge from upstream that changes how
a target is read must keep that test true.

| Package | Version | Installed by `--no-dev` | Advisory groups | Entries | Max |
|---|---|---|---|---|---|
| anyio | 4.14.1 | yes | 3 | 6 | 9.3 |
| certifi | 2026.6.17 | yes | 1 | 2 | 9.1 |
| cryptography | 48.0.1 | yes | 3 | 6 | 8.7 |
| filelock | 3.29.4 | yes | 9 | 9 | 7.1 |
| litellm | 1.101.0 | yes | 1 | 1 | 9.9 |
| mcp | 1.28.1 | yes | 5 | 5 | 7.5 |
| multidict | 6.7.1 | yes | 1 | 2 | 5.3 |
| pillow | 12.3.0 | yes | 43 | 62 | 9.8 |
| pyasn1 | 0.6.4 | yes | 4 | 4 | 7.5 |
| pyjwt | 2.13.0 | yes | 15 | 29 | 9.1 |
| pypdf | 6.14.2 | yes | 32 | 46 | 8.7 |
| urllib3 | 2.7.0 | yes | 3 | 6 | 8.9 |
| setuptools | 83.0.0 | no (dev only) | 1 | 1 | 1.0 |
| virtualenv | 21.5.1 | no (dev only) | 20 | 36 | 8.4 |

The two other lockfiles (the terminal UI's go.mod and the viewer's package-lock.json) had 3 and 7 entries.

## Evidence schema v1

One file per report: `{run_dir}/prism-evidence/{report_id}.json`.

```json
{
  "prism_evidence": 1,
  "report_id": "vuln-0003",
  "captured_at": "2026-12-04T10:00:00Z",
  "exchanges": [
    {
      "id": "1042",
      "method": "GET",
      "url": "http://host.docker.internal:3000/api/invoices/7?view=full",
      "status": 200,
      "request": {
        "headers": {"accept": "application/json", "x-prism-test": "true"},
        "auth": ["cookie"],
        "body": null, "body_bytes": 0, "body_type": null, "body_truncated": false
      },
      "response": {
        "headers": {"content-type": "application/json"},
        "sets_cookies": ["sid"],
        "body_bytes": 5120, "excerpt": "{\"owner\":\"...\"}", "excerpt_truncated": true, "encoding": null
      }
    }
  ],
  "missing": ["1088"],
  "truncated": false,
  "error": null
}
```

## Redaction rules

| Part | Kept | Dropped or masked |
|---|---|---|
| Request headers | An allowlist of names only: `accept`, `content-type`, `origin`, `x-requested-with`, `x-prism-test` (values masked by the same rules, 200 characters at most). | Every other header is dropped. A credential-named one is listed by name only in `auth`. |
| Response headers | `content-type`, `content-length` (digits), `location` and `access-control-allow-origin` (as masked addresses), `access-control-allow-credentials` (true or false), `www-authenticate` (a known scheme word only). | All others. `Set-Cookie` leaves cookie names only. |
| Address | Scheme, host, port, path, query parameter names. | User information and fragment. Values of secret-named parameters, tokens and known key shapes (percent-decoded first). In the path: JWTs, known key shapes, runs of 32 or more characters mixing letters and digits that are not a UUID, long values after words such as `reset`, `token`, `invite`, and secret `;name=` parts. |
| Request body | JSON or form, 2 KB at most after masking. | Values under secret-named keys, and the text rules in every string. Any other content type, broken JSON or a longer body: `null`. |
| Response excerpt | 4 KB at most of masked UTF-8 text. gzip and deflate are decoded (1 MB cap), chunks are joined. | `null` for other encodings, binary types, files that are credentials themselves (`.env`, `.git/`, keys, `.npmrc` and the like), and JSON that cannot be parsed whole (over 256 KB, or cut off). |
| Text rules | | JWTs, runs of 32 or more base64 or hex characters (UUIDs stay), known key prefixes, private key blocks, `user:password@` in addresses, `Bearer`/`Basic`/`Token` values, `NAME=value` lines of environment files, values assigned to secret names, `value=` of inputs and meta tags naming a secret. A secret name that opens a list or object ends the kept text. |
| Echoes | | Every credential value of 6 characters or more seen in any exchange of the report (credential headers, cookies, secret-named values) is removed wherever it is repeated, before anything is cut. In an address, a value shorter than 16 characters is removed only where it is a whole path segment or value. Past 300 such values, no body, excerpt or `location` is kept at all. |

**What the rules cannot see.** A credential that is short, not under a secret name, never sent or set as a credential and
not shaped like a known key (for example a password written in a sentence on a page) cannot be told apart from ordinary
text and can appear in an excerpt. The file stays on this machine.
