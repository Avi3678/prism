# Dependency review: the AI attacker's Python packages

Date: 2026-11-30. Lock reviewed: `vendor/strix/uv.lock` (upstream v1.7.1, unchanged). The same lock is in the npm package, at
`engine/vendor/strix/uv.lock`, and its packages are installed on a user's machine by the one-time install.

**Method.** OSV-Scanner 2.7.1 on the three copied lockfiles with its exception files bypassed (`--config <empty file>`,
`--no-resolve`, `--no-call-analysis=go`), which sends package names and versions to the OSV service. Reachability was judged by
reading source: Prism's, the copy in `vendor/strix`, and, for some third-party packages, the unpacked wheels already in uv's cache.
Nothing was installed or run. A text search that finds no caller is not proof that there is none: it misses indirect calls, and not
every package that uses another was searched. **No line below means a package or Prism is safe.** The advisory texts were read for
anyio, certifi, litellm, urllib3 and part of multidict and PyJWT. For cryptography, filelock, mcp, pillow, pyasn1, pypdf,
setuptools and virtualenv, the judgement rests on advisory titles and on whether the package's affected area is used at all.

**How Prism runs the attacker** (`scanner/src/prism_scanner/lanes/scanners/pentest.py`, `engines/strix.py`): `strix -n` on your
machine; its tools run in a Docker sandbox; the model is called through litellm with an Anthropic or OpenRouter key or a local
OpenAI-compatible endpoint; the settings file and MCP server list are empty files Prism writes; the process gets only `PATH`,
`HOME`, temporary-folder variables, Docker's variables and what Prism sets (`lanes/tool.py`, `SAFE_ENV`), so no `HTTPS_PROXY`. The
app under test controls what the agent reads. The sandbox image has its own packages, which this review does not cover.

## Totals

| Lockfile | Packages with advisories | Advisory groups | OSV entries |
|---|---|---|---|
| `uv.lock` | 14 (12 installed by `--no-dev`) | 141 | 215 |
| terminal UI `go.mod` (never built, not in the package) | 2 | 3 | 3 |
| web viewer `package-lock.json` (never built, not in the package) | 6 | 7 | 7 |

## What matters most

1. **urllib3: two flaws sat behind a request Prism now keeps Strix from making.** When Strix's target has two or more path segments
   and no query or fragment, Strix asks on your machine, not in the sandbox, whether the address is a git repository:
   `strix/interface/utils.py`, `infer_target_type` calls `_is_http_git_repo`, which runs
   `requests.get(<address>/info/refs?service=git-upload-pack)`. requests 2.34.2 reads the body through `urllib3`'s `stream()`
   (`requests/models.py` line 937), the method named by GHSA-vxq7-64xx-v4gw (an endless chunk-size line fills memory) and
   GHSA-gh4c-6fx4-qh6g (a chunked deflate reply loops forever); neither advisory describes running code. The same request follows
   redirects, so the app under test could point a request made from your machine somewhere else, and a 401 or a git-server answer
   made Strix take your address for a repository. Prism now gives the local lane's Strix your address's origin only (scheme, host and
   port), for which this function makes no request and clones nothing (`scanner/tests/test_strix_target.py` runs the vendored
   function offline). Read from source, never run with the real Strix. The hosted pentest (not live) is unchanged. The urllib3
   upgrade is still worth taking.
2. **certifi: the trust store is in use.** requests and httpx verify TLS from your machine, model calls with your key included. The
   flaw (stolen certificate authority keys) needs an attacker who holds such a key and sits between you and the server. Being the
   app under test does not give an attacker that. The fix is a data-only update and is worth taking.
3. **litellm's 9.9 and Pillow's 9.8s do not appear reachable** (see the table), but both are installed, and the litellm fix is a
   patch release.

## Python packages

"Fixed" is the lowest version that clears every advisory on that row that lists a fix. "Highest" is the highest score OSV-Scanner
gave, with the label of that advisory's database. "Reachable" is about Prism's `-n` run with an attacker who controls the app under
test, unless the row says otherwise.

| Package | Installed | Fixed | Groups | Highest | Reachable | Evidence |
|---|---|---|---|---|---|---|
| urllib3 | 2.7.0 | 2.8.0 | 3 | 8.9 high | Not by the one path found from the app under test (2 of 3). Third: unlikely | See above. The third (GHSA-8988-9cw3-xx77, HTTPS proxy TLS settings) needs an HTTPS forwarding proxy and proxy TLS options: nothing in `strix/` sets `proxy_ssl_context` or `proxy_assert_*`, and Prism passes no proxy variable. A system proxy setting that requests reads by itself was not checked. The docker SDK also uses urllib3, against your local Docker daemon. |
| certifi | 2026.6.17 | 2026.10.19 | 1 | 9.1 critical | **Used**; exploiting it needs more than controlling the app | A dependency of requests, httpx and httpcore. OSV lists 2026.10.18 as fixed; the advisory text says to use 2026.10.19 or later, which restores the unaffected roots. Which store each model call uses (litellm can also send through aiohttp) is unknown. |
| litellm | 1.101.0 | 1.101.3 | 1 | 9.9 high | Not plausibly | GHSA-7hp6-4w63-5g45 is in the LiteLLM **Proxy server** (a signed-in proxy user becomes its admin). Strix uses litellm as a library: no `litellm.proxy` import anywhere in `strix/`, no server for it is started, and the lock has no fastapi, which the proxy server needs. |
| mcp | 1.28.1 | 1.30.0 | 5 | 7.5 moderate | Not plausibly | Imported (`strix/tools/mcp/client.py` lines 33-35, and by openai-agents), but the five advisories need a connection to an MCP server or running one. Prism sets `STRIX_MCP_CONFIG` to a file holding `[]` (`engines/strix.py`, `isolate`), which `strix/tools/mcp/loader.py` reads instead of `~/.strix/mcp-servers.json`, and passes no `--mcp-config` or `--mcp-server` (`pentest.py`, `prepare`). Read from source, never run. |
| anyio | 4.14.1 | 4.14.2 | 3 | 9.3 critical | Not plausibly | TLS host names (GHSA-82r6-8w77-94w6): httpcore calls the affected `TLSStream.wrap` (`httpcore/_backends/anyio.py` line 70), but it needs a non-ASCII host name and a connection already redirected to another server; the hosted model providers' names are ASCII (a local endpoint is whatever you typed). The other two (`extra_groups`, the process pool): a text search found no use in `strix/` or in the cached litellm, openai-agents, mcp, httpx, httpcore, openai, docker, aiohttp, gql, caido-sdk-client or starlette. |
| cryptography | 48.0.1 | 50.0.0 | 3 | 8.7 high | Not plausibly | Nothing in `strix/` imports it. By their titles, the three are in its own X.509 verifier and in PKCS#7 decryption. A text search of the cached google-auth, openai-agents, litellm, mcp, httpx and docker found no use of either. Python's TLS does not use this verifier. pyjwt and google-auth also depend on this package. |
| filelock | 3.29.4 | 4.3.0 | 36 | 7.1 high | Not from the app under test; whether a run takes a lock is **unknown** | Not imported by `strix/`. Installed through huggingface-hub (needed by tokenizers, needed by litellm). Nine were reviewed on 2026-11-30; 27 more were published on 2026-12-04 and read by title on 2026-12-06. By their titles, all of them need another user (or, for some, a Windows-only lock state or a race inside filelock's own async locks) of the same machine who can place or change files at or beside a lock file (some on Windows only). The app's pages cannot do that. |
| multidict | 6.7.1 | 6.9.1 | 1 | 5.3 moderate | **Unknown**, no caller found | Used by aiohttp and yarl. The memory leak needs a union or subtraction on a headers `items()` view. A text search of the cached aiohttp and yarl found none, which does not rule it out. The advisory describes servers reading hostile requests; Strix's `-n` run is not an aiohttp server. |
| pillow | 12.3.0 | 13.0.0 | 43 | 9.8 critical | Not plausibly | Only reportlab requires it, and reportlab is used only by `strix/interface/viewer/report_pdf.py`, which `viewer/server.py` (line 378) loads on request; `-n` starts no viewer. Outside its proxy server, the cached litellm imports PIL only inside its Gemini and Ollama helpers; Prism's providers are Anthropic, OpenRouter and OpenAI-compatible. No PIL import was found in openai-agents, whose image-viewing tool passes images from the sandbox to the model, so images the app controls reach your machine as bytes. If any code did decode them with Pillow, this row would be wrong, and several of these flaws are memory corruption. |
| pyasn1 | 0.6.4 | 0.6.5 | 4 | 7.5 high | Not plausibly | Reached through pyasn1-modules from google-auth, which uses it to read keys and certificates. Nothing in `strix/` imports google-auth, and Prism offers no Google provider. |
| pyjwt | 2.13.0 | 2.15.0 | 15 | 9.1 critical | Not plausibly | Only mcp requires it, for signing in to or serving MCP, neither of which happens (see mcp). Nothing in `strix/` imports `jwt`. One group (GHSA-gvp8-978c-rx2q) lists no fixed version, only 2.13.0 as the last affected. |
| pypdf | 6.14.2 | 6.21.4 | 32 | 8.7 high | Not plausibly | A direct dependency, imported by `strix/` only in `viewer/report_pdf.py` (not loaded by `-n`). Outside its proxy server, the cached litellm imports it only inside its document-ingestion PDF parser, which Strix does not call. A PDF the app serves is handled by tools in the sandbox, which has its own packages. |
| setuptools | 83.0.0 | 84.1.0 | 1 | 1.0 low | Not installed | Development dependency only: not among the packages `uv sync --no-dev` installs. |
| virtualenv | 21.5.1 | 21.14.10 | 20 | 8.4 low | Not installed | Development dependency only (through pre-commit). It matters to someone who runs `uv sync` with the development tools. |

**Not covered by the lock.** The install also builds the copy with `hatchling` (`build-system` in its `pyproject.toml`), which has
no version pin and is not in `uv.lock`; its own dependencies are not either.

## The exception files

`osv-scanner.toml` in `vendor/strix/`, `strix/interface/tui/` and `strix/interface/viewer/frontend/` used to hide every advisory,
future ones too. Each now lists single advisories by id, with the package and version in the reason: 141, 3 and 7. OSV-Scanner
filters each listed id with its aliases. Checked on 2026-11-30: with them the three scans report nothing and filter 215, 3 and 7
entries; with the litellm entry removed from a scratch copy, standing in for a new advisory, the scan reports it.
`scanner/tests/test_vendor_osv.py` refuses a `PackageOverrides` entry, an entry for a version the lockfile no longer has, and a
hidden Python package with no row above. **Being listed is not a decision that an advisory does not matter**: urllib3 and certifi
are listed too, and stay open until the upgrade below.

## Upgrade: needs an approved download

The lock was not changed. `uv lock --offline --upgrade-package <name>` was tried on a scratch copy for each package: it failed for
all of them, for lack of cached package index data (and for cryptography, see below). The lockfile is never edited by hand.

**Packages and the lowest versions wanted** (a resolve can pull in further changes):

- Installed on a user's machine: urllib3 2.8.0, certifi 2026.10.19, litellm 1.101.3, mcp 1.30.0, anyio 4.14.2, filelock 4.3.0,
  multidict 6.9.1, pillow 13.0.0, pyasn1 0.6.5, pyjwt 2.15.0, pypdf 6.21.4.
- Development only: setuptools 84.1.0, virtualenv 21.14.10.
- Separate decision: cryptography 50.0.0. Upstream's `pyproject.toml` requires `<49` (its comment: 49 dropped a macOS wheel that
  its Intel build needs). Raising it changes an upstream file, so mark it on its first line and record it in `PRISM-CHANGES.md`.
  Whether 50.0.0 has wheels for every platform Prism's users have, and whether the other packages accept it, is unknown.

**Step 1, re-resolve** (downloads package index data and metadata from PyPI; installs nothing):

```
cd vendor/strix
uv lock \
  --upgrade-package "urllib3>=2.8.0" --upgrade-package "certifi>=2026.10.19" --upgrade-package "litellm>=1.101.3" \
  --upgrade-package "mcp>=1.30.0" --upgrade-package "anyio>=4.14.2" --upgrade-package "filelock>=4.3.0" \
  --upgrade-package "multidict>=6.9.1" --upgrade-package "pillow>=13.0.0" --upgrade-package "pyasn1>=0.6.5" \
  --upgrade-package "pyjwt>=2.15.0" --upgrade-package "pypdf>=6.21.4" \
  --upgrade-package "setuptools>=84.1.0" --upgrade-package "virtualenv>=21.14.10"
git diff uv.lock
```

Whether these versions resolve together is unknown. `[tool.uv] exclude-newer = "5 days"` refuses a release younger than five days;
keep that rule. Read the whole diff before going on.

**Step 2, test** (downloads and installs the locked packages, development tools included, into a new folder):

```
UV_PROJECT_ENVIRONMENT=<a new empty folder> uv sync --frozen
UV_PROJECT_ENVIRONMENT=<the same folder> uv run --frozen pytest -q
```

**Step 3, tidy up.** Remove the exception entries for the upgraded packages (the test above fails until you do), scan again, update
this review, and record the changed lockfile in `PRISM-CHANGES.md`. People who already installed the attacker keep the old
packages until they run the install command again; Prism does not detect that.
