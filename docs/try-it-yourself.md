# Try Snare yourself

A step-by-step test for someone who is not technical. You need a Mac, the Terminal app, about 30 minutes, and a good internet connection for the first run (it downloads about 460 MB once). You do not need an account, a key or a model.

Every command goes in the Terminal app, one block at a time. Press Return after each line. Everything Snare writes during this test goes into folders on your Desktop that you can delete afterwards.

## Before you start: use the right Node

Snare needs Node.js 22.22.3 or newer, or 24.8 or newer. This Mac's default `node` is 22.22.0, which is too old, but Node 24.13.1 is installed too. You choose it with one line. Paste it in every new Terminal window, because a new window forgets it:

```bash
export PATH=/usr/local/bin:$PATH
node -v
```

You should see `v24.13.1`. If you see `v22.22.0`, the first line was skipped: paste it again.

Snare also needs `uv`, which is already installed on this Mac. If a step ever says uv is missing, run `brew install uv`.

## Step 1. Build the package file (one time)

This makes the exact file a stranger would receive.

```bash
cd ~/Desktop/snare/plugin/cli
node pack.mjs ~/Desktop/snare-package
cd ~/Desktop
npm pack ./snare-package
```

Expected: the last line prints `snare-security-0.2.0.tgz`, and that file now sits on your Desktop (about 310 KB).

Optional check that the file is complete and works in a clean folder (about 1 minute, including the first-run download):

```bash
cd ~/Desktop/snare/plugin/cli
node smoke-package.mjs
```

Expected: a list of lines starting with PASS and, at the end, `All checks passed.` It uses a throwaway folder and a throwaway home, and removes them when it is done.

## Step 2. Watch Snare work on a sample app

```bash
mkdir -p ~/Desktop/snare-test
cd ~/Desktop/snare-test
npx ~/Desktop/snare-security-0.2.0.tgz try
```

If it asks whether to install the browser engine, type `y` and press Return. The first time it downloads progress bars for a headless Chromium (a browser with no window) and takes about 45 seconds on a fast connection. Later runs take about 20 seconds.

Snare starts a small invoices app on your own computer and attacks it three times:

- Run 1: the app as shipped. It has one deliberate bug: account B can read account A's invoice.
- Run 2: the correct fix.
- Run 3: a bad fix that locks the owner out too.

Expected, from a real run on this Mac (the first run is shown in full, the other two are one line each):

```text
Run 1 of 3  the sample as shipped
SNARE 0.2.0  http://127.0.0.1:53717  model: none

 crawl (no model)  3 pages, 2 links deep                                          8.6s
   ✓ owner still gets in           2 of 2 pages
   ✗ another customer (account B)  1 leak  GET /api/invoices/4821  f-9426aaa
   ✓ signed-out visitor            nothing leaked
 attacks/private-data.md  not read with no model; the crawl covers it

 Attacks    1 file · 0 replayed · 0 recorded · 1 crawl
 Attackers  2 tried · 1 got through
 Model      0 calls (no model chosen)
 Duration   8.6s

Snare verdict for this folder on http://127.0.0.1:53717   HOLD
  Attackers blocked              FAIL         Another account's data is readable by account B: /api/invoices/4821 (replayed, snare rerun f-9426aaa).
  The fix did not break your app PASS         Account A's own pages still load (2 of 2).
Exit code 1. Details: .snare/report/summary.md (snare attack --verbose prints them here)
Run 2 of 3  the correct fix                 CLEAR   5.8s
Run 3 of 3  a fix that locks the owner out  HOLD    5.7s  (Breaks regular use: account A's own /api/invoices/4821 no longer loads (replayed, snare rerun f-c4ce33a).)

All three runs behaved as expected: the leak was proven, the correct fix passed and the over-blocking fix was caught.
Next: snare try --keep   keeps the sample running so you can attack it, fix it and rerun yourself.
```

What it means in plain words: HOLD means "do not ship this"; CLEAR means "nothing found on what Snare could reach" (not a promise that nothing is wrong). The port number and the finding ids can differ on your Mac. The word "Model 0 calls (no model chosen)" is true: this crawl needs no AI model at all.

The last line of the whole run is "All three runs behaved as expected" and the command ends with exit code 0.

## Step 3. Install the `snare` command so it works anywhere

A plain `npm install --global` writes into `/usr/local`, which needs an administrator password on this Mac. Install into a folder of your own instead:

```bash
npm install --global --prefix ~/snare-cli ~/Desktop/snare-security-0.2.0.tgz
export PATH=$HOME/snare-cli/bin:$PATH
snare doctor
```

The second `export` line also has to be pasted in every new Terminal window.

Expected from `snare doctor`: the four rows marked required (Node.js, uv, Python engine environment, Chromium headless shell) all say OK once you have done Step 2 once. Rows marked optional can say MISSING (nuclei, katana, schemathesis, AI attacker, garak, docker, k6, test accounts). That is fine: they are extras. Before any run has installed the engine, the Python engine and Chromium rows say MISSING and the command ends with "2 required checks are missing. Exit code 2." That is also normal.

## Step 4. Attack the sample yourself, fix it, and rerun

Terminal window 1 (starts the sample and keeps it running):

```bash
export PATH=/usr/local/bin:$PATH
export PATH=$HOME/snare-cli/bin:$PATH
mkdir -p ~/Desktop/snare-here
cd ~/Desktop/snare-here
snare try --keep
```

Type `y` when it asks to apply the changes. Expected:

```text
Changes:
  - Copy the sample app into ./snare-sample (server.py, attacks/, and .snare/local.env with the sample's two test accounts and its address; the file stays out of git)
  - Run the sample on http://127.0.0.1:54357 until you press Ctrl+C
The sample is running at http://127.0.0.1:54357 (Ctrl+C stops it).
In a second terminal:
  cd snare-sample
  snare attack                      (the address is remembered)
  open server.py, find "FIXED", follow the comment, save
  snare rerun <finding id>          (it should say: no longer reproduces)
```

Leave window 1 alone. Open a second Terminal window (Command-N) for window 2:

```bash
export PATH=/usr/local/bin:$PATH
export PATH=$HOME/snare-cli/bin:$PATH
cd ~/Desktop/snare-here/snare-sample
snare attack
```

Expected: the same compact screen as Run 1 above, ending in HOLD, with a finding id like `f-9426aaa`. Snare says "Using http://127.0.0.1:54357 from .snare/local.env", so you did not need to type the address. Write the id down.

Now apply the fix. Open `~/Desktop/snare-here/snare-sample/server.py` in TextEdit (or any editor). Find this line (near line 107):

```python
            if os.environ.get("FIXED") == "1" and invoice["owner"] != user:
```

Change it to:

```python
            if invoice["owner"] != user:
```

Save the file. In window 1 you will see "server.py changed, restarting the sample". Back in window 2:

```bash
snare rerun f-9426aaa
```

Use your own id instead of `f-9426aaa`. Expected, as its last line:

```text
f-9426aaa no longer reproduces on http://127.0.0.1:54357. Exit code 0.
```

Then run the whole attack again:

```bash
snare attack
```

Expected: a verdict of `CLEAR`, with "Attackers blocked PASS" and "The fix did not break your app PASS", and exit code 0.

Now try the bad fix. Change the same line to the one below, which refuses everyone, and save:

```python
            if True:
```

Run `snare attack` again. Expected: `HOLD`, with the first line PASS and the second line reading `FAIL  Breaks regular use: account A's own /api/invoices/4821 no longer loads`. That is Snare catching a fix that "works" by locking the owner out.

When you are done, press Ctrl+C in window 1. It says "Stopped. ./snare-sample stays where it is; delete it when you are done."

## Step 5. Your own app, no accounts

This is the shortest path with your own app: no test accounts, no key and no model. You need an app running on your own Mac (any local dev server works; if you have none, make a new empty folder that holds only an `index.html` and run `python3 -m http.server 8080` in that folder, in its own Terminal window. Never run it from your project folder: it would serve your project files, and Snare would rightly report an exposed `.env` or `.git`).

In a second Terminal window, go to the folder of the app and run `init` from the package file. `npx` takes a path that starts with `./` only from the folder that holds the file, so name the package in full (change the path if you put the file elsewhere):

```bash
export PATH=/usr/local/bin:$PATH
cd ~/path/to/your-app
npx --package ~/Desktop/snare-security-0.2.0.tgz snare init
```

Expected, in order: `Found your app at http://localhost:8080.` (or the address of your own server), one question about the model (press Return to keep None, which is already selected), a `Changes:` list that ends with `Run a first attack on http://localhost:8080: signed out, GET requests only`, one `Apply these changes?` (press Return for yes), then the first attack. The screen has a `lane surface` block, the line `Cross-account checks not run: no test accounts`, and a verdict of `INCOMPLETE`. Snare never says CLEAR here, because it did not check whether one account can read another's data. `snare init` itself ends with exit code 0 (check with `echo $?`).

What it measured on 28 November 2026 on an Apple silicon Mac with a fresh home folder and nothing cached: about 15 seconds from the command to the verdict; gitleaks and osv-scanner downloaded (74 MB), Snare's engine packages (44 MB) and uv's Python and package cache (about 112 MB), about 230 MB in all; no browser engine. If those tools are already on your Mac they are not downloaded again.

To add the cross-account checks later, run `snare init --accounts` in your own Terminal (it types the two test passwords hidden) and then `snare attack`.

## Step 6 (optional, uses your Claude Code subscription). The model-driven mode

This has never been run with a real model, so anything odd is useful to hear about. It spends some of your Claude Code subscription. Skip it if you would rather not. In window 2, with the sample running (Step 4, window 1):

```bash
snare init --yes --model claude-code
snare attack
snare attack
```

The first run records (slower, and it prints a model call count above 0 on the `Model` line). The second run replays and should show fewer calls, but not zero, because sign-in and the final check still use the model. Tell us what each printed.

## Step 7 (optional, experimental). Your coding agent

Snare can attack after each change your coding agent makes. This part is built and tested with stand-ins, and has not been run inside Claude Code itself, so treat it as an experiment. In window 2:

```bash
cd ~/Desktop/snare-here/snare-sample
git init
git add -A
git commit -m start
snare init --skills .claude/skills --url http://127.0.0.1:54357
```

Use your own address. Answer `y`. Snare lists what it will write, including `.claude/settings.json` (a Stop hook) and `.mcp.json`, and writes each only if it does not exist. Then open Claude Code in that folder and ask it to change something in `server.py`. When it finishes, the hook runs `snare attack` against your address and shows the verdict, and holds the agent only on HOLD, at most three times.

## Things that are optional

You never need these for the steps above: Docker (for the pentesting engine and ZAP lanes), k6 (for `snare crowd`), garak (a very large install, for prompt-injection tests), nuclei, katana, Schemathesis, and any AI model. `snare doctor` lists each with the exact way to install it.

## If something fails

- The command prints `Snare needs Node.js ...`: you are on the old Node. Paste `export PATH=/usr/local/bin:$PATH` again in this window.
- `npm install --global` says permission denied or EACCES: use the `--prefix ~/snare-cli` form in Step 3.
- `snare: command not found`: paste `export PATH=$HOME/snare-cli/bin:$PATH` in this window.
- A step says uv is missing: `brew install uv`.
- A run ends with INCOMPLETE, or says "The crawl did not finish": run it again once. If it keeps happening, run `SNARE_DEBUG=1 snare try` and send us the output. We saw this once in an earlier test and could not repeat it in three fresh installs.
- The sample did not start, or the port is busy: press Ctrl+C in window 1, wait a few seconds, and run `snare try --keep` again from an empty folder.
- You want a clean start: delete `~/Desktop/snare-test`, `~/Desktop/snare-here`, `~/Desktop/snare-package`, `~/snare-cli`, and the engine folder `~/Library/Caches/snare-security`.
- Anything else: run `snare doctor` and send us its output. It holds names, never passwords.

## What has not been run for real

Be told plainly, so nothing surprises you:

- The model-driven mode (Step 6) has never been run with a real model.
- The Claude Code hook (Step 7) has not been run inside Claude Code itself.
- The pentesting engine (the AI-style attacker) and ZAP have never run for real: there is no Docker on this Mac. garak (prompt-injection tests) has never run for real.
- Schemathesis ran for real on the sample but did not find the sample's leak. Nuclei ran for real with `-as`, which only runs templates that match the detected technology. katana and the abuse checks ran once on the sample.
- k6 (`snare crowd`) ran once for real on the sample for a minute: it found the attack, but one of its lines was NOT CHECKED (too few requests).
- Snare downloads pinned tools (uv, gitleaks, osv-scanner, trivy, katana) only after you agree, and that download ran once for real in a scratch home.
- The first-run cold start was tested three times in fresh scratch folders on this Mac (about 41 seconds each). A slower connection or an older Mac may differ.
- Snare is not on npm. This file is the only way in until the founder decides a name and publishes.
