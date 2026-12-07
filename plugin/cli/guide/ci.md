# Run Prism in CI

> The exit code is the gate: 0 clear, 1 hold, 2 could not start, 3 incomplete, so a HOLD fails the job.

## The repository lanes, with no secrets

The `secrets`, `deps` and `config` lanes read your folder only, so they need no running app, no test accounts and no key. Pin each scanner to a version and a SHA-256, and every action by commit. The step that runs Prism:

```bash
set +e
node plugin/cli/prism.mjs attack --lanes secrets,deps,config
code=$?
set -e
echo "prism exit code: $code"
# 0 = CLEAR, 1 = HOLD (fails the job), 2 = Prism could not start (fails the job), 3 = INCOMPLETE (a warning: repository lanes alone prove little).
if [ "$code" -eq 3 ]; then
  echo "::warning::Prism verdict INCOMPLETE: only the repository lanes ran, no attack file checked the app."
  exit 0
fi
exit "$code"
```

In your own repository the job needs uv, Node.js and a copy of Prism, and runs `prism attack --lanes secrets,deps,config`. Install each scanner in the job yourself and pin its version; Prism fetches a tool only when you ask with `prism init --tools`. With only these lanes the verdict is INCOMPLETE (exit 3), because no attack file checked the app, which is why the step above treats 3 as a warning.

## Attacking your app in CI

Because a HOLD exits with 1, a job that starts your app on `localhost` and then runs `prism attack --url http://localhost:3000` fails when an attack finds a leak. The job needs uv, Node.js, Chromium and the test account settings as secrets.

- The crawl needs no key: set `PRISM_MODEL_PROVIDER=none` and the two test accounts.
- Model choices in CI are coming soon.
- Do not give keys or test account passwords to jobs that run code from forks.
- On a pull request, `prism attack --url http://localhost:3000 --changed-since origin/main` starts the crawl at the routes the change touched. Check out with `fetch-depth: 0`. Nothing else is narrowed: every attack file and lane still checks the whole app.

## Saved exploits on every pull request

An attack that worked can be kept as a file in `exploits/` with `prism exploit save` and the finding's id. This step replays those files with no model, no model key and no browser engine, names any file the pull request deletes, and prints each file's answer:

```bash
set +e
prism attack --url http://localhost:3000 --lanes exploits --changed-since "origin/$BASE_REF" --format pr-comment > "$RUNNER_TEMP/prism-exploits.md"
echo "code=$?" >> "$GITHUB_OUTPUT"
```

Let only exit code 0 pass. 1 means a saved exploit still works; 3 means at least one was NOT CHECKED, which is not a fix. Do not skip the job for forks, because GitHub counts a skipped job as passed: a fork gets no secrets, so the job fails there. Check out with `fetch-depth: 0`; in a shallow checkout a deleted file is not seen. A file edited to check less is not detected, so review changes under `exploits/` like a test. Saved exploits cover GET requests and prompts to your chat route.

A ready-made workflow file, `examples/github-actions/prism-exploits.yml`, is coming soon.

## One comment on the pull request

`prism check --since origin/main --url http://localhost:3000 --yes --max-model-calls 0 --format pr-comment` prints a pull request comment on stdout, and the plan and the usual run screen on stderr. `prism attack --url http://localhost:3000 --format pr-comment` does the same for the files in `attacks/`. `prism check` reads the files this pull request changed and runs only the lanes they call for (check out with `fetch-depth: 0`). The comment holds the verdict lines, then at most three proven findings (proven means Prism sent the request and saw the answer). Each shows what Prism sent, what came back with secrets masked, how an attacker uses it, the fix and the command to check it again. A line counts the rest, including findings a tool reported that Prism did not run, and anything not checked sits in a collapsed list. `--limit` shows 1 to 5 findings (default 3). A clean-looking comment says CLEAR only when the verdict is CLEAR. If the comment would hold a secret, Prism prints one sentence saying so instead.

The first line of the comment is a marker, so a workflow can edit the same comment on every push. This step writes it:

```bash
set +e
prism check --since origin/main --url http://localhost:3000 --yes --max-model-calls 0 --format pr-comment > "$RUNNER_TEMP/prism-comment.md"
echo "code=$?" >> "$GITHUB_OUTPUT"
```

```bash
id=$(gh api --paginate "repos/$REPO/issues/$PR/comments" --jq '.[] | select(.user.login == "github-actions[bot]" and (.body | startswith("<!-- prism-pr-comment -->"))) | .id' | sed -n 1p)
if [ -n "$id" ]; then
  gh api -X PATCH "repos/$REPO/issues/comments/$id" -F body=@"$RUNNER_TEMP/prism-comment.md" > /dev/null
else
  gh api -X POST "repos/$REPO/issues/$PR/comments" -F body=@"$RUNNER_TEMP/prism-comment.md" > /dev/null
fi
```

The job needs `pull-requests: write`. For a pull request from a fork, which gets no secrets and a read-only token, neither this run nor the comment happens. Prism posts nothing itself: the workflow does. Do not run it on `pull_request_target`.

In the ready-made workflows (`prism-pr-comment.yml` and `prism-attack.yml`, coming soon), when there is a file in `exploits/` on this branch or on the base branch, the job also ends with a step that replays the saved exploits by themselves and passes only when every saved exploit was blocked again, forks included: there a fork's exploits that need a test account are NOT CHECKED and the job fails.

## In your coding agent

A Claude Code hook and an MCP server for coding agents are coming soon. `prism init --skills .claude/skills` writes their files, `.claude/settings.json` and `.mcp.json`, each only when the file does not exist yet, after you answer yes to the Changes list. For a file that already exists it prints the lines to add by hand and never edits it. Set `PRISM_LOOP=off` to turn the hook off.

The full list of settings is on [self-host](self-host.md), and every exit code is on [the verdict](verdict.md).
