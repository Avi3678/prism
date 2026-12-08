<!--
Title: one plain line saying what changes. Body: the context a reviewer cannot get from the diff, kept short.
Keep it true to the latest commit: edit it when a push changes the behaviour, the scope or a number.
No keys, passwords, SNARE_TRAPS_SECRET or honey values anywhere in the pull request.
-->

## Why

<!-- Two to four plain sentences for someone who has not seen this code: the problem, who hits it, and what this pull request does about it. Link the issue: Fixes #123. -->

## What

<!-- What behaves differently for people who use Snare, one line each. A new command, flag, setting or file format as a short sample. -->

-

## How it works

<!-- One sentence with a file:line for a small fix. Otherwise two or three sentences on the flow, then the file:line of each moving part. -->

## Verified

<!-- Up to three bullets on what you saw, in plain words, with the commands you ran. "Not run: ..." for what you could not check. -->

-

## Checklist

- [ ] A test fails without this change and passes with it.
- [ ] The tests for every part I touched pass (the commands are in CONTRIBUTING.md).
- [ ] A change to how a trap answers or alerts is in both runtimes (Node and Python), with a test in each.
- [ ] Docs updated in the same pull request: README, docs/self-host.md or the command's help, if they describe the behaviour.
- [ ] No keys, `.env` files, honey values or unmeasured numbers added, and copy follows the rules in AGENTS.md.
