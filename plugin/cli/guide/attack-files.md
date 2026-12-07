# Attack files

> The files in `attacks/`: their format, front matter and tags. Running their sentences needs a model, which is coming soon.

Prism runs the sentences in these files with a model (coming soon). With no model, `prism attack` runs the [crawl](lane-crawl.md), which does not read them and lists each access file as not checked.

## Write one

One attack per file, in `attacks/<name>.md`. The name uses lower case letters, numbers and dashes.

```
# Notes start with a hash sign and are ignored.

A signed-in user cannot open another account's invoices
```

- The sentence says what must stay true. It can be 8 to 200 characters and may wrap over several lines.
- Prism works out the kind of attack from the sentence. To set it yourself, add a line `kind: access`, `kind: abuse` or `kind: works` (journeys, coming soon) under the sentence.
- A file can be at most 2,000 bytes. Prism reads at most 50 files, directly inside `attacks/` (not in subfolders).

## Front matter: attackers and tags

A file may start with a block between two `---` lines. It must be the first lines of the file.

```
---
attackers: another customer, signed-out visitor
tags: billing, invoices
---
A signed-in user cannot open another account's invoices
```

| Key | What it does |
| --- | --- |
| `attackers` | A comma list from the roster below. Narrows which identities replay an access file recorded by a model (coming soon). With no list, an access file uses `another-customer` and `signed-out-visitor`. |
| `tags` | A comma list of labels (lower case letters, numbers and dashes, up to 30 characters, at most 10). `prism attack --tags billing` runs only files with that tag. |
| `kind` | The same as the trailing `kind:` line. |
| `users` | The same as the trailing `users:` line. |

An unknown key stops the file with a plain message naming the line, and a file that lists an attacker its kind cannot use says which lane runs it (for example `credential-stuffer` on an access file: "add --lanes abuse"). The old way, a `kind: abuse` line under the sentence, still works. Attackers and tags never change a file's recording, so editing them does not make Prism record again.

`--tags` filters attack files only: the crawl and every lane you chose still run, and the run prints "Only attack files tagged billing ran (1 of 2)."

## The attackers

Prism names the identities it already plays. Attackers run one after another, not in parallel. Names are accepted with spaces or dashes.

| Attacker | Who it is | Runs in |
| --- | --- | --- |
| `another-customer` | Account B, replaying what account A can read | [access](lane-access.md) and [crawl](lane-crawl.md) |
| `signed-out-visitor` | No account at all | access and crawl |
| `credential-stuffer` | Wrong sign-ins until the app should refuse | [abuse](lane-abuse.md) |
| `account-prober` | Asks whether an address has an account | abuse |
| `flooder` | Hits the routes you list past their limit | abuse |
| `api-fuzzer` | Requests built from your OpenAPI file | api lane, coming soon |
| `prompt-injector` | Prompt injection on your own AI feature | ai_feature lane, coming soon |
| `ai-attacker` | An agent-driven attacker | pentest lane, coming soon |

## Kinds

| Kind | What it checks | Read more |
| --- | --- | --- |
| `access` | One account's data stays out of reach of another account and of a signed-out visitor | [access lane](lane-access.md) |
| `works` | Journeys, coming soon | works lane, coming soon |
| `abuse` | Not read by the local command, which lists these files as skipped. Run the abuse lane with `--lanes abuse`: it checks sign-in limits and the routes you list instead | [abuse lane](lane-abuse.md) |

## The starter files

When `attacks/` holds no attack file, `prism init` adds one starter, `private-data.md`, with a sentence that is true of any app with accounts: "A signed-in user cannot open another account's private data". It runs once you add two test accounts. It also adds `attacks/README.md` with example sentences (invoices, a signed-out visitor, a paid AI feature, and journeys, coming soon). Prism never reads that README, so no example counts as a check of your app: copy the ones that fit into files of their own. If `attacks/` already holds attack files, no starter files are added, and `prism init` never overwrites a file that is already there.

## What else `prism init` writes

- `prism.config.json`, which says where the attack files are.
- `prism.scope.toml` and `prism.policy.toml`, with every option commented. Both are optional, plain TOML, committed with your code, and hold no secret. See [the verdict](verdict.md).
- `.prism/.gitignore`, holding `*`, so recordings and settings never reach git, and `.prism/local.env` (file mode 600) with the test accounts and the model settings.

It lists every change and asks "Apply these changes?" first. Nothing is written before you answer yes, and cancelling changes nothing. `prism init --yes` skips the questions: it never asks for passwords and chooses no model unless you add `--model`.

## Test accounts

Prism needs two test accounts in your app, A and B, that hold different data. A is the account whose data should stay private; B must not see it. Use test accounts and test data only. Passwords are typed hidden in `prism init` and are never taken from the command line. `prism init --accounts` asks for them again; run it in your own terminal.
