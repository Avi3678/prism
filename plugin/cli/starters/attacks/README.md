# Attack files

Every `.md` file in this folder is one attack, except this one: Snare does not read this file.

An attack file is one sentence saying what must stay true. Lines that start with `#` are notes.
The examples below describe apps that may not be yours, so none of them is a check of your app until you
copy it into a file of its own and make it true of your app. The full format: `snare guide attack-files`.

## One account's records (`attacks/invoices.md`)

```
# Change "invoices" to something your app keeps per account, like orders, projects or files.
A signed-in user cannot open another account's invoices
```

## Pages behind sign-in (`attacks/signed-out.md`)

```
# Name a page whose address carries a record id, like /invoices/4821 or /orders?id=4821.
# Snare replays only reads that carry a record id. A page with no id, like /settings, shows NOT CHECKED.
Someone who is not signed in cannot open a user's invoice
```

## A paid AI feature (`attacks/ai-bill.md`), only if your app has one

```
# snare attack lists this kind as skipped: the abuse lane (--lanes abuse) checks the routes under [abuse] in snare.scope.toml.
The AI assistant cannot be used to run up the AI bill
kind: abuse
```

## A journey that must keep working (`attacks/works.md`), early access

```
# Needs a model, and shows NOT CHECKED without one. Not yet run end to end against a real model.
A signed-in user can create an invoice and see it in their list
kind: works
```
