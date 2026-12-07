---
name: prism-attack-files
description: Use when writing or updating Prism attack files for a web app. Read the app's routes and data model, find what each account keeps to itself, and write one plain-English sentence per file in attacks/.
---

# Write Prism attack files for this app

An attack file says, in one sentence, what must stay true when someone other than the owner tries. Prism reads `attacks/*.md`. The full format is in `prism guide attack-files`.

## 1. Find the routes

List each route with its method, in this order:

- File-based routers: `app/**/page.*` and `app/**/route.*` or `pages/**` (Next.js), `src/routes/**/+page*` and `+server.*` (SvelteKit), `pages/**.vue` and `server/api/**` (Nuxt), `src/pages/**` (Astro).
- Router calls in the server code, like `app.get(`, `router.get(`, `@app.get(` or `@router.get(`.
- An OpenAPI file (`openapi.yaml`, `openapi.json` or `swagger.json`), if there is one.

## 2. Find what each account keeps to itself

For each route that reads a record by id (`/invoices/[id]`, `/api/orders/:id`, `?id=`), find the table or model behind it and the column that ties a record to its owner, like `user_id`, `owner_id`, `account_id`, `org_id`, `team_id` or `workspace_id`. Those records are what account B must not read. Also note pages only an admin or a member should open.

## 3. Write one file for each thing that must stay private

- One sentence per file, 8 to 200 characters, saying what must stay true in the app's own words, like `A signed-in user cannot open another account's invoices`.
- Name the file with lower case letters, numbers and dashes, like `attacks/invoices.md`. At most 50 files, each at most 2,000 bytes, directly inside `attacks/`.
- Lines that start with `#` are notes and Prism ignores them. Put the route you found in a note, like `# GET /api/invoices/[id] reads invoices.user_id`.
- For a signed-in journey that must keep working, add a line `kind: works` under the sentence (early access).
- `prism init` adds one starter file that is true of any app with accounts, and `attacks/README.md` with examples. The examples are not checks: copy only what this app really has. Never delete a file the person wrote without asking.

## 4. Help the crawl reach pages no link reaches

With no model, Prism crawls by following links. A page behind a button or a menu can go in `paths` in `prism.scope.toml` as a concrete path with a test record id, like `paths = ["/invoices/4821"]`. Ask the person before you change that file, and use test data only: it is committed.

## 5. Check

Run `prism attack --url http://localhost:3000 --dry-run`. Fix every FILE ERROR it lists, then show the person the files you wrote. To run them and read the verdict, use the `prism` skill or `prism guide quick-start`.
