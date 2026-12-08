#!/usr/bin/env bash
# Fetch the official Next.js with-supabase example (vercel/next.js, MIT) into bench/starter and pin its commit.
# Run once, with the maintainer's permission: it downloads from GitHub and npm.
set -euo pipefail
here="$(cd "$(dirname "$0")" && pwd)"
tmp="$(mktemp -d)"
git clone --depth 1 --filter=blob:none --sparse https://github.com/vercel/next.js "$tmp/next.js"
git -C "$tmp/next.js" sparse-checkout set examples/with-supabase
rm -rf "$here/starter"
cp -R "$tmp/next.js/examples/with-supabase" "$here/starter"
git -C "$tmp/next.js" rev-parse HEAD > "$here/starter.lock"
cd "$here/starter"
grep -qxF ".next/" .gitignore 2>/dev/null || printf '\n.next/\nnode_modules/\n' >> .gitignore
npm ci 2>/dev/null || npm install
npm install openai
npx supabase init --force >/dev/null
echo "Starter pinned at $(cat "$here/starter.lock")"
