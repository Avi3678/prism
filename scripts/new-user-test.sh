#!/usr/bin/env bash
# new-user-test.sh: install Prism from ONE tarball on a clean machine profile and get a first useful result, timing every step.
#
# "Clean profile" means a fresh HOME, npm prefix, npm cache and uv cache in a temporary folder, and a PATH holding only Node,
# the system tools and uv (no gitleaks, osv-scanner or Homebrew), so nothing from your own ~/.claude, ~/.npm, ~/.cache or
# global installs leaks in. It never writes to your real HOME. The first run downloads what a new person's first run does
# (Python packages, the headless Chromium shell, pinned gitleaks and osv-scanner): expect a few hundred MB and some minutes.
#
# Use:   scripts/new-user-test.sh [path/to/prism-security-X.Y.Z.tgz] [--keep]
#        With no tarball it builds one exactly as .github/workflows/release.yml does. --keep leaves the temporary folder.
# Needs: Node 22.22.3+ or 24.8+ first on PATH (set NODE_BIN_DIR to its folder, default /usr/local/bin), uv, and a Python 3 for
#        the bench dev app launcher; run from a copy of the repository (the bench dev app "notes" is the app under test).
# Exit:  0 when every step behaved as expected, 1 when one did not.
set -uo pipefail

REPO="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
TARBALL=""; KEEP=0
for a in "$@"; do case "$a" in --keep) KEEP=1 ;; *) TARBALL="$a" ;; esac; done

NODE_BIN_DIR="${NODE_BIN_DIR:-/usr/local/bin}"
export PATH="$NODE_BIN_DIR:$PATH"
UV_BIN="$(PATH="$NODE_BIN_DIR:$PATH" command -v uv || true)"
[ -n "$UV_BIN" ] || { echo "uv is needed (https://docs.astral.sh/uv/)"; exit 1; }

W="$(mktemp -d "${TMPDIR:-/tmp}/prism-new-user.XXXXXX")"
mkdir -p "$W/home" "$W/prefix" "$W/tools" "$W/app" "$W/dist"
ln -s "$UV_BIN" "$W/tools/uv"
APP_PID=""
cleanup() { [ -n "$APP_PID" ] && kill "$APP_PID" 2>/dev/null; [ "$KEEP" = 1 ] && echo "kept: $W" || rm -rf "$W"; }
trap cleanup EXIT

# Build the tarball with the repository's own PATH first (release.yml does the same on a runner with Node 24).
if [ -z "$TARBALL" ]; then
  PATH="$NODE_BIN_DIR:/usr/bin:/bin" node "$REPO/plugin/cli/pack.mjs" "$W/pkg" >/dev/null || { echo "pack failed"; exit 1; }
  PATH="$NODE_BIN_DIR:/usr/bin:/bin" npm pack "$W/pkg" --pack-destination "$W/dist" --ignore-scripts >/dev/null || { echo "npm pack failed"; exit 1; }
  TARBALL="$(ls "$W"/dist/*.tgz)"
fi
TARBALL="$(cd "$(dirname "$TARBALL")" && pwd)/$(basename "$TARBALL")"
echo "tarball: $TARBALL ($(wc -c < "$TARBALL" | tr -d ' ') bytes)"
echo "sha256:  $(shasum -a 256 "$TARBALL" | cut -d' ' -f1)"

# The clean profile. Nothing else from the caller's environment is passed on.
CLEAN=(env -i HOME="$W/home" TMPDIR="$W/home/tmp" LANG=en_US.UTF-8
  PATH="$W/prefix/bin:$NODE_BIN_DIR:$W/tools:/usr/bin:/bin:/usr/sbin:/sbin"
  NPM_CONFIG_PREFIX="$W/prefix" NPM_CONFIG_USERCONFIG="$W/home/.npmrc" NPM_CONFIG_GLOBALCONFIG="$W/home/.npmrc-global"
  NPM_CONFIG_CACHE="$W/home/.npm" NPM_CONFIG_UPDATE_NOTIFIER=false)
mkdir -p "$W/home/tmp"

EXPECT_VERSION="$(node -e "console.log(JSON.parse(require('fs').readFileSync(process.argv[1],'utf8')).version)" "$REPO/plugin/cli/package.json")"
FAILS=0; TOTAL=0; SUMMARY=""
# step <name> <expected exit codes, space separated> <command...>: runs in the clean profile, prints its output, records seconds.
step() {
  local name="$1" ok="$2"; shift 2
  echo; echo "=== $name"
  local t0=$SECONDS
  "$@" 2>&1 | tee "$W/last.out" | sed 's/^/    /'
  local code=${PIPESTATUS[0]} secs=$((SECONDS - t0))
  TOTAL=$((TOTAL + secs))
  local verdict=FAIL; for c in $ok; do [ "$code" = "$c" ] && verdict=ok; done
  [ "$verdict" = ok ] || FAILS=$((FAILS + 1))
  SUMMARY="$SUMMARY$(printf '%-34s exit %-3s %5ss  %s' "$name" "$code" "$secs" "$verdict")"$'\n'
}

step "npm install --global (tarball)" 0 "${CLEAN[@]}" npm install --global "$TARBALL"
step "prism doctor (before first run)" "0 2" "${CLEAN[@]}" prism doctor
# prism setup registers Prism with a coding agent it finds in HOME. The temp HOME has none, so give it an empty Claude Code folder.
mkdir -p "$W/home/.claude"
step "prism setup --dry-run" 0 "${CLEAN[@]}" prism setup --dry-run
step "prism setup --yes --client claude-code" 0 "${CLEAN[@]}" prism setup --yes --client claude-code
step "prism try --yes" 0 "${CLEAN[@]}" prism try --yes
grep -q "All three runs behaved as expected" "$W/last.out" || { echo "    expected try to say all three runs behaved as expected"; FAILS=$((FAILS + 1)); }
step "prism doctor (after try)" 0 "${CLEAN[@]}" prism doctor

# The app under test: the bench dev app "notes", flawed variant, served from a temporary copy of its source.
AJSON="$W/app.json"
PATH="$NODE_BIN_DIR:/usr/bin:/bin" node "$REPO/bench/tools/serve.mjs" --app notes --variant flawed --out "$W/app" > "$AJSON" 2>"$W/app.err" &
APP_PID=$!
for _ in $(seq 1 50); do [ -s "$AJSON" ] && break; sleep 0.2; done
[ -s "$AJSON" ] || { echo "the test app did not start"; cat "$W/app.err"; exit 1; }
URL="$(node -p "JSON.parse(require('fs').readFileSync('$AJSON','utf8')).address")"
SRC="$W/app/source"
echo; echo "test app (notes, flawed) at $URL, source in $SRC"

# prism init writes the starter attack files, the policy and scope (docs/self-host.md "Run it"). --no-run skips its first attack.
step "prism init --yes (starter files)" 0 "${CLEAN[@]}" prism init --dir "$SRC" --url "$URL" --yes --model none --tools gitleaks,osv-scanner --no-run

# Test accounts, the way docs/self-host.md "Settings" says: names in .prism/local.env (mode 600). These are the notes app's own
# seeded test accounts (bench/dev/notes/flawed/server.mjs), never real credentials.
mkdir -p "$SRC/.prism"
( umask 077
  printf '%s\n' "PRISM_A_USERNAME=alice@example.test" "PRISM_A_PASSWORD=alice-pw-1" \
    "PRISM_B_USERNAME=bob@example.test" "PRISM_B_PASSWORD=bob-pw-2" \
    "PRISM_ADMIN_USERNAME=admin@example.test" "PRISM_ADMIN_PASSWORD=admin-pw-3" >> "$SRC/.prism/local.env"
  # The notes app signs in through a JSON route (POST /api/login), not a form: the docs say how Prism is told
  # (docs/self-host.md, "Apps that sign in through an API or keep a token").
  printf '%s\n' "PRISM_SIGN_IN_API=/api/login" "PRISM_SIGN_IN_BODY='{\"email\":\"{username}\",\"password\":\"{password}\"}'" >> "$SRC/.prism/local.env" )

step "prism attack --dry-run (first look)" 0 "${CLEAN[@]}" prism attack --dir "$SRC" --url "$URL" --dry-run
# A first useful result with no model and no browser sign-in: the signed-out surface lane plus gitleaks and osv-scanner (the notes
# app signs in with a script on its page, which the crawl's plain-form sign-in cannot use, so the crawl is not part of this check).
# Exit 3 (INCOMPLETE: no access check ran) or 1 (HOLD) are both a real result; what must hold is that Prism proved something.
step "prism attack (first real result)" "1 3" "${CLEAN[@]}" prism attack --dir "$SRC" --url "$URL" --lanes surface,secrets,deps
grep -q "proven (Prism ran it" "$W/last.out" && ! grep -q " 0 proven (Prism" "$W/last.out" || { echo "    expected at least one proven finding"; FAILS=$((FAILS + 1)); }
grep -q "^PRISM $EXPECT_VERSION " "$W/last.out" || { echo "    expected the banner PRISM $EXPECT_VERSION"; FAILS=$((FAILS + 1)); }
# The cross-account result: every route as signed out, A, B and admin, signing in through the JSON login route with no saved session.
# Exit 1 means a lower role succeeded where it should not (a real result); what must hold is one proven finding from the matrix.
step "prism matrix (API sign-in, cross-account)" 1 "${CLEAN[@]}" bash -c "cd '$SRC' && prism matrix --url '$URL' --json"
grep -q '"lane": "matrix"' "$W/last.out" || { echo "    expected a proven matrix finding (another account reading a note)"; FAILS=$((FAILS + 1)); }
grep -q "alice-pw-1\|bob-pw-2\|admin-pw-3" "$W/last.out" && { echo "    a test password appeared in the output"; FAILS=$((FAILS + 1)); }
step "prism doctor (with accounts, in the app)" 0 "${CLEAN[@]}" bash -c "cd '$SRC' && prism doctor"

echo; echo "=== Summary (wall-clock seconds, clean profile in $W/home)"
printf '%s' "$SUMMARY"
printf '%-34s %s  %5ss\n' "TOTAL" "          " "$TOTAL"
[ "$FAILS" = 0 ] && echo "new-user test: PASS" || echo "new-user test: $FAILS step(s) did not behave as expected"
[ "$FAILS" = 0 ]
