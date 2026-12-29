#!/usr/bin/env bash
# Version: 6.0.0
# Tests for the pinned WP-CLI setup module: read-only check/drift report, checksum-pinned download,
# root-visible executable installation, idempotence, and repair of an outdated or wrong-mode binary.
set -Eeuo pipefail
cd "$(dirname "$0")/.."
. tests/lib.sh

work=$(mktemp -d); trap 'rm -rf "$work"' EXIT
me=$(id -un)
grp=$(id -gn)
stubs="$work/bin"
mkdir -p "$stubs" "$work/state"

. scripts/lib/24.04/shared/common.sh
. scripts/lib/24.04/shared/engine.sh
. scripts/lib/24.04/setup/wpcli.sh

# Static pin: the production module downloads an exact release and verifies its SHA-256 before installing.
module=$(<scripts/lib/24.04/setup/wpcli.sh)
assert_contains "$module" 'WPCLI_VERSION:=3.0.1'
assert_contains "$module" 'WPCLI_SHA256:=9fa301a5a49818abc77f5a0c70656978487cefc53150c1abc3ac2562d733a161'
assert_contains "$module" 'wp-cli-${WPCLI_VERSION}.phar'
assert_contains "$module" 'download_verified "$WPCLI_URL"'

fixture="$work/wp-cli.phar"
printf '#!/usr/bin/env php\n<?php echo "WP-CLI fixture\\n";\n' >"$fixture"
fixture_sha=$(sha256sum "$fixture" | awk '{print $1}')
log="$work/download.log"; : >"$log"
WPCLI_BIN="$work/bin/wp"
WPCLI_OWNER="$me"
WPCLI_GROUP="$grp"
WPCLI_SHA256="$fixture_sha"
WPCLI_URL="https://example.invalid/wp-cli-3.0.1.phar"
export WPCLI_BIN WPCLI_OWNER WPCLI_GROUP WPCLI_SHA256 WPCLI_URL

download_verified() { # URL DEST SHA256
  printf '%s\t%s\t%s\n' "$1" "$2" "$3" >>"$log"
  cp "$fixture" "$2"
  chmod 0644 "$2"
}

ENGINE_DRY_RUN=1
check_out=$(wpcli_check 2>&1) || fail "wpcli_check missing failed: $check_out"
assert_contains "$check_out" "Wpcli check: missing $WPCLI_BIN"
assert_eq "" "$(<"$log")" "wpcli_check downloaded WP-CLI"
[[ ! -e "$WPCLI_BIN" ]] || fail "wpcli_check created $WPCLI_BIN"

# Dry-run apply is read-only.
dry_out=$(wpcli_apply 2>&1) || fail "wpcli_apply dry run failed: $dry_out"
assert_contains "$dry_out" "Wpcli check: missing $WPCLI_BIN"
assert_eq "" "$(<"$log")" "dry-run apply downloaded WP-CLI"
[[ ! -e "$WPCLI_BIN" ]] || fail "dry-run apply installed WP-CLI"

# Apply downloads the pinned URL and installs mode 0755.
ENGINE_DRY_RUN=0
engine_init 0 "$work/backup" || fail "engine_init failed"
apply_out=$(wpcli_apply 2>&1) || fail "wpcli_apply failed: $apply_out"
[[ -f "$WPCLI_BIN" && ! -L "$WPCLI_BIN" ]] || fail "WP-CLI binary missing"
assert_file_mode "$WPCLI_BIN" 755
cmp -s "$fixture" "$WPCLI_BIN" || fail "installed WP-CLI content differs"
assert_eq 1 "$(wc -l <"$log")" "WP-CLI download count"
assert_contains "$(<"$log")" "https://example.invalid/wp-cli-3.0.1.phar"
assert_contains "$(<"$log")" "$fixture_sha"

# Check is clean after install; a second apply is a no-op.
ENGINE_DRY_RUN=1
assert_eq '' "$(wpcli_check 2>&1)" "clean wpcli_check reported drift"
ENGINE_DRY_RUN=0
engine_init 0 "$work/backup2" || fail "engine_init 2 failed"
wpcli_apply >/dev/null || fail "idempotent wpcli_apply failed"
assert_eq 1 "$(wc -l <"$log")" "idempotent wpcli_apply downloaded again"

# Mode drift and an outdated binary are reported and repaired.
chmod 644 "$WPCLI_BIN"
ENGINE_DRY_RUN=1
attr_out=$(wpcli_check 2>&1)
assert_contains "$attr_out" "Wpcli check: mode mismatch $WPCLI_BIN (expected 755, found 644)"
printf 'outdated\n' >"$WPCLI_BIN"
ENGINE_DRY_RUN=1
outdated_out=$(wpcli_check 2>&1)
assert_contains "$outdated_out" "Wpcli check: outdated $WPCLI_BIN"
ENGINE_DRY_RUN=0
engine_init 0 "$work/backup3" || fail "engine_init 3 failed"
wpcli_apply >/dev/null 2>&1 || fail "wpcli_apply repair failed"
assert_file_mode "$WPCLI_BIN" 755
cmp -s "$fixture" "$WPCLI_BIN" || fail "outdated WP-CLI not restored"
assert_eq 2 "$(wc -l <"$log")" "repair download count"

echo "PASS: wpcli"
