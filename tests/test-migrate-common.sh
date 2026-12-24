#!/usr/bin/env bash
# Version: 6.0.0
set -Eeuo pipefail
cd "$(dirname "$0")/.."
. tests/lib.sh
. scripts/lib/24.04/shared/common.sh
. scripts/lib/24.04/setup/migrate-common.sh

work=$(mktemp -d); trap 'rm -rf "$work"' EXIT
export MIGRATE_STATE_ROOT="$work/state" MIGRATE_LOCK_FILE="$work/migrate.lock"
export LYQUIX_ENTRYPOINT=1
install -d -m 700 "$work/state"

# Manifest round trip and strict validation.
enc=$(migrate_manifest_encode "203.0.113.5" "41022" "lyquix-mig-abc12345" "P4ss word!+=/" "SHA256:abcDEF")
MIGRATE_MANIFEST_HOST= MIGRATE_MANIFEST_PORT= MIGRATE_MANIFEST_USER= MIGRATE_MANIFEST_PASSWORD= MIGRATE_MANIFEST_HOST_KEY=
migrate_manifest_decode "$enc"
assert_eq "203.0.113.5" "$MIGRATE_MANIFEST_HOST"
assert_eq "41022" "$MIGRATE_MANIFEST_PORT"
assert_eq "lyquix-mig-abc12345" "$MIGRATE_MANIFEST_USER"
assert_eq "P4ss word!+=/" "$MIGRATE_MANIFEST_PASSWORD"
assert_eq "SHA256:abcDEF" "$MIGRATE_MANIFEST_HOST_KEY"
assert_exit_code 1 migrate_manifest_decode "$(printf 'HOST=x\nPORT=22\nUSER=u\nPASSWORD=p\n' | base64 -w0)"
assert_exit_code 1 migrate_manifest_decode "$(printf 'HOST=x\nPORT=22\nUSER=u\nPASSWORD=p\nHOST_KEY=k\nEXTRA=x\n' | base64 -w0)"
assert_exit_code 1 migrate_manifest_decode "$(printf 'HOST=x\nPORT=22\nUSER=u\nPASSWORD=\nPASSWORD=p\nHOST_KEY=SHA256:abc\n' | base64 -w0)"
nul_enc=$({ printf 'HOST=x\nPORT=22\nUSER=u\nPASSWORD=a'; printf '\0'; printf 'b\nHOST_KEY=SHA256:abc\n'; } | base64 -w0)
assert_exit_code 1 migrate_manifest_decode "$nul_enc"
assert_exit_code 1 migrate_manifest_decode "not-base64!!"

# Payload round trip with special values and duplicate rejection.
p="$work/payload"
migrate_payload_begin "$p"
migrate_payload_add "SITE_DOMAIN:a" "example.com"
migrate_payload_add "SECRET:key" $'line1\nline2\t"quoted"'
migrate_payload_add "TRAIL:key" $'v\n\n'
migrate_payload_end "$p"
assert_file_mode "$p" 600
unset MIGRATE_PAYLOAD
migrate_payload_load "$p"
assert_contains "$(declare -p MIGRATE_PAYLOAD)" "declare -A" "MIGRATE_PAYLOAD must be associative"
assert_eq "example.com" "${MIGRATE_PAYLOAD[SITE_DOMAIN:a]}"
assert_eq $'line1\nline2\t"quoted"' "${MIGRATE_PAYLOAD[SECRET:key]}"
assert_eq $'v\n\n' "${MIGRATE_PAYLOAD[TRAIL:key]}"
assert_eq 3 "${#MIGRATE_PAYLOAD[TRAIL:key]}"
printf 'DUP\tYQ==\nDUP\tYg==\n' >"$p.dup"
if migrate_payload_load "$p.dup" 2>/dev/null; then
  fail "duplicate payload key accepted"
fi
cp "$p.dup" "$p.dup2"
if migrate_payload_end "$p.dup2" 2>/dev/null; then
  fail "duplicate payload key accepted by payload_end"
fi
printf 'TRUNC\n' >"$p.trunc"
if migrate_payload_load "$p.trunc" 2>/dev/null; then
  fail "truncated payload record accepted"
fi
# Keys carry domain names, so they may be up to 512 characters.
long_key=$(printf 'k%.0s' {1..512})
migrate_payload_begin "$p.long"
migrate_payload_add "$p.long" "$long_key" "v"
assert_exit_code 1 migrate_payload_add "$p.long" "${long_key}k" "v" 2>/dev/null
migrate_payload_end "$p.long"
migrate_payload_load "$p.long"
assert_eq "v" "${MIGRATE_PAYLOAD[$long_key]}"
printf '%sk\tdg==\n' "$long_key" >"$p.toolong"
assert_exit_code 1 migrate_payload_load "$p.toolong"

p3="$work/payload3"
migrate_payload_begin "$p3"
migrate_payload_add "$p3" "ALT:key" "alt"
migrate_payload_end "$p3"
migrate_payload_load "$p3"
assert_eq "alt" "${MIGRATE_PAYLOAD[ALT:key]}"
printf 'P\tYQBi\n' >"$p.nul"
nul_err="$work/payload-nul.err"
if migrate_payload_load "$p.nul" 2>"$nul_err"; then
  fail "payload value with NUL accepted"
fi
assert_eq "" "$(<"$nul_err")" "NUL payload rejection must not emit warnings"
assert_eq "alt" "${MIGRATE_PAYLOAD[ALT:key]}" "failed payload load must preserve prior map"
assert_eq 1 "${#MIGRATE_PAYLOAD[@]}" "failed payload load must not alter prior map size"

# Session persistence and interrupted-session discovery/prompt.
sdir=$(migrate_session_dir "20261222T120000Z")
migrate_state_init "$sdir" source "6.0.0"
migrate_state_set "$sdir" release_tag "v6.0.0"
migrate_state_mark "$sdir" ready-for-cutover
assert_file_mode "$sdir" 700
assert_file_mode "$sdir/state/role" 600
assert_eq "source" "$(migrate_state_get "$sdir" role)"
assert_eq "ready-for-cutover" "$(migrate_state_get "$sdir" milestone)"
assert_eq "$sdir" "$(migrate_find_interrupted_session source)"
assert_exit_code 1 migrate_find_interrupted_session target
migrate_prompt_resume source <<< 'y' >/dev/null
assert_eq "$sdir" "$MIGRATE_RESUME_DIR"
rc=0
out=$(printf 'n\n' | migrate_prompt_resume source) || rc=$?
assert_eq 1 "$rc" "declined resume prompt exit code"
assert_contains "$out" "Interrupted source migration session found"
assert_exit_code 2 migrate_prompt_resume target
# Several sessions are an error of their own, not a declined prompt.
migrate_state_init "$work/state/second" source 6.0.0
rc=0; out=$(migrate_prompt_resume source </dev/null 2>&1) || rc=$?
assert_eq 3 "$rc" "several sessions"
assert_contains "$out" "multiple interrupted source migration sessions found"
rm -r "$work/state/second"

# Lock is exclusive; second holder fails.
migrate_lock_acquire
if ( exec 8>"$MIGRATE_LOCK_FILE"; flock -n 8 ); then fail "migration lock allowed a second holder"; fi
rc=0
err=$(migrate_lock_acquire 2>&1) || rc=$?
assert_eq 1 "$rc" "failed lock acquire exit code"
assert_contains "$err" "another migration operation is active" "failed lock acquire message"
migrate_lock_release
err=$({ migrate_lock_release; printf 'stderr-ok\n' >&2; } 2>&1)
assert_eq "stderr-ok" "$err" "stderr must still work after lock release"
( exec 8>"$MIGRATE_LOCK_FILE"; flock -n 8 ) || fail "lock release failed"

# Maintenance toggles config name and reloads Apache.
mconf="$work/maintenance.conf"; mdisabled="$work/maintenance.conf.disabled"; mpage="$work/maintenance.html"
printf 'conf\n' >"$mdisabled"
stub="$work/bin"; mkdir -p "$stub"
cat >"$stub/apache2ctl" <<'EOF'
#!/usr/bin/env bash
exit 0
EOF
cat >"$stub/systemctl" <<'EOF'
#!/usr/bin/env bash
exit 0
EOF
chmod +x "$stub/apache2ctl" "$stub/systemctl"
export PATH="$stub:$PATH" MAINTENANCE_CONF="$mconf" MAINTENANCE_CONF_DISABLED="$mdisabled" \
  MAINTENANCE_PAGE="$mpage" TEMPLATE_DIR="$PWD/templates/24.04"
bash -c '. scripts/lib/24.04/shared/common.sh; . scripts/lib/24.04/setup/migrate-common.sh; migrate_maintenance_enable; [[ -f "$MAINTENANCE_CONF" && -f "$MAINTENANCE_PAGE" ]] || exit 1; migrate_maintenance_disable'
[[ -f "$mdisabled" && ! -e "$mconf" ]] || fail "maintenance toggle did not restore disabled name"
assert_file_mode "$mpage" 644
echo "PASS: migrate common"
