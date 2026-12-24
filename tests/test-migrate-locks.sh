#!/usr/bin/env bash
# Version: 6.0.0
set -Eeuo pipefail
cd "$(dirname "$0")/.."
. tests/lib.sh
. scripts/lib/24.04/shared/common.sh
. scripts/lib/24.04/setup/migrate-common.sh
work=$(mktemp -d); trap 'rm -rf "$work"' EXIT
export MIGRATE_LOCK_FILE="$work/migrate.lock" SITE_SYNC_LOCK_FILE="$work/sync.lock"
export UPDATE_SYNC_LOCK_DIR="$work/legacy-sync" UPDATE_LOCK_DIR="$work/update"
export SITE_SYNC_STATE_DIR="$work/sync-state"
unset UPDATE_LOCK_PATH || true

# migrate_lock_active is false while absent/unheld and true while held.
assert_exit_code 1 migrate_lock_active
migrate_lock_acquire
assert_exit_code 0 migrate_lock_active
migrate_lock_release
assert_exit_code 1 migrate_lock_active
# Release must not silence stderr in the current shell.
err=$({ migrate_lock_release; printf 'stderr-ok\n' >&2; } 2>&1)
assert_eq "stderr-ok" "$err" "stderr must still work after lock release"

# Migration acquire refuses while a site-sync flock is held, reports the
# conflict, and releases the migration lock (fd 8) again.
: >"$SITE_SYNC_LOCK_FILE"
bash -c 'exec 9>"$1"; flock 9; sleep 3' _ "$SITE_SYNC_LOCK_FILE" &
holder=$!
sleep 0.3
rc=0
migrate_lock_acquire 2>"$work/err" || rc=$?
assert_eq 1 "$rc" "migrate_lock_acquire must fail while site-sync lock is held"
assert_contains "$(<"$work/err")" "a site-sync operation is active" "site-sync conflict message"
if { true >&8; } 2>/dev/null; then fail "migration lock fd stayed open after site-sync conflict"; fi
if ( exec 9>"$MIGRATE_LOCK_FILE"; flock -n 9 ); then :; else fail "migration lock was not released after site-sync conflict"; fi
kill "$holder" 2>/dev/null || true; wait "$holder" 2>/dev/null || true
rm -f "$SITE_SYNC_LOCK_FILE"

# A present but unheld site-sync lock file does not block migration.
: >"$SITE_SYNC_LOCK_FILE"
migrate_lock_acquire
assert_exit_code 0 migrate_lock_active
migrate_lock_release
rm -f "$SITE_SYNC_LOCK_FILE"

# A legacy update/sync state lock (UPDATE_SYNC_LOCK_DIR/lock) blocks migration.
mkdir -p "$UPDATE_SYNC_LOCK_DIR"
: >"$UPDATE_SYNC_LOCK_DIR/lock"
rc=0
migrate_lock_acquire 2>"$work/err" || rc=$?
assert_eq 1 "$rc" "migrate_lock_acquire must fail while legacy site-sync lock exists"
assert_contains "$(<"$work/err")" "a site-sync operation is active" "legacy site-sync conflict message"
if { true >&8; } 2>/dev/null; then fail "migration lock fd stayed open after legacy site-sync conflict"; fi
if ( exec 9>"$MIGRATE_LOCK_FILE"; flock -n 9 ); then :; else fail "migration lock was not released after legacy site-sync conflict"; fi
rm -rf "$UPDATE_SYNC_LOCK_DIR"

# An unfinished site-sync session (session.env) blocks migration and tells the
# operator how to inspect/abort it.
mkdir -p "$SITE_SYNC_STATE_DIR"
printf 'PHASE=hold\n' >"$SITE_SYNC_STATE_DIR/session.env"
rc=0
migrate_lock_acquire 2>"$work/err" || rc=$?
assert_eq 1 "$rc" "migrate_lock_acquire must fail while site-sync session.env exists"
err=$(<"$work/err")
assert_contains "$err" "unfinished site-sync session" "unfinished site-sync conflict message"
assert_contains "$err" "site-sync.sh status" "unfinished site-sync status guidance"
assert_contains "$err" "site-sync.sh abort" "unfinished site-sync abort guidance"
if { true >&8; } 2>/dev/null; then fail "migration lock fd stayed open after unfinished site-sync conflict"; fi
if ( exec 9>"$MIGRATE_LOCK_FILE"; flock -n 9 ); then :; else fail "migration lock was not released after unfinished site-sync conflict"; fi
[[ ! -e "$UPDATE_LOCK_DIR/lock" ]] || fail "update lock created during unfinished site-sync conflict"
rm -rf "$SITE_SYNC_STATE_DIR"

# An update lock directory blocks migration even when it looks stale.
mkdir -p "$UPDATE_LOCK_DIR/lock"
printf '999999\n' >"$UPDATE_LOCK_DIR/lock/pid"
rc=0
migrate_lock_acquire 2>"$work/err" || rc=$?
assert_eq 1 "$rc" "migrate_lock_acquire must fail while update lock dir exists"
assert_contains "$(<"$work/err")" "a site-update operation is active" "site-update conflict message"
if { true >&8; } 2>/dev/null; then fail "migration lock fd stayed open after site-update conflict"; fi
if ( exec 9>"$MIGRATE_LOCK_FILE"; flock -n 9 ); then :; else fail "migration lock was not released after site-update conflict"; fi
rm -rf "$UPDATE_LOCK_DIR"

# UPDATE_LOCK_PATH (the exact lock path used by update-run.sh) also blocks migration.
UPDATE_LOCK_PATH="$work/custom-update/lock"
mkdir -p "$UPDATE_LOCK_PATH"
rc=0
migrate_lock_acquire 2>"$work/err" || rc=$?
assert_eq 1 "$rc" "migrate_lock_acquire must fail while UPDATE_LOCK_PATH exists"
assert_contains "$(<"$work/err")" "a site-update operation is active" "UPDATE_LOCK_PATH conflict message"
if { true >&8; } 2>/dev/null; then fail "migration lock fd stayed open after UPDATE_LOCK_PATH conflict"; fi
if ( exec 9>"$MIGRATE_LOCK_FILE"; flock -n 9 ); then :; else fail "migration lock was not released after UPDATE_LOCK_PATH conflict"; fi
unset UPDATE_LOCK_PATH
rm -rf "$work/custom-update"

# No conflict paths are created or modified by the conflict checks.
migrate_lock_acquire
assert_exit_code 0 migrate_lock_active
migrate_lock_release
[[ ! -e "$UPDATE_LOCK_DIR/lock" && ! -e "$UPDATE_SYNC_LOCK_DIR/lock" && ! -e "$SITE_SYNC_LOCK_FILE" ]] \
  || fail "migration lock checks created sync/update lock paths"

# update_acquire_lock refuses to create its lock while migration is active.
migrate_lock_acquire
rc=0
(
  export UPDATE_LOCK_DIR="$work/update-active" UPDATE_SYNC_LOCK_DIR="$work/sync-active"
  export SITE_SYNC_LOCK_FILE="$work/sync-active.lock"
  . scripts/lib/24.04/shared/common.sh
  . scripts/lib/24.04/setup/update-run.sh
  update_acquire_lock
) 2>"$work/err" || rc=$?
assert_eq 1 "$rc" "update_acquire_lock must fail while migration lock is held"
assert_contains "$(<"$work/err")" "a site migration operation is active; wait for it to finish before updating" \
  "update migration conflict message"
[[ ! -e "$work/update-active/lock" ]] || fail "update lock created while migration was active"
migrate_lock_release

# Race re-check: if migration becomes active between the early check and the
# update lock mkdir, update_acquire_lock removes its new lock and fails without
# installing an EXIT trap.
race_dir="$work/update-race"
race_path="$race_dir/lock"
mkdir -p "$race_dir"
(
  export UPDATE_LOCK_DIR="$race_dir" UPDATE_SYNC_LOCK_DIR="$work/sync-race"
  export SITE_SYNC_LOCK_FILE="$work/sync-race.lock"
  export SITE_SYNC_STATE_DIR="$work/sync-race-state"
  export UPDATE_LOCK_PATH="$race_path"
  . scripts/lib/24.04/shared/common.sh
  . scripts/lib/24.04/setup/update-run.sh
  calls=0
  migrate_lock_active() {
    calls=$((calls + 1))
    (( calls >= 2 ))
  }
  rc=0
  update_acquire_lock 2>"$work/race.err" || rc=$?
  printf 'rc=%s\ncalls=%s\npath=%s\ntrap=%s\n' \
    "$rc" "$calls" "${UPDATE_LOCK_PATH:-}" "${UPDATE_LOCK_TRAP_INSTALLED:-}" >"$work/race.out"
) || fail "race subshell failed"
assert_eq "rc=1
calls=2
path=
trap=0" "$(<"$work/race.out")" "update_acquire_lock race recheck result"
assert_contains "$(<"$work/race.err")" "a site migration operation is active; wait for it to finish before updating" \
  "update race conflict message"
[[ ! -e "$race_path" ]] || fail "race recheck left newly created update lock behind"

# Static integration checks pin the site-sync/update lock coordination.
grep -q 'migrate_lock_active' scripts/sbin/24.04/site-sync.sh || fail "site-sync missing migration lock check"
grep -q 'wait for it to finish before running site-sync.sh' scripts/sbin/24.04/site-sync.sh \
  || fail "site-sync missing migration lock conflict message"
grep -q 'migrate_lock_active' scripts/lib/24.04/setup/update-run.sh || fail "update missing migration lock check"
grep -q 'wait for it to finish before updating' scripts/lib/24.04/setup/update-run.sh \
  || fail "update missing migration lock conflict message"
echo "PASS: migrate locks"
