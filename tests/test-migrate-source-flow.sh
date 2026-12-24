#!/usr/bin/env bash
# Version: 6.0.0
# Tests for the source migration flow: resume after interruption, the start flow with its milestone order,
# failure and signal handling, and the entry point's argument rules. The transfer functions and every host
# command are stubbed; maintenance toggling runs for real on temporary paths.
set -Eeuo pipefail
cd "$(dirname "$0")/.."
. tests/lib.sh
. scripts/lib/24.04/shared/common.sh
. scripts/lib/24.04/setup/migrate-common.sh
. scripts/lib/24.04/setup/migrate-source.sh
. tests/migrate-fixture.sh

work=$(mktemp -d); trap 'rm -rf "$work"' EXIT
export MIGRATE_STATE_ROOT="$work/state" MIGRATE_LOCK_FILE="$work/migrate.lock"
mkdir -p "$work/bin" "$work/state/s1/state" "$work/state/s1/control/source" "$work/state/s1/control/target"
migrate_state_set "$work/state/s1" role source; migrate_state_set "$work/state/s1" status active
migrate_state_set "$work/state/s1" milestone ready-for-cutover
: >"$work/state/s1/control/target/ready-for-cutover"
# Stub maintenance + cleanup commands with PATH overrides.
for cmd in apache2ctl systemctl userdel pkill iptables ip6tables; do
  cat >"$work/bin/$cmd" <<SH
#!/usr/bin/env bash
printf '$cmd %s\n' "\$*" >>"\${MIGRATE_STUB_LOG:-/dev/null}"
[[ ! -e "$work/fail-$cmd" ]]
SH
  chmod +x "$work/bin/$cmd"
done
printf 'y\n' | PATH="$work/bin:$PATH" MIGRATE_STUB_LOG="$work/clean.log" \
  MAINTENANCE_CONF="$work/maint.conf" MAINTENANCE_CONF_DISABLED="$work/maint.conf.disabled" MAINTENANCE_PAGE="$work/maint.html" \
  TEMPLATE_DIR="$PWD/templates/24.04" \
  bash -c 'export LYQUIX_ENTRYPOINT=1; . scripts/lib/24.04/shared/common.sh; . scripts/lib/24.04/setup/migrate-common.sh; . scripts/lib/24.04/setup/migrate-source.sh; migrate_source_resume "$1"' _ "$work/state/s1" >"$work/out"
assert_eq "complete" "$(migrate_state_get "$work/state/s1" status)"
assert_eq "complete" "$(migrate_state_get "$work/state/s1" milestone)"
assert_eq "verified" "$(<"$work/state/s1/control/source/cutover-verified")"
assert_file_mode "$work/state/s1/control/source/cutover-verified" 600
assert_contains "$(<"$work/out")" 'site repository'
assert_contains "$(<"$work/out")" 'after cutover'

export PATH="$work/bin:$PATH" MIGRATE_STUB_LOG="$work/log" MIGRATE_TERMINAL_GRACE_SECONDS=0
migrate_fixture_checks "$work"
export MIGRATE_IPTABLES_BIN="$work/bin/iptables" MIGRATE_IP6TABLES_BIN="$work/bin/ip6tables"
export MIGRATE_USERDEL_BIN="$work/bin/userdel" MIGRATE_PKILL_BIN="$work/bin/pkill"
MAINTENANCE_CONF="$work/maint.conf" MAINTENANCE_CONF_DISABLED="$work/maint.conf.disabled"
MAINTENANCE_PAGE="$work/maint.html" TEMPLATE_DIR="$PWD/templates/24.04"

# A finished session is reported again without prompting or touching anything.
: >"$work/log"
out=$(migrate_source_resume "$work/state/s1" </dev/null 2>&1)
assert_contains "$out" 'Migration complete'
assert_eq "" "$(<"$work/log")" "completed session was touched again"

new_session() { # NAME MILESTONE
  local d="$work/state/$1" f
  rm -rf "$d"; mkdir -p "$d/state" "$d/control/source" "$d/control/target"
  migrate_state_set "$d" role source; migrate_state_set "$d" status active; migrate_state_set "$d" milestone "$2"
  for f in config.payload databases.sql source.paths allow .databases.sql.abc manifest.cred; do : >"$d/$f"; done
  printf 'conf\n' >"$MAINTENANCE_CONF"; rm -f "$MAINTENANCE_CONF_DISABLED"
  printf '%s\n' "$d"
}

# Pre-cutover: declining changes nothing and leaves the session for later.
d=$(new_session pre config-ready)
out=$(migrate_source_resume "$d" <<<n 2>&1)
assert_eq active "$(migrate_state_get "$d" status)"
[[ -f "$MAINTENANCE_CONF" && -f "$d/manifest.cred" && -f "$d/databases.sql" ]] || fail "declined resume changed state"

# Accepting restores service, removes temporary access and secret spool files, and keeps the state.
out=$(migrate_source_resume "$d" <<<y 2>&1)
assert_eq aborted "$(migrate_state_get "$d" status)"
assert_eq aborted "$(migrate_state_get "$d" milestone)"
[[ ! -e "$MAINTENANCE_CONF" && -f "$MAINTENANCE_CONF_DISABLED" ]] || fail "maintenance not disabled"
for f in config.payload databases.sql source.paths allow .databases.sql.abc manifest.cred; do
  [[ ! -e "$d/$f" ]] || fail "$f left behind"
done
assert_eq operator "$(<"$d/control/source/aborted")" "outcome not published for the target"
assert_exit_code 1 migrate_find_interrupted_session source

# A connected target gets time to read the outcome before the access is removed; nobody else is waited for.
grace() ( # FILE... -> what happens on abort, in order
  local d f
  d=$(new_session grace config-ready)
  for f in "$@"; do printf 'x' >"$d/$f"; done
  sleep() { echo "sleep $1 $(cat "$d/control/source/failed") cred=$([[ -f "$d/manifest.cred" ]] && echo yes)"; }
  MIGRATE_TERMINAL_GRACE_SECONDS=7 _migrate_source_abort "$d" failed source-failed 2>/dev/null
)
assert_contains "$(grace token observed_ip)" 'sleep 7 source-failed cred=yes'
assert_not_contains "$(grace token)" sleep
assert_not_contains "$(grace token observed_ip control/target/failed)" sleep

# Cutover phase: declining both questions keeps the source in maintenance and the session available.
for milestone in final-sync-done ready-for-cutover cutover-verified; do
  d=$(new_session cut "$milestone")
  for _ in 1 2; do migrate_source_resume "$d" <<<$'n\nn' >/dev/null 2>&1; done
  assert_eq active "$(migrate_state_get "$d" status)" "$milestone"
  assert_eq "$milestone" "$(migrate_state_get "$d" milestone)"
  [[ -f "$MAINTENANCE_CONF" && -f "$d/databases.sql" && -f "$d/manifest.cred" ]] \
    || fail "$milestone: declined cutover changed state"
  assert_eq "$d" "$(migrate_find_interrupted_session source)"

  # Accepting the abort restores this server.
  out=$(migrate_source_resume "$d" <<<$'n\ny' 2>&1)
  assert_eq aborted "$(migrate_state_get "$d" status)" "$milestone"
  assert_eq aborted "$(migrate_state_get "$d" milestone)"
  [[ ! -e "$MAINTENANCE_CONF" && -f "$MAINTENANCE_CONF_DISABLED" ]] || fail "$milestone: abort left maintenance on"
  [[ ! -e "$d/databases.sql" && ! -e "$d/config.payload" && ! -e "$d/manifest.cred" ]] \
    || fail "$milestone: abort left session files"
  assert_contains "$out" 'Migration aborted'
  assert_contains "$out" 'point it back to this server'
done

# The prompts and their defaults; ask_yes_no adds the hint itself.
asked() { # MILESTONE ANSWER...
  local d; d=$(new_session asked "$1"); shift
  (
    answers=("$@"); n=0
    ask_yes_no() { printf '%s|%s\n' "$1" "$2"; [[ "${answers[n++]}" == y ]]; }
    migrate_source_resume "$d"
  ) 2>/dev/null | grep '|'
}
cutover_prompt='Is the new server serving the normal site while this server shows maintenance? Continue cleanup?|n'
assert_eq "$cutover_prompt
Abort the migration and restore this server?|n" "$(asked ready-for-cutover n n)"
assert_eq "$cutover_prompt" "$(asked ready-for-cutover y)"
assert_eq 'Incomplete pre-cutover session found. Clean it up and restore service?|y' "$(asked config-ready n)"

# A failed maintenance disable never marks the session finished.
d=$(new_session cut ready-for-cutover)
: >"$work/fail-apache2ctl"
assert_exit_code 1 migrate_source_resume "$d" <<<y >/dev/null 2>&1
assert_eq active "$(migrate_state_get "$d" status)"
d=$(new_session cut ready-for-cutover)
assert_exit_code 1 migrate_source_resume "$d" <<<$'n\ny' >/dev/null 2>&1
assert_eq active "$(migrate_state_get "$d" status)"
[[ -f "$MAINTENANCE_CONF" ]] || fail "failed abort dropped maintenance"
d=$(new_session pre config-ready)
assert_exit_code 1 migrate_source_resume "$d" <<<y >/dev/null 2>&1
assert_eq active "$(migrate_state_get "$d" status)"
rm -f "$work/fail-apache2ctl"

# A target that failed before going live is cleaned up, not offered as a cutover.
d=$(new_session cut final-sync-done)
printf 'install' >"$d/control/target/failed"
out=$(migrate_source_resume "$d" <<<y 2>&1)
assert_eq aborted "$(migrate_state_get "$d" status)"

# A session whose migration is still running is left alone.
d=$(new_session busy config-ready)
exec 9>"$MIGRATE_LOCK_FILE"; flock -n 9
assert_exit_code 1 migrate_source_resume "$d" <<<y >/dev/null 2>&1
exec 9>&-
assert_eq active "$(migrate_state_get "$d" status)"
[[ -f "$d/manifest.cred" ]] || fail "resume cleaned a running session"
migrate_lock_release

# --- Waiting ---
d=$(new_session wait prepared)
printf 'ready' >"$d/control/target/connected"
assert_eq ready "$(migrate_state_wait "$d" target connected 0)"
assert_exit_code 1 env MIGRATE_POLL_INTERVAL=0.05 bash -c \
  'LYQUIX_ENTRYPOINT=1; . scripts/lib/24.04/setup/migrate-source.sh; migrate_state_wait "$1" target install-complete 1' _ "$d"
migrate_source_write_state "$d" config-ready ready
assert_eq ready "$(migrate_state_wait "$d" source config-ready 0)"
assert_file_mode "$d/control/source/config-ready" 600
assert_exit_code 1 migrate_source_write_state "$d" ../x ready 2>/dev/null

# --- Start flow ---
export SETUP_ENV_FILE="$work/setup.env" SETUP_ENV_OWNER MIGRATE_PUBLIC_ADDR=203.0.113.5 MIGRATE_SS_BIN=true
SETUP_ENV_OWNER="$(id -un):$(id -gn)"
export MIGRATE_WAIT_TIMEOUT=30 MIGRATE_POLL_INTERVAL=0.05
TARGET_STATES=(connected install-complete initial-copy-done ready-for-final-sync final-sync-done ready-for-cutover
  cutover-verified)

write_setup_env() { # VERSION [MYSQL_MODE]
  printf 'SETUP_VERSION=%s\nCONFIGURE_WORDPRESS=1\nMYSQL_MODE=%s\nUSE_TAILNET=0\nDEPLOY_ENABLED=0\n' \
    "$1" "${2:-local}" >"$SETUP_ENV_FILE"
  chmod 600 "$SETUP_ENV_FILE"
}
note() { printf '%s\n' "$*" >>"$work/calls"; }
migrate_preflight_update_check() {
  note preflight
  printf 'Sites check: production SSL vhost /etc/apache2/sites-enabled/custom.conf is missing IncludeOptional x\n' \
    >"$MIGRATE_UPDATE_DRYRUN_OUTPUT"
  write_setup_env 6.0.1 "${FAKE_MYSQL_MODE:-local}"
}
migrate_report_generate() { note "report $(<"$MIGRATE_UPDATE_DRYRUN_OUTPUT")"; (umask 077; printf 'REPORT\n' >"$1"); }
maintenance() { if [[ -f "$MAINTENANCE_CONF" ]]; then echo on; else echo off; fi; }
# Discovery of the fixture server; the export and every check run for real.
migrate_payload_discover_source() {
  note "payload $2 $(maintenance)"
  migrate_fixture_source "$work"
  MYSQL_MODE=${FAKE_MYSQL_MODE:-local} HOSTNAME=${FAKE_SOURCE_HOSTNAME:-web01} DEPLOY_ENABLED=${FAKE_DEPLOY:-0}
  if [[ -n "${FAKE_NO_WORDPRESS:-}" ]]; then
    CONFIGURE_WORDPRESS=0 SITE_GROUP_WORDPRESS=([example.com]=0) SITE_ENV_DBNAME=() SITE_ENV_DBUSER=() SITE_ENV_DBPASS=()
  fi
  migrate_payload_export "$1" "$2"
}
migrate_transfer_build_allowlist() { note allow; : >"$1/allow"; }
migrate_transfer_dump_local() {
  [[ "$2" == "$1/config.payload" ]] || return 1
  note "dump $(ls "$1/control/source" | tr '\n' ' ')"; : >"$1/databases.sql"
}
migrate_source_prepare_session() {
  note "session $2 $3 $(migrate_state_get "$1" status) $(migrate_state_get "$1" release_tag)"
  [[ -f "$MAINTENANCE_CONF" ]] || return 1
  migrate_state_set "$1" temp_port "$3"
  printf '198.51.100.7\n' >"$1/observed_ip"
  local name
  for name in ${FAKE_STATES-${TARGET_STATES[*]}}; do printf 'yes' >"$1/control/target/$name"; done
}
migrate_source_manifest() { printf 'TUFOSUZFU1Q=\n'; }

reset_flow() {
  # shellcheck disable=SC2115
  rm -rf "$MIGRATE_STATE_ROOT"; : >"$work/calls"; : >"$work/log"
  rm -f "$MAINTENANCE_CONF"; cp templates/24.04/apache2/maintenance.conf.tpl "$MAINTENANCE_CONF_DISABLED"
  write_setup_env 6.0.0
}
session_dir() { local all=("$MIGRATE_STATE_ROOT"/*); printf '%s\n' "${all[0]}"; }
# errexit stays on inside, as under the entry point; "|| rc=$?" would switch it off.
run_main() {
  set +e; (set -e; migrate_source_main) >"$work/out" 2>&1 <<<"$1"; rc=$?; set -e
  out=$(<"$work/out"); d=$(session_dir)
}

# Full run: start confirmed, rotation declined, target reports every milestone.
reset_flow
run_main $'y\nn'
assert_eq 0 "$rc" "$out"
assert_eq "preflight
payload 0 off
allow
report Sites check: production SSL vhost /etc/apache2/sites-enabled/custom.conf is missing IncludeOptional x
payload 0 on
allow
dump 
session 203.0.113.5 41000 active v6.0.1
dump config-ready " "$(<"$work/calls")"
assert_eq complete "$(migrate_state_get "$d" status)"
assert_eq v6.0.1 "$(migrate_state_get "$d" release_tag)"
assert_file_mode "$d" 700
assert_file_mode "$d/report.txt" 600
[[ -f "$d/control/source/final-sync-ready" ]] || fail "final-sync-ready not written"
[[ ! -e "$MAINTENANCE_CONF" ]] || fail "source left in maintenance"
[[ ! -e "$d/databases.sql" && ! -e "$d/config.payload" ]] || fail "secret spool left behind"
assert_contains "$out" 'https://raw.githubusercontent.com/Lyquix/ubuntu-lamp/v6.0.1/lamp-ubuntu.sh -o /root/lamp-ubuntu.sh'
assert_contains "$out" "bash /root/lamp-ubuntu.sh --migrate 'TUFOSUZFU1Q='"
assert_contains "$out" "$d/report.txt"
assert_contains "$out" 'not covered by maintenance'
assert_contains "$out" 'at 203.0.113.5, TCP port 41000'
assert_contains "$out" 'between 41000 and 41999'
assert_not_contains "$out" 'NOT be migrated'
assert_not_contains "$out" payload-secret
[[ ! -e "$d/preflight" ]] || fail "preflight export left behind"
# read shows prompts on terminals only.
assert_contains "$(<scripts/lib/24.04/setup/migrate-source.sh)" \
  'ask_yes_no "Rotate the encryption key, salts, DB/deploy/Basic-auth secrets?" n'
for name in "${TARGET_STATES[@]}"; do assert_contains "$out" "Target: $name"; done
! grep -rq 'TUFOSUZFU1Q' "$d" || fail "manifest persisted"
grep -qxF 'iptables -I INPUT 1 -s 198.51.100.7 -p tcp --dport 41000 -j ACCEPT' "$work/log" || fail "firewall not narrowed"

# Rotation accepted; external MySQL is announced.
reset_flow
FAKE_MYSQL_MODE=external run_main $'y\ny'
assert_eq 0 "$rc" "$out"
grep -qxF 'payload 1 on' "$work/calls" || fail "rotation choice not passed"
assert_contains "$out" 'External MySQL: database contents are not migrated and database passwords are not rotated.'

# Declined start: nothing changes and no session is left active.
reset_flow
run_main n
assert_eq 0 "$rc" "$out"
assert_exit_code 1 migrate_find_interrupted_session source
[[ ! -e "$MAINTENANCE_CONF" ]] || fail "declined start enabled maintenance"
assert_eq "preflight" "$(head -n 1 "$work/calls")"
assert_not_contains "$(<"$work/calls")" ' on'
assert_not_contains "$(<"$work/calls")" session
[[ ! -e "$d/preflight" ]] || fail "secrets kept after a declined start"

# Declined address: the same.
reset_flow
run_main $'y\nn\nn'
assert_eq 0 "$rc" "$out"
assert_contains "$out" 'nothing was changed'
assert_eq declined "$(migrate_state_get "$d" status)"
[[ ! -e "$MAINTENANCE_CONF" ]] || fail "declined address enabled maintenance"
assert_not_contains "$(<"$work/calls")" session

# Databases that no site uses are reported and must be accepted; the default answer stops.
unmigrated='These local MySQL databases will NOT be migrated: shop, shop_stg. Continue without them?'
for case in mixed no-wordpress; do
  export FAKE_DATABASES='db_production db_staging db_development shop shop_stg' FAKE_NO_WORDPRESS=''
  if [[ "$case" == no-wordpress ]]; then FAKE_DATABASES='shop shop_stg' FAKE_NO_WORDPRESS=1; fi
  for answer in '' n; do
    reset_flow
    run_main "$answer"
    assert_eq 0 "$rc" "$out"
    assert_contains "$out" $'  - shop\n  - shop_stg\n'
    assert_contains "$out" 'nothing was changed'
    assert_eq declined "$(migrate_state_get "$d" status)" "$case"
    [[ ! -e "$MAINTENANCE_CONF" ]] || fail "$case: declined databases enabled maintenance"
    assert_not_contains "$(<"$work/calls")" session
  done
  assert_contains "$(<"$d/report.txt")" $'== Databases that are not migrated ==\nshop\nshop_stg'
  assert_file_mode "$d/report.txt" 600
  reset_flow
  run_main $'y\ny\nn'
  assert_eq 0 "$rc" "$out"
  assert_eq complete "$(migrate_state_get "$d" status)" "$case"
  asked=$(
    ask_yes_no() { printf '%s|%s\n' "$1" "$2"; return 1; }
    MIGRATE_SOURCE_UNMIGRATED=(shop shop_stg) MYSQL_MODE=local
    _migrate_source_confirm || true
  )
  assert_contains "$asked" "$unmigrated|n"
done
unset FAKE_DATABASES FAKE_NO_WORDPRESS

# Anything that would fail later stops the migration before maintenance, and leaves nothing behind.
refused() { # EXPECTED_MESSAGE [VARIABLE=VALUE...]
  local message=$1
  shift
  reset_flow
  ( export "$@"; run_main $'y\ny\nn'; printf '%s' "$rc" >"$work/rc" )
  out=$(<"$work/out")
  assert_eq 1 "$(<"$work/rc")" "$message: $out"
  assert_contains "$out" "$message"
  assert_not_contains "$out" payload-secret
  [[ ! -e "$MAINTENANCE_CONF" ]] || fail "$message: maintenance enabled"
  assert_not_contains "$(<"$work/calls")" session
  assert_eq '' "$(ls "$MIGRATE_STATE_ROOT" 2>/dev/null)" "$message: session left behind"
}
refused 'single lowercase label' FAKE_SOURCE_HOSTNAME=web1.example.com
refused 'cannot list the local MySQL databases' FAKE_MYSQL_FAILS=1
refused 'not enough disk space' FAKE_DB_KB=1000000 FAKE_DF_KB=2400000
refused 'cannot measure the size' MIGRATE_DU_BIN=false
refused 'apt-get install rsync' MIGRATE_RSYNC_BIN="$work/absent"
# External MySQL needs neither the local server nor space for dumps.
reset_flow
FAKE_MYSQL_MODE=external FAKE_MYSQL_FAILS=1 FAKE_DB_KB=1000000 FAKE_DF_KB=300000 run_main $'y\nn'
assert_eq 0 "$rc" "$out"

# Deploys without the installer's key: announced, not refused.
reset_flow
FAKE_DEPLOY=1 run_main n
assert_eq 0 "$rc" "$out"
assert_contains "$out" 'php-git-deploy_key was not found'
mkdir -p "$work/src/home/.ssh"; : >"$work/src/home/.ssh/php-git-deploy_key"
reset_flow
FAKE_DEPLOY=1 run_main n
assert_not_contains "$out" 'php-git-deploy_key was not found'

# Failed preflight: nothing is created.
reset_flow
( migrate_preflight_update_check() { return 1; }; assert_exit_code 1 migrate_source_main >/dev/null 2>&1 </dev/null )
[[ ! -e "$MIGRATE_STATE_ROOT" ]] || fail "preflight failure created state"

# Another migration holding the lock: maintenance and sessions are left alone.
reset_flow
exec 9>"$MIGRATE_LOCK_FILE"; flock -n 9
printf 'conf\n' >"$MAINTENANCE_CONF"
run_main $'y\nn'
exec 9>&-
assert_eq 1 "$rc"
[[ -f "$MAINTENANCE_CONF" ]] || fail "lock conflict disabled another run's maintenance"
assert_exit_code 1 migrate_find_interrupted_session source

assert_restored() { # LABEL
  assert_eq aborted "$(migrate_state_get "$d" status)" "$1"
  [[ ! -e "$MAINTENANCE_CONF" ]] || fail "$1: source left in maintenance"
  [[ ! -e "$d/databases.sql" && ! -e "$d/observed_ip" ]] || fail "$1: temporary files left"
  assert_eq "$2" "$(tail -n +1 "$d"/control/source/{failed,aborted} 2>/dev/null | tr '\n' ' ' | sed 's/.*source\///')" \
    "$1: outcome for the target"
}

failed='failed <== source-failed'

# A step that fails restores service and tells the target.
reset_flow
( migrate_transfer_dump_local() { return 1; }; run_main $'y\nn'; assert_eq 1 "$rc"; assert_restored "dump failure" "$failed" )
# So does a step that exits outright.
reset_flow
( migrate_transfer_build_allowlist() { [[ ! -f "$MAINTENANCE_CONF" ]] || die boom; }; run_main $'y\nn'; assert_eq 1 "$rc"; assert_restored "die" "$failed" )
# When service cannot be restored the session stays active for the next run, and the restore is tried once.
reset_flow
(
  migrate_transfer_dump_local() { return 1; }
  migrate_maintenance_disable() { note disable; return 1; }
  run_main $'y\nn'; assert_eq 1 "$rc"
  assert_eq active "$(migrate_state_get "$d" status)"
  assert_eq 1 "$(grep -cx disable "$work/calls")" "restore attempts"
)
# Target failure or abort at a wait.
for state in failed aborted; do
  reset_flow
  FAKE_STATES="connected install-complete $state" run_main $'y\nn'
  assert_eq 1 "$rc" "$out"
  assert_restored "target $state" "$failed"
  assert_contains "$out" "Target reported $state"
done
# A target that never answers.
reset_flow
FAKE_STATES='' MIGRATE_WAIT_TIMEOUT=1 run_main $'y\nn'
assert_eq 1 "$rc" "$out"
assert_restored timeout "$failed"

# After the target may be live, an interruption or failure keeps the source in maintenance.
for states in "${TARGET_STATES[*]:0:5}" "${TARGET_STATES[*]:0:6}" "${TARGET_STATES[*]:0:6} failed"; do
  reset_flow
  FAKE_STATES=$states MIGRATE_WAIT_TIMEOUT=1 run_main $'y\nn'
  assert_eq 1 "$rc" "$out"
  assert_eq active "$(migrate_state_get "$d" status)" "$states"
  [[ -f "$MAINTENANCE_CONF" && -f "$d/databases.sql" ]] || fail "cutover phase was rolled back: $states"
  assert_contains "$out" 'run site-migrate.sh again'
  migrate_source_resume "$d" <<<$'n\ny' >/dev/null 2>&1
  assert_restored "abort after: $states" "aborted <== operator"
done

# A signal during a wait restores service before cutover.
reset_flow
(
  export FAKE_STATES=connected
  migrate_source_main <<<$'y\nn' >"$work/out" 2>&1
) & pid=$!
for ((i = 0; i < 200; i++)); do
  compgen -G "$MIGRATE_STATE_ROOT/*/control/source/config-ready" >/dev/null && break
  sleep 0.05
done
kill -TERM "$pid"
rc=0; wait "$pid" || rc=$?
d=$(session_dir)
assert_eq 143 "$rc" "$(<"$work/out")"
assert_restored signal "aborted <== interrupted"

# No prompt carries its own hint.
if grep -nE 'ask_yes_no ".*\[[yY]/[nN]\]' scripts/lib/24.04/setup/migrate-source.sh; then
  fail "doubled yes/no hint"
fi

# --- Entry point ---
script=$(<scripts/sbin/24.04/site-migrate.sh)
assert_not_contains "$script" '--resume'
assert_not_contains "$script" '--session'
printf 'n\n' | bash scripts/sbin/24.04/site-migrate.sh --session x >/dev/null 2>&1 && fail "entrypoint accepted session arg"
# Arguments are rejected before any library is needed.
rc=0; out=$(LIB_DIR="$work/none" bash scripts/sbin/24.04/site-migrate.sh anything 2>&1) || rc=$?
assert_eq 2 "$rc"
assert_eq 'Usage: site-migrate.sh' "$out"
[[ -x scripts/sbin/24.04/site-migrate.sh ]] || fail "entrypoint is not executable"
echo "PASS: migrate source flow"
