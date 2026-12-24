#!/usr/bin/env bash
# Version: 6.0.0
# Tests for the target side of a site migration before provisioning (host-key verification, fresh-host and release
# gates, password askpass, remote command, preflight and resume) and for the launcher's --migrate and
# interrupted-session handling. Everything runs unprivileged against stubs in a temp directory.
set -Eeuo pipefail
cd "$(dirname "$0")/.."
repo=$PWD
. tests/lib.sh
. scripts/lib/24.04/shared/common.sh
. scripts/lib/24.04/setup/migrate-common.sh
. scripts/lib/24.04/setup/migrate-target.sh
. tests/migrate-fixture.sh

work=$(mktemp -d); trap 'rm -rf "$work"' EXIT
# Static launcher guarantees: no resume flags/session-id CLI, accepts --migrate only.
launcher=$(<lamp-ubuntu.sh)
assert_contains "$launcher" '--migrate'
assert_not_contains "$launcher" '--resume'
assert_not_contains "$launcher" '--session'
assert_contains "$launcher" 'Continue this session?'
assert_contains "$launcher" '/var/lib/lyquix/site-migrate'

# Host-key verification accepts matching fingerprint and rejects mismatch.
kat="$work/kat"; printf '[203.0.113.5]:41022 ssh-ed25519 AAAATEST\n' >"$kat"
printf '256 SHA256:abcDEF test (ED25519)\n' >"$work/fp1"
printf '256 SHA256:zzzZZZ test (ED25519)\n' >"$work/fp2"
cat >"$work/fpstub" <<'SH'
#!/usr/bin/env bash
cat "$FP_FILE"
SH
chmod +x "$work/fpstub"
FP_FILE="$work/fp1" MIGRATE_SSH_KEYGEN_BIN="$work/fpstub" \
  migrate_target_known_hosts_from_scan 203.0.113.5 41022 SHA256:abcDEF "$kat" "$work/known"
assert_contains "$(<"$work/known")" '[203.0.113.5]:41022 ssh-ed25519 AAAATEST'
assert_file_mode "$work/known" 600
known_hosts_in_child() { # FP_FILE SCAN OUT [HOST]
  env LYQUIX_ENTRYPOINT=1 FP_FILE="$1" MIGRATE_SSH_KEYGEN_BIN="$work/fpstub" \
    bash -c '. scripts/lib/24.04/shared/common.sh; . scripts/lib/24.04/setup/migrate-target.sh; migrate_target_known_hosts_from_scan "$3" 41022 SHA256:abcDEF "$1" "$2"' _ "$2" "$3" "${4:-203.0.113.5}" 2>/dev/null
}
assert_exit_code 0 known_hosts_in_child "$work/fp1" "$kat" "$work/good"
assert_exit_code 1 known_hosts_in_child "$work/fp2" "$kat" "$work/bad"
assert_exit_code 1 known_hosts_in_child "$work/fp1" "$kat" "$work/bad" 203.0.113.6
: >"$work/empty"
assert_exit_code 1 known_hosts_in_child "$work/fp1" "$work/empty" "$work/bad"
printf 'garbage\n' >"$work/malformed"
assert_exit_code 1 known_hosts_in_child "$work/fp1" "$work/malformed" "$work/bad"
ln -s "$kat" "$work/scanlink"
assert_exit_code 1 known_hosts_in_child "$work/fp1" "$work/scanlink" "$work/bad"
ln -s "$work/elsewhere" "$work/outlink"
assert_exit_code 1 known_hosts_in_child "$work/fp1" "$kat" "$work/outlink"
[[ ! -e "$work/bad" && ! -e "$work/elsewhere" ]] || fail "known_hosts written for a rejected scan"
printf '# 2001:db8::1:41022 SSH-2.0-OpenSSH\n[2001:db8::1]:41022 ssh-ed25519 AAAATEST\n' >"$work/kat6"
assert_exit_code 0 known_hosts_in_child "$work/fp1" "$work/kat6" "$work/known6" 2001:db8::1
assert_eq '[2001:db8::1]:41022 ssh-ed25519 AAAATEST' "$(<"$work/known6")"

# Fresh-host refusal when setup.env exists.
SITE_ROOT="$work/www"; mkdir -p "$SITE_ROOT" "$work/etc"
printf 'SETUP_VERSION=6.0.0\n' >"$work/etc/setup.env"
MIGRATE_TARGET_SETUP_ENV="$work/etc/setup.env" SITE_ROOT="$SITE_ROOT" \
  assert_exit_code 1 migrate_target_require_fresh_host 2>/dev/null
fresh() { MIGRATE_TARGET_SETUP_ENV="$work/etc/absent" SITE_ROOT=$1 migrate_target_require_fresh_host 2>/dev/null; }
assert_exit_code 0 fresh "$SITE_ROOT"
assert_exit_code 0 fresh "$work/no-such-root"
mkdir -p "$work/used/example.com/public_html"
assert_exit_code 1 fresh "$work/used"

# Ubuntu release gate.
printf 'ID=ubuntu\nVERSION_ID="24.04"\n' >"$work/os2404"
printf 'ID=ubuntu\nVERSION_ID="26.04"\n' >"$work/os2604"
printf 'ID=debian\nVERSION_ID="26.04"\n' >"$work/osdebian"
OS_RELEASE="$work/os2404" migrate_target_target_os_ok 26.04 >/dev/null 2>&1 && fail "allowed older target"
OS_RELEASE="$work/os2604" migrate_target_target_os_ok 24.04
OS_RELEASE="$work/os2404" migrate_target_target_os_ok 24.04
OS_RELEASE="$work/osdebian" migrate_target_target_os_ok 24.04 2>/dev/null && fail "allowed a non-Ubuntu target"
OS_RELEASE="$work/os2604" migrate_target_target_os_ok '' 2>/dev/null && fail "allowed a missing source release"

# Askpass: the password is only in a 0600 file; the 0700 script prints it whatever prompt it is given.
password='s3cret $p`w'
mkdir -m 700 "$work/ask"
(
  migrate_target_write_askpass "$work/ask" "$password"
  assert_eq "$work/ask/manifest.password" "$MIGRATE_ASKPASS_FILE"
  assert_eq "$password" "$("$work/ask/askpass.sh" "user@host's password:")"
  assert_eq 1 "$("$work/ask/askpass.sh" | wc -l)"
)
assert_file_mode "$work/ask/manifest.password" 600
assert_file_mode "$work/ask/askpass.sh" 700
assert_not_contains "$(<"$work/ask/askpass.sh")" 's3cret'

# Remote command: password authentication with a pinned host key; the token travels in the environment only.
mkdir -p "$work/bin"
cat >"$work/bin/ssh" <<'SH'
#!/usr/bin/env bash
printf '%s\n' "$@" >"$STUB_DIR/ssh.argv"
printf '%s\n' "$@" >>"$STUB_DIR/ssh.argv.all"
env >"$STUB_DIR/ssh.env"
cmd=${!#}
printf '%s\n' "$cmd" >>"$STUB_DIR/ssh.commands"
case "$cmd" in
  'site-migrate-gateway hello') printf 'feedfacetoken\n' ;;
  'site-migrate-gateway state-set failed '* | 'site-migrate-gateway state-set aborted '*)
    [[ ! -f "$STUB_DIR/report-fails" ]] || exit 255 ;;
  'site-migrate-gateway state-set '*) ;;
  'site-migrate-gateway state-get '*) [[ ! -f "$STUB_DIR/link-down" ]] || { echo 'ssh: connect to host 203.0.113.5 port 41022: Connection refused' >&2; exit 255; }
    state=${cmd##* }
    if [[ "$state" == config-ready ]]; then [[ ! -f "$STUB_DIR/not-ready" ]] || exit 1; printf 'ready'
    else cat "$STUB_DIR/source-$state" 2>/dev/null; fi ;;
  'site-migrate-gateway payload-get config.payload') cat "$STUB_DIR/payload" ;;
  *) exit 1 ;;
esac
SH
cat >"$work/bin/ssh-keyscan" <<'SH'
#!/usr/bin/env bash
printf '%s\n' "$*" >"$STUB_DIR/keyscan.argv"
printf '[203.0.113.5]:41022 ssh-ed25519 AAAATEST\n'
SH
chmod +x "$work/bin/ssh" "$work/bin/ssh-keyscan"
export STUB_DIR="$work/stub"; mkdir -p "$STUB_DIR"
export MIGRATE_SSH_BIN="$work/bin/ssh"

mkdir -p "$work/remote"
migrate_state_init "$work/remote/s" target 6.0.0
migrate_state_set "$work/remote/s" remote_host 203.0.113.5
migrate_state_set "$work/remote/s" remote_port 41022
migrate_state_set "$work/remote/s" remote_user lyquix-mig-0011aabb
: >"$work/remote/s/known_hosts"
migrate_target_write_askpass "$work/remote/s" "$password"
MIGRATE_GATEWAY_TOKEN=stale migrate_target_remote "$work/remote/s" 'site-migrate-gateway hello' >/dev/null
assert_not_contains "$(<"$STUB_DIR/ssh.env")" 'MIGRATE_GATEWAY_TOKEN='
migrate_state_set "$work/remote/s" token feedfacetoken
migrate_target_remote "$work/remote/s" 'site-migrate-gateway state-get config-ready' >/dev/null
argv=$(<"$STUB_DIR/ssh.argv"); envout=$(<"$STUB_DIR/ssh.env")
assert_contains "$envout" 'MIGRATE_GATEWAY_TOKEN=feedfacetoken'
assert_contains "$envout" "SSH_ASKPASS=$work/remote/s/askpass.sh"
assert_contains "$envout" 'SSH_ASKPASS_REQUIRE=force'
assert_contains "$envout" "MIGRATE_ASKPASS_FILE=$work/remote/s/manifest.password"
for option in SendEnv=MIGRATE_GATEWAY_TOKEN StrictHostKeyChecking=yes "UserKnownHostsFile=$work/remote/s/known_hosts" \
  PreferredAuthentications=password PubkeyAuthentication=no NumberOfPasswordPrompts=1 ConnectTimeout=10 \
  lyquix-mig-0011aabb@203.0.113.5; do
  assert_contains "$argv" "$option"
done
assert_eq $'-p\n41022' "$(head -n 2 "$STUB_DIR/ssh.argv")"
assert_not_contains "$argv" 'feedfacetoken'
assert_not_contains "$argv" 's3cret'
assert_not_contains "$argv" 'SetEnv='
grep -qx -- '-i' "$STUB_DIR/ssh.argv" && fail "identity file passed to ssh"
[[ -z "${MIGRATE_GATEWAY_TOKEN:-}" ]] || fail "token leaked into the caller environment"
rm "$work/remote/s/known_hosts"
assert_exit_code 1 migrate_target_remote "$work/remote/s" 'site-migrate-gateway hello' 2>/dev/null

# --- Preflight ----------------------------------------------------------------------------------------------------
manifest=$(migrate_manifest_encode 203.0.113.5 41022 lyquix-mig-0011aabb "$password" SHA256:abcDEF)
# What a source server exports, with the paths of a real one.
payload() ( # SETUP_VERSION SOURCE_UBUNTU [VARIABLE=VALUE...]
  migrate_fixture_source "$work"
  SETUP_VERSION=$1 UBUNTU_RELEASE=$2
  SOURCE_SIZES=$'1000000|/srv/www\n500000|/var/backups/lyquix' DB_SIZE_KB=100000
  shift 2
  for assignment in "$@"; do printf -v "${assignment%%=*}" '%s' "${assignment#*=}"; done
  _migrate_payload_source_paths() { printf '/srv/www\n/var/backups/lyquix\n'; }
  rm -rf "$STUB_DIR/export"
  migrate_payload_export "$STUB_DIR/export" 0
  mv -f "$STUB_DIR/export/config.payload" "$STUB_DIR/payload"
)
migrate_fixture_checks "$work"
preflight() ( # NAME ANSWER -> runs the preflight in its own state and setup parents; output in $case_dir/out
  case_dir="$work/pf/$1"
  mkdir -p "$case_dir/setup"
  migrate_require_root() { :; }
  export MIGRATE_STATE_ROOT="$case_dir/state" SETUP_PARENT_DIR="$case_dir/setup" FP_FILE="$work/fp1" \
    MIGRATE_SSH_KEYGEN_BIN="$work/fpstub" MIGRATE_SSH_KEYSCAN_BIN="$work/bin/ssh-keyscan" \
    MIGRATE_TARGET_SETUP_ENV="$work/etc/absent" SITE_ROOT="$work/www" OS_RELEASE="$work/os2404" \
    MIGRATE_WAIT_TIMEOUT="${WAIT_TIMEOUT:-1}" MIGRATE_POLL_INTERVAL=0.1 MIGRATE_LOCK_FILE="$work/lock"
  : >"$STUB_DIR/ssh.commands"
  LYQUIX_SETUP_VERSION=6.0.0
  rc=0
  migrate_target_preflight "${3:-$manifest}" <<<"$2" >"$case_dir/out" 2>&1 || rc=$?
  printf '%s\n' "$rc" >"$case_dir/rc"
  if [[ -n "$MIGRATE_TARGET_DIR" ]]; then
    printf '%s\n' "$MIGRATE_TARGET_DIR" >"$case_dir/target_dir"
    printf '%s\n' "${MIGRATE_PAYLOAD[HOSTNAME]}" >"$case_dir/loaded"
  fi
)
assert_clean() { # NAME RC
  local dir="$work/pf/$1"
  assert_eq "$2" "$(<"$dir/rc")" "preflight $1: $(<"$dir/out")"
  [[ -z "$(find "$dir/setup" "$dir/state" -mindepth 1 2>/dev/null)" ]] || fail "preflight $1 left files behind"
  [[ ! -e "$dir/target_dir" ]] || fail "preflight $1 reported a session"
  assert_not_contains "$(<"$dir/out")" 's3cret'
  assert_not_contains "$(<"$dir/out")" 'payload-secret'
  assert_not_contains "$(<"$dir/out")" 'feedfacetoken'
}
# The terminal states sent to the source, without the command prefix.
reported() { sed -nE 's/^site-migrate-gateway state-set ((failed|aborted) .*)$/\1/p' "$STUB_DIR/ssh.commands"; }

payload 6.0.0 24.04
: >"$STUB_DIR/ssh.commands"; : >"$STUB_DIR/ssh.argv.all"
preflight ok y
dir="$work/pf/ok"
assert_eq 0 "$(<"$dir/rc")" "preflight: $(<"$dir/out")"
session=$(<"$dir/target_dir")
assert_eq web01 "$(<"$dir/loaded")"
assert_eq target "$(migrate_state_get "$session" role)"
assert_eq active "$(migrate_state_get "$session" status)"
assert_eq prepared "$(migrate_state_get "$session" milestone)"
assert_eq 6.0.0 "$(migrate_state_get "$session" release_tag)"
assert_eq 203.0.113.5 "$(migrate_state_get "$session" remote_host)"
assert_eq 41022 "$(migrate_state_get "$session" remote_port)"
assert_eq lyquix-mig-0011aabb "$(migrate_state_get "$session" remote_user)"
assert_eq SHA256:abcDEF "$(migrate_state_get "$session" remote_host_key)"
assert_eq feedfacetoken "$(migrate_state_get "$session" token)"
setup_dir=$(migrate_state_get "$session" setup_dir)
assert_file_mode "$session" 700
assert_file_mode "$setup_dir" 700
assert_file_mode "$setup_dir/lamp-ubuntu.log" 600
assert_file_mode "$session/config.payload" 600
assert_file_mode "$session/known_hosts" 600
assert_file_mode "$session/state/token" 600
assert_eq '-T 10 -p 41022 203.0.113.5' "$(<"$STUB_DIR/keyscan.argv")"
commands=$(<"$STUB_DIR/ssh.commands")
assert_eq 'site-migrate-gateway hello' "$(head -n 1 "$STUB_DIR/ssh.commands")"
grep -qE '^site-migrate-gateway state-set connected [A-Za-z0-9._-]+:ubuntu:24\.04$' <<<"$commands" \
  || fail "connected fact missing: $commands"
assert_eq 'site-migrate-gateway payload-get config.payload' "$(tail -n 1 "$STUB_DIR/ssh.commands")"
assert_contains "$(<"$dir/out")" 'example.com'
assert_contains "$(<"$dir/out")" 'web01'
for secret in s3cret payload-secret feedfacetoken "$manifest"; do
  assert_not_contains "$(<"$dir/out")" "$secret"
  assert_not_contains "$(<"$setup_dir/lamp-ubuntu.log")" "$secret"
done
assert_not_contains "$(<"$STUB_DIR/ssh.argv.all")" 'feedfacetoken'
assert_not_contains "$(<"$STUB_DIR/ssh.argv.all")" 's3cret'
assert_eq "$session/manifest.password" "$(grep -rlF 's3cret' "$session" "$setup_dir")" "password stored outside its file"

preflight declined n
assert_clean declined 0
assert_contains "$(<"$work/pf/declined/out")" 'no changes were made'
assert_contains "$(<"$work/pf/declined/out")" 'source server was notified'
assert_eq 'aborted declined' "$(reported)"
: >"$STUB_DIR/report-fails"
preflight unreported n
assert_clean unreported 0
assert_contains "$(<"$work/pf/unreported/out")" 'could not notify the source server'
payload 6.1.0 24.04
preflight unreported-failure y
assert_clean unreported-failure 1
assert_contains "$(<"$work/pf/unreported-failure/out")" 'setup release mismatch'
rm "$STUB_DIR/report-fails"
payload 6.1.0 24.04
preflight version y
assert_clean version 1
assert_contains "$(<"$work/pf/version/out")" 'both servers'
assert_contains "$(<"$work/pf/version/out")" 'still waiting'
assert_eq 'failed release-mismatch' "$(reported)"
payload 6.0.0 26.04
preflight older y
assert_clean older 1
assert_eq 'failed older-target' "$(reported)"
payload 6.0.0 ''
preflight norelease y
assert_clean norelease 1
assert_eq 'failed payload-invalid' "$(reported)"
printf 'not a payload\n' >"$STUB_DIR/payload"
preflight badpayload y
assert_clean badpayload 1
assert_eq 'failed payload-invalid' "$(reported)"
rm "$STUB_DIR/payload"
preflight nopayload y
assert_clean nopayload 1
assert_eq 'failed payload-fetch' "$(reported)"
payload 6.0.0 24.04
: >"$STUB_DIR/not-ready"
preflight timeout y
assert_clean timeout 1
assert_eq 'failed timeout' "$(reported)"
# The source gave up while this server was waiting for it.
for state in failed aborted; do
  printf 'source-reason' >"$STUB_DIR/source-$state"
  preflight "source-$state" y
  assert_clean "source-$state" 1
  assert_contains "$(<"$work/pf/source-$state/out")" "the source server reported that the migration $state: source-reason"
  assert_eq 'failed source-stopped' "$(reported)"
  rm "$STUB_DIR/source-$state"
done
rm "$STUB_DIR/not-ready"
# A lost connection ends the wait after a few attempts and shows what ssh said.
: >"$STUB_DIR/link-down"
WAIT_TIMEOUT=60 MIGRATE_REMOTE_FAILURE_LIMIT=3 preflight link y
assert_clean link 1
assert_contains "$(<"$work/pf/link/out")" 'lost the connection to the source server while waiting for config-ready'
assert_contains "$(<"$work/pf/link/out")" 'port 41022: Connection refused'
assert_eq 3 "$(grep -c 'state-get config-ready' "$STUB_DIR/ssh.commands")"
rm "$STUB_DIR/link-down"

# A configuration that cannot be provisioned is refused before the confirmation.
refused() { # NAME EXPECTED_MESSAGE REASON
  preflight "$1" y
  assert_clean "$1" 1
  assert_contains "$(<"$work/pf/$1/out")" "$2"
  assert_not_contains "$(<"$work/pf/$1/out")" 'Setup release:'
  assert_eq "failed $3" "$(reported)"
}
payload 6.0.0 24.04 HOSTNAME=web1.example.com
refused fqdn 'single lowercase label' payload-invalid
payload 6.0.0 24.04 'SITE_GROUP_ENVIRONMENTS[example.com]=production'
refused incomplete 'has no staging environment' payload-invalid
payload 6.0.0 24.04 MYSQL_MODE=remote
refused mode 'invalid MYSQL_MODE' payload-invalid
payload 6.0.0 24.04
# 1.5 GB of files, twice the dump and the database, 10% and the 2 GB margin.
FAKE_DF_KB=4077151 refused space 'not enough disk space' disk-space
FAKE_DF_KB=4077152 preflight fits n
assert_clean fits 0
printf '256 SHA256:zzzZZZ test (ED25519)\n' >"$work/fp1"
: >"$STUB_DIR/ssh.commands"
preflight hostkey y
assert_clean hostkey 1
assert_eq '' "$(<"$STUB_DIR/ssh.commands")" "password sent to an unverified host"
printf '256 SHA256:abcDEF test (ED25519)\n' >"$work/fp1"
# A failed authentication happens before there is a token, so nothing can be reported.
cp "$work/bin/ssh" "$work/ssh.saved"
sed -i "s/^  'site-migrate-gateway hello') .*/  'site-migrate-gateway hello') exit 255 ;;/" "$work/bin/ssh"
preflight nohello y
assert_clean nohello 1
assert_eq 'site-migrate-gateway hello' "$(<"$STUB_DIR/ssh.commands")"

# An interrupt before the confirmation leaves nothing behind; the source is told once hello has succeeded.
interrupted() ( # NAME
  mkdir -p "$work/pf/$1/setup"
  migrate_require_root() { :; }
  export MIGRATE_STATE_ROOT="$work/pf/$1/state" SETUP_PARENT_DIR="$work/pf/$1/setup" FP_FILE="$work/fp1" \
    MIGRATE_SSH_KEYGEN_BIN="$work/fpstub" MIGRATE_SSH_KEYSCAN_BIN="$work/bin/ssh-keyscan" \
    MIGRATE_TARGET_SETUP_ENV="$work/etc/absent" SITE_ROOT="$work/www" OS_RELEASE="$work/os2404" \
    MIGRATE_LOCK_FILE="$work/lock"
  LYQUIX_SETUP_VERSION=6.0.0
  : >"$STUB_DIR/ssh.commands"
  printf '%s' "$BASHPID" >"$STUB_DIR/pid"
  migrate_target_preflight "$manifest" >/dev/null 2>&1
)
interrupt_on() { # NAME GATEWAY_COMMAND SIGNAL EXPECTED_STATUS
  cp "$work/ssh.saved" "$work/bin/ssh"
  sed -i "/^cmd=/a [[ \"\$cmd\" != '$2' ]] || { kill -$3 \"\$(cat \"\$STUB_DIR/pid\")\"; exit 1; }" "$work/bin/ssh"
  assert_exit_code "$4" interrupted "$1"
  [[ -z "$(find "$work/pf/$1/setup" "$work/pf/$1/state" -mindepth 1)" ]] || fail "interrupt $1 left files behind"
}
interrupt_on int-hello 'site-migrate-gateway hello' INT 130
assert_eq '' "$(reported)"
for signal in HUP:129 INT:130 TERM:143; do
  interrupt_on "int-${signal%:*}" 'site-migrate-gateway state-get config-ready' "${signal%:*}" "${signal#*:}"
  assert_eq 'aborted interrupted' "$(reported)"
done
cp "$work/ssh.saved" "$work/bin/ssh"

# A new preflight removes sessions left "preparing" by a killed one, and nothing else.
root="$work/pf/stale/state" parent="$work/pf/stale/setup"
mkdir -p "$parent" "$work/foreign/lamp-setup-outside"
stale_session() { # ID ROLE STATUS SETUP_DIR
  migrate_state_init "$root/$1" "$2" 6.0.0
  migrate_state_set "$root/$1" status "$3"
  migrate_state_set "$root/$1" setup_dir "$4"
}
for name in lamp-setup-stale lamp-setup-active lamp-setup-source lamp-setup-done lamp-setup-nested/lamp-setup-x other; do
  mkdir -p "$parent/$name"
done
ln -s "$work/foreign" "$parent/lamp-setup-link"
stale_session stale target preparing "$parent/lamp-setup-stale"
stale_session outside target preparing "$work/foreign/lamp-setup-outside"
stale_session symlink target preparing "$parent/lamp-setup-link"
stale_session nested target preparing "$parent/lamp-setup-nested/lamp-setup-x"
stale_session other target preparing "$parent/other"
stale_session traversal target preparing "$parent/lamp-setup-stale/../other"
stale_session source source preparing "$parent/lamp-setup-source"
stale_session done target complete "$parent/lamp-setup-done"
stale_session active target active "$parent/lamp-setup-active"
mv "$root/done" "$work/linked-session"; migrate_state_set "$work/linked-session" status preparing
ln -s "$work/linked-session" "$root/linked"
preflight stale y
assert_eq 1 "$(<"$work/pf/stale/rc")"
assert_contains "$(<"$work/pf/stale/out")" 'Removed an unconfirmed migration session'
assert_contains "$(<"$work/pf/stale/out")" 'an interrupted migration session exists'
assert_eq $'active\nlinked\nsource' "$(ls "$root")"
[[ ! -e "$parent/lamp-setup-stale" ]] || fail "stale setup directory kept"
for kept in "$parent"/lamp-setup-{active,source,done} "$parent/lamp-setup-link" "$parent/lamp-setup-nested/lamp-setup-x" \
  "$parent/other" "$work/foreign/lamp-setup-outside" "$work/linked-session"; do
  [[ -e "$kept" ]] || fail "removed $kept"
done

# Cleanup does not run while another migration holds the lock: its session is also "preparing".
stale_session running target preparing "$parent/lamp-setup-source"
( MIGRATE_LOCK_FILE="$work/lock"; migrate_lock_acquire; preflight stale y )
assert_eq 1 "$(<"$work/pf/stale/rc")"
assert_contains "$(<"$work/pf/stale/out")" 'another migration operation is active'
[[ -d "$root/running" && -d "$parent/lamp-setup-source" ]] || fail "removed a running session"

rm "$STUB_DIR/keyscan.argv"
preflight manifest y 'not-base64!'
assert_clean manifest 1
[[ ! -e "$STUB_DIR/keyscan.argv" ]] || fail "network used with an invalid manifest"

# --- Resume preflight: local state only ---------------------------------------------------------------------------
resume() ( # SESSION_DIR
  migrate_require_root() { :; }
  export MIGRATE_STATE_ROOT="$work/pf/ok/state" OS_RELEASE="$work/os2404" \
    MIGRATE_SSH_BIN="$work/absent-ssh" MIGRATE_SSH_KEYSCAN_BIN="$work/absent-keyscan"
  ssh() { fail "ssh used on resume"; }
  curl() { fail "curl used on resume"; }
  LYQUIX_SETUP_VERSION=${2:-6.0.0}
  migrate_target_resume_preflight "$1" || return 1
  assert_eq "$1" "$MIGRATE_TARGET_DIR"
  assert_eq "$setup_dir" "$SETUP_DIR"
  assert_eq "$setup_dir/lamp-ubuntu.log" "$LOG_FILE"
)
rm "$session/manifest.password" "$session/askpass.sh" "$session/known_hosts"
: >"$STUB_DIR/ssh.commands"
assert_exit_code 0 resume "$session"
assert_eq '' "$(<"$STUB_DIR/ssh.commands")"
assert_exit_code 1 resume "$session" 6.1.0 2>/dev/null
assert_exit_code 1 resume "$work/remote/s" 2>/dev/null
ln -s "$session" "$work/pf/ok/state/link"
assert_exit_code 1 resume "$work/pf/ok/state/link" 2>/dev/null
# Neither the payload nor the setup directory is needed to finish a session.
mv "$session/config.payload" "$work/saved.payload"
assert_exit_code 0 resume "$session"
mv "$work/saved.payload" "$session/config.payload"
migrate_state_set "$session" status complete
assert_exit_code 1 resume "$session" 2>/dev/null

# --- Launcher behaviour against a fixture tag archive built from the real libraries --------------------------------
fixture="$work/fixture/src/ubuntu-lamp-6.1.0"
mkdir -p "$fixture/scripts/sbin/24.04" "$fixture/templates/24.04/apache2" "$fixture/scripts/lib"
cp -R scripts/lib/24.04 scripts/lib/26.04 "$fixture/scripts/lib/"
echo cmd >"$fixture/scripts/sbin/24.04/site-setup.sh"
echo tpl >"$fixture/templates/24.04/apache2/a.tpl"
echo 'installer_main() { :; }; echo installer-sourced >>"$LOG"' >"$fixture/scripts/lib/24.04/installer.sh"
sed -i 's/^migrate_require_root() .*/migrate_require_root() { :; }/' "$fixture/scripts/lib/24.04/setup/migrate-common.sh"
tar -czf "$work/real.tar.gz" -C "$work/fixture/src" ubuntu-lamp-6.1.0
cat >"$fixture/scripts/lib/24.04/setup/migrate-target.sh" <<'SH'
migrate_target_main() {
  printf '%s %s %s %s\n' "$1" "$2" "$LYQUIX_SETUP_VERSION" "$LYQUIX_UBUNTU_RELEASE" >>"$LOG"
  return "${MAIN_RC:-0}"
}
SH
tar -czf "$work/stub.tar.gz" -C "$work/fixture/src" ubuntu-lamp-6.1.0
printf 'ID=ubuntu\nVERSION_ID="24.04"\nPRETTY_NAME="Ubuntu 24.04 LTS"\n' >"$work/host-os"
sed -e 's/^\[\[ \$EUID -eq 0 \]\] ||/true ||/' -e "s#^OS_RELEASE=/etc/os-release#OS_RELEASE=$work/host-os#" \
  lamp-ubuntu.sh >"$work/launcher.sh"
grep -q '^true ||' "$work/launcher.sh" || fail "could not neutralise the root check"

run_launcher() { # BUNDLE STDIN ARG... -> rc, out; installer/main calls in $work/l/log, downloads in $work/l/curl
  local bundle=$1 input=$2; shift 2
  rm -rf "$work/l"; mkdir -p "$work/l/tmp"; : >"$work/l/log"; : >"$work/l/curl"
  rc=0
  (
    export LOG="$work/l/log" CURL_LOG="$work/l/curl" TMPDIR="$work/l/tmp" BUNDLE="$bundle" \
      MIGRATE_STATE_ROOT="$work/sessions" SITE_ROOT="$work/www" MIGRATE_TARGET_SETUP_ENV="$work/etc/absent" \
      MIGRATE_LOCK_FILE="$work/lock"
    curl() {
      printf '%s\n' "$*" >>"$CURL_LOG"
      local out="" url=""
      while [[ $# -gt 0 ]]; do
        case "$1" in -o) out=$2; shift ;; -*) ;; *) url=$1 ;; esac
        shift
      done
      case "$url" in
        *api.github.com/repos/Lyquix/ubuntu-lamp/tags*) printf '[{"name":"v6.1.0"}]\n' >"$out" ;;
        *archive/refs/tags/*.tar.gz) cp "$BUNDLE" "$out" ;;
        *) return 1 ;;
      esac
    }
    export -f curl
    printf '%s' "$input" | bash "$work/launcher.sh" "$@"
  ) >"$work/l/out" 2>&1 || rc=$?
  out=$(<"$work/l/out")
}
session_fixture() { # ID ROLE STATUS RELEASE_TAG
  migrate_state_init "$work/sessions/$1" "$2" "$4"
  migrate_state_set "$work/sessions/$1" status "$3"
}

for args in '--bogus' '--migrate' '--migrate a b' 'extra'; do
  run_launcher "$work/stub.tar.gz" '' $args
  assert_eq 2 "$rc" "launcher arguments [$args]: $out"
  [[ ! -s "$work/l/curl" && ! -s "$work/l/log" ]] || fail "launcher did work with arguments [$args]"
done

session_fixture 1-source source active v6.0.0
session_fixture 2-done target complete v6.0.0
run_launcher "$work/stub.tar.gz" '' --migrate QUJD
assert_eq 0 "$rc" "$out"
assert_eq 'manifest QUJD 6.1.0 24.04' "$(<"$work/l/log")"
assert_contains "$(<"$work/l/curl")" 'api.github.com/repos/Lyquix/ubuntu-lamp/tags'
assert_not_contains "$out" 'Interrupted'
MAIN_RC=7 run_launcher "$work/stub.tar.gz" '' --migrate QUJD
assert_eq 7 "$rc" "migration status not propagated"

# The real libraries load from the archive and reject a bad manifest before anything else.
run_launcher "$work/real.tar.gz" '' --migrate QUJD
assert_eq 1 "$rc" "$out"
assert_contains "$out" 'invalid migration manifest'
assert_not_contains "$out" 'command not found'
assert_eq '' "$(<"$work/l/log")" "installer sourced in migration mode"

session_fixture 3-target target active 6.0.2
run_launcher "$work/stub.tar.gz" $'maybe\ny\n' --migrate QUJD
assert_eq 0 "$rc" "$out"
assert_contains "$out" 'Interrupted target migration session found: 3-target'
assert_contains "$out" 'Please answer y or n'
assert_eq "resume $work/sessions/3-target 6.0.2 24.04" "$(<"$work/l/log")"
assert_not_contains "$(<"$work/l/curl")" 'api.github.com'
assert_contains "$(<"$work/l/curl")" 'archive/refs/tags/v6.0.2.tar.gz'
run_launcher "$work/stub.tar.gz" $'\n'
assert_eq "resume $work/sessions/3-target 6.0.2 24.04" "$(<"$work/l/log")"
for input in $'n\n' ''; do
  run_launcher "$work/stub.tar.gz" "$input"
  assert_eq 0 "$rc" "declined resume: $out"
  [[ ! -s "$work/l/curl" && ! -s "$work/l/log" ]] || fail "declined resume still downloaded or installed"
done
migrate_state_set "$work/sessions/3-target" release_tag '6.0.2; id'
run_launcher "$work/stub.tar.gz" $'y\n'
assert_eq 1 "$rc"
assert_contains "$out" 'invalid release'
[[ ! -s "$work/l/curl" ]] || fail "downloaded with an invalid session release"
session_fixture 4-target target active v6.0.0
run_launcher "$work/stub.tar.gz" $'y\n'
assert_eq 1 "$rc"
assert_contains "$out" 'multiple interrupted'
[[ ! -s "$work/l/curl" && ! -s "$work/l/log" ]] || fail "ambiguous sessions still ran"

cd "$repo"
echo "PASS: migrate target preflight"
