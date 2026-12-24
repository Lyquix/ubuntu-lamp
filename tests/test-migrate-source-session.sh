#!/usr/bin/env bash
# Version: 6.0.0
# Tests for the source side of a migration: update preflight, address/port helpers, temporary SSH access,
# firewall narrowing, cleanup and source preparation. Every host command is stubbed.
set -Eeuo pipefail
cd "$(dirname "$0")/.."
. tests/lib.sh
. scripts/lib/24.04/shared/common.sh
. scripts/lib/24.04/setup/migrate-common.sh
. scripts/lib/24.04/setup/migrate-source.sh
. tests/migrate-fixture.sh

work=$(mktemp -d)
sleepers=()
trap 'kill "${sleepers[@]}" 2>/dev/null || true; rm -rf "$work"' EXIT
export MIGRATE_STATE_ROOT="$work/state"
# ssh-keygen is available on the test host; useradd/sshd/iptables/chpasswd are stubbed.
mkdir -p "$work/bin"
for cmd in useradd userdel chpasswd pkill sudo visudo iptables ip6tables ss; do
  cat >"$work/bin/$cmd" <<SH
#!/usr/bin/env bash
printf '%s\n' "$cmd \$*" >>"\${MIGRATE_STUB_LOG:-/dev/null}"
exit 0
SH
  chmod +x "$work/bin/$cmd"
done
cat >"$work/bin/chpasswd" <<'SH'
#!/usr/bin/env bash
printf 'chpasswd %s\n' "$*" >>"${MIGRATE_STUB_LOG:-/dev/null}"
cat >"${MIGRATE_STUB_LOG:-/dev/null}.stdin"
SH
cat >"$work/bin/sshd" <<'SH'
#!/usr/bin/env bash
printf 'sshd %s\n' "$*" >>"${MIGRATE_STUB_LOG:-/dev/null}"
# A daemon that inherits the migration lock would keep it held after the migration exits.
if { true >&8; } 2>/dev/null; then printf 'sshd inherited lock\n' >>"${MIGRATE_STUB_LOG:-/dev/null}"; fi
exit 0
SH
chmod +x "$work/bin/sshd"
cat >"$work/bin/ssh-keygen" <<'SH'
#!/usr/bin/env bash
# emulate -f FILE -t ed25519 -N "" -q
while (($#)); do case "$1" in -f) f=$2; shift 2;; *) shift;; esac; done
printf 'PRIVATE\n' >"$f"; printf 'ssh-ed25519 AAAATEST %s\n' "$f" >"$f.pub"; exit 0
SH
chmod +x "$work/bin/ssh-keygen"
cat >"$work/bin/migrate-fingerprint" <<'SH'
#!/usr/bin/env bash
printf '256 SHA256:abcDEF test (ED25519)\n'
SH
chmod +x "$work/bin/migrate-fingerprint"
# Override helper command names for tests.
export MIGRATE_SSH_KEYGEN_BIN="$work/bin/ssh-keygen" MIGRATE_SSH_FP_BIN="$work/bin/migrate-fingerprint"
export MIGRATE_USERADD_BIN="$work/bin/useradd" MIGRATE_USERDEL_BIN="$work/bin/userdel" MIGRATE_SSHD_BIN="$work/bin/sshd"
export MIGRATE_IPTABLES_BIN="$work/bin/iptables" MIGRATE_IP6TABLES_BIN="$work/bin/ip6tables"
export MIGRATE_SS_BIN="$work/bin/ss" MIGRATE_VISUDO_BIN="$work/bin/visudo"
export MIGRATE_CHPASSWD_BIN="$work/bin/chpasswd" MIGRATE_PKILL_BIN="$work/bin/pkill"
export MIGRATE_LOCK_FILE="$work/migrate.lock" MIGRATE_SSHD_RUN_DIR="$work/run-sshd"
export MIGRATE_SUDOERS_DIR="$work/sudoers.d" MIGRATE_STUB_LOG="$work/log"
export PATH="$work/bin:$PATH" LYQUIX_SETUP_VERSION=6.0.0
. scripts/lib/24.04/setup/migrate-common.sh
. scripts/lib/24.04/setup/migrate-source.sh

# --- Temporary session ---
dir=$(migrate_session_dir "test-session")
out=$(migrate_source_prepare_session "$dir" "203.0.113.5" "41022" 2>&1)
assert_eq "" "$out" "session preparation must be silent"
[[ -f "$dir/sshd_config" && -f "$dir/token" && -f "$dir/host_key" ]]
config=$(<"$dir/sshd_config")
assert_contains "$config" "ForceCommand /bin/bash /usr/local/lib/lyquix/setup/migrate-ssh-wrapper.sh $dir"
for directive in 'Port 41022' "HostKey $dir/host_key" "PidFile $dir/sshd.pid" \
  'PasswordAuthentication yes' 'PubkeyAuthentication no' 'KbdInteractiveAuthentication no' 'UsePAM yes' \
  'PermitRootLogin no' 'PermitTTY no' 'AllowAgentForwarding no' 'AllowTcpForwarding no' 'X11Forwarding no' \
  'PermitTunnel no' 'UseDNS no' 'AcceptEnv MIGRATE_GATEWAY_TOKEN'; do
  grep -qxF -- "$directive" "$dir/sshd_config" || fail "missing sshd directive: $directive"
done
assert_eq 1 "$(grep -c '^AcceptEnv' "$dir/sshd_config")"
# No ListenAddress or AddressFamily: sshd's default listens on IPv4 and IPv6.
! grep -qiE '^(ListenAddress|AddressFamily)' "$dir/sshd_config" || fail "temporary sshd is restricted to one address family"
grep -q 'lyquix-mig-' "$work/log" || fail "temp user not created"
user=$(migrate_state_get "$dir" temp_user)
[[ "$user" =~ ^lyquix-mig-[0-9a-f]{8}$ ]] || fail "unexpected user name: $user"
assert_contains "$config" "AllowUsers $user"
grep -qxF "useradd --system --no-create-home --home-dir /nonexistent --shell /bin/bash $user" "$work/log" || fail "useradd arguments"
for f in token sshd_config host_key manifest.cred; do assert_file_mode "$dir/$f" 600; done
assert_file_mode "$dir" 700
[[ "$(<"$dir/token")" =~ ^[0-9a-f]{48}$ ]] || fail "token format"
sudoers="$MIGRATE_SUDOERS_DIR/lyquix-site-migrate-test-session"
assert_file_mode "$sudoers" 440
assert_eq "Defaults:$user env_keep += \"MIGRATE_GATEWAY_COMMAND MIGRATE_GATEWAY_TOKEN\"
$user ALL=(root) NOPASSWD: /usr/local/sbin/site-migrate-gateway.sh" "$(<"$sudoers")"
assert_eq "$sudoers" "$(echo "$MIGRATE_SUDOERS_DIR"/*)" "no staging files left in sudoers.d"
grep -q '^visudo -cf ' "$work/log" || fail "sudoers not validated"
grep -qxF 'iptables -I INPUT 1 -p tcp --dport 41022 -j ACCEPT' "$work/log" || fail "IPv4 firewall rule"
grep -qxF 'ip6tables -I INPUT 1 -p tcp --dport 41022 -j ACCEPT' "$work/log" || fail "IPv6 firewall rule"
grep -qxF "sshd -f $dir/sshd_config -E $dir/sshd.log" "$work/log" || fail "sshd not started"
! grep -q 'inherited lock' "$work/log" || fail "sshd inherited the migration lock"
pass=$(cut -d: -f2 "$dir/manifest.cred")
assert_eq "$user:$pass" "$(<"$work/log.stdin")"
! grep -qF -- "$pass" "$work/log" || fail "password appeared in process arguments"
! grep -rqF -- "$pass" "$dir/state" || fail "password persisted in state"
assert_eq 0 "$(migrate_state_get "$dir" firewall_narrowed)"

manifest=$(migrate_source_manifest "$dir")
migrate_manifest_decode "$manifest"
assert_eq "SHA256:abcDEF" "$MIGRATE_MANIFEST_HOST_KEY"
assert_eq "41022" "$MIGRATE_MANIFEST_PORT"
assert_eq "203.0.113.5" "$MIGRATE_MANIFEST_HOST"
assert_eq "$user" "$MIGRATE_MANIFEST_USER"
assert_eq "$pass" "$MIGRATE_MANIFEST_PASSWORD"

# Preparing again replaces the previous access instead of leaking it.
MIGRATE_STUB_LOG="$work/again.log" migrate_source_prepare_session "$dir" "203.0.113.5" "41023"
grep -qxF "userdel -r $user" "$work/again.log" || fail "previous temp user not removed"
grep -qxF 'iptables -D INPUT -p tcp --dport 41022 -j ACCEPT' "$work/again.log" || fail "previous rule not removed"
user=$(migrate_state_get "$dir" temp_user)

# --- Firewall narrowing ---
assert_exit_code 1 migrate_source_find_client_ip "$dir"
printf '198.51.100.7\n' >"$dir/observed_ip"
assert_eq 198.51.100.7 "$(migrate_source_find_client_ip "$dir")"
for bad in unknown '' '1.2.3.4/24' '999.1.1.1' 'fe80::1%eth0' $'1.2.3.4\n5.6.7.8' example.com; do
  MIGRATE_STUB_LOG="$work/bad.log" assert_exit_code 1 migrate_source_narrow_firewall "$dir" "$bad" 2>/dev/null
done
[[ ! -e "$work/bad.log" ]] || fail "invalid IP reached the firewall"
MIGRATE_STUB_LOG="$work/narrow.log" migrate_source_narrow_firewall "$dir" 198.51.100.7
assert_eq 'iptables -I INPUT 1 -s 198.51.100.7 -p tcp --dport 41023 -j ACCEPT
iptables -D INPUT -p tcp --dport 41023 -j ACCEPT
ip6tables -D INPUT -p tcp --dport 41023 -j ACCEPT' "$(<"$work/narrow.log")"
assert_eq 1 "$(migrate_state_get "$dir" firewall_narrowed)"
assert_eq 198.51.100.7 "$(migrate_state_get "$dir" observed_ip)"
MIGRATE_STUB_LOG="$work/narrow2.log" migrate_source_narrow_firewall "$dir" 198.51.100.7
[[ ! -e "$work/narrow2.log" ]] || fail "narrowing is not idempotent"

# --- Cleanup ---
# Only the process that is this session's sshd may be killed.
bash -c 'sleep 30; :' "$dir/sshd_config" 8>&- & sleepers+=($!); ours=$!
sleep 30 8>&- & sleepers+=($!); other=$!
printf '%s\n' "$ours" >"$dir/sshd.pid"
migrate_state_set "$dir" temp_sshd_pid "$other"
: >"$dir/sshd.log"; : >"$dir/.observed_ip.abc"
MIGRATE_STUB_LOG="$work/clean.log" migrate_source_cleanup_temp "$dir"
grep -q 'userdel' "$work/clean.log" || fail "cleanup did not remove temp user"
grep -qxF "pkill -KILL -u $user" "$work/clean.log" || fail "user processes not killed"
rc=0; wait "$ours" || rc=$?
assert_eq 143 "$rc" "session sshd not killed"
kill -0 "$other" 2>/dev/null || fail "cleanup killed an unrelated process"
for t in iptables ip6tables; do
  grep -qxF "$t -D INPUT -p tcp --dport 41023 -j ACCEPT" "$work/clean.log" || fail "$t broad rule not removed"
  grep -qxF "$t -D INPUT -s 198.51.100.7 -p tcp --dport 41023 -j ACCEPT" "$work/clean.log" || fail "$t narrow rule not removed"
done
[[ ! -e "$sudoers" ]] || fail "sudoers file left behind"
for f in manifest.cred host_key host_key.pub sshd_config sshd.log sshd.pid token observed_ip .observed_ip.abc; do
  [[ ! -e "$dir/$f" ]] || fail "$f left behind"
done
assert_eq source "$(migrate_state_get "$dir" role)"
MIGRATE_STUB_LOG="$work/clean2.log" migrate_source_cleanup_temp "$dir"
assert_exit_code 0 migrate_source_cleanup_temp "$work/state/absent"

# IPv6 clients are narrowed with ip6tables.
MIGRATE_STUB_LOG="$work/v6.log" migrate_source_prepare_session "$dir" "203.0.113.5" "41024"
MIGRATE_STUB_LOG="$work/narrow6.log" migrate_source_narrow_firewall "$dir" 2001:db8::7
grep -qxF 'ip6tables -I INPUT 1 -s 2001:db8::7 -p tcp --dport 41024 -j ACCEPT' "$work/narrow6.log" || fail "IPv6 narrow rule"
! grep -q '^iptables -I' "$work/narrow6.log" || fail "IPv6 address given to iptables"
migrate_source_cleanup_temp "$dir"

# A failure part way through removes what was already created.
printf '#!/usr/bin/env bash\nexit 1\n' >"$work/bin/fail"; chmod +x "$work/bin/fail"
# The subshells below take the lock themselves.
migrate_lock_release
for failing in MIGRATE_USERADD_BIN MIGRATE_CHPASSWD_BIN MIGRATE_VISUDO_BIN MIGRATE_IPTABLES_BIN MIGRATE_SSHD_BIN; do
  fdir=$(migrate_session_dir "fail-session")
  rm -rf "$fdir"; : >"$work/fail.log"
  (
    export "$failing=$work/bin/fail" MIGRATE_STUB_LOG="$work/fail.log"
    assert_exit_code 1 migrate_source_prepare_session "$fdir" "203.0.113.5" "41030" 2>/dev/null
  )
  grep -q '^userdel -r lyquix-mig-' "$work/fail.log" || fail "$failing: user not cleaned up"
  assert_eq "" "$(ls -A "$MIGRATE_SUDOERS_DIR")" "$failing: sudoers left behind"
  [[ ! -e "$fdir/token" && ! -e "$fdir/manifest.cred" && ! -e "$fdir/host_key" ]] || fail "$failing: secrets left behind"
done
( LYQUIX_SETUP_VERSION='' assert_exit_code 1 migrate_source_prepare_session "$dir" 203.0.113.5 41022 2>/dev/null )
assert_exit_code 1 migrate_source_prepare_session "$dir" $'203.0.113.5\nx' 41022 2>/dev/null
assert_exit_code 1 migrate_source_prepare_session "$dir" 203.0.113.5 22 2>/dev/null
assert_exit_code 1 migrate_source_prepare_session "$work/state/bad.name" 203.0.113.5 41022 2>/dev/null
migrate_state_init "$work/state/target-session" target 6.0.0
assert_exit_code 1 migrate_source_prepare_session "$work/state/target-session" 203.0.113.5 41022 2>/dev/null

# --- State removal ---
mkdir -p "$work/outside" "$dir/nested"
ln -s "$work/outside" "$work/state/link"
for bad in "$work/outside" "$work/state" "$work/state/link" "$dir/nested" "$work/state/.." "$work/state/../outside"; do
  assert_exit_code 1 migrate_source_cleanup_state "$bad" 2>/dev/null
done
[[ -d "$work/outside" && -d "$dir" ]] || fail "unsafe cleanup removed a directory"
migrate_source_cleanup_state "$dir"
[[ ! -e "$dir" ]] || fail "session directory not removed"

# --- Address and port ---
# FAKE_IMDS_TOKEN makes the service require it, as AWS does with IMDSv2.
cat >"$work/bin/curl" <<'SH'
#!/usr/bin/env bash
printf '%s\n' "curl $*" >>"$MIGRATE_STUB_LOG"
if [[ "$*" == *' -X PUT '* ]]; then
  [[ -n "${FAKE_IMDS_TOKEN:-}" && "$*" == *'X-aws-ec2-metadata-token-ttl-seconds: '*/latest/api/token ]] || exit 22
  printf '%s' "$FAKE_IMDS_TOKEN"
  exit 0
fi
if [[ -n "${FAKE_IMDS_TOKEN:-}" ]]; then
  [[ "$*" == *' -H @- '* && "$(cat)" == "X-aws-ec2-metadata-token: $FAKE_IMDS_TOKEN" ]] || exit 22
fi
printf '%s' "$FAKE_CURL"
[[ -n "$FAKE_CURL" ]]
SH
printf '#!/usr/bin/env bash\nprintf "%%s\\n" "$FAKE_HOSTNAME_I"\n' >"$work/bin/hostname"
chmod +x "$work/bin/curl" "$work/bin/hostname"
export MIGRATE_CURL_BIN="$work/bin/curl" FAKE_CURL=198.51.100.20 FAKE_HOSTNAME_I='10.0.0.4 10.0.0.5'
assert_eq src.example.com "$(MIGRATE_PUBLIC_ADDR=src.example.com migrate_source_address)"
for bad in 'a b' $'a\nb' 'x;id' localhost web01 999.1.1.1 10.0.0.4 172.31.0.1 192.168.1.1 127.0.0.1 169.254.1.1 \
  100.64.0.1 0.0.0.0 224.0.0.1 ::1 fe80::1 fd00::1 ::ffff:10.0.0.4; do
  MIGRATE_PUBLIC_ADDR=$bad assert_exit_code 1 migrate_source_address 2>/dev/null
done
assert_eq 198.51.100.20 "$(migrate_source_address)"
grep -q -- '--max-time 2 http://169.254.169.254/latest/meta-data/public-ipv4' "$work/log" || fail "metadata request"
: >"$work/log"
assert_eq 198.51.100.20 "$(FAKE_IMDS_TOKEN=AQAEAtoken== migrate_source_address)"
assert_not_contains "$(<"$work/log")" AQAEAtoken
# Interface addresses are only used when public; otherwise the operator is asked until the answer is usable.
assert_eq 198.51.100.30 "$(FAKE_CURL='' FAKE_HOSTNAME_I='10.0.3.17 198.51.100.30' migrate_source_address)"
assert_eq 2001:db8::5 "$(FAKE_CURL='' FAKE_HOSTNAME_I='10.0.3.17 fd00::5 2001:db8::5' migrate_source_address)"
for metadata in '' '<html> no' 10.0.0.9; do
  assert_eq 192.0.2.9 "$(FAKE_CURL=$metadata migrate_source_address <<<$'10.0.3.17\nnope\n\n192.0.2.9' 2>"$work/err")"
  assert_contains "$(<"$work/err")" 'No public address was found'
done
assert_eq old.example.com "$(FAKE_CURL='' FAKE_HOSTNAME_I='' migrate_source_address <<<old.example.com 2>/dev/null)"
FAKE_CURL='' assert_exit_code 1 migrate_source_address </dev/null >/dev/null 2>&1
assert_eq 41000 "$(migrate_pick_port)"
cat >"$work/bin/busy-ss" <<'SH'
#!/usr/bin/env bash
[[ "$1 $2" == "-H -ltn" ]] || exit 2
case "$3" in *:4100[01]) echo 'LISTEN 0 128 0.0.0.0:x 0.0.0.0:*' ;; esac
SH
chmod +x "$work/bin/busy-ss"
assert_eq 41002 "$(MIGRATE_SS_BIN="$work/bin/busy-ss" migrate_pick_port)"
assert_exit_code 1 env MIGRATE_SS_BIN="$work/bin/fail" bash -c \
  'LYQUIX_ENTRYPOINT=1; . scripts/lib/24.04/setup/migrate-source.sh; migrate_pick_port' 2>/dev/null

# --- Local databases and disk space ---
(
  migrate_fixture_source "$work"
  migrate_fixture_checks "$work"
  migrate_source_check_databases
  assert_eq "0 1000" "${#MIGRATE_SOURCE_UNMIGRATED[@]} $DB_SIZE_KB"
  # Mixed server: a second, non-WordPress site has databases of its own. Control characters never reach the terminal.
  FAKE_DATABASES='db_production db_staging db_development shop shop_\033stg' migrate_source_check_databases
  assert_eq 'shop shop_?stg' "${MIGRATE_SOURCE_UNMIGRATED[*]}"
  rc=0; out=$(FAKE_DATABASES='db_production db_staging' migrate_source_check_databases 2>&1) || rc=$?
  assert_eq 1 "$rc"
  assert_contains "$out" 'database db_development is used by a site but does not exist'
  rc=0; out=$(FAKE_MYSQL_FAILS=1 migrate_source_check_databases 2>&1) || rc=$?
  assert_eq 1 "$rc"
  assert_contains "$out" 'cannot list the local MySQL databases'
  # No WordPress site at all: every database stays behind.
  SITE_ENV_DBNAME=()
  FAKE_DATABASES='shop shop_stg' migrate_source_check_databases
  assert_eq "shop shop_stg 0" "${MIGRATE_SOURCE_UNMIGRATED[*]} $DB_SIZE_KB"
  MYSQL_MODE=external FAKE_MYSQL_FAILS=1 migrate_source_check_databases
  assert_eq 0 "${#MIGRATE_SOURCE_UNMIGRATED[@]}"

  # Sizes on one filesystem add up; 10% and the margin come on top.
  FAKE_DF_KB=3400 migrate_check_disk_space 100 "$work/absent/deep" 1000 "$work" 2000
  rc=0; out=$(FAKE_DF_KB=3399 migrate_check_disk_space 100 "$work/absent/deep" 1000 "$work" 2000 2>&1) || rc=$?
  assert_eq 1 "$rc"
  assert_contains "$out" 'not enough disk space on /'
  FAKE_DF_KB=- assert_exit_code 1 migrate_check_disk_space 0 "$work" 0 2>/dev/null
)

# --- Update preflight ---
cat >"$work/bin/dry-run" <<'SH'
#!/usr/bin/env bash
[[ "$*" == --dry-run ]] || exit 2
if [[ -f "$UPDATE_STATE" ]]; then cat "$UPDATE_STATE"; else echo 'All required packages are installed'; fi
SH
cat >"$work/bin/update-ok" <<'SH'
#!/usr/bin/env bash
echo ran >>"$UPDATE_STATE.ran"
printf 'Extra lines in /etc/x.conf:\n  api_password=hunter2\n' >"$UPDATE_STATE"
SH
printf '#!/usr/bin/env bash\necho ran >>"$UPDATE_STATE.ran"\n' >"$work/bin/update-noop"
chmod +x "$work/bin/dry-run" "$work/bin/update-ok" "$work/bin/update-noop"
export MIGRATE_UPDATE_DRYRUN_BIN="$work/bin/dry-run" UPDATE_STATE="$work/update.state"
export MIGRATE_UPDATE_DRYRUN_OUTPUT="$work/dryrun.out"
pending() { printf 'Asset outdated: /usr/local/sbin/x\nExtra lines in /etc/x.conf:\n  api_password=hunter2\n' >"$UPDATE_STATE"; rm -f "$UPDATE_STATE.ran" "$work/dryrun.out"; }

out=$(MIGRATE_SITE_UPDATE_BIN="$work/bin/fail" migrate_preflight_update_check </dev/null 2>&1)
assert_eq "" "$out"
assert_eq 'All required packages are installed' "$(<"$work/dryrun.out")"
assert_file_mode "$work/dryrun.out" 600

pending
rc=0; out=$(MIGRATE_SITE_UPDATE_BIN="$work/bin/update-ok" migrate_preflight_update_check <<<n 2>&1) || rc=$?
assert_eq 1 "$rc"
assert_not_contains "$out" hunter2
[[ ! -e "$UPDATE_STATE.ran" && ! -e "$work/dryrun.out" ]] || fail "declined update still ran or saved output"

pending
rc=0; out=$(MIGRATE_SITE_UPDATE_BIN="$work/bin/update-noop" migrate_preflight_update_check <<<y 2>&1) || rc=$?
assert_eq 1 "$rc"
assert_contains "$out" 'still not up to date'
assert_not_contains "$out" hunter2
[[ -e "$UPDATE_STATE.ran" && ! -e "$work/dryrun.out" ]] || fail "still-pending update handling"

pending
rc=0; out=$(MIGRATE_SITE_UPDATE_BIN="$work/bin/fail" migrate_preflight_update_check <<<y 2>&1) || rc=$?
assert_eq 1 "$rc"

pending
out=$(MIGRATE_SITE_UPDATE_BIN="$work/bin/update-ok" migrate_preflight_update_check <<<y 2>&1)
assert_not_contains "$out" hunter2
assert_contains "$(<"$work/dryrun.out")" hunter2
assert_file_mode "$work/dryrun.out" 600

# MIGRATE_UPDATE_DRYRUN_FILE is the fallback output path.
rm -f "$UPDATE_STATE"
MIGRATE_UPDATE_DRYRUN_OUTPUT='' MIGRATE_UPDATE_DRYRUN_FILE="$work/fallback.out" migrate_preflight_update_check
assert_file_mode "$work/fallback.out" 600
MIGRATE_UPDATE_DRYRUN_BIN="$work/bin/fail" assert_exit_code 1 migrate_preflight_update_check 2>/dev/null

# Lines as printed by site-update.sh --dry-run and the setup module checks.
clean_output='Current setup version: 6.0.0
Target release tag: 6.0.0
Version chain: none
Checking release v6.0.0 (from v6.0.0)
Update check: version chain 6.0.0 -> 6.0.0
Update check: packages
All required packages are installed
Update check: assets
Update check: apache
Update check: sites
Sites bundle: rendered 1 site(s) under /tmp/lyquix-update-check.abc
Sites bundle: /srv/www/example.com/public_html/.htaccess differs from /tmp/x/.htaccess
Update check complete; no changes made
Dry run complete for v6.0.0; no changes made.'
drift_lines=(
  'Version chain: 6.1.0'
  'Version chain: 6.1.0 6.2.0'
  'Pending update'
  'Update available'
  'Missing packages: fail2ban jq'
  'Asset missing: /usr/local/sbin/site-update.sh'
  'Asset missing (not a regular file): /usr/local/lib/lyquix/shared/common.sh'
  'Asset outdated: /usr/local/lib/lyquix/shared/common.sh'
  'Asset mode mismatch: /usr/local/sbin/site-update.sh (expected 750, found 755)'
  'Asset owner mismatch: /usr/local/sbin/site-update.sh (expected root:root, found ubuntu:ubuntu)'
  'Apache check: outdated /etc/apache2/conf-available/lyquix.conf'
  'Apache check: module status should be disabled'
  'Php check: missing /etc/php/8.3/fpm/conf.d/99-lyquix.ini'
  'Mysql check: service mysql is not enabled'
  'Security check: mode mismatch /etc/ssh/sshd_config (expected 644, found 600)'
  'Modsecurity check: missing /etc/modsecurity/crs-setup.conf'
  'Cron check: root crontab differs from expected managed block'
  'System check: www-data password is not locked'
  'Sites check: missing /etc/apache2/sites-available/example.com.conf'
  'Sites check: outdated /etc/apache2/sites-available/example.com.conf'
  'Sites check: mode mismatch /etc/apache2/sites-available/example.com.conf (expected 644, found 600)'
  'Sites check: owner mismatch /etc/apache2/sites-available/example.com.conf (expected root:root, found ubuntu:ubuntu)'
)
# Left alone by the updater: offered once, accepted afterwards.
preserved_lines=(
  'Extra lines in /etc/apache2/conf-available/lyquix.conf:'
  'Sites check: production SSL vhost /etc/apache2/sites-enabled/custom.conf is missing IncludeOptional /etc/apache2/conf-available/maintenance.conf'
)
cat >"$work/bin/update-after" <<'SH'
#!/usr/bin/env bash
echo ran >>"$UPDATE_STATE.ran"
printf '%s\n' "$UPDATE_AFTER" >"$UPDATE_STATE"
SH
chmod +x "$work/bin/update-after"
export MIGRATE_SITE_UPDATE_BIN="$work/bin/update-after" UPDATE_AFTER="$clean_output"

printf '%s\n' "$clean_output" >"$UPDATE_STATE"; rm -f "$UPDATE_STATE.ran"
assert_eq "" "$(migrate_preflight_update_check </dev/null 2>&1)" "clean dry run flagged"
[[ ! -e "$UPDATE_STATE.ran" ]] || fail "clean source was updated"

for line in "${drift_lines[@]}" "${preserved_lines[@]}"; do
  printf '%s\n' "$line" >"$UPDATE_STATE"
  rc=0; migrate_preflight_update_check <<<n >/dev/null 2>&1 || rc=$?
  assert_eq 1 "$rc" "no update offered for: $line"
done
for line in "${drift_lines[@]}"; do
  printf '%s\n' "$line" >"$UPDATE_STATE"
  rc=0; out=$(UPDATE_AFTER=$line migrate_preflight_update_check <<<y 2>&1) || rc=$?
  assert_eq 1 "$rc" "accepted after update: $line"
  assert_contains "$out" 'still not up to date'
done
for line in "${preserved_lines[@]}"; do
  printf '%s\n' "$line" >"$UPDATE_STATE"
  UPDATE_AFTER=$line migrate_preflight_update_check <<<y >/dev/null 2>&1 || fail "rejected after update: $line"
done

# --- prepare_all ---
adir=$(migrate_session_dir all-session)
assert_exit_code 1 migrate_source_prepare_all "$adir" 0 2>/dev/null
[[ ! -e "$adir" ]] || fail "prepare_all changed state without an allowlist builder"
migrate_maintenance_enable() { echo maintenance >>"$work/all.log"; }
migrate_payload_discover_source() { echo "payload $*" >>"$work/all.log"; }
migrate_transfer_build_allowlist() { echo "allow $*" >>"$work/all.log"; }
migrate_source_prepare_all "$adir" 1
assert_eq "maintenance
payload $adir 1
allow $adir" "$(<"$work/all.log")"
assert_eq active "$(migrate_state_get "$adir" maintenance)"
# The session prepared afterwards reuses the same state.
migrate_source_prepare_session "$adir" 203.0.113.5 41040
assert_eq active "$(migrate_state_get "$adir" maintenance)"
migrate_source_cleanup_temp "$adir"
migrate_transfer_build_allowlist() { return 1; }
assert_exit_code 1 migrate_source_prepare_all "$adir" 0
: >"$work/all.log"
migrate_maintenance_enable() { return 1; }
assert_exit_code 1 migrate_source_prepare_all "$adir" 0 2>/dev/null
assert_eq "" "$(<"$work/all.log")" "payload exported without maintenance"

echo "PASS: migrate source session"
