#!/usr/bin/env bash
# Version: 6.0.0
# Both servers after a reboot: the source entry point and the target launcher, run with no special arguments, find
# the interrupted session from local state alone and finish it. Runs unprivileged on copies of the entry points
# with only the root check neutralised, against stubbed commands and temporary paths.
set -Eeuo pipefail
cd "$(dirname "$0")/.."
repo=$PWD
. tests/lib.sh
. scripts/lib/24.04/shared/common.sh
. scripts/lib/24.04/setup/migrate-common.sh

# --- No resume arguments anywhere ---------------------------------------------------------------------------------
for file in lamp-ubuntu.sh scripts/sbin/24.04/site-migrate.sh scripts/sbin/24.04/site-migrate-gateway.sh; do
  script=$(<"$file")
  for flag in --resume --migrate-resume --session; do
    assert_not_contains "$script" "$flag"
  done
done
assert_contains "$(<lamp-ubuntu.sh)" 'Continue this session?'
assert_contains "$(<scripts/sbin/24.04/site-migrate.sh)" 'migrate_prompt_resume source'
assert_contains "$(<scripts/lib/24.04/setup/migrate-common.sh)" 'Continue this migration session?'
assert_exit_code 2 bash scripts/sbin/24.04/site-migrate.sh resume >/dev/null 2>&1

work=$(mktemp -d); trap 'rm -rf "$work"' EXIT
export STUB_LOG="$work/stub.log" STUB_DIR="$work/stub"
export MIGRATE_LOCK_FILE="$work/migrate.lock"
export SITE_SYNC_STATE_DIR="$work/site-sync" SITE_SYNC_LOCK_FILE="$work/site-sync.lock"
export UPDATE_SYNC_LOCK_DIR="$work/site-sync" UPDATE_LOCK_DIR="$work/site-update"
export MAINTENANCE_CONF="$work/maint.conf" MAINTENANCE_CONF_DISABLED="$work/maint.conf.disabled"
export MAINTENANCE_PAGE="$work/maint.html" TEMPLATE_DIR="$repo/templates/24.04"
mkdir -p "$work/bin" "$STUB_DIR"
: >"$STUB_LOG"
# Left behind by the interrupted run; nobody holds it after the reboot.
: >"$MIGRATE_LOCK_FILE"

stub() { # NAME [BODY]
  printf '#!/usr/bin/env bash\nprintf "%%s %%s\\n" %s "$*" >>"$STUB_LOG"\n%s\n' "$1" "${2:-exit 0}" >"$work/bin/$1"
  chmod +x "$work/bin/$1"
}
for cmd in apache2ctl systemctl service userdel useradd chpasswd pkill iptables ip6tables visudo sshd ssh-keygen \
  ssh ssh-keyscan rsync mysql mysqldump sudo ss; do
  stub "$cmd"
done
stub crontab 'if [[ "$1" == -l ]]; then echo "15 2 * * * /root/mytask.sh"; else cat "$1" >"$STUB_DIR/crontab"; fi'
export PATH="$work/bin:$PATH"

# --- Source -------------------------------------------------------------------------------------------------------
export MIGRATE_STATE_ROOT="$work/source-state"
sed 's/^migrate_require_root$/true/' scripts/sbin/24.04/site-migrate.sh >"$work/site-migrate.sh"
grep -qx true "$work/site-migrate.sh" || fail "could not neutralise the root check"
site_migrate() { # STDIN -> rc, out
  rc=0
  out=$(printf "$1" | LIB_DIR="$repo/scripts/lib/24.04" bash "$work/site-migrate.sh" 2>&1) || rc=$?
}

source_session() { # ID MILESTONE
  local dir="$MIGRATE_STATE_ROOT/$1" file
  migrate_state_init "$dir" source 6.0.0
  migrate_state_mark "$dir" "$2"
  migrate_state_set "$dir" maintenance active
  migrate_state_set "$dir" temp_user lyquix-mig-0011aabb
  migrate_state_set "$dir" temp_port 41000
  migrate_state_set "$dir" temp_sudoers "$work/sudoers/lyquix-site-migrate-$1"
  migrate_state_set "$dir" observed_ip 198.51.100.7
  mkdir -p "$work/sudoers"; : >"$work/sudoers/lyquix-site-migrate-$1"
  for file in manifest.cred host_key token sshd_config config.payload databases.sql source.paths allow; do
    printf 'S3cret\n' >"$dir/$file"
  done
  printf 'conf\n' >"$MAINTENANCE_CONF"; rm -f "$MAINTENANCE_CONF_DISABLED"
}
cleaned() { # ID
  local dir="$MIGRATE_STATE_ROOT/$1" file log
  log=$(<"$STUB_LOG")
  [[ ! -e "$MAINTENANCE_CONF" && -f "$MAINTENANCE_CONF_DISABLED" ]] || fail "$1: maintenance not disabled"
  for file in manifest.cred host_key token sshd_config config.payload databases.sql source.paths allow; do
    [[ ! -e "$dir/$file" ]] || fail "$1: $file left behind"
  done
  [[ ! -e "$work/sudoers/lyquix-site-migrate-$1" ]] || fail "$1: sudoers rule left behind"
  assert_contains "$log" 'userdel -r lyquix-mig-0011aabb'
  assert_contains "$log" 'iptables -D INPUT -p tcp --dport 41000 -j ACCEPT'
  assert_contains "$log" 'iptables -D INPUT -s 198.51.100.7 -p tcp --dport 41000 -j ACCEPT'
  assert_not_contains "$out" S3cret
}

source_session cutover ready-for-cutover
: >"$STUB_LOG"
site_migrate 'n\n'
assert_eq 0 "$rc" "$out"
assert_contains "$out" 'Interrupted source migration session found: cutover'
assert_eq active "$(migrate_state_get "$MIGRATE_STATE_ROOT/cutover" status)"
assert_eq '' "$(<"$STUB_LOG")" "a declined resume changed the system"

# Continue, then confirm that the new server serves the site.
site_migrate 'y\ny\n'
assert_eq 0 "$rc" "$out"
assert_eq complete "$(migrate_state_get "$MIGRATE_STATE_ROOT/cutover" status)"
assert_contains "$out" 'Migration complete'
cleaned cutover
assert_not_contains "$(<"$STUB_LOG")" 'ssh '

source_session precutover config-ready
: >"$STUB_LOG"
site_migrate 'y\ny\n'
assert_eq 0 "$rc" "$out"
assert_eq aborted "$(migrate_state_get "$MIGRATE_STATE_ROOT/precutover" status)"
cleaned precutover

# Two active sessions cannot be resolved automatically: an error, and nothing changes.
source_session first config-ready
source_session second config-ready
: >"$STUB_LOG"
site_migrate 'y\ny\n'
assert_eq 1 "$rc" "$out"
assert_contains "$out" 'multiple interrupted source migration sessions found'
assert_eq '' "$(<"$STUB_LOG")" "ambiguous sessions changed the system"
[[ -f "$MAINTENANCE_CONF" ]] || fail "ambiguous sessions disabled maintenance"

# --- Target -------------------------------------------------------------------------------------------------------
export MIGRATE_STATE_ROOT="$work/target-state"
fixture="$work/fixture/ubuntu-lamp-6.0.0"
mkdir -p "$fixture/scripts"
cp -R scripts/lib scripts/sbin "$fixture/scripts/"
cp -R templates "$fixture/"
sed -i 's/^migrate_require_root() .*/migrate_require_root() { :; }/' "$fixture/scripts/lib/24.04/setup/migrate-common.sh"
tar -czf "$work/release.tar.gz" -C "$work/fixture" ubuntu-lamp-6.0.0
export BUNDLE="$work/release.tar.gz"
stub curl 'while (($#)); do case "$1" in -o) out=$2; shift ;; -*) ;; *) url=$1 ;; esac; shift; done
[[ "$url" == */archive/refs/tags/v6.0.0.tar.gz ]] && cp "$BUNDLE" "$out"'

printf 'ID=ubuntu\nVERSION_ID="24.04"\nPRETTY_NAME="Ubuntu 24.04 LTS"\n' >"$work/os-release"
sed -e 's/^\[\[ \$EUID -eq 0 \]\] ||/true ||/' -e "s#^OS_RELEASE=/etc/os-release#OS_RELEASE=$work/os-release#" \
  lamp-ubuntu.sh >"$work/launcher.sh"
grep -q '^true ||' "$work/launcher.sh" || fail "could not neutralise the root check"
mkdir -p "$work/tmp"
launcher() { # STDIN -> rc, out
  rc=0
  out=$(printf "$1" | TMPDIR="$work/tmp" SETUP_ENV_FILE="$work/setup.env" SETUP_ENV_OWNER="$(id -un):$(id -gn)" \
    CONFIGURE_WORDPRESS=1 MYSQL_MODE=local USE_TAILNET=0 DEPLOY_ENABLED=0 bash "$work/launcher.sh" 2>&1) || rc=$?
}

dir="$MIGRATE_STATE_ROOT/t1"
migrate_state_init "$dir" target 6.0.0
migrate_state_mark "$dir" ready-for-cutover
migrate_state_set "$dir" maintenance disabled
migrate_state_set "$dir" certbot_timer_held 1
migrate_state_set "$dir" token S3cret
for file in manifest.password askpass.sh config.payload databases.sql known_hosts; do printf 'S3cret\n' >"$dir/$file"; done
rm -f "$MAINTENANCE_CONF"; printf 'conf\n' >"$MAINTENANCE_CONF_DISABLED"

: >"$STUB_LOG"
launcher 'n\n'
assert_eq 0 "$rc" "$out"
assert_contains "$out" 'Interrupted target migration session found: t1'
assert_eq '' "$(<"$STUB_LOG")" "a declined resume downloaded or changed something"
assert_eq active "$(migrate_state_get "$dir" status)"
[[ ! -e "$work/setup.env" && -f "$dir/manifest.password" ]] || fail "a declined resume changed state"

# Continue, then confirm that the new server serves the site.
launcher 'y\ny\n'
assert_eq 0 "$rc" "$out"
log=$(<"$STUB_LOG")
assert_contains "$log" 'archive/refs/tags/v6.0.0.tar.gz'
assert_not_contains "$log" 'api.github.com'
assert_eq complete "$(migrate_state_get "$dir" status)"
assert_eq $'SETUP_VERSION=6.0.0\nCONFIGURE_WORDPRESS=1\nMYSQL_MODE=local\nUSE_TAILNET=0\nDEPLOY_ENABLED=0' \
  "$(<"$work/setup.env")"
installed=$(<"$STUB_DIR/crontab")
assert_contains "$installed" '/root/mytask.sh'
assert_contains "$installed" '/usr/local/sbin/wp-cron.sh'
assert_contains "$installed" 'service mysql restart'
assert_contains "$log" 'systemctl start snap.certbot.renew.timer'
for file in manifest.password askpass.sh config.payload databases.sql known_hosts state/token; do
  [[ ! -e "$dir/$file" ]] || fail "temporary file kept: $file"
done
# The source is not contacted: it may be unreachable after the cutover.
for cmd in ssh ssh-keyscan rsync; do
  grep -q "^$cmd " "$STUB_LOG" && fail "$cmd ran on resume"
done
assert_not_contains "$out" S3cret
assert_not_contains "$out" 'command not found'
assert_eq '' "$(find "$work/tmp" -mindepth 1)" "temporary files left behind"

echo "PASS: migrate resume"
