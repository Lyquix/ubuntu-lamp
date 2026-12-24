#!/usr/bin/env bash
# Version: 6.0.0
# Cross-component checks of a site migration: the source flow with the real report, payload export, allowlist and
# dump steps, then target provisioning order, site files, data transfer and maintenance. The per-module suites
# cover the details; host commands are stubbed and every path is in a temp directory.
set -Eeuo pipefail
cd "$(dirname "$0")/.."
repo=$PWD
. tests/lib.sh
. scripts/lib/24.04/common.sh
. scripts/lib/24.04/setup/migrate-common.sh
. scripts/lib/24.04/setup/migrate-source.sh
. scripts/lib/24.04/setup/migrate-transfer.sh
. scripts/lib/24.04/setup/migrate-target.sh

work=$(mktemp -d); trap 'rm -rf "$work"' EXIT
export STUB_LOG="$work/stub.log"
export MIGRATE_STATE_ROOT="$work/state" MIGRATE_LOCK_FILE="$work/migrate.lock"
export SITE_SYNC_STATE_DIR="$work/site-sync" SITE_SYNC_LOCK_FILE="$work/site-sync.lock"
export UPDATE_SYNC_LOCK_DIR="$work/site-sync" UPDATE_LOCK_DIR="$work/site-update"
export MAINTENANCE_CONF="$work/maint.conf" MAINTENANCE_CONF_DISABLED="$work/maint.conf.disabled"
export TEMPLATE_DIR="$repo/templates/24.04"
MAINTENANCE_PAGE="$work/maint.html"
export MAINTENANCE_PAGE
: >"$STUB_LOG"

# --- Stubs ---
mkdir -p "$work/bin"
stub() { # NAME [BODY]
  printf '#!/usr/bin/env bash\nprintf "%%s %%s\\n" %s "$*" >>"$STUB_LOG"\n%s\n' "$1" "${2:-exit 0}" >"$work/bin/$1"
  chmod +x "$work/bin/$1"
}
for cmd in apache2ctl systemctl service iptables ip6tables userdel useradd chpasswd pkill visudo sshd ssh mysql \
  mysqldump crontab; do
  stub "$cmd"
done
stub rsync 'printf "token=%s\n" "${MIGRATE_GATEWAY_TOKEN:-}" >>"$STUB_LOG"'
stub htpasswd 'read -r _; printf "%s:hash\n" "${@: -1}" >"${@: -2:1}"'
stub curl 'exit 1'
export PATH="$work/bin:$PATH"

# --- Source start flow -------------------------------------------------------------------------------------------
source_flow() (
  set +e
  web="$work/src/www" backups="$work/src/backups" etc="$work/src/etc"
  mkdir -p "$web/example.com/public_html" "$backups" "$etc/conf-available" "$etc/conf-enabled" "$etc/mods" \
    "$etc/lyquix" "$etc/empty" "$etc/bin"
  printf 'Alias /custom /opt/custom\n' >"$etc/conf-available/custom-unsupported.conf"

  export SITES_WEB_ROOT="$web" MIGRATE_BACKUP_DIR="$backups" MIGRATE_LOG_DIR="$etc/absent-log" \
    MIGRATE_SITE_SYNC_ENV="$etc/absent" MIGRATE_ROOT_LYQUIX_DIR="$etc/absent" MIGRATE_DAILY_BACKUP_ENV="$etc/absent" \
    MIGRATE_LETSENCRYPT_DIR="$etc/absent" MIGRATE_SSH_DIR="$etc/empty"
  export APACHE_CONF_AVAILABLE="$etc/conf-available" APACHE_CONF_ENABLED="$etc/conf-enabled" \
    APACHE_MODS_ENABLED="$etc/mods" SITES_ENABLED_DIR="$etc/empty" MIGRATE_SKIP_APACHE_DISCOVERY=1 \
    MIGRATE_APT_MARK_BIN=true MIGRATE_DPKG_QUERY_BIN=true MIGRATE_APT_CACHE_BIN=true \
    MIGRATE_INITIAL_STATUS_FILE="$etc/absent" MIGRATE_CRONTAB_FILE="$etc/absent" MIGRATE_CRON_D_DIR="$etc/empty" \
    MIGRATE_SYSTEMD_DIR="$etc/empty" MIGRATE_LYQUIX_ETC_DIR="$etc/lyquix" MIGRATE_LOCAL_BIN_DIR="$etc/bin" \
    MIGRATE_LOCAL_SBIN_DIR="$etc/bin" MODSEC_CONF_DIR="$etc/empty" MIGRATE_FAIL2BAN_JAIL_DIR="$etc/empty" \
    SECURITY_SSHD_DROPIN_DIR="$etc/empty" MIGRATE_MYSQL_ETC_DIR="$etc/empty" MIGRATE_PHP_CONF_DIR="$etc/empty" \
    MIGRATE_PHP_POOL_DIR="$etc/empty" MIGRATE_SETUP_ENV_FILE="$work/setup.env" TAILNET_ENV_FILE="$etc/absent" \
    FIREWALL_RULES_DIR="$etc/empty" MIGRATE_IPTABLES_SAVE_BIN=false MIGRATE_IP6TABLES_SAVE_BIN=false
  export SETUP_ENV_FILE="$work/setup.env" MIGRATE_PUBLIC_ADDR=203.0.113.5 MIGRATE_SS_BIN=true \
    MIGRATE_WAIT_TIMEOUT=1 MIGRATE_POLL_INTERVAL=0.05 MIGRATE_TEST_PRECOLLECT=1
  SETUP_ENV_OWNER="$(id -un):$(id -gn)"
  printf 'SETUP_VERSION=6.0.0\nCONFIGURE_WORDPRESS=1\nMYSQL_MODE=external\nUSE_TAILNET=0\nDEPLOY_ENABLED=0\n' \
    >"$SETUP_ENV_FILE"
  chmod 600 "$SETUP_ENV_FILE"
  cp "$TEMPLATE_DIR/apache2/maintenance.conf.tpl" "$MAINTENANCE_CONF_DISABLED"

  # What discovery would have collected from the live server.
  SITE_GROUPS=(example.com)
  SITE_GROUP_ENVIRONMENTS=([example.com]=production)
  SITE_ENV_DOMAIN=([example.com:production]=example.com)
  SITE_ENV_DBNAME=([example.com:production]=db_production)
  SITE_ENV_DBPASS=([example.com:production]=S3cret-db)
  SSL_VHOSTS="" UBUNTU_RELEASE=24.04

  maintenance() { if [[ -f "$MAINTENANCE_CONF" ]]; then echo on; else echo off; fi; }
  migrate_preflight_update_check() { echo "preflight $(maintenance)" >>"$work/order"; }
  eval "real_$(declare -f migrate_payload_discover_source)"
  migrate_payload_discover_source() { echo "payload $(maintenance)" >>"$work/order"; real_migrate_payload_discover_source "$@"; }
  migrate_source_prepare_session() {
    echo "session $(maintenance) $(migrate_state_get "$1" maintenance)" >>"$work/order"
    local name
    for name in connected install-complete initial-copy-done ready-for-final-sync final-sync-done ready-for-cutover; do
      printf 'yes' >"$1/control/target/$name"
    done
  }
  migrate_source_manifest() { printf 'TUFOSUZFU1Q=\n'; }

  (set -e; migrate_source_main) <<<$'y\nn' >"$work/source.out" 2>&1
  echo "$?" >"$work/source.rc"
)
source_flow
out=$(<"$work/source.out")
dir=("$MIGRATE_STATE_ROOT"/*); dir=${dir[0]}
assert_eq $'preflight off\npayload on\nsession on active' "$(<"$work/order")" "source step order"

# The target never verified the cutover: the source is still in maintenance and the session can be resumed.
assert_eq 1 "$(<"$work/source.rc")" "$out"
assert_eq active "$(migrate_state_get "$dir" status)"
assert_eq ready-for-cutover "$(migrate_state_get "$dir" milestone)"
[[ -f "$MAINTENANCE_CONF" ]] || fail "source left maintenance before the cutover was verified"

# External MySQL: announced, and nothing is dumped.
assert_contains "$out" 'External MySQL: database contents are not migrated'
assert_not_contains "$(<"$STUB_LOG")" mysqldump
[[ -f "$dir/config.payload" && ! -e "$dir/databases.sql" ]] || fail "external database dumped"
assert_not_contains "$out" S3cret

# Backups are copied; root-only run directories and unmanaged configuration are not.
grep -qxF "$work/src/backups" "$dir/allow" || fail "backups missing from the allowlist"
grep -qxF "$work/src/www" "$dir/allow" || fail "web root missing from the allowlist"
assert_contains "$(<"$dir/report.txt")" "$work/src/etc/conf-available/custom-unsupported.conf"
for list in "$dir/source.paths" "$dir/allow"; do
  assert_not_contains "$(<"$list")" lamp-setup
  assert_not_contains "$(<"$list")" custom-unsupported
  assert_not_contains "$(<"$list")" "$work/src/etc"
done
printf '/root/lamp-setup-20261222/credentials.txt\n' >"$work/bad.paths"
assert_exit_code 1 migrate_transfer_build_allowlist_paths "$work/bad.paths" "$work/bad.allow" 2>/dev/null
[[ ! -e "$work/bad.allow" ]] || fail "setup directory accepted into the allowlist"

# Once the operator confirms, maintenance is turned off and the session completes.
out=$(migrate_source_resume "$dir" <<<y 2>&1)
assert_eq complete "$(migrate_state_get "$dir" status)"
[[ ! -e "$MAINTENANCE_CONF" && -f "$MAINTENANCE_CONF_DISABLED" ]] || fail "source maintenance not disabled"
assert_contains "$out" 'site repository'

# --- Target provisioning order, external MySQL -------------------------------------------------------------------
provision() (
  . scripts/lib/24.04/setup/packages.sh
  for fn in engine_init assets_apply packages_update_system packages_install_missing _migrate_target_install_certbot \
    sizing_compute migrate_target_load_payload_arrays migrate_target_prepare_secrets \
    migrate_target_choose_encryption migrate_target_set_identity system_apply_fresh system_apply_unattended_upgrades \
    write_features_env php_apply_fresh security_apply_image_policy modsecurity_apply_fresh _migrate_target_security \
    cron_apply_certbot_logrotate cron_apply_logrotate; do
    eval "$fn() { :; }"
  done
  for fn in apache_apply_fresh migrate_target_provision_sites; do
    eval "$fn() { [[ -f \"\$MAINTENANCE_CONF\" ]] || { echo 'no maintenance at $fn'; return 1; }; echo $fn; }"
  done
  for fn in mysql_apply_fresh mysql_initialize_root_credentials_value _migrate_target_provision_databases \
    cron_apply_crontab setup_env_write; do
    eval "$fn() { echo 'unexpected $fn'; return 1; }"
  done
  mysql_configure_external_connection_values() { echo external-connection; }
  migrate_require_root() { :; }
  CONFIGURE_WORDPRESS=1 MYSQL_MODE=external USE_TAILNET=0 DEPLOY_ENABLED=0
  MYSQL_CNF_HOST=db.example.net MYSQL_CNF_PORT=3306 MYSQL_CNF_USER=root MYSQL_CNF_PASSWORD=S3cret-admin
  MIGRATE_PAYLOAD=([MYSQL_MODE]=external)
  MIGRATE_TARGET_DIR="$work/provision/session" SETUP_DIR="$work/provision/setup" LOG_FILE=""
  migrate_state_init "$MIGRATE_TARGET_DIR" target 6.0.0
  mkdir -p "$SETUP_DIR"
  migrate_target_provision
)
rm -f "$MAINTENANCE_CONF"
out=$(provision 2>&1) || fail "provisioning failed: $out"
assert_contains "$out" $'apache_apply_fresh\nexternal-connection'
assert_contains "$out" migrate_target_provision_sites
assert_contains "$out" 'External MySQL: database contents are not migrated and database passwords are not rotated.'
assert_not_contains "$out" unexpected
assert_not_contains "$out" S3cret
assert_eq active "$(migrate_state_get "$work/provision/session" maintenance)"

# Rotation never changes the passwords of an external server.
rotated() (
  _migrate_target_require_sites
  SITE_GROUPS=(example.com) ROTATE=1 MYSQL_MODE=external
  SITE_GROUP_ENVIRONMENTS=([example.com]=production) SITE_GROUP_WORDPRESS=([example.com]=1)
  SITE_GROUP_DEPLOY_ENABLED=([example.com]=0)
  SITE_ENV_DBUSER=([example.com:production]=user_production)
  SITE_ENV_DBPASS=([example.com:production]=S3cret-db)
  MIGRATE_CURL_BIN="$work/salts"
  for name in "${_SITES_SALT_NAMES[@]}"; do printf "define('%s', 'salt');\n" "$name"; done >"$work/salts.txt"
  printf '#!/bin/sh\ncat "%s"\n' "$work/salts.txt" >"$work/salts"; chmod +x "$work/salts"
  migrate_target_prepare_secrets
  printf '%s\n' "${SITE_ENV_DBPASS[example.com:production]}"
)
assert_eq S3cret-db "$(rotated)"

# --- Data transfer -----------------------------------------------------------------------------------------------
: >"$STUB_LOG"
MIGRATE_REMOTE_USER=lyquix-mig-0011aabb MIGRATE_REMOTE_HOST=203.0.113.5 MIGRATE_REMOTE_PORT=41000 \
  MIGRATE_KNOWN_HOSTS="$work/known_hosts" \
  migrate_transfer_pull_backups S3cret-token /var/backups/lyquix/ "$work/dst/" 0
assert_contains "$(<"$STUB_LOG")" '--exclude=/site-sync --exclude=/update'
assert_contains "$(<"$STUB_LOG")" 'token=S3cret-token'
assert_not_contains "$(grep '^rsync ' "$STUB_LOG")" S3cret

: >"$STUB_LOG"
migrate_payload_begin "$work/external.payload"
migrate_payload_add MYSQL_MODE external
migrate_payload_end "$work/external.payload"
out=$(migrate_transfer_mysql_import "$work/external.payload" "$work/absent.sql")
assert_contains "$out" 'External MySQL: skipping dump import'
assert_eq '' "$(<"$STUB_LOG")" "external database touched"

# --- Site files ----------------------------------------------------------------------------------------------------
site_files() (
  . scripts/lib/24.04/setup/sites.sh
  . scripts/lib/24.04/setup/mysql.sh
  SITE_OWNER=$(id -un) SITE_GROUP=$(id -gn) WEB_USER=$(id -un) LOG_GROUP=$(id -gn)
  SITE_ROOT="$work/site/www" SITES_WEB_ROOT="$work/site/www" SITE_AUTH_DIR="$work/site/auth"
  SETUP_DIR="$work/site/lamp-setup-test" LOG_FILE=""
  ENC_KEY=$(printf 'a%.0s' {1..64}) ENC_IV=$(printf 'b%.0s' {1..32}) MYSQL_MODE=local
  SITE_GROUPS=(example.com)
  SITE_GROUP_ENVIRONMENTS=([example.com]="production staging development")
  SITE_GROUP_WORDPRESS=([example.com]=1) SITE_GROUP_DEPLOY_ENABLED=([example.com]=0)
  SITE_GROUP_HTUSER=([example.com]=example) SITE_GROUP_HTPASS=([example.com]=S3cret-basic)
  for env in production staging development; do
    case $env in production) domain=example.com ;; staging) domain=stg.example.com ;; *) domain=dev.example.com ;; esac
    key="example.com:$env"
    SITE_ENV_DOMAIN[$key]=$domain SITE_ENV_DOCROOT[$key]="$SITE_ROOT/$domain/public_html"
    SITE_ENV_DBNAME[$key]=db_$env SITE_ENV_DBUSER[$key]=user_$env SITE_ENV_DBPASS[$key]=S3cret-db-$env
    mkdir -p "$SITE_ROOT/$domain/public_html"
  done
  for name in "${_SITES_SALT_NAMES[@]}"; do SITE_GROUP_SALT["example.com:$name"]=S3cret-salt; done
  mkdir -p "$SETUP_DIR"
  migrate_state_init "$work/site/session" target 6.0.0
  _migrate_target_install_bundles "$work/site/session"
)
if command -v php >/dev/null; then
  out=$(site_files 2>&1) || fail "site files failed: $out"
  for domain in example.com stg.example.com dev.example.com; do
    for name in wp-config.php wp-secrets.php .htaccess .htaccess.production; do
      assert_file_mode "$work/site/www/$domain/public_html/$name" 440
      [[ -f "$work/site/lamp-setup-test/example.com/$name" ]] || fail "$name missing from the setup directory"
    done
  done
  assert_file_mode "$work/site/lamp-setup-test/example.com" 700
  assert_file_mode "$work/site/lamp-setup-test/example.com/wp-secrets.php" 600
  cmp -s "$work/site/www/example.com/public_html/wp-secrets.php" \
    "$work/site/lamp-setup-test/example.com/wp-secrets.php" || fail "live and saved wp-secrets.php differ"
  assert_contains "$out" 'Update and commit the generated site files in each site repository'
  assert_not_contains "$out$(<"$work/site/www/example.com/public_html/wp-secrets.php")" S3cret
else
  skip_part "php is required to render the site bundle"
fi

# --- Target maintenance and cutover ------------------------------------------------------------------------------
cutover() ( # ANSWERS
  migrate_target_remote() {
    local state=off
    [[ ! -f "$MAINTENANCE_CONF" ]] || state=on
    echo "$2 maintenance=$state" >>"$work/remote.log"
  }
  MIGRATE_TARGET_DIR="$work/cutover/session" LOG_FILE=""
  printf "$1" | migrate_target_disable_maintenance_confirmed
)
migrate_state_init "$work/cutover/session" target 6.0.0
migrate_state_set "$work/cutover/session" maintenance active
printf 'conf\n' >"$MAINTENANCE_CONF"; rm -f "$MAINTENANCE_CONF_DISABLED"; : >"$work/remote.log"
assert_exit_code 1 cutover 'n\n' >/dev/null
[[ -f "$MAINTENANCE_CONF" && ! -s "$work/remote.log" ]] || fail "maintenance disabled without confirmation"
cutover 'y\ny\n' >/dev/null
[[ ! -e "$MAINTENANCE_CONF" && -f "$MAINTENANCE_CONF_DISABLED" ]] || fail "target maintenance not disabled"
assert_eq $'site-migrate-gateway state-set ready-for-cutover yes maintenance=off\nsite-migrate-gateway state-set cutover-verified yes maintenance=off' \
  "$(<"$work/remote.log")"
assert_eq disabled "$(migrate_state_get "$work/cutover/session" maintenance)"

echo "PASS: migrate flow"
