#!/usr/bin/env bash
# Version: 6.0.0
# Tests for provisioning the target of a site migration: identity, encryption material, payload loading, secret
# rotation, the pre-auth key prompt and the order of the shared setup steps. Everything runs unprivileged in a temp
# directory with the setup modules and system commands replaced by stubs.
set -Eeuo pipefail
cd "$(dirname "$0")/.."
. tests/lib.sh
. scripts/lib/24.04/shared/common.sh
. scripts/lib/24.04/migrate/common.sh
. scripts/lib/24.04/migrate/target.sh

work=$(mktemp -d); trap 'rm -rf "$work"' EXIT
export MIGRATE_WPCLI_OWNER
MIGRATE_WPCLI_OWNER="$(id -un):$(id -gn)"
mkdir -p "$work/bin"
cat >"$work/bin/hostname" <<'SH'
#!/usr/bin/env bash
exit 0
SH
cat >"$work/bin/ln" <<'SH'
#!/usr/bin/env bash
printf '%s\n' "$*" >>"$MIGRATE_LN_LOG"
exit 0
SH
chmod +x "$work/bin/hostname" "$work/bin/ln"

# --- Identity ---

declare -A MIGRATE_PAYLOAD=()
MIGRATE_PAYLOAD[HOSTNAME]=web01
MIGRATE_PAYLOAD[TIMEZONE]=Etc/UTC
printf '127.0.0.1 localhost\n# 127.0.1.1 web01\n' >"$work/hosts"
identity() {
  MIGRATE_HOSTNAME_FILE="$work/hostname" MIGRATE_TIMEZONE_FILE="$work/timezone" \
    MIGRATE_LOCALTIME_LINK="$work/localtime" MIGRATE_LN_LOG="$work/ln.log" MIGRATE_HOSTS_FILE="$work/hosts" \
    PATH="$work/bin:$PATH" migrate_target_set_identity
}
identity
assert_eq "web01" "$(<"$work/hostname")"
assert_eq "Etc/UTC" "$(<"$work/timezone")"
assert_contains "$(<"$work/ln.log")" "-sf /usr/share/zoneinfo/Etc/UTC $work/localtime"
identity
assert_eq $'127.0.0.1 localhost\n# 127.0.1.1 web01\n127.0.1.1\tweb01\n::1\tweb01' "$(<"$work/hosts")" \
  "hosts aliases are added once"
MIGRATE_PAYLOAD[TIMEZONE]=../../etc/passwd
assert_exit_code 1 identity 2>/dev/null
MIGRATE_PAYLOAD[TIMEZONE]=Etc/UTC MIGRATE_PAYLOAD[HOSTNAME]='bad host'
assert_exit_code 1 identity 2>/dev/null

# --- Encryption ---

MIGRATE_PAYLOAD[ROTATE]=0 MIGRATE_PAYLOAD[ENC_KEY]="$(printf 'a%.0s' {1..64})" MIGRATE_PAYLOAD[ENC_IV]="$(printf 'b%.0s' {1..32})"
MIGRATE_WPCLI_ENV="$work/wpcli.env" migrate_target_choose_encryption
assert_file_mode "$work/wpcli.env" 640
grep -q '^WPCONFIG_ENCKEY=a\{64\}$' "$work/wpcli.env" || fail "enc key missing"
MIGRATE_PAYLOAD[ROTATE]=1 MIGRATE_PAYLOAD[ENC_KEY]="" MIGRATE_PAYLOAD[ENC_IV]=""
MIGRATE_WPCLI_ENV="$work/wpcli2.env" migrate_target_choose_encryption
grep -q '^WPCONFIG_ENCKEY=[0-9a-f]\{64\}$' "$work/wpcli2.env" || fail "new key not generated"
grep -q '^WPCONFIG_ENCIV=[0-9a-f]\{32\}$' "$work/wpcli2.env" || fail "new IV not generated"
MIGRATE_PAYLOAD[ROTATE]=0
MIGRATE_WPCLI_ENV="$work/wpcli3.env" assert_exit_code 1 migrate_target_choose_encryption 2>/dev/null
[[ ! -e "$work/wpcli3.env" ]] || fail "wrote an empty encryption file"

# --- Payload fixture ---

. scripts/lib/24.04/setup/sites.sh
. scripts/lib/24.04/setup/tailnet.sh
ssh-keygen -q -t ed25519 -N '' -C operator -f "$work/key"
pubkey=$(<"$work/key.pub")
g=example.com

fixture() { # ROTATE
  local rotate=$1 env name domain
  MIGRATE_PAYLOAD=(
    [SETUP_VERSION]=6.0.0 [UBUNTU_RELEASE]=24.04 [CONFIGURE_WORDPRESS]=1 [MYSQL_MODE]=local [USE_TAILNET]=0
    [DEPLOY_ENABLED]=1 [ROTATE]=$rotate [HOSTNAME]=web01 [TIMEZONE]=Etc/UTC
    [MYSQL_CNF_HOST]=localhost [MYSQL_CNF_PORT]=3306 [MYSQL_CNF_USER]=root [MYSQL_CNF_PASSWORD]=S3cret-admin
    [TAILNET_ROOT_PASSWORD_HASH]='$6$salt$roothash' [ROOT_AUTHORIZED_KEYS]=$pubkey
    [SITE_GROUPS]="$g"$'\nstatic.org' [SITE_GROUP_COUNT]=2
    [SITE_GROUP_ENVIRONMENTS:$g]="production staging development"
    [SITE_GROUP_CANONICAL:$g]=www.$g [SITE_GROUP_WORDPRESS:$g]=1 [SITE_GROUP_TABLE_PREFIX:$g]=custom_wp_
    [SITE_GROUP_DEPLOY_ENABLED:$g]=1
    [SITE_GROUP_DEPLOY_REPO:$g]=git@github.com:acme/site.git [SITE_GROUP_HTUSER:$g]=example
    [SITE_GROUP_ENVIRONMENTS:static.org]="production staging development" [SITE_GROUP_WORDPRESS:static.org]=0
    [SITE_GROUP_DEPLOY_ENABLED:static.org]=0 [SITE_GROUP_HTUSER:static.org]=static
    [SITE_ENV_DOMAIN:static.org:production]=static.org [SITE_ENV_DOMAIN:static.org:staging]=stg.static.org
    [SITE_ENV_DOMAIN:static.org:development]=dev.static.org
  )
  for env in production staging development; do
    case $env in production) domain=$g ;; staging) domain=stg.$g ;; *) domain=dev.$g ;; esac
    MIGRATE_PAYLOAD[SITE_ENV_DOMAIN:$g:$env]=$domain
    MIGRATE_PAYLOAD[SITE_ENV_DBNAME:$g:$env]=db_$env
    MIGRATE_PAYLOAD[SITE_ENV_DBUSER:$g:$env]=user_$env
    MIGRATE_PAYLOAD[SITE_ENV_DEPLOY_BRANCH:$g:$env]=$env
  done
  if [[ $rotate == 0 ]]; then
    MIGRATE_PAYLOAD[ENC_KEY]=$(printf 'a%.0s' {1..64})
    MIGRATE_PAYLOAD[ENC_IV]=$(printf 'b%.0s' {1..32})
    MIGRATE_PAYLOAD[SITE_GROUP_HTPASS:$g]=S3cret-basic
    MIGRATE_PAYLOAD[SITE_GROUP_HTPASS:static.org]=S3cret-static
    for name in "${_SITES_SALT_NAMES[@]}"; do MIGRATE_PAYLOAD[SITE_GROUP_SALT:$g:$name]="S3cret-salt-$name"; done
    for env in production staging development; do
      MIGRATE_PAYLOAD[SITE_ENV_DBPASS:$g:$env]=S3cret-db-$env
      MIGRATE_PAYLOAD[SITE_ENV_DEPLOY_TOKEN:$g:$env]=S3cret-token-$env
    done
  fi
}

# --- Payload loading ---

fixture 0
migrate_payload_load_arrays
assert_eq "$g static.org" "${SITE_GROUPS[*]}"
assert_eq 2 "$SITE_GROUP_COUNT"
assert_eq "dev.$g" "${SITE_ENV_DOMAIN[$g:development]}"
assert_eq db_staging "${SITE_ENV_DBNAME[$g:staging]}"
assert_eq localhost "${SITE_ENV_DBHOST[$g:staging]}"
assert_eq S3cret-db-production "${SITE_ENV_DBPASS[$g:production]}"
assert_eq "$pubkey" "$ROOT_AUTHORIZED_KEYS"

fixture 0
MIGRATE_PAYLOAD[USE_TAILNET]=1
MIGRATE_PAYLOAD[TAILNET_LOGIN_SERVER]=https://hs.example.com
MIGRATE_PAYLOAD[TAILNET_CIDR4]=100.64.0.0/10 MIGRATE_PAYLOAD[TAILNET_CIDR6]=fd7a:115c:a1e0::/48
MIGRATE_PAYLOAD[TAILNET_USER]=devs MIGRATE_PAYLOAD[TAILNET_EXTRA_USERS]=ubuntu
MIGRATE_PAYLOAD[TAILNET_KEYS]=$pubkey$'\n'$pubkey
MIGRATE_PAYLOAD[TAILNET_USER_PASSWORD_HASH]='$6$salt$userhash'
migrate_payload_load_arrays
assert_eq 2 "${#TAILNET_KEYS[@]}"
assert_eq ubuntu "$TAILNET_SSH_EXTRA_USERS"
assert_eq devs "$TAILNET_USER"

# A rejected value is named, never printed.
rejects() { # KEY VALUE
  local out rc=0
  fixture 0
  MIGRATE_PAYLOAD[$1]=$2
  out=$(migrate_payload_load_arrays 2>&1) || rc=$?
  assert_eq 1 "$rc" "loading a bad $1"
  assert_contains "$out" "${1%%:*}"
  assert_not_contains "$out" S3cret
  [[ -z "$2" || "$1" == *"$2"* ]] || assert_not_contains "$out" "$2"
}
rejects MYSQL_MODE remote
rejects MYSQL_CNF_PASSWORD $'S3cret\npass'
rejects MYSQL_CNF_PORT 70000
rejects SITE_GROUP_COUNT 9
rejects SITE_GROUPS '../etc'
rejects "SITE_ENV_DOMAIN:$g:staging" 'x.com/../../etc'
rejects "SITE_ENV_DOMAIN:$g:staging" "$g"
rejects "SITE_ENV_DBNAME:$g:staging" 'db`; DROP'
rejects "SITE_ENV_DBUSER:$g:staging" ''
rejects "SITE_ENV_DEPLOY_BRANCH:$g:staging" "a'b"
rejects "SITE_ENV_DEPLOY_TOKEN:$g:staging" 'S3cret token'
rejects ROOT_AUTHORIZED_KEYS 'command="x" ssh-ed25519 AAAA'
fixture 0
MIGRATE_PAYLOAD[USE_TAILNET]=1
assert_exit_code 1 migrate_payload_load_arrays 2>/dev/null

# --- Secrets ---

cat >"$work/bin/salts" <<'SH'
#!/usr/bin/env bash
echo call >>"$SALT_LOG"
for name in AUTH_KEY SECURE_AUTH_KEY LOGGED_IN_KEY NONCE_KEY AUTH_SALT SECURE_AUTH_SALT LOGGED_IN_SALT NONCE_SALT; do
  printf "define('%s',   'new-%s #$&');\n" "$name" "$name"
done
SH
chmod +x "$work/bin/salts"
export SALT_LOG="$work/salt.log" MIGRATE_CURL_BIN="$work/bin/salts"

fixture 0
migrate_payload_load_arrays
migrate_target_prepare_secrets
assert_eq S3cret-db-staging "${SITE_ENV_DBPASS[$g:staging]}"
assert_eq S3cret-token-staging "${SITE_ENV_DEPLOY_TOKEN[$g:staging]}"
assert_eq S3cret-basic "${SITE_GROUP_HTPASS[$g]}"
assert_eq S3cret-salt-NONCE_KEY "${SITE_GROUP_SALT[$g:NONCE_KEY]}"
[[ ! -e "$SALT_LOG" ]] || fail "salts fetched without rotation"

fixture 1
migrate_payload_load_arrays
out=$(migrate_target_prepare_secrets 2>&1)
assert_eq "" "$out" "rotation prints nothing"
migrate_target_prepare_secrets
[[ "${SITE_ENV_DBPASS[$g:staging]}" =~ ^[0-9a-f]{32}$ ]] || fail "database password not rotated"
[[ "${SITE_ENV_DBPASS[$g:staging]}" != "${SITE_ENV_DBPASS[$g:production]}" ]] || fail "shared database password"
[[ "${SITE_ENV_DEPLOY_TOKEN[$g:staging]}" =~ ^[0-9a-f]{64}$ ]] || fail "deploy token not rotated"
[[ "${SITE_GROUP_HTPASS[$g]}" =~ ^[0-9a-f]{16}$ && "${SITE_GROUP_HTPASS[static.org]}" =~ ^[0-9a-f]{16}$ ]] \
  || fail "Basic auth password not rotated"
assert_eq example "${SITE_GROUP_HTUSER[$g]}"
for name in "${_SITES_SALT_NAMES[@]}"; do
  assert_eq "new-$name #\$&" "${SITE_GROUP_SALT[$g:$name]}"
done
assert_eq S3cret-admin "$MYSQL_CNF_PASSWORD"
assert_eq 2 "$(wc -l <"$SALT_LOG")" "one salt download per preparation"

# Two WordPress groups share one download; environments sharing an account share its password.
: >"$SALT_LOG"
fixture 1
MIGRATE_PAYLOAD[SITE_GROUP_WORDPRESS:static.org]=1 MIGRATE_PAYLOAD[SITE_GROUP_TABLE_PREFIX:static.org]=static_wp_
MIGRATE_PAYLOAD[SITE_GROUP_ENVIRONMENTS:static.org]=production
MIGRATE_PAYLOAD[SITE_ENV_DBNAME:static.org:production]=db_static
MIGRATE_PAYLOAD[SITE_ENV_DBUSER:static.org:production]=user_production
migrate_payload_load_arrays
migrate_target_prepare_secrets
assert_eq 1 "$(wc -l <"$SALT_LOG")"
assert_eq "${SITE_ENV_DBPASS[$g:production]}" "${SITE_ENV_DBPASS[static.org:production]}"

external() { # ROTATE
  local env
  fixture "$1"
  MIGRATE_PAYLOAD[MYSQL_MODE]=external MIGRATE_PAYLOAD[MYSQL_CNF_HOST]=db.example.net
  MIGRATE_PAYLOAD[MYSQL_CNF_PORT]=3307
  for env in production staging development; do MIGRATE_PAYLOAD[SITE_ENV_DBPASS:$g:$env]=S3cret-ext-$env; done
}
external 1
migrate_payload_load_arrays
migrate_target_prepare_secrets
assert_eq S3cret-ext-staging "${SITE_ENV_DBPASS[$g:staging]}"
assert_eq db.example.net:3307 "${SITE_ENV_DBHOST[$g:staging]}"

missing() { # ROTATE KEY
  local out rc=0
  "${3:-fixture}" "$1"
  unset "MIGRATE_PAYLOAD[$2]"
  migrate_payload_load_arrays
  out=$(migrate_target_prepare_secrets 2>&1) || rc=$?
  assert_eq 1 "$rc" "preparing without $2"
  assert_contains "$out" "$2"
  assert_not_contains "$out" S3cret
}
missing 0 "SITE_ENV_DBPASS:$g:staging"
missing 0 "SITE_ENV_DEPLOY_TOKEN:$g:staging"
missing 0 "SITE_GROUP_HTPASS:static.org"
missing 0 "SITE_GROUP_SALT:$g:AUTH_KEY"
missing 1 "SITE_ENV_DBPASS:$g:staging" external

# --- Pre-auth key prompt ---

USE_TAILNET=1 TAILNET_AUTH_KEY=""
printf 'bad key\ntskey-S3cret-123456\n' >"$work/answers"
migrate_target_prompt_tailnet_authkey <"$work/answers" >"$work/prompt.out" 2>&1
assert_eq tskey-S3cret-123456 "$TAILNET_AUTH_KEY"
assert_not_contains "$(<"$work/prompt.out")" S3cret
assert_exit_code 1 migrate_target_prompt_tailnet_authkey </dev/null >/dev/null 2>&1

# --- Provisioning flow ---

# Run the whole sequence over the loaded fixture; every system step only appends to $work/$1/calls.
provision() { ( # NAME
  local dir="$work/$1"
  mkdir -p "$dir/vhosts" "$dir/www" "$dir/session/state"
  calls="$dir/calls" stdin="$dir/chpasswd.in"
  . scripts/lib/24.04/shared/release.sh
  . scripts/lib/24.04/setup/packages.sh
  note() { printf '%s\n' "$*" >>"$calls"; }
  for fn in packages_update_system system_apply_fresh system_apply_unattended_upgrades apache_apply_fresh \
    php_apply_fresh wpcli_apply_fresh mysql_apply_fresh modsecurity_apply_fresh security_apply_image_policy sizing_compute \
    cron_apply_certbot_logrotate cron_apply_logrotate migrate_maintenance_enable a2dissite a2ensite apache2ctl \
    systemctl; do
    eval "$fn() { note $fn \"\$@\"; }"
  done
  migrate_require_root() { :; }
  assets_apply() { note "assets_apply dry=$ENGINE_DRY_RUN"; }
  packages_install_missing() { note "packages $*"; }
  write_features_env() { note "features $2"; }
  snap() { note "snap $*"; }
  ln() { :; }
  hostname() { :; }
  secure_site_logs() { mkdir -p "$1/logs"; }
  mysql_initialize_root_credentials_value() { note mysql_root_init; }
  mysql_configure_external_connection_values() { note "external $1 $2 $3 ${5:-}"; }
  mysql() { note "mysql $*"; return "${FAKE_MYSQL_RC:-0}"; }
  mysql_site_provision_database() {
    note "db $1 ${dbnames[$1]} ${dbusers[$1]}@$MYSQL_ACCOUNT_HOST pass=${dbpasss[$1]:+set}"
  }
  security_apply_fresh() {
    note "security_apply_fresh noninteractive=${TAILNET_NONINTERACTIVE:-0} name=${TAILNET_HOSTNAME:-}"
  }
  chpasswd() { note "chpasswd $*"; cat >"$stdin"; }
  cron_apply_crontab() { note cron_apply_crontab; return 1; }
  MIGRATE_TARGET_DIR="$dir/session" SETUP_DIR="" LOG_FILE=""
  SETUP_PARENT_DIR=$dir SITE_ROOT="$dir/www" MIGRATE_APACHE_SITES_DIR="$dir/vhosts"
  MIGRATE_WEB_OWNER=$MIGRATE_WPCLI_OWNER MIGRATE_WPCLI_CONFIG_DIR="$dir/wp-cli" MIGRATE_WPCLI_ENV="$dir/wpcli.env"
  MIGRATE_HOSTNAME_FILE="$dir/hostname" MIGRATE_TIMEZONE_FILE="$dir/timezone" MIGRATE_HOSTS_FILE="$dir/hosts"
  MIGRATE_ROOT_AUTHORIZED_KEYS="$dir/ssh/authorized_keys"
  SBIN_DIR="$dir/sbin" LIB_DIR="$dir/lib"
  migrate_target_provision
); }
line_of() { grep -n -m1 -- "$2" "$1" | cut -d: -f1; }

fixture 0
provision local >"$work/local.out" 2>&1 || fail "local provisioning failed: $(<"$work/local.out")"
calls=$(<"$work/local/calls")
assert_contains "$calls" 'assets_apply dry=0'
assert_eq "$(printf 'packages %s\n' 'curl ' rsync 'unattended-upgrades' 'apache2 ' 'imagemagick ' 'mysql-server mysql-client')" \
  "$(grep '^packages ' "$work/local/calls" | sed -E 's/^(packages (curl|apache2|imagemagick) ).*/\1/')"
assert_contains "$calls" 'snap install --classic certbot'
previous=0
for step in assets_apply packages_update_system 'packages curl' 'snap install' 'packages mysql' sizing_compute \
  system_apply_fresh system_apply_unattended_upgrades 'features 1' migrate_maintenance_enable apache_apply_fresh \
  php_apply_fresh wpcli_apply_fresh mysql_apply_fresh mysql_root_init 'db production' security_apply_image_policy \
  modsecurity_apply_fresh security_apply_fresh cron_apply_certbot_logrotate cron_apply_logrotate a2ensite; do
  at=$(line_of "$work/local/calls" "^$step")
  [[ -n "$at" ]] && (( at > previous )) || fail "step missing or out of order: $step"
  previous=$at
done
assert_not_contains "$calls" cron_apply_crontab
assert_contains "$calls" 'db staging db_staging user_staging@localhost pass=set'
assert_eq 3 "$(grep -c '^db ' "$work/local/calls")" "only WordPress environments get databases"
assert_contains "$calls" 'security_apply_fresh noninteractive=0'
assert_contains "$calls" 'chpasswd -e'
assert_eq 'root:$6$salt$roothash' "$(<"$work/local/chpasswd.in")"
assert_eq "$pubkey" "$(<"$work/local/ssh/authorized_keys")"
assert_file_mode "$work/local/ssh/authorized_keys" 600
assert_file_mode "$work/local/ssh" 700
for domain in $g stg.$g dev.$g static.org; do
  assert_contains "$calls" "a2ensite $domain"
  [[ -d "$work/local/www/$domain/public_html" ]] || fail "missing site directory for $domain"
done
assert_contains "$(<"$work/local/vhosts/$g.conf")" "DocumentRoot $work/local/www/$g/public_html/"
assert_contains "$(<"$work/local/vhosts/$g.conf")" 'maintenance.conf'
assert_file_mode "$work/local/vhosts/$g.conf" 644
assert_contains "$(<"$work/local/wp-cli/config.yml")" '/usr/local/lib/lyquix/wp/wp-cli-bootstrap.php'
assert_eq install-complete "$(<"$work/local/session/state/milestone")"
assert_eq active "$(<"$work/local/session/state/maintenance")"
log=("$work"/local/lamp-setup-*/lamp-ubuntu.log)
assert_file_mode "${log[0]}" 600
assert_file_mode "${log[0]%/*}" 700
assert_not_contains "$(<"$work/local.out")$(<"${log[0]}")$calls" S3cret
assert_not_contains "$(<"$work/local.out")$(<"${log[0]}")$calls" roothash

# External MySQL with a tailnet and no WordPress config directory left behind.
external 1
MIGRATE_PAYLOAD[USE_TAILNET]=1
MIGRATE_PAYLOAD[TAILNET_LOGIN_SERVER]=https://hs.example.com
MIGRATE_PAYLOAD[TAILNET_CIDR4]=100.64.0.0/10 MIGRATE_PAYLOAD[TAILNET_CIDR6]=fd7a:115c:a1e0::/48
MIGRATE_PAYLOAD[TAILNET_USER]=devs MIGRATE_PAYLOAD[TAILNET_KEYS]=$pubkey
MIGRATE_PAYLOAD[TAILNET_USER_PASSWORD_HASH]='$6$salt$userhash'
provision external <<<'tskey-S3cret-123456' >"$work/external.out" 2>&1 \
  || fail "external provisioning failed: $(<"$work/external.out")"
calls=$(<"$work/external/calls")
assert_contains "$(<"$work/external.out")" \
  'External MySQL: database contents are not migrated and database passwords are not rotated.'
assert_contains "$calls" 'external db.example.net 3307 root --no-verify'
assert_eq 1 "$(grep -c '^mysql ' "$work/external/calls")" "only the connection check reaches the external server"
assert_contains "$calls" '-e SELECT 1'
assert_not_contains "$(<"$work/external.out")" 'cannot connect to the external MySQL server'
assert_contains "$calls" 'packages mysql-client'
assert_not_contains "$calls" mysql-server
assert_not_contains "$calls" 'db production'
assert_not_contains "$calls" mysql_root_init
assert_not_contains "$calls" chpasswd
assert_not_contains "$calls" cron_apply_crontab
assert_contains "$calls" 'security_apply_fresh noninteractive=1 name=web01-migrate'
assert_eq web01 "$(<"$work/external/session/state/tailnet_rename_to")"
assert_not_contains "$(<"$work/external.out")$calls" S3cret

# An external server that does not admit this host yet is a warning kept for the cutover, not a failure.
external 0
out=$(FAKE_MYSQL_RC=1 provision unreachable 2>&1) || fail "unreachable external MySQL stopped provisioning: $out"
assert_contains "$out" 'WARNING: cannot connect to the external MySQL server db.example.net:3307'
assert_eq install-complete "$(<"$work/unreachable/session/state/milestone")"
assert_not_contains "$(<"$work/unreachable/calls")" 'db production'
(
  WARNINGS=(other) MYSQL_CNF_HOST=db.example.net MYSQL_CNF_PORT=3307 MIGRATE_MYSQL_BIN=false
  _migrate_target_check_external_mysql 2>/dev/null
  _migrate_target_check_external_mysql 2>/dev/null
  assert_eq 2 "${#WARNINGS[@]}" "repeated warning"
  assert_contains "$(_migrate_target_print_warnings)" 'cannot connect to the external MySQL server db.example.net:3307'
  MIGRATE_MYSQL_BIN=true _migrate_target_check_external_mysql
  assert_eq other "${WARNINGS[*]}" "resolved warning"
)

# A failed step stops the run before any site is served and without the milestone.
fixture 0
MIGRATE_PAYLOAD[TIMEZONE]=No/Such_Zone
assert_exit_code 1 provision failed >"$work/failed.out" 2>&1
assert_not_contains "$(<"$work/failed/calls")" a2ensite
[[ ! -e "$work/failed/session/state/milestone" ]] || fail "failed provisioning was marked complete"

mod=$(<scripts/lib/24.04/migrate/target.sh)
assert_contains "$mod" 'mysql_configure_external_connection_values'
assert_contains "$mod" 'External MySQL: database contents are not migrated'
assert_contains "$mod" 'TAILNET_NONINTERACTIVE=1'
assert_contains "$mod" 'cron_apply_crontab'
echo "PASS: migrate target provision"
