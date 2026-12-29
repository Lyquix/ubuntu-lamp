#!/usr/bin/env bash
# Version: 6.0.0
# Tests for the target side of a site migration after provisioning: data copy, generated site bundle, final sync,
# cutover confirmation, completion, failure reporting and resume. Everything runs unprivileged in a temp directory
# with ssh, rsync, mysql and the system commands replaced by stubs.
set -Eeuo pipefail
cd "$(dirname "$0")/.."
repo=$PWD
. tests/lib.sh
. scripts/lib/24.04/shared/common.sh
. scripts/lib/24.04/migrate/common.sh
. scripts/lib/24.04/migrate/target.sh

command -v php >/dev/null || skip "php is required to render the site bundle"

work=$(mktemp -d); trap 'rm -rf "$work"' EXIT
export MIGRATE_STATE_ROOT="$work/state" MIGRATE_LOCK_FILE="$work/lock"
export MAINTENANCE_CONF="$work/maintenance.conf" MAINTENANCE_CONF_DISABLED="$work/maintenance.conf.disabled"
MAINTENANCE_PAGE="$work/maintenance.html"
export STUB_LOG="$work/log" STUB_DIR="$work/stub"
mkdir -p "$work/bin" "$STUB_DIR"
me="$(id -un):$(id -gn)"

# --- Stubs ---

stub() { # NAME [BODY]
  printf '#!/usr/bin/env bash\nprintf "%%s %%s\\n" %s "$*" >>"$STUB_LOG"\n%s\n' "$1" "${2:-exit 0}" >"$work/bin/$1"
  chmod +x "$work/bin/$1"
}
stub apache2ctl '[[ "$1" == -M ]] || exit 0
printf " security2_module (shared)\n ssl_module (shared)\n" | grep -v "$(cat "$STUB_DIR/no-module" 2>/dev/null || echo none)"'
stub sshd '[[ ! -f "$STUB_DIR/sshd-bad" ]]'
stub fail2ban-client '[[ ! -f "$STUB_DIR/fail2ban-bad" ]]'
stub systemctl '[[ "$1" != is-active ]] || { [[ "$*" != *certbot* ]] || { [[ -f "$STUB_DIR/certbot-stuck" ]]; exit; }
  [[ "$*" != *"$(cat "$STUB_DIR/inactive" 2>/dev/null || echo none)"* ]] || exit 3; }'
stub service
stub crontab
stub a2ensite
stub php-fpm8.3
stub htpasswd 'read -r _; printf "%s:hash\n" "${@: -1}" >"${@: -2:1}"'
stub curl 'if [[ "$*" == *php-git-deploy* ]]; then echo "<?php" >"${@: -1}"; else cat "$STUB_DIR/smoke" 2>/dev/null || printf 503; fi'
stub mysql 'if [[ "$*" == *" -e "* ]]; then [[ ! -f "$STUB_DIR/db-down" ]]; else cat >>"$STUB_DIR/imported.sql"; fi'
# The gateway: the command is the last argument.
stub ssh 'cmd=${!#}
printf "%s\n" "$cmd" >>"$STUB_DIR/commands"
[[ ! -f "$STUB_DIR/ssh-down" ]] || exit 255
if [[ "$cmd" == *" state-get "* && -f "$STUB_DIR/link-down" ]]; then echo "ssh: Connection timed out" >&2; exit 255; fi
case "$cmd" in
  "site-migrate-gateway state-get final-sync-ready") [[ ! -f "$STUB_DIR/not-ready" ]] || exit 1; printf ready ;;
  "site-migrate-gateway state-get failed") cat "$STUB_DIR/source-failed" 2>/dev/null ;;
  "site-migrate-gateway payload-get databases.sql") printf -- "-- dump\n" ;;
esac'
# Copies nothing but creates what the caller checks for after copying a single file.
stub rsync '[[ ! -f "$STUB_DIR/rsync-fails" || "${@: -2:1}" != *"$(<"$STUB_DIR/rsync-fails")" ]] || exit 23
printf "%s\n" "${MIGRATE_GATEWAY_TOKEN:-}" >"$STUB_DIR/rsync.token"
src=${@: -2:1} dest=${@: -1}
if [[ "$src" != */ ]]; then printf "copied %s\n" "${src#*:}" >"$dest"; fi'

export PATH="$work/bin:$PATH" MIGRATE_SSHD_RUN_DIR="$work/run-sshd" MIGRATE_WWW_HOME=/var/www FIREWALL_RULES_DIR="$work/iptables"
mkdir -p "$FIREWALL_RULES_DIR"
for family in 4 6; do printf '*filter\n' >"$FIREWALL_RULES_DIR/rules.v$family"; done

# --- Resume ---

session() { # ID MILESTONE [MAINTENANCE]
  local dir="$work/state/$1"
  mkdir -p "$dir/state" "$dir/control/source" "$dir/control/target"
  migrate_state_set "$dir" role target
  migrate_state_set "$dir" status active
  migrate_state_set "$dir" milestone "$2"
  [[ -z "${3:-}" ]] || migrate_state_set "$dir" maintenance "$3"
}
# Resume in a fresh shell, as the launcher does, with no manifest, payload or connection state.
resume() { # ID [env assignments...]
  local dir="$work/state/$1"
  shift
  env LYQUIX_SETUP_VERSION=6.0.0 MIGRATE_SKIP_CRON_RENDER=1 SETUP_ENV_OWNER="$me" SETUP_ENV_FILE="$work/setup.env" \
    MIGRATE_SSH_BIN="$work/absent-ssh" CONFIGURE_WORDPRESS=1 MYSQL_MODE=local USE_TAILNET=0 DEPLOY_ENABLED=1 "$@" \
    bash -c 'export LYQUIX_ENTRYPOINT=1; . scripts/lib/24.04/shared/common.sh; . scripts/lib/24.04/migrate/common.sh
      . scripts/lib/24.04/migrate/target.sh; migrate_target_resume "$1"' _ "$dir"
}

session t1 ready-for-cutover disabled
migrate_state_set "$work/state/t1" certbot_timer_held 1
migrate_state_set "$work/state/t1" tailnet_rename_to web01
printf 'x' >"$work/state/t1/manifest.password"
printf 'x' >"$work/state/t1/databases.sql"
migrate_state_set "$work/state/t1" token x
out=$(printf 'n\n' | resume t1)
assert_eq active "$(migrate_state_get "$work/state/t1" status)" "declined cutover confirmation"
[[ ! -e "$work/setup.env" ]] || fail "setup.env written without confirmation"
: >"$STUB_LOG"
out=$(printf 'y\n' | resume t1)
assert_eq complete "$(migrate_state_get "$work/state/t1" status)"
assert_eq complete "$(migrate_state_get "$work/state/t1" milestone)"
assert_eq $'SETUP_VERSION=6.0.0\nCONFIGURE_WORDPRESS=1\nMYSQL_MODE=local\nUSE_TAILNET=0\nDEPLOY_ENABLED=1' \
  "$(<"$work/setup.env")"
assert_file_mode "$work/setup.env" 600
assert_eq "$me" "$(stat -c '%U:%G' "$work/setup.env")"
for name in manifest.password databases.sql state/token; do
  [[ ! -e "$work/state/t1/$name" ]] || fail "temporary file kept: $name"
done
assert_contains "$out" 'site repository'
assert_contains "$out" 'rollback'
assert_contains "$out" 'web01'
assert_not_contains "$(<"$STUB_LOG")" ssh
assert_not_contains "$(<"$STUB_LOG")" crontab
assert_contains "$(<"$STUB_LOG")" 'systemctl unmask snap.certbot.renew.timer'
assert_contains "$(<"$STUB_LOG")" 'systemctl start snap.certbot.renew.timer'

: >"$STUB_LOG"
out=$(resume t1 </dev/null)
assert_contains "$out" 'already complete'
assert_eq '' "$(<"$STUB_LOG")" "a completed session changed the system"

# Scheduled work is enabled when not skipped; state keys win over the environment.
session t3 final-sync-done active
migrate_state_set "$work/state/t3" mysql_mode external
migrate_state_set "$work/state/t3" certbot_timer_held 1
printf 'conf\n' >"$MAINTENANCE_CONF"
: >"$STUB_LOG"
( cron_apply_crontab() { printf 'cron_apply_crontab dry=%s mode=%s wp=%s\n' "$ENGINE_DRY_RUN" "$MYSQL_MODE" \
    "$CONFIGURE_WORDPRESS" >>"$STUB_LOG"; }
  export MIGRATE_SKIP_CRON_RENDER=0 SETUP_ENV_OWNER="$me" SETUP_ENV_FILE="$work/setup.env"
  SETUP_ENV_OWNER=$me LYQUIX_SETUP_VERSION=6.0.0 CONFIGURE_WORDPRESS=0 MYSQL_MODE=local
  migrate_target_resume "$work/state/t3" <<<$'y\ny' >/dev/null )
assert_contains "$(<"$STUB_LOG")" 'cron_apply_crontab dry=0 mode=external wp=0'
assert_contains "$(<"$STUB_LOG")" 'systemctl unmask snap.certbot.renew.timer'
assert_contains "$(<"$STUB_LOG")" 'systemctl start snap.certbot.renew.timer'
[[ ! -e "$MAINTENANCE_CONF" && -f "$MAINTENANCE_CONF_DISABLED" ]] || fail "maintenance not disabled on resume"
assert_eq complete "$(migrate_state_get "$work/state/t3" status)"
assert_contains "$(<"$work/setup.env")" 'MYSQL_MODE=external'

# A failed scheduled-work step leaves the session to be resumed again.
session t4 cutover-verified disabled
( cron_apply_crontab() { return 1; }
  export SETUP_ENV_FILE="$work/setup.env.t4"
  SETUP_ENV_OWNER=$me LYQUIX_SETUP_VERSION=6.0.0
  assert_exit_code 1 migrate_target_resume "$work/state/t4" <<<y >/dev/null 2>&1 )
assert_eq active "$(migrate_state_get "$work/state/t4" status)"

# With maintenance still on, resume disables it first and only then asks about the cutover.
still_on() { # ID ANSWERS [env assignments...]
  local id=$1 answers=$2
  shift 2
  rm -f "$MAINTENANCE_CONF_DISABLED" "$work/setup.env"
  printf 'conf\n' >"$MAINTENANCE_CONF"
  [[ -d "$work/state/$id" ]] || session "$id" final-sync-done active
  : >"$STUB_LOG"
  out=$(printf "$answers" | resume "$id" MIGRATE_SKIP_CRON_RENDER=0 MIGRATE_SSH_BIN="$work/bin/ssh" \
    TEMPLATE_DIR="$repo/templates/24.04" "$@" 2>&1) || fail "resume $id failed: $out"
}
untouched() { # ID
  assert_eq active "$(migrate_state_get "$work/state/$1" status)"
  [[ ! -e "$work/setup.env" ]] || fail "setup.env written for $1"
  assert_not_contains "$(<"$STUB_LOG")" crontab
  assert_not_contains "$(<"$STUB_LOG")" ssh
}
still_on m1 'n\n'
untouched m1
[[ -f "$MAINTENANCE_CONF" ]] || fail "maintenance disabled without confirmation"
assert_eq active "$(migrate_state_get "$work/state/m1" maintenance)"
assert_eq final-sync-done "$(migrate_state_get "$work/state/m1" milestone)"
assert_not_contains "$out" 'DNS'

still_on m2 'y\nn\n'
untouched m2
[[ ! -e "$MAINTENANCE_CONF" ]] || fail "maintenance still enabled"
assert_eq disabled "$(migrate_state_get "$work/state/m2" maintenance)"
assert_eq ready-for-cutover "$(migrate_state_get "$work/state/m2" milestone)"
assert_contains "$out" 'DNS'
assert_contains "$out" 'site-migrate.sh'

# The next run only needs the cutover confirmation: a single answer finishes it.
: >"$STUB_LOG"
out=$(printf 'y\n' | resume m2)
assert_eq complete "$(migrate_state_get "$work/state/m2" status)"

still_on m3 'y\ny\n'
assert_eq complete "$(migrate_state_get "$work/state/m3" status)"
assert_contains "$(<"$work/setup.env")" 'SETUP_VERSION=6.0.0'
assert_contains "$(<"$STUB_LOG")" 'crontab '
assert_not_contains "$(<"$STUB_LOG")" ssh
assert_contains "$out" 'site-migrate.sh'

# Without a recorded state, the configuration on disk decides.
session m4 final-sync-done
still_on m4 'n\n'
untouched m4
assert_contains "$(<"$MAINTENANCE_CONF")" conf
rm -f "$MAINTENANCE_CONF" "$work/setup.env"

# Pre-cutover sessions are never resumed, only removed on request.
session t2 install-complete active
printf 'n\n' | migrate_target_resume "$work/state/t2" >/dev/null 2>&1 || true
assert_eq active "$(migrate_state_get "$work/state/t2" status)"
printf 'secret' >"$work/state/t2/manifest.password"
ln -s "$work/state/t2" "$work/state/link"
assert_exit_code 1 migrate_target_resume "$work/state/link" <<<y >/dev/null 2>&1
mkdir -p "$work/outside/state"
migrate_state_set "$work/outside" role target; migrate_state_set "$work/outside" status active
assert_exit_code 1 migrate_target_resume "$work/outside" <<<y >/dev/null 2>&1
[[ -d "$work/state/t2" && -d "$work/outside" ]] || fail "removed an unsafe path"
out=$(migrate_target_resume "$work/state/t2" <<<y)
[[ ! -e "$work/state/t2" ]] || fail "pre-cutover state kept"
assert_contains "$out" 'partially configured'
rm "$work/state/link"

# --- Data copy and site bundle ---

. scripts/lib/24.04/setup/sites.sh
. scripts/lib/24.04/setup/mysql.sh
g=example.com
SITE_OWNER=$(id -un) SITE_GROUP=$(id -gn) WEB_USER=$(id -un) LOG_GROUP=$(id -gn)
TEMPLATE_DIR="$repo/templates/24.04"
PHP_VERSION=8.3

fixture() { # NAME MYSQL_MODE
  local env domain salt
  case_dir="$work/$1"
  root="$case_dir/root"
  dir="$work/state/$1"
  mkdir -p "$case_dir/setup" "$root/srv/www" "$root/etc/apache2/sites-available" "$root/etc/ssh"
  : >"$STUB_LOG"; : >"$STUB_DIR/commands"; rm -f "$STUB_DIR/imported.sql"
  migrate_state_init "$dir" target 6.0.0
  migrate_state_set "$dir" remote_host 203.0.113.5
  migrate_state_set "$dir" remote_port 41022
  migrate_state_set "$dir" remote_user lyquix-mig-0011aabb
  migrate_state_set "$dir" token S3cret-session
  migrate_state_set "$dir" maintenance active
  : >"$dir/known_hosts"
  migrate_target_write_askpass "$dir" S3cret-password
  MIGRATE_PAYLOAD=(
    [SETUP_VERSION]=6.0.0 [UBUNTU_RELEASE]=24.04 [CONFIGURE_WORDPRESS]=1 [MYSQL_MODE]=$2 [USE_TAILNET]=0
    [DEPLOY_ENABLED]=1 [ROTATE]=0 [HOSTNAME]=web01 [TIMEZONE]=Etc/UTC
    [MYSQL_CNF_HOST]=db.example.net [MYSQL_CNF_PORT]=3307 [MYSQL_CNF_USER]=root [MYSQL_CNF_PASSWORD]=S3cret-admin
    [SITE_GROUPS]="$g"$'\nstatic.org' [SITE_GROUP_COUNT]=2
    [SITE_GROUP_ENVIRONMENTS:$g]="production staging development"
    [SITE_GROUP_CANONICAL:$g]=www.$g [SITE_GROUP_WORDPRESS:$g]=1 [SITE_GROUP_TABLE_PREFIX:$g]=custom_wp_
    [SITE_GROUP_DEPLOY_ENABLED:$g]=1
    [SITE_GROUP_DEPLOY_DISABLED:$g]=true
    [SITE_GROUP_DEPLOY_REPO:$g]=git@github.com:acme/site.git [SITE_GROUP_HTUSER:$g]=example
    [SITE_GROUP_HTPASS:$g]=S3cret-basic
    [SITE_GROUP_ENVIRONMENTS:static.org]="production staging development" [SITE_GROUP_WORDPRESS:static.org]=0
    [SITE_GROUP_DEPLOY_ENABLED:static.org]=0 [SITE_GROUP_HTUSER:static.org]=static
    [SITE_GROUP_HTPASS:static.org]=S3cret-static
    [SITE_ENV_DOMAIN:static.org:production]=static.org [SITE_ENV_DOMAIN:static.org:staging]=stg.static.org
    [SITE_ENV_DOMAIN:static.org:development]=dev.static.org
    [SSL_VHOSTS]="/etc/apache2/sites-available/$g-le-ssl.conf|$g-le-ssl.conf"
    [SOURCE_PATHS]="$(printf '%s\n' /srv/www /etc/lyquix/site-sync.env /root/lyquix /etc/daily-backup.env \
      /etc/letsencrypt /var/log/lyquix /var/backups/lyquix /etc/ssh/ssh_host_ed25519_key \
      /etc/ssh/ssh_host_ed25519_key.pub "/etc/apache2/sites-available/$g-le-ssl.conf" \
      /var/www/.ssh/php-git-deploy_key /var/www/.ssh/php-git-deploy_key.pub /var/www/.ssh/known_hosts)"
  )
  for env in production staging development; do
    case $env in production) domain=$g ;; staging) domain=stg.$g ;; *) domain=dev.$g ;; esac
    MIGRATE_PAYLOAD[SITE_ENV_DOMAIN:$g:$env]=$domain
    MIGRATE_PAYLOAD[SITE_ENV_DBNAME:$g:$env]=db_$env
    MIGRATE_PAYLOAD[SITE_ENV_DBUSER:$g:$env]=user_$env
    MIGRATE_PAYLOAD[SITE_ENV_DBPASS:$g:$env]=S3cret-db-$env
    MIGRATE_PAYLOAD[SITE_ENV_DEPLOY_BRANCH:$g:$env]=$env
    MIGRATE_PAYLOAD[SITE_ENV_DEPLOY_TOKEN:$g:$env]=S3cret-token-$env
  done
  for salt in "${_SITES_SALT_NAMES[@]}"; do MIGRATE_PAYLOAD[SITE_GROUP_SALT:$g:$salt]="S3cret-salt-$salt"; done
  local key
  migrate_payload_begin "$dir/config.payload"
  for key in "${!MIGRATE_PAYLOAD[@]}"; do migrate_payload_add "$key" "${MIGRATE_PAYLOAD[$key]}"; done
  migrate_payload_end "$dir/config.payload"
}

# What provisioning leaves behind in the shell.
provisioned() {
  local group env domain
  migrate_payload_load_arrays
  migrate_target_prepare_secrets
  ENC_KEY=$(printf 'a%.0s' {1..64}) ENC_IV=$(printf 'b%.0s' {1..32})
  for group in "${SITE_GROUPS[@]}"; do
    for env in production staging development; do
      domain=${SITE_ENV_DOMAIN[$group:$env]}
      SITE_ENV_DOCROOT["$group:$env"]="$root/srv/www/$domain/public_html"
      mkdir -p "$root/srv/www/$domain/public_html"
    done
  done
}

pull() ( # [FUNCTION] -> runs pull_data, or FUNCTION, over the current fixture; output in $case_dir/out
  SITE_ROOT="$root/srv/www" SITES_WEB_ROOT="$root/srv/www" SITE_AUTH_DIR="$root/etc/lyquix/site-auth"
  MIGRATE_TARGET_ROOT=$root MIGRATE_WEB_OWNER=$me MIGRATE_ROOT_OWNER=$me MIGRATE_SYSTEMCTL_BIN="$work/bin/systemctl"
  MIGRATE_SSH_BIN="$work/bin/ssh" MIGRATE_RSYNC_BIN="$work/bin/rsync" MIGRATE_MYSQL_BIN="$work/bin/mysql"
  MIGRATE_CURL_BIN="$work/bin/curl" MYSQL_CNF="$case_dir/my.cnf" MIGRATE_PHP_FPM_BIN="$work/bin/php-fpm8.3"
  MIGRATE_WAIT_TIMEOUT=${WAIT_TIMEOUT:-1} MIGRATE_POLL_INTERVAL=0.1
  MIGRATE_TARGET_DIR=$dir SETUP_DIR="$case_dir/setup" LOG_FILE="$case_dir/setup/log"
  rc=0
  "${1:-migrate_target_pull_data}" "$dir" >"$case_dir/out" 2>&1 || rc=$?
  return "$rc"
)
# Line number of the first log line matching PATTERN.
line_of() { grep -n -m1 -- "$1" "$STUB_LOG" | cut -d: -f1; }
no_secrets() { # TEXT
  assert_not_contains "$1" S3cret
  assert_not_contains "$1" "$(printf 'a%.0s' {1..64})"
}

fixture local local
provisioned
pull || fail "pull failed: $(<"$case_dir/out")"
log=$(<"$STUB_LOG") commands=$(<"$STUB_DIR/commands")
assert_eq "$(printf 'site-migrate-gateway %s\n' 'state-set install-complete yes' 'payload-get databases.sql' \
  'state-set initial-copy-done yes' 'state-set ready-for-final-sync yes' 'state-get final-sync-ready' \
  'payload-get databases.sql' 'state-set final-sync-done yes')" "$commands"
assert_eq final-sync-done "$(migrate_state_get "$dir" milestone)"
assert_eq S3cret-session "$(<"$STUB_DIR/rsync.token")"
assert_file_mode "$dir/databases.sql" 600
assert_eq 2 "$(grep -c -- '-- dump' "$STUB_DIR/imported.sql")" "initial and final import"
assert_eq 6 "$(grep -c 'DROP DATABASE' "$STUB_LOG")"
no_secrets "$log$(<"$case_dir/out")$(<"$case_dir/setup/log")"

rsyncs=$(grep '^rsync ' "$STUB_LOG")
remote=lyquix-mig-0011aabb@203.0.113.5
for path in /srv/www/ /etc/lyquix/site-sync.env /root/lyquix/ /etc/daily-backup.env /etc/letsencrypt/ \
  /var/log/lyquix/ /var/backups/lyquix/ /etc/ssh/ssh_host_ed25519_key /etc/ssh/ssh_host_ed25519_key.pub \
  "/etc/apache2/sites-available/$g-le-ssl.conf"; do
  assert_contains "$rsyncs" "$remote:$path $root"
done
assert_not_contains "$rsyncs" lamp-setup
assert_not_contains "$rsyncs" /var/lib/lyquix
www=$(grep "$remote:/srv/www/ " <<<"$rsyncs")
assert_eq 2 "$(wc -l <<<"$www")"
assert_not_contains "$(head -n 1 <<<"$www")" --delete
assert_contains "$(tail -n 1 <<<"$www")" --delete
for exclude in $g/public_html/wp-config.php stg.$g/public_html/wp-secrets.php dev.$g/public_html/deploy.php $g/.htpasswd \
  static.org/public_html/.htaccess dev.static.org/.htpasswd; do
  assert_eq 2 "$(grep -cF -- "--exclude=/$exclude" <<<"$www")" "exclusion of $exclude"
done
# Nothing generates these for a site without WordPress and deploys, so they are copied.
assert_not_contains "$www" static.org/public_html/wp-config.php
assert_not_contains "$www" static.org/public_html/deploy.php
backups=$(grep "$remote:/var/backups/lyquix/ " <<<"$rsyncs")
assert_eq 2 "$(grep -c -- '--exclude=/site-sync --exclude=/update' <<<"$backups")"
assert_contains "$(tail -n 1 <<<"$backups")" --delete

# Certbot renewal is held before the certificates arrive; SSL vhosts are enabled after them.
assert_contains "$log" 'systemctl stop snap.certbot.renew.timer'
assert_contains "$log" 'systemctl disable snap.certbot.renew.timer'
assert_contains "$log" 'systemctl mask snap.certbot.renew.timer'
(( $(line_of 'systemctl stop snap.certbot') < $(line_of ':/etc/letsencrypt/') )) || fail "certbot held too late"
(( $(line_of ':/etc/letsencrypt/') < $(line_of "^a2ensite $g-le-ssl\$") )) || fail "vhost enabled too early"
(( $(line_of "^a2ensite $g-le-ssl\$") < $(line_of '^apache2ctl configtest') )) || fail "vhost not validated"
assert_eq 1 "$(migrate_state_get "$dir" certbot_timer_held)"
assert_file_mode "$root/etc/apache2/sites-available/$g-le-ssl.conf" 644
assert_file_mode "$root/etc/ssh/ssh_host_ed25519_key" 600
assert_file_mode "$root/etc/ssh/ssh_host_ed25519_key.pub" 644
# The deploy key and its companions arrive before the site files that use them; absent ones are not requested.
ssh="$root/var/www/.ssh"
assert_file_mode "$ssh" 700
assert_file_mode "$ssh/php-git-deploy_key" 600
assert_file_mode "$ssh/php-git-deploy_key.pub" 644
assert_file_mode "$ssh/known_hosts" 644
assert_eq 'copied /var/www/.ssh/php-git-deploy_key' "$(<"$ssh/php-git-deploy_key")"
[[ ! -e "$ssh/config" ]] || fail "requested a file the source does not have"
(( $(line_of ':/var/www/.ssh/known_hosts') < $(line_of 'php-git-deploy/master') )) || fail "deploy key copied too late"
assert_not_contains "$(<"$case_dir/out")" 'no deploy key'
# The copied host keys are checked and activated.
(( $(line_of ':/etc/ssh/ssh_host_ed25519_key.pub') < $(line_of '^sshd -t') )) || fail "host keys not checked"
(( $(line_of '^sshd -t') < $(line_of '^systemctl reload ssh$') )) || fail "SSH not reloaded after the check"
assert_contains "$log" 'apache2ctl -M'
assert_contains "$log" 'fail2ban-client -t'
assert_contains "$log" 'systemctl is-active --quiet fail2ban'
assert_contains "$log" 'php-fpm8.3 -t'
assert_contains "$log" 'systemctl is-active --quiet mysql'
assert_contains "$log" "--resolve $g:80:127.0.0.1"
assert_contains "$log" "--resolve $g:443:127.0.0.1"
assert_not_contains "$log" 'stg.example.com:80'
assert_not_contains "$log" crontab

# The bundle is installed through the shared helpers and kept root-only in the setup directory.
for domain in $g stg.$g dev.$g; do
  for name in wp-config.php wp-secrets.php .htaccess deploy-config.php deploy.php; do
    assert_file_mode "$root/srv/www/$domain/public_html/$name" 440
  done
  assert_file_mode "$root/srv/www/$domain/.htpasswd" 640
  assert_file_mode "$root/srv/www/$domain/logs" 750
done
[[ ! -e "$root/srv/www/static.org/public_html/wp-config.php" ]] || fail "wp-config.php for a static site"
assert_file_mode "$root/srv/www/static.org/public_html/.htaccess" 440
assert_file_mode "$root/etc/lyquix/site-auth/stg.$g.env" 600
assert_file_mode "$case_dir/setup/$g" 700
assert_file_mode "$case_dir/setup/$g/wp-secrets.php" 600
assert_contains "$(<"$root/srv/www/$g/public_html/wp-config.php")" "\$table_prefix = 'custom_wp_';"
secrets=$(<"$root/srv/www/$g/public_html/wp-secrets.php")
deploy=$(<"$root/srv/www/$g/public_html/deploy-config.php")
no_secrets "$secrets$deploy"
assert_not_contains "$secrets" db.example.net
assert_contains "$deploy" "define('DISABLED', true);"
assert_contains "$(<"$case_dir/setup/$g/credentials.txt")" \
  "https://www.$g/deploy.php?t=S3cret-token-production&b=production"
assert_contains "$(<"$case_dir/out")" 'Update and commit the generated site files in each site repository'
assert_eq yes "$(migrate_state_get "$dir" repo_alert)"

# A local site always uses the local server, whatever host the source used.
fixture localhosts local
MIGRATE_PAYLOAD[SITE_ENV_DBHOST:$g:staging]=old-db.example.net
provisioned
pull || fail "pull failed: $(<"$case_dir/out")"
secrets=$(<"$root/srv/www/$g/public_html/wp-secrets.php")
assert_contains "$secrets" localhost
assert_not_contains "$secrets" old-db.example.net

# External MySQL keeps each environment's own database host.
fixture hosts external
for env in production staging development; do
  MIGRATE_PAYLOAD[SITE_ENV_DBHOST:$g:$env]=$env-db.example.net:3310
done
provisioned
pull || fail "pull failed: $(<"$case_dir/out")"
for domain in $g stg.$g dev.$g; do
  secrets=$(<"$root/srv/www/$domain/public_html/wp-secrets.php")
  for env in production staging development; do
    assert_contains "$secrets" "$env-db.example.net:3310"
  done
  assert_not_contains "$secrets" db.example.net:3307
done

# External MySQL: nothing is dumped, imported or requested from the applications.
fixture external external
provisioned
: >"$STUB_DIR/db-down"
pull || fail "external pull failed: $(<"$case_dir/out")"
rm "$STUB_DIR/db-down"
assert_not_contains "$(<"$STUB_DIR/commands")" 'databases.sql'
[[ ! -e "$STUB_DIR/imported.sql" && ! -e "$dir/databases.sql" ]] || fail "external database transferred"
assert_not_contains "$(<"$STUB_LOG")" DROP
assert_not_contains "$(<"$STUB_LOG")" '--resolve'
assert_not_contains "$(<"$STUB_LOG")" 'is-active --quiet mysql'
assert_contains "$(<"$STUB_LOG")" '-e SELECT 1'
assert_contains "$(<"$case_dir/out")" \
  'External MySQL: database contents are not migrated and database passwords are not rotated.'
assert_contains "$(<"$case_dir/out")" 'cannot connect to the external MySQL server'

# Failures stop before the milestones they would falsify.
refused() { # NAME EXPECTED_MESSAGE
  assert_exit_code 1 pull
  assert_contains "$(<"$case_dir/out")" "$2"
  assert_not_contains "$(<"$STUB_DIR/commands")" final-sync-done
  no_secrets "$(<"$case_dir/out")"
}
for record in "/etc/apache2/sites-available/$g-le-ssl.conf" '../x.conf|x.conf' "/etc/x.conf|../x.conf" \
  "/etc/apache2/sites-available/$g-le-ssl.conf|$g.conf" "/etc/apache2/sites-available/$g-le-ssl.conf|a b.conf" \
  "/etc/shadow|x.conf" "/etc/apache2/sites-available/$g-le-ssl.conf|x.conf|y"; do
  rm -rf "$work/badssl" "$work/state/badssl"
  fixture badssl local
  MIGRATE_PAYLOAD[SSL_VHOSTS]=$record
  provisioned
  refused badssl 'SSL vhost'
  assert_not_contains "$(<"$STUB_LOG")" rsync
done
fixture rsyncfail local
provisioned
printf '/etc/letsencrypt/' >"$STUB_DIR/rsync-fails"
refused rsyncfail '/etc/letsencrypt/'
assert_not_contains "$(<"$STUB_DIR/commands")" initial-copy-done
rm "$STUB_DIR/rsync-fails"
fixture symlink local
provisioned
mkdir -p "$work/elsewhere"
ln -s "$work/elsewhere" "$root/etc/letsencrypt"
refused symlink 'symlink'
fixture nosync local
provisioned
: >"$STUB_DIR/not-ready"
refused nosync 'timed out'
assert_contains "$(<"$STUB_DIR/commands")" ready-for-final-sync
fixture sourcefailed local
provisioned
printf 'source-failed' >"$STUB_DIR/source-failed"
refused sourcefailed 'the source server reported that the migration failed: source-failed'
rm "$STUB_DIR/not-ready" "$STUB_DIR/source-failed"
fixture linkdown local
provisioned
: >"$STUB_DIR/link-down"
WAIT_TIMEOUT=60 MIGRATE_REMOTE_FAILURE_LIMIT=2 refused linkdown 'lost the connection to the source server while waiting for final-sync-ready (ssh: Connection timed out)'
assert_eq 2 "$(grep -c state-get "$STUB_DIR/commands")"
rm "$STUB_DIR/link-down"
fixture inactive local
provisioned
printf apache2 >"$STUB_DIR/inactive"
refused inactive 'apache2'
rm "$STUB_DIR/inactive"

# Any failed validation check stops the migration before the cutover, like the inactive service above.
fixture validation local
provisioned
pull _migrate_target_validate || fail "validation failed: $(<"$case_dir/out")"
invalid() { # STUB_FILE CONTENT EXPECTED_MESSAGE
  printf '%s' "$2" >"$STUB_DIR/$1"
  assert_exit_code 1 pull _migrate_target_validate
  assert_contains "$(<"$case_dir/out")" "$3"
  rm "$STUB_DIR/$1"
}
invalid no-module security2 'ModSecurity is not loaded'
invalid no-module ssl_module 'the SSL module is not loaded'
invalid fail2ban-bad '' 'validation failed: fail2ban'
invalid inactive fail2ban 'fail2ban is not active'
invalid sshd-bad '' 'validation failed: SSH configuration'
for code in 200 301 403 500 000; do invalid smoke "$code" "returned $code instead of the maintenance page"; done
for family in 4 6; do
  : >"$FIREWALL_RULES_DIR/rules.v$family"
  assert_exit_code 1 pull _migrate_target_validate
  assert_contains "$(<"$case_dir/out")" "no saved IPv$family firewall rules"
  printf '*filter\n' >"$FIREWALL_RULES_DIR/rules.v$family"
done

# Host keys that sshd rejects are never activated.
fixture badkeys local
provisioned
: >"$STUB_DIR/sshd-bad"
refused badkeys 'sshd rejects its configuration with the copied SSH host keys'
assert_not_contains "$(<"$STUB_LOG")" 'systemctl reload ssh'
rm "$STUB_DIR/sshd-bad"

# Deploys without a key are only announced; a symlinked .ssh directory is refused.
fixture nokey local
MIGRATE_PAYLOAD[SOURCE_PATHS]=$(grep -v /var/www/ <<<"${MIGRATE_PAYLOAD[SOURCE_PATHS]}")
provisioned
pull || fail "pull failed: $(<"$case_dir/out")"
assert_contains "$(<"$case_dir/out")" 'WARNING: the source has no deploy key'
[[ ! -e "$root/var/www" ]] || fail "created a deploy directory without files"
fixture linkedkey local
provisioned
mkdir -p "$root/var/www"
ln -s "$work/elsewhere" "$root/var/www/.ssh"
refused linkedkey 'refusing to write through a symlink'
[[ -z "$(ls -A "$work/elsewhere")" ]] || fail "wrote through a symlink"
fixture partial local
provisioned
unset 'SITE_ENV_DOMAIN[static.org:staging]'
refused partial 'static.org'

# A renewal timer that cannot be stopped is reported before the cutover.
fixture stuck local
provisioned
: >"$STUB_DIR/certbot-stuck"
pull || fail "pull failed: $(<"$case_dir/out")"
rm "$STUB_DIR/certbot-stuck"
assert_contains "$(<"$case_dir/out")" 'certificate renewal is not held'

# --- Disabling maintenance and cutover confirmation ---

cutover() ( # NAME ANSWERS
  fixture "$1" local
  migrate_state_set "$dir" milestone final-sync-done
  printf 'conf\n' >"$MAINTENANCE_CONF"; rm -f "$MAINTENANCE_CONF_DISABLED"
  MIGRATE_SSH_BIN="$work/bin/ssh" MIGRATE_TARGET_DIR=$dir LOG_FILE=""
  rc=0
  printf "$2" | migrate_target_disable_maintenance_confirmed >"$case_dir/out" 2>&1 || rc=$?
  printf '%s\n' "$rc" >"$case_dir/rc"
)
state() { migrate_state_get "$work/state/$1" "$2"; }

cutover keep 'n\n'
assert_eq 1 "$(<"$work/keep/rc")"
[[ -f "$MAINTENANCE_CONF" ]] || fail "maintenance disabled without confirmation"
assert_eq active "$(state keep maintenance)"
assert_eq active "$(state keep status)"
assert_eq '' "$(<"$STUB_DIR/commands")"

cutover unverified '\nn\n'
assert_eq 1 "$(<"$work/unverified/rc")"
[[ ! -e "$MAINTENANCE_CONF" ]] || fail "maintenance still enabled"
assert_eq disabled "$(state unverified maintenance)"
assert_eq ready-for-cutover "$(state unverified milestone)"
assert_eq 'site-migrate-gateway state-set ready-for-cutover yes' "$(<"$STUB_DIR/commands")"
assert_contains "$(<"$work/unverified/out")" 'DNS'

cutover verified 'y\ny\n'
assert_eq 0 "$(<"$work/verified/rc")"
assert_eq 'site-migrate-gateway state-set cutover-verified yes' "$(tail -n 1 "$STUB_DIR/commands")"

: >"$STUB_DIR/ssh-down"
cutover lost 'y\ny\n'
rm "$STUB_DIR/ssh-down"
assert_eq 0 "$(<"$work/lost/rc")"
assert_contains "$(<"$work/lost/out")" 'site-migrate.sh'

# --- Failure reporting from the manifest flow ---

flow() ( # NAME SETUP_CODE
  fixture "$1" local
  : >"$STUB_DIR/commands"
  MIGRATE_SSH_BIN="$work/bin/ssh" LOG_FILE=""
  trap 'echo previous-exit >>"$case_dir/out"' EXIT
  migrate_require_root() { :; }
  migrate_target_preflight() { MIGRATE_TARGET_DIR=$dir; }
  migrate_target_provision() { :; }
  migrate_target_pull_data() { migrate_state_mark "$1" final-sync-done; }
  migrate_target_disable_maintenance_confirmed() { :; }
  migrate_target_finalize() { echo finalized; }
  eval "$2"
  rc=0
  migrate_target_main manifest x >>"$case_dir/out" 2>&1 || rc=$?
  printf '%s\n' "$rc" >"$case_dir/rc"
)
reported() { grep -E 'state-set (failed|aborted)' "$STUB_DIR/commands" | sed 's/^site-migrate-gateway state-set //' || true; }

flow ok ':' || true
assert_eq 0 "$(<"$work/ok/rc")"
assert_eq '' "$(reported)"
assert_eq $'finalized\nprevious-exit' "$(<"$work/ok/out")" "the caller's exit handler is kept"
flow noprov 'migrate_target_provision() { return 1; }'
assert_eq 'failed provision-failed' "$(reported)"
assert_contains "$(<"$work/noprov/out")" 'rebuild'
flow nopull 'migrate_target_pull_data() { return 1; }'
assert_eq 'failed sync-failed' "$(reported)"
assert_eq active "$(state nopull status)"
flow died 'migrate_target_provision() { die boom; }' && fail "die did not exit"
assert_eq 'failed provision-failed' "$(reported)"
assert_contains "$(<"$work/died/out")" 'previous-exit'
flow killed 'migrate_target_pull_data() { kill -INT "$BASHPID"; }' && fail "interrupt did not exit"
assert_eq 'aborted interrupted' "$(reported)"
flow declined 'migrate_target_disable_maintenance_confirmed() { return 1; }'
assert_eq 1 "$(<"$work/declined/rc")"
assert_eq '' "$(reported)" "cutover phase is not reported as failed"

echo "PASS: migrate target complete"
