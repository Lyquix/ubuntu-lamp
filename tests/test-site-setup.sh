#!/usr/bin/env bash
# Version: 6.0.0
# Proves site-setup.sh can add another site to a running server without weakening it: domains are normalised and
# checked for duplicates, the encryption key is reused or entered but never invented when files are skipped,
# generated files come from templates and are installed root-owned, and the database password never reaches argv.
#
# Needs: bash, php (encrypt_value/render_template) and openssl. curl and htpasswd are stubs and all paths are under
# a temp directory, so no root or network is required.
set -Eeuo pipefail
cd "$(dirname "$0")/.."
. tests/lib.sh

script=$(<scripts/sbin/24.04/site-setup.sh)

assert_exit_code 0 bash -n scripts/sbin/24.04/site-setup.sh
# The canonical name is resolved once and reused by the vhost, the WordPress config and the generated redirects;
# hard-coding a host in any of those would make the www/bare-domain choice inconsistent between them.
sites_module=$(<scripts/lib/24.04/setup/sites.sh)
assert_contains "$script" 'resolve_canonical_hosts "$domain"'
assert_contains "$script" 'read -rp "Press ENTER to continue" || true'
assert_contains "$script" 'sites_render_vhost'
assert_contains "$script" 'sites_set_fresh_group "$domain" "$domain" "$stg_domain" "$dev_domain" "$canonical_host"'
assert_contains "$sites_module" "printf '\tServerName %s\n' \"\$canonical\""
assert_contains "$sites_module" "printf '\tServerAlias %s\n' \"\$alternate\""
assert_contains "$sites_module" "printf '\tSetEnv WPCONFIG_CANONICAL_HOST %s\n' \"\$canonical\""
assert_contains "$sites_module" 'PRODUCTION_CANONICAL="$canonical"'

# Shared library, error trap and shared logger (no local log_msg). Running on a provisioned server means using the
# installed library by default, while the override keeps a checkout and this test working.
assert_contains "$script" 'LIB_DIR=/usr/local/lib/lyquix'
assert_contains "$script" '. "$LIB_DIR/shared/common.sh"'
assert_contains "$script" 'trap trap_err ERR'

assert_contains "$script" 'SETUP_DIR=$(setup_dir_create)'
assert_not_contains "$script" '/srv/www/setup-'
if grep -nE '^log_msg\(\)|LOGMSG|trap .* DEBUG' scripts/sbin/24.04/site-setup.sh; then fail "old logger present"; fi

# Key guard: generate only when the key and IV exist (or were entered), never when they are missing. The old code
# had this test inverted and silently generated a new key when the configured one was absent, which would make
# every existing site's encrypted values undecryptable. SKIP_FILES must suppress generation as well: when the
# operator declines file creation, a fresh key has nowhere to go and would be thrown away.
assert_contains "$script" 'if [[ -z "$ENC_KEY" || -z "$ENC_IV" ]]; then'
assert_contains "$script" 'if [[ $SKIP_FILES -eq 0 ]]; then'
assert_contains "$script" '[[ "$ENC_KEY" =~ ^[0-9a-fA-F]{64}$ ]] || die "invalid ENC_KEY"'
assert_contains "$script" '[[ "$ENC_IV" =~ ^[0-9a-fA-F]{32}$ ]] || die "invalid ENC_IV"'
if grep -nE 'if \[ -z "\$ENC_KEY" \] \|\| \[ -z "\$ENC_IV" \]; then' scripts/sbin/24.04/site-setup.sh; then fail "inverted key guard present"; fi
assert_contains "$script" "awk '\$1==\"SetEnv\" && \$2==\"WPCONFIG_ENCKEY\""

# Generated files come from the shared sites templates/renderer
for name in wp-secrets.php wp-config.php deploy-config.php htaccess.base htaccess.404 htaccess.redirects htaccess.development htaccess.staging htaccess.production; do
  assert_contains "$sites_module" "$name.tpl"
done
assert_contains "$script" 'sites_bundle_render_to "$SETUP_DIR" "$domain" fresh'
assert_contains "$sites_module" '"$bundle/.htaccess" 0600'
if grep -nE "WP_SECRETS=|WP_CONFIG=|HTACCESS=|DEPLOYCONFIG=|openssl enc -aes-256-cbc|openssl rand -base64" scripts/sbin/24.04/site-setup.sh; then fail "inline generated file or legacy encryption present"; fi
assert_contains "$sites_module" 'token=$(rand_hex 32)'

# Development vhost uses the operator-chosen dev domain; the shared renderer receives all three domains.
assert_not_contains "$script" 'ServerName dev.$domain'
assert_not_contains "$script" '/srv/www/dev.$domain/'
assert_contains "$script" 'dev_domain="dev.$domain"'
assert_contains "$sites_module" "printf '\tServerName %s\n' \"\$domain\""

# Nothing generated is handed to www-data, no recursive chown of /srv/www, no secrets in logs
if grep -nE 'chown .*(SETUP_DIR|\.htaccess|\.htpasswd|wp-secrets|wp-config|deploy)' scripts/sbin/24.04/site-setup.sh; then fail "generated file chowned"; fi
if grep -nE 'chown +-R' scripts/sbin/24.04/site-setup.sh; then fail "recursive chown present"; fi
if grep -nE 'log_msg.*(ENC_KEY|ENC_IV|dbpass|HTPASS|\$value|ACCESS_TOKEN|tokens\[)' scripts/sbin/24.04/site-setup.sh; then fail "secret passed to log_msg"; fi

# Behavior: run generate_site_files with stubbed network tools. curl returns deploy.php or the eight salt defines
# depending on whether -o is present; htpasswd reads the password from stdin and records it in the file, so the
# test can assert the .htpasswd content without the password appearing in argv.
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
mkdir "$tmp/bin"
cat >"$tmp/bin/curl" <<'STUB'
#!/usr/bin/env bash
out=""
while [[ $# -gt 0 ]]; do
  case "$1" in -o) out=$2; shift ;; esac
  shift
done
if [[ -n "$out" ]]; then printf '<?php // deploy\n' >"$out"; else
  echo salts >>"${CURL_SALT_LOG:-/dev/null}"
  for n in AUTH_KEY SECURE_AUTH_KEY LOGGED_IN_KEY NONCE_KEY AUTH_SALT SECURE_AUTH_SALT LOGGED_IN_SALT NONCE_SALT; do
    printf "define('%s', 'value-%s');\n" "$n" "$n"
  done
fi
STUB
cat >"$tmp/bin/htpasswd" <<'STUB'
#!/usr/bin/env bash
# htpasswd -ic FILE USER: password on stdin
read -r pass
printf '%s:{stub}%s\n' "$3" "$pass" >"$2"
STUB
chmod +x "$tmp/bin/curl" "$tmp/bin/htpasswd"

# Source the shared helpers and define the functions under test without running the script's top level. sed stops
# at the first closing brace in column 0, which matches these functions' style.
source_lib=scripts/lib/24.04/shared/common.sh
. "$source_lib"
. scripts/lib/24.04/shared/engine.sh
. scripts/lib/24.04/setup/sites.sh
. scripts/lib/24.04/setup/mysql.sh
MYSQL_CNF_OWNER=$(id -un):$(id -gn)
# The WordPress choice comes from features.env; without the file WordPress is on, as on servers installed before it.
FEATURES_ENV_FILE="$tmp/features.env"
load_features_env
assert_eq 1 "$CONFIGURE_WORDPRESS" "missing features.env means WordPress"
eval "$(sed -n '/^generate_site_files() {$/,/^}$/p' scripts/sbin/24.04/site-setup.sh)"
for fn in provision_database install_all_site_files setup_site_files refuse_live_wordpress; do
  eval "$(sed -n "/^$fn() {\$/,/^}\$/p" scripts/sbin/24.04/site-setup.sh)"
done

# A bad domain must be re-prompted rather than accepted: the first answer is invalid, the second is mixed case and
# must come back normalised to lowercase (the vhost, certificate and wp-secrets key all depend on it).
ask_domain "domain: " picked >/dev/null 2>&1 <<<$'bad_domain\nExample.COM'
assert_eq example.com "$picked" "ask_domain assigns the validated value"

# Globals the extracted functions expect, matching what setup_site_files would have set after the prompts. The
# production domain is the site being added; staging and development get their own domains and credentials.
DIVIDER="--"
TEMPLATE_DIR="$PWD/templates/24.04"
SETUP_DIR="$tmp/setup"; mkdir -m 700 "$SETUP_DIR"
SITE_AUTH_DIR="$tmp/site-auth"
LOG_FILE="$tmp/site-setup.log"
ENC_KEY=$(printf 'ab%.0s' {1..32}); ENC_IV=$(printf 'cd%.0s' {1..16})
domain=example.com
canonical_host=www.example.com
alternate_host=example.com
declare -A domains=([production]=example.com [staging]=stg.example.com [development]=dev.example.org)
environments=(production staging development)
declare -A dbnames=([production]=prod_db [staging]=stg_db [development]=dev_db)
declare -A dbusers=([production]=prod_u [staging]=stg_u [development]=dev_u)
declare -A dbpasss=([production]=SECRETPASSPROD [staging]=SECRETPASSSTG [development]=SECRETPASSDEV)

# Local server by default: the values the installer records in /root/.my.cnf.
MYSQL_MODE=local; MYSQL_HOST=localhost; MYSQL_PORT=3306; MYSQL_ACCOUNT_HOST=localhost

PATH="$tmp/bin:$PATH"
# shellcheck disable=SC2218 # defined by eval above; the stub further down replaces it later
generate_site_files >"$tmp/out.txt" <<<$'custom_wp_\ngit@example.com:acme/site.git\nmain\nstaging\ndevelopment'
assert_contains "$(<"$SETUP_DIR/wp-config.php")" "\$table_prefix = 'custom_wp_';"

# The generated bundle is root-only (0600) until install_site_files gives it its final site mode.
for f in wp-secrets.php wp-config.php .htaccess .htaccess.404 .htaccess.redirects .htaccess.production .htaccess.staging .htaccess.development .htpasswd deploy-config.php deploy.php credentials.txt; do
  [[ -f "$SETUP_DIR/$f" ]] || fail "missing $f"
  assert_file_mode "$SETUP_DIR/$f" 600
done

# Base .htaccess is rendered from its template (the PHP-execution guard is the marker) and the development
# environment uses $dev_domain, both in the redirect and in the path to its own .htpasswd.
assert_contains "$(<"$SETUP_DIR/.htaccess")" 'Block PHP execution in writable directories'
dev=$(<"$SETUP_DIR/.htaccess.development")
assert_contains "$dev" 'https://dev.example.org/'
assert_contains "$dev" '/srv/www/dev.example.org/.htpasswd'
assert_not_contains "$dev" 'dev.example.com'
assert_contains "$(<"$SETUP_DIR/wp-secrets.php")" "'dev.example.org' => 'development'"
assert_contains "$(<"$SETUP_DIR/deploy-config.php")" "'/srv/www/dev.example.org'"

# Database credentials are encrypted, not stored in clear text: wp-secrets.php is readable by the web process,
# so a plaintext password or name would hand the database to anyone able to read a PHP file on disk.
for v in SECRETPASSPROD SECRETPASSSTG SECRETPASSDEV prod_db prod_u; do
  if grep -q "$v" "$SETUP_DIR/wp-secrets.php"; then fail "plaintext $v in wp-secrets.php"; fi
done

# Site auth files: the directory is 0700 and each env file 0600, since they hold the wp-cron basic-auth password
# in clear text for staging and development. Production is public and must not get one.
assert_file_mode "$SITE_AUTH_DIR" 700
for d in stg.example.com dev.example.org; do
  assert_file_mode "$SITE_AUTH_DIR/$d.env" 600
  assert_eq $'AUTH_USER=example\nAUTH_PASSWORD=review' "$(<"$SITE_AUTH_DIR/$d.env")" "site-auth $d"
done
[[ ! -e "$SITE_AUTH_DIR/example.com.env" ]] || fail "production must not have a site-auth file"
assert_contains "$(<"$SETUP_DIR/.htpasswd")" 'example:{stub}review'

# Each deploy token is 64 hex characters (256 bits) and the branch is URL-encoded. The credentials file is the
# operator's copy; the log and console must not repeat the webhook URL, because it is a bearer token.
grep -q 'webhook: https://www.example.com/deploy.php?t=[0-9a-f]\{64\}&b=main' "$SETUP_DIR/credentials.txt" || fail "production webhook missing"
grep -q 'webhook: https://example:review@dev.example.org/deploy.php' "$SETUP_DIR/credentials.txt" || fail "development webhook missing"
log=$(<"$LOG_FILE")$(<"$tmp/out.txt")
for v in review SECRETPASS "$ENC_KEY" "$ENC_IV" 'webhook: https'; do
  assert_not_contains "$log" "$v"
done

# ---- Review fixes ----

# Webhook branch names are URL-encoded; the credentials file from the run above used a plain branch. A slash or
# ampersand in a branch would otherwise end the b= parameter or be read as a path separator by the webhook.
assert_eq 'feature%2Fa%20b%26c%3Fd%3De' "$(url_encode 'feature/a b&c?d=e')" "url_encode"
assert_eq 'release-1.0_x~y' "$(url_encode 'release-1.0_x~y')" "url_encode safe chars"
assert_eq 'caf%C3%A9' "$(url_encode 'café')" "url_encode utf-8"
SETUP_DIR="$tmp/setup-enc"; mkdir -m 700 "$SETUP_DIR"
# shellcheck disable=SC2218
generate_site_files >/dev/null <<<$'custom_wp_\ngit@example.com:acme/site.git\nfeature/a b&c\nstaging\ndevelopment'
grep -q 'production webhook: https://www.example.com/deploy.php?t=[0-9a-f]\{64\}&b=feature%2Fa%20b%26c$' "$SETUP_DIR/credentials.txt" || fail "branch not URL-encoded in webhook"

# Duplicate domains are rejected. The www.example.com cases prove canonical comparison: without it, the bare and
# www forms would both be accepted and Apache would route one vhost's traffic to the other.
dup() { ( declare -A domains=([production]=$1 [staging]=$2 [development]=$3); check_unique_domains ) 2>/dev/null; }
assert_exit_code 0 dup example.com stg.example.com dev.example.com
assert_exit_code 1 dup example.com example.com dev.example.com
assert_exit_code 1 dup example.com stg.example.com example.com
assert_exit_code 1 dup example.com stg.example.com stg.example.com
assert_exit_code 1 dup example.com www.example.com dev.example.com
assert_exit_code 1 dup example.com stg.example.com www.example.com
# The check must run before the first vhost write: otherwise a collision is detected only after one site has been
# partially created, leaving a stray vhost/file behind and a rerun with different names.
dup_line=$(grep -n '^check_unique_domains$' scripts/sbin/24.04/site-setup.sh | cut -d: -f1)
first_write=$(grep -n 'sites_render_vhost "/etc/apache2/sites-available/' scripts/sbin/24.04/site-setup.sh | head -1 | cut -d: -f1)
[[ -n "$first_write" ]] || fail "could not locate the first vhost write"
(( dup_line < first_write )) || fail "duplicate check must run before any vhost is written"

# Connection facts: derived from /root/.my.cnf, used for the account host and DB_HOST, and the restart is local-only.
assert_contains "$script" 'mysql_cnf_host "$MYSQL_CNF"'
assert_contains "$script" 'mysql_cnf_port "$MYSQL_CNF"'
mysql_module=$(<scripts/lib/24.04/setup/mysql.sh)
assert_contains "$mysql_module" 'mysql_site_provision_database'
assert_contains "$mysql_module" 'mysql_site_provision_sql'
assert_not_contains "$script" "@'localhost'"
assert_contains "$sites_module" 'mysql_db_host_value'
assert_contains "$script" 'if [[ "$MYSQL_MODE" == local ]]; then'
assert_eq 'if [[ "$MYSQL_MODE" == local ]]; then' "$(grep -B2 '^	service mysql restart' scripts/sbin/24.04/site-setup.sh | head -1)" "restart only for a local server"
# wp-secrets.php: localhost for a local server (the bundle generated above), the external host otherwise
assert_contains "$(<"$SETUP_DIR/wp-secrets.php")" "'production' => 'localhost'"
MYSQL_MODE=external; MYSQL_HOST=db.example.com; MYSQL_PORT=3307; MYSQL_ACCOUNT_HOST=%
generate_site_files >/dev/null <<<$'\ngit@example.com:acme/site.git\nmain\nstaging\ndevelopment'
grep -qE "\\\$table_prefix = 'wp_[0-9a-f]{8}_';" "$SETUP_DIR/wp-config.php" || fail "default table prefix is not random"
for e in production staging development; do assert_contains "$(<"$SETUP_DIR/wp-secrets.php")" "'$e' => 'db.example.com:3307'"; done
assert_not_contains "$(<"$SETUP_DIR/wp-secrets.php")" "'production' => 'localhost'"
MYSQL_MODE=local; MYSQL_HOST=localhost; MYSQL_PORT=3306; MYSQL_ACCOUNT_HOST=localhost

# Database provisioning always sets the newly entered password, even for an existing user: CREATE USER IF NOT
# EXISTS would keep the old password, so the following ALTER USER is what makes the entered password effective.
# The password contains a quote and a backslash on purpose, to check both SQL and shell quoting.
mysql_root() { cat >"$tmp/sql.txt"; }
declare -A dbnames=([production]=prod_db) dbusers=([production]=prod_u) dbpasss=([production]="pa'ss\\word")
provision_database production >/dev/null
sql=$(<"$tmp/sql.txt")
assert_contains "$sql" "CREATE USER IF NOT EXISTS 'prod_u'@'localhost' IDENTIFIED BY 'pa\\'ss\\\\word';"
assert_contains "$sql" "ALTER USER 'prod_u'@'localhost' IDENTIFIED BY 'pa\\'ss\\\\word';"
assert_contains "$sql" 'GRANT ALL PRIVILEGES ON `prod_db`.* TO '"'prod_u'@'localhost';"
# External server: the env file supplies the account host and the DB_HOST written to wp-secrets.php; no statement
# is bound to localhost, and the restart step is skipped for a server this host does not run.
MYSQL_MODE=external; MYSQL_HOST=db.example.com; MYSQL_PORT=3307; MYSQL_ACCOUNT_HOST=10.0.%
provision_database production >/dev/null
sql=$(<"$tmp/sql.txt")
assert_contains "$sql" "CREATE USER IF NOT EXISTS 'prod_u'@'10.0.%' IDENTIFIED BY"
assert_contains "$sql" "ALTER USER 'prod_u'@'10.0.%' IDENTIFIED BY"
assert_contains "$sql" 'GRANT ALL PRIVILEGES ON `prod_db`.* TO '"'prod_u'@'10.0.%';"
assert_not_contains "$sql" "@'localhost'"
MYSQL_MODE=local; MYSQL_HOST=localhost; MYSQL_PORT=3306; MYSQL_ACCOUNT_HOST=localhost
# CREATE must come before ALTER (the user has to exist), but the substring check is enough: the order only matters
# if both statements are present, which the assertions above already establish.
create_line=${sql%%ALTER USER*}; assert_contains "$create_line" 'CREATE USER'

# Install handoff: modes, ownership (root:www-data on a server, the test user here), backups, no overwrite of
# directories. The test user stands in for root:www-data because the suite runs unprivileged; the real defaults
# are asserted separately, and test-site-files.sh covers the installer in depth.
SITE_ROOT="$tmp/www"; SITE_OWNER=$(id -un); SITE_GROUP=$(id -gn)
assert_contains "$(<scripts/lib/24.04/shared/common.sh)" 'SITE_OWNER=root'
assert_contains "$(<scripts/lib/24.04/shared/common.sh)" 'SITE_GROUP=www-data'
assert_not_contains "$script" 'WEB_USER'
assert_contains "$script" 'install_site_files "$SETUP_DIR" "$site" --force --backup "$SETUP_DIR/previous/${domains[$env]}"'
declare -A domains=([production]=example.com [staging]=stg.example.com [development]=dev.example.org)
for d in example.com stg.example.com dev.example.org; do mkdir -p "$SITE_ROOT/$d/public_html"; done
SETUP_DIR="$tmp/setup"
printf 'old\n' >"$SITE_ROOT/example.com/public_html/wp-config.php"; chmod 440 "$SITE_ROOT/example.com/public_html/wp-config.php"
# shellcheck disable=SC2218
install_all_site_files >/dev/null
for d in example.com stg.example.com dev.example.org; do
  for f in wp-config.php wp-secrets.php .htaccess .htaccess.404 .htaccess.redirects .htaccess.production .htaccess.staging .htaccess.development deploy-config.php deploy.php; do
    assert_file_mode "$SITE_ROOT/$d/public_html/$f" 440
    assert_eq "$SITE_OWNER:$SITE_GROUP" "$(stat -c '%U:%G' "$SITE_ROOT/$d/public_html/$f")" "owner of $d/$f"
    cmp -s "$SETUP_DIR/$f" "$SITE_ROOT/$d/public_html/$f" || fail "content differs: $d/$f"
  done
  assert_file_mode "$SITE_ROOT/$d/.htpasswd" 640
  assert_eq "$SITE_OWNER:$SITE_GROUP" "$(stat -c '%U:%G' "$SITE_ROOT/$d/.htpasswd")" "owner of $d/.htpasswd"
  [[ ! -e "$SITE_ROOT/$d/public_html/.htpasswd" ]] || fail ".htpasswd must live in the site root"
done
# The replaced file is preserved owner-only in the setup directory, not next to the live file, and no staging or
# backup artifact is left inside the site.
assert_eq 'old' "$(<"$SETUP_DIR/previous/example.com/wp-config.php")" "previous file saved in setup dir"
assert_file_mode "$SETUP_DIR/previous/example.com" 700
[[ -z "$(find "$SITE_ROOT" -name '*.lyquix-*')" ]] || fail "leftover staging or backup file in site"
assert_file_mode "$SETUP_DIR/wp-config.php" 600
# Missing source or missing site directory stops before anything is installed. Validation covers all sites first,
# so the existing production files are not replaced before the missing development directory is noticed.
rm -rf "$SITE_ROOT/dev.example.org/public_html"
rm -f "$SITE_ROOT/example.com/public_html/wp-config.php"
( install_all_site_files >/dev/null 2>&1 ) && fail "install must fail without a site directory"
[[ ! -e "$SITE_ROOT/example.com/public_html/wp-config.php" ]] || fail "install wrote files before validating all sites"

# ---- WordPress disabled (features.env CONFIGURE_WORDPRESS=0) ----
# The script loads the file at startup and, without WordPress, drops the WordPress files from the generated set and
# checks for live WordPress sites before the first vhost is written.
assert_contains "$script" 'load_features_env || die'
assert_contains "$script" 'SITE_CONFIG_FILES=("${SITE_NONWP_CONFIG_FILES[@]}")'
assert_contains "$sites_module" 'htaccess.nonwordpress.tpl'
guard_line=$(grep -n '^refuse_live_wordpress$' scripts/sbin/24.04/site-setup.sh | cut -d: -f1)
[[ -n "$guard_line" ]] && (( guard_line < first_write )) || fail "the live WordPress check must run before any vhost is written"
write_features_env "$FEATURES_ENV_FILE" 0
assert_file_mode "$FEATURES_ENV_FILE" 600
assert_eq 'CONFIGURE_WORDPRESS=0' "$(<"$FEATURES_ENV_FILE")" "features.env content"
load_features_env
assert_eq 0 "$CONFIGURE_WORDPRESS" "features.env disables WordPress"
SITE_CONFIG_FILES=("${SITE_NONWP_CONFIG_FILES[@]}")
declare -A dbnames=([production]=prod_db [staging]=stg_db [development]=dev_db)
declare -A dbusers=([production]=prod_u [staging]=stg_u [development]=dev_u)
declare -A dbpasss=([production]=SECRETPASSPROD [staging]=SECRETPASSSTG [development]=SECRETPASSDEV)
SETUP_DIR="$tmp/setup-nowp"; mkdir -m 700 "$SETUP_DIR"
: >"$LOG_FILE"
export CURL_SALT_LOG="$tmp/salt-calls.log"; : >"$CURL_SALT_LOG"
# shellcheck disable=SC2218
generate_site_files >"$tmp/out.txt" <<<$'git@example.com:acme/site.git\nmain\nstaging\ndevelopment'
unset CURL_SALT_LOG
# No salts fetched, no WordPress file and no encrypted database value; the generic .htaccess, every fragment, the
# deploy files and the Basic auth are still generated.
assert_eq "" "$(<"$tmp/salt-calls.log")" "no WordPress salts fetched without WordPress"
for f in wp-secrets.php wp-config.php; do [[ ! -e "$SETUP_DIR/$f" ]] || fail "$f generated without WordPress"; done
assert_not_contains "$(<"$LOG_FILE")" 'Encrypted database credentials'
for f in .htaccess .htaccess.404 .htaccess.redirects .htaccess.production .htaccess.staging .htaccess.development .htpasswd deploy-config.php deploy.php credentials.txt; do
  [[ -f "$SETUP_DIR/$f" ]] || fail "missing $f without WordPress"
  assert_file_mode "$SETUP_DIR/$f" 600
done
nowp_htaccess=$(<"$SETUP_DIR/.htaccess")
assert_not_contains "$nowp_htaccess" 'Require all denied'
assert_not_contains "$nowp_htaccess" 'RewriteRule'
assert_not_contains "$nowp_htaccess" 'BEGIN WordPress'
render_template "$TEMPLATE_DIR/public_html/htaccess.nonwordpress.tpl" "$tmp/nonwp.expected" 0600
cmp -s "$tmp/nonwp.expected" "$SETUP_DIR/.htaccess" || fail ".htaccess is not the generic template without WordPress"
assert_file_mode "$SITE_AUTH_DIR/stg.example.com.env" 600
grep -q 'production webhook: https://www.example.com/deploy.php?t=[0-9a-f]\{64\}&b=main$' "$SETUP_DIR/credentials.txt" || fail "deploy webhook missing without WordPress"
# Installation needs only the generated set, and the sites get no WordPress file.
SITE_ROOT="$tmp/www-nowp"
for d in example.com stg.example.com dev.example.org; do mkdir -p "$SITE_ROOT/$d/public_html"; done
# shellcheck disable=SC2218
install_all_site_files >/dev/null
for d in example.com stg.example.com dev.example.org; do
  for f in .htaccess .htaccess.404 .htaccess.redirects .htaccess.production .htaccess.staging .htaccess.development deploy-config.php deploy.php; do
    assert_file_mode "$SITE_ROOT/$d/public_html/$f" 440
  done
  assert_file_mode "$SITE_ROOT/$d/.htpasswd" 640
  for f in wp-config.php wp-secrets.php; do [[ ! -e "$SITE_ROOT/$d/public_html/$f" ]] || fail "$f installed without WordPress ($d)"; done
done
# A site that still runs WordPress is refused, before any site file changes: the generic .htaccess would replace the
# rules it depends on.
printf 'live\n' >"$SITE_ROOT/stg.example.com/public_html/wp-config.php"
snapshot=$(cd "$SITE_ROOT" && find . -type f -exec md5sum {} + | sort)
rc=0; ( install_all_site_files ) >/dev/null 2>"$tmp/err.txt" || rc=$?
[[ $rc -ne 0 ]] || fail "install must refuse a live WordPress site without WordPress"
assert_contains "$(<"$tmp/err.txt")" 'WordPress is disabled on this server'
assert_contains "$(<"$tmp/err.txt")" 'stg.example.com is a WordPress site'
assert_eq "$snapshot" "$(cd "$SITE_ROOT" && find . -type f -exec md5sum {} + | sort)" "no site file changed by the refused install"
( refuse_live_wordpress ) 2>/dev/null && fail "refuse_live_wordpress accepted a live WordPress site"
CONFIGURE_WORDPRESS=1
refuse_live_wordpress || fail "refuse_live_wordpress must allow WordPress sites when WordPress is enabled"
# Back to the default: WordPress on, the full generated set.
rm -f "$FEATURES_ENV_FILE"; load_features_env
SITE_CONFIG_FILES=(wp-config.php wp-secrets.php "${SITE_NONWP_CONFIG_FILES[@]}")

# Key guard: configured key, manual entry, skip, invalid input. The setup dir creator and the two heavy functions
# are replaced with recorders, so these cases test the guard's decisions (generate or not, install or not) without
# rendering real files; the full generation path was exercised above.
calls="$tmp/calls.txt"
setup_dir_create() { mkdir -p "$tmp/guard-setup" && chmod 700 "$tmp/guard-setup" && printf '%s' "$tmp/guard-setup"; }
generate_site_files() { printf 'generate key=%s iv=%s\n' "$ENC_KEY" "$ENC_IV" >>"$calls"; }
install_all_site_files() { printf 'install\n' >>"$calls"; }
KEY=$(printf '12%.0s' {1..32}); IV=$(printf '34%.0s' {1..16})
conf="$tmp/lyquix.conf"
printf 'SetEnv WPCONFIG_ENCKEY %s\nSetEnv WPCONFIG_ENCIV %s\n' "$KEY" "$IV" >"$conf"

# 1. configured: no prompt (stdin is /dev/null, so a prompt would hang or fail), files generated and installed
# with the configured key; the old guard generated only when the key was missing, which is the inversion fixed here.
: >"$calls"; rm -rf "$tmp/guard-setup"
setup_site_files "$conf" >"$tmp/out.txt" </dev/null
assert_eq 0 "$SKIP_FILES" "configured: SKIP_FILES"
assert_eq "generate key=$KEY iv=$IV"$'\n'install "$(<"$calls")" "configured: generation"
assert_not_contains "$(<"$tmp/out.txt")" 'Choice'
assert_file_mode "$tmp/guard-setup/site-setup.log" 600

# 2. missing file, manual entry
: >"$calls"; rm -rf "$tmp/guard-setup"
OTHER_KEY=$(printf 'ef%.0s' {1..32}); OTHER_IV=$(printf '56%.0s' {1..16})
setup_site_files "$tmp/missing.conf" >"$tmp/out.txt" <<<$'1\n'"$OTHER_KEY"$'\n'"$OTHER_IV"
assert_eq "generate key=$OTHER_KEY iv=$OTHER_IV"$'\n'install "$(<"$calls")" "manual entry: generation"

# 3. A partial file (key only) is treated as missing: half a pair cannot decrypt anything, and using the key with
# an unrelated generated IV would silently corrupt new ciphertext.
printf 'SetEnv WPCONFIG_ENCKEY %s\n' "$KEY" >"$tmp/partial.conf"
: >"$calls"; rm -rf "$tmp/guard-setup"
setup_site_files "$tmp/partial.conf" >"$tmp/out.txt" <<<$'1\n'"$OTHER_KEY"$'\n'"$OTHER_IV"
assert_eq "generate key=$OTHER_KEY iv=$OTHER_IV"$'\n'install "$(<"$calls")" "partial file: generation"

# 4. Skip: nothing generated, and the setup directory is not even created. Creating it would leave a root-only
# directory containing a log (and possibly a key) on a host where the operator explicitly asked for no changes.
: >"$calls"; rm -rf "$tmp/guard-setup"
setup_site_files "$tmp/missing.conf" >"$tmp/out.txt" <<<'2'
assert_eq 1 "$SKIP_FILES" "skip: SKIP_FILES"
assert_eq "" "$(<"$calls")" "skip: nothing generated"
[[ ! -e "$tmp/guard-setup" ]] || fail "skip must not create the setup directory"
assert_contains "$(<"$tmp/out.txt")" 'Skipping the creation'

# 5. Invalid choice, invalid key and invalid IV stop before generating. The invalid configured key case covers a
# truncated hex value already present in lyquix.conf: it must fail, not be used as-is.
: >"$calls"
( setup_site_files "$tmp/missing.conf" >/dev/null 2>&1 <<<'3' ) && fail "invalid choice must fail"
( setup_site_files "$tmp/missing.conf" >/dev/null 2>&1 <<<$'1\nnothex\n'"$OTHER_IV" ) && fail "invalid key must fail"
( setup_site_files "$tmp/missing.conf" >/dev/null 2>&1 <<<$'1\n'"$OTHER_KEY"$'\nnothex' ) && fail "invalid IV must fail"
printf 'SetEnv WPCONFIG_ENCKEY short\nSetEnv WPCONFIG_ENCIV %s\n' "$IV" >"$tmp/bad.conf"
( setup_site_files "$tmp/bad.conf" >/dev/null 2>&1 </dev/null ) && fail "invalid configured key must fail"
assert_eq "" "$(<"$calls")" "invalid input: nothing generated"
echo "PASS: site setup"
