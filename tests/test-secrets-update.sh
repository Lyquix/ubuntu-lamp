#!/usr/bin/env bash
# Version: 6.0.0
# Proves secrets-update.sh rotates every environment's database password and regenerates the site bundle (reusing
# the existing encryption key) without exposing a secret or corrupting a site: old credentials are read first, a
# complete bundle is generated and validated, and only then are MySQL and the live files changed. If installing a
# site fails partway, its files and its old database password are rolled back.
#
# Needs: bash, php (encrypt_value/render_template) and openssl. Network (curl), htpasswd and mysql are stubs, and
# the script's functions are extracted with sed and sourced so the real prompts can be driven from a here-string.
# No root: ownership is the invoking user, and MySQL credentials are a throwaway option file.
set -Eeuo pipefail
cd "$(dirname "$0")/.."
. tests/lib.sh

script=$(<scripts/sbin/24.04/secrets-update.sh)
sites_module=$(<scripts/lib/24.04/setup/sites.sh)
mysql_module=$(<scripts/lib/24.04/setup/mysql.sh)

assert_exit_code 0 bash -n scripts/sbin/24.04/secrets-update.sh

# Shared library, error trap and shared logger (no local log_msg, no DEBUG trap). The library path must stay
# overridable for tests and for a checkout, while defaulting to the installed location.
assert_contains "$script" 'LIB_DIR=/usr/local/lib/lyquix'
assert_contains "$script" '. "$LIB_DIR/shared/common.sh"'
assert_contains "$script" 'trap trap_err ERR'

assert_contains "$script" 'SETUP_DIR=$(setup_dir_create)'
assert_not_contains "$script" '/srv/www/setup-'
if grep -nE '^log_msg\(\)|LOGMSG|trap .* DEBUG' scripts/sbin/24.04/secrets-update.sh; then fail "old logger present"; fi

# Key and IV come from the root-only Apache include. Reading apache2.conf (world-readable, and no longer holds
# these values) would either fail or pick up stale material.
assert_contains "$script" 'SECRETS_CONF=/etc/apache2/conf-available/lyquix.conf'
assert_contains "$script" "awk '\$1==\"SetEnv\" && \$2==\"WPCONFIG_ENCKEY\""
assert_contains "$script" "awk '\$1==\"SetEnv\" && \$2==\"WPCONFIG_ENCIV\""
if grep -n '/etc/apache2/apache2.conf' scripts/sbin/24.04/secrets-update.sh; then fail "reads apache2.conf"; fi

# Plaintext is preserved before encryption and used by ALTER USER; no encrypted ALTER USER, no -p. MySQL needs the
# actual password, and the rollback needs the previous one, so the plain values cannot be overwritten in place.
# (They stay in memory; the assertions further down prove they never reach the log or argv.)
assert_contains "$script" 'dbnames_plain[$env]="${dbnames[$env]}"'
assert_contains "$script" 'dbusers_plain[$env]="${dbusers[$env]}"'
assert_contains "$script" 'dbpasss_plain[$env]="${dbpasss[$env]}"'
assert_contains "$script" 'dbusers[$env]=$(encrypt_value "${dbusers_plain[$env]}" "$ENC_KEY")'
assert_contains "$script" 'dbpasss[$env]=$(encrypt_value "${dbpasss_plain[$env]}" "$ENC_KEY")'
assert_contains "$mysql_module" "ALTER USER '\$(sql_str \"\$user\")'@'\$(sql_str \"\$account_host\")' IDENTIFIED BY '\$(sql_str \"\$pass\")';"
assert_contains "$mysql_module" 'mysql_site_alter_user'
# The account host and DB_HOST are derived from /root/.my.cnf, and nothing here restarts or manages a local server.
assert_not_contains "$script" "@'localhost'"
assert_not_contains "$script" 'service mysql'
assert_not_contains "$script" 'systemctl'
assert_contains "$script" 'alter_user "${dbusers_plain[$env]}" "${dbpasss_plain[$env]}"'
assert_contains "$script" 'alter_user "${dbusers_plain[$env]}" "${old_dbpasss[$env]}"'
# Exactly two call sites: the forward rotation and the rollback. A third call would mean a path that changes a
# password without the matching file install (or vice versa).
assert_eq 2 "$(grep -cE '(^|[[:space:]])alter_user "' scripts/sbin/24.04/secrets-update.sh)" "alter_user is only called to rotate and to roll back"
assert_contains "$script" 'MYSQL_CNF=/root/.my.cnf'
assert_contains "$mysql_module" 'mysql --defaults-extra-file="${MYSQL_CNF:-/root/.my.cnf}"'
if grep -nE 'mysql.* -p|mysqlrootpsw|MYSQL_PWD|ALTER USER.*(dbusers|dbpasss)\[' scripts/sbin/24.04/secrets-update.sh; then fail "root password or encrypted ALTER USER"; fi
if grep -nE "openssl enc -aes-256-cbc|openssl rand -base64" scripts/sbin/24.04/secrets-update.sh; then fail "legacy encryption present"; fi

# Order inside main: old credentials, then the whole bundle, then MySQL. The ordering is the safety property:
# reading old credentials can fail without side effects, bundle generation is local and reversible, and MySQL is
# the first irreversible change, so it must happen only after validation. A position helper compares the text
# offsets because these are calls in one function, not separately runnable steps.
main_body=$(sed -n '/^main() {$/,/^}$/p' scripts/sbin/24.04/secrets-update.sh)
pos() { local before=${main_body%%"$1"*}; printf '%s' "${#before}"; }
for step in read_old_credentials generate_secret_files validate_bundle rotate_and_install; do assert_contains "$main_body" "$step"; done
(( $(pos read_old_credentials) < $(pos generate_secret_files) )) || fail "old credentials must be read before the bundle"
(( $(pos generate_secret_files) < $(pos validate_bundle) )) || fail "bundle must be validated after generation"
(( $(pos validate_bundle) < $(pos rotate_and_install) )) || fail "MySQL must be touched only after validation"

# Existing custom table prefixes are read from the live wp-config.php files and preserved.
assert_contains "$script" 'sites_read_live_table_prefix "$domain"'
assert_contains "$script" 'generated wp-config.php did not preserve the existing WordPress table prefix'
# Generated files come from the shared sites templates/renderer, so the installer and this rerun script cannot drift apart.
for name in wp-secrets.php wp-config.php deploy-config.php htaccess.base htaccess.404 htaccess.redirects htaccess.development htaccess.staging htaccess.production; do
  assert_contains "$sites_module" "$name.tpl"
done
if grep -nE "WP_SECRETS=|WP_CONFIG=|HTACCESS=|DEPLOYCONFIG=|<<'EOF'" scripts/sbin/24.04/secrets-update.sh; then fail "inline generated file present"; fi
assert_contains "$script" 'sites_bundle_render_to "$SETUP_DIR" "$domain" fresh'
assert_contains "$sites_module" 'token=$(rand_hex 32)'
assert_contains "$sites_module" 'SITE_GROUP_HTPASS["$group"]=review'
assert_contains "$script" 'dev_domain="dev.$domain"'
# deploy.php is downloaded to a temp file first in the shared renderer: a failed curl cannot leave partial deploy.php.
assert_contains "$sites_module" 'mktemp "$bundle/deploy.php.XXXXXX"'
assert_contains "$sites_module" 'mv -f "$deploy_tmp" "$bundle/deploy.php"'

# Nothing in the setup tree is chowned and no secrets are logged
if grep -nE 'chown' scripts/sbin/24.04/secrets-update.sh; then fail "chown present"; fi
if grep -nE 'log_(msg|error).*(ENC_KEY|ENC_IV|dbpass|dbuser|dbname|HTPASS|\$value|ACCESS_TOKEN|tokens\[|_plain|old_dbpasss|\$err)' scripts/sbin/24.04/secrets-update.sh; then fail "secret passed to the log"; fi

# ---- Behavior with stubbed network and MySQL tools ----
# The script runs against throwaway tools so the assertions can see exactly what it downloaded, what it passed to
# MySQL, and where an install failed. All paths live under $tmp; nothing is written to /srv/www or /etc.
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
mkdir "$tmp/bin"
# curl serves the two download shapes the script uses. With -o it writes deploy.php: fail-deploy creates a partial
# file and exits 22 (network drop mid-download), bad-php returns syntactically invalid PHP. Without -o it prints the
# eight WordPress salt defines; fail-salts exits 22. These modes let the test reach every pre-MySQL failure.
cat >"$tmp/bin/curl" <<'STUB'
#!/usr/bin/env bash
out=""
while [[ $# -gt 0 ]]; do
  case "$1" in -o) out=$2; shift ;; esac
  shift
done
if [[ -n "$out" ]]; then
  case "${CURL_MODE:-ok}" in
    fail-deploy) printf '<?php // part' >"$out"; exit 22 ;;
    bad-php) printf '<?php this is not php {' >"$out" ;;
    *) printf '<?php // deploy\n' >"$out" ;;
  esac
else
  [[ "${CURL_MODE:-ok}" == fail-salts ]] && exit 22
  for n in AUTH_KEY SECURE_AUTH_KEY LOGGED_IN_KEY NONCE_KEY AUTH_SALT SECURE_AUTH_SALT LOGGED_IN_SALT NONCE_SALT; do
    printf "define('%s', 'value-%s');\n" "$n" "$n"
  done
fi
STUB
# htpasswd reads the password from stdin, as the real -i mode does, and records it so the test can check that the
# generated .htpasswd contains the expected user and password without the password appearing in argv.
cat >"$tmp/bin/htpasswd" <<'STUB'
#!/usr/bin/env bash
read -r pass
printf '%s:{stub}%s\n' "$3" "$pass" >"$2"
STUB
# mysql: records arguments and the statement; MYSQL_FAIL_ON is a substring of a statement that makes it fail,
# and the error text echoes the statement the way the real client does for syntax errors. Echoing the statement is
# also the trap the last assertion checks: it contains the new password, and that text must never be logged or
# printed by the script, even when MySQL fails.
cat >"$tmp/bin/mysql" <<'STUB'
#!/usr/bin/env bash
printf '%s\n' "$*" >>"$MYSQL_ARGS_FILE"
sql=$(cat)
printf '%s\n' "$sql" >>"$MYSQL_SQL_FILE"
if [[ -n "${MYSQL_FAIL_ON:-}" && "$sql" == *"$MYSQL_FAIL_ON"* ]]; then
  printf "ERROR 1064 (42000) at line 1: You have an error in your SQL syntax near '%s'\n" "$sql" >&2
  exit 1
fi
STUB
# install: fails on the Nth staged site file (a copy to *.lyquix-new) when INSTALL_FAIL_AT is set
cat >"$tmp/bin/install" <<'STUB'
#!/usr/bin/env bash
if [[ -n "${INSTALL_FAIL_AT:-}" && "$*" == *".lyquix-new"* ]]; then
  n=$(( $(cat "$INSTALL_COUNT_FILE" 2>/dev/null || echo 0) + 1 )); echo "$n" >"$INSTALL_COUNT_FILE"
  [[ "$n" -eq "$INSTALL_FAIL_AT" ]] && { echo "install: injected failure" >&2; exit 1; }
fi
exec /usr/bin/install "$@"
STUB
chmod +x "$tmp/bin"/*

# Source the shared helpers, then define each function from the script without running its top-level code. This
# keeps the real prompt/validation/rollback logic while every external tool comes from $tmp/bin.
. scripts/lib/24.04/shared/common.sh
. scripts/lib/24.04/shared/engine.sh
. scripts/lib/24.04/setup/sites.sh
. scripts/lib/24.04/setup/mysql.sh
for fn in load_encryption_key ask_domains ask_credentials read_live_secret decrypt_value read_old_credentials alter_user site_dest preflight_site_files \
  install_site_env restore_site_env report_rotation rotate_and_install generate_secret_files validate_bundle main; do
  eval "$(sed -n "/^$fn() {\$/,/^}\$/p" scripts/sbin/24.04/secrets-update.sh)"
done

# Globals the extracted functions expect. DIVIDER is the prompt separator, TEMPLATE_DIR the real templates, and
# SITE_ROOT a throwaway tree. The owner/group overrides make install_site_files write as the test user, so modes
# and ownership can be checked without root. MYSQL_CNF is a stand-in for /root/.my.cnf.
DIVIDER="--"
TEMPLATE_DIR="$PWD/templates/24.04"
SITE_ROOT="$tmp/www"
SITE_OWNER=$(id -un); SITE_GROUP=$(id -gn)
MYSQL_CNF_OWNER=$(id -un):$(id -gn)
SITE_FILES=(wp-config.php wp-secrets.php .htaccess .htaccess.404 .htaccess.redirects .htaccess.production .htaccess.staging .htaccess.development deploy-config.php deploy.php .htpasswd)

# Local server by default; the external scenario sets these globals directly.
MYSQL_MODE=local; MYSQL_HOST=localhost; MYSQL_PORT=3306; MYSQL_ACCOUNT_HOST=localhost
# No features.env: WordPress is on (servers installed before the file existed). main loads it first.
FEATURES_ENV_FILE="$tmp/features.env"
MYSQL_CNF="$tmp/my.cnf"; printf '[client]\nuser=root\n' >"$MYSQL_CNF"
export MYSQL_ARGS_FILE="$tmp/mysql-args.txt" MYSQL_SQL_FILE="$tmp/mysql-sql.txt" INSTALL_COUNT_FILE="$tmp/install-count.txt"
PATH="$tmp/bin:$PATH"

KEY=$(printf '12%.0s' {1..32}); IV=$(printf '34%.0s' {1..16})
SECRETS_CONF="$tmp/lyquix.conf"
printf 'SetEnv WPCONFIG_ENCKEY %s\nSetEnv WPCONFIG_ENCIV %s\n' "$KEY" "$IV" >"$SECRETS_CONF"
conf=$SECRETS_CONF

# Key loading: from the file without prompting, manual entry when missing, invalid values rejected. The configured
# case feeds /dev/null to prove it does not block on a prompt; the manual case supplies key then IV on stdin.
load_encryption_key "$conf" >"$tmp/out.txt" </dev/null
assert_eq "$KEY" "$ENC_KEY" "ENC_KEY from conf"
assert_eq "$IV" "$ENC_IV" "ENC_IV from conf"
assert_not_contains "$(<"$tmp/out.txt")" 'WARNING'
OTHER_KEY=$(printf 'ef%.0s' {1..32}); OTHER_IV=$(printf '56%.0s' {1..16})
load_encryption_key "$tmp/missing.conf" >"$tmp/out.txt" <<<"$OTHER_KEY"$'\n'"$OTHER_IV"
assert_eq "$OTHER_KEY" "$ENC_KEY" "manual ENC_KEY"
assert_eq "$OTHER_IV" "$ENC_IV" "manual ENC_IV"
( load_encryption_key "$tmp/missing.conf" >/dev/null 2>&1 <<<$'nothex\n'"$OTHER_IV" ) && fail "invalid key must fail"
( load_encryption_key "$tmp/missing.conf" >/dev/null 2>&1 <<<"$OTHER_KEY"$'\nnothex' ) && fail "invalid IV must fail"
ENC_KEY=$KEY; ENC_IV=$IV

# Duplicate domains are rejected. The www.example.com case also proves the comparison is canonical: a bare domain
# and its www form would otherwise produce two sites serving the same content.
dup() { ( declare -A domains=([production]=$1 [staging]=$2 [development]=$3); check_unique_domains ) 2>/dev/null; }
assert_exit_code 0 dup example.com stg.example.com dev.example.com
assert_exit_code 1 dup example.com example.com dev.example.com
assert_exit_code 1 dup example.com stg.example.com www.example.com

# Environments cannot share a MySQL account, with the same or with different passwords. Sharing a user means one
# ALTER USER would change the credentials of another environment, and the rollback could not restore them
# independently, so it is rejected before generation rather than handled at rotate time.
environments=(production staging development)
shared() { ( declare -A dbusers=([production]=$1 [staging]=$2 [development]=$3); check_unique_db_users ) >/dev/null 2>&1; }
assert_exit_code 0 shared a_u b_u c_u
assert_exit_code 1 shared a_u a_u c_u
assert_exit_code 1 shared a_u b_u a_u
assert_exit_code 1 shared a_u b_u b_u

# ---- Fixtures: three live sites with an old configuration ----
# enc_legacy reproduces the previous on-disk format (fixed IV, base64, no iv: prefix). It is used for the
# development environment only, so the test proves an upgrade can read both the old and the current format.
environments=(production staging development)
OLD_PASS=(OLDPASSPROD OLDPASSSTG OLDPASSDEV)
enc_legacy() { printf '%s' "$1" | openssl enc -aes-256-cbc -a -K "$KEY" -iv "$IV"; }
# Build a self-contained world: three live sites with all generated files, each site's wp-secrets.php holding the
# current/legacy encrypted credentials, plus a snapshot to compare against after a failure. Recreating the whole
# world for each scenario keeps the rollback assertions exact; the state files are reset here, not inherited.
make_world() {
  local n=$1 i env domain_env
  W="$tmp/world$n"; rm -rf "$W"; mkdir -p "$W"
  SITE_ROOT="$W/www"; SITE_AUTH_DIR="$W/site-auth"
  SETUP_DIR="$W/setup"; mkdir -m 700 "$SETUP_DIR"
  LOG_FILE="$SETUP_DIR/secrets-update.log"; : >"$LOG_FILE"; chmod 600 "$LOG_FILE"
  : >"$MYSQL_ARGS_FILE"; : >"$MYSQL_SQL_FILE"; rm -f "$INSTALL_COUNT_FILE"
  unset MYSQL_FAIL_ON INSTALL_FAIL_AT CURL_MODE
  # development uses the legacy format (fixed IV, no prefix), the others the iv:cipher format
  render_template "$TEMPLATE_DIR/public_html/wp-secrets.php.tpl" "$W/old-wp-secrets.php" 0600 \
    PRODUCTION_DOMAIN=example.com STAGING_DOMAIN=stg.example.com DEVELOPMENT_DOMAIN=dev.example.org \
    PRODUCTION_DBHOST=db.example.com:3307 STAGING_DBHOST=db.example.com DEVELOPMENT_DBHOST=localhost \
    PRODUCTION_DBNAME="$(encrypt_value old_prod_db "$KEY")" STAGING_DBNAME="$(encrypt_value old_stg_db "$KEY")" DEVELOPMENT_DBNAME="$(enc_legacy old_dev_db)" \
    PRODUCTION_DBUSER="$(encrypt_value prod_u "$KEY")" STAGING_DBUSER="$(encrypt_value stg_u "$KEY")" DEVELOPMENT_DBUSER="$(enc_legacy dev_u)" \
    PRODUCTION_DBPASS="$(encrypt_value "${OLD_PASS[0]}" "$KEY")" STAGING_DBPASS="$(encrypt_value "${OLD_PASS[1]}" "$KEY")" DEVELOPMENT_DBPASS="$(enc_legacy "${OLD_PASS[2]}")" \
    AUTH_KEY=a SECURE_AUTH_KEY=a LOGGED_IN_KEY=a NONCE_KEY=a AUTH_SALT=a SECURE_AUTH_SALT=a LOGGED_IN_SALT=a NONCE_SALT=a
  for domain_env in example.com stg.example.com dev.example.org; do
    mkdir -p "$SITE_ROOT/$domain_env/public_html"
    for f in "${SITE_FILES[@]}"; do
      [[ "$f" == .htpasswd ]] && dest="$SITE_ROOT/$domain_env/.htpasswd" || dest="$SITE_ROOT/$domain_env/public_html/$f"
      if [[ "$f" == wp-secrets.php ]]; then
        cp "$W/old-wp-secrets.php" "$dest"
      elif [[ "$f" == wp-config.php ]]; then
        printf "<?php\n// OLD %s wp-config.php\n\$table_prefix = 'custom_wp_';\n" "$domain_env" >"$dest"
      else
        printf 'OLD %s %s\n' "$domain_env" "$f" >"$dest"
      fi
      chmod 440 "$dest"
    done
  done
  snapshot_sites "$W/snapshot"
}
# Snapshot/diff the entire site tree (not just the files the script says it touched): an unlisted extra file or a
# mode change is still a regression. no_leftovers catches the temp files install_site_files stages next to each
# destination. no_secrets_in scans console output and logs for every plaintext, key and token used in the test.
snapshot_sites() { rm -rf "$1"; cp -a "$SITE_ROOT" "$1"; }
sites_unchanged() { diff -r "$W/snapshot/$1" "$SITE_ROOT/$1" >/dev/null; }
no_leftovers() { [[ -z "$(find "$SITE_ROOT" -name '*.lyquix-new')" ]] || fail "leftover staging file in a site"; }
no_secrets_in() {
  local text=$1 v
  for v in review SECRETPASS OLDPASS "Prod'Pass" "$KEY" "$IV" 'webhook: https' prod_db prod_u stg_u dev_u; do
    assert_not_contains "$text" "$v"
  done
}

# Drive the real prompts through main: keep settings (y), production domain (mixed case, to prove normalisation),
# confirm www/staging/development, choose the dev domain dev.example.org (not dev.<prod>), then for each
# environment the DB name, user and password entered twice. INPUT_DEPLOY supplies the branch names when the
# deploy setup is accepted. Variants below rewrite one token (prod_u/stg_u) to build collision cases.
INPUT_HEAD=$'y\nExample.com\ny\ny\nn\ndev.example.org\nprod_db\nprod_u\nSECRETPASSPROD\nSECRETPASSPROD\nstg_db\nstg_u\nSECRETPASSSTG\nSECRETPASSSTG\ndev_db\ndev_u\nSECRETPASSDEV\nSECRETPASSDEV\n'
INPUT_DEPLOY=$'git@example.com:acme/site.git\nmain\nstaging\ndevelopment\n'
# setup_dir_create is overridden so the run uses the world's setup dir instead of mktemp /root. run_main disables
# errexit only around the call because most scenarios expect a non-zero exit; the subshell re-enables it so main
# still stops on the first unexpected command failure, exactly as the real script would.
setup_dir_create() { printf '%s' "$SETUP_DIR"; }
run_main() { # input; sets rc, out, err
  set +e
  ( set -e; main ) >"$W/out.txt" 2>"$W/err.txt" <<<"$1"
  rc=$?
  set -e
  out=$(<"$W/out.txt"); err=$(<"$W/err.txt")
}

# 1. Success: every site rotated and installed. One ALTER USER per environment (three mysql runs, not one batch)
# so a failure can be attributed to a single site and earlier successes are known to be new.
make_world 1
run_main "${INPUT_HEAD}y"$'\n'"$INPUT_DEPLOY"
assert_eq 0 "$rc" "success exit code ($err)"
sql=$(<"$MYSQL_SQL_FILE")
assert_contains "$sql" "ALTER USER 'prod_u'@'localhost' IDENTIFIED BY 'SECRETPASSPROD';"
assert_contains "$sql" "ALTER USER 'stg_u'@'localhost' IDENTIFIED BY 'SECRETPASSSTG';"
assert_contains "$sql" "ALTER USER 'dev_u'@'localhost' IDENTIFIED BY 'SECRETPASSDEV';"
assert_eq 3 "$(grep -c '^ALTER USER' "$MYSQL_SQL_FILE")" "one ALTER USER per environment"
# The old passwords never appear in SQL: on the success path only the new one is set. Old values are reserved for
# rollback, which is why the rollback scenarios below assert them explicitly.
assert_not_contains "$sql" OLDPASS
# argv may carry the option file, but never the password, a user name or a database name; "-p" is the shorthand
# that would put the password on the command line.
args=$(<"$MYSQL_ARGS_FILE")
assert_eq 3 "$(grep -c . "$MYSQL_ARGS_FILE")" "mysql runs"
assert_contains "$args" "--defaults-extra-file=$MYSQL_CNF"
for v in SECRETPASS OLDPASS prod_u -p; do assert_not_contains "$args" "$v"; done
# The whole bundle, including credentials.txt and the script's log, is 0600 and owned by root (the test user
# here). Site-auth files live outside this loop because they are written per environment.
for f in wp-secrets.php wp-config.php .htaccess .htaccess.404 .htaccess.redirects .htaccess.production .htaccess.staging .htaccess.development .htpasswd deploy-config.php deploy.php credentials.txt secrets-update.log; do
  [[ -f "$SETUP_DIR/$f" ]] || fail "missing $f"
  assert_file_mode "$SETUP_DIR/$f" 600
  assert_eq "$(id -un)" "$(stat -c %U "$SETUP_DIR/$f")" "owner of $f"
done
[[ -z "$(find "$SETUP_DIR" -name 'deploy.php.*')" ]] || fail "temporary deploy.php left behind"
# Sites receive exactly the reviewed bundle (byte-for-byte), at 0440, with the previous files kept owner-only in
# the setup directory for manual recovery.
for d in example.com stg.example.com dev.example.org; do
  for f in wp-config.php wp-secrets.php .htaccess .htaccess.404 .htaccess.redirects .htaccess.production .htaccess.staging .htaccess.development deploy-config.php deploy.php; do
    assert_file_mode "$SITE_ROOT/$d/public_html/$f" 440
    cmp -s "$SETUP_DIR/$f" "$SITE_ROOT/$d/public_html/$f" || fail "content differs: $d/$f"
  done
  assert_file_mode "$SITE_ROOT/$d/.htpasswd" 640
  assert_contains "$(<"$SETUP_DIR/previous/$d/wp-config.php")" "OLD $d wp-config.php"
done
assert_contains "$(<"$SETUP_DIR/wp-config.php")" "\$table_prefix = 'custom_wp_';"
assert_file_mode "$SETUP_DIR/previous/example.com" 700
no_leftovers
secrets=$(<"$SETUP_DIR/wp-secrets.php")
for v in SECRETPASSPROD SECRETPASSSTG SECRETPASSDEV prod_db prod_u stg_u dev_u; do assert_not_contains "$secrets" "$v"; done
assert_contains "$secrets" "'dev.example.org' => 'development'"
# DB_HOST is not rotated: each environment keeps the host of its live wp-secrets.php (an external server)
assert_eq db.example.com:3307 "$(read_live_secret "$SETUP_DIR/wp-secrets.php" DB_HOST production)" "production DB_HOST kept"
assert_eq db.example.com "$(read_live_secret "$SETUP_DIR/wp-secrets.php" DB_HOST staging)" "staging DB_HOST kept"
assert_eq localhost "$(read_live_secret "$SETUP_DIR/wp-secrets.php" DB_HOST development)" "development DB_HOST kept"
assert_not_contains "$secrets" 'dev.example.com'
assert_contains "$(<"$SETUP_DIR/deploy-config.php")" "'/srv/www/dev.example.org'"
assert_contains "$(<"$SETUP_DIR/.htaccess.development")" 'https://dev.example.org/'
# the new file decrypts to the entered plaintext, and the old one was read through the legacy format
enc=$(read_live_secret "$SETUP_DIR/wp-secrets.php" DB_PASSWORD production)
assert_eq "SECRETPASSPROD" "$(decrypt_value "$enc" "$KEY" "$IV")" "encrypted DB password round trip"
enc=$(read_live_secret "$W/old-wp-secrets.php" DB_PASSWORD development)
assert_eq "OLDPASSDEV" "$(decrypt_value "$enc" "$KEY" "$IV")" "legacy-format DB password"
assert_file_mode "$SITE_AUTH_DIR" 700
for d in stg.example.com dev.example.org; do
  assert_file_mode "$SITE_AUTH_DIR/$d.env" 600
  assert_eq $'AUTH_USER=example\nAUTH_PASSWORD=review' "$(<"$SITE_AUTH_DIR/$d.env")" "site-auth $d"
done
[[ ! -e "$SITE_AUTH_DIR/example.com.env" ]] || fail "production must not have a site-auth file"
assert_contains "$(<"$SETUP_DIR/.htpasswd")" 'example:{stub}review'
grep -q 'production webhook: https://www.example.com/deploy.php?t=[0-9a-f]\{64\}&b=main$' "$SETUP_DIR/credentials.txt" || fail "production webhook missing"
grep -q 'development webhook: https://example:review@dev.example.org/deploy.php?t=[0-9a-f]\{64\}&b=development$' "$SETUP_DIR/credentials.txt" || fail "development webhook missing"
no_secrets_in "$(<"$LOG_FILE")$out$err"

# 2. ALTER USER fails for staging: production is rotated and installed, staging and development are unchanged.
# The failing statement is staging's new password, so no staging file is installed; development is not attempted
# at all. The three-line summary must name each group correctly, and the two ALTERs prove the run stopped.
make_world 2
export MYSQL_FAIL_ON="SECRETPASSSTG"
run_main "${INPUT_HEAD}y"$'\n'"$INPUT_DEPLOY"
assert_eq 1 "$rc" "ALTER failure exit code"
# Two statements: production's success and staging's failed attempt. A third would mean development ran after a
# failure; a rollback statement here would mean the code tried to undo an ALTER that never happened.
assert_eq 2 "$(grep -c '^ALTER USER' "$MYSQL_SQL_FILE")" "development must not be attempted after a failure"
assert_contains "$err" "Rotated (new password and new files installed): production"
assert_contains "$err" "Failed: staging"
assert_contains "$err" "Not changed (not attempted): development"
cmp -s "$SETUP_DIR/wp-secrets.php" "$SITE_ROOT/example.com/public_html/wp-secrets.php" || fail "production must have the new files"
sites_unchanged stg.example.com || fail "staging files changed after a failed ALTER"
sites_unchanged dev.example.org || fail "development files changed"
no_leftovers
# The client error is surfaced (a real failure must not be swallowed), but the statement it echoed contains the
# new password: the scan below proves the text is filtered before it reaches the console or the log.
assert_contains "$err" 'ERROR 1064'
no_secrets_in "$(<"$LOG_FILE")$out$err"

# 3. Install fails for staging after some files were replaced: files and password are rolled back. Every site has
# 11 files, so failure 15 is the 4th staging copy, after three files were already renamed into place. The rollback
# must restore exactly those files and then ALTER staging back to OLDPASSSTG, which is why the last statement is
# the rollback and production keeps its new bundle.
make_world 3
export INSTALL_FAIL_AT=15   # 11 files for production, the 4th file of staging fails
run_main "${INPUT_HEAD}y"$'\n'"$INPUT_DEPLOY"
assert_eq 1 "$rc" "install failure exit code"
assert_contains "$err" "the staging site was rolled back to its previous files and database password"
assert_contains "$err" "Rotated (new password and new files installed): production"
assert_contains "$err" "Failed: staging"
assert_contains "$err" "Not changed (not attempted): development"
sql=$(<"$MYSQL_SQL_FILE")
assert_contains "$sql" "ALTER USER 'stg_u'@'localhost' IDENTIFIED BY 'SECRETPASSSTG';"
assert_contains "$sql" "ALTER USER 'stg_u'@'localhost' IDENTIFIED BY 'OLDPASSSTG';"
# Three statements: production new, staging new, staging back to old. Any other order would mean the password and
# the files could disagree once the command returns.
assert_eq 3 "$(grep -c "^ALTER USER" "$MYSQL_SQL_FILE")" "production, staging, staging rollback"
last=$(grep '^ALTER USER' "$MYSQL_SQL_FILE" | tail -1)
assert_eq "ALTER USER 'stg_u'@'localhost' IDENTIFIED BY 'OLDPASSSTG';" "$last" "rollback is the last statement"
sites_unchanged stg.example.com || fail "staging not restored to its previous files"
sites_unchanged dev.example.org || fail "development changed"
cmp -s "$SETUP_DIR/wp-secrets.php" "$SITE_ROOT/example.com/public_html/wp-secrets.php" || fail "production must keep the new files"
no_leftovers
no_secrets_in "$(<"$LOG_FILE")$out$err"

# 3b. Install fails on the first file of the first site: production's password was already changed, so it must be
# changed back even though no file was replaced. Only two ALTERs may run (production new, production old); staging
# and development are untouched because the failure stops the environment loop.
make_world 4
export INSTALL_FAIL_AT=1
run_main "${INPUT_HEAD}y"$'\n'"$INPUT_DEPLOY"
assert_eq 1 "$rc" "first install failure exit code"
for d in example.com stg.example.com dev.example.org; do sites_unchanged "$d" || fail "$d changed"; done
assert_eq "ALTER USER 'prod_u'@'localhost' IDENTIFIED BY 'OLDPASSPROD';" "$(grep '^ALTER USER' "$MYSQL_SQL_FILE" | tail -1)" "production rolled back"
assert_eq 2 "$(grep -c '^ALTER USER' "$MYSQL_SQL_FILE")" "only production attempted"
no_leftovers

# 3c. Install fails and the rollback ALTER USER fails too: files and password may now disagree, so this is
# CRITICAL rather than an ordinary failure. The file restore is independent of MySQL and must still happen; the
# error message must not include the password even though the MySQL stub echoes the failing statement.
make_world 5
export INSTALL_FAIL_AT=12
export MYSQL_FAIL_ON="'OLDPASSSTG'"
run_main "${INPUT_HEAD}y"$'\n'"$INPUT_DEPLOY"
assert_eq 1 "$rc" "incomplete rollback exit code"
assert_contains "$err" "CRITICAL: the rollback of the staging site was incomplete"
sites_unchanged stg.example.com || fail "staging files must still be restored"
no_secrets_in "$(<"$LOG_FILE")$out$err"

# 3d. A file that did not exist before the install is removed again by the rollback. staging has no deploy.php in
# the snapshot, but the new bundle installs one before the final .htpasswd copy (22nd overall) fails; the rollback
# must delete the newly created file, not just restore the ones that existed.
make_world 5b
rm "$SITE_ROOT/stg.example.com/public_html/deploy.php"; snapshot_sites "$W/snapshot"
export INSTALL_FAIL_AT=22   # staging's last file (.htpasswd), after the new deploy.php was installed
run_main "${INPUT_HEAD}y"$'\n'"$INPUT_DEPLOY"
assert_eq 1 "$rc" "late install failure exit code"
[[ ! -e "$SITE_ROOT/stg.example.com/public_html/deploy.php" ]] || fail "newly created file must be removed by the rollback"
sites_unchanged stg.example.com || fail "staging not restored (new file case)"
no_leftovers

# 4. Old credentials cannot be read: nothing is changed in MySQL or in any site. Three shapes are covered because
# they fail at different points: a missing wp-secrets.php, a file that is not a config at all, and a Ciphertext
# that cannot be decrypted. The last case also uses a different DB user than the live one; all must stop before
# the first ALTER, since the old password is needed for any rollback.
make_world 6
rm "$SITE_ROOT/stg.example.com/public_html/wp-secrets.php"; snapshot_sites "$W/snapshot"
run_main "${INPUT_HEAD}y"$'\n'"$INPUT_DEPLOY"
assert_eq 1 "$rc" "unreadable old credentials exit code"
assert_contains "$err" "no database was changed"
assert_eq "" "$(<"$MYSQL_SQL_FILE")" "mysql untouched"
for d in example.com stg.example.com dev.example.org; do sites_unchanged "$d" || fail "$d changed"; done
make_world 7
rm -f "$SITE_ROOT/example.com/public_html/wp-secrets.php"; printf 'not a config\n' >"$SITE_ROOT/example.com/public_html/wp-secrets.php"
run_main "${INPUT_HEAD}y"$'\n'"$INPUT_DEPLOY"
assert_eq 1 "$rc" "garbage old config exit code"; assert_eq "" "$(<"$MYSQL_SQL_FILE")" "mysql untouched (garbage config)"
make_world 8
sed -i "s#'production' => '[0-9a-f]\{32\}:[^']*'#'production' => 'AAAA:bad'#" "$SITE_ROOT/example.com/public_html/wp-secrets.php"
run_main "${INPUT_HEAD}y"$'\n'"$INPUT_DEPLOY"
assert_eq 1 "$rc" "undecryptable old config exit code"; assert_eq "" "$(<"$MYSQL_SQL_FILE")" "mysql untouched (undecryptable)"
# the live site uses another database user than the one entered
make_world 9
run_main "${INPUT_HEAD//prod_u/other_u}y"$'\n'"$INPUT_DEPLOY"
assert_eq 1 "$rc" "different user exit code"; assert_eq "" "$(<"$MYSQL_SQL_FILE")" "mysql untouched (different user)"

# 5. Two environments sharing a database user are rejected before anything is generated: rotating one would
# invalidate the other's config, and a rollback could not restore the two independently.
make_world 10
run_main "${INPUT_HEAD//stg_u/prod_u}y"$'\n'"$INPUT_DEPLOY"
assert_eq 1 "$rc" "shared user exit code"
assert_contains "$err" "use the same database user"
assert_eq "" "$(<"$MYSQL_SQL_FILE")" "mysql untouched (shared user)"
[[ ! -e "$SETUP_DIR/wp-secrets.php" ]] || fail "nothing may be generated for a shared user"

# 6. Bundle problems stop the run before MySQL is touched, and leave no partial deploy.php. fail-deploy is the
# important one: curl exits non-zero after writing part of the file, so a naive `curl -o deploy.php` would leave a
# truncated webhook in the setup tree. The three modes cover deploy download, salt download and invalid PHP.
for mode in fail-deploy fail-salts bad-php; do
  make_world "11-$mode"
  export CURL_MODE=$mode
  run_main "${INPUT_HEAD}y"$'\n'"$INPUT_DEPLOY"
  assert_eq 1 "$rc" "$mode exit code"
  assert_eq "" "$(<"$MYSQL_SQL_FILE")" "mysql untouched ($mode)"
  for d in example.com stg.example.com dev.example.org; do sites_unchanged "$d" || fail "$d changed ($mode)"; done
  [[ -z "$(find "$SETUP_DIR" -name 'deploy.php.*')" ]] || fail "temporary deploy.php left behind ($mode)"
  if [[ $mode == fail-deploy ]]; then [[ ! -e "$SETUP_DIR/deploy.php" ]] || fail "partial deploy.php left behind"; fi
  no_secrets_in "$(<"$LOG_FILE")$out$err"
done

# 7. Declining the update only produces the bundle: the files are there for a manual review, but MySQL is not
# called and no live site is touched. This is the "prepare now, apply later" path.
make_world 12
run_main "${INPUT_HEAD}n"$'\n'"$INPUT_DEPLOY"
assert_eq 0 "$rc" "declined exit code"
assert_eq "" "$(<"$MYSQL_ARGS_FILE")" "mysql not called when declined"
[[ -f "$SETUP_DIR/wp-secrets.php" ]] || fail "bundle still generated when update declined"
for d in example.com stg.example.com dev.example.org; do sites_unchanged "$d" || fail "$d changed when declined"; done
assert_contains "$out" "were not changed"

# 7b. External MySQL: the connection globals select the account host. The ALTER USER targets
# that host, never localhost, and a live DB_HOST is still preserved. A live file without a DB_HOST value falls
# back to the server address derived from MYSQL_HOST/MYSQL_PORT. The absent-file case above already proved the local default.
MYSQL_MODE=external; MYSQL_HOST=db.example.com; MYSQL_PORT=3307; MYSQL_ACCOUNT_HOST=10.0.%
make_world 20
run_main "${INPUT_HEAD}y"$'\n'"$INPUT_DEPLOY"
assert_eq 0 "$rc" "external success exit code ($err)"
sql=$(<"$MYSQL_SQL_FILE")
assert_contains "$sql" "ALTER USER 'prod_u'@'10.0.%' IDENTIFIED BY 'SECRETPASSPROD';"
assert_contains "$sql" "ALTER USER 'stg_u'@'10.0.%' IDENTIFIED BY 'SECRETPASSSTG';"
assert_contains "$sql" "ALTER USER 'dev_u'@'10.0.%' IDENTIFIED BY 'SECRETPASSDEV';"
assert_not_contains "$sql" "@'localhost'"
assert_eq db.example.com:3307 "$(read_live_secret "$SETUP_DIR/wp-secrets.php" DB_HOST production)" "external production DB_HOST kept"
assert_eq localhost "$(read_live_secret "$SETUP_DIR/wp-secrets.php" DB_HOST development)" "live development DB_HOST kept"


# 7c. WordPress disabled in features.env: there is no wp-secrets.php to rotate, so main stops before the first prompt
# is answered, before the setup directory, any generated file, MySQL or a site is touched.
assert_contains "$(sed -n '/^main() {$/,/^}$/p' scripts/sbin/24.04/secrets-update.sh)" 'load_features_env || die'
write_features_env "$FEATURES_ENV_FILE" 0
make_world 22
setup_before=$(ls -A "$SETUP_DIR")
run_main "${INPUT_HEAD}y"$'\n'"$INPUT_DEPLOY"
assert_eq 1 "$rc" "WordPress disabled exit code"
assert_contains "$err" 'WordPress is disabled on this server'
assert_contains "$err" 'no wp-secrets.php to rotate'
assert_eq "" "$(<"$MYSQL_ARGS_FILE")" "mysql not called without WordPress"
assert_eq "$setup_before" "$(ls -A "$SETUP_DIR")" "nothing generated without WordPress"
for d in example.com stg.example.com dev.example.org; do sites_unchanged "$d" || fail "$d changed without WordPress"; done
[[ ! -e "$SITE_AUTH_DIR" ]] || fail "site-auth files written without WordPress"
assert_not_contains "$out" 'Continue?'
# An unsafe features.env stops too, instead of being read as either choice.
chmod 644 "$FEATURES_ENV_FILE"
make_world 23
run_main "${INPUT_HEAD}y"$'\n'"$INPUT_DEPLOY"
assert_eq 1 "$rc" "unsafe features.env exit code"
assert_eq "" "$(<"$MYSQL_ARGS_FILE")" "mysql not called with an unsafe features.env"
rm -f "$FEATURES_ENV_FILE"

# 8. Missing /root/.my.cnf stops before any change: after the first install root authenticates with the option
# file, so without it the script must fail rather than fall back to a password prompt or a socket login that no
# longer works.
make_world 13
saved=$MYSQL_CNF; MYSQL_CNF="$tmp/none.cnf"
run_main "${INPUT_HEAD}y"$'\n'"$INPUT_DEPLOY"
MYSQL_CNF=$saved
assert_eq 1 "$rc" "missing my.cnf exit code"
assert_eq "" "$(<"$MYSQL_SQL_FILE")" "mysql untouched (no my.cnf)"

# 9. Preflight rejects a directory destination before MySQL is touched: a directory at a file path would make
# install_site_files fail after the password change, leaving a rotated database and no new config.
make_world 14
rm "$SITE_ROOT/stg.example.com/public_html/.htaccess.404"; mkdir "$SITE_ROOT/stg.example.com/public_html/.htaccess.404"; snapshot_sites "$W/snapshot"
run_main "${INPUT_HEAD}y"$'\n'"$INPUT_DEPLOY"
assert_eq 1 "$rc" "directory destination exit code"
assert_eq "" "$(<"$MYSQL_SQL_FILE")" "mysql untouched (directory destination)"
sites_unchanged example.com || fail "production changed"

# Failed MySQL output: neither the stderr text nor the statement reaches the console or the log
assert_not_contains "$(<"$W/err.txt")" 'SECRETPASS'
echo "PASS: secrets update"
