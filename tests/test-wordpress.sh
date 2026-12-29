#!/usr/bin/env bash
# Version: 6.0.0
# Tests the WordPress configuration templates: wp-secrets.php (the per-environment secret store) and
# wp-config.php (the constants WordPress loads).
#
# What this proves: the two templates render with realistic encrypted DB credentials and salts, the generated
# wp-config.php is valid PHP with no leftover placeholders, and the hardening constants are present with the
# exact values the design requires. It is the end-to-end contract between the installer's encryption helpers
# and the file WordPress actually reads.
#
# Needs: php (encryption, rendering guards and `php -l`) and openssl (random key). The whole file skips without
# php because none of the assertions can be meaningful without the generated secret store being decrypted.
set -Eeuo pipefail
cd "$(dirname "$0")/.."
. tests/lib.sh
. scripts/lib/24.04/shared/common.sh

command -v php >/dev/null || skip "php not installed"

tmp=$(mktemp -d); trap 'rm -rf "$tmp"' EXIT
# Random 32-byte key per run. It is not pinned because the tests only round-trip through the generated file;
# a fixed key would still work but a random one also proves nothing depends on a particular key value.
key=$(openssl rand -hex 32)

# The template requires a value for every placeholder. DB identifiers, users and passwords are encrypted
# individually (each encrypt_value call generates its own IV), while domain names stay plaintext because they
# are used for environment detection. Distinct plaintexts per environment make a cross-wired mapping obvious.
secrets_args=(
  PRODUCTION_DOMAIN=example.com STAGING_DOMAIN=stg.example.com DEVELOPMENT_DOMAIN=dev.example.com
  PRODUCTION_DBHOST=localhost STAGING_DBHOST=localhost DEVELOPMENT_DBHOST=localhost
  PRODUCTION_DBNAME="$(encrypt_value prod_db "$key")" PRODUCTION_DBUSER="$(encrypt_value prod_user "$key")"
  PRODUCTION_DBPASS="$(encrypt_value prod_pass "$key")"
  STAGING_DBNAME="$(encrypt_value stg_db "$key")" STAGING_DBUSER="$(encrypt_value stg_user "$key")"
  STAGING_DBPASS="$(encrypt_value stg_pass "$key")"
  DEVELOPMENT_DBNAME="$(encrypt_value dev_db "$key")" DEVELOPMENT_DBUSER="$(encrypt_value dev_user "$key")"
  DEVELOPMENT_DBPASS="$(encrypt_value dev_pass "$key")"
)
# WordPress needs eight independent key/salt constants. Encrypting each with a value derived from its own name
# ("salt-$s") means a loop that accidentally reuses one value or wires the wrong name is detected.
for s in AUTH_KEY SECURE_AUTH_KEY LOGGED_IN_KEY NONCE_KEY AUTH_SALT SECURE_AUTH_SALT LOGGED_IN_SALT NONCE_SALT; do
  secrets_args+=("$s=$(encrypt_value "salt-$s" "$key")")
done

# wp-secrets.php holds decrypted credentials at runtime, so it is rendered 600. wp-config.php contains no
# secrets itself (it only references $_WP_SECRETS) and is world-readable like a normal web file.
render_template templates/24.04/public_html/wp-secrets.php.tpl "$tmp/wp-secrets.php" 600 "${secrets_args[@]}"
render_template templates/24.04/public_html/wp-config.php.tpl "$tmp/wp-config.php" 644 TABLE_PREFIX=wp_custom_

# Syntax check with the real parser: catches escaping mistakes in the substituted ciphertexts that grep
# assertions would miss. The placeholder grep is belt-and-braces: render_template already fails on unresolved
# placeholders, but wp-config.php is rendered without arguments, so this also catches a newly added placeholder
# that no caller supplies yet.
assert_exit_code 0 php -l "$tmp/wp-config.php" >/dev/null
if grep -q '{{' "$tmp/wp-config.php"; then fail "unresolved placeholder in wp-config.php"; fi

config=$(<"$tmp/wp-config.php")
# WP_AUTO_UPDATE_CORE minor: security minor releases install automatically, while majors need a deliberate,
# tested upgrade. DISALLOW_FILE_EDIT closes the built-in plugin/theme editor, a common pivot after an admin
# compromise. FORCE_SSL_ADMIN keeps admin cookies and credentials off plain HTTP. DISABLE_WP_CRON is WordPress
# core's page-load switch; wp-cron.sh reads the same define to run the site's cron from system cron.
assert_contains "$config" "define('WP_AUTO_UPDATE_CORE', 'minor');"
assert_contains "$config" "define('DISALLOW_FILE_EDIT', true);"
assert_contains "$config" "define('FORCE_SSL_ADMIN', true);"
assert_contains "$config" "define('DISABLE_WP_CRON', true);"
assert_contains "$config" "\$table_prefix = 'wp_custom_';"
# WP_DEBUG itself is always on, but the per-environment secret decides whether errors are displayed or logged.
# Production/staging return false for display, so the exact markup below (including the $_WP_SECRETS lookup)
# also pins that wp-config.php reads the secret store instead of hard-coding a display mode. WP_DEBUG_LOG is
# the inverse, so production logs to a file while development shows errors on screen.
assert_contains "$config" "define('WP_DEBUG', true);"
assert_contains "$config" "define('WP_DEBUG_DISPLAY', \$_WP_SECRETS['WP_DEBUG_DISPLAY']);"
assert_contains "$config" "define('WP_DEBUG_LOG', !\$_WP_SECRETS['WP_DEBUG_DISPLAY']);"

# Non-WordPress mode installs an intentionally empty .htaccess fragment instead of the WordPress base. A
# non-WordPress site has no wp-content or WordPress sensitive files to protect, so the fragment carries no rules at
# all; the environment fragments and deploy configuration assemble around it.
render_template templates/24.04/public_html/htaccess.nonwordpress.tpl "$tmp/htaccess.nonwordpress" 600
plain=$(<"$tmp/htaccess.nonwordpress")
assert_contains "$plain" 'Base .htaccess fragment for sites without WordPress'
for rule in 'RewriteRule' 'FilesMatch' 'Require all denied' 'wp-content' 'wp-config' 'wp-secrets' 'deploy-config'   'BEGIN WordPress' 'wp-json' 'rest_route' 'author=' 'xmlrpc' '/index.php'; do
  assert_not_contains "$plain" "$rule"
done

# The shared modules render the WordPress/WordPress-deploy bundle and WordPress logrotate/CRON only when
# CONFIGURE_WORDPRESS is 1, and pick the non-WordPress .htaccess otherwise; the installer keeps the WP-CLI
# bootstrap inside its CONFIGURE_WORDPRESS guard. The end-to-end behaviour is in test-lamp-flow.sh.
installer=$(<scripts/lib/24.04/setup/main.sh)
sites_module=$(<scripts/lib/24.04/setup/sites.sh)
cron_module=$(<scripts/lib/24.04/setup/cron.sh)
assert_contains "$sites_module" 'htaccess.nonwordpress.tpl'
for marker in 'wp-secrets.php.tpl' 'wp-config.php.tpl'; do
  assert_contains "$sites_module" "$marker"
done
assert_contains "$sites_module" 'SITE_GROUP_WORDPRESS'
assert_contains "$cron_module" 'lyquix-wp-cron'
assert_contains "$cron_module" 'wordpress'
line=$(grep -n -- 'Configure WP-CLI bootstrap' scripts/lib/24.04/setup/main.sh | grep -v '^[0-9]*:[[:space:]]*#' | head -1 | cut -d: -f1)
[[ -n "$line" ]] || fail "installer no longer mentions Configure WP-CLI bootstrap"
guard=$(head -n "$line" scripts/lib/24.04/setup/main.sh | grep -n '^if (( CONFIGURE_WORDPRESS )); then' | tail -1 | cut -d: -f1)
[[ -n "$guard" ]] || fail "Configure WP-CLI bootstrap is not inside a CONFIGURE_WORDPRESS guard"
closed=$(sed -n "$((guard + 1)),$((line - 1))p" scripts/lib/24.04/setup/main.sh | grep -c '^fi$' || true)
assert_eq 0 "$closed" "Configure WP-CLI bootstrap stays inside its CONFIGURE_WORDPRESS guard"

echo "PASS: wordpress config"
