#!/usr/bin/env bash
# Version: 6.0.0
# Tests the generated PHP configuration files: wp-secrets.php, wp-config.php and deploy-config.php.
#
# What this proves: the templates survive adversarial values (apostrophes, backslashes, shell and Perl
# metacharacters) and still produce valid PHP; the generated secret store resolves the right value for each
# environment and encryption format; local mode needs no key but stays deterministic; the environment-selection
# precedence is WPCONFIG_ENVNAME, then HTTP_HOST, then local; and missing/wrong keys fail instead of exposing
# plaintext. It is the deepest check of the encryption and escaping contract the installers depend on.
#
# Needs: php (render/decrypt/lint) and openssl (random key and legacy IV). The suite skips without php because
# every generated artifact is meant to be executed by PHP.
set -Eeuo pipefail
cd "$(dirname "$0")/.."
. tests/lib.sh
. scripts/lib/24.04/shared/common.sh

command -v php >/dev/null || skip "php not installed"

tmp=$(mktemp -d); trap 'rm -rf "$tmp"' EXIT
# Fresh key and IV per run: the test must not depend on particular key material. The IV is only for the legacy
# format, which used a fixed IV supplied out of band by WPCONFIG_ENCIV.
key=$(openssl rand -hex 32)
legacy_iv=$(openssl rand -hex 16)
salt_names=(AUTH_KEY SECURE_AUTH_KEY LOGGED_IN_KEY NONCE_KEY AUTH_SALT SECURE_AUTH_SALT LOGGED_IN_SALT NONCE_SALT)

# Passwords are chosen to break naive quoting: punctuation such as @ $ & / + = commonly breaks shells and/or
# Perl substitutions, and the staging value adds an apostrophe and a backslash (SQL/PHP quoting). The production
# value's $& is especially important: in a Perl s/// replacement it expands to the whole match, so an inline
# substitution would corrupt it. render_template passes values through the environment, which is what makes this
# safe.
dbpass_prod='p@ss$&/+=word'
dbpass_stg="st'g\$&pw"
dbpass_dev='dev/pass+=='

# One encrypted value per placeholder. Domains stay plaintext because wp-secrets.php uses them to map the
# request host to an environment; credentials and salts are encrypted with the per-run key.
secrets_args=(
  PRODUCTION_DOMAIN=example.com STAGING_DOMAIN=stg.example.com DEVELOPMENT_DOMAIN=dev.example.com
  PRODUCTION_DBHOST=localhost STAGING_DBHOST=localhost DEVELOPMENT_DBHOST=localhost
  PRODUCTION_DBNAME="$(encrypt_value prod_db "$key")" PRODUCTION_DBUSER="$(encrypt_value prod_user "$key")"
  PRODUCTION_DBPASS="$(encrypt_value "$dbpass_prod" "$key")"
  STAGING_DBNAME="$(encrypt_value stg_db "$key")" STAGING_DBUSER="$(encrypt_value stg_user "$key")"
  STAGING_DBPASS="$(encrypt_value "$dbpass_stg" "$key")"
  DEVELOPMENT_DBNAME="$(encrypt_value dev_db "$key")" DEVELOPMENT_DBUSER="$(encrypt_value dev_user "$key")"
  DEVELOPMENT_DBPASS="$(encrypt_value "$dbpass_dev" "$key")"
)
for s in "${salt_names[@]}"; do secrets_args+=("$s=$(encrypt_value "salt-$s" "$key")"); done

render_template templates/24.04/public_html/wp-secrets.php.tpl "$tmp/wp-secrets.php" 600 "${secrets_args[@]}"
render_template templates/24.04/public_html/wp-config.php.tpl "$tmp/wp-config.php" 644 TABLE_PREFIX=wp_custom_
# Branch and repository values with quotes/backslashes must survive as PHP literals
# These are embedded as PHP source (not as runtime secret lookups), so they go through php_literal. The values
# deliberately mix quote styles: an apostrophe and a backslash in a shell variable is exactly the input that
# used to produce broken generated PHP.
branch_prod="release/it's"
branch_stg='stage\\x'
git_addr="git@github.com:Lyquix/it's-a\\site.git"
render_template templates/24.04/public_html/deploy-config.php.tpl "$tmp/deploy-config.php" 600 \
  PRODUCTION_DOMAIN=example.com STAGING_DOMAIN=stg.example.com DEVELOPMENT_DOMAIN=dev.example.com \
  PRODUCTION_BRANCH_LITERAL="$(php_literal "$branch_prod")" STAGING_BRANCH_LITERAL="$(php_literal "$branch_stg")" \
  DEVELOPMENT_BRANCH_LITERAL="$(php_literal develop)" \
  PRODUCTION_TOKEN="$(encrypt_value tok-prod "$key")" STAGING_TOKEN="$(encrypt_value tok-stg "$key")" \
  DEVELOPMENT_TOKEN="$(encrypt_value tok-dev "$key")" GITADDR_LITERAL="$(php_literal "$git_addr")"

# A parse check is the only assertion that proves the substitutions did not break PHP syntax; the placeholder
# grep catches a template rendered without all of its arguments (render_template normally guarantees this, but
# this also covers templates that gain placeholders later).
for f in wp-secrets wp-config deploy-config; do
  assert_exit_code 0 php -l "$tmp/$f.php" >/dev/null
  if grep -q '{{' "$tmp/$f.php"; then fail "unresolved placeholder in $f.php"; fi
done
# wp-secrets.php holds runtime credentials; wp-config.php does not and follows normal web-file permissions.
assert_file_mode "$tmp/wp-secrets.php" 600

# wp-config hardening constants and existing debug logic
# These duplicate the wordpress suite's checks at the template level, so a change to the template is caught
# even if the simpler suite is not run. Values are asserted with their exact PHP syntax on purpose.
config=$(<"$tmp/wp-config.php")
for needle in "\$table_prefix = 'wp_custom_';" "define('DISABLE_WP_CRON', true);" "define('FORCE_SSL_ADMIN', true);" \
  "define('WP_AUTO_UPDATE_CORE', 'minor');" "define('DISALLOW_FILE_EDIT', true);" \
  "define('WP_DEBUG', true);" "define('WP_DEBUG_DISPLAY', \$_WP_SECRETS['WP_DEBUG_DISPLAY']);" \
  "define('WP_DEBUG_LOG', !\$_WP_SECRETS['WP_DEBUG_DISPLAY']);"; do
  assert_contains "$config" "$needle"
done
# The debug display decision is computed per environment and must not be a stored secret: if it were a secret,
# an operator could set production to display errors and leak paths/SQL to visitors.
assert_not_contains "$(<"$tmp/wp-secrets.php")" "'WP_DEBUG' =>"

# Print the value of one secret as seen by the generated wp-secrets.php
# The env assignments are applied only to the php child, so one assertion cannot leak state into the next.
# `env -u VAR` is used later to prove the CLI defaults when variables are absent from the environment.
secret() { # name, then env assignments
  local name=$1; shift
  env "$@" php -r 'require $argv[1]; echo $_WP_SECRETS[$argv[2]];' "$tmp/wp-secrets.php" "$name"
}
secrets_env=(WPCONFIG_ENCKEY="$key")

# Each environment must return its own plaintext, and passwords with quotes/metacharacters must survive the
# decrypt path unchanged. Checking DB_HOST (never encrypted) and every salt covers the two storage shapes.
assert_eq prod_db "$(secret DB_NAME "${secrets_env[@]}" WPCONFIG_ENVNAME=production)" "production DB_NAME"
assert_eq prod_user "$(secret DB_USER "${secrets_env[@]}" WPCONFIG_ENVNAME=production)" "production DB_USER"
assert_eq "$dbpass_prod" "$(secret DB_PASSWORD "${secrets_env[@]}" WPCONFIG_ENVNAME=production)" "production DB_PASSWORD"
assert_eq localhost "$(secret DB_HOST "${secrets_env[@]}" WPCONFIG_ENVNAME=production)" "production DB_HOST"
assert_eq localhost "$(secret DB_HOST "${secrets_env[@]}" WPCONFIG_ENVNAME=staging)" "staging DB_HOST"
assert_eq localhost "$(secret DB_HOST "${secrets_env[@]}" WPCONFIG_ENVNAME=development)" "development DB_HOST"
# An external server: each environment's DB_HOST placeholder is rendered into the generated file, in clear text
# (a host:port value for a non-default port), while the local environment keeps 127.0.0.1.
render_template templates/24.04/public_html/wp-secrets.php.tpl "$tmp/wp-secrets-remote.php" 600 "${secrets_args[@]}" \
  PRODUCTION_DBHOST=db.example.com:3307 STAGING_DBHOST=db.example.com DEVELOPMENT_DBHOST=db-dev.example.com
assert_exit_code 0 php -l "$tmp/wp-secrets-remote.php" >/dev/null
remote_secret() { env "${secrets_env[@]}" "$2" php -r 'require $argv[1]; echo $_WP_SECRETS["DB_HOST"];' "$tmp/wp-secrets-remote.php"; }
assert_eq db.example.com:3307 "$(remote_secret DB_HOST WPCONFIG_ENVNAME=production)" "remote production DB_HOST"
assert_eq db.example.com "$(remote_secret DB_HOST WPCONFIG_ENVNAME=staging)" "remote staging DB_HOST"
assert_eq db-dev.example.com "$(remote_secret DB_HOST WPCONFIG_ENVNAME=development)" "remote development DB_HOST"
assert_eq 127.0.0.1 "$(remote_secret DB_HOST WPCONFIG_ENVNAME=local)" "remote render keeps the local DB_HOST"
assert_contains "$(<"$tmp/wp-secrets-remote.php")" "'production' => 'db.example.com:3307'"
assert_eq stg_db "$(secret DB_NAME "${secrets_env[@]}" WPCONFIG_ENVNAME=staging)" "staging DB_NAME"
assert_eq "$dbpass_stg" "$(secret DB_PASSWORD "${secrets_env[@]}" WPCONFIG_ENVNAME=staging)" "staging DB_PASSWORD"
assert_eq dev_user "$(secret DB_USER "${secrets_env[@]}" WPCONFIG_ENVNAME=development)" "development DB_USER"
assert_eq "$dbpass_dev" "$(secret DB_PASSWORD "${secrets_env[@]}" WPCONFIG_ENVNAME=development)" "development DB_PASSWORD"
for s in "${salt_names[@]}"; do
  assert_eq "salt-$s" "$(secret "$s" "${secrets_env[@]}" WPCONFIG_ENVNAME=production)" "production $s"
done

# WP_DEBUG_DISPLAY per environment
# var_export is used instead of echo so false prints as `false` rather than an empty string, making the
# assertion distinguish "false" from "not set".
debug_display() { env "$@" php -r 'require $argv[1]; echo var_export($_WP_SECRETS["WP_DEBUG_DISPLAY"], true);' "$tmp/wp-secrets.php"; }
assert_eq false "$(debug_display "${secrets_env[@]}" WPCONFIG_ENVNAME=production)" "production debug display"
assert_eq false "$(debug_display "${secrets_env[@]}" WPCONFIG_ENVNAME=staging)" "staging debug display"
assert_eq true "$(debug_display "${secrets_env[@]}" WPCONFIG_ENVNAME=development)" "development debug display"

# Local: plaintext values, generated salts, no key required, CLI defaults to local
# Local development has no encrypted values and no key; salts are generated inside the template. Two calls with
# the same inputs must agree (64 chars), because regenerating salts on every request would invalidate logins,
# and all eight values must be distinct. With a key set the salts must differ from the keyless case, proving the
# key participates rather than being ignored.
assert_eq dbname "$(secret DB_NAME env -u WPCONFIG_ENVNAME -u WPCONFIG_ENCKEY)" "local DB_NAME"
assert_eq dbuser "$(secret DB_USER WPCONFIG_ENVNAME=local)" "local DB_USER"
assert_eq dbpassword "$(secret DB_PASSWORD WPCONFIG_ENVNAME=local)" "local DB_PASSWORD"
assert_eq 127.0.0.1 "$(secret DB_HOST WPCONFIG_ENVNAME=local)" "local DB_HOST"
assert_eq true "$(debug_display WPCONFIG_ENVNAME=local)" "local debug display"
declare -A local_salt
for s in "${salt_names[@]}"; do
  value=$(secret "$s" WPCONFIG_ENVNAME=local)
  assert_eq 64 "${#value}" "local $s length"
  assert_eq "$value" "$(secret "$s" WPCONFIG_ENVNAME=local)" "local $s is deterministic"
  assert_not_contains "$value" "{{"
  [[ -z "${local_salt[$value]:-}" ]] || fail "local salts are not unique ($s)"
  local_salt[$value]=$s
done
[[ "$(secret AUTH_KEY WPCONFIG_ENVNAME=local)" != "$(secret AUTH_KEY WPCONFIG_ENVNAME=local WPCONFIG_ENCKEY="$key")" ]] \
  || fail "local salts should depend on the key when one is set"

# Environment selection: CLI is local unless WPCONFIG_ENVNAME is set; ENVNAME beats HTTP_HOST
# An unknown WPCONFIG_ENVNAME falls back to local instead of guessing: a typo must not serve a production
# database's secrets from a CLI script. The HTTP_HOST cases below matter only for web requests, so the CLI
# default is asserted with the variable removed rather than merely empty.
assert_eq dbname "$(secret DB_NAME WPCONFIG_ENVNAME=bogus)" "invalid WPCONFIG_ENVNAME falls back to local"
assert_eq prod_db "$(env WPCONFIG_ENVNAME=production WPCONFIG_ENCKEY="$key" php -r '
$_SERVER["HTTP_HOST"] = "stg.example.com"; require $argv[1]; echo $_WP_SECRETS["DB_NAME"];' "$tmp/wp-secrets.php")" \
  "WPCONFIG_ENVNAME wins over HTTP_HOST"
assert_eq dbname "$(env -u WPCONFIG_ENVNAME WPCONFIG_ENCKEY="$key" php -r '
$_SERVER["HTTP_HOST"] = "example.com"; require $argv[1]; echo $_WP_SECRETS["DB_NAME"];' "$tmp/wp-secrets.php")" \
  "CLI without WPCONFIG_ENVNAME stays local"

# Non-CLI HTTP_HOST fallback (simulated by running the template in a non-CLI context)
# There is no web server here, so the template's SAPI guard is rewritten to force the HTTP_HOST branch. That
# intrusive edit is acceptable because it only toggles the branch, and it is the only way to prove host mapping
# without deploying Apache. The host is supplied as "STG.example.com:443" (mixed case, explicit port) to pin
# that matching normalizes case and strips the port.
assert_eq stg_db "$(env -u WPCONFIG_ENVNAME WPCONFIG_ENCKEY="$key" php -r '
$_SERVER["HTTP_HOST"] = "STG.example.com:443";
$code = file_get_contents($argv[1]);
$code = str_replace("php_sapi_name() === ", "php_sapi_name() === \"web\" && ", $code);
eval("?>" . $code); echo $_WP_SECRETS["DB_NAME"];' "$tmp/wp-secrets.php")" "HTTP_HOST fallback selects staging"

# Failure modes: missing key must not return secrets
# Both cases exit 255 (PHP's uncaught-error status) and print nothing useful to stdout; stderr is discarded so
# the expected error does not pollute the test output. The point is that the file refuses to return plaintext
# or a default credential when it cannot decrypt.
assert_exit_code 255 env WPCONFIG_ENVNAME=production php -r 'require $argv[1];' "$tmp/wp-secrets.php" 2>/dev/null
assert_exit_code 255 env WPCONFIG_ENVNAME=production WPCONFIG_ENCKEY="$(openssl rand -hex 32)" php -r 'require $argv[1];' "$tmp/wp-secrets.php" 2>/dev/null

# Legacy format: base64 ciphertext with the fixed IV from WPCONFIG_ENCIV
# Sites created before the per-value IV format stored base64 ciphertext encrypted with one fixed IV. The
# ciphertext is built with openssl_encrypt's base64 output (not the new iv:cipher form) precisely to emulate an
# old secrets file, then rendered into a fresh template. With WPCONFIG_ENCIV set it must decrypt; without it the
# file must fail rather than invent an IV and emit garbage credentials.
legacy_cipher=$(printf '%s\n%s\n%s' "$key" "$legacy_iv" "legacy_db" | php -r '
[$k, $i, $p] = explode("\n", stream_get_contents(STDIN));
echo openssl_encrypt($p, "AES-256-CBC", hex2bin($k), 0, hex2bin($i));')
render_template templates/24.04/public_html/wp-secrets.php.tpl "$tmp/wp-secrets-legacy.php" 600 "${secrets_args[@]}" "PRODUCTION_DBNAME=$legacy_cipher"
assert_exit_code 0 php -l "$tmp/wp-secrets-legacy.php" >/dev/null
assert_eq legacy_db "$(env WPCONFIG_ENVNAME=production WPCONFIG_ENCKEY="$key" WPCONFIG_ENCIV="$legacy_iv" \
  php -r 'require $argv[1]; echo $_WP_SECRETS["DB_NAME"];' "$tmp/wp-secrets-legacy.php")" "legacy fixed-IV value decrypts"
assert_exit_code 255 env WPCONFIG_ENVNAME=production WPCONFIG_ENCKEY="$key" php -r 'require $argv[1];' "$tmp/wp-secrets-legacy.php" 2>/dev/null

# deploy-config: token decrypt, ENVNAME first, branch and base dir
# deploy() requires the generated file and echoes a constant, again with env scoped to the child process.
deploy() { # constant, then env assignments
  local name=$1; shift
  env "$@" php -r 'require $argv[1]; echo constant($argv[2]);' "$tmp/deploy-config.php" "$name"
}
assert_eq tok-prod "$(deploy ACCESS_TOKEN WPCONFIG_ENCKEY="$key" WPCONFIG_ENVNAME=production)" "production token"
assert_eq tok-stg "$(deploy ACCESS_TOKEN WPCONFIG_ENCKEY="$key" WPCONFIG_ENVNAME=staging)" "staging token"
assert_eq tok-dev "$(deploy ACCESS_TOKEN WPCONFIG_ENCKEY="$key" WPCONFIG_ENVNAME=development)" "development token"
# Same precedence rules as the secret store, checked against a different generated file so the deploy path
# cannot accidentally use only HTTP_HOST.
assert_eq tok-stg "$(env WPCONFIG_ENVNAME=staging WPCONFIG_ENCKEY="$key" php -r '
$_SERVER["HTTP_HOST"] = "example.com"; require $argv[1]; echo ACCESS_TOKEN;' "$tmp/deploy-config.php")" \
  "deploy WPCONFIG_ENVNAME wins over HTTP_HOST"
assert_eq tok-dev "$(env -u WPCONFIG_ENVNAME WPCONFIG_ENCKEY="$key" php -r '
$_SERVER["HTTP_HOST"] = "dev.example.com"; require $argv[1]; echo ACCESS_TOKEN;' "$tmp/deploy-config.php")" \
  "deploy HTTP_HOST fallback"
# BRANCH is stored as a PHP-serialized array because the deploy tooling expects that shape. The literal
# serialization pins the exact format; the apostrophe and backslash cases compare against PHP's own serialize()
# so the expected escaping tracks PHP instead of being hand-written and possibly wrong.
assert_eq 'a:1:{i:0;s:7:"develop";}' "$(deploy BRANCH WPCONFIG_ENCKEY="$key" WPCONFIG_ENVNAME=development)" "development branch"
assert_eq "$(php -r 'echo serialize([$argv[1]]);' "$branch_prod")" "$(deploy BRANCH WPCONFIG_ENCKEY="$key" WPCONFIG_ENVNAME=production)" \
  "branch with apostrophe round-trips"
assert_eq "$(php -r 'echo serialize([$argv[1]]);' "$branch_stg")" "$(deploy BRANCH WPCONFIG_ENCKEY="$key" WPCONFIG_ENVNAME=staging)" \
  "branch with backslash round-trips"
# GIT_DIR is derived from the staging domain and keeps its trailing slash; REMOTE_REPOSITORY is the free-form
# address, so round-tripping it proves php_literal plus unserialize do not eat backslashes or apostrophes.
assert_eq /srv/www/stg.example.com/git/ "$(deploy GIT_DIR WPCONFIG_ENCKEY="$key" WPCONFIG_ENVNAME=staging)" "staging git dir"
assert_eq "$git_addr" "$(deploy REMOTE_REPOSITORY WPCONFIG_ENCKEY="$key" WPCONFIG_ENVNAME=production)" "git repository with apostrophe and backslash round-trips"
# The post-rsync command must reference the environment's own fragment; otherwise a staging deploy could apply
# production's redirect/auth rules (or vice versa).
assert_contains "$(deploy COMMANDS_AFTER_RSYNC WPCONFIG_ENCKEY="$key" WPCONFIG_ENVNAME=staging)" ".htaccess.staging"
# Unlike wp-secrets.php, deploy-config.php has no local environment: a deploy must state which environment it
# targets, so an unset WPCONFIG_ENVNAME is a hard failure rather than a silent local fallback.
assert_exit_code 255 env -u WPCONFIG_ENVNAME WPCONFIG_ENCKEY="$key" php -r 'require $argv[1];' "$tmp/deploy-config.php" 2>/dev/null

# deploy-config legacy token: base64 ciphertext with the fixed WPCONFIG_ENCIV
# Same legacy shape as above, but for ACCESS_TOKEN. The file mixes one old-format token with new-format tokens,
# which is what an existing site looks like mid-migration: all three must still decrypt while the legacy IV is
# set. Removing the IV afterwards is not needed here; the wp-secrets legacy case covers the failure mode.
legacy_token=$(printf '%s\n%s\n%s' "$key" "$legacy_iv" "tok-legacy" | php -r '
[$k, $i, $p] = explode("\n", stream_get_contents(STDIN));
echo openssl_encrypt($p, "AES-256-CBC", hex2bin($k), 0, hex2bin($i));')
render_template templates/24.04/public_html/deploy-config.php.tpl "$tmp/deploy-config-legacy.php" 600 \
  PRODUCTION_DOMAIN=example.com STAGING_DOMAIN=stg.example.com DEVELOPMENT_DOMAIN=dev.example.com \
  PRODUCTION_BRANCH_LITERAL="$(php_literal main)" STAGING_BRANCH_LITERAL="$(php_literal staging)" \
  DEVELOPMENT_BRANCH_LITERAL="$(php_literal develop)" PRODUCTION_TOKEN="$legacy_token" \
  STAGING_TOKEN="$(encrypt_value tok-stg "$key")" DEVELOPMENT_TOKEN="$(encrypt_value tok-dev "$key")" \
  GITADDR_LITERAL="$(php_literal git@github.com:Lyquix/site.git)"
assert_exit_code 0 php -l "$tmp/deploy-config-legacy.php" >/dev/null
assert_eq tok-legacy "$(env WPCONFIG_ENVNAME=production WPCONFIG_ENCKEY="$key" WPCONFIG_ENCIV="$legacy_iv" \
  php -r 'require $argv[1]; echo ACCESS_TOKEN;' "$tmp/deploy-config-legacy.php")" "legacy fixed-IV deploy token decrypts"
# The new-format staging token must keep working even though WPCONFIG_ENCIV is set: the presence of the legacy
# IV must not force every value down the legacy code path.
assert_eq tok-stg "$(env WPCONFIG_ENVNAME=staging WPCONFIG_ENCKEY="$key" WPCONFIG_ENCIV="$legacy_iv" \
  php -r 'require $argv[1]; echo ACCESS_TOKEN;' "$tmp/deploy-config-legacy.php")" "new-format token still works with legacy IV set"
assert_exit_code 255 env WPCONFIG_ENVNAME=production WPCONFIG_ENCKEY="$key" php -r 'require $argv[1];' "$tmp/deploy-config-legacy.php" 2>/dev/null

# deploy-config CLI: no HTTP_HOST, so the environment comes from the installed site directory
# (/srv/www/<environment-domain>/public_html), and the encryption key/IV are loaded from the same
# WPCLI_ENV_FILE / /etc/lyquix/wpcli.env file WP-CLI uses. Explicit environment values still win.
cli_env="$tmp/wpcli.env"
printf 'WPCONFIG_ENCKEY=%s\nWPCONFIG_ENCIV=%s\n' "$key" "$legacy_iv" >"$cli_env"
cli_deploy_config() { # domain -> path to a copy of the rendered config in that site directory
  mkdir -p "$tmp/cli/$1/public_html"
  cp "$tmp/deploy-config.php" "$tmp/cli/$1/public_html/deploy-config.php"
  printf '%s\n' "$tmp/cli/$1/public_html/deploy-config.php"
}
assert_eq tok-prod "$(env -u WPCONFIG_ENVNAME -u WPCONFIG_ENCKEY -u WPCONFIG_ENCIV WPCLI_ENV_FILE="$cli_env" \
  php -r 'require $argv[1]; echo ACCESS_TOKEN;' "$(cli_deploy_config example.com)")" \
  "CLI deploy path resolves production"
assert_eq tok-stg "$(env -u WPCONFIG_ENVNAME -u WPCONFIG_ENCKEY -u WPCONFIG_ENCIV WPCLI_ENV_FILE="$cli_env" \
  php -r 'require $argv[1]; echo ACCESS_TOKEN;' "$(cli_deploy_config stg.example.com)")" \
  "CLI deploy path resolves staging"
assert_eq tok-dev "$(env -u WPCONFIG_ENVNAME -u WPCONFIG_ENCKEY -u WPCONFIG_ENCIV WPCLI_ENV_FILE="$cli_env" \
  php -r 'require $argv[1]; echo ACCESS_TOKEN;' "$(cli_deploy_config dev.example.com)")" \
  "CLI deploy path resolves development"
assert_eq tok-stg "$(env -u WPCONFIG_ENCKEY -u WPCONFIG_ENCIV WPCONFIG_ENVNAME=staging WPCLI_ENV_FILE="$cli_env" \
  php -r 'require $argv[1]; echo ACCESS_TOKEN;' "$(cli_deploy_config example.com)")" \
  "CLI deploy WPCONFIG_ENVNAME still wins over path"
mkdir -p "$tmp/cli/example.com/public_html"
cp "$tmp/deploy-config-legacy.php" "$tmp/cli/example.com/public_html/deploy-config-legacy.php"
assert_eq tok-legacy "$(env -u WPCONFIG_ENVNAME -u WPCONFIG_ENCKEY -u WPCONFIG_ENCIV WPCLI_ENV_FILE="$cli_env" \
  php -r 'require $argv[1]; echo ACCESS_TOKEN;' "$tmp/cli/example.com/public_html/deploy-config-legacy.php")" \
  "CLI deploy loads legacy IV from wpcli env"
printf 'WPCONFIG_ENCKEY=%s\n' "$(openssl rand -hex 32)" >"$tmp/wrong.env"
assert_eq tok-prod "$(env -u WPCONFIG_ENVNAME WPCONFIG_ENCKEY="$key" WPCLI_ENV_FILE="$tmp/wrong.env" \
  php -r 'require $argv[1]; echo ACCESS_TOKEN;' "$tmp/cli/example.com/public_html/deploy-config.php")" \
  "explicit WPCONFIG_ENCKEY wins over wpcli env"
assert_exit_code 255 env -u WPCONFIG_ENVNAME -u WPCONFIG_ENCKEY -u WPCONFIG_ENCIV WPCLI_ENV_FILE="$tmp/missing.env" \
  php -r 'require $argv[1];' "$tmp/cli/example.com/public_html/deploy-config.php" 2>/dev/null

echo "PASS: php templates"
