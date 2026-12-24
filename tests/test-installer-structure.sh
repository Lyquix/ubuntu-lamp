#!/usr/bin/env bash
# Version: 6.0.0
# Static structure checks for scripts/lib/24.04/setup/main.sh: the visible stage banners, the stage each
# feature prompt belongs to, the Apache package install location, and the absence of
# environment-variable overrides in production code.
set -Eeuo pipefail
cd "$(dirname "$0")/.."
. tests/lib.sh

script=$(<scripts/lib/24.04/setup/main.sh)
common=$(<scripts/lib/24.04/shared/common.sh)

starts=(
  'STAGE 1 - BOOTSTRAP AND SHARED ASSETS'
  'STAGE 2 - ENCRYPTION KEY'
  'STAGE 3 - BASE SYSTEM'
  'STAGE 4 - UTILITIES AND UNATTENDED UPGRADES'
  'STAGE 5 - WEB TIER - APACHE AND PHP'
  'STAGE 6 - CERTBOT'
  'STAGE 7 - MYSQL SERVER'
  'STAGE 8 - MYSQL CLIENT AND DATABASES'
  'STAGE 9 - WORDPRESS AND DEPLOY'
  'STAGE 10 - SECURITY'
  'STAGE 11 - BACKUPS'
  'STAGE 12 - ROOT CRONTAB'
  'STAGE 13 - WARNINGS AND FINAL STATUS'
)

line_of() { grep -nF -- "$1" scripts/lib/24.04/setup/main.sh | head -1 | cut -d: -f1 || true; }

prev=0
for stage in "${starts[@]}"; do
  start=$(line_of "#   $stage")
  [[ -n "$start" ]] || fail "missing stage start banner: $stage"
  [[ $(grep -cF -- "#   $stage" scripts/lib/24.04/setup/main.sh) -eq 1 ]] || fail "duplicate stage start banner: $stage"
  (( start > prev )) || fail "stage start is out of order: $stage"
  prev=$start
done
assert_not_contains "$script" 'END STAGE'

# The stage numbers in the banners must match the single-column top comment.
for n in $(seq 1 13); do
  grep -qE "^# +$n\\. " <<<"$script" || fail "top stage list is missing stage $n"
done

# Apache packages belong to the web-tier stage, not Utilities; the package arrays live in the shared module.
packages_sh=$(<scripts/lib/24.04/setup/packages.sh)
assert_contains "$packages_sh" 'PACKAGES_APACHE=("apache2" "apachetop" "libapache2-mod-security2")'
apache=$(grep -nF -- 'PACKAGES_APACHE[@]' scripts/lib/24.04/setup/main.sh | head -1 | cut -d: -f1 || true)
web_start=$(line_of '#   STAGE 5 - WEB TIER - APACHE AND PHP')
web_next=$(line_of '#   STAGE 6 - CERTBOT')
util_start=$(line_of '#   STAGE 4 - UTILITIES AND UNATTENDED UPGRADES')
util_next=$(line_of '#   STAGE 5 - WEB TIER - APACHE AND PHP')
[[ -n "$apache" ]] || fail "Apache package install call is missing"
(( apache > web_start && apache < web_next )) || fail "Apache packages are not installed in the web-tier stage"
[[ $(grep -cF -- 'PACKAGES_APACHE[@]' scripts/lib/24.04/setup/main.sh) -eq 1 ]] || fail "Apache packages installed outside the web-tier stage"

# Each feature prompt sits in its own stage.
mysql_prompt=$(line_of 'ask_yes_no "Install MySQL server on this host?"')
mysql_start=$(line_of '#   STAGE 7 - MYSQL SERVER')
mysql_next=$(line_of '#   STAGE 8 - MYSQL CLIENT AND DATABASES')
(( mysql_prompt > mysql_start && mysql_prompt < mysql_next )) || fail "MySQL prompt is outside the MySQL server stage"

wp_prompt=$(line_of 'ask_yes_no "Configure WordPress files and WP-Cron?"')
wp_start=$(line_of '#   STAGE 9 - WORDPRESS AND DEPLOY')
wp_next=$(line_of '#   STAGE 10 - SECURITY')
(( wp_prompt > wp_start && wp_prompt < wp_next )) || fail "WordPress prompt is outside the WordPress stage"

deploy_prompt=$(line_of 'ask_yes_no "Do you want to setup PHP Deploy script?" y')
[[ -n "$deploy_prompt" ]] || fail "PHP Deploy script prompt default is not yes"
(( deploy_prompt > wp_start && deploy_prompt < wp_next )) || fail "deploy prompt is outside the WordPress stage"

tailnet_prompt=$(line_of 'ask_yes_no "Use the Headscale tailnet for SSH?"')
sec_start=$(line_of '#   STAGE 10 - SECURITY')
sec_next=$(line_of '#   STAGE 11 - BACKUPS')
(( tailnet_prompt > sec_start && tailnet_prompt < sec_next )) || fail "tailnet prompt is outside the security stage"

# No environment-variable overrides in production code. The launcher-to-installer handoff uses only the four
# documented internal globals, sourced libraries check the non-environment entry-point marker LYQUIX_ENTRYPOINT,
# and the updater chain uses the four documented internal LYQUIX_UPDATE_* variables; every other LYQUIX_* name is
# rejected.
launcher=$(<lamp-ubuntu.sh)
for var in LYQUIX_ASSET_ROOT LYQUIX_TEMP_DIR LYQUIX_SETUP_VERSION LYQUIX_UBUNTU_RELEASE; do
  assert_contains "$launcher" "export $var="
done
for f in lamp-ubuntu.sh scripts/sbin/24.04/*.sh scripts/lib/24.04/*.sh \
  scripts/lib/24.04/shared/*.sh scripts/lib/26.04/*.sh scripts/lib/26.04/shared/*.sh \
  scripts/lib/24.04/setup/*.sh scripts/lib/24.04/sync/*.sh scripts/lib/24.04/update/*.sh \
  scripts/lib/24.04/migrate/*.sh; do
  [[ -f "$f" ]] || continue
  if grep -nE '(^|[^A-Z0-9_])LYQUIX_[A-Z]' "$f" \
    | grep -vE 'LYQUIX_(ASSET_ROOT|TEMP_DIR|SETUP_VERSION|UBUNTU_RELEASE|ENTRYPOINT|UPDATE_(ARCHIVE_ROOT|TARGET_TAG|FROM_TAG|APT_DONE))([^A-Z0-9_]|$)'; then
    fail "environment-variable override remains in $f"
  fi
done

# MySQL mode and host come from /root/.my.cnf, not a separate state file.
assert_not_contains "$script" 'mysql.env'
assert_not_contains "$common" 'mysql.env'
assert_contains "$common" 'mysql_cnf_host'
assert_contains "$common" 'mysql_cnf_port'
assert_contains "$(<scripts/sbin/24.04/site-setup.sh)" 'mysql_cnf_host'
assert_contains "$(<scripts/sbin/24.04/secrets-update.sh)" 'mysql_cnf_host'
assert_not_contains "$script" 'write_mysql_env'
assert_not_contains "$common" 'write_mysql_env'
assert_not_contains "$common" 'load_mysql_env'

# The MySQL mode switch is a hard stop with no environment escape hatch.
assert_not_contains "$script" 'cannot switch MySQL mode'
assert_not_contains "$script" 'ALLOW_MYSQL_MODE_SWITCH'
assert_not_contains "$script" 'FORCE_ARG'
assert_not_contains "$script" 'ROTATE_KEYS'
assert_not_contains "$script" 'resolve_enc_material'
assert_contains "$script" 'ENC_KEY=$(rand_hex 32)'
assert_contains "$script" 'ENC_IV=$(rand_hex 16)'

# The WordPress choice is still reported to the maintenance scripts, but through a file, not the environment.
assert_contains "$script" 'write_features_env'
assert_contains "$common" '/etc/lyquix/features.env'

# The installer loads the strict setup.env writer from the installed root-owned copy and records the final choices.
assert_contains "$script" '. "$LIB_DIR/shared/setupenv.sh"'
assert_contains "$script" 'setup_env_write /etc/lyquix/setup.env "$LYQUIX_SETUP_VERSION"'
assert_contains "$script" 'DEPLOY_ENABLED=0'
assert_contains "$script" 'DEPLOY_ENABLED=1'

echo "PASS: installer structure"
