#!/usr/bin/env bash
# Version: 6.0.0
# Proves the installer renders its secret-bearing files from templates with safe modes, never logs a secret or
# exposes it to the web user, generates a fresh encryption key for a fresh install, recognises existing hosts
# entries, and installs the site bundle atomically.
#
# Needs: bash and openssl (rand_hex), plus php (encrypt_value and the template lint); the php-only section is
# skipped when it is absent. No root: the site installer is run with a stubbed install that drops ownership, and
# modes are asserted directly.
set -Eeuo pipefail
cd "$(dirname "$0")/.."
. tests/lib.sh

# Read the installer once; the static assertions below inspect it without executing it.
script=$(<scripts/lib/24.04/setup/main.sh)
security_module=$(<scripts/lib/24.04/setup/security.sh)
sites_module=$(<scripts/lib/24.04/setup/sites.sh)

# The setup directory holds plaintext secrets during generation: it must be root-only (created under /root) and
# outside the document root, and its log may not be readable by the web user.
assert_not_contains "$script" '/srv/www/setup-'
assert_contains "$script" 'SETUP_DIR=$(setup_dir_create)'
assert_contains "$script" 'LOG_FILE="$SETUP_DIR/lamp-ubuntu.log"'
assert_contains "$script" 'chmod 600 "$LOG_FILE"'
assert_contains "$sites_module" 'render_template'
assert_contains "$sites_module" 'encrypt_value'
assert_contains "$script" 'sites_bundle_render "$SETUP_DIR" --fresh'
assert_contains "$script" 'sites_prepare_db_credentials "$domain" "$ENC_KEY"'
assert_contains "$script" 'sites_fetch_encrypted_salts "$domain" "$ENC_KEY"'

# The old local log_msg, LOGMSG array and DEBUG trap are gone: they bypassed the shared logger, and a DEBUG trap
# that echoed every command would print secrets. Both must stay out of the installer.
if grep -nE '^log_msg\(\)|LOGMSG|trap .* DEBUG|trap_error' scripts/lib/24.04/setup/main.sh; then
  fail "old log_msg/DEBUG trap still present"
fi

# No secret is ever passed to log_msg. Scanning call sites is exact enough here because every secret variable is
# named: once a value reaches the log it persists in the setup directory and ends up in bug reports.
if grep -nE 'log_msg.*(ENC_KEY|ENC_IV|ENCKEY|ENCIV|dbpass|HTPASS|HTPASSWD|ACCESS_TOKEN|tokens\[|\$value|\$salt|encrypted_|Encryption|dbname|dbuser|dbpass)' scripts/lib/24.04/setup/main.sh; then
  fail "secret passed to log_msg"
fi

# No generated file or setup directory is handed to the web user: the web process could then rewrite its own
# wp-config.php or read the plaintext bundle before it is installed.
if grep -nE 'chown +(-R +)?www-data(:www-data)? +"?\$SETUP_DIR' scripts/lib/24.04/setup/main.sh; then
  fail "setup directory chowned to www-data"
fi

# Hand-written generated-file heredocs are replaced by templates: the installer, site-setup.sh and
# secrets-update.sh must render identical files, so a single template is the only way to keep them in sync.
for name in wp-secrets.php wp-config.php deploy-config.php htaccess.base htaccess.404 htaccess.redirects htaccess.development htaccess.staging htaccess.production; do
  assert_contains "$sites_module" "$name"
done
if grep -nE "WP_SECRETS=|WP_CONFIG=|HTACCESS=\"|DEPLOYCONFIG=" scripts/lib/24.04/setup/main.sh; then
  fail "inline generated-file heredoc still present"
fi
if grep -nE 'openssl enc -aes-256-cbc' scripts/lib/24.04/setup/main.sh; then
  fail "legacy fixed-IV encryption still used"
fi

# Swappiness is a managed sysctl.d drop-in (26.04 has no /etc/sysctl.conf) in the shared system module, and hosts
# handling maps the hostname to 127.0.1.1. Both that address and ::1 need the alias; the 127.2.1 check guards
# against an old typo'd address coming back.
system_sh=$(<scripts/lib/24.04/setup/system.sh)
assert_contains "$script" '127.0.1.1'
assert_not_contains "$script" '127.2.1'
assert_contains "$system_sh" '/etc/sysctl.d/99-lyquix.conf'
assert_contains "$system_sh" 'vm.swappiness = 10'
assert_not_contains "$system_sh" "grep -q '^[[:space:]]*vm\\.swappiness'"
assert_contains "$script" 'if ! hosts_has_entry 127.0.1.1 "$host"; then'
assert_contains "$script" 'if ! hosts_has_entry ::1 "$host"; then'

assert_exit_code 0 bash -n lamp-ubuntu.sh
assert_exit_code 0 bash -n scripts/lib/24.04/setup/main.sh

# Encryption key/IV live in the single 0600 root-only Apache conf, not in apache2.conf. apache2.conf and the vhosts
# are world-readable, so hiding the SetEnv include is what keeps the key out of unprivileged processes.
apache_module=$(<scripts/lib/24.04/setup/apache.sh)
[[ -f templates/24.04/apache2/secrets.conf.tpl ]] || fail "missing templates/24.04/apache2/secrets.conf.tpl"
assert_contains "$(<templates/24.04/apache2/secrets.conf.tpl)" 'SetEnv WPCONFIG_ENCKEY {{ENC_KEY}}'
assert_contains "$(<templates/24.04/apache2/secrets.conf.tpl)" 'SetEnv WPCONFIG_ENCIV {{ENC_IV}}'
assert_contains "$apache_module" 'APACHE_CONF:=/etc/apache2/conf-available/lyquix.conf'
assert_contains "$apache_module" 'render_template "$TEMPLATE_DIR/apache2/secrets.conf.tpl" "$tmp/secrets.conf" 0600'
assert_contains "$apache_module" 'chmod 600 "$out"'
assert_contains "$apache_module" 'engine_manage_file "$APACHE_CONF" "$tmp/lyquix.conf" 0600'
assert_contains "$apache_module" 'APACHE_CONFS_ENABLE=(lyquix)'
assert_contains "$apache_module" 'a2enconf "${APACHE_CONFS_ENABLE[@]}"'
if grep -nE 'SetEnv WPCONFIG_ENC(KEY|IV)|REPLACE=.*ENC_(KEY|IV)' scripts/lib/24.04/setup/main.sh scripts/lib/24.04/setup/apache.sh; then
  fail "ENC key/IV still written into apache2.conf"
fi
# The include must be enabled before the first site: enabling a vhost whose SetEnv is not yet defined would make
# configtest and the first requests run without an encryption key.
apache_call=$(grep -n 'apache_apply_fresh' scripts/lib/24.04/setup/main.sh | head -1 | cut -d: -f1)
vhost=$(grep -n '^a2ensite ' scripts/lib/24.04/setup/main.sh | head -1 | cut -d: -f1)
(( apache_call < vhost )) || fail "lyquix.conf must be enabled before the sites"
assert_contains "$(<scripts/sbin/24.04/site-setup.sh)" '$2=="WPCONFIG_ENCKEY" {print $3; exit}'"'"
assert_contains "$(<scripts/sbin/24.04/site-setup.sh)" '$2=="WPCONFIG_ENCIV" {print $3; exit}'"'"
assert_contains "$(<scripts/sbin/24.04/site-setup.sh)" '/etc/apache2/conf-available/lyquix.conf'
if grep -n "/etc/apache2/apache2.conf" scripts/sbin/24.04/site-setup.sh; then fail "site-setup.sh still reads apache2.conf"; fi
for util in scripts/sbin/24.04/secrets-update.sh; do
  assert_contains "$(<$util)" '$2=="WPCONFIG_ENCKEY" {print $3; exit}'"'"
  assert_contains "$(<$util)" '$2=="WPCONFIG_ENCIV" {print $3; exit}'"'"
  assert_contains "$(<$util)" 'SECRETS_CONF=/etc/apache2/conf-available/lyquix.conf'
  if grep -n "/etc/apache2/apache2.conf" "$util"; then fail "$util still reads apache2.conf"; fi
done

# .htpasswd password is the accepted static "review", never logged
assert_contains "$script" 'sites_set_basic_auth "$domain" "$domain"'
assert_contains "$sites_module" 'SITE_GROUP_HTPASS["$group"]=review'
assert_not_contains "$script" 'HTPASS=$(rand'

# Validation only assigns an accepted staging/development domain; db names/users are not logged
assert_contains "$script" 'ask_domain "Enter your staging domain: " stg_domain'
assert_contains "$script" 'ask_domain "Enter your development domain: " dev_domain'
if grep -nE 'validate_domain "\$(stg_domain|dev_domain)"' scripts/lib/24.04/setup/main.sh; then
  fail "validating the variable that is already assigned"
fi

# This is a fresh-server installer: it generates the key/IV and does not read, reuse or rotate existing material.
assert_not_contains "$script" 'resolve_enc_material'
assert_not_contains "$script" '--rotate-keys'
assert_contains "$script" 'ENC_KEY=$(rand_hex 32)'
assert_contains "$script" 'ENC_IV=$(rand_hex 16)'


# Source the shared library, then lift only the functions under test out of the installer. sed stops at the first
# closing brace at column 0, which is correct for these single-level functions and avoids running the installer.
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
. scripts/lib/24.04/shared/common.sh

# Extract the functions under test from the installer
for fn in hosts_has_entry; do
  sed -n "/^$fn() {/,/^}/p" scripts/lib/24.04/setup/main.sh >"$work/$fn.sh"
  [[ -s "$work/$fn.sh" ]] || fail "$fn not found in scripts/lib/24.04/setup/main.sh"
done
# The Apache module owns secret parsing for the combined lyquix.conf.
sed -n '/^_apache_read_enc_material() {/,/^}/p' scripts/lib/24.04/setup/apache.sh >"$work/read_enc_material.sh"
[[ -s "$work/read_enc_material.sh" ]] || fail "_apache_read_enc_material not found in scripts/lib/24.04/setup/apache.sh"

# ---- hosts_has_entry: hostname may be any alias, comments are ignored
# The fixture puts myhost on the IPv6 line, on the 127.0.1.1 line as a trailing alias, and in a commented-out
# entry. Only whole-token matches may count: comments are ignored, localhost belongs to another address, and the
# partial name "myhos" must not match.
. "$work/hosts_has_entry.sh"
cat >"$work/hosts" <<'HOSTS'
127.0.0.1 localhost
127.0.1.1 old-name myhost extra # trailing alias
# 127.0.1.1 commented
::1 ip6-localhost ip6-loopback myhost
HOSTS
hosts_has_entry 127.0.1.1 myhost "$work/hosts" || fail "alias not recognised"
hosts_has_entry 127.0.1.1 old-name "$work/hosts" || fail "first name not recognised"
hosts_has_entry ::1 myhost "$work/hosts" || fail "ipv6 alias not recognised"
if hosts_has_entry 127.0.1.1 commented "$work/hosts"; then fail "comment text matched"; fi
if hosts_has_entry 127.0.1.1 localhost "$work/hosts"; then fail "name from another address matched"; fi
if hosts_has_entry 127.0.1.1 myhos "$work/hosts"; then fail "partial name matched"; fi

# ---- install_site_files (scripts/lib/24.04/shared/common.sh), as scripts/lib/24.04/setup/main.sh calls it
# This is the common all-or-nothing installer used by the installer, site-setup.sh and secrets-update.sh. The stub
# replaces install(1) so the test runs unprivileged, remembers the requested mode and drops -o/-g; STUB_FAIL_ON
# makes exactly the Nth copy fail, which is how a mid-bundle failure is simulated. run_install resets the counter
# in a subshell so every invocation counts from 1, the way a fresh process would.
assert_contains "$script" 'install_site_files "$SETUP_DIR/$domain" "/srv/www/${domains[$env]}" --force'
STUB_FAIL_ON=0
install() { # stub: records mode, drops owner; fails on the Nth call when STUB_FAIL_ON=N
  local mode='' src dst
  STUB_CALLS=$((STUB_CALLS + 1))
  [[ "$STUB_FAIL_ON" -ne "$STUB_CALLS" ]] || return 1
  while [[ $# -gt 2 ]]; do case $1 in -m) mode=$2; shift 2 ;; -o | -g) shift 2 ;; *) break ;; esac; done
  src=$1; dst=$2
  cp "$src" "$dst" && chmod "$mode" "$dst"
}
run_install() { # run_install SETUP SITE [--force]; fresh stub call counter each time
  ( STUB_CALLS=0; install_site_files "$@" ) >/dev/null 2>&1
}
# Fixtures: a setup tree with every possible generated file (including the optional deploy ones), or without one
# named file so a missing-source case can be built. The site starts with only an empty public_html.
fresh_setup() { # fresh_setup DIR [skip-file]
  rm -rf "$1"; mkdir -p "$1"
  local f
  for f in wp-config.php wp-secrets.php deploy-config.php .htaccess .htaccess.404 .htaccess.redirects .htaccess.production .htaccess.staging .htaccess.development .htpasswd; do
    [[ "${2:-}" == "$f" ]] || { echo "$f" >"$1/$f"; chmod 600 "$1/$f"; }
  done
}
fresh_site() { rm -rf "$1"; mkdir -p "$1/public_html"; }
# Every installed or staged file/symlink, sorted, so "nothing was installed" is an exact empty-string assertion.
site_files() { find "$1" -type f -o -type l | sort; }

setup="$work/setup"; site="$work/site"
fresh_setup "$setup"; fresh_site "$site"

# Success path: config files are 0440 in public_html, .htpasswd is 0640 in the site root, and no .lyquix-new
# staging files survive the rename step.
assert_exit_code 0 run_install "$setup" "$site"
for f in wp-config.php wp-secrets.php deploy-config.php .htaccess .htaccess.404 .htaccess.redirects .htaccess.production .htaccess.staging .htaccess.development; do
  assert_file_mode "$site/public_html/$f" 440
done
assert_file_mode "$site/.htpasswd" 640
assert_eq "" "$(find "$site" -name '*.lyquix-new')" "no staging files left after success"

# Refuses to overwrite without --force and keeps the existing content. The installer passes --force internally;
# a missing flag must still be refused, not treated as a truthy string.
chmod 640 "$site/public_html/wp-config.php"; echo changed >"$site/public_html/wp-config.php"
assert_exit_code 1 run_install "$setup" "$site"
assert_eq changed "$(<"$site/public_html/wp-config.php")" "existing file must not be overwritten"
assert_exit_code 1 run_install "$setup" "$site" ""
assert_eq changed "$(<"$site/public_html/wp-config.php")" "a missing --force must not overwrite"
assert_exit_code 0 run_install "$setup" "$site" --force
assert_eq wp-config.php "$(<"$site/public_html/wp-config.php")" "--force overwrites"
assert_file_mode "$site/public_html/wp-config.php" 440
# Invalid destinations and unknown options fail before any change.
assert_exit_code 1 run_install "$setup" "$work/missing-site"
assert_exit_code 1 run_install "$setup" "$site" --bogus

# An install failing after earlier copies succeeded must fail and leave the site untouched. n=1/5/9/10 covers the
# first, a middle and the last config copy plus the trailing .htpasswd copy; because everything is staged before
# the first rename, none of these may leave an installed or .lyquix-new file behind.
for n in 1 5 9 10; do
  fresh_site "$site"
  STUB_FAIL_ON=$n
  assert_exit_code 1 run_install "$setup" "$site"
  assert_eq "" "$(site_files "$site")" "failure at copy $n must leave no installed or staged files"
done
# Same with a live install being force-replaced: the old wp-config.php must survive a failure at the 4th copy,
# and the staged copies must be cleaned up.
fresh_site "$site"; STUB_FAIL_ON=0
assert_exit_code 0 run_install "$setup" "$site"
chmod 640 "$site/public_html/wp-config.php"; echo live >"$site/public_html/wp-config.php"; chmod 440 "$site/public_html/wp-config.php"
STUB_FAIL_ON=4
assert_exit_code 1 run_install "$setup" "$site" --force
assert_eq live "$(<"$site/public_html/wp-config.php")" "failed --force install must keep the live file"
assert_eq "" "$(find "$site" -name '*.lyquix-new')" "no staging files left after failure"
STUB_FAIL_ON=0

# Missing required source, dangling symlink source, optional deploy-config absent. The loop covers each category
# of required file (config, secrets, base/404/production htaccess and the site-root .htpasswd); one missing file
# must abort the whole bundle without installing the ones that do exist.
for missing in wp-config.php wp-secrets.php .htaccess .htaccess.404 .htaccess.production .htpasswd; do
  fresh_setup "$setup" "$missing"; fresh_site "$site"
  assert_exit_code 1 run_install "$setup" "$site"
  assert_eq "" "$(site_files "$site")" "missing $missing must install nothing"
done
# A symlink is not followed: a dangling source would otherwise become a broken config installed into the site.
fresh_setup "$setup" wp-secrets.php; ln -s "$work/nowhere" "$setup/wp-secrets.php"; fresh_site "$site"
assert_exit_code 1 run_install "$setup" "$site"
assert_eq "" "$(site_files "$site")" "dangling source symlink must install nothing"
# deploy-config.php is optional (sites without a deploy key), but if present it must be a real file.
fresh_setup "$setup" deploy-config.php; fresh_site "$site"
assert_exit_code 0 run_install "$setup" "$site"
[[ ! -e "$site/public_html/deploy-config.php" ]] || fail "deploy-config.php must stay optional"
fresh_setup "$setup" deploy-config.php; ln -s "$work/nowhere" "$setup/deploy-config.php"; fresh_site "$site"
assert_exit_code 1 run_install "$setup" "$site"

# Destination checks, including under --force. A directory or symlink at a destination is never replaced or
# written through: doing so could follow an attacker-planted link outside the site or delete a real directory.
fresh_setup "$setup"
fresh_site "$site"; mkdir "$site/public_html/wp-config.php"
assert_exit_code 1 run_install "$setup" "$site"
assert_exit_code 1 run_install "$setup" "$site" --force
[[ -d "$site/public_html/wp-config.php" ]] || fail "destination directory must survive"
assert_eq "" "$(find "$site" -type f)" "directory destination must install nothing"
fresh_site "$site"; mkdir "$site/.htpasswd"
assert_exit_code 1 run_install "$setup" "$site" --force
assert_eq "" "$(find "$site" -type f)" ".htpasswd directory must install nothing"
fresh_site "$site"; ln -s "$work/nowhere" "$site/public_html/.htaccess"
assert_exit_code 1 run_install "$setup" "$site" --force
assert_eq "" "$(find "$site" -type f)" "dangling destination symlink must install nothing"
fresh_site "$site"; echo keep >"$work/target"; ln -s "$work/target" "$site/public_html/wp-config.php"
assert_exit_code 1 run_install "$setup" "$site" --force
assert_eq keep "$(<"$work/target")" "symlink destination must not be written through"

# ---- secrets.conf rendering is 0600 and holds the key/IV. The parser must read back exactly what was
# rendered, because the installer checks the Apache include and the WP-CLI copy after writing them.
render_template templates/24.04/apache2/secrets.conf.tpl "$work/rendered-secrets.conf" 0600 ENC_KEY=aa ENC_IV=bb
assert_file_mode "$work/rendered-secrets.conf" 600
grep -qx 'SetEnv WPCONFIG_ENCKEY aa' "$work/rendered-secrets.conf" || fail "rendered key line missing"
grep -qx 'SetEnv WPCONFIG_ENCIV bb' "$work/rendered-secrets.conf" || fail "rendered IV line missing"
. "$work/read_enc_material.sh"
assert_eq "aa bb" "$(_apache_read_enc_material "$work/rendered-secrets.conf" apache WPCONFIG_ENCKEY) $(_apache_read_enc_material "$work/rendered-secrets.conf" apache WPCONFIG_ENCIV)" "_apache_read_enc_material parses the rendered conf"

# ---- Rendering the real templates the way the script does (needs php). Every secret placeholder is filled with
# the same encrypted blob only to exercise the template: the point is that the output is valid PHP, 0600, and
# does not contain the plaintext that was encrypted.
if command -v php >/dev/null; then
  key=$(rand_hex 32)
  enc=$(encrypt_value 'secret-pass' "$key")
  render_template templates/24.04/public_html/wp-secrets.php.tpl "$work/wp-secrets.php" 0600 \
    PRODUCTION_DOMAIN=example.com STAGING_DOMAIN=stg.example.com DEVELOPMENT_DOMAIN=dev.example.com \
    PRODUCTION_DBHOST=localhost STAGING_DBHOST=localhost DEVELOPMENT_DBHOST=localhost \
    PRODUCTION_DBNAME="$enc" STAGING_DBNAME="$enc" DEVELOPMENT_DBNAME="$enc" \
    PRODUCTION_DBUSER="$enc" STAGING_DBUSER="$enc" DEVELOPMENT_DBUSER="$enc" \
    PRODUCTION_DBPASS="$enc" STAGING_DBPASS="$enc" DEVELOPMENT_DBPASS="$enc" \
    AUTH_KEY="$enc" SECURE_AUTH_KEY="$enc" LOGGED_IN_KEY="$enc" NONCE_KEY="$enc" \
    AUTH_SALT="$enc" SECURE_AUTH_SALT="$enc" LOGGED_IN_SALT="$enc" NONCE_SALT="$enc"
  assert_exit_code 0 php -l "$work/wp-secrets.php" >/dev/null
  assert_file_mode "$work/wp-secrets.php" 600
  if grep -q 'secret-pass' "$work/wp-secrets.php"; then fail "plaintext leaked into wp-secrets.php"; fi
fi
# An unresolved placeholder is an error: a config file shipped with "{{DOMAIN}}" would silently serve the wrong
# host. No output file may be left behind for a later step to install.
assert_exit_code 1 bash -c 'LYQUIX_ENTRYPOINT=1; . scripts/lib/24.04/shared/common.sh; render_template templates/24.04/public_html/htaccess.production.tpl "$1" 0600' _ "$work/unresolved" 2>/dev/null
[[ ! -e "$work/unresolved" ]] || fail "unresolved render must not leave output"

# ---- Expected non-zero commands may not abort the run under the ERR trap (see also test-lamp-flow.sh). Each of
# these commands legitimately fails on a fresh server, so it must be guarded or conditional; otherwise set -e
# stops the install at a step that is merely a no-op.
assert_not_contains "$script" 'apache2-conf'
assert_contains "$apache_module" 'APACHE_CONFS_DISABLE=(security)'
assert_contains "$apache_module" 'a2disconf "${APACHE_CONFS_DISABLE[@]}"'
if grep -nE '^[^#]*git clone ' scripts/lib/24.04/setup/main.sh | grep -v '|| '; then fail "deploy git clone is not guarded"; fi
if grep -nE '^\s*crontab -l' scripts/lib/24.04/setup/main.sh; then fail "crontab -l fails on a fresh root"; fi
# fail2ban 0.10+ has no sshd-ddos filter; its restart failure is reported, not fatal
assert_not_contains "$script$security_module" '[sshd-ddos]'
assert_contains "$security_module" 'if ! service fail2ban restart; then'
# The final summary repeats everything that did not stop the run
assert_contains "$script" 'warn_later() { log_error "$*"; WARNINGS+=("$*"); }'
assert_contains "$script" 'WARNINGS - the setup finished, but these need attention:'
# The fresh-server-only design is documented.
assert_contains "$script" 'This script installs one fresh Ubuntu 24.04 or 26.04 host.'

echo "PASS: lamp render"
