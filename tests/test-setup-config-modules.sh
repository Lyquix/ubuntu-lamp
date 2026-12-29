#!/usr/bin/env bash
# Version: 6.0.0
# Tests for the shared Apache, PHP and MySQL setup modules: read-only checks, engine-managed apply,
# secret-preserving/redacted Apache rendering, directive-managed PHP settings, and local/external MySQL modes.
set -Eeuo pipefail
cd "$(dirname "$0")/.."
. tests/lib.sh

work=$(mktemp -d); trap 'rm -rf "$work"' EXIT
me=$(id -un); grp=$(id -gn)
stubs="$work/bin"; mkdir -p "$stubs" "$work/state" "$work/tmp"
calls="$work/state/calls.log"; : >"$calls"
export PATH="$stubs:$PATH" TMPDIR="$work/tmp" FAKE_LOG="$calls"
export FAKE_APACHE_MODS_ENABLED="$work/apache/mods-enabled"
export FAKE_APACHE_CONF_ENABLED="$work/apache/conf-enabled"

cat >"$stubs/a2enmod" <<'EOF'
#!/usr/bin/env bash
printf 'a2enmod %s\n' "$*" >>"$FAKE_LOG"
for m in "$@"; do
  [[ "$m" == -* ]] && continue
  mkdir -p "$FAKE_APACHE_MODS_ENABLED"
  : >"$FAKE_APACHE_MODS_ENABLED/$m.load"
done
EOF
cat >"$stubs/a2dismod" <<'EOF'
#!/usr/bin/env bash
printf 'a2dismod %s\n' "$*" >>"$FAKE_LOG"
for m in "$@"; do
  [[ "$m" == -* ]] && continue
  rm -f "$FAKE_APACHE_MODS_ENABLED/$m.load" "$FAKE_APACHE_MODS_ENABLED/$m.conf"
done
EOF
cat >"$stubs/a2enconf" <<'EOF'
#!/usr/bin/env bash
printf 'a2enconf %s\n' "$*" >>"$FAKE_LOG"
for c in "$@"; do
  [[ "$c" == -* ]] && continue
  mkdir -p "$FAKE_APACHE_CONF_ENABLED"
  : >"$FAKE_APACHE_CONF_ENABLED/$c.conf"
done
EOF
cat >"$stubs/a2disconf" <<'EOF'
#!/usr/bin/env bash
printf 'a2disconf %s\n' "$*" >>"$FAKE_LOG"
for c in "$@"; do
  [[ "$c" == -* ]] && continue
  rm -f "$FAKE_APACHE_CONF_ENABLED/$c.conf"
done
EOF
cat >"$stubs/systemctl" <<'EOF'
#!/usr/bin/env bash
printf 'systemctl %s\n' "$*" >>"$FAKE_LOG"
if [[ "$1" == is-enabled ]]; then exit "${FAKE_SYSTEMCTL_ENABLED_RC:-0}"; fi
exit "${FAKE_SYSTEMCTL_RC:-0}"
EOF
cat >"$stubs/service" <<'EOF'
#!/usr/bin/env bash
printf 'service %s\n' "$*" >>"$FAKE_LOG"
exit "${FAKE_SERVICE_RC:-0}"
EOF
cat >"$stubs/apachectl" <<'EOF'
#!/usr/bin/env bash
printf 'apachectl %s\n' "$*" >>"$FAKE_LOG"
exit "${FAKE_APACHECTL_RC:-0}"
EOF
cat >"$stubs/php-fpm" <<'EOF'
#!/usr/bin/env bash
printf 'php-fpm %s\n' "$*" >>"$FAKE_LOG"
exit "${FAKE_PHP_FPM_RC:-0}"
EOF
cat >"$stubs/mysqld" <<'EOF'
#!/usr/bin/env bash
printf 'mysqld %s\n' "$*" >>"$FAKE_LOG"
if [[ " $* " == *" --validate-config "* && -n "${MYSQL_TMPDIR:-}" && ! -d "$MYSQL_TMPDIR" ]]; then
  printf 'mysqld: tmpdir does not exist: %s\n' "$MYSQL_TMPDIR" >&2
  exit 86
fi
exit "${FAKE_MYSQLD_RC:-0}"
EOF
cat >"$stubs/mysql" <<'EOF'
#!/usr/bin/env bash
printf 'mysql %s\n' "$*" >>"$FAKE_LOG"
exit "${FAKE_MYSQL_RC:-0}"
EOF
real_install=$(command -v install)
cat >"$stubs/install" <<EOF
#!/usr/bin/env bash
args=()
while [[ \$# -gt 0 ]]; do
  case "\$1" in
    -o|-g) shift 2 ;;
    *) args+=("\$1"); shift ;;
  esac
done
exec "$real_install" "\${args[@]}"
EOF
cat >"$stubs/chown" <<'EOF'
#!/usr/bin/env bash
printf 'chown %s\n' "$*" >>"$FAKE_LOG"
exit 0
EOF
chmod +x "$stubs"/*

. scripts/lib/24.04/shared/release.sh
. scripts/lib/24.04/shared/common.sh
. scripts/lib/24.04/shared/engine.sh
MYSQL_CNF_OWNER="$me:$grp"
SETUP_ENV_OWNER="$me:$grp"
export MYSQL_CNF_OWNER SETUP_ENV_OWNER

TEMPLATE_DIR="$PWD/templates/24.04"
APACHE_CONF="$work/apache/conf-available/lyquix.conf"
APACHE_LOGROTATE="$work/apache/logrotate.d/apache2"
APACHE_SYSTEMD_OVERRIDE="$work/apache/systemd/apache2.service.d/override.conf"
APACHE_MODS_ENABLED="$FAKE_APACHE_MODS_ENABLED"
APACHE_CONF_ENABLED="$FAKE_APACHE_CONF_ENABLED"
APACHE_CUSTOM_DIR="$work/apache/custom.d"
SRV_WWW_DIR="$work/srv/www/"
BAD_BOT_INCLUDE="$work/apache/custom.d/apache-bad-bot-blocker.conf"
WPCLI_ENV_FILE="$work/lyquix/wpcli.env"
APACHE_OWNER="$me"
APACHE_GROUP="$grp"
PHP_INI_FILE="$work/php/$PHP_VERSION/fpm/conf.d/99-lyquix.ini"
PHP_OPCACHE_INI="$work/php/$PHP_VERSION/fpm/conf.d/99-lyquix-opcache.ini"
PHP_POOL_FILE="$work/php/$PHP_VERSION/fpm/pool.d/www.conf"
PHP_POOL_BACKUP="$work/php/$PHP_VERSION/fpm/pool.d/www.conf.orig"
PHP_OWNER="$me"
PHP_GROUP="$grp"
MYSQL_CONF="$work/mysql/mysql.conf.d/zz-lyquix.cnf"
MYSQL_TMPDIR="$work/mysql/var/lib/mysql/tmp"
MYSQL_SYSTEMD_OVERRIDE="$work/mysql/systemd/mysql.service.d/override.conf"
MYSQL_CNF="$work/root/.my.cnf"
MYSQL_CONF_OWNER="$me:$grp"
MYSQL_TMP_OWNER="$me:$grp"
MYSQL_DIR_OWNER="$me:$grp"
MYSQL_SYSTEMD_OWNER="$me:$grp"
CPUS=4
DB_MB=448
PM_MAX_CHILDREN=4
ENGINE_DRY_RUN=1
export TEMPLATE_DIR APACHE_CONF APACHE_LOGROTATE APACHE_SYSTEMD_OVERRIDE APACHE_MODS_ENABLED APACHE_CONF_ENABLED \
  APACHE_CUSTOM_DIR SRV_WWW_DIR BAD_BOT_INCLUDE WPCLI_ENV_FILE APACHE_OWNER APACHE_GROUP \
  PHP_INI_FILE PHP_OPCACHE_INI PHP_POOL_FILE PHP_POOL_BACKUP PHP_OWNER PHP_GROUP \
  MYSQL_CONF MYSQL_TMPDIR MYSQL_SYSTEMD_OVERRIDE MYSQL_CNF MYSQL_CONF_OWNER MYSQL_TMP_OWNER MYSQL_DIR_OWNER \
  MYSQL_SYSTEMD_OWNER CPUS DB_MB PM_MAX_CHILDREN ENGINE_DRY_RUN

. scripts/lib/24.04/setup/apache.sh
. scripts/lib/24.04/setup/php.sh
. scripts/lib/24.04/setup/mysql.sh

reset_calls() { : >"$calls"; }
# line_number NEEDLE FILE: first matching line number
line_number() { grep -nF -- "$1" "$2" | head -n 1 | cut -d: -f1; }

# ---------------------------------------------------------------------------
# Apache module
# ---------------------------------------------------------------------------
ENC_KEY=aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa
ENC_IV=bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb
real_key=$ENC_KEY real_iv=$ENC_IV
export ENC_KEY ENC_IV
mkdir -p "$(dirname "$WPCLI_ENV_FILE")"
printf 'WPCONFIG_ENCKEY=%s\nWPCONFIG_ENCIV=%s\n' "$ENC_KEY" "$ENC_IV" >"$WPCLI_ENV_FILE"
chmod 600 "$WPCLI_ENV_FILE"
mkdir -p "$(dirname "$APACHE_LOGROTATE")"
printf '/var/log/apache2/*.log {\n\tdaily\n}\n' >"$APACHE_LOGROTATE"

# Check is read-only and reports missing configuration, modules, confs and directories.
reset_calls
check_out=$(apache_check 2>&1) || fail "apache_check on empty tree failed: $check_out"
assert_contains "$check_out" "Apache check: missing $APACHE_CONF"
assert_contains "$check_out" 'Apache check: module headers is not enabled'
assert_contains "$check_out" 'Apache check: conf lyquix is not enabled'
assert_contains "$check_out" "Apache check: missing $APACHE_CUSTOM_DIR"
[[ ! -e "$APACHE_CONF" ]] || fail "apache_check created lyquix.conf"
[[ ! -e "$APACHE_SYSTEMD_OVERRIDE" ]] || fail "apache_check created the systemd override"
[[ ! -e "$APACHE_CUSTOM_DIR" ]] || fail "apache_check created custom.d"
assert_eq '' "$(grep -E '^(a2enmod|a2dismod|a2enconf|a2disconf|systemctl) ' "$calls" || true)" "apache_check ran service commands"

# Seed an old minimal lyquix.conf so the apply preview has a real diff with secret lines to redact.
mkdir -p "$(dirname "$APACHE_CONF")"
printf 'SetEnv WPCONFIG_ENCKEY cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc\nSetEnv WPCONFIG_ENCIV dddddddddddddddddddddddddddddddd\nTraceEnable on\n' >"$APACHE_CONF"
chmod 600 "$APACHE_CONF"

# Fresh apply renders the combined conf from all four templates, preserves the supplied key/IV, and
# runs module/conf commands in the installer's order.
backup="$work/backup-apache"; engine_init 0 "$backup" || fail "engine_init apache failed"
ENGINE_DRY_RUN=0
reset_calls
fresh_out=$(apache_apply_fresh 2>&1) || fail "apache_apply_fresh failed: $fresh_out"
assert_contains "$fresh_out" '<redacted>'
assert_not_contains "$fresh_out" "$real_key"
assert_not_contains "$fresh_out" "$real_iv"
conf=$(<"$APACHE_CONF")
assert_contains "$conf" "SetEnv WPCONFIG_ENCKEY $ENC_KEY"
assert_contains "$conf" "SetEnv WPCONFIG_ENCIV $ENC_IV"
assert_contains "$conf" 'TraceEnable off'
assert_contains "$conf" "<Directory $SRV_WWW_DIR>"
assert_contains "$conf" 'DirectoryIndex index.php'
assert_contains "$conf" $'MaxRequestWorkers\t32'
assert_contains "$conf" $'StartServers\t\t2'
assert_file_mode "$APACHE_CONF" 600
assert_eq "$me:$grp" "$(stat -c '%U:%G' "$APACHE_CONF")" "apache conf owner"
assert_file_mode "$APACHE_SYSTEMD_OVERRIDE" 644
assert_contains "$(<"$APACHE_SYSTEMD_OVERRIDE")" 'Restart=always'
assert_contains "$(<"$APACHE_LOGROTATE")" '/var/log/apache2/*.log {'
assert_contains "$(<"$APACHE_LOGROTATE")" $'/srv/www/*/logs/access.log {\n\tmonthly'
assert_contains "$(<"$APACHE_LOGROTATE")" 'create 640 www-data adm'
log=$(<"$calls")
assert_contains "$log" 'systemctl daemon-reload'
assert_contains "$log" 'systemctl enable apache2'
assert_contains "$log" 'systemctl restart apache2'
assert_contains "$log" 'a2dismod mpm_prefork'
assert_contains "$log" 'a2enmod headers rewrite ssl proxy_fcgi setenvif mpm_event http2 security2 reqtimeout'
assert_contains "$log" 'a2disconf security'
assert_contains "$log" 'a2enconf lyquix'
restart_line=$(line_number 'systemctl restart apache2' "$calls")
dismod_line=$(line_number 'a2dismod mpm_prefork' "$calls")
enmod_line=$(line_number 'a2enmod headers rewrite' "$calls")
enconf_line=$(line_number 'a2enconf lyquix' "$calls")
(( restart_line < dismod_line && dismod_line < enmod_line && enmod_line < enconf_line )) \
  || fail "Apache fresh command order changed: $log"
# Rerunning fresh does not duplicate the managed logrotate stanzas.
engine_init 0 "$work/backup-apache2" || fail "engine_init apache2 failed"
apache_apply_fresh >/dev/null || fail "second apache_apply_fresh failed"
assert_eq 1 "$(grep -cF '/srv/www/*/logs/access.log {' "$APACHE_LOGROTATE")" "logrotate stanzas duplicated"

# Check reports a lyquix.conf diff and repairs it without rotating the existing secrets when ENC_KEY/ENC_IV
# are not supplied.
sed -i 's/TraceEnable off/TraceEnable on/' "$APACHE_CONF"
ENGINE_DRY_RUN=1
unset ENC_KEY ENC_IV
reset_calls
diff_out=$(apache_check 2>&1) || fail "apache_check on drift failed: $diff_out"
assert_contains "$diff_out" "Apache check: outdated $APACHE_CONF"
assert_contains "$diff_out" '-TraceEnable on'
assert_contains "$diff_out" '+TraceEnable off'
assert_not_contains "$diff_out" "$real_key"
assert_not_contains "$diff_out" "$real_iv"
assert_eq 'TraceEnable on' "$(grep -Fx 'TraceEnable on' "$APACHE_CONF")" "apache_check modified lyquix.conf"
preview_out=$(apache_apply 2>&1) || fail "apache_apply dry run failed: $preview_out"
assert_not_contains "$preview_out" "$real_key"
assert_not_contains "$preview_out" "$real_iv"
assert_eq 'TraceEnable on' "$(grep -Fx 'TraceEnable on' "$APACHE_CONF")" "dry-run apply modified lyquix.conf"
ENGINE_DRY_RUN=0
engine_init 0 "$work/backup-apache3" || fail "engine_init apache3 failed"
reset_calls
apply_out=$(apache_apply 2>&1) || fail "apache_apply failed: $apply_out"
assert_not_contains "$apply_out" "$real_key"
assert_not_contains "$apply_out" "$real_iv"
assert_contains "$(<"$APACHE_CONF")" "SetEnv WPCONFIG_ENCKEY $real_key"
assert_contains "$(<"$APACHE_CONF")" "SetEnv WPCONFIG_ENCIV $real_iv"
assert_contains "$(<"$APACHE_CONF")" 'TraceEnable off'

# A secret-changing preview redacts both the old and new key/IV values in check and apply output.
ENC_KEY=$real_key
ENC_IV=$real_iv
export ENC_KEY ENC_IV
other_key=cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc
other_iv=dddddddddddddddddddddddddddddddd
sed -i -e "s/WPCONFIG_ENCKEY .*/WPCONFIG_ENCKEY $other_key/" -e "s/WPCONFIG_ENCIV .*/WPCONFIG_ENCIV $other_iv/" "$APACHE_CONF"
ENGINE_DRY_RUN=1
reset_calls
secret_diff=$(apache_check 2>&1) || fail "apache_check secret diff failed: $secret_diff"
assert_contains "$secret_diff" "Apache check: outdated $APACHE_CONF"
assert_not_contains "$secret_diff" "$real_key"
assert_not_contains "$secret_diff" "$real_iv"
assert_not_contains "$secret_diff" "$other_key"
assert_not_contains "$secret_diff" "$other_iv"
secret_preview=$(apache_apply 2>&1) || fail "apache_apply secret preview failed: $secret_preview"
assert_not_contains "$secret_preview" "$real_key"
assert_not_contains "$secret_preview" "$other_key"
ENGINE_DRY_RUN=0
engine_init 0 "$work/backup-apache-secrets" || fail "engine_init apache secrets failed"
secret_apply=$(apache_apply 2>&1) || fail "apache_apply secret repair failed: $secret_apply"
assert_not_contains "$secret_apply" "$real_key"
assert_not_contains "$secret_apply" "$other_key"
assert_contains "$(<"$APACHE_CONF")" "SetEnv WPCONFIG_ENCKEY $real_key"
assert_contains "$(<"$APACHE_CONF")" "SetEnv WPCONFIG_ENCIV $real_iv"
# A missing module/conf state is reported and repaired by regular apply.
rm -f "$APACHE_MODS_ENABLED/headers.load" "$APACHE_CONF_ENABLED/lyquix.conf"
ENGINE_DRY_RUN=1
state_out=$(apache_check 2>&1) || fail "apache_check state failed"
assert_contains "$state_out" 'Apache check: module headers is not enabled'
assert_contains "$state_out" 'Apache check: conf lyquix is not enabled'
ENGINE_DRY_RUN=0
engine_init 0 "$work/backup-apache4" || fail "engine_init apache4 failed"
reset_calls
apache_apply >/dev/null || fail "apache_apply state repair failed"
apply_log=$(<"$calls")
assert_contains "$apply_log" 'a2enmod headers'
assert_contains "$apply_log" 'a2enconf lyquix'
# Clean check after repair reports nothing.
ENGINE_DRY_RUN=1
clean_out=$(apache_check 2>&1) || fail "post-apply apache_check failed"
assert_eq '' "$clean_out" "clean apache_check reported drift"

# A lyquix.conf/WPCLI secret mismatch is reported by check and aborts update apply before writes or reloads.
cp -a "$APACHE_CONF" "$work/apache-clean.conf"
sed -i "s/WPCONFIG_ENCKEY .*/WPCONFIG_ENCKEY $other_key/" "$APACHE_CONF"
unset ENC_KEY ENC_IV
ENGINE_DRY_RUN=1
reset_calls
mismatch_check=$(apache_check 2>&1) || fail "apache_check on secret mismatch failed: $mismatch_check"
assert_contains "$mismatch_check" "Apache check: encryption key/IV mismatch between $APACHE_CONF and $WPCLI_ENV_FILE"
assert_not_contains "$mismatch_check" "$real_key"
assert_not_contains "$mismatch_check" "$other_key"
assert_contains "$(<"$APACHE_CONF")" "SetEnv WPCONFIG_ENCKEY $other_key"
ENGINE_DRY_RUN=0
engine_init 0 "$work/backup-apache-mismatch" || fail "engine_init apache mismatch failed"
reset_calls
rc=0
mismatch_apply=$(apache_apply 2>&1) || rc=$?
assert_eq 1 "$rc" "apache_apply accepted a secret mismatch"
assert_contains "$mismatch_apply" "encryption key/IV mismatch between"
assert_not_contains "$(<"$calls")" 'systemctl reload apache2'
assert_not_contains "$(<"$calls")" 'systemctl restart apache2'
assert_contains "$(<"$APACHE_CONF")" "SetEnv WPCONFIG_ENCKEY $other_key"
assert_eq '' "$(<"$work/backup-apache-mismatch/manifest")" "mismatch apply wrote files"
# Supplying the resolved key/IV matching WPCLI repairs the file through the normal apply path.
ENC_KEY=$real_key
ENC_IV=$real_iv
export ENC_KEY ENC_IV
engine_init 0 "$work/backup-apache-mismatch-repair" || fail "engine_init apache mismatch repair failed"
reset_calls
mismatch_repair=$(apache_apply 2>&1) || fail "apache_apply secret mismatch repair failed: $mismatch_repair"
assert_contains "$(<"$APACHE_CONF")" "SetEnv WPCONFIG_ENCKEY $real_key"
assert_contains "$(<"$calls")" 'systemctl reload apache2'

# Mode drift on a content-matching lyquix.conf is reported by check and repaired by apply.
chmod 644 "$APACHE_CONF"
ENGINE_DRY_RUN=1
attr_out=$(apache_check 2>&1) || fail "apache_check on mode drift failed: $attr_out"
assert_contains "$attr_out" "Apache check: mode mismatch $APACHE_CONF (expected 600, found 644)"
ENGINE_DRY_RUN=0
engine_init 0 "$work/backup-apache-attr" || fail "engine_init apache attr failed"
apache_apply >/dev/null || fail "apache_apply mode repair failed"
assert_file_mode "$APACHE_CONF" 600
ENGINE_DRY_RUN=1
assert_eq '' "$(apache_check 2>&1)" "clean apache_check after mode repair reported drift"

# ---------------------------------------------------------------------------
# PHP module
# ---------------------------------------------------------------------------
mkdir -p "$(dirname "$PHP_POOL_FILE")" "$(dirname "$PHP_INI_FILE")"
printf 'pm.max_children = 5\npm.start_servers = 2\npm.min_spare_servers = 1\npm.max_spare_servers = 3\n;pm.max_requests = 500\nuser = www-data\n' >"$PHP_POOL_FILE"
printf 'output_buffering = On\n; a comment that must stay\nunmanaged_setting = 42\n' >"$PHP_INI_FILE"
chmod 644 "$PHP_POOL_FILE" "$PHP_INI_FILE"
chmod 600 "$PHP_POOL_FILE"

# Check reports missing OPcache and the disabled FPM Apache conf without changing anything.
reset_calls
php_check_out=$(php_check 2>&1) || fail "php_check failed: $php_check_out"
assert_contains "$php_check_out" "Php check: missing $PHP_OPCACHE_INI"
assert_contains "$php_check_out" 'Php check: outdated'
assert_contains "$php_check_out" 'Php check: Apache conf php8.3-fpm is not enabled'
[[ ! -e "$PHP_OPCACHE_INI" ]] || fail "php_check created the OPcache file"

# Dry run apply never writes files or runs service commands.
ENGINE_DRY_RUN=1
php_dry_out=$(php_apply 2>&1) || fail "php_apply dry run failed: $php_dry_out"
assert_contains "$php_dry_out" "Php check:"
assert_eq 'output_buffering = On' "$(grep -Fx 'output_buffering = On' "$PHP_INI_FILE")" "php_apply dry run modified php ini"
assert_eq '' "$(grep -E '^(a2enconf|systemctl|service|php-fpm|apachectl) ' "$calls" | grep -v '^systemctl is-enabled ' || true)" "php dry run ran external commands"

# Fresh apply writes the managed directives through set_php_ini, preserves unrelated lines and backs up the
# stock FPM pool once. It validates with php-fpm -t and apachectl configtest before restarting services.
engine_init 0 "$work/backup-php" || fail "engine_init php failed"
ENGINE_DRY_RUN=0
reset_calls
php_fresh_out=$(php_apply_fresh 2>&1) || fail "php_apply_fresh failed: $php_fresh_out"
ini=$(<"$PHP_INI_FILE")
assert_contains "$ini" 'output_buffering = Off'
assert_contains "$ini" 'max_execution_time = 60'
assert_contains "$ini" 'error_reporting = E_ALL & ~E_NOTICE & ~E_DEPRECATED'
assert_contains "$ini" 'session.cookie_samesite = Lax'
assert_contains "$ini" '; a comment that must stay'
assert_contains "$ini" 'unmanaged_setting = 42'
assert_eq 1 "$(grep -c '^output_buffering = Off$' "$PHP_INI_FILE")" "one output_buffering line"
assert_file_mode "$PHP_INI_FILE" 644
opcache=$(<"$PHP_OPCACHE_INI")
assert_contains "$opcache" 'opcache.enable = 1'
assert_contains "$opcache" 'opcache.validate_timestamps = 1'
assert_contains "$opcache" 'opcache.revalidate_freq = 2'
assert_contains "$opcache" 'opcache.enable = 1'
assert_file_mode "$PHP_OPCACHE_INI" 644
pool=$(<"$PHP_POOL_FILE")
assert_contains "$pool" 'pm.max_children = 4'
assert_contains "$pool" 'pm.start_servers = 1'
assert_contains "$pool" 'pm.min_spare_servers = 1'
assert_contains "$pool" 'pm.max_spare_servers = 2'
assert_contains "$pool" 'pm.max_requests = 1000'
assert_contains "$pool" 'security.limit_extensions = .php'
assert_contains "$pool" 'user = www-data'
assert_not_contains "$pool" ';pm.max_requests'
assert_eq 1 "$(grep -c '^pm.max_requests = 1000$' "$PHP_POOL_FILE")" "one pm.max_requests line"
[[ -f "$PHP_POOL_BACKUP" ]] || fail "PHP-FPM pool was not backed up to .orig"
assert_contains "$(<"$PHP_POOL_BACKUP")" 'pm.max_children = 5'
php_log=$(<"$calls")
assert_contains "$php_log" 'php-fpm -t'
assert_contains "$php_log" 'systemctl enable php8.3-fpm'
assert_contains "$php_log" 'a2enconf php8.3-fpm'
assert_contains "$php_log" 'apachectl configtest'
assert_contains "$php_log" 'service php8.3-fpm restart'
assert_contains "$php_log" 'service apache2 restart'
fpm_t_line=$(line_number 'php-fpm -t' "$calls")
fpm_restart_line=$(line_number 'service php8.3-fpm restart' "$calls")
configtest_line=$(line_number 'apachectl configtest' "$calls")
apache_restart_line=$(line_number 'service apache2 restart' "$calls")
(( fpm_t_line < fpm_restart_line && fpm_t_line < configtest_line && configtest_line < apache_restart_line )) \
  || fail "PHP validation/reload order changed: $php_log"

# An unrelated line added later is preserved with no diff and no service restart; a managed directive drift is
# reported and repaired without prompting even with stdin closed.
printf 'another_unmanaged = yes\n' >>"$PHP_INI_FILE"
printf 'pool_operator_line = keep\n' >>"$PHP_POOL_FILE"
ENGINE_DRY_RUN=1
php_clean=$(php_check 2>&1 </dev/null) || fail "php_check after unrelated line failed"
assert_eq '' "$php_clean" "unrelated PHP ini lines caused drift"
ENGINE_DRY_RUN=0
engine_init 0 "$work/backup-php2" || fail "engine_init php2 failed"
reset_calls
php_noop=$(php_apply 2>&1 </dev/null) || fail "php_apply with unrelated lines failed: $php_noop"
assert_eq '' "$php_noop" "php_apply produced diff/prompt for matching directives"
assert_contains "$(<"$PHP_INI_FILE")" 'another_unmanaged = yes'
assert_contains "$(<"$PHP_POOL_FILE")" 'pool_operator_line = keep'
assert_eq '' "$(grep -E '^(service|systemctl|a2enconf|php-fpm|apachectl) ' "$calls" | grep -v '^systemctl is-enabled ' || true)" "unchanged php_apply restarted services"
# Managed directive drift is repaired through set_php_ini; the operator line remains.
sed -i 's/^expose_php = Off$/expose_php = On/' "$PHP_INI_FILE"
ENGINE_DRY_RUN=1
php_drift=$(php_check 2>&1 </dev/null) || fail "php_check drift failed"
assert_contains "$php_drift" "Php check: outdated $PHP_INI_FILE"
assert_contains "$php_drift" 'expose_php = On'
assert_contains "$php_drift" 'expose_php = Off'
ENGINE_DRY_RUN=0
engine_init 0 "$work/backup-php3" || fail "engine_init php3 failed"
reset_calls
php_apply >/dev/null 2>&1 </dev/null || fail "php_apply repair failed"
assert_contains "$(<"$PHP_INI_FILE")" 'expose_php = Off'
assert_contains "$(<"$PHP_INI_FILE")" 'another_unmanaged = yes'
assert_contains "$(<"$PHP_POOL_FILE")" 'pool_operator_line = keep'

# Mode drift on a content-matching PHP ini file is reported by check and repaired by apply.
chmod 600 "$PHP_INI_FILE"
ENGINE_DRY_RUN=1
php_attr_check=$(php_check 2>&1 </dev/null) || fail "php_check on mode drift failed: $php_attr_check"
assert_contains "$php_attr_check" "Php check: mode mismatch $PHP_INI_FILE (expected 644, found 600)"
ENGINE_DRY_RUN=0
engine_init 0 "$work/backup-php-attr" || fail "engine_init php attr failed"
reset_calls
php_apply >/dev/null 2>&1 </dev/null || fail "php_apply mode repair failed"
assert_file_mode "$PHP_INI_FILE" 644
assert_contains "$(<"$calls")" 'php-fpm -t'
ENGINE_DRY_RUN=1
assert_eq '' "$(php_check 2>&1 </dev/null)" "clean php_check after mode repair reported drift"

# Service-enabled drift is reported by check and repaired by apply.
service_check=$(FAKE_SYSTEMCTL_ENABLED_RC=1 php_check 2>&1 </dev/null) || fail "php_check service drift failed"
assert_contains "$service_check" 'Php check: service php8.3-fpm is not enabled'
ENGINE_DRY_RUN=0
engine_init 0 "$work/backup-php-service" || fail "engine_init php service failed"
reset_calls
FAKE_SYSTEMCTL_ENABLED_RC=1 php_apply >/dev/null 2>&1 </dev/null || fail "php_apply service repair failed"
assert_contains "$(<"$calls")" 'systemctl enable php8.3-fpm'

# A rejected php-fpm configuration restores the previous managed files and does not restart services.
cp -a "$PHP_INI_FILE" "$work/php-before-fail.ini"
sed -i 's/^expose_php = Off$/expose_php = On/' "$PHP_INI_FILE"
cp -a "$PHP_INI_FILE" "$work/php-drift-before-fail.ini"
ENGINE_DRY_RUN=0
engine_init 0 "$work/backup-php4" || fail "engine_init php4 failed"
reset_calls
rc=0
PHP_FAIL_OUT=$(FAKE_PHP_FPM_RC=1 php_apply 2>&1) || rc=$?
assert_eq 1 "$rc" "php_apply accepted a rejected php-fpm config"
assert_contains "$PHP_FAIL_OUT" 'Validation failed'
assert_exit_code 0 cmp -s "$work/php-drift-before-fail.ini" "$PHP_INI_FILE"
assert_not_contains "$(<"$calls")" 'service php8.3-fpm restart'
assert_not_contains "$(<"$calls")" 'systemctl restart php8.3-fpm'
# Restore the drifted fixture so later checks do not depend on this failure scenario.
cp -a "$work/php-before-fail.ini" "$PHP_INI_FILE"

# ---------------------------------------------------------------------------
# MySQL module
# ---------------------------------------------------------------------------
MYSQL_MODE=local
export MYSQL_MODE

# Local mode requires RAM/children inputs and does not render the config without them.
if ( unset DB_MB PM_MAX_CHILDREN; ENGINE_DRY_RUN=0 mysql_apply ) >/dev/null 2>&1; then
  fail "mysql_apply rendered local config without DB_MB/PM_MAX_CHILDREN"
fi
[[ ! -e "$MYSQL_CONF" ]] || fail "mysql_apply wrote local config without sizing inputs"
if ( unset DB_MB PM_MAX_CHILDREN; ENGINE_DRY_RUN=1 mysql_check ) >/dev/null 2>&1; then
  fail "mysql_check passed without DB_MB/PM_MAX_CHILDREN"
fi

# Check reports missing local files without changing the host.
ENGINE_DRY_RUN=1
reset_calls
mysql_check_out=$(mysql_check 2>&1) || fail "mysql_check failed: $mysql_check_out"
assert_contains "$mysql_check_out" "Mysql check: missing $MYSQL_CONF"
assert_contains "$mysql_check_out" "Mysql check: missing $MYSQL_TMPDIR"
assert_contains "$mysql_check_out" "Mysql check: missing $MYSQL_SYSTEMD_OVERRIDE"
[[ ! -e "$MYSQL_CONF" ]] || fail "mysql_check created the config"
[[ ! -e "$MYSQL_TMPDIR" ]] || fail "mysql_check created tmpdir"
[[ ! -e "$MYSQL_SYSTEMD_OVERRIDE" ]] || fail "mysql_check created the systemd override"
assert_eq '' "$(grep -E '^(systemctl|mysqld|service) ' "$calls" | grep -v '^systemctl is-enabled ' || true)" "mysql_check ran service/validation commands"

# Fresh local apply sizes and renders zz-lyquix.cnf, creates tmpdir and the systemd override, validates with
# mysqld --validate-config, and enables/restarts the service.
engine_init 0 "$work/backup-mysql" || fail "engine_init mysql failed"
ENGINE_DRY_RUN=0
reset_calls
mysql_fresh_out=$(mysql_apply_fresh 2>&1) || fail "mysql_apply_fresh local failed: $mysql_fresh_out"
mcnf=$(<"$MYSQL_CONF")
assert_contains "$mcnf" 'innodb_buffer_pool_size         = 313M'
assert_contains "$mcnf" 'innodb_buffer_pool_instances    = 1'
assert_contains "$mcnf" 'max_connections                 = 50'
assert_contains "$mcnf" $'innodb_redo_log_capacity        = 163577856'
assert_file_mode "$MYSQL_CONF" 640
assert_eq "$me:$grp" "$(stat -c '%U:%G' "$MYSQL_CONF")" "mysql conf owner"
[[ -d "$MYSQL_TMPDIR" ]] || fail "mysql tmpdir missing"
assert_file_mode "$MYSQL_TMPDIR" 700
override=$(<"$MYSQL_SYSTEMD_OVERRIDE")
assert_contains "$override" 'Restart=always'
assert_contains "$override" 'LimitNOFILE=65535'
assert_file_mode "$MYSQL_SYSTEMD_OVERRIDE" 644
mysql_log=$(<"$calls")
assert_contains "$mysql_log" 'mysqld --validate-config'
assert_contains "$mysql_log" 'systemctl daemon-reload'
assert_contains "$mysql_log" 'systemctl enable mysql'
assert_contains "$mysql_log" 'systemctl restart mysql'
validate_line=$(line_number 'mysqld --validate-config' "$calls")
restart_line=$(line_number 'systemctl restart mysql' "$calls")
(( validate_line < restart_line )) || fail "mysqld validation ran after restart"
# Clean check/apply are no-ops.
ENGINE_DRY_RUN=1
mysql_clean=$(mysql_check 2>&1) || fail "clean mysql_check failed"
assert_eq '' "$mysql_clean" "clean mysql_check reported drift"
ENGINE_DRY_RUN=0
engine_init 0 "$work/backup-mysql2" || fail "engine_init mysql2 failed"
reset_calls
mysql_apply >/dev/null || fail "idempotent mysql_apply failed"
assert_eq '' "$(grep -E '^(systemctl|mysqld|service) ' "$calls" | grep -v '^systemctl is-enabled ' || true)" "unchanged mysql_apply restarted services"

# Operator-added extra lines are listed by check/dry run and require an explicit keep/discard on apply.
printf 'operator_extra = 1\n' >>"$MYSQL_CONF"
ENGINE_DRY_RUN=1
mysql_extra_check=$(mysql_check 2>&1) || fail "mysql_check extra line failed: $mysql_extra_check"
assert_contains "$mysql_extra_check" "Extra lines in $MYSQL_CONF:"
assert_contains "$mysql_extra_check" 'operator_extra = 1'
assert_contains "$(<"$MYSQL_CONF")" 'operator_extra = 1'
mysql_extra_dry=$(mysql_apply 2>&1) || fail "mysql_apply dry run extra line failed: $mysql_extra_dry"
assert_contains "$mysql_extra_dry" 'operator_extra = 1'
ENGINE_DRY_RUN=0
engine_init 0 "$work/backup-mysql-discard" || fail "engine_init mysql discard failed"
if ! printf 'discard\n' | mysql_apply >/dev/null 2>&1; then fail "mysql_apply discard failed"; fi
assert_not_contains "$(<"$MYSQL_CONF")" 'operator_extra = 1'
printf 'operator_extra = 1\n' >>"$MYSQL_CONF"
engine_init 0 "$work/backup-mysql-keep" || fail "engine_init mysql keep failed"
if ! printf 'keep\n' | mysql_apply >/dev/null 2>&1; then fail "mysql_apply keep failed"; fi
assert_contains "$(<"$MYSQL_CONF")" 'operator_extra = 1'
sed -i '/^operator_extra = 1$/d' "$MYSQL_CONF"

# Mode drift on content-matching config/tmpdir/override files is reported and repaired by apply.
chmod 644 "$MYSQL_CONF"
chmod 755 "$MYSQL_TMPDIR"
chmod 600 "$MYSQL_SYSTEMD_OVERRIDE"
ENGINE_DRY_RUN=1
mysql_attr_check=$(mysql_check 2>&1) || fail "mysql_check on mode drift failed: $mysql_attr_check"
assert_contains "$mysql_attr_check" "Mysql check: mode mismatch $MYSQL_CONF (expected 640, found 644)"
assert_contains "$mysql_attr_check" "Mysql check: mode mismatch $MYSQL_TMPDIR (expected 700, found 755)"
assert_contains "$mysql_attr_check" "Mysql check: mode mismatch $MYSQL_SYSTEMD_OVERRIDE (expected 644, found 600)"
ENGINE_DRY_RUN=0
engine_init 0 "$work/backup-mysql-attr" || fail "engine_init mysql attr failed"
mysql_apply >/dev/null || fail "mysql_apply mode repair failed"
assert_file_mode "$MYSQL_CONF" 640
assert_file_mode "$MYSQL_TMPDIR" 700
assert_file_mode "$MYSQL_SYSTEMD_OVERRIDE" 644
ENGINE_DRY_RUN=1
assert_eq '' "$(mysql_check 2>&1)" "clean mysql_check after mode repair reported drift"

# A rejected mysqld configuration restores the previous file bytes/mode and does not restart the service.
sed 's/^max_connections                 = 50$/max_connections                 = 51/' "$MYSQL_CONF" >"$work/mysql-previous.cnf"
cp -a "$work/mysql-previous.cnf" "$MYSQL_CONF"
chmod 640 "$MYSQL_CONF"
ENGINE_DRY_RUN=0
engine_init 0 "$work/backup-mysql3" || fail "engine_init mysql3 failed"
reset_calls
rc=0
mysql_fail_out=$(FAKE_MYSQLD_RC=1 mysql_apply 2>&1) || rc=$?
assert_eq 1 "$rc" "mysql_apply accepted a rejected mysqld configuration"
assert_contains "$mysql_fail_out" 'Validation failed'
assert_contains "$mysql_fail_out" 'previous configuration was kept'
assert_exit_code 0 cmp -s "$work/mysql-previous.cnf" "$MYSQL_CONF"
assert_file_mode "$MYSQL_CONF" 640
assert_not_contains "$(<"$calls")" 'systemctl restart mysql'
[[ -f "$work/backup-mysql3/files$MYSQL_CONF" ]] || fail "engine did not back up previous mysql config"
assert_exit_code 0 cmp -s "$work/mysql-previous.cnf" "$work/backup-mysql3/files$MYSQL_CONF"
# Apply succeeds again with validation restored.
engine_init 0 "$work/backup-mysql4" || fail "engine_init mysql4 failed"
mysql_apply >/dev/null || fail "mysql_apply after restored failure failed"

# External mode skips every local file and service step; it requires and validates /root/.my.cnf and checks
# connectivity without writing local configuration.
rm -f "$MYSQL_CONF" "$MYSQL_SYSTEMD_OVERRIDE"
rm -rf "$MYSQL_TMPDIR"
MYSQL_MODE=external
export MYSQL_MODE
ENGINE_DRY_RUN=1
reset_calls
ext_missing=$(mysql_check 2>&1) || fail "external mysql_check on missing cnf failed: $ext_missing"
assert_contains "$ext_missing" "Mysql check: missing $MYSQL_CNF"
if ENGINE_DRY_RUN=0 mysql_apply >/dev/null 2>&1; then fail "external mysql_apply accepted a missing .my.cnf"; fi
[[ ! -e "$MYSQL_CONF" && ! -e "$MYSQL_SYSTEMD_OVERRIDE" && ! -e "$MYSQL_TMPDIR" ]] || fail "external mode created local mysql files"
# Unsafe modes are rejected as well.
mkdir -p "$(dirname "$MYSQL_CNF")"
printf '[client]\nhost=db.example.com\nport=3306\nuser=root\npassword="secret"\n' >"$MYSQL_CNF"
chmod 644 "$MYSQL_CNF"
ENGINE_DRY_RUN=1
ext_unsafe=$(mysql_check 2>&1) || fail "external mysql_check on unsafe cnf failed: $ext_unsafe"
assert_contains "$ext_unsafe" "Mysql check: unsafe $MYSQL_CNF"
if ENGINE_DRY_RUN=0 mysql_apply >/dev/null 2>&1; then fail "external mysql_apply accepted an unsafe .my.cnf"; fi
chmod 600 "$MYSQL_CNF"
ENGINE_DRY_RUN=1
: >"$calls"
ext_ok=$(mysql_check 2>&1) || fail "external mysql_check valid cnf failed: $ext_ok"
assert_eq '' "$ext_ok" "valid external mysql_check reported drift"
assert_eq '' "$(grep -E '^(mysql|mysqld|systemctl|service) ' "$calls" || true)" "external mysql_check ran commands"
ENGINE_DRY_RUN=0
engine_init 0 "$work/backup-mysql-ext" || fail "engine_init mysql external failed"
reset_calls
mysql_apply >/dev/null || fail "external mysql_apply failed"
ext_log=$(<"$calls")
assert_contains "$ext_log" "mysql --defaults-extra-file=$MYSQL_CNF -e SELECT 1"
assert_not_contains "$ext_log" 'systemctl'
assert_not_contains "$ext_log" 'mysqld'
[[ ! -e "$MYSQL_CONF" && ! -e "$MYSQL_SYSTEMD_OVERRIDE" && ! -e "$MYSQL_TMPDIR" ]] || fail "external mysql_apply created local mysql files"
# A connection failure is fatal in apply mode.
ENGINE_DRY_RUN=0
if FAKE_MYSQL_RC=1 mysql_apply >/dev/null 2>&1; then fail "external mysql_apply accepted a failed connection"; fi
# External mode refusal when credentials are unsafe never exposes the password.
chmod 644 "$MYSQL_CNF"
ENGINE_DRY_RUN=0
if ext_fail_out=$(mysql_apply 2>&1); then fail "external mysql_apply accepted unsafe mode"; fi
assert_not_contains "$ext_fail_out" 'secret'

# The config-only modules (apache/php) contain no interactive prompts or database/user management SQL; the
# shared mysql module owns the prompt/provisioning helpers used by the installer, site-setup and secrets-update.
for module in scripts/lib/24.04/setup/apache.sh scripts/lib/24.04/setup/php.sh scripts/lib/24.04/setup/mysql.sh; do
  [[ -f "$module" ]] || fail "missing $module"
  bash -n "$module" || fail "syntax error in $module"
done
if grep -nE 'ask_(yes_no|nonempty|password|db_|valid)|CREATE DATABASE|CREATE USER|mysql_secure_sql' scripts/lib/24.04/setup/apache.sh scripts/lib/24.04/setup/php.sh; then
  fail "config module contains prompts or database/user management"
fi
for fn in mysql_ask_site_credentials mysql_site_provision_sql mysql_site_provision_database mysql_site_alter_user mysql_initialize_root_credentials mysql_configure_external_connection; do
  assert_contains "$(<scripts/lib/24.04/setup/mysql.sh)" "$fn"
done

echo "PASS: setup config modules"
