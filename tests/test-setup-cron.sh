#!/usr/bin/env bash
# Version: 6.0.0
# Tests for the shared cron setup module: read-only checks, managed root crontab block (conditional
# WordPress/MySQL jobs preserving unrelated entries), logrotate files and backup/log directory modes.
set -Eeuo pipefail
cd "$(dirname "$0")/.."
. tests/lib.sh

work=$(mktemp -d); trap 'rm -rf "$work"' EXIT
me=$(id -un); grp=$(id -gn)
stubs="$work/bin"; mkdir -p "$stubs" "$work/state"
export PATH="$stubs:$PATH" TMPDIR="$work/state" FAKE_CRONTAB="$work/state/crontab"
export SETUP_ENV_OWNER="$me:$grp"

cat >"$stubs/crontab" <<'EOF'
#!/usr/bin/env bash
if [[ "$1" == -l ]]; then
  [[ -f "$FAKE_CRONTAB" ]] || { echo "no crontab for root" >&2; exit 1; }
  cat "$FAKE_CRONTAB"
elif [[ "$1" == "-" ]]; then
  cat >"$FAKE_CRONTAB"
else
  cp "$1" "$FAKE_CRONTAB"
fi
EOF
chmod +x "$stubs/crontab"

. scripts/lib/24.04/shared/common.sh
. scripts/lib/24.04/shared/engine.sh

export TEMPLATE_DIR="$PWD/templates/24.04"
export LOGROTATE_DIR="$work/logrotate.d"
export CRON_BACKUP_DIR="$work/backups/lyquix"
export CRON_LOG_DIR="$work/log/lyquix"
export CRON_OWNER="$me"
export CRON_GROUP="$grp"
export CONFIGURE_WORDPRESS=1
export MYSQL_MODE=local
export ENGINE_DRY_RUN=1
export CRON_SETUP_ENV_FILE="$work/etc/lyquix/setup.env"
mkdir -p "$LOGROTATE_DIR" "$work/etc/lyquix"
chmod 755 "$LOGROTATE_DIR"

. scripts/lib/24.04/setup/cron.sh
export FEATURES_ENV_FILE="$work/etc/lyquix/features.env"
export MYSQL_CNF_OWNER="$me:$grp"

reset_calls() { : >"$work/state/calls"; }
assert_clean_cron_check() {
  local out=$1
  assert_eq "" "$out" "clean cron_check output"
}

# Check is read-only: reports missing files, directories and managed crontab block without creating anything.
check_out=$(cron_check 2>&1) || fail "cron_check on empty tree failed: $check_out"
assert_contains "$check_out" "Cron check: missing $LOGROTATE_DIR/wordpress"
assert_contains "$check_out" "Cron check: missing $LOGROTATE_DIR/lyquix-wp-cron"
assert_contains "$check_out" "Cron check: missing $LOGROTATE_DIR/mysql-backup"
assert_contains "$check_out" "Cron check: missing $LOGROTATE_DIR/daily-backup"
assert_contains "$check_out" "Cron check: missing $LOGROTATE_DIR/certbot-renew"
assert_contains "$check_out" "Cron check: missing $CRON_BACKUP_DIR"
assert_contains "$check_out" "Cron check: missing $CRON_LOG_DIR"
assert_contains "$check_out" "Cron check: root crontab differs"
[[ ! -e "$LOGROTATE_DIR/wordpress" ]] || fail "cron_check created a logrotate file"
[[ ! -e "$CRON_BACKUP_DIR" ]] || fail "cron_check created the backup directory"
[[ ! -e "$CRON_LOG_DIR" ]] || fail "cron_check created the log directory"
[[ ! -e "$FAKE_CRONTAB" ]] || fail "cron_check created a crontab"

# Invalid/unsafe features.env and setup.env fail closed; only genuinely absent legacy files default.
features_file="$work/etc/lyquix/features.env"
printf 'CONFIGURE_WORDPRESS=maybe\n' >"$features_file"
chmod 600 "$features_file"
saved_wp=$CONFIGURE_WORDPRESS
unset CONFIGURE_WORDPRESS
status=0
bad_feature_out=$(cron_check 2>&1) || status=$?
assert_eq 1 "$status" "invalid features.env must fail cron_check"
assert_contains "$bad_feature_out" 'cron: cannot use'
[[ ! -e "$LOGROTATE_DIR/wordpress" ]] || fail "invalid features.env created a WordPress logrotate file"
printf 'CONFIGURE_WORDPRESS=1\n' >"$features_file"
chmod 644 "$features_file"
status=0
unsafe_feature_out=$(cron_check 2>&1) || status=$?
assert_eq 1 "$status" "unsafe features.env mode must fail cron_check"
assert_contains "$unsafe_feature_out" 'cron: cannot use'
rm -f "$features_file"
status=0
legacy_out=$(cron_check 2>&1) || status=$?
assert_eq 0 "$status" "genuinely absent features.env must default to WordPress"
assert_contains "$legacy_out" "Cron check: missing $LOGROTATE_DIR/wordpress"
CONFIGURE_WORDPRESS=$saved_wp

setup_env_file="$work/etc/lyquix/setup.env"
printf 'SETUP_VERSION=6.0.0\nCONFIGURE_WORDPRESS=1\nMYSQL_MODE=bogus\nUSE_TAILNET=0\nDEPLOY_ENABLED=0\n' >"$setup_env_file"
chmod 600 "$setup_env_file"
saved_mode=$MYSQL_MODE
unset MYSQL_MODE
status=0
bad_setup_out=$(cron_check 2>&1) || status=$?
assert_eq 1 "$status" "invalid setup.env must fail cron_check"
assert_contains "$bad_setup_out" 'cron: cannot read MYSQL_MODE'
printf 'SETUP_VERSION=6.0.0\nCONFIGURE_WORDPRESS=1\nMYSQL_MODE=external\nUSE_TAILNET=0\nDEPLOY_ENABLED=0\n' >"$setup_env_file"
chmod 644 "$setup_env_file"
status=0
unsafe_setup_out=$(cron_check 2>&1) || status=$?
assert_eq 1 "$status" "unsafe setup.env mode must fail cron_check"
assert_contains "$unsafe_setup_out" 'unsafe setup.env'
chmod 600 "$setup_env_file"
status=0
cron_check >"$work/state/valid-setup.out" 2>&1 || status=$?
valid_setup_out=$(<"$work/state/valid-setup.out")
assert_eq 0 "$status" "valid setup.env must be readable: $valid_setup_out"
assert_eq external "$MYSQL_MODE" "valid setup.env MYSQL_MODE"
rm -f "$setup_env_file"
unset MYSQL_MODE
status=0
cron_check >"$work/state/absent-setup.out" 2>&1 || status=$?
absent_setup_out=$(<"$work/state/absent-setup.out")
assert_eq 0 "$status" "genuinely absent setup.env must default to local MySQL: $absent_setup_out"
assert_eq local "$MYSQL_MODE" "absent setup.env defaults MYSQL_MODE=local"
MYSQL_MODE=$saved_mode

# An old managed block and unrelated entries must survive check untouched and be replaced by apply.
{
  printf '0 1 * * * /usr/bin/other-job\n'
  printf '%s\n' "$CRON_BEGIN"
  printf '0 0 * * * /bin/old-managed-job\n'
  printf '%s\n' "$CRON_END"
  printf '15 2 * * * /usr/bin/after-job\n'
} >"$FAKE_CRONTAB"
cp -a "$FAKE_CRONTAB" "$work/state/crontab.before"
check_out=$(cron_check 2>&1) || fail "cron_check on old block failed: $check_out"
assert_contains "$check_out" "Cron check: root crontab differs"
assert_exit_code 0 cmp -s "$FAKE_CRONTAB" "$work/state/crontab.before"

# Apply with WordPress and local MySQL: renders all logrotate files, directories and conditional jobs.
engine_init 0 "$work/backup" || fail "engine_init failed"
export ENGINE_DRY_RUN=0
apply_out=$(cron_apply 2>&1) || fail "cron_apply failed: ${apply_out}"
for f in wordpress lyquix-wp-cron mysql-backup daily-backup certbot-renew; do
  [[ -f "$LOGROTATE_DIR/$f" ]] || fail "missing logrotate file $LOGROTATE_DIR/$f"
  assert_file_mode "$LOGROTATE_DIR/$f" 644
  assert_eq "$me:$grp" "$(stat -c '%U:%G' "$LOGROTATE_DIR/$f")" "logrotate owner $f"
done
mysql_lr=$(<"$LOGROTATE_DIR/mysql-backup")
assert_contains "$mysql_lr" '/var/backups/lyquix/daily.sql {'
assert_contains "$mysql_lr" $'daily\n\tmissingok\n\trotate 7\n\tcompress\n\tcopy'
assert_contains "$mysql_lr" $'weekly\n\tmissingok\n\trotate 4'
assert_contains "$mysql_lr" $'monthly\n\tmissingok\n\trotate 12'
daily_lr=$(<"$LOGROTATE_DIR/daily-backup")
assert_contains "$daily_lr" '/srv/www/*/logs/daily-backup.log {'
assert_contains "$daily_lr" 'create 640 www-data adm'
certbot_lr=$(<"$LOGROTATE_DIR/certbot-renew")
assert_contains "$certbot_lr" '/srv/www/*/logs/certbot-renew.log {'
assert_contains "$certbot_lr" 'create 640 www-data adm'
wp_lr=$(<"$LOGROTATE_DIR/wordpress")
assert_contains "$wp_lr" '/srv/www/*/public_html/wp-content/debug.log'
assert_contains "$wp_lr" '/srv/www/*/public_html/wp-content/wflogs/debug.log {'
assert_contains "$wp_lr" 'create 640 www-data www-data'
wp_cron_lr=$(<"$LOGROTATE_DIR/lyquix-wp-cron")
assert_contains "$wp_cron_lr" '/var/log/lyquix/wp-cron.log {'
assert_contains "$wp_cron_lr" 'size 100M'
assert_contains "$wp_cron_lr" 'rotate 8'

assert_file_mode "$CRON_BACKUP_DIR" 700
assert_eq "$me:$grp" "$(stat -c '%U:%G' "$CRON_BACKUP_DIR")" "backup dir owner"
assert_file_mode "$CRON_LOG_DIR" 750
assert_eq "$me:$grp" "$(stat -c '%U:%G' "$CRON_LOG_DIR")" "log dir owner"

cron=$(<"$FAKE_CRONTAB")
assert_eq 1 "$(grep -c '^# BEGIN lyquix-lamp managed block' <<<"$cron")" "one managed cron block"
assert_eq 1 "$(grep -c '^# END lyquix-lamp managed block' <<<"$cron")" "one managed cron block end"
assert_contains "$cron" '0 1 * * * /usr/bin/other-job'
assert_contains "$cron" '15 2 * * * /usr/bin/after-job'
assert_not_contains "$cron" '/bin/old-managed-job'
assert_eq 1 "$(grep -c '/usr/local/sbin/wp-cron.sh' <<<"$cron")" "WordPress cron once"
assert_eq 1 "$(grep -c 'service mysql restart' <<<"$cron")" "local MySQL restart once"
assert_contains "$cron" '30 0 * * * /usr/local/sbin/daily-backup.sh'
assert_contains "$cron" '0 5 * * * /usr/local/sbin/apache-bad-bot-blocker.sh'
assert_contains "$cron" '0 6,18 * * * /usr/local/sbin/certbot-renew.sh'
assert_not_contains "$cron" '{{'
assert_not_contains "$cron" 'old-managed-job'

# A second apply is idempotent and check is clean afterwards.
before=$(sha256sum "$FAKE_CRONTAB" | awk '{print $1}')
cron_apply >/dev/null || fail "second cron_apply failed"
assert_eq "$before" "$(sha256sum "$FAKE_CRONTAB" | awk '{print $1}')" "cron_apply changed an up-to-date crontab"
export ENGINE_DRY_RUN=1
clean_out=$(cron_check 2>&1) || fail "cron_check after apply failed: $clean_out"
assert_clean_cron_check "$clean_out"

# Conditional jobs disappear without WordPress and with external MySQL; unrelated entries stay.
export CONFIGURE_WORDPRESS=0 MYSQL_MODE=external
export ENGINE_DRY_RUN=0
cron_apply >/dev/null || fail "conditional cron_apply failed"
cron=$(<"$FAKE_CRONTAB")
assert_not_contains "$cron" 'wp-cron.sh'
assert_not_contains "$cron" 'service mysql restart'
assert_contains "$cron" '30 0 * * * /usr/local/sbin/daily-backup.sh'
assert_contains "$cron" '0 5 * * * /usr/local/sbin/apache-bad-bot-blocker.sh'
assert_contains "$cron" '0 6,18 * * * /usr/local/sbin/certbot-renew.sh'
assert_contains "$cron" '0 1 * * * /usr/bin/other-job'
assert_contains "$cron" '15 2 * * * /usr/bin/after-job'
assert_eq 1 "$(grep -c '^# BEGIN lyquix-lamp managed block' <<<"$cron")" "one managed cron block after conditional apply"
[[ ! -e "$LOGROTATE_DIR/wordpress" && ! -e "$LOGROTATE_DIR/lyquix-wp-cron" ]] || fail "WordPress logrotate files left for CONFIGURE_WORDPRESS=0"
[[ -f "$LOGROTATE_DIR/daily-backup" && -f "$LOGROTATE_DIR/mysql-backup" ]] || fail "backup logrotate files missing"

# Content and mode drift are reported by check and left untouched; apply repairs them.
sed -i 's/size 100M/size 50M/' "$LOGROTATE_DIR/daily-backup"
chmod 600 "$LOGROTATE_DIR/certbot-renew"
{
  printf '0 1 * * * /usr/bin/other-job\n'
  printf '%s\n' "$CRON_BEGIN"
  printf '0 0 * * * /bin/drifted-job\n'
  printf '%s\n' "$CRON_END"
} >"$FAKE_CRONTAB"
export ENGINE_DRY_RUN=1
drift_out=$(cron_check 2>&1) || fail "cron_check on drift failed: $drift_out"
assert_contains "$drift_out" "Cron check: outdated $LOGROTATE_DIR/daily-backup"
assert_contains "$drift_out" "Cron check: mode mismatch $LOGROTATE_DIR/certbot-renew (expected 644, found 600)"
assert_contains "$drift_out" "Cron check: root crontab differs"
assert_contains "$(<"$LOGROTATE_DIR/daily-backup")" 'size 50M'
assert_file_mode "$LOGROTATE_DIR/certbot-renew" 600
assert_contains "$(<"$FAKE_CRONTAB")" '/bin/drifted-job'
export ENGINE_DRY_RUN=0
cron_apply >/dev/null || fail "cron_apply did not repair drift"
assert_file_mode "$LOGROTATE_DIR/certbot-renew" 644
assert_not_contains "$(<"$LOGROTATE_DIR/daily-backup")" 'size 50M'
assert_not_contains "$(<"$FAKE_CRONTAB")" '/bin/drifted-job'
assert_contains "$(<"$FAKE_CRONTAB")" '/usr/bin/other-job'

# Directory mode drift is reported and repaired.
chmod 755 "$CRON_BACKUP_DIR"
chmod 700 "$CRON_LOG_DIR"
export ENGINE_DRY_RUN=1
dir_out=$(cron_check 2>&1) || fail "cron_check on directory drift failed: $dir_out"
assert_contains "$dir_out" "Cron check: mode mismatch $CRON_BACKUP_DIR (expected 700, found 755)"
assert_contains "$dir_out" "Cron check: mode mismatch $CRON_LOG_DIR (expected 750, found 700)"
export ENGINE_DRY_RUN=0
cron_apply >/dev/null || fail "cron_apply did not repair directory modes"
assert_file_mode "$CRON_BACKUP_DIR" 700
assert_file_mode "$CRON_LOG_DIR" 750

echo "PASS: setup cron"
