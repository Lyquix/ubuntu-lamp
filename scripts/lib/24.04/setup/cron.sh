#!/usr/bin/env bash
# shellcheck shell=bash
# Version: 6.0.0
# Cron and logrotate setup module for the setup/update flow. Sourced, never executed.
#
# Owns the managed root crontab block (rendered from templates/cron/root-crontab.tpl
# with conditional WordPress and local-MySQL jobs), the WordPress, WP-Cron, database
# backup, daily backup and Certbot renewal logrotate drop-ins, and the private backup
# and log directories they depend on. cron_check is read-only; cron_apply converges
# everything atomically through the shared engine; the fresh installer calls
# cron_apply_certbot_logrotate in Stage 6, cron_apply_logrotate in Stage 11 and
# cron_apply_crontab in Stage 12, preserving the original stage order.

# Entry-point guard: executable entry points set LYQUIX_ENTRYPOINT=1 before sourcing libraries.
if [[ "${BASH_SOURCE[0]}" == "$0" || "${LYQUIX_ENTRYPOINT:-}" != 1 ]]; then
  echo "ERROR: ${BASH_SOURCE[0]##*/} is a library and must be sourced from a Lyquix entry point" >&2
  exit 1
fi

_cron_script_dir=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
if ! declare -F log_msg >/dev/null 2>&1; then
  for _cron_dep in "$_cron_script_dir/../shared/common.sh" "$_cron_script_dir/../../24.04/shared/common.sh"; do
    if [[ -f "$_cron_dep" ]]; then
      # shellcheck source=../shared/common.sh
      . "$_cron_dep"
      break
    fi
  done
fi
if ! declare -F engine_manage_file >/dev/null 2>&1; then
  for _cron_dep in "$_cron_script_dir/../shared/engine.sh" "$_cron_script_dir/../../24.04/shared/engine.sh"; do
    if [[ -f "$_cron_dep" ]]; then
      # shellcheck source=../shared/engine.sh
      . "$_cron_dep"
      break
    fi
  done
fi
unset _cron_dep

: "${TEMPLATE_DIR:=/usr/local/lib/lyquix/templates}"
: "${LOGROTATE_DIR:=/etc/logrotate.d}"
: "${CRON_BACKUP_DIR:=/var/backups/lyquix}"
: "${CRON_LOG_DIR:=/var/log/lyquix}"
: "${CRON_SETUP_ENV_FILE:=/etc/lyquix/setup.env}"
: "${CRON_OWNER:=root}"
: "${CRON_GROUP:=root}"
: "${CRON_TEMPLATE:=cron/root-crontab.tpl}"
: "${ENGINE_DRY_RUN:=1}"

# Repair mode/owner drift on a cron-managed file to CRON_OWNER:CRON_GROUP.
_cron_enforce_attributes() { # PATH MODE
  local path=$1 mode=$2 actual_mode actual_owner
  [[ -e "$path" && ! -L "$path" ]] || { log_error "cron: missing $path"; return 1; }
  actual_mode=$(stat -c '%a' "$path") || return 1
  if [[ "$actual_mode" != "${mode#0}" ]]; then chmod "$mode" "$path" || return 1; fi
  actual_owner=$(stat -c '%U:%G' "$path") || return 1
  if [[ "$actual_owner" != "${CRON_OWNER}:${CRON_GROUP}" ]]; then
    chown "${CRON_OWNER}:${CRON_GROUP}" "$path" || return 1
  fi
  return 0
}

# Repair mode/owner drift on a cron-managed directory to CRON_OWNER:CRON_GROUP.
_cron_enforce_dir() { # PATH MODE
  local path=$1 mode=$2 actual_mode actual_owner
  [[ -d "$path" && ! -L "$path" ]] || { log_error "cron: missing directory $path"; return 1; }
  actual_mode=$(stat -c '%a' "$path") || return 1
  if [[ "$actual_mode" != "${mode#0}" ]]; then chmod "$mode" "$path" || return 1; fi
  actual_owner=$(stat -c '%U:%G' "$path") || return 1
  if [[ "$actual_owner" != "${CRON_OWNER}:${CRON_GROUP}" ]]; then
    chown "${CRON_OWNER}:${CRON_GROUP}" "$path" || return 1
  fi
  return 0
}

# Resolve CONFIGURE_WORDPRESS from env or features.env; fail closed on an unsafe/malformed file.
_cron_load_wordpress() {
  if [[ "${CONFIGURE_WORDPRESS:-}" == 0 || "${CONFIGURE_WORDPRESS:-}" == 1 ]]; then
    return 0
  fi
  if ! declare -F load_features_env >/dev/null 2>&1; then
    log_error "cron: cannot load CONFIGURE_WORDPRESS (load_features_env is unavailable)"
    return 1
  fi
  # load_features_env defaults to WordPress only when the legacy features.env is genuinely absent;
  # unsafe, unreadable, malformed or invalid files must fail closed instead of silently enabling the
  # WordPress cron job and logrotate drop-ins.
  if ! load_features_env; then
    log_error "cron: cannot use ${FEATURES_ENV_FILE:-/etc/lyquix/features.env}; fix or remove it"
    return 1
  fi
  if [[ "${CONFIGURE_WORDPRESS:-}" != 0 && "${CONFIGURE_WORDPRESS:-}" != 1 ]]; then
    log_error "cron: CONFIGURE_WORDPRESS must be 0 or 1"
    return 1
  fi
  return 0
}

# Source setupenv.sh from the known locations when setup_env_read is not loaded.
_cron_ensure_setupenv() {
  if declare -F setup_env_read >/dev/null 2>&1; then
    return 0
  fi
  local dep
  for dep in "$_cron_script_dir/../shared/setupenv.sh" "$_cron_script_dir/../../24.04/shared/setupenv.sh" \
    "${LIB_DIR:-/usr/local/lib/lyquix}/shared/setupenv.sh"; do
    if [[ -f "$dep" ]]; then
      # shellcheck source=../shared/setupenv.sh
      . "$dep"
      return 0
    fi
  done
  return 1
}

# Resolve MYSQL_MODE from env or setup.env; an absent setup.env means legacy local mode. Preserves CONFIGURE_WORDPRESS.
_cron_resolve_mysql_mode() {
  if [[ "${MYSQL_MODE:-}" == local || "${MYSQL_MODE:-}" == external ]]; then
    return 0
  fi
  if [[ ! -e "$CRON_SETUP_ENV_FILE" && ! -L "$CRON_SETUP_ENV_FILE" ]]; then
    # Only a genuinely absent setup.env (a legacy server) defaults to the local MySQL service.
    MYSQL_MODE=local
    return 0
  fi
  if [[ ! -f "$CRON_SETUP_ENV_FILE" || -L "$CRON_SETUP_ENV_FILE" ]]; then
    log_error "cron: unsafe setup.env: $CRON_SETUP_ENV_FILE"
    return 1
  fi
  if ! _cron_ensure_setupenv; then
    log_error "cron: setupenv.sh is not available to read $CRON_SETUP_ENV_FILE"
    return 1
  fi
  local saved_wp_set=0 saved_wp=""
  if [[ -n "${CONFIGURE_WORDPRESS:-}" ]]; then
    saved_wp_set=1
    saved_wp=$CONFIGURE_WORDPRESS
  fi
  if ! setup_env_read "$CRON_SETUP_ENV_FILE" >/dev/null; then
    log_error "cron: cannot read MYSQL_MODE from $CRON_SETUP_ENV_FILE"
    return 1
  fi
  if (( saved_wp_set )); then
    CONFIGURE_WORDPRESS=$saved_wp
  fi
  if [[ "${MYSQL_MODE:-}" != local && "${MYSQL_MODE:-}" != external ]]; then
    log_error "cron: invalid MYSQL_MODE from $CRON_SETUP_ENV_FILE"
    return 1
  fi
  return 0
}

# --- Expected file content ---

_cron_expected_wordpress_logrotate() { # OUTFILE
  local out=$1
  {
    printf '%s\n' '/srv/www/*/public_html/wp-content/debug.log'
    printf '%s\n' '/srv/www/*/public_html/wp-content/wflogs/debug.log {'
    printf '\tsize 100M\n'
    printf '\tmissingok\n'
    printf '\trotate 4\n'
    printf '\tcompress\n'
    printf '\tnotifempty\n'
    printf '\tcreate 640 www-data www-data\n'
    printf '%s\n' '}'
  } >"$out"
}

# Write the expected WP-Cron logrotate stanza to OUTFILE.
_cron_expected_wp_cron_logrotate() { # OUTFILE
  local out=$1
  {
    printf '%s\n' '/var/log/lyquix/wp-cron.log {'
    printf '\tsize 100M\n'
    printf '\tmissingok\n'
    printf '\trotate 8\n'
    printf '\tcompress\n'
    printf '\tnotifempty\n'
    printf '\tcreate 640 root root\n'
    printf '%s\n' '}'
  } >"$out"
}

# Write the expected daily/weekly/monthly SQL dump logrotate stanzas to OUTFILE.
_cron_expected_mysql_backup_logrotate() { # OUTFILE
  local out=$1
  {
    printf '%s\n' '# Daily' '/var/backups/lyquix/daily.sql {'
    printf '\tdaily\n\tmissingok\n\trotate 7\n\tcompress\n\tcopy\n'
    printf '%s\n\n' '}'
    printf '%s\n' '# Weekly' '/var/backups/lyquix/weekly.sql {'
    printf '\tweekly\n\tmissingok\n\trotate 4\n\tcompress\n\tcopy\n'
    printf '%s\n\n' '}'
    printf '%s\n' '# Monthly' '/var/backups/lyquix/monthly.sql {'
    printf '\tmonthly\n\tmissingok\n\trotate 12\n\tcompress\n\tcopy\n'
    printf '%s\n' '}'
  } >"$out"
}

# Write the expected daily-backup logrotate stanza to OUTFILE.
_cron_expected_daily_backup_logrotate() { # OUTFILE
  local out=$1
  {
    printf '%s\n' '/srv/www/*/logs/daily-backup.log {'
    printf '\tsize 100M\n\tmissingok\n\trotate 4\n\tcompress\n\tnotifempty\n\tcreate 640 www-data adm\n'
    printf '%s\n' '}'
  } >"$out"
}

# Write the expected certbot-renew logrotate stanza to OUTFILE.
_cron_expected_certbot_logrotate() { # OUTFILE
  local out=$1
  {
    printf '%s\n' '/srv/www/*/logs/certbot-renew.log {'
    printf '\tsize 100M\n\tmissingok\n\trotate 4\n\tcompress\n\tnotifempty\n\tcreate 640 www-data adm\n'
    printf '%s\n' '}'
  } >"$out"
}

# _cron_expected_crontab_block OUTFILE
# Render templates/cron/root-crontab.tpl with the conditional WordPress and local-MySQL jobs.
_cron_expected_crontab_block() { # OUTFILE
  local out=$1 wp_cron_job="" mysql_restart_job=""
  _cron_load_wordpress || return 1
  _cron_resolve_mysql_mode || return 1
  if (( CONFIGURE_WORDPRESS )); then
    wp_cron_job=$'# Every minute - trigger WordPress cron for sites that set DISABLE_WP_CRON\n* * * * * /usr/local/sbin/wp-cron.sh'
  fi
  if [[ "$MYSQL_MODE" == local ]]; then
    mysql_restart_job='0 3 * * 0 service mysql restart'
  fi
  local backup_job=$'# Daily 00:30 - database and web backup\n30 0 * * * /usr/local/sbin/daily-backup.sh'
  local bad_bot_job=$'# Daily 05:00 - update the Apache bad-bot rules\n0 5 * * * /usr/local/sbin/apache-bad-bot-blocker.sh'
  local certbot_job=$'# Twice daily 06:00 and 18:00 - check and renew TLS certificates\n0 6,18 * * * /usr/local/sbin/certbot-renew.sh'
  if [[ ! -f "$TEMPLATE_DIR/$CRON_TEMPLATE" ]]; then
    log_error "cron: missing crontab template $TEMPLATE_DIR/$CRON_TEMPLATE"
    return 1
  fi
  render_template "$TEMPLATE_DIR/$CRON_TEMPLATE" "$out" 0600 \
    WP_CRON_JOB="$wp_cron_job" \
    BACKUP_JOB="$backup_job" \
    BAD_BOT_JOB="$bad_bot_job" \
    CERTBOT_JOB="$certbot_job" \
    MYSQL_RESTART_JOB="$mysql_restart_job" || return 1
}

# --- Check helpers ---

_cron_list_extras() { # PATH EXTRAS
  local path=$1 extras=$2 line
  log_msg "Extra lines in $path:"
  while IFS= read -r line || [[ -n "$line" ]]; do
    log_msg "  $line"
  done < <(_diff_redact_file "$extras")
}

# Compare a live logrotate file against RENDER_FUNC output via template merge; report extras, drift and mode/owner.
_cron_check_logrotate_file() { # PATH RENDER_FUNC
  local path=$1 render_func=$2 tmp candidate extras actual_mode actual_owner
  if ! tmp=$(umask 077; mktemp -d "${TMPDIR:-/tmp}/lyquix-cron-check.XXXXXX"); then
    log_error "cron: cannot create temporary directory"
    return 1
  fi
  local expected="$tmp/expected" candidate="$tmp/candidate" extras="$tmp/extras"
  : >"$candidate"; : >"$extras"
  if ! "$render_func" "$expected"; then
    rm -rf "$tmp"
    log_error "cron: cannot render expected logrotate for $path"
    return 1
  fi
  if [[ ! -e "$path" && ! -L "$path" ]]; then
    log_msg "Cron check: missing $path"
    rm -rf "$tmp"
    return 0
  fi
  if [[ ! -f "$path" || -L "$path" ]]; then
    log_msg "Cron check: missing (not a regular file) $path"
    rm -rf "$tmp"
    return 0
  fi
  if ! merge_template_file "$expected" "$path" "$candidate" "$extras" "${ENGINE_TRUSTED_EXTRAS_REGEX_FILE:-}"; then
    rm -rf "$tmp"
    log_error "cron: template merge failed for $path"
    return 1
  fi
  if [[ -s "$extras" ]]; then
    _cron_list_extras "$path" "$extras"
  fi
  if ! cmp -s "$path" "$candidate"; then
    log_msg "Cron check: outdated $path"
    diff -u --label "$path" --label expected "$path" "$candidate" || true
  fi
  actual_mode=$(stat -c '%a' "$path") || { rm -rf "$tmp"; return 1; }
  if [[ "$actual_mode" != 644 ]]; then
    log_msg "Cron check: mode mismatch $path (expected 644, found $actual_mode)"
  fi
  actual_owner=$(stat -c '%U:%G' "$path") || { rm -rf "$tmp"; return 1; }
  if [[ "$actual_owner" != "${CRON_OWNER}:${CRON_GROUP}" ]]; then
    log_msg "Cron check: owner mismatch $path (expected ${CRON_OWNER}:${CRON_GROUP}, found $actual_owner)"
  fi
  rm -rf "$tmp"
  return 0
}

# Report missing, mode or owner drift for a managed backup/log directory.
_cron_check_dir() { # PATH MODE
  local path=$1 mode=$2 actual_mode actual_owner
  if [[ ! -d "$path" || -L "$path" ]]; then
    log_msg "Cron check: missing $path"
    return 0
  fi
  actual_mode=$(stat -c '%a' "$path") || return 1
  if [[ "$actual_mode" != "${mode#0}" ]]; then
    log_msg "Cron check: mode mismatch $path (expected ${mode#0}, found $actual_mode)"
  fi
  actual_owner=$(stat -c '%U:%G' "$path") || return 1
  if [[ "$actual_owner" != "${CRON_OWNER}:${CRON_GROUP}" ]]; then
    log_msg "Cron check: owner mismatch $path (expected ${CRON_OWNER}:${CRON_GROUP}, found $actual_owner)"
  fi
  return 0
}

# Compare the managed block in root's crontab with the rendered template; report marker count and diff without writing.
_cron_check_crontab() {
  local tmp current block expected begin_count end_count
  if ! tmp=$(umask 077; mktemp -d "${TMPDIR:-/tmp}/lyquix-cron-tab.XXXXXX"); then
    log_error "cron: cannot create temporary directory"
    return 1
  fi
  block="$tmp/block" expected="$tmp/expected" current="$tmp/current"
  if ! _cron_expected_crontab_block "$block"; then
    rm -rf "$tmp"
    return 1
  fi
  { crontab -l 2>/dev/null || true; } >"$current"
  begin_count=$(grep -Fxc -- "$CRON_BEGIN" "$current" 2>/dev/null || true)
  end_count=$(grep -Fxc -- "$CRON_END" "$current" 2>/dev/null || true)
  if [[ "$begin_count" != 1 || "$end_count" != 1 ]]; then
    log_msg "Cron check: root crontab differs from expected managed block"
    rm -rf "$tmp"
    return 0
  fi
  awk -v b="$CRON_BEGIN" -v e="$CRON_END" '
    $0 == b { inb = 1; next }
    $0 == e { inb = 0; next }
    inb { print }' "$current" >"$expected"
  if ! cmp -s "$block" "$expected"; then
    log_msg "Cron check: root crontab differs from expected managed block"
    diff -u --label 'current managed block' --label expected "$expected" "$block" || true
  fi
  rm -rf "$tmp"
  return 0
}

# --- Apply helpers ---

_cron_apply_logrotate_file() { # PATH RENDER_FUNC
  local path=$1 render_func=$2 tmp expected
  if ! tmp=$(umask 077; mktemp -d "${TMPDIR:-/tmp}/lyquix-cron-lr.XXXXXX"); then
    log_error "cron: cannot create temporary directory"
    return 1
  fi
  expected="$tmp/expected"
  if ! "$render_func" "$expected"; then
    rm -rf "$tmp"
    log_error "cron: cannot render expected logrotate for $path"
    return 1
  fi
  if [[ -e "$path" && ( ! -f "$path" || -L "$path" ) ]]; then
    rm -rf "$tmp"
    log_error "cron: refusing to manage non-regular file $path"
    return 1
  fi
  if ! engine_manage_file "$path" "$expected" 0644 "$CRON_OWNER" "$CRON_GROUP" template; then
    rm -rf "$tmp"
    return 1
  fi
  rm -rf "$tmp"
  _cron_enforce_attributes "$path" 0644 || return 1
  return 0
}

# Remove a logrotate drop-in that is no longer needed (WordPress disabled), backing it up through the engine.
_cron_remove_stale_logrotate() { # PATH
  local path=$1
  if [[ -e "$path" || -L "$path" ]]; then
    if declare -F engine_backup_file >/dev/null 2>&1 && [[ -f "$path" && ! -L "$path" ]]; then
      engine_backup_file "$path" || return 1
    fi
    rm -f -- "$path" || { log_error "cron: cannot remove stale $path"; return 1; }
    if declare -F _engine_record_change >/dev/null 2>&1; then _engine_record_change "$path"; fi
    log_msg "Removed stale $path (CONFIGURE_WORDPRESS=0)"
  fi
  return 0
}

# Create/repair the backup (0700) and log (0750) directories, refusing symlinked paths.
_cron_apply_dirs() {
  local dir mode
  for spec in "$CRON_BACKUP_DIR:700" "$CRON_LOG_DIR:750"; do
    dir=${spec%:*}; mode=${spec##*:}
    if [[ -L "$dir" ]]; then
      log_error "cron: refusing to use symlinked directory $dir"
      return 1
    fi
    if ! install -d -m "$mode" -o "$CRON_OWNER" -g "$CRON_GROUP" "$dir"; then
      log_error "cron: cannot create $dir"
      return 1
    fi
    _cron_enforce_dir "$dir" "$mode" || return 1
  done
  return 0
}

# Ensure LOGROTATE_DIR exists as a 0755 root-owned directory and is not a symlink.
_cron_ensure_logrotate_dir() {
  if [[ -L "$LOGROTATE_DIR" ]]; then
    log_error "cron: refusing to use symlinked directory $LOGROTATE_DIR"
    return 1
  fi
  if ! install -d -m 755 -o "$CRON_OWNER" -g "$CRON_GROUP" "$LOGROTATE_DIR"; then
    log_error "cron: cannot create $LOGROTATE_DIR"
    return 1
  fi
  return 0
}

# --- Public API ---

# cron_check
# Read-only drift report for logrotate drop-ins, backup/log directories and the managed root
# crontab block. Never prompts and never writes anything.
cron_check() {
  _cron_load_wordpress || return 1
  _cron_resolve_mysql_mode || return 1
  _cron_check_logrotate_file "$LOGROTATE_DIR/certbot-renew" _cron_expected_certbot_logrotate || return 1
  _cron_check_logrotate_file "$LOGROTATE_DIR/mysql-backup" _cron_expected_mysql_backup_logrotate || return 1
  _cron_check_logrotate_file "$LOGROTATE_DIR/daily-backup" _cron_expected_daily_backup_logrotate || return 1
  if (( CONFIGURE_WORDPRESS )); then
    _cron_check_logrotate_file "$LOGROTATE_DIR/wordpress" _cron_expected_wordpress_logrotate || return 1
    _cron_check_logrotate_file "$LOGROTATE_DIR/lyquix-wp-cron" _cron_expected_wp_cron_logrotate || return 1
  else
    local stale
    for stale in "$LOGROTATE_DIR/wordpress" "$LOGROTATE_DIR/lyquix-wp-cron"; do
      if [[ -e "$stale" || -L "$stale" ]]; then
        log_msg "Cron check: stale $stale (CONFIGURE_WORDPRESS=0)"
      fi
    done
  fi
  _cron_check_dir "$CRON_BACKUP_DIR" 700 || return 1
  _cron_check_dir "$CRON_LOG_DIR" 750 || return 1
  _cron_check_crontab || return 1
  return 0
}

# cron_apply_certbot_logrotate
# Manage only the Certbot renewal logrotate drop-in (used by the fresh installer Stage 6).
cron_apply_certbot_logrotate() {
  if [[ "${ENGINE_DRY_RUN:-1}" == 1 ]]; then
    _cron_check_logrotate_file "$LOGROTATE_DIR/certbot-renew" _cron_expected_certbot_logrotate
    return $?
  fi
  _cron_ensure_logrotate_dir || return 1
  _cron_apply_logrotate_file "$LOGROTATE_DIR/certbot-renew" _cron_expected_certbot_logrotate
}

# cron_apply_logrotate
# Converge the logrotate drop-ins and backup/log directories (fresh installer Stage 11).
cron_apply_logrotate() {
  if [[ "${ENGINE_DRY_RUN:-1}" == 1 ]]; then
    cron_check
    return $?
  fi
  _cron_load_wordpress || return 1
  _cron_resolve_mysql_mode || return 1
  _cron_ensure_logrotate_dir || return 1
  _cron_apply_dirs || return 1
  _cron_apply_logrotate_file "$LOGROTATE_DIR/certbot-renew" _cron_expected_certbot_logrotate || return 1
  _cron_apply_logrotate_file "$LOGROTATE_DIR/mysql-backup" _cron_expected_mysql_backup_logrotate || return 1
  _cron_apply_logrotate_file "$LOGROTATE_DIR/daily-backup" _cron_expected_daily_backup_logrotate || return 1
  if (( CONFIGURE_WORDPRESS )); then
    _cron_apply_logrotate_file "$LOGROTATE_DIR/wordpress" _cron_expected_wordpress_logrotate || return 1
    _cron_apply_logrotate_file "$LOGROTATE_DIR/lyquix-wp-cron" _cron_expected_wp_cron_logrotate || return 1
  else
    _cron_remove_stale_logrotate "$LOGROTATE_DIR/wordpress" || return 1
    _cron_remove_stale_logrotate "$LOGROTATE_DIR/lyquix-wp-cron" || return 1
  fi
  return 0
}

# cron_apply_crontab
# Render and install the managed root crontab block, preserving unrelated entries.
cron_apply_crontab() {
  local tmp block rc=0
  _cron_load_wordpress || return 1
  _cron_resolve_mysql_mode || return 1
  if [[ "${ENGINE_DRY_RUN:-1}" == 1 ]]; then
    _cron_check_crontab
    return $?
  fi
  if ! tmp=$(umask 077; mktemp -d "${TMPDIR:-/tmp}/lyquix-cron-apply.XXXXXX"); then
    log_error "cron: cannot create temporary directory"
    return 1
  fi
  block="$tmp/block"
  if ! _cron_expected_crontab_block "$block"; then
    rm -rf "$tmp"
    return 1
  fi
  if ! crontab_install_block "$block"; then
    log_error "cron: cannot install the root crontab"
    rc=1
  fi
  rm -rf "$tmp"
  return "$rc"
}

# cron_apply
# Converge logrotate files, backup/log directories and the managed root crontab block.
cron_apply() {
  if [[ "${ENGINE_DRY_RUN:-1}" == 1 ]]; then
    cron_check
    return $?
  fi
  _cron_load_wordpress || return 1
  _cron_resolve_mysql_mode || return 1
  cron_apply_logrotate || return 1
  cron_apply_crontab || return 1
  return 0
}
