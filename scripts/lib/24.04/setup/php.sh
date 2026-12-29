#!/usr/bin/env bash
# shellcheck shell=bash
# Version: 6.0.0
# PHP setup module for the setup/update flow. Sourced, never executed.
#
# Applies the managed PHP directives through set_php_ini to a staging copy of
# each file (99-lyquix.ini, FPM pool, OPcache conf.d) so unrelated lines are
# preserved byte-for-byte, then installs the result through the shared engine.
# check/apply converge only managed directives; apply validates with
# php-fpm -t and apachectl configtest and restores the previous files on failure.

# Entry-point guard: executable entry points set LYQUIX_ENTRYPOINT=1 before sourcing libraries.
if [[ "${BASH_SOURCE[0]}" == "$0" || "${LYQUIX_ENTRYPOINT:-}" != 1 ]]; then
  echo "ERROR: ${BASH_SOURCE[0]##*/} is a library and must be sourced from a Lyquix entry point" >&2
  exit 1
fi

_php_script_dir=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
if ! declare -F log_msg >/dev/null 2>&1; then
  for _php_dep in "$_php_script_dir/../shared/common.sh" "$_php_script_dir/../../24.04/shared/common.sh"; do
    if [[ -f "$_php_dep" ]]; then
      # shellcheck source=../shared/common.sh
      . "$_php_dep"
      break
    fi
  done
fi
if ! declare -F engine_manage_file >/dev/null 2>&1; then
  for _php_dep in "$_php_script_dir/../shared/engine.sh" "$_php_script_dir/../../24.04/shared/engine.sh"; do
    if [[ -f "$_php_dep" ]]; then
      # shellcheck source=../shared/engine.sh
      . "$_php_dep"
      break
    fi
  done
fi
if [[ -z "${PHP_VERSION:-}" ]]; then
  for _php_dep in "$_php_script_dir/../shared/release.sh" "$_php_script_dir/../../24.04/shared/release.sh"; do
    if [[ -f "$_php_dep" ]]; then
      # shellcheck source=../shared/release.sh
      . "$_php_dep"
      break
    fi
  done
  if [[ -z "${PHP_VERSION:-}" ]]; then
    for _php_dir in "$_php_script_dir"/../[0-9][0-9].[0-9][0-9] "$_php_script_dir"/../../[0-9][0-9].[0-9][0-9]; do
      if [[ -f "$_php_dir/shared/release.sh" ]]; then
        # shellcheck source=/dev/null
        . "$_php_dir/shared/release.sh"
      fi
    done
  fi
fi
unset _php_script_dir _php_dep _php_dir

: "${PHP_VERSION:=8.3}"
: "${TEMPLATE_DIR:=/usr/local/lib/lyquix/templates}"
: "${PHP_INI_FILE:=/etc/php/${PHP_VERSION}/fpm/conf.d/99-lyquix.ini}"
: "${PHP_OPCACHE_INI:=/etc/php/${PHP_VERSION}/fpm/conf.d/99-lyquix-opcache.ini}"
: "${PHP_POOL_FILE:=/etc/php/${PHP_VERSION}/fpm/pool.d/www.conf}"
: "${PHP_POOL_BACKUP:=${PHP_POOL_FILE}.orig}"
: "${PHP_FPM_SERVICE:=php${PHP_VERSION}-fpm}"
: "${PHP_FPM_CONF_NAME:=php${PHP_VERSION}-fpm}"
: "${APACHE_CONF_ENABLED:=/etc/apache2/conf-enabled}"
: "${PHP_OWNER:=root}"
: "${PHP_GROUP:=root}"
: "${PHP_FPM_BIN:=}"
: "${ENGINE_DRY_RUN:=1}"
: "${FPM_START_PCT:=20}"
: "${FPM_MIN_SPARE_PCT:=10}"
: "${FPM_MAX_SPARE_PCT:=30}"
: "${FPM_MAX_REQUESTS:=1000}"

# Integer division rounded up for PHP-FPM spare-server calculations.
_php_ceil_div() { # A B
  local a=$1 b=$2
  echo $(( (a + b - 1) / b ))
}

# True when the php-fpm Apache conf is enabled.
_php_conf_enabled() {
  [[ -e "$APACHE_CONF_ENABLED/$PHP_FPM_CONF_NAME.conf" ]]
}

# True when PATH is a regular non-symlink file with MODE and PHP_OWNER:PHP_GROUP.
_php_attributes_match() { # PATH MODE
  local path=$1 mode=$2
  [[ -f "$path" && ! -L "$path" ]] || return 1
  [[ "$(stat -c '%a' "$path")" == "${mode#0}" ]] || return 1
  [[ "$(stat -c '%U:%G' "$path")" == "${PHP_OWNER}:${PHP_GROUP}" ]] || return 1
  return 0
}

# Repair mode/owner drift on a managed PHP config file.
_php_enforce_attributes() { # PATH MODE
  local path=$1 mode=$2 actual_mode actual_owner
  [[ -e "$path" && ! -L "$path" ]] || { log_error "php: missing $path"; return 1; }
  actual_mode=$(stat -c '%a' "$path") || return 1
  if [[ "$actual_mode" != "${mode#0}" ]]; then chmod "$mode" "$path" || return 1; fi
  actual_owner=$(stat -c '%U:%G' "$path") || return 1
  if [[ "$actual_owner" != "${PHP_OWNER}:${PHP_GROUP}" ]]; then
    chown "${PHP_OWNER}:${PHP_GROUP}" "$path" || return 1
  fi
  return 0
}

# Report mode/owner drift for a managed PHP config file.
_php_check_attributes() { # PATH MODE
  local path=$1 mode=$2 actual_mode actual_owner
  actual_mode=$(stat -c '%a' "$path") || return 1
  if [[ "$actual_mode" != "${mode#0}" ]]; then
    log_msg "Php check: mode mismatch $path (expected ${mode#0}, found $actual_mode)"
  fi
  actual_owner=$(stat -c '%U:%G' "$path") || return 1
  if [[ "$actual_owner" != "${PHP_OWNER}:${PHP_GROUP}" ]]; then
    log_msg "Php check: owner mismatch $path (expected ${PHP_OWNER}:${PHP_GROUP}, found $actual_owner)"
  fi
  return 0
}

# Require PM_MAX_CHILDREN to be a positive integer.
_php_require_children() {
  local pm=${PM_MAX_CHILDREN:-}
  [[ "$pm" =~ ^[0-9]+$ && "$pm" -ge 1 ]] || {
    log_error "php: PM_MAX_CHILDREN is required"
    return 1
  }
  return 0
}

# _php_render_target KIND LIVE OUTFILE
# Build the managed candidate through set_php_ini on a private copy of LIVE.
# Unrelated lines are never rewritten or removed.
_php_render_target() {
  local kind=$1 live=$2 out=$3
  local pm start min max
  if [[ -e "$live" || -L "$live" ]]; then
    if [[ ! -f "$live" || -L "$live" ]]; then
      log_error "php: refusing to manage non-regular file $live"
      return 1
    fi
    cp -- "$live" "$out" || return 1
  else
    ( umask 077; : >"$out" ) || return 1
  fi
  chmod 600 "$out"
  case "$kind" in
  ini)
    set_php_ini "$out" output_buffering Off
    set_php_ini "$out" max_execution_time 60
    set_php_ini "$out" error_reporting 'E_ALL & ~E_NOTICE & ~E_DEPRECATED'
    set_php_ini "$out" post_max_size 50M
    set_php_ini "$out" upload_max_filesize 50M
    set_php_ini "$out" max_input_vars 10000
    set_php_ini "$out" memory_limit 256M
    set_php_ini "$out" expose_php Off
    set_php_ini "$out" short_open_tag Off
    set_php_ini "$out" cgi.fix_pathinfo 0
    set_php_ini "$out" session.use_strict_mode 1
    set_php_ini "$out" session.use_only_cookies 1
    set_php_ini "$out" session.cookie_httponly 1
    set_php_ini "$out" session.cookie_secure 1
    set_php_ini "$out" session.cookie_samesite Lax
    ;;
  opcache)
    set_php_ini "$out" opcache.enable 1
    set_php_ini "$out" opcache.validate_timestamps 1
    set_php_ini "$out" opcache.revalidate_freq 2
    ;;
  pool)
    _php_require_children || return 1
    pm=$PM_MAX_CHILDREN
    start=$(_php_ceil_div $(( pm * FPM_START_PCT )) 100)
    min=$(_php_ceil_div $(( pm * FPM_MIN_SPARE_PCT )) 100)
    max=$(_php_ceil_div $(( pm * FPM_MAX_SPARE_PCT )) 100)
    set_php_ini "$out" pm.max_children "$pm"
    set_php_ini "$out" pm.start_servers "$start"
    set_php_ini "$out" pm.min_spare_servers "$min"
    set_php_ini "$out" pm.max_spare_servers "$max"
    set_php_ini "$out" pm.max_requests "$FPM_MAX_REQUESTS"
    set_php_ini "$out" security.limit_extensions .php
    ;;
  *)
    log_error "php: unknown target kind $kind"
    return 1
    ;;
  esac
  return 0
}

# Validate PHP-FPM configuration with `php-fpm -t` (skipped when the binary is unavailable).
_php_validate_fpm() {
  local bin=${PHP_FPM_BIN:-}
  if [[ -z "$bin" ]] && command -v php-fpm >/dev/null 2>&1; then
    bin=php-fpm
  fi
  if [[ -z "$bin" ]]; then
    log_msg "Php: php-fpm validation skipped (binary not found)"
    return 0
  fi
  engine_validate_command "php-fpm -t" "$bin" -t
}

# Validate Apache configuration with `apachectl configtest` when available.
_php_validate_apache() {
  if command -v apachectl >/dev/null 2>&1; then
    engine_validate_command "apachectl configtest" apachectl configtest
    return $?
  fi
  return 0
}

# Copy a managed file into SNAPDIR and record its presence; skip absent paths.
_php_snapshot_file() {
  local path=$1 snapdir=$2 name
  name=${path//\//_}
  if [[ -e "$path" || -L "$path" ]]; then
    cp -a -- "$path" "$snapdir/$name" || return 1
    : >"$snapdir/$name.present"
  fi
  return 0
}

# Restore snapshotted files from SNAPDIR, or remove files that did not exist before.
_php_restore_snapshots() {
  local snapdir=$1 path name
  shift
  for path in "$@"; do
    name=${path//\//_}
    if [[ -f "$snapdir/$name.present" ]]; then
      cp -a --remove-destination -- "$snapdir/$name" "$path" || return 1
    else
      rm -f -- "$path" || return 1
    fi
  done
  return 0
}

# Create the one-time www.conf.orig backup before the first modification.
_php_backup_pool() {
  if [[ -f "$PHP_POOL_FILE" && ! -L "$PHP_POOL_FILE" && ! -e "$PHP_POOL_BACKUP" && ! -L "$PHP_POOL_BACKUP" ]]; then
    log_msg "Backing up PHP-FPM Pool configuration file to $PHP_POOL_BACKUP"
    cp -a -- "$PHP_POOL_FILE" "$PHP_POOL_BACKUP" || {
      log_error "php: cannot back up $PHP_POOL_FILE to $PHP_POOL_BACKUP"
      return 1
    }
  fi
  return 0
}

# Render expected content for KIND from the current live PATH and report outdated content and attribute drift.
_php_check_target() { # KIND PATH
  local kind=$1 path=$2 candidate
  if [[ ! -e "$path" && ! -L "$path" ]]; then
    log_msg "Php check: missing $path"
    return 0
  fi
  if [[ ! -f "$path" || -L "$path" ]]; then
    log_msg "Php check: missing (not a regular file) $path"
    return 0
  fi
  _php_check_attributes "$path" 0644 || return 1
  candidate=$(umask 077; mktemp "${TMPDIR:-/tmp}/lyquix-php-check.XXXXXX") || return 1
  if ! _php_render_target "$kind" "$path" "$candidate"; then
    rm -f "$candidate"
    return 1
  fi
  if ! cmp -s "$path" "$candidate"; then
    log_msg "Php check: outdated $path"
    diff -u --label "$path" --label expected "$path" "$candidate" || true
  fi
  rm -f "$candidate"
  return 0
}

# Public read-only check: require PM_MAX_CHILDREN, check ini/pool/opcache and report disabled service or Apache conf.
php_check() {
  _php_require_children || return 1
  _php_check_target ini "$PHP_INI_FILE" || return 1
  _php_check_target pool "$PHP_POOL_FILE" || return 1
  _php_check_target opcache "$PHP_OPCACHE_INI" || return 1
  if ! _php_conf_enabled; then
    log_msg "Php check: Apache conf $PHP_FPM_CONF_NAME is not enabled"
  fi
  if command -v systemctl >/dev/null 2>&1; then
    if ! systemctl is-enabled --quiet "$PHP_FPM_SERVICE" >/dev/null 2>&1; then
      log_msg "Php check: service $PHP_FPM_SERVICE is not enabled"
    fi
  fi
  return 0
}

# _php_apply_core MODE(fresh|update)
_php_apply_core() {
  local mode=$1 tmp snapdir
  local ini_changed=0 pool_changed=0 opcache_changed=0 files_changed=0 changed=0
  local conf_was_enabled=0 conf_enabled_by_us=0
  local before
  if ! _php_require_children; then
    return 1
  fi
  if ! tmp=$(umask 077; mktemp -d "${TMPDIR:-/tmp}/lyquix-php-apply.XXXXXX"); then
    log_error "php: cannot create temporary directory"
    return 1
  fi
  snapdir="$tmp/snapshot"
  mkdir -p "$snapdir" || { rm -rf "$tmp"; return 1; }
  _php_snapshot_file "$PHP_INI_FILE" "$snapdir" || { rm -rf "$tmp"; return 1; }
  _php_snapshot_file "$PHP_POOL_FILE" "$snapdir" || { rm -rf "$tmp"; return 1; }
  _php_snapshot_file "$PHP_OPCACHE_INI" "$snapdir" || { rm -rf "$tmp"; return 1; }
  _php_conf_enabled && conf_was_enabled=1

  # Render candidates from the current files so operator/package lines survive.
  _php_backup_pool || { rm -rf "$tmp"; return 1; }
  if ! _php_render_target ini "$PHP_INI_FILE" "$tmp/99-lyquix.ini" \
    || ! _php_render_target pool "$PHP_POOL_FILE" "$tmp/www.conf" \
    || ! _php_render_target opcache "$PHP_OPCACHE_INI" "$tmp/99-lyquix-opcache.ini"; then
    rm -rf "$tmp"
    return 1
  fi
  install -d -m 755 -o "$PHP_OWNER" -g "$PHP_GROUP" "$(dirname "$PHP_INI_FILE")" || { rm -rf "$tmp"; return 1; }
  install -d -m 755 -o "$PHP_OWNER" -g "$PHP_GROUP" "$(dirname "$PHP_OPCACHE_INI")" || { rm -rf "$tmp"; return 1; }

  before=$ENGINE_CHANGES
  engine_manage_file "$PHP_INI_FILE" "$tmp/99-lyquix.ini" 0644 "$PHP_OWNER" "$PHP_GROUP" exact \
    || { rm -rf "$tmp"; return 1; }
  if (( ENGINE_CHANGES > before )); then ini_changed=1; files_changed=1; before=$ENGINE_CHANGES; fi
  if ! _php_attributes_match "$PHP_INI_FILE" 0644; then
    _php_enforce_attributes "$PHP_INI_FILE" 0644 || { rm -rf "$tmp"; return 1; }
    ini_changed=1; files_changed=1
  fi
  engine_manage_file "$PHP_POOL_FILE" "$tmp/www.conf" 0644 "$PHP_OWNER" "$PHP_GROUP" exact \
    || { rm -rf "$tmp"; return 1; }
  if (( ENGINE_CHANGES > before )); then pool_changed=1; files_changed=1; before=$ENGINE_CHANGES; fi
  if ! _php_attributes_match "$PHP_POOL_FILE" 0644; then
    _php_enforce_attributes "$PHP_POOL_FILE" 0644 || { rm -rf "$tmp"; return 1; }
    pool_changed=1; files_changed=1
  fi
  engine_manage_file "$PHP_OPCACHE_INI" "$tmp/99-lyquix-opcache.ini" 0644 "$PHP_OWNER" "$PHP_GROUP" exact \
    || { rm -rf "$tmp"; return 1; }
  if (( ENGINE_CHANGES > before )); then opcache_changed=1; files_changed=1; fi
  if ! _php_attributes_match "$PHP_OPCACHE_INI" 0644; then
    _php_enforce_attributes "$PHP_OPCACHE_INI" 0644 || { rm -rf "$tmp"; return 1; }
    opcache_changed=1; files_changed=1
  fi

  if [[ "$mode" == fresh ]]; then
    systemctl enable "$PHP_FPM_SERVICE" || { rm -rf "$tmp"; return 1; }
    a2enconf "$PHP_FPM_CONF_NAME" || { rm -rf "$tmp"; return 1; }
    conf_enabled_by_us=1
    changed=1
  else
    if [[ "$conf_was_enabled" == 0 ]]; then
      a2enconf "$PHP_FPM_CONF_NAME" || { rm -rf "$tmp"; return 1; }
      conf_enabled_by_us=1
      changed=1
    fi
    if ! systemctl is-enabled --quiet "$PHP_FPM_SERVICE" >/dev/null 2>&1; then
      systemctl enable "$PHP_FPM_SERVICE" || { rm -rf "$tmp"; return 1; }
      changed=1
    fi
    if (( files_changed )); then changed=1; fi
  fi

  if (( changed )); then
    if ! _php_validate_fpm; then
      _php_restore_snapshots "$snapdir" "$PHP_INI_FILE" "$PHP_POOL_FILE" "$PHP_OPCACHE_INI" || true
      if [[ "$conf_enabled_by_us" == 1 && "$conf_was_enabled" == 0 ]]; then
        a2disconf "$PHP_FPM_CONF_NAME" || true
      fi
      log_error "PHP configuration is invalid; the previous configuration was restored"
      rm -rf "$tmp"
      return 1
    fi
    if ! _php_validate_apache; then
      _php_restore_snapshots "$snapdir" "$PHP_INI_FILE" "$PHP_POOL_FILE" "$PHP_OPCACHE_INI" || true
      if [[ "$conf_enabled_by_us" == 1 && "$conf_was_enabled" == 0 ]]; then
        a2disconf "$PHP_FPM_CONF_NAME" || true
      fi
      log_error "Apache configuration is invalid; the previous PHP configuration was restored"
      rm -rf "$tmp"
      return 1
    fi
    if [[ "$mode" == fresh ]]; then
      echo "Restarting PHP-FPM and Apache..."
      service "$PHP_FPM_SERVICE" restart || { rm -rf "$tmp"; return 1; }
      service apache2 restart || { rm -rf "$tmp"; return 1; }
    else
      systemctl restart "$PHP_FPM_SERVICE" || { rm -rf "$tmp"; return 1; }
      systemctl reload apache2 || { rm -rf "$tmp"; return 1; }
    fi
  fi
  rm -rf "$tmp"
  return 0
}

# Update-mode entry point: dry-run calls php_check; otherwise converge with _php_apply_core update.
php_apply() {
  if [[ "${ENGINE_DRY_RUN:-1}" == 1 ]]; then
    php_check
    return $?
  fi
  _php_apply_core update
}

# Fresh-install entry point: dry-run calls php_check; otherwise converge with _php_apply_core fresh.
php_apply_fresh() {
  if [[ "${ENGINE_DRY_RUN:-1}" == 1 ]]; then
    php_check
    return $?
  fi
  _php_apply_core fresh
}
