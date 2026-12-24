#!/usr/bin/env bash
# shellcheck shell=bash
# Version: 6.0.0
# Base system module for the setup/update flow. Sourced, never executed.
#
# Handles the non-package base system: the www-data account setup, the sysctl
# drop-in, the unattended-upgrades noninteractive reconfigure, the /etc/lyquix
# skeleton and the static maintenance assets. In update mode it also
# cross-checks /etc/lyquix/features.env against CONFIGURE_WORDPRESS (from
# setup.env) and repairs drift through write_features_env/load_features_env.
# ImageMagick is intentionally owned by security.sh, not this module.

# Entry-point guard: executable entry points set LYQUIX_ENTRYPOINT=1 before sourcing libraries.
if [[ "${BASH_SOURCE[0]}" == "$0" || "${LYQUIX_ENTRYPOINT:-}" != 1 ]]; then
  echo "ERROR: ${BASH_SOURCE[0]##*/} is a library and must be sourced from a Lyquix entry point" >&2
  exit 1
fi

_system_script_dir=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
if ! declare -F log_msg >/dev/null 2>&1; then
  for _system_dep in "$_system_script_dir/../shared/common.sh" "$_system_script_dir/../../24.04/shared/common.sh"; do
    if [[ -f "$_system_dep" ]]; then
      # shellcheck source=../shared/common.sh
      . "$_system_dep"
      break
    fi
  done
fi
if ! declare -F engine_manage_file >/dev/null 2>&1; then
  for _system_dep in "$_system_script_dir/../shared/engine.sh" "$_system_script_dir/../../24.04/shared/engine.sh"; do
    if [[ -f "$_system_dep" ]]; then
      # shellcheck source=../shared/engine.sh
      . "$_system_dep"
      break
    fi
  done
fi
unset _system_dep

: "${ETC_DIR:=/etc/lyquix}"
SITE_AUTH_DIR="${SITE_AUTH_DIR:-$ETC_DIR/site-auth}"
: "${SYSCTL_FILE:=/etc/sysctl.d/99-lyquix.conf}"
: "${WWW_ROOT:=/var/www}"
: "${TEMPLATE_DIR:=/usr/local/lib/lyquix/templates}"
MAINTENANCE_PAGE="${MAINTENANCE_PAGE:-$ETC_DIR/maintenance.html}"
: "${MAINTENANCE_CONF_DISABLED:=/etc/apache2/conf-available/maintenance.conf.disabled}"
: "${UNATTENDED_UPGRADES_CONF:=/etc/apt/apt.conf.d/20auto-upgrades}"
SYSTEM_FEATURES_ENV_FILE="${SYSTEM_FEATURES_ENV_FILE:-$ETC_DIR/features.env}"
SYSTEM_SETUP_ENV_FILE="${SYSTEM_SETUP_ENV_FILE:-$ETC_DIR/setup.env}"
: "${SYSTEM_OWNER:=root}"
: "${SYSTEM_GROUP:=root}"
: "${WWW_DATA_USER:=www-data}"
: "${WWW_DATA_OWNER:=www-data}"
: "${WWW_DATA_GROUP:=www-data}"
: "${WWW_DATA_SHELL:=/bin/bash}"
: "${ENGINE_DRY_RUN:=1}"

# Expected sysctl drop-in content (kept identical to the installer's managed file).
_system_sysctl_content() {
  printf '%s\n' '# Lyquix: lower swap pressure keeps PHP/MySQL latency predictable on small servers.'
  printf '%s\n' 'vm.swappiness = 10'
}

# Print file mode bits using stat %a.
_system_mode_of() { stat -c '%a' "$1"; }
# Print owner:group for PATH.
_system_owner_of() { stat -c '%U:%G' "$1"; }

# _system_enforce_attributes PATH MODE OWNER
# Fix mode/owner drift when the content itself already matched.
_system_enforce_attributes() {
  local path=$1 mode=$2 owner=$3 actual_mode actual_owner
  actual_mode=$(stat -c '%a' "$path") || return 1
  if [[ "$actual_mode" != "${mode#0}" ]]; then
    chmod "$mode" "$path" || return 1
  fi
  actual_owner=$(stat -c '%U:%G' "$path") || return 1
  if [[ "$actual_owner" != "$owner" ]]; then
    chown "$owner" "$path" || return 1
  fi
  return 0
}

# _system_check_file PATH EXPECTED_FILE MODE
# Read-only comparison of a managed file against EXPECTED_FILE, MODE and
# SYSTEM_OWNER:SYSTEM_GROUP.
_system_check_file() {
  local path=$1 expected_file=$2 mode=$3 actual_mode actual_owner
  [[ -f "$expected_file" ]] || { log_error "system_check: missing template $expected_file"; return 1; }
  if [[ ! -e "$path" && ! -L "$path" ]]; then
    log_msg "System check: missing $path"
    return 0
  fi
  if [[ ! -f "$path" || -L "$path" ]]; then
    log_msg "System check: missing (not a regular file) $path"
    return 0
  fi
  actual_mode=$(_system_mode_of "$path") || return 1
  if [[ "$actual_mode" != "${mode#0}" ]]; then
    log_msg "System check: mode mismatch $path (expected ${mode#0}, found $actual_mode)"
  fi
  actual_owner=$(_system_owner_of "$path") || return 1
  if [[ "$actual_owner" != "${SYSTEM_OWNER}:${SYSTEM_GROUP}" ]]; then
    log_msg "System check: owner mismatch $path (expected ${SYSTEM_OWNER}:${SYSTEM_GROUP}, found $actual_owner)"
  fi
  if ! cmp -s "$path" "$expected_file"; then
    log_msg "System check: outdated $path"
    diff -u --label "$path" --label "$expected_file" "$path" "$expected_file" || true
  fi
  return 0
}

# _system_apply_managed_file PATH EXPECTED_FILE MODE
# Apply a managed file through the engine (atomic replace, backup/rollback when
# the engine is initialized) and enforce mode/owner even when content matches.
_system_apply_managed_file() {
  local path=$1 expected_file=$2 mode=$3
  [[ -f "$expected_file" ]] || { log_error "system_apply: missing template $expected_file"; return 1; }
  if ! engine_manage_file "$path" "$expected_file" "$mode" "$SYSTEM_OWNER" "$SYSTEM_GROUP" exact; then
    log_error "system_apply: cannot install $path"
    return 1
  fi
  _system_enforce_attributes "$path" "$mode" "${SYSTEM_OWNER}:${SYSTEM_GROUP}"
}

# --- Skeleton ---

_system_check_dir() {
  local path=$1 mode=$2 actual_mode actual_owner
  if [[ ! -d "$path" || -L "$path" ]]; then
    log_msg "System check: missing $path"
    return 0
  fi
  actual_mode=$(_system_mode_of "$path") || return 1
  if [[ "$actual_mode" != "${mode#0}" ]]; then
    log_msg "System check: mode mismatch $path (expected ${mode#0}, found $actual_mode)"
  fi
  actual_owner=$(_system_owner_of "$path") || return 1
  if [[ "$actual_owner" != "${SYSTEM_OWNER}:${SYSTEM_GROUP}" ]]; then
    log_msg "System check: owner mismatch $path (expected ${SYSTEM_OWNER}:${SYSTEM_GROUP}, found $actual_owner)"
  fi
  return 0
}

# Check /etc/lyquix (0755) and site-auth (0700) directories exist with expected attributes.
_system_check_skeleton() {
  _system_check_dir "$ETC_DIR" 755 || return 1
  _system_check_dir "$SITE_AUTH_DIR" 700 || return 1
  return 0
}

# Create or repair the /etc/lyquix skeleton directories.
system_apply_skeleton() {
  if ! install -d -m 755 -o "$SYSTEM_OWNER" -g "$SYSTEM_GROUP" "$ETC_DIR"; then
    log_error "system_apply: cannot create $ETC_DIR"
    return 1
  fi
  if ! install -d -m 700 -o "$SYSTEM_OWNER" -g "$SYSTEM_GROUP" "$SITE_AUTH_DIR"; then
    log_error "system_apply: cannot create $SITE_AUTH_DIR"
    return 1
  fi
  return 0
}

# --- www-data ---

_system_www_locked() {
  local status
  status=$({ passwd -S "$WWW_DATA_USER" 2>/dev/null || true; } | awk '{print $2}')
  [[ "$status" == L || "$status" == LK ]]
}

# Print the login shell of www-data.
_system_www_shell() {
  { getent passwd "$WWW_DATA_USER" 2>/dev/null || true; } | awk -F: '{print $7}' | head -n 1
}

# True when /var/www is a real directory owned by www-data with all entries owned www-data.
_system_www_root_ok() {
  local bad
  [[ -d "$WWW_ROOT" && ! -L "$WWW_ROOT" ]] || return 1
  [[ "$(_system_owner_of "$WWW_ROOT")" == "${WWW_DATA_OWNER}:${WWW_DATA_GROUP}" ]] || return 1
  bad=$(find "$WWW_ROOT" \( ! -user "$WWW_DATA_OWNER" -o ! -group "$WWW_DATA_GROUP" \) -print -quit 2>/dev/null || true)
  [[ -z "$bad" ]]
}

# Report if www-data password is not locked, shell differs, or /var/www is missing/ownership drift.
_system_check_www_data() {
  local shell
  if ! _system_www_locked; then
    log_msg "System check: www-data password is not locked"
  fi
  shell=$(_system_www_shell)
  if [[ "$shell" != "$WWW_DATA_SHELL" ]]; then
    log_msg "System check: www-data shell is $shell (expected $WWW_DATA_SHELL)"
  fi
  if [[ ! -d "$WWW_ROOT" || -L "$WWW_ROOT" ]]; then
    log_msg "System check: missing $WWW_ROOT"
  elif ! _system_www_root_ok; then
    log_msg "System check: $WWW_ROOT ownership differs from ${WWW_DATA_OWNER}:${WWW_DATA_GROUP}"
  fi
  return 0
}

# Lock www-data password, create/chown /var/www and set www-data shell.
system_apply_www_data() {
  local shell
  if ! _system_www_locked; then
    if ! passwd -l "$WWW_DATA_USER"; then
      log_error "system_apply: cannot lock the $WWW_DATA_USER password"
      return 1
    fi
  fi
  if ! _system_www_root_ok; then
    if ! mkdir -p "$WWW_ROOT"; then
      log_error "system_apply: cannot create $WWW_ROOT"
      return 1
    fi
    if ! chown -R "$WWW_DATA_OWNER:$WWW_DATA_GROUP" "$WWW_ROOT"; then
      log_error "system_apply: cannot set ownership of $WWW_ROOT"
      return 1
    fi
  fi
  shell=$(_system_www_shell)
  if [[ "$shell" != "$WWW_DATA_SHELL" ]]; then
    if ! chsh -s "$WWW_DATA_SHELL" "$WWW_DATA_USER"; then
      log_error "system_apply: cannot set the $WWW_DATA_USER shell"
      return 1
    fi
  fi
  return 0
}

# --- sysctl ---

_system_check_sysctl() {
  local actual_mode actual_owner
  if [[ ! -e "$SYSCTL_FILE" && ! -L "$SYSCTL_FILE" ]]; then
    log_msg "System check: missing $SYSCTL_FILE"
    return 0
  fi
  if [[ ! -f "$SYSCTL_FILE" || -L "$SYSCTL_FILE" ]]; then
    log_msg "System check: missing (not a regular file) $SYSCTL_FILE"
    return 0
  fi
  actual_mode=$(_system_mode_of "$SYSCTL_FILE") || return 1
  if [[ "$actual_mode" != 644 ]]; then
    log_msg "System check: mode mismatch $SYSCTL_FILE (expected 644, found $actual_mode)"
  fi
  actual_owner=$(_system_owner_of "$SYSCTL_FILE") || return 1
  if [[ "$actual_owner" != "${SYSTEM_OWNER}:${SYSTEM_GROUP}" ]]; then
    log_msg "System check: owner mismatch $SYSCTL_FILE (expected ${SYSTEM_OWNER}:${SYSTEM_GROUP}, found $actual_owner)"
  fi
  if ! cmp -s <(_system_sysctl_content) "$SYSCTL_FILE"; then
    log_msg "System check: outdated $SYSCTL_FILE"
    diff -u --label "$SYSCTL_FILE" --label expected <(_system_sysctl_content) "$SYSCTL_FILE" || true
  fi
  return 0
}

# Write expected sysctl drop-in via the engine, enforce attributes and apply with sysctl -p.
system_apply_sysctl() {
  local tmp
  tmp=$(umask 077; mktemp "${TMPDIR:-/tmp}/lyquix-sysctl.XXXXXX") || {
    log_error "system_apply: cannot create temp file for sysctl check"
    return 1
  }
  if ! _system_sysctl_content >"$tmp"; then
    rm -f "$tmp"
    return 1
  fi
  if ! engine_manage_file "$SYSCTL_FILE" "$tmp" 0644 "$SYSTEM_OWNER" "$SYSTEM_GROUP" exact; then
    rm -f "$tmp"
    log_error "system_apply: cannot install $SYSCTL_FILE"
    return 1
  fi
  rm -f "$tmp"
  _system_enforce_attributes "$SYSCTL_FILE" 0644 "${SYSTEM_OWNER}:${SYSTEM_GROUP}" || return 1
  if ! sysctl -p "$SYSCTL_FILE"; then
    log_error "system_apply: sysctl -p $SYSCTL_FILE failed"
    return 1
  fi
  return 0
}

# --- maintenance assets ---

_system_check_maintenance() {
  _system_check_file "$MAINTENANCE_PAGE" "$TEMPLATE_DIR/etc/maintenance.html" 0644 || return 1
  _system_check_file "$MAINTENANCE_CONF_DISABLED" "$TEMPLATE_DIR/apache2/maintenance.conf.tpl" 0644 || return 1
  return 0
}

# Install the maintenance page and disabled maintenance Apache conf via managed exact files.
system_apply_maintenance() {
  _system_apply_managed_file "$MAINTENANCE_PAGE" "$TEMPLATE_DIR/etc/maintenance.html" 0644 || return 1
  _system_apply_managed_file "$MAINTENANCE_CONF_DISABLED" "$TEMPLATE_DIR/apache2/maintenance.conf.tpl" 0644 || return 1
  return 0
}

# --- unattended-upgrades ---

_system_unattended_configured() {
  [[ -f "$UNATTENDED_UPGRADES_CONF" && ! -L "$UNATTENDED_UPGRADES_CONF" ]] || return 1
  grep -qE '^[[:space:]]*APT::Periodic::Update-Package-Lists[[:space:]]+"1";' "$UNATTENDED_UPGRADES_CONF" || return 1
  grep -qE '^[[:space:]]*APT::Periodic::Unattended-Upgrade[[:space:]]+"1";' "$UNATTENDED_UPGRADES_CONF" || return 1
  return 0
}

# Report if unattended-upgrades periodic configuration is not present/enabled.
_system_check_unattended() {
  if ! _system_unattended_configured; then
    log_msg "System check: unattended-upgrades is not configured"
  fi
  return 0
}

# Run noninteractive dpkg-reconfigure unattended-upgrades (no-op in dry run).
system_apply_unattended_upgrades() {
  if [[ "${ENGINE_DRY_RUN:-1}" == 1 ]]; then
    log_msg "Dry run: would run dpkg-reconfigure -f noninteractive unattended-upgrades"
    return 0
  fi
  log_msg "Configuring unattended-upgrades..."
  if ! dpkg-reconfigure -f noninteractive unattended-upgrades; then
    log_error "system_apply: dpkg-reconfigure unattended-upgrades failed"
    return 1
  fi
  return 0
}

# --- features.env cross-check / repair ---

_system_ensure_setupenv() {
  if declare -F setup_env_read >/dev/null 2>&1; then
    return 0
  fi
  local dep
  for dep in "$_system_script_dir/../shared/setupenv.sh" "$_system_script_dir/../../24.04/shared/setupenv.sh"; do
    if [[ -f "$dep" ]]; then
      # shellcheck source=../shared/setupenv.sh
      . "$dep"
      return 0
    fi
  done
  return 1
}

# Print expected CONFIGURE_WORDPRESS from env or setup.env; fail if unavailable or invalid.
_system_expected_wordpress() {
  if [[ "${CONFIGURE_WORDPRESS:-}" == 0 || "${CONFIGURE_WORDPRESS:-}" == 1 ]]; then
    printf '%s' "$CONFIGURE_WORDPRESS"
    return 0
  fi
  local file=$SYSTEM_SETUP_ENV_FILE wp
  [[ -f "$file" && ! -L "$file" ]] || return 1
  _system_ensure_setupenv || return 1
  wp=$( ( setup_env_read "$file" >/dev/null 2>&1 && printf '%s' "${CONFIGURE_WORDPRESS:-}" ) ) || return 1
  [[ "$wp" == 0 || "$wp" == 1 ]] || return 1
  printf '%s' "$wp"
}

# Parse features.env in a subshell and print CONFIGURE_WORDPRESS; return 1 when invalid.
_system_load_features() { # FILE
  local file=$1
  ( load_features_env "$file" >/dev/null 2>&1 && printf '%s' "${CONFIGURE_WORDPRESS:-}" )
}

# Compare features.env against the expected WordPress choice and report missing/invalid/mismatch.
_system_check_features() {
  local expected actual file=$SYSTEM_FEATURES_ENV_FILE
  expected=$(_system_expected_wordpress) || return 0
  if [[ ! -e "$file" && ! -L "$file" ]]; then
    log_msg "System check: missing $file"
    return 0
  fi
  if [[ ! -f "$file" || -L "$file" ]]; then
    log_msg "System check: $file invalid or unsafe"
    return 0
  fi
  if ! actual=$(_system_load_features "$file"); then
    log_msg "System check: $file invalid or unsafe"
    return 0
  fi
  if [[ "$actual" != "$expected" ]]; then
    log_msg "System check: $file mismatch (expected CONFIGURE_WORDPRESS=$expected, found $actual)"
  fi
  return 0
}

# Repair features.env from the expected choice with write_features_env, backing up the old file.
system_apply_features_env() {
  local expected actual file=$SYSTEM_FEATURES_ENV_FILE needs=0
  expected=$(_system_expected_wordpress) || return 0
  if [[ ! -e "$file" && ! -L "$file" ]]; then
    needs=1
  elif [[ ! -f "$file" || -L "$file" ]]; then
    needs=1
  elif ! actual=$(_system_load_features "$file"); then
    needs=1
  elif [[ "$actual" != "$expected" ]]; then
    needs=1
  fi
  if [[ "$needs" == 1 ]]; then
    if declare -F engine_backup_file >/dev/null 2>&1 && [[ -n "${ENGINE_BACKUP_DIR:-}" && -f "$file" && ! -L "$file" ]]; then
      engine_backup_file "$file" || return 1
    fi
    if ! write_features_env "$file" "$expected"; then
      log_error "system_apply: cannot repair $file"
      return 1
    fi
    log_msg "Repaired $file (CONFIGURE_WORDPRESS=$expected)"
  fi
  return 0
}

# --- Public check/apply entry points ---

# system_check [--fresh]
# Report drift in the base system without changing anything. --fresh skips the
# update-only unattended-upgrades and features.env checks.
system_check() {
  local mode=update
  case "${1:-}" in
  "" | update | --update) ;;
  fresh | --fresh) mode=fresh ;;
  *)
    log_error "system_check: unknown mode '$1'"
    return 1
    ;;
  esac
  _system_check_skeleton || return 1
  _system_check_www_data || return 1
  _system_check_sysctl || return 1
  _system_check_maintenance || return 1
  if [[ "$mode" == update ]]; then
    _system_check_unattended || return 1
    _system_check_features || return 1
  fi
  return 0
}

# system_apply [--fresh]
# Apply the base system. --fresh skips the update-only unattended-upgrades and
# features.env steps (the fresh installer uses system_apply_unattended_upgrades
# after installing the package and writes features.env in its WordPress stage).
system_apply() {
  local mode=update
  case "${1:-}" in
  "" | update | --update) ;;
  fresh | --fresh) mode=fresh ;;
  *)
    log_error "system_apply: unknown mode '$1'"
    return 1
    ;;
  esac
  if [[ "${ENGINE_DRY_RUN:-1}" == 1 ]]; then
    if [[ "$mode" == fresh ]]; then
      system_check --fresh
    else
      system_check
    fi
    return $?
  fi
  system_apply_skeleton || return 1
  system_apply_www_data || return 1
  system_apply_sysctl || return 1
  system_apply_maintenance || return 1
  if [[ "$mode" == update ]]; then
    if ! _system_unattended_configured; then
      system_apply_unattended_upgrades || return 1
    fi
    system_apply_features_env || return 1
  fi
  return 0
}

# Convenience wrapper for system_apply --fresh.
system_apply_fresh() {
  system_apply --fresh "$@"
}
