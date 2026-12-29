#!/usr/bin/env bash
# shellcheck shell=bash
# Version: 6.0.0
# converge.sh - orchestration for the site-update check/apply flow. Sourced by the site-update
# archive entrypoint from the verified tag archive after common.sh/setupenv.sh are loaded.
#
# Flow entry points:
#   update_check_all       read-only check pass (no prompts, no writes, no dirs)
#   update_apply_all       lock, apt prompt, backup/session, module apply, bundle
#   update_acquire_lock    atomic per-server lock with PID and cleanup trap
#   update_prompt_apt      one apt update/upgrade confirmation per invocation
#   update_missing_packages report/install missing required packages
#   update_service_validate_reload validate and reload/restart a changed service
#
# Test/automation path overrides (production defaults in parentheses):
#   UPDATE_LOCK_DIR (/var/lib/lyquix/site-update)
#   UPDATE_SYNC_LOCK_DIR (/var/lib/lyquix/site-sync)
#   UPDATE_BACKUP_ROOT (/var/backups/lyquix/update)
#   SETUP_PARENT_DIR (/root; honored by setup_dir_create in common.sh)
#
# Chain re-exec handoff:
#   UPDATE_DEFER_BUNDLE_COPY=1 (set by the bootstrap for non-final chain steps)
#   defers the optional live bundle copy/confirmation until the final version step.

# Entry-point guard: executable entry points set LYQUIX_ENTRYPOINT=1 before sourcing libraries.
if [[ "${BASH_SOURCE[0]}" == "$0" || "${LYQUIX_ENTRYPOINT:-}" != 1 ]]; then
  echo "ERROR: ${BASH_SOURCE[0]##*/} is a library and must be sourced from a Lyquix entry point" >&2
  exit 1
fi

_update_converge_script_dir=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
if ! declare -F log_msg >/dev/null 2>&1; then
  for _update_converge_dep in "$_update_converge_script_dir/../shared/common.sh" "$_update_converge_script_dir/../../24.04/shared/common.sh"; do
    if [[ -f "$_update_converge_dep" ]]; then
      # shellcheck source=../shared/common.sh
      . "$_update_converge_dep"
      break
    fi
  done
fi
if ! declare -F setup_env_read >/dev/null 2>&1; then
  for _update_converge_dep in "$_update_converge_script_dir/../shared/setupenv.sh" "$_update_converge_script_dir/../../24.04/shared/setupenv.sh"; do
    if [[ -f "$_update_converge_dep" ]]; then
      # shellcheck source=../shared/setupenv.sh
      . "$_update_converge_dep"
      break
    fi
  done
fi
if ! declare -F resolve_asset >/dev/null 2>&1; then
  for _update_converge_dep in "$_update_converge_script_dir/../shared/versioning.sh" "$_update_converge_script_dir/../../24.04/shared/versioning.sh"; do
    if [[ -f "$_update_converge_dep" ]]; then
      # shellcheck source=../shared/versioning.sh
      . "$_update_converge_dep"
      break
    fi
  done
fi
unset _update_converge_dep

: "${LIB_DIR:=/usr/local/lib/lyquix}"
: "${SBIN_DIR:=/usr/local/sbin}"
: "${TEMPLATE_DIR:=$LIB_DIR/templates}"
: "${UPDATE_LOCK_DIR:=/var/lib/lyquix/site-update}"
: "${UPDATE_SYNC_LOCK_DIR:=/var/lib/lyquix/site-sync}"
: "${UPDATE_BACKUP_ROOT:=/var/backups/lyquix/update}"
: "${ENGINE_DRY_RUN:=1}"

UPDATE_LOCK_PATH=${UPDATE_LOCK_PATH:-}
UPDATE_LOCK_TRAP_INSTALLED=${UPDATE_LOCK_TRAP_INSTALLED:-0}
UPDATE_SETUP_DIR=${UPDATE_SETUP_DIR:-}
UPDATE_LOG_FILE=${UPDATE_LOG_FILE:-}
UPDATE_BACKUP_DIR=${UPDATE_BACKUP_DIR:-}
UPDATE_RUNTIME_DIR=${UPDATE_RUNTIME_DIR:-}

# _update_ensure_module NAME
# Source one shared setup module from ../setup/<name>.sh when
# its public check/apply functions are not already defined.
_update_ensure_module() {
  local name=$1
  if declare -F "${name}_check" >/dev/null 2>&1; then
    if [[ "$name" == packages ]] || declare -F "${name}_apply" >/dev/null 2>&1; then
      return 0
    fi
  fi
  local src="$_update_converge_script_dir/../setup/${name}.sh"
  if [[ ! -f "$src" || -L "$src" ]]; then
    log_error "update-run: missing setup module $name.sh"
    return 1
  fi
  # shellcheck source=/dev/null
  . "$src"
  if [[ "$name" == packages ]]; then
    declare -F packages_check >/dev/null 2>&1 || {
      log_error "update-run: setup module $name.sh did not define packages_check"
      return 1
    }
    return 0
  fi
  if ! declare -F "${name}_check" >/dev/null 2>&1 || ! declare -F "${name}_apply" >/dev/null 2>&1; then
    log_error "update-run: setup module $name.sh did not define ${name}_check/${name}_apply"
    return 1
  fi
  return 0
}

# _update_load_modules
# Load the release profile and the shared engine/modules needed by the update flow.
_update_load_modules() {
  if [[ -z "${PHP_VERSION:-}" ]]; then
    local release=""
    if [[ -n "${LYQUIX_ASSET_ROOT:-}" && -n "${LYQUIX_UBUNTU_RELEASE:-}" ]] && declare -F resolve_asset >/dev/null 2>&1; then
      release=$(resolve_asset "$LYQUIX_ASSET_ROOT" scripts/lib shared/release.sh "$LYQUIX_UBUNTU_RELEASE" 2>/dev/null || true)
    fi
    if [[ -z "$release" && -f "$_update_converge_script_dir/../shared/release.sh" ]]; then
      release="$_update_converge_script_dir/../shared/release.sh"
    fi
    if [[ -n "$release" && -f "$release" && ! -L "$release" ]]; then
      # shellcheck source=/dev/null
      . "$release"
    fi
  fi
  if ! declare -F engine_manage_file >/dev/null 2>&1; then
    local engine="$_update_converge_script_dir/../shared/engine.sh"
    if [[ ! -f "$engine" || -L "$engine" ]]; then
      log_error "update-run: missing engine.sh"
      return 1
    fi
    # shellcheck source=/dev/null
    . "$engine"
  fi
  _update_ensure_module packages || return 1
  _update_ensure_module assets || return 1
  local mod
  for mod in system apache php wpcli mysql modsecurity security cron sites; do
    _update_ensure_module "$mod" || return 1
  done
  return 0
}

# _update_ensure_setup_globals
# Parse SETUP_ENV_FILE once when the caller has not already supplied the options.
_update_ensure_setup_globals() {
  if [[ -z "${SETUP_VERSION:-}" && -n "${SETUP_ENV_FILE:-}" ]]; then
    if ! setup_env_read "$SETUP_ENV_FILE"; then
      log_error "cannot read setup.env: $SETUP_ENV_FILE"
      return 1
    fi
  fi
  return 0
}

# _update_load_system_defaults
# Derive the same memory/CPU budgets the fresh installer uses when the caller
# did not provide them (tests override these values). The formula lives in
# sizing_load_defaults in common.sh so the installer and updater cannot drift.
_update_load_system_defaults() {
  if ! declare -F sizing_load_defaults >/dev/null 2>&1; then
    local dep
    for dep in "$_update_converge_script_dir/../shared/common.sh" "$_update_converge_script_dir/../../24.04/shared/common.sh"; do
      if [[ -f "$dep" ]]; then
        # shellcheck source=../shared/common.sh
        . "$dep"
        break
      fi
    done
  fi
  if ! declare -F sizing_load_defaults >/dev/null 2>&1; then
    log_error "update-run: sizing_load_defaults is unavailable"
    return 1
  fi
  sizing_load_defaults
}

# --- Locking -------------------------------------------------------------------------------------------------

update_release_lock() {
  local lock=${UPDATE_LOCK_PATH:-${UPDATE_LOCK_DIR}/lock}
  if [[ -d "$lock" && ! -L "$lock" && -f "$lock/pid" ]]; then
    if [[ "$(<"$lock/pid")" == "$$" ]]; then
      rm -rf -- "$lock" || return 1
    fi
  fi
  if [[ "${UPDATE_LOCK_PATH:-}" == "$lock" ]]; then
    UPDATE_LOCK_PATH=""
  fi
  return 0
}

# Install an EXIT trap releasing the update lock, preserving an existing parent handler in the main shell and not re-running it in subshells.
_update_install_lock_trap() {
  if [[ "${UPDATE_LOCK_TRAP_INSTALLED:-0}" == 1 ]]; then
    return 0
  fi
  local prev cmd
  prev=$(trap -p EXIT 2>/dev/null || true)
  # A subshell inherits the parent EXIT trap text but a trap installed here only
  # runs when the subshell exits; do not re-run the parent's handler inside it.
  if [[ "${BASHPID:-$$}" == "$$" && -n "$prev" && "$prev" == trap\ --\ \'*\'* ]]; then
    cmd=${prev#trap -- \'}
    cmd=${cmd%\' EXIT}
    if eval "_update_prev_exit_handler() { $cmd; }" 2>/dev/null; then
      trap 'update_release_lock || true; _update_prev_exit_handler || true' EXIT
    else
      trap 'update_release_lock || true' EXIT
    fi
  else
    trap 'update_release_lock || true' EXIT
  fi
  UPDATE_LOCK_TRAP_INSTALLED=1
  return 0
}

# update_acquire_lock
# Refuse to run while a site-sync lock/operation is active, then atomically
# create $UPDATE_LOCK_DIR/lock (mkdir) with our PID and an EXIT cleanup trap.
update_acquire_lock() {
  local lock="${UPDATE_LOCK_DIR%/}/lock"
  local sync_lock="${UPDATE_SYNC_LOCK_DIR%/}/lock"
  local sync_flock=${SITE_SYNC_LOCK_FILE:-/run/lock/lyquix-site-sync.lock}
  if declare -F migrate_lock_active >/dev/null 2>&1 && migrate_lock_active; then
    log_error "a site migration operation is active; wait for it to finish before updating"
    return 1
  fi
  if [[ -e "$sync_lock" || -L "$sync_lock" ]]; then
    log_error "a site-sync operation is active ($sync_lock); wait for it to finish before updating"
    return 1
  fi
  if [[ -e "$sync_flock" ]] && command -v flock >/dev/null 2>&1; then
    if ! flock -n "$sync_flock" true 2>/dev/null; then
      log_error "a site-sync operation is active ($sync_flock); wait for it to finish before updating"
      return 1
    fi
  fi
  if ! ( umask 077; mkdir -p -- "$UPDATE_LOCK_DIR" ); then
    log_error "cannot create update lock directory: $UPDATE_LOCK_DIR"
    return 1
  fi
  chmod 700 "$UPDATE_LOCK_DIR" 2>/dev/null || true
  if ! ( umask 077; mkdir -- "$lock" ) 2>/dev/null; then
    if [[ -d "$lock" || -L "$lock" ]]; then
      log_error "another site-update operation is already running (lock: $lock)"
    else
      log_error "cannot create update lock: $lock"
    fi
    return 1
  fi
  # Re-check after mkdir: migration may have started between the early check
  # and creating the lock directory. Migration sees this lock path and backs
  # off; if migration won the race, remove our new lock before failing.
  if declare -F migrate_lock_active >/dev/null 2>&1 && migrate_lock_active; then
    rm -rf -- "$lock" || true
    UPDATE_LOCK_PATH=""
    log_error "a site migration operation is active; wait for it to finish before updating"
    return 1
  fi
  if ! ( umask 077; printf '%s\n' "$$" >"$lock/pid" ); then
    rm -rf -- "$lock" || true
    log_error "cannot write update lock PID: $lock/pid"
    return 1
  fi
  UPDATE_LOCK_PATH=$lock
  _update_install_lock_trap
  return 0
}

# --- Confirmation, packages ----------------------------------------------------------------------------------

# update_prompt_apt
# First step of an apply invocation: ask once for confirmation, run apt-get
# update/upgrade, and export LYQUIX_UPDATE_APT_DONE=1 so chain re-execs skip it.
# Dry-run never prompts or runs apt; an incoming flag=1 skips the prompt too.
update_prompt_apt() {
  if [[ "${ENGINE_DRY_RUN:-1}" == 1 ]]; then
    log_msg "Dry run: apt-get update/upgrade and installation prompts are skipped"
    return 0
  fi
  if [[ "${LYQUIX_UPDATE_APT_DONE:-0}" == 1 ]]; then
    log_msg "Package update already completed for this invocation; skipping apt-get update/upgrade"
    return 0
  fi
  _update_ensure_module packages || return 1
  log_msg "Nothing has been changed yet. To preview exactly what would change, answer no and run: site-update.sh --dry-run"
  if ! ask_yes_no "Apply the update and run apt-get update and apt-get upgrade now?" n; then
    log_msg "Update cancelled: confirmation was declined"
    return 1
  fi
  if ! packages_update_system; then
    log_error "apt-get update/upgrade failed"
    return 1
  fi
  export LYQUIX_UPDATE_APT_DONE=1
  return 0
}

# update_missing_packages
# Report missing required packages; in apply mode install only those missing.
update_missing_packages() {
  _update_ensure_module packages || return 1
  local missing pkg
  local -a list=()
  if ! missing=$(packages_check); then
    log_error "cannot determine missing packages"
    return 1
  fi
  if [[ -n "$missing" ]]; then
    while IFS= read -r pkg; do
      [[ -n "$pkg" ]] && list+=("$pkg")
    done <<<"$missing"
  fi
  if (( ${#list[@]} == 0 )); then
    log_msg "All required packages are installed"
    return 0
  fi
  log_msg "Missing packages: ${list[*]}"
  if [[ "${ENGINE_DRY_RUN:-1}" == 1 ]]; then
    log_msg "Dry run: would install missing packages with apt-get"
    return 0
  fi
  if ! packages_install_missing "${list[@]}"; then
    log_error "cannot install missing packages: ${list[*]}"
    return 1
  fi
  log_msg "Installed missing packages: ${list[*]}"
  return 0
}

# --- Service validation/reload -------------------------------------------------------------------------------

_update_validate_service_command() { # LABEL CMD...
  local label=${1:-validation}
  if [[ $# -gt 0 ]]; then shift; fi
  if declare -F engine_validate_command >/dev/null 2>&1; then
    engine_validate_command "$label" "$@"
    return $?
  fi
  "$@" || {
    local rc=$?
    log_error "Validation failed: $label (exit $rc)"
    return 1
  }
}

# _update_systemctl_or_service ACTION SERVICE
_update_systemctl_or_service() {
  local action=$1 service=$2
  if command -v systemctl >/dev/null 2>&1; then
    systemctl "$action" "$service" && return 0
    return 1
  fi
  if command -v service >/dev/null 2>&1; then
    service "$service" "$action" && return 0
    return 1
  fi
  log_msg "Service $service not managed on this host; skipping $action"
  return 0
}

# update_service_validate_reload SERVICE [--best-effort]
# Validate and reload/restart a service after configuration changes. Dry-run
# only logs. Supported: apache, php, mysql, sshd, fail2ban. With --best-effort
# failures are logged as warnings and return 0 so rollback can continue.
update_service_validate_reload() {
  local service=${1:-}
  [[ $# -gt 0 ]] && shift
  local best_effort=0 arg rc=0
  for arg in "$@"; do
    case "$arg" in
    --best-effort) best_effort=1 ;;
    *)
      log_error "update_service_validate_reload: unknown option $arg"
      return 1
      ;;
    esac
  done
  [[ -n "$service" ]] || { log_error "update_service_validate_reload: SERVICE is required"; return 1; }
  if [[ "${ENGINE_DRY_RUN:-1}" == 1 ]]; then
    log_msg "Dry run: would validate and reload service $service only if its configuration changed"
    return 0
  fi
  local fpmp f2b
  case "$service" in
  apache)
    if command -v apache2ctl >/dev/null 2>&1; then
      _update_validate_service_command "apache2ctl configtest" apache2ctl configtest || rc=1
    elif command -v apachectl >/dev/null 2>&1; then
      _update_validate_service_command "apachectl configtest" apachectl configtest || rc=1
    fi
    if (( rc == 0 )); then
      _update_systemctl_or_service reload apache2 || rc=1
    fi
    ;;
  php)
    fpmp=${PHP_FPM_BIN:-}
    if [[ -z "$fpmp" ]] && command -v php-fpm >/dev/null 2>&1; then fpmp=php-fpm; fi
    if [[ -n "$fpmp" ]]; then
      _update_validate_service_command "php-fpm -t" "$fpmp" -t || rc=1
    fi
    if (( rc == 0 )); then
      _update_systemctl_or_service restart "${PHP_FPM_SERVICE:-php${PHP_VERSION:-8.3}-fpm}" || rc=1
    fi
    ;;
  mysql)
    if command -v mysqld >/dev/null 2>&1; then
      _update_validate_service_command "mysqld --validate-config" mysqld --validate-config || rc=1
    fi
    if (( rc == 0 )); then
      log_msg "Warning: restarting MySQL causes brief database downtime"
      _update_systemctl_or_service restart "${MYSQL_SERVICE:-mysql}" || rc=1
    fi
    ;;
  sshd)
    if command -v sshd >/dev/null 2>&1; then
      if [[ -n "${SECURITY_SSHD_CONFIG:-}" && -f "${SECURITY_SSHD_CONFIG:-}" ]]; then
        _update_validate_service_command "sshd -t" sshd -t -f "$SECURITY_SSHD_CONFIG" || rc=1
      else
        _update_validate_service_command "sshd -t" sshd -t || rc=1
      fi
    fi
    if (( rc == 0 )); then
      _update_systemctl_or_service reload ssh || rc=1
    fi
    ;;
  fail2ban)
    f2b=${SECURITY_FAIL2BAN_CLIENT:-fail2ban-client}
    if command -v "$f2b" >/dev/null 2>&1; then
      _update_validate_service_command "fail2ban-client -t" "$f2b" -t || rc=1
    fi
    if (( rc == 0 )); then
      _update_systemctl_or_service restart fail2ban || rc=1
    fi
    ;;
  system)
    return 0
    ;;
  *)
    log_error "update_service_validate_reload: unknown service $service"
    return 1
    ;;
  esac
  if (( rc != 0 )); then
    if (( best_effort )); then
      log_msg "Warning: validation or reload for $service did not complete"
      return 0
    fi
    return 1
  fi
  return 0
}

# --- Backup/checkpoint snapshots for non-engine module writes ------------------------------------------------

_update_checkpoint_track() {
  local path=$1 item found=0
  local -a list=()
  for item in "${ENGINE_CHECKPOINT_FILES[@]}"; do
    [[ "$item" == "$path" ]] && found=1
  done
  if (( found == 0 )); then ENGINE_CHECKPOINT_FILES+=("$path"); fi
  found=0
  for item in "${ENGINE_CHANGED_FILES[@]}"; do
    [[ "$item" == "$path" ]] && found=1
  done
  if (( found == 0 )); then ENGINE_CHANGED_FILES+=("$path"); fi
}

# Back up an existing non-directory path via engine_backup_file and track it in the checkpoint/session lists.
_update_snapshot_path() {
  local path=$1
  if [[ -e "$path" || -L "$path" ]]; then
    if [[ -d "$path" && ! -L "$path" ]]; then
      return 0
    fi
    engine_backup_file "$path" || return 1
  fi
  _update_checkpoint_track "$path"
  return 0
}

# Snapshot every currently installed resolved asset path before assets_apply so rollback can restore them.
_update_snapshot_assets() {
  _update_ensure_module assets || return 1
  local resolved key src dest
  if ! resolved=$(assets_resolve); then
    return 1
  fi
  [[ -n "$resolved" ]] || { log_error "update-run: no assets resolved for snapshot"; return 1; }
  while IFS=$'\t' read -r key src; do
    [[ -n "$key" ]] || continue
    case "$key" in
    scripts/lib/*) dest="$LIB_DIR/${key#scripts/lib/}" ;;
    scripts/sbin/*) dest="$SBIN_DIR/${key#scripts/sbin/}" ;;
    templates/*) dest="$TEMPLATE_DIR/${key#templates/}" ;;
    *) continue ;;
    esac
    _update_snapshot_path "$dest" || return 1
  done <<<"$resolved"
  return 0
}

# Snapshot features.env before the system module may rewrite it.
_update_snapshot_features() {
  local file=${SYSTEM_FEATURES_ENV_FILE:-${ETC_DIR:-/etc/lyquix}/features.env}
  _update_snapshot_path "$file"
}

# Snapshot state that modules change outside the engine: root crontab, ModSecurity CRS directories/markers,
# saved firewall rules (through the engine) and live firewall rules.
_update_snapshot_runtime_state() {
  local dir="${UPDATE_BACKUP_DIR%/}/runtime" file rules_dir crs_setup fwdir family save
  rm -rf -- "$dir" || return 1
  if ! mkdir -p -- "$dir" || ! chmod 700 "$dir"; then
    log_error "cannot create runtime snapshot directory: $dir"
    return 1
  fi
  UPDATE_RUNTIME_DIR=$dir
  if command -v crontab >/dev/null 2>&1; then
    if crontab -l >"$dir/crontab" 2>/dev/null; then
      chmod 600 "$dir/crontab"
      : >"$dir/crontab.present"
    else
      rm -f -- "$dir/crontab"
    fi
  else
    : >"$dir/crontab.unavailable"
  fi
  if [[ -n "${MODSEC_CONF_DIR:-}" ]]; then
    rules_dir=${MODSEC_RULES_DIR:-$MODSEC_CONF_DIR/rules}
    crs_setup=${MODSEC_CRS_SETUP:-$MODSEC_CONF_DIR/owasp-crs-setup.conf}
    printf '%s\n%s\n' "$rules_dir" "$crs_setup" >"$dir/modsec.paths" || return 1
    if [[ -d "$rules_dir" && ! -L "$rules_dir" ]]; then
      cp -a -- "$rules_dir" "$dir/modsec-rules" || return 1
      : >"$dir/modsec-rules.present"
    fi
    if [[ -f "$crs_setup" && ! -L "$crs_setup" ]]; then
      cp -a -- "$crs_setup" "$dir/modsec-setup" || return 1
      : >"$dir/modsec-setup.present"
    fi
    for file in .lyquix-crs-version .lyquix-crs-fingerprint .lyquix-crs-plugin-version .lyquix-crs-plugin-fingerprint; do
      if [[ -f "$MODSEC_CONF_DIR/$file" && ! -L "$MODSEC_CONF_DIR/$file" ]]; then
        cp -a -- "$MODSEC_CONF_DIR/$file" "$dir/modsec-$file" || return 1
        : >"$dir/modsec-$file.present"
      fi
    done
  fi
  fwdir=${FIREWALL_RULES_DIR:-${SECURITY_IPTABLES_DIR:-}}
  if [[ -n "$fwdir" ]]; then
    _update_snapshot_path "$fwdir/rules.v4" || return 1
    _update_snapshot_path "$fwdir/rules.v6" || return 1
    for family in 4 6; do
      if [[ "$family" == 4 ]]; then save=iptables-save; else save=ip6tables-save; fi
      if command -v "$save" >/dev/null 2>&1 && "$save" -t filter >"$dir/iptables.v$family" 2>/dev/null; then
        : >"$dir/iptables.v$family.present"
      else
        rm -f -- "$dir/iptables.v$family"
      fi
    done
  fi
  return 0
}

# Restore runtime state captured before the update step. Best effort after the engine file restore.
_update_restore_runtime_state() {
  local dir=${UPDATE_RUNTIME_DIR:-} file rules_dir crs_setup family restore marker
  [[ -n "$dir" && -d "$dir" ]] || return 0
  if [[ -f "$dir/crontab" && ! -e "$dir/crontab.unavailable" ]]; then
    if [[ -f "$dir/crontab.present" ]]; then
      crontab "$dir/crontab" >/dev/null 2>&1 || log_error "complete rollback: could not restore the root crontab"
    else
      crontab -r >/dev/null 2>&1 || true
    fi
  elif [[ -f "$dir/crontab" ]]; then
    crontab -r >/dev/null 2>&1 || true
  fi
  if [[ -f "$dir/modsec.paths" && -n "${MODSEC_CONF_DIR:-}" ]]; then
    { IFS= read -r rules_dir; IFS= read -r crs_setup; } <"$dir/modsec.paths"
    if [[ -n "$rules_dir" && "$rules_dir" != / && "$rules_dir" == "$MODSEC_CONF_DIR"/* ]]; then
      rm -rf -- "$rules_dir" || log_error "complete rollback: cannot clear $rules_dir"
      if [[ -d "$dir/modsec-rules" && ! -L "$dir/modsec-rules" ]]; then
        cp -a -- "$dir/modsec-rules" "$rules_dir" \
          || log_error "complete rollback: could not restore ModSecurity rules"
      fi
    fi
    if [[ -n "$crs_setup" && "$crs_setup" == "$MODSEC_CONF_DIR"/* ]]; then
      if [[ -f "$dir/modsec-setup" && ! -L "$dir/modsec-setup" ]]; then
        cp -a --remove-destination -- "$dir/modsec-setup" "$crs_setup" \
          || log_error "complete rollback: could not restore $crs_setup"
      else
        rm -f -- "$crs_setup" || log_error "complete rollback: could not remove $crs_setup"
      fi
    fi
    for marker in .lyquix-crs-version .lyquix-crs-fingerprint .lyquix-crs-plugin-version .lyquix-crs-plugin-fingerprint; do
      if [[ -f "$dir/modsec-$marker" && ! -L "$dir/modsec-$marker" ]]; then
        cp -a --remove-destination -- "$dir/modsec-$marker" "$MODSEC_CONF_DIR/$marker" \
          || log_error "complete rollback: could not restore $MODSEC_CONF_DIR/$marker"
      else
        rm -f -- "$MODSEC_CONF_DIR/$marker" || true
      fi
    done
  fi
  for family in 4 6; do
    [[ -f "$dir/iptables.v$family.present" ]] || continue
    if [[ "$family" == 4 ]]; then restore=iptables-restore; else restore=ip6tables-restore; fi
    if command -v "$restore" >/dev/null 2>&1; then
      "$restore" <"$dir/iptables.v$family" >/dev/null 2>&1 \
        || log_error "complete rollback: could not restore live IPv$family firewall rules"
    fi
  done
  return 0
}

# Restore every change from this update step and reload services implied by the reverted files.
_update_complete_rollback() {
  local mod svc
  local -A services=()
  local -a changed=("${ENGINE_CHANGED_FILES[@]+"${ENGINE_CHANGED_FILES[@]}"}")
  _update_restore_runtime_state || true
  if ! engine_rollback_session; then
    log_error "complete rollback: file restoration was incomplete; backups retained in ${UPDATE_BACKUP_DIR:-unknown}"
  fi
  for mod in apache php mysql modsecurity security sites wpcli assets system cron; do
    while IFS= read -r svc; do
      [[ -n "$svc" ]] && services["$svc"]=1
    done < <(_update_rollback_services "$mod" "${changed[@]+"${changed[@]}"}")
  done
  for svc in "${!services[@]}"; do
    update_service_validate_reload "$svc" --best-effort >/dev/null 2>&1 || true
  done
  log_msg "Complete rollback: restored the files and runtime state changed by this update step"
  return 0
}

# _update_stage_archive_templates
# Materialize the target tag archive's resolved template overlay into a private
# temporary directory so dry-run/check renders expected configs and bundles from
# the archive being evaluated instead of old/drifted installed templates.
# Sets UPDATE_STAGED_TEMPLATE_DIR; no-op when no archive asset root is set.
_update_stage_archive_templates() {
  local resolved key src rel tmp found=0
  UPDATE_STAGED_TEMPLATE_DIR=""
  if [[ -z "${LYQUIX_ASSET_ROOT:-}" || -z "${LYQUIX_UBUNTU_RELEASE:-}" ]]; then
    return 0
  fi
  if ! declare -F resolved_assets >/dev/null 2>&1; then
    log_error "update-run: versioning helpers are not loaded"
    return 1
  fi
  if ! resolved=$(resolved_assets "$LYQUIX_ASSET_ROOT" "$LYQUIX_UBUNTU_RELEASE"); then
    log_error "update-run: cannot resolve archive assets for check"
    return 1
  fi
  if ! tmp=$(umask 077; mktemp -d "${TMPDIR:-/tmp}/lyquix-update-templates.XXXXXX"); then
    log_error "update-run: cannot create template staging directory"
    return 1
  fi
  while IFS=$'\t' read -r key src; do
    case "$key" in
    templates/*)
      rel=${key#templates/}
      if [[ -z "$rel" || "$rel" == /* || "$rel" == *..* ]]; then
        rm -rf -- "$tmp"
        log_error "update-run: unsafe archive template path: $key"
        return 1
      fi
      if ! mkdir -p -- "$(dirname -- "$tmp/$rel")" || ! cp -- "$src" "$tmp/$rel" || ! chmod 644 "$tmp/$rel"; then
        rm -rf -- "$tmp"
        log_error "update-run: cannot stage archive template: $key"
        return 1
      fi
      found=1
      ;;
    esac
  done <<<"$resolved"
  if (( found == 0 )); then
    rm -rf -- "$tmp"
    log_error "update-run: target archive has no resolved templates"
    return 1
  fi
  UPDATE_STAGED_TEMPLATE_DIR=$tmp
  return 0
}

# --- Check pass ----------------------------------------------------------------------------------------------

_update_check_configured_modules() {
  local mod tmp=""
  for mod in system apache php wpcli mysql modsecurity security cron sites; do
    log_msg "Update check: $mod"
    if ! "${mod}_check"; then
      log_error "Update check failed in module: $mod"
      return 1
    fi
  done
  if ! tmp=$(umask 077; mktemp -d "${TMPDIR:-/tmp}/lyquix-update-check.XXXXXX"); then
    log_error "update-run: cannot create temporary directory for bundle check"
    return 1
  fi
  if ! sites_bundle_render "$tmp"; then
    rm -rf -- "$tmp"
    return 1
  fi
  if ! sites_bundle_compare "$tmp"; then
    rm -rf -- "$tmp"
    return 1
  fi
  rm -rf -- "$tmp"
  return 0
}

# Warn about PHP files using short open tags, which the managed PHP config disables.
_update_warn_short_open_tags() {
  local root=${SITES_WEB_ROOT:-/srv/www} file shown=0
  local -a files=()
  mapfile -t files < <(short_open_tag_scan "$root")
  (( ${#files[@]} > 0 )) || return 0
  log_error "WARNING: PHP files use <? short open tags while short_open_tag is Off; convert them to <?php:"
  for file in "${files[@]}"; do
    (( shown < 10 )) || { log_error "  ... and $(( ${#files[@]} - shown )) more"; break; }
    log_error "  $file"
    shown=$((shown + 1))
  done
  return 0
}

# Internal read-only check body: load setup globals/defaults, dry-run engine init, report packages/assets, module checks and bundle diffs using staged archive templates.
_update_check_all_body() {
  _update_ensure_setup_globals || return 1
  _update_load_system_defaults
  ENGINE_DRY_RUN=1
  export ENGINE_DRY_RUN
  engine_init 1 "${UPDATE_BACKUP_ROOT%/}/dry-run" || return 1
  local target=${LYQUIX_UPDATE_TARGET_TAG:-v${SETUP_VERSION:-unknown}}
  local from=${LYQUIX_UPDATE_FROM_TAG:-v${SETUP_VERSION:-unknown}}
  log_msg "Update check: version chain ${from#v} -> ${target#v}"
  log_msg "Update check: packages"
  update_missing_packages || return 1
  log_msg "Update check: assets"
  # Asset drift compares the installed tree (TEMPLATE_DIR) against the archive sources.
  assets_check || return 1
  _update_warn_short_open_tags
  # Module/bundle checks render expected files from the target archive's resolved templates.
  local saved_template_dir=$TEMPLATE_DIR rc=0
  if [[ -n "${UPDATE_STAGED_TEMPLATE_DIR:-}" ]]; then
    TEMPLATE_DIR=$UPDATE_STAGED_TEMPLATE_DIR
  fi
  _update_check_configured_modules || rc=$?
  TEMPLATE_DIR=$saved_template_dir
  if (( rc != 0 )); then
    return 1
  fi
  log_msg "Update check complete; no changes made"
  return 0
}

# update_check_all
# Read-only check pass: report missing packages, asset drift, every module's
# config diffs/extras and generated bundle differences against live files using
# the target archive's resolved templates. Never prompts, never runs apt/service
# commands and never creates setup/backup directories (template/bundle staging
# uses private temp dirs removed on exit).
update_check_all() {
  local installed_template_dir=$TEMPLATE_DIR staged=""
  # Stage and switch to the target archive's templates before loading modules so
  # modules that cache template paths at source time (security.sh ImageMagick
  # policy) resolve against the archive being evaluated, not the installed tree.
  if [[ -n "${LYQUIX_ASSET_ROOT:-}" && -n "${LYQUIX_UBUNTU_RELEASE:-}" ]]; then
    if ! _update_stage_archive_templates; then
      return 1
    fi
    staged=$UPDATE_STAGED_TEMPLATE_DIR
    if [[ -n "$staged" ]]; then
      TEMPLATE_DIR=$staged
    fi
  fi
  if ! _update_load_modules; then
    TEMPLATE_DIR=$installed_template_dir
    if [[ -n "$staged" ]]; then
      rm -rf -- "$staged"
    fi
    UPDATE_STAGED_TEMPLATE_DIR=""
    return 1
  fi
  TEMPLATE_DIR=$installed_template_dir
  local rc=0
  _update_check_all_body || rc=$?
  TEMPLATE_DIR=$installed_template_dir
  if [[ -n "$staged" ]]; then
    rm -rf -- "$staged"
  fi
  UPDATE_STAGED_TEMPLATE_DIR=""
  return "$rc"
}

# --- Apply pass ----------------------------------------------------------------------------------------------

# _update_rollback_services MODULE [PATH...]
# Print the services (one per line) that must be validated and reloaded after MODULE's changed
# PATHs were rolled back. Nothing is printed when the module had not changed any file, so a
# failure before the first write never restarts a service.
_update_rollback_services() {
  local mod=${1:-} path ssh=0 f2b=0 php=0
  [[ $# -gt 0 ]] && shift
  (( $# > 0 )) || return 0
  case "$mod" in
  apache | modsecurity | sites) echo apache ;;
  php) echo php ;;
  mysql) echo mysql ;;
  security)
    for path in "$@"; do
      case "$path" in
      "${SECURITY_FAIL2BAN_JAIL:-/etc/fail2ban/jail.local}" | /etc/fail2ban/*) f2b=1 ;;
      "${IM_POLICY:-${IMAGEMAGICK_POLICY:-/etc/ImageMagick-6/policy.xml}}" | "${IMAGEMAGICK_POLICY:-/etc/ImageMagick-6/policy.xml}" | /etc/ImageMagick-*/*) php=1 ;;
      "${SECURITY_SSHD_CONFIG:-/etc/ssh/sshd_config}" | "${SECURITY_SSHD_DROPIN_DIR:-/etc/ssh/sshd_config.d}"/* | /etc/ssh/*) ssh=1 ;;
      esac
    done
    (( ssh )) && echo sshd
    (( f2b )) && echo fail2ban
    (( php )) && echo php
    ;;
  esac
  return 0
}

# Run one module apply inside an engine checkpoint; on failure roll back and reload services implied by rolled-back files.
_update_apply_module() {
  local mod=$1 rc=0 svc=""
  local -a changed=()
  log_msg "Update apply: $mod"
  if ! engine_checkpoint_begin; then
    log_error "cannot start checkpoint for module: $mod"
    return 1
  fi
  case "$mod" in
  assets)
    if ! _update_snapshot_assets; then
      log_error "cannot snapshot installed assets before updating"
      engine_rollback_checkpoint || true
      return 1
    fi
    ;;
  system)
    if ! _update_snapshot_features; then
      log_error "cannot snapshot features.env before updating"
      engine_rollback_checkpoint || true
      return 1
    fi
    ;;
  esac
  if ! "${mod}_apply"; then rc=1; fi
  if (( rc != 0 )); then
    log_error "Validation failed or apply failed in module: $mod; rolling back module checkpoint"
    changed=("${ENGINE_CHECKPOINT_FILES[@]+"${ENGINE_CHECKPOINT_FILES[@]}"}")
    if ! engine_rollback_checkpoint; then
      log_error "Rollback failed for module: $mod; backups retained in ${UPDATE_BACKUP_DIR:-unknown}"
    fi
    while IFS= read -r svc; do
      [[ -n "$svc" ]] || continue
      update_service_validate_reload "$svc" --best-effort >/dev/null 2>&1 || true
    done < <(_update_rollback_services "$mod" "${changed[@]+"${changed[@]}"}")
    return 1
  fi
  return 0
}

# update_apply_all
# Apply pass: acquire lock, confirm and run apt update/upgrade once, create
# root-only setup/log and session backup dirs, install missing packages, then
# apply assets/system/apache/php/mysql/modsecurity/security/cron/sites in order
# with per-module checkpoints and rollback. Render/compare the site bundle in
# the setup dir and offer the optional copy (default no). The caller writes
# setup.env only after this function returns success.
update_apply_all() {
  if [[ "${ENGINE_DRY_RUN:-1}" == 1 ]]; then
    log_msg "Update apply requested in dry-run mode; running check only"
    update_check_all
    return $?
  fi
  _update_load_modules || return 1
  _update_ensure_setup_globals || return 1
  _update_load_system_defaults
  # Keep a lock already held by the chain bootstrap for this PID; otherwise acquire it here.
  if [[ -n "${UPDATE_LOCK_PATH:-}" && -d "$UPDATE_LOCK_PATH" && -f "$UPDATE_LOCK_PATH/pid" \
    && "$(<"$UPDATE_LOCK_PATH/pid")" == "$$" ]]; then
    :
  elif ! update_acquire_lock; then
    return 1
  fi
  # apt is confirmed once per invocation; the chain handoff skips this when already done.
  if ! update_prompt_apt; then
    update_release_lock || true
    return 1
  fi
  # From here on every module is in apply mode; dry-run never reaches this point.
  ENGINE_DRY_RUN=0
  export ENGINE_DRY_RUN

  local setup_dir
  if ! setup_dir=$(setup_dir_create); then
    log_error "cannot create setup directory"
    update_release_lock || true
    return 1
  fi
  UPDATE_SETUP_DIR=$setup_dir
  SETUP_DIR=$setup_dir
  UPDATE_LOG_FILE="$setup_dir/site-update.log"
  if ! ( umask 077; : >"$UPDATE_LOG_FILE" ) || ! chmod 600 "$UPDATE_LOG_FILE"; then
    log_error "cannot create update log file: $UPDATE_LOG_FILE"
    update_release_lock || true
    return 1
  fi
  LOG_FILE=$UPDATE_LOG_FILE
  export LOG_FILE
  log_msg "Created setup directory $UPDATE_SETUP_DIR (0700) and log file $UPDATE_LOG_FILE (0600)"
  _update_warn_short_open_tags

  # One root-only backup session per update; resume/retry paths may pass an explicit UPDATE_SESSION_ID.
  local session=""
  if [[ -n "${UPDATE_SESSION_ID:-}" ]]; then
    session=$UPDATE_SESSION_ID
  else
    session=$(date +%Y%m%d-%H%M%S)-$$
  fi
  local backup_dir="${UPDATE_BACKUP_ROOT%/}/$session"
  local n=1
  while [[ -e "$backup_dir" || -L "$backup_dir" ]]; do
    backup_dir="${UPDATE_BACKUP_ROOT%/}/${session}-$n"
    n=$((n + 1))
  done
  UPDATE_SESSION_ID=${backup_dir##*/}
  UPDATE_BACKUP_DIR=$backup_dir
  if ! ( umask 077; mkdir -p -- "$UPDATE_BACKUP_ROOT" ); then
    log_error "cannot create backup root: $UPDATE_BACKUP_ROOT"
    update_release_lock || true
    return 1
  fi
  chmod 700 "$UPDATE_BACKUP_ROOT" 2>/dev/null || true
  if ! engine_init 0 "$UPDATE_BACKUP_DIR"; then
    log_error "cannot initialize backup session: $UPDATE_BACKUP_DIR"
    update_release_lock || true
    return 1
  fi
  log_msg "Session backup: $UPDATE_BACKUP_DIR"
  if ! _update_snapshot_runtime_state; then
    log_error "cannot snapshot runtime state before updating; backups retained in $UPDATE_BACKUP_DIR"
    update_release_lock || true
    return 1
  fi

  log_msg "Update apply: packages"
  if ! update_missing_packages; then
    update_release_lock || true
    return 1
  fi
  # Assets are installed first so later modules execute the code from the target archive. Each module
  # has a checkpoint for immediate rollback; if any module or the final bundle pass fails, the complete
  # rollback below restores every change made by this update step (earlier chain steps stay applied).
  if ! _update_apply_module assets; then
    _update_complete_rollback || true
    update_release_lock || true
    return 1
  fi
  local mod
  for mod in system apache php wpcli mysql modsecurity security cron sites; do
    if ! _update_apply_module "$mod"; then
      _update_complete_rollback || true
      update_release_lock || true
      return 1
    fi
  done

  if ! sites_bundle_render "$UPDATE_SETUP_DIR"; then
    _update_complete_rollback || true
    update_release_lock || true
    return 1
  fi
  if ! sites_bundle_compare "$UPDATE_SETUP_DIR"; then
    _update_complete_rollback || true
    update_release_lock || true
    return 1
  fi
  # The optional live copy is only offered once, after the final version of the chain succeeds.
  if [[ "${UPDATE_DEFER_BUNDLE_COPY:-0}" == 1 ]]; then
    log_msg "Sites bundle: copy deferred until the final update version completes"
  elif ! sites_bundle_prompt_copy "$UPDATE_SETUP_DIR"; then
    log_error "optional site bundle copy failed"
    update_release_lock || true
    return 1
  fi
  update_release_lock || true
  return 0
}

# update_print_summary [VERSION]
# Print the secret-free final summary with paths, warnings and manual follow-ups.
update_print_summary() {
  local version=${1:-${SETUP_VERSION:-unknown}}
  log_msg "Update summary:"
  log_msg "  Setup version: $version"
  log_msg "  Setup directory: ${UPDATE_SETUP_DIR:-<none>}"
  log_msg "  Log file: ${UPDATE_LOG_FILE:-<none>}"
  log_msg "  Backup directory: ${UPDATE_BACKUP_DIR:-<none>}"
  log_msg "  Changes applied: ${ENGINE_CHANGES:-0}"
  local w
  if declare -p WARNINGS >/dev/null 2>&1 && (( ${#WARNINGS[@]} > 0 )); then
    for w in "${WARNINGS[@]}"; do
      log_msg "  Warning: $w"
    done
  fi
  log_msg "Manual follow-ups:"
  log_msg "  - Review the generated site bundle in ${UPDATE_SETUP_DIR:-the setup directory}; commit intended config changes to the site repositories."
  log_msg "  - Copy generated files to live sites manually if needed; public_html, .htpasswd and site-auth are only updated when the optional copy is confirmed."
  log_msg "  - Review the update log and keep the session backup until the server is verified."
  return 0
}

if [[ "${BASH_SOURCE[0]}" == "$0" ]]; then
  echo "converge.sh is sourced by the site-update entrypoint, not executed directly" >&2
  exit 1
fi
