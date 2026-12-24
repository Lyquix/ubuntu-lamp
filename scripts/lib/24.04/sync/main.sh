#!/usr/bin/env bash
# Version: 6.0.0
# sync/main.sh - site-sync entrypoint orchestration. Sourced by site-sync.sh.
#
# Defines the shared globals (paths, operation/site state and effective site-sync.env rules), lock and session
# state helpers, cleanup traps, interactive selection, status/abort commands and sync_main.

# Entry-point guard: executable entry points set LYQUIX_ENTRYPOINT=1 before sourcing libraries.
if [[ "${BASH_SOURCE[0]}" == "$0" || "${LYQUIX_ENTRYPOINT:-}" != 1 ]]; then
  echo "ERROR: ${BASH_SOURCE[0]##*/} is a library and must be sourced from a Lyquix entry point" >&2
  exit 1
fi
WEB_ROOT="${SITE_SYNC_WEB_ROOT:-/srv/www}"
STATE_DIR="${SITE_SYNC_STATE_DIR:-/var/lib/lyquix/site-sync}"
BACKUP_ROOT="${SITE_SYNC_BACKUP_ROOT:-/var/backups/lyquix/site-sync}"
LOCK_FILE="${SITE_SYNC_LOCK_FILE:-/run/lock/lyquix-site-sync.lock}"
MYSQL_CNF_FILE="${SITE_SYNC_MYSQL_CNF:-/root/.my.cnf}"
MAINTENANCE_CONF="${SITE_SYNC_MAINTENANCE_CONF:-/etc/apache2/conf-available/maintenance.conf}"
MAINTENANCE_CONF_DISABLED="${SITE_SYNC_MAINTENANCE_DISABLED:-${MAINTENANCE_CONF}.disabled}"
MAINTENANCE_PAGE="${SITE_SYNC_MAINTENANCE_PAGE:-/etc/lyquix/maintenance.html}"
SITES_ENABLED_DIR="${SITE_SYNC_SITES_ENABLED_DIR:-/etc/apache2/sites-enabled}"
TEMPLATE_DIR="${SITE_SYNC_TEMPLATE_DIR:-$LIB_DIR/templates}"
CONFIG_FILE="${SITE_SYNC_CONFIG:-/etc/lyquix/site-sync.env}"
STATE_FILE="$STATE_DIR/session.env"
HOLD_ORIG="$STATE_DIR/deploy-config.orig"

declare -A SITE_DIR=() URL=() URL_HOST=() DB_NAME=()
VHOST_FILES=()
VHOST_ENVS=()

OP=""
SOURCE_ENV=""
TARGET_ENV=""
TARGET_BRANCH=""
SESSION_ID=""
WORK_DIR=""
BACKUP_DIR=""
MAINT_ACTIVE=0
TRANSACTION_STARTED=0
FINALIZED=0
HOLD_RESTORE_NEEDED=0
HOLD_TARGET=""
PHP_BIN=""
WP_BIN=""
TARGET_COMMIT=""
TARGET_SUBJECT=""

# Parsed optional config sections and resolved effective rules for this operation.
CFG_SECTIONS=0
CFG_ACTION=()
CFG_SOURCE=()
CFG_TARGET=()
CFG_IS_DEFAULT=()
declare -a CFG_FILES_INCLUDE=() CFG_FILES_EXCLUDE=() CFG_DB_TABLES_INCLUDE=() CFG_DB_TABLES_EXCLUDE=() CFG_BEFORE_MIGRATION=() CFG_AFTER_MIGRATION=()
EFFECTIVE_FILES_MODE="all"
EFFECTIVE_DB_MODE="all"
declare -a EFFECTIVE_FILES_PATTERNS=() EFFECTIVE_DB_PATTERNS=() EFFECTIVE_BEFORE=() EFFECTIVE_AFTER=()
declare -a SOURCE_TABLES=() SELECTED_TABLES=() EXCLUDED_TABLES=()

# sync_usage
# Print command-line synopsis to stderr for invalid argument counts/actions.
sync_usage() {
  cat >&2 <<'EOF'
Usage: site-sync.sh launch|sync SOURCE_ENV TARGET_ENV
       site-sync.sh
       site-sync.sh status
       site-sync.sh abort
Environments: development, staging, production
EOF
}

# sync_env_rank
# Numeric ordering used only for direction validation:
#   development = 1 < staging = 2 < production = 3.
# launch requires source_rank < target_rank, i.e. development -> staging ->
# production (upward). sync requires source_rank > target_rank, i.e.
# production -> staging -> development (downward).
sync_env_rank() {
  case "$1" in
    development) printf '1' ;;
    staging) printf '2' ;;
    production) printf '3' ;;
    *) return 1 ;;
  esac
}

# sync_env_is_valid NAME
# Return 0 when NAME is development, staging or production.
sync_env_is_valid() { [[ "$1" == development || "$1" == staging || "$1" == production ]]; }

# sync_url_host URL
# Print the host part of an http(s) URL (scheme and path removed).
sync_url_host() {
  local u=${1#*://}
  printf '%s' "${u%%/*}"
}

# sync_maintenance_needed
# True only for a launch into production; the sole case that uses maintenance
# and the temporary webhook DISABLED hold.
sync_maintenance_needed() { [[ "$OP" == launch && "$TARGET_ENV" == production ]]; }

# sync_acquire_lock
# Take a non-blocking exclusive flock on LOCK_FILE as fd 9 for this process so
# concurrent launch/sync/abort runs cannot race DB, files, deploy or Apache changes.
sync_acquire_lock() {
  local dir
  dir=$(dirname "$LOCK_FILE")
  if [[ ! -d "$dir" ]]; then mkdir -p "$dir" 2>/dev/null || true; fi
  exec 9>"$LOCK_FILE" || die "cannot open lock file $LOCK_FILE"
  flock -n 9 || die "another site-sync operation is already running"
  if declare -F migrate_lock_active >/dev/null 2>&1 && migrate_lock_active; then
    die "a site migration operation is active; wait for it to finish before running site-sync.sh"
  fi
}

# sync_write_state PHASE [BACKUP_DIR]
# Atomically write the private 0600 session state file under STATE_DIR with the
# phase, operation, source/target envs, backup directory and held deploy config.
sync_write_state() {
  local phase=$1 backup=${2:-} tmp
  install -d -m 700 "$STATE_DIR" 2>/dev/null || mkdir -p "$STATE_DIR"
  chmod 700 "$STATE_DIR" 2>/dev/null || true
  tmp=$(umask 077; mktemp "$STATE_DIR/.session.XXXXXX") || die "cannot create state file"
  {
    printf 'PHASE=%s\n' "$phase"
    printf 'OPERATION=%s\n' "$OP"
    printf 'SOURCE_ENV=%s\n' "$SOURCE_ENV"
    printf 'TARGET_ENV=%s\n' "$TARGET_ENV"
    printf 'BACKUP_DIR=%s\n' "$backup"
    printf 'DEPLOY_CONFIG_TARGET=%s\n' "${HOLD_TARGET:-}"
  } >"$tmp"
  chmod 600 "$tmp"
  mv -f "$tmp" "$STATE_FILE"
}

# sync_load_state
# Parse STATE_FILE into ST_* variables without sourcing it; returns 1 if absent.
sync_load_state() {
  local line
  ST_PHASE="" ST_OPERATION="" ST_SOURCE_ENV="" ST_TARGET_ENV="" ST_BACKUP_DIR="" ST_DEPLOY_CONFIG_TARGET=""
  [[ -f "$STATE_FILE" ]] || return 1
  while IFS= read -r line || [[ -n "$line" ]]; do
    case "$line" in
      PHASE=*) ST_PHASE=${line#*=} ;;
      OPERATION=*) ST_OPERATION=${line#*=} ;;
      SOURCE_ENV=*) ST_SOURCE_ENV=${line#*=} ;;
      TARGET_ENV=*) ST_TARGET_ENV=${line#*=} ;;
      BACKUP_DIR=*) ST_BACKUP_DIR=${line#*=} ;;
      DEPLOY_CONFIG_TARGET=*) ST_DEPLOY_CONFIG_TARGET=${line#*=} ;;
    esac
  done <"$STATE_FILE"
  return 0
}

# sync_restore_file_like SRC DST
# Atomically replace DST with SRC contents, preserving DST mode and using
# root:www-data ownership when running as root (keeps deploy-config restrictive).
sync_restore_file_like() { # sync_restore_file_like SRC DST
  local src=$1 dst=$2 mode dir tmp
  [[ -f "$src" && ! -L "$src" ]] || return 1
  dir=$(dirname "$dst")
  [[ -d "$dir" && ! -L "$dir" ]] || return 1
  mode=$(stat -c '%a' "$dst" 2>/dev/null || printf '0440')
  tmp=$(umask 077; mktemp "$dir/.site-sync-restore.XXXXXX") || return 1
  if ! { cat "$src" >"$tmp" && chmod "$mode" "$tmp"; }; then rm -f "$tmp"; return 1; fi
  if [[ ${EUID:-$(id -u)} -eq 0 ]]; then chown root:www-data "$tmp" || { rm -f "$tmp"; return 1; }; fi
  mv -f "$tmp" "$dst" || { rm -f "$tmp"; return 1; }
}

# sync_cleanup
# EXIT/INT/TERM trap: restore a still-held deploy-config.php before a transaction
# starts, remove unfinished state if no changes started, and always remove the
# private temp work directory. After changes start, state/maintenance/backups are
# deliberately kept for recovery rather than hiding an incomplete operation.
sync_cleanup() {
  local rc=$?
  trap - EXIT INT TERM
  if (( HOLD_RESTORE_NEEDED )) && [[ -f "$HOLD_ORIG" && -n "$HOLD_TARGET" ]]; then
    sync_restore_file_like "$HOLD_ORIG" "$HOLD_TARGET" >/dev/null 2>&1 || true
    HOLD_RESTORE_NEEDED=0
  fi
  if (( ! TRANSACTION_STARTED && ! FINALIZED )); then
    rm -f "$STATE_FILE"
    if (( HOLD_RESTORE_NEEDED == 0 )); then rm -f "$HOLD_ORIG"; fi
  fi
  [[ -n "$WORK_DIR" ]] && rm -rf "$WORK_DIR"
  exit "$rc"
}

# sync_set_deploy_disabled FILE true|false
# Atomically rewrite exactly one define('DISABLED', false|true); line in the
# target deploy-config.php (sibling temp file, PHP lint, original mode/owner,
# rename). Fails closed if the marker is missing or duplicated.
sync_set_deploy_disabled() {
  local file=$1 value=$2 tmp mode
  [[ -f "$file" && ! -L "$file" ]] || die "deploy config is not a regular file: $file"
  [[ "$value" == true || "$value" == false ]] || die "invalid DISABLED value"
  mode=$(stat -c '%a' "$file") || die "cannot stat $file"
  tmp=$(umask 077; mktemp "$(dirname "$file")/.deploy-config.XXXXXX") || die "cannot create temporary deploy config"
  if ! php -r '
	$f = $argv[1]; $v = $argv[2]; $out = $argv[3]; $q = chr(39);
	$s = file_get_contents($f);
	if ($s === false) exit(2);
	$oldf = "define({$q}DISABLED{$q}, false);";
	$oldt = "define({$q}DISABLED{$q}, true);";
	$new = "define({$q}DISABLED{$q}, {$v});";
	if (substr_count($s, $oldf) + substr_count($s, $oldt) !== 1) exit(3);
	if (file_put_contents($out, str_replace(array($oldf, $oldt), $new, $s)) === false) exit(4);
  ' "$file" "$value" "$tmp"; then
    rm -f "$tmp"
    die "cannot update DISABLED in $file"
  fi
  if ! php -l "$tmp" >/dev/null 2>&1; then rm -f "$tmp"; die "updated deploy config failed PHP lint"; fi
  chmod "$mode" "$tmp"
  if [[ ${EUID:-$(id -u)} -eq 0 ]]; then chown root:www-data "$tmp" || { rm -f "$tmp"; die "cannot set owner on $file"; }; fi
  mv -f "$tmp" "$file"
}

# sync_restore_hold_config
# Restore the original deploy-config.php saved for the partial hold and clear the
# hold flag. No-op without a hold; returns 1 if restore fails.
sync_restore_hold_config() {
  (( HOLD_RESTORE_NEEDED )) || return 0
  [[ -f "$HOLD_ORIG" ]] || return 1
  sync_restore_file_like "$HOLD_ORIG" "$HOLD_TARGET" || return 1
  HOLD_RESTORE_NEEDED=0
}

# sync_abort_partial_hold
# Cancel a launch before any data/code change: restore deploy-config, remove
# state and hold backup, report the target was not changed, and exit.
sync_abort_partial_hold() {
  sync_restore_hold_config || die "could not restore the original deploy-config.php; restore it from $HOLD_ORIG"
  rm -f "$STATE_FILE" "$HOLD_ORIG"
  log_msg "Launch aborted; the target was not changed."
  exit 0
}

# sync_interactive_select
# No-argument mode: prompt for the action (launch, sync, status or abort) and, for
# launch/sync, the source and target environments. Each answer is validated and
# re-prompted until valid; EOF aborts with an error. Sets OP and, for launch/sync,
# SOURCE_ENV and TARGET_ENV. status/abort return immediately without asking for
# environments because they do not act on a particular pair.
sync_interactive_select() {
  local action source target answer
  while :; do
    printf 'Action (launch/sync/status/abort): '
    read -r answer || die "input ended before an action was entered"
    case "$answer" in launch|sync|status|abort) break ;; esac
    printf 'Please enter launch, sync, status or abort\n' >&2
  done
  action=$answer
  OP=$action
  case "$OP" in
    status|abort) return 0 ;;
  esac
  while :; do
    printf 'Source environment (development/staging/production): '
    read -r answer || die "input ended before a source environment was entered"
    sync_env_is_valid "$answer" && break
    printf 'Invalid source environment\n' >&2
  done
  source=$answer
  while :; do
    printf 'Target environment (development/staging/production): '
    read -r answer || die "input ended before a target environment was entered"
    sync_env_is_valid "$answer" && break
    printf 'Invalid target environment\n' >&2
  done
  target=$answer
  SOURCE_ENV=$source
  TARGET_ENV=$target
}

# sync_cmd_status
# Print saved session operation/envs/phase/backup/deploy path, or report no session.
sync_cmd_status() {
  if ! sync_load_state; then log_msg "No active site-sync session."; return 0; fi
  printf 'Operation: %s\nSource: %s\nTarget: %s\nPhase: %s\nBackup: %s\nDeploy config: %s\n' \
    "$ST_OPERATION" "$ST_SOURCE_ENV" "$ST_TARGET_ENV" "$ST_PHASE" "${ST_BACKUP_DIR:-none}" "${ST_DEPLOY_CONFIG_TARGET:-none}"
}

# sync_cmd_abort
# Clear a partial hold (hold/verified): restore deploy-config, remove state and
# hold backup, leave site unchanged. Other phases are refused for safety.
sync_cmd_abort() {
  sync_acquire_lock
  if ! sync_load_state; then log_msg "No active site-sync session."; exit 0; fi
  if [[ "$ST_PHASE" == hold || "$ST_PHASE" == verified ]]; then
    if [[ -n "$ST_DEPLOY_CONFIG_TARGET" && -f "$HOLD_ORIG" ]]; then
      sync_restore_file_like "$HOLD_ORIG" "$ST_DEPLOY_CONFIG_TARGET" || die "cannot restore $ST_DEPLOY_CONFIG_TARGET from $HOLD_ORIG"
    fi
    rm -f "$STATE_FILE" "$HOLD_ORIG"
    log_msg "Aborted partial launch hold; the target was not changed."
    exit 0
  fi
  die "session is in phase '$ST_PHASE'; not aborting automatically (backups: ${ST_BACKUP_DIR:-unknown})"
}

# sync_main
# Parse args (or interactive prompts), validate envs/direction, acquire lock,
# discover existing vhost/wp-secrets/deploy-config settings, run sync_preflight, then
# perform merge confirmation (every launch), action warning/preview, production-
# only webhook hold + maintenance, backup, DB/files/URL rewrite, deploy CLI for
# both launch and sync, validation keep/rollback.
sync_main() {
  local src_rank target_rank source_site target_site source_public target_public

  trap 'sync_cleanup' EXIT
  trap 'exit 130' INT
  trap 'exit 143' TERM

  if [[ $# -eq 0 ]]; then
    sync_interactive_select
    case "$OP" in
      status) sync_cmd_status; exit 0 ;;
      abort) sync_cmd_abort ;;
    esac
  else
    OP=$1
    case "$OP" in
      status) sync_cmd_status; exit 0 ;;
      abort) sync_cmd_abort ;;
      launch|sync) [[ $# -eq 3 ]] || { sync_usage; exit 2; }; SOURCE_ENV=$2; TARGET_ENV=$3 ;;
      *) sync_usage; exit 2 ;;
    esac
  fi

  sync_env_is_valid "$SOURCE_ENV" || die "invalid source environment: $SOURCE_ENV"
  sync_env_is_valid "$TARGET_ENV" || die "invalid target environment: $TARGET_ENV"
  [[ "$SOURCE_ENV" != "$TARGET_ENV" ]] || die "source and target environments must differ"
  src_rank=$(sync_env_rank "$SOURCE_ENV")
  target_rank=$(sync_env_rank "$TARGET_ENV")
  if [[ "$OP" == launch ]]; then
    (( src_rank < target_rank )) || die "invalid direction for launch: source must be lower than target"
  else
    (( src_rank > target_rank )) || die "invalid direction for sync: source must be higher than target"
  fi

  sync_acquire_lock
  sync_load_site_config
  sync_resolve_site_config
  sync_discover_environments
  source_site=${SITE_DIR[$SOURCE_ENV]}
  target_site=${SITE_DIR[$TARGET_ENV]}
  source_public="$source_site/public_html"
  target_public="$target_site/public_html"
  sync_preflight "$source_site" "$target_site"
  sync_check_disk_space "$source_site" "$target_site"
  SESSION_ID="$(date +%Y%m%d%H%M%S)-$$"
  WORK_DIR=$(mktemp -d "${TMPDIR:-/tmp}/lyquix.XXXXXX") || die "cannot create temporary work directory"

  if [[ "$OP" == launch ]]; then
    log_msg "Starting launch: $SOURCE_ENV -> $TARGET_ENV"
    # The merge/commit/proceed confirmations are identical for every launch
    # target. Only a production launch also disables the target webhook during
    # the merge so the site stays untouched until the maintenance window.
    if sync_maintenance_needed; then
      log_msg "Production launch: disabling target webhook deployment while the code merge is prepared (site stays live)."
      HOLD_TARGET="$target_public/deploy-config.php"
      install -d -m 700 "$STATE_DIR" 2>/dev/null || true
      chmod 700 "$STATE_DIR" 2>/dev/null || true
      cp -p "$HOLD_TARGET" "$HOLD_ORIG" || die "cannot back up target deploy-config.php"
      chmod 600 "$HOLD_ORIG"
      HOLD_RESTORE_NEEDED=1
      if ! sync_set_deploy_disabled "$HOLD_TARGET" true; then
        HOLD_RESTORE_NEEDED=0
        rm -f "$HOLD_ORIG"
        die "could not disable target webhook deployment"
      fi
      sync_write_state hold ""
    else
      log_msg "No maintenance or deploy hold is required for a $TARGET_ENV launch."
      sync_write_state ready ""
    fi

    log_msg "Merge the code into branch '$TARGET_BRANCH' for $TARGET_ENV."
    if sync_maintenance_needed; then
      log_msg "The webhook will be blocked by DISABLED while deployment is on hold."
    fi
    if ! ask_yes_no "Has the merge been pushed to branch '$TARGET_BRANCH'?" n; then
      sync_abort_partial_hold
    fi

    log_msg "Fetching latest commit for branch '$TARGET_BRANCH' from the target Git checkout..."
    sync_fetch_target_commit "$target_site"
    log_msg "Latest commit on $TARGET_BRANCH: $TARGET_COMMIT $TARGET_SUBJECT"
    if ! ask_yes_no "Is this the correct commit to launch?" n; then
      sync_abort_partial_hold
    fi
    sync_write_state verified ""
    sync_show_action_warning "$source_site" "$target_site"
    log_msg "Ready to finish launch into $TARGET_ENV."
    if ! ask_yes_no "Proceed with backup, data sync and code deployment?" n; then
      sync_abort_partial_hold
    fi
  else
    log_msg "Starting sync: $SOURCE_ENV -> $TARGET_ENV"
    sync_write_state ready ""
    sync_fetch_target_commit "$target_site"
    sync_show_action_warning "$source_site" "$target_site"
  fi

  if sync_maintenance_needed; then
    sync_enter_maintenance || die "cannot enter maintenance mode; target was not changed"
  fi
  if ! sync_create_backup "$target_site" "$target_public"; then
    if (( MAINT_ACTIVE )); then sync_leave_maintenance >/dev/null 2>&1 || true; fi
    sync_restore_hold_config >/dev/null 2>&1 || true
    rm -f "$STATE_FILE" "$HOLD_ORIG"
    FINALIZED=1
    die "could not back up target; target was not changed"
  fi
  sync_write_state maintenance "$BACKUP_DIR"
  TRANSACTION_STARTED=1

  # Run the before hooks, dump/import the database, rewrite URLs, copy files, deploy and run after hooks.
  _sync_finish_transaction() {
    sync_run_hook_phase before "${EFFECTIVE_BEFORE[@]}" || return 1
    if [[ "$EFFECTIVE_DB_MODE" == all ]]; then
      sync_dump_db "$SOURCE_ENV" "$WORK_DIR/source.sql" || return 1
    else
      sync_dump_db "$SOURCE_ENV" "$WORK_DIR/source.sql" "${SELECTED_TABLES[@]}" || return 1
    fi
    sync_import_db "$TARGET_ENV" "$WORK_DIR/source.sql" || return 1
    sync_rewrite_urls "$SOURCE_ENV" "$TARGET_ENV" "$target_public" || return 1
    sync_copy_files "$source_public" "$target_public" "$target_site" || return 1
    sync_restore_hold_config || return 1
    sync_run_deploy "$target_public" "$TARGET_BRANCH" || return 1
    sync_run_hook_phase after "${EFFECTIVE_AFTER[@]}" || return 1
    return 0
  }

  if ! _sync_finish_transaction; then
    log_error "launch/sync failed; restoring target pre-operation state"
    if sync_restore_backup "$target_site" "$target_public"; then
      if (( MAINT_ACTIVE )) && ! sync_leave_maintenance; then
        die "$OP failed and maintenance could not be removed; backups: $BACKUP_DIR"
      fi
      rm -f "$STATE_FILE" "$HOLD_ORIG"
      FINALIZED=1
      TRANSACTION_STARTED=0
      die "$OP failed; the target was rolled back and left unchanged"
    fi
    die "$OP failed and rollback did not complete; maintenance remains in place; backups: $BACKUP_DIR"
  fi

  if (( MAINT_ACTIVE )); then sync_leave_maintenance; fi
  sync_write_state live "$BACKUP_DIR"

  log_msg "Site is live. Validate ${URL[$TARGET_ENV]} and answer whether to keep the changes."
  log_msg "Keep the changes if validation passes; answer no to roll back."
  if ask_yes_no "Keep the changes? (answer no to roll back)" y; then
    rm -f "$STATE_FILE" "$HOLD_ORIG"
    FINALIZED=1
    TRANSACTION_STARTED=0
    HOLD_RESTORE_NEEDED=0
    log_msg "$OP complete. Pre-operation backups retained in $BACKUP_DIR"
    exit 0
  fi

  log_msg "Rolling back $OP to the pre-operation state..."
  if sync_maintenance_needed; then
    if ! sync_enter_maintenance; then die "cannot enter maintenance for rollback; backups remain in $BACKUP_DIR"; fi
  fi
  if ! sync_restore_backup "$target_site" "$target_public"; then
    die "rollback failed; backups remain in $BACKUP_DIR"
  fi
  if (( MAINT_ACTIVE )); then
    if ! sync_leave_maintenance; then die "rollback data restored but maintenance could not be removed; backups remain in $BACKUP_DIR"; fi
  fi
  rm -f "$STATE_FILE" "$HOLD_ORIG"
  FINALIZED=1
  TRANSACTION_STARTED=0
  HOLD_RESTORE_NEEDED=0
  log_msg "$OP rolled back. Backups retained in $BACKUP_DIR"
}
