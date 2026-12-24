#!/bin/bash
# Version: 6.0.0
#
# site-sync.sh - launch code+data to a higher environment or sync data downward.
#
# Usage:
#   site-sync.sh launch SOURCE_ENV TARGET_ENV   # data + code promotion (development -> staging -> production)
#   site-sync.sh sync SOURCE_ENV TARGET_ENV     # data refresh (production -> staging -> development)
#   site-sync.sh                                # interactive: prompts for action (launch/sync/status/abort), then source and target for launch/sync
#   site-sync.sh status                         # show a leftover partial-hold session
#   site-sync.sh abort                          # clear a partial launch hold before finishing
#
# Direction validation:
#   env_rank: development=1 < staging=2 < production=3.
#   launch requires source_rank < target_rank (development -> staging -> production).
#   sync requires source_rank > target_rank (production -> staging -> development).
#
# No site-specific credential file is required. The script reads the server's existing settings:
#   - enabled Apache vhosts: WPCONFIG_ENVNAME, DocumentRoot, ServerName / WPCONFIG_CANONICAL_HOST;
#   - the environment's public_html/wp-secrets.php (decrypted with /etc/lyquix/wpcli.env) for DB_NAME;
#   - /root/.my.cnf for MySQL admin dump/import credentials;
#   - the target's public_html/deploy-config.php for the branch name;
#   - WP-CLI (wp) when the target has wp-config.php.
# Optional override rules and hooks come from /etc/lyquix/site-sync.env (root-owned
# 0600/0400, parsed as data): cumulative INCLUDE or EXCLUDE rules for DB tables and
# public_html files scoped by action/source/target sections, plus BEFORE_MIGRATION
# and AFTER_MIGRATION scripts in [default]. Include and exclude cannot be mixed per
# category. If the file is absent all tables and public_html are processed and no
# hooks run.
#
# Full maintenance is used only for a launch into production. It works by renaming the static
# templates/24.04/apache2/maintenance.conf.tpl file between maintenance.conf.disabled and maintenance.conf
# (IncludeOptional in the production vhost), validating Apache, and reloading gracefully. Static
# assets remain available; PHP and dynamic routes receive the generic 503 maintenance page.
# Staging/development launches and all sync operations do not enter maintenance.
#
# Only a production launch disables the target deploy-config.php webhook while the code merge is
# prepared, then enters full maintenance. Staging/development launches and all sync operations skip
# both the hold and maintenance. Every operation backs up the target, imports the source database,
# rewrites WordPress URLs, mirrors the entire source public_html, invokes deploy.php in CLI
# mode as www-data for both launch and sync, and asks whether to keep the result or roll back. There is no
# default protected-file list; code deployment restores the target branch after the full copy.
# A lock serializes operations; state and backups are root-only.

# Authorized entry point for the library guard.
LYQUIX_ENTRYPOINT=1

set -Eeuo pipefail

LIB_DIR="${LIB_DIR:-/usr/local/lib/lyquix}"
[[ -r "$LIB_DIR/shared/common.sh" ]] || { echo "Missing $LIB_DIR/shared/common.sh, run lamp-ubuntu.sh first" >&2; exit 1; }
. "$LIB_DIR/shared/common.sh"
trap trap_err ERR

require_root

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

# usage
# Print command-line synopsis to stderr for invalid argument counts/actions.
usage() {
  cat >&2 <<'EOF'
Usage: site-sync.sh launch|sync SOURCE_ENV TARGET_ENV
       site-sync.sh
       site-sync.sh status
       site-sync.sh abort
Environments: development, staging, production
EOF
}

# env_rank
# Numeric ordering used only for direction validation:
#   development = 1 < staging = 2 < production = 3.
# launch requires source_rank < target_rank, i.e. development -> staging ->
# production (upward). sync requires source_rank > target_rank, i.e.
# production -> staging -> development (downward).
env_rank() {
  case "$1" in
    development) printf '1' ;;
    staging) printf '2' ;;
    production) printf '3' ;;
    *) return 1 ;;
  esac
}

# env_is_valid NAME
# Return 0 when NAME is development, staging or production.
env_is_valid() { [[ "$1" == development || "$1" == staging || "$1" == production ]]; }

# url_host URL
# Print the host part of an http(s) URL (scheme and path removed).
url_host() {
  local u=${1#*://}
  printf '%s' "${u%%/*}"
}

# maintenance_needed
# True only for a launch into production; the sole case that uses maintenance
# and the temporary webhook DISABLED hold.
maintenance_needed() { [[ "$OP" == launch && "$TARGET_ENV" == production ]]; }

# acquire_lock
# Take a non-blocking exclusive flock on LOCK_FILE as fd 9 for this process so
# concurrent launch/sync/abort runs cannot race DB, files, deploy or Apache changes.
acquire_lock() {
  local dir
  dir=$(dirname "$LOCK_FILE")
  if [[ ! -d "$dir" ]]; then mkdir -p "$dir" 2>/dev/null || true; fi
  exec 9>"$LOCK_FILE" || die "cannot open lock file $LOCK_FILE"
  flock -n 9 || die "another site-sync operation is already running"
  if declare -F migrate_lock_active >/dev/null 2>&1 && migrate_lock_active; then
    die "a site migration operation is active; wait for it to finish before running site-sync.sh"
  fi
}

# write_state PHASE [BACKUP_DIR]
# Atomically write the private 0600 session state file under STATE_DIR with the
# phase, operation, source/target envs, backup directory and held deploy config.
write_state() {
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

# load_state
# Parse STATE_FILE into ST_* variables without sourcing it; returns 1 if absent.
load_state() {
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

# restore_file_like SRC DST
# Atomically replace DST with SRC contents, preserving DST mode and using
# root:www-data ownership when running as root (keeps deploy-config restrictive).
restore_file_like() { # restore_file_like SRC DST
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

# cleanup
# EXIT/INT/TERM trap: restore a still-held deploy-config.php before a transaction
# starts, remove unfinished state if no changes started, and always remove the
# private temp work directory. After changes start, state/maintenance/backups are
# deliberately kept for recovery rather than hiding an incomplete operation.
cleanup() {
  local rc=$?
  trap - EXIT INT TERM
  if (( HOLD_RESTORE_NEEDED )) && [[ -f "$HOLD_ORIG" && -n "$HOLD_TARGET" ]]; then
    restore_file_like "$HOLD_ORIG" "$HOLD_TARGET" >/dev/null 2>&1 || true
    HOLD_RESTORE_NEEDED=0
  fi
  if (( ! TRANSACTION_STARTED && ! FINALIZED )); then
    rm -f "$STATE_FILE"
    if (( HOLD_RESTORE_NEEDED == 0 )); then rm -f "$HOLD_ORIG"; fi
  fi
  [[ -n "$WORK_DIR" ]] && rm -rf "$WORK_DIR"
  exit "$rc"
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

# set_deploy_disabled FILE true|false
# Atomically rewrite exactly one define('DISABLED', false|true); line in the
# target deploy-config.php (sibling temp file, PHP lint, original mode/owner,
# rename). Fails closed if the marker is missing or duplicated.
set_deploy_disabled() {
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

# restore_hold_config
# Restore the original deploy-config.php saved for the partial hold and clear the
# hold flag. No-op without a hold; returns 1 if restore fails.
restore_hold_config() {
  (( HOLD_RESTORE_NEEDED )) || return 0
  [[ -f "$HOLD_ORIG" ]] || return 1
  restore_file_like "$HOLD_ORIG" "$HOLD_TARGET" || return 1
  HOLD_RESTORE_NEEDED=0
}

# abort_partial_hold
# Cancel a launch before any data/code change: restore deploy-config, remove
# state and hold backup, report the target was not changed, and exit.
abort_partial_hold() {
  restore_hold_config || die "could not restore the original deploy-config.php; restore it from $HOLD_ORIG"
  rm -f "$STATE_FILE" "$HOLD_ORIG"
  log_msg "Launch aborted; the target was not changed."
  exit 0
}

# --- Existing settings discovery ---------------------------------------------

# discover_environments
# Read enabled Apache vhosts to discover each environment's SITE_DIR and URL.
# Every vhost must set WPCONFIG_ENVNAME; DocumentRoot under
# WEB_ROOT/<domain>/public_html gives the site directory, and ServerName or
# WPCONFIG_CANONICAL_HOST gives the https base URL. Dies if an environment is
# missing or vhosts conflict on DocumentRoot.
discover_environments() {
  local f env docroot server canon host site_dir found_any=0
  VHOST_FILES=()
  VHOST_ENVS=()
  SITE_DIR=()
  URL=()
  URL_HOST=()
  [[ -d "$SITES_ENABLED_DIR" && ! -L "$SITES_ENABLED_DIR" ]] || die "Apache sites-enabled directory not found: $SITES_ENABLED_DIR"
  shopt -s nullglob
  for f in "$SITES_ENABLED_DIR"/*.conf; do
    [[ -f "$f" ]] || continue
    found_any=1
    env=$(sed -nE 's/^[[:space:]]*SetEnv[[:space:]]+WPCONFIG_ENVNAME[[:space:]]+([a-z]+)[[:space:]]*$/\1/p' "$f" | head -n 1)
    [[ -n "$env" ]] || die "vhost $f does not set SetEnv WPCONFIG_ENVNAME (production|staging|development)"
    env_is_valid "$env" || die "vhost $f sets invalid WPCONFIG_ENVNAME: $env"
    VHOST_FILES+=("$f")
    VHOST_ENVS+=("$env")

    docroot=$(sed -nE 's/^[[:space:]]*DocumentRoot[[:space:]]+([^[:space:]]+).*/\1/p' "$f" | head -n 1)
    [[ -n "$docroot" ]] || continue
    docroot=${docroot%/}
    [[ "$docroot" == "$WEB_ROOT/"* && "$docroot" == */public_html ]] || continue
    site_dir=${docroot%/public_html}
    if [[ -n "${SITE_DIR[$env]:-}" && "${SITE_DIR[$env]}" != "$site_dir" ]]; then
      die "conflicting DocumentRoot for $env environment: ${SITE_DIR[$env]} and $site_dir"
    fi
    SITE_DIR[$env]=$site_dir

    server=$(sed -nE 's/^[[:space:]]*ServerName[[:space:]]+([^[:space:]]+).*/\1/p' "$f" | head -n 1)
    canon=$(sed -nE 's/^[[:space:]]*SetEnv[[:space:]]+WPCONFIG_CANONICAL_HOST[[:space:]]+([^[:space:]]+).*/\1/p' "$f" | head -n 1)
    host=${canon:-$server}
    if [[ -z "${URL[$env]:-}" && -n "$host" ]]; then
      URL_HOST[$env]=$host
      URL[$env]="https://$host"
    fi
  done
  (( found_any )) || die "no enabled Apache vhosts found in $SITES_ENABLED_DIR"
  for env in development staging production; do
    [[ -n "${SITE_DIR[$env]:-}" ]] || die "no enabled Apache vhost found for $env with DocumentRoot under $WEB_ROOT"
    [[ -n "${URL[$env]:-}" ]] || die "no ServerName or WPCONFIG_CANONICAL_HOST found for $env"
  done
}

# preflight_production_vhosts
# Every production vhost (including vanity and SSL vhosts) must include
# MAINTENANCE_CONF because a production launch activates maintenance there.
preflight_production_vhosts() {
  local i found=0
  for i in "${!VHOST_FILES[@]}"; do
    [[ "${VHOST_ENVS[$i]}" == production ]] || continue
    found=$((found + 1))
    grep -qF "IncludeOptional $MAINTENANCE_CONF" "${VHOST_FILES[$i]}" \
      || die "production vhost ${VHOST_FILES[$i]} does not include $MAINTENANCE_CONF (add IncludeOptional inside the VirtualHost)"
  done
  (( found > 0 )) || die "no enabled production vhost found"
}

# verify_mysql_admin_cnf
# Verify MYSQL_CNF_FILE is a regular non-symlink owned by root:root (or current
# user in unprivileged tests) with mode 0600/0400. mysql/mysqldump use this
# existing admin option file directly; passwords never appear in argv or logs.
verify_mysql_admin_cnf() {
  local file=$1 meta expected mode
  [[ -e "$file" ]] || die "MySQL admin credentials not found: $file"
  [[ -f "$file" && ! -L "$file" ]] || die "$file must be a regular file"
  meta=$(stat -c '%U:%G %a' "$file" 2>/dev/null) || die "cannot inspect $file"
  expected="root:root"
  [[ ${EUID:-$(id -u)} -eq 0 ]] || expected="$(id -un):$(id -gn)"
  mode=${meta##* }
  [[ "${meta% *}" == "$expected" ]] || die "$file must be owned by $expected"
  [[ "$mode" == 600 || "$mode" == 400 ]] || die "$file must be mode 0600 or 0400"
}

# read_wp_secret FILE ENV FIELD
# Load existing wp-secrets.php through PHP with WPCONFIG_ENVNAME set, loading
# WPCONFIG_ENCKEY/IV from WPCLI_ENV_FILE or /etc/lyquix/wpcli.env like WP-CLI.
# Prints the requested field (DB_NAME) or returns nonzero.
read_wp_secret() { # read_wp_secret FILE ENV FIELD
  local file=$1 env=$2 field=$3
  [[ -f "$file" && -r "$file" ]] || return 1
  env WPCONFIG_ENVNAME="$env" php -r '
	$env_file = getenv("WPCLI_ENV_FILE") ?: "/etc/lyquix/wpcli.env";
	if (is_readable($env_file)) {
		$ini = parse_ini_file($env_file);
		if (is_array($ini)) foreach ($ini as $k => $v) if (getenv($k) === false) putenv("$k=$v");
	}
	require $argv[1];
	if (!isset($_WP_SECRETS[$argv[2]]) || $_WP_SECRETS[$argv[2]] === "") exit(3);
	echo $_WP_SECRETS[$argv[2]];
  ' "$file" "$field"
}

# read_deploy_branch FILE ENV
# Load existing deploy-config.php with WPCONFIG_ENVNAME set and print the first
# entry of its serialized BRANCH constant for deploy.php --branch.
read_deploy_branch() { # read_deploy_branch FILE ENV
  local file=$1 env=$2
  [[ -f "$file" && -r "$file" ]] || return 1
  env WPCONFIG_ENVNAME="$env" php -r '
	require $argv[1];
	$value = defined("BRANCH") ? BRANCH : "";
	$b = @unserialize($value);
	if (is_array($b) && isset($b[0]) && $b[0] !== "") { echo $b[0]; exit(0); }
	if (is_string($value) && $value !== "") { echo $value; exit(0); }
	exit(3);
  ' "$file"
}

# fetch_target_commit TARGET_SITE
# Fetch the configured target branch into the target Git checkout as www-data and
# resolve its latest commit and short subject. Sets TARGET_COMMIT and TARGET_SUBJECT;
# dies if the fetch or resolution fails. Used for the confirmation display, preview
# and deployment context.
fetch_target_commit() {
  local target_site=$1
  if ! runuser -u www-data -- git --git-dir="$target_site/git/.git" --work-tree="$target_site/git/" fetch --tags origin "+refs/heads/$TARGET_BRANCH:refs/remotes/origin/$TARGET_BRANCH" >/dev/null 2>&1; then
    die "failed to fetch branch $TARGET_BRANCH from target Git checkout"
  fi
  TARGET_COMMIT=$(runuser -u www-data -- git --git-dir="$target_site/git/.git" --work-tree="$target_site/git/" rev-parse "refs/remotes/origin/$TARGET_BRANCH") \
    || die "cannot resolve branch $TARGET_BRANCH commit"
  TARGET_SUBJECT=$(runuser -u www-data -- git --git-dir="$target_site/git/.git" --work-tree="$target_site/git/" log -1 --pretty=format:'%h %s' "refs/remotes/origin/$TARGET_BRANCH") \
    || die "cannot read branch $TARGET_BRANCH commit"
}

# show_final_file_preview SOURCE_SITE TARGET_SITE OLD_VERSION
# Build the effective final public_html file set read-only:
#   1. start with ALL current target files (copy never deletes; target-only files
#      and excluded/non-included target files stay),
#   2. selected source public_html files overwrite/add (all minus exclude
#      patterns, or only include-matched paths),
#   3. overlay target branch tracked files/deletions from the target commit
#      (deploy.php deletes tracked files removed in the repo).
# Compare final vs current target and print one combined added/modified/deleted
# preview (rsync-style size+mtime quick check, plus git code changes). Never writes.
show_final_file_preview() {
  local source_site=$1 target_site=$2 old_version=$3
  local src_public="$source_site/public_html" dst_public="$target_site/public_html"
  local rel size mtime path status extra meta
  local -A cur=() final=() branch_files=() code_status=()
  local -a added=() modified=() deleted=()

  while IFS=$'\t' read -r rel size mtime; do
    [[ -n "$rel" ]] && cur["$rel"]="$size:$mtime"
  done < <(cd "$dst_public" && find . \( -type f -o -type l \) -printf '%P\t%s\t%T@\n' | sort)

  # Copy semantics: every current target file remains unless overwritten by a
  # selected source file or by deploy.php (tracked code overlay) below.
  for rel in "${!cur[@]}"; do final["$rel"]="${cur[$rel]}"; done

  # Selected source files overwrite/add in final.
  while IFS=$'\t' read -r rel size mtime; do
    [[ -n "$rel" ]] || continue
    if [[ "$EFFECTIVE_FILES_MODE" == include ]] && ! file_matches_any "$rel" "${EFFECTIVE_FILES_PATTERNS[@]}"; then
      continue
    fi
    if [[ "$EFFECTIVE_FILES_MODE" == exclude ]] && file_matches_any "$rel" "${EFFECTIVE_FILES_PATTERNS[@]}"; then
      continue
    fi
    final["$rel"]="$size:$mtime"
  done < <(cd "$src_public" && find . \( -type f -o -type l \) -printf '%P\t%s\t%T@\n' | sort)

  # Code deploy overlay (target branch commit replaces tracked code files).
  local tree_list="" diff_list=""
  if [[ -n "$TARGET_COMMIT" ]] && tree_list=$(runuser -u www-data -- git --git-dir="$target_site/git/.git" --work-tree="$target_site/git/" ls-tree -r --name-only "$TARGET_COMMIT" 2>/dev/null); then
    while IFS= read -r path; do
      [[ -n "$path" ]] && branch_files["$path"]=1
    done <<<"$tree_list"
    if [[ -n "$old_version" ]] && diff_list=$(runuser -u www-data -- git --no-pager --git-dir="$target_site/git/.git" --work-tree="$target_site/git/" diff --name-status "$old_version" "$TARGET_COMMIT" 2>/dev/null); then
      while IFS=$'\t' read -r status path extra; do
        [[ -n "$status" ]] || continue
        case "$status" in
          A*) code_status["$path"]="A" ;;
          M*) code_status["$path"]="M" ;;
          D*) code_status["$path"]="D" ;;
          R*|C*)
            [[ -n "$path" ]] && code_status["$path"]="D"
            [[ -n "$extra" ]] && code_status["$extra"]="A"
            ;;
        esac
      done <<<"$diff_list"
    fi
    for path in "${!branch_files[@]}"; do
      status=${code_status[$path]:-}
      case "$status" in
        D) unset 'final[$path]' ;;
        A) final["$path"]="__CODE_ADDED__" ;;
        M) final["$path"]="__CODE_MODIFIED__" ;;
        *)
          if [[ -n "${cur[$path]:-}" ]]; then final["$path"]="${cur[$path]}"; else final["$path"]="__CODE_ADDED__"; fi
          ;;
      esac
    done
    for path in "${!code_status[@]}"; do
      [[ "${code_status[$path]}" == D ]] && unset 'final[$path]'
    done
  fi

  for rel in "${!final[@]}"; do
    meta=${final[$rel]}
    if [[ -z "${cur[$rel]:-}" ]]; then
      added+=("$rel")
    elif [[ "$meta" == "__CODE_MODIFIED__" || "$meta" == "__CODE_ADDED__" ]]; then
      modified+=("$rel")
    elif [[ "$meta" != "${cur[$rel]}" ]]; then
      modified+=("$rel")
    fi
  done
  for rel in "${!cur[@]}"; do
    [[ -z "${final[$rel]:-}" ]] && deleted+=("$rel")
  done
  if (( ${#added[@]} )); then mapfile -t added < <(printf '%s\n' "${added[@]}" | sort); fi
  if (( ${#modified[@]} )); then mapfile -t modified < <(printf '%s\n' "${modified[@]}" | sort); fi
  if (( ${#deleted[@]} )); then mapfile -t deleted < <(printf '%s\n' "${deleted[@]}" | sort); fi

  log_msg "  Final public_html changes (current target -> final target):"
  log_msg "    Added: ${#added[@]}"
  for path in "${added[@]}"; do log_msg "      + $path"; done
  log_msg "    Modified: ${#modified[@]}"
  for path in "${modified[@]}"; do log_msg "      ~ $path"; done
  log_msg "    Deleted: ${#deleted[@]}"
  for path in "${deleted[@]}"; do log_msg "      - $path"; done
  if (( ${#added[@]} + ${#modified[@]} + ${#deleted[@]} == 0 )); then
    log_msg "      (no public_html changes)"
  fi
}

# show_action_warning SOURCE_SITE TARGET_SITE
# Print the destructive-action warning and effective resolved plan before any
# change: exact database include/exclude tables, exact file include/exclude
# patterns, hooks, code deploy branch/commit, maintenance use, and one combined
# final public_html changes preview. No references to config scope internals or
# a separate matched-rules section.
show_action_warning() {
  local source_site=$1 target_site=$2
  local source_public="$source_site/public_html" target_public="$target_site/public_html"
  local old_version=""
  local pat
  local -a hook
  if [[ -f "$target_public/VERSION" ]]; then old_version=$(tr -d '\n' <"$target_public/VERSION"); fi

  log_msg "WARNING: review the planned changes before continuing:"
  log_msg "  Operation: $OP $SOURCE_ENV -> $TARGET_ENV"
  log_msg "  Database:"
  log_msg "    Replace target database '${DB_NAME[$TARGET_ENV]}' from source database '${DB_NAME[$SOURCE_ENV]}'"
  case "$EFFECTIVE_DB_MODE" in
    all)
      log_msg "    Tables: all source tables (${#SELECTED_TABLES[@]}): ${SELECTED_TABLES[*]}"
      ;;
    include)
      log_msg "    Tables: INCLUDE rules: ${EFFECTIVE_DB_PATTERNS[*]}"
      log_msg "    Selected tables (${#SELECTED_TABLES[@]}): ${SELECTED_TABLES[*]}"
      if (( ${#EXCLUDED_TABLES[@]} > 0 )); then log_msg "    Not included (${#EXCLUDED_TABLES[@]}): ${EXCLUDED_TABLES[*]}"; fi
      ;;
    exclude)
      log_msg "    Tables: ALL EXCEPT rules: ${EFFECTIVE_DB_PATTERNS[*]}"
      if (( ${#EXCLUDED_TABLES[@]} > 0 )); then log_msg "    Excluded tables (${#EXCLUDED_TABLES[@]}): ${EXCLUDED_TABLES[*]}"; fi
      log_msg "    Selected tables (${#SELECTED_TABLES[@]}): ${SELECTED_TABLES[*]}"
      ;;
  esac

  log_msg "  Files: COPY source public_html '$source_public' -> target public_html '$target_public'"
  case "$EFFECTIVE_FILES_MODE" in
    all)
      log_msg "    Copy all source files, overwriting matching target files. Target-only files remain; the copy NEVER deletes files."
      ;;
    include)
      log_msg "    Copy only source paths matching INCLUDE rules:"
      for pat in "${EFFECTIVE_FILES_PATTERNS[@]}"; do log_msg "      $pat"; done
      log_msg "    All other target files remain; the copy NEVER deletes files."
      ;;
    exclude)
      log_msg "    Copy all source files EXCEPT:"
      for pat in "${EFFECTIVE_FILES_PATTERNS[@]}"; do log_msg "      $pat"; done
      log_msg "    Excluded and target-only files remain; the copy NEVER deletes files."
      ;;
  esac

  log_msg "  Code deploy: branch '$TARGET_BRANCH' ($TARGET_COMMIT $TARGET_SUBJECT) will be deployed to $TARGET_ENV by deploy.php CLI as www-data after the file copy (currently deployed: ${old_version:-none}); only deploy.php can delete tracked files removed from the repository"

  log_msg "  Hooks:"
  if (( ${#EFFECTIVE_BEFORE[@]} > 0 )); then
    log_msg "    Before migration:"
    for hook in "${EFFECTIVE_BEFORE[@]}"; do log_msg "      $hook"; done
  else
    log_msg "    Before migration: none"
  fi
  if (( ${#EFFECTIVE_AFTER[@]} > 0 )); then
    log_msg "    After migration:"
    for hook in "${EFFECTIVE_AFTER[@]}"; do log_msg "      $hook"; done
  else
    log_msg "    After migration: none"
  fi

  if maintenance_needed; then
    log_msg "  Maintenance: yes (production launch)"
  else
    log_msg "  Maintenance: no"
  fi

  show_final_file_preview "$source_site" "$target_site" "$old_version"
}

# --- Optional site-sync.env rules ---------------------------------------------

# file_matches_any RELPATH PATTERN...
# Return 0 when RELPATH matches any bash-glob pattern (patterns use normal
# globbing where * also crosses /). Used for file rules and preview resolution.
file_matches_any() {
  local rel=$1; shift
  local pat
  for pat in "$@"; do
    [[ "$rel" == $pat ]] && return 0
  done
  return 1
}

# db_matches_any TABLENAME PATTERN...
# Return 0 when TABLENAME matches any table pattern (for example wp_statistics_*).
db_matches_any() {
  local table=$1; shift
  local pat
  for pat in "$@"; do
    [[ "$table" == $pat ]] && return 0
  done
  return 1
}

# parse_section_header HEADER
# Validate and append one INI-like section header. Tokens may include default,
# launch/sync, source=ENV and target=ENV; [default target=production] is accepted
# as the no-action target-specific scope. Hooks are allowed only in pure [default].
parse_section_header() {
  local hdr=$1 action="" source="" target="" is_default=0 saw_default=0 tok
  local -a parts=()
  read -r -a parts <<<"$hdr"
  (( ${#parts[@]} > 0 )) || die "empty section header in $CONFIG_FILE"
  for tok in "${parts[@]}"; do
    case "$tok" in
      default)
        (( saw_default == 0 )) || die "duplicate default token in [$hdr]"
        saw_default=1
        ;;
      launch|sync)
        [[ -z "$action" ]] || die "duplicate action in [$hdr]"
        action=$tok
        ;;
      source=*)
        [[ -z "$source" ]] || die "duplicate source in [$hdr]"
        source=${tok#source=}
        env_is_valid "$source" || die "invalid source in [$hdr]: $source"
        ;;
      target=*)
        [[ -z "$target" ]] || die "duplicate target in [$hdr]"
        target=${tok#target=}
        env_is_valid "$target" || die "invalid target in [$hdr]: $target"
        ;;
      *) die "invalid section token '$tok' in [$hdr]" ;;
    esac
  done
  if (( saw_default )) && [[ -z "$action" && -z "$source" && -z "$target" ]]; then
    is_default=1
  fi
  CFG_ACTION+=("$action")
  CFG_SOURCE+=("$source")
  CFG_TARGET+=("$target")
  CFG_IS_DEFAULT+=("$is_default")
  CFG_FILES_INCLUDE+=("")
  CFG_FILES_EXCLUDE+=("")
  CFG_DB_TABLES_INCLUDE+=("")
  CFG_DB_TABLES_EXCLUDE+=("")
  CFG_BEFORE_MIGRATION+=("")
  CFG_AFTER_MIGRATION+=("")
  CFG_SECTIONS=$((CFG_SECTIONS + 1))
}

# assign_config_key SECTION KEY VALUE
# Validate VALUE tokens and append them (newline-separated) to the matching
# CFG_<KEY>[SECTION] array. Keys are whitelisted; mixed include/exclude is checked
# after the whole file is parsed. Hook keys are rejected outside pure [default].
assign_config_key() {
  local section=$1 key=$2 value=$3
  local -a tokens=() line_tokens=()
  local line tok arrname="CFG_$key" existing="" joined=""
  local -n arr="$arrname"
  case "$key" in
    FILES_INCLUDE|FILES_EXCLUDE|DB_TABLES_INCLUDE|DB_TABLES_EXCLUDE) ;;
    BEFORE_MIGRATION|AFTER_MIGRATION)
      [[ "${CFG_IS_DEFAULT[$section]}" == 1 ]] || die "$key is only valid in the [default] section"
      ;;
    *) die "unsupported config key '$key' in $CONFIG_FILE" ;;
  esac
  while IFS= read -r line; do
    line=${line#"${line%%[![:space:]]*}"}
    line=${line%"${line##*[![:space:]]}"}
    [[ -n "$line" && "$line" != \#* ]] || continue
    read -r -a line_tokens <<<"$line"
    for tok in "${line_tokens[@]}"; do tokens+=("$tok"); done
  done <<<"$value"
  (( ${#tokens[@]} > 0 )) || die "empty value for $key in $CONFIG_FILE"
  case "$key" in
    BEFORE_MIGRATION|AFTER_MIGRATION)
      (( ${#tokens[@]} == 1 )) || die "$key accepts exactly one script path"
      [[ -z "${arr[$section]:-}" ]] || die "$key may only be configured once in [default]"
      ;;
  esac
  for tok in "${tokens[@]}"; do
    case "$key" in
      FILES_INCLUDE|FILES_EXCLUDE)
        [[ "$tok" != /* ]] || die "$key pattern must be relative to public_html: $tok"
        [[ "/$tok/" != *"/../"* ]] || die "$key pattern must not contain ..: $tok"
        ;;
      DB_TABLES_INCLUDE|DB_TABLES_EXCLUDE)
        [[ "$tok" =~ ^[A-Za-z0-9_.*?-]+$ ]] || die "invalid table pattern for $key: $tok"
        ;;
      BEFORE_MIGRATION|AFTER_MIGRATION)
        [[ "$tok" =~ ^/[A-Za-z0-9._/-]+$ && "$tok" != *"/../"* ]] || die "hook path must be an absolute path without ..: $tok"
        ;;
    esac
    joined+="${joined:+$'\n'}$tok"
  done
  existing=${arr[$section]:-}
  if [[ -n "$existing" ]]; then arr[$section]="$existing"$'\n'"$joined"; else arr[$section]="$joined"; fi
}

# load_site_config
# Optional /etc/lyquix/site-sync.env override file. If absent, rules default to
# all tables/public_html and no hooks. If present it must be a regular root-owned
# 0600/0400 file parsed as INI-like sections, never sourced. Rejects unknown
# sections/keys, invalid patterns, hooks outside [default], and any config that
# mixes include and exclude rules for the same category.
load_site_config() {
  local line trimmed key value quote="" pending_key="" pending_val="" section=-1 idx
  local has_fi=0 has_fe=0 has_di=0 has_de=0
  CFG_SECTIONS=0
  CFG_ACTION=(); CFG_SOURCE=(); CFG_TARGET=(); CFG_IS_DEFAULT=()
  CFG_FILES_INCLUDE=(); CFG_FILES_EXCLUDE=(); CFG_DB_TABLES_INCLUDE=(); CFG_DB_TABLES_EXCLUDE=()
  CFG_BEFORE_MIGRATION=(); CFG_AFTER_MIGRATION=()
  if [[ ! -e "$CONFIG_FILE" && ! -L "$CONFIG_FILE" ]]; then
    return 0
  fi
  [[ -f "$CONFIG_FILE" && ! -L "$CONFIG_FILE" ]] || die "$CONFIG_FILE must be a regular file (not a symlink)"
  local meta expected mode
  meta=$(stat -c '%U:%G %a' "$CONFIG_FILE" 2>/dev/null) || die "cannot inspect $CONFIG_FILE"
  expected="root:root"
  [[ ${EUID:-$(id -u)} -eq 0 ]] || expected="$(id -un):$(id -gn)"
  mode=${meta##* }
  [[ "${meta% *}" == "$expected" ]] || die "$CONFIG_FILE must be owned by $expected"
  [[ "$mode" == 600 || "$mode" == 400 ]] || die "$CONFIG_FILE must be mode 0600 or 0400"

  while IFS= read -r line || [[ -n "$line" ]]; do
    line=${line%$'
'}
    if [[ -n "$pending_key" ]]; then
      pending_val+=$'\n'"$line"
      if [[ "$line" =~ [[:space:]]*$ ]]; then
        trimmed=${line%"${line##*[![:space:]]}"}
      else
        trimmed=$line
      fi
      if [[ "$trimmed" == *"$quote" ]]; then
        pending_val=${pending_val%"$quote"}
        assign_config_key "$section" "$pending_key" "$pending_val"
        pending_key=""
        pending_val=""
      fi
      continue
    fi
    trimmed=${line#"${line%%[![:space:]]*}"}
    trimmed=${trimmed%"${trimmed##*[![:space:]]}"}
    [[ -z "$trimmed" || "$trimmed" == \#* ]] && continue
    if [[ "$trimmed" =~ ^\[(.*)\]$ ]]; then
      parse_section_header "${BASH_REMATCH[1]}"
      section=$((CFG_SECTIONS - 1))
      continue
    fi
    (( section >= 0 )) || die "config key outside a section in $CONFIG_FILE"
    [[ "$trimmed" == *=* ]] || die "invalid config line in $CONFIG_FILE: $trimmed"
    key=${trimmed%%=*}
    key=${key%"${key##*[![:space:]]}"}
    value=${trimmed#*=}
    value=${value#"${value%%[![:space:]]*}"}
    local first=${value:0:1}
    if [[ "$first" == '"' || "$first" == "'" ]]; then
      quote=$first
      value=${value:1}
      if [[ "$value" == *"$quote"* ]]; then
        trimmed=${value%"${value##*[![:space:]]}"}
        [[ "$trimmed" == *"$quote" ]] || die "stray quote in $key in $CONFIG_FILE"
        value=${trimmed%"$quote"}
        [[ "$value" != *"$quote"* ]] || die "stray quote in $key in $CONFIG_FILE"
      else
        pending_key=$key
        pending_val=$value
        continue
      fi
    fi
    value=${value%"${value##*[![:space:]]}"}
    assign_config_key "$section" "$key" "$value"
  done <"$CONFIG_FILE"
  [[ -z "$pending_key" ]] || die "unterminated quoted value for $pending_key in $CONFIG_FILE"

  for ((idx = 0; idx < CFG_SECTIONS; idx++)); do
    [[ -n "${CFG_FILES_INCLUDE[$idx]}" ]] && has_fi=1
    [[ -n "${CFG_FILES_EXCLUDE[$idx]}" ]] && has_fe=1
    [[ -n "${CFG_DB_TABLES_INCLUDE[$idx]}" ]] && has_di=1
    [[ -n "${CFG_DB_TABLES_EXCLUDE[$idx]}" ]] && has_de=1
  done
  if (( has_fi && has_fe )); then die "$CONFIG_FILE cannot contain both FILES_INCLUDE and FILES_EXCLUDE rules"; fi
  if (( has_di && has_de )); then die "$CONFIG_FILE cannot contain both DB_TABLES_INCLUDE and DB_TABLES_EXCLUDE rules"; fi
}

# merge_rule_list SECTION ARRAY_NAME DEST_ARRAY_NAME
# Append every newline-separated token of ARRAY_NAME[SECTION] to the named global
# destination array. Used while resolving all sections matching this operation.
merge_rule_list() {
  local section=$1 src_name=$2 dest_name=$3 line
  local -n src="$src_name"
  local -n dest="$dest_name"
  [[ -n "${src[$section]:-}" ]] || return 0
  while IFS= read -r line; do
    [[ -n "$line" ]] && dest+=("$line")
  done <<<"${src[$section]}"
}

# resolve_site_config
# Walk every parsed section whose action/source/target filters all match the
# current operation. Matching file rules, table rules and hooks are cumulative
# (union). Include and exclude were already prevented from coexisting globally.
# Hooks are read only from pure [default] sections.
resolve_site_config() {
  local i
  EFFECTIVE_FILES_MODE="all"
  EFFECTIVE_DB_MODE="all"
  EFFECTIVE_FILES_PATTERNS=()
  EFFECTIVE_DB_PATTERNS=()
  EFFECTIVE_BEFORE=()
  EFFECTIVE_AFTER=()
  for ((i = 0; i < CFG_SECTIONS; i++)); do
    [[ -z "${CFG_ACTION[$i]}" || "${CFG_ACTION[$i]}" == "$OP" ]] || continue
    [[ -z "${CFG_SOURCE[$i]}" || "${CFG_SOURCE[$i]}" == "$SOURCE_ENV" ]] || continue
    [[ -z "${CFG_TARGET[$i]}" || "${CFG_TARGET[$i]}" == "$TARGET_ENV" ]] || continue
    if [[ -n "${CFG_FILES_INCLUDE[$i]}" ]]; then
      EFFECTIVE_FILES_MODE="include"
      merge_rule_list "$i" CFG_FILES_INCLUDE EFFECTIVE_FILES_PATTERNS
    elif [[ -n "${CFG_FILES_EXCLUDE[$i]}" ]]; then
      EFFECTIVE_FILES_MODE="exclude"
      merge_rule_list "$i" CFG_FILES_EXCLUDE EFFECTIVE_FILES_PATTERNS
    fi
    if [[ -n "${CFG_DB_TABLES_INCLUDE[$i]}" ]]; then
      EFFECTIVE_DB_MODE="include"
      merge_rule_list "$i" CFG_DB_TABLES_INCLUDE EFFECTIVE_DB_PATTERNS
    elif [[ -n "${CFG_DB_TABLES_EXCLUDE[$i]}" ]]; then
      EFFECTIVE_DB_MODE="exclude"
      merge_rule_list "$i" CFG_DB_TABLES_EXCLUDE EFFECTIVE_DB_PATTERNS
    fi
    if [[ "${CFG_IS_DEFAULT[$i]}" == 1 ]]; then
      merge_rule_list "$i" CFG_BEFORE_MIGRATION EFFECTIVE_BEFORE
      merge_rule_list "$i" CFG_AFTER_MIGRATION EFFECTIVE_AFTER
    fi
  done
}

# validate_hook_scripts
# Every effective BEFORE_MIGRATION/AFTER_MIGRATION script must be an absolute
# path to a root-owned (or current user in unprivileged tests) regular executable
# file that is a symlink-free and not group/world writable.
validate_hook_scripts() {
  local hook owner group perm expected expected_group
  expected="root"; expected_group="root"
  [[ ${EUID:-$(id -u)} -eq 0 ]] || { expected="$(id -un)"; expected_group="$(id -gn)"; }
  for hook in "${EFFECTIVE_BEFORE[@]}" "${EFFECTIVE_AFTER[@]}"; do
    [[ -f "$hook" && ! -L "$hook" ]] || die "hook script is not a regular non-symlink file: $hook"
    owner=$(stat -c '%U' "$hook") || die "cannot stat hook: $hook"
    group=$(stat -c '%G' "$hook") || die "cannot stat hook: $hook"
    perm=$(stat -c '%a' "$hook") || die "cannot stat hook: $hook"
    [[ "$owner" == "$expected" && "$group" == "$expected_group" ]] || die "hook $hook must be owned by $expected:$expected_group"
    (( (8#$perm & 8#022) == 0 && (8#$perm & 8#100) != 0 )) || die "hook $hook must be executable and not group/world writable"
  done
}

# --- Maintenance (production launches only) ----------------------------------

# install_static_file SRC DST
# Install a static template as a root-owned 0644 file via sibling temp + rename.
install_static_file() { # install_static_file SRC DST
  local src=$1 dst=$2 dir tmp
  dir=$(dirname "$dst")
  mkdir -p "$dir" || return 1
  tmp=$(umask 077; mktemp "$dir/.site-sync-static.XXXXXX") || return 1
  if ! { cat "$src" >"$tmp" && chmod 644 "$tmp"; }; then rm -f "$tmp"; return 1; fi
  if [[ ${EUID:-$(id -u)} -eq 0 ]]; then chown root:root "$tmp" || { rm -f "$tmp"; return 1; }; fi
  mv -f "$tmp" "$dst" || { rm -f "$tmp"; return 1; }
}

# ensure_maintenance_assets
# Copy the static maintenance page and disabled maintenance config from
# TEMPLATE_DIR when missing. Config content is never generated; toggling is only
# rename maintenance.conf.disabled <-> maintenance.conf.
ensure_maintenance_assets() {
  local conf_tpl="$TEMPLATE_DIR/apache2/maintenance.conf.tpl" page_tpl="$TEMPLATE_DIR/etc/maintenance.html"
  [[ -r "$conf_tpl" ]] || die "maintenance config template not found: $conf_tpl"
  [[ -r "$page_tpl" ]] || die "maintenance page template not found: $page_tpl"
  [[ -f "$MAINTENANCE_PAGE" ]] || install_static_file "$page_tpl" "$MAINTENANCE_PAGE" || die "cannot install maintenance page"
  [[ -f "$MAINTENANCE_CONF_DISABLED" ]] || install_static_file "$conf_tpl" "$MAINTENANCE_CONF_DISABLED" || die "cannot install disabled maintenance config"
}

# enter_maintenance
# Production launch only: rename maintenance.conf.disabled to maintenance.conf,
# validate Apache and reload gracefully. Any failure renames it back so
# maintenance is not half-applied. Sets MAINT_ACTIVE=1 on success.
enter_maintenance() {
  maintenance_needed || return 0
  [[ ! -e "$MAINTENANCE_CONF" ]] || die "$MAINTENANCE_CONF is already active; remove the stale maintenance config first"
  ensure_maintenance_assets
  [[ -f "$MAINTENANCE_CONF_DISABLED" ]] || die "disabled maintenance config not found: $MAINTENANCE_CONF_DISABLED"
  mv -f "$MAINTENANCE_CONF_DISABLED" "$MAINTENANCE_CONF" || die "cannot enable maintenance config"
  if ! apache2ctl configtest; then
    mv -f "$MAINTENANCE_CONF" "$MAINTENANCE_CONF_DISABLED"
    die "Apache configuration test failed; maintenance was not enabled"
  fi
  if ! systemctl reload apache2; then
    mv -f "$MAINTENANCE_CONF" "$MAINTENANCE_CONF_DISABLED"
    apache2ctl configtest >/dev/null 2>&1 || true
    systemctl reload apache2 >/dev/null 2>&1 || true
    die "Apache reload failed; maintenance was not enabled"
  fi
  MAINT_ACTIVE=1
}

# leave_maintenance
# Rename active maintenance.conf back to maintenance.conf.disabled, validate
# Apache and reload gracefully. On failure restore the active name so the 503
# state remains instead of exposing a partially switched site. No-op if not active.
leave_maintenance() {
  (( MAINT_ACTIVE )) || return 0
  [[ -e "$MAINTENANCE_CONF" ]] || { MAINT_ACTIVE=0; return 0; }
  mv -f "$MAINTENANCE_CONF" "$MAINTENANCE_CONF_DISABLED" || die "cannot disable maintenance config"
  if ! apache2ctl configtest; then
    mv -f "$MAINTENANCE_CONF_DISABLED" "$MAINTENANCE_CONF"
    die "Apache configuration test failed; maintenance remained enabled"
  fi
  if ! systemctl reload apache2; then
    mv -f "$MAINTENANCE_CONF_DISABLED" "$MAINTENANCE_CONF"
    apache2ctl configtest >/dev/null 2>&1 || true
    systemctl reload apache2 >/dev/null 2>&1 || true
    die "Apache reload failed; maintenance remained enabled"
  fi
  MAINT_ACTIVE=0
}

# --- Database and files ------------------------------------------------------

# dump_db ENV OUTPUT [TABLE...]
# Dump the environment DB to a private 0600 SQL file using MYSQL_CNF_FILE admin
# credentials and discovered DB_NAME. Optional table names restrict the dump to
# the resolved include/exclude selection. Nonzero on failure/empty dump.
dump_db() { # dump_db ENV OUTPUT [TABLE...]
  local env=$1 out=$2
  shift 2
  local -a tables=("$@")
  ( umask 077; : >"$out" ) || return 1
  chmod 600 "$out" || return 1
  if (( ${#tables[@]} > 0 )); then
    if ! mysqldump --defaults-extra-file="$MYSQL_CNF_FILE" --single-transaction --routines --triggers --no-tablespaces "${DB_NAME[$env]}" "${tables[@]}" >"$out"; then
      log_error "mysqldump failed for $env database ${DB_NAME[$env]}"
      return 1
    fi
  else
    if ! mysqldump --defaults-extra-file="$MYSQL_CNF_FILE" --single-transaction --routines --triggers --no-tablespaces "${DB_NAME[$env]}" >"$out"; then
      log_error "mysqldump failed for $env database ${DB_NAME[$env]}"
      return 1
    fi
  fi
  [[ -s "$out" ]] || { log_error "empty database dump for $env"; return 1; }
  return 0
}

# import_db ENV SQL_FILE
# Import SQL into the environment DB using MYSQL_CNF_FILE. Nonzero on failure.
import_db() { # import_db ENV SQL_FILE
  local env=$1 file=$2
  if ! mysql --defaults-extra-file="$MYSQL_CNF_FILE" "${DB_NAME[$env]}" <"$file"; then
    log_error "mysql import failed for $env database ${DB_NAME[$env]}"
    return 1
  fi
  return 0
}

# run_wp ENV PUBLIC_HTML ARGS...
# Run WP-CLI as www-data against the target docroot with WPCONFIG_ENVNAME set so
# wp-config/wp-secrets select target credentials and load the WP-CLI key bootstrap.
run_wp() {
  local env=$1 path=$2
  shift 2
  runuser -u www-data -- env WPCONFIG_ENVNAME="$env" "$WP_BIN" --path="$path" "$@"
}

# rewrite_urls SOURCE_ENV TARGET_ENV TARGET_PUBLIC
# For WordPress targets, serialized-safe search-replace source http/https hosts
# with the target canonical URL via WP-CLI, then update home and siteurl.
# Skips non-WordPress targets.
rewrite_urls() { # rewrite_urls SOURCE_ENV TARGET_ENV TARGET_PUBLIC
  local source_env=$1 target_env=$2 target_public=$3
  local source_url=${URL[$source_env]%/} target_url=${URL[$target_env]%/}
  local source_host target_host source_domain from
  source_host=$(url_host "$source_url")
  target_host=$(url_host "$target_url")
  source_domain=$(basename "${SITE_DIR[$source_env]}")

  if [[ ! -f "$target_public/wp-config.php" ]]; then
    log_msg "WordPress not detected in $target_public; skipping URL rewrite"
    return 0
  fi
  log_msg "Rewriting WordPress URLs: $source_url -> $target_url"
  local -a search_scope=(--all-tables)
  local options_included=1
  if [[ "$EFFECTIVE_DB_MODE" != all ]]; then
    search_scope=("${SELECTED_TABLES[@]}")
    options_included=0
    local t
    for t in "${SELECTED_TABLES[@]}"; do
      [[ "$t" == *options ]] && options_included=1
    done
  fi

  while IFS= read -r from; do
    [[ -n "$from" ]] || continue
    if ! run_wp "$target_env" "$target_public" search-replace "$from" "$target_url" --precise --recurse-objects --skip-columns=guid "${search_scope[@]}"; then
      log_error "WP-CLI search-replace failed for $from"
      return 1
    fi
  done < <(
    printf '%s\n' "https://$source_host" "http://$source_host"
    if [[ "$source_domain" != "$source_host" ]]; then
      printf '%s\n' "https://$source_domain" "http://$source_domain"
    fi
  )
  if (( options_included )); then
    if ! run_wp "$target_env" "$target_public" option update home "$target_url"; then
      log_error "WP-CLI option update home failed"
      return 1
    fi
    if ! run_wp "$target_env" "$target_public" option update siteurl "$target_url"; then
      log_error "WP-CLI option update siteurl failed"
      return 1
    fi
  else
    log_msg "Skipping home/siteurl option update because the WordPress options table is excluded"
  fi
  return 0
}

# copy_files SOURCE_PUBLIC TARGET_PUBLIC TARGET_SITE
# COPY (never mirror/delete) selected files from source public_html into a staged
# directory under the target site (outside the live docroot), starting from a
# hardlink copy of the current target tree. Selected source files overwrite/add
# in the stage; target-only and excluded/non-included target files stay intact.
# rsync is invoked WITHOUT --delete: only deploy.php may delete files, and only
# tracked files deleted in the repository. Apply resolved FILES_INCLUDE/EXCLUDE
# filters, preserve target public_html owner/group/mode, then swap into place.
# Returns nonzero on any failure so the transaction rolls back.
copy_files() { # copy_files SOURCE_PUBLIC TARGET_PUBLIC TARGET_SITE
  local src_public=$1 dst_public=$2 site=$3
  local dst_owner dst_group dst_mode stage_root stage old
  local -a rsync_args=()
  local pat
  [[ -d "$src_public" && ! -L "$src_public" ]] || { log_error "source public_html missing or invalid: $src_public"; return 1; }
  [[ -d "$dst_public" && ! -L "$dst_public" ]] || { log_error "target public_html missing or invalid: $dst_public"; return 1; }
  dst_owner=$(stat -c '%U' "$dst_public") || return 1
  dst_group=$(stat -c '%G' "$dst_public") || return 1
  dst_mode=$(stat -c '%a' "$dst_public") || return 1
  case "$EFFECTIVE_FILES_MODE" in
    exclude)
      for pat in "${EFFECTIVE_FILES_PATTERNS[@]}"; do rsync_args+=("--exclude=$pat"); done
      ;;
    include)
      for pat in "${EFFECTIVE_FILES_PATTERNS[@]}"; do rsync_args+=("--include=$pat"); done
      rsync_args+=("--include=*/" "--exclude=*")
      ;;
    all) ;;
  esac
  stage_root="$site/.site-sync-stage-$SESSION_ID"
  stage="$stage_root/public_html"
  old="$site/.site-sync-old-$SESSION_ID"
  rm -rf "$stage_root" "$old" || return 1
  mkdir -p "$stage" || return 1
  # Hardlink the existing target tree as the staging base; files not selected by
  # include mode or matching exclude rules stay untouched on the target.
  if ! cp -al "$dst_public/." "$stage/" 2>/dev/null; then
    if ! cp -a "$dst_public/." "$stage/"; then
      log_error "failed to stage target public_html"
      rm -rf "$stage_root"
      return 1
    fi
  fi
  if ! rsync -a "${rsync_args[@]}" "$src_public/" "$stage/"; then
    log_error "rsync failed copying $src_public"
    rm -rf "$stage_root"
    return 1
  fi
  if [[ ${EUID:-$(id -u)} -eq 0 ]]; then
    chown "$dst_owner:$dst_group" "$stage" || { rm -rf "$stage_root"; return 1; }
  fi
  chmod "$dst_mode" "$stage" || { rm -rf "$stage_root"; return 1; }
  if ! mv "$dst_public" "$old"; then rm -rf "$stage_root"; return 1; fi
  if ! mv "$stage" "$dst_public"; then
    mv "$old" "$dst_public" || true
    rm -rf "$stage_root"
    return 1
  fi
  rm -rf "$old" "$stage_root" || return 1
  return 0
}

# run_deploy TARGET_PUBLIC BRANCH
# Invoke target deploy.php in CLI mode as www-data with WPCONFIG_ENVNAME and the
# discovered branch for both launch and sync; no webhook is used. Requires VERSION
# after success.
run_deploy() {
  local target_public=$1 branch=$2
  log_msg "Deploying $TARGET_ENV branch $branch from $target_public/deploy.php"
  if ! runuser -u www-data -- env WPCONFIG_ENVNAME="$TARGET_ENV" "$PHP_BIN" "$target_public/deploy.php" --branch "$branch"; then
    log_error "deploy.php CLI failed for $TARGET_ENV"
    return 1
  fi
  [[ -s "$target_public/VERSION" ]] || { log_error "deployment did not write $target_public/VERSION"; return 1; }
  log_msg "Deployed commit: $(tr -d '\n' <"$target_public/VERSION")"
  return 0
}

# run_hook_phase PHASE SCRIPT...
# Execute effective hook scripts for the before/after migration phase as root
# with non-secret context variables. Any nonzero exit returns 1 so the caller
# rolls the transaction back. Scripts were already validated in preflight.
run_hook_phase() {
  local phase=$1; shift
  local hook
  (( $# > 0 )) || return 0
  for hook in "$@"; do
    log_msg "Running $phase migration hook: $hook"
    if ! env \
      SITE_SYNC_ACTION="$OP" \
      SITE_SYNC_SOURCE="$SOURCE_ENV" \
      SITE_SYNC_TARGET="$TARGET_ENV" \
      SITE_SYNC_SOURCE_SITE="${SITE_DIR[$SOURCE_ENV]}" \
      SITE_SYNC_TARGET_SITE="${SITE_DIR[$TARGET_ENV]}" \
      SITE_SYNC_SOURCE_URL="${URL[$SOURCE_ENV]}" \
      SITE_SYNC_TARGET_URL="${URL[$TARGET_ENV]}" \
      SITE_SYNC_SOURCE_DB="${DB_NAME[$SOURCE_ENV]}" \
      SITE_SYNC_TARGET_DB="${DB_NAME[$TARGET_ENV]}" \
      SITE_SYNC_TARGET_BRANCH="$TARGET_BRANCH" \
      "$hook"; then
      log_error "$phase migration hook failed: $hook"
      return 1
    fi
  done
  return 0
}

# create_backup TARGET_SITE TARGET_PUBLIC
# Create root-only BACKUP_DIR with target DB dump, full public_html archive,
# VERSION copy and (for launches) original held deploy-config backup. Sets
# BACKUP_DIR; returns nonzero if any step fails.
create_backup() {
  local target_site=$1 target_public=$2
  BACKUP_DIR="$BACKUP_ROOT/$SESSION_ID"
  ( umask 077; mkdir -p "$BACKUP_DIR" ) || return 1
  chmod 700 "$BACKUP_DIR" || return 1
  dump_db "$TARGET_ENV" "$BACKUP_DIR/target.sql" || return 1
  if ! tar -czf "$BACKUP_DIR/public_html.tar.gz" -C "$target_site" public_html; then
    log_error "failed to archive target public_html"
    return 1
  fi
  chmod 600 "$BACKUP_DIR/public_html.tar.gz"
  if [[ -f "$target_public/VERSION" ]]; then
    cp -p "$target_public/VERSION" "$BACKUP_DIR/VERSION" || return 1
    chmod 600 "$BACKUP_DIR/VERSION"
  fi
  if [[ "$OP" == launch && -f "$HOLD_ORIG" ]]; then
    cp -p "$HOLD_ORIG" "$BACKUP_DIR/deploy-config.php.orig" || return 1
    chmod 600 "$BACKUP_DIR/deploy-config.php.orig"
  fi
  log_msg "Target backup saved in $BACKUP_DIR"
  return 0
}

# restore_backup TARGET_SITE TARGET_PUBLIC
# Restore target DB and entire public_html from BACKUP_DIR, plus saved original
# deploy-config.php if present. Used by automatic recovery and user rollback.
restore_backup() {
  local target_site=$1 target_public=$2
  [[ -n "$BACKUP_DIR" && -f "$BACKUP_DIR/target.sql" && -f "$BACKUP_DIR/public_html.tar.gz" ]] || return 1
  import_db "$TARGET_ENV" "$BACKUP_DIR/target.sql" || return 1
  rm -rf "$target_public" || return 1
  tar -xzf "$BACKUP_DIR/public_html.tar.gz" -C "$target_site" || return 1
  if [[ -f "$BACKUP_DIR/deploy-config.php.orig" ]]; then
    restore_file_like "$BACKUP_DIR/deploy-config.php.orig" "$target_public/deploy-config.php" || return 1
    HOLD_RESTORE_NEEDED=0
  fi
  return 0
}

# --- Disk-space estimate ------------------------------------------------------

# human_bytes BYTES
# Format an integer byte count as a short human-readable value (B/KiB/MiB/GiB).
human_bytes() {
  awk -v b="$1" 'BEGIN {
    split("B KiB MiB GiB TiB", u, " "); i = 1;
    while (b >= 1024 && i < 5) { b /= 1024; i++ }
    printf "%.1f %s", b, u[i]
  }'
}

# existing_parent PATH
# Walk up to the nearest existing directory/file so filesystems that have not
# been created yet (for example BACKUP_ROOT) are checked on their target mount.
existing_parent() {
  local p=$1
  while [[ ! -e "$p" ]]; do
    p=$(dirname "$p")
    [[ "$p" == / ]] && break
  done
  printf '%s' "$p"
}

# estimate_selected_source_bytes SOURCE_PUBLIC
# Sum apparent sizes of source public_html files selected by effective file
# include/exclude rules. Used to estimate the temporary staging copy space under
# the target site (worst case: all selected files are new/overwritten before the
# old target directory is removed). Prints bytes on stdout.
estimate_selected_source_bytes() {
  local source_public=$1 rel size total=0
  while IFS=$'\t' read -r rel size; do
    [[ -n "$rel" && "$size" =~ ^[0-9]+$ ]] || continue
    if [[ "$EFFECTIVE_FILES_MODE" == include ]] && ! file_matches_any "$rel" "${EFFECTIVE_FILES_PATTERNS[@]}"; then
      continue
    fi
    if [[ "$EFFECTIVE_FILES_MODE" == exclude ]] && file_matches_any "$rel" "${EFFECTIVE_FILES_PATTERNS[@]}"; then
      continue
    fi
    total=$((total + size))
  done < <(cd "$source_public" && find . \( -type f -o -type l \) -printf '%P\t%s\n')
  printf '%s' "$total"
}

# db_size_bytes ENV
# Query information_schema for data+index bytes of the environment database using
# the admin option file. Prints 0 if MySQL returns an empty/zero result; dies on
# query failure because a reliable disk estimate is required before changes.
db_size_bytes() {
  local env=$1 out
  if ! out=$(mysql --defaults-extra-file="$MYSQL_CNF_FILE" -NBe \
    "SELECT COALESCE(SUM(data_length+index_length),0) FROM information_schema.tables WHERE table_schema='${DB_NAME[$env]}'" \
    "${DB_NAME[$env]}" 2>/dev/null); then
    die "cannot estimate database size for ${DB_NAME[$env]}"
  fi
  out=${out//[[:space:]]/}
  [[ "$out" =~ ^[0-9]+$ ]] || out=0
  printf '%s' "$out"
}

# check_disk_space SOURCE_SITE TARGET_SITE
# Estimate peak extra space required before changing anything:
#   - backup filesystem: target DB dump + target public_html archive;
#   - temp filesystem: source DB dump;
#   - target site filesystem: staged selected source public_html copy (worst case).
# Database dumps are estimated conservatively as DB data+index +20% +1MiB; target
# archive as target HTML size +10% +1MiB. Each involved filesystem gets a 10% +
# 256MiB buffer. Logs a summary; if any shortage is found logs an error and asks
# for explicit confirmation before continuing. On refusal nothing has been changed.
check_disk_space() {
  local source_site=$1 target_site=$2
  local source_public="$1/public_html" target_public="$2/public_html"
  local target_html target_db source_db target_dump source_dump target_archive
  local backup_need source_bytes temp_dir
  local -A need=() labels=() paths=()
  local dev p label bytes parent avail required buffer short total_insufficient=0

  target_html=$(du -sb "$target_public" | awk '{print $1}') || die "cannot size target public_html"
  [[ "$target_html" =~ ^[0-9]+$ ]] || die "cannot size target public_html"
  source_bytes=$(estimate_selected_source_bytes "$source_public") || die "cannot size source public_html"
  target_db=$(db_size_bytes "$TARGET_ENV")
  source_db=$(db_size_bytes "$SOURCE_ENV")
  target_dump=$((target_db + target_db / 5 + 1048576))
  source_dump=$((source_db + source_db / 5 + 1048576))
  target_archive=$((target_html + target_html / 10 + 1048576))
  backup_need=$((target_dump + target_archive))
  temp_dir="${TMPDIR:-/tmp}"

  add_requirement() { # add_requirement LABEL PATH BYTES
    local label=$1 path=$2 bytes=$3 p dev
    p=$(existing_parent "$path")
    dev=$(stat -c '%d' "$p") || die "cannot inspect filesystem for $path"
    need["$dev"]=$(( ${need[$dev]:-0} + bytes ))
    if [[ -n "${labels[$dev]:-}" ]]; then labels["$dev"]+=" + $label"; else labels["$dev"]=$label; fi
    paths["$dev"]=$p
  }

  add_requirement "backup files" "$BACKUP_ROOT" "$backup_need"
  add_requirement "temporary DB dump" "$temp_dir" "$source_dump"
  add_requirement "target staging copy" "$target_site" "$source_bytes"

  for dev in "${!need[@]}"; do
    bytes=${need[$dev]}
    buffer=$((bytes / 10 + 268435456))
    required=$((bytes + buffer))
    p=${paths[$dev]}
    avail=$(df -Pk "$p" | awk 'NR==2 {print $4}') || die "cannot determine available disk space for $p"
    [[ "$avail" =~ ^[0-9]+$ ]] || die "cannot determine available disk space for $p"
    avail=$((avail * 1024))
    log_msg "Disk space check: ${labels[$dev]} at $p requires $(human_bytes "$required") (including $(human_bytes "$buffer") buffer); available $(human_bytes "$avail")"
    if (( avail < required )); then
      short=$((required - avail))
      log_error "Not enough disk space for ${labels[$dev]} at $p: need $(human_bytes "$required") including buffer, available $(human_bytes "$avail"), short by $(human_bytes "$short")"
      total_insufficient=1
    fi
  done
  if (( total_insufficient )); then
    log_msg "Not enough disk space estimated; review the details above before continuing."
    log_msg "Continue anyway with insufficient disk space? [y/N]"
    if ! ask_yes_no "Continue anyway with insufficient disk space?" n; then
      die "Aborted: not enough disk space; nothing was changed"
    fi
  fi
}

# --- Preflight ---------------------------------------------------------------

# preflight SOURCE_SITE TARGET_SITE
# Validate required commands, templates/maintenance vhost includes (production
# launch only), /root/.my.cnf, site paths, DB_NAME via wp-secrets.php, WP-CLI for
# WordPress targets, launch git/deploy files + branch, and no leftover session.
preflight() {
  local source_site=$1 target_site=$2 source_public target_public cmd env db branch file
  local -a required=(mysql mysqldump rsync tar php apache2ctl systemctl runuser)
  for cmd in "${required[@]}"; do
    command -v "$cmd" >/dev/null 2>&1 || die "required command not found: $cmd"
  done
  PHP_BIN=$(command -v php)
  [[ -r "$TEMPLATE_DIR/etc/maintenance.html" ]] || die "missing maintenance page template: $TEMPLATE_DIR/etc/maintenance.html"
  if maintenance_needed; then
    [[ -r "$TEMPLATE_DIR/apache2/maintenance.conf.tpl" ]] || die "missing maintenance config template: $TEMPLATE_DIR/apache2/maintenance.conf.tpl"
    preflight_production_vhosts
  fi
  verify_mysql_admin_cnf "$MYSQL_CNF_FILE"
  source_public="$source_site/public_html"
  target_public="$target_site/public_html"
  [[ -d "$source_public" && ! -L "$source_public" ]] || die "source site public_html not found: $source_public"
  [[ -d "$target_public" && ! -L "$target_public" ]] || die "target site public_html not found: $target_public"
  for env in "$SOURCE_ENV" "$TARGET_ENV"; do
    file="${SITE_DIR[$env]}/public_html/wp-secrets.php"
    if ! db=$(read_wp_secret "$file" "$env" DB_NAME); then
      die "cannot read DB_NAME for $env from $file"
    fi
    DB_NAME[$env]=$db
  done
  if [[ -f "$target_public/wp-config.php" ]]; then
    command -v wp >/dev/null 2>&1 || die "WP-CLI (wp) is required to rewrite WordPress URLs but was not found"
    WP_BIN=$(command -v wp)
  fi
  command -v git >/dev/null 2>&1 || die "required command not found: git"
  [[ -f "$target_public/deploy-config.php" && ! -L "$target_public/deploy-config.php" ]] \
    || die "target deploy-config.php not found: $target_public/deploy-config.php"
  [[ -f "$target_public/deploy.php" && ! -L "$target_public/deploy.php" ]] \
    || die "target deploy.php not found: $target_public/deploy.php"
  [[ -d "$target_site/git" && ! -L "$target_site/git" ]] || die "target Git checkout not found: $target_site/git"
  [[ ! -e "$target_public/deploy.lock" ]] || die "deployment already in progress ($target_public/deploy.lock exists)"
  if ! branch=$(read_deploy_branch "$target_public/deploy-config.php" "$TARGET_ENV"); then
    die "cannot determine branch from $target_public/deploy-config.php"
  fi
  TARGET_BRANCH=$branch
  validate_hook_scripts

  # Resolve source database tables against effective DB_TABLES_INCLUDE/EXCLUDE rules.
  local table_output table
  if ! table_output=$(mysql --defaults-extra-file="$MYSQL_CNF_FILE" -NBe 'SHOW TABLES' "${DB_NAME[$SOURCE_ENV]}"); then
    die "cannot list tables for source database ${DB_NAME[$SOURCE_ENV]}"
  fi
  mapfile -t SOURCE_TABLES < <(printf '%s\n' "$table_output" | sed '/^[[:space:]]*$/d' | sort)
  SELECTED_TABLES=()
  EXCLUDED_TABLES=()
  for table in "${SOURCE_TABLES[@]}"; do
    if [[ "$EFFECTIVE_DB_MODE" == include ]]; then
      if db_matches_any "$table" "${EFFECTIVE_DB_PATTERNS[@]}"; then SELECTED_TABLES+=("$table"); else EXCLUDED_TABLES+=("$table"); fi
    elif [[ "$EFFECTIVE_DB_MODE" == exclude ]]; then
      if db_matches_any "$table" "${EFFECTIVE_DB_PATTERNS[@]}"; then EXCLUDED_TABLES+=("$table"); else SELECTED_TABLES+=("$table"); fi
    else
      SELECTED_TABLES+=("$table")
    fi
  done
  if [[ "$EFFECTIVE_DB_MODE" != all && ${#SELECTED_TABLES[@]} -eq 0 ]]; then
    die "database table rules matched no tables in ${DB_NAME[$SOURCE_ENV]}"
  fi

  if [[ -e "$STATE_FILE" ]]; then
    die "an unfinished site-sync session exists at $STATE_FILE; run 'site-sync.sh status' or 'site-sync.sh abort'"
  fi
}

# --- Commands ----------------------------------------------------------------

# interactive_select
# No-argument mode: prompt for the action (launch, sync, status or abort) and, for
# launch/sync, the source and target environments. Each answer is validated and
# re-prompted until valid; EOF aborts with an error. Sets OP and, for launch/sync,
# SOURCE_ENV and TARGET_ENV. status/abort return immediately without asking for
# environments because they do not act on a particular pair.
interactive_select() {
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
    env_is_valid "$answer" && break
    printf 'Invalid source environment\n' >&2
  done
  source=$answer
  while :; do
    printf 'Target environment (development/staging/production): '
    read -r answer || die "input ended before a target environment was entered"
    env_is_valid "$answer" && break
    printf 'Invalid target environment\n' >&2
  done
  target=$answer
  SOURCE_ENV=$source
  TARGET_ENV=$target
}

# cmd_status
# Print saved session operation/envs/phase/backup/deploy path, or report no session.
cmd_status() {
  if ! load_state; then log_msg "No active site-sync session."; return 0; fi
  printf 'Operation: %s\nSource: %s\nTarget: %s\nPhase: %s\nBackup: %s\nDeploy config: %s\n' \
    "$ST_OPERATION" "$ST_SOURCE_ENV" "$ST_TARGET_ENV" "$ST_PHASE" "${ST_BACKUP_DIR:-none}" "${ST_DEPLOY_CONFIG_TARGET:-none}"
}

# cmd_abort
# Clear a partial hold (hold/verified): restore deploy-config, remove state and
# hold backup, leave site unchanged. Other phases are refused for safety.
cmd_abort() {
  acquire_lock
  if ! load_state; then log_msg "No active site-sync session."; exit 0; fi
  if [[ "$ST_PHASE" == hold || "$ST_PHASE" == verified ]]; then
    if [[ -n "$ST_DEPLOY_CONFIG_TARGET" && -f "$HOLD_ORIG" ]]; then
      restore_file_like "$HOLD_ORIG" "$ST_DEPLOY_CONFIG_TARGET" || die "cannot restore $ST_DEPLOY_CONFIG_TARGET from $HOLD_ORIG"
    fi
    rm -f "$STATE_FILE" "$HOLD_ORIG"
    log_msg "Aborted partial launch hold; the target was not changed."
    exit 0
  fi
  die "session is in phase '$ST_PHASE'; not aborting automatically (backups: ${ST_BACKUP_DIR:-unknown})"
}

# main
# Parse args (or interactive prompts), validate envs/direction, acquire lock,
# discover existing vhost/wp-secrets/deploy-config settings, run preflight, then
# perform merge confirmation (every launch), action warning/preview, production-
# only webhook hold + maintenance, backup, DB/files/URL rewrite, deploy CLI for
# both launch and sync, validation keep/rollback.
main() {
  local src_rank target_rank source_site target_site source_public target_public

  if [[ $# -eq 0 ]]; then
    interactive_select
    case "$OP" in
      status) cmd_status; exit 0 ;;
      abort) cmd_abort ;;
    esac
  else
    OP=$1
    case "$OP" in
      status) cmd_status; exit 0 ;;
      abort) cmd_abort ;;
      launch|sync) [[ $# -eq 3 ]] || { usage; exit 2; }; SOURCE_ENV=$2; TARGET_ENV=$3 ;;
      *) usage; exit 2 ;;
    esac
  fi

  env_is_valid "$SOURCE_ENV" || die "invalid source environment: $SOURCE_ENV"
  env_is_valid "$TARGET_ENV" || die "invalid target environment: $TARGET_ENV"
  [[ "$SOURCE_ENV" != "$TARGET_ENV" ]] || die "source and target environments must differ"
  src_rank=$(env_rank "$SOURCE_ENV")
  target_rank=$(env_rank "$TARGET_ENV")
  if [[ "$OP" == launch ]]; then
    (( src_rank < target_rank )) || die "invalid direction for launch: source must be lower than target"
  else
    (( src_rank > target_rank )) || die "invalid direction for sync: source must be higher than target"
  fi

  acquire_lock
  load_site_config
  resolve_site_config
  discover_environments
  source_site=${SITE_DIR[$SOURCE_ENV]}
  target_site=${SITE_DIR[$TARGET_ENV]}
  source_public="$source_site/public_html"
  target_public="$target_site/public_html"
  preflight "$source_site" "$target_site"
  check_disk_space "$source_site" "$target_site"
  SESSION_ID="$(date +%Y%m%d%H%M%S)-$$"
  WORK_DIR=$(mktemp -d "${TMPDIR:-/tmp}/lyquix.XXXXXX") || die "cannot create temporary work directory"

  if [[ "$OP" == launch ]]; then
    log_msg "Starting launch: $SOURCE_ENV -> $TARGET_ENV"
    # The merge/commit/proceed confirmations are identical for every launch
    # target. Only a production launch also disables the target webhook during
    # the merge so the site stays untouched until the maintenance window.
    if maintenance_needed; then
      log_msg "Production launch: disabling target webhook deployment while the code merge is prepared (site stays live)."
      HOLD_TARGET="$target_public/deploy-config.php"
      install -d -m 700 "$STATE_DIR" 2>/dev/null || true
      chmod 700 "$STATE_DIR" 2>/dev/null || true
      cp -p "$HOLD_TARGET" "$HOLD_ORIG" || die "cannot back up target deploy-config.php"
      chmod 600 "$HOLD_ORIG"
      HOLD_RESTORE_NEEDED=1
      if ! set_deploy_disabled "$HOLD_TARGET" true; then
        HOLD_RESTORE_NEEDED=0
        rm -f "$HOLD_ORIG"
        die "could not disable target webhook deployment"
      fi
      write_state hold ""
    else
      log_msg "No maintenance or deploy hold is required for a $TARGET_ENV launch."
      write_state ready ""
    fi

    log_msg "Merge the code into branch '$TARGET_BRANCH' for $TARGET_ENV."
    if maintenance_needed; then
      log_msg "The webhook will be blocked by DISABLED while deployment is on hold."
    fi
    if ! ask_yes_no "Has the merge been pushed to branch '$TARGET_BRANCH'?" n; then
      abort_partial_hold
    fi

    log_msg "Fetching latest commit for branch '$TARGET_BRANCH' from the target Git checkout..."
    fetch_target_commit "$target_site"
    log_msg "Latest commit on $TARGET_BRANCH: $TARGET_COMMIT $TARGET_SUBJECT"
    if ! ask_yes_no "Is this the correct commit to launch?" n; then
      abort_partial_hold
    fi
    write_state verified ""
    show_action_warning "$source_site" "$target_site"
    log_msg "Ready to finish launch into $TARGET_ENV."
    if ! ask_yes_no "Proceed with backup, data sync and code deployment?" n; then
      abort_partial_hold
    fi
  else
    log_msg "Starting sync: $SOURCE_ENV -> $TARGET_ENV"
    write_state ready ""
    fetch_target_commit "$target_site"
    show_action_warning "$source_site" "$target_site"
  fi

  if maintenance_needed; then
    enter_maintenance || die "cannot enter maintenance mode; target was not changed"
  fi
  if ! create_backup "$target_site" "$target_public"; then
    if (( MAINT_ACTIVE )); then leave_maintenance >/dev/null 2>&1 || true; fi
    restore_hold_config >/dev/null 2>&1 || true
    rm -f "$STATE_FILE" "$HOLD_ORIG"
    FINALIZED=1
    die "could not back up target; target was not changed"
  fi
  write_state maintenance "$BACKUP_DIR"
  TRANSACTION_STARTED=1

  finish_transaction() {
    run_hook_phase before "${EFFECTIVE_BEFORE[@]}" || return 1
    if [[ "$EFFECTIVE_DB_MODE" == all ]]; then
      dump_db "$SOURCE_ENV" "$WORK_DIR/source.sql" || return 1
    else
      dump_db "$SOURCE_ENV" "$WORK_DIR/source.sql" "${SELECTED_TABLES[@]}" || return 1
    fi
    import_db "$TARGET_ENV" "$WORK_DIR/source.sql" || return 1
    rewrite_urls "$SOURCE_ENV" "$TARGET_ENV" "$target_public" || return 1
    copy_files "$source_public" "$target_public" "$target_site" || return 1
    restore_hold_config || return 1
    run_deploy "$target_public" "$TARGET_BRANCH" || return 1
    run_hook_phase after "${EFFECTIVE_AFTER[@]}" || return 1
    return 0
  }

  if ! finish_transaction; then
    log_error "launch/sync failed; restoring target pre-operation state"
    if restore_backup "$target_site" "$target_public"; then
      if (( MAINT_ACTIVE )) && ! leave_maintenance; then
        die "$OP failed and maintenance could not be removed; backups: $BACKUP_DIR"
      fi
      rm -f "$STATE_FILE" "$HOLD_ORIG"
      FINALIZED=1
      TRANSACTION_STARTED=0
      die "$OP failed; the target was rolled back and left unchanged"
    fi
    die "$OP failed and rollback did not complete; maintenance remains in place; backups: $BACKUP_DIR"
  fi

  if (( MAINT_ACTIVE )); then leave_maintenance; fi
  write_state live "$BACKUP_DIR"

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
  if maintenance_needed; then
    if ! enter_maintenance; then die "cannot enter maintenance for rollback; backups remain in $BACKUP_DIR"; fi
  fi
  if ! restore_backup "$target_site" "$target_public"; then
    die "rollback failed; backups remain in $BACKUP_DIR"
  fi
  if (( MAINT_ACTIVE )); then
    if ! leave_maintenance; then die "rollback data restored but maintenance could not be removed; backups remain in $BACKUP_DIR"; fi
  fi
  rm -f "$STATE_FILE" "$HOLD_ORIG"
  FINALIZED=1
  TRANSACTION_STARTED=0
  HOLD_RESTORE_NEEDED=0
  log_msg "$OP rolled back. Backups retained in $BACKUP_DIR"
}

main "$@"
