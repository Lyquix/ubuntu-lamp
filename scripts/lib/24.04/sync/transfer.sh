#!/usr/bin/env bash
# Version: 6.0.0
# sync/transfer.sh - site-sync maintenance, database dump/import, file copy, URL rewrite and backups.
# Sourced by site-sync.sh after sync/preflight.sh. Installs static maintenance assets, toggles maintenance
# with Apache validation/reload, rewrites URLs, copies public_html, runs WP-CLI/deploy/hooks and handles backups.

# Entry-point guard: executable entry points set LYQUIX_ENTRYPOINT=1 before sourcing libraries.
if [[ "${BASH_SOURCE[0]}" == "$0" || "${LYQUIX_ENTRYPOINT:-}" != 1 ]]; then
  echo "ERROR: ${BASH_SOURCE[0]##*/} is a library and must be sourced from a Lyquix entry point" >&2
  exit 1
fi
# sync_install_static_file SRC DST
# Install a static template as a root-owned 0644 file via sibling temp + rename.
sync_install_static_file() { # sync_install_static_file SRC DST
  local src=$1 dst=$2 dir tmp
  dir=$(dirname "$dst")
  mkdir -p "$dir" || return 1
  tmp=$(umask 077; mktemp "$dir/.site-sync-static.XXXXXX") || return 1
  if ! { cat "$src" >"$tmp" && chmod 644 "$tmp"; }; then rm -f "$tmp"; return 1; fi
  if [[ ${EUID:-$(id -u)} -eq 0 ]]; then chown root:root "$tmp" || { rm -f "$tmp"; return 1; }; fi
  mv -f "$tmp" "$dst" || { rm -f "$tmp"; return 1; }
}

# sync_ensure_maintenance_assets
# Copy the static maintenance page and disabled maintenance config from
# TEMPLATE_DIR when missing. Config content is never generated; toggling is only
# rename maintenance.conf.disabled <-> maintenance.conf.
sync_ensure_maintenance_assets() {
  local conf_tpl="$TEMPLATE_DIR/apache2/maintenance.conf.tpl" page_tpl="$TEMPLATE_DIR/etc/maintenance.html"
  [[ -r "$conf_tpl" ]] || die "maintenance config template not found: $conf_tpl"
  [[ -r "$page_tpl" ]] || die "maintenance page template not found: $page_tpl"
  [[ -f "$MAINTENANCE_PAGE" ]] || sync_install_static_file "$page_tpl" "$MAINTENANCE_PAGE" || die "cannot install maintenance page"
  [[ -f "$MAINTENANCE_CONF_DISABLED" ]] || sync_install_static_file "$conf_tpl" "$MAINTENANCE_CONF_DISABLED" || die "cannot install disabled maintenance config"
}

# sync_enter_maintenance
# Production launch only: rename maintenance.conf.disabled to maintenance.conf,
# validate Apache and reload gracefully. Any failure renames it back so
# maintenance is not half-applied. Sets MAINT_ACTIVE=1 on success.
sync_enter_maintenance() {
  sync_maintenance_needed || return 0
  [[ ! -e "$MAINTENANCE_CONF" ]] || die "$MAINTENANCE_CONF is already active; remove the stale maintenance config first"
  sync_ensure_maintenance_assets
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

# sync_leave_maintenance
# Rename active maintenance.conf back to maintenance.conf.disabled, validate
# Apache and reload gracefully. On failure restore the active name so the 503
# state remains instead of exposing a partially switched site. No-op if not active.
sync_leave_maintenance() {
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

# sync_dump_db ENV OUTPUT [TABLE...]
# Dump the environment DB to a private 0600 SQL file using MYSQL_CNF_FILE admin
# credentials and discovered DB_NAME. Optional table names restrict the dump to
# the resolved include/exclude selection. Nonzero on failure/empty dump.
sync_dump_db() { # sync_dump_db ENV OUTPUT [TABLE...]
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

# sync_import_db ENV SQL_FILE
# Import SQL into the environment DB using MYSQL_CNF_FILE. Nonzero on failure.
sync_import_db() { # sync_import_db ENV SQL_FILE
  local env=$1 file=$2
  if ! mysql --defaults-extra-file="$MYSQL_CNF_FILE" "${DB_NAME[$env]}" <"$file"; then
    log_error "mysql import failed for $env database ${DB_NAME[$env]}"
    return 1
  fi
  return 0
}

# sync_run_wp ENV PUBLIC_HTML ARGS...
# Run WP-CLI as www-data against the target docroot with WPCONFIG_ENVNAME set so
# wp-config/wp-secrets select target credentials and load the WP-CLI key bootstrap.
sync_run_wp() {
  local env=$1 path=$2
  shift 2
  runuser -u www-data -- env WPCONFIG_ENVNAME="$env" "$WP_BIN" --path="$path" "$@"
}

# sync_rewrite_urls SOURCE_ENV TARGET_ENV TARGET_PUBLIC
# For WordPress targets, serialized-safe search-replace source http/https hosts
# with the target canonical URL via WP-CLI, then update home and siteurl.
# Skips non-WordPress targets.
sync_rewrite_urls() { # sync_rewrite_urls SOURCE_ENV TARGET_ENV TARGET_PUBLIC
  local source_env=$1 target_env=$2 target_public=$3
  local source_url=${URL[$source_env]%/} target_url=${URL[$target_env]%/}
  local source_host target_host source_domain from
  source_host=$(sync_url_host "$source_url")
  target_host=$(sync_url_host "$target_url")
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
    if ! sync_run_wp "$target_env" "$target_public" search-replace "$from" "$target_url" --precise --recurse-objects --skip-columns=guid "${search_scope[@]}"; then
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
    if ! sync_run_wp "$target_env" "$target_public" option update home "$target_url"; then
      log_error "WP-CLI option update home failed"
      return 1
    fi
    if ! sync_run_wp "$target_env" "$target_public" option update siteurl "$target_url"; then
      log_error "WP-CLI option update siteurl failed"
      return 1
    fi
  else
    log_msg "Skipping home/siteurl option update because the WordPress options table is excluded"
  fi
  return 0
}

# sync_copy_files SOURCE_PUBLIC TARGET_PUBLIC TARGET_SITE
# COPY (never mirror/delete) selected files from source public_html into a staged
# directory under the target site (outside the live docroot), starting from a
# hardlink copy of the current target tree. Selected source files overwrite/add
# in the stage; target-only and excluded/non-included target files stay intact.
# rsync is invoked WITHOUT --delete: only deploy.php may delete files, and only
# tracked files deleted in the repository. Apply resolved FILES_INCLUDE/EXCLUDE
# filters, preserve target public_html owner/group/mode, then swap into place.
# Returns nonzero on any failure so the transaction rolls back.
sync_copy_files() { # sync_copy_files SOURCE_PUBLIC TARGET_PUBLIC TARGET_SITE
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

# sync_run_deploy TARGET_PUBLIC BRANCH
# Invoke target deploy.php in CLI mode as www-data with WPCONFIG_ENVNAME and the
# discovered branch for both launch and sync; no webhook is used. Requires VERSION
# after success.
sync_run_deploy() {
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

# sync_run_hook_phase PHASE SCRIPT...
# Execute effective hook scripts for the before/after migration phase as root
# with non-secret context variables. Any nonzero exit returns 1 so the caller
# rolls the transaction back. Scripts were already validated in sync_preflight.
sync_run_hook_phase() {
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

# sync_create_backup TARGET_SITE TARGET_PUBLIC
# Create root-only BACKUP_DIR with target DB dump, full public_html archive,
# VERSION copy and (for launches) original held deploy-config backup. Sets
# BACKUP_DIR; returns nonzero if any step fails.
sync_create_backup() {
  local target_site=$1 target_public=$2
  BACKUP_DIR="$BACKUP_ROOT/$SESSION_ID"
  ( umask 077; mkdir -p "$BACKUP_DIR" ) || return 1
  chmod 700 "$BACKUP_DIR" || return 1
  sync_dump_db "$TARGET_ENV" "$BACKUP_DIR/target.sql" || return 1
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

# sync_restore_backup TARGET_SITE TARGET_PUBLIC
# Restore target DB and entire public_html from BACKUP_DIR, plus saved original
# deploy-config.php if present. Used by automatic recovery and user rollback.
sync_restore_backup() {
  local target_site=$1 target_public=$2
  [[ -n "$BACKUP_DIR" && -f "$BACKUP_DIR/target.sql" && -f "$BACKUP_DIR/public_html.tar.gz" ]] || return 1
  sync_import_db "$TARGET_ENV" "$BACKUP_DIR/target.sql" || return 1
  rm -rf "$target_public" || return 1
  tar -xzf "$BACKUP_DIR/public_html.tar.gz" -C "$target_site" || return 1
  if [[ -f "$BACKUP_DIR/deploy-config.php.orig" ]]; then
    sync_restore_file_like "$BACKUP_DIR/deploy-config.php.orig" "$target_public/deploy-config.php" || return 1
    HOLD_RESTORE_NEEDED=0
  fi
  return 0
}
