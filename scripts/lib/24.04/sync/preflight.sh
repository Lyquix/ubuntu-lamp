#!/usr/bin/env bash
# Version: 6.0.0
# sync/preflight.sh - site-sync preflight checks, action preview and disk-space estimation.
# Sourced by site-sync.sh after sync/config.sh. All checks are read-only: production maintenance includes,
# master-push warnings, file/DB previews, source size estimation and target disk-space validation.

# Entry-point guard: executable entry points set LYQUIX_ENTRYPOINT=1 before sourcing libraries.
if [[ "${BASH_SOURCE[0]}" == "$0" || "${LYQUIX_ENTRYPOINT:-}" != 1 ]]; then
  echo "ERROR: ${BASH_SOURCE[0]##*/} is a library and must be sourced from a Lyquix entry point" >&2
  exit 1
fi
# sync_preflight_production_vhosts
# Every production vhost (including vanity and SSL vhosts) must include
# MAINTENANCE_CONF because a production launch activates maintenance there.
sync_preflight_production_vhosts() {
  local i found=0
  for i in "${!VHOST_FILES[@]}"; do
    [[ "${VHOST_ENVS[$i]}" == production ]] || continue
    found=$((found + 1))
    grep -qF "IncludeOptional $MAINTENANCE_CONF" "${VHOST_FILES[$i]}" \
      || die "production vhost ${VHOST_FILES[$i]} does not include $MAINTENANCE_CONF (add IncludeOptional inside the VirtualHost)"
  done
  (( found > 0 )) || die "no enabled production vhost found"
}

# sync_fetch_target_commit TARGET_SITE
# Fetch the configured target branch into the target Git checkout as www-data and
# resolve its latest commit and short subject. Sets TARGET_COMMIT and TARGET_SUBJECT;
# dies if the fetch or resolution fails. Used for the confirmation display, preview
# and deployment context.
sync_fetch_target_commit() {
  local target_site=$1
  if ! runuser -u www-data -- git --git-dir="$target_site/git/.git" --work-tree="$target_site/git/" fetch --tags origin "+refs/heads/$TARGET_BRANCH:refs/remotes/origin/$TARGET_BRANCH" >/dev/null 2>&1; then
    die "failed to fetch branch $TARGET_BRANCH from target Git checkout"
  fi
  TARGET_COMMIT=$(runuser -u www-data -- git --git-dir="$target_site/git/.git" --work-tree="$target_site/git/" rev-parse "refs/remotes/origin/$TARGET_BRANCH") \
    || die "cannot resolve branch $TARGET_BRANCH commit"
  TARGET_SUBJECT=$(runuser -u www-data -- git --git-dir="$target_site/git/.git" --work-tree="$target_site/git/" log -1 --pretty=format:'%h %s' "refs/remotes/origin/$TARGET_BRANCH") \
    || die "cannot read branch $TARGET_BRANCH commit"
}

# sync_show_final_file_preview SOURCE_SITE TARGET_SITE OLD_VERSION
# Build the effective final public_html file set read-only:
#   1. start with ALL current target files (copy never deletes; target-only files
#      and excluded/non-included target files stay),
#   2. selected source public_html files overwrite/add (all minus exclude
#      patterns, or only include-matched paths),
#   3. overlay target branch tracked files/deletions from the target commit
#      (deploy.php deletes tracked files removed in the repo).
# Compare final vs current target and print one combined added/modified/deleted
# preview (rsync-style size+mtime quick check, plus git code changes). Never writes.
sync_show_final_file_preview() {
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
    if [[ "$EFFECTIVE_FILES_MODE" == include ]] && ! sync_file_matches_any "$rel" "${EFFECTIVE_FILES_PATTERNS[@]}"; then
      continue
    fi
    if [[ "$EFFECTIVE_FILES_MODE" == exclude ]] && sync_file_matches_any "$rel" "${EFFECTIVE_FILES_PATTERNS[@]}"; then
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

# sync_show_action_warning SOURCE_SITE TARGET_SITE
# Print the destructive-action warning and effective resolved plan before any
# change: exact database include/exclude tables, exact file include/exclude
# patterns, hooks, code deploy branch/commit, maintenance use, and one combined
# final public_html changes preview. No references to config scope internals or
# a separate matched-rules section.
sync_show_action_warning() {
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

  if sync_maintenance_needed; then
    log_msg "  Maintenance: yes (production launch)"
  else
    log_msg "  Maintenance: no"
  fi

  sync_show_final_file_preview "$source_site" "$target_site" "$old_version"
}

# sync_file_matches_any RELPATH PATTERN...
# Return 0 when RELPATH matches any bash-glob pattern (patterns use normal
# globbing where * also crosses /). Used for file rules and preview resolution.
sync_file_matches_any() {
  local rel=$1; shift
  local pat
  for pat in "$@"; do
    [[ "$rel" == $pat ]] && return 0
  done
  return 1
}

# sync_db_matches_any TABLENAME PATTERN...
# Return 0 when TABLENAME matches any table pattern (for example wp_statistics_*).
sync_db_matches_any() {
  local table=$1; shift
  local pat
  for pat in "$@"; do
    [[ "$table" == $pat ]] && return 0
  done
  return 1
}

# sync_human_bytes BYTES
# Format an integer byte count as a short human-readable value (B/KiB/MiB/GiB).
sync_human_bytes() {
  awk -v b="$1" 'BEGIN {
    split("B KiB MiB GiB TiB", u, " "); i = 1;
    while (b >= 1024 && i < 5) { b /= 1024; i++ }
    printf "%.1f %s", b, u[i]
  }'
}

# sync_existing_parent PATH
# Walk up to the nearest existing directory/file so filesystems that have not
# been created yet (for example BACKUP_ROOT) are checked on their target mount.
sync_existing_parent() {
  local p=$1
  while [[ ! -e "$p" ]]; do
    p=$(dirname "$p")
    [[ "$p" == / ]] && break
  done
  printf '%s' "$p"
}

# sync_estimate_selected_source_bytes SOURCE_PUBLIC
# Sum apparent sizes of source public_html files selected by effective file
# include/exclude rules. Used to estimate the temporary staging copy space under
# the target site (worst case: all selected files are new/overwritten before the
# old target directory is removed). Prints bytes on stdout.
sync_estimate_selected_source_bytes() {
  local source_public=$1 rel size total=0
  while IFS=$'\t' read -r rel size; do
    [[ -n "$rel" && "$size" =~ ^[0-9]+$ ]] || continue
    if [[ "$EFFECTIVE_FILES_MODE" == include ]] && ! sync_file_matches_any "$rel" "${EFFECTIVE_FILES_PATTERNS[@]}"; then
      continue
    fi
    if [[ "$EFFECTIVE_FILES_MODE" == exclude ]] && sync_file_matches_any "$rel" "${EFFECTIVE_FILES_PATTERNS[@]}"; then
      continue
    fi
    total=$((total + size))
  done < <(cd "$source_public" && find . \( -type f -o -type l \) -printf '%P\t%s\n')
  printf '%s' "$total"
}

# sync_db_size_bytes ENV
# Query information_schema for data+index bytes of the environment database using
# the admin option file. Prints 0 if MySQL returns an empty/zero result; dies on
# query failure because a reliable disk estimate is required before changes.
sync_db_size_bytes() {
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

# sync_check_disk_space SOURCE_SITE TARGET_SITE
# Estimate peak extra space required before changing anything:
#   - backup filesystem: target DB dump + target public_html archive;
#   - temp filesystem: source DB dump;
#   - target site filesystem: staged selected source public_html copy (worst case).
# Database dumps are estimated conservatively as DB data+index +20% +1MiB; target
# archive as target HTML size +10% +1MiB. Each involved filesystem gets a 10% +
# 256MiB buffer. Logs a summary; if any shortage is found logs an error and asks
# for explicit confirmation before continuing. On refusal nothing has been changed.
sync_check_disk_space() {
  local source_site=$1 target_site=$2
  local source_public="$1/public_html" target_public="$2/public_html"
  local target_html target_db source_db target_dump source_dump target_archive
  local backup_need source_bytes temp_dir
  local -A need=() labels=() paths=()
  local dev p label bytes parent avail required buffer short total_insufficient=0

  target_html=$(du -sb "$target_public" | awk '{print $1}') || die "cannot size target public_html"
  [[ "$target_html" =~ ^[0-9]+$ ]] || die "cannot size target public_html"
  source_bytes=$(sync_estimate_selected_source_bytes "$source_public") || die "cannot size source public_html"
  target_db=$(sync_db_size_bytes "$TARGET_ENV")
  source_db=$(sync_db_size_bytes "$SOURCE_ENV")
  target_dump=$((target_db + target_db / 5 + 1048576))
  source_dump=$((source_db + source_db / 5 + 1048576))
  target_archive=$((target_html + target_html / 10 + 1048576))
  backup_need=$((target_dump + target_archive))
  temp_dir="${TMPDIR:-/tmp}"

  # Accumulate the required bytes for a path on its filesystem for the disk-space check.
  _sync_add_requirement() { # _sync_add_requirement LABEL PATH BYTES
    local label=$1 path=$2 bytes=$3 p dev
    p=$(sync_existing_parent "$path")
    dev=$(stat -c '%d' "$p") || die "cannot inspect filesystem for $path"
    need["$dev"]=$(( ${need[$dev]:-0} + bytes ))
    if [[ -n "${labels[$dev]:-}" ]]; then labels["$dev"]+=" + $label"; else labels["$dev"]=$label; fi
    paths["$dev"]=$p
  }

  _sync_add_requirement "backup files" "$BACKUP_ROOT" "$backup_need"
  _sync_add_requirement "temporary DB dump" "$temp_dir" "$source_dump"
  _sync_add_requirement "target staging copy" "$target_site" "$source_bytes"

  for dev in "${!need[@]}"; do
    bytes=${need[$dev]}
    buffer=$((bytes / 10 + 268435456))
    required=$((bytes + buffer))
    p=${paths[$dev]}
    avail=$(df -Pk "$p" | awk 'NR==2 {print $4}') || die "cannot determine available disk space for $p"
    [[ "$avail" =~ ^[0-9]+$ ]] || die "cannot determine available disk space for $p"
    avail=$((avail * 1024))
    log_msg "Disk space check: ${labels[$dev]} at $p requires $(sync_human_bytes "$required") (including $(sync_human_bytes "$buffer") buffer); available $(sync_human_bytes "$avail")"
    if (( avail < required )); then
      short=$((required - avail))
      log_error "Not enough disk space for ${labels[$dev]} at $p: need $(sync_human_bytes "$required") including buffer, available $(sync_human_bytes "$avail"), short by $(sync_human_bytes "$short")"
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

# sync_preflight SOURCE_SITE TARGET_SITE
# Validate required commands, templates/maintenance vhost includes (production
# launch only), /root/.my.cnf, site paths, DB_NAME via wp-secrets.php, WP-CLI for
# WordPress targets, launch git/deploy files + branch, and no leftover session.
sync_preflight() {
  local source_site=$1 target_site=$2 source_public target_public cmd env db branch file
  local -a required=(mysql mysqldump rsync tar php apache2ctl systemctl runuser)
  for cmd in "${required[@]}"; do
    command -v "$cmd" >/dev/null 2>&1 || die "required command not found: $cmd"
  done
  PHP_BIN=$(command -v php)
  [[ -r "$TEMPLATE_DIR/etc/maintenance.html" ]] || die "missing maintenance page template: $TEMPLATE_DIR/etc/maintenance.html"
  if sync_maintenance_needed; then
    [[ -r "$TEMPLATE_DIR/apache2/maintenance.conf.tpl" ]] || die "missing maintenance config template: $TEMPLATE_DIR/apache2/maintenance.conf.tpl"
    sync_preflight_production_vhosts
  fi
  sync_verify_mysql_admin_cnf "$MYSQL_CNF_FILE"
  source_public="$source_site/public_html"
  target_public="$target_site/public_html"
  [[ -d "$source_public" && ! -L "$source_public" ]] || die "source site public_html not found: $source_public"
  [[ -d "$target_public" && ! -L "$target_public" ]] || die "target site public_html not found: $target_public"
  for env in "$SOURCE_ENV" "$TARGET_ENV"; do
    file="${SITE_DIR[$env]}/public_html/wp-secrets.php"
    if ! db=$(sync_read_wp_secret "$file" "$env" DB_NAME); then
      die "cannot read DB_NAME for $env from $file"
    fi
    DB_NAME[$env]=$db
  done
  # A custom WordPress table prefix must match on both environments: the copy overwrites the target
  # wp-config.php and the imported tables keep the source prefix, so a mismatch would break the target.
  local source_prefix="" target_prefix="" prefix
  for env in "$SOURCE_ENV" "$TARGET_ENV"; do
    file="${SITE_DIR[$env]}/public_html/wp-config.php"
    [[ -e "$file" || -L "$file" ]] || continue
    [[ -f "$file" && ! -L "$file" ]] || die "unsafe WordPress config for $env: $file"
    if ! prefix=$(wp_config_table_prefix "$file"); then
      die "cannot read a valid WordPress table prefix for $env from $file"
    fi
    if [[ "$env" == "$SOURCE_ENV" ]]; then source_prefix=$prefix; else target_prefix=$prefix; fi
  done
  if [[ -n "$source_prefix" && -n "$target_prefix" && "$source_prefix" != "$target_prefix" ]]; then
    die "WordPress table prefixes differ between $SOURCE_ENV ($source_prefix) and $TARGET_ENV ($target_prefix); align wp-config.php before syncing"
  fi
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
  if ! branch=$(sync_read_deploy_branch "$target_public/deploy-config.php" "$TARGET_ENV"); then
    die "cannot determine branch from $target_public/deploy-config.php"
  fi
  TARGET_BRANCH=$branch
  sync_validate_hook_scripts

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
      if sync_db_matches_any "$table" "${EFFECTIVE_DB_PATTERNS[@]}"; then SELECTED_TABLES+=("$table"); else EXCLUDED_TABLES+=("$table"); fi
    elif [[ "$EFFECTIVE_DB_MODE" == exclude ]]; then
      if sync_db_matches_any "$table" "${EFFECTIVE_DB_PATTERNS[@]}"; then EXCLUDED_TABLES+=("$table"); else SELECTED_TABLES+=("$table"); fi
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
