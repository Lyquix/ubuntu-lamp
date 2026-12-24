#!/usr/bin/env bash
# shellcheck shell=bash
# Version: 6.0.0
# Data transfer for a site migration: the source allowlist and database dumps, and the target's rsync pulls and
# database import. Sourced, never executed.
#
# Callers may run these with errexit disabled, so every failure is returned explicitly. The source server is only
# read. The session token reaches rsync through its environment, and database credentials stay in MYSQL_CNF.
#
# migrate_transfer_pull_path needs MIGRATE_REMOTE_USER, MIGRATE_REMOTE_HOST, MIGRATE_REMOTE_PORT and
# MIGRATE_KNOWN_HOSTS, and the caller's SSH_ASKPASS environment for the password.
# Overrides honored: MYSQL_CNF, MIGRATE_MYSQLDUMP_BIN, MIGRATE_MYSQL_BIN, MIGRATE_RSYNC_BIN, MIGRATE_SSH_BIN

# Entry-point guard: executable entry points set LYQUIX_ENTRYPOINT=1 before sourcing libraries.
if [[ "${BASH_SOURCE[0]}" == "$0" || "${LYQUIX_ENTRYPOINT:-}" != 1 ]]; then
  echo "ERROR: ${BASH_SOURCE[0]##*/} is a library and must be sourced from a Lyquix entry point" >&2
  exit 1
fi

_MIGRATE_TRANSFER_DIR=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
if ! declare -F log_msg >/dev/null 2>&1; then
  # shellcheck source=../shared/common.sh
  . "$_MIGRATE_TRANSFER_DIR/../shared/common.sh"
fi
if ! declare -F migrate_payload_load >/dev/null 2>&1; then
  # shellcheck source=common.sh
  . "$_MIGRATE_TRANSFER_DIR/common.sh"
fi

# --- Allowlist ---

# The accepted characters are those of the gateway, which refuses anything else.
_migrate_transfer_path_safe() { # PATH
  local path=$1 real
  [[ "$path" =~ ^/[A-Za-z0-9._+:/=,@-]*$ && "$path/" != */../* && "$path" != /root/lamp-setup-* ]] || return 1
  real=$(realpath -m -- "$path") || return 1
  # A difference means a symlink leads elsewhere. An empty value is the filesystem root.
  path=${path%/}
  [[ -n "$path" && "${real%/}" == "$path" ]]
}

# Validate source paths and write the sorted 0600 rsync allowlist.
migrate_transfer_build_allowlist_paths() { # SOURCE_PATHS OUT_ALLOW
  local src=$1 out=$2 line tmp
  local -a paths=()
  [[ -f "$src" && ! -L "$src" && -r "$src" ]] || { log_error "source path list missing or unsafe: $src"; return 1; }
  [[ ! -d "$out" ]] || { log_error "allowlist path is a directory: $out"; return 1; }
  while IFS= read -r line || [[ -n "$line" ]]; do
    [[ -n "$line" ]] || continue
    _migrate_transfer_path_safe "$line" || { log_error "unsafe source path: ${line@Q}"; return 1; }
    paths+=("$line")
  done <"$src"
  (( ${#paths[@]} > 0 )) || { log_error "no source paths to migrate in $src"; return 1; }
  tmp=$(umask 077; mktemp "$(dirname -- "$out")/.allow.XXXXXX") || return 1
  { printf '%s\n' "${paths[@]}" | LC_ALL=C sort -u >"$tmp" && chmod 600 "$tmp" && mv -f "$tmp" "$out"; } \
    || { rm -f "$tmp"; return 1; }
}

# Build the session allowlist from the exported source.paths file.
migrate_transfer_build_allowlist() { # DIR
  migrate_transfer_build_allowlist_paths "$1/source.paths" "$1/allow"
}

# --- Databases ---

# Print the unique database names of the loaded payload, sorted. All are validated before any is used.
# MySQL's own schemas are refused so that a bad payload can never drop one.
_migrate_transfer_databases() {
  local key name
  local -a names=()
  for key in "${!MIGRATE_PAYLOAD[@]}"; do
    [[ "$key" == SITE_ENV_DBNAME:* ]] || continue
    name=${MIGRATE_PAYLOAD[$key]}
    [[ "$name" =~ ^[A-Za-z0-9_]+$ ]] || { log_error "invalid database name in payload: $key"; return 1; }
    ! migrate_mysql_system_schema "$name" || { log_error "system database name in payload: $key"; return 1; }
    names+=("$name")
  done
  (( ${#names[@]} > 0 )) || return 0
  printf '%s\n' "${names[@]}" | LC_ALL=C sort -u
}

# Dump the migrated local databases into the session payload directory.
migrate_transfer_dump_local() { # DIR PAYLOAD_FILE [OUTFILE]
  local dir=$1 payload=$2 out=${3:-$1/databases.sql} list tmp
  local -a names=()
  migrate_payload_load "$payload" || return 1
  if [[ "${MIGRATE_PAYLOAD[MYSQL_MODE]:-local}" == external ]]; then
    log_msg "External MySQL: database contents are not migrated and database passwords are not rotated."
    return 0
  fi
  list=$(_migrate_transfer_databases) || return 1
  [[ ! -d "$out" ]] || { log_error "dump path is a directory: $out"; return 1; }
  tmp=$(umask 077; mktemp "$dir/.databases.sql.XXXXXX") || return 1
  # The empty file is still written: the target may request it.
  if [[ -z "$list" ]]; then
    log_msg "No site databases found; skipping database dump."
    { chmod 600 "$tmp" && mv -f "$tmp" "$out"; } || { rm -f "$tmp"; log_error "cannot write $out"; return 1; }
    return 0
  fi
  mapfile -t names <<<"$list"
  { "${MIGRATE_MYSQLDUMP_BIN:-mysqldump}" --defaults-extra-file="${MYSQL_CNF:-/root/.my.cnf}" \
      --single-transaction --quick --routines --triggers --events --hex-blob --default-character-set=utf8mb4 \
      --databases "${names[@]}" >"$tmp" && chmod 600 "$tmp" && mv -f "$tmp" "$out"; } \
    || { rm -f "$tmp"; log_error "database dump failed"; return 1; }
}

# Import the migration dump into the target local MySQL schemas.
migrate_transfer_mysql_import() { # PAYLOAD_FILE DUMP_FILE
  local payload=$1 dump=$2 list db
  local -a mysql=("${MIGRATE_MYSQL_BIN:-mysql}" --defaults-extra-file="${MYSQL_CNF:-/root/.my.cnf}")
  migrate_payload_load "$payload" || return 1
  if [[ "${MIGRATE_PAYLOAD[MYSQL_MODE]:-local}" == external ]]; then
    log_msg "External MySQL: skipping dump import."
    return 0
  fi
  list=$(_migrate_transfer_databases) || return 1
  if [[ -z "$list" ]]; then
    log_msg "No site databases found; skipping dump import."
    return 0
  fi
  [[ -f "$dump" && ! -L "$dump" && -r "$dump" && -s "$dump" ]] \
    || { log_error "database dump missing, empty or unsafe: $dump"; return 1; }
  while IFS= read -r db; do
    "${mysql[@]}" -e "DROP DATABASE IF EXISTS \`$db\`" || { log_error "cannot drop database $db"; return 1; }
  done <<<"$list"
  "${mysql[@]}" <"$dump" || { log_error "database import failed"; return 1; }
}

# --- File transfer ---

# Files the target generates itself for the site directory SITE_DIR below the transfer root. One argument per line.
# The leading slash anchors each pattern, so a site's own files with these names in other directories are copied.
migrate_transfer_site_excludes() { # SITE_DIR WORDPRESS DEPLOY
  local dir=$1 name
  local -a names=("${SITE_NONWP_CONFIG_FILES[@]}")
  [[ "$2" != 1 ]] || names+=(wp-config.php wp-secrets.php)
  [[ "$3" != 1 ]] || names+=("${SITE_DEPLOY_FILES[@]}")
  for name in "${names[@]}"; do printf -- '--exclude=/%s/public_html/%s\n' "$dir" "$name"; done
  printf -- '--exclude=/%s/.htpasswd\n' "$dir"
}

# One argument per line. --protect-args would hide the path from the gateway, which then rejects the request.
migrate_transfer_rsync_args() { # FINAL
  case "$1" in
    0) printf '%s\n' -aHAX --numeric-ids ;;
    1) printf '%s\n' -aHAX --numeric-ids --delete ;;
    *) log_error "migrate_transfer_rsync_args: FINAL must be 0 or 1"; return 1 ;;
  esac
}

# Files can disappear while a live server is copied (rsync status 24). The copy is repeated once; if it happens again,
# only the final copy fails, since an earlier one is followed by another.
migrate_transfer_pull_path() { # TOKEN REMOTE_SPEC DEST FINAL [RSYNC_ARGS...]
  local token=${1:-} remote=${2:-} dest=${3:-} final=${4:-} list name host ssh attempt rc
  local -a args=()
  [[ -n "$token" && -n "$remote" && -n "$dest" ]] \
    || { log_error "migrate_transfer_pull_path: TOKEN, REMOTE_SPEC and DEST are required"; return 1; }
  shift 4 || return 1
  for name in MIGRATE_REMOTE_USER MIGRATE_REMOTE_HOST MIGRATE_REMOTE_PORT MIGRATE_KNOWN_HOSTS; do
    [[ -n "${!name:-}" ]] || { log_error "migrate_transfer_pull_path: $name is not set"; return 1; }
  done
  list=$(migrate_transfer_rsync_args "$final") || return 1
  mapfile -t args <<<"$list"
  host=$MIGRATE_REMOTE_HOST
  # rsync splits host and path at the first colon unless an IPv6 address is bracketed.
  [[ "$host" != *:* ]] || host="[$host]"
  ssh="${MIGRATE_SSH_BIN:-ssh} -p $MIGRATE_REMOTE_PORT -o UserKnownHostsFile=$MIGRATE_KNOWN_HOSTS"
  ssh+=" -o StrictHostKeyChecking=yes -o PreferredAuthentications=password -o PubkeyAuthentication=no"
  ssh+=" -o SendEnv=MIGRATE_GATEWAY_TOKEN"
  for attempt in 1 2; do
    rc=0
    MIGRATE_GATEWAY_TOKEN="$token" "${MIGRATE_RSYNC_BIN:-rsync}" "${args[@]}" "$@" \
      -e "$ssh" --rsync-path="site-migrate-gateway rsync" \
      "$MIGRATE_REMOTE_USER@$host:$remote" "$dest" || rc=$?
    (( rc == 24 )) || return "$rc"
    (( attempt == 2 )) || log_msg "Files disappeared from $remote during the copy; copying it again."
  done
  [[ "$final" == 0 ]] || { log_error "files keep disappearing from $remote during the final copy"; return "$rc"; }
  log_msg "WARNING: files disappeared again from $remote during the copy; the remaining files were copied."
}

# The source's own sync and update backups stay behind.
migrate_transfer_pull_backups() { # TOKEN REMOTE_SPEC DEST FINAL
  migrate_transfer_pull_path "$1" "$2" "$3" "$4" --exclude=/site-sync --exclude=/update
}
