#!/usr/bin/env bash
# shellcheck shell=bash
# Version: 6.0.0
# Shared migration state, manifest, payload, lock and maintenance helpers. Sourced, never executed.
#
# Owns the session directory layout, base64 manifest encoding/decoding, payload file building/loading,
# cross-operation locking with update/sync and Apache maintenance toggling for the source, target and gateway
# roles. Overrides honored: MIGRATE_STATE_ROOT, MIGRATE_LOCK_FILE, MAINTENANCE_CONF, MAINTENANCE_PAGE and
# TEMPLATE_DIR.

# Entry-point guard: executable entry points set LYQUIX_ENTRYPOINT=1 before sourcing libraries.
if [[ "${BASH_SOURCE[0]}" == "$0" || "${LYQUIX_ENTRYPOINT:-}" != 1 ]]; then
  echo "ERROR: ${BASH_SOURCE[0]##*/} is a library and must be sourced from a Lyquix entry point" >&2
  exit 1
fi
_script_dir=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
if ! declare -F log_error >/dev/null 2>&1; then . "$_script_dir/../shared/common.sh"; fi
unset _script_dir
: "${MIGRATE_STATE_ROOT:=/var/lib/lyquix/site-migrate}"
: "${MIGRATE_LOCK_FILE:=/run/lock/lyquix-site-migrate.lock}"
: "${MIGRATE_SESSION_ID:=}"
: "${MAINTENANCE_CONF:=/etc/apache2/conf-available/maintenance.conf}"
: "${MAINTENANCE_CONF_DISABLED:=${MAINTENANCE_CONF}.disabled}"
: "${MAINTENANCE_PAGE:=/etc/lyquix/maintenance.html}"
: "${TEMPLATE_DIR:=/usr/local/lib/lyquix/templates}"
MIGRATE_RESUME_DIR=""
MIGRATE_PAYLOAD_FILE=""
declare -gA MIGRATE_PAYLOAD=()

# Return 1 with an error unless the migration command runs as root.
migrate_require_root() { [[ "${EUID:-$(id -u)}" -eq 0 ]] || { log_error "site migration must run as root"; return 1; }; }

# Print a UTC timestamp session identifier (YYYYMMDDTHHMMSSZ).
migrate_new_session_id() { date -u +%Y%m%dT%H%M%SZ; }
# Print the state directory path for SESSION_ID under MIGRATE_STATE_ROOT.
migrate_session_dir() { printf '%s/%s\n' "${MIGRATE_STATE_ROOT%/}" "$1"; }

# Create a 0700 session directory with state/control subdirectories and role metadata.
migrate_state_init() { # SESSION_DIR ROLE RELEASE_TAG
  local dir=$1 role=$2 rel=$3
  case "$role" in source|target) ;; *) log_error "migrate_state_init: invalid role $role"; return 1;; esac
  if [[ -e "$dir" || -L "$dir" ]]; then
    [[ -d "$dir" && ! -L "$dir" ]] || { log_error "migrate_state_init: unsafe session directory $dir"; return 1; }
    return 0
  fi
  ( umask 077; mkdir -p "$dir/state" "$dir/control/source" "$dir/control/target" ) || return 1
  chmod 700 "$dir" "$dir/state" "$dir/control" "$dir/control/source" "$dir/control/target" || return 1
  migrate_state_set "$dir" role "$role" || return 1
  migrate_state_set "$dir" release_tag "$rel" || return 1
  migrate_state_set "$dir" status active || return 1
  migrate_state_mark "$dir" prepared
}

# Atomically write one validated state value as a 0600 regular file.
migrate_state_set() { # SESSION_DIR KEY VALUE
  local dir=$1 key=$2 value=$3 file tmp
  [[ "$key" =~ ^[a-z][a-z0-9_]{0,40}$ ]] || { log_error "invalid state key: $key"; return 1; }
  file="$dir/state/$key"
  tmp=$(umask 077; mktemp "$dir/state/.state.XXXXXX") || return 1
  { printf '%s' "$value" >"$tmp" && chmod 600 "$tmp" && mv -f "$tmp" "$file"; } || { rm -f "$tmp"; return 1; }
}
# Print one state value; missing or symlinked state files return 1.
migrate_state_get() { local f="$1/state/$2"; [[ -f "$f" && ! -L "$f" ]] || return 1; cat -- "$f"; }
# Record the session milestone name and its UTC timestamp.
migrate_state_mark() { migrate_state_set "$1" milestone "$2" && migrate_state_set "$1" milestone_time "$(date -u +%Y-%m-%dT%H:%M:%SZ)"; }

# Print active state directories for ROLE (source or target), if any.
migrate_find_interrupted_session() { # ROLE -> print compatible session dirs
  local role=$1 dir r s
  [[ -d "$MIGRATE_STATE_ROOT" ]] || return 1
  local found=0
  for dir in "$MIGRATE_STATE_ROOT"/*; do
    [[ -d "$dir" && ! -L "$dir" ]] || continue
    r=$(migrate_state_get "$dir" role 2>/dev/null || true)
    s=$(migrate_state_get "$dir" status 2>/dev/null || true)
    [[ "$r" == "$role" && "$s" == active ]] || continue
    printf '%s\n' "$dir"; found=1
  done
  (( found )) || return 1
}

# Returns 0 to continue the session in MIGRATE_RESUME_DIR, 1 when the operator declines, 2 when there is none and 3
# when several exist, which has to be resolved by hand.
migrate_prompt_resume() { # ROLE
  local role=$1 matches=() dir milestone release
  MIGRATE_RESUME_DIR=""
  mapfile -t matches < <(migrate_find_interrupted_session "$role") || true
  (( ${#matches[@]} > 0 )) || return 2
  if (( ${#matches[@]} > 1 )); then
    log_error "multiple interrupted $role migration sessions found; inspect $MIGRATE_STATE_ROOT"
    return 3
  fi
  dir=${matches[0]}
  milestone=$(migrate_state_get "$dir" milestone 2>/dev/null || echo unknown)
  release=$(migrate_state_get "$dir" release_tag 2>/dev/null || echo unknown)
  printf 'Interrupted %s migration session found: %s\n  state: %s  release: %s\n' "$role" "${dir##*/}" "$milestone" "$release"
  if ask_yes_no "Continue this migration session? [Y/n] " y; then MIGRATE_RESUME_DIR=$dir; return 0; fi
  return 1
}

# Encode validated host/port/user/password/host-key values as a base64 manifest.
migrate_manifest_encode() { # HOST PORT USER PASSWORD HOST_KEY
  local host=$1 port=$2 user=$3 password=$4 hostkey=$5
  [[ "$host" =~ ^[A-Za-z0-9._:-]+$ ]] || return 1
  [[ "$port" =~ ^[0-9]{1,5}$ ]] && (( 10#$port >= 1024 && 10#$port <= 65535 )) || return 1
  [[ "$user" =~ ^[a-z][a-z0-9-]{2,31}$ ]] || return 1
  [[ -n "$password" && "$password" != *$'\n'* ]] || return 1
  [[ "$hostkey" =~ ^SHA256:[A-Za-z0-9+/=]+$ ]] || return 1
  printf 'HOST=%s\nPORT=%s\nUSER=%s\nPASSWORD=%s\nHOST_KEY=%s\n' "$host" "$port" "$user" "$password" "$hostkey" | base64 -w0
}

# Strictly decode a base64 manifest into MIGRATE_MANIFEST_* globals.
migrate_manifest_decode() { # BASE64
  local b64=$1 tmp line key value ok=1
  local host="" port="" user="" password="" hostkey=""
  local -A seen=()
  [[ "$b64" =~ ^[A-Za-z0-9+/=]+$ ]] || return 1
  tmp=$(umask 077; mktemp "${TMPDIR:-/tmp}/lyquix-manifest.XXXXXX") || return 1
  if ! printf '%s' "$b64" | base64 -d >"$tmp" 2>/dev/null; then rm -f "$tmp"; return 1; fi
  if ! tr -d '\000' <"$tmp" | cmp -s - "$tmp"; then rm -f "$tmp"; return 1; fi
  while IFS= read -r line || [[ -n "$line" ]]; do
    [[ -n "$line" ]] || continue
    [[ "$line" == *=* ]] || { ok=0; break; }
    key=${line%%=*}; value=${line#*=}
    case "$key" in
      HOST|PORT|USER|PASSWORD|HOST_KEY) ;;
      *) ok=0; break ;;
    esac
    [[ -z "${seen[$key]+x}" ]] || { ok=0; break; }
    seen[$key]=1
    case "$key" in
      HOST) host=$value ;;
      PORT) port=$value ;;
      USER) user=$value ;;
      PASSWORD) password=$value ;;
      HOST_KEY) hostkey=$value ;;
    esac
  done <"$tmp"
  rm -f "$tmp"
  (( ok )) || return 1
  [[ "$host" =~ ^[A-Za-z0-9._:-]+$ ]] || return 1
  [[ "$port" =~ ^[0-9]{1,5}$ ]] && (( 10#$port >= 1024 && 10#$port <= 65535 )) || return 1
  [[ "$user" =~ ^[a-z][a-z0-9-]{2,31}$ ]] || return 1
  [[ -n "$password" ]] || return 1
  [[ "$hostkey" =~ ^SHA256:[A-Za-z0-9+/=]+$ ]] || return 1
  MIGRATE_MANIFEST_HOST=$host
  MIGRATE_MANIFEST_PORT=$port
  MIGRATE_MANIFEST_USER=$user
  MIGRATE_MANIFEST_PASSWORD=$password
  MIGRATE_MANIFEST_HOST_KEY=$hostkey
  return 0
}

# Create a new 0600 payload file with its header and target directory.
migrate_payload_begin() {
  local f=$1
  [[ -n "$f" ]] || return 1
  ( umask 077; : >"$f" ) && chmod 600 "$f" || return 1
  MIGRATE_PAYLOAD_FILE=$f
}
# Append one base64-encoded key/value record to a payload file.
migrate_payload_add() { # KEY VALUE | FILE KEY VALUE
  local f key value
  if (( $# == 3 )); then f=$1 key=$2 value=$3
  elif (( $# == 2 )); then f=$MIGRATE_PAYLOAD_FILE key=$1 value=$2
  else log_error "migrate_payload_add: expected KEY VALUE or FILE KEY VALUE"; return 1
  fi
  [[ -n "$f" && -f "$f" && ! -L "$f" ]] || return 1
  [[ "$key" =~ ^[A-Za-z0-9_.:-]{1,512}$ ]] || { log_error "invalid payload key: $key"; return 1; }
  printf '%s\t%s\n' "$key" "$(printf '%s' "$value" | base64 -w0)" >>"$f"
}
# Atomically move a completed payload file into place with mode 0600.
migrate_payload_end() {
  local f=$1 tmp bad=0
  [[ -f "$f" && ! -L "$f" ]] || return 1
  tmp=$(umask 077; mktemp "$(dirname "$f")/.payload.XXXXXX") || return 1
  if [[ -n "$(cut -f1 "$f" | sort | uniq -d)" ]]; then bad=1; fi
  if (( bad )); then rm -f "$tmp"; log_error "duplicate key in payload $f"; return 1; fi
  { sort -t $'\t' -k1,1 "$f" >"$tmp" && chmod 600 "$tmp" && mv -f "$tmp" "$f"; } || { rm -f "$tmp"; return 1; }
  if [[ "$f" == "$MIGRATE_PAYLOAD_FILE" ]]; then MIGRATE_PAYLOAD_FILE=""; fi
}
# Parse a payload file as data into the MIGRATE_PAYLOAD associative array.
migrate_payload_load() { # FILE -> global associative MIGRATE_PAYLOAD
  local f=$1 line key b64 value seen tmp ok=1
  local -A local_payload=()
  [[ -f "$f" && ! -L "$f" ]] || { log_error "payload missing or unsafe: $f"; return 1; }
  tmp=$(umask 077; mktemp "${TMPDIR:-/tmp}/lyquix-payload.XXXXXX") || return 1
  while IFS= read -r line || [[ -n "$line" ]]; do
    [[ -n "$line" ]] || continue
    if [[ "$line" != *$'\t'* ]]; then ok=0; break; fi
    key=${line%%$'\t'*}
    b64=${line#*$'\t'}
    if [[ ! "$key" =~ ^[A-Za-z0-9_.:-]{1,512}$ || ! "$b64" =~ ^[A-Za-z0-9+/=]*$ ]]; then ok=0; break; fi
    if [[ -n "${local_payload[$key]+x}" ]]; then log_error "duplicate payload key: $key"; ok=0; break; fi
    if ! printf '%s' "$b64" | base64 -d >"$tmp" 2>/dev/null; then ok=0; break; fi
    if ! tr -d '\000' <"$tmp" | cmp -s - "$tmp"; then ok=0; break; fi
    value=$( { cat -- "$tmp" && printf 'x'; } ) || { ok=0; break; }
    value=${value%x}
    local_payload["$key"]=$value
  done <"$f"
  rm -f "$tmp"
  (( ok )) || return 1
  declare -gA MIGRATE_PAYLOAD=()
  for seen in "${!local_payload[@]}"; do MIGRATE_PAYLOAD["$seen"]=${local_payload["$seen"]}; done
  return 0
}

# MySQL's own schemas, which are never migrated or replaced.
migrate_mysql_system_schema() { # NAME
  case "${1,,}" in
    mysql | sys | information_schema | performance_schema) return 0 ;;
  esac
  return 1
}

# Check that the filesystems of the given paths have room for the given sizes plus 10% and MARGIN_KB each. Paths may
# not exist yet; sizes on the same filesystem add up.
migrate_check_disk_space() { # MARGIN_KB PATH KB [PATH KB...]
  local margin=$1 path kb line mount required rc=0
  local -A need=() free=()
  shift
  while (( $# >= 2 )); do
    path=$1 kb=$2
    shift 2
    until [[ -e "$path" ]]; do path=$(dirname -- "$path"); done
    line=$("${MIGRATE_DF_BIN:-df}" -Pk -- "$path" 2>/dev/null | awk 'NR == 2 { print $4, $6 }') || line=""
    mount=${line#* } line=${line%% *}
    [[ "$line" =~ ^[0-9]+$ && "$mount" == /* ]] || { log_error "cannot read the free disk space of $path"; return 1; }
    free["$mount"]=$line
    need["$mount"]=$(( ${need["$mount"]:-0} + 10#$kb ))
  done
  for mount in "${!need[@]}"; do
    kb=${need[$mount]} line=${free[$mount]}
    required=$(( kb + kb / 10 + margin ))
    (( line < required )) || continue
    log_error "not enough disk space on $mount: $(( required / 1024 )) MB needed, $(( line / 1024 )) MB free"
    rc=1
  done
  return "$rc"
}

# Acquire the migration lock and reject conflicts with update/sync locks or sessions.
migrate_lock_acquire() {
  local dir sync_lock legacy_sync_lock sync_state update_lock conflict=""
  dir=$(dirname "$MIGRATE_LOCK_FILE")
  sync_lock=${SITE_SYNC_LOCK_FILE:-/run/lock/lyquix-site-sync.lock}
  legacy_sync_lock="${UPDATE_SYNC_LOCK_DIR:-/var/lib/lyquix/site-sync}/lock"
  sync_state="${SITE_SYNC_STATE_DIR:-/var/lib/lyquix/site-sync}/session.env"
  update_lock="${UPDATE_LOCK_PATH:-${UPDATE_LOCK_DIR:-/var/lib/lyquix/site-update}/lock}"
  mkdir -p "$dir" 2>/dev/null || true
  exec 8>"$MIGRATE_LOCK_FILE" || { log_error "cannot open migration lock $MIGRATE_LOCK_FILE"; return 1; }
  flock -n 8 || { { exec 8>&-; } 2>/dev/null || true; log_error "another migration operation is active ($MIGRATE_LOCK_FILE)"; return 1; }
  # Serialize with site-sync and site-update without creating or modifying their
  # lock paths: only inspect existing locks after taking our own.
  if [[ -e "$sync_lock" || -L "$sync_lock" ]]; then
    if ! flock -n "$sync_lock" true 2>/dev/null; then
      conflict="a site-sync operation is active; wait for it to finish before migrating ($sync_lock)"
    fi
  fi
  if [[ -z "$conflict" && ( -e "$legacy_sync_lock" || -L "$legacy_sync_lock" ) ]]; then
    conflict="a site-sync operation is active; wait for it to finish before migrating ($legacy_sync_lock)"
  fi
  if [[ -z "$conflict" && ( -e "$sync_state" || -L "$sync_state" ) ]]; then
    conflict="an unfinished site-sync session exists ($sync_state); run site-sync.sh status to inspect it or site-sync.sh abort to clear a partial hold before migrating"
  fi
  if [[ -z "$conflict" && ( -e "$update_lock" || -L "$update_lock" ) ]]; then
    conflict="a site-update operation is active; wait for it to finish before migrating ($update_lock)"
  fi
  if [[ -n "$conflict" ]]; then
    { exec 8>&-; } 2>/dev/null || true
    log_error "$conflict"
    return 1
  fi
}
# Release the migration lock file descriptor without disturbing stderr.
migrate_lock_release() { { exec 8>&-; } 2>/dev/null || true; }

# Enable Apache maintenance mode and reload Apache after validation.
migrate_maintenance_enable() {
  local page="$MAINTENANCE_PAGE" conf="$MAINTENANCE_CONF" disabled="$MAINTENANCE_CONF_DISABLED"
  local page_tpl="$TEMPLATE_DIR/etc/maintenance.html" conf_tpl="$TEMPLATE_DIR/apache2/maintenance.conf.tpl"
  [[ ! -L "$conf" && ! -L "$disabled" && ! -L "$page" ]] || { log_error "maintenance file is a symlink"; return 1; }
  if [[ ! -f "$conf" ]]; then
    [[ -f "$disabled" ]] || {
      [[ -r "$conf_tpl" ]] || return 1
      install -m 640 "$conf_tpl" "$disabled" || return 1
    }
    mv -f "$disabled" "$conf" || return 1
    if ! apache2ctl configtest || ! { systemctl reload apache2 || service apache2 reload; }; then
      mv -f "$conf" "$disabled" || true
      return 1
    fi
  fi
  if [[ ! -f "$page" && -r "$page_tpl" ]]; then install -m 644 "$page_tpl" "$page" || return 1; fi
  [[ -f "$page" ]] || return 1
}
# Disable Apache maintenance mode and reload Apache after validation.
migrate_maintenance_disable() {
  local conf="$MAINTENANCE_CONF" disabled="$MAINTENANCE_CONF_DISABLED"
  if [[ -f "$conf" ]]; then
    mv -f "$conf" "$disabled" || return 1
    if ! apache2ctl configtest || ! { systemctl reload apache2 || service apache2 reload; }; then
      mv -f "$disabled" "$conf" || true
      return 1
    fi
  fi
  return 0
}
