#!/usr/bin/env bash
# shellcheck shell=bash
# Version: 6.0.0
# Target side of a site migration: preflight of the fresh server, the connection to the source gateway and the
# resume of an interrupted session. Sourced, never executed.
#
# The manifest, payload and state files are parsed as data. The temporary password lives only in the session's
# manifest.password (read by ssh through askpass) and the gateway token in state/token; neither is logged or placed
# in process arguments. Callers may run these with errexit disabled, so every failure is returned explicitly.
#
# Overrides honored: MIGRATE_STATE_ROOT, MIGRATE_LOCK_FILE, MIGRATE_TARGET_SETUP_ENV, SITE_ROOT, OS_RELEASE, SETUP_PARENT_DIR,
#   MIGRATE_SSH_BIN, MIGRATE_SSH_KEYGEN_BIN, MIGRATE_SSH_KEYSCAN_BIN, MIGRATE_WAIT_TIMEOUT (seconds),
#   MIGRATE_POLL_INTERVAL (seconds)

# Entry-point guard: executable entry points set LYQUIX_ENTRYPOINT=1 before sourcing libraries.
if [[ "${BASH_SOURCE[0]}" == "$0" || "${LYQUIX_ENTRYPOINT:-}" != 1 ]]; then
  echo "ERROR: ${BASH_SOURCE[0]##*/} is a library and must be sourced from a Lyquix entry point" >&2
  exit 1
fi

_MIGRATE_TARGET_LIB_DIR=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
if ! declare -F log_msg >/dev/null 2>&1; then
  # shellcheck source=../common.sh
  . "$_MIGRATE_TARGET_LIB_DIR/../common.sh"
fi
if ! declare -F migrate_state_init >/dev/null 2>&1; then
  # shellcheck source=migrate-common.sh
  . "$_MIGRATE_TARGET_LIB_DIR/migrate-common.sh"
fi
if ! declare -F ubuntu_release_effective >/dev/null 2>&1; then
  # shellcheck source=../versioning.sh
  . "$_MIGRATE_TARGET_LIB_DIR/../versioning.sh"
fi

MIGRATE_TARGET_DIR=""
_MIGRATE_TARGET_REASON=""

# --- Host checks ---

# Print this host's Ubuntu release, if supported.
_migrate_target_release() {
  ubuntu_release_effective "${OS_RELEASE:-/etc/os-release}" \
    || { log_error "this server must run a supported Ubuntu release (24.04 or newer)"; return 1; }
}

migrate_target_target_os_ok() { # SOURCE_VERSION
  local source=${1:-} target
  [[ "$source" =~ ^[0-9]{2}\.[0-9]{2}$ ]] || { log_error "missing or invalid source Ubuntu release"; return 1; }
  target=$(_migrate_target_release) || return 1
  ubuntu_version_le "$source" "$target" \
    || { log_error "this server runs Ubuntu $target, which is older than the source server's $source"; return 1; }
}

migrate_target_require_fresh_host() {
  local env_file=${MIGRATE_TARGET_SETUP_ENV:-/etc/lyquix/setup.env} root=${SITE_ROOT:-/srv/www} entry
  [[ ! -e "$env_file" && ! -L "$env_file" ]] \
    || { log_error "this server is already set up ($env_file exists); migrate to a fresh server"; return 1; }
  [[ -e "$root" || -L "$root" ]] || return 0
  [[ -d "$root" ]] || { log_error "$root is not a directory; migrate to a fresh server"; return 1; }
  entry=$(find -H "$root" -mindepth 1 -maxdepth 1 -print -quit) || return 1
  [[ -z "$entry" ]] || { log_error "$root is not empty; migrate to a fresh server"; return 1; }
}

# --- Connection to the source ---

# Write OUT with the scanned keys of HOST:PORT whose fingerprint is the one in the manifest.
migrate_target_known_hosts_from_scan() { # HOST PORT EXPECTED_FP SCAN_FILE OUT
  local host=$1 port=$2 expected=$3 scan=$4 out=$5 line name type key extra fp tmpkey tmpout bad=0 matched=0
  [[ -f "$scan" && ! -L "$scan" && -s "$scan" ]] || { log_error "empty or unsafe host key scan"; return 1; }
  [[ ! -L "$out" && ! -d "$out" ]] || { log_error "unsafe known_hosts path: $out"; return 1; }
  tmpkey=$(umask 077; mktemp "$(dirname -- "$out")/.hostkey.XXXXXX") || return 1
  tmpout=$(umask 077; mktemp "$(dirname -- "$out")/.known.XXXXXX") || { rm -f "$tmpkey"; return 1; }
  while IFS= read -r line || [[ -n "$line" ]]; do
    [[ -n "$line" && "$line" != \#* ]] || continue
    read -r name type key extra <<<"$line"
    if [[ "$name" != "[$host]:$port" || ! "$type" =~ ^(ssh|ecdsa)-[A-Za-z0-9@.-]+$ \
      || ! "$key" =~ ^[A-Za-z0-9+/=]+$ || -n "$extra" ]]; then
      bad=1
      break
    fi
    printf '%s %s\n' "$type" "$key" >"$tmpkey" || { bad=1; break; }
    fp=$("${MIGRATE_SSH_KEYGEN_BIN:-ssh-keygen}" -lf "$tmpkey" -E sha256 | awk 'NR == 1 {print $2}') || fp=""
    [[ "$fp" == "$expected" ]] || continue
    printf '%s %s %s\n' "$name" "$type" "$key" >>"$tmpout" || { bad=1; break; }
    matched=1
  done <"$scan"
  rm -f "$tmpkey"
  if (( bad || ! matched )) || ! { chmod 600 "$tmpout" && mv -f "$tmpout" "$out"; }; then
    rm -f "$tmpout"
    log_error "the source host key does not match the manifest"
    return 1
  fi
}

migrate_target_write_askpass() { # DIR PASSWORD
  local dir=$1 password=$2
  rm -f -- "$dir/manifest.password" "$dir/askpass.sh" || return 1
  ( umask 077; printf '%s' "$password" >"$dir/manifest.password" ) && chmod 600 "$dir/manifest.password" || return 1
  ( umask 077; cat >"$dir/askpass.sh" <<'SH'
#!/usr/bin/env bash
printf '%s\n' "$(<"$MIGRATE_ASKPASS_FILE")"
SH
  ) && chmod 700 "$dir/askpass.sh" || return 1
  export MIGRATE_ASKPASS_FILE="$dir/manifest.password"
}

# Run a gateway command on the source.
migrate_target_remote() { # SSHDIR COMMAND
  local dir=$1 command=$2 host port user token file
  host=$(migrate_state_get "$dir" remote_host) && port=$(migrate_state_get "$dir" remote_port) \
    && user=$(migrate_state_get "$dir" remote_user) || { log_error "incomplete connection state: $dir"; return 1; }
  [[ "$host" =~ ^[A-Za-z0-9._:-]+$ && "$port" =~ ^[0-9]{1,5}$ && "$user" =~ ^[a-z][a-z0-9-]{2,31}$ ]] \
    || { log_error "invalid connection state: $dir"; return 1; }
  for file in known_hosts askpass.sh manifest.password; do
    [[ -f "$dir/$file" && ! -L "$dir/$file" ]] || { log_error "missing or unsafe $dir/$file"; return 1; }
  done
  token=$(migrate_state_get "$dir" token 2>/dev/null) || token=""
  (
    if [[ -n "$token" ]]; then export MIGRATE_GATEWAY_TOKEN=$token; else unset MIGRATE_GATEWAY_TOKEN; fi
    export SSH_ASKPASS="$dir/askpass.sh" SSH_ASKPASS_REQUIRE=force DISPLAY=none \
      MIGRATE_ASKPASS_FILE="$dir/manifest.password"
    # stdin is closed so ssh cannot swallow the operator's answers.
    exec "${MIGRATE_SSH_BIN:-ssh}" -p "$port" -o UserKnownHostsFile="$dir/known_hosts" \
      -o StrictHostKeyChecking=yes -o PreferredAuthentications=password -o PubkeyAuthentication=no \
      -o NumberOfPasswordPrompts=1 -o ConnectTimeout=10 -o SendEnv=MIGRATE_GATEWAY_TOKEN \
      "$user@$host" "$command" </dev/null
  )
}

# --- Preflight ---

# Create the session, verify the source and fetch its payload. The session stays in status "preparing", so it is
# not offered for resume, until the operator confirms.
_migrate_target_connect() { # DIR
  local dir=$1 host=$MIGRATE_MANIFEST_HOST port=$MIGRATE_MANIFEST_PORT scan token name release start out tmp
  migrate_state_init "$dir" target "$LYQUIX_SETUP_VERSION" && migrate_state_set "$dir" status preparing \
    && migrate_state_set "$dir" remote_host "$host" && migrate_state_set "$dir" remote_port "$port" \
    && migrate_state_set "$dir" remote_user "$MIGRATE_MANIFEST_USER" \
    && migrate_state_set "$dir" remote_host_key "$MIGRATE_MANIFEST_HOST_KEY" \
    || { log_error "cannot create the migration session"; return 1; }

  SETUP_DIR=$(setup_dir_create) || return 1
  migrate_state_set "$dir" setup_dir "$SETUP_DIR" || return 1
  ( umask 077; : >"$SETUP_DIR/lamp-ubuntu.log" ) && chmod 600 "$SETUP_DIR/lamp-ubuntu.log" || return 1
  LOG_FILE="$SETUP_DIR/lamp-ubuntu.log"

  migrate_target_write_askpass "$dir" "$MIGRATE_MANIFEST_PASSWORD" || { log_error "cannot write askpass"; return 1; }
  unset MIGRATE_MANIFEST_PASSWORD

  log_msg "Connecting to the source server $host port $port"
  scan=$(umask 077; mktemp "$dir/.scan.XXXXXX") || return 1
  "${MIGRATE_SSH_KEYSCAN_BIN:-ssh-keyscan}" -T 10 -p "$port" "$host" >"$scan" 2>/dev/null \
    || { log_error "cannot read the source host key from $host port $port"; return 1; }
  migrate_target_known_hosts_from_scan "$host" "$port" "$MIGRATE_MANIFEST_HOST_KEY" "$scan" "$dir/known_hosts" \
    || return 1
  rm -f "$scan"

  token=$(migrate_target_remote "$dir" 'site-migrate-gateway hello') \
    || { log_error "cannot authenticate to the source server"; return 1; }
  [[ "$token" =~ ^[A-Za-z0-9._:-]{1,256}$ ]] || { log_error "invalid session token from the source"; return 1; }
  migrate_state_set "$dir" token "$token" || return 1
  # From here on a failure is reported to the source, with this reason.
  _MIGRATE_TARGET_REASON=connect-report

  release=$(_migrate_target_release) || return 1
  name=${HOSTNAME//[^A-Za-z0-9._-]/}
  name=${name:0:80}
  migrate_target_remote "$dir" "site-migrate-gateway state-set connected ${name:-target}:ubuntu:$release" \
    || { log_error "cannot report to the source server"; return 1; }
  _MIGRATE_TARGET_REASON=timeout
  start=$SECONDS
  until out=$(migrate_target_remote "$dir" 'site-migrate-gateway state-get config-ready' 2>/dev/null) \
    && [[ -n "$out" ]]; do
    (( SECONDS - start < ${MIGRATE_WAIT_TIMEOUT:-300} )) \
      || { log_error "timed out waiting for the source configuration"; return 1; }
    sleep "${MIGRATE_POLL_INTERVAL:-2}"
  done

  _MIGRATE_TARGET_REASON=payload-fetch
  tmp=$(umask 077; mktemp "$dir/.config.XXXXXX") || return 1
  migrate_target_remote "$dir" 'site-migrate-gateway payload-get config.payload' >"$tmp" && [[ -s "$tmp" ]] \
    && chmod 600 "$tmp" && mv -f "$tmp" "$dir/config.payload" \
    || { log_error "cannot fetch the source configuration"; return 1; }
  _MIGRATE_TARGET_REASON=payload-invalid
  migrate_payload_load "$dir/config.payload" || { log_error "invalid source configuration"; return 1; }
}

# The source must run the same setup release, on an Ubuntu release this server is not older than.
_migrate_target_release_match() {
  local source=${MIGRATE_PAYLOAD[SETUP_VERSION]:-}
  [[ -n "$source" && "${source#v}" == "${LYQUIX_SETUP_VERSION#v}" ]] || {
    log_error "setup release mismatch: source ${source:-unknown}, this server ${LYQUIX_SETUP_VERSION#v};" \
      "the source server is still waiting until it receives this failure or is stopped there;" \
      "then start the migration again on both servers with the same release"
    return 1
  }
}

_migrate_target_summary() {
  local host=${MIGRATE_PAYLOAD[HOSTNAME]:-unknown} sites=${MIGRATE_PAYLOAD[SITE_GROUPS]:-}
  sites=${sites//$'\n'/, }
  log_msg "Source server: ${host//[[:cntrl:]]/} (Ubuntu ${MIGRATE_PAYLOAD[UBUNTU_RELEASE]})"
  log_msg "Sites: ${sites//[[:cntrl:]]/}"
  log_msg "Setup release: ${LYQUIX_SETUP_VERSION#v}"
  log_msg "This server: Ubuntu $(_migrate_target_release)"
}

# The source must also run a release this server can take over.
_migrate_target_compatible() {
  local source=${MIGRATE_PAYLOAD[UBUNTU_RELEASE]:-}
  _MIGRATE_TARGET_REASON=release-mismatch
  _migrate_target_release_match || return 1
  _MIGRATE_TARGET_REASON=payload-invalid
  [[ ! "$source" =~ ^[0-9]{2}\.[0-9]{2}$ ]] || _MIGRATE_TARGET_REASON=older-target
  migrate_target_target_os_ok "$source"
}

# Best effort: tell the source this migration stopped, so it restores service instead of waiting. Only possible
# once hello has stored the session token.
_migrate_target_report_terminal() { # DIR failed|aborted REASON
  [[ -f "$1/state/token" ]] || return 0
  if migrate_target_remote "$1" "site-migrate-gateway state-set $2 $3" >/dev/null 2>&1; then
    log_msg "The source server was notified and will restore service. Start the migration there again for a new command."
  else
    log_error "could not notify the source server; it is still waiting: press Ctrl-C there to restore service"
  fi
}

# Remove what this preflight created. Nothing else on the server has changed at this point.
_migrate_target_discard() { # DIR
  LOG_FILE=""
  [[ -z "${SETUP_DIR:-}" ]] || rm -rf -- "$SETUP_DIR"
  SETUP_DIR=""
  rm -rf -- "$1"
}

_migrate_target_interrupted() { # DIR EXIT_STATUS
  # A second signal or a closed terminal must not stop the report and cleanup.
  trap '' HUP INT TERM PIPE
  _migrate_target_report_terminal "$1" aborted interrupted || true
  _migrate_target_discard "$1" || true
  exit "$2"
}

# A preflight killed before the confirmation leaves a "preparing" session holding the temporary password. The caller
# holds the migration lock, so none of these belongs to a running preflight.
_migrate_target_remove_stale_sessions() {
  local dir setup parent=${SETUP_PARENT_DIR:-/root}
  parent=${parent%/}
  for dir in "${MIGRATE_STATE_ROOT%/}"/*; do
    [[ -d "$dir" && ! -L "$dir" && -d "$dir/state" && ! -L "$dir/state" ]] || continue
    [[ "$(migrate_state_get "$dir" role 2>/dev/null)" == target \
      && "$(migrate_state_get "$dir" status 2>/dev/null)" == preparing ]] || continue
    setup=$(migrate_state_get "$dir" setup_dir 2>/dev/null) || setup=""
    if [[ "$setup" == "$parent/lamp-setup-"* && "${setup#"$parent/"}" != */* && -d "$setup" && ! -L "$setup" ]]; then
      rm -rf -- "$setup" || return 1
    fi
    rm -rf -- "$dir" || return 1
    log_msg "Removed an unconfirmed migration session: ${dir##*/}"
  done
}

# On success MIGRATE_TARGET_DIR, MIGRATE_PAYLOAD, SETUP_DIR and LOG_FILE are set. When the operator declines it
# also returns 0, leaving MIGRATE_TARGET_DIR empty.
migrate_target_preflight() { # MANIFEST_B64
  local dir rc=0 declined=0
  MIGRATE_TARGET_DIR="" SETUP_DIR="" _MIGRATE_TARGET_REASON=""
  migrate_require_root || return 1
  [[ -n "${LYQUIX_SETUP_VERSION:-}" ]] || { log_error "LYQUIX_SETUP_VERSION is required"; return 1; }
  migrate_manifest_decode "$1" || { log_error "invalid migration manifest"; return 1; }
  migrate_lock_acquire || return 1
  _migrate_target_remove_stale_sessions || { log_error "cannot remove an unconfirmed session"; return 1; }
  migrate_target_require_fresh_host || return 1
  _migrate_target_release >/dev/null || return 1
  if migrate_find_interrupted_session target >/dev/null; then
    log_error "an interrupted migration session exists; run lamp-ubuntu.sh again and continue it"
    return 1
  fi
  dir=$(migrate_session_dir "$(migrate_new_session_id)") || return 1
  [[ ! -e "$dir" && ! -L "$dir" ]] || { log_error "session directory already exists, try again: $dir"; return 1; }

  # The path is expanded now; SETUP_DIR when the signal arrives.
  trap "_migrate_target_interrupted ${dir@Q} 129" HUP
  trap "_migrate_target_interrupted ${dir@Q} 130" INT
  trap "_migrate_target_interrupted ${dir@Q} 143" TERM
  if _migrate_target_connect "$dir" && _migrate_target_compatible; then
    _migrate_target_summary
    if ask_yes_no "Provision this server and migrate these sites now?" n; then
      _MIGRATE_TARGET_REASON=local-state
      migrate_state_set "$dir" status active || rc=1
    else
      declined=1
    fi
  else
    rc=1
  fi
  unset MIGRATE_MANIFEST_PASSWORD

  if (( rc || declined )); then
    trap '' HUP INT TERM
    if (( declined )); then
      log_msg "Migration not started, no changes were made."
      _migrate_target_report_terminal "$dir" aborted declined
    else
      _migrate_target_report_terminal "$dir" failed "$_MIGRATE_TARGET_REASON"
    fi
    _migrate_target_discard "$dir"
    trap - HUP INT TERM
    return "$rc"
  fi
  trap - HUP INT TERM
  MIGRATE_TARGET_DIR=$dir
}

# --- Resume ---

# Load an interrupted session from local state only: the source may no longer be reachable after cutover.
migrate_target_resume_preflight() { # SESSION_DIR
  local dir=$1 source release
  MIGRATE_TARGET_DIR=""
  migrate_require_root || return 1
  [[ "$dir" == "${MIGRATE_STATE_ROOT%/}/${dir##*/}" && "${dir##*/}" != . && "${dir##*/}" != .. \
    && -d "$dir" && ! -L "$dir" ]] || { log_error "not a migration session directory: $dir"; return 1; }
  [[ "$(migrate_state_get "$dir" role)" == target && "$(migrate_state_get "$dir" status)" == active ]] \
    || { log_error "not an active target migration session: $dir"; return 1; }
  _migrate_target_release >/dev/null || return 1
  migrate_payload_load "$dir/config.payload" || { log_error "cannot resume without $dir/config.payload"; return 1; }
  release=${LYQUIX_SETUP_VERSION:-}
  source=${MIGRATE_PAYLOAD[SETUP_VERSION]:-}
  [[ -z "$release" || "${source#v}" == "${release#v}" ]] \
    || { log_error "session needs setup release ${source:-unknown}, not ${release#v}"; return 1; }
  SETUP_DIR=$(migrate_state_get "$dir" setup_dir) && [[ -d "$SETUP_DIR" && ! -L "$SETUP_DIR" ]] \
    || { log_error "setup directory of the session is missing"; return 1; }
  LOG_FILE="$SETUP_DIR/lamp-ubuntu.log"
  MIGRATE_TARGET_DIR=$dir
}

# --- Entry ---

migrate_target_main() { # MODE ARG
  local mode=${1:-} arg=${2:-}
  migrate_require_root || return 1
  case "$mode" in
    manifest)
      migrate_target_preflight "$arg" || return 1
      [[ -n "$MIGRATE_TARGET_DIR" ]] || return 0
      migrate_target_provision || return 1
      migrate_target_pull_data "$MIGRATE_TARGET_DIR" || return 1
      migrate_target_disable_maintenance_confirmed || return 1
      migrate_target_finalize "$MIGRATE_TARGET_DIR" ;;
    resume)
      migrate_target_resume_preflight "$arg" || return 1
      migrate_target_resume "$arg" ;;
    *) log_error "invalid migration mode: $mode"; return 1 ;;
  esac
}
