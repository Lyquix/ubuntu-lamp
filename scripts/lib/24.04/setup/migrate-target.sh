#!/usr/bin/env bash
# shellcheck shell=bash
# Version: 6.0.0
# Target side of a site migration: preflight of the fresh server, the connection to the source gateway, the
# noninteractive setup of the server through the shared setup modules and the resume of an interrupted session.
# Sourced, never executed. Provisioning expects the setup modules to be sourced by the launcher.
#
# The manifest, payload and state files are parsed as data. The temporary password lives only in the session's
# manifest.password (read by ssh through askpass) and the gateway token in state/token; neither is logged or placed
# in process arguments. Callers may run these with errexit disabled, so every failure is returned explicitly.
#
# Overrides honored: MIGRATE_STATE_ROOT, MIGRATE_LOCK_FILE, MIGRATE_TARGET_SETUP_ENV, SITE_ROOT, OS_RELEASE, SETUP_PARENT_DIR,
#   MIGRATE_SSH_BIN, MIGRATE_SSH_KEYGEN_BIN, MIGRATE_SSH_KEYSCAN_BIN, MIGRATE_WAIT_TIMEOUT (seconds),
#   MIGRATE_POLL_INTERVAL (seconds), MIGRATE_HOSTNAME_FILE, MIGRATE_TIMEZONE_FILE, MIGRATE_LOCALTIME_LINK,
#   MIGRATE_ZONEINFO_DIR, MIGRATE_HOSTS_FILE, MIGRATE_WPCLI_ENV, MIGRATE_WPCLI_OWNER, MIGRATE_CURL_BIN,
#   MIGRATE_ROOT_AUTHORIZED_KEYS, MIGRATE_SNAP_BIN, MIGRATE_CERTBOT_BIN, MIGRATE_CERTBOT_LINK,
#   MIGRATE_FEATURES_ENV, MIGRATE_APACHE_SITES_DIR, MIGRATE_WEB_OWNER, MIGRATE_WPCLI_CONFIG_DIR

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

# --- Payload ---

_migrate_target_require_sites() {
  declare -F sites_render_vhost >/dev/null 2>&1 && return 0
  # shellcheck source=sites.sh
  . "$_MIGRATE_TARGET_LIB_DIR/sites.sh"
}

_migrate_target_require_tailnet() {
  declare -F validate_tailnet_authkey >/dev/null 2>&1 && return 0
  # shellcheck source=../tailnet.sh
  . "$_MIGRATE_TARGET_LIB_DIR/../tailnet.sh"
}

# Set REPLY to the payload value of KEY after checking it with CHECK, a regex starting with ^ or a validator
# function. An "optional" value may be missing or empty. Errors name the key, never the value.
_migrate_target_field() { # KEY CHECK [optional]
  local key=$1 check=$2
  REPLY=${MIGRATE_PAYLOAD[$key]:-}
  if [[ -z "$REPLY" ]]; then
    [[ "${3:-}" == optional ]] && return 0
    log_error "migration payload: missing $key"
    return 1
  fi
  if [[ "$check" == ^* ]]; then
    [[ "$REPLY" =~ $check ]] && return 0
  else
    "$check" "$REPLY" && return 0
  fi
  log_error "migration payload: invalid $key"
  return 1
}

# Like _migrate_target_field for a newline-separated value.
_migrate_target_lines() { # KEY
  REPLY=${MIGRATE_PAYLOAD[$1]:-}
  [[ "${REPLY//$'\n'/}" != *[[:cntrl:]]* ]] || { log_error "migration payload: invalid $1"; return 1; }
}

_migrate_target_load_site() { # GROUP
  local group=$1 env key name domain_seen
  local text='^[^[:cntrl:]]+$' flag='^[01]$'
  _migrate_target_field "SITE_GROUP_ENVIRONMENTS:$group" '^(production|staging|development)( (production|staging|development))*$' \
    || return 1
  SITE_GROUP_ENVIRONMENTS["$group"]=$REPLY
  _migrate_target_field "SITE_GROUP_CANONICAL:$group" validate_domain optional || return 1
  SITE_GROUP_CANONICAL["$group"]=$REPLY
  _migrate_target_field "SITE_GROUP_WORDPRESS:$group" "$flag" || return 1
  SITE_GROUP_WORDPRESS["$group"]=$REPLY
  _migrate_target_field "SITE_GROUP_DEPLOY_ENABLED:$group" "$flag" || return 1
  SITE_GROUP_DEPLOY_ENABLED["$group"]=$REPLY
  _migrate_target_field "SITE_GROUP_DEPLOY_DISABLED:$group" '^(true|false)$' optional || return 1
  SITE_GROUP_DEPLOY_DISABLED["$group"]=${REPLY:-false}
  name=optional
  [[ "${SITE_GROUP_DEPLOY_ENABLED[$group]}" == 0 ]] || name=""
  _migrate_target_field "SITE_GROUP_DEPLOY_REPO:$group" '^[^-[:space:][:cntrl:]][^[:space:][:cntrl:]]*$' "$name" || return 1
  SITE_GROUP_DEPLOY_REPO["$group"]=$REPLY
  _migrate_target_field "SITE_GROUP_HTUSER:$group" '^[^:[:space:][:cntrl:]]+$' || return 1
  SITE_GROUP_HTUSER["$group"]=$REPLY
  _migrate_target_field "SITE_GROUP_HTPASS:$group" "$text" optional || return 1
  [[ -z "$REPLY" ]] || SITE_GROUP_HTPASS["$group"]=$REPLY
  for name in "${_SITES_SALT_NAMES[@]}"; do
    _migrate_target_field "SITE_GROUP_SALT:$group:$name" "$text" optional || return 1
    [[ -z "$REPLY" ]] || SITE_GROUP_SALT["$group:$name"]=$REPLY
  done

  for env in ${SITE_GROUP_ENVIRONMENTS[$group]}; do
    key="$group:$env"
    _migrate_target_field "SITE_ENV_DOMAIN:$key" validate_domain || return 1
    for domain_seen in "${SITE_ENV_DOMAIN[@]}"; do
      [[ "$domain_seen" != "$REPLY" ]] || { log_error "migration payload: duplicate SITE_ENV_DOMAIN:$key"; return 1; }
    done
    SITE_ENV_DOMAIN["$key"]=$REPLY
    if [[ "${SITE_GROUP_WORDPRESS[$group]}" == 1 ]]; then
      # Local names go into SQL; an external server's names are only copied and may use other characters.
      if [[ "$MYSQL_MODE" == local ]]; then
        _migrate_target_field "SITE_ENV_DBNAME:$key" validate_db_identifier || return 1
        SITE_ENV_DBNAME["$key"]=$REPLY
        _migrate_target_field "SITE_ENV_DBUSER:$key" validate_db_username || return 1
        SITE_ENV_DBUSER["$key"]=$REPLY
      else
        _migrate_target_field "SITE_ENV_DBNAME:$key" "$text" || return 1
        SITE_ENV_DBNAME["$key"]=$REPLY
        _migrate_target_field "SITE_ENV_DBUSER:$key" "$text" || return 1
        SITE_ENV_DBUSER["$key"]=$REPLY
      fi
      _migrate_target_field "SITE_ENV_DBPASS:$key" "$text" optional || return 1
      [[ -z "$REPLY" ]] || SITE_ENV_DBPASS["$key"]=$REPLY
      _migrate_target_field "SITE_ENV_DBHOST:$key" '^[A-Za-z0-9._:-]+$' optional || return 1
      if [[ -z "$REPLY" ]]; then
        if [[ "$MYSQL_MODE" == local ]]; then REPLY=localhost
        else REPLY=$(mysql_db_host_value "$MYSQL_CNF_HOST" "$MYSQL_CNF_PORT")
        fi
      fi
      SITE_ENV_DBHOST["$key"]=$REPLY
    fi
    [[ "${SITE_GROUP_DEPLOY_ENABLED[$group]}" == 1 ]] || continue
    _migrate_target_field "SITE_ENV_DEPLOY_BRANCH:$key" '^[A-Za-z0-9._/@#+=][A-Za-z0-9._/@#+=-]*$' || return 1
    SITE_ENV_DEPLOY_BRANCH["$key"]=$REPLY
    _migrate_target_field "SITE_ENV_DEPLOY_TOKEN:$key" '^[A-Za-z0-9._~+/=-]+$' optional || return 1
    [[ -z "$REPLY" ]] || SITE_ENV_DEPLOY_TOKEN["$key"]=$REPLY
  done
}

_migrate_target_load_access() {
  local line user
  TAILNET_LOGIN_SERVER="" TAILNET_CIDR4="" TAILNET_CIDR6="" TAILNET_USER="" TAILNET_EXTRA_USERS=""
  TAILNET_SSH_EXTRA_USERS="" TAILNET_USER_PASSWORD_HASH="" TAILNET_ROOT_PASSWORD_HASH="" ROOT_AUTHORIZED_KEYS=""
  TAILNET_KEYS=()
  _migrate_target_field TAILNET_ROOT_PASSWORD_HASH _tailnet_password_hash_valid optional || return 1
  TAILNET_ROOT_PASSWORD_HASH=$REPLY
  _migrate_target_lines ROOT_AUTHORIZED_KEYS || return 1
  while IFS= read -r line; do
    [[ -n "$line" ]] || continue
    [[ "$line" =~ ^(ssh-|ecdsa-|sk-) ]] || { log_error "migration payload: invalid ROOT_AUTHORIZED_KEYS"; return 1; }
    ROOT_AUTHORIZED_KEYS+="${ROOT_AUTHORIZED_KEYS:+$'\n'}$line"
  done <<<"$REPLY"
  [[ "$USE_TAILNET" == 1 ]] || return 0

  _migrate_target_field TAILNET_LOGIN_SERVER validate_tailnet_login_server || return 1
  TAILNET_LOGIN_SERVER=$REPLY
  _migrate_target_field TAILNET_CIDR4 '^[0-9./]+$' && validate_cidr "$REPLY" 4 \
    || { log_error "migration payload: invalid TAILNET_CIDR4"; return 1; }
  TAILNET_CIDR4=$REPLY
  _migrate_target_field TAILNET_CIDR6 '^[0-9A-Fa-f:./]+$' && validate_cidr "$REPLY" 6 \
    || { log_error "migration payload: invalid TAILNET_CIDR6"; return 1; }
  TAILNET_CIDR6=$REPLY
  _migrate_target_field TAILNET_USER validate_tailnet_username || return 1
  TAILNET_USER=$REPLY
  _migrate_target_field TAILNET_USER_PASSWORD_HASH _tailnet_password_hash_valid || return 1
  TAILNET_USER_PASSWORD_HASH=$REPLY
  _migrate_target_field TAILNET_EXTRA_USERS '^[a-z0-9_ -]+$' optional || return 1
  TAILNET_EXTRA_USERS=$REPLY TAILNET_SSH_EXTRA_USERS=$REPLY
  for user in $TAILNET_EXTRA_USERS; do
    validate_tailnet_username "$user" || { log_error "migration payload: invalid TAILNET_EXTRA_USERS"; return 1; }
  done
  _migrate_target_lines TAILNET_KEYS || return 1
  while IFS= read -r line; do
    [[ -n "$line" ]] || continue
    validate_tailnet_pubkey "$line" || { log_error "migration payload: invalid TAILNET_KEYS"; return 1; }
    TAILNET_KEYS+=("$line")
  done <<<"$REPLY"
  (( ${#TAILNET_KEYS[@]} > 0 )) || { log_error "migration payload: missing TAILNET_KEYS"; return 1; }
}

# Fill the globals read by the shared setup modules from MIGRATE_PAYLOAD. Secrets stay in plaintext in the SITE_*
# arrays; which of them must be present is checked by migrate_target_prepare_secrets.
migrate_target_load_payload_arrays() {
  local group flag='^[01]$' text='^[^[:cntrl:]]+$'
  # Sourced before the arrays are filled: sourcing sites.sh resets them.
  _migrate_target_require_sites && _migrate_target_require_tailnet || return 1
  SITE_GROUPS=()
  SITE_GROUP_ENVIRONMENTS=() SITE_GROUP_CANONICAL=() SITE_GROUP_WORDPRESS=() SITE_GROUP_SALT=()
  SITE_GROUP_DEPLOY_ENABLED=() SITE_GROUP_DEPLOY_REPO=() SITE_GROUP_DEPLOY_DISABLED=()
  SITE_GROUP_HTUSER=() SITE_GROUP_HTPASS=()
  SITE_ENV_DOMAIN=() SITE_ENV_DOCROOT=()
  SITE_ENV_DBNAME=() SITE_ENV_DBUSER=() SITE_ENV_DBPASS=() SITE_ENV_DBHOST=()
  SITE_ENV_DEPLOY_BRANCH=() SITE_ENV_DEPLOY_TOKEN=()

  _migrate_target_field SETUP_VERSION "$text" || return 1; SETUP_VERSION=$REPLY
  _migrate_target_field UBUNTU_RELEASE '^[0-9]{2}\.[0-9]{2}$' || return 1; UBUNTU_RELEASE=$REPLY
  _migrate_target_field CONFIGURE_WORDPRESS "$flag" || return 1; CONFIGURE_WORDPRESS=$REPLY
  _migrate_target_field MYSQL_MODE '^(local|external)$' || return 1; MYSQL_MODE=$REPLY
  _migrate_target_field USE_TAILNET "$flag" || return 1; USE_TAILNET=$REPLY
  _migrate_target_field DEPLOY_ENABLED "$flag" || return 1; DEPLOY_ENABLED=$REPLY
  _migrate_target_field ROTATE "$flag" || return 1; ROTATE=$REPLY
  _migrate_target_field HOSTNAME validate_tailnet_hostname || return 1; HOSTNAME=$REPLY
  _migrate_target_field TIMEZONE '^[A-Za-z0-9_+./-]+$' || return 1; TIMEZONE=$REPLY
  _migrate_target_field MYSQL_CNF_HOST '^[A-Za-z0-9._:-]+$' || return 1; MYSQL_CNF_HOST=$REPLY
  _migrate_target_field MYSQL_CNF_PORT valid_tcp_port || return 1; MYSQL_CNF_PORT=$REPLY
  _migrate_target_field MYSQL_CNF_USER '^[A-Za-z0-9._@-]+$' || return 1; MYSQL_CNF_USER=$REPLY
  _migrate_target_field MYSQL_CNF_PASSWORD "$text" || return 1; MYSQL_CNF_PASSWORD=$REPLY
  _migrate_target_lines SSL_VHOSTS || return 1; SSL_VHOSTS=$REPLY
  _migrate_target_lines SOURCE_PATHS || return 1; SOURCE_PATHS=$REPLY

  _migrate_target_lines SITE_GROUPS || return 1
  while IFS= read -r group; do
    [[ -n "$group" ]] || continue
    [[ "$group" =~ ^[A-Za-z0-9][A-Za-z0-9._-]*$ && " ${SITE_GROUPS[*]} " != *" $group "* ]] \
      || { log_error "migration payload: invalid SITE_GROUPS"; return 1; }
    SITE_GROUPS+=("$group")
  done <<<"$REPLY"
  SITE_GROUP_COUNT=${#SITE_GROUPS[@]}
  (( SITE_GROUP_COUNT > 0 )) && [[ "${MIGRATE_PAYLOAD[SITE_GROUP_COUNT]:-}" == "$SITE_GROUP_COUNT" ]] \
    || { log_error "migration payload: invalid SITE_GROUPS or SITE_GROUP_COUNT"; return 1; }
  for group in "${SITE_GROUPS[@]}"; do
    _migrate_target_load_site "$group" || return 1
  done
  _migrate_target_load_access
}

# --- Secrets ---

_migrate_target_require_secret() { # VALUE KEY
  [[ -n "$1" ]] || { log_error "migration payload: missing $2"; return 1; }
}

# Apply the rotation choice to the loaded arrays. An external server's database passwords are never changed.
migrate_target_prepare_secrets() {
  local group env key name value salts="" password
  local -A new_salts=() user_passwords=()
  _migrate_target_require_sites || return 1
  [[ "${ROTATE:-}" == 0 || "${ROTATE:-}" == 1 ]] || { log_error "payload arrays are not loaded"; return 1; }

  for group in "${SITE_GROUPS[@]}"; do
    if [[ "$ROTATE" == 1 ]]; then
      password=$(rand_hex 8) || return 1
      SITE_GROUP_HTPASS["$group"]=$password
    else
      _migrate_target_require_secret "${SITE_GROUP_HTPASS[$group]:-}" "SITE_GROUP_HTPASS:$group" || return 1
    fi

    if [[ "${SITE_GROUP_WORDPRESS[$group]}" == 1 ]]; then
      if [[ "$ROTATE" == 1 && -z "$salts" ]]; then
        salts=$("${MIGRATE_CURL_BIN:-curl}" -fsS https://api.wordpress.org/secret-key/1.1/salt/) \
          || { log_error "cannot download WordPress salts"; return 1; }
        for name in "${_SITES_SALT_NAMES[@]}"; do
          value=$(printf '%s\n' "$salts" | grep "'$name'" | awk -F"'" '{print $4}') || value=""
          [[ -n "$value" ]] || { log_error "missing WordPress salt: $name"; return 1; }
          new_salts["$name"]=$value
        done
      fi
      for name in "${_SITES_SALT_NAMES[@]}"; do
        if [[ "$ROTATE" == 1 ]]; then
          SITE_GROUP_SALT["$group:$name"]=${new_salts[$name]}
        else
          _migrate_target_require_secret "${SITE_GROUP_SALT[$group:$name]:-}" "SITE_GROUP_SALT:$group:$name" || return 1
        fi
      done
    fi

    for env in ${SITE_GROUP_ENVIRONMENTS[$group]}; do
      key="$group:$env"
      if [[ "${SITE_GROUP_WORDPRESS[$group]}" == 1 ]]; then
        if [[ "$ROTATE" == 1 && "$MYSQL_MODE" == local ]]; then
          # Environments that share a MySQL account must keep sharing its password.
          name=${SITE_ENV_DBUSER[$key]}
          if [[ -z "${user_passwords[$name]:-}" ]]; then
            password=$(rand_hex 16) || return 1
            user_passwords["$name"]=$password
          fi
          SITE_ENV_DBPASS["$key"]=${user_passwords[$name]}
        else
          _migrate_target_require_secret "${SITE_ENV_DBPASS[$key]:-}" "SITE_ENV_DBPASS:$key" || return 1
        fi
      fi
      [[ "${SITE_GROUP_DEPLOY_ENABLED[$group]}" == 1 ]] || continue
      if [[ "$ROTATE" == 1 ]]; then
        value=$(rand_hex 32) || return 1
        SITE_ENV_DEPLOY_TOKEN["$key"]=$value
      else
        _migrate_target_require_secret "${SITE_ENV_DEPLOY_TOKEN[$key]:-}" "SITE_ENV_DEPLOY_TOKEN:$key" || return 1
      fi
    done
  done
}

# Set ENC_KEY/ENC_IV and write the WP-CLI copy, which the Apache module verifies its own include against.
migrate_target_choose_encryption() {
  local file=${MIGRATE_WPCLI_ENV:-/etc/lyquix/wpcli.env}
  if [[ "${MIGRATE_PAYLOAD[ROTATE]:-0}" == 1 ]]; then
    ENC_KEY=$(rand_hex 32) && ENC_IV=$(rand_hex 16) || return 1
  else
    ENC_KEY=${MIGRATE_PAYLOAD[ENC_KEY]:-} ENC_IV=${MIGRATE_PAYLOAD[ENC_IV]:-}
  fi
  [[ "$ENC_KEY" =~ ^[0-9a-fA-F]{64}$ && "$ENC_IV" =~ ^[0-9a-fA-F]{32}$ ]] \
    || { log_error "missing or invalid encryption key/IV"; return 1; }
  [[ ! -L "$file" ]] || { log_error "$file is a symlink"; return 1; }
  install -d -m 755 "$(dirname -- "$file")" || return 1
  ( umask 077; printf 'WPCONFIG_ENCKEY=%s\nWPCONFIG_ENCIV=%s\n' "$ENC_KEY" "$ENC_IV" >"$file" ) || return 1
  chown "${MIGRATE_WPCLI_OWNER:-root:www-data}" "$file" && chmod 640 "$file"
}

# --- Host identity and access ---

# True if the hosts FILE lists HOST as a name of ADDR (comments ignored).
_migrate_target_hosts_has() { # ADDR HOST FILE
  awk -v a="$1" -v h="$2" '
    { n = NF; for (i = 1; i <= NF; i++) if ($i ~ /^#/) { n = i - 1; break } }
    n >= 2 && $1 == a { for (i = 2; i <= n; i++) if ($i == h) found = 1 }
    END { exit !found }' "$3"
}

migrate_target_set_identity() {
  local host=${MIGRATE_PAYLOAD[HOSTNAME]:-} tz=${MIGRATE_PAYLOAD[TIMEZONE]:-} addr
  local zoneinfo=${MIGRATE_ZONEINFO_DIR:-/usr/share/zoneinfo}
  local host_file=${MIGRATE_HOSTNAME_FILE:-/etc/hostname} hosts=${MIGRATE_HOSTS_FILE:-/etc/hosts}
  validate_tailnet_hostname "$host" || { log_error "invalid hostname in the source configuration"; return 1; }
  [[ "$tz" =~ ^[A-Za-z0-9_+./-]+$ && "$tz" != /* && "$tz" != *..* && -f "$zoneinfo/$tz" ]] \
    || { log_error "invalid or unknown timezone in the source configuration"; return 1; }
  printf '%s\n' "$host" >"$host_file" || return 1
  hostname -F "$host_file" || { log_error "cannot set the hostname"; return 1; }
  printf '%s\n' "$tz" >"${MIGRATE_TIMEZONE_FILE:-/etc/timezone}" || return 1
  ln -sf "$zoneinfo/$tz" "${MIGRATE_LOCALTIME_LINK:-/etc/localtime}" || return 1
  for addr in 127.0.1.1 ::1; do
    _migrate_target_hosts_has "$addr" "$host" "$hosts" 2>/dev/null && continue
    printf '%s\t%s\n' "$addr" "$host" >>"$hosts" || return 1
  done
}

migrate_target_prompt_tailnet_authkey() {
  local key
  [[ "${USE_TAILNET:-0}" == 1 ]] || return 0
  _migrate_target_require_tailnet || return 1
  while :; do
    read -rsp "Headscale pre-auth key (not echoed): " key || { log_error "no pre-auth key provided"; return 1; }
    printf '\n'
    validate_tailnet_authkey "$key" && { TAILNET_AUTH_KEY=$key; return 0; }
    log_error "Pre-auth key is missing or has unexpected characters"
  done
}

# Without a tailnet, root keeps the source's SSH keys. An empty list leaves this server's keys in place.
_migrate_target_root_access() {
  local file=${MIGRATE_ROOT_AUTHORIZED_KEYS:-/root/.ssh/authorized_keys} dir tmp
  if [[ -n "$ROOT_AUTHORIZED_KEYS" ]]; then
    dir=$(dirname -- "$file")
    [[ ! -L "$dir" && ! -L "$file" && ! -d "$file" ]] || { log_error "unsafe authorized_keys path: $file"; return 1; }
    ( umask 077; mkdir -p "$dir" ) && chmod 700 "$dir" || return 1
    tmp=$(umask 077; mktemp "$dir/.authorized_keys.XXXXXX") || return 1
    { printf '%s\n' "$ROOT_AUTHORIZED_KEYS" >"$tmp" && chmod 600 "$tmp" && mv -f "$tmp" "$file"; } \
      || { rm -f "$tmp"; log_error "cannot write $file"; return 1; }
  fi
  if [[ -n "$TAILNET_ROOT_PASSWORD_HASH" ]]; then
    printf 'root:%s\n' "$TAILNET_ROOT_PASSWORD_HASH" | chpasswd -e || { log_error "cannot set the root password"; return 1; }
  fi
  TAILNET_ROOT_PASSWORD_HASH=""
}

_migrate_target_security() {
  if [[ "$USE_TAILNET" == 1 ]]; then
    migrate_target_prompt_tailnet_authkey || return 1
    TAILNET_NONINTERACTIVE=1
    TAILNET_HOSTNAME=${MIGRATE_PAYLOAD[TAILNET_HOSTNAME]:-$HOSTNAME}
    # The source server still holds its tailnet name while both are running.
    if [[ "$TAILNET_HOSTNAME" == "$HOSTNAME" ]]; then
      TAILNET_HOSTNAME="$HOSTNAME-migrate"
      validate_tailnet_hostname "$TAILNET_HOSTNAME" \
        || { log_error "hostname is too long for the temporary tailnet name $TAILNET_HOSTNAME"; return 1; }
      migrate_state_set "$MIGRATE_TARGET_DIR" tailnet_rename_to "$HOSTNAME" || return 1
      log_msg "This server joins the tailnet as $TAILNET_HOSTNAME; after removing the old node, rename it to $HOSTNAME."
    fi
  else
    _migrate_target_root_access || return 1
  fi
  security_apply_fresh || { log_error "failed to apply security configuration"; return 1; }
}

# --- Provisioning ---

# Create the site trees and base vhosts. Certbot's SSL vhosts are restored later.
migrate_target_provision_sites() {
  local group env key domain site root=${SITE_ROOT:-/srv/www} owner=${MIGRATE_WEB_OWNER:-www-data:www-data}
  local vhosts=${MIGRATE_APACHE_SITES_DIR:-/etc/apache2/sites-available}
  local wpcli=${MIGRATE_WPCLI_CONFIG_DIR:-/var/www/.wp-cli}
  local -a domains=()
  _migrate_target_require_sites || return 1
  for group in "${SITE_GROUPS[@]}"; do
    for env in ${SITE_GROUP_ENVIRONMENTS[$group]}; do
      key="$group:$env"
      domain=${SITE_ENV_DOMAIN[$key]}
      site="$root/$domain"
      SITE_ENV_DOCROOT["$key"]="$site/public_html"
      mkdir -p "$site/public_html" && chown "$owner" "$site" "$site/public_html" && secure_site_logs "$site" \
        || { log_error "cannot create the site directory $site"; return 1; }
      sites_render_vhost "$vhosts/$domain.conf" "$group" "$env" 0 && chmod 644 "$vhosts/$domain.conf" \
        || { log_error "cannot render the virtual host of $domain"; return 1; }
      domains+=("$domain")
    done
  done

  a2dissite 000-default || log_msg "The default Apache site is not enabled"
  for domain in "${domains[@]}"; do
    a2ensite "$domain" || { log_error "cannot enable the site $domain"; return 1; }
  done
  apache2ctl configtest && { systemctl reload apache2 || service apache2 reload; } \
    || { log_error "cannot reload Apache with the new sites"; return 1; }
  # Apache creates new log files world-readable.
  for domain in "${domains[@]}"; do
    secure_site_logs "$root/$domain" || return 1
  done

  if [[ "$CONFIGURE_WORDPRESS" == 1 ]]; then
    mkdir -p "$wpcli" && chmod 755 "$wpcli" && chown "$owner" "$wpcli" \
      && printf 'require:\n  - /usr/local/lib/lyquix/wp-cli-bootstrap.php\n' >"$wpcli/config.yml" \
      && chown "$owner" "$wpcli/config.yml" && chmod 644 "$wpcli/config.yml" \
      || { log_error "cannot write $wpcli/config.yml"; return 1; }
  else
    # As the installer: nothing for the WordPress helpers installed with the other assets to serve.
    rm -f "${SBIN_DIR:-/usr/local/sbin}/wp-cron.sh" "${LIB_DIR:-/usr/local/lib/lyquix}/wp-cron-detect.php" \
      "${LIB_DIR:-/usr/local/lib/lyquix}/wp-cli-bootstrap.php" "$wpcli/config.yml" || return 1
  fi
}

_migrate_target_install_certbot() {
  local snap=${MIGRATE_SNAP_BIN:-snap}
  "$snap" install core && "$snap" refresh core && "$snap" install --classic certbot \
    && ln -sf "${MIGRATE_CERTBOT_BIN:-/snap/bin/certbot}" "${MIGRATE_CERTBOT_LINK:-/usr/bin/certbot}" \
    || { log_error "cannot install Certbot"; return 1; }
}

_migrate_target_provision_databases() {
  local group env key MYSQL_ACCOUNT_HOST=localhost
  local -A dbnames=() dbusers=() dbpasss=()
  for group in "${SITE_GROUPS[@]}"; do
    [[ "${SITE_GROUP_WORDPRESS[$group]}" == 1 ]] || continue
    for env in ${SITE_GROUP_ENVIRONMENTS[$group]}; do
      key="$group:$env"
      dbnames[$env]=${SITE_ENV_DBNAME[$key]}
      dbusers[$env]=${SITE_ENV_DBUSER[$key]}
      dbpasss[$env]=${SITE_ENV_DBPASS[$key]}
      mysql_site_provision_database "$env" || { log_error "cannot create database and user for $key"; return 1; }
    done
  done
}

# The fresh install of installer.sh without its questions, driven by MIGRATE_PAYLOAD. Production stays in
# maintenance. Scheduled jobs are held: cron_apply_crontab and setup.env belong to the completion of the cutover,
# once it has been verified.
migrate_target_provision() {
  local mode dir=$MIGRATE_TARGET_DIR
  migrate_require_root || return 1
  [[ -n "$dir" && -d "$dir/state" ]] && (( ${#MIGRATE_PAYLOAD[@]} > 0 )) \
    || { log_error "no migration session to provision"; return 1; }
  mode=${MIGRATE_PAYLOAD[MYSQL_MODE]:-}
  [[ "$mode" == local || "$mode" == external ]] || { log_error "migration payload: invalid MYSQL_MODE"; return 1; }

  [[ -n "${SETUP_DIR:-}" ]] || SETUP_DIR=$(migrate_state_get "$dir" setup_dir 2>/dev/null) || SETUP_DIR=""
  if [[ ! -d "$SETUP_DIR" ]]; then
    SETUP_DIR=$(setup_dir_create) || return 1
    LOG_FILE=""
  fi
  migrate_state_set "$dir" setup_dir "$SETUP_DIR" && chmod 700 "$SETUP_DIR" || return 1
  LOG_FILE=${LOG_FILE:-$SETUP_DIR/lamp-ubuntu.log}
  ( umask 077; : >>"$LOG_FILE" ) && chmod 600 "$LOG_FILE" || return 1
  ENGINE_DRY_RUN=0
  engine_init 0 "$SETUP_DIR/engine-backup" || { log_error "cannot initialize the setup engine"; return 1; }

  assets_apply || { log_error "cannot install shared assets"; return 1; }
  packages_update_system || { log_error "cannot update system packages"; return 1; }
  packages_install_missing "${PACKAGES_UTILITIES[@]}" || { log_error "cannot install utility packages"; return 1; }
  packages_install_missing "${PACKAGES_UNATTENDED_UPGRADES[@]}" \
    || { log_error "cannot install unattended-upgrades"; return 1; }
  packages_install_missing "${PACKAGES_APACHE[@]}" || { log_error "cannot install Apache packages"; return 1; }
  packages_install_missing "${PACKAGES_PHP[@]}" || { log_error "cannot install PHP packages"; return 1; }
  _migrate_target_install_certbot || return 1
  if [[ "$mode" == local ]]; then
    packages_install_missing "${PACKAGES_MYSQL_SERVER[@]}" "${PACKAGES_MYSQL_CLIENT[@]}" \
      || { log_error "cannot install MySQL server and client"; return 1; }
  else
    packages_install_missing "${PACKAGES_MYSQL_CLIENT[@]}" || { log_error "cannot install MySQL client"; return 1; }
  fi

  sizing_compute || { log_error "cannot compute server sizing"; return 1; }
  migrate_target_load_payload_arrays && migrate_target_prepare_secrets && migrate_target_choose_encryption \
    && migrate_target_set_identity || return 1
  system_apply_fresh || { log_error "failed to apply base system settings"; return 1; }
  system_apply_unattended_upgrades || { log_error "cannot configure unattended-upgrades"; return 1; }
  write_features_env "${MIGRATE_FEATURES_ENV:-/etc/lyquix/features.env}" "$CONFIGURE_WORDPRESS" \
    || { log_error "cannot write features.env"; return 1; }
  # Enabled before any site exists, so production is never served before the cutover.
  migrate_maintenance_enable && migrate_state_set "$dir" maintenance active \
    || { log_error "cannot enable production maintenance"; return 1; }

  apache_apply_fresh || { log_error "cannot apply Apache configuration"; return 1; }
  php_apply_fresh || { log_error "cannot configure PHP"; return 1; }
  if [[ "$MYSQL_MODE" == local ]]; then
    mysql_apply_fresh || { log_error "cannot configure MySQL"; return 1; }
    mysql_initialize_root_credentials_value "${MIGRATE_PAYLOAD[MYSQL_CNF_PASSWORD]}" \
      || { log_error "cannot initialize MySQL root credentials"; return 1; }
    MYSQL_HOST=localhost MYSQL_PORT=3306
    _migrate_target_provision_databases || return 1
  else
    mysql_configure_external_connection_values "$MYSQL_CNF_HOST" "$MYSQL_CNF_PORT" "$MYSQL_CNF_USER" \
      "$MYSQL_CNF_PASSWORD" || { log_error "cannot configure the external MySQL connection"; return 1; }
    log_msg "External MySQL: database contents are not migrated and database passwords are not rotated."
  fi

  security_apply_image_policy --fresh || { log_error "failed to apply the ImageMagick policy"; return 1; }
  modsecurity_apply_fresh || { log_error "failed to apply ModSecurity configuration"; return 1; }
  _migrate_target_security || return 1
  cron_apply_certbot_logrotate && cron_apply_logrotate \
    || { log_error "failed to configure logrotate files"; return 1; }
  migrate_target_provision_sites || return 1

  migrate_state_set "$dir" configure_wordpress "$CONFIGURE_WORDPRESS" \
    && migrate_state_set "$dir" mysql_mode "$MYSQL_MODE" \
    && migrate_state_set "$dir" use_tailnet "$USE_TAILNET" \
    && migrate_state_set "$dir" deploy_enabled "$DEPLOY_ENABLED" \
    && migrate_state_mark "$dir" install-complete || { log_error "cannot record the migration state"; return 1; }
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
