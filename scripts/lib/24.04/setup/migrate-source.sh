#!/usr/bin/env bash
# shellcheck shell=bash
# Version: 6.0.0
# Source side of a site migration: update preflight, temporary SSH access for the target and its cleanup.
# Sourced, never executed.
#
# Temporary access is a dedicated sshd instance, a single-use system user, a sudoers rule limited to the gateway
# and a firewall rule. Everything created is recorded in the session state so it can be removed after an
# interruption; the main sshd configuration is never touched. The password is written only to manifest.cred and
# reaches chpasswd through stdin.
#
# Overrides honored (read when the function runs): MIGRATE_UPDATE_DRYRUN_BIN, MIGRATE_SITE_UPDATE_BIN,
#   MIGRATE_UPDATE_DRYRUN_OUTPUT, MIGRATE_UPDATE_DRYRUN_FILE, MIGRATE_PUBLIC_ADDR, MIGRATE_CURL_BIN,
#   MIGRATE_SS_BIN, MIGRATE_SSH_KEYGEN_BIN, MIGRATE_SSH_FP_BIN, MIGRATE_USERADD_BIN, MIGRATE_USERDEL_BIN,
#   MIGRATE_CHPASSWD_BIN, MIGRATE_PKILL_BIN, MIGRATE_SSHD_BIN, MIGRATE_SSHD_RUN_DIR, MIGRATE_VISUDO_BIN,
#   MIGRATE_SUDOERS_DIR, MIGRATE_SUDOERS_FILE, MIGRATE_IPTABLES_BIN, MIGRATE_IP6TABLES_BIN

# Entry-point guard: executable entry points set LYQUIX_ENTRYPOINT=1 before sourcing libraries.
if [[ "${BASH_SOURCE[0]}" == "$0" || "${LYQUIX_ENTRYPOINT:-}" != 1 ]]; then
  echo "ERROR: ${BASH_SOURCE[0]##*/} is a library and must be sourced from a Lyquix entry point" >&2
  exit 1
fi

_MIGRATE_SOURCE_DIR=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
if ! declare -F log_msg >/dev/null 2>&1; then
  # shellcheck source=../common.sh
  . "$_MIGRATE_SOURCE_DIR/../common.sh"
fi
if ! declare -F migrate_state_init >/dev/null 2>&1; then
  # shellcheck source=migrate-common.sh
  . "$_MIGRATE_SOURCE_DIR/migrate-common.sh"
fi
if ! declare -F migrate_payload_discover_source >/dev/null 2>&1; then
  # shellcheck source=migrate-payload.sh
  . "$_MIGRATE_SOURCE_DIR/migrate-payload.sh"
fi

# --- Update preflight ---

# Copy the dry run output to the requested root-only file, if any.
_migrate_source_save_dryrun() { # FILE
  local dest=${MIGRATE_UPDATE_DRYRUN_OUTPUT:-${MIGRATE_UPDATE_DRYRUN_FILE:-}} tmp
  [[ -n "$dest" ]] || return 0
  [[ ! -L "$dest" && ! -d "$dest" ]] || { log_error "unsafe update dry run output path: $dest"; return 1; }
  tmp=$(umask 077; mktemp "$(dirname -- "$dest")/.dryrun.XXXXXX") || return 1
  { cat -- "$1" >"$tmp" && chmod 600 "$tmp" && mv -f "$tmp" "$dest"; } || { rm -f "$tmp"; return 1; }
}

# The dry run output can contain unredacted configuration lines, so it is never printed.
# The patterns follow the log lines of site-update.sh and the setup module checks. Drift must be gone after an
# update. Extra lines in managed files and custom SSL vhosts are preserved by the updater by design (extra lines
# are listed in the unmanaged report), so they only trigger the initial offer. "Update check:" progress lines and
# "Sites bundle:" notes (live site files may be customized) do not count.
_migrate_source_update_check() { # FILE
  local out=$1 dry=${MIGRATE_UPDATE_DRYRUN_BIN:-/usr/local/sbin/site-update.sh}
  local drift='^(Version chain: [0-9]|Pending update|Update available|Missing package'
  drift+='|Asset (missing|outdated|mode mismatch|owner mismatch)'
  drift+='|(Apache|Php|Mysql|Security|Modsecurity|Cron|System) check: '
  drift+='|Sites check: (missing|outdated|mode mismatch|owner mismatch))'
  local pending="$drift|^Extra lines in |^Sites check: production SSL vhost "
  "$dry" --dry-run >"$out" 2>&1 </dev/null || { log_error "source update dry run failed, run site-update.sh --dry-run"; return 1; }
  grep -qE "$pending" "$out" || return 0
  log_msg "Pending updates or configuration drift found (details: site-update.sh --dry-run)."
  ask_yes_no "Source server is not up to date/drift-free. Run site-update.sh interactively now? [Y/n] " y || return 1
  "${MIGRATE_SITE_UPDATE_BIN:-/usr/local/sbin/site-update.sh}" || { log_error "site-update.sh failed"; return 1; }
  "$dry" --dry-run >"$out" 2>&1 </dev/null || { log_error "source update dry run failed, run site-update.sh --dry-run"; return 1; }
  if grep -qE "$drift" "$out"; then log_error "source is still not up to date"; return 1; fi
}

migrate_preflight_update_check() {
  local out rc=0
  out=$(umask 077; mktemp "${TMPDIR:-/tmp}/lyquix-dryrun.XXXXXX") || return 1
  { _migrate_source_update_check "$out" && _migrate_source_save_dryrun "$out"; } || rc=1
  rm -f "$out"
  return "$rc"
}

# --- Address and port ---

_migrate_source_valid_address() { [[ "$1" =~ ^[A-Za-z0-9._:-]+$ ]]; }

# Print the address the target should connect to.
migrate_source_address() {
  local address=${MIGRATE_PUBLIC_ADDR:-}
  if [[ -n "$address" ]]; then
    _migrate_source_valid_address "$address" || { log_error "invalid MIGRATE_PUBLIC_ADDR"; return 1; }
  else
    address=$("${MIGRATE_CURL_BIN:-curl}" -fsS --max-time 2 http://169.254.169.254/latest/meta-data/public-ipv4 2>/dev/null) || address=""
    if ! _migrate_source_valid_address "$address"; then
      address=$(hostname -I 2>/dev/null | awk 'NR == 1 {print $1}') || address=""
    fi
    if ! _migrate_source_valid_address "$address"; then
      ask_nonempty "Address the target server uses to reach this server: " address
      _migrate_source_valid_address "$address" || { log_error "invalid source address"; return 1; }
    fi
  fi
  printf '%s\n' "$address"
}

_migrate_source_valid_ip() {
  python3 -c '
import ipaddress, sys
if "%" in sys.argv[1]: sys.exit(1)
try:
    ipaddress.ip_address(sys.argv[1])
except ValueError:
    sys.exit(1)
' "$1"
}

# Print the client address recorded by the gateway's hello command.
migrate_source_find_client_ip() { # DIR
  local file="$1/observed_ip" ip
  [[ -f "$file" && ! -L "$file" ]] || return 1
  ip=$(<"$file")
  _migrate_source_valid_ip "$ip" || return 1
  printf '%s\n' "$ip"
}

migrate_pick_port() {
  local p listening
  for ((p = 41000; p <= 41999; p++)); do
    # -H drops the column header, so a free port produces no output.
    listening=$("${MIGRATE_SS_BIN:-ss}" -H -ltn "sport = :$p") || { log_error "cannot list listening ports"; return 1; }
    [[ -n "$listening" ]] || { printf '%s\n' "$p"; return 0; }
  done
  log_error "no free port between 41000 and 41999"
  return 1
}

# --- Temporary access ---

# Initialize the session state if absent; an existing session must be an active source one.
_migrate_source_state_ensure() { # DIR
  [[ -n "${LYQUIX_SETUP_VERSION:-}" ]] || { log_error "LYQUIX_SETUP_VERSION is required"; return 1; }
  migrate_state_init "$1" source "$LYQUIX_SETUP_VERSION" || return 1
  [[ "$(migrate_state_get "$1" role)" == source && "$(migrate_state_get "$1" status)" == active ]] \
    || { log_error "not an active source migration session: $1"; return 1; }
}

_migrate_source_write_sshd_config() { # DIR PORT USER
  local dir=$1 port=$2 user=$3
  ( umask 077; cat >"$dir/sshd_config" <<EOF
Port $port
HostKey $dir/host_key
PidFile $dir/sshd.pid
PasswordAuthentication yes
PubkeyAuthentication no
KbdInteractiveAuthentication no
UsePAM yes
PermitRootLogin no
AllowUsers $user
ForceCommand /bin/bash /usr/local/lib/lyquix/setup/migrate-ssh-wrapper.sh $dir
PermitTTY no
AllowAgentForwarding no
AllowTcpForwarding no
X11Forwarding no
PermitTunnel no
UseDNS no
AcceptEnv MIGRATE_GATEWAY_TOKEN
EOF
  ) && chmod 600 "$dir/sshd_config"
}

# The staging name contains a dot, which sudo ignores, so an unvalidated rule is never active.
_migrate_source_write_sudoers() { # FILE USER
  local file=$1 user=$2 tmp
  mkdir -p "$(dirname -- "$file")" || return 1
  tmp=$(umask 077; mktemp "$(dirname -- "$file")/.lyquix-migrate.XXXXXX") || return 1
  if ! { printf 'Defaults:%s env_keep += "MIGRATE_GATEWAY_COMMAND MIGRATE_GATEWAY_TOKEN"\n' "$user" >"$tmp" \
    && printf '%s ALL=(root) NOPASSWD: /usr/local/sbin/site-migrate-gateway.sh\n' "$user" >>"$tmp" \
    && chmod 440 "$tmp" && "${MIGRATE_VISUDO_BIN:-visudo}" -cf "$tmp" >/dev/null && mv -f "$tmp" "$file"; }; then
    rm -f "$tmp"
    log_error "cannot install the temporary sudoers rule"
    return 1
  fi
}

_migrate_source_create_access() { # DIR ADDRESS PORT
  local dir=$1 address=$2 port=$3 user pass token fp suffix sudoers pid i
  token=$(rand_hex 24) && pass=$(rand_hex 16) && suffix=$(rand_hex 4) || return 1
  user="lyquix-mig-$suffix"
  ( umask 077; printf '%s\n' "$token" >"$dir/token" ) && chmod 600 "$dir/token" || return 1

  rm -f -- "$dir/host_key" "$dir/host_key.pub"
  "${MIGRATE_SSH_KEYGEN_BIN:-ssh-keygen}" -t ed25519 -N '' -q -f "$dir/host_key" && chmod 600 "$dir/host_key" || return 1
  fp=$("${MIGRATE_SSH_FP_BIN:-ssh-keygen}" -lf "$dir/host_key.pub" -E sha256 | awk '{print $2}') || return 1
  [[ "$fp" == SHA256:* ]] || { log_error "cannot fingerprint the temporary host key"; return 1; }
  migrate_state_set "$dir" temp_host_key "$fp" && migrate_state_set "$dir" temp_address "$address" || return 1
  _migrate_source_write_sshd_config "$dir" "$port" "$user" || return 1

  # Each resource is recorded before it is created, so cleanup finds it after an interruption.
  migrate_state_set "$dir" temp_user "$user" || return 1
  "${MIGRATE_USERADD_BIN:-useradd}" --system --no-create-home --home-dir /nonexistent --shell /bin/bash "$user" \
    || { log_error "cannot create the temporary user"; return 1; }
  printf '%s:%s\n' "$user" "$pass" | "${MIGRATE_CHPASSWD_BIN:-chpasswd}" \
    || { log_error "cannot set the temporary password"; return 1; }
  ( umask 077; printf '%s:%s\n' "$user" "$pass" >"$dir/manifest.cred" ) && chmod 600 "$dir/manifest.cred" || return 1

  sudoers=${MIGRATE_SUDOERS_FILE:-${MIGRATE_SUDOERS_DIR:-/etc/sudoers.d}/lyquix-site-migrate-${dir##*/}}
  migrate_state_set "$dir" temp_sudoers "$sudoers" || return 1
  _migrate_source_write_sudoers "$sudoers" "$user" || return 1

  migrate_state_set "$dir" temp_port "$port" && migrate_state_set "$dir" firewall_narrowed 0 || return 1
  "${MIGRATE_IPTABLES_BIN:-iptables}" -I INPUT 1 -p tcp --dport "$port" -j ACCEPT \
    || { log_error "cannot open the temporary firewall port"; return 1; }
  "${MIGRATE_IP6TABLES_BIN:-ip6tables}" -I INPUT 1 -p tcp --dport "$port" -j ACCEPT || true

  # sshd needs its privilege separation directory, which is absent while only ssh.socket is active.
  mkdir -p -m 755 "${MIGRATE_SSHD_RUN_DIR:-/run/sshd}" 2>/dev/null || true
  # The daemon must not inherit the migration lock (fd 8).
  if ! "${MIGRATE_SSHD_BIN:-/usr/sbin/sshd}" -f "$dir/sshd_config" -E "$dir/sshd.log" 8>&-; then
    [[ ! -f "$dir/sshd.log" ]] || tail -n 5 "$dir/sshd.log" >&2
    log_error "cannot start the temporary sshd"
    return 1
  fi
  for ((i = 0; i < 20; i++)); do
    [[ -s "$dir/sshd.pid" ]] && break
    sleep 0.1
  done
  if [[ -s "$dir/sshd.pid" ]]; then
    pid=$(<"$dir/sshd.pid")
    migrate_state_set "$dir" temp_sshd_pid "$pid" || return 1
  fi
}

migrate_source_prepare_session() { # DIR ADDRESS PORT
  local dir=$1 address=$2 port=$3
  [[ -n "${LYQUIX_SETUP_VERSION:-}" ]] || { log_error "LYQUIX_SETUP_VERSION is required"; return 1; }
  # The directory name ends up in sshd_config and in a sudoers.d file name (sudo skips names with a dot).
  [[ "$dir" =~ ^/[A-Za-z0-9._/-]+$ && "${dir##*/}" =~ ^[A-Za-z0-9_-]+$ ]] \
    || { log_error "invalid session directory: $dir"; return 1; }
  _migrate_source_valid_address "$address" || { log_error "invalid source address"; return 1; }
  [[ "$port" =~ ^[0-9]{4,5}$ ]] && (( 10#$port >= 1024 && 10#$port <= 65535 )) \
    || { log_error "invalid port: $port"; return 1; }
  migrate_lock_acquire || return 1
  _migrate_source_state_ensure "$dir" || return 1
  # Access left over from an interrupted run is replaced, not duplicated.
  if migrate_state_get "$dir" temp_user >/dev/null; then migrate_source_cleanup_temp "$dir" || return 1; fi
  if ! _migrate_source_create_access "$dir" "$address" "$port"; then
    migrate_source_cleanup_temp "$dir" || true
    return 1
  fi
}

migrate_source_manifest() { # DIR -> base64 manifest
  local dir=$1 user pass address port hostkey
  address=$(migrate_state_get "$dir" temp_address) && port=$(migrate_state_get "$dir" temp_port) \
    && hostkey=$(migrate_state_get "$dir" temp_host_key) || return 1
  [[ -f "$dir/manifest.cred" && ! -L "$dir/manifest.cred" ]] || return 1
  IFS=: read -r user pass <"$dir/manifest.cred" || return 1
  migrate_manifest_encode "$address" "$port" "$user" "$pass" "$hostkey"
}

# Replace the open firewall rule with one that only admits the target.
migrate_source_narrow_firewall() { # DIR IP
  local dir=$1 ip=$2 port tables other
  _migrate_source_valid_ip "$ip" || { log_error "invalid client address"; return 1; }
  port=$(migrate_state_get "$dir" temp_port) || { log_error "no temporary port recorded"; return 1; }
  [[ "$(migrate_state_get "$dir" firewall_narrowed 2>/dev/null)" != 1 ]] || return 0
  if [[ "$ip" == *:* ]]; then
    tables=${MIGRATE_IP6TABLES_BIN:-ip6tables} other=${MIGRATE_IPTABLES_BIN:-iptables}
  else
    tables=${MIGRATE_IPTABLES_BIN:-iptables} other=${MIGRATE_IP6TABLES_BIN:-ip6tables}
  fi
  migrate_state_set "$dir" observed_ip "$ip" || return 1
  "$tables" -I INPUT 1 -s "$ip" -p tcp --dport "$port" -j ACCEPT || return 1
  "$tables" -D INPUT -p tcp --dport "$port" -j ACCEPT || return 1
  "$other" -D INPUT -p tcp --dport "$port" -j ACCEPT 2>/dev/null || true
  migrate_state_set "$dir" firewall_narrowed 1
}

# Kill PID only if it is this session's sshd: after a reboot the number may belong to anything.
_migrate_source_kill_sshd() { # DIR PID
  local cmdline
  [[ "$2" =~ ^[0-9]+$ && -r "/proc/$2/cmdline" ]] || return 0
  cmdline=$(tr '\0' ' ' <"/proc/$2/cmdline" 2>/dev/null) || return 0
  [[ "$cmdline" == *"$1/sshd_config"* ]] || return 0
  kill "$2" 2>/dev/null || true
}

# Remove the temporary access of a session. Safe to repeat; the session state is kept.
migrate_source_cleanup_temp() { # DIR
  local dir=$1 user sudoers port ip pid tables
  [[ -d "$dir" && ! -L "$dir" ]] || return 0
  user=$(migrate_state_get "$dir" temp_user 2>/dev/null) || user=""
  sudoers=$(migrate_state_get "$dir" temp_sudoers 2>/dev/null) || sudoers=""
  port=$(migrate_state_get "$dir" temp_port 2>/dev/null) || port=""
  ip=$(migrate_state_get "$dir" observed_ip 2>/dev/null) || ip=""

  pid=$(migrate_state_get "$dir" temp_sshd_pid 2>/dev/null) || pid=""
  _migrate_source_kill_sshd "$dir" "$pid"
  if [[ -f "$dir/sshd.pid" ]]; then _migrate_source_kill_sshd "$dir" "$(<"$dir/sshd.pid")"; fi

  if [[ "$user" =~ ^lyquix-mig-[0-9a-f]{8}$ ]]; then
    # Open connections would make userdel refuse.
    "${MIGRATE_PKILL_BIN:-pkill}" -KILL -u "$user" 2>/dev/null || true
    "${MIGRATE_USERDEL_BIN:-userdel}" -r "$user" >/dev/null 2>&1 || true
  fi
  if [[ "${sudoers##*/}" == lyquix-site-migrate-* || ( -n "$sudoers" && "$sudoers" == "${MIGRATE_SUDOERS_FILE:-}" ) ]]; then
    rm -f -- "$sudoers"
  fi
  if [[ "$port" =~ ^[0-9]+$ ]]; then
    for tables in "${MIGRATE_IPTABLES_BIN:-iptables}" "${MIGRATE_IP6TABLES_BIN:-ip6tables}"; do
      "$tables" -D INPUT -p tcp --dport "$port" -j ACCEPT 2>/dev/null || true
      [[ -z "$ip" ]] || "$tables" -D INPUT -s "$ip" -p tcp --dport "$port" -j ACCEPT 2>/dev/null || true
    done
  fi
  rm -f -- "$dir/manifest.cred" "$dir/host_key" "$dir/host_key.pub" "$dir/sshd_config" "$dir/sshd.log" \
    "$dir/sshd.pid" "$dir/token" "$dir/observed_ip" "$dir"/.observed_ip.*
}

# Remove a session directory, which must be a direct child of MIGRATE_STATE_ROOT.
migrate_source_cleanup_state() { # DIR
  local dir=$1 name
  name=${dir##*/}
  [[ -n "$name" && "$name" != . && "$name" != .. && "$dir" == "${MIGRATE_STATE_ROOT%/}/$name" ]] \
    || { log_error "not a migration session directory: $dir"; return 1; }
  [[ ! -L "$dir" ]] || { log_error "session directory is a symlink: $dir"; return 1; }
  [[ -d "$dir" ]] || return 0
  migrate_source_cleanup_temp "$dir" || return 1
  rm -rf -- "$dir"
}

# --- Preparation ---

# Put the source in maintenance and export what the target needs. Maintenance stays enabled until the caller
# disables it on abort or cutover.
migrate_source_prepare_all() { # DIR ROTATE
  local dir=$1 rotate=$2
  # Checked first so an incomplete installation never leaves the sites in maintenance.
  declare -F migrate_transfer_build_allowlist >/dev/null 2>&1 \
    || { log_error "migrate_transfer_build_allowlist is not loaded"; return 1; }
  migrate_lock_acquire || return 1
  _migrate_source_state_ensure "$dir" || return 1
  migrate_maintenance_enable || { log_error "cannot enable maintenance mode"; return 1; }
  migrate_state_set "$dir" maintenance active || return 1
  migrate_payload_discover_source "$dir" "$rotate" || return 1
  migrate_transfer_build_allowlist "$dir"
}
