#!/usr/bin/env bash
# shellcheck shell=bash
# Version: 6.0.0
# Firewall module: complete iptables/ip6tables rule sets, tested then applied atomically and persisted.
# Sourced by the installer/update security module after common.sh and tailnet.sh; entry point is firewall_setup.
# FIREWALL_MODE=tailnet (default): SSH (22) is reachable only from the tailnet CIDR arriving on tailscale0.
# FIREWALL_MODE=public: SSH (22) is accepted from anywhere and no tailnet CIDR or interface is needed.
# In both modes 80/443 are public and everything else is dropped.

# =============================================================================
# firewall.sh - host firewall with tailnet-only or public SSH.
#
# This file is sourced, never executed. It is installed as
# /usr/local/lib/lyquix/setup/firewall.sh (root:root 0644) and sourced by the shared
# security setup module (fresh install and site-update) after common.sh and
# tailnet.sh. It uses common.sh for logging, prompts and validate_cidr, and reads
# the tailnet CIDRs that tailnet_write_env stored; it never sources that env file.
#
# Entry point: firewall_setup. It renders a complete iptables and ip6tables
# filter table, proves both rule sets with --test, snapshots the live rules,
# applies them atomically, rolls both families back on any failure and persists
# the result for iptables-persistent.
#
# Policy: INPUT and FORWARD DROP, OUTPUT ACCEPT. In tailnet mode SSH (22) is
# reachable only from the tailnet CIDR arriving on tailscale0; in public mode it is
# accepted from anywhere. 80/443 and ICMP are public; everything else is dropped. Exceptions: loopback, established/related traffic, IPv6
# DHCPv6 replies and, optionally, UDP 41641 for direct Tailscale connections.
# =============================================================================

# Entry-point guard: executable entry points set LYQUIX_ENTRYPOINT=1 before sourcing libraries.
if [[ "${BASH_SOURCE[0]}" == "$0" || "${LYQUIX_ENTRYPOINT:-}" != 1 ]]; then
  echo "ERROR: ${BASH_SOURCE[0]##*/} is a library and must be sourced from a Lyquix entry point" >&2
  exit 1
fi

# --- Configuration ---

# Fixed on purpose: the SSH rule must never be tied to an arbitrary interface
FIREWALL_TS_IFACE=tailscale0
# tailnet restricts SSH to the tailnet; public accepts SSH/22 from anywhere. Any other value is rejected.
FIREWALL_MODE="${FIREWALL_MODE:-tailnet}"
FIREWALL_TS_UDP_PORT=41641
# FIREWALL_TS_UDP_PORT is Tailscale's default direct-connection port: opening it
# lets peers reach this host directly instead of through a DERP relay.
# FIREWALL_RULES_DIR is where iptables-persistent reads its saved rules;
# FIREWALL_WORK_DIR is a root-only scratch directory for rendered and snapshot
# files. TAILNET_ENV_FILE matches the file written by tailnet_write_env and can
# be overridden for tests.
FIREWALL_RULES_DIR="${FIREWALL_RULES_DIR:-/etc/iptables}"
FIREWALL_WORK_DIR="${FIREWALL_WORK_DIR:-/root}"
TAILNET_ENV_FILE="${TAILNET_ENV_FILE:-/etc/lyquix/tailnet.env}"

# Render a complete rules file (iptables-restore format) for one address family.
# firewall_render_rules FILE 4|6 CIDR; FIREWALL_TAILSCALE_UDP=1 also opens UDP 41641 for direct tailnet connections.
# firewall_render_rules FILE FAMILY [CIDR]
# Render a complete iptables-restore input file for FAMILY (4 or 6) and the
# tailnet CIDR:
#   - validate FAMILY, FIREWALL_MODE and (tailnet mode only) CIDR first (the CIDR
#     through validate_cidr), so a bad value can never reach iptables and FILE is
#     not created; public mode ignores CIDR;
#   - INPUT/FORWARD default DROP, OUTPUT ACCEPT;
#   - accept loopback and conntrack ESTABLISHED,RELATED (replies to outbound
#     traffic);
#   - tailnet mode: accept SSH from CIDR only, and only on tailscale0: source and
#     interface must both match, so a spoofed public packet cannot use the rule
#     and the rule cannot accidentally apply to another interface;
#   - public mode: accept SSH (22) from anywhere;
#   - accept 80, 443 and ICMP publicly;
#   - IPv6 only: accept DHCPv6 replies from the link-local router (sport 547,
#     dport 546), needed for AWS IPv6 leases;
#   - tailnet mode with FIREWALL_TAILSCALE_UDP=1, accept UDP 41641 for direct
#     connections (never in public mode);
#   - final DROP, then COMMIT.
# The file is written to a 0600 temp file next to FILE and renamed, so a reader
# never sees a partial ruleset. Returns 0 on success, 1 on validation or write
# errors.
firewall_render_rules() {
  local file=$1 family=$2 cidr=${3:-} icmp tmp
  [[ "$family" == 4 || "$family" == 6 ]] || { log_error "firewall_render_rules: family must be 4 or 6"; return 1; }
  [[ "$FIREWALL_MODE" == tailnet || "$FIREWALL_MODE" == public ]] || { log_error "firewall_render_rules: FIREWALL_MODE must be tailnet or public"; return 1; }
  if [[ "$FIREWALL_MODE" == tailnet ]]; then
    validate_cidr "$cidr" "$family" || { log_error "firewall_render_rules: invalid IPv$family CIDR: $cidr"; return 1; }
  fi
  if [[ "$family" == 4 ]]; then icmp="icmp"; else icmp="ipv6-icmp"; fi
  tmp=$(umask 077; mktemp "$file.XXXXXX") || return 1
  {
    printf '# Version: 6.0.0\n'
    if [[ "$FIREWALL_MODE" == public ]]; then
      printf '# Managed by lamp-ubuntu.sh (IPv%s). SSH open to the public.\n' "$family"
    else
      printf '# Managed by lamp-ubuntu.sh (IPv%s). SSH only from the tailnet.\n' "$family"
    fi
    printf '*filter\n'
    printf ':INPUT DROP [0:0]\n:FORWARD DROP [0:0]\n:OUTPUT ACCEPT [0:0]\n'
    printf -- '-A INPUT -i lo -j ACCEPT\n'
    printf -- '-A INPUT -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT\n'
    if [[ "$FIREWALL_MODE" == public ]]; then
      printf -- '-A INPUT -p tcp --dport 22 -j ACCEPT\n'
    else
      printf -- '-A INPUT -s %s -p tcp --dport 22 -i %s -j ACCEPT\n' "$cidr" "$FIREWALL_TS_IFACE"
    fi
    printf -- '-A INPUT -p tcp --dport 80 -j ACCEPT\n'
    printf -- '-A INPUT -p tcp --dport 443 -j ACCEPT\n'
    printf -- '-A INPUT -p %s -j ACCEPT\n' "$icmp"
    if [[ "$family" == 6 ]]; then
      # DHCPv6 replies from the link-local router (AWS IPv6 leases are renewed over DHCPv6)
      printf -- '-A INPUT -s fe80::/10 -p udp --sport 547 --dport 546 -j ACCEPT\n'
    fi
    if [[ "$FIREWALL_MODE" == tailnet && "${FIREWALL_TAILSCALE_UDP:-0}" == 1 ]]; then
      printf -- '-A INPUT -p udp --dport %s -j ACCEPT\n' "$FIREWALL_TS_UDP_PORT"
    fi
    printf -- '-A INPUT -j DROP\n'
    printf 'COMMIT\n'
  } >"$tmp" && chmod 600 "$tmp" && mv -f "$tmp" "$file" || { rm -f "$tmp"; return 1; }
}

# --- Tailnet input ---

# Read the tailnet CIDRs from the env file written by tailnet_write_env (parsed, never sourced)
# firewall_load_env
# Read TAILNET_CIDR4 and TAILNET_CIDR6 from TAILNET_ENV_FILE, written by
# tailnet_write_env. The file is parsed line by line, not sourced: even though it
# is root-owned, sourcing would execute arbitrary shell from a file whose format
# is data. Surrounding double quotes are stripped. An unreadable file returns 1;
# the values are validated by firewall_ensure_cidrs.
firewall_load_env() {
  local line key value
  [[ -r "$TAILNET_ENV_FILE" ]] || return 1
  while IFS= read -r line; do
    key=${line%%=*}
    value=${line#*=}
    value=${value#\"}; value=${value%\"}
    case "$key" in
      TAILNET_CIDR4) TAILNET_CIDR4=$value ;;
      TAILNET_CIDR6) TAILNET_CIDR6=$value ;;
    esac
  done <"$TAILNET_ENV_FILE"
}

# firewall_ensure_cidrs
# Tailnet mode only. Guarantee TAILNET_CIDR4 and TAILNET_CIDR6 are set and valid, loading them from
# the env file when either is missing. Both must be non-empty and validate as
# their own address family; on failure it logs the reason (tailnet setup not run,
# or invalid CIDRs) and returns 1.
firewall_ensure_cidrs() {
  if [[ -z "${TAILNET_CIDR4:-}" || -z "${TAILNET_CIDR6:-}" ]]; then
    firewall_load_env || true
  fi
  [[ -n "${TAILNET_CIDR4:-}" && -n "${TAILNET_CIDR6:-}" ]] || { log_error "tailnet CIDRs are unknown; run the tailnet setup first"; return 1; }
  validate_cidr "$TAILNET_CIDR4" 4 && validate_cidr "$TAILNET_CIDR6" 6 || { log_error "invalid tailnet CIDRs: $TAILNET_CIDR4 $TAILNET_CIDR6"; return 1; }
}

# --- Packaging and operator confirmation ---

# iptables-persistent would otherwise ask debconf questions about saving the current rules.
# Only called after the access confirmation: installing it can start netfilter-persistent and load saved rules.
# firewall_install_package
# Install iptables-persistent non-interactively. The debconf answers are
# pre-seeded so the package neither prompts about saving the current rules nor
# saves the pre-firewall ruleset, and DEBIAN_FRONTEND=noninteractive keeps apt
# quiet. Returns the apt-get status. Must only be called after firewall_confirm:
# installing the package can start netfilter-persistent and load saved rules,
# which may change live filtering.
firewall_install_package() {
  printf 'iptables-persistent iptables-persistent/autosave_v4 boolean false\niptables-persistent iptables-persistent/autosave_v6 boolean false\n' \
    | debconf-set-selections || return 1
  DEBIAN_FRONTEND=noninteractive apt-get -y -q --no-install-recommends install iptables-persistent
}

# Applying the firewall closes public SSH: the operator must have proven tailnet access and a provider console first
# firewall_confirm
# Tailnet mode only. Last gate before public SSH is closed. Print the exact SSH command and require two explicit
# yes answers, defaulting to no: tailnet SSH plus sudo works from another machine, and the provider console can be
# used as root. Returns 0 only when both are confirmed, 1 otherwise.
firewall_confirm() {
  printf '\nThe firewall will close public SSH (port 22); SSH will work only over the tailnet.\n'
  printf 'From a tailnet laptop, open a NEW terminal and check:\n'
  printf '  ssh %s@%s   then   sudo -i\n' "${TAILNET_USER:-<shared user>}" "${TAILNET_IP4:-<tailnet IP>}"
  printf 'Also make sure you can open the provider console (Linode Lish, AWS Serial Console, ...) with the root password.\n'
  ask_yes_no "Did tailnet SSH login and sudo work from another machine?" n || return 1
  ask_yes_no "Can you log in through the provider console as root?" n || return 1
}

# --- Snapshot, rollback and apply ---

# Snapshot the live filter table of one family into FILE and prove it can be restored. An empty live table (no
# *filter section) is recorded as the permissive baseline it really is, so rolling back still resets the table.
# firewall_snapshot_one FAMILY FILE
# Save the live filter table of FAMILY (iptables-save/ip6tables-save -t filter) to
# FILE and prove that iptables-restore/ip6tables-restore can restore it. A live
# table with no rules may make *-save print nothing; that is recorded as an
# explicit permissive baseline (ACCEPT policies), so a later rollback really
# resets the table instead of restoring an empty file. Returns 1 when the save
# fails or the snapshot is not restorable.
firewall_snapshot_one() { # firewall_snapshot_one 4|6 FILE
  local family=$1 file=$2 save restore
  if [[ "$family" == 4 ]]; then save=iptables-save restore=iptables-restore; else save=ip6tables-save restore=ip6tables-restore; fi
  "$save" -t filter >"$file" || { log_error "cannot snapshot the live IPv$family rules ($save failed)"; return 1; }
  grep -q '^\*filter$' "$file" || printf '*filter\n:INPUT ACCEPT [0:0]\n:FORWARD ACCEPT [0:0]\n:OUTPUT ACCEPT [0:0]\nCOMMIT\n' >"$file"
  "$restore" --test "$file" || { log_error "IPv$family snapshot is not restorable"; return 1; }
}

# Both snapshots must be usable before any live rule changes
# firewall_snapshot SNAP4 SNAP6
# Take both family snapshots and short-circuit on the first failure. Called
# before any live rule or package change; both snapshots must be usable before
# firewall_setup continues.
firewall_snapshot() { # firewall_snapshot SNAP4 SNAP6
  firewall_snapshot_one 4 "$1" && firewall_snapshot_one 6 "$2"
}

# Restore both families from their snapshots; failure is reported explicitly and names the kept snapshot files
# firewall_rollback SNAP4 SNAP6
# Restore both families from their snapshots, attempting IPv6 even when IPv4
# fails so one bad family cannot leave the other half-applied. On any failure it
# logs that the live firewall may be partial and prints the snapshot paths (the
# caller keeps them). Returns 0 when both restores succeed, 1 otherwise.
firewall_rollback() { # firewall_rollback SNAP4 SNAP6
  local rc=0
  iptables-restore "$1" || rc=1
  ip6tables-restore "$2" || rc=1
  if [[ "$rc" -ne 0 ]]; then
    log_error "ROLLBACK FAILED: the live firewall may be in a partial state; previous rules are in $1 and $2 (restore with iptables-restore / ip6tables-restore)"
  fi
  return "$rc"
}

# Test both rule sets, then restore them (each restore is atomic). Any failure after the first live change rolls back both
# families. Returns 0 applied, 1 failed with live rules unchanged or restored, 2 failed and the rollback failed too.
# firewall_apply_rules V4 V6 SNAP4 SNAP6
# Apply the rendered rule sets: first `--test` both (parse only, no live change),
# then restore IPv4 and IPv6. iptables-restore replaces the filter table
# atomically per family. If either live restore fails, roll both families back
# from the snapshots. Return codes: 0 applied; 1 failed with the previous rules
# unchanged or restored; 2 failed and the rollback also failed (the caller must
# keep the snapshots).
firewall_apply_rules() { # firewall_apply_rules V4 V6 SNAP4 SNAP6
  local v4=$1 v6=$2 s4=$3 s6=$4
  iptables-restore --test "$v4" || { log_error "IPv4 rules rejected by iptables-restore --test"; return 1; }
  ip6tables-restore --test "$v6" || { log_error "IPv6 rules rejected by ip6tables-restore --test"; return 1; }
  if ! iptables-restore "$v4"; then
    log_error "iptables-restore failed; rolling back"
  elif ! ip6tables-restore "$v6"; then
    log_error "ip6tables-restore failed; rolling back IPv4 and IPv6"
  else
    return 0
  fi
  firewall_rollback "$s4" "$s6" || return 2
  return 1
}

# --- Persistence ---

# Stage both rule files next to their destinations before anything live changes; sets FIREWALL_STAGED4/6
# firewall_stage_persist V4 V6
# Copy both rendered rule files into root-owned 0600 temp files inside
# FIREWALL_RULES_DIR (the directory iptables-persistent reads). Staging before
# applying means the final commit is a pair of renames on the same filesystem,
# and a failure here leaves the saved rules and the live rules untouched. Sets
# the globals FIREWALL_STAGED4/FIREWALL_STAGED6; cleans up its own temp files and
# returns 1 on failure.
firewall_stage_persist() { # firewall_stage_persist V4 V6
  install -d -m 755 "$FIREWALL_RULES_DIR" || return 1
  FIREWALL_STAGED4=$(umask 077; mktemp "$FIREWALL_RULES_DIR/.rules.v4.new.XXXXXX") || return 1
  FIREWALL_STAGED6=$(umask 077; mktemp "$FIREWALL_RULES_DIR/.rules.v6.new.XXXXXX") || { rm -f "$FIREWALL_STAGED4"; return 1; }
  if ! { cat "$1" >"$FIREWALL_STAGED4" && cat "$2" >"$FIREWALL_STAGED6" && chmod 600 "$FIREWALL_STAGED4" "$FIREWALL_STAGED6"; }; then
    rm -f "$FIREWALL_STAGED4" "$FIREWALL_STAGED6"
    return 1
  fi
}

# Replace the saved pair with the staged pair; the previous pair is kept as rules.v{4,6}.prev for recovery
# firewall_commit_persist
# Replace FIREWALL_RULES_DIR/rules.v4 and rules.v6 with the staged files, keeping
# the previous pair as rules.v4.prev/rules.v6.prev for manual recovery. The old
# files are copied (cp -p) before the renames; if the IPv6 rename fails, the IPv4
# file is restored from its .prev (or removed when there was none), so the saved
# pair stays consistent. Returns 1 on failure; the caller removes staged
# leftovers and reports the live-but-unsaved state.
firewall_commit_persist() {
  local d=$FIREWALL_RULES_DIR had4=0
  if [[ -e "$d/rules.v4" ]]; then cp -p "$d/rules.v4" "$d/rules.v4.prev" || return 1; had4=1; fi
  if [[ -e "$d/rules.v6" ]]; then cp -p "$d/rules.v6" "$d/rules.v6.prev" || return 1; fi
  mv -fT "$FIREWALL_STAGED4" "$d/rules.v4" || return 1
  if ! mv -fT "$FIREWALL_STAGED6" "$d/rules.v6"; then
    if [[ "$had4" == 1 ]]; then mv -fT "$d/rules.v4.prev" "$d/rules.v4" || true; else rm -f "$d/rules.v4"; fi
    return 1
  fi
}

# --- fail2ban integration and prompts ---

# The tailnet must never be banned by fail2ban; printed as a jail.local line
# firewall_fail2ban_ignoreip
# Print the fail2ban `ignoreip` line for jail.local: loopback plus the tailnet
# IPv4 and IPv6 CIDRs. fail2ban must never ban the tailnet, otherwise a few failed
# attempts from a shared address could lock every operator out of SSH. Reads
# TAILNET_CIDR4/TAILNET_CIDR6 and prints to stdout. In public mode only loopback
# is ignored (no tailnet exists to protect).
firewall_fail2ban_ignoreip() {
  if [[ "$FIREWALL_MODE" == public ]]; then
    printf 'ignoreip = 127.0.0.1/8 ::1\n'
    return 0
  fi
  printf 'ignoreip = 127.0.0.1/8 ::1 %s %s\n' "$TAILNET_CIDR4" "$TAILNET_CIDR6"
}

# firewall_prompt
# Ask once whether to open UDP 41641 for direct Tailscale connections; the
# default is no (traffic is relayed through DERP, which works everywhere). A
# pre-set FIREWALL_TAILSCALE_UDP (0/1) skips the question so tests and re-runs are
# deterministic. Sets FIREWALL_TAILSCALE_UDP.
firewall_prompt() {
  if [[ -z "${FIREWALL_TAILSCALE_UDP+x}" ]]; then
    FIREWALL_TAILSCALE_UDP=0
    if ask_yes_no "Open UDP $FIREWALL_TS_UDP_PORT for direct Tailscale connections (otherwise relayed)?" n; then
      FIREWALL_TAILSCALE_UDP=1
    fi
  fi
}

# --- Entry point ---

# Order matters: in tailnet mode nothing touches packages or live rules until tailscale0 exists and the operator has
# confirmed tailnet access; public mode needs neither. Returns 1 when the live rules were left as they were; 2 when the rules are live but not saved;
# 3 when an apply failed and could not be rolled back.
# firewall_setup
# Entry point, called by the shared security setup module. Order matters: in tailnet mode nothing
# installs packages or touches live rules until the tailnet CIDRs are known,
# tailscale0 exists and the operator has confirmed tailnet and provider-console
# access. Public mode skips those gates (SSH stays open) but keeps the rest.
# Then it renders both families, snapshots the live rules, installs
# iptables-persistent (restoring the snapshot if that fails), stages the
# persistent files, applies the rules and commits the saved pair.
# Return codes:
#   0  rules are live and saved
#   1  rules were not applied, or were applied and then rolled back; the live
#      rules are as before
#   2  rules are live but could not be saved; they will not survive a reboot
#      (the previous saved pair is kept as .prev)
#   3  apply failed and the rollback failed too; snapshots are kept and the live
#      firewall may be partial
# The installer turns a non-zero result into a warning so the rest of the setup
# can continue, but the messages always state whether SSH is public, restored or
# in an unknown state.
firewall_setup() {
  local v4 v6 s4 s6 rc=0 c4="" c6=""
  [[ "$FIREWALL_MODE" == tailnet || "$FIREWALL_MODE" == public ]] || { log_error "FIREWALL_MODE must be tailnet or public (nothing changed)"; return 1; }
  if [[ "$FIREWALL_MODE" == tailnet ]]; then
    firewall_ensure_cidrs || return 1
    c4=$TAILNET_CIDR4 c6=$TAILNET_CIDR6
    firewall_prompt
    if ! ip link show "$FIREWALL_TS_IFACE" >/dev/null 2>&1; then
      log_error "interface $FIREWALL_TS_IFACE not found; refusing to close public SSH without the tailnet (nothing changed)"
      return 1
    fi
    if ! firewall_confirm; then
      log_error "tailnet access not confirmed; the firewall was NOT applied and public SSH is unchanged"
      return 1
    fi
  fi
  v4="$FIREWALL_WORK_DIR/rules.v4"
  v6="$FIREWALL_WORK_DIR/rules.v6"
  firewall_render_rules "$v4" 4 "$c4" || return 1
  firewall_render_rules "$v6" 6 "$c6" || return 1
  s4=$(umask 077; mktemp "$FIREWALL_WORK_DIR/rules.v4.snap.XXXXXX") || return 1
  s6=$(umask 077; mktemp "$FIREWALL_WORK_DIR/rules.v6.snap.XXXXXX") || { rm -f "$s4"; return 1; }
  if ! firewall_snapshot "$s4" "$s6"; then
    rm -f "$s4" "$s6"
    log_error "no usable snapshot of the live rules; the firewall was NOT applied"
    return 1
  fi
  if ! firewall_install_package; then
    log_error "cannot install iptables-persistent; restoring the previous live rules"
    if firewall_rollback "$s4" "$s6"; then rm -f "$s4" "$s6"; return 1; fi
    return 3
  fi
  if ! firewall_stage_persist "$v4" "$v6"; then
    rm -f "$s4" "$s6"
    log_error "cannot stage rules in $FIREWALL_RULES_DIR; the firewall was NOT applied"
    return 1
  fi
  firewall_apply_rules "$v4" "$v6" "$s4" "$s6" || rc=$?
  if [[ "$rc" -eq 2 ]]; then
    rm -f "$FIREWALL_STAGED4" "$FIREWALL_STAGED6"
    log_error "firewall apply failed AND rollback failed; check the live rules now (snapshots kept: $s4 $s6)"
    return 3
  elif [[ "$rc" -ne 0 ]]; then
    rm -f "$FIREWALL_STAGED4" "$FIREWALL_STAGED6" "$s4" "$s6"
    log_error "firewall apply failed; the previous live rules were restored"
    return 1
  fi
  rm -f "$s4" "$s6"
  if ! firewall_commit_persist; then
    rm -f "$FIREWALL_STAGED4" "$FIREWALL_STAGED6"
    log_error "firewall is LIVE but could NOT be saved to $FIREWALL_RULES_DIR and will not survive a reboot (any previous saved pair is kept as rules.v{4,6}.prev); save it with iptables-save / ip6tables-save"
    return 2
  fi
  if [[ "$FIREWALL_MODE" == public ]]; then
    log_msg "Firewall applied and saved: SSH (22), 80 and 443 public, default DROP"
  else
    log_msg "Firewall applied and saved: SSH only from $TAILNET_CIDR4 / $TAILNET_CIDR6 on $FIREWALL_TS_IFACE, 80/443 public, default DROP"
  fi
}
