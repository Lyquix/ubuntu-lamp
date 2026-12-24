#!/usr/bin/env bash
# shellcheck shell=bash
# Version: 6.0.0
# Tailnet module: Tailscale install/join (Headscale), shared SSH user, authorized keys, sshd hardening.
# Sourced by the installer/update security module after common.sh; entry point is tailnet_setup.
# Secrets (pre-auth key, passwords) are never logged, never put in argv, and never written to the repo.

# =============================================================================
# tailnet.sh - Tailscale/Headscale access and SSH hardening.
#
# This file is sourced, never executed. It is installed as
# /usr/local/lib/lyquix/setup/tailnet.sh (root:root 0644) and sourced by the shared
# security setup module (fresh install and site-update) after common.sh. It
# relies on common.sh for logging/die, prompts, validate_cidr and
# validate_tailnet_hostname.
#
# Entry point: tailnet_setup. It joins the tailnet with a pre-auth key, creates
# the shared SSH/sudo user, installs the operator's public keys, hardens sshd to
# key-only access, and finally records the non-secret tailnet facts for the
# firewall module.
#
# Security properties maintained here:
#   - Secrets (pre-auth key, user and root passwords) are never logged, never
#     put in argv and never written to the repository; the pre-auth key reaches
#     tailscale only through a 0600 file.
#   - SSH keys are restricted to the tailnet source CIDRs and to no forwarding,
#     and they replace any existing key list.
#   - sshd changes are snapshotted, syntax-checked, checked against the
#     effective policy and rolled back on any failure; passwords are changed
#     only after that succeeds.
#   - The shared user gets sudo but never membership in the web user's group.
# =============================================================================

# Entry-point guard: executable entry points set LYQUIX_ENTRYPOINT=1 before sourcing libraries.
if [[ "${BASH_SOURCE[0]}" == "$0" || "${LYQUIX_ENTRYPOINT:-}" != 1 ]]; then
  echo "ERROR: ${BASH_SOURCE[0]##*/} is a library and must be sourced from a Lyquix entry point" >&2
  exit 1
fi

# --- Paths ---

# Tailscale package signing key (key 2596A99EAAB33821893C0A79458CA832957F5868), pinned by SHA-256. The key is
# identical for every Ubuntu suite. The release profile sets TAILNET_UBUNTU_SUITE before this module is sourced
# (noble on 24.04, resolute on 26.04); the default below keeps sourcing from an authorized entry point
# outside the installer working.
TAILNET_UBUNTU_SUITE="${TAILNET_UBUNTU_SUITE:-noble}"
TAILNET_KEYRING_SHA256="3e03dacf222698c60b8e2f990b809ca1b3e104de127767864284e6c228f1fb39"
TAILNET_KEYRING="${TAILNET_KEYRING:-/usr/share/keyrings/tailscale-archive-keyring.gpg}"
TAILNET_APT_LIST="${TAILNET_APT_LIST:-/etc/apt/sources.list.d/tailscale.list}"

TAILNET_SSHD_CONFIG="${TAILNET_SSHD_CONFIG:-/etc/ssh/sshd_config}"
TAILNET_SSHD_DIR="${TAILNET_SSHD_DIR:-/etc/ssh/sshd_config.d}"
TAILNET_ENV_FILE="${TAILNET_ENV_FILE:-/etc/lyquix/tailnet.env}"

# --- Prompts and validators ---

# tailnet_ask_default PROMPT DEFAULT VAR
# Prompt as "PROMPT [DEFAULT]: " and store the answer in VAR with printf -v. An
# empty answer, or a closed/failed read, selects DEFAULT. Returns 0; the value is
# validated by the caller.
tailnet_ask_default() { # tailnet_ask_default PROMPT DEFAULT VAR
  local prompt=$1 default=$2 var=$3 value
  read -rp "$prompt [$default]: " value || value=""
  printf -v "$var" '%s' "${value:-$default}"
}

# validate_tailnet_login_server URL
# Accept only an absolute https:// URL for the Headscale control server, with an
# optional port and path. http, spaces and shell metacharacters are rejected; the
# value is later passed to tailscale as a single argv element.
validate_tailnet_login_server() { [[ "$1" =~ ^https://[A-Za-z0-9]([A-Za-z0-9.-]*[A-Za-z0-9])?(:[0-9]{1,5})?(/[A-Za-z0-9._~/-]*)?$ ]]; }

# validate_tailnet_authkey KEY
# Shape check for a pre-auth key: 8-512 characters from [A-Za-z0-9._:-]. It
# permits no spaces, quotes or shell metacharacters. The key is never passed in
# argv anyway (see tailnet_up), so this is defense in depth against a malformed
# value.
validate_tailnet_authkey() { [[ "$1" =~ ^[A-Za-z0-9._:-]{8,512}$ ]]; }

# validate_tailnet_username NAME
# Linux account name: starts with a lowercase letter or underscore, followed by
# 0-31 lowercase letters, digits, underscores or hyphens. root is rejected
# because it already exists and is handled separately, and www-data is rejected
# because the web user must not become an SSH/sudo login.
validate_tailnet_username() { [[ "$1" =~ ^[a-z_][a-z0-9_-]{0,31}$ && "$1" != root && "$1" != www-data ]]; }

# _tailnet_password_hash_valid HASH
# Return 0 when HASH has a crypt(3) shape ("$id$...") with no colon, whitespace
# or control characters, so it cannot corrupt or add a record in chpasswd -e
# input.
_tailnet_password_hash_valid() {
  local hash=${1:-}
  [[ -n "$hash" && "$hash" != *[[:space:]:[:cntrl:]]* ]] || return 1
  [[ "$hash" =~ ^\$[0-9A-Za-z]+\$[^:[:space:][:cntrl:]]+$ ]]
}

# Public key line: plain "<type> <base64> [comment]" with no leading options, so the restrictions below cannot be bypassed
# validate_tailnet_pubkey LINE
# Accept exactly one plain public key line: a supported key type, a base64 blob
# and an optional comment, with no leading options (command=, from=, ...) that
# could weaken the restrictions added later. Control characters are rejected
# first, which also blocks newline injection into authorized_keys. The key is then
# parsed by ssh-keygen -l in a private (umask 077) temp file, so malformed base64
# is rejected too. Returns 0/1 and never logs the key.
validate_tailnet_pubkey() { # validate_tailnet_pubkey LINE
  local line=$1 tmp rc=0
  [[ "$line" != *[[:cntrl:]]* ]] || return 1
  [[ "$line" =~ ^(ssh-ed25519|ssh-rsa|ecdsa-sha2-nistp(256|384|521)|sk-ssh-ed25519@openssh\.com|sk-ecdsa-sha2-nistp256@openssh\.com)\ [A-Za-z0-9+/]+=*(\ [[:print:]]*)?$ ]] || return 1
  tmp=$(umask 077; mktemp "${TMPDIR:-/tmp}/lyquix.XXXXXX") || return 1
  printf '%s\n' "$line" >"$tmp"
  ssh-keygen -l -f "$tmp" >/dev/null 2>&1 || rc=1
  rm -f "$tmp"
  return "$rc"
}

# tailnet_prompt
# Collect every answer before changing the system, so an invalid or missing value
# aborts with nothing installed. Sets these globals:
#   TAILNET_LOGIN_SERVER, TAILNET_HOSTNAME (default: the installer's $host),
#   TAILNET_AUTH_KEY (read without echo), TAILNET_CIDR4, TAILNET_CIDR6,
#   TAILNET_USER and TAILNET_USER_PASSWORD, TAILNET_SSH_EXTRA_USERS (empty by
#   default; the cloud image's ubuntu account is offered and kept only if it
#   exists and the operator agrees), TAILNET_KEYS, and TAILNET_ROOT_PASSWORD only
#   when root has no usable password.
# The root password is collected now but applied later, after key-only sshd is
# verified, so it cannot be lost if hardening fails. The login server, CIDR
# ranges and shared username have no defaults and must be entered explicitly.
# The auth-key prompt dies on EOF; the other prompts re-ask until the value
# validates.
tailnet_prompt() {
  printf 'Tailscale / Headscale\n'
  while :; do
    ask_nonempty "Headscale login server: " TAILNET_LOGIN_SERVER
    validate_tailnet_login_server "$TAILNET_LOGIN_SERVER" && break
    printf 'Login server must be an https:// URL\n' >&2
  done
  while :; do
    tailnet_ask_default "Tailnet hostname for this server" "${host:-}" TAILNET_HOSTNAME
    validate_tailnet_hostname "$TAILNET_HOSTNAME" && break
    printf 'Hostname must be a single lowercase label (a-z, 0-9, hyphens)\n' >&2
  done
  while :; do
    read -rsp "Headscale pre-auth key (not echoed): " TAILNET_AUTH_KEY || die "no pre-auth key provided"
    printf '\n'
    validate_tailnet_authkey "$TAILNET_AUTH_KEY" && break
    printf 'Pre-auth key is missing or has unexpected characters\n' >&2
  done
  while :; do
    ask_nonempty "Tailnet IPv4 CIDR: " TAILNET_CIDR4
    validate_cidr "$TAILNET_CIDR4" 4 && break
    printf 'Not a valid IPv4 CIDR\n' >&2
  done
  while :; do
    ask_nonempty "Tailnet IPv6 CIDR: " TAILNET_CIDR6
    validate_cidr "$TAILNET_CIDR6" 6 && break
    printf 'Not a valid IPv6 CIDR\n' >&2
  done
  while :; do
    ask_nonempty "Shared SSH username: " TAILNET_USER
    validate_tailnet_username "$TAILNET_USER" && break
    printf 'Invalid username (lowercase letters, digits, _ and -; not root or www-data)\n' >&2
  done
  ask_password "Password for $TAILNET_USER (used for sudo, not for SSH): " TAILNET_USER_PASSWORD

  # Cloud images ship a default login (ubuntu); keep it reachable only if the operator says so
  if [[ -z "${TAILNET_SSH_EXTRA_USERS+x}" ]]; then
    TAILNET_SSH_EXTRA_USERS=""
    if id ubuntu >/dev/null 2>&1 && [[ "$TAILNET_USER" != ubuntu ]] \
      && ask_yes_no "Keep SSH key access for the cloud image user 'ubuntu'?" y; then
      TAILNET_SSH_EXTRA_USERS="ubuntu"
    fi
  fi
  local u
  for u in $TAILNET_SSH_EXTRA_USERS; do
    validate_tailnet_username "$u" || die "invalid extra SSH user: $u"
  done

  tailnet_read_keys

  # Provider consoles (Linode Lish, AWS Serial Console) need a root password; asked now, applied after sshd is hardened
  TAILNET_ROOT_PASSWORD=""
  if [[ "$(passwd -S root 2>/dev/null | awk '{print $2}')" != "P" ]]; then
    printf 'Root has no usable password. Set one for Linode Lish / AWS Serial Console (SSH root login stays key-only).\n'
    ask_password "Root password: " TAILNET_ROOT_PASSWORD
  fi
}

# Read public keys (one per line, blank line to finish) into TAILNET_KEYS; at least one is always required and
# the keys entered replace any existing authorized_keys, so every installed entry carries the current restrictions
# tailnet_read_keys
# Read TAILNET_KEYS, one public key per line, terminated by an empty line. At
# least one key is mandatory: without keys nobody could log in once password and
# root logins are disabled, and an existing authorized_keys is never kept.
# Non-interactive input (a pipe) dies on EOF before any key was entered, or on the
# first invalid key, instead of looping; interactive input re-prompts. The entered
# list replaces any previous authorized_keys, so every installed line carries the
# current restrictions.
tailnet_read_keys() {
  local key
  TAILNET_KEYS=()
  printf 'Paste the public SSH keys allowed to log in as %s, one per line. Finish with an empty line.\n' "${TAILNET_USER:-the shared user}"
  printf 'Only public keys (e.g. ssh-ed25519 AAAA... name). They replace any existing authorized_keys; nothing is stored in the repository.\n'
  while :; do
    if ! IFS= read -rp "Public key: " key; then key=""; fi
    if [[ -z "$key" ]]; then
      [[ ${#TAILNET_KEYS[@]} -gt 0 ]] && break
      [[ -t 0 ]] || die "no public SSH keys provided"
      printf 'At least one public key is required (otherwise nobody could log in)\n' >&2
      continue
    fi
    if ! validate_tailnet_pubkey "$key"; then
      printf 'Rejected: not a valid public key (options and private keys are not accepted)\n' >&2
      [[ -t 0 ]] || die "invalid public key"
      continue
    fi
    TAILNET_KEYS+=("$key")
  done
}

# --- Package installation and tailnet join ---

# tailnet_install_package
# Install Tailscale from the vendor repository with a pinned signing key: create
# the keyring and apt-source directories, download the key and verify its SHA-256
# (download_verified), write the deb line with signed-by to a .new file and
# rename it into place, then apt-get update, install tailscale, and enable/start
# tailscaled. Any failure is fatal via die; no unsigned installer script is
# downloaded or executed.
tailnet_install_package() {
  local keyring_url="https://pkgs.tailscale.com/stable/ubuntu/${TAILNET_UBUNTU_SUITE}.noarmor.gpg"
  install -d -m 755 -o root -g root "$(dirname "$TAILNET_KEYRING")" "$(dirname "$TAILNET_APT_LIST")"
  download_verified "$keyring_url" "$TAILNET_KEYRING" "$TAILNET_KEYRING_SHA256"
  printf 'deb [signed-by=%s] https://pkgs.tailscale.com/stable/ubuntu %s main\n' "$TAILNET_KEYRING" "$TAILNET_UBUNTU_SUITE" >"$TAILNET_APT_LIST.new" \
    && mv "$TAILNET_APT_LIST.new" "$TAILNET_APT_LIST" || die "cannot write $TAILNET_APT_LIST"
  apt-get -y -q update || die "apt-get update failed"
  apt-get -y -q --no-install-recommends install tailscale || die "tailscale install failed"
  systemctl enable --now tailscaled || die "cannot start tailscaled"
}

# Join the tailnet. The pre-auth key goes through a 0600 temp file (never argv) that is removed on every exit path.
# tailnet_up
# Join the tailnet with TAILNET_AUTH_KEY. The key is written to a 0600 temp file
# under TMPDIR and passed as --auth-key=file:<path>, so it never appears in argv
# or in the process list; the subshell's EXIT trap removes the file on success,
# failure and signals. Options: --accept-dns=false (keep the host resolver),
# --ssh=false (sshd, not Tailscale SSH, serves SSH) and --netfilter-mode=off
# (firewall.sh owns the rules). Dies on a non-zero tailscale exit or when no IPv4
# address appears within about 20 seconds; on success sets TAILNET_IP4 and logs
# the join.
tailnet_up() {
  local keyfile rc=0
  keyfile=$(umask 077; mktemp "${TMPDIR:-/tmp}/lyquix.XXXXXX") || die "cannot create auth key file"
  (
    trap 'rm -f "$keyfile"' EXIT
    trap 'exit 1' INT TERM
    printf '%s\n' "$TAILNET_AUTH_KEY" >"$keyfile"
    chmod 600 "$keyfile"
    tailscale up --login-server "$TAILNET_LOGIN_SERVER" --hostname "$TAILNET_HOSTNAME" \
      --accept-dns=false --ssh=false --netfilter-mode=off --auth-key="file:$keyfile"
  ) || rc=$?
  rm -f "$keyfile"
  unset TAILNET_AUTH_KEY
  [[ "$rc" -eq 0 ]] || die "tailscale up failed (exit $rc); check the login server and pre-auth key"
  local i
  TAILNET_IP4=""
  for i in 1 2 3 4 5 6 7 8 9 10; do
    TAILNET_IP4=$(tailscale ip -4 2>/dev/null | head -n 1) || TAILNET_IP4=""
    [[ -n "$TAILNET_IP4" ]] && break
    sleep 2
  done
  [[ -n "$TAILNET_IP4" ]] || die "tailscale did not report a tailnet IPv4 address"
  log_msg "Joined tailnet as $TAILNET_HOSTNAME ($TAILNET_IP4)"
}

# --- Shared user, keys and passwords ---

# Shared user: sudo group only (never www-data). The password is set later, after key-only sshd is active.
# tailnet_create_user
# Create the shared operator account when missing (home, bash, comment) and ensure
# it is in the sudo group. An existing account is accepted only when its UID is
# >= 1000, so a system account (daemon, www-data, ...) cannot be taken over as
# the SSH login. Membership in the web user's group is removed if present: the
# shared user must not edit site files directly. Dies on failure.
tailnet_create_user() {
  local uid
  if getent passwd "$TAILNET_USER" >/dev/null; then
    uid=$(getent passwd "$TAILNET_USER" | cut -d: -f3)
    [[ "$uid" -ge 1000 ]] || die "$TAILNET_USER is a system account; choose another username"
  else
    useradd -m -s /bin/bash -c 'Lyquix devs (tailnet only)' "$TAILNET_USER" || die "useradd failed"
  fi
  usermod -aG sudo "$TAILNET_USER" || die "cannot add $TAILNET_USER to sudo"
  if id -nG "$TAILNET_USER" | tr ' ' '\n' | grep -qx www-data; then
    gpasswd -d "$TAILNET_USER" www-data >/dev/null || die "cannot remove $TAILNET_USER from www-data"
  fi
  log_msg "Shared user $TAILNET_USER ready (sudo group, no www-data)"
}

# The password is for sudo and never for SSH
# tailnet_set_passwords
# Set TAILNET_USER_PASSWORD or TAILNET_USER_PASSWORD_HASH and, when one was
# collected, TAILNET_ROOT_PASSWORD or TAILNET_ROOT_PASSWORD_HASH through
# chpasswd reading "user:password" from stdin (never argv). Hashes are applied
# with `chpasswd -e`. All four variables are unset immediately after use so
# they do not leak into later steps or the environment. Called only after
# key-only sshd has been verified and reloaded, so a failed hardening changes
# no password. Root is only set when it had no usable password or when a
# noninteractive caller supplies a root hash.
tailnet_set_passwords() {
  if [[ -n "${TAILNET_USER_PASSWORD_HASH:-}" ]]; then
    _tailnet_password_hash_valid "$TAILNET_USER_PASSWORD_HASH" || die "invalid password hash for $TAILNET_USER"
    printf '%s:%s\n' "$TAILNET_USER" "$TAILNET_USER_PASSWORD_HASH" | chpasswd -e || die "cannot set password hash for $TAILNET_USER"
  elif [[ -n "${TAILNET_USER_PASSWORD:-}" ]]; then
    printf '%s:%s\n' "$TAILNET_USER" "$TAILNET_USER_PASSWORD" | chpasswd || die "cannot set password for $TAILNET_USER"
  else
    die "missing password or hash for $TAILNET_USER"
  fi
  unset TAILNET_USER_PASSWORD TAILNET_USER_PASSWORD_HASH
  log_msg "Password set for $TAILNET_USER (not logged)"
  # Root is never locked; only set when it has no usable password
  local root_updated=0
  if [[ -n "${TAILNET_ROOT_PASSWORD_HASH:-}" ]]; then
    _tailnet_password_hash_valid "$TAILNET_ROOT_PASSWORD_HASH" || die "invalid root password hash"
    printf 'root:%s\n' "$TAILNET_ROOT_PASSWORD_HASH" | chpasswd -e || die "cannot set root password hash"
    root_updated=1
  elif [[ -n "${TAILNET_ROOT_PASSWORD:-}" ]]; then
    printf 'root:%s\n' "$TAILNET_ROOT_PASSWORD" | chpasswd || die "cannot set root password"
    root_updated=1
  fi
  unset TAILNET_ROOT_PASSWORD TAILNET_ROOT_PASSWORD_HASH
  if (( root_updated )); then
    log_msg "Root password set for provider console (not logged)"
  else
    log_msg "Root password already set; kept for provider console access"
  fi
}

# tailnet_path_owner PATH
# Print the owner name of PATH (stat -c %U). Small wrapper so the ownership checks
# read clearly and tests can stub it.
tailnet_path_owner() { stat -c %U -- "$1"; }

# Write ~/.ssh/authorized_keys with tailnet-only, no-forwarding restrictions, replacing any existing file.
# The home directory belongs to the shared user, so every write runs as that user (a planted symlink can then only
# affect the user's own files), a symlinked home or .ssh is refused, and the file is renamed into place, not followed.
# tailnet_write_authorized_keys
# Replace ~/.ssh/authorized_keys for TAILNET_USER with the collected keys, each
# prefixed by no-forwarding options and from="<tailnet v4>,<tailnet v6>", so the
# keys are useless from the public internet even if sshd were reached there.
# Security details:
#   - the home directory must exist, not be a symlink and be owned by the user,
#     and .ssh must not be a symlink, so a planted link cannot redirect this
#     root-run write into another account or /etc;
#   - all file writes and permission changes run as the shared user (runuser),
#     limiting any remaining symlink race to files that user already controls;
#   - the key file is built in a 0600 temp file and renamed with mv -fT, which
#     replaces a symlink instead of following it, and the old (possibly
#     unrestricted) list disappears atomically;
#   - the list is rewritten completely, so a revoked key cannot survive a rerun.
# Dies on missing keys, unsafe ownership/symlinks or write failure.
tailnet_write_authorized_keys() {
  local home ssh_dir key
  [[ ${#TAILNET_KEYS[@]} -gt 0 ]] || die "no public SSH keys to install for $TAILNET_USER"
  home=$(getent passwd "$TAILNET_USER" | cut -d: -f6)
  [[ -n "$home" && -d "$home" && ! -L "$home" ]] || die "home of $TAILNET_USER is missing or a symlink: $home"
  [[ "$(tailnet_path_owner "$home")" == "$TAILNET_USER" ]] || die "home $home is not owned by $TAILNET_USER"
  ssh_dir="$home/.ssh"
  [[ ! -L "$ssh_dir" ]] || die "$ssh_dir is a symlink; refusing to write keys through it"
  if [[ -e "$ssh_dir" ]]; then
    [[ -d "$ssh_dir" && "$(tailnet_path_owner "$ssh_dir")" == "$TAILNET_USER" ]] || die "$ssh_dir is not a directory owned by $TAILNET_USER"
    runuser -u "$TAILNET_USER" -- chmod 700 -- "$ssh_dir" || die "cannot set permissions on $ssh_dir"
  else
    runuser -u "$TAILNET_USER" -- mkdir -m 700 -- "$ssh_dir" || die "cannot create $ssh_dir"
  fi
  {
    printf '# Keys only work over the tailnet (%s, %s); no forwarding. Managed by lamp-ubuntu.sh.\n' "$TAILNET_CIDR4" "$TAILNET_CIDR6"
    for key in "${TAILNET_KEYS[@]}"; do
      printf 'no-agent-forwarding,no-port-forwarding,no-X11-forwarding,no-user-rc,from="%s,%s" %s\n' \
        "$TAILNET_CIDR4" "$TAILNET_CIDR6" "$key"
    done
  } | runuser -u "$TAILNET_USER" -- bash -c '
    set -e; umask 077; dir=$1
    [[ -d "$dir" && ! -L "$dir" ]]
    tmp=$(mktemp "$dir/.authorized_keys.XXXXXX")
    cat >"$tmp"; chmod 600 "$tmp"
    mv -fT -- "$tmp" "$dir/authorized_keys"' _ "$ssh_dir" || die "cannot install $ssh_dir/authorized_keys"
  log_msg "Installed ${#TAILNET_KEYS[@]} public key(s) for $TAILNET_USER with from= tailnet restriction (replaced any previous list)"
}

# --- sshd hardening and rollback ---

# sshd runs the first value it sees per keyword, and Include drop-ins are read in lexical order. Cloud images ship
# 50-cloud-init.conf with PasswordAuthentication yes, so the global settings live in 01-* to win over it.
# tailnet_sshd
# Harden sshd and prove the result before returning:
#   1. snapshot the main config and every drop-in (tailnet_sshd_snapshot);
#   2. add the Include line at the top when missing, because sshd uses the first
#      value it sees and the include position decides which file wins;
#   3. install 01-lyquix-root.conf (global policy: root key-only, no password or
#      keyboard-interactive auth, pubkey only, short auth limits, AllowUsers root
#      + shared user + optional cloud user) and 60-lyquix.conf (Match User: the
#      shared user may authenticate with a public key only);
#   4. run sshd -t, then verify the effective policy with sshd -T for real users
#      and addresses (tailnet_sshd_verify);
#   5. reload ssh (falling back to restart) and remove the snapshot.
# Every checked failure calls tailnet_sshd_abort, which restores the snapshot
# before dying, so a broken configuration is never left active. The 01- prefix is
# deliberate: cloud images ship 50-cloud-init.conf with password authentication
# enabled, and sshd keeps the first value per keyword. Reads TAILNET_USER,
# TAILNET_SSH_EXTRA_USERS and, through verification, TAILNET_CIDR4.
tailnet_sshd() {
  local dir=$TAILNET_SSHD_DIR f1 f2 backup allow
  f1="$dir/01-lyquix-root.conf"
  f2="$dir/60-lyquix.conf"
  allow="root $TAILNET_USER"
  [[ -z "${TAILNET_SSH_EXTRA_USERS:-}" ]] || allow="$allow $TAILNET_SSH_EXTRA_USERS"

  mkdir -p "$dir" || die "cannot create $dir"
  backup=$(mktemp -d "${TMPDIR:-/tmp}/lyquix.XXXXXX") || die "cannot create backup directory"
  tailnet_sshd_snapshot "$backup" || { rm -rf "$backup"; die "cannot back up the sshd configuration"; }

  if ! grep -Eq '^[[:space:]]*Include[[:space:]]+/etc/ssh/sshd_config\.d/\*\.conf' "$TAILNET_SSHD_CONFIG"; then
    { printf 'Include /etc/ssh/sshd_config.d/*.conf\n'; cat "$TAILNET_SSHD_CONFIG"; } >"$backup/sshd_config.new" \
      && cat "$backup/sshd_config.new" >"$TAILNET_SSHD_CONFIG" \
      || tailnet_sshd_abort "$backup" "cannot add Include to $TAILNET_SSHD_CONFIG"
  fi

  cat >"$f1.new" <<EOF
# Managed by lamp-ubuntu.sh. Read before 50-cloud-init.conf so these values win (sshd uses the first value found).
PermitRootLogin prohibit-password
PasswordAuthentication no
KbdInteractiveAuthentication no
PubkeyAuthentication yes
MaxAuthTries 3
LoginGraceTime 30
ClientAliveInterval 300
ClientAliveCountMax 2
AllowUsers $allow
EOF
  cat >"$f2.new" <<EOF
# Managed by lamp-ubuntu.sh. The shared user logs in with a key only; the password is for sudo.
Match User $TAILNET_USER
    PasswordAuthentication no
    KbdInteractiveAuthentication no
    AuthenticationMethods publickey
EOF
  chmod 644 "$f1.new" "$f2.new"
  mv "$f1.new" "$f1" && mv "$f2.new" "$f2" || { rm -f "$f1.new" "$f2.new"; tailnet_sshd_abort "$backup" "cannot install sshd drop-ins"; }

  sshd -t || tailnet_sshd_abort "$backup" "sshd -t rejected the new configuration"
  tailnet_sshd_verify || tailnet_sshd_abort "$backup" "effective sshd configuration differs from the intended one (overridden elsewhere?)"
  if ! systemctl reload ssh && ! systemctl restart ssh; then
    tailnet_sshd_abort "$backup" "cannot reload sshd" reload
  fi
  rm -rf "$backup"
  log_msg "sshd hardened: root key-only, password and keyboard-interactive login off, AllowUsers $allow"
}

# Copy the main config and every drop-in so a failure can put back exactly what was there
# tailnet_sshd_snapshot BACKUP_DIR
# Copy the main sshd_config (cp -p) and the complete contents of the drop-in
# directory (cp -a) into BACKUP_DIR, preserving modes, owners and timestamps so
# tailnet_sshd_restore can put back exactly what was there. Returns non-zero if
# any copy fails; tailnet_sshd then aborts before touching the live files.
tailnet_sshd_snapshot() { # tailnet_sshd_snapshot BACKUP_DIR
  local backup=$1
  cp -p "$TAILNET_SSHD_CONFIG" "$backup/sshd_config" && mkdir "$backup/dir" && cp -a "$TAILNET_SSHD_DIR/." "$backup/dir/"
}

# Restore the snapshot; the backup is kept (and its path reported) if restoring fails
# tailnet_sshd_restore BACKUP_DIR
# Restore the main config, empty the drop-in directory and copy the saved
# drop-ins back. On success the backup is deleted and it returns 0. If any step
# fails it logs the backup path and returns 1, deliberately keeping the originals
# so an operator can restore them by hand.
tailnet_sshd_restore() { # tailnet_sshd_restore BACKUP_DIR
  local backup=$1
  if cp -p "$backup/sshd_config" "$TAILNET_SSHD_CONFIG" \
    && find "$TAILNET_SSHD_DIR" -mindepth 1 -maxdepth 1 -exec rm -rf -- {} + \
    && cp -a "$backup/dir/." "$TAILNET_SSHD_DIR/"; then
    rm -rf "$backup"
  else
    log_error "could not fully restore the sshd configuration; originals are kept in $backup"
    return 1
  fi
}

# tailnet_sshd_abort BACKUP_DIR MESSAGE [reload]
# Roll back to BACKUP_DIR, then die with MESSAGE ("...; previous sshd configuration
# restored"). When the third argument is "reload", sshd is reloaded after the
# restore so a daemon that already read a rejected configuration returns to the
# old one; reload errors are ignored because the restore is what matters. Always
# exits.
tailnet_sshd_abort() { # tailnet_sshd_abort BACKUP_DIR MESSAGE [reload]
  local backup=$1 msg=$2
  tailnet_sshd_restore "$backup" || true
  [[ "${3:-}" != reload ]] || systemctl reload ssh >/dev/null 2>&1 || true
  die "$msg; previous sshd configuration restored"
}

# --- Effective sshd policy checks ---

# Check the effective sshd policy for USER connecting from ADDR (sshd -T output is lowercase, one AllowUsers pattern per line)
# tailnet_sshd_check USER ADDR
# Ask sshd for its effective configuration for USER connecting from ADDR
# (sshd -T -C user=...,addr=...) and require these effective values: root
# key-only (prohibit-password; OpenSSH 9.6 prints it as without-password, and
# both are accepted), no password or keyboard-interactive auth, pubkey auth on,
# MaxAuthTries 3, USER present in AllowUsers and, for non-root users,
# AuthenticationMethods publickey. Returns 0/1; the configuration is not printed.
tailnet_sshd_check() { # tailnet_sshd_check USER ADDR
  local who=$1 addr=$2 out
  out=$(sshd -T -C "user=$who,host=localhost,addr=$addr") || return 1
  # OpenSSH 9.6 reports PermitRootLogin prohibit-password as without-password; both mean the same
  grep -Eqx 'permitrootlogin (prohibit-password|without-password)' <<<"$out" \
    && grep -qx 'passwordauthentication no' <<<"$out" \
    && grep -qx 'kbdinteractiveauthentication no' <<<"$out" \
    && grep -qx 'pubkeyauthentication yes' <<<"$out" \
    && grep -qx 'maxauthtries 3' <<<"$out" \
    && grep -E '^allowusers ' <<<"$out" | cut -d' ' -f2- | tr ' ' '\n' | grep -qxF "$who" \
    || return 1
  [[ "$who" == root ]] || grep -qx 'authenticationmethods publickey' <<<"$out"
}

# An address inside the tailnet IPv4 CIDR, as a client would connect from
# tailnet_sample_addr
# Print the first usable address of TAILNET_CIDR4 (network address + 1) for the
# sshd -T simulation. Uses python3 like validate_cidr; the address is only used as
# a client context, never configured anywhere.
tailnet_sample_addr() {
  python3 -c 'import ipaddress, sys; print(ipaddress.ip_network(sys.argv[1], strict=False).network_address + 1)' "$TAILNET_CIDR4"
}

# tailnet_sshd_verify
# Verify the effective policy for the three cases that matter: root from a public
# address (key-only), the shared user from inside the tailnet (public key only)
# and the shared user from a public address (still subject to the global policy;
# the from= restriction on the keys themselves is what blocks public use). Returns
# 0 only when all checks pass; called before any password is set.
tailnet_sshd_verify() {
  local tailnet_addr
  tailnet_addr=$(tailnet_sample_addr) || return 1
  tailnet_sshd_check root 203.0.113.9 \
    && tailnet_sshd_check "$TAILNET_USER" "$tailnet_addr" \
    && tailnet_sshd_check "$TAILNET_USER" 203.0.113.9
}

# --- Non-secret state and top-level flow ---

# Non-secret tailnet facts for later steps (the firewall reads the CIDRs); no keys or passwords
# tailnet_write_env
# Write TAILNET_ENV_FILE (default /etc/lyquix/tailnet.env) for the firewall and
# later steps with only non-secret facts: TAILNET_CIDR4, TAILNET_CIDR6 and
# TAILNET_USER. The directory is created 0755, the file is written through a .new
# file and renamed, and its mode is 0644 (readable, not secret). No keys or
# passwords are ever written here.
tailnet_write_env() {
  install -d -m 755 "$(dirname "$TAILNET_ENV_FILE")" || die "cannot create $(dirname "$TAILNET_ENV_FILE")"
  {
    printf '# Managed by lamp-ubuntu.sh\n'
    printf 'TAILNET_CIDR4="%s"\nTAILNET_CIDR6="%s"\nTAILNET_USER="%s"\n' "$TAILNET_CIDR4" "$TAILNET_CIDR6" "$TAILNET_USER"
  } >"$TAILNET_ENV_FILE.new" && chmod 644 "$TAILNET_ENV_FILE.new" && mv -f "$TAILNET_ENV_FILE.new" "$TAILNET_ENV_FILE" \
    || die "cannot write $TAILNET_ENV_FILE"
}

# Passwords are set only after key-only sshd is verified and reloaded, so a failed hardening changes none of them
# tailnet_setup
# Entry point, called by the shared security setup module. The order is security-relevant:
#   prompt/validate everything -> install the package -> join the tailnet ->
#   create the shared user -> install authorized_keys -> harden and verify sshd ->
#   set passwords -> write the non-secret env file.
# With TAILNET_NONINTERACTIVE=1 the prompt is skipped and the TAILNET_*
# globals (login server, auth key, hostname, CIDRs, user, keys and the shared
# user password hash, plus the optional root password hash) must already be set
# and valid; invalid or missing values die before any system change.
# In particular, passwords are changed last so a failure in any earlier step
# cannot leave the operator with password authentication disabled and no working
# key. The final message asks the operator to test `ssh` + `sudo -i` from a
# tailnet machine before firewall.sh closes public SSH.
tailnet_setup() {
  local key extra_user key_count=0
  if [[ "${TAILNET_NONINTERACTIVE:-0}" == 1 ]]; then
    validate_tailnet_login_server "${TAILNET_LOGIN_SERVER:-}" || die "invalid tailnet login server"
    validate_tailnet_authkey "${TAILNET_AUTH_KEY:-}" || die "invalid tailnet pre-auth key"
    validate_tailnet_hostname "${TAILNET_HOSTNAME:-}" || die "invalid tailnet hostname"
    validate_cidr "${TAILNET_CIDR4:-}" 4 || die "invalid tailnet IPv4 CIDR"
    validate_cidr "${TAILNET_CIDR6:-}" 6 || die "invalid tailnet IPv6 CIDR"
    validate_tailnet_username "${TAILNET_USER:-}" || die "invalid tailnet username"
    [[ -n "${TAILNET_USER_PASSWORD_HASH:-}" ]] || die "missing tailnet shared user password hash"
    _tailnet_password_hash_valid "${TAILNET_USER_PASSWORD_HASH:-}" || die "invalid tailnet shared user password hash"
    if [[ -n "${TAILNET_ROOT_PASSWORD_HASH:-}" ]]; then
      _tailnet_password_hash_valid "$TAILNET_ROOT_PASSWORD_HASH" || die "invalid tailnet root password hash"
    fi
    if [[ "${TAILNET_SSH_EXTRA_USERS:-}" == *[[:cntrl:]]* ]]; then
      die "invalid extra SSH user"
    fi
    for extra_user in ${TAILNET_SSH_EXTRA_USERS:-}; do
      validate_tailnet_username "$extra_user" || die "invalid extra SSH user: $extra_user"
    done
    if declare -p TAILNET_KEYS >/dev/null 2>&1; then key_count=${#TAILNET_KEYS[@]}; fi
    (( key_count > 0 )) || die "no tailnet public keys"
    for key in "${TAILNET_KEYS[@]}"; do
      validate_tailnet_pubkey "$key" || die "invalid tailnet public key"
    done
  else
    tailnet_prompt
  fi
  tailnet_install_package
  tailnet_up
  tailnet_create_user
  tailnet_write_authorized_keys
  tailnet_sshd
  tailnet_set_passwords
  tailnet_write_env
  log_msg "Tailnet ready. Verify from a tailnet laptop: ssh $TAILNET_USER@$TAILNET_IP4, then sudo -i, before closing public SSH."
}
