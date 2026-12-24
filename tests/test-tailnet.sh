#!/usr/bin/env bash
# Version: 6.0.0
# Tailnet suite: proves tailnet.sh creates one shared sudo user (never adds it
# to www-data), writes authorized_keys restricted by source CIDR and disabled
# forwarding, hardens sshd through numbered drop-ins, verifies the *effective*
# sshd -T result per user/address before reloading, never locks root, and joins
# Tailscale from a signed repository with the auth key in a 0600 file that is
# deleted afterwards. Static checks also prove no key material is in the repo.
#
# Fakes: apt-get, systemctl, useradd/usermod/gpasswd/chpasswd, runuser,
# tailscale, download_verified and passwd. sshd is emulated with the semantics
# that matter (first value wins, Match User blocks are scoped, AllowUsers is
# repeated, and the legacy without-password spelling may be reported).
# Real ssh-keygen generates the key material, and real git scans the repo.
# External tools: bash, ssh-keygen, git, awk, sed, grep, coreutils. No root,
# network or real sshd/tailscale is required.

set -Eeuo pipefail
cd "$(dirname "$0")/.."
. tests/lib.sh

# Static contract checks first; they need no fixtures and catch regressions in
# the security properties even if the behavioural sections are later skipped.
module=$(<scripts/lib/24.04/setup/tailnet.sh)
script=$(<scripts/lib/24.04/setup/main.sh)
security_sh=$(<scripts/lib/24.04/setup/security.sh)

# Static checks
assert_exit_code 0 bash -n scripts/lib/24.04/setup/tailnet.sh
# The shared user gets sudo only; adding www-data would give it write access to
# every site, and the regex form catches comma-separated group lists too.
assert_contains "$module" "usermod -aG sudo \"\$TAILNET_USER\""
assert_not_contains "$module" "usermod -aG sudo,www-data"
assert_not_contains "$script" "usermod -aG sudo,www-data"
if grep -nE 'usermod +-[a-zA-Z]*G[^|;]*www-data' scripts/lib/24.04/setup/tailnet.sh scripts/lib/24.04/setup/main.sh scripts/lib/24.04/setup/security.sh; then fail "user added to www-data"; fi
assert_contains "$module" "useradd -m -s /bin/bash -c 'Lyquix devs (tailnet only)' \"\$TAILNET_USER\""
assert_contains "$module" "printf '%s:%s\\n' \"\$TAILNET_USER\" \"\$TAILNET_USER_PASSWORD\" | chpasswd"
assert_contains "$module" '--auth-key="file:$keyfile"'
# The key must never be passed as a literal argument (visible in ps) and the old
# --authkey spelling is not accepted by current Tailscale versions.
assert_not_contains "$module" '--authkey'
assert_not_contains "$module" '--auth-key "$'
assert_contains "$module" '--accept-dns=false --ssh=false --netfilter-mode=off'
assert_contains "$module" 'ssh-keygen -l -f'
assert_contains "$module" 'no-agent-forwarding,no-port-forwarding,no-X11-forwarding,no-user-rc,from="%s,%s" %s'
assert_contains "$module" 'sshd -t'
assert_contains "$module" 'sshd -T'
assert_contains "$module" '01-lyquix-root.conf'
assert_contains "$module" '60-lyquix.conf'
assert_contains "$module" 'PermitRootLogin prohibit-password'
assert_contains "$module" 'AllowUsers $allow'
# The login server, CIDRs and shared username have no built-in defaults and
# must always be entered by the operator.
assert_not_contains "$module" 'TAILNET_DEFAULT_'
assert_contains "$module" 'ask_nonempty "Headscale login server: " TAILNET_LOGIN_SERVER'
assert_contains "$module" 'ask_nonempty "Tailnet IPv4 CIDR: " TAILNET_CIDR4'
assert_contains "$module" 'ask_nonempty "Tailnet IPv6 CIDR: " TAILNET_CIDR6'
assert_contains "$module" 'ask_nonempty "Shared SSH username: " TAILNET_USER'
assert_contains "$module" 'TAILNET_UBUNTU_SUITE="${TAILNET_UBUNTU_SUITE:-noble}"'
assert_contains "$module" 'ubuntu/${TAILNET_UBUNTU_SUITE}.noarmor.gpg'
assert_contains "$module" 'signed-by=%s'
assert_contains "$module" 'download_verified "$keyring_url" "$TAILNET_KEYRING" "$TAILNET_KEYRING_SHA256"'
# Root must stay reachable through the provider console: locking it would make
# a broken tailnet unrecoverable. The installer may prove the password exists
# but must never lock/expire/delete it.
if grep -nE 'passwd +-l +root|usermod +-L +root|chage .*root|passwd +-d +root' scripts/lib/24.04/setup/tailnet.sh scripts/lib/24.04/setup/main.sh scripts/lib/24.04/setup/security.sh; then fail "root must never be locked"; fi
# No piping a remote installer into a shell; Tailscale comes from an APT repo
# whose keyring is checksum-verified.
if grep -nE 'tailscale.com/install.sh|curl[^|]*\| *(ba)?sh' scripts/lib/24.04/setup/tailnet.sh scripts/lib/24.04/setup/main.sh scripts/lib/24.04/setup/security.sh; then fail "unsigned tailscale installer"; fi
assets_sh=$(<scripts/lib/24.04/setup/assets.sh)
assert_contains "$assets_sh" 'resolved_assets "$LYQUIX_ASSET_ROOT" "$LYQUIX_UBUNTU_RELEASE"'
assert_contains "$assets_sh" 'install_asset "$src" "$dest" "$mode"'
assert_contains "$script" 'assets_apply'
# Standalone fallback remains the installed path; archive/update contexts resolve the validated archive copy.
assert_contains "$security_sh" 'SECURITY_TAILNET_LIB:=/usr/local/lib/lyquix/setup/tailnet.sh'
assert_contains "$security_sh" 'resolve_asset "$LYQUIX_ASSET_ROOT" scripts/lib setup/tailnet.sh "$LYQUIX_UBUNTU_RELEASE"'
assert_contains "$security_sh" '. "$SECURITY_TAILNET_LIB"'
assert_contains "$security_sh" 'tailnet_setup'
system_sh=$(<scripts/lib/24.04/setup/system.sh)
if grep -nE '^[[:space:]]*passwd +(-u +)?www-data' scripts/lib/24.04/setup/main.sh scripts/lib/24.04/setup/system.sh; then
  fail "www-data password prompt/unlock"
fi
assert_contains "$system_sh" 'passwd -l "$WWW_DATA_USER"'
assert_contains "$script" 'system_apply --fresh'

# No key material in the repository. The git grep excludes this file because it
# contains the literal PEM header string used for the check itself.
if git ls-files | grep -E '(^|/)(authorized_keys|id_[a-z0-9]+|.*\.pub|dev-keys.*)$'; then fail "key file tracked in repo"; fi
if git grep -nE 'BEGIN [A-Z ]*PRIVATE KEY|(ssh-(ed25519|rsa)|ecdsa-sha2-nistp[0-9]+) AAAA[A-Za-z0-9+/]{20,}' -- . ':!tests/test-tailnet.sh'; then fail "key material in repo"; fi

# Behavioural checks with stubbed system commands. Real ssh-keygen keys are used
# so the validator is tested against actual key encodings, not hand-written
# strings that might parse differently.
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
export TMPDIR="$work"
ssh-keygen -q -t ed25519 -N '' -C 'dev one' -f "$work/k1"
ssh-keygen -q -t rsa -b 2048 -N '' -C 'dev two' -f "$work/k2"
ssh-keygen -q -t ecdsa -b 256 -N '' -f "$work/k3"
key1=$(<"$work/k1.pub"); key2=$(<"$work/k2.pub"); key3=$(<"$work/k3.pub")

. scripts/lib/24.04/shared/common.sh
. scripts/lib/24.04/setup/tailnet.sh
assert_exit_code 0 validate_tailnet_pubkey "$key1"
assert_exit_code 0 validate_tailnet_pubkey "$key2"
assert_exit_code 0 validate_tailnet_pubkey "$key3"
# Negative cases: empty/garbage, a key missing its blob, options that would
# bypass the source restriction (command=, from=), a private key pasted by
# mistake, the obsolete DSA type, and multiple keys in one line.
assert_exit_code 1 validate_tailnet_pubkey ""
assert_exit_code 1 validate_tailnet_pubkey "not a key"
assert_exit_code 1 validate_tailnet_pubkey "ssh-ed25519 AAAAnotreallyakey"
assert_exit_code 1 validate_tailnet_pubkey "command=\"/bin/sh\" $key1"
assert_exit_code 1 validate_tailnet_pubkey "from=\"1.2.3.4\" $key1"
assert_exit_code 1 validate_tailnet_pubkey "$(head -n 1 "$work/k1")"
assert_exit_code 1 validate_tailnet_pubkey "ssh-dss AAAAB3NzaC1kc3MAAACBAP"
assert_exit_code 1 validate_tailnet_pubkey "$key1"$'\n'"$key2"
assert_exit_code 0 validate_tailnet_username ops
assert_exit_code 1 validate_tailnet_username root
assert_exit_code 1 validate_tailnet_username www-data
assert_exit_code 1 validate_tailnet_username 'bad user'
assert_exit_code 0 validate_tailnet_login_server "https://headscale.example.com"
# Only HTTPS is accepted, and the value is validated, not interpolated into a
# command: a semicolon payload must be rejected.
assert_exit_code 1 validate_tailnet_login_server "http://headscale.example.com"
assert_exit_code 1 validate_tailnet_login_server 'https://x;rm -rf /'

AUTH_SECRET="tskey-auth-SECRETSECRET123456"
USER_PW="Sup3rSecretUserPw"
ROOT_PW="R00tConsolePw99"

# Stubs replace every privileged side effect and append to $CALLS so the tests
# can assert ordering (secrets set after sshd reload), absence (no www-data
# group) and exact arguments. The sandbox tree is the only writable target.
stubs() {
  CALLS="$work/calls.log"; : >"$CALLS"
  STDIN_LOG="$work/stdin.log"; : >"$STDIN_LOG"
  export CALLS STDIN_LOG
  rec() { printf '%s\n' "$*" >>"$CALLS"; }
  # The real script installs files as root:root; tests are unprivileged, so the
  # owner/group flags are dropped while all other arguments are preserved.
  install() { # drop owner/group: tests do not run as root
    local args=() skip=0 a
    for a in "$@"; do
      if [[ $skip -eq 1 ]]; then skip=0; continue; fi
      case "$a" in -o|-g) skip=1 ;; *) args+=("$a") ;; esac
    done
    command install "${args[@]}"
  }
  apt-get() { rec "apt-get $*"; }
  systemctl() { rec "systemctl $*"; [[ ${SYSTEMCTL_FAIL:-0} -eq 0 ]]; }
  sleep() { :; }
  download_verified() { rec "download_verified $1 $3"; printf 'fakekeyring' >"$2"; }
  useradd() { rec "useradd $*"; }
  usermod() { rec "usermod $*"; }
  gpasswd() { rec "gpasswd $*"; }
  # Real runuser takes "-u user --"; drop those three words and run as the
  # current user, since the test is unprivileged.
  runuser() { shift 3; "$@"; } # tests do not run as root: run the command as the current user
  # Let the script believe the files it creates are owned by the shared user.
  tailnet_path_owner() { printf '%s\n' "$TAILNET_USER"; }
  # chpasswd reads "user:password" on stdin; recording it here proves the
  # secret travelled over stdin rather than argv.
  chpasswd() { local line; IFS= read -r line; rec "chpasswd"; printf '%s\n' "$line" >>"$STDIN_LOG"; }
  chown() { rec "chown $*"; }
  # id -nG reports group membership; any other id call fails so the script takes
  # its "user does not exist yet" path.
  id() { if [[ ${1:-} == -nG ]]; then printf '%s\n' "${FAKE_GROUPS:-ops sudo}"; else return 1; fi; }
  # getent passwd: daemonuser models a system account that must not be reused;
  # the shared user exists only when FAKE_USER_EXISTS/FAKE_USER_CREATED says so.
  getent() {
    [[ $1 == passwd ]] || return 2
    case "$2" in
      daemonuser) printf 'daemonuser:x:500:500::/:/usr/sbin/nologin\n' ;;
      "${TAILNET_USER:-ops}") [[ ${FAKE_USER_EXISTS:-0} -eq 1 || -n ${FAKE_USER_CREATED:-} ]] || return 2
        printf '%s:x:1001:1001::%s:/bin/bash\n' "$2" "$work/home" ;;
      *) return 2 ;;
    esac
  }
  passwd() { rec "passwd $*"; if [[ $1 == -S ]]; then printf 'root %s 2026-01-01 0 99999 7 -1\n' "${ROOT_STATUS:-L}"; fi; }
  # tailscale up records the auth file mode/content at the moment the command
  # would have read it; the file must be 0600 and removed afterwards. "ip"
  # returns the tailnet address the firewall expects.
  tailscale() {
    rec "tailscale $*"
    case "$1" in
      up)
        local a keyfile=""
        for a in "$@"; do [[ $a == --auth-key=file:* ]] && keyfile=${a#--auth-key=file:}; done
        [[ -n "$keyfile" && -f "$keyfile" ]] || return 3
        printf '%s %s\n' "$(stat -c %a "$keyfile")" "$(<"$keyfile")" >"$work/authfile.seen"
        printf '%s\n' "$keyfile" >"$work/authfile.path"
        [[ ${TS_FAIL:-0} -eq 0 ]] || return 1 ;;
      ip) printf '192.0.2.10\n' ;;
    esac
  }
  # Models OpenSSH 9.6 sshd -T: first value wins per keyword, Match User blocks end with their file,
  # AllowUsers prints one pattern per line, and PermitRootLogin prohibit-password is reported as without-password.
  # The real script relies on those semantics to detect an override in an
  # earlier drop-in, so the emulation must reproduce them (a simpler grep-based
  # stub would let broken verification pass).
  sshd() {
    case "$1" in
      -t) rec "sshd -t"; [[ ${SSHD_T_FAIL:-0} -eq 0 ]] ;;
      -T) rec "sshd $*"
        local user=${3#user=}; user=${user%%,*}
        local f
        for f in "$TAILNET_SSHD_DIR"/*.conf; do cat "$f"; printf '\n@@FILE@@\n'; done | awk -v user="$user" -v style="${SSHD_ROOTLOGIN_STYLE:-without-password}" '
          BEGIN { active = 1 }
          $1 == "@@FILE@@" { active = 1; next }
          /^[[:space:]]*#/ || /^[[:space:]]*$/ { next }
          tolower($1) == "match" { active = (tolower($2) == "user" && $3 == user); next }
          active {
            kw = tolower($1); val = $0; sub(/^[[:space:]]*[^[:space:]]+[[:space:]]+/, "", val)
            if (kw == "allowusers") { n = split(val, w, " "); for (i = 1; i <= n; i++) print "allowusers " w[i]; next }
            if (!(kw in seen)) {
              seen[kw] = 1
              if (kw == "permitrootlogin" && val == "prohibit-password" && style == "without-password") val = "without-password"
              print kw " " val
            }
          }' ;;
    esac
  }
}

# sandbox resets all files the flow may touch: a fake home for authorized_keys,
# an sshd main config that includes the drop-in directory, and temp paths for
# the keyring, apt source, tailnet env file and log.
sandbox() {
  rm -rf "$work/home" "$work/ssh" "$work/etc"
  mkdir -p "$work/home" "$work/ssh/sshd_config.d"
  printf 'Include /etc/ssh/sshd_config.d/*.conf\nPort 22\n' >"$work/ssh/sshd_config"
  export TAILNET_SSHD_CONFIG="$work/ssh/sshd_config" TAILNET_SSHD_DIR="$work/ssh/sshd_config.d"
  export TAILNET_KEYRING="$work/etc/keyring.gpg" TAILNET_APT_LIST="$work/etc/tailscale.list"
  export TAILNET_ENV_FILE="$work/etc/lyquix/tailnet.env"
  export LOG_FILE="$work/tailnet.log"; : >"$LOG_FILE"
}

# Whole flow with prompts fed on stdin. A subshell keeps stub definitions and
# exported variables from leaking between flows; the ERR trap turns any
# unexpected nonzero command into a flow failure, matching set -e semantics.
run_flow() { # run_flow STDIN_FILE -> output in $work/flow.out, rc in $flow_rc
  flow_rc=0
  (
    stubs; sandbox
    host=web01
    FAKE_USER_CREATED=
    useradd() { rec "useradd $*"; FAKE_USER_CREATED=1; mkdir -p "$work/home"; }
    export FAKE_USER_CREATED
    set -E; trap 'exit 1' ERR
    TAILNET_SSH_EXTRA_USERS="" tailnet_setup <"$1"
  ) >"$work/flow.out" 2>&1 || flow_rc=$?
}

# Input order mirrors the prompts: login server (required), hostname (default),
# pre-auth key, CIDRs (required), user (required), user password twice, then keys
# until a blank line (including one invalid entry), then root password twice.
{
  printf '%s\n' "https://headscale.example.com" # login server
  printf '\n'                                     # hostname default (web01)
  printf '%s\n' "$AUTH_SECRET"                    # pre-auth key
  printf '%s\n%s\n' "192.0.2.0/24" "2001:db8::/48" # CIDRs
  printf '%s\n' ops                               # shared user
  printf '%s\n%s\n' "$USER_PW" "$USER_PW"
  printf '%s\n' "$key1" "$key2" "not a key" ""
  printf '%s\n%s\n' "$ROOT_PW" "$ROOT_PW"
} >"$work/input1"
# "Not a key" is rejected non-interactively, so the first run must fail without
# touching the system further. In particular tailscale up must not run, and no
# secret may have been echoed while reading the rejected input.
FAKE_GROUPS="ops sudo" run_flow "$work/input1"
[[ $flow_rc -ne 0 ]] || fail "invalid pasted key must abort a non-interactive run"
assert_not_contains "$(<"$work/flow.out")" "$AUTH_SECRET"
assert_not_contains "$(<"$work/flow.out")" "$USER_PW"
if grep -q 'tailscale up' "$work/calls.log"; then fail "tailscale up ran before all prompts were validated"; fi

{
  printf '%s\n' "https://headscale.example.com"
  printf '\n'
  printf '%s\n' "$AUTH_SECRET"
  printf '%s\n%s\n' "192.0.2.0/24" "2001:db8::/48"
  printf '%s\n' ops
  printf '%s\n%s\n' "$USER_PW" "$USER_PW"
  printf '%s\n' "$key1" "$key2" ""
  printf '%s\n%s\n' "$ROOT_PW" "$ROOT_PW"
} >"$work/input2"
ROOT_STATUS=L FAKE_GROUPS="ops sudo" run_flow "$work/input2"
[[ $flow_rc -eq 0 ]] || fail "flow failed: $(<"$work/flow.out")"
calls=$(<"$work/calls.log")
flow_all="$(<"$work/flow.out")$(<"$work/tailnet.log")"

# Secrets never reach output, log or argv. stdin IS the intended channel, so
# the recorded chpasswd lines are allowed to contain them; everything a user or
# ps could observe must not.
for secret in "$AUTH_SECRET" "$USER_PW" "$ROOT_PW"; do
  assert_not_contains "$flow_all" "$secret"
done
assert_not_contains "$calls" "$AUTH_SECRET"
assert_not_contains "$calls" "$USER_PW"
assert_not_contains "$calls" "$ROOT_PW"
assert_contains "$(<"$work/stdin.log")" "ops:$USER_PW"
assert_contains "$(<"$work/stdin.log")" "root:$ROOT_PW"

# Signed repo, then join with a 0600 file that is removed. The checksum is
# pinned in the call assertion, so a changed or unverified keyring URL fails.
assert_contains "$calls" "download_verified https://pkgs.tailscale.com/stable/ubuntu/noble.noarmor.gpg 3e03dacf222698c60b8e2f990b809ca1b3e104de127767864284e6c228f1fb39"
assert_eq "deb [signed-by=$work/etc/keyring.gpg] https://pkgs.tailscale.com/stable/ubuntu noble main" "$(<"$work/etc/tailscale.list")" "apt source line"
assert_contains "$calls" "apt-get -y -q --no-install-recommends install tailscale"
assert_contains "$calls" "tailscale up --login-server https://headscale.example.com --hostname web01 --accept-dns=false --ssh=false --netfilter-mode=off --auth-key=file:"
assert_eq "600 $AUTH_SECRET" "$(<"$work/authfile.seen")" "auth key file mode/content during tailscale up"
[[ ! -e "$(<"$work/authfile.path")" ]] || fail "auth key file not deleted"

# User: sudo only. The grant is added with usermod (not by creating the user in
# the group), and www-data must never appear in any command.
assert_contains "$calls" "useradd -m -s /bin/bash -c Lyquix devs (tailnet only) ops"
assert_contains "$calls" "usermod -aG sudo ops"
assert_not_contains "$calls" "www-data"

# authorized_keys: source restriction is a from= list of both CIDRs, and the
# key options disable every forwarding path. ssh-keygen -l parses the result to
# prove the file is valid, not just textually similar.
ak="$work/home/.ssh/authorized_keys"
assert_file_mode "$ak" 600
assert_file_mode "$work/home/.ssh" 700
restr='no-agent-forwarding,no-port-forwarding,no-X11-forwarding,no-user-rc,from="192.0.2.0/24,2001:db8::/48"'
assert_eq 2 "$(grep -c -- "^$restr ssh-" "$ak")" "restricted key lines"
assert_contains "$(<"$ak")" "$restr $key1"
assert_contains "$(<"$ak")" "$restr $key2"
ssh-keygen -l -f "$ak" >/dev/null || fail "authorized_keys not parseable"

# Root password prompted only when root has none; never locked. passwd -S is
# read-only; password changes happen via chpasswd later in the flow.
assert_contains "$calls" "passwd -S root"
assert_not_contains "$calls" "passwd -l"
assert_not_contains "$calls" "usermod -L"

# sshd drop-ins: 01- restricts root and global auth and must sort before
# cloud-init's 50-; 60- scopes the shared user to public keys only. The -T
# checks below cover the effective result, including from non-tailnet addresses.
d1="$work/ssh/sshd_config.d/01-lyquix-root.conf"
d2="$work/ssh/sshd_config.d/60-lyquix.conf"
assert_contains "$(<"$d1")" "PermitRootLogin prohibit-password"
assert_contains "$(<"$d1")" "PasswordAuthentication no"
assert_contains "$(<"$d1")" "KbdInteractiveAuthentication no"
assert_contains "$(<"$d1")" "MaxAuthTries 3"
assert_contains "$(<"$d1")" "LoginGraceTime 30"
assert_contains "$(<"$d1")" "ClientAliveInterval"
assert_contains "$(<"$d1")" "AllowUsers root ops"
assert_not_contains "$(<"$d1")" "www-data"
assert_contains "$(<"$d2")" "Match User ops"
assert_contains "$(<"$d2")" "AuthenticationMethods publickey"
assert_contains "$calls" "sshd -t"
assert_contains "$calls" "sshd -T"
assert_contains "$calls" "systemctl reload ssh"
assert_contains "$calls" "sshd -T -C user=root,host=localhost,addr=203.0.113.9"
assert_contains "$calls" "sshd -T -C user=ops,host=localhost,addr=192.0.2.1"
assert_contains "$calls" "sshd -T -C user=ops,host=localhost,addr=203.0.113.9"

# Passwords are changed only after key-only sshd is verified and reloaded:
# locking in new credentials before proving SSH still works could strand the
# operator. The call log order is compared by line number.
reload_line=$(grep -n '^systemctl reload ssh' "$work/calls.log" | head -n 1 | cut -d: -f1)
first_pw_line=$(grep -n '^chpasswd$' "$work/calls.log" | head -n 1 | cut -d: -f1)
[[ -n "$reload_line" && -n "$first_pw_line" && "$reload_line" -lt "$first_pw_line" ]] \
  || fail "passwords must be set after the sshd reload (reload=$reload_line, chpasswd=$first_pw_line)"
assert_eq 2 "$(grep -c '^chpasswd$' "$work/calls.log")" "user and root password set once each"

# Failed hardening changes no password and leaves no drop-ins. Both sshd -t
# failure and reload failure must roll back before chpasswd runs; otherwise a
# half-hardened server could lock out the login path while changing secrets.
SSHD_T_FAIL=1 ROOT_STATUS=L run_flow "$work/input2"
[[ $flow_rc -ne 0 ]] || fail "sshd failure must abort the flow"
[[ ! -s "$work/stdin.log" ]] || fail "a password was set although sshd hardening failed"
if grep -q '^chpasswd$' "$work/calls.log"; then fail "chpasswd ran after failed hardening"; fi
[[ ! -e "$work/ssh/sshd_config.d/01-lyquix-root.conf" ]] || fail "drop-in left after failed hardening"
SYSTEMCTL_FAIL=1 ROOT_STATUS=L run_flow "$work/input2"
[[ $flow_rc -ne 0 ]] || fail "reload failure must abort the flow"
[[ ! -s "$work/stdin.log" ]] || fail "a password was set although sshd reload failed"

# OpenSSH that reports prohibit-password directly is accepted as well. Some
# builds print "without-password" (the legacy alias), newer ones print
# "prohibit-password", and the checker must accept both spellings.
SSHD_ROOTLOGIN_STYLE=prohibit-password ROOT_STATUS=L run_flow "$work/input2"
[[ $flow_rc -eq 0 ]] || fail "flow with prohibit-password style output failed: $(<"$work/flow.out")"

# Root already has a password (ROOT_STATUS=P): the prompt sequence omits the
# root password, and nothing may be written for root.
{
  printf '%s\n' "https://headscale.example.com"
  printf '\n'
  printf '%s\n' "$AUTH_SECRET"
  printf '%s\n%s\n' "192.0.2.0/24" "2001:db8::/48"
  printf '%s\n' ops
  printf '%s\n%s\n' "$USER_PW" "$USER_PW"
  printf '%s\n\n' "$key3"
} >"$work/input3"
ROOT_STATUS=P run_flow "$work/input3"
[[ $flow_rc -eq 0 ]] || fail "flow with root password failed: $(<"$work/flow.out")"
assert_not_contains "$(<"$work/stdin.log")" "root:"

# Unexpected group membership is removed: the shared user must not silently keep
# www-data or any other group the operator did not intend.
FAKE_GROUPS="ops sudo www-data" ROOT_STATUS=P run_flow "$work/input3"
assert_contains "$(<"$work/calls.log")" "gpasswd -d ops www-data"

# A system account cannot be taken over as the shared user: getent resolves
# daemonuser, and the UID range check must reject it before any password or key
# is assigned.
(
  stubs; sandbox
  TAILNET_USER=daemonuser TAILNET_USER_PASSWORD=x
  die() { echo "$*" >"$work/die.msg"; exit 1; }
  tailnet_create_user
) >/dev/null 2>&1 && fail "system account accepted" || true
assert_contains "$(<"$work/die.msg")" "system account"

# tailscale up failure aborts and still deletes the key file: the auth key must
# not be left behind on disk after a failed join.
rc=0
(
  stubs; sandbox
  TAILNET_LOGIN_SERVER=https://h.example TAILNET_HOSTNAME=web01 TAILNET_AUTH_KEY=$AUTH_SECRET
  die() { echo "$*" >"$work/die.msg"; exit 1; }
  TS_FAIL=1 tailnet_up
) >/dev/null 2>&1 || rc=$?
[[ $rc -ne 0 ]] || fail "tailscale failure must abort"
[[ ! -e "$(<"$work/authfile.path")" ]] || fail "auth key file left behind after failure"
assert_contains "$(<"$work/die.msg")" "tailscale up failed"

# authorized_keys: a symlinked home or .ssh is refused, and an existing file/symlink is replaced, not followed.
# The victim file proves replacement did not write through the symlink; the
# no-temp-file check proves the atomic write cleaned up. An existing
# unrestricted authorized_keys is never retained: either it is replaced with
# restricted keys, or the run fails when no keys were supplied.
ak_case() { # ak_case SETUP_COMMAND -> rc in $rc
  rc=0
  (
    stubs; sandbox
    FAKE_USER_EXISTS=1
    TAILNET_USER=ops TAILNET_CIDR4=192.0.2.0/24 TAILNET_CIDR6=2001:db8::/48 TAILNET_KEYS=("$key1")
    eval "$1"
    die() { echo "$*" >"$work/die.msg"; exit 1; }
    tailnet_write_authorized_keys
  ) >"$work/ak.out" 2>&1 || rc=$?
}
ak_case 'mkdir "$work/elsewhere"; ln -s "$work/elsewhere" "$work/home/.ssh"'
[[ $rc -ne 0 ]] || fail "symlinked .ssh must be refused"
assert_contains "$(<"$work/die.msg")" "symlink"
[[ -z "$(ls -A "$work/elsewhere")" ]] || fail "keys written through a symlinked .ssh"
ak_case 'mv "$work/home" "$work/realhome"; ln -s "$work/realhome" "$work/home"; trap "rm -rf $work/realhome; rm -f $work/home" EXIT'
[[ $rc -ne 0 ]] || fail "symlinked home must be refused"
assert_contains "$(<"$work/die.msg")" "symlink"
rm -rf "$work/realhome"
ak_case 'mkdir -m 755 "$work/home/.ssh"; echo precious >"$work/victim"; ln -s "$work/victim" "$work/home/.ssh/authorized_keys"'
[[ $rc -eq 0 ]] || fail "replacing a symlinked authorized_keys: $(<"$work/ak.out")$(<"$work/die.msg")"
assert_eq "precious" "$(<"$work/victim")" "symlink target must not be written"
[[ ! -L "$work/home/.ssh/authorized_keys" ]] || fail "authorized_keys symlink survived"
assert_file_mode "$work/home/.ssh/authorized_keys" 600
assert_file_mode "$work/home/.ssh" 700
assert_eq 1 "$(grep -c '^no-agent-forwarding' "$work/home/.ssh/authorized_keys")" "key line count"
[[ -z "$(find "$work/home/.ssh" -name '.authorized_keys.*')" ]] || fail "temp file left behind"
ak_case 'mkdir -m 700 "$work/home/.ssh"; printf "%s\n" "$key2" "$key3" >"$work/home/.ssh/authorized_keys"'
assert_eq 0 "$rc" "replacing an existing key list"
assert_not_contains "$(<"$work/home/.ssh/authorized_keys")" "$key2"
assert_not_contains "$(<"$work/home/.ssh/authorized_keys")" "$key3"
# no keys: refuse (an existing unrestricted file is never retained)
rc=0
(
  stubs; sandbox
  FAKE_USER_EXISTS=1
  TAILNET_USER=ops TAILNET_KEYS=()
  mkdir -m 700 "$work/home/.ssh"; echo "$key1" >"$work/home/.ssh/authorized_keys"
  die() { echo "$*" >"$work/die.msg"; exit 1; }
  tailnet_write_authorized_keys
) >/dev/null 2>&1 || rc=$?
[[ $rc -ne 0 ]] || fail "empty key list must abort"
assert_contains "$(<"$work/die.msg")" "no public SSH keys"
# the key prompt itself requires at least one key even when an authorized_keys file exists
rc=0
(
  stubs; sandbox
  TAILNET_USER=ops
  mkdir -m 700 "$work/home/.ssh"; echo "$key1" >"$work/home/.ssh/authorized_keys"
  die() { echo "$*" >"$work/die.msg"; exit 1; }
  printf '\n' | tailnet_read_keys
) >/dev/null 2>&1 || rc=$?
[[ $rc -ne 0 ]] || fail "blank key prompt must not retain an existing authorized_keys"

# sshd: a cloud-init drop-in with PasswordAuthentication yes must not win.
# Because sshd uses first-obtained value, the 01- file must be ordered before
# 50-cloud-init; the -T queries below verify the effective config per user and
# source address, not merely the drop-in text.
sshd_case() { # sshd_case NAME -> rc in $rc
  rc=0
  (
    stubs; sandbox
    printf 'PasswordAuthentication yes\nPermitRootLogin yes\n' >"$work/ssh/sshd_config.d/50-cloud-init.conf"
    [[ -z ${PRE_FILE:-} ]] || printf '%s\n' "$PRE_FILE" >"$work/ssh/sshd_config.d/00-pre.conf"
    [[ -z ${OLD_01:-} ]] || printf '%s\n' "$OLD_01" >"$work/ssh/sshd_config.d/01-lyquix-root.conf"
    [[ -z ${NO_INCLUDE:-} ]] || printf 'Port 22\n' >"$work/ssh/sshd_config"
    die() { echo "$*" >"$work/die.msg"; exit 1; }
    TAILNET_USER=ops TAILNET_SSH_EXTRA_USERS="ubuntu" TAILNET_CIDR4=192.0.2.0/24
    tailnet_sshd
  ) >/dev/null 2>&1 || rc=$?
}
sshd_case ok
assert_eq 0 "$rc" "sshd with cloud-init drop-in"
assert_contains "$(<"$work/ssh/sshd_config.d/01-lyquix-root.conf")" "AllowUsers root ops ubuntu"
assert_contains "$(<"$work/calls.log")" "systemctl reload ssh"
[[ -z "$(ls "$work"/lyquix.* 2>/dev/null)" ]] || fail "sshd backup left behind after success"

# Include line is added when missing, ahead of the rest of the file. Without the
# Include, drop-in-only hardening would silently not apply.
NO_INCLUDE=1 sshd_case include
assert_eq 0 "$rc" "sshd with missing Include"
assert_eq "Include /etc/ssh/sshd_config.d/*.conf" "$(head -n 1 "$work/ssh/sshd_config")" "Include added"
assert_contains "$(<"$work/ssh/sshd_config")" "Port 22"

# Overrides that win over the drop-ins are detected (per user and address) and everything is rolled back.
# Each PRE_FILE would take precedence over the new drop-in; the check must catch
# it from sshd -T and restore the old 00/01 files and the main config without
# ever reloading. The final "no lyquix.*" check proves the backup dir was
# cleaned after a successful restore.
override_case() { # override_case NAME PRE_FILE MESSAGE
  PRE_FILE=$2 OLD_01='# previous' NO_INCLUDE=1 sshd_case "$1"
  [[ $rc -ne 0 ]] || fail "$1: overridden sshd config must abort"
  assert_contains "$(<"$work/die.msg")" "effective sshd configuration"
  assert_eq "# previous" "$(<"$work/ssh/sshd_config.d/01-lyquix-root.conf")" "$1: previous 01 drop-in restored"
  assert_eq "Port 22" "$(<"$work/ssh/sshd_config")" "$1: main sshd_config restored (no Include left)"
  assert_contains "$(<"$work/ssh/sshd_config.d/50-cloud-init.conf")" "PasswordAuthentication yes"
  [[ ! -e "$work/ssh/sshd_config.d/60-lyquix.conf" ]] || fail "$1: new 60 drop-in left behind"
  [[ ! -e "$work/ssh/sshd_config.d/00-pre.conf" || "$(<"$work/ssh/sshd_config.d/00-pre.conf")" == "$2" ]] || fail "$1: 00 drop-in changed"
  if grep -q 'systemctl reload' "$work/calls.log"; then fail "$1: sshd reloaded despite failed verification"; fi
  [[ -z "$(ls "$work"/lyquix.* 2>/dev/null)" ]] || fail "$1: backup not cleaned after successful restore"
}
override_case password 'PasswordAuthentication yes'
override_case rootlogin 'PermitRootLogin yes'
override_case kbd 'KbdInteractiveAuthentication yes'
override_case methods $'Match User ops\nAuthenticationMethods any'
override_case pubkey 'PubkeyAuthentication no'

# sshd -t failure rolls back: a syntactically invalid config must never be
# reloaded, and the drop-in must not remain behind.
SSHD_T_FAIL=1 sshd_case tfail
[[ $rc -ne 0 ]] || fail "sshd -t failure must abort"
assert_contains "$(<"$work/die.msg")" "sshd -t"
[[ ! -e "$work/ssh/sshd_config.d/01-lyquix-root.conf" ]] || fail "drop-in left after sshd -t failure"
if grep -q 'systemctl reload' "$work/calls.log"; then fail "sshd reloaded despite failed sshd -t"; fi

# Reload failure rolls back (and tries to reload the restored configuration).
# Restoring the files is not enough: the running sshd still has the failed
# config, so the rollback path must reload again after putting the originals back.
SYSTEMCTL_FAIL=1 OLD_01='# previous' NO_INCLUDE=1 sshd_case reloadfail
[[ $rc -ne 0 ]] || fail "reload failure must abort"
assert_contains "$(<"$work/die.msg")" "cannot reload sshd"
assert_eq "# previous" "$(<"$work/ssh/sshd_config.d/01-lyquix-root.conf")" "01 restored after reload failure"
assert_eq "Port 22" "$(<"$work/ssh/sshd_config")" "main config restored after reload failure"
[[ ! -e "$work/ssh/sshd_config.d/60-lyquix.conf" ]] || fail "60 drop-in left after reload failure"

# A restore that fails keeps the backup and reports its path. Overriding find
# makes the cleanup/restore step fail after hardening failed, so the originals
# must remain recoverable under $work/lyquix.*.
rc=0
(
  stubs; sandbox
  TAILNET_USER=ops TAILNET_SSH_EXTRA_USERS="" TAILNET_CIDR4=192.0.2.0/24
  SSHD_T_FAIL=1
  find() { return 1; }
  tailnet_sshd
) >"$work/restorefail.out" 2>&1 || rc=$?
[[ $rc -ne 0 ]] || fail "restore failure must still abort"
assert_contains "$(<"$work/restorefail.out")" "originals are kept in"
kept=$(ls -d "$work"/lyquix.* 2>/dev/null | head -n 1)
[[ -n "$kept" && -f "$kept/sshd_config" ]] || fail "backup not retained after failed restore"

# Ubuntu 26.04's codename is resolute; the vendor key and its SHA-256 are identical to noble, only the apt suite
# changes. Run the same flow with the profile value the 26.04 installer sets.
TAILNET_UBUNTU_SUITE=resolute
ROOT_STATUS=L FAKE_GROUPS="ops sudo" run_flow "$work/input2"
[[ $flow_rc -eq 0 ]] || fail "resolute flow failed: $(<"$work/flow.out")"
calls=$(<"$work/calls.log")
assert_contains "$calls" "download_verified https://pkgs.tailscale.com/stable/ubuntu/resolute.noarmor.gpg 3e03dacf222698c60b8e2f990b809ca1b3e104de127767864284e6c228f1fb39"
assert_eq "deb [signed-by=$work/etc/keyring.gpg] https://pkgs.tailscale.com/stable/ubuntu resolute main" "$(<"$work/etc/tailscale.list")" "resolute apt source line"
TAILNET_UBUNTU_SUITE=noble

echo "tailnet tests passed"
