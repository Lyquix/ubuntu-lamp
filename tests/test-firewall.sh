#!/usr/bin/env bash
# Version: 6.0.0
# Firewall suite: proves firewall.sh renders complete IPv4/IPv6 rule sets
# (default DROP, SSH only from the tailnet on tailscale0, public 80/443,
# DHCPv6 reply allowed before the final DROP), rejects invalid CIDRs without
# writing a file, and applies rules transactionally: snapshot both families,
# test before applying, roll back both on any failure, and distinguish
# "failed with rules unchanged/restored" (1), "live but not saved" (2) and
# "rollback failed" (3).
#
# Real modules are sourced; iptables/ip6tables/apt-get/ip are stubbed via a
# single dispatcher so the tests run unprivileged and never touch live rules.
# STUB_FAIL is a comma list of command:regex pairs that makes one stub fail
# when its arguments match, which is how each rollback path is reached.
# External tools: bash, coreutils. If iptables-restore --test works (tool and
# privileges), the rendered files are also syntax-checked for real.

set -Eeuo pipefail
cd "$(dirname "$0")/.."
. tests/lib.sh

# Read the modules for static checks, then syntax-check them before sourcing.
module=$(<scripts/lib/24.04/setup/firewall.sh)
script=$(<scripts/lib/24.04/setup/main.sh)
security_sh=$(<scripts/lib/24.04/setup/security.sh)
assert_exit_code 0 bash -n scripts/lib/24.04/setup/firewall.sh

work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
export TMPDIR="$work"

# tailnet.sh is sourced only for its CIDR helpers; firewall_render_rules is the
# unit under test here.
. scripts/lib/24.04/shared/common.sh
. scripts/lib/24.04/setup/tailnet.sh
. scripts/lib/24.04/setup/firewall.sh

# Representative documentation ranges (IPv4 TEST-NET-1 and the IPv6
# documentation prefix). Any valid ranges would do; using both catches
# accidental family mixing.
C4=192.0.2.0/24
C6=2001:db8::/48

# Rendering: each family gets its own complete table, never the other family's
# CIDR, and the only UDP rule is the IPv6 DHCPv6 reply.
firewall_render_rules "$work/r4" 4 "$C4"
firewall_render_rules "$work/r6" 6 "$C6"
r4=$(<"$work/r4"); r6=$(<"$work/r6")
assert_file_mode "$work/r4" 600
for fam in 4 6; do
  if [[ $fam == 4 ]]; then rules=$r4 cidr=$C4; else rules=$r6 cidr=$C6; fi
  assert_contains "$rules" "-A INPUT -s $cidr -p tcp --dport 22"
  assert_contains "$rules" "-i tailscale0"
  assert_contains "$rules" "-A INPUT -p tcp --dport 80 -j ACCEPT"
  assert_contains "$rules" "-A INPUT -p tcp --dport 443 -j ACCEPT"
  assert_contains "$rules" "-A INPUT -j DROP"
  assert_contains "$rules" ":INPUT DROP"
  assert_contains "$rules" ":FORWARD DROP"
  assert_contains "$rules" "-A INPUT -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT"
  assert_contains "$rules" "COMMIT"
  # The only UDP rule by default is the IPv6 DHCPv6 reply rule; grep it out
  # before asserting so enabling Tailscale UDP (tested below) stays opt-in.
  assert_not_contains "$(grep -v -- '--sport 547 --dport 546' <<<"$rules")" "udp"
  # Every port-22 rule is restricted to the tailnet source and interface: a
  # regression that adds a public SSH accept fails here even if other rules pass.
  while IFS= read -r line; do
    [[ "$line" == *"--dport 22 "* ]] || continue
    [[ "$line" == *"-s $cidr "* && "$line" == *"-i tailscale0 "* ]] || fail "public port 22 rule: $line"
  done <<<"$rules"
done
assert_contains "$r6" "-p ipv6-icmp -j ACCEPT"
# DHCPv6 replies (server port 547 to client port 546) only from link-local addresses, IPv6 only.
# The rule must precede the final DROP or IPv6 address renewal would be
# blocked; the line-number comparison proves the order, not just presence.
assert_contains "$r6" "-A INPUT -s fe80::/10 -p udp --sport 547 --dport 546 -j ACCEPT"
assert_eq 1 "$(grep -c -- '--dport 546' <<<"$r6")" "one DHCPv6 rule"
assert_not_contains "$r4" "546"
dhcp_line=$(grep -n -- '--dport 546' <<<"$r6" | cut -d: -f1); drop_line=$(grep -n -- '^-A INPUT -j DROP$' <<<"$r6" | cut -d: -f1)
(( dhcp_line < drop_line )) || fail "DHCPv6 rule must come before the final DROP"
assert_not_contains "$r4" "ipv6-icmp"
assert_not_contains "$r4" "$C6"
assert_not_contains "$r6" "$C4"

# UDP 41641 is opened only on request (direct Tailscale connections instead of
# DERP relays); the default rules asserted above must not contain it.
FIREWALL_TAILSCALE_UDP=1 firewall_render_rules "$work/ru" 4 "$C4"
assert_contains "$(<"$work/ru")" "-A INPUT -p udp --dport 41641 -j ACCEPT"

# Invalid family/CIDR input is rejected before any file is created, including a
# CIDR carrying shell metacharacters: this is the command-injection guard.
assert_exit_code 1 firewall_render_rules "$work/bad" 4 "$C6"
assert_exit_code 1 firewall_render_rules "$work/bad" 6 "$C4"
assert_exit_code 1 firewall_render_rules "$work/bad" 4 "1.2.3.4; reboot"
assert_exit_code 1 firewall_render_rules "$work/bad" 5 "$C4"
[[ ! -e "$work/bad" ]] || fail "rules written for invalid input"

# Real syntax check. Availability is probed with a known-good control ruleset;
# once the tool works, a rejected ruleset is a failure (never a silent skip).
# Probing with a control avoids reporting a broken environment as a rules bug.
printf '*filter\n:INPUT ACCEPT [0:0]\nCOMMIT\n' >"$work/control.rules"
if command -v iptables-restore >/dev/null && command -v ip6tables-restore >/dev/null \
  && iptables-restore --test "$work/control.rules" >/dev/null 2>&1 && ip6tables-restore --test "$work/control.rules" >/dev/null 2>&1; then
  assert_exit_code 0 iptables-restore --test "$work/r4"
  assert_exit_code 0 ip6tables-restore --test "$work/r6"
else
  printf 'NOTE: iptables-restore --test unavailable here (missing tool or privileges); syntax check skipped\n'
fi

# SSH interface is fixed to tailscale0 whatever the environment says. The
# installer runs as root with a possibly polluted environment; letting an
# override rename the interface would silently move the SSH accept rule.
FIREWALL_TS_IFACE=eth0 bash -c 'LYQUIX_ENTRYPOINT=1; . scripts/lib/24.04/shared/common.sh; . scripts/lib/24.04/setup/firewall.sh; firewall_render_rules "$1" 4 192.0.2.0/24' _ "$work/riface"
assert_contains "$(<"$work/riface")" "-i tailscale0"
assert_not_contains "$(<"$work/riface")" "eth0"

# Public mode: SSH/22 is accepted from anywhere, no tailnet CIDR or interface appears, and the CIDR argument is
# not needed. The default (tailnet) mode keeps the restricted rule; unknown modes are rejected without a file.
for fam in 4 6; do
  FIREWALL_MODE=public FIREWALL_TAILSCALE_UDP=1 firewall_render_rules "$work/pub$fam" "$fam" ""
  pub=$(<"$work/pub$fam")
  assert_file_mode "$work/pub$fam" 600
  assert_contains "$pub" "-A INPUT -p tcp --dport 22 -j ACCEPT"
  assert_not_contains "$pub" "tailscale0"
  assert_not_contains "$pub" "41641"
  assert_not_contains "$pub" "-s $C4"
  assert_not_contains "$pub" "-s $C6"
  assert_contains "$pub" "-A INPUT -p tcp --dport 80 -j ACCEPT"
  assert_contains "$pub" ":INPUT DROP"
  assert_contains "$pub" "-A INPUT -j DROP"
done
FIREWALL_MODE=tailnet firewall_render_rules "$work/tn4" 4 "$C4"
assert_contains "$(<"$work/tn4")" "-s $C4 -p tcp --dport 22 -i tailscale0"
assert_not_contains "$(<"$work/tn4")" "-A INPUT -p tcp --dport 22 -j ACCEPT"
assert_exit_code 1 env FIREWALL_MODE=open bash -c 'LYQUIX_ENTRYPOINT=1; . scripts/lib/24.04/shared/common.sh; . scripts/lib/24.04/setup/firewall.sh; firewall_render_rules "$1" 4 ""' _ "$work/badmode"
[[ ! -e "$work/badmode" ]] || fail "unknown mode wrote a rules file"
assert_exit_code 1 env FIREWALL_MODE=tailnet bash -c 'LYQUIX_ENTRYPOINT=1; . scripts/lib/24.04/shared/common.sh; . scripts/lib/24.04/setup/firewall.sh; firewall_render_rules "$1" 4 ""' _ "$work/badmode"
assert_eq "ignoreip = 127.0.0.1/8 ::1" "$(FIREWALL_MODE=public TAILNET_CIDR4=$C4 TAILNET_CIDR6=$C6 firewall_fail2ban_ignoreip)" "public ignoreip"

# fail2ban ignoreip and env file. The env file is written then read back with
# the variables unset, proving the values come from the file rather than the
# current shell; a missing file must fail instead of leaving stale CIDRs.
TAILNET_CIDR4=$C4 TAILNET_CIDR6=$C6
assert_eq "ignoreip = 127.0.0.1/8 ::1 $C4 $C6" "$(firewall_fail2ban_ignoreip)" "ignoreip"
TAILNET_ENV_FILE="$work/etc/tailnet.env" TAILNET_USER=ops tailnet_write_env
unset TAILNET_CIDR4 TAILNET_CIDR6
TAILNET_ENV_FILE="$work/etc/tailnet.env" firewall_ensure_cidrs
assert_eq "$C4" "$TAILNET_CIDR4" "cidr4 from env"
assert_eq "$C6" "$TAILNET_CIDR6" "cidr6 from env"
unset TAILNET_CIDR4 TAILNET_CIDR6
assert_exit_code 1 env TAILNET_ENV_FILE="$work/missing.env" bash -c 'LYQUIX_ENTRYPOINT=1; . scripts/lib/24.04/shared/common.sh; . scripts/lib/24.04/setup/firewall.sh; firewall_ensure_cidrs'

# Static checks on the module and installer: the installer must install and
# call the module, must not keep a public SSH accept, and must not install
# iptables-persistent on its own (the module does that only after confirmation).
assert_contains "$module" 'iptables-restore --test'
assert_contains "$module" 'ip6tables-restore --test'
assert_contains "$module" 'DEBIAN_FRONTEND=noninteractive apt-get'
assets_sh=$(<scripts/lib/24.04/setup/assets.sh)
assert_contains "$assets_sh" 'resolved_assets "$LYQUIX_ASSET_ROOT" "$LYQUIX_UBUNTU_RELEASE"'
assert_contains "$assets_sh" 'install_asset "$src" "$dest" "$mode"'
assert_contains "$script" 'assets_apply'
# Standalone fallback remains the installed path; archive/update contexts resolve the validated archive copy.
assert_contains "$security_sh" 'SECURITY_FIREWALL_LIB:=/usr/local/lib/lyquix/setup/firewall.sh'
assert_contains "$security_sh" 'resolve_asset "$LYQUIX_ASSET_ROOT" scripts/lib setup/firewall.sh "$LYQUIX_UBUNTU_RELEASE"'
assert_contains "$security_sh" '. "$SECURITY_FIREWALL_LIB"'
assert_contains "$security_sh" 'firewall_setup'
assert_contains "$security_sh" 'firewall_fail2ban_ignoreip'
assert_not_contains "$script$security_sh" 'iptables -A INPUT -p tcp --dport 22 -j ACCEPT'
assert_not_contains "$script$security_sh" '"iptables-persistent"'

# Behaviour with stubbed system commands. STUB_FAIL is a comma list of command:regex;
# the stub fails when its arguments match. Every invocation is appended to
# "$work/calls", which lets the tests assert both what ran and what did not.
stubs="$work/bin"; mkdir -p "$stubs"
cat >"$stubs/stubbed" <<STUB
#!/usr/bin/env bash
name=\$(basename "\$0")
printf '%s %s\n' "\$name" "\$*" >>"$work/calls"
IFS=, read -ra items <<<"\${STUB_FAIL:-}"
for item in "\${items[@]}"; do
  [[ -n "\$item" && "\$name" == "\${item%%:*}" && "\$*" =~ \${item#*:} ]] && exit 1
done
case "\$name" in
  iptables-save|ip6tables-save) [[ -z "\${STUB_SAVE_EMPTY:-}" ]] || exit 0; printf '*filter\n:INPUT ACCEPT [0:0]\n-A INPUT -j ACCEPT\nCOMMIT\n' ;;
  apt-get) printf 'DEBIAN_FRONTEND=%s\n' "\${DEBIAN_FRONTEND:-}" >>"$work/calls" ;;
  debconf-set-selections) cat >/dev/null ;;
  ip) [[ "\${STUB_NO_IFACE:-}" == 1 ]] && exit 1 ;;
esac
exit 0
STUB
chmod +x "$stubs/stubbed"
for c in iptables-restore ip6tables-restore iptables-save ip6tables-save apt-get debconf-set-selections ip; do ln -sf stubbed "$stubs/$c"; done
export PATH="$stubs:$PATH"

# setup_rc runs firewall_setup in a subshell with all paths redirected, feeds
# stdin (prompts), and captures output for assertions. Each call starts with no
# persisted rules and no snapshots so "nothing was written" is meaningful.
setup_rc() { # setup_rc STDIN_FILE [ENV=VALUE...]
  local in=$1; shift
  : >"$work/calls"; rm -rf "$work/persist"; rm -f "$work"/rules.v?.snap.*
  local rc=0
  (
    export FIREWALL_RULES_DIR="$work/persist" FIREWALL_WORK_DIR="$work" TAILNET_CIDR4=$C4 TAILNET_CIDR6=$C6 FIREWALL_TAILSCALE_UDP=0 "$@"
    firewall_setup
  ) <"$in" >"$work/setup.out" 2>&1 || rc=$?
  return "$rc"
}
none=/dev/null
printf 'y\ny\n' >"$work/yes"; printf 'n\n' >"$work/no1"; printf 'y\nn\n' >"$work/no2"

# Success path: confirm, snapshot, install package, test, apply, persist.
# The expected package command includes --no-install-recommends and the
# noninteractive frontend; both the --test and the real restore invocations are
# asserted, and nothing may be left behind in the work or persist directories.
assert_exit_code 0 setup_rc "$work/yes"
calls=$(<"$work/calls")
assert_contains "$calls" "apt-get -y -q --no-install-recommends install iptables-persistent"
assert_contains "$calls" "DEBIAN_FRONTEND=noninteractive"
assert_contains "$calls" "iptables-restore --test $work/rules.v4"
assert_contains "$calls" "ip6tables-restore --test $work/rules.v6"
assert_contains "$calls" "iptables-restore $work/rules.v4"
assert_contains "$calls" "ip6tables-restore $work/rules.v6"
assert_file_mode "$work/persist/rules.v4" 600
assert_file_mode "$work/persist/rules.v6" 600
assert_contains "$(<"$work/persist/rules.v4")" "-A INPUT -j DROP"
assert_contains "$(<"$work/persist/rules.v6")" "-A INPUT -s $C6 -p tcp --dport 22"
[[ -z "$(ls "$work"/rules.v?.snap.* "$work"/persist/.rules.* 2>/dev/null)" ]] || fail "temporary snapshots/staged files left behind"
# Public mode: no CIDRs, no tailscale0 and no confirmation are needed, but the package install, snapshots, test,
# apply and persistence all still happen. The interface check would fail here (ip fails), proving it is skipped.
assert_exit_code 0 setup_rc "$none" FIREWALL_MODE=public TAILNET_CIDR4= TAILNET_CIDR6= STUB_NO_IFACE=1
calls=$(<"$work/calls")
assert_contains "$calls" "apt-get -y -q --no-install-recommends install iptables-persistent"
assert_contains "$calls" "iptables-save -t filter"
assert_contains "$calls" "iptables-restore --test $work/rules.v4"
assert_contains "$calls" "ip6tables-restore $work/rules.v6"
assert_not_contains "$calls" "ip link"
assert_file_mode "$work/persist/rules.v4" 600
assert_file_mode "$work/persist/rules.v6" 600
assert_contains "$(<"$work/persist/rules.v4")" "-A INPUT -p tcp --dport 22 -j ACCEPT"
assert_not_contains "$(<"$work/persist/rules.v6")" "tailscale0"
assert_contains "$(<"$work/setup.out")" "SSH (22), 80 and 443 public"
[[ -z "$(ls "$work"/rules.v?.snap.* "$work"/persist/.rules.* 2>/dev/null)" ]] || fail "temporary files left behind in public mode"
# A failed public apply still rolls both families back.
assert_exit_code 1 setup_rc "$none" FIREWALL_MODE=public TAILNET_CIDR4= TAILNET_CIDR6= 'STUB_FAIL=ip6tables-restore:^/.*/rules.v6$'
calls=$(<"$work/calls")
[[ "$(grep -c "^iptables-restore $work/rules.v4.snap" <<<"$calls")" == 1 ]] || fail "public IPv4 not rolled back: $calls"
[[ "$(grep -c "^ip6tables-restore $work/rules.v6.snap" <<<"$calls")" == 1 ]] || fail "public IPv6 not rolled back: $calls"
[[ ! -e "$work/persist/rules.v4" ]] || fail "public rules persisted after a failed apply"
# An invalid mode never touches packages or rules.
assert_exit_code 1 setup_rc "$none" FIREWALL_MODE=bogus
assert_not_contains "$(<"$work/calls")" "apt-get"
# Interactive confirmation (both y)
assert_exit_code 0 setup_rc "$work/yes"
assert_exit_code 0 setup_rc "$work/yes" FIREWALL_TAILSCALE_UDP=1

# Declined, or tailscale0 absent: no package install, no restore, no save,
# nothing persisted. This protects the operator from losing public SSH before
# tailnet access is proven.
assert_declined() { # assert_declined STDIN_FILE [ENV...]
  assert_exit_code 1 setup_rc "$@"
  calls=$(<"$work/calls")
  assert_not_contains "$calls" "apt-get"
  assert_not_contains "$calls" "debconf"
  assert_not_contains "$calls" "restore"
  assert_not_contains "$calls" "-save"
  [[ ! -e "$work/persist" ]] || fail "persist dir touched without confirmation"
}
assert_declined "$work/no1"
assert_declined "$work/no2"
assert_declined "$work/yes" STUB_NO_IFACE=1
assert_declined "$work/yes" STUB_NO_IFACE=1

# Unusable snapshot (either family): nothing changed, nothing installed. A
# snapshot that cannot be restored is useless for rollback, so the module must
# abort before installing the package or touching live rules.
for fam in iptables ip6tables; do
  assert_exit_code 1 setup_rc "$work/yes" "STUB_FAIL=$fam-save:."
  calls=$(<"$work/calls")
  assert_not_contains "$calls" "apt-get"
  assert_not_contains "$calls" "restore $work/rules.v"
  [[ ! -e "$work/persist/rules.v4" ]] || fail "persisted despite missing snapshot"
done
assert_exit_code 1 setup_rc "$work/yes" "STUB_FAIL=ip6tables-restore:snap.*--test|--test.*snap"
assert_not_contains "$(<"$work/calls")" "apt-get"

# An empty live table still gets a restorable baseline snapshot (rollback is
# not skipped): iptables-save on an empty table omits *filter, so the module
# writes an explicit ACCEPT baseline instead of restoring nothing.
STUB_SAVE_EMPTY=1 firewall_snapshot_one 4 "$work/emptysnap"
assert_contains "$(<"$work/emptysnap")" ":INPUT ACCEPT"

# A rejected test applies nothing: ip6tables-restore --test fails on the final
# v6 file, so IPv4 must not be applied and nothing may be persisted.
assert_exit_code 1 setup_rc "$work/yes" "STUB_FAIL=ip6tables-restore:--test .*/rules.v6$"
calls=$(<"$work/calls")
assert_not_contains "$calls" "iptables-restore $work/rules.v4"
[[ ! -e "$work/persist/rules.v4" ]] || fail "rules persisted after failed test"

# IPv6 apply failure: both families restored from snapshots, nothing persisted,
# clear message. The regex matches the apply (not --test/snapshot) invocation;
# asserting both snapshot restores proves the rollback is not family-local.
assert_exit_code 1 setup_rc "$work/yes" "STUB_FAIL=ip6tables-restore:^/.*/rules.v6$"
calls=$(<"$work/calls")
[[ "$(grep -c "^iptables-restore $work/rules.v4.snap" <<<"$calls")" == 1 ]] || fail "IPv4 not rolled back: $calls"
[[ "$(grep -c "^ip6tables-restore $work/rules.v6.snap" <<<"$calls")" == 1 ]] || fail "IPv6 not rolled back: $calls"
[[ ! -e "$work/persist/rules.v4" ]] || fail "rules persisted after failed apply"
assert_contains "$(<"$work/setup.out")" "previous live rules were restored"
# IPv4 apply failure also rolls back both
assert_exit_code 1 setup_rc "$work/yes" "STUB_FAIL=iptables-restore:^/.*/rules.v4$"
calls=$(<"$work/calls")
assert_contains "$calls" "ip6tables-restore $work/rules.v6.snap"
# Package install failure after the gate restores the snapshot
assert_exit_code 1 setup_rc "$work/yes" "STUB_FAIL=apt-get:."
calls=$(<"$work/calls")
assert_contains "$calls" "iptables-restore $work/rules.v4.snap"
assert_not_contains "$calls" "iptables-restore $work/rules.v4$"

# Rollback failure is surfaced explicitly (exit 3) and the snapshots are kept
# for manual recovery; exit 3 is distinct from a clean rollback (1) so
# automation can escalate. The failing regex also covers the snapshot restore,
# i.e. both the apply and the attempt to undo it fail.
assert_exit_code 3 setup_rc "$work/yes" "STUB_FAIL=ip6tables-restore:^/.*(rules.v6$|snap)"
assert_contains "$(<"$work/setup.out")" "ROLLBACK FAILED"
assert_contains "$(<"$work/setup.out")" "rollback failed"
[[ -n "$(ls "$work"/rules.v4.snap.* 2>/dev/null)" ]] || fail "snapshots not kept after failed rollback"
rm -f "$work"/rules.v?.snap.*

# Persistence failure after a successful live apply is reported distinctly
# (exit 2), old saved pair intact. A directory at rules.v6 makes the commit
# fail after IPv4 was already committed; the old IPv4 file must be preserved.
persist_fail() {
  : >"$work/calls"
  rm -rf "$work/persist"; mkdir -p "$work/persist"
  printf 'old4\n' >"$work/persist/rules.v4"; mkdir "$work/persist/rules.v6"
  local rc=0
  (
    export FIREWALL_RULES_DIR="$work/persist" FIREWALL_WORK_DIR="$work" TAILNET_CIDR4=$C4 TAILNET_CIDR6=$C6 FIREWALL_TAILSCALE_UDP=0
    firewall_setup
  ) <"$work/yes" >"$work/setup.out" 2>&1 || rc=$?
  return "$rc"
}
assert_exit_code 2 persist_fail
assert_contains "$(<"$work/setup.out")" "LIVE but could NOT be saved"
assert_eq "old4" "$(<"$work/persist/rules.v4")" "previous rules.v4 preserved"
assert_contains "$(<"$work/calls")" "ip6tables-restore $work/rules.v6"
[[ -z "$(ls -A "$work"/persist/.rules.* 2>/dev/null)" ]] || fail "staged files left behind"
