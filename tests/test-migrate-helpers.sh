#!/usr/bin/env bash
# Version: 6.0.0
set -Eeuo pipefail
cd "$(dirname "$0")/.."
. tests/lib.sh
. scripts/lib/24.04/shared/common.sh
. scripts/lib/24.04/setup/mysql.sh

work=$(mktemp -d); trap 'rm -rf "$work"' EXIT
mkdir -p "$work/bin"
cat >"$work/bin/mysql" <<'SH'
#!/usr/bin/env bash
cat >/dev/null
exit 0
SH
chmod +x "$work/bin/mysql"
# Noninteractive root init writes the cnf with the given password; no prompt reads stdin.
PATH="$work/bin:$PATH" MYSQL_CNF="$work/my.cnf" LYQUIX_ENTRYPOINT=1 \
  bash -c '. scripts/lib/24.04/shared/common.sh; MYSQL_CNF_OWNER="$(id -un):$(id -gn)"; . scripts/lib/24.04/setup/mysql.sh; mysql_initialize_root_credentials_value "R00t pass"' </dev/null
grep -q 'password="R00t pass"' "$work/my.cnf" || fail "root password not written"
assert_file_mode "$work/my.cnf" 600
assert_eq "$(id -un):$(id -gn)" "$(stat -c '%U:%G' "$work/my.cnf")" "root cnf owner"

# Noninteractive external configuration validates, writes the cnf and calls mysql_apply_fresh.
MYSQL_CNF="$work/external.cnf"
MYSQL_CNF_OWNER="$(id -un):$(id -gn)"
mysql_apply_fresh() { :; }
mysql_configure_external_connection_values db.example.com 3307 admin 'Adm1n pass' || fail "external configuration helper failed"
grep -q '^host=db\.example\.com$' "$work/external.cnf" || fail "external host not written"
grep -q '^port=3307$' "$work/external.cnf" || fail "external port not written"
grep -q '^user=admin$' "$work/external.cnf" || fail "external user not written"
grep -q 'password="Adm1n pass"' "$work/external.cnf" || fail "external password not written"
assert_file_mode "$work/external.cnf" 600
assert_eq '%' "$MYSQL_ACCOUNT_HOST" "external account host"
assert_exit_code 1 mysql_configure_external_connection_values db.example.com 70000 admin secret

# The connection is verified unless the caller opts out; the configuration is written either way.
mysql_apply_fresh() { return 1; }
assert_exit_code 1 mysql_configure_external_connection_values db.example.com 3307 admin secret 2>/dev/null
rm "$work/external.cnf"
mysql_configure_external_connection_values db2.example.com 3307 admin secret --no-verify >/dev/null
grep -q '^host=db2\.example\.com$' "$work/external.cnf" || fail "unverified external host not written"
assert_eq "db2.example.com 3307 admin" "$MYSQL_HOST $MYSQL_PORT $MYSQL_ADMIN_USER"
assert_exit_code 1 mysql_configure_external_connection_values db.example.com 3307 admin secret --bogus 2>/dev/null

# Noninteractive tailnet setup skips the prompt and applies hashes with chpasswd -e.
ssh-keygen -q -t ed25519 -N '' -C 'migrate helper test' -f "$work/tailnet_key"
tailnet_key=$(<"$work/tailnet_key.pub")
cat >"$work/bin/chpasswd" <<'SH'
#!/usr/bin/env bash
cat >>"$CHPASSWD_LOG"
SH
chmod +x "$work/bin/chpasswd"
cat >"$work/tailnet-setup.sh" <<'SH'
#!/usr/bin/env bash
set -Eeuo pipefail
. scripts/lib/24.04/shared/common.sh
. scripts/lib/24.04/setup/tailnet.sh
TAILNET_KEYS=("${TEST_TAILNET_KEY:-}")
tailnet_install_package() { printf 'install\n' >>"$TAILNET_CALLS"; }
tailnet_up() { printf 'up\n' >>"$TAILNET_CALLS"; TAILNET_IP4=100.64.0.1; }
tailnet_create_user() { printf 'create_user\n' >>"$TAILNET_CALLS"; }
tailnet_write_authorized_keys() { printf 'keys\n' >>"$TAILNET_CALLS"; }
tailnet_sshd() { printf 'sshd\n' >>"$TAILNET_CALLS"; }
tailnet_write_env() { printf 'env\n' >>"$TAILNET_CALLS"; }
tailnet_setup
SH
chmod +x "$work/tailnet-setup.sh"
. scripts/lib/24.04/setup/tailnet.sh

run_tailnet_failing() {
  local -a omit=() env_args=() filtered=()
  local name expected rc=0 entry skip
  while [[ ${1:-} == --unset=* ]]; do omit+=("${1#--unset=}"); shift; done
  name=$1 expected=$2; shift 2
  env_args=(
    TAILNET_NONINTERACTIVE=1
    TAILNET_LOGIN_SERVER=https://hs.example
    TAILNET_AUTH_KEY=abcdefgh
    TAILNET_HOSTNAME=web01
    TAILNET_CIDR4=100.64.0.0/10
    TAILNET_CIDR6=fd7a::/48
    TAILNET_USER=ops
    TAILNET_USER_PASSWORD_HASH='$6$userhash'
    TAILNET_ROOT_PASSWORD_HASH='$6$roothash'
    PATH="$work/bin:$PATH"
    CHPASSWD_LOG="$work/chp"
    TAILNET_CALLS="$work/calls"
    TEST_TAILNET_KEY="$tailnet_key"
    LYQUIX_ENTRYPOINT=1
  )
  for entry in "${env_args[@]}"; do
    for skip in "${omit[@]}"; do
      [[ -z "$skip" || "$entry" != "$skip="* ]] || continue 2
    done
    filtered+=("$entry")
  done
  : >"$work/calls"; : >"$work/chp"
  if env "${filtered[@]}" "$@" bash "$work/tailnet-setup.sh" >"$work/tailnet.out" 2>&1 </dev/null; then
    fail "$name: expected failure"
  fi
  grep -qF "$expected" "$work/tailnet.out" || fail "$name: missing error [$expected]: $(<"$work/tailnet.out")"
  [[ ! -s "$work/calls" ]] || fail "$name: system-changing function ran before validation: $(<"$work/calls")"
  [[ ! -s "$work/chp" ]] || fail "$name: chpasswd ran before validation"
  echo "ok: $name"
}

: >"$work/chp"; : >"$work/calls"
if ! env TAILNET_NONINTERACTIVE=1 TAILNET_LOGIN_SERVER=https://hs.example TAILNET_AUTH_KEY=abcdefgh \
  TAILNET_HOSTNAME=web01 TAILNET_CIDR4=100.64.0.0/10 TAILNET_CIDR6=fd7a::/48 TAILNET_USER=ops \
  TAILNET_USER_PASSWORD_HASH='$6$userhash' TAILNET_ROOT_PASSWORD_HASH='$6$roothash' \
  PATH="$work/bin:$PATH" CHPASSWD_LOG="$work/chp" TAILNET_CALLS="$work/calls" \
  TEST_TAILNET_KEY="$tailnet_key" LYQUIX_ENTRYPOINT=1 \
  bash "$work/tailnet-setup.sh" >"$work/tailnet.out" 2>&1 </dev/null; then
  fail "tailnet setup failed: $(<"$work/tailnet.out")"
fi
grep -q '^ops:\$6\$userhash$' "$work/chp" || fail "shared user hash not applied"
grep -q '^root:\$6\$roothash$' "$work/chp" || fail "root hash not applied"
[[ -s "$work/calls" ]] || fail "tailnet flow did not run its steps"

run_tailnet_failing "invalid public key" "invalid tailnet public key" \
  TEST_TAILNET_KEY='ssh-ed25519 AAAA test'
run_tailnet_failing "newline in public key" "invalid tailnet public key" \
  TEST_TAILNET_KEY=$'ssh-ed25519 AAAA test\ncommand="/bin/sh"'
run_tailnet_failing "invalid extra SSH user" "invalid extra SSH user" \
  TAILNET_SSH_EXTRA_USERS='BadUser'
run_tailnet_failing "newline extra SSH user" "invalid extra SSH user" \
  TAILNET_SSH_EXTRA_USERS=$'ubuntu\nallowusers evil'
run_tailnet_failing --unset=TAILNET_USER_PASSWORD_HASH "missing user password hash" \
  "missing tailnet shared user password hash"
run_tailnet_failing "malformed user password hash" "invalid tailnet shared user password hash" \
  TAILNET_USER_PASSWORD_HASH='$6$user:hash'
run_tailnet_failing "newline user password hash" "invalid tailnet shared user password hash" \
  TAILNET_USER_PASSWORD_HASH=$'$6$userhash\nroot:$6$evil'
run_tailnet_failing "non-crypt user password hash" "invalid tailnet shared user password hash" \
  TAILNET_USER_PASSWORD_HASH='plaintext'
run_tailnet_failing "malformed root password hash" "invalid tailnet root password hash" \
  TAILNET_ROOT_PASSWORD_HASH='$6$root:hash'
echo "PASS: migration provisioning helpers"
