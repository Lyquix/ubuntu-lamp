#!/usr/bin/env bash
# Version: 6.0.0
set -Eeuo pipefail
cd "$(dirname "$0")/.."
. tests/lib.sh
. scripts/lib/24.04/shared/common.sh
. scripts/lib/24.04/setup/migrate-gateway.sh

work=$(mktemp -d); trap 'rm -rf "$work"' EXIT
s="$work/session"
mkdir -p "$s/control/source" "$s/control/target"
chmod 700 "$s" "$s/control" "$s/control/source" "$s/control/target"
printf 'tok-123\n' >"$s/token"; chmod 600 "$s/token"
printf 'connected\n' >"$s/control/target/connected"
printf 'final-sync-ready\n' >"$s/control/source/final-sync-ready"
printf 'secret payload\n' >"$s/config.payload"; chmod 600 "$s/config.payload"
printf '/srv/www\n/etc/letsencrypt\n' >"$s/allow"
conn='198.51.100.7 22 203.0.113.9 41022'
export MIGRATE_GATEWAY_TOKEN=tok-123

# A valid token is not enough until the target has said hello.
assert_exit_code 1 migrate_gateway_main "$s" "$conn" 'site-migrate-gateway payload-get config.payload'

assert_eq "tok-123" "$(migrate_gateway_main "$s" "$conn" 'site-migrate-gateway hello')"
assert_eq "198.51.100.7" "$(<"$s/observed_ip")"
MIGRATE_GATEWAY_TOKEN=bad assert_exit_code 1 migrate_gateway_main "$s" "$conn" 'site-migrate-gateway state-get final-sync-ready'
assert_exit_code 1 migrate_gateway_main "$s" "$conn" 'site-migrate-gateway state-set connected x;rm'
assert_exit_code 0 migrate_gateway_main "$s" "$conn" 'site-migrate-gateway state-set ready-for-cutover yes'
assert_eq "yes" "$(<"$s/control/target/ready-for-cutover")"
assert_eq "final-sync-ready" "$(migrate_gateway_main "$s" "$conn" 'site-migrate-gateway state-get final-sync-ready')"
assert_eq "secret payload" "$(migrate_gateway_main "$s" "$conn" 'site-migrate-gateway payload-get config.payload')"
assert_exit_code 1 migrate_gateway_main "$s" "$conn" 'site-migrate-gateway payload-get token'

mkdir -p "$work/bin"
cat >"$work/bin/fake-rsync" <<'SH'
#!/usr/bin/env bash
printf '%s\n' "$*" >"$RSYNC_LOG"
SH
chmod +x "$work/bin/fake-rsync"
export MIGRATE_RSYNC_BIN="$work/bin/fake-rsync" RSYNC_LOG="$work/rsync.args"
migrate_gateway_main "$s" "$conn" 'site-migrate-gateway rsync --server --sender -logDtpre.iLsfxC . /srv/www/example.com/'
grep -q '/srv/www/example.com/' "$RSYNC_LOG" || fail "allowed rsync not executed"
assert_exit_code 1 migrate_gateway_main "$s" "$conn" 'site-migrate-gateway rsync --server --sender -logDtpre.iLsfxC . /etc/shadow'
assert_exit_code 1 migrate_gateway_main "$s" "$conn" 'site-migrate-gateway rsync --server --sender --remove-source-files . /srv/www'
assert_exit_code 1 migrate_gateway_main "$s" "$conn" 'site-migrate-gateway rsync --server --sender . /srv/www/../etc/passwd'
assert_exit_code 1 migrate_gateway_main "$s" "$conn" 'site-migrate-gateway rsync --server --sender . /srv/www;id'
gw() { migrate_gateway_main "$s" "$conn" "site-migrate-gateway $1"; }

# Protocol: exact word counts, one line only, known names only.
for bad in 'hello extra' '' 'shell' 'state-set connected' 'state-set connected a b' \
  'state-get final-sync-ready extra' 'payload-get config.payload extra' \
  'state-set ../../token x' 'state-set bogus x' 'state-get ../../token' \
  $'state-get final-sync-ready\nid'; do
  assert_exit_code 1 gw "$bad"
done
assert_exit_code 1 migrate_gateway_main "$s" "$conn" 'bash -i'
assert_exit_code 0 gw 'state-set config-ready yes'
assert_file_mode "$s/control/target/config-ready" 600
ln -s ../../token "$s/control/source/failed"
assert_exit_code 1 gw 'state-get failed'
ln -s token "$s/databases.sql"
assert_exit_code 1 gw 'payload-get databases.sql'

# rsync: nothing that widens what the sender reads or changes the source. -s makes rsync take its paths from
# stdin, where the gateway cannot see them; -L/-k follow symlinks out of the allowed tree.
: >"$RSYNC_LOG"
for flags in -s -slogDtpre.iLsfxC -logDtpLre.iLsfxC -klogDtpr --protect-args --copy-links --copy-unsafe-links \
  --remove-sent-files --remove-source-f --delete --log-file=/tmp/x -M--fake-super -T/tmp; do
  assert_exit_code 1 gw "rsync --server --sender $flags . /srv/www/"
done
for tail in '. /etc/shadow /srv/www' '/etc/shadow . /srv/www' '. /srv/www /etc/shadow' '/srv/www' '.' '. srv/www' \
  '. /srv/wwwx' '. /srv/www/*' '. /srv/www/$(id)' '. ~root'; do
  assert_exit_code 1 gw "rsync --server --sender -logDtpr $tail"
done
assert_exit_code 1 gw 'rsync --server -logDtpr . /srv/www/'
assert_exit_code 1 gw 'bad rsync --server --sender . /srv/www/'
[[ ! -s "$RSYNC_LOG" ]] || fail "rejected rsync request was executed: $(<"$RSYNC_LOG")"

# The server arguments a real client sends for -aHAX --numeric-ids are accepted unchanged.
real='--server --sender -lHogDtpAXre.iLsfxCIvu --numeric-ids . /srv/www/'
assert_exit_code 0 gw "rsync $real"
assert_eq "$real" "$(<"$RSYNC_LOG")"

# Symlinks are resolved on both sides of the allowlist comparison; exact-file entries match only that file.
mkdir -p "$work/tree/site" "$work/outside"
ln -s "$work/outside" "$work/tree/site/escape"
ln -s "$work/tree" "$work/alias"
touch "$work/outside/one.conf" "$work/outside/two.conf"
printf '%s\n%s' "$work/alias" "$work/outside/one.conf" >"$s/allow"
assert_exit_code 0 gw "rsync --server --sender . $work/tree/site/"
assert_exit_code 0 gw "rsync --server --sender . $work/alias/site/"
assert_exit_code 0 gw "rsync --server --sender . $work/outside/one.conf"
assert_exit_code 1 gw "rsync --server --sender . $work/outside/two.conf"
assert_exit_code 1 gw "rsync --server --sender . $work/tree/site/escape/two.conf"
assert_exit_code 1 gw "rsync --server --sender . $work/tree/site/escape/missing"

# The rsync exit status reaches the caller.
printf '#!/usr/bin/env bash\nexit 23\n' >"$work/bin/fail-rsync"; chmod +x "$work/bin/fail-rsync"
MIGRATE_RSYNC_BIN="$work/bin/fail-rsync" assert_exit_code 23 gw "rsync --server --sender . $work/tree/"

# Entry point: runs against the repository libraries and exits with the gateway status.
entry=scripts/sbin/24.04/site-migrate-gateway.sh
assert_eq "tok-123" "$(LIB_DIR=scripts/lib/24.04 bash "$entry" "$s" "$conn" 'site-migrate-gateway hello')"
LIB_DIR=scripts/lib/24.04 assert_exit_code 1 bash "$entry" "$s" "$conn" 'id'

# Without a third argument the command comes from the environment, under the same rules.
gwenv() { MIGRATE_GATEWAY_COMMAND="$1" migrate_gateway_main "$s" "$conn"; }
assert_eq "tok-123" "$(gwenv 'site-migrate-gateway hello')"
assert_eq "secret payload" "$(gwenv 'site-migrate-gateway payload-get config.payload')"
assert_exit_code 0 gwenv "site-migrate-gateway rsync --server --sender . $work/tree/"
for bad in '' 'id' 'site-migrate-gateway tok-123 payload-get config.payload' 'site-migrate-gateway payload-get token' \
  "site-migrate-gateway rsync --server --sender -s . $work/tree/" $'site-migrate-gateway hello\nid'; do
  assert_exit_code 1 gwenv "$bad"
done
assert_exit_code 1 env -u MIGRATE_GATEWAY_COMMAND LIB_DIR=scripts/lib/24.04 bash "$entry" "$s" "$conn"
MIGRATE_GATEWAY_COMMAND='site-migrate-gateway hello' assert_exit_code 1 migrate_gateway_main "$s" "$conn" ''
assert_eq "secret payload" "$(MIGRATE_GATEWAY_COMMAND='site-migrate-gateway payload-get config.payload' \
  LIB_DIR=scripts/lib/24.04 bash "$entry" "$s" "$conn")"

# The token comes only from MIGRATE_GATEWAY_TOKEN: missing, empty or wrong values fail before any action, rejection
# prints nothing, and the old token-as-argument form is refused even with the right token in the environment.
: >"$RSYNC_LOG"
rm -f "$s/control/target/aborted"
for request in 'state-set aborted yes' 'state-get final-sync-ready' 'payload-get config.payload' \
  "rsync --server --sender . $work/tree/"; do
  for token in '' wrong tok-123x 'tok-*'; do
    out=$(MIGRATE_GATEWAY_TOKEN="$token" gw "$request" 2>&1) && fail "accepted token [$token] for $request"
    assert_eq "" "$out"
  done
  (unset MIGRATE_GATEWAY_TOKEN; assert_exit_code 1 gw "$request")
  out=$(gw "tok-123 $request" 2>&1) && fail "accepted legacy token argument for $request"
  assert_eq "" "$out"
  (unset MIGRATE_GATEWAY_TOKEN; assert_exit_code 1 gw "tok-123 $request")
done
[[ ! -e "$s/control/target/aborted" && ! -s "$RSYNC_LOG" ]] || fail "unauthenticated request had an effect"
assert_eq "tok-123" "$(unset MIGRATE_GATEWAY_TOKEN; gw hello)"

# Forced-command wrapper: command and token reach the gateway only through the environment; sudo's argv (which
# sudo logs and ps shows) holds just the session and connection.
wrapper=scripts/lib/24.04/setup/migrate-ssh-wrapper.sh
cat >"$work/bin/fake-sudo" <<'SH'
#!/usr/bin/env bash
printf '[%s]' "$@" >"$SUDO_ARGV"
printf '%s' "${MIGRATE_GATEWAY_COMMAND:-}" >"$SUDO_ENV"
printf '%s' "${MIGRATE_GATEWAY_TOKEN:-}" >"$SUDO_TOKEN"
SH
chmod +x "$work/bin/fake-sudo"
cmd='site-migrate-gateway state-get connected'
env -u MIGRATE_GATEWAY_COMMAND SUDO_ARGV="$work/sudo.argv" SUDO_ENV="$work/sudo.env" SUDO_TOKEN="$work/sudo.token" \
  MIGRATE_SUDO_BIN="$work/bin/fake-sudo" MIGRATE_GATEWAY_BIN=/gw SSH_CONNECTION="$conn" \
  SSH_ORIGINAL_COMMAND="$cmd" MIGRATE_GATEWAY_TOKEN=tok-123 bash "$wrapper" "$s"
assert_eq "[-n][/gw][$s][$conn]" "$(<"$work/sudo.argv")"
assert_not_contains "$(<"$work/sudo.argv")" 'tok-123'
assert_not_contains "$(<"$work/sudo.argv")" "$cmd"
assert_eq "$cmd" "$(<"$work/sudo.env")"
assert_eq "tok-123" "$(<"$work/sudo.token")"
assert_exit_code 1 env -u SSH_ORIGINAL_COMMAND MIGRATE_SUDO_BIN="$work/bin/fake-sudo" bash "$wrapper" "$s"
out=$(MIGRATE_SUDO_BIN="$work/bin/fake-sudo" SSH_ORIGINAL_COMMAND=x bash "$wrapper" 2>&1) && fail "wrapper needs a session directory"
assert_contains "$out" 'missing session directory'
echo "PASS: migrate gateway"
