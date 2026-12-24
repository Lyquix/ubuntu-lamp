#!/usr/bin/env bash
# Version: 6.0.0
# Migration transfer helpers: source allowlist, database dump and import, and the rsync pull through the gateway.
# Database and network tools are stubs; only the last part runs the real rsync, between temporary directories.
set -Eeuo pipefail
cd "$(dirname "$0")/.."
. tests/lib.sh
. scripts/lib/24.04/shared/common.sh
. scripts/lib/24.04/setup/migrate-common.sh
. scripts/lib/24.04/setup/migrate-transfer.sh

repo=$PWD
work=$(mktemp -d); trap 'rm -rf "$work"' EXIT
unset LOG_FILE MIGRATE_RSYNC_BIN MIGRATE_SSH_BIN MIGRATE_GATEWAY_TOKEN

# --- Allowlist ---

printf '/srv/www\n/etc/letsencrypt/\n\n/srv/www' >"$work/paths"
migrate_transfer_build_allowlist_paths "$work/paths" "$work/allow"
assert_eq $'/etc/letsencrypt/\n/srv/www' "$(<"$work/allow")"
assert_file_mode "$work/allow" 600

mkdir -p "$work/session"
cp "$work/paths" "$work/session/source.paths"
migrate_transfer_build_allowlist "$work/session"
assert_eq $'/etc/letsencrypt/\n/srv/www' "$(<"$work/session/allow")"

mkdir -p "$work/tree/inside" "$work/outside"
ln -s "$work/outside" "$work/tree/inside/link"
for bad in '/srv/www/../etc/passwd' '/srv/..' 'srv/www' '/' '/srv/w ww' '/srv/www;id' '/srv/www*' $'/srv/www\r' \
  $'/srv/www\t' '/root/lamp-setup-1' "$work/tree/inside/link" "$work/tree/inside/link/" "$work/tree/inside/link/file"; do
  printf '/srv/www\n%s\n' "$bad" >"$work/badpaths"
  assert_exit_code 1 migrate_transfer_build_allowlist_paths "$work/badpaths" "$work/badallow" 2>/dev/null
  [[ ! -e "$work/badallow" ]] || fail "allowlist written for [$bad]"
done
printf '\n' >"$work/empty"
assert_exit_code 1 migrate_transfer_build_allowlist_paths "$work/empty" "$work/badallow" 2>/dev/null
assert_exit_code 1 migrate_transfer_build_allowlist_paths "$work/missing" "$work/badallow" 2>/dev/null
assert_eq "" "$(find "$work" -name '.allow.*')" "temporary allowlist left behind"

# --- Database dump ---

migrate_payload_begin "$work/p"
migrate_payload_add "$work/p" MYSQL_MODE local
migrate_payload_add "$work/p" SITE_ENV_DBNAME:site:staging stg_db
migrate_payload_add "$work/p" SITE_ENV_DBNAME:site:production prod_db
migrate_payload_add "$work/p" SITE_ENV_DBNAME:other:production prod_db
migrate_payload_end "$work/p"
mkdir -p "$work/bin"
cat >"$work/bin/mysqldump" <<'SH'
#!/usr/bin/env bash
printf '%s\n' "$*" >"$DUMP_LOG"
printf '%s\n' '-- fake dump'
exit "${DUMP_RC:-0}"
SH
chmod +x "$work/bin/mysqldump"
export DUMP_LOG="$work/dump.log" MIGRATE_MYSQLDUMP_BIN="$work/bin/mysqldump" MYSQL_CNF="$work/my.cnf"

migrate_transfer_dump_local "$work" "$work/p"
assert_eq "-- fake dump" "$(<"$work/databases.sql")"
assert_eq "--defaults-extra-file=$work/my.cnf --single-transaction --quick --routines --triggers --events --hex-blob --default-character-set=utf8mb4 --databases prod_db stg_db" "$(<"$work/dump.log")"
assert_file_mode "$work/databases.sql" 600
migrate_transfer_dump_local "$work" "$work/p" "$work/other.sql"
assert_eq "-- fake dump" "$(<"$work/other.sql")"

# A failed dump keeps the previous file and leaves no partial one, also with errexit disabled by the caller.
printf 'previous\n' >"$work/databases.sql"
rc=0; DUMP_RC=2 migrate_transfer_dump_local "$work" "$work/p" 2>/dev/null || rc=$?
assert_eq 1 "$rc"
assert_eq "previous" "$(<"$work/databases.sql")"
assert_eq "" "$(find "$work" -name '.databases.sql.*')" "partial dump left behind"

migrate_payload_begin "$work/nodb"
migrate_payload_add "$work/nodb" MYSQL_MODE local
migrate_payload_end "$work/nodb"
migrate_payload_begin "$work/baddb"
migrate_payload_add "$work/baddb" SITE_ENV_DBNAME:site:production '--all-databases'
migrate_payload_end "$work/baddb"
for payload in baddb missing; do
  : >"$work/dump.log"
  assert_exit_code 1 migrate_transfer_dump_local "$work" "$work/$payload" 2>/dev/null
  [[ ! -s "$work/dump.log" ]] || fail "mysqldump ran for payload $payload"
done

# Sites without databases are a valid migration: an empty dump file, and nothing runs.
: >"$work/dump.log"
printf 'previous\n' >"$work/nodb.sql"
out=$(migrate_transfer_dump_local "$work" "$work/nodb" "$work/nodb.sql")
assert_eq "No site databases found; skipping database dump." "$out"
[[ -f "$work/nodb.sql" && ! -s "$work/nodb.sql" ]] || fail "expected an empty dump file"
assert_file_mode "$work/nodb.sql" 600
mkdir "$work/nodbdir"
migrate_transfer_dump_local "$work/nodbdir" "$work/nodb" >/dev/null
[[ -f "$work/nodbdir/databases.sql" && ! -s "$work/nodbdir/databases.sql" ]] || fail "expected the default dump file"
printf 'previous\n' >"$work/nodb.sql"
rc=0; out=$(mv() { return 1; }; migrate_transfer_dump_local "$work" "$work/nodb" "$work/nodb.sql" 2>&1) || rc=$?
assert_eq 1 "$rc"
assert_eq "previous" "$(<"$work/nodb.sql")"
assert_eq "" "$(find "$work" -name '.databases.sql.*')" "temporary dump left behind"
[[ ! -s "$work/dump.log" ]] || fail "mysqldump ran without databases"

system_schemas=(mysql sys information_schema performance_schema MySQL INFORMATION_SCHEMA)
for name in "${system_schemas[@]}"; do
  migrate_payload_begin "$work/system-$name"
  migrate_payload_add "$work/system-$name" SITE_ENV_DBNAME:site:production prod_db
  migrate_payload_add "$work/system-$name" SITE_ENV_DBNAME:site:staging "$name"
  migrate_payload_end "$work/system-$name"
  assert_exit_code 1 migrate_transfer_dump_local "$work" "$work/system-$name" "$work/system.sql" 2>/dev/null
  [[ ! -s "$work/dump.log" && ! -e "$work/system.sql" ]] || fail "system schema $name dumped"
done

migrate_payload_begin "$work/ext"
migrate_payload_add "$work/ext" MYSQL_MODE external
migrate_payload_add "$work/ext" SITE_ENV_DBNAME:site:production prod_db
migrate_payload_end "$work/ext"
: >"$work/dump.log"
out=$(migrate_transfer_dump_local "$work" "$work/ext" "$work/ext.sql")
assert_eq "External MySQL: database contents are not migrated and database passwords are not rotated." "$out"
[[ ! -s "$work/dump.log" && ! -e "$work/ext.sql" ]] || fail "external MySQL ran mysqldump"

# --- Database import ---

cat >"$work/bin/mysql" <<'SH'
#!/usr/bin/env bash
printf '%s\n' "$*" >>"$MYSQL_LOG"
if [[ "$*" != *' -e '* ]]; then cat >>"$MYSQL_STDIN"; fi
exit "${MYSQL_RC:-0}"
SH
chmod +x "$work/bin/mysql"
export MYSQL_LOG="$work/mysql.log" MYSQL_STDIN="$work/mysql.stdin" MIGRATE_MYSQL_BIN="$work/bin/mysql"

: >"$MYSQL_LOG"
out=$(migrate_transfer_mysql_import "$work/ext" "$work/no-such-dump")
assert_eq "External MySQL: skipping dump import." "$out"
[[ ! -s "$MYSQL_LOG" ]] || fail "external MySQL ran mysql"

# Without databases the dump file is neither required nor read.
for dump in "$work/nodb.sql" "$work/no-such-dump"; do
  out=$(migrate_transfer_mysql_import "$work/nodb" "$dump")
  assert_eq "No site databases found; skipping dump import." "$out"
done
[[ ! -s "$MYSQL_LOG" ]] || fail "mysql ran without databases"

printf -- '-- dump body\n' >"$work/in.sql"
for name in "${system_schemas[@]}"; do
  assert_exit_code 1 migrate_transfer_mysql_import "$work/system-$name" "$work/in.sql" 2>/dev/null
done
[[ ! -s "$MYSQL_LOG" ]] || fail "mysql ran for a system schema"
migrate_transfer_mysql_import "$work/p" "$work/in.sql"
cnf="--defaults-extra-file=$work/my.cnf"
assert_eq "$cnf -e DROP DATABASE IF EXISTS \`prod_db\`"$'\n'"$cnf -e DROP DATABASE IF EXISTS \`stg_db\`"$'\n'"$cnf" "$(<"$MYSQL_LOG")"
assert_eq "-- dump body" "$(<"$MYSQL_STDIN")"

: >"$MYSQL_LOG"
ln -s "$work/in.sql" "$work/link.sql"
: >"$work/zero.sql"
for dump in "$work/link.sql" "$work/zero.sql" "$work/no-such-dump"; do
  assert_exit_code 1 migrate_transfer_mysql_import "$work/p" "$dump" 2>/dev/null
done
assert_exit_code 1 migrate_transfer_mysql_import "$work/baddb" "$work/in.sql" 2>/dev/null
[[ ! -s "$MYSQL_LOG" ]] || fail "mysql ran for rejected input"

: >"$MYSQL_LOG"
rc=0; MYSQL_RC=1 migrate_transfer_mysql_import "$work/p" "$work/in.sql" 2>/dev/null || rc=$?
assert_eq 1 "$rc"
assert_eq 1 "$(wc -l <"$MYSQL_LOG")" "continued after a failed drop"

# --- rsync options and excludes ---

assert_eq $'-aHAX\n--numeric-ids' "$(migrate_transfer_rsync_args 0)"
opts=$(migrate_transfer_rsync_args 1)
assert_contains "$opts" '--delete'
assert_contains "$opts" '--numeric-ids'
assert_not_contains "$opts" '--remove-source-files'
assert_not_contains "$opts" '--protect-args'
assert_exit_code 1 migrate_transfer_rsync_args yes 2>/dev/null

# Only the files the target generates for this site are excluded, at their exact place.
base=$(printf -- '--exclude=/a.com/public_html/%s\n' .htaccess .htaccess.{404,redirects,production,staging,development})
wp=$(printf -- '--exclude=/a.com/public_html/%s\n' wp-config.php wp-secrets.php)
deploy=$(printf -- '--exclude=/a.com/public_html/%s\n' deploy-config.php deploy.php)
last=--exclude=/a.com/.htpasswd
assert_eq "$base"$'\n'"$wp"$'\n'"$deploy"$'\n'"$last" "$(migrate_transfer_site_excludes a.com 1 1)"
assert_eq "$base"$'\n'"$wp"$'\n'"$last" "$(migrate_transfer_site_excludes a.com 1 0)"
assert_eq "$base"$'\n'"$last" "$(migrate_transfer_site_excludes a.com 0 0)"

# --- rsync pull ---

cat >"$work/bin/rsync" <<'SH'
#!/usr/bin/env bash
printf '%s\n' "$@" >"$RSYNC_LOG"
printf '%s' "${MIGRATE_GATEWAY_TOKEN:-}" >"$RSYNC_LOG.token"
printf '%s' "${SSH_ASKPASS:-}|${SSH_ASKPASS_REQUIRE:-}|${DISPLAY:-}" >"$RSYNC_LOG.askpass"
exit "${RSYNC_RC:-0}"
SH
chmod +x "$work/bin/rsync"
export RSYNC_LOG="$work/rsync.log"
export MIGRATE_REMOTE_USER=lyquix-mig MIGRATE_REMOTE_HOST=192.0.2.1 MIGRATE_REMOTE_PORT=41000
export MIGRATE_KNOWN_HOSTS="$work/known_hosts"
token=0123456789abcdefsecret
ssh_opts="-p 41000 -o UserKnownHostsFile=$work/known_hosts -o StrictHostKeyChecking=yes"
ssh_opts+=" -o PreferredAuthentications=password -o PubkeyAuthentication=no -o SendEnv=MIGRATE_GATEWAY_TOKEN"

out=$(SSH_ASKPASS=/x/askpass SSH_ASKPASS_REQUIRE=force DISPLAY=:0 MIGRATE_RSYNC_BIN="$work/bin/rsync" \
  migrate_transfer_pull_path "$token" /srv/www/ "$work/dest/" 1 '--exclude=*/.htpasswd' 2>&1)
assert_eq "" "$out"
assert_eq "-aHAX
--numeric-ids
--delete
--exclude=*/.htpasswd
-e
ssh $ssh_opts
--rsync-path=site-migrate-gateway rsync
lyquix-mig@192.0.2.1:/srv/www/
$work/dest/" "$(<"$RSYNC_LOG")"
assert_eq "$token" "$(<"$RSYNC_LOG.token")"
assert_eq "/x/askpass|force|:0" "$(<"$RSYNC_LOG.askpass")"
[[ -z "${MIGRATE_GATEWAY_TOKEN:-}" ]] || fail "token leaked into the caller environment"

MIGRATE_REMOTE_HOST=2001:db8::1 MIGRATE_SSH_BIN=/x/ssh MIGRATE_RSYNC_BIN="$work/bin/rsync" \
  migrate_transfer_pull_backups "$token" /var/backups/lyquix/ "$work/dest/" 0
assert_eq "-aHAX
--numeric-ids
--exclude=/site-sync
--exclude=/update
-e
/x/ssh $ssh_opts
--rsync-path=site-migrate-gateway rsync
lyquix-mig@[2001:db8::1]:/var/backups/lyquix/
$work/dest/" "$(<"$RSYNC_LOG")"
assert_eq "$token" "$(<"$RSYNC_LOG.token")"

rc=0; out=$(RSYNC_RC=23 MIGRATE_RSYNC_BIN="$work/bin/rsync" \
  migrate_transfer_pull_path "$token" /srv/www/ "$work/dest/" 0 2>&1) || rc=$?
assert_eq 23 "$rc" "rsync status"
assert_not_contains "$out" "$token"

# Vanished files (status 24): one retry, then a warning on an initial copy and a failure on the final one.
cat >"$work/bin/rsync24" <<'SH'
#!/usr/bin/env bash
printf 'run\n' >>"$RSYNC_RUNS"
read -r -a codes <<<"$RSYNC_CODES"
exit "${codes[$(wc -l <"$RSYNC_RUNS") - 1]}"
SH
chmod +x "$work/bin/rsync24"
export RSYNC_RUNS="$work/rsync.runs"
vanished() { # CODES FINAL EXPECTED_STATUS EXPECTED_RUNS EXPECTED_MESSAGE
  : >"$RSYNC_RUNS"
  rc=0; out=$(RSYNC_CODES=$1 MIGRATE_RSYNC_BIN="$work/bin/rsync24" \
    migrate_transfer_pull_path "$token" /srv/www/ "$work/dest/" "$2" 2>&1) || rc=$?
  assert_eq "$3" "$rc" "status for rsync $1, final $2"
  assert_eq "$4" "$(wc -l <"$RSYNC_RUNS")" "runs for rsync $1, final $2"
  assert_contains "$out" "$5"
}
vanished '24 0' 0 0 2 'copying it again'
vanished '24 0' 1 0 2 'copying it again'
vanished '24 24' 0 0 2 'WARNING: files disappeared again'
vanished '24 24' 1 24 2 'files keep disappearing'
vanished '24 23' 0 23 2 'copying it again'
vanished '12' 0 12 1 ''

rm -f "$RSYNC_LOG"
for name in MIGRATE_REMOTE_USER MIGRATE_REMOTE_HOST MIGRATE_REMOTE_PORT MIGRATE_KNOWN_HOSTS; do
  rc=0; out=$(unset "$name"; MIGRATE_RSYNC_BIN="$work/bin/rsync" \
    migrate_transfer_pull_path "$token" /srv/www/ "$work/dest/" 0 2>&1 || echo "returned $?") || rc=$?
  assert_eq 0 "$rc" "missing $name must return, not exit"
  assert_contains "$out" "returned 1"
  assert_not_contains "$out" "$token"
done
MIGRATE_RSYNC_BIN="$work/bin/rsync"
assert_exit_code 1 migrate_transfer_pull_path "" /srv/www/ "$work/dest/" 0 2>/dev/null
assert_exit_code 1 migrate_transfer_pull_path "$token" /srv/www/ "$work/dest/" maybe 2>/dev/null
unset MIGRATE_RSYNC_BIN
[[ ! -e "$RSYNC_LOG" ]] || fail "rsync ran with incomplete settings"

# --- Real rsync through the real gateway ---

command -v rsync >/dev/null || { skip_part "rsync not installed, gateway compatibility not checked"; echo "PASS: migrate transfer"; exit 0; }
src="$work/real/src" gw="$work/real/session"
mkdir -p "$src/site/public_html" "$src/site-sync" "$src/update" "$gw" "$work/real/dest/site-sync"
printf 'page\n' >"$src/site/public_html/index.php"
mkdir -p "$src/site/public_html/private" "$src/site/old/public_html" "$src/other/public_html"
for name in .htpasswd public_html/wp-config.php public_html/.htaccess public_html/deploy.php; do
  printf 'managed\n' >"$src/site/$name"
done
# Files with the same names that nothing regenerates.
custom=(site/public_html/private/.htpasswd site/old/public_html/wp-config.php site/public_html/.htaccess.bak
  other/public_html/wp-config.php other/.htpasswd)
for name in "${custom[@]}"; do printf 'custom\n' >"$src/$name"; done
printf 'old\n' >"$src/site-sync/old"
printf 'old\n' >"$src/update/old"
printf 'stale\n' >"$work/real/dest/stale"
printf 'kept\n' >"$work/real/dest/site-sync/local"
printf '%s/\n' "$src" >"$gw/source.paths"
migrate_transfer_build_allowlist "$gw"
printf '%s\n' "$token" >"$gw/token"
printf '127.0.0.1\n' >"$gw/observed_ip"
# Stands in for sshd and the forced command: everything from the gateway name on is the original command.
cat >"$work/bin/ssh" <<SH
#!/usr/bin/env bash
while ((\$#)) && [[ "\$1" != site-migrate-gateway* ]]; do shift; done
MIGRATE_GATEWAY_COMMAND="\$*" LYQUIX_ENTRYPOINT=1 exec bash -c \\
  '. "$repo/scripts/lib/24.04/setup/migrate-gateway.sh"; migrate_gateway_main "$gw" "127.0.0.1 1 2 3"'
SH
chmod +x "$work/bin/ssh"
mapfile -t excludes < <(migrate_transfer_site_excludes site 1 1)
MIGRATE_SSH_BIN="$work/bin/ssh" migrate_transfer_pull_path "$token" "$src/" "$work/real/dest/" 1 \
  "${excludes[@]}" --exclude=/site-sync --exclude=/update
assert_eq "page" "$(<"$work/real/dest/site/public_html/index.php")"
for name in .htpasswd public_html/wp-config.php public_html/.htaccess public_html/deploy.php; do
  [[ ! -e "$work/real/dest/site/$name" ]] || fail "generated site file copied: $name"
done
for name in "${custom[@]}"; do
  assert_eq custom "$(cat "$work/real/dest/$name" 2>/dev/null)" "custom file $name"
done
[[ ! -e "$work/real/dest/stale" ]] || fail "final pull did not delete"
[[ ! -e "$work/real/dest/site-sync/old" && ! -e "$work/real/dest/update" ]] || fail "excluded backups copied"
assert_eq "kept" "$(<"$work/real/dest/site-sync/local")"
[[ -f "$src/site/public_html/index.php" && -f "$src/site-sync/old" ]] || fail "source was modified"
rc=0; MIGRATE_SSH_BIN="$work/bin/ssh" \
  migrate_transfer_pull_path wrong "$src/" "$work/real/denied/" 0 >/dev/null 2>&1 || rc=$?
(( rc != 0 )) || fail "gateway accepted a wrong token"
[[ ! -e "$work/real/denied/site" ]] || fail "wrong token copied files"
echo "PASS: migrate transfer"
