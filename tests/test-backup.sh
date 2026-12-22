#!/usr/bin/env bash
# Version: 6.0.0
# Daily backup suite: proves daily-backup.sh produces a private (0700 dir, 0600
# files) backup set, treats /etc/daily-backup.env as untrusted data rather than
# shell code, supports include/exclude scope filters for databases, sites and
# file patterns, copies to an S3 mount when present, serializes runs with flock,
# and refuses symlinked paths or files owned by another user.
#
# Fakes: mysqladmin/mysqlcheck/mysqldump/mountpoint (no database or S3 mount
# needed), date (forces Sunday + the 1st to exercise weekly/monthly rotation),
# and stat (simulates a foreign owner). Real tar, flock, install and coreutils
# are used, so archive contents and permissions are genuine.
# External tools: bash, tar, flock, find, mktemp. The script has a test-only
# owner fallback for unprivileged runs; production still requires root:root.

set -Eeuo pipefail
cd "$(dirname "$0")/.."
. tests/lib.sh

# Static contract checks first: they run anywhere and catch regressions in the
# security properties even when the behavioural part cannot run.
script=$(<scripts/sbin/24.04/daily-backup.sh)
bash -n scripts/sbin/24.04/daily-backup.sh

assert_contains "$script" 'umask 077'
assert_contains "$script" 'BACKUP_DIR="${BACKUP_DIR:-/var/backups/lyquix}"'
assert_contains "$script" 'MYSQL_DUMP="${MYSQL_DUMP:-$BACKUP_DIR/daily.sql}"'
assert_contains "$script" 'WEB_ARCHIVE="${WEB_ARCHIVE:-$BACKUP_DIR/daily.tar.gz}"'
assert_contains "$script" 'install -d -m 700'
assert_contains "$script" 'exec 9>"$LOCK_FILE"'
assert_contains "$script" 'flock -n 9'
assert_contains "$script" 'REQUIRED_OWNER="root:root"'
assert_contains "$script" '$file must be owned by $REQUIRED_OWNER'
assert_contains "$script" 'BACKUP_DATABASES_INCLUDE'
assert_contains "$script" 'BACKUP_DATABASES_EXCLUDE'
assert_contains "$script" 'BACKUP_SITES_INCLUDE'
assert_contains "$script" 'BACKUP_SITES_EXCLUDE'
assert_contains "$script" 'BACKUP_FILES_INCLUDE'
assert_contains "$script" 'BACKUP_FILES_EXCLUDE'
assert_not_contains "$script" 'S3_VERIFIED_SECURE'
assert_not_contains "$script" 'reason=unverified'
assert_contains "$script" 'lock_open_failed'
# Forbidden patterns: owner overrides, writing archives under the web
# root or MySQL data dir, sourcing the env file (which would execute it as
# root), and client-side encryption are all deliberately absent.
assert_not_contains "$script" 'BACKUP_OWNER'
# The backup is scheduled in every mode: the template always renders BACKUP_JOB and the installer sets it
# unconditionally (there is no backup toggle).
assert_contains "$(<templates/24.04/cron/root-crontab.tpl)" '{{BACKUP_JOB}}'
cron_module=$(<scripts/lib/24.04/setup/cron.sh)
assert_contains "$cron_module" $'backup_job=$\'# Daily 00:30 - database and web backup\\n30 0 * * * /usr/local/sbin/daily-backup.sh\''
assert_not_contains "$cron_module" '(( CONFIGURE_WORDPRESS )) && backup_job='
assert_not_contains "$script" 'ENV_OWNER'
assert_not_contains "$script" '$WEB_DIR/daily.tar.gz'
assert_not_contains "$script" '/srv/www/daily.tar.gz'
assert_not_contains "$script" '/var/lib/mysql/daily.sql'
assert_not_contains "$script" '. "$ENV_FILE"'
assert_not_contains "$script" 'source '
assert_not_contains "$script" 'openssl'
assert_not_contains "$script" 'gpg'
assert_not_contains "$script" '.enc'

# Minimal fake PATH: each tool succeeds, and mysqldump echoes its arguments so
# the test can see which database selection reached it. my.cnf only needs to
# exist with mode 0600 because the script refuses looser credentials.
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
mkdir -p "$tmp/bin" "$tmp/web/site/public_html/wp-content/uploads" \
  "$tmp/web/site/public_html/wp-content/cache" "$tmp/web/other/public_html" "$tmp/s3"
echo '<?php' > "$tmp/web/site/public_html/index.php"
echo 'upload' > "$tmp/web/site/public_html/wp-content/uploads/a.jpg"
echo 'cache' > "$tmp/web/site/public_html/wp-content/cache/b.tmp"
echo 'debug' > "$tmp/web/site/public_html/wp-content/debug.log"
echo 'other' > "$tmp/web/other/public_html/other.txt"
cat > "$tmp/bin/mysqladmin" <<'S'
#!/bin/bash
exit 0
S
cat > "$tmp/bin/mysql" <<'S'
#!/bin/bash
printf '%s\n' db_one db_two db_keep mysql information_schema performance_schema
exit 0
S
cat > "$tmp/bin/mysqlcheck" <<'S'
#!/bin/bash
printf '%s\n' "$*" > "$(dirname "$0")/../mysqlcheck.args"
exit 0
S
cat > "$tmp/bin/mysqldump" <<'S'
#!/bin/bash
echo "-- dump args: $*"
echo "CREATE TABLE t (id int);"
S
cat > "$tmp/bin/mountpoint" <<'S'
#!/bin/bash
exit 0
S
chmod +x "$tmp/bin/"*
touch "$tmp/my.cnf"; chmod 600 "$tmp/my.cnf"
# Test-only: unprivileged runs require the current user as owner instead of
# root:root (the script has no owner override).

backup_script="$tmp/daily-backup.sh"
sed -e "s#^LIB_DIR=.*#LIB_DIR=$PWD/scripts/lib/24.04#" -e "s#^LOG_FILE=.*#LOG_FILE=$tmp/backup.log#" scripts/sbin/24.04/daily-backup.sh >"$backup_script"
run_backup() { # extra env assignments...
  # Every path is redirected into the temp tree; TMPDIR-style isolation keeps
  # the test from touching /var/backups, /etc or a real S3 mount.
  env PATH="$tmp/bin:$PATH" WEB_DIR="$tmp/web" BACKUP_DIR="$tmp/backups" \
    LOCK_FILE="$tmp/lock" MY_CNF="$tmp/my.cnf" \
    S3_MOUNT_POINT="$tmp/s3" ENV_FILE="$tmp/daily-backup.env" \
    "$@" bash "$backup_script"
}

# Valid env file: allowed include/exclude keys only. BACKUP_FILES_EXCLUDE spans
# two lines inside quotes, which the parser must support; the leading comment
# must be ignored. File patterns are relative to WEB_DIR and get prefixed with
# it by the script. No S3 flag is present: the copy is controlled by /s3backup.
cat > "$tmp/daily-backup.env" <<'E'
# comment
BACKUP_DATABASES_INCLUDE="db_one db_two"
BACKUP_SITES_INCLUDE="site"
BACKUP_FILES_EXCLUDE="*/public_html/wp-content/cache/*
*/public_html/node_modules/*"
E
chmod 600 "$tmp/daily-backup.env"
# The dump records the selected databases and the archive only the included
# site; the script still writes into BACKUP_DIR, never the web root.
run_backup
assert_file_mode "$tmp/backups" 700
assert_file_mode "$tmp/backups/daily.sql" 600
assert_file_mode "$tmp/backups/daily.tar.gz" 600
[[ ! -e "$tmp/web/daily.tar.gz" ]] || fail "archive written under web root"
assert_contains "$(<"$tmp/backups/daily.sql")" '--databases db_one db_two'
assert_contains "$(<"$tmp/mysqlcheck.args")" '--databases db_one db_two'
archive_list=$(tar -tzf "$tmp/backups/daily.tar.gz")
assert_contains "$archive_list" 'site/public_html/index.php'
assert_contains "$archive_list" 'site/public_html/wp-content/uploads/a.jpg'
assert_not_contains "$archive_list" 'site/public_html/wp-content/cache/b.tmp'
assert_not_contains "$archive_list" 'site/public_html/wp-content/debug.log'
assert_not_contains "$archive_list" 'other/public_html/other.txt'
assert_contains "$(<"$tmp/backup.log")" 'run_status=ok'
# External MySQL: the backup never names a host, user or password; mysqladmin, mysqlcheck and mysqldump pick up
# the client option file, so a remote host written there by the installer is all a remote server needs. The tools
# get no connection arguments to override it (no host, port or user), and the run leaves the file untouched.
assert_not_contains "$script" 'localhost'
assert_not_contains "$script" '--host'
assert_not_contains "$script" '--password'
if grep -nE '(mysqladmin|mysqlcheck|mysqldump)[^#]* (-h|-u|-P|--user|--port)\b' scripts/sbin/24.04/daily-backup.sh; then fail "backup passes connection arguments"; fi
printf '[client]\nhost=db.example.com\nport=3307\nuser=admin\npassword="secret"\n' >"$tmp/remote.my.cnf"
chmod 600 "$tmp/remote.my.cnf"; cp "$tmp/remote.my.cnf" "$tmp/remote.my.cnf.keep"
run_backup MY_CNF="$tmp/remote.my.cnf"
assert_contains "$(<"$tmp/backup.log")" 'run_status=ok'
cmp -s "$tmp/remote.my.cnf" "$tmp/remote.my.cnf.keep" || fail "backup changed a remote-host option file"
# S3 receives gzipped copies of both the web archive and the SQL dump; the SQL
# copy is a tar.gz so the archive keeps its original name inside.
[[ -f "$tmp/s3/daily.tar.gz" && -f "$tmp/s3/daily.sql.tar.gz" ]] || fail "s3 copies missing"
assert_eq "" "$(find "$tmp" -name '*.enc')" "no encrypted files expected"

# Restore test: tar stores the absolute web path, so extracting into $tmp makes
# the archive land at "$tmp$tmp/web/..." — that round trip proves the archive is
# usable, and the restored dump still contains real SQL.
mkdir "$tmp/restore"
tar -xzf "$tmp/backups/daily.tar.gz" -C "$tmp/restore"
[[ -f "$tmp/restore$tmp/web/site/public_html/index.php" ]] || fail "restore missing file"
tar -xzf "$tmp/s3/daily.sql.tar.gz" -C "$tmp/restore"
grep -q 'CREATE TABLE t' "$tmp/restore$tmp/backups/daily.sql" || fail "restored dump invalid"

# Missing env file is optional: all databases and all sites are backed up, and
# S3 still receives copies because the mount directory exists.
rm -f "$tmp/daily-backup.env" "$tmp/backups/daily.sql" "$tmp/mysqlcheck.args"
rm -f "$tmp/s3/"*; : > "$tmp/backup.log"
run_backup
assert_file_mode "$tmp/backups/daily.sql" 600
assert_contains "$(<"$tmp/backups/daily.sql")" '--all-databases'
assert_contains "$(<"$tmp/mysqlcheck.args")" '-Aos'
archive_list=$(tar -tzf "$tmp/backups/daily.tar.gz")
assert_contains "$archive_list" 'site/public_html/index.php'
assert_contains "$archive_list" 'other/public_html/other.txt'
assert_not_contains "$archive_list" 'site/public_html/wp-content/debug.log'
assert_contains "$(<"$tmp/backup.log")" 'step=s3 status=ok'
[[ -f "$tmp/s3/daily.tar.gz" && -f "$tmp/s3/daily.sql.tar.gz" ]] || fail "s3 copies missing without env file"

# Scope filters. Database exclude enumerates SHOW DATABASES, filters exact
# names and skips virtual schemas; the result feeds both mysqlcheck and dump.
printf '%s\n' 'BACKUP_DATABASES_EXCLUDE="db_one"' > "$tmp/daily-backup.env"; chmod 600 "$tmp/daily-backup.env"
rm -f "$tmp/backups/daily.sql" "$tmp/mysqlcheck.args"; : > "$tmp/backup.log"
run_backup
dump=$(<"$tmp/backups/daily.sql")
assert_contains "$dump" '--databases db_two db_keep mysql'
assert_not_contains "$dump" 'db_one'
assert_not_contains "$dump" 'information_schema'
assert_not_contains "$dump" 'performance_schema'
assert_contains "$(<"$tmp/mysqlcheck.args")" '--databases db_two db_keep mysql'
assert_contains "$(<"$tmp/backup.log")" 'run_status=ok'

# Site include filters the public_html directories; exclude keeps all others.
printf '%s\n' 'BACKUP_SITES_INCLUDE="site"' > "$tmp/daily-backup.env"; chmod 600 "$tmp/daily-backup.env"
: > "$tmp/backup.log"; run_backup
archive_list=$(tar -tzf "$tmp/backups/daily.tar.gz")
assert_contains "$archive_list" 'site/public_html/index.php'
assert_not_contains "$archive_list" 'other/public_html/other.txt'
assert_contains "$(<"$tmp/backup.log")" 'run_status=ok'

printf '%s\n' 'BACKUP_SITES_EXCLUDE="site"' > "$tmp/daily-backup.env"; chmod 600 "$tmp/daily-backup.env"
: > "$tmp/backup.log"; run_backup
archive_list=$(tar -tzf "$tmp/backups/daily.tar.gz")
assert_contains "$archive_list" 'other/public_html/other.txt'
assert_not_contains "$archive_list" 'site/public_html/index.php'
assert_contains "$(<"$tmp/backup.log")" 'run_status=ok'

# File pattern exclude feeds tar excludes; include filters the file list. Both
# patterns are relative to WEB_DIR and are prefixed with it before matching.
printf '%s\n' 'BACKUP_FILES_EXCLUDE="site/public_html/wp-content/cache/*"' > "$tmp/daily-backup.env"; chmod 600 "$tmp/daily-backup.env"
: > "$tmp/backup.log"; run_backup
archive_list=$(tar -tzf "$tmp/backups/daily.tar.gz")
assert_contains "$archive_list" 'site/public_html/wp-content/uploads/a.jpg'
assert_contains "$archive_list" 'site/public_html/index.php'
assert_not_contains "$archive_list" 'site/public_html/wp-content/cache/b.tmp'
assert_contains "$(<"$tmp/backup.log")" 'run_status=ok'

cat > "$tmp/daily-backup.env" <<'E'
BACKUP_FILES_INCLUDE="site/public_html/wp-content/*
site/public_html/index.php"
E
chmod 600 "$tmp/daily-backup.env"; : > "$tmp/backup.log"; run_backup
archive_list=$(tar -tzf "$tmp/backups/daily.tar.gz")
assert_contains "$archive_list" 'site/public_html/wp-content/uploads/a.jpg'
assert_contains "$archive_list" 'site/public_html/index.php'
assert_not_contains "$archive_list" 'site/public_html/wp-content/debug.log'
assert_not_contains "$archive_list" 'other/public_html/other.txt'
assert_contains "$(<"$tmp/backup.log")" 'run_status=ok'

# An include list naming a missing site fails the web archive stage rather than
# silently skipping it.
printf '%s\n' 'BACKUP_SITES_INCLUDE="missing"' > "$tmp/daily-backup.env"; chmod 600 "$tmp/daily-backup.env"
: > "$tmp/backup.log"; rc=0; run_backup || rc=$?
assert_eq 1 "$rc" "missing included site: exit"
assert_contains "$(<"$tmp/backup.log")" 'step=web_archive status=error'
assert_contains "$(<"$tmp/backup.log")" 'missing'

# Env file rejection matrix. Each case must fail the run, log the env_file
# error, and continue with built-in defaults (--all-databases) instead of the
# bad settings. Cases cover: wrong mode, contradictory include+exclude pairs,
# removed old keys, a key outside the allow-list (PATH), and shell
# metacharacters/commands that would run if the file were sourced rather than
# parsed.
reject_env() { # description file-content mode
  printf '%s\n' "$2" > "$tmp/daily-backup.env"; chmod "$3" "$tmp/daily-backup.env"
  : > "$tmp/backup.log"; rm -f "$tmp/backups/daily.sql"
  local rc=0
  run_backup || rc=$?
  assert_eq 1 "$rc" "$1: exit"
  assert_contains "$(<"$tmp/backup.log")" 'step=env_file status=error'
  assert_contains "$(<"$tmp/backups/daily.sql")" '--all-databases' "$1: defaults used"
}
reject_env "mode 644" 'BACKUP_DATABASES_INCLUDE="x"' 644
reject_env "database include and exclude" $'BACKUP_DATABASES_INCLUDE="a"\nBACKUP_DATABASES_EXCLUDE="b"' 600
reject_env "site include and exclude" $'BACKUP_SITES_INCLUDE="a"\nBACKUP_SITES_EXCLUDE="b"' 600
reject_env "file include and exclude" $'BACKUP_FILES_INCLUDE="*/a/*"\nBACKUP_FILES_EXCLUDE="*/b/*"' 600
reject_env "file pattern traversal" 'BACKUP_FILES_EXCLUDE="../../root"' 600
reject_env "file pattern nested traversal" 'BACKUP_FILES_INCLUDE="site/../../root/*"' 600
reject_env "absolute file pattern" 'BACKUP_FILES_INCLUDE="/srv/www/site/public_html/*"' 600
reject_env "removed BACKUP_EXCLUDE key" 'BACKUP_EXCLUDE="*/cache/*"' 600
reject_env "removed S3 flag" 'S3_VERIFIED_SECURE=1' 600
reject_env "unknown key" 'PATH=/tmp' 600
reject_env "cmd subst" 'BACKUP_DATABASES_INCLUDE="$(touch '"$tmp"'/pwned)"' 600
reject_env "backticks" 'LOG_FILE=`touch '"$tmp"'/pwned`' 600
reject_env "shell line" 'touch '"$tmp"'/pwned' 600
[[ ! -e "$tmp/pwned" ]] || fail "env file executed code"

# Lock: a second run while the lock is held is skipped. Exit stays 0 because
# contention is normal for a cron job; the skip goes to the .skipped log and the
# main log must stay untouched.
rm -f "$tmp/daily-backup.env"
: > "$tmp/backup.log"; rm -f "$tmp/backup.log.skipped"
exec 8>"$tmp/lock"; flock -n 8
rc=0; run_backup || rc=$?
exec 8>&-
assert_eq 0 "$rc" "locked run exit"
assert_contains "$(<"$tmp/backup.log.skipped")" 'run_status=skipped reason=already_running'
assert_eq "" "$(<"$tmp/backup.log")" "locked run must not touch main log"

# Weekly/monthly copies land in BACKUP_DIR and S3 (fake date: Sunday, 1st).
# Every artifact pre-exists as 0644 and must end up 0600 after being replaced:
# secure_copy replaces the file rather than writing through it, so a stale
# permissive mode cannot survive. "old" markers prove the content was replaced.
mkdir "$tmp/datebin"
cat > "$tmp/datebin/date" <<'S'
#!/bin/bash
case "$1" in
  +%w) echo 0 ;;
  +%d) echo 01 ;;
  *) exec /bin/date "$@" ;;
esac
S
chmod +x "$tmp/datebin/date"
rm -f "$tmp/daily-backup.env"
chmod 755 "$tmp/backups"
backup_files=(daily.sql daily.tar.gz daily.sql.tar.gz weekly.sql monthly.sql weekly.tar.gz monthly.tar.gz)
s3_files=(daily.sql.tar.gz weekly.sql.tar.gz monthly.sql.tar.gz daily.tar.gz weekly.tar.gz monthly.tar.gz)
for f in "${backup_files[@]}"; do echo old > "$tmp/backups/$f"; chmod 644 "$tmp/backups/$f"; done
for f in "${s3_files[@]}"; do echo old > "$tmp/s3/$f"; chmod 644 "$tmp/s3/$f"; done
: > "$tmp/backup.log"
run_backup PATH="$tmp/datebin:$tmp/bin:$PATH"
assert_file_mode "$tmp/backups" 700
for f in "${backup_files[@]}"; do
  [[ -f "$tmp/backups/$f" ]] || fail "missing $f in backup dir"
  assert_file_mode "$tmp/backups/$f" 600
  ! grep -qx old "$tmp/backups/$f" || fail "$f was not replaced"
done
for f in "${s3_files[@]}"; do
  [[ -f "$tmp/s3/$f" ]] || fail "missing $f on s3"
  assert_file_mode "$tmp/s3/$f" 600
  ! grep -qx old "$tmp/s3/$f" || fail "s3 $f was not replaced"
done
assert_contains "$(<"$tmp/backup.log")" 'run_status=ok'

# Without an S3 mount directory the offsite stage is disabled, not an error.
rm -rf "$tmp/no-s3"; : > "$tmp/backup.log"; rm -f "$tmp/daily-backup.env"
run_backup S3_MOUNT_POINT="$tmp/no-s3"
assert_contains "$(<"$tmp/backup.log")" 'step=s3 status=disabled reason=no_mount_point'
[[ ! -e "$tmp/no-s3" ]] || fail "s3 stage must not create the mount point"

# Ownership: not root:root (here: not the current user) or a symlink is
# rejected. The stat stub only lies for $FAKE_OWNER_PATH, so the rest of the
# script still sees real metadata for every other file.
mkdir "$tmp/statbin"
cat > "$tmp/statbin/stat" <<'S'
#!/bin/bash
if [[ "$*" == *"%U:%G %a"* && "${!#}" == "$FAKE_OWNER_PATH" ]]; then
  echo "nobody:nogroup ${FAKE_OWNER_MODE:-600}"; exit 0
fi
exec /usr/bin/stat "$@"
S
chmod +x "$tmp/statbin/stat"
printf 'BACKUP_DATABASES_INCLUDE="x"\n' > "$tmp/daily-backup.env"; chmod 600 "$tmp/daily-backup.env"
: > "$tmp/backup.log"; rc=0
run_backup PATH="$tmp/statbin:$tmp/bin:$PATH" FAKE_OWNER_PATH="$tmp/daily-backup.env" || rc=$?
assert_eq 1 "$rc" "env owned by another user: exit"
assert_contains "$(<"$tmp/backup.log")" 'must be owned by'

# A backup dir owned by someone else aborts before mysqldump; the skipped step
# is asserted too so the failure point (not just the exit code) is pinned.
rm -f "$tmp/daily-backup.env"; : > "$tmp/backup.log"; rc=0
run_backup PATH="$tmp/statbin:$tmp/bin:$PATH" FAKE_OWNER_PATH="$tmp/backups" FAKE_OWNER_MODE=700 || rc=$?
assert_eq 1 "$rc" "backup dir owned by another user: exit"
assert_contains "$(<"$tmp/backup.log")" 'step=backup_dir status=error'
assert_contains "$(<"$tmp/backup.log")" 'step=mysqldump status=skipped reason=backup_dir_missing'

# Symlinked env file and symlinked backup dir are both refused. The second case
# also asserts the symlink target stayed empty: "reject" must mean no bytes were
# written through the link.
printf 'BACKUP_DATABASES_INCLUDE="x"\n' > "$tmp/real.env"; chmod 600 "$tmp/real.env"
ln -sf "$tmp/real.env" "$tmp/daily-backup.env"; : > "$tmp/backup.log"; rc=0
run_backup || rc=$?
assert_eq 1 "$rc" "symlinked env file: exit"
assert_contains "$(<"$tmp/backup.log")" 'must not be a symlink'
rm -f "$tmp/daily-backup.env"

mkdir "$tmp/elsewhere"; ln -s "$tmp/elsewhere" "$tmp/linkdir"; : > "$tmp/backup.log"; rc=0
run_backup BACKUP_DIR="$tmp/linkdir" MYSQL_DUMP="$tmp/linkdir/daily.sql" WEB_ARCHIVE="$tmp/linkdir/daily.tar.gz" || rc=$?
assert_eq 1 "$rc" "symlinked backup dir: exit"
assert_eq "" "$(ls -A "$tmp/elsewhere")" "nothing written through symlinked backup dir"

# Lock file that cannot be opened is an error, not "already running": the
# distinction matters for monitoring, because contention is benign while a bad
# lock path means the job will never run. No .skipped log may be produced.
: > "$tmp/backup.log"; rm -f "$tmp/backup.log.skipped"; rc=0
run_backup LOCK_FILE="$tmp/no-such-dir/lock" 2>"$tmp/stderr" || rc=$?
assert_eq 1 "$rc" "lock open failure: exit"
assert_contains "$(<"$tmp/backup.log")" 'run_status=error reason=lock_open_failed'
assert_not_contains "$(<"$tmp/backup.log")" 'already_running'
[[ ! -e "$tmp/backup.log.skipped" ]] || fail "lock open failure reported as contention"
