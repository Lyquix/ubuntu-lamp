#!/usr/bin/env bash
# Version: 6.0.0
# Proves MySQL is provisioned without interactive tools or a password on a command line: sizing derives buffer
# pool, log and connection values from RAM and PHP-FPM capacity (with floors/ceilings), my.cnf is rendered 0640 and
# validated before it replaces the live config, /root/.my.cnf is written atomically 0600, identifiers and passwords
# are validated and quoted, and the hardening SQL replaces mysql_secure_installation.
#
# Needs: bash. mysqld is optional and only used for the --validate-config check; that section is skipped without
# it. No root: config ownership is the invoking user and files live under mktemp.
set -Eeuo pipefail
cd "$(dirname "$0")/.."
. tests/lib.sh
. scripts/lib/24.04/shared/common.sh

tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT

# Render the real template with whatever mysql_sizing just computed, exactly as the installer does.
render() {
  local db_mb=$1 children=$2 out=$3
  mysql_sizing "$db_mb" "$children"
  render_template templates/24.04/mysql/zz-lyquix.cnf.tpl "$out" 0640 \
    INNODB_BUFFER_POOL_SIZE_MB="$INNODB_BUFFER_POOL_SIZE_MB" \
    INNODB_BUFFER_POOL_INSTANCES="$INNODB_BUFFER_POOL_INSTANCES" \
    INNODB_REDO_LOG_CAPACITY_BYTES="$INNODB_REDO_LOG_CAPACITY_BYTES" \
    MAX_CONNECTIONS="$MAX_CONNECTIONS"
}

# Sizing for 512 MB, 2 GB and 8 GB servers (DB budget = 25% of RAM minus 256 MB OS reserve). Each tuple is
# "RAM_MB FPM_children EXPECTED_POOL_MB INSTANCES REDO_MB MAX_CONNECTIONS"; the expected values are computed
# independently here so a change to the formula has to be reflected in the test, not just in the template.
for case in "512 4 128 1 64 50" "2048 20 313 1 78 50" "8192 80 1388 1 347 100"; do
  read -r ram children pool instances redomb maxconn <<<"$case"
  db_mb=$(( (ram - 256) * 25 / 100 ))
  out="$tmp/my-$ram.cnf"
  render "$db_mb" "$children" "$out"
  cnf=$(<"$out")
  assert_contains "$cnf" "innodb_buffer_pool_size         = ${pool}M"
  assert_contains "$cnf" "innodb_buffer_pool_instances    = $instances"
  assert_contains "$cnf" "innodb_redo_log_capacity        = $(( redomb * 2 * 1024 * 1024 ))"
  assert_contains "$cnf" "max_connections                 = $maxconn"
  assert_contains "$cnf" 'max_connect_errors              = 100'
  assert_contains "$cnf" 'mysqlx                          = 0'
  assert_contains "$cnf" 'local_infile                    = 0'
  assert_contains "$cnf" 'tmpdir                          = /var/lib/mysql/tmp'
  assert_contains "$cnf" 'innodb_flush_log_at_trx_commit  = 0'
  assert_contains "$cnf" 'disable_log_bin                 = 1'
  assert_not_contains "$cnf" '{{'
  assert_file_mode "$out" 640
done

# Clamping: a huge host must not allocate more than 8 GB to the buffer pool or 1024 MB per redo log, and a
# tiny one still gets usable minimums (128 MB pool, 64 MB redo log, 50 connections).
mysql_sizing 100000 500
assert_eq 8192 "$INNODB_BUFFER_POOL_SIZE_MB" "buffer pool ceiling"
assert_eq 8 "$INNODB_BUFFER_POOL_INSTANCES" "pool instances"
assert_eq 1024 "$INNODB_REDO_LOG_CAPACITY_MB" "redo log ceiling"
assert_eq $(( 1024 * 2 * 1024 * 1024 )) "$INNODB_REDO_LOG_CAPACITY_BYTES" "redo capacity ceiling"
assert_eq 200 "$MAX_CONNECTIONS" "max_connections ceiling"
mysql_sizing 0 1
assert_eq 128 "$INNODB_BUFFER_POOL_SIZE_MB" "buffer pool floor"
assert_eq 64 "$INNODB_REDO_LOG_CAPACITY_MB" "redo log floor"
assert_eq $(( 64 * 2 * 1024 * 1024 )) "$INNODB_REDO_LOG_CAPACITY_BYTES" "redo capacity floor"
assert_eq 50 "$MAX_CONNECTIONS" "max_connections floor"

# The shared mysql module renders the template with the computed values, creates the tmpdir and validates the
# config at its final path, restoring the previous file on failure. These static checks pin the connection between
# the sizing function and the files/commands that consume it.
script=$(<scripts/lib/24.04/setup/main.sh)
mysql_module=$(<scripts/lib/24.04/setup/mysql.sh)
sites_module=$(<scripts/lib/24.04/setup/sites.sh)
assert_contains "$script" 'mysql_apply_fresh || die "MySQL configuration is invalid, the previous configuration was kept"'
assert_contains "$mysql_module" 'mysql_sizing "$DB_MB" "$PM_MAX_CHILDREN"'
assert_contains "$mysql_module" '$TEMPLATE_DIR/mysql/zz-lyquix.cnf.tpl'
# The drop-in must live in the later include directory with a name that sorts after mysqld.cnf, otherwise the
# stock configuration loads afterward and overrides matching keys.
assert_contains "$mysql_module" 'MYSQL_CONF:=/etc/mysql/mysql.conf.d/zz-lyquix.cnf'
assert_not_contains "$mysql_module" 'MYSQL_CONF:=/etc/mysql/conf.d/lyquix.cnf'
assert_not_contains "$mysql_module" 'mysqld.cnf.orig'
assert_contains "$mysql_module" 'MYSQL_TMPDIR:=/var/lib/mysql/tmp'
assert_contains "$mysql_module" 'install -d -m 0700 -o "$tmp_user" -g "$tmp_group" "$MYSQL_TMPDIR"'
# mysqld --validate-config reads tmpdir from the rendered drop-in, so the directory must exist before validation.
tmpdir_line=$(grep -nF 'install -d -m 0700 -o "$tmp_user" -g "$tmp_group" "$MYSQL_TMPDIR"' "$PWD/scripts/lib/24.04/setup/mysql.sh" | head -n 1 | cut -d: -f1)
validate_line=$(grep -nF 'engine_validate_command "mysqld --validate-config" mysqld --validate-config' "$PWD/scripts/lib/24.04/setup/mysql.sh" | head -n 1 | cut -d: -f1)
[[ -n "$tmpdir_line" && -n "$validate_line" && "$tmpdir_line" -lt "$validate_line" ]] \
  || fail "MYSQL_TMPDIR must be created before mysqld --validate-config"
assert_not_contains "$script$mysql_module" 'mysql-tmp'
assert_contains "$mysql_module" 'engine_manage_file "$MYSQL_CONF" "$tmp/zz-lyquix.cnf" 0640 "$conf_user" "$conf_group" template'
assert_contains "$mysql_module" 'engine_validate_command "mysqld --validate-config" mysqld --validate-config'
assert_contains "$mysql_module" 'MySQL configuration is invalid, the previous configuration was kept'
assert_contains "$mysql_module" '_mysql_restore_config "$snapdir"'
assert_contains "$mysql_module" 'write_mysql_cnf "$MYSQL_CNF" "$mysqlrootpsw"'
assert_contains "$mysql_module" 'INNODB_REDO_LOG_CAPACITY_BYTES="$INNODB_REDO_LOG_CAPACITY_BYTES"'
assert_not_contains "$script$mysql_module" 'INNODB_LOG_FILE_SIZE_MB'
assert_not_contains "$script$mysql_module" 'innodb_log_file_size'
# MySQL 8.4 disables mysql_native_password by default, and Ubuntu leaves root on auth_socket. Name
# caching_sha2_password explicitly so root switches to a password on both releases.
assert_contains "$mysql_module" "ALTER USER 'root'@'localhost' IDENTIFIED WITH caching_sha2_password BY"
assert_not_contains "$script$mysql_module" 'IDENTIFIED WITH mysql_native_password'
assert_contains "$mysql_module" 'LimitNOFILE=65535'
# The prompt and validator accept 32-character names; a stale "max 16" would reject valid input.
if grep -nE 'max 16' scripts/lib/24.04/setup/main.sh scripts/sbin/24.04/site-setup.sh scripts/sbin/24.04/secrets-update.sh; then fail "username prompt must say max 32"; fi
# The installer must not download a my.cnf; the config is generated and validated locally.
assert_not_contains "$script" 'gist.github.com'

# No password in argv: no -p flag, no MYSQL_PWD, root uses /root/.my.cnf. Command-line passwords are visible to
# every local user through ps/proc, so this is a hard rule for all three scripts.
for f in scripts/lib/24.04/setup/main.sh scripts/sbin/24.04/site-setup.sh scripts/sbin/24.04/secrets-update.sh; do
  if grep -nE 'mysql[a-z]*( .*)? -p("|'"'"'|\$|[A-Za-z0-9])|--password|MYSQL_PWD|mysql -u root -p' "$f"; then fail "password on a command line in $f"; fi
  if grep -nE 'mysqlrootpsw' "$f" | grep -vE 'read -rsp|ask_password|validate_password_chars|sql_str|write_mysql_cnf|unset mysqlrootpsw'; then fail "root password reused in $f"; fi
done
assert_contains "$(<scripts/sbin/24.04/site-setup.sh)" 'mysql --defaults-extra-file="$MYSQL_CNF"'
assert_contains "$mysql_module" 'mysql --defaults-extra-file="${MYSQL_CNF:-/root/.my.cnf}"'
assert_contains "$script" 'MYSQL_CNF=/root/.my.cnf'

# GRANT is unchanged: ALL PRIVILEGES on the one database, identifiers backtick-quoted
provision_sql=$(sed -n '/^mysql_site_provision_sql() {/,/^}/p' scripts/lib/24.04/setup/mysql.sh)
assert_contains "$provision_sql" 'GRANT ALL PRIVILEGES ON \`${dbnames[$env]}\`.* TO '\''${dbusers[$env]}'\''@'\''${account_host}'\'';' 
# Reruns: the database and user may already exist; the user's password is reset to the entered one. CREATE without
# IF NOT EXISTS would abort the whole install on the second run; the ALTER is what handles an existing user.
assert_contains "$provision_sql" 'CREATE DATABASE IF NOT EXISTS \`${dbnames[$env]}\`;' 
assert_contains "$provision_sql" "CREATE USER IF NOT EXISTS '\${dbusers[\$env]}'@'\${account_host}' IDENTIFIED BY"
assert_contains "$provision_sql" "ALTER USER '\${dbusers[\$env]}'@'\${account_host}' IDENTIFIED BY"
if grep -nE 'CREATE (DATABASE|USER) [^I]' scripts/lib/24.04/setup/mysql.sh scripts/sbin/24.04/site-setup.sh; then fail "CREATE without IF NOT EXISTS aborts a rerun"; fi
# A rerun authenticates root with /root/.my.cnf (root has a password after the first run), a fresh server through the socket
assert_not_contains "$script" 'MYSQL_ROOT_ARGS'
assert_contains "$mysql_module" 'mysql -u root <<SQL'

# mysql_secure_installation is replaced by the same statements, run without prompts through /root/.my.cnf. The
# package's interactive tool cannot run unattended, and its exact questions change between versions; the SQL is
# stable and testable.
if grep -nE '^[^#]*mysql_secure_installation' scripts/lib/24.04/setup/main.sh scripts/lib/24.04/setup/mysql.sh; then fail "interactive mysql_secure_installation still called"; fi
assert_contains "$mysql_module" 'mysql_secure_sql | mysql --defaults-extra-file="$MYSQL_CNF"'
secure_sql=$(mysql_secure_sql)
assert_contains "$secure_sql" "DELETE FROM mysql.user WHERE User='';"
assert_contains "$secure_sql" "DELETE FROM mysql.user WHERE User='root' AND Host NOT IN ('localhost', '127.0.0.1', '::1');"
assert_contains "$secure_sql" "DROP DATABASE IF EXISTS test;"
assert_contains "$secure_sql" "DELETE FROM mysql.db WHERE Db='test' OR Db='test\\\\_%';"
assert_eq 'FLUSH PRIVILEGES;' "$(tail -n 1 <<<"$secure_sql")" "privileges reloaded last"
# Ordering: the secure SQL authenticates through /root/.my.cnf, so the file must be written first. Comparing the
# line numbers is enough because both calls are in the same top-level section.
secure_line=$(grep -n 'mysql_secure_sql | mysql' scripts/lib/24.04/setup/mysql.sh | cut -d: -f1)
cnf_line=$(grep -n 'write_mysql_cnf "$MYSQL_CNF" "$mysqlrootpsw"' scripts/lib/24.04/setup/mysql.sh | cut -d: -f1)
(( cnf_line < secure_line )) || fail "secure SQL must run after /root/.my.cnf is written"
if grep -nE 'GRANT (ALL |.*\*\.\*|.*WITH GRANT)' scripts/lib/24.04/setup/main.sh scripts/sbin/24.04/site-setup.sh scripts/sbin/24.04/secrets-update.sh | grep -v 'GRANT ALL PRIVILEGES ON \\`'; then fail "GRANT changed"; fi

# Input validation. Identifiers reject shell/SQL metacharacters; passwords reject quote, backslash and whitespace
# because those break either the single-quoted SQL literal or the double-quoted .my.cnf value.
assert_exit_code 0 validate_db_identifier "my_db1"
assert_exit_code 1 validate_db_identifier 'db`; DROP DATABASE x; --'
assert_exit_code 1 validate_db_username "user'name"
assert_exit_code 1 validate_db_username ""
assert_exit_code 0 validate_password_chars 'p@ss"w0rd#1 $x`y`'
assert_exit_code 1 validate_password_chars "pa'ss"
assert_exit_code 1 validate_password_chars 'pa\ss'
assert_exit_code 1 validate_password_chars ""
assert_exit_code 1 validate_password_chars $'bad\npass'
assert_exit_code 1 validate_password_chars $'bad\tpass'

# Quoting helpers: a single quote must be backslash-escaped in SQL, and both quote and backslash in the option
# file; otherwise a password would terminate the literal/value and change the statement.
assert_eq "'x'" "'$(sql_str x)'" "sql_str plain"
assert_eq "a\\'b\\\\c" "$(sql_str "a'b\\c")" "sql_str escapes quote and backslash"
assert_eq '"a\"b\\c#d"' "$(cnf_quote 'a"b\c#d')" "cnf_quote escapes quote and backslash"

# secure_mysql_cnf enforces 0600 + owner, refuses missing files and symlinks (a link could chmod an unrelated
# file), and fails when chmod/chown are impossible. Running as root is the one case where chown to root:root
# succeeds, so that particular assertion is skipped there.
me="$(id -un):$(id -gn)"
MYSQL_CNF_OWNER=$me
cnf="$tmp/.my.cnf"; printf '[client]\n' >"$cnf"; chmod 644 "$cnf"
secure_mysql_cnf "$cnf" "$me"
assert_file_mode "$cnf" 600
ln -s "$cnf" "$tmp/link.cnf"
assert_exit_code 1 secure_mysql_cnf "$tmp/link.cnf" "$me"
assert_exit_code 1 secure_mysql_cnf "$tmp/missing.cnf" "$me"
if [[ "$(id -u)" -ne 0 ]]; then
  assert_exit_code 1 secure_mysql_cnf "$cnf" root:root
fi
assert_exit_code 1 secure_mysql_cnf "$cnf" "nosuchuser:nosuchgroup"

# write_mysql_cnf: atomic 0600 write, refuses symlinks/directories, no leftover temp files. The password includes
# a quote and a # to prove it is quoted for the option-file parser, and it is passed as an argument (not stdin) at
# this level; the invariant is that it never reaches a mysql command line, which the static checks above cover.
home="$tmp/home"; mkdir "$home"
write_mysql_cnf "$home/.my.cnf" 'pa"ss#word 1' "$me"
assert_file_mode "$home/.my.cnf" 600
assert_eq "$me" "$(stat -c '%U:%G' "$home/.my.cnf")" "my.cnf owner"
assert_contains "$(<"$home/.my.cnf")" 'password="pa\"ss#word 1"'
assert_eq 3 "$(grep -c '^password=' "$home/.my.cnf")" "three client sections"
[[ -z "$(find "$home" -name '.my.cnf.*')" ]] || fail "temp file left behind"
# overwrite keeps 0600 and replaces content
write_mysql_cnf "$home/.my.cnf" 'second' "$me"
assert_contains "$(<"$home/.my.cnf")" 'password="second"'
assert_file_mode "$home/.my.cnf" 600
# a symlink target is refused and not followed
victim="$tmp/victim"; printf 'keep\n' >"$victim"
ln -s "$victim" "$home/link.my.cnf"
assert_exit_code 1 write_mysql_cnf "$home/link.my.cnf" 'x' "$me"
assert_eq keep "$(<"$victim")" "symlink target untouched"
mkdir "$home/dir.my.cnf"
assert_exit_code 1 write_mysql_cnf "$home/dir.my.cnf" 'x' "$me"
# chown failure: nothing is installed, no temp file left
rm -f "$home/.my.cnf"
assert_exit_code 1 write_mysql_cnf "$home/.my.cnf" 'x' "nosuchuser:nosuchgroup"
[[ ! -e "$home/.my.cnf" ]] || fail "file installed despite chown failure"
[[ -z "$(find "$home" -name '.my.cnf.*')" ]] || fail "temp file left after failure"
assert_exit_code 1 write_mysql_cnf "$tmp/nodir/.my.cnf" 'x' "$me"

# write_mysql_cnf honors a non-local host/port/user in every client section, and rejects values that could add
# option-file lines or are not a host/port/user at all.
write_mysql_cnf "$tmp/remote.cnf" 'secret' "$me" db.example.com 3307 admin
remote_cnf=$(<"$tmp/remote.cnf")
assert_contains "$remote_cnf" 'host=db.example.com'
assert_contains "$remote_cnf" 'port=3307'
assert_contains "$remote_cnf" 'user=admin'
assert_not_contains "$remote_cnf" 'host=localhost'
assert_eq 3 "$(grep -c '^host=db.example.com$' "$tmp/remote.cnf")" "remote host in all three sections"
assert_file_mode "$tmp/remote.cnf" 600
write_mysql_cnf "$tmp/local.cnf" 'secret' "$me"
assert_contains "$(<"$tmp/local.cnf")" $'host=localhost\nport=3306\nuser=root'
assert_exit_code 1 write_mysql_cnf "$tmp/bad.cnf" 'x' "$me" $'db\nuser=evil' 3306 root
assert_exit_code 1 write_mysql_cnf "$tmp/bad.cnf" 'x' "$me" db.example.com 33x06 root
assert_exit_code 1 write_mysql_cnf "$tmp/bad.cnf" 'x' "$me" db.example.com 3306 'ad min'
# Ports outside 1-65535 are rejected, not only non-numeric ones
for port in 0 65536 99999; do assert_exit_code 1 write_mysql_cnf "$tmp/bad.cnf" 'x' "$me" db.example.com "$port" root; done
for port in 1 3306 65535; do assert_exit_code 0 valid_tcp_port "$port"; done
for port in 0 00000 65536 99999 123456 '' 33x06 -1; do assert_exit_code 1 valid_tcp_port "$port"; done
# The installer checks the entered port the same way and keeps the default in its canonical form
assert_contains "$mysql_module" 'valid_tcp_port "$MYSQL_PORT"'
assert_contains "$mysql_module" 'MYSQL_PORT=$((10#$MYSQL_PORT))'
[[ ! -e "$tmp/bad.cnf" ]] || fail "invalid connection details still produced a file"

# External mode: only the client is installed, the connection details are prompted, and the server-only steps
# (server package, sizing, systemd override, secure SQL, restart) sit inside the INSTALL_MYSQL branch. The package
# arrays are defined once in the shared packages module.
packages_sh=$(<scripts/lib/24.04/setup/packages.sh)
assert_contains "$packages_sh" 'PACKAGES_MYSQL_CLIENT=("mysql-client")'
assert_contains "$packages_sh" 'PACKAGES_MYSQL_SERVER=("mysql-server")'
assert_contains "$script" 'if (( INSTALL_MYSQL )); then'
assert_contains "$script" 'packages_install_missing "${PACKAGES_MYSQL_CLIENT[@]}"'
assert_contains "$mysql_module" 'mysql_secure_sql'
assert_contains "$mysql_module" 'ask_nonempty "MySQL host: " MYSQL_HOST'
assert_contains "$mysql_module" '"$MYSQL_HOST" "$MYSQL_PORT" "$MYSQL_ADMIN_USER"'
for server_only in 'PACKAGES_MYSQL_SERVER[@]' 'mysql_initialize_root_credentials || die' 'mysql_apply_fresh || die "MySQL configuration is invalid' 'service mysql restart'; do
  line=$(grep -nF "$server_only" scripts/lib/24.04/setup/main.sh | head -1 | cut -d: -f1)
  [[ -n "$line" ]] || fail "missing server step: $server_only"
  branch=$(awk -v n="$line" 'NR<=n && /^(if \(\( INSTALL_MYSQL \)\); then|else|fi)$/ {last=$0} END {print last}' scripts/lib/24.04/setup/main.sh)
  assert_eq 'if (( INSTALL_MYSQL )); then' "$branch" "[$server_only] only runs for a local server"
done
for server_only in 'mysql_sizing "$DB_MB" "$PM_MAX_CHILDREN"' 'mysqld --validate-config' 'systemctl restart "$MYSQL_SERVICE"' 'MYSQL_TMPDIR:=/var/lib/mysql/tmp'; do
  assert_contains "$mysql_module" "$server_only"
done
assert_contains "$mysql_module" 'if [[ "${MYSQL_MODE:-local}" == local ]]; then'

# Application accounts follow MYSQL_ACCOUNT_HOST; wp-secrets.php uses mysql_db_host_value from MYSQL_HOST/MYSQL_PORT.
# Both default to localhost for the local server, and external mode derives them from the prompts.
assert_contains "$script" 'MYSQL_ACCOUNT_HOST="localhost"'
assert_contains "$mysql_module" 'MYSQL_ACCOUNT_HOST="%"'
assert_not_contains "$script" 'Host the web server connects from'
assert_contains "$sites_module" 'SITE_ENV_DBHOST["$group:$env"]=$host'
for env_name in PRODUCTION STAGING DEVELOPMENT; do
  assert_contains "$sites_module" "${env_name}_DBHOST="
done
assert_contains "$provision_sql" "'\${dbusers[\$env]}'@'\${account_host}'"
assert_not_contains "$provision_sql" "@'localhost'"
ext_block=$(sed -n '/^else$/,/^fi$/p' scripts/lib/24.04/setup/main.sh | sed -n '/External server/,$p')
assert_not_contains "$ext_block" 'MYSQL_HOST=localhost'
assert_not_contains "$ext_block" 'MYSQL_ACCOUNT_HOST=localhost'
assert_not_contains "$ext_block" 'PACKAGES_MYSQL_SERVER'

# mysql_cnf_host reads the [client] host of an option file without sourcing it; no host line means localhost.
printf '[mysqldump]\nhost=other\n[client]\nuser=root\nhost = "db.example.com"\n' >"$tmp/host.cnf"
assert_eq db.example.com "$(mysql_cnf_host "$tmp/host.cnf")" "client host"
printf '[client]\nuser=root\n' >"$tmp/nohost.cnf"
assert_eq localhost "$(mysql_cnf_host "$tmp/nohost.cnf")" "no host means localhost"
assert_eq localhost "$(mysql_cnf_host "$tmp/local.cnf")" "write_mysql_cnf local host"
assert_eq db.example.com "$(mysql_cnf_host "$tmp/remote.cnf")" "write_mysql_cnf remote host"
printf '[client]\nhost=$(touch %s/pwned)\n' "$tmp" >"$tmp/evil.cnf"
mysql_cnf_host "$tmp/evil.cnf" >/dev/null; [[ ! -e "$tmp/pwned" ]] || fail "mysql_cnf_host executed file content"
assert_exit_code 1 mysql_cnf_host "$tmp/absent.cnf"
ln -s "$tmp/host.cnf" "$tmp/link-host.cnf"; assert_exit_code 1 mysql_cnf_host "$tmp/link-host.cnf"
for h in localhost 127.0.0.1 ::1; do assert_exit_code 0 mysql_host_is_local "$h"; done
for h in db.example.com 10.0.0.5 localhost.example.com ''; do assert_exit_code 1 mysql_host_is_local "$h"; done
# The installer is fresh-only: local root authenticates over the socket and no existing option file is reused.
assert_not_contains "$script" 'MYSQL_CNF_HOST'
assert_not_contains "$script" 'MYSQL_MODE_SWITCH'
assert_not_contains "$script" 'backup_mysql_cnf'
assert_contains "$mysql_module" 'mysql -u root <<SQL'

# features.env: CONFIGURE_WORDPRESS only, 0600, parsed rather than sourced, WordPress when absent, unsafe or
# unexpected content is an error that changes nothing.
envdir="$tmp/etc-lyquix"; mkdir -p "$envdir"
fenv="$envdir/features.env"
write_features_env "$fenv" 0 "$me"
assert_file_mode "$fenv" 600
assert_eq 'CONFIGURE_WORDPRESS=0' "$(<"$fenv")" "features.env content"
load_features_env "$fenv"; assert_eq 0 "$CONFIGURE_WORDPRESS" "features.env loaded"
write_features_env "$fenv" 1 "$me"; load_features_env "$fenv"; assert_eq 1 "$CONFIGURE_WORDPRESS" "features.env rewritten"
load_features_env "$tmp/absent-features.env"; assert_eq 1 "$CONFIGURE_WORDPRESS" "missing features.env means WordPress"
assert_exit_code 1 write_features_env "$fenv" 2 "$me"
assert_eq 'CONFIGURE_WORDPRESS=1' "$(<"$fenv")" "invalid write left features.env intact"
CONFIGURE_WORDPRESS=keep
chmod 644 "$fenv"; assert_exit_code 1 load_features_env "$fenv"; chmod 600 "$fenv"
printf 'CONFIGURE_WORDPRESS=1\nX=$(touch %s/pwned)\n' "$tmp" >"$fenv"; assert_exit_code 1 load_features_env "$fenv"
printf 'CONFIGURE_WORDPRESS=yes\n' >"$fenv"; assert_exit_code 1 load_features_env "$fenv"
printf '# empty\n' >"$fenv"; assert_exit_code 1 load_features_env "$fenv"
assert_eq keep "$CONFIGURE_WORDPRESS" "failed features.env loads change nothing"
[[ ! -e "$tmp/pwned" ]] || fail "features.env content was executed"
rm -f "$fenv"; ln -s "$tmp/victim" "$fenv"
assert_exit_code 1 write_features_env "$fenv" 1 "$me"
rm -f "$fenv"
# The installer writes it in the WordPress stage, next to the prompt.
wp_stage=$(grep -n '^#   STAGE 9 - WORDPRESS AND DEPLOY' scripts/lib/24.04/setup/main.sh | cut -d: -f1)
feat_line=$(grep -n '^write_features_env /etc/lyquix/features.env' scripts/lib/24.04/setup/main.sh | cut -d: -f1)
[[ -n "$feat_line" ]] && (( wp_stage < feat_line )) || fail "features.env must be written in the WordPress stage"

# activate_mysql_config installs the new config at its final path before validating it. validator_ok checks the
# expected intermediate state; validator_bad and the chown failure exercise the removal path.
etc="$tmp/etc"; mkdir -p "$etc"
render "$(( (2048 - 256) * 25 / 100 ))" 20 "$etc/lyquix.cnf.new"
validator_ok() { [[ -f "$etc/lyquix.cnf" ]]; }
validator_bad() { return 1; }
cp "$etc/lyquix.cnf.new" "$etc/staged.keep"
activate_mysql_config "$etc/lyquix.cnf.new" "$etc/lyquix.cnf" "$me" validator_ok
assert_file_mode "$etc/lyquix.cnf" 640
cmp -s "$etc/staged.keep" "$etc/lyquix.cnf" || fail "installed config differs from staged"
# failure on a fresh install: the new file is removed and nothing is left behind
rm -f "$etc/lyquix.cnf"; cp "$etc/staged.keep" "$etc/lyquix.cnf.new"
assert_exit_code 1 activate_mysql_config "$etc/lyquix.cnf.new" "$etc/lyquix.cnf" "$me" validator_bad
[[ ! -e "$etc/lyquix.cnf" ]] || fail "failed install left the new config behind"
# chown failure counts as failure and removes the new file. A config owned by the wrong user would be unreadable
# to mysqld, so the helper must treat it exactly like a rejected validation instead of reporting success.
cp "$etc/staged.keep" "$etc/lyquix.cnf.new"
assert_exit_code 1 activate_mysql_config "$etc/lyquix.cnf.new" "$etc/lyquix.cnf" "nosuchuser:nosuchgroup" validator_ok
[[ ! -e "$etc/lyquix.cnf" ]] || fail "chown failure left the new config behind"

# The rendered configuration passes mysqld --validate-config (MYSQLD may point at a mysqld outside PATH, e.g. a
# dpkg -x of mysql-server-core-8.0 with LD_LIBRARY_PATH set). Paths that only exist on a server are overridden.
mysqld_bin=${MYSQLD:-$(command -v mysqld || true)}
if [[ -n "$mysqld_bin" && -x "$mysqld_bin" ]]; then
  vdir="$tmp/validate"; mkdir -p "$vdir/files" "$vdir/tmp" "$vdir/data"
  validate() { "$mysqld_bin" --defaults-file="$1" --secure-file-priv="$vdir/files" --tmpdir="$vdir/tmp" --datadir="$vdir/data" --validate-config >"$vdir/out" 2>&1; }
  for case in "512 4" "2048 20" "8192 80" "65536 400"; do
    read -r ram children <<<"$case"
    render "$(( (ram - 256) * 25 / 100 ))" "$children" "$vdir/my-$ram.cnf"
    validate "$vdir/my-$ram.cnf" || fail "mysqld --validate-config rejected the rendered config for $ram MB: $(<"$vdir/out")"
  done
  # Control: the validator really rejects a bad option. Without this, a mysqld that exits 0 for everything (or a
  # typo in the invocation) would make all the cases above pass for the wrong reason.
  { cat "$vdir/my-2048.cnf"; printf '[mysqld]\nlyquix_bogus_option = 1\n'; } >"$vdir/bad.cnf"
  if validate "$vdir/bad.cnf"; then fail "mysqld --validate-config accepted an unknown option"; fi
  echo "ok: mysqld --validate-config ($("$mysqld_bin" --version 2>/dev/null | head -n 1))"
else
  skip_part "mysqld not installed (set MYSQLD), mysqld --validate-config not run"
fi

printf 'ok: mysql\n'
