#!/usr/bin/env bash
# shellcheck shell=bash
# Version: 6.0.0
# MySQL setup module for the setup/update flow. Sourced, never executed.
#
# Local mode renders the memory-sized zz-lyquix.cnf drop-in from DB_MB and
# PM_MAX_CHILDREN, validates it with mysqld --validate-config (restoring the
# previous configuration on failure), installs the systemd override and manages
# the tmpdir and service. External mode never touches local server files: it
# only requires and validates /root/.my.cnf and the client connection.

# Entry-point guard: executable entry points set LYQUIX_ENTRYPOINT=1 before sourcing libraries.
if [[ "${BASH_SOURCE[0]}" == "$0" || "${LYQUIX_ENTRYPOINT:-}" != 1 ]]; then
  echo "ERROR: ${BASH_SOURCE[0]##*/} is a library and must be sourced from a Lyquix entry point" >&2
  exit 1
fi

_mysql_script_dir=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
if ! declare -F log_msg >/dev/null 2>&1; then
  for _mysql_dep in "$_mysql_script_dir/../shared/common.sh" "$_mysql_script_dir/../../24.04/shared/common.sh"; do
    if [[ -f "$_mysql_dep" ]]; then
      # shellcheck source=../shared/common.sh
      . "$_mysql_dep"
      break
    fi
  done
fi
if ! declare -F engine_manage_file >/dev/null 2>&1; then
  for _mysql_dep in "$_mysql_script_dir/../shared/engine.sh" "$_mysql_script_dir/../../24.04/shared/engine.sh"; do
    if [[ -f "$_mysql_dep" ]]; then
      # shellcheck source=../shared/engine.sh
      . "$_mysql_dep"
      break
    fi
  done
fi
unset _mysql_script_dir _mysql_dep

: "${MYSQL_MODE:=local}"
: "${TEMPLATE_DIR:=/usr/local/lib/lyquix/templates}"
: "${MYSQL_CONF:=/etc/mysql/mysql.conf.d/zz-lyquix.cnf}"
: "${MYSQL_TMPDIR:=/var/lib/mysql/tmp}"
: "${MYSQL_SYSTEMD_OVERRIDE:=/etc/systemd/system/mysql.service.d/override.conf}"
: "${MYSQL_CNF:=/root/.my.cnf}"
: "${MYSQL_CONF_OWNER:=root:mysql}"
: "${MYSQL_TMP_OWNER:=mysql:mysql}"
: "${MYSQL_DIR_OWNER:=root:root}"
: "${MYSQL_SYSTEMD_OWNER:=root:root}"
: "${MYSQL_SERVICE:=mysql}"
: "${MYSQL_CNF_OWNER:=root:root}"
: "${ENGINE_DRY_RUN:=1}"

# Print the user component of OWNER[:GROUP] (the whole value when there is no colon).
_mysql_owner_user() { # OWNER[:GROUP]
  local owner=$1
  printf '%s' "${owner%%:*}"
}
# Print the group component of OWNER[:GROUP] (defaults to the user when no colon).
_mysql_owner_group() { # OWNER[:GROUP]
  local owner=$1
  if [[ "$owner" == *:* ]]; then printf '%s' "${owner#*:}"; else printf '%s' "${owner%%:*}"; fi
}

# _mysql_enforce_attributes PATH MODE OWNER
# Repair mode and owner drift even when the file content already matches.
_mysql_enforce_attributes() {
  local path=$1 mode=$2 owner=$3 actual_mode actual_owner user group
  [[ -e "$path" && ! -L "$path" ]] || { log_error "mysql: missing $path"; return 1; }
  actual_mode=$(stat -c '%a' "$path") || return 1
  if [[ "$actual_mode" != "${mode#0}" ]]; then chmod "$mode" "$path" || return 1; fi
  actual_owner=$(stat -c '%U:%G' "$path") || return 1
  if [[ "$actual_owner" != "$owner" ]]; then
    user=$(_mysql_owner_user "$owner")
    group=$(_mysql_owner_group "$owner")
    chown "$user:$group" "$path" || return 1
  fi
  return 0
}

# Validate MYSQL_MODE is local or external.
_mysql_mode_valid() {
  case "${MYSQL_MODE:-}" in
  local | external) return 0 ;;
  *)
    log_error "mysql: MYSQL_MODE must be local or external"
    return 1
    ;;
  esac
}

# Validate DB_MB and PM_MAX_CHILDREN are present and numeric (children >= 1) for local mode.
_mysql_require_local_inputs() {
  local db_mb=${DB_MB:-} pm=${PM_MAX_CHILDREN:-}
  [[ "$db_mb" =~ ^[0-9]+$ ]] || {
    log_error "mysql: DB_MB is required for local mode"
    return 1
  }
  [[ "$pm" =~ ^[0-9]+$ && "$pm" -ge 1 ]] || {
    log_error "mysql: PM_MAX_CHILDREN is required for local mode"
    return 1
  }
  return 0
}

# --- Shared site credential / provisioning helpers -----------------------------------------
# Used by lamp-ubuntu.sh, site-setup.sh and secrets-update.sh so the prompt
# validation, SQL statements and MySQL client handling have one implementation.

# mysql_ask_site_credentials
# Prompt for the database name, user and password of production, staging and
# development, filling the caller's dbnames/dbusers/dbpasss associative arrays.
# Invalid input re-prompts through the shared validators.
mysql_ask_site_credentials() {
  local env suffix
  for env in production staging development; do
    case "$env" in
    staging) suffix="_stg" ;;
    development) suffix="_dev" ;;
    *) suffix="" ;;
    esac
    printf '\nPlease set name for the %s database, user and password\n' "$env"
    ask_db_identifier "${env^} database name (recommended: use domain without TLD${suffix:+ followed by $suffix}): " dbnames[$env]
    ask_db_username "${env^} database user (recommended: use same as database name): " dbusers[$env]
    ask_password "${env^} database password: " dbpasss[$env]
  done
  return 0
}

# mysql_site_provision_sql ENV
# Print the idempotent SQL that creates/preserves the environment database and
# application user and sets the entered password, restricted to that database.
# Reads dbnames, dbusers, dbpasss and MYSQL_ACCOUNT_HOST. Credentials are
# escaped with sql_str so the output can be piped to mysql through stdin.
mysql_site_provision_sql() {
  local env=${1:-} account_host=${MYSQL_ACCOUNT_HOST:-}
  [[ -n "$env" && -n "${dbnames[$env]:-}" && -n "${dbusers[$env]:-}" && -n "${dbpasss[$env]:-}" ]] || {
    log_error "mysql_site_provision_sql: missing database credentials for '${env:-}'"
    return 1
  }
  [[ -n "$account_host" ]] || {
    log_error "mysql_site_provision_sql: MYSQL_ACCOUNT_HOST is required"
    return 1
  }
  cat <<SQL
CREATE DATABASE IF NOT EXISTS \`${dbnames[$env]}\`;
CREATE USER IF NOT EXISTS '${dbusers[$env]}'@'${account_host}' IDENTIFIED BY '$(sql_str "${dbpasss[$env]}")';
ALTER USER '${dbusers[$env]}'@'${account_host}' IDENTIFIED BY '$(sql_str "${dbpasss[$env]}")';
GRANT ALL PRIVILEGES ON \`${dbnames[$env]}\`.* TO '${dbusers[$env]}'@'${account_host}';
SQL
}

# mysql_site_provision_database ENV
# Execute mysql_site_provision_sql ENV through the caller's mysql_root helper
# when defined (site-setup.sh/tests) or `mysql --defaults-extra-file=$MYSQL_CNF`.
# The SQL travels on stdin, never in argv; returns the client status.
mysql_site_provision_database() {
  local env=${1:-} sql
  sql=$(mysql_site_provision_sql "$env") || return 1
  log_msg "Create database ${dbnames[$env]}, user ${dbusers[$env]} and grant privileges..."
  if declare -F mysql_root >/dev/null 2>&1; then
    mysql_root <<<"$sql"
  else
    mysql --defaults-extra-file="${MYSQL_CNF:-/root/.my.cnf}" <<<"$sql"
  fi
}

# mysql_site_alter_user USER PASSWORD
# Change USER@MYSQL_ACCOUNT_HOST's password through MYSQL_CNF with the ALTER
# USER statement on stdin. MySQL stderr is captured because it can echo the
# statement (including the password); only the numeric error code is logged.
# Returns 0 on success, 1 on failure.
mysql_site_alter_user() {
  local user=${1:-} pass=${2:-} account_host=${MYSQL_ACCOUNT_HOST:-localhost}
  local err="" rc=0 code
  [[ -n "$user" ]] || { log_error "mysql_site_alter_user: user is required"; return 1; }
  err=$(mysql --defaults-extra-file="${MYSQL_CNF:-/root/.my.cnf}" 2>&1 >/dev/null <<EOF
ALTER USER '$(sql_str "$user")'@'$(sql_str "$account_host")' IDENTIFIED BY '$(sql_str "$pass")';
EOF
  ) || rc=$?
  if (( rc != 0 )); then
    code=$(grep -oE -m1 'ERROR [0-9]+' <<<"$err" || true)
    log_error "MySQL ALTER USER failed (${code:-no error code}, MySQL output suppressed)"
    return 1
  fi
  return 0
}

# mysql_initialize_root_credentials_value PASSWORD
# Noninteractive local root setup for callers that already hold the new root
# password (migration provisioning): switch root@localhost to
# caching_sha2_password, write MYSQL_CNF atomically and run mysql_secure_sql
# through that option file. The password stays out of argv and logs and the
# local copy is unset immediately after the option file is written.
mysql_initialize_root_credentials_value() { # PASSWORD
  local mysqlrootpsw=${1:-}
  [[ -n "$mysqlrootpsw" ]] || { log_error "mysql_initialize_root_credentials_value: password required"; return 1; }
  mysql -u root <<SQL || return 1
ALTER USER 'root'@'localhost' IDENTIFIED WITH caching_sha2_password BY '$(sql_str "$mysqlrootpsw")';
SQL
  if ! write_mysql_cnf "$MYSQL_CNF" "$mysqlrootpsw"; then
    unset mysqlrootpsw
    log_error "cannot write $MYSQL_CNF safely"
    return 1
  fi
  unset mysqlrootpsw
  echo "$MYSQL_CNF created successfully"
  echo "Secure MySQL installation"
  mysql_secure_sql | mysql --defaults-extra-file="$MYSQL_CNF" || return 1
  log_msg "Removed anonymous MySQL users, remote root accounts and the test database"
  return 0
}

# mysql_initialize_root_credentials
# Fresh-install local root setup: prompt for the new root password, then apply
# it through mysql_initialize_root_credentials_value.
mysql_initialize_root_credentials() {
  local mysqlrootpsw rc=0
  ask_password "Enter NEW password for MySQL root: " mysqlrootpsw
  mysql_initialize_root_credentials_value "$mysqlrootpsw" || rc=$?
  unset mysqlrootpsw
  return "$rc"
}

# mysql_configure_external_connection_values HOST PORT ADMIN_USER ADMIN_PASSWORD [--no-verify]
# Noninteractive external server configuration: validate the values, write
# MYSQL_CNF and verify the client connection through mysql_apply_fresh. Sets
# MYSQL_HOST, MYSQL_PORT, MYSQL_ADMIN_USER, MYSQL_ACCOUNT_HOST=%. Returns 0 or 1.
# --no-verify writes the configuration without connecting, for a server that does
# not admit this host yet (migration provisioning).
mysql_configure_external_connection_values() { # HOST PORT ADMIN_USER ADMIN_PASSWORD [--no-verify]
  local host=${1:-} port=${2:-3306} user=${3:-} password=${4:-}
  [[ -n "$host" ]] || { log_error "mysql_configure_external_connection_values: host required"; return 1; }
  [[ -z "${5:-}" || "$5" == --no-verify ]] \
    || { log_error "mysql_configure_external_connection_values: unknown option $5"; return 1; }
  if ! valid_tcp_port "$port"; then
    log_error "invalid MySQL port: $port (use 1-65535)"
    return 1
  fi
  # Canonical decimal form, so 03306 is treated as the default port below.
  port=$((10#$port))
  [[ -n "$user" && -n "$password" ]] || { log_error "mysql_configure_external_connection_values: admin user and password required"; return 1; }
  # WordPress takes a non-default port as host:port, which is ambiguous for an IPv6 literal.
  if [[ "$port" != 3306 && "$host" == *:* ]]; then
    log_error "use a host name instead of an IPv6 address with a non-default MySQL port"
    return 1
  fi
  # The application accounts are created for any host: the web server's egress address is not known here.
  MYSQL_HOST=$host MYSQL_PORT=$port MYSQL_ADMIN_USER=$user MYSQL_ACCOUNT_HOST="%"
  if ! write_mysql_cnf "$MYSQL_CNF" "$password" "$MYSQL_CNF_OWNER" "$host" "$port" "$user"; then
    unset password
    log_error "cannot write $MYSQL_CNF safely"
    return 1
  fi
  unset password
  if [[ "${5:-}" != --no-verify ]] && ! mysql_apply_fresh; then
    log_error "cannot connect to MySQL at $host:$port as $user"
    return 1
  fi
  echo "$MYSQL_CNF created successfully"
  return 0
}

# mysql_configure_external_connection
# Prompt for an external MySQL server's host, port, admin user and password,
# then configure and verify the connection through
# mysql_configure_external_connection_values. Sets MYSQL_HOST, MYSQL_PORT,
# MYSQL_ADMIN_USER, MYSQL_ACCOUNT_HOST=%. Returns 0 or 1.
mysql_configure_external_connection() {
  ask_nonempty "MySQL host: " MYSQL_HOST
  MYSQL_PORT=3306
  ask_yes_no "Use MySQL port 3306?" y || ask_nonempty "MySQL port: " MYSQL_PORT
  if ! valid_tcp_port "$MYSQL_PORT"; then
    log_error "invalid MySQL port: $MYSQL_PORT (use 1-65535)"
    return 1
  fi
  # Canonical decimal form, so 03306 is treated as the default port below.
  MYSQL_PORT=$((10#$MYSQL_PORT))
  ask_nonempty "MySQL admin user: " MYSQL_ADMIN_USER
  ask_password "MySQL admin password: " MYSQL_ADMIN_PASSWORD
  local rc=0
  mysql_configure_external_connection_values "$MYSQL_HOST" "$MYSQL_PORT" "$MYSQL_ADMIN_USER" "$MYSQL_ADMIN_PASSWORD" || rc=$?
  unset MYSQL_ADMIN_PASSWORD
  return "$rc"
}

# Render zz-lyquix.cnf from the template using mysql_sizing values computed from DB_MB and PM_MAX_CHILDREN.
_mysql_render_config() { # OUTFILE
  local out=$1
  if [[ ! -f "$TEMPLATE_DIR/mysql/zz-lyquix.cnf.tpl" ]]; then
    log_error "mysql: missing template $TEMPLATE_DIR/mysql/zz-lyquix.cnf.tpl"
    return 1
  fi
  _mysql_require_local_inputs || return 1
  mysql_sizing "$DB_MB" "$PM_MAX_CHILDREN"
  render_template "$TEMPLATE_DIR/mysql/zz-lyquix.cnf.tpl" "$out" 0640 \
    INNODB_BUFFER_POOL_SIZE_MB="$INNODB_BUFFER_POOL_SIZE_MB" \
    INNODB_BUFFER_POOL_INSTANCES="$INNODB_BUFFER_POOL_INSTANCES" \
    INNODB_REDO_LOG_CAPACITY_BYTES="$INNODB_REDO_LOG_CAPACITY_BYTES" \
    MAX_CONNECTIONS="$MAX_CONNECTIONS" || return 1
}

# Write the expected MySQL systemd override (restart fields and LimitNOFILE=65535).
_mysql_expected_systemd() { # OUTFILE
  local out=$1
  cat >"$out" <<'EOF'
[Service]
Restart=always
RestartSec=5s
LimitNOFILE=65535
EOF
  chmod 644 "$out"
}

# Report whether /root/.my.cnf exists and passes verify_mysql_cnf; never touches server files.
_mysql_external_check() {
  local owner=${MYSQL_CNF_OWNER:-root:root}
  if [[ ! -e "$MYSQL_CNF" && ! -L "$MYSQL_CNF" ]]; then
    log_msg "Mysql check: missing $MYSQL_CNF"
    return 0
  fi
  if ! verify_mysql_cnf "$MYSQL_CNF" "$owner"; then
    log_msg "Mysql check: unsafe $MYSQL_CNF"
  fi
  return 0
}

# Read-only report for local mode: config template merge drift/extras, tmpdir, systemd override and service enabled state.
_mysql_local_check() {
  local expected override candidate extras actual_mode actual_owner owner
  _mysql_require_local_inputs || return 1
  expected=$(umask 077; mktemp "${TMPDIR:-/tmp}/lyquix-mysql-check.XXXXXX") || return 1
  override=$(umask 077; mktemp "${TMPDIR:-/tmp}/lyquix-mysql-systemd.XXXXXX") || { rm -f "$expected"; return 1; }
  candidate=$(umask 077; mktemp "${TMPDIR:-/tmp}/lyquix-mysql-candidate.XXXXXX") || { rm -f "$expected" "$override"; return 1; }
  extras=$(umask 077; mktemp "${TMPDIR:-/tmp}/lyquix-mysql-extras.XXXXXX") || { rm -f "$expected" "$override" "$candidate"; return 1; }
  if ! _mysql_render_config "$expected" || ! _mysql_expected_systemd "$override"; then
    rm -f "$expected" "$override" "$candidate" "$extras"
    return 1
  fi
  if [[ ! -e "$MYSQL_CONF" && ! -L "$MYSQL_CONF" ]]; then
    log_msg "Mysql check: missing $MYSQL_CONF"
  elif [[ ! -f "$MYSQL_CONF" || -L "$MYSQL_CONF" ]]; then
    log_msg "Mysql check: missing (not a regular file) $MYSQL_CONF"
  else
    if ! merge_template_file "$expected" "$MYSQL_CONF" "$candidate" "$extras" "${ENGINE_TRUSTED_EXTRAS_REGEX_FILE:-}"; then
      rm -f "$expected" "$override" "$candidate" "$extras"
      log_error "mysql: template merge failed for $MYSQL_CONF"
      return 1
    fi
    if [[ -s "$extras" ]]; then
      log_msg "Extra lines in $MYSQL_CONF:"
      while IFS= read -r line || [[ -n "$line" ]]; do
        log_msg "  $line"
      done < <(_diff_redact_file "$extras")
    fi
    if ! cmp -s "$MYSQL_CONF" "$candidate"; then
      log_msg "Mysql check: outdated $MYSQL_CONF"
      diff_redacted "$MYSQL_CONF" "$candidate"
    fi
    actual_mode=$(stat -c '%a' "$MYSQL_CONF") || { rm -f "$expected" "$override" "$candidate" "$extras"; return 1; }
    if [[ "$actual_mode" != 640 ]]; then
      log_msg "Mysql check: mode mismatch $MYSQL_CONF (expected 640, found $actual_mode)"
    fi
    actual_owner=$(stat -c '%U:%G' "$MYSQL_CONF") || { rm -f "$expected" "$override" "$candidate" "$extras"; return 1; }
    owner=$MYSQL_CONF_OWNER
    if [[ "$actual_owner" != "$owner" ]]; then
      log_msg "Mysql check: owner mismatch $MYSQL_CONF (expected $owner, found $actual_owner)"
    fi
  fi

  if [[ ! -d "$MYSQL_TMPDIR" || -L "$MYSQL_TMPDIR" ]]; then
    log_msg "Mysql check: missing $MYSQL_TMPDIR"
  else
    actual_mode=$(stat -c '%a' "$MYSQL_TMPDIR") || { rm -f "$expected" "$override" "$candidate" "$extras"; return 1; }
    if [[ "$actual_mode" != 700 ]]; then
      log_msg "Mysql check: mode mismatch $MYSQL_TMPDIR (expected 700, found $actual_mode)"
    fi
    actual_owner=$(stat -c '%U:%G' "$MYSQL_TMPDIR") || { rm -f "$expected" "$override" "$candidate" "$extras"; return 1; }
    owner=$MYSQL_TMP_OWNER
    if [[ "$actual_owner" != "$owner" ]]; then
      log_msg "Mysql check: owner mismatch $MYSQL_TMPDIR (expected $owner, found $actual_owner)"
    fi
  fi

  if [[ ! -e "$MYSQL_SYSTEMD_OVERRIDE" && ! -L "$MYSQL_SYSTEMD_OVERRIDE" ]]; then
    log_msg "Mysql check: missing $MYSQL_SYSTEMD_OVERRIDE"
  elif [[ ! -f "$MYSQL_SYSTEMD_OVERRIDE" || -L "$MYSQL_SYSTEMD_OVERRIDE" ]]; then
    log_msg "Mysql check: missing (not a regular file) $MYSQL_SYSTEMD_OVERRIDE"
  else
    if ! cmp -s "$override" "$MYSQL_SYSTEMD_OVERRIDE"; then
      log_msg "Mysql check: outdated $MYSQL_SYSTEMD_OVERRIDE"
      diff -u --label "$MYSQL_SYSTEMD_OVERRIDE" --label expected "$MYSQL_SYSTEMD_OVERRIDE" "$override" || true
    fi
    actual_mode=$(stat -c '%a' "$MYSQL_SYSTEMD_OVERRIDE") || { rm -f "$expected" "$override" "$candidate" "$extras"; return 1; }
    if [[ "$actual_mode" != 644 ]]; then
      log_msg "Mysql check: mode mismatch $MYSQL_SYSTEMD_OVERRIDE (expected 644, found $actual_mode)"
    fi
    actual_owner=$(stat -c '%U:%G' "$MYSQL_SYSTEMD_OVERRIDE") || { rm -f "$expected" "$override" "$candidate" "$extras"; return 1; }
    owner=$MYSQL_SYSTEMD_OWNER
    if [[ "$actual_owner" != "$owner" ]]; then
      log_msg "Mysql check: owner mismatch $MYSQL_SYSTEMD_OVERRIDE (expected $owner, found $actual_owner)"
    fi
  fi
  if command -v systemctl >/dev/null 2>&1; then
    if ! systemctl is-enabled --quiet "$MYSQL_SERVICE" >/dev/null 2>&1; then
      log_msg "Mysql check: service $MYSQL_SERVICE is not enabled"
    fi
  fi
  rm -f "$expected" "$override" "$candidate" "$extras"
  return 0
}

# Verify /root/.my.cnf safety and test SELECT 1 connectivity; no files are written.
_mysql_external_apply() {
  local owner=${MYSQL_CNF_OWNER:-root:root}
  if [[ ! -e "$MYSQL_CNF" && ! -L "$MYSQL_CNF" ]]; then
    log_error "mysql: missing $MYSQL_CNF"
    return 1
  fi
  if ! verify_mysql_cnf "$MYSQL_CNF" "$owner"; then
    log_error "mysql: $MYSQL_CNF must be a regular file with mode 0600 owned by $owner"
    return 1
  fi
  if ! command -v mysql >/dev/null 2>&1; then
    log_error "mysql: mysql client not found"
    return 1
  fi
  if ! mysql --defaults-extra-file="$MYSQL_CNF" -e 'SELECT 1' </dev/null >/dev/null 2>&1; then
    log_error "cannot connect to MySQL using $MYSQL_CNF"
    return 1
  fi
  log_msg "Mysql: external client configuration validated"
  return 0
}

# Save the current zz-lyquix.cnf before replacement and record whether it existed.
_mysql_snapshot_config() { # SNAPDIR
  local snapdir=$1 name=previous
  if [[ -e "$MYSQL_CONF" || -L "$MYSQL_CONF" ]]; then
    if [[ ! -f "$MYSQL_CONF" || -L "$MYSQL_CONF" ]]; then
      log_error "mysql: refusing to manage non-regular file $MYSQL_CONF"
      return 1
    fi
    cp -a -- "$MYSQL_CONF" "$snapdir/$name" || return 1
    : >"$snapdir/$name.present"
  fi
  return 0
}

# Restore the saved zz-lyquix.cnf, or remove the newly created file if none existed.
_mysql_restore_config() { # SNAPDIR
  local snapdir=$1 name=previous
  if [[ -f "$snapdir/$name.present" ]]; then
    cp -a --remove-destination -- "$snapdir/$name" "$MYSQL_CONF" || return 1
  else
    rm -f -- "$MYSQL_CONF" || return 1
  fi
  return 0
}

# _mysql_apply_core MODE(fresh|update)
_mysql_apply_core() {
  local mode=$1 tmp snapdir config_changed=0 override_changed=0 before
  local conf_owner=${MYSQL_CONF_OWNER:-root:mysql}
  local tmp_owner=${MYSQL_TMP_OWNER:-mysql:mysql}
  local dir_owner=${MYSQL_DIR_OWNER:-root:root}
  local sys_owner=${MYSQL_SYSTEMD_OWNER:-root:root}
  local conf_user conf_group tmp_user tmp_group dir_user dir_group sys_user sys_group

  if ! _mysql_require_local_inputs; then
    return 1
  fi
  if ! tmp=$(umask 077; mktemp -d "${TMPDIR:-/tmp}/lyquix-mysql-apply.XXXXXX"); then
    log_error "mysql: cannot create temporary directory"
    return 1
  fi
  snapdir="$tmp/snapshot"
  mkdir -p "$snapdir" || { rm -rf "$tmp"; return 1; }
  if ! _mysql_snapshot_config "$snapdir" \
    || ! _mysql_render_config "$tmp/zz-lyquix.cnf" \
    || ! _mysql_expected_systemd "$tmp/systemd.override"; then
    rm -rf "$tmp"
    return 1
  fi
  conf_user=$(_mysql_owner_user "$conf_owner")
  conf_group=$(_mysql_owner_group "$conf_owner")
  tmp_user=$(_mysql_owner_user "$tmp_owner")
  tmp_group=$(_mysql_owner_group "$tmp_owner")
  dir_user=$(_mysql_owner_user "$dir_owner")
  dir_group=$(_mysql_owner_group "$dir_owner")
  sys_user=$(_mysql_owner_user "$sys_owner")
  sys_group=$(_mysql_owner_group "$sys_owner")

  # mysqld --validate-config reads tmpdir from the rendered drop-in, so create it before validation.
  install -d -m 0700 -o "$tmp_user" -g "$tmp_group" "$MYSQL_TMPDIR" || { rm -rf "$tmp"; return 1; }
  _mysql_enforce_attributes "$MYSQL_TMPDIR" 0700 "$tmp_owner" || { rm -rf "$tmp"; return 1; }
  install -d -m 755 -o "$dir_user" -g "$dir_group" "$(dirname "$MYSQL_CONF")" || { rm -rf "$tmp"; return 1; }
  before=$ENGINE_CHANGES
  engine_manage_file "$MYSQL_CONF" "$tmp/zz-lyquix.cnf" 0640 "$conf_user" "$conf_group" template \
    || { rm -rf "$tmp"; return 1; }
  _mysql_enforce_attributes "$MYSQL_CONF" 0640 "$conf_owner" || { rm -rf "$tmp"; return 1; }
  if (( ENGINE_CHANGES > before )); then config_changed=1; fi
  if (( config_changed )); then
    if ! engine_validate_command "mysqld --validate-config" mysqld --validate-config; then
      _mysql_restore_config "$snapdir" || true
      log_error "MySQL configuration is invalid, the previous configuration was kept"
      rm -rf "$tmp"
      return 1
    fi
  fi
  mkdir -p "$(dirname "$MYSQL_SYSTEMD_OVERRIDE")" || { rm -rf "$tmp"; return 1; }
  before=$ENGINE_CHANGES
  engine_manage_file "$MYSQL_SYSTEMD_OVERRIDE" "$tmp/systemd.override" 0644 "$sys_user" "$sys_group" exact \
    || { rm -rf "$tmp"; return 1; }
  _mysql_enforce_attributes "$MYSQL_SYSTEMD_OVERRIDE" 0644 "$sys_owner" || { rm -rf "$tmp"; return 1; }
  if (( ENGINE_CHANGES > before )); then override_changed=1; fi

  if [[ "$mode" == fresh ]]; then
    systemctl daemon-reload || { rm -rf "$tmp"; return 1; }
    systemctl enable "$MYSQL_SERVICE" || { rm -rf "$tmp"; return 1; }
    systemctl restart "$MYSQL_SERVICE" || { rm -rf "$tmp"; return 1; }
  else
    if (( config_changed || override_changed )); then
      systemctl daemon-reload || { rm -rf "$tmp"; return 1; }
      if ! systemctl is-enabled --quiet "$MYSQL_SERVICE" >/dev/null 2>&1; then
        systemctl enable "$MYSQL_SERVICE" || { rm -rf "$tmp"; return 1; }
      fi
      log_msg "Mysql: configuration changed; restarting $MYSQL_SERVICE (brief database downtime)"
      systemctl restart "$MYSQL_SERVICE" || { rm -rf "$tmp"; return 1; }
    elif command -v systemctl >/dev/null 2>&1; then
      if ! systemctl is-enabled --quiet "$MYSQL_SERVICE" >/dev/null 2>&1; then
        systemctl enable "$MYSQL_SERVICE" || { rm -rf "$tmp"; return 1; }
      fi
    fi
  fi
  rm -rf "$tmp"
  return 0
}

# Public read-only check: validates mode and dispatches to the local or external checker.
mysql_check() {
  _mysql_mode_valid || return 1
  if [[ "${MYSQL_MODE:-local}" == local ]]; then
    _mysql_local_check
  else
    _mysql_external_check
  fi
}

# _mysql_apply MODE(fresh|update)
_mysql_apply() {
  local mode=$1
  _mysql_mode_valid || return 1
  if [[ "${MYSQL_MODE:-local}" == local ]]; then
    _mysql_apply_core "$mode"
  else
    _mysql_external_apply
  fi
}

# Update-mode entry point: dry-run calls mysql_check; otherwise converge with _mysql_apply update.
mysql_apply() {
  if [[ "${ENGINE_DRY_RUN:-1}" == 1 ]]; then
    mysql_check
    return $?
  fi
  _mysql_apply update
}

# Fresh-install entry point: dry-run calls mysql_check; otherwise converge with _mysql_apply fresh.
mysql_apply_fresh() {
  if [[ "${ENGINE_DRY_RUN:-1}" == 1 ]]; then
    mysql_check
    return $?
  fi
  _mysql_apply fresh
}
