#!/usr/bin/env bash
# shellcheck shell=bash
# Version: 6.0.0
# Source-side discovery and export of the site migration payload. Sourced, never executed.
#
# Discovery only reads the source server. Secrets stay in shell variables and reach PHP through stdin; they are
# written only to the root-only config.payload, which migrate_payload_load parses as data.
#
# migrate_payload_export writes OUTDIR (0700) with config.payload and source.paths (both 0600). Value formats:
#   SITE_GROUPS, TAILNET_KEYS, ROOT_AUTHORIZED_KEYS, SOURCE_PATHS   newline-separated
#   SITE_GROUP_ENVIRONMENTS:<group>, TAILNET_EXTRA_USERS            space-separated
#   SSL_VHOSTS                 newline-separated "source_sites_available_path|enabled_basename" records
# source.paths holds the same list as SOURCE_PATHS, one path per line. It names whole directories, so the
# transfer step must exclude site-sync/ and update/ below the backup directory.
# With ROTATE=1 the encryption key/IV, salts, deploy tokens, Basic-auth passwords and database passwords are
# omitted; database passwords of an external server are never rotated and stay in the payload.
#   SOURCE_SIZES               newline-separated "KB|path" records, one per source path; may be empty
#   DB_SIZE_KB                 size of the local databases to migrate; may be empty
#
# migrate_payload_validate checks a loaded payload. Both servers run it before changing anything.
#
# Overrides honored (defaults are the live server paths):
#   SETUP_ENV_FILE, SETUP_ENV_OWNER, MYSQL_CNF, APACHE_CONF, WPCLI_ENV_FILE, SITES_ENABLED_DIR, SITES_WEB_ROOT,
#   SITE_AUTH_DIR, SECURITY_TAILNET_ENV_FILE, SECURITY_SSHD_DROPIN_DIR,
#   MIGRATE_HOSTNAME_FILE, MIGRATE_TIMEZONE_FILE, MIGRATE_LOCALTIME_LINK, MIGRATE_ZONEINFO_DIR,
#   MIGRATE_TAILSCALE_BIN, MIGRATE_SHADOW_FILE, MIGRATE_ROOT_AUTHORIZED_KEYS,
#   MIGRATE_SITE_SYNC_ENV, MIGRATE_ROOT_LYQUIX_DIR, MIGRATE_DAILY_BACKUP_ENV, MIGRATE_LETSENCRYPT_DIR,
#   MIGRATE_LOG_DIR, MIGRATE_BACKUP_DIR, MIGRATE_SSH_DIR, MIGRATE_SOURCE_OS_RELEASE (else OS_RELEASE),
#   MIGRATE_WWW_HOME, MIGRATE_DU_BIN,
#   MIGRATE_TEST_PRECOLLECT=1 (export the current globals without discovery)

# Entry-point guard: executable entry points set LYQUIX_ENTRYPOINT=1 before sourcing libraries.
if [[ "${BASH_SOURCE[0]}" == "$0" || "${LYQUIX_ENTRYPOINT:-}" != 1 ]]; then
  echo "ERROR: ${BASH_SOURCE[0]##*/} is a library and must be sourced from a Lyquix entry point" >&2
  exit 1
fi

_MIGRATE_PAYLOAD_DIR=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
if ! declare -F log_msg >/dev/null 2>&1; then
  # shellcheck source=../shared/common.sh
  . "$_MIGRATE_PAYLOAD_DIR/../shared/common.sh"
fi
if ! declare -F migrate_payload_begin >/dev/null 2>&1; then
  # shellcheck source=common.sh
  . "$_MIGRATE_PAYLOAD_DIR/common.sh"
fi
if ! declare -F ubuntu_release_effective >/dev/null 2>&1; then
  # shellcheck source=../shared/versioning.sh
  . "$_MIGRATE_PAYLOAD_DIR/../shared/versioning.sh"
fi
if ! declare -F setup_env_read >/dev/null 2>&1; then
  # shellcheck source=../shared/setupenv.sh
  . "$_MIGRATE_PAYLOAD_DIR/../shared/setupenv.sh"
fi
if ! declare -F sites_discover >/dev/null 2>&1; then
  # shellcheck source=../setup/sites.sh
  . "$_MIGRATE_PAYLOAD_DIR/../setup/sites.sh"
fi
if ! declare -F mysql_apply >/dev/null 2>&1; then
  # shellcheck source=../setup/mysql.sh
  . "$_MIGRATE_PAYLOAD_DIR/../setup/mysql.sh"
fi
if ! declare -F _apache_read_enc_material >/dev/null 2>&1; then
  # shellcheck source=../setup/apache.sh
  . "$_MIGRATE_PAYLOAD_DIR/../setup/apache.sh"
fi
if ! declare -F _security_tailnet_parse_env >/dev/null 2>&1; then
  # shellcheck source=../setup/security.sh
  . "$_MIGRATE_PAYLOAD_DIR/../setup/security.sh"
fi
if ! declare -F validate_tailnet_pubkey >/dev/null 2>&1; then
  # shellcheck source=../setup/tailnet.sh
  . "$_MIGRATE_PAYLOAD_DIR/../setup/tailnet.sh"
fi

# Print the still-encrypted value of KEY in the GROUP block of a generated wp-secrets.php.
# Same extraction as read_live_secret in secrets-update.sh.
migrate_read_live_secret() { # FILE GROUP KEY
  php -r '
$src = @file_get_contents($argv[1]);
if ($src === false) exit(1);
if (!preg_match("/\x27" . preg_quote($argv[2], "/") . "\x27\s*=>\s*\[(.*?)\]/s", $src, $block)) exit(1);
if (!preg_match("/\x27" . preg_quote($argv[3], "/") . "\x27\s*=>\s*\x27([^\x27]*)\x27/", $block[1], $m)) exit(1);
echo $m[1];
' "$1" "$2" "$3"
}

# Same decryption as decrypt_value in secrets-update.sh; key, IV and value travel on stdin.
migrate_decrypt_value() { # VALUE KEY LEGACY_IV
  printf '%s\n%s\n%s' "$2" "$3" "$1" | php -r '
[$key, $legacy_iv, $value] = explode("\n", stream_get_contents(STDIN), 3);
if (preg_match("/^([0-9a-fA-F]{32}):(.+)$/", $value, $m)) { $iv = $m[1]; $cipher = $m[2]; } else { $iv = $legacy_iv; $cipher = $value; }
$plain = openssl_decrypt($cipher, "AES-256-CBC", hex2bin($key), 0, hex2bin($iv));
if ($plain === false || $plain === "") exit(1);
echo $plain;
'
}

# Print the last NAME value of the [client] section, unquoted and unescaped. The file is never sourced.
_migrate_read_mysql_cnf_value() { # FILE NAME
  local file=$1 name=$2 line section="" value="" found=0 out="" i c next
  [[ -f "$file" && ! -L "$file" && -r "$file" ]] || return 1
  while IFS= read -r line || [[ -n "$line" ]]; do
    line=${line#"${line%%[![:space:]]*}"}
    line=${line%"${line##*[![:space:]]}"}
    if [[ "$line" =~ ^\[[[:space:]]*([^][:space:]]*)[[:space:]]*\]$ ]]; then
      section=${BASH_REMATCH[1]}
    elif [[ "$section" == client && "$line" =~ ^$name[[:space:]]*=[[:space:]]*(.*)$ ]]; then
      value=${BASH_REMATCH[1]}
      found=1
    fi
  done <"$file"
  (( found )) || return 1
  if [[ ${#value} -ge 2 && ( "$value" == \"*\" || "$value" == \'*\' ) ]]; then value=${value:1:${#value}-2}; fi
  for ((i = 0; i < ${#value}; i++)); do
    c=${value:i:1}
    if [[ "$c" == \\ ]]; then
      next=${value:i+1:1}
      if [[ "$next" == \\ || "$next" == \" || "$next" == \' ]]; then c=$next; i=$((i + 1)); fi
    fi
    out+=$c
  done
  printf '%s' "$out"
}
# Read the password from the [client] section of a MySQL option file.
migrate_read_mysql_cnf_password() { _migrate_read_mysql_cnf_value "$1" password; } # FILE
# Read the user from the [client] section of a MySQL option file.
migrate_read_mysql_cnf_user() { _migrate_read_mysql_cnf_value "$1" user; }         # FILE

# Print the server timezone name; return 1 unless it names an existing zoneinfo file.
migrate_timezone_name() {
  local file=${MIGRATE_TIMEZONE_FILE:-/etc/timezone} link=${MIGRATE_LOCALTIME_LINK:-/etc/localtime}
  local zoneinfo=${MIGRATE_ZONEINFO_DIR:-/usr/share/zoneinfo} name="" target
  if [[ -f "$file" ]]; then
    IFS= read -r name <"$file" || true
  else
    target=$(readlink -f -- "$link") || return 1
    zoneinfo=$(readlink -f -- "$zoneinfo") || return 1
    [[ "$target" == "$zoneinfo"/* ]] || return 1
    name=${target#"$zoneinfo"/}
  fi
  [[ "$name" =~ ^[A-Za-z0-9_+./-]+$ && "$name" != /* && "$name" != *..* && -f "$zoneinfo/$name" ]] || return 1
  printf '%s\n' "$name"
}

# --- Discovery ---

_migrate_payload_collect_mysql() {
  local cnf=${MYSQL_CNF:-/root/.my.cnf}
  MYSQL_CNF_HOST=$(mysql_cnf_host "$cnf") || { log_error "migration: cannot read $cnf"; return 1; }
  MYSQL_CNF_PORT=$(mysql_cnf_port "$cnf") || { log_error "migration: cannot read $cnf"; return 1; }
  MYSQL_CNF_USER=$(migrate_read_mysql_cnf_user "$cnf") || MYSQL_CNF_USER=root
  MYSQL_CNF_PASSWORD=$(migrate_read_mysql_cnf_password "$cnf") || { log_error "migration: no [client] password in $cnf"; return 1; }
  MYSQL_HOST=$MYSQL_CNF_HOST MYSQL_PORT=$MYSQL_CNF_PORT
}

# Discover the WordPress encryption key and IV from Apache or wpcli.env.
_migrate_payload_collect_encryption() {
  local conf=${APACHE_CONF:-/etc/apache2/conf-available/lyquix.conf} env_file=${WPCLI_ENV_FILE:-/etc/lyquix/wpcli.env}
  ENC_KEY=$(_apache_read_enc_material "$conf" apache WPCONFIG_ENCKEY) || return 1
  ENC_IV=$(_apache_read_enc_material "$conf" apache WPCONFIG_ENCIV) || return 1
  if [[ -z "$ENC_KEY" || -z "$ENC_IV" ]]; then
    ENC_KEY=$(_apache_read_enc_material "$env_file" env WPCONFIG_ENCKEY) || return 1
    ENC_IV=$(_apache_read_enc_material "$env_file" env WPCONFIG_ENCIV) || return 1
  fi
}

# Print the plaintext of a stored secret; LABEL names it in the error, the value is never logged.
_migrate_payload_decrypt() { # VALUE LABEL
  [[ "${ENC_KEY:-}" =~ ^[0-9a-fA-F]{64}$ && "${ENC_IV:-}" =~ ^[0-9a-fA-F]{32}$ ]] \
    || { log_error "migration: missing or invalid WPCONFIG_ENCKEY/WPCONFIG_ENCIV"; return 1; }
  [[ -n "$1" ]] || { log_error "migration: missing $2"; return 1; }
  migrate_decrypt_value "$1" "$ENC_KEY" "$ENC_IV" || { log_error "migration: cannot decrypt $2"; return 1; }
}

# Each environment's database values come from its own wp-secrets.php, which can differ after a partial rotation.
_migrate_payload_collect_database() { # GROUP ENV
  local key="$1:$2" env=$2 file name value
  local -A db=()
  file="${SITE_ENV_DOCROOT[$key]}/wp-secrets.php"
  [[ -f "$file" && ! -L "$file" ]] || { log_error "migration: missing wp-secrets.php for $key ($file)"; return 1; }
  for name in DB_NAME DB_USER DB_PASSWORD DB_HOST; do
    value=$(migrate_read_live_secret "$file" "$name" "$env") || { log_error "migration: missing $name for $key"; return 1; }
    if [[ "$name" != DB_HOST ]]; then
      value=$(_migrate_payload_decrypt "$value" "$name for $key") || return 1
    fi
    [[ -n "$value" ]] || { log_error "migration: empty $name for $key"; return 1; }
    db[$name]=$value
  done
  SITE_ENV_DBNAME["$key"]=${db[DB_NAME]}
  SITE_ENV_DBUSER["$key"]=${db[DB_USER]}
  SITE_ENV_DBPASS["$key"]=${db[DB_PASSWORD]}
  SITE_ENV_DBHOST["$key"]=${db[DB_HOST]}
}

# Discover one site group: environments, WordPress/deploy/database settings and salts.
_migrate_payload_collect_group() { # GROUP
  local group=$1 env key name value file
  if [[ "${CONFIGURE_WORDPRESS:-1}" != 0 ]] && _sites_live_file "$group" wp-secrets.php >/dev/null; then
    SITE_GROUP_WORDPRESS["$group"]=1
  else
    SITE_GROUP_WORDPRESS["$group"]=0
    # A WordPress site exported as non-WordPress would silently leave its databases behind.
    if [[ "${CONFIGURE_WORDPRESS:-1}" != 0 ]]; then
      for env in ${SITE_GROUP_ENVIRONMENTS[$group]}; do
        file="${SITE_ENV_DOCROOT[$group:$env]}/wp-config.php"
        [[ ! -e "$file" && ! -L "$file" ]] \
          || { log_error "migration: $group:$env has wp-config.php but no usable wp-secrets.php"; return 1; }
      done
    fi
  fi
  _sites_bundle_load_group_values "$group" || return 1

  if [[ "${SITE_GROUP_WORDPRESS[$group]}" == 1 ]]; then
    for env in ${SITE_GROUP_ENVIRONMENTS[$group]}; do
      _migrate_payload_collect_database "$group" "$env" || return 1
    done
    for name in "${_SITES_SALT_NAMES[@]}"; do
      value=$(_migrate_payload_decrypt "${SITE_GROUP_SALT[$group:$name]:-}" "$name for $group") || return 1
      SITE_GROUP_SALT["$group:$name"]=$value
    done
  fi

  [[ "${SITE_GROUP_DEPLOY_ENABLED[$group]}" == 1 ]] || return 0
  [[ -n "${SITE_GROUP_DEPLOY_REPO[$group]:-}" ]] || { log_error "migration: missing deploy repository for $group"; return 1; }
  for env in ${SITE_GROUP_ENVIRONMENTS[$group]}; do
    key="$group:$env"
    [[ -n "${SITE_ENV_DEPLOY_BRANCH[$key]:-}" ]] || { log_error "migration: missing deploy branch for $key"; return 1; }
    value=$(_migrate_payload_decrypt "${SITE_ENV_DEPLOY_TOKEN[$key]:-}" "deploy token for $key") || return 1
    SITE_ENV_DEPLOY_TOKEN["$key"]=$value
  done
}

# Discover all site groups and populate the SITE_* payload arrays.
_migrate_payload_collect_sites() {
  local group vhost target records=""
  SITE_GROUP_WORDPRESS=() SITE_GROUP_TABLE_PREFIX=() SITE_GROUP_SALT=()
  SITE_ENV_DBNAME=() SITE_ENV_DBUSER=() SITE_ENV_DBPASS=() SITE_ENV_DBHOST=()
  SITE_GROUP_DEPLOY_ENABLED=() SITE_GROUP_DEPLOY_REPO=() SITE_GROUP_DEPLOY_DISABLED=()
  SITE_ENV_DEPLOY_BRANCH=() SITE_ENV_DEPLOY_TOKEN=()
  SITE_GROUP_HTUSER=() SITE_GROUP_HTPASS=()
  sites_discover || return 1
  sites_certbot_ssl_vhosts || return 1
  (( ${#SITE_GROUPS[@]} > 0 )) || { log_error "migration: no sites discovered"; return 1; }
  for group in "${SITE_GROUPS[@]}"; do
    _migrate_payload_collect_group "$group" || return 1
  done
  for vhost in "${SITES_SSL_VHOSTS[@]}"; do
    target=${SITES_SSL_TARGET[$vhost]}
    [[ "$target${vhost##*/}" != *['|'$'\n']* ]] || { log_error "migration: unsupported SSL vhost path $vhost"; return 1; }
    records+="${records:+$'\n'}$target|${vhost##*/}"
  done
  SSL_VHOSTS=$records
}

# Print the public keys of an authorized_keys file without their options, one per line.
_migrate_payload_public_keys() { # FILE
  local line
  local re='(^|[[:space:]])((ssh-(ed25519|rsa)|ecdsa-sha2-nistp(256|384|521)|sk-(ssh-ed25519|ecdsa-sha2-nistp256)@openssh\.com)[[:space:]].*)$'
  [[ -f "$1" && ! -L "$1" ]] || return 0
  while IFS= read -r line || [[ -n "$line" ]]; do
    line=${line%$'\r'}
    [[ "$line" != \#* && "$line" =~ $re ]] || continue
    line=${BASH_REMATCH[2]}
    if validate_tailnet_pubkey "$line"; then printf '%s\n' "$line"; fi
  done <"$1"
}

# Print the crypt hash of USER; nothing for locked or passwordless accounts.
_migrate_payload_password_hash() { # USER
  local hash
  hash=$(awk -F: -v user="$1" '$1 == user { print $2; exit }' "${MIGRATE_SHADOW_FILE:-/etc/shadow}") || return 1
  if [[ "$hash" == \$* ]]; then printf '%s' "$hash"; fi
}

# Discover tailnet control URL, CIDRs, shared user, keys and password hashes.
_migrate_payload_collect_tailnet() {
  local env_file=${SECURITY_TAILNET_ENV_FILE:-/etc/lyquix/tailnet.env}
  local dropin_dir=${SECURITY_SSHD_DROPIN_DIR:-/etc/ssh/sshd_config.d} home file user
  local -a dropins=()
  TAILNET_LOGIN_SERVER=$("${MIGRATE_TAILSCALE_BIN:-tailscale}" debug prefs 2>/dev/null \
    | sed -n 's/.*"ControlURL"[[:space:]]*:[[:space:]]*"\([^"]*\)".*/\1/p' | head -n 1) || TAILNET_LOGIN_SERVER=""
  validate_tailnet_login_server "$TAILNET_LOGIN_SERVER" \
    || { log_error "migration: cannot determine the tailnet login server"; return 1; }

  if ! _security_tailnet_parse_env "$env_file" \
    || ! _security_tailnet_env_valid "$_SEC_ENV_CIDR4" "$_SEC_ENV_CIDR6" "$_SEC_ENV_USER"; then
    log_error "migration: missing or invalid $env_file"
    return 1
  fi
  TAILNET_CIDR4=$_SEC_ENV_CIDR4 TAILNET_CIDR6=$_SEC_ENV_CIDR6 TAILNET_USER=$_SEC_ENV_USER

  home=$(getent passwd "$TAILNET_USER" | cut -d: -f6) || home=""
  [[ -n "$home" ]] || { log_error "migration: no home directory for $TAILNET_USER"; return 1; }
  TAILNET_KEYS=$(_migrate_payload_public_keys "$home/.ssh/authorized_keys") || return 1
  [[ -n "$TAILNET_KEYS" ]] || { log_error "migration: no public keys for $TAILNET_USER"; return 1; }

  TAILNET_EXTRA_USERS=""
  for file in "$dropin_dir"/01-*.conf; do
    if [[ -f "$file" ]]; then dropins+=("$file"); fi
  done
  if (( ${#dropins[@]} > 0 )); then
    while IFS= read -r user; do
      [[ "$user" != "$TAILNET_USER" && " $TAILNET_EXTRA_USERS " != *" $user "* ]] || continue
      validate_tailnet_username "$user" || continue
      TAILNET_EXTRA_USERS+="${TAILNET_EXTRA_USERS:+ }$user"
    done < <(awk 'tolower($1) == "allowusers" { for (i = 2; i <= NF; i++) print $i }' "${dropins[@]}")
  fi

  TAILNET_USER_PASSWORD_HASH=$(_migrate_payload_password_hash "$TAILNET_USER") || return 1
  [[ -n "$TAILNET_USER_PASSWORD_HASH" ]] || { log_error "migration: no password hash for $TAILNET_USER"; return 1; }
}

# Collect root password hash/authorized keys and, when enabled, tailnet access facts.
_migrate_payload_collect_access() {
  local file=${MIGRATE_ROOT_AUTHORIZED_KEYS:-/root/.ssh/authorized_keys} line
  TAILNET_LOGIN_SERVER="" TAILNET_CIDR4="" TAILNET_CIDR6="" TAILNET_USER="" TAILNET_EXTRA_USERS=""
  TAILNET_KEYS="" TAILNET_USER_PASSWORD_HASH=""
  if [[ "$USE_TAILNET" == 1 ]]; then _migrate_payload_collect_tailnet || return 1; fi
  TAILNET_ROOT_PASSWORD_HASH=$(_migrate_payload_password_hash root) || return 1
  ROOT_AUTHORIZED_KEYS=""
  [[ -f "$file" ]] || return 0
  while IFS= read -r line || [[ -n "$line" ]]; do
    line=${line%$'\r'}
    [[ "$line" =~ ^(ssh-|ecdsa-|sk-) ]] || continue
    ROOT_AUTHORIZED_KEYS+="${ROOT_AUTHORIZED_KEYS:+$'\n'}$line"
  done <"$file"
}

# Fill the globals serialized by migrate_payload_export from the live server.
migrate_payload_collect_source() {
  local hostname_file=${MIGRATE_HOSTNAME_FILE:-/etc/hostname}
  setup_env_read "${SETUP_ENV_FILE:-/etc/lyquix/setup.env}" || { log_error "migration: cannot read setup.env"; return 1; }
  UBUNTU_RELEASE=$(ubuntu_release_effective "${MIGRATE_SOURCE_OS_RELEASE:-${OS_RELEASE:-/etc/os-release}}") \
    || { log_error "migration: missing or unsupported Ubuntu release (24.04 or newer is required)"; return 1; }
  HOSTNAME=""
  if [[ -f "$hostname_file" ]]; then IFS=$' \t\r' read -r HOSTNAME <"$hostname_file" || true; fi
  [[ "$HOSTNAME" =~ ^[A-Za-z0-9.-]+$ ]] || { log_error "migration: missing or invalid $hostname_file"; return 1; }
  TIMEZONE=$(migrate_timezone_name) || { log_error "migration: cannot determine the timezone"; return 1; }
  _migrate_payload_collect_mysql || return 1
  _migrate_payload_collect_encryption || return 1
  _migrate_payload_collect_sites || return 1
  _migrate_payload_collect_access || return 1
}

# --- Export ---

# The files the PHP deploy script uses to reach private repositories, below ~www-data/.ssh.
_MIGRATE_DEPLOY_SSH_FILES=(php-git-deploy_key php-git-deploy_key.pub config known_hosts)

# Print the www-data deploy SSH directory (~/.ssh) used for private repository deploy keys.
migrate_deploy_ssh_dir() {
  local home=${MIGRATE_WWW_HOME:-}
  [[ -n "$home" ]] || home=$(getent passwd www-data | cut -d: -f6) || return 1
  [[ "$home" == /?* ]] || return 1
  printf '%s/.ssh\n' "${home%/}"
}

# Print the existing deploy SSH files. Symlinks are never followed: they could lead to any file.
_migrate_payload_deploy_ssh_paths() {
  local dir name
  dir=$(migrate_deploy_ssh_dir) || return 0
  [[ "$(realpath -m -- "$dir")" == "$dir" ]] || return 0
  for name in "${_MIGRATE_DEPLOY_SSH_FILES[@]}"; do
    if [[ -f "$dir/$name" && ! -L "$dir/$name" ]]; then printf '%s\n' "$dir/$name"; fi
  done
}

# Print the existing paths the target copies from this server.
_migrate_payload_source_paths() {
  local path record
  local -A seen=()
  local -a candidates=(
    "${SITES_WEB_ROOT:-/srv/www}"
    "${MIGRATE_SITE_SYNC_ENV:-/etc/lyquix/site-sync.env}"
    "${MIGRATE_ROOT_LYQUIX_DIR:-/root/lyquix}"
    "${MIGRATE_DAILY_BACKUP_ENV:-/etc/daily-backup.env}"
    "${MIGRATE_LETSENCRYPT_DIR:-/etc/letsencrypt}"
    "${MIGRATE_LOG_DIR:-/var/log/lyquix}"
    "${MIGRATE_BACKUP_DIR:-/var/backups/lyquix}"
    "${MIGRATE_SSH_DIR:-/etc/ssh}"/ssh_host_*
  )
  while IFS= read -r record; do
    if [[ "$record" == /*'|'* ]]; then candidates+=("${record%%|*}"); fi
  done <<<"${SSL_VHOSTS:-}"
  while IFS= read -r path; do
    if [[ -n "$path" ]]; then candidates+=("$path"); fi
  done < <(_migrate_payload_deploy_ssh_paths)
  for path in "${candidates[@]}"; do
    [[ -e "$path" && -z "${seen[$path]:-}" ]] || continue
    seen[$path]=1
    printf '%s\n' "$path"
  done
}

# Set SOURCE_SIZES from the disk usage of the source paths. Site-sync and update backups are not copied.
migrate_payload_measure_source() {
  local paths path size backups=${MIGRATE_BACKUP_DIR:-/var/backups/lyquix}
  paths=$(_migrate_payload_source_paths) || return 1
  SOURCE_SIZES=""
  while IFS= read -r path; do
    [[ -n "$path" ]] || continue
    # du fails when a file disappears while it runs, but still prints the total.
    size=$("${MIGRATE_DU_BIN:-du}" -sk --exclude="$backups/site-sync" --exclude="$backups/update" -- "$path" 2>/dev/null \
      | awk 'NR == 1 { print $1 }') || true
    [[ "$size" =~ ^[0-9]{1,15}$ ]] || { log_error "migration: cannot measure the size of $path"; return 1; }
    SOURCE_SIZES+="${SOURCE_SIZES:+$'\n'}$size|$path"
  done <<<"$paths"
}

# Add KEY from ARRAY[INDEX]; an unset element adds nothing.
_migrate_payload_add_element() { # FILE ARRAY INDEX KEY
  local -n _migrate_array=$2
  [[ -n "${_migrate_array[$3]+x}" ]] || return 0
  migrate_payload_add "$1" "$4" "${_migrate_array[$3]}"
}

# Serialize the discovered payload values, omitting rotated secrets when ROTATE=1.
_migrate_payload_write() { # FILE ROTATE SOURCE_PATHS
  local file=$1 rotate=$2 paths=$3 name group env key groups keep_dbpass=1
  if [[ "$rotate" == 1 && "${MYSQL_MODE:-local}" != external ]]; then keep_dbpass=0; fi
  for name in SETUP_VERSION UBUNTU_RELEASE CONFIGURE_WORDPRESS MYSQL_MODE USE_TAILNET DEPLOY_ENABLED HOSTNAME TIMEZONE \
    MYSQL_CNF_HOST MYSQL_CNF_PORT MYSQL_CNF_USER MYSQL_CNF_PASSWORD TAILNET_LOGIN_SERVER TAILNET_CIDR4 \
    TAILNET_CIDR6 TAILNET_USER TAILNET_EXTRA_USERS TAILNET_KEYS TAILNET_USER_PASSWORD_HASH \
    TAILNET_ROOT_PASSWORD_HASH ROOT_AUTHORIZED_KEYS SSL_VHOSTS SOURCE_SIZES DB_SIZE_KB; do
    migrate_payload_add "$file" "$name" "${!name:-}" || return 1
  done
  migrate_payload_add "$file" ROTATE "$rotate" || return 1
  migrate_payload_add "$file" SOURCE_PATHS "$paths" || return 1
  groups=$(IFS=$'\n'; printf '%s' "${SITE_GROUPS[*]}")
  migrate_payload_add "$file" SITE_GROUPS "$groups" || return 1
  migrate_payload_add "$file" SITE_GROUP_COUNT "${#SITE_GROUPS[@]}" || return 1
  if [[ "$rotate" == 0 ]]; then
    migrate_payload_add "$file" ENC_KEY "${ENC_KEY:-}" || return 1
    migrate_payload_add "$file" ENC_IV "${ENC_IV:-}" || return 1
  fi

  for group in "${SITE_GROUPS[@]}"; do
    migrate_payload_add "$file" "SITE_GROUP_ENVIRONMENTS:$group" "${SITE_GROUP_ENVIRONMENTS[$group]:-}" || return 1
    migrate_payload_add "$file" "SITE_GROUP_CANONICAL:$group" "${SITE_GROUP_CANONICAL[$group]:-}" || return 1
    migrate_payload_add "$file" "SITE_GROUP_WORDPRESS:$group" "${SITE_GROUP_WORDPRESS[$group]:-0}" || return 1
    if [[ "${SITE_GROUP_WORDPRESS[$group]:-0}" == 1 ]]; then
      [[ -n "${SITE_GROUP_TABLE_PREFIX[$group]:-}" ]] \
        || { log_error "migration: missing WordPress table prefix for $group"; return 1; }
      migrate_payload_add "$file" "SITE_GROUP_TABLE_PREFIX:$group" "${SITE_GROUP_TABLE_PREFIX[$group]}" || return 1
    fi
    migrate_payload_add "$file" "SITE_GROUP_DEPLOY_ENABLED:$group" "${SITE_GROUP_DEPLOY_ENABLED[$group]:-0}" || return 1
    migrate_payload_add "$file" "SITE_GROUP_DEPLOY_DISABLED:$group" "${SITE_GROUP_DEPLOY_DISABLED[$group]:-false}" || return 1
    for name in SITE_GROUP_DEPLOY_REPO SITE_GROUP_HTUSER; do
      _migrate_payload_add_element "$file" "$name" "$group" "$name:$group" || return 1
    done
    if [[ "$rotate" == 0 ]]; then
      _migrate_payload_add_element "$file" SITE_GROUP_HTPASS "$group" "SITE_GROUP_HTPASS:$group" || return 1
      for name in "${_SITES_SALT_NAMES[@]}"; do
        _migrate_payload_add_element "$file" SITE_GROUP_SALT "$group:$name" "SITE_GROUP_SALT:$group:$name" || return 1
      done
    fi
    for env in ${SITE_GROUP_ENVIRONMENTS[$group]:-}; do
      key="$group:$env"
      for name in SITE_ENV_DOMAIN SITE_ENV_DBNAME SITE_ENV_DBUSER SITE_ENV_DBHOST SITE_ENV_DEPLOY_BRANCH; do
        _migrate_payload_add_element "$file" "$name" "$key" "$name:$key" || return 1
      done
      if (( keep_dbpass )); then
        _migrate_payload_add_element "$file" SITE_ENV_DBPASS "$key" "SITE_ENV_DBPASS:$key" || return 1
      fi
      if [[ "$rotate" == 0 ]]; then
        _migrate_payload_add_element "$file" SITE_ENV_DEPLOY_TOKEN "$key" "SITE_ENV_DEPLOY_TOKEN:$key" || return 1
      fi
    done
  done
}

# Serialize the current discovery globals into OUTDIR/config.payload and OUTDIR/source.paths.
migrate_payload_export() { # OUTDIR ROTATE
  local outdir=${1:-} rotate=${2:-} paths tmp
  [[ -n "$outdir" && ( "$rotate" == 0 || "$rotate" == 1 ) ]] \
    || { log_error "migrate_payload_export: OUTDIR and ROTATE (0 or 1) are required"; return 1; }
  [[ ! -L "$outdir" ]] || { log_error "migrate_payload_export: $outdir is a symlink"; return 1; }
  ( umask 077; mkdir -p "$outdir" ) && chmod 700 "$outdir" || return 1
  paths=$(_migrate_payload_source_paths) || return 1

  tmp=$(umask 077; mktemp "$outdir/.paths.XXXXXX") || return 1
  { printf '%s' "${paths:+$paths$'\n'}" >"$tmp" && mv -f "$tmp" "$outdir/source.paths"; } || { rm -f "$tmp"; return 1; }

  tmp=$(umask 077; mktemp "$outdir/.config.XXXXXX") || return 1
  if ! { migrate_payload_begin "$tmp" && _migrate_payload_write "$tmp" "$rotate" "$paths" \
    && migrate_payload_end "$tmp" && mv -f "$tmp" "$outdir/config.payload"; }; then
    rm -f "$tmp"
    log_error "migration: cannot write $outdir/config.payload"
    return 1
  fi
  if [[ "$rotate" == 1 && "${MYSQL_MODE:-local}" == external ]]; then
    log_msg "External MySQL: database passwords are not rotated."
  fi
}

# Discover the source server configuration and export the payload into OUTDIR.
migrate_payload_discover_source() { # OUTDIR ROTATE
  if [[ "${MIGRATE_TEST_PRECOLLECT:-}" != 1 ]]; then
    migrate_payload_collect_source || return 1
  fi
  migrate_payload_export "$1" "$2"
}

# --- Loading and validation ---

# Set REPLY to the payload value of KEY after checking it with CHECK, a regex starting with ^ or a validator
# function. An "optional" value may be missing or empty. Errors name the key, never the value.
_migrate_payload_field() { # KEY CHECK [optional]
  local key=$1 check=$2
  REPLY=${MIGRATE_PAYLOAD[$key]:-}
  if [[ -z "$REPLY" ]]; then
    [[ "${3:-}" == optional ]] && return 0
    log_error "migration payload: missing $key"
    return 1
  fi
  if [[ "$check" == ^* ]]; then
    [[ "$REPLY" =~ $check ]] && return 0
  else
    "$check" "$REPLY" && return 0
  fi
  log_error "migration payload: invalid $key"
  [[ "$key" != HOSTNAME ]] \
    || log_error "the source hostname must be a single lowercase label (a-z, 0-9, hyphens), not a full domain name"
  return 1
}

# Like _migrate_payload_field for a newline-separated value.
_migrate_payload_lines() { # KEY
  REPLY=${MIGRATE_PAYLOAD[$1]:-}
  [[ "${REPLY//$'\n'/}" != *[[:cntrl:]]* ]] || { log_error "migration payload: invalid $1"; return 1; }
}

# Validate and load all SITE_* payload fields for one group into the arrays.
_migrate_payload_load_site() { # GROUP
  local group=$1 env key name domain_seen
  local text='^[^[:cntrl:]]+$' flag='^[01]$'
  _migrate_payload_field "SITE_GROUP_ENVIRONMENTS:$group" '^(production|staging|development)( (production|staging|development))*$' \
    || return 1
  SITE_GROUP_ENVIRONMENTS["$group"]=$REPLY
  _migrate_payload_field "SITE_GROUP_CANONICAL:$group" validate_domain optional || return 1
  SITE_GROUP_CANONICAL["$group"]=$REPLY
  _migrate_payload_field "SITE_GROUP_WORDPRESS:$group" "$flag" || return 1
  SITE_GROUP_WORDPRESS["$group"]=$REPLY
  name="optional"
  [[ "${SITE_GROUP_WORDPRESS[$group]}" == 0 ]] || name=""
  _migrate_payload_field "SITE_GROUP_TABLE_PREFIX:$group" '^[A-Za-z0-9_]{1,64}$' "$name" || return 1
  [[ -z "$REPLY" ]] || SITE_GROUP_TABLE_PREFIX["$group"]=$REPLY
  _migrate_payload_field "SITE_GROUP_DEPLOY_ENABLED:$group" "$flag" || return 1
  SITE_GROUP_DEPLOY_ENABLED["$group"]=$REPLY
  _migrate_payload_field "SITE_GROUP_DEPLOY_DISABLED:$group" '^(true|false)$' optional || return 1
  SITE_GROUP_DEPLOY_DISABLED["$group"]=${REPLY:-false}
  name=optional
  [[ "${SITE_GROUP_DEPLOY_ENABLED[$group]}" == 0 ]] || name=""
  _migrate_payload_field "SITE_GROUP_DEPLOY_REPO:$group" '^[^-[:space:][:cntrl:]][^[:space:][:cntrl:]]*$' "$name" || return 1
  SITE_GROUP_DEPLOY_REPO["$group"]=$REPLY
  _migrate_payload_field "SITE_GROUP_HTUSER:$group" '^[^:[:space:][:cntrl:]]+$' || return 1
  SITE_GROUP_HTUSER["$group"]=$REPLY
  _migrate_payload_field "SITE_GROUP_HTPASS:$group" "$text" optional || return 1
  [[ -z "$REPLY" ]] || SITE_GROUP_HTPASS["$group"]=$REPLY
  for name in "${_SITES_SALT_NAMES[@]}"; do
    _migrate_payload_field "SITE_GROUP_SALT:$group:$name" "$text" optional || return 1
    [[ -z "$REPLY" ]] || SITE_GROUP_SALT["$group:$name"]=$REPLY
  done

  for env in ${SITE_GROUP_ENVIRONMENTS[$group]}; do
    key="$group:$env"
    _migrate_payload_field "SITE_ENV_DOMAIN:$key" validate_domain || return 1
    for domain_seen in "${SITE_ENV_DOMAIN[@]}"; do
      [[ "$domain_seen" != "$REPLY" ]] || { log_error "migration payload: duplicate SITE_ENV_DOMAIN:$key"; return 1; }
    done
    SITE_ENV_DOMAIN["$key"]=$REPLY
    if [[ "${SITE_GROUP_WORDPRESS[$group]}" == 1 ]]; then
      # Local names go into SQL; an external server's names are only copied and may use other characters.
      if [[ "$MYSQL_MODE" == local ]]; then
        _migrate_payload_field "SITE_ENV_DBNAME:$key" validate_db_identifier || return 1
        ! migrate_mysql_system_schema "$REPLY" \
          || { log_error "migration payload: system database name in SITE_ENV_DBNAME:$key"; return 1; }
        SITE_ENV_DBNAME["$key"]=$REPLY
        _migrate_payload_field "SITE_ENV_DBUSER:$key" validate_db_username || return 1
        SITE_ENV_DBUSER["$key"]=$REPLY
      else
        _migrate_payload_field "SITE_ENV_DBNAME:$key" "$text" || return 1
        SITE_ENV_DBNAME["$key"]=$REPLY
        _migrate_payload_field "SITE_ENV_DBUSER:$key" "$text" || return 1
        SITE_ENV_DBUSER["$key"]=$REPLY
      fi
      _migrate_payload_field "SITE_ENV_DBPASS:$key" "$text" optional || return 1
      [[ -z "$REPLY" ]] || SITE_ENV_DBPASS["$key"]=$REPLY
      _migrate_payload_field "SITE_ENV_DBHOST:$key" '^[A-Za-z0-9._:-]+$' optional || return 1
      if [[ -z "$REPLY" ]]; then
        if [[ "$MYSQL_MODE" == local ]]; then REPLY=localhost
        else REPLY=$(mysql_db_host_value "$MYSQL_CNF_HOST" "$MYSQL_CNF_PORT")
        fi
      fi
      SITE_ENV_DBHOST["$key"]=$REPLY
    fi
    [[ "${SITE_GROUP_DEPLOY_ENABLED[$group]}" == 1 ]] || continue
    _migrate_payload_field "SITE_ENV_DEPLOY_BRANCH:$key" '^[A-Za-z0-9._/@#+=][A-Za-z0-9._/@#+=-]*$' || return 1
    SITE_ENV_DEPLOY_BRANCH["$key"]=$REPLY
    _migrate_payload_field "SITE_ENV_DEPLOY_TOKEN:$key" '^[A-Za-z0-9._~+/=-]+$' optional || return 1
    [[ -z "$REPLY" ]] || SITE_ENV_DEPLOY_TOKEN["$key"]=$REPLY
  done
}

# Validate and load root/tailnet access fields from the payload.
_migrate_payload_load_access() {
  local line user
  TAILNET_LOGIN_SERVER="" TAILNET_CIDR4="" TAILNET_CIDR6="" TAILNET_USER="" TAILNET_EXTRA_USERS=""
  TAILNET_SSH_EXTRA_USERS="" TAILNET_USER_PASSWORD_HASH="" TAILNET_ROOT_PASSWORD_HASH="" ROOT_AUTHORIZED_KEYS=""
  TAILNET_KEYS=()
  _migrate_payload_field TAILNET_ROOT_PASSWORD_HASH _tailnet_password_hash_valid optional || return 1
  TAILNET_ROOT_PASSWORD_HASH=$REPLY
  _migrate_payload_lines ROOT_AUTHORIZED_KEYS || return 1
  while IFS= read -r line; do
    [[ -n "$line" ]] || continue
    [[ "$line" =~ ^(ssh-|ecdsa-|sk-) ]] || { log_error "migration payload: invalid ROOT_AUTHORIZED_KEYS"; return 1; }
    ROOT_AUTHORIZED_KEYS+="${ROOT_AUTHORIZED_KEYS:+$'\n'}$line"
  done <<<"$REPLY"
  [[ "$USE_TAILNET" == 1 ]] || return 0

  _migrate_payload_field TAILNET_LOGIN_SERVER validate_tailnet_login_server || return 1
  TAILNET_LOGIN_SERVER=$REPLY
  _migrate_payload_field TAILNET_CIDR4 '^[0-9./]+$' && validate_cidr "$REPLY" 4 \
    || { log_error "migration payload: invalid TAILNET_CIDR4"; return 1; }
  TAILNET_CIDR4=$REPLY
  _migrate_payload_field TAILNET_CIDR6 '^[0-9A-Fa-f:./]+$' && validate_cidr "$REPLY" 6 \
    || { log_error "migration payload: invalid TAILNET_CIDR6"; return 1; }
  TAILNET_CIDR6=$REPLY
  _migrate_payload_field TAILNET_USER validate_tailnet_username || return 1
  TAILNET_USER=$REPLY
  _migrate_payload_field TAILNET_USER_PASSWORD_HASH _tailnet_password_hash_valid || return 1
  TAILNET_USER_PASSWORD_HASH=$REPLY
  _migrate_payload_field TAILNET_EXTRA_USERS '^[a-z0-9_ -]+$' optional || return 1
  TAILNET_EXTRA_USERS=$REPLY TAILNET_SSH_EXTRA_USERS=$REPLY
  for user in $TAILNET_EXTRA_USERS; do
    validate_tailnet_username "$user" || { log_error "migration payload: invalid TAILNET_EXTRA_USERS"; return 1; }
  done
  _migrate_payload_lines TAILNET_KEYS || return 1
  while IFS= read -r line; do
    [[ -n "$line" ]] || continue
    validate_tailnet_pubkey "$line" || { log_error "migration payload: invalid TAILNET_KEYS"; return 1; }
    TAILNET_KEYS+=("$line")
  done <<<"$REPLY"
  (( ${#TAILNET_KEYS[@]} > 0 )) || { log_error "migration payload: missing TAILNET_KEYS"; return 1; }
}

# Fill the globals read by the shared setup modules from MIGRATE_PAYLOAD. Secrets stay in plaintext in the SITE_*
# arrays; which of them must be present is checked by migrate_payload_check_secrets.
migrate_payload_load_arrays() {
  local group flag='^[01]$' text='^[^[:cntrl:]]+$'
  SITE_GROUPS=()
  SITE_GROUP_ENVIRONMENTS=() SITE_GROUP_CANONICAL=() SITE_GROUP_WORDPRESS=() SITE_GROUP_TABLE_PREFIX=() SITE_GROUP_SALT=()
  SITE_GROUP_DEPLOY_ENABLED=() SITE_GROUP_DEPLOY_REPO=() SITE_GROUP_DEPLOY_DISABLED=()
  SITE_GROUP_HTUSER=() SITE_GROUP_HTPASS=()
  SITE_ENV_DOMAIN=() SITE_ENV_DOCROOT=()
  SITE_ENV_DBNAME=() SITE_ENV_DBUSER=() SITE_ENV_DBPASS=() SITE_ENV_DBHOST=()
  SITE_ENV_DEPLOY_BRANCH=() SITE_ENV_DEPLOY_TOKEN=()

  _migrate_payload_field SETUP_VERSION "$text" || return 1; SETUP_VERSION=$REPLY
  _migrate_payload_field UBUNTU_RELEASE '^[0-9]{2}\.[0-9]{2}$' || return 1; UBUNTU_RELEASE=$REPLY
  _migrate_payload_field CONFIGURE_WORDPRESS "$flag" || return 1; CONFIGURE_WORDPRESS=$REPLY
  _migrate_payload_field MYSQL_MODE '^(local|external)$' || return 1; MYSQL_MODE=$REPLY
  _migrate_payload_field USE_TAILNET "$flag" || return 1; USE_TAILNET=$REPLY
  _migrate_payload_field DEPLOY_ENABLED "$flag" || return 1; DEPLOY_ENABLED=$REPLY
  _migrate_payload_field ROTATE "$flag" || return 1; ROTATE=$REPLY
  _migrate_payload_field HOSTNAME validate_tailnet_hostname || return 1; HOSTNAME=$REPLY
  _migrate_payload_field TIMEZONE '^[A-Za-z0-9_+./-]+$' || return 1; TIMEZONE=$REPLY
  _migrate_payload_field MYSQL_CNF_HOST '^[A-Za-z0-9._:-]+$' || return 1; MYSQL_CNF_HOST=$REPLY
  _migrate_payload_field MYSQL_CNF_PORT valid_tcp_port || return 1; MYSQL_CNF_PORT=$REPLY
  _migrate_payload_field MYSQL_CNF_USER '^[A-Za-z0-9._@-]+$' || return 1; MYSQL_CNF_USER=$REPLY
  _migrate_payload_field MYSQL_CNF_PASSWORD "$text" || return 1; MYSQL_CNF_PASSWORD=$REPLY
  _migrate_payload_lines SSL_VHOSTS || return 1; SSL_VHOSTS=$REPLY
  _migrate_payload_lines SOURCE_PATHS || return 1; SOURCE_PATHS=$REPLY
  _migrate_payload_lines SOURCE_SIZES || return 1; SOURCE_SIZES=$REPLY
  _migrate_payload_field DB_SIZE_KB '^[0-9]{1,15}$' optional || return 1; DB_SIZE_KB=${REPLY:-0}

  _migrate_payload_lines SITE_GROUPS || return 1
  while IFS= read -r group; do
    [[ -n "$group" ]] || continue
    [[ "$group" =~ ^[A-Za-z0-9][A-Za-z0-9._-]*$ && " ${SITE_GROUPS[*]} " != *" $group "* ]] \
      || { log_error "migration payload: invalid SITE_GROUPS"; return 1; }
    SITE_GROUPS+=("$group")
  done <<<"$REPLY"
  SITE_GROUP_COUNT=${#SITE_GROUPS[@]}
  (( SITE_GROUP_COUNT > 0 )) && [[ "${MIGRATE_PAYLOAD[SITE_GROUP_COUNT]:-}" == "$SITE_GROUP_COUNT" ]] \
    || { log_error "migration payload: invalid SITE_GROUPS or SITE_GROUP_COUNT"; return 1; }
  for group in "${SITE_GROUPS[@]}"; do
    _migrate_payload_load_site "$group" || return 1
  done
  _migrate_payload_load_access
}

# True if the source reported PATH as existing.
migrate_payload_has_source_path() { # PATH
  local want=${1%/} line
  while IFS= read -r line; do
    [[ -z "$line" || "${line%/}" != "$want" ]] || return 0
  done <<<"${SOURCE_PATHS:-}"
  return 1
}

# Set SSL_VHOST_PATHS/SSL_VHOST_NAMES from the payload's "source_path|enabled_basename" records, rejecting a record
# that could reach another file or replace a vhost rendered here.
migrate_payload_ssl_records() {
  local record path name key
  SSL_VHOST_PATHS=() SSL_VHOST_NAMES=()
  while IFS= read -r record; do
    [[ -n "$record" ]] || continue
    path=${record%%|*} name=${record#*|}
    [[ "$record" == *'|'* && "$path" =~ ^/[A-Za-z0-9._+:/=,@-]+$ && "$path/" != */../* \
      && "$path" != /root/lamp-setup-* && "$name" =~ ^[A-Za-z0-9._-]+\.conf$ ]] \
      && migrate_payload_has_source_path "$path" \
      || { log_error "migration payload: invalid SSL vhost record"; return 1; }
    for key in "${!SITE_ENV_DOMAIN[@]}"; do
      [[ "$name" != "${SITE_ENV_DOMAIN[$key]}.conf" ]] \
        || { log_error "migration payload: SSL vhost would replace the site vhost $name"; return 1; }
    done
    SSL_VHOST_PATHS+=("$path")
    SSL_VHOST_NAMES+=("$name")
  done <<<"${SSL_VHOSTS:-}"
}

# Fail with an error when a required secret value is empty.
_migrate_payload_require_secret() { # VALUE KEY
  [[ -n "$1" ]] || { log_error "migration payload: missing $2"; return 1; }
}

# Check that every secret the target will not generate itself is present in the loaded arrays.
migrate_payload_check_secrets() {
  local group env key name
  [[ "${ROTATE:-}" == 0 || "${ROTATE:-}" == 1 ]] || { log_error "payload arrays are not loaded"; return 1; }
  for group in "${SITE_GROUPS[@]}"; do
    if [[ "$ROTATE" == 0 ]]; then
      _migrate_payload_require_secret "${SITE_GROUP_HTPASS[$group]:-}" "SITE_GROUP_HTPASS:$group" || return 1
      if [[ "${SITE_GROUP_WORDPRESS[$group]}" == 1 ]]; then
        for name in "${_SITES_SALT_NAMES[@]}"; do
          _migrate_payload_require_secret "${SITE_GROUP_SALT[$group:$name]:-}" "SITE_GROUP_SALT:$group:$name" || return 1
        done
      fi
    fi
    for env in ${SITE_GROUP_ENVIRONMENTS[$group]}; do
      key="$group:$env"
      if [[ "${SITE_GROUP_WORDPRESS[$group]}" == 1 && ( "$ROTATE" == 0 || "$MYSQL_MODE" == external ) ]]; then
        _migrate_payload_require_secret "${SITE_ENV_DBPASS[$key]:-}" "SITE_ENV_DBPASS:$key" || return 1
      fi
      if [[ "${SITE_GROUP_DEPLOY_ENABLED[$group]}" == 1 && "$ROTATE" == 0 ]]; then
        _migrate_payload_require_secret "${SITE_ENV_DEPLOY_TOKEN[$key]:-}" "SITE_ENV_DEPLOY_TOKEN:$key" || return 1
      fi
    done
  done
}

# Load MIGRATE_PAYLOAD into the setup globals and check everything the target relies on. The source runs this before
# entering maintenance and the target before changing anything, so neither finds a bad value halfway.
migrate_payload_validate() {
  local group env record zoneinfo=${MIGRATE_ZONEINFO_DIR:-/usr/share/zoneinfo}
  migrate_payload_load_arrays || return 1
  [[ "$TIMEZONE" != /* && "$TIMEZONE" != *..* && -f "$zoneinfo/$TIMEZONE" ]] \
    || { log_error "migration payload: unknown TIMEZONE"; return 1; }
  # The generated site files name all three environments.
  for group in "${SITE_GROUPS[@]}"; do
    for env in production staging development; do
      [[ " ${SITE_GROUP_ENVIRONMENTS[$group]} " == *" $env "* ]] || {
        log_error "site $group has no $env environment; production, staging and development are all required"
        return 1
      }
    done
  done
  if [[ "$USE_TAILNET" == 1 ]] && ! validate_tailnet_hostname "$HOSTNAME-migrate"; then
    log_error "the source hostname is too long for the temporary tailnet name $HOSTNAME-migrate"
    return 1
  fi
  if [[ "$MYSQL_MODE" == external && "$MYSQL_CNF_HOST" == *:* ]] && (( 10#$MYSQL_CNF_PORT != 3306 )); then
    log_error "use a host name instead of an IPv6 address with a non-default MySQL port"
    return 1
  fi
  if [[ "$ROTATE" == 0 ]]; then
    [[ "${MIGRATE_PAYLOAD[ENC_KEY]:-}" =~ ^[0-9a-fA-F]{64}$ && "${MIGRATE_PAYLOAD[ENC_IV]:-}" =~ ^[0-9a-fA-F]{32}$ ]] \
      || { log_error "migration payload: missing or invalid encryption key/IV"; return 1; }
  fi
  while IFS= read -r record; do
    [[ -z "$record" || "$record" =~ ^[0-9]{1,15}\|/[A-Za-z0-9._+:/=,@-]+$ ]] \
      || { log_error "migration payload: invalid SOURCE_SIZES"; return 1; }
  done <<<"$SOURCE_SIZES"
  migrate_payload_check_secrets && migrate_payload_ssl_records
}
