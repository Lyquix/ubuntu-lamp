#!/usr/bin/env bash
# Version: 6.0.0
# Tests for source migration payload discovery and export: secret readers, MySQL option file and timezone
# helpers, payload serialization with and without rotation, and discovery against a fixture host tree.
set -Eeuo pipefail
cd "$(dirname "$0")/.."
. tests/lib.sh
. scripts/lib/24.04/shared/common.sh
. scripts/lib/24.04/migrate/common.sh
. scripts/lib/24.04/migrate/payload.sh

work=$(mktemp -d); trap 'rm -rf "$work"' EXIT
key=$(printf 'a%.0s' {1..64}); iv=$(printf 'b%.0s' {1..32})
ct=$(encrypt_value 'db secret' "$key")
assert_eq "db secret" "$(migrate_decrypt_value "$ct" "$key" "$iv")"
assert_exit_code 1 migrate_decrypt_value "$ct" "$(printf 'c%.0s' {1..64})" "$iv" 2>/dev/null
cat >"$work/wp-secrets.php" <<PHP
<?php
return [
  'production' => [ 'DB_NAME' => '$(encrypt_value dbname "$key")', 'DB_USER' => '$(encrypt_value dbuser "$key")', 'DB_PASSWORD' => '$ct', 'DB_HOST' => 'localhost' ],
];
PHP
assert_eq "$ct" "$(migrate_read_live_secret "$work/wp-secrets.php" production DB_PASSWORD)"
assert_exit_code 1 migrate_read_live_secret "$work/wp-secrets.php" staging DB_PASSWORD

# MySQL option file: only the [client] section, quoted and unquoted values.
cat >"$work/my.cnf" <<'CNF'
[mysqldump]
password=other
[client]
user=root
password="p\"ass"
host=db.example
port=3307
CNF
assert_eq 'p"ass' "$(migrate_read_mysql_cnf_password "$work/my.cnf")"
assert_eq 'root' "$(migrate_read_mysql_cnf_user "$work/my.cnf")"
printf '[client]\npassword="a\\\\b\\\\"\n' >"$work/back.cnf"
assert_eq 'a\b\' "$(migrate_read_mysql_cnf_password "$work/back.cnf")"
printf '[client]\n  password = plain#1  \n' >"$work/plain.cnf"
assert_eq 'plain#1' "$(migrate_read_mysql_cnf_password "$work/plain.cnf")"
printf '[mysqldump]\npassword=x\n' >"$work/noclient.cnf"
assert_exit_code 1 migrate_read_mysql_cnf_password "$work/noclient.cnf"

# Timezone name from the timezone file or the localtime link, validated against zoneinfo.
mkdir -p "$work/zoneinfo/Europe"
: >"$work/zoneinfo/Europe/Paris"
tz_name() { MIGRATE_ZONEINFO_DIR="$work/zoneinfo" MIGRATE_TIMEZONE_FILE="$1" MIGRATE_LOCALTIME_LINK="$2" migrate_timezone_name; }
printf 'Europe/Paris\n' >"$work/timezone"
assert_eq "Europe/Paris" "$(tz_name "$work/timezone" "$work/absent")"
ln -s "$work/zoneinfo/Europe/Paris" "$work/localtime"
assert_eq "Europe/Paris" "$(tz_name "$work/absent" "$work/localtime")"
printf 'Europe/Nowhere\n' >"$work/timezone.bad"
assert_exit_code 1 tz_name "$work/timezone.bad" "$work/localtime"
printf '../zoneinfo/Europe/Paris\n' >"$work/timezone.bad"
assert_exit_code 1 tz_name "$work/timezone.bad" "$work/localtime"
assert_exit_code 1 tz_name "$work/absent" "$work/absent"

# Serialize a fixture discovery state without touching host config.
SETUP_VERSION=6.0.0 CONFIGURE_WORDPRESS=1 MYSQL_MODE=local USE_TAILNET=0 DEPLOY_ENABLED=1 ROTATE=0
HOSTNAME=web01 TIMEZONE=Etc/UTC MYSQL_CNF_HOST=localhost MYSQL_CNF_PORT=3306 MYSQL_CNF_USER=root MYSQL_CNF_PASSWORD=rootpass
ENC_KEY=$key ENC_IV=$iv
declare -A SITE_GROUP_ENVIRONMENTS=([example.com]="production staging development")
declare -A SITE_GROUP_CANONICAL=([example.com]=www.example.com)
declare -A SITE_GROUP_WORDPRESS=([example.com]=1)
declare -A SITE_GROUP_TABLE_PREFIX=([example.com]=custom_wp_)
declare -A SITE_ENV_DOMAIN=([example.com:production]=example.com [example.com:staging]=stg.example.com [example.com:development]=dev.example.com)
declare -A SITE_ENV_DBNAME=([example.com:production]=prod [example.com:staging]=stg [example.com:development]=dev)
declare -A SITE_ENV_DBUSER=([example.com:production]=uprod [example.com:staging]=ustg [example.com:development]=udev)
declare -A SITE_ENV_DBPASS=([example.com:production]=pp [example.com:staging]=ps [example.com:development]=pd)
declare -A SITE_ENV_DBHOST=([example.com:production]=localhost [example.com:staging]=localhost [example.com:development]=localhost)
declare -A SITE_GROUP_DEPLOY_ENABLED=([example.com]=1)
declare -A SITE_GROUP_DEPLOY_REPO=([example.com]="git@example.com/site.git")
declare -A SITE_GROUP_DEPLOY_DISABLED=([example.com]=false)
declare -A SITE_ENV_DEPLOY_BRANCH=([example.com:production]=main [example.com:staging]=staging [example.com:development]=development)
declare -A SITE_ENV_DEPLOY_TOKEN=([example.com:production]=tprod [example.com:staging]=tstg [example.com:development]=tdev)
declare -A SITE_GROUP_HTUSER=([example.com]=example)
declare -A SITE_GROUP_HTPASS=([example.com]=review)
declare -A SITE_GROUP_SALT=([example.com:AUTH_KEY]=encsalt)
SITE_GROUPS=(example.com) SITE_GROUP_COUNT=1
TAILNET_LOGIN_SERVER="" TAILNET_CIDR4="" TAILNET_CIDR6="" TAILNET_USER="" TAILNET_EXTRA_USERS="" TAILNET_KEYS="" TAILNET_USER_PASSWORD_HASH="" TAILNET_ROOT_PASSWORD_HASH="" ROOT_AUTHORIZED_KEYS=""
SSL_VHOSTS="example.com-le-ssl.conf" UBUNTU_RELEASE=24.04
migrate_payload_export "$work/out0" 0
migrate_payload_load "$work/out0/config.payload"
assert_eq "example.com" "${MIGRATE_PAYLOAD[SITE_ENV_DOMAIN:example.com:production]}"
assert_eq "pp" "${MIGRATE_PAYLOAD[SITE_ENV_DBPASS:example.com:production]}"
assert_eq "$key" "${MIGRATE_PAYLOAD[ENC_KEY]}"
assert_eq "encsalt" "${MIGRATE_PAYLOAD[SITE_GROUP_SALT:example.com:AUTH_KEY]}"
assert_eq "example.com" "${MIGRATE_PAYLOAD[SITE_GROUPS]}"
assert_eq "1" "${MIGRATE_PAYLOAD[SITE_GROUP_COUNT]}"
assert_eq "production staging development" "${MIGRATE_PAYLOAD[SITE_GROUP_ENVIRONMENTS:example.com]}"
assert_eq "custom_wp_" "${MIGRATE_PAYLOAD[SITE_GROUP_TABLE_PREFIX:example.com]}"
assert_eq "example.com-le-ssl.conf" "${MIGRATE_PAYLOAD[SSL_VHOSTS]}"
assert_eq "0" "${MIGRATE_PAYLOAD[ROTATE]}"
assert_eq "24.04" "${MIGRATE_PAYLOAD[UBUNTU_RELEASE]}"
assert_file_mode "$work/out0" 700
assert_file_mode "$work/out0/config.payload" 600
assert_file_mode "$work/out0/source.paths" 600
assert_eq "$(<"$work/out0/source.paths")" "${MIGRATE_PAYLOAD[SOURCE_PATHS]}"

migrate_payload_export "$work/out1" 1
migrate_payload_load "$work/out1/config.payload"
for omitted in ENC_KEY ENC_IV SITE_ENV_DBPASS:example.com:production SITE_GROUP_SALT:example.com:AUTH_KEY \
  SITE_ENV_DEPLOY_TOKEN:example.com:production SITE_GROUP_HTPASS:example.com; do
  [[ -z "${MIGRATE_PAYLOAD[$omitted]+x}" ]] || fail "$omitted kept on rotation"
done
assert_eq "uprod" "${MIGRATE_PAYLOAD[SITE_ENV_DBUSER:example.com:production]}"
assert_eq "main" "${MIGRATE_PAYLOAD[SITE_ENV_DEPLOY_BRANCH:example.com:production]}"
assert_eq "rootpass" "${MIGRATE_PAYLOAD[MYSQL_CNF_PASSWORD]}"
assert_eq "example" "${MIGRATE_PAYLOAD[SITE_GROUP_HTUSER:example.com]}"

# External database passwords are never rotated, so they stay in the payload.
MYSQL_MODE=external
out=$(migrate_payload_export "$work/out2" 1)
assert_contains "$out" "not rotated"
assert_not_contains "$out" "pp"
migrate_payload_load "$work/out2/config.payload"
assert_eq "pp" "${MIGRATE_PAYLOAD[SITE_ENV_DBPASS:example.com:production]}"
[[ -z "${MIGRATE_PAYLOAD[ENC_KEY]+x}" ]] || fail "encryption key kept on external rotation"
assert_exit_code 1 migrate_payload_export "$work/out3" 2 2>/dev/null
MIGRATE_TEST_PRECOLLECT=1 migrate_payload_discover_source "$work/out4" 0
[[ -f "$work/out4/config.payload" ]] || fail "precollected discovery did not export"

# Domains longer than the old 80-character key limit export and load.
long=$(printf 'a%.0s' {1..56}).com
(
  SITE_GROUPS=("$long")
  SITE_GROUP_ENVIRONMENTS[$long]="development"
  SITE_GROUP_TABLE_PREFIX[$long]=longprefix_
  SITE_ENV_DEPLOY_BRANCH[$long:development]=development
  SITE_GROUP_SALT[$long:SECURE_AUTH_SALT]=longsalt
  migrate_payload_export "$work/long" 0
  migrate_payload_load "$work/long/config.payload"
  assert_eq "development" "${MIGRATE_PAYLOAD[SITE_ENV_DEPLOY_BRANCH:$long:development]}"
  assert_eq "longsalt" "${MIGRATE_PAYLOAD[SITE_GROUP_SALT:$long:SECURE_AUTH_SALT]}"
)

# --- Discovery against a fixture host tree ----------------------------------------------------
host="$work/host"
mkdir -p "$host"/{www,sites-enabled,sites-available,etc,auth,dropin,home,bin,letsencrypt,ssh,zoneinfo/Etc}
SITES_ENABLED_DIR="$host/sites-enabled" SITES_WEB_ROOT="$host/www" SITE_AUTH_DIR="$host/auth" TEMPLATE_DIR=templates/24.04

enc() { encrypt_value "$1" "$key"; }
declare -A domains=([production]=example.com [staging]=stg.example.com [development]=dev.example.com)
declare -a tpl=(PRODUCTION_DOMAIN=example.com STAGING_DOMAIN=stg.example.com DEVELOPMENT_DOMAIN=dev.example.com)
declare -a wp=("${tpl[@]}") deploy=("${tpl[@]}")
for env in production staging development; do
  up=${env^^}
  wp+=("${up}_DBNAME=$(enc "name_$env")" "${up}_DBUSER=$(enc "user_$env")" "${up}_DBPASS=$(enc "pass-$env")" "${up}_DBHOST=localhost")
  deploy+=("${up}_BRANCH_LITERAL='branch-$env'" "${up}_TOKEN=$(enc "token-$env")")
done
for salt in AUTH_KEY SECURE_AUTH_KEY LOGGED_IN_KEY NONCE_KEY AUTH_SALT SECURE_AUTH_SALT LOGGED_IN_SALT NONCE_SALT; do
  wp+=("$salt=$(enc "salt-$salt")")
done
deploy+=("GITADDR_LITERAL='git@example.com:site.git'")
for env in production staging development; do
  d=${domains[$env]}
  mkdir -p "$host/www/$d/public_html"
  render_template templates/24.04/public_html/wp-secrets.php.tpl "$host/www/$d/public_html/wp-secrets.php" 0600 "${wp[@]}"
  render_template templates/24.04/public_html/deploy-config.php.tpl "$host/www/$d/public_html/deploy-config.php" 0600 "${deploy[@]}"
  printf "<?php\n\$table_prefix = 'custom_wp_';\n" >"$host/www/$d/public_html/wp-config.php"
  printf '<VirtualHost *:80>\nServerName %s\nDocumentRoot %s/\nSetEnv WPCONFIG_ENVNAME %s\n</VirtualHost>\n' \
    "$d" "$host/www/$d/public_html" "$env" >"$host/sites-available/$d.conf"
  ln -s "$host/sites-available/$d.conf" "$host/sites-enabled/$d.conf"
done
printf '<VirtualHost *:443>\nServerName example.com\nDocumentRoot %s/\nSetEnv WPCONFIG_ENVNAME production\nSSLEngine on\n</VirtualHost>\n' \
  "$host/www/example.com/public_html" >"$host/sites-available/example.com-le-ssl.conf"
ln -s "$host/sites-available/example.com-le-ssl.conf" "$host/sites-enabled/example.com-le-ssl.conf"
printf 'AUTH_USER=reviewer\nAUTH_PASSWORD=basic-secret\n' >"$host/auth/stg.example.com.env"

printf 'SETUP_VERSION=6.0.0\nCONFIGURE_WORDPRESS=1\nMYSQL_MODE=local\nUSE_TAILNET=1\nDEPLOY_ENABLED=1\n' >"$host/etc/setup.env"
chmod 600 "$host/etc/setup.env"
printf '[client]\nhost=localhost\nport=3306\nuser=root\npassword="admin-secret"\n' >"$host/etc/my.cnf"
printf 'SetEnv WPCONFIG_ENCKEY %s\nSetEnv WPCONFIG_ENCIV %s\n' "$key" "$iv" >"$host/etc/lyquix.conf"
printf 'web01\n' >"$host/etc/hostname"
printf 'Etc/UTC\n' >"$host/etc/timezone"
printf 'ID=ubuntu\nVERSION_ID="26.04"\n' >"$host/etc/os-release"
: >"$host/zoneinfo/Etc/UTC"
printf 'TAILNET_CIDR4="100.64.0.0/10"\nTAILNET_CIDR6="fd7a:115c:a1e0::/48"\nTAILNET_USER="ops"\n' >"$host/etc/tailnet.env"
printf 'AllowUsers root ops ubuntu\n' >"$host/dropin/01-lyquix-root.conf"
printf 'root:$6$roothash:1::::::\nops:$6$opshash:1::::::\n' >"$host/etc/shadow"
ssh-keygen -q -t ed25519 -N '' -C ops@laptop -f "$host/opskey"
opspub=$(<"$host/opskey.pub")
mkdir -p "$host/home/.ssh"
printf '# comment\nno-port-forwarding,from="100.64.0.0/10,fd7a:115c:a1e0::/48" %s\nssh-ed25519 broken\n' "$opspub" >"$host/home/.ssh/authorized_keys"
printf 'command="false" ssh-rsa AAAA ignored\n%s\n' "$opspub" >"$host/etc/root_keys"
cat >"$host/bin/getent" <<SH
#!/usr/bin/env bash
printf 'ops:x:1001:1001::$host/home:/bin/bash\n'
SH
cat >"$host/bin/tailscale" <<'SH'
#!/usr/bin/env bash
printf '{\n\t"ControlURL": "https://hs.example",\n\t"Hostname": "web01"\n}\n'
SH
chmod +x "$host/bin/getent" "$host/bin/tailscale"
printf 'x\n' >"$host/ssh/ssh_host_ed25519_key"
printf 'x\n' >"$host/etc/daily-backup.env"
mkdir -p "$host/backups/site-sync" "$host/backups/update" "$host/web-home/.ssh"
for name in php-git-deploy_key php-git-deploy_key.pub known_hosts id_rsa; do printf 'x\n' >"$host/web-home/.ssh/$name"; done
ln -s "$host/etc/shadow" "$host/web-home/.ssh/config"

collect() ( # OUTDIR ROTATE
  PATH="$host/bin:$PATH" TMPDIR="$work" \
    SETUP_ENV_FILE="$host/etc/setup.env" SETUP_ENV_OWNER="$(id -un):$(id -gn)" MYSQL_CNF="$host/etc/my.cnf" \
    APACHE_CONF="$host/etc/lyquix.conf" WPCLI_ENV_FILE="$host/etc/wpcli.env" \
    MIGRATE_SOURCE_OS_RELEASE="$host/etc/os-release" \
    MIGRATE_HOSTNAME_FILE="$host/etc/hostname" MIGRATE_TIMEZONE_FILE="$host/etc/timezone" MIGRATE_ZONEINFO_DIR="$host/zoneinfo" \
    SECURITY_TAILNET_ENV_FILE="$host/etc/tailnet.env" SECURITY_SSHD_DROPIN_DIR="$host/dropin" \
    MIGRATE_SHADOW_FILE="$host/etc/shadow" MIGRATE_ROOT_AUTHORIZED_KEYS="$host/etc/root_keys" \
    MIGRATE_SITE_SYNC_ENV="$host/etc/site-sync.env" MIGRATE_ROOT_LYQUIX_DIR="$host/root-lyquix" \
    MIGRATE_DAILY_BACKUP_ENV="$host/etc/daily-backup.env" MIGRATE_LETSENCRYPT_DIR="$host/letsencrypt" \
    MIGRATE_LOG_DIR="$host/logs" MIGRATE_BACKUP_DIR="$host/backups" MIGRATE_SSH_DIR="$host/ssh" \
    MIGRATE_WWW_HOME="$host/web-home"
  migrate_payload_discover_source "$1" "$2"
)

listing() { find "$host" -printf '%p %m %s %T@\n' | sort; }
before=$(listing)
out=$(collect "$work/live0" 0 2>&1)
assert_eq "$before" "$(listing)" "discovery must not change the source"
for secret in admin-secret pass-production token-production salt-AUTH_KEY basic-secret '$6$opshash' "$key"; do
  assert_not_contains "$out" "$secret"
done
migrate_payload_load "$work/live0/config.payload"
p() { printf '%s' "${MIGRATE_PAYLOAD[$1]-<missing>}"; }
assert_eq "web01" "$(p HOSTNAME)"
assert_eq "Etc/UTC" "$(p TIMEZONE)"
assert_eq "6.0.0" "$(p SETUP_VERSION)"
assert_eq "26.04" "$(p UBUNTU_RELEASE)"
assert_eq "admin-secret" "$(p MYSQL_CNF_PASSWORD)"
assert_eq "root" "$(p MYSQL_CNF_USER)"
assert_eq "example.com" "$(p SITE_GROUPS)"
assert_eq "1" "$(p SITE_GROUP_WORDPRESS:example.com)"
assert_eq "custom_wp_" "$(p SITE_GROUP_TABLE_PREFIX:example.com)"
for env in production staging development; do
  assert_eq "name_$env" "$(p SITE_ENV_DBNAME:example.com:$env)"
  assert_eq "user_$env" "$(p SITE_ENV_DBUSER:example.com:$env)"
  assert_eq "pass-$env" "$(p SITE_ENV_DBPASS:example.com:$env)"
  assert_eq "localhost" "$(p SITE_ENV_DBHOST:example.com:$env)"
  assert_eq "branch-$env" "$(p SITE_ENV_DEPLOY_BRANCH:example.com:$env)"
  assert_eq "token-$env" "$(p SITE_ENV_DEPLOY_TOKEN:example.com:$env)"
done
assert_eq "salt-NONCE_SALT" "$(p SITE_GROUP_SALT:example.com:NONCE_SALT)"
assert_eq "git@example.com:site.git" "$(p SITE_GROUP_DEPLOY_REPO:example.com)"
assert_eq "false" "$(p SITE_GROUP_DEPLOY_DISABLED:example.com)"
assert_eq "reviewer" "$(p SITE_GROUP_HTUSER:example.com)"
assert_eq "basic-secret" "$(p SITE_GROUP_HTPASS:example.com)"
assert_eq "https://hs.example" "$(p TAILNET_LOGIN_SERVER)"
assert_eq "100.64.0.0/10" "$(p TAILNET_CIDR4)"
assert_eq "ops" "$(p TAILNET_USER)"
assert_eq "ubuntu" "$(p TAILNET_EXTRA_USERS)"
assert_eq "$opspub" "$(p TAILNET_KEYS)"
assert_eq '$6$opshash' "$(p TAILNET_USER_PASSWORD_HASH)"
assert_eq '$6$roothash' "$(p TAILNET_ROOT_PASSWORD_HASH)"
assert_eq "$opspub" "$(p ROOT_AUTHORIZED_KEYS)"
assert_eq "$host/sites-available/example.com-le-ssl.conf|example.com-le-ssl.conf" "$(p SSL_VHOSTS)"
assert_eq "$host/www
$host/etc/daily-backup.env
$host/letsencrypt
$host/backups
$host/ssh/ssh_host_ed25519_key
$host/sites-available/example.com-le-ssl.conf
$host/web-home/.ssh/php-git-deploy_key
$host/web-home/.ssh/php-git-deploy_key.pub
$host/web-home/.ssh/known_hosts" "$(p SOURCE_PATHS)"

# What discovery exports passes the checks shared by both servers.
( MIGRATE_ZONEINFO_DIR="$host/zoneinfo"; migrate_payload_validate ) || fail "discovered configuration rejected"

# --- Validation ---
(
  . tests/migrate-fixture.sh
  migrate_fixture_source "$work"
  migrate_payload_export "$work/valid" 0
  migrate_payload_load "$work/valid/config.payload"
  migrate_payload_validate
  assert_eq 0 "$DB_SIZE_KB"
  rejects() { # EXPECTED_MESSAGE KEY VALUE [KEY VALUE...]
    local rc=0 out message=$1
    shift
    migrate_payload_load "$work/valid/config.payload"
    while (( $# )); do MIGRATE_PAYLOAD[$1]=$2; shift 2; done
    out=$(migrate_payload_validate 2>&1) || rc=$?
    assert_eq 1 "$rc" "validation of a payload with: $message"
    assert_contains "$out" "$message"
    assert_not_contains "$out" payload-secret
  }
  rejects 'invalid SITE_GROUP_TABLE_PREFIX:example.com' SITE_GROUP_TABLE_PREFIX:example.com 'wp-bad'
  rejects 'missing SITE_GROUP_TABLE_PREFIX:example.com' SITE_GROUP_TABLE_PREFIX:example.com ''
  rejects 'single lowercase label' HOSTNAME web1.example.com
  rejects 'unknown TIMEZONE' TIMEZONE No/Such_Zone
  rejects 'site example.com has no staging environment' SITE_GROUP_ENVIRONMENTS:example.com 'production development'
  rejects 'encryption key/IV' ENC_KEY abc
  rejects 'missing SITE_ENV_DBPASS:example.com:staging' SITE_ENV_DBPASS:example.com:staging ''
  rejects 'missing SITE_GROUP_SALT:example.com:AUTH_KEY' SITE_GROUP_SALT:example.com:AUTH_KEY ''
  rejects 'system database name' SITE_ENV_DBNAME:example.com:staging mysql
  rejects 'invalid SSL vhost record' SSL_VHOSTS '/etc/shadow|x.conf'
  rejects 'missing SITE_GROUP_DEPLOY_REPO:example.com' SITE_GROUP_DEPLOY_ENABLED:example.com 1
  rejects 'missing TAILNET_LOGIN_SERVER' USE_TAILNET 1
  rejects 'IPv6 address' MYSQL_MODE external MYSQL_CNF_HOST 2001:db8::1 MYSQL_CNF_PORT 3307
  rejects 'invalid SOURCE_SIZES' SOURCE_SIZES 'x|/srv/www'
  rejects 'invalid DB_SIZE_KB' DB_SIZE_KB -1

  # Sizes: one record per source path; site-sync and update backups are left out.
  mkdir -p "$work/src/backups/site-sync"
  head -c 3000000 /dev/zero >"$work/src/backups/site-sync/big"
  head -c 300000 /dev/zero >"$work/src/www/example.com/public_html/upload"
  migrate_payload_measure_source
  [[ "$SOURCE_SIZES" =~ ^([0-9]+)\|$work/src/www$'\n'([0-9]+)\|$work/src/backups$ ]] || fail "sizes: $SOURCE_SIZES"
  (( BASH_REMATCH[1] >= 293 && BASH_REMATCH[2] < 1000 )) || fail "sizes: $SOURCE_SIZES"
  MIGRATE_DU_BIN=false assert_exit_code 1 migrate_payload_measure_source 2>/dev/null
)

# A missing or unsupported source release stops discovery.
for release in $'ID=ubuntu\nVERSION_ID="22.04"' $'ID=debian\nVERSION_ID="26.04"' 'ID=ubuntu'; do
  printf '%s\n' "$release" >"$host/etc/os-release"
  rc=0; out=$(collect "$work/release" 0 2>&1) || rc=$?
  assert_eq 1 "$rc"
  assert_contains "$out" "Ubuntu release"
  [[ ! -e "$work/release/config.payload" ]] || fail "payload written without a source release"
done
printf 'ID=ubuntu\nVERSION_ID="26.04"\n' >"$host/etc/os-release"

# A missing per-environment config fails without printing secrets or leaving a payload.
rm "$host/www/stg.example.com/public_html/wp-secrets.php"
rc=0; out=$(collect "$work/live1" 0 2>&1) || rc=$?
assert_eq 1 "$rc"
assert_contains "$out" "example.com:staging"
assert_not_contains "$out" "pass-"
[[ ! -e "$work/live1/config.payload" ]] || fail "payload written despite failed discovery"

# wp-config.php without any usable wp-secrets.php must not export the site as non-WordPress: that would leave its
# databases behind. A symlinked wp-secrets.php is not usable.
rm "$host"/www/*example.com/public_html/wp-secrets.php 2>/dev/null || true
expect_wordpress_failure() { # OUTDIR
  local rc=0 out
  out=$(collect "$1" 0 2>&1) || rc=$?
  assert_eq 1 "$rc" "discovery without wp-secrets.php"
  assert_contains "$out" "wp-config.php but no usable wp-secrets.php"
  assert_contains "$out" "example.com"
  assert_not_contains "$out" "token-"
  [[ ! -e "$1/config.payload" ]] || fail "payload written despite missing wp-secrets.php"
}
expect_wordpress_failure "$work/live2"
ln -s "$work/wp-secrets.php" "$host/www/example.com/public_html/wp-secrets.php"
expect_wordpress_failure "$work/live3"
rm "$host/www/example.com/public_html/wp-secrets.php"

# Without WordPress configured the same tree exports with no database values.
sed -i 's/^CONFIGURE_WORDPRESS=1$/CONFIGURE_WORDPRESS=0/' "$host/etc/setup.env"
out=$(collect "$work/live4" 0 2>&1)
migrate_payload_load "$work/live4/config.payload"
assert_eq "0" "$(p SITE_GROUP_WORDPRESS:example.com)"
assert_eq "<missing>" "$(p SITE_ENV_DBNAME:example.com:production)"

echo "PASS: migrate payload"
