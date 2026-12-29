#!/usr/bin/env bash
# Version: 6.0.0
# Shared fixture of the migration suites: a discovered source server that passes every migration check, and stubs for
# the MySQL and disk commands of the checks. Sourced after tests/lib.sh and migrate/payload.sh; tests nothing.

# Set the globals that discovery collects, for the WordPress site example.com, and keep the scanned paths in WORK.
migrate_fixture_source() { # WORK
  local work=$1 env domain name
  SETUP_VERSION=6.0.0 UBUNTU_RELEASE=24.04 CONFIGURE_WORDPRESS=1 MYSQL_MODE=local USE_TAILNET=0 DEPLOY_ENABLED=0
  HOSTNAME=web01 TIMEZONE=Etc/UTC
  MYSQL_CNF_HOST=localhost MYSQL_CNF_PORT=3306 MYSQL_CNF_USER=root MYSQL_CNF_PASSWORD=payload-secret
  ENC_KEY=$(printf 'a%.0s' {1..64}) ENC_IV=$(printf 'b%.0s' {1..32})
  SITE_GROUPS=(example.com)
  SITE_GROUP_ENVIRONMENTS=([example.com]="production staging development")
  SITE_GROUP_CANONICAL=([example.com]=www.example.com) SITE_GROUP_WORDPRESS=([example.com]=1)
  SITE_GROUP_TABLE_PREFIX=([example.com]=example_custom_)
  SITE_GROUP_DEPLOY_ENABLED=([example.com]=0) SITE_GROUP_DEPLOY_DISABLED=() SITE_GROUP_DEPLOY_REPO=()
  SITE_ENV_DEPLOY_BRANCH=() SITE_ENV_DEPLOY_TOKEN=()
  SITE_GROUP_HTUSER=([example.com]=example) SITE_GROUP_HTPASS=([example.com]=payload-secret)
  SITE_GROUP_SALT=()
  for name in "${_SITES_SALT_NAMES[@]}"; do SITE_GROUP_SALT["example.com:$name"]=payload-secret; done
  SITE_ENV_DOMAIN=() SITE_ENV_DBNAME=() SITE_ENV_DBUSER=() SITE_ENV_DBPASS=() SITE_ENV_DBHOST=()
  for env in production staging development; do
    case $env in production) domain=example.com ;; staging) domain=stg.example.com ;; *) domain=dev.example.com ;; esac
    SITE_ENV_DOMAIN["example.com:$env"]=$domain
    SITE_ENV_DBNAME["example.com:$env"]=db_$env
    SITE_ENV_DBUSER["example.com:$env"]=user_$env
    SITE_ENV_DBPASS["example.com:$env"]=payload-secret
    SITE_ENV_DBHOST["example.com:$env"]=localhost
  done
  SSL_VHOSTS="" SOURCE_SIZES="" DB_SIZE_KB=""
  TAILNET_LOGIN_SERVER="" TAILNET_CIDR4="" TAILNET_CIDR6="" TAILNET_USER="" TAILNET_EXTRA_USERS="" TAILNET_KEYS=""
  TAILNET_USER_PASSWORD_HASH="" TAILNET_ROOT_PASSWORD_HASH="" ROOT_AUTHORIZED_KEYS=""

  mkdir -p "$work/src/www/example.com/public_html" "$work/src/backups" "$work/src/empty" "$work/src/home"
  export SITES_WEB_ROOT="$work/src/www" MIGRATE_BACKUP_DIR="$work/src/backups" MIGRATE_LOG_DIR="$work/src/absent" \
    MIGRATE_SITE_SYNC_ENV="$work/src/absent" MIGRATE_ROOT_LYQUIX_DIR="$work/src/absent" \
    MIGRATE_DAILY_BACKUP_ENV="$work/src/absent" MIGRATE_LETSENCRYPT_DIR="$work/src/absent" \
    MIGRATE_SSH_DIR="$work/src/empty" MIGRATE_WWW_HOME="$work/src/home"
}

# Stub mysql, du, df and rsync in WORK/checks. FAKE_DATABASES lists the local databases, FAKE_DB_KB and FAKE_DU_KB are
# sizes, FAKE_DF_KB is the free space and FAKE_MYSQL_FAILS makes every query fail.
migrate_fixture_checks() { # WORK
  local dir="$1/checks"
  mkdir -p "$dir"
  cat >"$dir/mysql" <<'SH'
#!/usr/bin/env bash
[[ -z "${FAKE_MYSQL_FAILS:-}" ]] || { echo 'ERROR 1045 (28000): Access denied' >&2; exit 1; }
case "$*" in
  *schemata*) printf '%s\n' information_schema mysql performance_schema sys
    printf '%b\n' ${FAKE_DATABASES-db_production db_staging db_development} ;;
  *information_schema.tables*) printf '%s\n' "${FAKE_DB_KB:-1000}" ;;
esac
SH
  printf '#!/usr/bin/env bash\nprintf "%%s\\t%%s\\n" "${FAKE_DU_KB:-2000}" "${@: -1}"\n' >"$dir/du"
  printf '#!/usr/bin/env bash\nprintf "Filesystem 1024-blocks Used Available Capacity Mounted\\nfs 1 1 %%s 1%%%% /\\n" "${FAKE_DF_KB:-99999999}"\n' >"$dir/df"
  printf '#!/usr/bin/env bash\nexit 0\n' >"$dir/rsync"
  chmod +x "$dir"/*
  export MIGRATE_MYSQL_BIN="$dir/mysql" MIGRATE_DU_BIN="$dir/du" MIGRATE_DF_BIN="$dir/df" MIGRATE_RSYNC_BIN="$dir/rsync"
}
