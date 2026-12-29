#!/usr/bin/env bash
# Version: 6.0.0
# Site bundle protection integration tests for the public site-update CLI: apply never writes live
# public_html/wp-config.php, site .htpasswd or /etc/lyquix/site-auth/*.env without a confirmed copy,
# and an explicit yes copies the final bundle with installer modes and ownership.
set -Eeuo pipefail
cd "$(dirname "$0")/.."
. tests/lib.sh

repo=$PWD
script_rel=scripts/sbin/24.04/site-update.sh
update_run_rel=scripts/lib/24.04/update/converge.sh
[[ -f "$script_rel" ]] || fail "missing $script_rel"
[[ -f "$update_run_rel" ]] || fail "missing $update_run_rel"
assert_contains "$(<"$script_rel")" 'Version: 6.0.0'
assert_contains "$(<"$update_run_rel")" 'Version: 6.0.0'

work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
me=$(id -un)
grp=$(id -gn)
stubs="$work/bin"
mkdir -p "$stubs" "$work/archives"
export PATH="$stubs:$PATH"

SECRET_KEY=0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef
SECRET_IV=fedcba9876543210fedcba9876543210
SECRET_DBPASS=alphadbpasssecretVALUE
SECRET_TOKEN=alphatokensecretVALUE
SECRET_HTTPASS=alphaauthsecretVALUE
export SECRET_KEY SECRET_IV SECRET_DBPASS SECRET_TOKEN SECRET_HTTPASS

# --- External command stubs -----------------------------------------------------------------------------------
cat >"$stubs/apt-get" <<'EOF'
#!/usr/bin/env bash
printf 'apt-get %s\n' "$*" >>"$FAKE_CALLS"
install=0
for arg in "$@"; do
  if [[ $install == 1 && "$arg" != -* ]]; then
    printf '%s\n' "$arg" >>"$FAKE_STATE/apt-installed"
  fi
  [[ "$arg" == install ]] && install=1
done
exit "${FAKE_APT_RC:-0}"
EOF
cat >"$stubs/dpkg-query" <<'EOF'
#!/usr/bin/env bash
pkg=${!#}
if [[ -f "$FAKE_STATE/apt-installed" ]] && grep -qxF -- "$pkg" "$FAKE_STATE/apt-installed"; then
  printf 'install ok installed\n'
  exit 0
fi
if [[ " ${FAKE_MISSING_PACKAGES:-} " == *" $pkg "* ]]; then
  printf 'unknown ok not-installed\n'
  exit 1
fi
printf 'install ok installed\n'
exit 0
EOF
cat >"$stubs/dpkg-reconfigure" <<'EOF'
#!/usr/bin/env bash
printf 'dpkg-reconfigure %s\n' "$*" >>"$FAKE_CALLS"
exit 0
EOF
cat >"$stubs/systemctl" <<'EOF'
#!/usr/bin/env bash
printf 'systemctl %s\n' "$*" >>"$FAKE_CALLS"
if [[ "${1:-}" == is-enabled ]]; then exit 0; fi
exit "${FAKE_SYSTEMCTL_RC:-0}"
EOF
cat >"$stubs/service" <<'EOF'
#!/usr/bin/env bash
printf 'service %s\n' "$*" >>"$FAKE_CALLS"
exit 0
EOF
cat >"$stubs/apachectl" <<'EOF'
#!/usr/bin/env bash
printf 'apachectl %s\n' "$*" >>"$FAKE_CALLS"
exit "${FAKE_APACHECTL_RC:-0}"
EOF
cat >"$stubs/apache2ctl" <<'EOF'
#!/usr/bin/env bash
printf 'apache2ctl %s\n' "$*" >>"$FAKE_CALLS"
exit "${FAKE_APACHE2CTL_RC:-0}"
EOF
for tool in php-fpm mysqld sshd fail2ban-client; do
  cat >"$stubs/$tool" <<EOF
#!/usr/bin/env bash
printf '$tool %s\n' "\$*" >>"\$FAKE_CALLS"
exit 0
EOF
done
for tool in a2enmod a2dismod a2enconf a2disconf; do
  cat >"$stubs/$tool" <<EOF
#!/usr/bin/env bash
printf '$tool %s\n' "\$*" >>"\$FAKE_CALLS"
target=""
case "$tool" in
  a2enmod|a2dismod) target="\$APACHE_MODS_ENABLED" ;;
  a2enconf|a2disconf) target="\$APACHE_CONF_ENABLED" ;;
esac
for name in "\$@"; do
  [[ "\$name" == -* ]] && continue
  mkdir -p "\$target"
  case "$tool" in
    a2enmod) : > "\$target/\$name.load" ;;
    a2dismod) rm -f "\$target/\$name.load" "\$target/\$name.conf" ;;
    a2enconf) : > "\$target/\$name.conf" ;;
    a2disconf) rm -f "\$target/\$name.conf" ;;
  esac
done
exit 0
EOF
done
cat >"$stubs/chown" <<'EOF'
#!/usr/bin/env bash
printf 'chown %s\n' "$*" >>"$FAKE_CALLS"
exit 0
EOF
real_install=$(command -v install)
cat >"$stubs/install" <<EOF
#!/usr/bin/env bash
raw="\$*"
args=()
while [[ \$# -gt 0 ]]; do
  case "\$1" in
    -o)
      owner=\$2
      [[ "\$owner" == root ]] && owner="$me"
      args+=("\$1" "\$owner"); shift 2 ;;
    -g)
      group=\$2
      [[ "\$group" == www-data ]] && group="$grp"
      args+=("\$1" "\$group"); shift 2 ;;
    *)
      args+=("\$1"); shift ;;
  esac
done
printf 'install %s\n' "\$raw" >>"\$FAKE_INSTALL_LOG"
exec "$real_install" "\${args[@]}"
EOF
cat >"$stubs/htpasswd" <<'EOF'
#!/usr/bin/env bash
printf 'htpasswd %s\n' "$*" >>"$FAKE_CALLS"
file=$2 user=$3
read -r pass || true
printf '%s:{stub-%s}\n' "$user" "$pass" >"$file"
EOF
cat >"$stubs/curl" <<'EOF'
#!/usr/bin/env bash
printf 'curl %s\n' "$*" >>"$FAKE_CALLS"
out=""
url=""
while [[ $# -gt 0 ]]; do
  case "$1" in
    -o) out=$2; shift ;;
    http://*|https://*) url=$1 ;;
  esac
  shift
done
emit() { if [[ -n "$out" ]]; then cat >"$out"; else cat; fi; }
case "$url" in
  *api.github.com/repos/Lyquix/ubuntu-lamp/tags*)
    emit <"$FAKE_TAGS_JSON" ;;
  *archive/refs/tags/*.tar.gz)
    tagfile=${url##*/}
    [[ -f "$FAKE_ARCHIVES_DIR/$tagfile" ]] || exit 1
    emit <"$FAKE_ARCHIVES_DIR/$tagfile" ;;
  *deploy.php)
    printf '<?php // downloaded deploy fixture\n' | emit ;;
  *) printf 'fixture curl unsupported url: %s\n' "$url" >&2; exit 1 ;;
esac
EOF
cat >"$stubs/crontab" <<EOF
#!/usr/bin/env bash
state="$work/crontab-state"
case "\${1:-}" in
  -l) [[ -f "\$state" ]] && cat "\$state" || exit 1 ;;
  -r) rm -f "\$state" ;;
  *) cp "\$1" "\$state" ;;
esac
EOF
chmod +x "$stubs"/*

make_runnable() { # make_runnable SRC DEST
  local src=$1 dest=$2
  cp "$src" "$dest"
  chmod 755 "$dest"
}
make_runnable "$script_rel" "$work/site-update.sh"

# --- Fixture archives ----------------------------------------------------------------------------------------
base_fixture="$work/fixture-base"
build_base_fixture() {
  local root=$1 lib="$1/scripts/lib/24.04" shared="$1/scripts/lib/24.04/shared" setup="$1/scripts/lib/24.04/setup" update="$1/scripts/lib/24.04/update"
  mkdir -p "$shared" "$setup" "$update" "$1/scripts/sbin/24.04" "$1/templates"
  cp scripts/lib/24.04/shared/common.sh scripts/lib/24.04/shared/setupenv.sh scripts/lib/24.04/shared/tags.sh \
    scripts/lib/24.04/shared/versioning.sh scripts/lib/24.04/shared/release.sh \
    scripts/lib/24.04/shared/engine.sh scripts/lib/24.04/shared/merge.sh \
    scripts/lib/24.04/shared/archive.sh "$shared/"
  cp scripts/lib/24.04/setup/packages.sh scripts/lib/24.04/setup/assets.sh \
    scripts/lib/24.04/setup/apache.sh scripts/lib/24.04/setup/sites.sh "$setup/"
  cp scripts/lib/24.04/update/main.sh scripts/lib/24.04/update/converge.sh "$update/"
  sed -i 's/^\[\[ \$EUID -eq 0 \]\] ||/true ||/' "$update/main.sh"
  grep -q '^true ||' "$update/main.sh" || fail "could not neutralise root check in update/main.sh"
  make_runnable "$script_rel" "$1/scripts/sbin/24.04/site-update.sh"
  chmod 750 "$1/scripts/sbin/24.04/site-update.sh"
  cp -R templates/24.04 "$1/templates/24.04"

  cat >"$setup/system.sh" <<'EOF'
#!/usr/bin/env bash
# Version: 6.0.0
system_check() {
  printf 'call check system tag=%s\n' "${LYQUIX_UPDATE_TARGET_TAG:-}" >>"${FAKE_ORDER_LOG:-/dev/null}"
  log_msg "System check: stub"
}
system_apply() {
  local marker=missing
  if [[ -n "${TEMPLATE_DIR:-}" && -f "$TEMPLATE_DIR/tag-marker.txt" ]]; then
    marker=$(tr -d '\n' <"$TEMPLATE_DIR/tag-marker.txt")
  fi
  printf 'call apply system tag=%s marker=%s lock=%s\n' "${LYQUIX_UPDATE_TARGET_TAG:-}" "$marker" \
    "$([[ -d "${UPDATE_LOCK_DIR:-/nonexistent}/lock" ]] && echo yes || echo no)" >>"${FAKE_ORDER_LOG:-/dev/null}"
  log_msg "System apply: stub"
}
EOF
  local mod
  for mod in php wpcli mysql modsecurity security cron; do
    cat >"$setup/$mod.sh" <<EOF
#!/usr/bin/env bash
# Version: 6.0.0
${mod}_check() {
  printf 'call check ${mod} tag=%s\n' "\${LYQUIX_UPDATE_TARGET_TAG:-}" >>"\${FAKE_ORDER_LOG:-/dev/null}"
  log_msg "${mod} check: stub"
}
${mod}_apply() {
  printf 'call apply ${mod} tag=%s\n' "\${LYQUIX_UPDATE_TARGET_TAG:-}" >>"\${FAKE_ORDER_LOG:-/dev/null}"
  log_msg "${mod} apply: stub"
}
EOF
  done
  chmod 644 "$setup"/*.sh
}
build_base_fixture "$base_fixture"

cat >"$work/delta-template.sh" <<'EOF'
#!/usr/bin/env bash
# Version: 6.0.0
set -Eeuo pipefail
version=${LYQUIX_UPDATE_TARGET_TAG#v}
printf 'delta %s args=%s engine=%s apt=%s\n' "$version" "$*" "${ENGINE_DRY_RUN:-}" "${LYQUIX_UPDATE_APT_DONE:-}" >>"$DELTA_LOG"
case "${1:-}" in
  --check) exit 0 ;;
  --apply)
    printf '%s applied\n' "$version" >>"$DELTA_MARKER"
    exit 0 ;;
  *) exit 2 ;;
esac
EOF
chmod 755 "$work/delta-template.sh"

build_tag_archive() { # TAG
  local tag=$1 version=${1#v}
  local src="$work/build-$tag" root="$work/build-$tag/ubuntu-lamp-$version"
  rm -rf "$src"
  mkdir -p "$root"
  cp -R "$base_fixture/." "$root/"
  printf '%s\n' "$version" >"$root/templates/24.04/tag-marker.txt"
  chmod 644 "$root/templates/24.04/tag-marker.txt"
  mkdir -p "$root/updates/$version"
  cp "$work/delta-template.sh" "$root/updates/$version/update.sh"
  chmod 755 "$root/updates/$version/update.sh"
  tar -czf "$work/archives/$tag.tar.gz" -C "$src" "ubuntu-lamp-$version"
}
for tag in v6.0.0 v6.1.0 v6.2.0; do build_tag_archive "$tag"; done
fixture_root="$work/build-v6.0.0/ubuntu-lamp-6.0.0"
cat >"$work/tags.json" <<'EOF'
[{"name":"v6.0.0"},{"name":"v6.1.0"},{"name":"v6.2.0"}]
EOF

# --- Sandbox filesystem and fixture seeding --------------------------------------------------------------------
seed_installed_assets() { # SRC_ROOT DEST_ROOT
  local src=$1 dest=$2
  mkdir -p "$dest/usr/local/lib/lyquix/setup" "$dest/usr/local/lib/lyquix/templates" "$dest/usr/local/sbin"
  cp -R "$src/scripts/lib/24.04/." "$dest/usr/local/lib/lyquix/"
  cp -R "$src/templates/24.04/." "$dest/usr/local/lib/lyquix/templates/"
  cp -R "$src/scripts/sbin/24.04/." "$dest/usr/local/sbin/"
  find "$dest/usr/local/lib/lyquix" -type d -exec chmod 755 {} +
  find "$dest/usr/local/lib/lyquix" -type f -exec chmod 644 {} +
  find "$dest/usr/local/sbin" -type f -exec chmod 750 {} +
  chmod 755 "$dest/usr/local/lib/lyquix/setup" 2>/dev/null || true
}

case_exports() { # ROOT
  local root=$1
  export ROOT="$root"
  export LIB_DIR="$root/usr/local/lib/lyquix"
  export SBIN_DIR="$root/usr/local/sbin"
  export TEMPLATE_DIR="$LIB_DIR/templates"
  export ETC_DIR="$root/etc/lyquix"
  export SITE_AUTH_DIR="$ETC_DIR/site-auth"
  export SYSCTL_FILE="$root/etc/sysctl.d/99-lyquix.conf"
  export WWW_ROOT="$root/var/www"
  export MAINTENANCE_PAGE="$ETC_DIR/maintenance.html"
  export MAINTENANCE_CONF_DISABLED="$root/etc/apache2/conf-available/maintenance.conf.disabled"
  export UNATTENDED_UPGRADES_CONF="$root/etc/apt/apt.conf.d/20auto-upgrades"
  export SYSTEM_FEATURES_ENV_FILE="$ETC_DIR/features.env"
  export SYSTEM_SETUP_ENV_FILE="$ETC_DIR/setup.env"
  export SETUP_ENV_FILE="$ETC_DIR/setup.env"
  export OS_RELEASE="$root/etc/os-release"
  export APACHE_CONF="$root/etc/apache2/conf-available/lyquix.conf"
  export APACHE_LOGROTATE="$root/etc/logrotate.d/apache2"
  export APACHE_SYSTEMD_OVERRIDE="$root/etc/systemd/system/apache2.service.d/override.conf"
  export APACHE_MODS_ENABLED="$root/etc/apache2/mods-enabled"
  export APACHE_CONF_ENABLED="$root/etc/apache2/conf-enabled"
  export APACHE_CUSTOM_DIR="$root/etc/apache2/custom.d"
  export WPCLI_ENV_FILE="$ETC_DIR/wpcli.env"
  export SITES_ENABLED_DIR="$root/etc/apache2/sites-enabled"
  export SITES_WEB_ROOT="$root/srv/www"
  export UPDATE_LOCK_DIR="$root/var/lib/lyquix/site-update"
  export UPDATE_SYNC_LOCK_DIR="$root/var/lib/lyquix/site-sync"
  export UPDATE_BACKUP_ROOT="$root/var/backups/lyquix/update"
  export SETUP_PARENT_DIR="$root/root"
  export FAKE_CALLS="$root/state/calls.log"
  export FAKE_ORDER_LOG="$root/state/order.log"
  export FAKE_INSTALL_LOG="$root/state/install.log"
  export FAKE_STATE="$root/state"
  export TMPDIR="$root/tmp"
  export SETUP_ENV_OWNER="$me:$grp" MYSQL_CNF_OWNER="$me:$grp"
  export ASSET_OWNER="$me" ASSET_GROUP="$grp"
  export SYSTEM_OWNER="$me" SYSTEM_GROUP="$grp"
  export WWW_DATA_OWNER="$me" WWW_DATA_GROUP="$grp"
  export APACHE_OWNER="$me" APACHE_GROUP="$grp"
  export PHP_OWNER="$me" PHP_GROUP="$grp"
  export MODSEC_OWNER="$me" MODSEC_GROUP="$grp"
  export SECURITY_OWNER="$me" SECURITY_GROUP="$grp"
  export CRON_OWNER="$me" CRON_GROUP="$grp"
  export SITES_OWNER="$me" SITES_GROUP="$grp"
  export SITE_OWNER="$me" SITE_GROUP="$grp" WEB_USER="$me" LOG_GROUP="$grp"
  export MYSQL_CONF_OWNER="$me:$grp" MYSQL_TMP_OWNER="$me:$grp" \
    MYSQL_DIR_OWNER="$me:$grp" MYSQL_SYSTEMD_OWNER="$me:$grp"
  export CPUS=4 DB_MB=448 PM_MAX_CHILDREN=4
  export SITES_VHOST_MODE=0644
  export FAKE_TAGS_JSON="$work/tags.json"
  export FAKE_ARCHIVES_DIR="$work/archives"
  export FAKE_MISSING_PACKAGES="${FAKE_MISSING_PACKAGES:-redis-tools mysql-server}"
}

seed_sites_case() { # ROOT
  local root=$1
  local web="$root/srv/www" auth="$root/etc/lyquix/site-auth"
  local avail="$root/etc/apache2/sites-available" enabled="$root/etc/apache2/sites-enabled"
  local tpl="$root/usr/local/lib/lyquix/templates"
  local prod=alpha.example.com stg=stg.alpha.example.com dev=dev.alpha.example.com
  local live="$root/state/live-alpha" site env
  mkdir -p "$web" "$auth" "$avail" "$enabled" "$live" "$root/state"
  chmod 700 "$auth"
  local -a salt_names=(AUTH_KEY SECURE_AUTH_KEY LOGGED_IN_KEY NONCE_KEY AUTH_SALT SECURE_AUTH_SALT LOGGED_IN_SALT NONCE_SALT)
  local -a salt_args=() args=()
  local s
  for s in "${salt_names[@]}"; do salt_args+=("$s=alpha-salt-cipher-$s"); done
  args=(
    PRODUCTION_DOMAIN="$prod" STAGING_DOMAIN="$stg" DEVELOPMENT_DOMAIN="$dev"
    PRODUCTION_DBNAME=alpha_db STAGING_DBNAME=alpha_stg_db DEVELOPMENT_DBNAME=alpha_dev_db
    PRODUCTION_DBUSER=alpha_user STAGING_DBUSER=alpha_stg_user DEVELOPMENT_DBUSER=alpha_dev_user
    PRODUCTION_DBPASS="$SECRET_DBPASS" STAGING_DBPASS="$SECRET_DBPASS-stg" DEVELOPMENT_DBPASS="$SECRET_DBPASS-dev"
    PRODUCTION_DBHOST=localhost STAGING_DBHOST=db.stage.internal:3307 DEVELOPMENT_DBHOST=localhost
  )
  TEMPLATE_DIR="$tpl" bash -c '
    set -Eeuo pipefail
    LYQUIX_ENTRYPOINT=1
    . "$1/scripts/lib/24.04/shared/common.sh"
    shift
    render_template "$TEMPLATE_DIR/public_html/wp-secrets.php.tpl" "$0/wp-secrets.php" 0600 "$@"
  ' "$live" "$fixture_root" "${args[@]}" "${salt_args[@]}" || fail "cannot render fixture wp-secrets"
  render_fixture_file() { # OUTPUT TEMPLATE MODE [K=V...]
    local out=$1 tpl_file=$2 mode=$3; shift 3
    bash -c '
      set -Eeuo pipefail
      LYQUIX_ENTRYPOINT=1
      . "$1/scripts/lib/24.04/shared/common.sh"
      out=$2 tpl=$3 mode=$4; shift 4
      render_template "$tpl" "$out" "$mode" "$@"
    ' _ "$fixture_root" "$out" "$TEMPLATE_DIR/$tpl_file" "$mode" "$@" || return 1
  }
  TEMPLATE_DIR="$tpl" render_fixture_file "$live/wp-config.php" public_html/wp-config.php.tpl 0600 TABLE_PREFIX=wp_alpha_ || fail "wp-config fixture"
  TEMPLATE_DIR="$tpl" render_fixture_file "$live/.htaccess" public_html/htaccess.base.tpl 0600 || fail "htaccess fixture"
  TEMPLATE_DIR="$tpl" render_fixture_file "$live/.htaccess.404" public_html/htaccess.404.tpl 0600 || fail "404 fixture"
  TEMPLATE_DIR="$tpl" render_fixture_file "$live/.htaccess.redirects" public_html/htaccess.redirects.tpl 0600 || fail "redirects fixture"
  TEMPLATE_DIR="$tpl" render_fixture_file "$live/.htaccess.development" public_html/htaccess.development.tpl 0600 DEVELOPMENT_DOMAIN="$dev" || fail "dev htaccess fixture"
  TEMPLATE_DIR="$tpl" render_fixture_file "$live/.htaccess.staging" public_html/htaccess.staging.tpl 0600 STAGING_DOMAIN="$stg" || fail "stg htaccess fixture"
  TEMPLATE_DIR="$tpl" render_fixture_file "$live/.htaccess.production" public_html/htaccess.production.tpl 0600 PRODUCTION_CANONICAL="www.$prod" || fail "prod htaccess fixture"
  TEMPLATE_DIR="$tpl" render_fixture_file "$live/deploy-config.php" public_html/deploy-config.php.tpl 0600 \
    PRODUCTION_DOMAIN="$prod" STAGING_DOMAIN="$stg" DEVELOPMENT_DOMAIN="$dev" \
    PRODUCTION_BRANCH_LITERAL="'main'" STAGING_BRANCH_LITERAL="'staging'" DEVELOPMENT_BRANCH_LITERAL="'development'" \
    PRODUCTION_TOKEN="$SECRET_TOKEN" STAGING_TOKEN="$SECRET_TOKEN-stg" DEVELOPMENT_TOKEN="$SECRET_TOKEN-dev" \
    GITADDR_LITERAL="'git@github.com:acme/alpha.git'" || fail "deploy config fixture"
  sed -i "s/define('DISABLED', false);/define('DISABLED', true);/" "$live/deploy-config.php"
  printf '<?php // alpha live deploy\n' >"$live/deploy.php"
  printf 'alpha:$apr1$fixture$hash\n' >"$live/.htpasswd"
  chmod 600 "$live"/*
  printf 'AUTH_USER=alpha\nAUTH_PASSWORD=%s\n' "$SECRET_HTTPASS" >"$auth/$stg.env"
  printf 'AUTH_USER=alpha\nAUTH_PASSWORD=%s\n' "$SECRET_HTTPASS" >"$auth/$dev.env"
  chmod 600 "$auth/$stg.env" "$auth/$dev.env"
  for site in "$prod" "$stg" "$dev"; do
    mkdir -p "$web/$site/public_html"
    cp -a "$live"/. "$web/$site/public_html/"
    cp -a "$live/.htpasswd" "$web/$site/.htpasswd"
    chmod 440 "$web/$site/public_html"/* "$web/$site/public_html"/.htaccess*
    chmod 640 "$web/$site/.htpasswd"
  done
  # Formatting-only drift in production live files makes the bundle differ from live without changing secrets.
  perl -pi -e "s/^(\s*)'local' => 'dbpassword'/\$1  'local' => 'dbpassword'/" "$web/$prod/public_html/wp-secrets.php"
  SECRET_TOKEN="$SECRET_TOKEN" perl -0pi -e 's/(\x27ACCESS_TOKEN\x27\s*=>\s*\[.*?\n)([ \t]*)\],/$1$2 ],/s' \
    "$web/$prod/public_html/deploy-config.php"

  add_vhost() { # NAME CONTENT MODE
    local name=$1 content=$2 mode=${3:-644}
    printf '%s\n' "$content" >"$avail/$name.conf"
    chmod "$mode" "$avail/$name.conf"
    ln -s "$avail/$name.conf" "$enabled/$name.conf"
  }
  add_vhost "$prod" "<VirtualHost *:80>
	ServerName www.$prod
	ServerAlias $prod
	DocumentRoot $web/$prod/public_html/
	ErrorLog /old/error.log
	CustomLog $web/$prod/logs/access.log combined
	SetEnv WPCONFIG_ENVNAME production
	IncludeOptional /etc/apache2/conf-available/maintenance.conf
	SetEnv WPCONFIG_CANONICAL_HOST www.$prod
	RewriteEngine on
	RewriteCond %{SERVER_NAME} =$prod
	RewriteRule ^ https://www.$prod%{REQUEST_URI} [R=301,L]
</VirtualHost>"
  add_vhost "$stg" "<VirtualHost *:80>
	ServerName $stg
	DocumentRoot $web/$stg/public_html/
	ErrorLog $web/$stg/logs/error.log
	CustomLog $web/$stg/logs/access.log combined
	SetEnv WPCONFIG_ENVNAME staging
	IncludeOptional /etc/modsecurity/lyquix-nonprod.conf
</VirtualHost>"
  add_vhost "$dev" "<VirtualHost *:80>
	ServerName $dev
	DocumentRoot $web/$dev/public_html/
	ErrorLog $web/$dev/logs/error.log
	CustomLog $web/$dev/logs/access.log combined
	SetEnv WPCONFIG_ENVNAME development
	IncludeOptional /etc/modsecurity/lyquix-nonprod.conf
</VirtualHost>"
  cat >"$avail/$prod-le-ssl.conf" <<EOF
<IfModule mod_ssl.c>
<VirtualHost *:443>
	ServerName $prod
	ServerAlias www.$prod
	DocumentRoot $web/$prod/public_html/
	ErrorLog /old/ssl-error.log
	CustomLog $web/$prod/logs/access.log combined
	SetEnv WPCONFIG_ENVNAME production
	SetEnv WPCONFIG_CANONICAL_HOST www.$prod
	SSLCertificateFile /etc/letsencrypt/live/$prod/fullchain.pem
	SSLCertificateKeyFile /etc/letsencrypt/live/$prod/privkey.pem
	Include /etc/letsencrypt/options-ssl-apache.conf
	SSLProtocol all -SSLv3
	SSLHonorCipherOrder on
	RewriteEngine on
	RewriteRule ^ https://%{SERVER_NAME}%{REQUEST_URI} [END,NE,R=permanent]
</VirtualHost>
</IfModule>
EOF
  chmod 644 "$avail/$prod-le-ssl.conf"
  ln -s "$avail/$prod-le-ssl.conf" "$enabled/$prod-le-ssl.conf"
}

seed_case() { # ROOT VERSION
  local root=$1 version=$2
  mkdir -p "$root/etc/apache2/conf-available" "$root/etc/apache2/mods-enabled" \
    "$root/etc/apache2/conf-enabled" "$root/etc/apache2/custom.d" \
    "$root/etc/logrotate.d" "$root/etc/lyquix" "$root/etc/sysctl.d" \
    "$root/var/www" "$root/tmp" "$root/root" "$root/state"
  chmod 755 "$root/etc/apache2/custom.d"
  printf 'ID=ubuntu\nVERSION_ID="24.04"\nPRETTY_NAME="Ubuntu 24.04 LTS"\n' >"$root/etc/os-release"
  printf 'SETUP_VERSION=%s\nCONFIGURE_WORDPRESS=1\nMYSQL_MODE=local\nUSE_TAILNET=0\nDEPLOY_ENABLED=1\n' "$version" \
    >"$root/etc/lyquix/setup.env"
  chmod 600 "$root/etc/lyquix/setup.env"
  printf 'CONFIGURE_WORDPRESS=1\n' >"$root/etc/lyquix/features.env"
  chmod 600 "$root/etc/lyquix/features.env"
  printf 'WPCONFIG_ENCKEY=%s\nWPCONFIG_ENCIV=%s\n' "$SECRET_KEY" "$SECRET_IV" >"$root/etc/lyquix/wpcli.env"
  chmod 600 "$root/etc/lyquix/wpcli.env"
  printf 'SetEnv WPCONFIG_ENCKEY %s\nSetEnv WPCONFIG_ENCIV %s\nTraceEnable on\n' "$SECRET_KEY" "$SECRET_IV" \
    >"$root/etc/apache2/conf-available/lyquix.conf"
  chmod 600 "$root/etc/apache2/conf-available/lyquix.conf"
  printf '/var/log/apache2/*.log {\n\tdaily\n}\n' >"$root/etc/logrotate.d/apache2"
  local m
  for m in headers rewrite ssl proxy_fcgi setenvif mpm_event http2 security2 reqtimeout remoteip; do
    : >"$root/etc/apache2/mods-enabled/$m.load"
  done
  : >"$root/etc/apache2/conf-enabled/lyquix.conf"
  seed_installed_assets "$fixture_root" "$root"
  seed_sites_case "$root"
  : >"$root/state/delta.log"
  : >"$root/state/calls.log"
  : >"$root/state/order.log"
  : >"$root/state/install.log"
}

strip_vhost_extras() { # ROOT
  sed -i '/Header always set X-Custom/d; /Header always set X-Ssl-Custom/d' \
    "$1/etc/apache2/sites-available/alpha.example.com.conf" \
    "$1/etc/apache2/sites-available/alpha.example.com-le-ssl.conf"
}

run_bootstrap_cli() { # ROOT STDIN_FILE
  local root=$1 stdin_file=$2
  local rc=0
  (
    case_exports "$root"
    cd "$repo"
    env \
      LIB_DIR="$LIB_DIR" SBIN_DIR="$SBIN_DIR" TEMPLATE_DIR="$TEMPLATE_DIR" \
      SETUP_ENV_FILE="$SETUP_ENV_FILE" SETUP_ENV_OWNER="$SETUP_ENV_OWNER" \
      OS_RELEASE="$OS_RELEASE" TMPDIR="$TMPDIR" \
      DELTA_LOG="$root/state/delta.log" DELTA_MARKER="$root/state/delta.marker" \
      bash "$work/site-update.sh"
  ) <"$stdin_file" >"$root/state/run.out" 2>&1 || rc=$?
  return "$rc"
}

assert_temp_cleaned() { # ROOT
  [[ -z "$(ls -A "$1/tmp")" ]] || fail "temporary directories remain under $1/tmp: $(ls -A "$1/tmp" | tr '\n' ' ')"
}

snapshot_live_hashes() { # ROOT OUT
  local root=$1 out=$2
  {
    find "$root/srv/www" -type f \( -path '*/public_html/*' -o -name '.htpasswd' \) -print0 \
      | sort -z | xargs -0 sha256sum
    find "$root/etc/lyquix/site-auth" -type f -name '*.env' -print0 \
      | sort -z | xargs -0 sha256sum
  } >"$out"
}

explicit_hashes() { # ROOT
  local root=$1
  sha256sum \
    "$root/srv/www/alpha.example.com/public_html/wp-config.php" \
    "$root/srv/www/stg.alpha.example.com/public_html/wp-config.php" \
    "$root/srv/www/dev.alpha.example.com/public_html/wp-config.php" \
    "$root/srv/www/alpha.example.com/.htpasswd" \
    "$root/srv/www/stg.alpha.example.com/.htpasswd" \
    "$root/srv/www/dev.alpha.example.com/.htpasswd" \
    "$root/etc/lyquix/site-auth/stg.alpha.example.com.env" \
    "$root/etc/lyquix/site-auth/dev.alpha.example.com.env" \
    | awk '{print $1}' | tr '\n' ' '
}

assert_live_paths_present() { # ROOT
  local root=$1 d
  for d in alpha.example.com stg.alpha.example.com dev.alpha.example.com; do
    [[ -f "$root/srv/www/$d/public_html/wp-config.php" ]] || fail "missing live wp-config for $d"
    [[ -f "$root/srv/www/$d/.htpasswd" ]] || fail "missing live .htpasswd for $d"
  done
  [[ -f "$root/etc/lyquix/site-auth/stg.alpha.example.com.env" ]] || fail "missing stg site-auth"
  [[ -f "$root/etc/lyquix/site-auth/dev.alpha.example.com.env" ]] || fail "missing dev site-auth"
}

find_final_setup_dir() { # ROOT -> prints setup dir whose log advanced to 6.2.0
  local root=$1 d
  for d in "$root/root"/lamp-setup-*; do
    [[ -d "$d" ]] || continue
    if grep -q 'Setup version advanced to 6.2.0' "$d/site-update.log" 2>/dev/null; then
      printf '%s' "$d"
      return 0
    fi
  done
  return 1
}

# --- 1. Apply without confirmed copy: live public_html, .htpasswd and site-auth stay byte-identical -------------
no_case="$work/copy-no"
mkdir -p "$no_case"
seed_case "$no_case/root" 6.0.0
strip_vhost_extras "$no_case/root"
assert_live_paths_present "$no_case/root"
snapshot_live_hashes "$no_case/root" "$no_case/before.hashes"
before_explicit=$(explicit_hashes "$no_case/root")
printf 'y\nn\n' >"$no_case/stdin"
run_bootstrap_cli "$no_case/root" "$no_case/stdin" \
  || fail "no-copy apply failed: $(<"$no_case/root/state/run.out")"
no_out=$(<"$no_case/root/state/run.out")
assert_contains "$no_out" 'Sites bundle: not copied to live sites'
assert_not_contains "$no_out" 'Sites bundle: copied generated files to live sites'
assert_eq 1 "$(grep -c 'Sites bundle: copy deferred until the final update version completes' <<<"$no_out")" \
  "intermediate copy deferred"
assert_eq 1 "$(grep -c 'Sites bundle: not copied to live sites' <<<"$no_out")" "one copy decision"
# The apply itself completed and converged non-site files (vhosts, version marker).
assert_eq '6.2.0' "$(sed -n 's/^SETUP_VERSION=//p' "$no_case/root/etc/lyquix/setup.env")" "no-copy apply version"
assert_contains "$(<"$no_case/root/etc/apache2/sites-available/alpha.example.com.conf")" \
  "ErrorLog $no_case/root/srv/www/alpha.example.com/logs/error.log"
assert_contains "$(<"$no_case/root/state/order.log")" 'call apply system tag=v6.2.0 marker=6.2.0 lock=yes'
# Live site files and site-auth are untouched.
snapshot_live_hashes "$no_case/root" "$no_case/after.hashes"
assert_eq "$(<"$no_case/before.hashes")" "$(<"$no_case/after.hashes")" "live site files changed without confirmed copy"
assert_eq "$before_explicit" "$(explicit_hashes "$no_case/root")" "explicit wp-config/.htpasswd/site-auth hashes changed"
for d in alpha.example.com stg.alpha.example.com dev.alpha.example.com; do
  assert_file_mode "$no_case/root/srv/www/$d/public_html/wp-config.php" 440
  assert_file_mode "$no_case/root/srv/www/$d/.htpasswd" 640
done
assert_file_mode "$no_case/root/etc/lyquix/site-auth/stg.alpha.example.com.env" 600
assert_file_mode "$no_case/root/etc/lyquix/site-auth/dev.alpha.example.com.env" 600
[[ ! -e "$no_case/root/var/lib/lyquix/site-update/lock" ]] || fail "no-copy apply left a lock behind"
assert_temp_cleaned "$no_case/root"

# --- 2. Prompt yes: final bundle copied with installer modes and ownership -------------------------------------
yes_case="$work/copy-yes"
mkdir -p "$yes_case"
seed_case "$yes_case/root" 6.0.0
strip_vhost_extras "$yes_case/root"
snapshot_live_hashes "$yes_case/root" "$yes_case/before.hashes"
printf 'y\ny\n' >"$yes_case/stdin"
run_bootstrap_cli "$yes_case/root" "$yes_case/stdin" \
  || fail "yes-copy apply failed: $(<"$yes_case/root/state/run.out")"
yes_out=$(<"$yes_case/root/state/run.out")
assert_eq 1 "$(grep -c 'Sites bundle: copied generated files to live sites' <<<"$yes_out")" "copy ran once"
assert_eq 0 "$(grep -c 'Sites bundle: not copied to live sites' <<<"$yes_out")" "no declined copy when yes"
assert_contains "$yes_out" 'Sites bundle: copy deferred until the final update version completes'
assert_eq '6.2.0' "$(sed -n 's/^SETUP_VERSION=//p' "$yes_case/root/etc/lyquix/setup.env")" "yes-copy apply version"

final_setup=$(find_final_setup_dir "$yes_case/root") || fail "cannot find final 6.2.0 setup dir"
bundle="$final_setup/alpha.example.com"
[[ -d "$bundle" ]] || fail "missing final site bundle $bundle"
assert_file_mode "$final_setup" 700
assert_file_mode "$final_setup/site-update.log" 600

expected_owner="$me:$grp"
for d in alpha.example.com stg.alpha.example.com dev.alpha.example.com; do
  for f in wp-config.php wp-secrets.php .htaccess .htaccess.404 .htaccess.redirects \
    .htaccess.production .htaccess.staging .htaccess.development deploy-config.php deploy.php; do
    live="$yes_case/root/srv/www/$d/public_html/$f"
    [[ -f "$live" ]] || fail "missing copied $live"
    cmp -s "$live" "$bundle/$f" || fail "copied $live differs from final bundle $bundle/$f"
    assert_file_mode "$live" 440
    assert_eq "$expected_owner" "$(stat -c '%U:%G' "$live")" "owner of copied $live"
  done
  live_ht="$yes_case/root/srv/www/$d/.htpasswd"
  cmp -s "$live_ht" "$bundle/.htpasswd" || fail "copied $live_ht differs from bundle"
  assert_file_mode "$live_ht" 640
  assert_eq "$expected_owner" "$(stat -c '%U:%G' "$live_ht")" "owner of copied $live_ht"
done
for domain in stg.alpha.example.com dev.alpha.example.com; do
  live_auth="$yes_case/root/etc/lyquix/site-auth/$domain.env"
  cmp -s "$live_auth" "$bundle/site-auth/$domain.env" || fail "copied $live_auth differs from bundle"
  assert_file_mode "$live_auth" 600
  assert_eq "$expected_owner" "$(stat -c '%U:%G' "$live_auth")" "owner of copied $live_auth"
done
assert_file_mode "$yes_case/root/etc/lyquix/site-auth" 700

# The installer was invoked with the production site owner/group for the copied live files.
install_log=$(<"$yes_case/root/state/install.log")
grep -F -- '-m 0440 -o root -g www-data' <<<"$install_log" \
  | grep -qF 'alpha.example.com/public_html/wp-config.php.lyquix-new' \
  || fail "copy did not install wp-config with installer owner/group/mode: $install_log"
grep -F -- '-m 0640 -o root -g www-data' <<<"$install_log" \
  | grep -qF 'alpha.example.com/.htpasswd.lyquix-new' \
  || fail "copy did not install .htpasswd with installer owner/group/mode: $install_log"
# Live files actually changed from the drifted pre-copy state and now match the final bundle.
snapshot_live_hashes "$yes_case/root" "$yes_case/after.hashes"
[[ "$(<"$yes_case/before.hashes")" != "$(<"$yes_case/after.hashes")" ]] || fail "confirmed copy changed no live file"
cmp -s "$yes_case/root/srv/www/alpha.example.com/public_html/wp-secrets.php" "$bundle/wp-secrets.php" \
  || fail "confirmed copy did not normalize production wp-secrets.php"
[[ ! -e "$yes_case/root/var/lib/lyquix/site-update/lock" ]] || fail "yes-copy apply left a lock behind"
assert_temp_cleaned "$yes_case/root"

echo "PASS: site update public_html protection"
