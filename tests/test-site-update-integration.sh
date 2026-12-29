#!/usr/bin/env bash
# Version: 6.0.0
# End-to-end integration tests for the public site-update CLI across real tag archives:
# multi-version chains (dry-run, apply, delta handoff, apt-once, assets from each tag,
# failure/resume), same-version drift repair without deltas, and secret redaction.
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
state="$work/state"
mkdir -p "$stubs" "$state" "$work/archives"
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
prev=""
install=0
for arg in "$@"; do
  if [[ $install == 1 && "$arg" != -* ]]; then
    printf '%s\n' "$arg" >>"$FAKE_STATE/apt-installed"
  fi
  [[ "$arg" == install ]] && install=1
  prev=$arg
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
fail=0
while [[ \$# -gt 0 ]]; do
  case "\$1" in
    -o|-g) shift 2 ;;
    -m) args+=("\$1" "\$2"); shift 2 ;;
    *)
      if [[ -n "\${FAKE_INSTALL_FAIL_MATCH:-}" && "\$1" == *"\$FAKE_INSTALL_FAIL_MATCH"* ]]; then fail=1; fi
      args+=("\$1"); shift ;;
  esac
done
printf 'install %s\n' "\$raw" >>"\$FAKE_INSTALL_LOG"
if [[ \$fail == 1 ]]; then echo "fixture install failure" >&2; exit 1; fi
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

# --- Fixture archive builder ----------------------------------------------------------------------------------
# Real common/setupenv/versioning/tags/release, engine/merge/archive/packages/assets/apache/sites/update/converge;
# lightweight module stubs for system/php/mysql/modsecurity/security/cron that log the update tag and the
# installed tag-marker asset observed after assets_apply. Each tag archive adds its own tag-marker template,
# a fixture delta script under updates/<version>/update.sh, and an archive root ubuntu-lamp-<version>.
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
  local marker=missing lib_marker=missing sbin_marker=missing
  if [[ -n "${TEMPLATE_DIR:-}" && -f "$TEMPLATE_DIR/tag-marker.txt" ]]; then
    marker=$(tr -d '\n' <"$TEMPLATE_DIR/tag-marker.txt")
  fi
  if [[ -n "${LIB_DIR:-}" && -f "$LIB_DIR/tag-marker-lib.txt" ]]; then
    lib_marker=$(tr -d '\n' <"$LIB_DIR/tag-marker-lib.txt")
  fi
  if [[ -n "${SBIN_DIR:-}" && -f "$SBIN_DIR/tag-marker-sbin.sh" ]]; then
    sbin_marker=$(tr -d '\n' <"$SBIN_DIR/tag-marker-sbin.sh")
  fi
  printf 'call apply system tag=%s marker=%s lock=%s lib=%s sbin=%s\n' "${LYQUIX_UPDATE_TARGET_TAG:-}" "$marker" \
    "$([[ -d "${UPDATE_LOCK_DIR:-/nonexistent}/lock" ]] && echo yes || echo no)" "$lib_marker" "$sbin_marker" \
    >>"${FAKE_ORDER_LOG:-/dev/null}"
  if [[ "${FAKE_FAIL_MODULE:-}" == system && ( -z "${FAKE_FAIL_TAG:-}" || "${FAKE_FAIL_TAG:-}" == "${LYQUIX_UPDATE_TARGET_TAG:-}" ) ]]; then
    log_error "system apply failed (fixture)"
    return 1
  fi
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
  if [[ "\${FAKE_FAIL_MODULE:-}" == ${mod} && ( -z "\${FAKE_FAIL_TAG:-}" || "\${FAKE_FAIL_TAG:-}" == "\${LYQUIX_UPDATE_TARGET_TAG:-}" ) ]]; then
    log_error "${mod} apply failed (fixture)"
    return 1
  fi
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
marker=missing
if [[ -n "${TEMPLATE_DIR:-}" && -f "$TEMPLATE_DIR/tag-marker.txt" ]]; then
  marker=$(tr -d '\n' <"$TEMPLATE_DIR/tag-marker.txt")
fi
setup_ver=missing
if [[ -n "${SETUP_ENV_FILE:-}" && -f "$SETUP_ENV_FILE" ]]; then
  setup_ver=$(awk -F= '$1 == "SETUP_VERSION" { print $2; exit }' "$SETUP_ENV_FILE" 2>/dev/null || true)
fi
printf 'delta tag=%s from=%s args=%s engine=%s apt=%s setup=%s marker=%s\n' \
  "$version" "${LYQUIX_UPDATE_FROM_TAG:-}" "$*" "${ENGINE_DRY_RUN:-}" "${LYQUIX_UPDATE_APT_DONE:-}" \
  "$setup_ver" "$marker" >>"$DELTA_LOG"
case "${1:-}" in
  --check)
    if [[ "${FAKE_DELTA_CHECK_FAIL_VERSION:-}" == "$version" ]]; then exit 1; fi
    exit 0 ;;
  --apply)
    if [[ "${FAKE_DELTA_FAIL_VERSION:-}" == "$version" ]]; then
      printf 'delta-failed %s\n' "$version" >>"$DELTA_LOG"
      exit 1
    fi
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
  printf '%s\n' "$version" >"$root/scripts/lib/24.04/tag-marker-lib.txt"
  chmod 644 "$root/scripts/lib/24.04/tag-marker-lib.txt"
  printf '%s\n' "$version" >"$root/scripts/sbin/24.04/tag-marker-sbin.sh"
  chmod 750 "$root/scripts/sbin/24.04/tag-marker-sbin.sh"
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
cat >"$work/tags-v6.0.0.json" <<'EOF'
[{"name":"v6.0.0"}]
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
  # Formatting-only drift in production live files makes bundle comparison produce diffs containing the DB
  # password and deploy token; diff_redacted must redact them from stdout and logs.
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

# Run the public bootstrap CLI (tag discovery + archive chain).
run_bootstrap_cli() { # ROOT STDIN_FILE [--dry-run] [ENV=VAL...]
  local root=$1 stdin_file=$2
  shift 2
  local -a args=() extra=()
  while [[ $# -gt 0 && "$1" == --* ]]; do args+=("$1"); shift; done
  while [[ $# -gt 0 ]]; do extra+=("$1"); shift; done
  local rc=0
  (
    case_exports "$root"
    cd "$repo"
    env \
      LIB_DIR="$LIB_DIR" SBIN_DIR="$SBIN_DIR" TEMPLATE_DIR="$TEMPLATE_DIR" \
      SETUP_ENV_FILE="$SETUP_ENV_FILE" SETUP_ENV_OWNER="$SETUP_ENV_OWNER" \
      OS_RELEASE="$OS_RELEASE" TMPDIR="$TMPDIR" \
      DELTA_LOG="$root/state/delta.log" DELTA_MARKER="$root/state/delta.marker" \
      "${extra[@]}" \
      bash "$work/site-update.sh" "${args[@]}"
  ) <"$stdin_file" >"$root/state/run.out" 2>&1 || rc=$?
  return "$rc"
}

snapshot_tree() { # ROOT OUT_FILES OUT_DIRS
  find "$1" \( -path "$1/state" -o -path "$1/tmp" \) -prune -o -type f -printf '%P %s %m\n' | sort >"$2"
  find "$1" \( -path "$1/state" -o -path "$1/tmp" \) -prune -o -type d -printf '%P %m\n' | sort >"$3"
}

assert_temp_cleaned() { # ROOT
  [[ -z "$(ls -A "$1/tmp")" ]] || fail "temporary directories remain under $1/tmp: $(ls -A "$1/tmp" | tr '\n' ' ')"
}

assert_secrets_absent() { # TEXT LABEL
  local text=$1 label=$2 secret
  for secret in "$SECRET_KEY" "$SECRET_IV" "$SECRET_DBPASS" "$SECRET_TOKEN" "$SECRET_HTTPASS"; do
    assert_not_contains "$text" "$secret" "$label leaked a secret"
  done
}

assert_no_mutating_commands() { # ROOT LABEL
  if grep -qE '^(apt-get|dpkg-reconfigure|systemctl|service|apachectl|apache2ctl|php-fpm|mysqld|sshd|fail2ban-client|install|chown|htpasswd) ' \
    "$1/state/calls.log" 2>/dev/null; then
    fail "$2 invoked mutating/external commands: $(<"$1/state/calls.log")"
  fi
  if [[ -s "$1/state/calls.log" ]] && grep -qE '^apt-get ' "$1/state/calls.log"; then
    fail "$2 ran apt-get"
  fi
}

# Make sure the fixture really contains the secrets and drift the redaction checks rely on.
secret_probe="$work/secret-probe"
mkdir -p "$secret_probe"
seed_case "$secret_probe/root" 6.0.0
assert_contains "$(<"$secret_probe/root/etc/apache2/conf-available/lyquix.conf")" "$SECRET_KEY"
assert_contains "$(<"$secret_probe/root/etc/apache2/conf-available/lyquix.conf")" "$SECRET_IV"
assert_contains "$(<"$secret_probe/root/srv/www/alpha.example.com/public_html/wp-secrets.php")" "$SECRET_DBPASS"
assert_contains "$(<"$secret_probe/root/srv/www/alpha.example.com/public_html/deploy-config.php")" "$SECRET_TOKEN"
assert_contains "$(<"$secret_probe/root/etc/lyquix/site-auth/stg.alpha.example.com.env")" "$SECRET_HTTPASS"

# --- 1. Chain dry-run from 6.0.0: both deltas, no changes, no apt ------------------------------------------------
dry_case="$work/chain-dry-run"
mkdir -p "$dry_case"
seed_case "$dry_case/root" 6.0.0
snapshot_tree "$dry_case/root" "$dry_case/before.files" "$dry_case/before.dirs"
printf '' >"$dry_case/stdin"
run_bootstrap_cli "$dry_case/root" "$dry_case/stdin" --dry-run \
  || fail "dry-run chain must exit 0: $(<"$dry_case/root/state/run.out")"
dry_out=$(<"$dry_case/root/state/run.out")
assert_contains "$dry_out" 'Version chain: 6.1.0 6.2.0'
assert_contains "$dry_out" 'Target release tag: v6.2.0'
assert_contains "$dry_out" 'Running version delta for 6.1.0 (--check)'
assert_contains "$dry_out" 'Running version delta for 6.2.0 (--check)'
assert_contains "$dry_out" 'Checking release v6.1.0'
assert_contains "$dry_out" 'Checking release v6.2.0'
assert_contains "$dry_out" "Asset outdated: $dry_case/root/usr/local/lib/lyquix/templates/tag-marker.txt"
assert_contains "$dry_out" '<redacted>'
dry_delta=$(<"$dry_case/root/state/delta.log")
assert_eq 2 "$(wc -l <<<"$dry_delta")" "dry-run delta check count"
assert_contains "$dry_delta" 'delta tag=6.1.0 from=v6.0.0 args=--check engine=1 apt= setup=6.0.0 marker=6.0.0'
assert_contains "$dry_delta" 'delta tag=6.2.0 from=v6.1.0 args=--check engine=1 apt= setup=6.0.0 marker=6.0.0'
assert_not_contains "$dry_delta" 'args=--apply'
[[ ! -e "$dry_case/root/state/delta.marker" ]] || fail "dry-run applied a delta"
assert_eq '6.0.0' "$(sed -n 's/^SETUP_VERSION=//p' "$dry_case/root/etc/lyquix/setup.env")" "dry-run changed setup.env"
assert_no_mutating_commands "$dry_case/root" "dry-run"
if grep -q '^apt-get ' "$dry_case/root/state/calls.log" 2>/dev/null; then fail "dry-run logged apt-get"; fi
snapshot_tree "$dry_case/root" "$dry_case/after.files" "$dry_case/after.dirs"
assert_eq "$(<"$dry_case/before.files")" "$(<"$dry_case/after.files")" "dry-run changed files"
assert_eq "$(<"$dry_case/before.dirs")" "$(<"$dry_case/after.dirs")" "dry-run changed directories"
assert_eq "" "$(find "$dry_case/root/root" -mindepth 1 -print -quit)" "dry-run created a setup dir"
assert_eq "" "$(find "$dry_case/root/var/backups" -mindepth 1 -print -quit 2>/dev/null || true)" "dry-run created a backup dir"
[[ ! -e "$dry_case/root/var/lib/lyquix/site-update/lock" ]] || fail "dry-run created an update lock"
assert_temp_cleaned "$dry_case/root"
assert_secrets_absent "$dry_out" "dry-run output"

# --- 2. Apply chain: 6.1.0 delta/update -> 6.2.0 re-exec, apt once, assets each tag ------------------------------
apply_case="$work/chain-apply"
mkdir -p "$apply_case"
seed_case "$apply_case/root" 6.0.0
printf 'y\nn\n' >"$apply_case/stdin"
run_bootstrap_cli "$apply_case/root" "$apply_case/stdin" \
  || fail "chain apply failed: $(<"$apply_case/root/state/run.out")"
apply_out=$(<"$apply_case/root/state/run.out")
assert_contains "$apply_out" '<redacted>'
apply_delta=$(<"$apply_case/root/state/delta.log")
assert_eq 4 "$(wc -l <<<"$apply_delta")" "apply delta invocation count"
assert_contains "$apply_delta" $'delta tag=6.1.0 from=v6.0.0 args=--check engine=1 apt=1 setup=6.0.0 marker=6.0.0'
assert_contains "$apply_delta" $'delta tag=6.1.0 from=v6.0.0 args=--apply engine=0 apt=1 setup=6.0.0 marker=6.0.0'
assert_contains "$apply_delta" $'delta tag=6.2.0 from=v6.1.0 args=--check engine=1 apt=1 setup=6.1.0 marker=6.1.0'
assert_contains "$apply_delta" $'delta tag=6.2.0 from=v6.1.0 args=--apply engine=0 apt=1 setup=6.1.0 marker=6.1.0'
assert_eq $'6.1.0 applied\n6.2.0 applied' "$(<"$apply_case/root/state/delta.marker")" "delta apply order"
assert_eq '6.2.0' "$(sed -n 's/^SETUP_VERSION=//p' "$apply_case/root/etc/lyquix/setup.env")" "final setup version"
assert_contains "$(<"$apply_case/root/etc/lyquix/setup.env")" 'CONFIGURE_WORDPRESS=1'
assert_contains "$(<"$apply_case/root/etc/lyquix/setup.env")" 'MYSQL_MODE=local'
assert_contains "$(<"$apply_case/root/etc/lyquix/setup.env")" 'USE_TAILNET=0'
assert_contains "$(<"$apply_case/root/etc/lyquix/setup.env")" 'DEPLOY_ENABLED=1'
assert_file_mode "$apply_case/root/etc/lyquix/setup.env" 600
# Each convergence installed the assets from the tag being applied (system stub records the post-assets marker).
order_log=$(<"$apply_case/root/state/order.log")
assert_contains "$order_log" 'call apply system tag=v6.1.0 marker=6.1.0 lock=yes lib=6.1.0 sbin=6.1.0'
assert_contains "$order_log" 'call apply system tag=v6.2.0 marker=6.2.0 lock=yes lib=6.2.0 sbin=6.2.0'
assert_eq '6.2.0' "$(tr -d '\n' <"$apply_case/root/usr/local/lib/lyquix/templates/tag-marker.txt")" "final tag marker template asset"
assert_eq '6.2.0' "$(tr -d '\n' <"$apply_case/root/usr/local/lib/lyquix/tag-marker-lib.txt")" "final tag marker lib asset"
assert_eq '6.2.0' "$(tr -d '\n' <"$apply_case/root/usr/local/sbin/tag-marker-sbin.sh")" "final tag marker sbin asset"
assert_file_mode "$apply_case/root/usr/local/lib/lyquix/templates/tag-marker.txt" 644
assert_file_mode "$apply_case/root/usr/local/lib/lyquix/tag-marker-lib.txt" 644
assert_file_mode "$apply_case/root/usr/local/sbin/tag-marker-sbin.sh" 750
# apt update/upgrade/install happened once across the two-version re-exec chain.
calls_file="$apply_case/root/state/calls.log"
assert_eq 1 "$(grep -c '^apt-get .* update$' "$calls_file")" "apt-get update count across chain"
assert_eq 1 "$(grep -c '^apt-get .* upgrade$' "$calls_file")" "apt-get upgrade count across chain"
assert_contains "$apply_out" 'Package update already completed for this invocation; skipping apt-get update/upgrade'
assert_eq 1 "$(grep -c 'Sites bundle: copy deferred until the final update version completes' <<<"$apply_out")" "intermediate copy deferral"
assert_eq 1 "$(grep -c 'Sites bundle: not copied to live sites' <<<"$apply_out")" "final default-no copy decision"
assert_eq 2 "$(find "$apply_case/root/root" -mindepth 1 -maxdepth 1 -type d -name 'lamp-setup-*' | wc -l)" "setup dirs per applied version"
for step in 6.1.0 6.2.0; do
  step_found=0
  for logf in "$apply_case/root/root"/lamp-setup-*/site-update.log; do
    if grep -q "Setup version advanced to $step" "$logf"; then step_found=1; fi
  done
  (( step_found == 1 )) || fail "missing setup version advancement log for $step"
done
[[ ! -e "$apply_case/root/var/lib/lyquix/site-update/lock" ]] || fail "update lock left behind after apply"
assert_temp_cleaned "$apply_case/root"
# Secret redaction scenario: stdout, every log and every backup manifest stay secret-free.
assert_secrets_absent "$apply_out" "apply stdout"
shopt -s nullglob
logs=("$apply_case/root/root"/lamp-setup-*/site-update.log)
manifests=("$apply_case/root/var/backups/lyquix/update"/*/manifest)
shopt -u nullglob
(( ${#logs[@]} == 2 )) || fail "expected two update logs, found ${#logs[@]}"
(( ${#manifests[@]} == 2 )) || fail "expected two backup manifests, found ${#manifests[@]}"
for logf in "${logs[@]}"; do
  assert_secrets_absent "$(<"$logf")" "update log $logf"
done
for mf in "${manifests[@]}"; do
  assert_secrets_absent "$(<"$mf")" "backup manifest $mf"
done

# --- 3. Failure in 6.2.0 delta after 6.1.0 success; rerun resumes at 6.2.0 --------------------------------------
fail_case="$work/chain-fail-resume"
mkdir -p "$fail_case"
seed_case "$fail_case/root" 6.0.0
printf 'y\n' >"$fail_case/stdin-fail"
rc=0
run_bootstrap_cli "$fail_case/root" "$fail_case/stdin-fail" "FAKE_DELTA_FAIL_VERSION=6.2.0" || rc=$?
[[ $rc -ne 0 ]] || fail "failing 6.2.0 delta must exit non-zero"
fail_out=$(<"$fail_case/root/state/run.out")
assert_contains "$fail_out" 'version delta failed for 6.2.0'
assert_secrets_absent "$fail_out" "failed chain output"
assert_eq '6.1.0' "$(sed -n 's/^SETUP_VERSION=//p' "$fail_case/root/etc/lyquix/setup.env")" "partial chain version"
assert_eq '6.1.0 applied' "$(<"$fail_case/root/state/delta.marker")" "6.2.0 delta must not apply"
assert_eq '6.1.0' "$(tr -d '\n' <"$fail_case/root/usr/local/lib/lyquix/templates/tag-marker.txt")" "installed template asset after 6.1.0 only"
assert_eq '6.1.0' "$(tr -d '\n' <"$fail_case/root/usr/local/lib/lyquix/tag-marker-lib.txt")" "installed lib asset after 6.1.0 only"
assert_eq '6.1.0' "$(tr -d '\n' <"$fail_case/root/usr/local/sbin/tag-marker-sbin.sh")" "installed sbin asset after 6.1.0 only"
fail_delta=$(<"$fail_case/root/state/delta.log")
assert_eq 5 "$(wc -l <<<"$fail_delta")" "delta invocations before failure"
assert_contains "$fail_delta" 'delta tag=6.2.0 from=v6.1.0 args=--apply engine=0 apt=1 setup=6.1.0 marker=6.1.0'
assert_contains "$fail_delta" 'delta-failed 6.2.0'
assert_not_contains "$(<"$fail_case/root/state/order.log")" 'call apply system tag=v6.2.0'
assert_contains "$(<"$fail_case/root/state/order.log")" 'call apply system tag=v6.1.0 marker=6.1.0 lock=yes lib=6.1.0 sbin=6.1.0'
# Backups from the successful 6.1.0 step are retained with the original pre-update content.
backup_root="$fail_case/root/var/backups/lyquix/update"
failed_backups=()
for d in "$backup_root"/*; do
  [[ -d "$d" ]] && failed_backups+=("$d")
done
(( ${#failed_backups[@]} >= 1 )) || fail "no backup session retained after 6.2.0 failure"
first_backup=${failed_backups[0]}
assert_file_mode "$first_backup" 700
assert_file_mode "$first_backup/manifest" 600
backup_vhost="$first_backup/files$fail_case/root/etc/apache2/sites-available/alpha.example.com.conf"
[[ -f "$backup_vhost" ]] || fail "backup missing original vhost $backup_vhost"
assert_contains "$(<"$backup_vhost")" 'ErrorLog /old/error.log'
backup_marker="$first_backup/files$fail_case/root/usr/local/lib/lyquix/templates/tag-marker.txt"
[[ -f "$backup_marker" ]] || fail "backup missing original tag marker $backup_marker"
assert_eq '6.0.0' "$(tr -d '\n' <"$backup_marker")" "backup of pre-update asset"
[[ ! -e "$fail_case/root/var/lib/lyquix/site-update/lock" ]] || fail "failure left a lock behind"
assert_temp_cleaned "$fail_case/root"

printf 'y\nn\n' >"$fail_case/stdin-resume"
run_bootstrap_cli "$fail_case/root" "$fail_case/stdin-resume" \
  || fail "resume run failed: $(<"$fail_case/root/state/run.out")"
resume_out=$(<"$fail_case/root/state/run.out")
assert_secrets_absent "$resume_out" "resumed chain output"
assert_contains "$resume_out" 'Version chain: 6.2.0'
assert_not_contains "$resume_out" 'Updating to release v6.1.0'
assert_eq '6.2.0' "$(sed -n 's/^SETUP_VERSION=//p' "$fail_case/root/etc/lyquix/setup.env")" "resumed setup version"
assert_eq $'6.1.0 applied\n6.2.0 applied' "$(<"$fail_case/root/state/delta.marker")" "resumed delta marker"
resume_delta=$(<"$fail_case/root/state/delta.log")
assert_eq 2 "$(grep -c 'tag=6.1.0' <<<"$resume_delta")" "resume must not rerun 6.1.0 delta"
assert_eq 2 "$(grep -c 'tag=6.2.0 .*args=--apply' <<<"$resume_delta")" "6.2.0 apply attempted then resumed"
assert_eq 7 "$(wc -l <<<"$resume_delta")" "cumulative delta invocations after resume"
assert_eq '6.2.0' "$(tr -d '\n' <"$fail_case/root/usr/local/lib/lyquix/templates/tag-marker.txt")" "resumed template marker asset"
assert_eq '6.2.0' "$(tr -d '\n' <"$fail_case/root/usr/local/lib/lyquix/tag-marker-lib.txt")" "resumed lib marker asset"
assert_eq '6.2.0' "$(tr -d '\n' <"$fail_case/root/usr/local/sbin/tag-marker-sbin.sh")" "resumed sbin marker asset"
assert_contains "$(<"$fail_case/root/state/order.log")" 'call apply system tag=v6.2.0 marker=6.2.0 lock=yes lib=6.2.0 sbin=6.2.0'
[[ -f "$backup_vhost" ]] || fail "earlier backup session removed by resume"
assert_contains "$(<"$backup_vhost")" 'ErrorLog /old/error.log'
[[ ! -e "$fail_case/root/var/lib/lyquix/site-update/lock" ]] || fail "resume left a lock behind"
assert_temp_cleaned "$fail_case/root"

# --- 4. Same-version drift at 6.0.0: dry-run reports, apply repairs, version unchanged, no deltas ---------------
drift_case="$work/same-version-drift"
mkdir -p "$drift_case"
seed_case "$drift_case/root" 6.0.0
# Remove the deliberate unexpected vhost extra lines from the shared fixture so the drift apply needs only the
# apt confirmation and the default-no bundle copy answer.
sed -i '/Header always set X-Custom/d; /Header always set X-Ssl-Custom/d' \
  "$drift_case/root/etc/apache2/sites-available/alpha.example.com.conf" \
  "$drift_case/root/etc/apache2/sites-available/alpha.example.com-le-ssl.conf"
# Introduce modified script asset, template asset and managed config file drift plus a missing package.
printf '# DRIFT_SCRIPT_ASSET\n' >>"$drift_case/root/usr/local/lib/lyquix/setup/packages.sh"
printf '<!-- DRIFT_TEMPLATE_ASSET -->\n' >>"$drift_case/root/usr/local/lib/lyquix/templates/etc/maintenance.html"
setup_env_before=$(<"$drift_case/root/etc/lyquix/setup.env")
snapshot_tree "$drift_case/root" "$drift_case/before.files" "$drift_case/before.dirs"
printf '' >"$drift_case/stdin-dry"
run_bootstrap_cli "$drift_case/root" "$drift_case/stdin-dry" --dry-run \
  "FAKE_TAGS_JSON=$work/tags-v6.0.0.json" "FAKE_MISSING_PACKAGES=redis-tools" \
  || fail "same-version dry-run failed: $(<"$drift_case/root/state/run.out")"
drift_dry=$(<"$drift_case/root/state/run.out")
assert_contains "$drift_dry" 'Version chain: none'
assert_contains "$drift_dry" 'Target release tag: v6.0.0'
assert_contains "$drift_dry" 'Missing packages:'
assert_contains "$drift_dry" 'redis-tools'
assert_contains "$drift_dry" "Asset outdated: $drift_case/root/usr/local/lib/lyquix/setup/packages.sh"
assert_contains "$drift_dry" "Asset outdated: $drift_case/root/usr/local/lib/lyquix/templates/etc/maintenance.html"
assert_contains "$drift_dry" "Sites check: outdated $drift_case/root/etc/apache2/sites-available/alpha.example.com.conf"
assert_contains "$drift_dry" "Apache check: outdated $drift_case/root/etc/apache2/conf-available/lyquix.conf"
[[ ! -s "$drift_case/root/state/delta.log" ]] || fail "same-version dry-run ran a delta"
[[ ! -e "$drift_case/root/state/delta.marker" ]] || fail "same-version dry-run applied a delta"
assert_eq "$setup_env_before" "$(<"$drift_case/root/etc/lyquix/setup.env")" "same-version dry-run changed setup.env"
assert_no_mutating_commands "$drift_case/root" "same-version dry-run"
snapshot_tree "$drift_case/root" "$drift_case/after-dry.files" "$drift_case/after-dry.dirs"
assert_eq "$(<"$drift_case/before.files")" "$(<"$drift_case/after-dry.files")" "same-version dry-run changed files"
assert_eq "$(<"$drift_case/before.dirs")" "$(<"$drift_case/after-dry.dirs")" "same-version dry-run changed directories"
assert_temp_cleaned "$drift_case/root"

: >"$drift_case/root/state/calls.log"
printf 'y\nn\n' >"$drift_case/stdin-apply"
run_bootstrap_cli "$drift_case/root" "$drift_case/stdin-apply" \
  "FAKE_TAGS_JSON=$work/tags-v6.0.0.json" "FAKE_MISSING_PACKAGES=redis-tools" \
  || fail "same-version apply failed: $(<"$drift_case/root/state/run.out")"
drift_out=$(<"$drift_case/root/state/run.out")
assert_eq "$setup_env_before" "$(<"$drift_case/root/etc/lyquix/setup.env")" "same-version apply changed setup.env"
assert_eq '6.0.0' "$(sed -n 's/^SETUP_VERSION=//p' "$drift_case/root/etc/lyquix/setup.env")" "same-version version"
cmp -s "$drift_case/root/usr/local/lib/lyquix/setup/packages.sh" \
  "$fixture_root/scripts/lib/24.04/setup/packages.sh" || fail "same-version apply did not repair script asset"
cmp -s "$drift_case/root/usr/local/lib/lyquix/templates/etc/maintenance.html" \
  "$fixture_root/templates/24.04/etc/maintenance.html" || fail "same-version apply did not repair template asset"
assert_file_mode "$drift_case/root/usr/local/lib/lyquix/setup/packages.sh" 644
assert_file_mode "$drift_case/root/usr/local/lib/lyquix/templates/etc/maintenance.html" 644
assert_file_mode "$drift_case/root/etc/apache2/conf-available/lyquix.conf" 600
assert_contains "$(<"$drift_case/root/etc/apache2/conf-available/lyquix.conf")" 'TraceEnable off'
assert_not_contains "$(<"$drift_case/root/etc/apache2/conf-available/lyquix.conf")" 'TraceEnable on'
assert_contains "$(<"$drift_case/root/etc/apache2/sites-available/alpha.example.com.conf")" \
  "ErrorLog $drift_case/root/srv/www/alpha.example.com/logs/error.log"
assert_not_contains "$(<"$drift_case/root/etc/apache2/sites-available/alpha.example.com.conf")" '/old/error.log'
assert_contains "$(<"$drift_case/root/etc/apache2/sites-available/alpha.example.com-le-ssl.conf")" \
  'IncludeOptional /etc/apache2/conf-available/maintenance.conf'
assert_contains "$drift_out" 'Installed missing packages: redis-tools'
calls_file="$drift_case/root/state/calls.log"
assert_eq 1 "$(grep -c '^apt-get .* update$' "$calls_file")" "same-version apt update count"
assert_eq 1 "$(grep -c '^apt-get .* upgrade$' "$calls_file")" "same-version apt upgrade count"
assert_eq 1 "$(grep -c '^apt-get .* install redis-tools$' "$calls_file")" "same-version missing package install"
assert_eq 'redis-tools' "$(grep -x 'redis-tools' "$drift_case/root/state/apt-installed")" "installed package state"
[[ ! -s "$drift_case/root/state/delta.log" ]] || fail "same-version apply ran a delta"
[[ ! -e "$drift_case/root/state/delta.marker" ]] || fail "same-version apply applied a delta"
assert_contains "$(<"$drift_case/root/state/order.log")" 'call apply system tag=v6.0.0 marker=6.0.0 lock=yes lib=6.0.0 sbin=6.0.0'
[[ ! -e "$drift_case/root/var/lib/lyquix/site-update/lock" ]] || fail "same-version apply left a lock behind"
assert_temp_cleaned "$drift_case/root"
assert_secrets_absent "$drift_out" "same-version apply output"
for logf in "$drift_case/root/root"/lamp-setup-*/site-update.log; do
  assert_secrets_absent "$(<"$logf")" "same-version log $logf"
done
for mf in "$drift_case/root/var/backups/lyquix/update"/*/manifest; do
  assert_secrets_absent "$(<"$mf")" "same-version manifest $mf"
done

echo "PASS: site update integration"
