#!/usr/bin/env bash
# Version: 6.0.0
# Tests for the site-update check/apply orchestration (scripts/lib/24.04/update/converge.sh and the
# archive-mode flow in scripts/lib/24.04/update/main.sh behind the thin scripts/sbin/24.04/site-update.sh
# entry point): read-only dry run, apply ordering, apt prompt/handoff, package installation, locking,
# extra-line keep/discard, rollback on validation failure, site bundle generation and optional copy,
# setup/backup modes, and secret redaction.
set -Eeuo pipefail
cd "$(dirname "$0")/.."
. tests/lib.sh

repo=$PWD
script_rel=scripts/sbin/24.04/site-update.sh
update_run_rel=scripts/lib/24.04/update/converge.sh
[[ -f "$update_run_rel" ]] || fail "missing $update_run_rel"
[[ -f "$script_rel" ]] || fail "missing $script_rel"
assert_contains "$(<"$update_run_rel")" 'Version: 6.0.0'
for fn in update_check_all update_apply_all update_acquire_lock update_prompt_apt update_missing_packages update_service_validate_reload; do
  grep -qE "^${fn}\(\)" "$update_run_rel" || fail "missing flow function $fn in $update_run_rel"
done
assert_contains "$(<"$script_rel")" 'LYQUIX_ENTRYPOINT=1'
assert_contains "$(<"$script_rel")" 'update_main "$@"'
assert_contains "$(<"scripts/lib/24.04/update/main.sh")" 'Usage: site-update.sh'
assert_contains "$(<"scripts/lib/24.04/update/main.sh")" 'update_main()'
assert_contains "$(<"scripts/lib/24.04/update/main.sh")" 'update_archive_main'
assert_contains "$(<"$update_run_rel")" 'Apply the update and run apt-get update and apt-get upgrade now?'
assert_contains "$(<"$update_run_rel")" 'run: site-update.sh --dry-run'
assert_contains "$(<"scripts/lib/24.04/shared/merge.sh")" 'keep or discard?'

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
cat >"$stubs/php-fpm" <<'EOF'
#!/usr/bin/env bash
printf 'php-fpm %s\n' "$*" >>"$FAKE_CALLS"
exit "${FAKE_PHP_FPM_RC:-0}"
EOF
cat >"$stubs/mysqld" <<'EOF'
#!/usr/bin/env bash
printf 'mysqld %s\n' "$*" >>"$FAKE_CALLS"
exit "${FAKE_MYSQLD_RC:-0}"
EOF
cat >"$stubs/sshd" <<'EOF'
#!/usr/bin/env bash
printf 'sshd %s\n' "$*" >>"$FAKE_CALLS"
case "${1:-}" in
  -t) exit "${FAKE_SSHD_RC:-0}" ;;
  -T) printf 'port 22\npermitrootlogin without-password\npasswordauthentication yes\nx11forwarding no\nallowagentforwarding no\n' ;;
esac
exit 0
EOF
cat >"$stubs/fail2ban-client" <<'EOF'
#!/usr/bin/env bash
printf 'fail2ban-client %s\n' "$*" >>"$FAKE_CALLS"
exit "${FAKE_FAIL2BAN_RC:-0}"
EOF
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
printf 'install %s\n' "\${args[*]}" >>"\$FAKE_INSTALL_LOG"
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

# --- Fixture archive ------------------------------------------------------------------------------------------
# Real common/setupenv/versioning/tags/release, engine, merge, archive, packages, assets, apache, sites and
# update/converge; lightweight replacements for system/php/mysql/modsecurity/security/cron that record the call
# order and can simulate a module failure. Real modules are covered by their own suites; here the focus is the
# Task 12 orchestration, with real engine/assets/packages/apache/sites behavior exercised where it matters.
fixture_root="$work/fixture/ubuntu-lamp-6.1.0"
build_fixture_root() { # build_fixture_root ROOT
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
  printf 'call apply system tag=%s lock=%s\n' "${LYQUIX_UPDATE_TARGET_TAG:-}" \
    "$([[ -d "${UPDATE_LOCK_DIR:-/nonexistent}/lock" ]] && echo yes || echo no)" >>"${FAKE_ORDER_LOG:-/dev/null}"
  if [[ "${FAKE_SYSTEM_REPAIR_FEATURES:-0}" == 1 ]]; then
    write_features_env "$SYSTEM_FEATURES_ENV_FILE" "$CONFIGURE_WORDPRESS" || return 1
  fi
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
build_fixture_root "$fixture_root"

make_tag_archive() { # make_tag_archive TAG [EXTRA_SETUP]
  local tag=$1 archive_root="ubuntu-lamp-${1#v}"
  local src="$work/build-$tag"
  rm -rf "$src"
  mkdir -p "$src"
  cp -R "$fixture_root" "$src/$archive_root"
  local version=${tag#v}
  mkdir -p "$src/$archive_root/updates/$version"
  cat >"$src/$archive_root/updates/$version/update.sh" <<'EOF'
#!/usr/bin/env bash
set -euo pipefail
tag=${LYQUIX_UPDATE_TARGET_TAG#v}
printf 'delta %s args=%s engine=%s apt=%s\n' "$tag" "$*" "${ENGINE_DRY_RUN:-}" "${LYQUIX_UPDATE_APT_DONE:-}" >>"$DELTA_LOG"
case "${1:-}" in
  --check) exit 0 ;;
  --apply)
    printf '%s applied\n' "$tag" >>"$DELTA_MARKER"
    exit 0 ;;
  *) exit 2 ;;
esac
EOF
  chmod 755 "$src/$archive_root/updates/$version/update.sh"
  tar -czf "$work/archives/$tag.tar.gz" -C "$src" "$archive_root"
}
make_tag_archive v6.1.0
make_tag_archive v6.2.0
# Mixed chain archives: 6.1.0 is a legacy archive (no update/converge.sh), 6.2.0 is convergence.
mixed_archives="$work/archives-mixed"
mkdir -p "$mixed_archives"
cp "$work/archives/v6.2.0.tar.gz" "$mixed_archives/"
legacy_src="$work/build-legacy-6.1.0/ubuntu-lamp-6.1.0"
rm -rf "$work/build-legacy-6.1.0"
mkdir -p "$work/build-legacy-6.1.0"
cp -R "$fixture_root" "$legacy_src"
rm -f "$legacy_src/scripts/lib/24.04/update/converge.sh"
mkdir -p "$legacy_src/updates/6.1.0"
cp "$work/build-v6.1.0/ubuntu-lamp-6.1.0/updates/6.1.0/update.sh" "$legacy_src/updates/6.1.0/update.sh"
chmod 755 "$legacy_src/updates/6.1.0/update.sh"
tar -czf "$mixed_archives/v6.1.0.tar.gz" -C "$work/build-legacy-6.1.0" ubuntu-lamp-6.1.0
cat >"$work/tags.json" <<'EOF'
[{"name":"v6.0.0"},{"name":"v6.1.0"},{"name":"v6.2.0"}]
EOF

# --- Case seeding ---------------------------------------------------------------------------------------------
seed_installed_assets() { # seed_installed_assets SRC_ROOT DEST_ROOT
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

# Convert a seeded installed tree to the pre-consolidation layout: old flat libraries, old setup/update-run.sh and
# setup/migrate-*.sh, and the old sbin/site-migrate-gateway.sh. The new nested directories and setup/{firewall,tailnet}.sh
# must not exist until an update applies the new assets.
seed_old_installed_assets() { # seed_old_installed_assets DEST_ROOT
  local root=$1 lib="$1/usr/local/lib/lyquix" rel
  rm -rf "$lib/shared" "$lib/update" "$lib/sync" "$lib/migrate"
  rm -f "$lib/setup/main.sh" "$lib/setup/firewall.sh" "$lib/setup/tailnet.sh"
  for rel in common.sh setupenv.sh versioning.sh release.sh release-tags.sh installer.sh \
    tailnet.sh firewall.sh setup/engine.sh setup/merge.sh setup/update-run.sh \
    setup/migrate-common.sh setup/migrate-report.sh setup/migrate-payload.sh \
    setup/migrate-transfer.sh setup/migrate-gateway.sh setup/migrate-ssh-wrapper.sh \
    setup/migrate-source.sh setup/migrate-target.sh; do
    printf 'old-layout:%s\n' "$rel" >"$lib/$rel"
    chmod 644 "$lib/$rel"
  done
  printf '#!/usr/bin/env bash\n' >"$root/usr/local/sbin/site-migrate-gateway.sh"
  chmod 750 "$root/usr/local/sbin/site-migrate-gateway.sh"
}

case_exports() { # case_exports ROOT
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

seed_sites_case() { # seed_sites_case ROOT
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
  # Render the remaining files with a tiny helper so the test uses the real templates.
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
  # Introduce formatting-only differences in the production live files so the bundle comparison produces a
  # diff containing the DB password and deploy token lines; diff_redacted must hide those values.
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
	Header always set X-Custom \"1\"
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

seed_case() { # seed_case ROOT VERSION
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
}

write_case_files() { # write_case_files ROOT SETUP.VERSION...
  local root=$1 version=$2
  printf 'SETUP_VERSION=%s\nCONFIGURE_WORDPRESS=1\nMYSQL_MODE=local\nUSE_TAILNET=0\nDEPLOY_ENABLED=1\n' "$version" \
    >"$root/etc/lyquix/setup.env"
  chmod 600 "$root/etc/lyquix/setup.env"
}

# Run the public script in archive mode for one fixture archive (single tag apply/check).
run_archive_cli() { # run_archive_cli ROOT ARCHIVE_ROOT TARGET_TAG FROM_TAG STDIN_FILE [EXTRA_ENV...]
  local root=$1 archive_root=$2 target=$3 from=$4 stdin_file=$5
  shift 5
  local rc=0
  (
    case_exports "$root"
    cd "$repo"
    env \
      LIB_DIR="$LIB_DIR" SBIN_DIR="$SBIN_DIR" TEMPLATE_DIR="$TEMPLATE_DIR" \
      SETUP_ENV_FILE="$SETUP_ENV_FILE" SETUP_ENV_OWNER="$SETUP_ENV_OWNER" \
      OS_RELEASE="$OS_RELEASE" TMPDIR="$TMPDIR" \
      LYQUIX_UPDATE_ARCHIVE_ROOT="$archive_root" \
      LYQUIX_UPDATE_TARGET_TAG="$target" \
      LYQUIX_UPDATE_FROM_TAG="$from" \
      "$@" \
      bash "$work/site-update.sh"
  ) <"$stdin_file" >"$root/state/run.out" 2>&1 || rc=$?
  return "$rc"
}

# Run the public script in archive mode with --dry-run for one fixture archive.
run_archive_dry() { # run_archive_dry ROOT ARCHIVE_ROOT TARGET_TAG FROM_TAG STDIN_FILE [EXTRA_ENV...]
  local root=$1 archive_root=$2 target=$3 from=$4 stdin_file=$5
  shift 5
  local rc=0
  (
    case_exports "$root"
    cd "$repo"
    env \
      LIB_DIR="$LIB_DIR" SBIN_DIR="$SBIN_DIR" TEMPLATE_DIR="$TEMPLATE_DIR" \
      SETUP_ENV_FILE="$SETUP_ENV_FILE" SETUP_ENV_OWNER="$SETUP_ENV_OWNER" \
      OS_RELEASE="$OS_RELEASE" TMPDIR="$TMPDIR" \
      LYQUIX_UPDATE_ARCHIVE_ROOT="$archive_root" \
      LYQUIX_UPDATE_TARGET_TAG="$target" \
      LYQUIX_UPDATE_FROM_TAG="$from" \
      "$@" \
      bash "$work/site-update.sh" --dry-run
  ) <"$stdin_file" >"$root/state/run.out" 2>&1 || rc=$?
  return "$rc"
}

# Run the public bootstrap CLI (tag discovery + archive chain).
run_bootstrap_cli() { # run_bootstrap_cli ROOT STDIN_FILE ARGS... [ENV...]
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

# --- 1. Dry-run: no mutation, reports chain/packages/assets/config/extra/bundle diffs, redacts secrets ----------
dry_case="$work/dry-run"
mkdir -p "$dry_case"
seed_case "$dry_case/root" 6.0.0
# Asset drift (a stale installed template and an extra installed file) must be reported and left untouched.
printf 'stale maintenance fixture\n' >>"$dry_case/root/usr/local/lib/lyquix/templates/etc/maintenance.html"
printf 'DELETE_FIXTURE_MARKER\n' >"$dry_case/root/state/unrelated-before"
printf '<? echo "short tag";\n' >"$dry_case/root/srv/www/alpha.example.com/public_html/legacy-short.php"
: >"$dry_case/root/state/delta.log"
snapshot_tree() { # snapshot_tree ROOT OUT_FILES OUT_DIRS
  find "$1" \( -path "$1/state" -o -path "$1/tmp" \) -prune -o -type f -printf '%P %s %m\n' | sort >"$2"
  find "$1" \( -path "$1/state" -o -path "$1/tmp" \) -prune -o -type d -printf '%P %m\n' | sort >"$3"
}
snapshot_tree "$dry_case/root" "$dry_case/before.files" "$dry_case/before.dirs"
printf '' >"$dry_case/stdin"
run_bootstrap_cli "$dry_case/root" "$dry_case/stdin" --dry-run || fail "dry-run chain must exit 0: $(<"$dry_case/root/state/run.out")"
dry_out=$(<"$dry_case/root/state/run.out")
assert_contains "$dry_out" 'Version chain: 6.1.0 6.2.0'
assert_contains "$dry_out" 'Target release tag: v6.2.0'
assert_contains "$dry_out" 'Missing packages:'
assert_contains "$dry_out" 'redis-tools'
assert_contains "$dry_out" 'Asset outdated:'
assert_contains "$dry_out" 'Apache check: outdated'
assert_contains "$dry_out" 'Extra lines in'
assert_contains "$dry_out" 'Sites bundle:'
assert_contains "$dry_out" 'differs from'
assert_contains "$dry_out" 'short_open_tag is Off'
assert_contains "$dry_out" 'legacy-short.php'
assert_contains "$dry_out" '<redacted>'
assert_contains "$(<"$dry_case/root/state/order.log")" 'call check system tag=v6.1.0'
assert_contains "$(<"$dry_case/root/state/order.log")" 'call check system tag=v6.2.0'
assert_contains "$(<"$dry_case/root/state/delta.log")" 'delta 6.1.0 args=--check engine=1'
assert_contains "$(<"$dry_case/root/state/delta.log")" 'delta 6.2.0 args=--check engine=1'
assert_not_contains "$(<"$dry_case/root/state/delta.log")" 'args=--apply'
[[ ! -e "$dry_case/root/state/delta.marker" ]] || fail "dry run applied a delta"
if grep -E '^(apt-get|dpkg-query|systemctl|service|apachectl|apache2ctl|php-fpm|mysqld|sshd|fail2ban-client|install|chown|htpasswd) ' "$dry_case/root/state/calls.log" >/dev/null; then
  fail "dry run invoked mutating/external commands: $(<"$dry_case/root/state/calls.log")"
fi
snapshot_tree "$dry_case/root" "$dry_case/after.files" "$dry_case/after.dirs"
assert_eq "$(<"$dry_case/before.files")" "$(<"$dry_case/after.files")" "dry run changed files"
assert_eq "$(<"$dry_case/before.dirs")" "$(<"$dry_case/after.dirs")" "dry run created or removed directories"
assert_eq '6.0.0' "$(sed -n 's/^SETUP_VERSION=//p' "$dry_case/root/etc/lyquix/setup.env")" "dry run changed setup.env"
assert_eq "" "$(find "$dry_case/root/root" -mindepth 1 -print -quit)" "dry run created a setup dir"
assert_eq "" "$(find "$dry_case/root/var/backups" -mindepth 1 -print -quit 2>/dev/null || true)" "dry run created a backup dir"
[[ ! -e "$dry_case/root/var/lib/lyquix/site-update/lock" ]] || fail "dry run created an update lock"
assert_eq "" "$(ls -A "$dry_case/root/tmp")" "dry run left temporary files behind"
for secret in "$SECRET_KEY" "$SECRET_IV" "$SECRET_DBPASS" "$SECRET_TOKEN" "$SECRET_HTTPASS"; do
  assert_not_contains "$dry_out" "$secret"
done

# --- 1b. Dry-run renders expected configs/bundles from the target archive templates, not installed ones ----------
tpl_case="$work/dry-templates"
mkdir -p "$tpl_case"
seed_case "$tpl_case/root" 6.0.0
tpl_security="$fixture_root/templates/24.04/apache2/security.conf.tpl"
tpl_wpcfg="$fixture_root/templates/24.04/public_html/wp-config.php.tpl"
cp -- "$tpl_security" "$tpl_case/security.orig"
cp -- "$tpl_wpcfg" "$tpl_case/wp-config.orig"
marker_security='# TARGET_ARCHIVE_SECURITY_TEMPLATE_MARKER'
marker_wpcfg='// TARGET_ARCHIVE_WP_CONFIG_TEMPLATE_MARKER'
printf '%s\n' "$marker_security" >>"$tpl_security"
printf '%s\n' "$marker_wpcfg" >>"$tpl_wpcfg"
installed_security_hash=$(sha256sum "$tpl_case/root/usr/local/lib/lyquix/templates/apache2/security.conf.tpl" | awk '{print $1}')
printf '' >"$tpl_case/stdin"
if ! run_archive_dry "$tpl_case/root" "$fixture_root" v6.1.0 v6.0.0 "$tpl_case/stdin"; then
  cp -- "$tpl_case/security.orig" "$tpl_security"
  cp -- "$tpl_case/wp-config.orig" "$tpl_wpcfg"
  fail "dry-run with target archive templates failed: $(<"$tpl_case/root/state/run.out")"
fi
tpl_out=$(<"$tpl_case/root/state/run.out")
cp -- "$tpl_case/security.orig" "$tpl_security"
cp -- "$tpl_case/wp-config.orig" "$tpl_wpcfg"
assert_contains "$tpl_out" "$marker_security"
assert_contains "$tpl_out" "$marker_wpcfg"
assert_not_contains "$(<"$tpl_case/root/usr/local/lib/lyquix/templates/apache2/security.conf.tpl")" "$marker_security"
assert_eq "$installed_security_hash" "$(sha256sum "$tpl_case/root/usr/local/lib/lyquix/templates/apache2/security.conf.tpl" | awk '{print $1}')" \
  "dry-run modified the installed template"
[[ ! -e "$tpl_case/root/root"/lamp-setup-* ]] || fail "dry-run created a setup dir"
[[ ! -e "$tpl_case/root/var/lib/lyquix/site-update/lock" ]] || fail "dry-run created an update lock"

# --- 1c. Dry-run ImageMagick check resolves the target archive template (real security.sh) ---------------------
im_case="$work/dry-imagemagick-template"
mkdir -p "$im_case"
im_archive_root="$work/fixture-im/ubuntu-lamp-6.1.0"
rm -rf "$work/fixture-im"
mkdir -p "$work/fixture-im"
cp -R "$fixture_root" "$im_archive_root"
cp scripts/lib/24.04/setup/security.sh "$im_archive_root/scripts/lib/24.04/setup/security.sh"
chmod 644 "$im_archive_root/scripts/lib/24.04/setup/security.sh"
marker_im='<!-- TARGET_ARCHIVE_IMAGEMAGICK_TEMPLATE_MARKER -->'
printf '%s\n' "$marker_im" >>"$im_archive_root/templates/24.04/imagemagick/policy.xml.tpl"
seed_case "$im_case/root" 6.0.0
im_policy="$im_case/root/etc/ImageMagick-6/policy.xml"
mkdir -p "$(dirname "$im_policy")" "$im_case/root/etc/ssh" "$im_case/root/etc/lyquix" \
  "$im_case/root/etc/fail2ban" "$im_case/root/etc/iptables"
cp "$im_case/root/usr/local/lib/lyquix/templates/imagemagick/policy.xml.tpl" "$im_policy"
chmod 644 "$im_policy"
printf 'X11Forwarding no\nAllowAgentForwarding no\n' >"$im_case/root/etc/ssh/sshd_config"
chmod 644 "$im_case/root/etc/ssh/sshd_config"
im_policy_before_hash=$(sha256sum "$im_policy" | awk '{print $1}')
im_installed_tpl="$im_case/root/usr/local/lib/lyquix/templates/imagemagick/policy.xml.tpl"
im_installed_before_hash=$(sha256sum "$im_installed_tpl" | awk '{print $1}')
printf '' >"$im_case/stdin"
if ! run_archive_dry "$im_case/root" "$im_archive_root" v6.1.0 v6.0.0 "$im_case/stdin" \
  "PHP_VERSION=8.3" \
  "IMAGEMAGICK_POLICY=$im_policy" \
  "IMAGEMAGICK_TEMPLATE=imagemagick/policy.xml.tpl" \
  "SECURITY_SSHD_CONFIG=$im_case/root/etc/ssh/sshd_config" \
  "SECURITY_TAILNET_ENV_FILE=$im_case/root/etc/lyquix/tailnet.env" \
  "TAILNET_ENV_FILE=$im_case/root/etc/lyquix/tailnet.env" \
  "SECURITY_FAIL2BAN_JAIL=$im_case/root/etc/fail2ban/jail.local" \
  "SECURITY_FIREWALL_LIB=$repo/scripts/lib/24.04/setup/firewall.sh" \
  "FIREWALL_RULES_DIR=$im_case/root/etc/iptables" \
  "SECURITY_IPTABLES_DIR=$im_case/root/etc/iptables" \
  "SECURITY_SSHD_DROPIN_DIR=$im_case/root/etc/ssh/sshd_config.d"; then
  fail "dry-run ImageMagick template check failed: $(<"$im_case/root/state/run.out")"
fi
im_out=$(<"$im_case/root/state/run.out")
assert_contains "$im_out" "Security check: outdated $im_policy"
assert_contains "$im_out" "$marker_im"
assert_not_contains "$(<"$im_installed_tpl")" "$marker_im"
assert_eq "$im_installed_before_hash" "$(sha256sum "$im_installed_tpl" | awk '{print $1}')" \
  "dry-run ImageMagick check modified the installed template"
assert_eq "$im_policy_before_hash" "$(sha256sum "$im_policy" | awk '{print $1}')" \
  "dry-run ImageMagick check modified the live policy"

# --- 1d. Archive provenance: archive mode executes archive libraries, not installed copies --------------------
prov_case="$work/archive-provenance"
mkdir -p "$prov_case"
seed_case "$prov_case/root" 6.0.0
prov_src="$work/build-provenance-6.1.0/ubuntu-lamp-6.1.0"
rm -rf "$work/build-provenance-6.1.0"
mkdir -p "$work/build-provenance-6.1.0"
cp -R "$fixture_root" "$prov_src"
printf '\nprintf "archive-common-sourced\\n" >>"${UPDATE_LOG:-/dev/null}"\n' \
  >>"$prov_src/scripts/lib/24.04/shared/common.sh"
prov_archives="$work/archives-provenance"
rm -rf "$prov_archives"
mkdir -p "$prov_archives"
tar -czf "$prov_archives/v6.1.0.tar.gz" -C "$work/build-provenance-6.1.0" ubuntu-lamp-6.1.0
prov_tags="$work/tags-provenance.json"
printf '[{"name":"v6.1.0"}]\n' >"$prov_tags"
: >"$prov_case/provenance.log"
printf '' >"$prov_case/stdin"
if ! run_bootstrap_cli "$prov_case/root" "$prov_case/stdin" --dry-run \
  "FAKE_ARCHIVES_DIR=$prov_archives" "FAKE_TAGS_JSON=$prov_tags" "UPDATE_LOG=$prov_case/provenance.log"; then
  fail "archive provenance dry-run failed: $(<"$prov_case/root/state/run.out")"
fi
assert_contains "$(<"$prov_case/provenance.log")" 'archive-common-sourced'

# --- 1e. Pre-consolidation installed layout: archive dry-run resolves archive helpers; apply removes obsolete files --
old_archive_root="$work/fixture-pre-consolidation/ubuntu-lamp-6.1.0"
rm -rf "$work/fixture-pre-consolidation"
mkdir -p "$work/fixture-pre-consolidation"
cp -R "$fixture_root" "$old_archive_root"
cp scripts/lib/24.04/setup/security.sh "$old_archive_root/scripts/lib/24.04/setup/security.sh"
chmod 644 "$old_archive_root/scripts/lib/24.04/setup/security.sh"
cat >"$old_archive_root/scripts/lib/24.04/setup/firewall.sh" <<'EOF'
#!/usr/bin/env bash
# Version: 6.0.0
printf 'archive-firewall-sourced\n' >>"${FAKE_ORDER_LOG:-/dev/null}"
firewall_setup() {
  printf 'archive-firewall-setup mode=%s\n' "${FIREWALL_MODE:-}" >>"${FAKE_ORDER_LOG:-/dev/null}"
  return 0
}
firewall_fail2ban_ignoreip() { printf 'ignoreip = 127.0.0.1/8 ::1\n'; }
firewall_render_rules() { local file=$1; printf -- '-A INPUT -j ACCEPT\n' >"$file"; }
EOF
cat >"$old_archive_root/scripts/lib/24.04/setup/tailnet.sh" <<'EOF'
#!/usr/bin/env bash
# Version: 6.0.0
printf 'archive-tailnet-sourced\n' >>"${FAKE_ORDER_LOG:-/dev/null}"
tailnet_setup() {
  printf 'archive-tailnet-setup\n' >>"${FAKE_ORDER_LOG:-/dev/null}"
  return 0
}
EOF
chmod 644 "$old_archive_root/scripts/lib/24.04/setup/firewall.sh" \
  "$old_archive_root/scripts/lib/24.04/setup/tailnet.sh"

old_dry_case="$work/pre-consolidation-dry"
mkdir -p "$old_dry_case"
seed_case "$old_dry_case/root" 6.0.0
seed_old_installed_assets "$old_dry_case/root"
old_dry_root="$old_dry_case/root"
mkdir -p "$old_dry_root/etc/ImageMagick-6" "$old_dry_root/etc/ssh/sshd_config.d" \
  "$old_dry_root/etc/lyquix" "$old_dry_root/etc/fail2ban" "$old_dry_root/etc/iptables"
cp "$old_archive_root/templates/24.04/imagemagick/policy.xml.tpl" "$old_dry_root/etc/ImageMagick-6/policy.xml"
chmod 644 "$old_dry_root/etc/ImageMagick-6/policy.xml"
printf 'X11Forwarding no\nAllowAgentForwarding no\n' >"$old_dry_root/etc/ssh/sshd_config"
chmod 644 "$old_dry_root/etc/ssh/sshd_config"
: >"$old_dry_root/state/order.log"
printf '' >"$old_dry_case/stdin"
for missing in "$old_dry_root/usr/local/lib/lyquix/setup/firewall.sh" \
  "$old_dry_root/usr/local/lib/lyquix/setup/tailnet.sh"; do
  [[ ! -e "$missing" ]] || fail "pre-consolidation fixture unexpectedly has $missing"
done
old_security_env=(
  "PHP_VERSION=8.3"
  "IMAGEMAGICK_POLICY=$old_dry_root/etc/ImageMagick-6/policy.xml"
  "IMAGEMAGICK_TEMPLATE=imagemagick/policy.xml.tpl"
  "SECURITY_SSHD_CONFIG=$old_dry_root/etc/ssh/sshd_config"
  "SECURITY_SSHD_ORIG=$old_dry_root/etc/ssh/sshd_config.orig"
  "SECURITY_SSHD_DROPIN_DIR=$old_dry_root/etc/ssh/sshd_config.d"
  "SECURITY_TAILNET_ENV_FILE=$old_dry_root/etc/lyquix/tailnet.env"
  "TAILNET_ENV_FILE=$old_dry_root/etc/lyquix/tailnet.env"
  "SECURITY_SETUP_ENV_FILE=$old_dry_root/etc/lyquix/setup.env"
  "SECURITY_FAIL2BAN_JAIL=$old_dry_root/etc/fail2ban/jail.local"
  "FIREWALL_RULES_DIR=$old_dry_root/etc/iptables"
  "SECURITY_IPTABLES_DIR=$old_dry_root/etc/iptables"
  "SECURITY_IPTABLES_SAVE=$old_dry_root/state/no-iptables-save"
  "SECURITY_IP6TABLES_SAVE=$old_dry_root/state/no-ip6tables-save"
)
if ! run_archive_dry "$old_dry_root" "$old_archive_root" v6.1.0 v6.0.0 "$old_dry_case/stdin" \
  "${old_security_env[@]}"; then
  fail "dry-run on a pre-consolidation installed tree failed: $(<"$old_dry_root/state/run.out")"
fi
old_dry_out=$(<"$old_dry_root/state/run.out")
assert_not_contains "$old_dry_out" 'ERROR: security: missing firewall library'
assert_not_contains "$old_dry_out" 'ERROR: security: missing tailnet library'
assert_contains "$(<"$old_dry_root/state/order.log")" 'archive-firewall-sourced'
for old in "$old_dry_root/usr/local/lib/lyquix/common.sh" \
  "$old_dry_root/usr/local/lib/lyquix/setup/update-run.sh" \
  "$old_dry_root/usr/local/sbin/site-migrate-gateway.sh"; do
  [[ -f "$old" ]] || fail "dry-run removed obsolete asset $old"
done
[[ ! -e "$old_dry_root/usr/local/lib/lyquix/shared/common.sh" ]] || fail "dry-run installed a new asset"

old_apply_case="$work/pre-consolidation-apply"
mkdir -p "$old_apply_case"
seed_case "$old_apply_case/root" 6.0.0
seed_old_installed_assets "$old_apply_case/root"
old_apply_root="$old_apply_case/root"
mkdir -p "$old_apply_root/etc/ImageMagick-6" "$old_apply_root/etc/ssh/sshd_config.d" \
  "$old_apply_root/etc/lyquix" "$old_apply_root/etc/fail2ban" "$old_apply_root/etc/iptables"
cp "$old_archive_root/templates/24.04/imagemagick/policy.xml.tpl" "$old_apply_root/etc/ImageMagick-6/policy.xml"
chmod 644 "$old_apply_root/etc/ImageMagick-6/policy.xml"
printf 'X11Forwarding no\nAllowAgentForwarding no\n' >"$old_apply_root/etc/ssh/sshd_config"
chmod 644 "$old_apply_root/etc/ssh/sshd_config"
: >"$old_apply_root/state/order.log"
printf 'y\ndiscard\nn\n' >"$old_apply_case/stdin"
old_apply_env=(
  "PHP_VERSION=8.3"
  "IMAGEMAGICK_POLICY=$old_apply_root/etc/ImageMagick-6/policy.xml"
  "IMAGEMAGICK_TEMPLATE=imagemagick/policy.xml.tpl"
  "SECURITY_SSHD_CONFIG=$old_apply_root/etc/ssh/sshd_config"
  "SECURITY_SSHD_ORIG=$old_apply_root/etc/ssh/sshd_config.orig"
  "SECURITY_SSHD_DROPIN_DIR=$old_apply_root/etc/ssh/sshd_config.d"
  "SECURITY_TAILNET_ENV_FILE=$old_apply_root/etc/lyquix/tailnet.env"
  "TAILNET_ENV_FILE=$old_apply_root/etc/lyquix/tailnet.env"
  "SECURITY_SETUP_ENV_FILE=$old_apply_root/etc/lyquix/setup.env"
  "SECURITY_FAIL2BAN_JAIL=$old_apply_root/etc/fail2ban/jail.local"
  "FIREWALL_RULES_DIR=$old_apply_root/etc/iptables"
  "SECURITY_IPTABLES_DIR=$old_apply_root/etc/iptables"
  "SECURITY_IPTABLES_SAVE=$old_apply_root/state/no-iptables-save"
  "SECURITY_IP6TABLES_SAVE=$old_apply_root/state/no-ip6tables-save"
)
if ! run_archive_cli "$old_apply_root" "$old_archive_root" v6.1.0 v6.0.0 "$old_apply_case/stdin" \
  "${old_apply_env[@]}"; then
  fail "apply on a pre-consolidation installed tree failed: $(<"$old_apply_root/state/run.out")"
fi
old_apply_out=$(<"$old_apply_root/state/run.out")
assert_not_contains "$old_apply_out" 'ERROR: security: missing firewall library'
assert_contains "$(<"$old_apply_root/state/order.log")" 'archive-firewall-sourced'
assert_contains "$(<"$old_apply_root/state/order.log")" 'archive-firewall-setup mode=public'
assert_eq '6.1.0' "$(sed -n 's/^SETUP_VERSION=//p' "$old_apply_root/etc/lyquix/setup.env")" \
  "pre-consolidation apply version"
for obsolete in "$old_apply_root/usr/local/lib/lyquix/common.sh" \
  "$old_apply_root/usr/local/lib/lyquix/setupenv.sh" \
  "$old_apply_root/usr/local/lib/lyquix/versioning.sh" \
  "$old_apply_root/usr/local/lib/lyquix/release.sh" \
  "$old_apply_root/usr/local/lib/lyquix/release-tags.sh" \
  "$old_apply_root/usr/local/lib/lyquix/tailnet.sh" \
  "$old_apply_root/usr/local/lib/lyquix/firewall.sh" \
  "$old_apply_root/usr/local/lib/lyquix/installer.sh" \
  "$old_apply_root/usr/local/lib/lyquix/setup/engine.sh" \
  "$old_apply_root/usr/local/lib/lyquix/setup/merge.sh" \
  "$old_apply_root/usr/local/lib/lyquix/setup/update-run.sh" \
  "$old_apply_root/usr/local/lib/lyquix/setup/migrate-common.sh" \
  "$old_apply_root/usr/local/lib/lyquix/setup/migrate-report.sh" \
  "$old_apply_root/usr/local/lib/lyquix/setup/migrate-payload.sh" \
  "$old_apply_root/usr/local/lib/lyquix/setup/migrate-transfer.sh" \
  "$old_apply_root/usr/local/lib/lyquix/setup/migrate-gateway.sh" \
  "$old_apply_root/usr/local/lib/lyquix/setup/migrate-ssh-wrapper.sh" \
  "$old_apply_root/usr/local/lib/lyquix/setup/migrate-source.sh" \
  "$old_apply_root/usr/local/lib/lyquix/setup/migrate-target.sh" \
  "$old_apply_root/usr/local/sbin/site-migrate-gateway.sh"; do
  [[ ! -e "$obsolete" && ! -L "$obsolete" ]] || fail "obsolete asset remains after apply: $obsolete"
done
for installed in "$old_apply_root/usr/local/lib/lyquix/shared/common.sh" \
  "$old_apply_root/usr/local/lib/lyquix/setup/firewall.sh" \
  "$old_apply_root/usr/local/lib/lyquix/setup/tailnet.sh" \
  "$old_apply_root/usr/local/lib/lyquix/setup/security.sh" \
  "$old_apply_root/usr/local/lib/lyquix/update/main.sh" \
  "$old_apply_root/usr/local/lib/lyquix/update/converge.sh"; do
  [[ -f "$installed" ]] || fail "new asset not installed after apply: $installed"
done
assert_contains "$(<"$old_apply_root/usr/local/lib/lyquix/setup/firewall.sh")" 'archive-firewall-sourced'

# --- 2. Apply chain: apt prompt once, packages installed, order, prompts, bundle/setup dirs, public_html safe --
apply_case="$work/apply-chain"
mkdir -p "$apply_case"
seed_case "$apply_case/root" 6.0.0
: >"$apply_case/root/state/delta.log"
prod_pub="$apply_case/root/srv/www/alpha.example.com/public_html"
prod_site="$apply_case/root/srv/www/alpha.example.com"
stg_site="$apply_case/root/srv/www/stg.alpha.example.com"
before_hash=$(sha256sum "$prod_pub/wp-config.php" "$prod_pub/wp-secrets.php" "$prod_site/.htpasswd" \
  "$apply_case/root/etc/lyquix/site-auth/stg.alpha.example.com.env" \
  "$apply_case/root/etc/lyquix/site-auth/dev.alpha.example.com.env" | awk '{print $1}' | tr '\n' ' ')
printf 'y\ndiscard\n\n\n' >"$apply_case/stdin"
run_bootstrap_cli "$apply_case/root" "$apply_case/stdin" || fail "chain apply failed: $(<"$apply_case/root/state/run.out")"
apply_out=$(<"$apply_case/root/state/run.out")
assert_eq '6.2.0' "$(sed -n 's/^SETUP_VERSION=//p' "$apply_case/root/etc/lyquix/setup.env")" "chain apply version"
assert_contains "$(<"$apply_case/root/etc/lyquix/setup.env")" 'MYSQL_MODE=local'
assert_contains "$(<"$apply_case/root/etc/lyquix/setup.env")" 'USE_TAILNET=0'
assert_contains "$(<"$apply_case/root/etc/lyquix/setup.env")" 'DEPLOY_ENABLED=1'
assert_file_mode "$apply_case/root/etc/lyquix/setup.env" 600
calls_file="$apply_case/root/state/calls.log"
assert_eq 1 "$(grep -c '^apt-get .* update$' "$calls_file")" "apt-get update count across chain"
assert_eq 1 "$(grep -c '^apt-get .* upgrade$' "$calls_file")" "apt-get upgrade count across chain"
assert_eq 1 "$(grep -c ' install redis-tools$' "$calls_file")" "apt-get install count for redis-tools across chain"
assert_eq 1 "$(grep -c ' install mysql-server$' "$calls_file")" "apt-get install count for mysql-server across chain"
apt_update_line=$(grep -n '^apt-get .* update$' "$calls_file" | head -1 | cut -d: -f1)
apt_install_line=$(grep -n ' install \(redis-tools\|mysql-server\)$' "$calls_file" | head -1 | cut -d: -f1)
[[ -n "$apt_install_line" ]] || fail "missing package install line not found"
(( apt_install_line > apt_update_line )) || fail "missing packages were installed before apt update/upgrade"
assert_contains "$apply_out" 'Repository update...'
assert_contains "$apply_out" '<redacted>'
assert_eq 1 "$(grep -c 'Sites bundle: not copied to live sites' <<<"$apply_out")" "copy prompt must occur once across the chain"
assert_eq 1 "$(grep -c 'Sites bundle: copy deferred until the final update version completes' <<<"$apply_out")" "intermediate version must defer copy"
assert_contains "$apply_out" 'Update summary:'
assert_contains "$apply_out" 'Setup directory:'
assert_contains "$apply_out" 'Backup directory:'
assert_contains "$apply_out" 'Manual follow-ups:'
assert_contains "$(<"$apply_case/root/state/delta.log")" 'delta 6.1.0 args=--apply engine=0'
assert_contains "$(<"$apply_case/root/state/delta.log")" 'delta 6.2.0 args=--apply engine=0'
assert_eq $'6.1.0 applied\n6.2.0 applied' "$(<"$apply_case/root/state/delta.marker")" "delta order"
# Module order per version (packages/assets/system/apache/php/mysql/modsecurity/security/cron/sites).
first_apply_order=$(grep -E '^Update apply: (packages|assets|system|apache|php|wpcli|mysql|modsecurity|security|cron|sites)$' <<<"$apply_out" | head -11 | sed 's/^Update apply: //' | tr '\n' ' ')
assert_eq 'packages assets system apache php wpcli mysql modsecurity security cron sites ' "$first_apply_order" "module apply order"
assert_contains "$(<"$apply_case/root/state/order.log")" 'call apply system tag=v6.1.0 lock=yes'
assert_contains "$(<"$apply_case/root/state/order.log")" 'call apply system tag=v6.2.0 lock=yes'
# Extra line prompt discarded the operator line.
assert_not_contains "$(<"$apply_case/root/etc/apache2/sites-available/alpha.example.com.conf")" 'Header always set X-Custom'
assert_contains "$(<"$apply_case/root/etc/apache2/sites-available/alpha.example.com-le-ssl.conf")" 'IncludeOptional /etc/apache2/conf-available/maintenance.conf'
# public_html, .htpasswd and site-auth untouched without copy confirmation.
after_hash=$(sha256sum "$prod_pub/wp-config.php" "$prod_pub/wp-secrets.php" "$prod_site/.htpasswd" \
  "$apply_case/root/etc/lyquix/site-auth/stg.alpha.example.com.env" \
  "$apply_case/root/etc/lyquix/site-auth/dev.alpha.example.com.env" | awk '{print $1}' | tr '\n' ' ')
assert_eq "$before_hash" "$after_hash" "public_html/.htpasswd/site-auth changed without copy confirmation"
# Setup dir / backup dir modes and generated bundle.
setup_dirs=("$apply_case/root/root"/lamp-setup-*)
assert_eq 2 "${#setup_dirs[@]}" "expected one setup dir per applied version run"
first_setup=${setup_dirs[0]}
setup_dir_checked=0
for d in "$apply_case/root/root"/lamp-setup-*; do
  assert_file_mode "$d" 700
  [[ -f "$d/site-update.log" ]] || fail "setup dir $d missing update log"
  assert_file_mode "$d/site-update.log" 600
  [[ -d "$d/alpha.example.com" ]] || fail "setup dir $d missing generated site bundle"
  assert_file_mode "$d/alpha.example.com" 700
  for f in "$d/alpha.example.com"/wp-config.php "$d/alpha.example.com"/wp-secrets.php "$d/alpha.example.com"/.htaccess "$d/alpha.example.com"/.htpasswd "$d/alpha.example.com"/credentials.txt; do
    [[ -f "$f" ]] || fail "bundle missing $f"
    assert_file_mode "$f" 600
  done
  assert_contains "$(<"$d/alpha.example.com/wp-config.php")" "\$table_prefix = 'wp_alpha_';"
  setup_dir_checked=$((setup_dir_checked + 1))
done
(( setup_dir_checked >= 2 )) || fail "expected bundle/log setup dirs for both chain steps"
backup_dirs=("$apply_case/root/var/backups/lyquix/update"/*)
(( ${#backup_dirs[@]} >= 2 )) || fail "expected backup sessions for both chain steps"
for b in "${backup_dirs[@]}"; do
  assert_file_mode "$b" 700
  assert_file_mode "$b/manifest" 600
  assert_file_mode "$b/files" 700
  for secret in "$SECRET_KEY" "$SECRET_IV" "$SECRET_DBPASS" "$SECRET_TOKEN" "$SECRET_HTTPASS"; do
    assert_not_contains "$(<"$b/manifest")" "$secret"
  done
done
# Lock released after apply.
[[ ! -e "$apply_case/root/var/lib/lyquix/site-update/lock" ]] || fail "update lock left behind after apply"
# Secrets redacted from stdout and every log file.
for secret in "$SECRET_KEY" "$SECRET_IV" "$SECRET_DBPASS" "$SECRET_TOKEN" "$SECRET_HTTPASS"; do
  assert_not_contains "$apply_out" "$secret"
  for logf in "$apply_case/root/root"/lamp-setup-*/site-update.log; do
    assert_not_contains "$(<"$logf")" "$secret"
  done
done

# --- 3. Extra line keep is explicit and preserves the operator line ---------------------------------------------
keep_case="$work/extra-keep"
mkdir -p "$keep_case"
seed_case "$keep_case/root" 6.0.0
printf 'y\nkeep\nn\n' >"$keep_case/stdin"
run_archive_cli "$keep_case/root" "$fixture_root" v6.1.0 v6.0.0 "$keep_case/stdin" || fail "keep apply failed"
assert_contains "$(<"$keep_case/root/etc/apache2/sites-available/alpha.example.com.conf")" 'Header always set X-Custom "1"'

# --- 4. Validation failure rolls back vhost, keeps backup, leaves SETUP_VERSION unchanged ----------------------
fail_case="$work/apply-fail"
mkdir -p "$fail_case"
seed_case "$fail_case/root" 6.0.0
vhost_target="$fail_case/root/etc/apache2/sites-available/alpha.example.com.conf"
vhost_before_hash=$(sha256sum "$vhost_target" | awk '{print $1}')
vhost_before_mode=$(stat -c '%a' "$vhost_target")
env_before=$(<"$fail_case/root/etc/lyquix/setup.env")
printf 'y\ndiscard\nn\n' >"$fail_case/stdin"
rc=0
run_archive_cli "$fail_case/root" "$fixture_root" v6.1.0 v6.0.0 "$fail_case/stdin" FAKE_APACHE2CTL_RC=1 || rc=$?
[[ $rc -ne 0 ]] || fail "validation failure must exit non-zero"
fail_out=$(<"$fail_case/root/state/run.out")
assert_contains "$fail_out" 'site-update.sh --dry-run'
assert_contains "$fail_out" 'Validation failed'
assert_contains "$fail_out" 'Rollback'
assert_contains "$fail_out" 'Restored:'
assert_eq "$vhost_before_hash" "$(sha256sum "$vhost_target" | awk '{print $1}')" "vhost not restored after validation failure"
assert_eq "$vhost_before_mode" "$(stat -c '%a' "$vhost_target")" "vhost mode not restored"
assert_eq "$env_before" "$(<"$fail_case/root/etc/lyquix/setup.env")" "setup.env advanced after validation failure"
backup_root="$fail_case/root/var/backups/lyquix/update"
backup_session=$(find "$backup_root" -mindepth 1 -maxdepth 1 -type d | head -1)
[[ -n "$backup_session" ]] || fail "backup session not retained after failure"
assert_file_mode "$backup_session" 700
backup_copy="$backup_session/files$vhost_target"
[[ -f "$backup_copy" ]] || fail "backup missing original vhost $backup_copy"
assert_eq "$vhost_before_hash" "$(sha256sum "$backup_copy" | awk '{print $1}')" "backup bytes differ from original"
assert_eq "$vhost_before_mode" "$(stat -c '%a' "$backup_copy")" "backup mode differs from original"
[[ ! -e "$fail_case/root/var/lib/lyquix/site-update/lock" ]] || fail "lock left behind after failure"

# --- 5. Asset/features.env repairs are checkpointed and restored on module failure ----------------------------
asset_fail="$work/asset-fail"
mkdir -p "$asset_fail"
seed_case "$asset_fail/root" 6.0.0
# Corrupt two installed assets; the install stub fails on the second so assets_apply fails midway.
printf 'stale-packages-asset\n' >"$asset_fail/root/usr/local/lib/lyquix/setup/packages.sh"
chmod 644 "$asset_fail/root/usr/local/lib/lyquix/setup/packages.sh"
printf 'stale-maintenance-asset\n' >>"$asset_fail/root/usr/local/lib/lyquix/templates/etc/maintenance.html"
packages_before_hash=$(sha256sum "$asset_fail/root/usr/local/lib/lyquix/setup/packages.sh" | awk '{print $1}')
printf 'y\n' >"$asset_fail/stdin"
rc=0
run_archive_cli "$asset_fail/root" "$fixture_root" v6.1.0 v6.0.0 "$asset_fail/stdin" \
  FAKE_INSTALL_FAIL_MATCH='templates/etc/maintenance.html' || rc=$?
[[ $rc -ne 0 ]] || fail "assets apply failure must exit non-zero"
assert_eq "$packages_before_hash" "$(sha256sum "$asset_fail/root/usr/local/lib/lyquix/setup/packages.sh" | awk '{print $1}')" \
  "asset already replaced before failure was not restored"
assert_eq '6.0.0' "$(sed -n 's/^SETUP_VERSION=//p' "$asset_fail/root/etc/lyquix/setup.env")" "asset failure advanced setup.env"

features_fail="$work/features-fail"
mkdir -p "$features_fail"
seed_case "$features_fail/root" 6.0.0
printf 'CONFIGURE_WORDPRESS=0\n' >"$features_fail/root/etc/lyquix/features.env"
chmod 600 "$features_fail/root/etc/lyquix/features.env"
printf 'y\n' >"$features_fail/stdin"
rc=0
run_archive_cli "$features_fail/root" "$fixture_root" v6.1.0 v6.0.0 "$features_fail/stdin" \
  FAKE_SYSTEM_REPAIR_FEATURES=1 FAKE_FAIL_MODULE=system || rc=$?
[[ $rc -ne 0 ]] || fail "system apply failure must exit non-zero"
assert_eq 'CONFIGURE_WORDPRESS=0' "$(<"$features_fail/root/etc/lyquix/features.env")" \
  "features.env repair was not restored on rollback"
assert_eq '6.0.0' "$(sed -n 's/^SETUP_VERSION=//p' "$features_fail/root/etc/lyquix/setup.env")" "system failure advanced setup.env"

# --- 5b. Complete rollback: a later module failure reverts every change from this update step ---------------
full_rb="$work/full-rollback"
mkdir -p "$full_rb"
seed_case "$full_rb/root" 6.0.0
full_rb_root="$full_rb/root"
full_rb_archive="$work/build-full-rollback-6.1.0/ubuntu-lamp-6.1.0"
rm -rf "$work/build-full-rollback-6.1.0"
mkdir -p "$work/build-full-rollback-6.1.0"
cp -R "$fixture_root" "$full_rb_archive"
printf '\n// NEW_RELEASE_ASSET_MARKER\n' >>"$full_rb_archive/templates/24.04/etc/maintenance.html"
printf 'CONFIGURE_WORDPRESS=0\n' >"$full_rb_root/etc/lyquix/features.env"
chmod 600 "$full_rb_root/etc/lyquix/features.env"
full_rb_tpl="$full_rb_root/usr/local/lib/lyquix/templates/etc/maintenance.html"
full_rb_conf="$full_rb_root/etc/apache2/conf-available/lyquix.conf"
full_rb_logrotate="$full_rb_root/etc/logrotate.d/apache2"
tpl_before=$(sha256sum "$full_rb_tpl" | awk '{print $1}')
conf_before=$(sha256sum "$full_rb_conf" | awk '{print $1}')
lr_before=$(sha256sum "$full_rb_logrotate" | awk '{print $1}')
printf 'y\ndiscard\n\n\n' >"$full_rb/stdin"
rc=0
run_archive_cli "$full_rb_root" "$full_rb_archive" v6.1.0 v6.0.0 "$full_rb/stdin" \
  FAKE_FAIL_MODULE=security || rc=$?
[[ $rc -ne 0 ]] || fail "complete rollback case must fail"
full_rb_out=$(<"$full_rb_root/state/run.out")
assert_contains "$full_rb_out" 'Complete rollback'
assert_eq "$tpl_before" "$(sha256sum "$full_rb_tpl" | awk '{print $1}')" \
  "new release template asset left installed after later module failure"
assert_not_contains "$(<"$full_rb_tpl")" 'NEW_RELEASE_ASSET_MARKER'
assert_eq "$conf_before" "$(sha256sum "$full_rb_conf" | awk '{print $1}')" \
  "Apache configuration from earlier module left changed after later module failure"
assert_eq "$lr_before" "$(sha256sum "$full_rb_logrotate" | awk '{print $1}')" \
  "Apache logrotate from earlier module left changed after later module failure"
assert_eq 'CONFIGURE_WORDPRESS=0' "$(<"$full_rb_root/etc/lyquix/features.env")" \
  "features.env changed unexpectedly in complete rollback case"
[[ ! -e "$full_rb_root/etc/lyquix/maintenance.html" ]] || fail "new maintenance page left behind after complete rollback"
assert_eq '6.0.0' "$(sed -n 's/^SETUP_VERSION=//p' "$full_rb_root/etc/lyquix/setup.env")" \
  "complete rollback advanced setup.env"

# Runtime state outside the engine (root crontab, ModSecurity CRS tree, saved firewall files) is snapshotted and
# restored by the complete rollback.
runtime_case="$work/runtime-rollback"
mkdir -p "$runtime_case/modsec/rules" "$runtime_case/iptables"
printf 'OLD RULE\n' >"$runtime_case/modsec/rules/REQUEST-901.conf"
printf 'OLD SETUP\n' >"$runtime_case/modsec/owasp-crs-setup.conf"
printf '4.31.0\n' >"$runtime_case/modsec/.lyquix-crs-version"
printf 'old-fingerprint\n' >"$runtime_case/modsec/.lyquix-crs-fingerprint"
printf 'OLD FIREWALL\n' >"$runtime_case/iptables/rules.v4"
(
  export PATH="$stubs:$PATH" TMPDIR="$runtime_case"
  export MODSEC_CONF_DIR="$runtime_case/modsec"
  export FIREWALL_RULES_DIR="$runtime_case/iptables"
  export UPDATE_BACKUP_DIR="$runtime_case/session"
  . scripts/lib/24.04/shared/common.sh
  . scripts/lib/24.04/shared/release.sh
  . scripts/lib/24.04/shared/engine.sh
  . "$update_run_rel"
  update_service_validate_reload() { return 0; }
  ENGINE_DRY_RUN=0
  engine_init 0 "$runtime_case/backup" || exit 1
  crontab_state="OLD CRON"
  crontab() {
    case "${1:-}" in
      -l) printf '%s\n' "$crontab_state" ;;
      -r) crontab_state="" ;;
      *) crontab_state=$(<"$1") ;;
    esac
  }
  _update_snapshot_runtime_state || exit 1
  # Mutate every tracked runtime item after the snapshot.
  printf 'NEW RULE\n' >"$MODSEC_CONF_DIR/rules/REQUEST-901.conf"
  printf 'NEW ROGUE\n' >"$MODSEC_CONF_DIR/rules/ROGUE.conf"
  printf 'NEW SETUP\n' >"$MODSEC_CONF_DIR/owasp-crs-setup.conf"
  printf '9.9.9\n' >"$MODSEC_CONF_DIR/.lyquix-crs-version"
  printf 'new-fingerprint\n' >"$MODSEC_CONF_DIR/.lyquix-crs-fingerprint"
  printf 'NEW CRON\n' >"$runtime_case/new-cron"
  crontab "$runtime_case/new-cron"
  printf 'NEW FIREWALL\n' >"$FIREWALL_RULES_DIR/rules.v4"
  _update_complete_rollback >/dev/null || exit 1
  [[ "$crontab_state" == "OLD CRON" ]] || { echo "crontab not restored: $crontab_state" >&2; exit 1; }
  assert_eq 'OLD RULE' "$(<"$MODSEC_CONF_DIR/rules/REQUEST-901.conf")" "old CRS rule not restored"
  [[ ! -e "$MODSEC_CONF_DIR/rules/ROGUE.conf" ]] || { echo "new CRS rule left behind" >&2; exit 1; }
  assert_eq 'OLD SETUP' "$(<"$MODSEC_CONF_DIR/owasp-crs-setup.conf")" "old CRS setup not restored"
  assert_eq '4.31.0' "$(<"$MODSEC_CONF_DIR/.lyquix-crs-version")" "old CRS marker not restored"
  assert_eq 'old-fingerprint' "$(<"$MODSEC_CONF_DIR/.lyquix-crs-fingerprint")" "old CRS fingerprint not restored"
  assert_eq 'OLD FIREWALL' "$(<"$FIREWALL_RULES_DIR/rules.v4")" "old saved firewall rules not restored"
) || fail "runtime state complete rollback failed"

# --- 6. Locks: per-server lock prevents concurrent runs; active site-sync lock blocks --------------------------
lock_case="$work/lock"
mkdir -p "$lock_case"
seed_case "$lock_case/root" 6.0.0
mkdir -p "$lock_case/root/var/lib/lyquix/site-update/lock"
printf '999999\n' >"$lock_case/root/var/lib/lyquix/site-update/lock/pid"
printf 'y\n' >"$lock_case/stdin"
rc=0
run_archive_cli "$lock_case/root" "$fixture_root" v6.1.0 v6.0.0 "$lock_case/stdin" || rc=$?
[[ $rc -ne 0 ]] || fail "existing update lock must block apply"
assert_contains "$(<"$lock_case/root/state/run.out")" 'lock'
[[ ! -s "$lock_case/root/state/calls.log" ]] || fail "locked apply ran external commands"
assert_eq '6.0.0' "$(sed -n 's/^SETUP_VERSION=//p' "$lock_case/root/etc/lyquix/setup.env")" "locked apply changed setup.env"
rm -rf "$lock_case/root/var/lib/lyquix/site-update/lock"
mkdir -p "$lock_case/root/var/lib/lyquix/site-sync/lock"
rc=0
run_archive_cli "$lock_case/root" "$fixture_root" v6.1.0 v6.0.0 "$lock_case/stdin" || rc=$?
[[ $rc -ne 0 ]] || fail "active site-sync lock must block apply"
assert_contains "$(<"$lock_case/root/state/run.out")" 'site-sync'
[[ ! -s "$lock_case/root/state/calls.log" ]] || fail "site-sync locked apply ran external commands"
assert_eq '6.0.0' "$(sed -n 's/^SETUP_VERSION=//p' "$lock_case/root/etc/lyquix/setup.env")" "site-sync locked apply changed setup.env"

# Active site-sync flock lock file (the real site-sync.sh lock convention) also blocks apply.
sync_flock="$lock_case/root/run/site-sync.lock"
mkdir -p "$(dirname "$sync_flock")"
: >"$sync_flock"
flock -x "$sync_flock" sleep 30 &
flock_pid=$!
waited=0
for _ in 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16 17 18 19 20; do
  if ! flock -n "$sync_flock" true 2>/dev/null; then waited=1; break; fi
  sleep 0.1
done
rc=0
if (( waited == 1 )); then
  run_archive_cli "$lock_case/root" "$fixture_root" v6.1.0 v6.0.0 "$lock_case/stdin" \
    SITE_SYNC_LOCK_FILE="$sync_flock" || rc=$?
fi
kill "$flock_pid" 2>/dev/null || true
wait "$flock_pid" 2>/dev/null || true
(( waited == 1 )) || fail "could not establish a held site-sync flock for the test"
[[ $rc -ne 0 ]] || fail "active site-sync flock must block apply"
assert_contains "$(<"$lock_case/root/state/run.out")" 'site-sync'
[[ ! -s "$lock_case/root/state/calls.log" ]] || fail "site-sync flock locked apply ran external commands"
assert_eq '6.0.0' "$(sed -n 's/^SETUP_VERSION=//p' "$lock_case/root/etc/lyquix/setup.env")" "site-sync flock locked apply changed setup.env"

# Declining the apt/apply confirmation aborts before any apt command, delta, setup dir, backup or version write.
decline_case="$work/apt-decline"
mkdir -p "$decline_case"
seed_case "$decline_case/root" 6.0.0
printf 'n\n' >"$decline_case/stdin"
rc=0
run_archive_cli "$decline_case/root" "$fixture_root" v6.1.0 v6.0.0 "$decline_case/stdin" || rc=$?
[[ $rc -ne 0 ]] || fail "declined apt confirmation must exit non-zero"
assert_contains "$(<"$decline_case/root/state/run.out")" 'cancelled'
[[ ! -s "$decline_case/root/state/calls.log" ]] || fail "declined apt confirmation ran external commands"
assert_eq '6.0.0' "$(sed -n 's/^SETUP_VERSION=//p' "$decline_case/root/etc/lyquix/setup.env")" "declined apt changed setup.env"
assert_eq "" "$(find "$decline_case/root/root" -mindepth 1 -print -quit)" "declined apt created a setup dir"
assert_eq "" "$(find "$decline_case/root/var/backups" -mindepth 1 -print -quit 2>/dev/null || true)" "declined apt created a backup dir"
[[ ! -e "$decline_case/root/var/lib/lyquix/site-update/lock" ]] || fail "declined apt left a lock behind"

# Lock is created atomically with the owning PID and cleaned up on exit.
lock_probe="$work/lock-probe"
mkdir -p "$lock_probe"
(
  export UPDATE_LOCK_DIR="$lock_probe/site-update" UPDATE_SYNC_LOCK_DIR="$lock_probe/site-sync"
  export ENGINE_DRY_RUN=0
  . scripts/lib/24.04/shared/common.sh
  . scripts/lib/24.04/shared/engine.sh
  . "$update_run_rel"
  update_acquire_lock || exit 1
  [[ -d "$UPDATE_LOCK_DIR/lock" ]] || { echo "lock dir not created" >&2; exit 1; }
  [[ "$(<"$UPDATE_LOCK_DIR/lock/pid")" == "$$" ]] || { echo "lock pid mismatch" >&2; exit 1; }
) || fail "lock probe failed"
[[ ! -e "$lock_probe/site-update/lock" ]] || fail "lock cleanup trap did not remove lock"

# --- 7. Optional copy prompt: one final post-update prompt/copy across a multi-version chain -------------------
# A failure in a later version must not leave intermediate bundle files copied to live sites even if the answer
# stream contains an extra "y" (which the old per-version prompt would have consumed after the first version).
defer_fail_case="$work/chain-copy-defer-fail"
mkdir -p "$defer_fail_case"
seed_case "$defer_fail_case/root" 6.0.0
defer_prod_pub="$defer_fail_case/root/srv/www/alpha.example.com/public_html"
defer_prod_site="$defer_fail_case/root/srv/www/alpha.example.com"
defer_before_hash=$(sha256sum "$defer_prod_pub/wp-config.php" "$defer_prod_pub/wp-secrets.php" "$defer_prod_site/.htpasswd" \
  "$defer_fail_case/root/etc/lyquix/site-auth/stg.alpha.example.com.env" \
  "$defer_fail_case/root/etc/lyquix/site-auth/dev.alpha.example.com.env" | awk '{print $1}' | tr '\n' ' ')
printf 'y\ndiscard\ny\n' >"$defer_fail_case/stdin"
rc=0
run_bootstrap_cli "$defer_fail_case/root" "$defer_fail_case/stdin" "FAKE_FAIL_MODULE=system" "FAKE_FAIL_TAG=v6.2.0" || rc=$?
[[ $rc -ne 0 ]] || fail "later-version failure must exit non-zero"
defer_fail_out=$(<"$defer_fail_case/root/state/run.out")
assert_contains "$defer_fail_out" 'Sites bundle: copy deferred until the final update version completes'
assert_not_contains "$defer_fail_out" 'Sites bundle: copied generated files to live sites'
assert_eq '6.1.0' "$(sed -n 's/^SETUP_VERSION=//p' "$defer_fail_case/root/etc/lyquix/setup.env")" \
  "later-version failure changed setup.env version"
defer_after_hash=$(sha256sum "$defer_prod_pub/wp-config.php" "$defer_prod_pub/wp-secrets.php" "$defer_prod_site/.htpasswd" \
  "$defer_fail_case/root/etc/lyquix/site-auth/stg.alpha.example.com.env" \
  "$defer_fail_case/root/etc/lyquix/site-auth/dev.alpha.example.com.env" | awk '{print $1}' | tr '\n' ' ')
assert_eq "$defer_before_hash" "$defer_after_hash" "intermediate version copied bundle to live sites before later failure"
[[ ! -e "$defer_fail_case/root/var/lib/lyquix/site-update/lock" ]] || fail "later-version failure left a lock behind"

# Happy multi-version chain: one prompt, one copy decision, answering yes copies the final bundle only.
copy_case="$work/copy-yes"
mkdir -p "$copy_case"
seed_case "$copy_case/root" 6.0.0
printf 'y\ndiscard\ny\n' >"$copy_case/stdin"
run_bootstrap_cli "$copy_case/root" "$copy_case/stdin" || fail "yes copy chain apply failed: $(<"$copy_case/root/state/run.out")"
copy_out=$(<"$copy_case/root/state/run.out")
assert_eq 1 "$(grep -c 'Sites bundle: copied generated files to live sites' <<<"$copy_out")" "copy must run once after the final version"
assert_eq 0 "$(grep -c 'Sites bundle: not copied to live sites' <<<"$copy_out")" "declined/default-no copy must not occur when yes is answered"
assert_eq 1 "$(grep -c 'Sites bundle: copy deferred until the final update version completes' <<<"$copy_out")" "intermediate copy must be deferred"
assert_eq '6.2.0' "$(sed -n 's/^SETUP_VERSION=//p' "$copy_case/root/etc/lyquix/setup.env")" "yes copy chain version"
pub="$copy_case/root/srv/www/alpha.example.com/public_html"
assert_file_mode "$pub/wp-config.php" 440
assert_file_mode "$pub/wp-secrets.php" 440
assert_file_mode "$pub/.htaccess" 440
assert_file_mode "$copy_case/root/srv/www/alpha.example.com/.htpasswd" 640
assert_file_mode "$copy_case/root/etc/lyquix/site-auth/stg.alpha.example.com.env" 600
assert_file_mode "$copy_case/root/etc/lyquix/site-auth/dev.alpha.example.com.env" 600
[[ -f "$pub/.htaccess.development" ]] || fail "copy did not install .htaccess.development"
# The copy is from the final generated bundle, so the formatting-only live drift is normalized.
setup_dir=$(ls -dt "$copy_case/root/root"/lamp-setup-* | head -1)
assert_eq "$(<"$setup_dir/alpha.example.com/wp-secrets.php")" "$(<"$pub/wp-secrets.php")" "copied wp-secrets differs from bundle"
assert_eq "$(<"$setup_dir/alpha.example.com/deploy-config.php")" "$(<"$pub/deploy-config.php")" "copied deploy-config differs from bundle"
# Secrets stayed out of output and logs even with copy enabled.
for secret in "$SECRET_KEY" "$SECRET_IV" "$SECRET_DBPASS" "$SECRET_TOKEN" "$SECRET_HTTPASS"; do
  assert_not_contains "$copy_out" "$secret"
  for logf in "$copy_case/root/root"/lamp-setup-*/site-update.log; do
    assert_not_contains "$(<"$logf")" "$secret"
  done
done

# --- 7b. M7: an archive without update/converge.sh is refused on apply (no lock/confirmation/rollback) ------
mixed_case="$work/legacy-first-chain"
mkdir -p "$mixed_case"
seed_case "$mixed_case/root" 6.0.0
mixed_prod_pub="$mixed_case/root/srv/www/alpha.example.com/public_html"
mixed_prod_site="$mixed_case/root/srv/www/alpha.example.com"
mixed_before_hash=$(sha256sum "$mixed_prod_pub/wp-config.php" "$mixed_prod_pub/wp-secrets.php" "$mixed_prod_site/.htpasswd" \
  "$mixed_case/root/etc/lyquix/site-auth/stg.alpha.example.com.env" \
  "$mixed_case/root/etc/lyquix/site-auth/dev.alpha.example.com.env" | awk '{print $1}' | tr '\n' ' ')
printf 'y\ndiscard\nn\n' >"$mixed_case/stdin"
rc=0
run_bootstrap_cli "$mixed_case/root" "$mixed_case/stdin" "FAKE_ARCHIVES_DIR=$mixed_archives" || rc=$?
[[ $rc -ne 0 ]] || fail "legacy archive without converge.sh must be refused on apply"
mixed_out=$(<"$mixed_case/root/state/run.out")
assert_contains "$mixed_out" 'release v6.1.0 archive has no update/converge.sh; refusing to apply it'
assert_eq '6.0.0' "$(sed -n 's/^SETUP_VERSION=//p' "$mixed_case/root/etc/lyquix/setup.env")" "refused legacy archive advanced setup.env"
[[ ! -e "$mixed_case/root/state/delta.marker" ]] || fail "legacy delta ran without convergence support"
assert_eq "" "$(grep -v '^curl ' "$mixed_case/root/state/calls.log" || true)" "refused legacy archive ran non-download commands"
mixed_after_hash=$(sha256sum "$mixed_prod_pub/wp-config.php" "$mixed_prod_pub/wp-secrets.php" "$mixed_prod_site/.htpasswd" \
  "$mixed_case/root/etc/lyquix/site-auth/stg.alpha.example.com.env" \
  "$mixed_case/root/etc/lyquix/site-auth/dev.alpha.example.com.env" | awk '{print $1}' | tr '\n' ' ')
assert_eq "$mixed_before_hash" "$mixed_after_hash" "refused legacy archive changed live site files"
# The archive updater itself also refuses when run directly against such an archive.
direct_case="$work/legacy-direct"
mkdir -p "$direct_case"
seed_case "$direct_case/root" 6.0.0
printf 'y\n' >"$direct_case/stdin"
rc=0
run_archive_cli "$direct_case/root" "$work/build-legacy-6.1.0/ubuntu-lamp-6.1.0" v6.1.0 v6.0.0 "$direct_case/stdin" || rc=$?
[[ $rc -ne 0 ]] || fail "archive updater without converge.sh must refuse apply"
assert_contains "$(<"$direct_case/root/state/run.out")" 'has no update/converge.sh; refusing to apply it'
[[ ! -e "$direct_case/root/state/delta.marker" ]] || fail "legacy delta ran from the archive updater"

# --- 8. update_service_validate_reload helper: dry-run, validation failure and service mapping ----------------
helper_case="$work/service-helper"
mkdir -p "$helper_case"
: >"$helper_case/calls"
(
  export FAKE_CALLS="$helper_case/calls" PATH="$stubs:$PATH" TMPDIR="$helper_case"
  export APACHE_CONF="$helper_case/none"
  export SECURITY_SSHD_CONFIG="$helper_case/sshd_config"
  printf 'X11Forwarding yes\n' >"$SECURITY_SSHD_CONFIG"
  . scripts/lib/24.04/shared/common.sh
  . scripts/lib/24.04/shared/release.sh
  . scripts/lib/24.04/shared/engine.sh
  . "$update_run_rel"
  ENGINE_DRY_RUN=1 update_service_validate_reload apache || exit 1
  [[ ! -s "$FAKE_CALLS" ]] || { echo "dry-run service helper ran commands" >&2; exit 1; }
  ENGINE_DRY_RUN=0 update_service_validate_reload apache || exit 1
  grep -q 'apache2ctl configtest' "$FAKE_CALLS" || { echo "apache configtest missing" >&2; exit 1; }
  grep -q 'systemctl reload apache2' "$FAKE_CALLS" || { echo "apache reload missing" >&2; exit 1; }
  : >"$FAKE_CALLS"
  FAKE_APACHECTL_RC=0 FAKE_APACHE2CTL_RC=1 ENGINE_DRY_RUN=0 update_service_validate_reload apache && {
    echo "validation failure not propagated" >&2; exit 1; }
  : >"$FAKE_CALLS"
  ENGINE_DRY_RUN=0 update_service_validate_reload php || exit 1
  grep -q 'php-fpm -t' "$FAKE_CALLS" || { echo "php-fpm validation missing" >&2; exit 1; }
  grep -q 'systemctl restart php8.3-fpm' "$FAKE_CALLS" || { echo "php-fpm restart missing" >&2; exit 1; }
  : >"$FAKE_CALLS"
  ENGINE_DRY_RUN=0 update_service_validate_reload mysql || exit 1
  grep -q 'mysqld --validate-config' "$FAKE_CALLS" || { echo "mysqld validation missing" >&2; exit 1; }
  grep -q 'systemctl restart mysql' "$FAKE_CALLS" || { echo "mysql restart missing" >&2; exit 1; }
  : >"$FAKE_CALLS"
  ENGINE_DRY_RUN=0 update_service_validate_reload sshd || exit 1
  grep -q 'sshd -t' "$FAKE_CALLS" || { echo "sshd validation missing" >&2; exit 1; }
  : >"$FAKE_CALLS"
  ENGINE_DRY_RUN=0 update_service_validate_reload fail2ban || exit 1
  grep -q 'fail2ban-client -t' "$FAKE_CALLS" || { echo "fail2ban validation missing" >&2; exit 1; }
) || fail "update_service_validate_reload helper checks failed"


# --- 9. M5: after a module failure only the services behind rolled-back files are validated/reloaded ----------
rb_case="$work/rollback-services"
mkdir -p "$rb_case/files"
(
  export TMPDIR="$rb_case" PATH="$stubs:$PATH"
  export SECURITY_SSHD_CONFIG="$rb_case/files/sshd_config" SECURITY_FAIL2BAN_JAIL="$rb_case/files/jail.local"
  export SECURITY_SSHD_DROPIN_DIR="$rb_case/files/sshd_config.d" IMAGEMAGICK_POLICY="$rb_case/files/policy.xml"
  . scripts/lib/24.04/shared/common.sh
  . scripts/lib/24.04/shared/release.sh
  . scripts/lib/24.04/shared/engine.sh
  export IMAGEMAGICK_POLICY="$rb_case/files/policy.xml"
  . "$update_run_rel"
  ENGINE_DRY_RUN=0
  engine_init 0 "$rb_case/backup" || exit 1
  services_log="$rb_case/services"
  update_service_validate_reload() { printf '%s\n' "$1" >>"$services_log"; return 0; }
  fake_changes=()
  fake_apply() { local f; for f in ${fake_changes[@]+"${fake_changes[@]}"}; do : >"$f"; _engine_record_change "$f"; done; return 1; }
  for m in apache php mysql modsecurity security sites; do eval "${m}_apply() { fake_apply; }"; done
  expect_services() { # expect_services DESCRIPTION MODULE EXPECTED_LINES -- files...
    local desc=$1 mod=$2 expected=$3; shift 3
    : >"$services_log"
    fake_changes=("$@")
    _update_apply_module "$mod" >/dev/null 2>&1 && { echo "$desc: module unexpectedly succeeded" >&2; exit 1; }
    [[ "$(<"$services_log")" == "$expected" ]] || { echo "$desc: services [$(<"$services_log")] expected [$expected]" >&2; exit 1; }
  }
  f="$rb_case/files"
  expect_services "mysql failed before any write" mysql "" 
  expect_services "mysql wrote a file" mysql "mysql" "$f/zz-lyquix.cnf"
  expect_services "php wrote a file" php "php" "$f/99-lyquix.ini"
  expect_services "apache wrote a file" apache "apache" "$f/lyquix.conf"
  expect_services "modsecurity wrote a file" modsecurity "apache" "$f/lyquix.conf"
  expect_services "sites failed before any write" sites ""
  expect_services "security jail only" security "fail2ban" "$f/jail.local"
  expect_services "security sshd only" security "sshd" "$f/sshd_config"
  expect_services "security sshd and jail" security $'sshd\nfail2ban' "$f/sshd_config" "$f/jail.local"
  expect_services "security policy only" security "php" "$f/policy.xml"
  expect_services "security unrelated file only" security "" "$f/tailnet.env"
) || fail "rollback service mapping checks failed"

echo "PASS: site update apply"
