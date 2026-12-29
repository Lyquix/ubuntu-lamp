#!/usr/bin/env bash
# Version: 6.0.0
# Tests for the shared setup packages module: package lists derived from the release profile and install options,
# missing-package detection through dpkg-query, dry-run safety, and apt commands for install and system update.
set -Eeuo pipefail
cd "$(dirname "$0")/.."
. tests/lib.sh
. scripts/lib/24.04/shared/release.sh
. scripts/lib/24.04/setup/packages.sh

work=$(mktemp -d); trap 'rm -rf "$work"' EXIT

has_line() { grep -qxF -- "$2" <<<"$1"; }
assert_has_pkg() { has_line "$1" "$2" || fail "expected package [$2] in required list:\n$1"; }
assert_no_pkg() { ! has_line "$1" "$2" || fail "unexpected package [$2] in required list:\n$1"; }

# Base package groups are present for every feature combination; MySQL server is local-only and tailscale is
# tailnet-only. CONFIGURE_WORDPRESS and DEPLOY_ENABLED are validated too even though the current installer needs no
# extra apt packages for them.
common_packages=(
  curl vim openssl git rsync htop nload nethogs zip unzip mysqltuner psmisc memcached redis-server redis-tools fail2ban
  software-properties-common goaccess unattended-upgrades
  apache2 apachetop libapache2-mod-security2
  imagemagick "php${PHP_VERSION}-common" "php${PHP_VERSION}-gd" "php${PHP_VERSION}-mysql"
  "php${PHP_VERSION}-cli" "php${PHP_VERSION}-fpm" "php${PHP_VERSION}-zip" php-imagick "php${PHP_VERSION}-curl"
  "php${PHP_VERSION}-mbstring" "php${PHP_VERSION}-bcmath" "php${PHP_VERSION}-xml" "php${PHP_VERSION}-soap"
  "php${PHP_VERSION}-intl" php-apcu "php${PHP_VERSION}-memcached" "php${PHP_VERSION}-redis" composer
  mysql-client
)
forbidden_packages=(
  sendmail sendmail-bin build-essential zlib1g-dev libpcre3 libpcre3-dev libcurl3-openssl-dev mcrypt
  "php${PHP_VERSION}-cgi" "php${PHP_VERSION}-dev" php-all-dev libapache2-mod-php "libapache2-mod-php${PHP_VERSION}"
  gcc g++ make cpp libtool dpkg-dev libapache2-mod-fcgid apache2-suexec-pristine "php${PHP_VERSION}-imap" php-pear
  php-mail php-mail-mime "php${PHP_VERSION}"
)

for mysql in local external; do
  for wp in 0 1; do
    for tailnet in 0 1; do
      for deploy in 0 1; do
        req=$(MYSQL_MODE=$mysql CONFIGURE_WORDPRESS=$wp USE_TAILNET=$tailnet DEPLOY_ENABLED=$deploy packages_required) \
          || fail "packages_required failed for $mysql/$wp/$tailnet/$deploy"
        for pkg in "${common_packages[@]}"; do assert_has_pkg "$req" "$pkg"; done
        # mysqli is provided by php*-mysql; the virtual php*-mysqli package is reported missing by dpkg-query.
        assert_no_pkg "$req" "php${PHP_VERSION}-mysqli"
        if [[ $mysql == local ]]; then assert_has_pkg "$req" mysql-server; else assert_no_pkg "$req" mysql-server; fi
        if [[ $tailnet == 1 ]]; then assert_has_pkg "$req" tailscale; else assert_no_pkg "$req" tailscale; fi
        for pkg in "${forbidden_packages[@]}"; do assert_no_pkg "$req" "$pkg"; done
        dups=$(printf '%s\n' "$req" | sort | uniq -d)
        [[ -z "$dups" ]] || fail "duplicate required packages: $dups"
      done
    done
  done
done

# Invalid option values are rejected instead of silently producing a partial list.
for bad in MYSQL_MODE=invalid CONFIGURE_WORDPRESS=yes USE_TAILNET=2 DEPLOY_ENABLED=-1; do
  assert_exit_code 1 env "$bad" bash -c 'LYQUIX_ENTRYPOINT=1; . scripts/lib/24.04/setup/packages.sh; packages_required' 2>/dev/null
done

# The 26.04 release profile selects PHP 8.5 packages, including when packages.sh resolves the profile itself
# from the versioned tree.
req26=$(env MYSQL_MODE=external CONFIGURE_WORDPRESS=1 USE_TAILNET=0 DEPLOY_ENABLED=0 \
  bash -c 'LYQUIX_ENTRYPOINT=1; . scripts/lib/26.04/shared/release.sh; . scripts/lib/24.04/setup/packages.sh; packages_required')
assert_has_pkg "$req26" 'php8.5-fpm'
assert_no_pkg "$req26" 'php8.3-fpm'
req26_auto=$(env LYQUIX_UBUNTU_RELEASE=26.04 MYSQL_MODE=external CONFIGURE_WORDPRESS=1 USE_TAILNET=0 DEPLOY_ENABLED=0 \
  bash -c 'LYQUIX_ENTRYPOINT=1; . scripts/lib/24.04/setup/packages.sh; packages_required')
assert_has_pkg "$req26_auto" 'php8.5-fpm'
assert_no_pkg "$req26_auto" 'php8.3-fpm'

# No remove/purge behavior or legacy purge framework may return.
module=$(<scripts/lib/24.04/setup/packages.sh)
assert_not_contains "$module" 'purge_safely'
assert_not_contains "$module" 'purge_extras'
assert_not_contains "$module" 'REMOVE_PCKGS'
assert_not_contains "$module" 'apt-get remove'
assert_not_contains "$module" 'apt-get purge'

# Stubs for the external package commands.
stubs="$work/bin"; mkdir -p "$stubs"
apt_log="$work/apt.log"; : >"$apt_log"
cat >"$stubs/dpkg-query" <<'EOF'
#!/usr/bin/env bash
pkg=${!#}
if [[ " ${FAKE_INSTALLED:-} " == *" $pkg "* ]]; then
  printf 'install ok installed\n'
  exit 0
fi
printf 'unknown ok not-installed\n'
exit 1
EOF
cat >"$stubs/apt-get" <<'EOF'
#!/usr/bin/env bash
printf '%s\n' "$*" >>"$APT_LOG"
if [[ -n "${APT_FAIL:-}" && "$*" == *" install $APT_FAIL" ]]; then exit 100; fi
EOF
chmod +x "$stubs/dpkg-query" "$stubs/apt-get"

# packages_check prints the missing packages one per line and nothing for installed ones.
missing=$(PATH="$stubs:$PATH" FAKE_INSTALLED="apache2 mysql-client" MYSQL_MODE=local CONFIGURE_WORDPRESS=1 \
  USE_TAILNET=1 DEPLOY_ENABLED=0 packages_check)
assert_has_pkg "$missing" mysql-server
assert_has_pkg "$missing" tailscale
assert_no_pkg "$missing" apache2
assert_no_pkg "$missing" mysql-client
assert_contains "$missing" "php${PHP_VERSION}-fpm"
missing_args=$(PATH="$stubs:$PATH" FAKE_INSTALLED="apache2" packages_check apache2 mysql-client)
assert_eq mysql-client "$missing_args" "packages_check explicit args"
none=$(PATH="$stubs:$PATH" FAKE_INSTALLED="apache2 mysql-client" packages_check apache2 mysql-client)
assert_eq "" "$none" "packages_check with no missing packages"

# Dry run never invokes apt-get or apt.
PATH="$stubs:$PATH" FAKE_INSTALLED="" APT_LOG="$apt_log" ENGINE_DRY_RUN=1 \
  packages_install_missing apache2 mysql-client >"$work/dry-install.out" 2>&1
assert_eq "" "$(<"$apt_log")" "dry-run packages_install_missing must not call apt"
assert_contains "$(<"$work/dry-install.out")" 'Dry run'
: >"$apt_log"
PATH="$stubs:$PATH" APT_LOG="$apt_log" ENGINE_DRY_RUN=1 packages_update_system >"$work/dry-update.out" 2>&1
assert_eq "" "$(<"$apt_log")" "dry-run packages_update_system must not call apt"
assert_contains "$(<"$work/dry-update.out")" 'Dry run'

# Apply installs only missing packages, one apt-get invocation per package.
PATH="$stubs:$PATH" FAKE_INSTALLED="mysql-client" APT_LOG="$apt_log" ENGINE_DRY_RUN=0 \
  packages_install_missing apache2 mysql-client >/dev/null
assert_eq '-y -q --no-install-recommends install apache2' "$(<"$apt_log")" "apt install only missing package"
: >"$apt_log"
PATH="$stubs:$PATH" FAKE_INSTALLED="" APT_LOG="$apt_log" ENGINE_DRY_RUN=0 \
  packages_install_missing apache2 mysql-client >/dev/null
assert_eq $'-y -q --no-install-recommends install apache2\n-y -q --no-install-recommends install mysql-client' \
  "$(<"$apt_log")" "one apt install invocation per missing package"
: >"$apt_log"
if PATH="$stubs:$PATH" FAKE_INSTALLED="" APT_LOG="$apt_log" ENGINE_DRY_RUN=0 APT_FAIL=apache2 \
  packages_install_missing apache2 mysql-client >/dev/null 2>"$work/apt-fail.err"; then
  fail "a failed package install must return failure"
fi
assert_eq $'-y -q --no-install-recommends install apache2\n-y -q --no-install-recommends install mysql-client' \
  "$(<"$apt_log")" "remaining packages still attempted after a failure"
assert_contains "$(<"$work/apt-fail.err")" 'apt-get install failed for: apache2'
: >"$apt_log"
all_required=$(MYSQL_MODE=external CONFIGURE_WORDPRESS=1 USE_TAILNET=0 DEPLOY_ENABLED=0 packages_required)
installed_except_apache=$(grep -vx apache2 <<<"$all_required" | tr '\n' ' ')
PATH="$stubs:$PATH" FAKE_INSTALLED="$installed_except_apache" MYSQL_MODE=external CONFIGURE_WORDPRESS=1 \
  USE_TAILNET=0 DEPLOY_ENABLED=0 APT_LOG="$apt_log" ENGINE_DRY_RUN=0 packages_install_missing >/dev/null
assert_eq '-y -q --no-install-recommends install apache2' "$(<"$apt_log")" "apt install required missing packages"
: >"$apt_log"
PATH="$stubs:$PATH" FAKE_INSTALLED="apache2 mysql-client" APT_LOG="$apt_log" ENGINE_DRY_RUN=0 \
  packages_install_missing apache2 mysql-client >/dev/null
assert_eq "" "$(<"$apt_log")" "nothing to install must not call apt"

# System update runs apt-get update then upgrade in apply mode only.
: >"$apt_log"
PATH="$stubs:$PATH" APT_LOG="$apt_log" ENGINE_DRY_RUN=0 packages_update_system >/dev/null
assert_eq $'-y -q --fix-missing update\n-y -q upgrade' "$(<"$apt_log")" "apt update/upgrade order and flags"

# --- assets.sh: resolved asset tree check and install ---
# Production defaults point at the root-owned installed paths and root ownership.
( unset LIB_DIR SBIN_DIR TEMPLATE_DIR ASSET_OWNER ASSET_GROUP
  . scripts/lib/24.04/setup/assets.sh
  assert_eq /usr/local/lib/lyquix "$LIB_DIR" "default library dir"
  assert_eq /usr/local/sbin "$SBIN_DIR" "default sbin dir"
  assert_eq /usr/local/lib/lyquix/templates "$TEMPLATE_DIR" "default template dir"
  assert_eq root "$ASSET_OWNER" "default asset owner"
  assert_eq root "$ASSET_GROUP" "default asset group" )

assets_root="$work/assets"
mkdir -p "$assets_root/scripts/lib/24.04/shared" "$assets_root/scripts/lib/26.04/shared" \
  "$assets_root/scripts/sbin/24.04" "$assets_root/templates/24.04/etc" "$assets_root/templates/26.04/etc"
printf 'common-24\n' >"$assets_root/scripts/lib/24.04/shared/common.sh"
printf 'override-26\n' >"$assets_root/scripts/lib/26.04/override.sh"
printf '#!/bin/bash\necho tool\n' >"$assets_root/scripts/sbin/24.04/tool.sh"
printf 'template-24\n' >"$assets_root/templates/24.04/etc/example.tpl"
printf 'template-26\n' >"$assets_root/templates/26.04/etc/example.tpl"

install_log="$work/install.log"; : >"$install_log"
real_install=$(command -v install)
cat >"$stubs/install" <<EOF
#!/usr/bin/env bash
printf '%s\n' "\$*" >>"$install_log"
args=()
while [[ \$# -gt 0 ]]; do
  case "\$1" in
    -o|-g) shift 2 ;;
    *) args+=("\$1"); shift ;;
  esac
done
exec "$real_install" "\${args[@]}"
EOF
chmod +x "$stubs/install"

asset_lib="$work/install/lib"; asset_sbin="$work/install/sbin"; asset_tpl="$work/install/templates"
run_assets() { # DRY_RUN OWNER GROUP FUNCTION [ARGS...]
  local dry=$1 owner=$2 group=$3 fn=$4; shift 4
  (
    export PATH="$stubs:$PATH"
    export LYQUIX_ASSET_ROOT="$assets_root" LYQUIX_UBUNTU_RELEASE="${ASSET_RELEASE:-24.04}"
    export LIB_DIR="$asset_lib" SBIN_DIR="$asset_sbin" TEMPLATE_DIR="$asset_tpl"
    export ASSET_OWNER="$owner" ASSET_GROUP="$group" ENGINE_DRY_RUN="$dry"
    . scripts/lib/24.04/setup/assets.sh
    "$fn" "$@"
  )
}

# Check reports missing files without creating anything.
: >"$install_log"
run_assets 1 root root assets_check >"$work/assets-missing.out" 2>&1 || fail "assets_check missing failed"
missing_out=$(<"$work/assets-missing.out")
assert_contains "$missing_out" "Asset missing: $asset_lib/shared/common.sh"
assert_not_contains "$missing_out" 'override.sh'
assert_contains "$missing_out" "Asset missing: $asset_sbin/tool.sh"
assert_contains "$missing_out" "Asset missing: $asset_tpl/etc/example.tpl"
[[ ! -e "$asset_lib" && ! -e "$asset_sbin" && ! -e "$asset_tpl" ]] || fail "assets_check created destinations"
assert_eq "" "$(<"$install_log")" "assets_check must not call install"

# Apply installs the resolved tree flattened with 0644/0750 and root:root.
run_assets 0 root root assets_apply >/dev/null || fail "assets_apply failed"
assert_eq 'common-24' "$(<"$asset_lib/shared/common.sh")" "library asset installed"
assert_eq '#!/bin/bash
echo tool' "$(<"$asset_sbin/tool.sh")" "sbin asset installed"
assert_eq 'template-24' "$(<"$asset_tpl/etc/example.tpl")" "template asset installed"
assert_file_mode "$asset_lib/shared/common.sh" 644
assert_file_mode "$asset_sbin/tool.sh" 750
assert_file_mode "$asset_tpl/etc/example.tpl" 644
[[ ! -e "$asset_lib/24.04" && ! -e "$asset_tpl/etc/24.04" ]] || fail "version directories leaked into destinations"
assert_contains "$(<"$install_log")" "-d -m 755 -o root -g root"
grep -qE -- "-m 0644 -o root -g root .*/scripts/lib/24.04/shared/common.sh $asset_lib/shared/common.sh" "$install_log" \
  || fail "library install mode/owner mismatch: $(<"$install_log")"
grep -qE -- "-m 0750 -o root -g root .*/scripts/sbin/24.04/tool.sh $asset_sbin/tool.sh" "$install_log" \
  || fail "sbin install mode/owner mismatch: $(<"$install_log")"
grep -qE -- "-m 0644 -o root -g root .*/templates/24.04/etc/example.tpl $asset_tpl/etc/example.tpl" "$install_log" \
  || fail "template install mode/owner mismatch: $(<"$install_log")"
[[ "$(<"$install_log")" != *override.sh* ]] || fail "26.04 override installed on 24.04"

# Owner mismatch is reported (files were created by the unprivileged test user, expected root).
run_assets 1 root root assets_check >"$work/assets-owner.out" 2>&1 || fail "assets_check owner failed"
assert_contains "$(<"$work/assets-owner.out")" "Asset owner mismatch: $asset_lib/shared/common.sh"

# Outdated and mode mismatches are reported; apply updates only the drifted files.
printf 'common-changed\n' >"$asset_lib/shared/common.sh"
chmod 600 "$asset_tpl/etc/example.tpl"
me=$(id -un); grp=$(id -gn)
run_assets 1 "$me" "$grp" assets_check >"$work/assets-drift.out" 2>&1 || fail "assets_check drift failed"
drift_out=$(<"$work/assets-drift.out")
assert_contains "$drift_out" "Asset outdated: $asset_lib/shared/common.sh"
assert_contains "$drift_out" "Asset mode mismatch: $asset_tpl/etc/example.tpl (expected 644, found 600)"
assert_contains "$drift_out" 'common-changed'
: >"$install_log"
run_assets 0 "$me" "$grp" assets_apply >/dev/null || fail "assets_apply repair failed"
assert_eq 'common-24' "$(<"$asset_lib/shared/common.sh")" "outdated asset restored"
assert_file_mode "$asset_tpl/etc/example.tpl" 644
grep -q -- "$asset_lib/shared/common.sh" "$install_log" || fail "outdated asset not reinstalled"
grep -q -- "$asset_tpl/etc/example.tpl" "$install_log" || fail "mode-mismatched asset not reinstalled"
[[ "$(<"$install_log")" != *"$asset_sbin/tool.sh"* ]] || fail "matching asset was rewritten"
clean_out=$(run_assets 1 "$me" "$grp" assets_check 2>&1) || fail "assets_check clean failed"
assert_eq "" "$clean_out" "assets_check reports no drift when matching"

# Dry-run apply is read-only and does not invoke install.
printf 'common-dry\n' >"$asset_lib/shared/common.sh"
: >"$install_log"
dry_out=$(run_assets 1 "$me" "$grp" assets_apply 2>&1) || fail "assets_apply dry-run failed"
assert_contains "$dry_out" "Asset outdated: $asset_lib/shared/common.sh"
assert_eq "" "$(<"$install_log")" "dry-run assets_apply must not call install"
assert_eq 'common-dry' "$(<"$asset_lib/shared/common.sh")" "dry-run assets_apply must not modify files"

# 26.04 resolves overrides over inherited 24.04 files and installs to canonical paths.
asset_lib="$work/install26/lib"; asset_sbin="$work/install26/sbin"; asset_tpl="$work/install26/templates"
: >"$install_log"
ASSET_RELEASE=26.04 run_assets 0 root root assets_apply >/dev/null || fail "assets_apply 26.04 failed"
assert_eq 'template-26' "$(<"$asset_tpl/etc/example.tpl")" "26.04 template override installed"
assert_eq 'override-26' "$(<"$asset_lib/override.sh")" "26.04 library override installed"
assert_eq 'common-24' "$(<"$asset_lib/shared/common.sh")" "26.04 inherited 24.04 library"

# A missing/unresolvable asset tree is an error, not a silent success.
if ( export PATH="$stubs:$PATH" LYQUIX_ASSET_ROOT="$work/no-such-tree" LYQUIX_UBUNTU_RELEASE=24.04
  . scripts/lib/24.04/setup/assets.sh
  assets_check >/dev/null 2>&1 ); then
  fail "unresolvable asset tree must fail assets_check"
fi

echo "PASS: setup packages"
