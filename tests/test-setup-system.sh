#!/usr/bin/env bash
# Version: 6.0.0
# Tests for the shared setup system module: www-data setup, sysctl drop-in, unattended-upgrades configuration,
# /etc/lyquix skeleton, maintenance assets, features.env repair, and isolation from ImageMagick.
set -Eeuo pipefail
cd "$(dirname "$0")/.."
. tests/lib.sh

work=$(mktemp -d); trap 'rm -rf "$work"' EXIT
me=$(id -un); grp=$(id -gn)

. scripts/lib/24.04/shared/common.sh
MYSQL_CNF_OWNER="$me:$grp"
SETUP_ENV_OWNER="$me:$grp"
export MYSQL_CNF_OWNER SETUP_ENV_OWNER

export ETC_DIR="$work/etc/lyquix"
export SITE_AUTH_DIR="$work/etc/lyquix/site-auth"
export SYSCTL_FILE="$work/etc/sysctl.d/99-lyquix.conf"
export WWW_ROOT="$work/var/www"
export TEMPLATE_DIR="$PWD/templates/24.04"
export MAINTENANCE_PAGE="$work/etc/lyquix/maintenance.html"
export MAINTENANCE_CONF_DISABLED="$work/etc/apache2/conf-available/maintenance.conf.disabled"
export UNATTENDED_UPGRADES_CONF="$work/etc/apt/apt.conf.d/20auto-upgrades"
export SYSTEM_FEATURES_ENV_FILE="$work/etc/lyquix/features.env"
export SYSTEM_SETUP_ENV_FILE="$work/etc/lyquix/setup.env"
export SYSTEM_OWNER="$me"
export SYSTEM_GROUP="$grp"
export WWW_DATA_OWNER="$me"
export WWW_DATA_GROUP="$grp"
export ENGINE_DRY_RUN=1

# Stubs for privileged/external commands; state files model passwd lock and www-data shell.
stubs="$work/bin"; state="$work/state"; mkdir -p "$stubs" "$state"
printf '/usr/sbin/nologin\n' >"$state/shell"
export FAKE_ROOT_STATE="$state" FAKE_WWW_ROOT="$WWW_ROOT" UNATTENDED_UPGRADES_CONF
cat >"$stubs/getent" <<'EOF'
#!/usr/bin/env bash
if [[ "$1" == passwd && "$2" == www-data ]]; then
  printf 'www-data:x:33:33:www-data:%s:%s\n' "$FAKE_WWW_ROOT" "$(cat "$FAKE_ROOT_STATE/shell")"
  exit 0
fi
exit 2
EOF
cat >"$stubs/passwd" <<'EOF'
#!/usr/bin/env bash
if [[ "$1" == -S && "$2" == www-data ]]; then
  if [[ -f "$FAKE_ROOT_STATE/locked" ]]; then
    echo "www-data L 01/01/2026 0 99999 7 -1"
  else
    echo "www-data P 01/01/2026 0 99999 7 -1"
  fi
  exit 0
fi
if [[ "$1" == -l && "$2" == www-data ]]; then
  printf 'passwd %s\n' "$*" >>"$FAKE_ROOT_STATE/calls.log"
  : >"$FAKE_ROOT_STATE/locked"
  exit 0
fi
exit 1
EOF
cat >"$stubs/chsh" <<'EOF'
#!/usr/bin/env bash
printf 'chsh %s\n' "$*" >>"$FAKE_ROOT_STATE/calls.log"
if [[ "$1" == -s && "$3" == www-data ]]; then printf '%s\n' "$2" >"$FAKE_ROOT_STATE/shell"; fi
EOF
cat >"$stubs/sysctl" <<'EOF'
#!/usr/bin/env bash
printf 'sysctl %s\n' "$*" >>"$FAKE_ROOT_STATE/calls.log"
EOF
cat >"$stubs/dpkg-reconfigure" <<'EOF'
#!/usr/bin/env bash
printf 'dpkg-reconfigure %s\n' "$*" >>"$FAKE_ROOT_STATE/calls.log"
if [[ "$*" == *unattended-upgrades* ]]; then
  mkdir -p "$(dirname "$UNATTENDED_UPGRADES_CONF")"
  printf 'APT::Periodic::Update-Package-Lists "1";\nAPT::Periodic::Unattended-Upgrade "1";\n' >"$UNATTENDED_UPGRADES_CONF"
fi
EOF
real_chown=$(command -v chown)
cat >"$stubs/chown" <<EOF
#!/usr/bin/env bash
printf 'chown %s\n' "\$*" >>"\$FAKE_ROOT_STATE/calls.log"
exec "$real_chown" "\$@"
EOF
chmod +x "$stubs"/*
export PATH="$stubs:$PATH"

. scripts/lib/24.04/shared/engine.sh
. scripts/lib/24.04/setup/system.sh

# Default path/ownership values are production-safe.
( unset SYSTEM_OWNER SYSTEM_GROUP WWW_DATA_OWNER WWW_DATA_GROUP
  . scripts/lib/24.04/setup/system.sh
  assert_eq root "$SYSTEM_OWNER" "default system owner"
  assert_eq root "$SYSTEM_GROUP" "default system group"
  assert_eq www-data "$WWW_DATA_OWNER" "default www-data owner"
  assert_eq www-data "$WWW_DATA_GROUP" "default www-data group" )

# ImageMagick belongs to security.sh, not this module: plant a sentinel and assert it is untouched.
im_dir="$work/etc/ImageMagick-6"; mkdir -p "$im_dir"
printf '<policymap><!-- sentinel --></policymap>\n' >"$im_dir/policy.xml"
im_before=$(sha256sum "$im_dir/policy.xml" | awk '{print $1}')

# Check reports every missing/drifted base item without creating or changing anything.
export CONFIGURE_WORDPRESS=0
check_out=$(ENGINE_DRY_RUN=1 system_check 2>&1) || fail "system_check returned non-zero"
assert_contains "$check_out" "System check: missing $ETC_DIR"
assert_contains "$check_out" "System check: missing $SYSCTL_FILE"
assert_contains "$check_out" "System check: missing $MAINTENANCE_PAGE"
assert_contains "$check_out" "System check: missing $MAINTENANCE_CONF_DISABLED"
assert_contains "$check_out" 'www-data password is not locked'
assert_contains "$check_out" 'www-data shell is /usr/sbin/nologin'
assert_contains "$check_out" "System check: missing $WWW_ROOT"
assert_contains "$check_out" 'unattended-upgrades is not configured'
assert_contains "$check_out" "System check: missing $SYSTEM_FEATURES_ENV_FILE"
[[ ! -e "$ETC_DIR" ]] || fail "system_check created $ETC_DIR"
[[ ! -e "$SYSCTL_FILE" ]] || fail "system_check created $SYSCTL_FILE"
[[ ! -e "$MAINTENANCE_PAGE" ]] || fail "system_check created $MAINTENANCE_PAGE"
[[ ! -e "$UNATTENDED_UPGRADES_CONF" ]] || fail "system_check created $UNATTENDED_UPGRADES_CONF"

# Apply creates/repairs the base system and repairs features.env.
backup="$work/backup"; engine_init 0 "$backup" || fail "engine_init failed"
export ENGINE_DRY_RUN=0
apply_out=$(system_apply 2>&1) || fail "system_apply failed: $apply_out"
assert_contains "$(<"$SYSCTL_FILE")" '# Lyquix: lower swap pressure keeps PHP/MySQL latency predictable on small servers.'
assert_contains "$(<"$SYSCTL_FILE")" 'vm.swappiness = 10'
assert_file_mode "$SYSCTL_FILE" 644
assert_eq "$me:$grp" "$(stat -c '%U:%G' "$SYSCTL_FILE")" "sysctl owner"
assert_file_mode "$ETC_DIR" 755
assert_eq "$me:$grp" "$(stat -c '%U:%G' "$ETC_DIR")" "skeleton owner"
assert_file_mode "$SITE_AUTH_DIR" 700
assert_eq "$me:$grp" "$(stat -c '%U:%G' "$SITE_AUTH_DIR")" "site-auth owner"
assert_eq "$(<templates/24.04/etc/maintenance.html)" "$(<"$MAINTENANCE_PAGE")" "maintenance page"
assert_file_mode "$MAINTENANCE_PAGE" 644
assert_eq "$(<templates/24.04/apache2/maintenance.conf.tpl)" "$(<"$MAINTENANCE_CONF_DISABLED")" "maintenance conf"
assert_file_mode "$MAINTENANCE_CONF_DISABLED" 644
assert_eq 'CONFIGURE_WORDPRESS=0' "$(<"$SYSTEM_FEATURES_ENV_FILE")" "features.env repaired"
assert_file_mode "$SYSTEM_FEATURES_ENV_FILE" 600
assert_eq "$me:$grp" "$(stat -c '%U:%G' "$SYSTEM_FEATURES_ENV_FILE")" "features.env owner"
assert_contains "$(<"$UNATTENDED_UPGRADES_CONF")" 'APT::Periodic::Unattended-Upgrade "1";'
assert_file_mode "$WWW_ROOT" 755
assert_eq "$me:$grp" "$(stat -c '%U:%G' "$WWW_ROOT")" "www root owner"
assert_eq /bin/bash "$(<"$state/shell")" "www-data shell"
[[ -f "$state/locked" ]] || fail "www-data password was not locked"
calls=$(<"$state/calls.log")
assert_contains "$calls" 'passwd -l www-data'
assert_contains "$calls" 'chsh -s /bin/bash www-data'
assert_contains "$calls" "chown -R $me:$grp $WWW_ROOT"
assert_contains "$calls" "sysctl -p $SYSCTL_FILE"
assert_contains "$calls" 'dpkg-reconfigure -f noninteractive unattended-upgrades'

# ImageMagick policy is untouched by system apply.
assert_eq "$im_before" "$(sha256sum "$im_dir/policy.xml" | awk '{print $1}')" "ImageMagick policy unchanged"
[[ ! -e "$work/etc/ImageMagick-7" ]] || fail "system module created ImageMagick-7 policy"

# Content and mode drift in managed files are reported by check and repaired by apply.
printf 'stale maintenance\n' >"$MAINTENANCE_PAGE"
chmod 600 "$SYSCTL_FILE"
export ENGINE_DRY_RUN=1
file_drift=$(system_check 2>&1) || fail "system_check on file drift failed"
assert_contains "$file_drift" "System check: outdated $MAINTENANCE_PAGE"
assert_contains "$file_drift" "System check: mode mismatch $SYSCTL_FILE (expected 644, found 600)"
assert_eq 'stale maintenance' "$(<"$MAINTENANCE_PAGE")" "check must not repair maintenance page"
assert_file_mode "$SYSCTL_FILE" 600
export ENGINE_DRY_RUN=0
engine_init 0 "$work/backup-repair" || fail "engine_init repair failed"
system_apply >/dev/null || fail "system_apply did not repair managed files"
assert_file_mode "$SYSCTL_FILE" 644
assert_eq "$(<templates/24.04/etc/maintenance.html)" "$(<"$MAINTENANCE_PAGE")" "maintenance page repaired"

# A second check is clean once everything is applied.
export ENGINE_DRY_RUN=1
clean_out=$(system_check 2>&1) || fail "post-apply system_check returned non-zero"
assert_eq "" "$clean_out" "post-apply system_check reports no drift"

# Features.env drift is reported by check (read-only) and repaired by apply.
write_features_env "$SYSTEM_FEATURES_ENV_FILE" 1 || fail "could not rewrite features.env fixture"
export CONFIGURE_WORDPRESS=0
export ENGINE_DRY_RUN=1
drift_out=$(system_check 2>&1) || fail "system_check on features drift failed"
assert_contains "$drift_out" "System check: $SYSTEM_FEATURES_ENV_FILE mismatch"
assert_eq 'CONFIGURE_WORDPRESS=1' "$(<"$SYSTEM_FEATURES_ENV_FILE")" "check must not modify features.env"
export ENGINE_DRY_RUN=0
engine_init 0 "$work/backup2" || fail "engine_init 2 failed"
system_apply >/dev/null || fail "system_apply did not repair features.env"
assert_eq 'CONFIGURE_WORDPRESS=0' "$(<"$SYSTEM_FEATURES_ENV_FILE")" "features.env repaired to setup value"
assert_file_mode "$SYSTEM_FEATURES_ENV_FILE" 600
export ENGINE_DRY_RUN=1

# The expected WordPress choice can also come from /etc/lyquix/setup.env when CONFIGURE_WORDPRESS is not set.
printf 'SETUP_VERSION=6.0.0\nCONFIGURE_WORDPRESS=1\nMYSQL_MODE=local\nUSE_TAILNET=0\nDEPLOY_ENABLED=0\n' \
  >"$SYSTEM_SETUP_ENV_FILE"
chmod 600 "$SYSTEM_SETUP_ENV_FILE"
unset CONFIGURE_WORDPRESS
setup_out=$(system_check 2>&1) || fail "system_check with setup.env failed"
assert_contains "$setup_out" "System check: $SYSTEM_FEATURES_ENV_FILE mismatch"
export ENGINE_DRY_RUN=0
engine_init 0 "$work/backup3" || fail "engine_init 3 failed"
system_apply >/dev/null || fail "system_apply did not repair features.env from setup.env"
assert_eq 'CONFIGURE_WORDPRESS=1' "$(<"$SYSTEM_FEATURES_ENV_FILE")" "features.env repaired from setup.env"
export ENGINE_DRY_RUN=1

# An unsafe features.env target (symlink) is reported and refused rather than written through.
export CONFIGURE_WORDPRESS=0
victim="$work/victim.env"; printf 'CONFIGURE_WORDPRESS=1\n' >"$victim"; chmod 600 "$victim"
rm -f "$SYSTEM_FEATURES_ENV_FILE"; ln -s "$victim" "$SYSTEM_FEATURES_ENV_FILE"
bad_check=$(system_check 2>&1) || fail "system_check on symlink failed unexpectedly"
assert_contains "$bad_check" 'invalid or unsafe'
export ENGINE_DRY_RUN=0
if system_apply >/dev/null 2>&1; then fail "system_apply wrote through a symlinked features.env"; fi
assert_eq 'CONFIGURE_WORDPRESS=1' "$(<"$victim")" "symlink target unchanged"
rm -f "$SYSTEM_FEATURES_ENV_FILE"
export ENGINE_DRY_RUN=1

# Fresh mode creates the base system items but leaves features.env and unattended-upgrades reconfigure alone.
fresh="$work/fresh"; mkdir -p "$fresh/etc/lyquix"
printf 'CONFIGURE_WORDPRESS=1\n' >"$fresh/etc/lyquix/features.env"; chmod 600 "$fresh/etc/lyquix/features.env"
mkdir -p "$fresh/state"; printf '/usr/sbin/nologin\n' >"$fresh/state/shell"
fresh_out=$(
  export ETC_DIR="$fresh/etc/lyquix" SITE_AUTH_DIR="$fresh/etc/lyquix/site-auth"
  export SYSCTL_FILE="$fresh/etc/sysctl.d/99-lyquix.conf" WWW_ROOT="$fresh/var/www"
  export MAINTENANCE_PAGE="$fresh/etc/lyquix/maintenance.html"
  export MAINTENANCE_CONF_DISABLED="$fresh/etc/apache2/conf-available/maintenance.conf.disabled"
  export UNATTENDED_UPGRADES_CONF="$fresh/etc/apt/apt.conf.d/20auto-upgrades"
  export SYSTEM_FEATURES_ENV_FILE="$fresh/etc/lyquix/features.env"
  export SYSTEM_SETUP_ENV_FILE="$fresh/etc/lyquix/setup.env"
  export FAKE_ROOT_STATE="$fresh/state" FAKE_WWW_ROOT="$fresh/var/www"
  export CONFIGURE_WORDPRESS=0 ENGINE_DRY_RUN=0
  . scripts/lib/24.04/setup/system.sh
  engine_init 0 "$fresh/backup" || exit 1
  system_apply --fresh
) || fail "fresh system_apply failed: $fresh_out"
[[ -f "$fresh/etc/sysctl.d/99-lyquix.conf" ]] || fail "fresh mode did not create sysctl file"
[[ -d "$fresh/etc/lyquix/site-auth" ]] || fail "fresh mode did not create skeleton"
[[ -f "$fresh/etc/lyquix/maintenance.html" ]] || fail "fresh mode did not install maintenance page"
[[ -f "$fresh/etc/apache2/conf-available/maintenance.conf.disabled" ]] || fail "fresh mode did not install maintenance config"
assert_eq 'CONFIGURE_WORDPRESS=1' "$(<"$fresh/etc/lyquix/features.env")" "fresh mode left features.env alone"
[[ ! -e "$fresh/etc/apt/apt.conf.d/20auto-upgrades" ]] || fail "fresh mode configured unattended-upgrades"
assert_not_contains "$(<"$fresh/state/calls.log")" 'dpkg-reconfigure'

echo "PASS: setup system"
