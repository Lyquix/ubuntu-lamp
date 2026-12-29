#!/usr/bin/env bash
# Version: 6.0.0
# Tests for the shared ModSecurity and security setup modules: ImageMagick policy rendering for 24.04/26.04,
# pinned CRS/plugin downloads and configuration rollback, tailnet state verification/repair without re-enrollment,
# sshd hardening validation/reload, firewall mode/confirmation hooks and fail2ban ignore lists.
set -Eeuo pipefail
cd "$(dirname "$0")/.."
. tests/lib.sh

work=$(mktemp -d); trap 'rm -rf "$work"' EXIT
me=$(id -un); grp=$(id -gn)
stubs="$work/bin"; mkdir -p "$stubs" "$work/tmp" "$work/state"
export TMPDIR="$work/tmp" SETUP_ENV_OWNER="$me:$grp" MYSQL_CNF_OWNER="$me:$grp"
export PATH="$stubs:$PATH"

# The test host is unprivileged; drop owner/group flags from install and make chown a recording no-op.
real_install=$(command -v install)
cat >"$stubs/install" <<EOF
#!/usr/bin/env bash
args=(); skip=0
for a in "\$@"; do
  if [[ \$skip -eq 1 ]]; then skip=0; continue; fi
  case "\$a" in -o|-g) skip=1 ;; *) args+=("\$a") ;; esac
done
exec "$real_install" "\${args[@]}"
EOF
cat >"$stubs/chown" <<'EOF'
#!/usr/bin/env bash
printf 'chown %s\n' "$*" >>"${FAKE_LOG:-/dev/null}"
exit 0
EOF
cat >"$stubs/service" <<'EOF'
#!/usr/bin/env bash
printf 'service %s\n' "$*" >>"${FAKE_LOG:-/dev/null}"
exit "${FAKE_SERVICE_RC:-0}"
EOF
cat >"$stubs/systemctl" <<'EOF'
#!/usr/bin/env bash
printf 'systemctl %s\n' "$*" >>"${FAKE_LOG:-/dev/null}"
exit "${FAKE_SYSTEMCTL_RC:-0}"
EOF
cat >"$stubs/apachectl" <<'EOF'
#!/usr/bin/env bash
printf 'apachectl %s\n' "$*" >>"${FAKE_LOG:-/dev/null}"
results=${FAKE_CONFIGTEST:-ok}
count_file="${FAKE_STATE:-/tmp}/configtest-count"
n=0; [[ -f "$count_file" ]] && n=$(<"$count_file")
read -ra arr <<<"$results"
res=${arr[$n]:-${arr[${#arr[@]}-1]}}
printf '%s\n' "$((n + 1))" >"$count_file"
[[ "$res" == ok ]]
EOF
cat >"$stubs/sshd" <<'EOF'
#!/usr/bin/env bash
printf 'sshd %s\n' "$*" >>"${FAKE_LOG:-/dev/null}"
case "${1:-}" in
  -t) exit "${FAKE_SSHD_T_RC:-0}" ;;
  -T)
    printf 'port 22\npermitrootlogin %s\npasswordauthentication %s\nkbdinteractiveauthentication %s\nx11forwarding no\nallowagentforwarding no\n' \
      "${FAKE_SSHD_ROOT:-without-password}" "${FAKE_SSHD_PASSWORD:-yes}" "${FAKE_SSHD_KBD:-no}" ;;
  *) exit 0 ;;
esac
EOF
cat >"$stubs/tailscale" <<'EOF'
#!/usr/bin/env bash
printf 'tailscale %s\n' "$*" >>"${FAKE_LOG:-/dev/null}"
case "${1:-}" in
  status) exit "${FAKE_TAILSCALE_STATUS_RC:-0}" ;;
  up) exit "${FAKE_TAILSCALE_UP_RC:-99}" ;;
  ip) printf '192.0.2.10\n' ;;
  *) exit 0 ;;
esac
EOF
cat >"$stubs/fail2ban-client" <<'EOF'
#!/usr/bin/env bash
printf 'fail2ban-client %s\n' "$*" >>"${FAKE_LOG:-/dev/null}"
exit "${FAKE_FAIL2BAN_CLIENT_RC:-0}"
EOF
cat >"$stubs/getent" <<'EOF'
#!/usr/bin/env bash
if [[ "${1:-}" == passwd && "${2:-}" == ops ]]; then
  printf 'ops:x:1001:1001::%s:/bin/bash\n' "${FAKE_OPS_HOME:-/nonexistent}"
  exit 0
fi
exec /usr/bin/getent "$@"
EOF
chmod +x "$stubs"/*

# ---------------------------------------------------------------------------
# Static contract checks
# ---------------------------------------------------------------------------
modsec_sh=$(<scripts/lib/24.04/setup/modsecurity.sh)
security_sh=$(<scripts/lib/24.04/setup/security.sh)
installer=$(<scripts/lib/24.04/setup/main.sh)

for module in scripts/lib/24.04/setup/modsecurity.sh scripts/lib/24.04/setup/security.sh; do
  [[ -f "$module" ]] || fail "missing $module"
  assert_exit_code 0 bash -n "$module"
  assert_contains "$(<"$module")" 'Version: 6.0.0'
done
assert_contains "$modsec_sh" 'CRS_VERSION=4.31.0'
assert_contains "$modsec_sh" 'CRS_SHA256=70e8c32ea5b57962a9081c74b738a498dcd299b1fc32099de6444b8ca5cdd8f5'
assert_contains "$modsec_sh" 'CRS_WP_VERSION=1.2.0'
assert_contains "$modsec_sh" 'CRS_WP_SHA256=8a1fc80dcf6030b13f856dcaa72dcac898b4375fe5a41689ed96d6e895929439'
assert_contains "$modsec_sh" 'download_verified "https://github.com/coreruleset/coreruleset/releases/download/v${CRS_VERSION}/coreruleset-${CRS_VERSION}-minimal.tar.gz"'
assert_contains "$modsec_sh" 'download_verified "https://github.com/coreruleset/wordpress-rule-exclusions-plugin/archive/refs/tags/v${CRS_WP_VERSION}.tar.gz"'
assert_contains "$modsec_sh" 'apachectl configtest'
assert_contains "$modsec_sh" 'engine_manage_file'
assert_contains "$modsec_sh" 'Apache rejected the new ModSecurity configuration; the previous ModSecurity files were restored'
assert_contains "$security_sh" 'IMAGEMAGICK_POLICY_TEMPLATE="$TEMPLATE_DIR/$IMAGEMAGICK_TEMPLATE"'
assert_contains "$security_sh" 'render_template "$IMAGEMAGICK_POLICY_TEMPLATE"'
assert_contains "$security_sh" 'service php${PHP_VERSION}-fpm reload'
assert_contains "$security_sh" 'sshd -t -f "$SECURITY_SSHD_CONFIG"'
assert_contains "$security_sh" 'tailscale status'
assert_contains "$security_sh" 'firewall_setup'
assert_contains "$security_sh" 'firewall_fail2ban_ignoreip'
assert_not_contains "$security_sh" 'tailscale up'
assert_not_contains "$security_sh" 'auth-key'
assert_not_contains "$modsec_sh$security_sh" 'ask_password'
assert_not_contains "$modsec_sh$security_sh" 'ask_nonempty'
assert_contains "$installer" 'modsecurity security'
assert_contains "$installer" 'security_apply_image_policy'
assert_contains "$installer" 'modsecurity_apply_fresh'
assert_contains "$installer" 'security_apply_fresh'
assert_contains "$installer" 'ask_yes_no "Use the Headscale tailnet for SSH?"'
# Stage 10 calls the modules in the original security order: ImageMagick, ModSecurity/bad-bot, tailnet/SSH.
sec_start=$(grep -n '#   STAGE 10 - SECURITY' scripts/lib/24.04/setup/main.sh | cut -d: -f1)
sec_end=$(grep -n '#   STAGE 11 - BACKUPS' scripts/lib/24.04/setup/main.sh | cut -d: -f1)
img_call=$(grep -n 'security_apply_image_policy' scripts/lib/24.04/setup/main.sh | head -1 | cut -d: -f1)
mod_call=$(grep -n 'modsecurity_apply_fresh' scripts/lib/24.04/setup/main.sh | head -1 | cut -d: -f1)
prompt_line=$(grep -n 'ask_yes_no "Use the Headscale tailnet for SSH?"' scripts/lib/24.04/setup/main.sh | cut -d: -f1)
sec_call=$(grep -n '^security_apply_fresh ' scripts/lib/24.04/setup/main.sh | head -1 | cut -d: -f1)
(( sec_start < img_call && img_call < mod_call && mod_call < prompt_line && prompt_line < sec_call && sec_call < sec_end )) \
  || fail "Stage 10 module call order changed"

# Archive-context helper resolution: security.sh resolves firewall/tailnet helpers from the validated asset tree
# when LYQUIX_ASSET_ROOT/LYQUIX_UBUNTU_RELEASE and resolve_asset are available, keeps explicit environment
# overrides, and falls back to installed defaults for standalone use.
res_dir="$work/helper-resolution"
res_archive="$res_dir/archive"
res_installed="$res_dir/installed"
mkdir -p "$res_archive/scripts/lib/24.04/setup" "$res_archive/scripts/lib/24.04/shared" \
  "$res_installed/setup" "$res_dir/log"
cp scripts/lib/24.04/shared/versioning.sh "$res_archive/scripts/lib/24.04/shared/versioning.sh"
cat >"$res_archive/scripts/lib/24.04/setup/firewall.sh" <<EOF
# Version: 6.0.0
printf 'archive-firewall\n' >>"$res_dir/log/sourced"
firewall_setup() { :; }
EOF
cat >"$res_archive/scripts/lib/24.04/setup/tailnet.sh" <<EOF
# Version: 6.0.0
printf 'archive-tailnet\n' >>"$res_dir/log/sourced"
tailnet_setup() { :; }
EOF
cat >"$res_installed/setup/firewall.sh" <<EOF
# Version: 6.0.0
printf 'installed-firewall\n' >>"$res_dir/log/sourced"
firewall_setup() { :; }
EOF
cat >"$res_installed/setup/tailnet.sh" <<EOF
# Version: 6.0.0
printf 'installed-tailnet\n' >>"$res_dir/log/sourced"
tailnet_setup() { :; }
EOF
(
  export LYQUIX_ENTRYPOINT=1 TMPDIR="$work/tmp"
  export LYQUIX_ASSET_ROOT="$res_archive" LYQUIX_UBUNTU_RELEASE=24.04
  unset SECURITY_FIREWALL_LIB SECURITY_TAILNET_LIB
  . scripts/lib/24.04/shared/common.sh
  . scripts/lib/24.04/shared/engine.sh
  . scripts/lib/24.04/shared/release.sh
  . scripts/lib/24.04/shared/versioning.sh
  . scripts/lib/24.04/setup/security.sh
  [[ "$SECURITY_FIREWALL_LIB" == "$res_archive/scripts/lib/24.04/setup/firewall.sh" ]] || exit 1
  [[ "$SECURITY_TAILNET_LIB" == "$res_archive/scripts/lib/24.04/setup/tailnet.sh" ]] || exit 1
  _security_source_firewall || exit 1
  _security_tailnet_apply fresh 0 || exit 1
  printf '%s\n%s\n' "$SECURITY_FIREWALL_LIB" "$SECURITY_TAILNET_LIB" >"$res_dir/resolved"
) || fail "archive-context security helper resolution failed"
assert_eq "$res_archive/scripts/lib/24.04/setup/firewall.sh" "$(sed -n 1p "$res_dir/resolved")" "archive firewall helper path"
assert_eq "$res_archive/scripts/lib/24.04/setup/tailnet.sh" "$(sed -n 2p "$res_dir/resolved")" "archive tailnet helper path"
assert_eq $'archive-firewall\narchive-tailnet' "$(<"$res_dir/log/sourced")" "archive helpers were not sourced"
(
  export LYQUIX_ENTRYPOINT=1 TMPDIR="$work/tmp"
  export LYQUIX_ASSET_ROOT="$res_archive" LYQUIX_UBUNTU_RELEASE=24.04
  export SECURITY_FIREWALL_LIB="$res_installed/setup/firewall.sh"
  export SECURITY_TAILNET_LIB="$res_installed/setup/tailnet.sh"
  . scripts/lib/24.04/shared/common.sh
  . scripts/lib/24.04/shared/engine.sh
  . scripts/lib/24.04/shared/release.sh
  . scripts/lib/24.04/shared/versioning.sh
  . scripts/lib/24.04/setup/security.sh
  [[ "$SECURITY_FIREWALL_LIB" == "$res_installed/setup/firewall.sh" ]] || exit 1
  [[ "$SECURITY_TAILNET_LIB" == "$res_installed/setup/tailnet.sh" ]] || exit 1
) || fail "explicit security helper environment overrides did not win"
(
  export LYQUIX_ENTRYPOINT=1 TMPDIR="$work/tmp"
  unset LYQUIX_ASSET_ROOT LYQUIX_UBUNTU_RELEASE SECURITY_FIREWALL_LIB SECURITY_TAILNET_LIB
  . scripts/lib/24.04/shared/common.sh
  . scripts/lib/24.04/shared/engine.sh
  . scripts/lib/24.04/shared/release.sh
  . scripts/lib/24.04/setup/security.sh
  [[ "$SECURITY_FIREWALL_LIB" == /usr/local/lib/lyquix/setup/firewall.sh ]] || exit 1
  [[ "$SECURITY_TAILNET_LIB" == /usr/local/lib/lyquix/setup/tailnet.sh ]] || exit 1
) || fail "standalone security helper fallback changed"

# ---------------------------------------------------------------------------
# ImageMagick policy for 24.04 and 26.04
# ---------------------------------------------------------------------------
for rel in 24.04 26.04; do
  case "$rel" in
    24.04) php_ver=8.3 ;;
    26.04) php_ver=8.5 ;;
  esac
  im_dir="$work/im-$rel"
  mkdir -p "$im_dir"
  printf '<policymap>\n  <policy domain="delegate" rights="none" pattern="URL"/>\n</policymap>\n' >"$im_dir/policy.xml"
  chmod 644 "$im_dir/policy.xml"
  im_orig_hash=$(sha256sum "$im_dir/policy.xml" | awk '{print $1}')
  log="$work/im-$rel.log"
  : >"$log"
  (
    export PATH="$stubs:$PATH" FAKE_LOG="$log" ENGINE_DRY_RUN=1
    . scripts/lib/24.04/shared/common.sh
    . scripts/lib/24.04/shared/engine.sh
    . "scripts/lib/$rel/shared/release.sh"
    export TEMPLATE_DIR="$PWD/templates/$rel" IMAGEMAGICK_POLICY="$im_dir/policy.xml" PHP_VERSION="$php_ver"
    export SECURITY_OWNER="$me" SECURITY_GROUP="$grp"
    export USE_TAILNET=0
    export SECURITY_SSHD_CONFIG="$work/im-$rel-sshd" SECURITY_SSHD_ORIG="$work/im-$rel-sshd.orig"
    export SECURITY_SSHD_DROPIN_DIR="$work/im-$rel-sshd.d"
    export SECURITY_TAILNET_ENV_FILE="$work/im-$rel-tailnet.env" TAILNET_ENV_FILE="$work/im-$rel-tailnet.env"
    export SECURITY_SETUP_ENV_FILE="$work/im-$rel-setup.env"
    export SECURITY_FIREWALL_LIB="$PWD/scripts/lib/24.04/setup/firewall.sh"
    export FIREWALL_RULES_DIR="$work/im-$rel-iptables" FIREWALL_WORK_DIR="$work/im-$rel-fw"
    export SECURITY_FAIL2BAN_JAIL="$work/im-$rel-jail.local"
    . scripts/lib/24.04/setup/security.sh
    check=$(security_check 2>&1) || exit 1
    printf '%s\n' "$check" >"$work/im-$rel-check.out"
    cp "$im_dir/policy.xml" "$work/im-$rel-after-check.xml"
    ENGINE_DRY_RUN=0
    engine_init 0 "$work/im-$rel-backup" || exit 1
    security_apply_image_policy --fresh >/dev/null || exit 1
    ENGINE_DRY_RUN=1
    post=$(security_check 2>&1) || exit 1
    printf '%s\n' "$post" >"$work/im-$rel-post.out"
  ) || fail "ImageMagick flow failed for $rel"
  assert_contains "$(<"$work/im-$rel-check.out")" "Security check: outdated $im_dir/policy.xml"
  assert_eq "$im_orig_hash" "$(sha256sum "$work/im-$rel-after-check.xml" | awk '{print $1}')" "[$rel] check modified policy"
  assert_exit_code 0 cmp -s "templates/$rel/imagemagick/policy.xml.tpl" "$im_dir/policy.xml"
  assert_file_mode "$im_dir/policy.xml" 644
  assert_contains "$(<"$im_dir/policy.xml.orig")" 'pattern="URL"'
  assert_contains "$(<"$log")" "service php$php_ver-fpm reload"
  assert_not_contains "$(<"$work/im-$rel-post.out")" "Security check: outdated $im_dir/policy.xml"
  if [[ "$rel" == 26.04 ]]; then
    assert_contains "$(<"$im_dir/policy.xml")" '<policy domain="module" rights="none" pattern="{MSL,MVG,URL,VIDEO}"/>'
  else
    assert_not_contains "$(<"$im_dir/policy.xml")" '<policy domain="module"'
  fi
done

# Update-mode ImageMagick policy uses template merging: check lists extra lines, apply prompts keep/discard.
im_extra="$work/im-extra"; mkdir -p "$im_extra"
cp templates/24.04/imagemagick/policy.xml.tpl "$im_extra/policy.xml"
printf '<policy domain="extra" rights="none" pattern="operator-extra"/>\n' >>"$im_extra/policy.xml"
chmod 644 "$im_extra/policy.xml"
im_extra_hash=$(sha256sum "$im_extra/policy.xml" | awk '{print $1}')
im_extra_env() {
  export PATH="$stubs:$PATH" TMPDIR="$work/tmp" ENGINE_DRY_RUN=1
  . scripts/lib/24.04/shared/common.sh
  . scripts/lib/24.04/shared/engine.sh
  . scripts/lib/24.04/shared/release.sh
  export TEMPLATE_DIR="$PWD/templates/24.04" IMAGEMAGICK_POLICY="$im_extra/policy.xml" PHP_VERSION=8.3
  export SECURITY_OWNER="$me" SECURITY_GROUP="$grp" USE_TAILNET=0
  export SECURITY_SSHD_CONFIG="$work/im-extra-sshd" SECURITY_SSHD_ORIG="$work/im-extra-sshd.orig"
  export SECURITY_SSHD_DROPIN_DIR="$work/im-extra-sshd.d"
  export SECURITY_TAILNET_ENV_FILE="$work/im-extra-tailnet.env" TAILNET_ENV_FILE="$work/im-extra-tailnet.env"
  export SECURITY_SETUP_ENV_FILE="$work/im-extra-setup.env"
  export SECURITY_FIREWALL_LIB="$PWD/scripts/lib/24.04/setup/firewall.sh"
  export FIREWALL_RULES_DIR="$work/im-extra-iptables" FIREWALL_WORK_DIR="$work/im-extra-fw"
  export SECURITY_FAIL2BAN_JAIL="$work/im-extra-jail.local"
  . scripts/lib/24.04/setup/security.sh
}
(
  im_extra_env
  security_check >"$work/im-extra-check.out" 2>&1 || exit 1
  cp "$im_extra/policy.xml" "$work/im-extra-after-check.xml"
) || fail "ImageMagick extra check failed"
assert_contains "$(<"$work/im-extra-check.out")" "Extra lines in $im_extra/policy.xml:"
assert_contains "$(<"$work/im-extra-check.out")" 'operator-extra'
assert_eq "$im_extra_hash" "$(sha256sum "$work/im-extra-after-check.xml" | awk '{print $1}')" "ImageMagick check changed extra-line policy"
# discard removes the extra line
(
  im_extra_env
  ENGINE_DRY_RUN=0
  engine_init 0 "$work/im-extra-backup" || exit 1
  printf 'discard\n' | security_apply_image_policy --update
) >/dev/null 2>"$work/im-extra-discard.err" || fail "ImageMagick discard apply failed: $(<"$work/im-extra-discard.err")"
assert_exit_code 0 cmp -s templates/24.04/imagemagick/policy.xml.tpl "$im_extra/policy.xml"
assert_not_contains "$(<"$im_extra/policy.xml")" 'operator-extra'
# keep preserves the extra line
printf '<policy domain="extra" rights="none" pattern="operator-keep"/>\n' >>"$im_extra/policy.xml"
(
  im_extra_env
  ENGINE_DRY_RUN=0
  engine_init 0 "$work/im-extra-backup2" || exit 1
  printf 'keep\n' | security_apply_image_policy --update
) >/dev/null 2>"$work/im-extra-keep.err" || fail "ImageMagick keep apply failed: $(<"$work/im-extra-keep.err")"
assert_contains "$(<"$im_extra/policy.xml")" 'operator-keep'

# ---------------------------------------------------------------------------
# ModSecurity: pinned CRS/plugin downloads, config rollback, bad-bot hook
# ---------------------------------------------------------------------------
mod_archives="$work/mod-archives"; mkdir -p "$mod_archives/src"
mkdir -p "$mod_archives/src/coreruleset-4.31.0/rules"
echo '# crs setup' >"$mod_archives/src/coreruleset-4.31.0/crs-setup.conf.example"
echo '# crs rule' >"$mod_archives/src/coreruleset-4.31.0/rules/REQUEST-901-INITIALIZATION.conf"
for part in config before; do
  mkdir -p "$mod_archives/src/wordpress-rule-exclusions-plugin-1.2.0/plugins"
  echo "wp $part" >"$mod_archives/src/wordpress-rule-exclusions-plugin-1.2.0/plugins/wordpress-rule-exclusions-$part.conf"
done
tar -czf "$mod_archives/coreruleset-4.31.0-minimal.tar.gz" -C "$mod_archives/src" coreruleset-4.31.0
tar -czf "$mod_archives/v1.2.0.tar.gz" -C "$mod_archives/src" wordpress-rule-exclusions-plugin-1.2.0

mod_root="$work/mod-root"
mod_log="$work/mod.log"; mod_state="$work/mod-state"; mod_dl="$work/mod-dl.log"
mkdir -p "$mod_state" "$mod_root/usr/local/sbin" "$mod_root/etc/apache2/mods-available" \
  "$mod_root/etc/apache2/custom.d" "$mod_root/etc/modsecurity" "$mod_root/etc/logrotate.d" \
  "$mod_root/var/log/lyquix" "$work/mod-backup"
chmod 700 "$mod_root/etc/logrotate.d" "$mod_root/var/log/lyquix"
printf 'SecRuleEngine DetectionOnly\n' >"$mod_root/etc/modsecurity/modsecurity.conf-recommended"
printf 'PREVIOUS security2\n' >"$mod_root/etc/apache2/mods-available/security2.conf"
printf 'PREVIOUS base\n' >"$mod_root/etc/modsecurity/modsecurity.conf"
cat >"$mod_root/usr/local/sbin/apache-bad-bot-blocker.sh" <<EOF
#!/usr/bin/env bash
printf 'bad-bot\n' >>"$mod_log"
[[ "\${FAKE_BAD_BOT_RC:-0}" == 0 ]] || exit "\$FAKE_BAD_BOT_RC"
printf 'Include "%s"\n' "$mod_root/etc/apache2/custom.d/apache-bad-bot-blocker.conf" \
  >"$mod_root/etc/apache2/custom.d/apache-bad-bot-blocker.conf"
EOF
chmod +x "$mod_root/usr/local/sbin/apache-bad-bot-blocker.sh"

run_modsec() { # run_modsec FUNCTION [MODE]
  local fn=$1 mode=${2:-}
  (
    export PATH="$stubs:$PATH" FAKE_LOG="$mod_log" FAKE_STATE="$mod_state" TMPDIR="$work/tmp" ENGINE_DRY_RUN=1
    export MODSEC_CONF_DIR="$mod_root/etc/modsecurity"
    export MODSEC_APACHE_MODS_DIR="$mod_root/etc/apache2/mods-available"
    export MODSEC_LOGROTATE_DIR="$mod_root/etc/logrotate.d"
    export MODSEC_LOG_DIR="$mod_root/var/log/lyquix"
    export MODSEC_BAD_BOT_SCRIPT="$mod_root/usr/local/sbin/apache-bad-bot-blocker.sh"
    export MODSEC_BAD_BOT_INCLUDE="$mod_root/etc/apache2/custom.d/apache-bad-bot-blocker.conf"
    export MODSEC_OWNER="$me" MODSEC_GROUP="$grp"
    . scripts/lib/24.04/shared/common.sh
    . scripts/lib/24.04/shared/engine.sh
    . scripts/lib/24.04/setup/modsecurity.sh
    warn_later() { printf 'warn: %s\n' "$*" >>"$mod_log"; }
    download_verified() {
      printf '%s %s\n' "$1" "$3" >>"$mod_dl"
      case "$1" in
        *wordpress-rule-exclusions*) cp "$mod_archives/v1.2.0.tar.gz" "$2" ;;
        *) cp "$mod_archives/coreruleset-4.31.0-minimal.tar.gz" "$2" ;;
      esac
    }
    "$fn" ${mode:+"$mode"}
  )
}

# Check on the seeded tree reports drift without downloading or changing anything.
: >"$mod_dl"; : >"$mod_log"
check_out=$(run_modsec modsecurity_check 2>&1) || fail "modsecurity_check failed: $check_out"
assert_contains "$check_out" 'Modsecurity check: outdated'
assert_contains "$check_out" "Modsecurity check: missing $mod_root/etc/modsecurity/rules"
assert_eq '' "$(<"$mod_dl")" "modsecurity_check downloaded files"
assert_eq 'PREVIOUS base' "$(<"$mod_root/etc/modsecurity/modsecurity.conf")" "modsecurity_check changed a file"
assert_not_contains "$(<"$mod_log")" 'apachectl'

# Fresh apply installs pinned CRS/plugin, config files via the engine, validates, reloads and runs the bad-bot hook.
: >"$mod_dl"; : >"$mod_log"; : >"$mod_state/configtest-count"
fresh_rc=0
run_modsec_apply() { # run_modsec_apply [FUNCTION]
  local fn=${1:-modsecurity_apply_fresh}
  (
    export PATH="$stubs:$PATH" FAKE_LOG="$mod_log" FAKE_STATE="$mod_state" TMPDIR="$work/tmp"
    export MODSEC_CONF_DIR="$mod_root/etc/modsecurity"
    export MODSEC_APACHE_MODS_DIR="$mod_root/etc/apache2/mods-available"
    export MODSEC_LOGROTATE_DIR="$mod_root/etc/logrotate.d"
    export MODSEC_LOG_DIR="$mod_root/var/log/lyquix"
    export MODSEC_BAD_BOT_SCRIPT="$mod_root/usr/local/sbin/apache-bad-bot-blocker.sh"
    export MODSEC_BAD_BOT_INCLUDE="$mod_root/etc/apache2/custom.d/apache-bad-bot-blocker.conf"
    export MODSEC_OWNER="$me" MODSEC_GROUP="$grp" ENGINE_DRY_RUN=0
    . scripts/lib/24.04/shared/common.sh
    . scripts/lib/24.04/shared/engine.sh
    . scripts/lib/24.04/setup/modsecurity.sh
    warn_later() { printf 'warn: %s\n' "$*" >>"$mod_log"; }
    download_verified() {
      printf '%s %s\n' "$1" "$3" >>"$mod_dl"
      case "$1" in
        *wordpress-rule-exclusions*) cp "$mod_archives/v1.2.0.tar.gz" "$2" ;;
        *) cp "$mod_archives/coreruleset-4.31.0-minimal.tar.gz" "$2" ;;
      esac
    }
    engine_init 0 "$work/mod-backup" || exit 1
    "$fn"
  )
}
fresh_out=$(run_modsec_apply 2>&1) || fresh_rc=$?
[[ $fresh_rc -eq 0 ]] || fail "modsecurity_apply_fresh failed: $fresh_out"
assert_file_mode "$mod_root/var/log/lyquix" 750
assert_file_mode "$mod_root/etc/logrotate.d" 755
assert_contains "$(<"$mod_dl")" 'coreruleset-4.31.0-minimal.tar.gz 70e8c32ea5b57962a9081c74b738a498dcd299b1fc32099de6444b8ca5cdd8f5'
assert_contains "$(<"$mod_dl")" 'v1.2.0.tar.gz 8a1fc80dcf6030b13f856dcaa72dcac898b4375fe5a41689ed96d6e895929439'
[[ -f "$mod_root/etc/modsecurity/rules/REQUEST-901-INITIALIZATION.conf" ]] || fail "CRS rules not installed"
assert_eq '# crs setup' "$(<"$mod_root/etc/modsecurity/owasp-crs-setup.conf")" "CRS setup not installed"
assert_eq 'wp config' "$(<"$mod_root/etc/modsecurity/plugins/wordpress-rule-exclusions-config.conf")" "plugin config missing"
assert_eq 'wp before' "$(<"$mod_root/etc/modsecurity/plugins/wordpress-rule-exclusions-before.conf")" "plugin before missing"
assert_eq 'PREVIOUS security2' "$(<"$mod_root/etc/apache2/mods-available/security2.conf.orig")" "security2 backup"
assert_eq 'PREVIOUS base' "$(<"$mod_root/etc/modsecurity/modsecurity.conf.orig")" "modsecurity.conf backup"
assert_eq 'SecRuleEngine DetectionOnly' "$(<"$mod_root/etc/modsecurity/modsecurity.conf")" "recommended base not installed"
grep -qxF 'SecRuleEngine On' "$mod_root/etc/modsecurity/lyquix.conf" || fail "global engine not On"
assert_contains "$(<"$mod_root/etc/modsecurity/lyquix.conf")" 'SecRequestBodyLimit 67108864'
sec2=$(<"$mod_root/etc/apache2/mods-available/security2.conf")
assert_contains "$sec2" "Include $mod_root/etc/modsecurity/modsecurity.conf"
assert_contains "$sec2" "Include $mod_root/etc/modsecurity/lyquix.conf"
assert_contains "$sec2" "IncludeOptional $mod_root/etc/modsecurity/owasp-crs-setup.conf"
assert_contains "$sec2" "IncludeOptional $mod_root/etc/modsecurity/rules/*.conf"
assert_eq $'owasp-crs-setup.conf\nplugins/*-config.conf\nplugins/*-before.conf\nrules/*.conf\nplugins/*-after.conf' \
  "$(grep -o 'IncludeOptional .*' <<<"$sec2" | sed "s#IncludeOptional $mod_root/etc/modsecurity/##")" "CRS include order"
assert_contains "$(<"$mod_root/etc/modsecurity/lyquix-nonprod.conf")" 'SecRuleEngine On'
assert_contains "$(<"$mod_root/etc/logrotate.d/apache-bad-bot-blocker")" '/var/log/lyquix/apache-bad-bot-blocker.log'
assert_contains "$(<"$mod_log")" 'bad-bot'
assert_contains "$(<"$mod_log")" 'apachectl configtest'
assert_contains "$(<"$mod_log")" 'systemctl reload apache2'
[[ "$(grep -n 'apachectl configtest' "$mod_log" | head -1 | cut -d: -f1)" -lt "$(grep -n 'systemctl reload apache2' "$mod_log" | tail -1 | cut -d: -f1)" ]] \
  || fail "ModSecurity reloaded before configtest"
# A clean check after fresh apply reports no ModSecurity drift.
: >"$mod_log"
clean_out=$(run_modsec modsecurity_check 2>&1) || fail "clean modsecurity_check failed: $clean_out"
assert_eq '' "$clean_out" "clean modsecurity_check reported drift"

# Update apply with unchanged configuration refreshes pinned assets and runs the bad-bot hook but does not
# revalidate/reload Apache.
: >"$mod_log"; : >"$mod_dl"; : >"$mod_state/configtest-count"
run_modsec_apply modsecurity_apply >/dev/null || fail "idempotent modsecurity_apply failed"
assert_not_contains "$(<"$mod_log")" 'apachectl configtest'
assert_not_contains "$(<"$mod_log")" 'systemctl reload apache2'
assert_eq '' "$(<"$mod_dl")" "unchanged ModSecurity update downloaded CRS/plugin again"

# Idempotent rerun keeps the original .orig backup.
run_modsec_apply >/dev/null || fail "second modsecurity_apply_fresh failed"
assert_eq 'PREVIOUS base' "$(<"$mod_root/etc/modsecurity/modsecurity.conf.orig")" "modsecurity .orig clobbered"

# Invalid nonprod engine value is rejected without writing the file.
rm -f "$mod_root/etc/modsecurity/lyquix-nonprod.conf"
if ( . scripts/lib/24.04/shared/common.sh; . scripts/lib/24.04/shared/engine.sh; MODSEC_CONF_DIR="$mod_root/etc/modsecurity" MODSEC_OWNER="$me" MODSEC_GROUP="$grp" MODSEC_NONPROD_ENGINE=Off; \
  . scripts/lib/24.04/setup/modsecurity.sh; modsecurity_apply_nonprod_engine ) >"$work/nonprod.out" 2>&1; then
  fail "invalid MODSEC_NONPROD_ENGINE accepted"
fi
assert_contains "$(<"$work/nonprod.out")" 'MODSEC_NONPROD_ENGINE must be On or DetectionOnly'

# A rejected configuration rolls the previous files back, retries, reloads the old config and warns.
printf 'OLD security2\n' >"$mod_root/etc/apache2/mods-available/security2.conf.orig"
printf 'OLD base\n' >"$mod_root/etc/modsecurity/modsecurity.conf.orig"
printf 'PREVIOUS security2\n' >"$mod_root/etc/apache2/mods-available/security2.conf"
printf 'PREVIOUS base\n' >"$mod_root/etc/modsecurity/modsecurity.conf"
printf 'PREVIOUS lyquix\n' >"$mod_root/etc/modsecurity/lyquix.conf"
rm -f "$mod_root/etc/modsecurity/lyquix.conf.orig"
: >"$mod_log"; : >"$mod_dl"; : >"$mod_state/configtest-count"
rollback_rc=0
FAKE_CONFIGTEST='fail ok' run_modsec_apply >"$work/mod-rollback.out" 2>&1 || rollback_rc=$?
[[ $rollback_rc -eq 0 ]] || fail "rollback run failed: $(<"$work/mod-rollback.out")"
assert_eq 'OLD security2' "$(<"$mod_root/etc/apache2/mods-available/security2.conf")" "security2 restored from .orig"
assert_eq 'OLD base' "$(<"$mod_root/etc/modsecurity/modsecurity.conf")" "modsecurity.conf restored from .orig"
[[ ! -e "$mod_root/etc/modsecurity/lyquix.conf" ]] || fail "lyquix.conf kept without .orig"
assert_eq 2 "$(grep -c '^apachectl configtest' "$mod_log")" "configtest not retried after rollback"
assert_contains "$(<"$mod_log")" 'warn: Apache rejected the new ModSecurity configuration; the previous ModSecurity files were restored'
assert_eq 1 "$(grep -c '^systemctl reload apache2' "$mod_log")" "reload count after rollback"

# If the restored config is also rejected the module fails and does not reload.
printf 'OLD security2\n' >"$mod_root/etc/apache2/mods-available/security2.conf.orig"
printf 'OLD base\n' >"$mod_root/etc/modsecurity/modsecurity.conf.orig"
printf 'PREVIOUS security2\n' >"$mod_root/etc/apache2/mods-available/security2.conf"
printf 'PREVIOUS base\n' >"$mod_root/etc/modsecurity/modsecurity.conf"
: >"$mod_log"; : >"$mod_dl"; : >"$mod_state/configtest-count"
fail_rc=0
FAKE_CONFIGTEST='fail fail' run_modsec_apply >"$work/mod-double-fail.out" 2>&1 || fail_rc=$?
[[ $fail_rc -ne 0 ]] || fail "rejected configuration was accepted after rollback"
assert_contains "$(<"$work/mod-double-fail.out")" 'Apache rejects the configuration even after restoring the previous ModSecurity files'
assert_not_contains "$(<"$mod_log")" 'systemctl reload apache2'

# Missing recommended config is fatal.
mv "$mod_root/etc/modsecurity/modsecurity.conf-recommended" "$mod_root/etc/modsecurity/modsecurity.conf-recommended.save"
: >"$mod_dl"; : >"$mod_log"; : >"$mod_state/configtest-count"
if run_modsec_apply >"$work/mod-missing.out" 2>&1; then fail "missing recommended config accepted"; fi
mv "$mod_root/etc/modsecurity/modsecurity.conf-recommended.save" "$mod_root/etc/modsecurity/modsecurity.conf-recommended"

# A bad-bot hook failure is a warning, not a fatal error.
: >"$mod_dl"; : >"$mod_log"; : >"$mod_state/configtest-count"
bad_bot_rc=0
FAKE_BAD_BOT_RC=1 run_modsec_apply >"$work/mod-bad-bot.out" 2>&1 || bad_bot_rc=$?
[[ $bad_bot_rc -eq 0 ]] || fail "bad-bot hook failure aborted ModSecurity setup"
assert_contains "$(<"$mod_log")" "warn: bad-bot blocker failed, see $mod_root/var/log/lyquix/apache-bad-bot-blocker.log"

# Template-managed ModSecurity configs list extra lines in check and prompt keep/discard on update.
printf '\n# operator extra nonprod\n' >>"$mod_root/etc/modsecurity/lyquix-nonprod.conf"
printf '\n# operator extra security2\n' >>"$mod_root/etc/apache2/mods-available/security2.conf"
printf '\n# operator extra lyquix\n' >>"$mod_root/etc/modsecurity/lyquix.conf"
printf '\n# operator extra logrotate\n' >>"$mod_root/etc/logrotate.d/apache-bad-bot-blocker"
: >"$mod_dl"; : >"$mod_log"; : >"$mod_state/configtest-count"
extra_check=$(run_modsec modsecurity_check 2>&1) || fail "modsecurity extra check failed: $extra_check"
for spec in \
  "nonprod:$mod_root/etc/modsecurity/lyquix-nonprod.conf:operator extra nonprod" \
  "security2:$mod_root/etc/apache2/mods-available/security2.conf:operator extra security2" \
  "lyquix:$mod_root/etc/modsecurity/lyquix.conf:operator extra lyquix" \
  "logrotate:$mod_root/etc/logrotate.d/apache-bad-bot-blocker:operator extra logrotate"; do
  IFS=: read -r label path needle <<<"$spec"
  assert_contains "$extra_check" "Extra lines in $path:"
  assert_contains "$extra_check" "$needle"
done
assert_contains "$(<"$mod_root/etc/modsecurity/lyquix.conf")" 'operator extra lyquix'
assert_contains "$(<"$mod_root/etc/apache2/mods-available/security2.conf")" 'operator extra security2'
assert_contains "$(<"$mod_root/etc/modsecurity/lyquix-nonprod.conf")" 'operator extra nonprod'
assert_contains "$(<"$mod_root/etc/logrotate.d/apache-bad-bot-blocker")" 'operator extra logrotate'
# discard removes all four extras
: >"$mod_dl"; : >"$mod_log"; : >"$mod_state/configtest-count"
extra_discard_rc=0
printf 'discard\ndiscard\ndiscard\ndiscard\n' | run_modsec_apply modsecurity_apply \
  >"$work/mod-extra-discard.out" 2>&1 || extra_discard_rc=$?
[[ $extra_discard_rc -eq 0 ]] || fail "ModSecurity extra discard failed: $(<"$work/mod-extra-discard.out")"
assert_not_contains "$(<"$mod_root/etc/modsecurity/lyquix.conf")" 'operator extra lyquix'
assert_not_contains "$(<"$mod_root/etc/apache2/mods-available/security2.conf")" 'operator extra security2'
assert_not_contains "$(<"$mod_root/etc/modsecurity/lyquix-nonprod.conf")" 'operator extra nonprod'
assert_not_contains "$(<"$mod_root/etc/logrotate.d/apache-bad-bot-blocker")" 'operator extra logrotate'
# keep preserves one extra line
printf '# operator kept extra\n' >>"$mod_root/etc/modsecurity/lyquix.conf"
: >"$mod_dl"; : >"$mod_log"; : >"$mod_state/configtest-count"
extra_keep_rc=0
printf 'keep\n' | run_modsec_apply modsecurity_apply >"$work/mod-extra-keep.out" 2>&1 || extra_keep_rc=$?
[[ $extra_keep_rc -eq 0 ]] || fail "ModSecurity extra keep failed: $(<"$work/mod-extra-keep.out")"
assert_contains "$(<"$mod_root/etc/modsecurity/lyquix.conf")" 'operator kept extra'
sed -i '/^# operator kept extra$/d' "$mod_root/etc/modsecurity/lyquix.conf"

# I3: update preserves the operator's staging/development engine (the README observation window) and
# check does not call it drift; an unrecognised live value falls back to On.
nonprod_conf="$mod_root/etc/modsecurity/lyquix-nonprod.conf"
for engine in DetectionOnly Off; do
  sed -i "s/^\([[:space:]]*SecRuleEngine\) .*\$/\1 $engine/" "$nonprod_conf"
  : >"$mod_dl"; : >"$mod_log"; : >"$mod_state/configtest-count"
  engine_check=$(run_modsec modsecurity_check 2>&1) || fail "modsecurity_check with $engine failed: $engine_check"
  assert_not_contains "$engine_check" "Modsecurity check: outdated $nonprod_conf"
  run_modsec_apply modsecurity_apply >/dev/null 2>&1 || fail "update with live nonprod $engine failed"
  assert_contains "$(<"$nonprod_conf")" "SecRuleEngine $engine"
done
sed -i 's/^\([[:space:]]*SecRuleEngine\) .*$/\1 Bogus/' "$nonprod_conf"
run_modsec_apply modsecurity_apply >/dev/null 2>&1 || fail "update with invalid live nonprod value failed"
assert_contains "$(<"$nonprod_conf")" 'SecRuleEngine On'
# Update validates and reloads Apache when only nonprod attributes, plugin or CRS content changed.
sed -i 's/^\([[:space:]]*SecRuleEngine\) .*$/\1 DetectionOnly/' "$nonprod_conf"
chmod 600 "$nonprod_conf"
: >"$mod_dl"; : >"$mod_log"; : >"$mod_state/configtest-count"
run_modsec_apply modsecurity_apply >/dev/null 2>&1 || fail "nonprod change apply failed"
assert_contains "$(<"$mod_log")" 'apachectl configtest'
assert_contains "$(<"$mod_log")" 'systemctl reload apache2'
assert_contains "$(<"$nonprod_conf")" 'SecRuleEngine DetectionOnly'
sed -i 's/^\([[:space:]]*SecRuleEngine\) .*$/\1 On/' "$nonprod_conf"

printf 'tampered plugin\n' >"$mod_root/etc/modsecurity/plugins/wordpress-rule-exclusions-before.conf"
: >"$mod_dl"; : >"$mod_log"; : >"$mod_state/configtest-count"
run_modsec_apply modsecurity_apply >/dev/null 2>&1 || fail "plugin change apply failed"
assert_contains "$(<"$mod_log")" 'apachectl configtest'
assert_contains "$(<"$mod_log")" 'systemctl reload apache2'
assert_eq 'wp before' "$(<"$mod_root/etc/modsecurity/plugins/wordpress-rule-exclusions-before.conf")" "plugin file not restored"

printf '# rogue rule\n' >"$mod_root/etc/modsecurity/rules/REQUEST-999-ROGUE.conf"
: >"$mod_dl"; : >"$mod_log"; : >"$mod_state/configtest-count"
run_modsec_apply modsecurity_apply >/dev/null 2>&1 || fail "CRS change apply failed"
assert_contains "$(<"$mod_log")" 'apachectl configtest'
assert_contains "$(<"$mod_log")" 'systemctl reload apache2'
[[ ! -e "$mod_root/etc/modsecurity/rules/REQUEST-999-ROGUE.conf" ]] || fail "rogue CRS rule left behind"

# An unchanged update rerun skips validation and reload.
: >"$mod_dl"; : >"$mod_log"; : >"$mod_state/configtest-count"
run_modsec_apply modsecurity_apply >/dev/null 2>&1 || fail "unchanged update apply failed"
assert_not_contains "$(<"$mod_log")" 'apachectl configtest'
assert_not_contains "$(<"$mod_log")" 'systemctl reload apache2'

# Update rollback restores the pre-update managed files (not stock .orig copies) before retrying configtest.
printf 'STOCK_SECURITY2_ORIG\n' >"$mod_root/etc/apache2/mods-available/security2.conf.orig"
printf 'STOCK_MODSEC_ORIG\n' >"$mod_root/etc/modsecurity/modsecurity.conf.orig"
printf 'PREUPDATE_BASE\n' >"$mod_root/etc/modsecurity/modsecurity.conf"
cp "$mod_root/etc/apache2/mods-available/security2.conf" "$work/pre-update-security2"
sed -i 's/^\tSecDataDir/    SecDataDir/' "$work/pre-update-security2"
cp "$work/pre-update-security2" "$mod_root/etc/apache2/mods-available/security2.conf"
cp "$mod_root/etc/modsecurity/lyquix.conf" "$work/pre-update-lyquix"
sed -i 's/^SecRequestBodyLimit 67108864$/SecRequestBodyLimit 33554432/' "$work/pre-update-lyquix"
cp "$work/pre-update-lyquix" "$mod_root/etc/modsecurity/lyquix.conf"
printf '<IfModule security2_module>\n\tSecRuleEngine DetectionOnly\n</IfModule>\n' \
  >"$mod_root/etc/modsecurity/lyquix-nonprod.conf"
printf 'PREUPDATE_PLUGIN_BEFORE\n' >"$mod_root/etc/modsecurity/plugins/wordpress-rule-exclusions-before.conf"
printf 'PREUPDATE_CRS_SETUP\n' >"$mod_root/etc/modsecurity/owasp-crs-setup.conf"
: >"$mod_dl"; : >"$mod_log"; : >"$mod_state/configtest-count"
mod_rb_rc=0
FAKE_CONFIGTEST='fail ok' run_modsec_apply modsecurity_apply >"$work/mod-update-rollback.out" 2>&1 || mod_rb_rc=$?
[[ $mod_rb_rc -eq 0 ]] || fail "update rollback run failed: $(<"$work/mod-update-rollback.out")"
assert_eq 2 "$(grep -c '^apachectl configtest' "$mod_log")" "update rollback configtest count"
assert_eq 1 "$(grep -c '^systemctl reload apache2' "$mod_log")" "update rollback reload count"
assert_contains "$(<"$mod_log")" 'warn: Apache rejected the new ModSecurity configuration'
assert_exit_code 0 cmp -s "$work/pre-update-security2" "$mod_root/etc/apache2/mods-available/security2.conf"
assert_exit_code 0 cmp -s "$work/pre-update-lyquix" "$mod_root/etc/modsecurity/lyquix.conf"
assert_eq 'PREUPDATE_BASE' "$(<"$mod_root/etc/modsecurity/modsecurity.conf")" "pre-update base not restored"
assert_eq '<IfModule security2_module>' "$(head -n1 "$mod_root/etc/modsecurity/lyquix-nonprod.conf")" "pre-update nonprod not restored"
assert_contains "$(<"$mod_root/etc/modsecurity/lyquix-nonprod.conf")" 'SecRuleEngine DetectionOnly'
assert_eq 'PREUPDATE_PLUGIN_BEFORE' "$(<"$mod_root/etc/modsecurity/plugins/wordpress-rule-exclusions-before.conf")" "pre-update plugin not restored"
assert_eq 'PREUPDATE_CRS_SETUP' "$(<"$mod_root/etc/modsecurity/owasp-crs-setup.conf")" "pre-update CRS setup not restored"
assert_eq 'STOCK_SECURITY2_ORIG' "$(<"$mod_root/etc/apache2/mods-available/security2.conf.orig")" ".orig clobbered on update"
assert_eq 'STOCK_MODSEC_ORIG' "$(<"$mod_root/etc/modsecurity/modsecurity.conf.orig")" ".orig clobbered on update"
# A restored configuration that still fails reports failure and restores the pre-update files.
: >"$mod_dl"; : >"$mod_log"; : >"$mod_state/configtest-count"
mod_rb_fail_rc=0
FAKE_CONFIGTEST='fail fail' run_modsec_apply modsecurity_apply >"$work/mod-update-rollback-fail.out" 2>&1 || mod_rb_fail_rc=$?
[[ $mod_rb_fail_rc -ne 0 ]] || fail "update rollback accepted an invalid restored configuration"
assert_contains "$(<"$work/mod-update-rollback-fail.out")" 'Apache rejects the configuration even after restoring the previous ModSecurity files'
assert_not_contains "$(<"$mod_log")" 'systemctl reload apache2'
assert_exit_code 0 cmp -s "$work/pre-update-security2" "$mod_root/etc/apache2/mods-available/security2.conf"
assert_exit_code 0 cmp -s "$work/pre-update-lyquix" "$mod_root/etc/modsecurity/lyquix.conf"

# ---------------------------------------------------------------------------
# Security module: tailnet check/repair without re-enrollment, sshd, firewall, fail2ban
# ---------------------------------------------------------------------------
sec_root="$work/sec-root"; sec_log="$work/sec.log"; sec_state="$work/sec-state"
# Keep the live-table comparison hermetic: tests opt in with a fake iptables-save.
export SECURITY_IPTABLES_SAVE="$work/no-iptables-save" SECURITY_IP6TABLES_SAVE="$work/no-ip6tables-save"
mkdir -p "$sec_root/etc/ssh/sshd_config.d" "$sec_root/etc/lyquix" "$sec_root/etc/ImageMagick-6" \
  "$sec_root/etc/iptables" "$sec_root/etc/fail2ban" "$sec_root/lib" "$sec_state"
printf 'PolicyStock\n' >"$sec_root/etc/ImageMagick-6/policy.xml"
printf '#X11Forwarding yes\n#AllowAgentForwarding yes\nPort 22\n' >"$sec_root/etc/ssh/sshd_config"
chmod 644 "$sec_root/etc/ssh/sshd_config"
printf 'Match User ops\n    PasswordAuthentication no\n' >"$sec_root/etc/ssh/sshd_config.d/60-lyquix.conf"
printf -- '-A INPUT -s 192.0.2.0/24 -p tcp --dport 22 -i tailscale0 -j ACCEPT\n' >"$sec_root/etc/iptables/rules.v4"
printf -- '-A INPUT -s 2001:db8::/48 -p tcp --dport 22 -i tailscale0 -j ACCEPT\n' >"$sec_root/etc/iptables/rules.v6"
cat >"$sec_root/lib/firewall.sh" <<EOF
firewall_setup() {
  printf 'firewall_setup mode=%s udp=%s\n' "\$FIREWALL_MODE" "\${FIREWALL_TAILSCALE_UDP-unset}" >>"$sec_log"
  [[ "\${FAKE_FIREWALL_DECLINE:-0}" != 1 ]] || return 1
  # Record that the real module owns the lockout confirmation gate.
  if [[ "\$FIREWALL_MODE" == tailnet && "\${FAKE_FIREWALL_CONFIRM:-1}" == 1 ]]; then
    ask_yes_no "Confirm tailnet SSH and console access?" n || return 1
  fi
  return 0
}
firewall_fail2ban_ignoreip() {
  if [[ "\$FIREWALL_MODE" == public ]]; then
    printf 'ignoreip = 127.0.0.1/8 ::1\n'
  else
    printf 'ignoreip = 127.0.0.1/8 ::1 %s %s\n' "\$TAILNET_CIDR4" "\$TAILNET_CIDR6"
  fi
}
firewall_render_rules() {
  local file=\$1 fam=\$2 cidr=\${3:-}
  if [[ "\$FIREWALL_MODE" == tailnet ]]; then
    printf -- '-A INPUT -s %s -p tcp --dport 22 -i tailscale0 -j ACCEPT\n' "\$cidr" >"\$file"
    if [[ "\$fam" == 4 && "\${FIREWALL_TAILSCALE_UDP:-0}" == 1 ]]; then
      printf -- '-A INPUT -p udp --dport 41641 -j ACCEPT\n' >>"\$file"
    fi
  else
    printf -- '-A INPUT -p tcp --dport 22 -j ACCEPT\n' >"\$file"
  fi
}
EOF
# Seed persisted rules matching the stub renderer for a clean firewall check.
printf -- '-A INPUT -s 192.0.2.0/24 -p tcp --dport 22 -i tailscale0 -j ACCEPT\n' >"$sec_root/etc/iptables/rules.v4"
printf -- '-A INPUT -s 2001:db8::/48 -p tcp --dport 22 -i tailscale0 -j ACCEPT\n' >"$sec_root/etc/iptables/rules.v6"
chmod 600 "$sec_root/etc/iptables/rules.v4" "$sec_root/etc/iptables/rules.v6"
chmod 600 "$sec_root/etc/lyquix/setup.env" 2>/dev/null || true

run_sec() { # run_sec FUNCTION [ARGS...]
  local fn=$1; shift
  (
    export PATH="$stubs:$PATH" FAKE_LOG="$sec_log" FAKE_STATE="$sec_state" TMPDIR="$work/tmp"
    . scripts/lib/24.04/shared/common.sh
    . scripts/lib/24.04/shared/engine.sh
    . scripts/lib/24.04/shared/release.sh
    export TEMPLATE_DIR="$PWD/templates/24.04"
    export IMAGEMAGICK_POLICY="$sec_root/etc/ImageMagick-6/policy.xml" PHP_VERSION=8.3
    export SECURITY_OWNER="$me" SECURITY_GROUP="$grp"
    export SECURITY_SSHD_CONFIG="$sec_root/etc/ssh/sshd_config"
    export SECURITY_SSHD_ORIG="$sec_root/etc/ssh/sshd_config.orig"
    export SECURITY_SSHD_DROPIN_DIR="$sec_root/etc/ssh/sshd_config.d"
    export SECURITY_TAILNET_ENV_FILE="$sec_root/etc/lyquix/tailnet.env"
    export TAILNET_ENV_FILE="$SECURITY_TAILNET_ENV_FILE"
    export SECURITY_SETUP_ENV_FILE="$sec_root/etc/lyquix/setup.env"
    export SECURITY_TAILNET_LIB="$PWD/scripts/lib/24.04/setup/tailnet.sh"
    export SECURITY_FIREWALL_LIB="$sec_root/lib/firewall.sh"
    export FIREWALL_RULES_DIR="$sec_root/etc/iptables" FIREWALL_WORK_DIR="$sec_root/fw"
    export SECURITY_FAIL2BAN_JAIL="$sec_root/etc/fail2ban/jail.local"
    export SECURITY_IPTABLES_DIR="$sec_root/etc/iptables"
    export ENGINE_DRY_RUN=1
    . scripts/lib/24.04/setup/security.sh
    warn_later() { printf 'warn: %s\n' "$*" >>"$sec_log"; }
    "$fn" "$@"
  )
}

# Tailnet mode: check verifies tailscale status and live CIDRs, reports missing tailnet.env, never re-enrolls.
printf 'SETUP_VERSION=6.0.0\nCONFIGURE_WORDPRESS=1\nMYSQL_MODE=local\nUSE_TAILNET=1\nDEPLOY_ENABLED=0\n' \
  >"$sec_root/etc/lyquix/setup.env"
chmod 600 "$sec_root/etc/lyquix/setup.env"
rm -f "$sec_root/etc/lyquix/tailnet.env"
: >"$sec_log"; : >"$sec_state/configtest-count"
tail_check=$(run_sec security_check 2>&1) || fail "security_check tailnet failed: $tail_check"
assert_contains "$tail_check" "Security check: missing $sec_root/etc/lyquix/tailnet.env"
assert_contains "$tail_check" "Security check: outdated $sec_root/etc/ssh/sshd_config"
assert_contains "$(<"$sec_log")" 'tailscale status'
assert_not_contains "$(<"$sec_log")" 'tailscale up'
[[ ! -e "$sec_root/etc/lyquix/tailnet.env" ]] || fail "security_check created tailnet.env"

# A failed tailscale status is reported as drift and never triggers a join or env write.
: >"$sec_log"; : >"$sec_state/configtest-count"
status_check=$(FAKE_TAILSCALE_STATUS_RC=1 run_sec security_check 2>&1) || fail "security_check failed status failed: $status_check"
assert_contains "$status_check" 'Security check: tailscale status failed'
assert_not_contains "$(<"$sec_log")" 'tailscale up'
[[ ! -e "$sec_root/etc/lyquix/tailnet.env" ]] || fail "failed status check created tailnet.env"

# Tailnet apply repairs tailnet.env from verified live facts, never calls tailscale up, and writes the jail ignoreip.
: >"$sec_log"; : >"$sec_state/configtest-count"
rm -rf "$work/sec-backup"
apply_tailnet() {
  (
    export PATH="$stubs:$PATH" FAKE_LOG="$sec_log" FAKE_STATE="$sec_state" TMPDIR="$work/tmp"
    . scripts/lib/24.04/shared/common.sh
    . scripts/lib/24.04/shared/engine.sh
    . scripts/lib/24.04/shared/release.sh
    export TEMPLATE_DIR="$PWD/templates/24.04"
    export IMAGEMAGICK_POLICY="$sec_root/etc/ImageMagick-6/policy.xml" PHP_VERSION=8.3
    export SECURITY_OWNER="$me" SECURITY_GROUP="$grp"
    export SECURITY_SSHD_CONFIG="$sec_root/etc/ssh/sshd_config"
    export SECURITY_SSHD_ORIG="$sec_root/etc/ssh/sshd_config.orig"
    export SECURITY_SSHD_DROPIN_DIR="$sec_root/etc/ssh/sshd_config.d"
    export SECURITY_TAILNET_ENV_FILE="$sec_root/etc/lyquix/tailnet.env"
    export TAILNET_ENV_FILE="$SECURITY_TAILNET_ENV_FILE"
    export SECURITY_SETUP_ENV_FILE="$sec_root/etc/lyquix/setup.env"
    export SECURITY_TAILNET_LIB="$PWD/scripts/lib/24.04/setup/tailnet.sh"
    export SECURITY_FIREWALL_LIB="$sec_root/lib/firewall.sh"
    export FIREWALL_RULES_DIR="$sec_root/etc/iptables" FIREWALL_WORK_DIR="$sec_root/fw"
    export SECURITY_FAIL2BAN_JAIL="$sec_root/etc/fail2ban/jail.local"
    export SECURITY_IPTABLES_DIR="$sec_root/etc/iptables"
    export ENGINE_DRY_RUN=0
    . scripts/lib/24.04/setup/security.sh
    warn_later() { printf 'warn: %s\n' "$*" >>"$sec_log"; }
    engine_init 0 "$work/sec-backup" || exit 1
    security_apply
  )
}
: >"$sec_log"; : >"$sec_state/configtest-count"
printf 'discard\ny\n' >"$work/sec-yes"
printf -- '# drift\n' >>"$sec_root/etc/iptables/rules.v4"
tail_rc=0
FAKE_FIREWALL_CONFIRM=1 apply_tailnet <"$work/sec-yes" >"$work/sec-tail-apply.out" 2>&1 || tail_rc=$?
[[ $tail_rc -eq 0 ]] || fail "security_apply tailnet failed: $(<"$work/sec-tail-apply.out")"
assert_eq $'# Managed by lamp-ubuntu.sh\nTAILNET_CIDR4="192.0.2.0/24"\nTAILNET_CIDR6="2001:db8::/48"\nTAILNET_USER="ops"' \
  "$(<"$sec_root/etc/lyquix/tailnet.env")" "tailnet.env not repaired from live facts"
assert_file_mode "$sec_root/etc/lyquix/tailnet.env" 644
assert_contains "$(<"$sec_log")" 'tailscale status'
assert_not_contains "$(<"$sec_log")" 'tailscale up'
assert_not_contains "$(<"$sec_log")" 'auth-key'
assert_contains "$(<"$sec_log")" "sshd -t -f $sec_root/etc/ssh/sshd_config"
assert_contains "$(<"$sec_log")" 'systemctl reload ssh'
assert_contains "$(<"$sec_log")" 'firewall_setup mode=tailnet udp=0'
assert_contains "$(<"$sec_root/etc/fail2ban/jail.local")" 'ignoreip = 127.0.0.1/8 ::1 192.0.2.0/24 2001:db8::/48'
assert_contains "$(<"$sec_root/etc/ssh/sshd_config")" 'AllowAgentForwarding no'
assert_contains "$(<"$sec_root/etc/ssh/sshd_config")" 'X11Forwarding no'
assert_contains "$(<"$sec_root/etc/ssh/sshd_config.orig")" '#X11Forwarding yes'
assert_eq 'PolicyStock' "$(<"$sec_root/etc/ImageMagick-6/policy.xml.orig")" "ImageMagick original backup"
assert_contains "$(<"$sec_root/etc/ImageMagick-6/policy.xml")" '<policy domain="coder" rights="none" pattern="*"/>'
# After repair, check reports no tailnet.env drift or tailnet status problems.
: >"$sec_log"; : >"$sec_state/configtest-count"
clean_tail=$(run_sec security_check 2>&1) || fail "clean tailnet security_check failed: $clean_tail"
assert_not_contains "$clean_tail" "Security check: missing $sec_root/etc/lyquix/tailnet.env"
assert_not_contains "$clean_tail" 'TAILNET_CIDR4='
assert_not_contains "$clean_tail" "Security check: outdated $sec_root/etc/ssh/sshd_config"

# Public mode: fail2ban ignores only loopback, stale tailnet.env is reported and removed, public SSH warning preserved.
rm -f "$sec_root/etc/lyquix/tailnet.env"
printf 'SETUP_VERSION=6.0.0\nCONFIGURE_WORDPRESS=1\nMYSQL_MODE=local\nUSE_TAILNET=0\nDEPLOY_ENABLED=0\n' \
  >"$sec_root/etc/lyquix/setup.env"
chmod 600 "$sec_root/etc/lyquix/setup.env"
printf '# Managed by lamp-ubuntu.sh\nTAILNET_CIDR4="192.0.2.0/24"\nTAILNET_CIDR6="2001:db8::/48"\nTAILNET_USER="ops"\n' \
  >"$sec_root/etc/lyquix/tailnet.env"
chmod 644 "$sec_root/etc/lyquix/tailnet.env"
: >"$sec_log"; : >"$sec_state/configtest-count"
public_check=$(run_sec security_check 2>&1) || fail "public security_check failed: $public_check"
assert_contains "$public_check" "Security check: $sec_root/etc/lyquix/tailnet.env exists but USE_TAILNET=0"
apply_public() {
  (
    export PATH="$stubs:$PATH" FAKE_LOG="$sec_log" FAKE_STATE="$sec_state" TMPDIR="$work/tmp"
    . scripts/lib/24.04/shared/common.sh
    . scripts/lib/24.04/shared/engine.sh
    . scripts/lib/24.04/shared/release.sh
    export TEMPLATE_DIR="$PWD/templates/24.04"
    export IMAGEMAGICK_POLICY="$sec_root/etc/ImageMagick-6/policy.xml" PHP_VERSION=8.3
    export SECURITY_OWNER="$me" SECURITY_GROUP="$grp"
    export SECURITY_SSHD_CONFIG="$sec_root/etc/ssh/sshd_config"
    export SECURITY_SSHD_ORIG="$sec_root/etc/ssh/sshd_config.orig"
    export SECURITY_SSHD_DROPIN_DIR="$sec_root/etc/ssh/sshd_config.d"
    export SECURITY_TAILNET_ENV_FILE="$sec_root/etc/lyquix/tailnet.env"
    export TAILNET_ENV_FILE="$SECURITY_TAILNET_ENV_FILE"
    export SECURITY_SETUP_ENV_FILE="$sec_root/etc/lyquix/setup.env"
    export SECURITY_TAILNET_LIB="$PWD/scripts/lib/24.04/setup/tailnet.sh"
    export SECURITY_FIREWALL_LIB="$sec_root/lib/firewall.sh"
    export FIREWALL_RULES_DIR="$sec_root/etc/iptables" FIREWALL_WORK_DIR="$sec_root/fw"
    export SECURITY_FAIL2BAN_JAIL="$sec_root/etc/fail2ban/jail.local"
    export SECURITY_IPTABLES_DIR="$sec_root/etc/iptables"
    export ENGINE_DRY_RUN=0
    . scripts/lib/24.04/setup/security.sh
    warn_later() { printf 'warn: %s\n' "$*" >>"$sec_log"; }
    engine_init 0 "$work/sec-public-backup" || exit 1
    security_apply
  )
}
: >"$sec_log"; : >"$sec_state/configtest-count"
public_rc=0
apply_public <"/dev/null" >"$work/sec-public-apply.out" 2>&1 || public_rc=$?
[[ $public_rc -eq 0 ]] || fail "security_apply public failed: $(<"$work/sec-public-apply.out")"
[[ ! -e "$sec_root/etc/lyquix/tailnet.env" ]] || fail "public apply kept stale tailnet.env"
assert_contains "$(<"$sec_root/etc/fail2ban/jail.local")" 'ignoreip = 127.0.0.1/8 ::1'
assert_not_contains "$(<"$sec_root/etc/fail2ban/jail.local")" '192.0.2.0/24'
assert_contains "$(<"$sec_log")" 'firewall_setup mode=public'
assert_contains "$(<"$sec_log")" "sshd -T -f $sec_root/etc/ssh/sshd_config"
assert_contains "$(<"$sec_log")" 'warn: public mode does not enforce key-only SSH and sshd currently allows: passwordauthentication yes'
assert_not_contains "$(<"$sec_log")" 'tailscale status'
assert_not_contains "$(<"$sec_log")" 'tailscale up'

# Firewall declines through its confirmation hook: update apply fails, does not run fail2ban, and leaves no silent close.
mkdir -p "$sec_root/etc/lyquix"
printf 'SETUP_VERSION=6.0.0\nCONFIGURE_WORDPRESS=1\nMYSQL_MODE=local\nUSE_TAILNET=1\nDEPLOY_ENABLED=0\n' \
  >"$sec_root/etc/lyquix/setup.env"
chmod 600 "$sec_root/etc/lyquix/setup.env"
printf '# Managed by lamp-ubuntu.sh\nTAILNET_CIDR4="192.0.2.0/24"\nTAILNET_CIDR6="2001:db8::/48"\nTAILNET_USER="ops"\n' \
  >"$sec_root/etc/lyquix/tailnet.env"
: >"$sec_log"; : >"$sec_state/configtest-count"
decline_rc=0
printf -- '-A INPUT -s 192.0.2.0/24 -p tcp --dport 22 -i tailscale0 -j ACCEPT\n# drift\n' >"$sec_root/etc/iptables/rules.v4"
printf 'n\n' | FAKE_FIREWALL_CONFIRM=1 apply_tailnet >"$work/sec-decline.out" 2>&1 || decline_rc=$?
[[ $decline_rc -ne 0 ]] || fail "security_apply accepted a declined firewall confirmation"
assert_contains "$(<"$sec_log")" 'warn: the firewall step did not complete'
assert_not_contains "$(<"$sec_log")" 'service fail2ban restart'

# sshd -t rejects the hardening edit: abort before reload, restore the previous sshd_config, and skip the firewall.
printf '#X11Forwarding yes\n#AllowAgentForwarding yes\nPort 22\n' >"$sec_root/etc/ssh/sshd_config"
rm -f "$sec_root/etc/ssh/sshd_config.orig"
printf 'SETUP_VERSION=6.0.0\nCONFIGURE_WORDPRESS=1\nMYSQL_MODE=local\nUSE_TAILNET=0\nDEPLOY_ENABLED=0\n' \
  >"$sec_root/etc/lyquix/setup.env"
chmod 600 "$sec_root/etc/lyquix/setup.env"
: >"$sec_log"; : >"$sec_state/configtest-count"
sshd_rc=0
FAKE_SSHD_T_RC=1 apply_public </dev/null >"$work/sec-sshd-fail.out" 2>&1 || sshd_rc=$?
[[ $sshd_rc -ne 0 ]] || fail "security_apply accepted a rejected sshd configuration"
assert_contains "$(<"$work/sec-sshd-fail.out")" "sshd -t rejects $sec_root/etc/ssh/sshd_config after disabling agent/X11 forwarding"
assert_not_contains "$(<"$sec_log")" 'systemctl reload ssh'
assert_not_contains "$(<"$sec_log")" 'firewall_setup'
assert_eq $'#X11Forwarding yes\n#AllowAgentForwarding yes\nPort 22' "$(<"$sec_root/etc/ssh/sshd_config")" "sshd_config not restored after sshd -t failure"

# I2: update does not re-apply the firewall when nothing drifted (no prompts, no fail2ban restart),
# and an existing UDP 41641 choice is detected instead of being reported as drift or closed.
fw_rules_v4="$sec_root/etc/iptables/rules.v4"; fw_rules_v6="$sec_root/etc/iptables/rules.v6"
printf 'SETUP_VERSION=6.0.0\nCONFIGURE_WORDPRESS=1\nMYSQL_MODE=local\nUSE_TAILNET=1\nDEPLOY_ENABLED=0\n' \
  >"$sec_root/etc/lyquix/setup.env"
chmod 600 "$sec_root/etc/lyquix/setup.env"
printf -- '-A INPUT -s 192.0.2.0/24 -p tcp --dport 22 -i tailscale0 -j ACCEPT\n' >"$fw_rules_v4"
printf -- '-A INPUT -s 2001:db8::/48 -p tcp --dport 22 -i tailscale0 -j ACCEPT\n' >"$fw_rules_v6"
chmod 600 "$fw_rules_v4" "$fw_rules_v6"
# First apply settles sshd/jail.local so the next runs have nothing else to change.
printf 'y\ny\n' | FAKE_FIREWALL_CONFIRM=1 apply_tailnet >"$work/sec-settle.out" 2>&1 || fail "settle apply failed: $(<"$work/sec-settle.out")"
: >"$sec_log"; : >"$sec_state/configtest-count"
noop_rc=0
FAKE_FIREWALL_CONFIRM=1 apply_tailnet </dev/null >"$work/sec-noop.out" 2>&1 || noop_rc=$?
[[ $noop_rc -eq 0 ]] || fail "no-drift security_apply failed: $(<"$work/sec-noop.out")"
assert_not_contains "$(<"$sec_log")" 'firewall_setup'
assert_not_contains "$(<"$sec_log")" 'service fail2ban restart'
assert_contains "$(<"$work/sec-noop.out")" 'Firewall rules already match; not re-applying'
assert_not_contains "$(<"$work/sec-noop.out")" 'Confirm tailnet SSH'

# UDP open in the saved rules: detected, no false drift in check, apply is a no-op.
printf -- '-A INPUT -s 192.0.2.0/24 -p tcp --dport 22 -i tailscale0 -j ACCEPT\n-A INPUT -p udp --dport 41641 -j ACCEPT\n' >"$fw_rules_v4"
udp_check=$(run_sec security_check 2>&1) || fail "udp security_check failed: $udp_check"
assert_not_contains "$udp_check" "Security check: outdated $fw_rules_v4"
: >"$sec_log"
FAKE_FIREWALL_CONFIRM=1 apply_tailnet </dev/null >"$work/sec-udp-noop.out" 2>&1 || fail "udp no-op apply failed: $(<"$work/sec-udp-noop.out")"
assert_not_contains "$(<"$sec_log")" 'firewall_setup'
# Real drift with UDP saved: firewall_setup runs with the UDP choice preserved (no UDP question) and fail2ban restarts.
printf -- '-A INPUT -s 192.0.2.0/24 -p tcp --dport 22 -i tailscale0 -j ACCEPT\n-A INPUT -p udp --dport 41641 -j ACCEPT\n# drift\n' >"$fw_rules_v4"
: >"$sec_log"
FAKE_FIREWALL_CONFIRM=1 apply_tailnet <<<"y" >"$work/sec-udp-drift.out" 2>&1 || fail "udp drift apply failed: $(<"$work/sec-udp-drift.out")"
assert_contains "$(<"$sec_log")" 'firewall_setup mode=tailnet udp=1'
assert_contains "$(<"$sec_log")" 'service fail2ban restart'
# An operator-preset UDP value wins over detection.
printf -- '-A INPUT -s 192.0.2.0/24 -p tcp --dport 22 -i tailscale0 -j ACCEPT\n-A INPUT -p udp --dport 41641 -j ACCEPT\n# drift\n' >"$fw_rules_v4"
: >"$sec_log"
FIREWALL_TAILSCALE_UDP=0 FAKE_FIREWALL_CONFIRM=1 apply_tailnet <<<"y" >/dev/null 2>&1 || fail "preset udp apply failed"
assert_contains "$(<"$sec_log")" 'firewall_setup mode=tailnet udp=0'

# Live rules are compared when readable: a live table that is not default-DROP is drift even if the saved files match.
printf -- '-A INPUT -s 192.0.2.0/24 -p tcp --dport 22 -i tailscale0 -j ACCEPT\n' >"$fw_rules_v4"
cat >"$stubs/fake-iptables-save" <<EOF
#!/usr/bin/env bash
cat "$work/live-filter"
EOF
chmod +x "$stubs/fake-iptables-save"
printf '*filter\n:INPUT DROP [0:0]\n-A INPUT -s 192.0.2.0/24 -i tailscale0 -p tcp -m tcp --dport 22 -j ACCEPT\nCOMMIT\n' >"$work/live-filter"
: >"$sec_log"
SECURITY_IPTABLES_SAVE="$stubs/fake-iptables-save" FAKE_FIREWALL_CONFIRM=1 apply_tailnet </dev/null >/dev/null 2>&1 || fail "live-match apply failed"
assert_not_contains "$(<"$sec_log")" 'firewall_setup'
printf '*filter\n:INPUT ACCEPT [0:0]\nCOMMIT\n' >"$work/live-filter"
: >"$sec_log"
SECURITY_IPTABLES_SAVE="$stubs/fake-iptables-save" FAKE_FIREWALL_CONFIRM=1 apply_tailnet <<<"y" >/dev/null 2>&1 || fail "live-drift apply failed"
assert_contains "$(<"$sec_log")" 'firewall_setup mode=tailnet'

# C2 evidence: the real ImageMagick template merges a one-line policy change without corrupting the XML.
im_live="$work/im-policy-live.xml"
sed 's/value="512MiB"/value="8GiB"/' templates/24.04/imagemagick/policy.xml.tpl >"$im_live"
cp "$im_live" "$sec_root/etc/ImageMagick-6/policy.xml"
: >"$sec_log"
printf 'keep\n' | apply_public >"$work/sec-im-merge.out" 2>&1 || fail "ImageMagick merge apply failed: $(<"$work/sec-im-merge.out")"
assert_eq 1 "$(grep -c '</policymap>' "$sec_root/etc/ImageMagick-6/policy.xml")" "policy.xml keeps exactly one </policymap>"
assert_contains "$(<"$sec_root/etc/ImageMagick-6/policy.xml")" 'name="memory" value="512MiB"/>'
assert_not_contains "$(<"$sec_root/etc/ImageMagick-6/policy.xml")" '8GiB'
assert_eq "$(grep -c '<policy ' templates/24.04/imagemagick/policy.xml.tpl)" "$(grep -c '<policy ' "$sec_root/etc/ImageMagick-6/policy.xml")" "no duplicated policy lines"

echo "PASS: setup security"
