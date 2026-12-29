#!/usr/bin/env bash
# Version: 6.0.0
# Proves package handling: the install list pulls only what the stack needs and none of the legacy packages, the
# ModSecurity module renders a complete config with CRS includes in the right order, rolls back and validates if
# before Apache reloads, and staging/development can drop to DetectionOnly without changing the global engine.
#
# Needs: bash. No apt/dpkg/root: package commands and apachectl/systemctl are stubs, and the module functions are
# run against a fake root under mktemp.
set -Eeuo pipefail
cd "$(dirname "$0")/.."
. tests/lib.sh

script=$(<scripts/lib/24.04/setup/main.sh)
packages_sh=$(<scripts/lib/24.04/setup/packages.sh)
modsecurity_sh=$(<scripts/lib/24.04/setup/modsecurity.sh)
me=$(id -un); grp=$(id -gn)

# Install lists: the package arrays are the single source of truth in setup/packages.sh; the installer calls the
# shared packages module for each stage instead of listing packages inline.
install_lists=$packages_sh
assert_contains "$install_lists" '"libapache2-mod-security2"'
assert_contains "$install_lists" '"php${PHP_VERSION}-fpm"'
assert_contains "$install_lists" '"rsync"'
assert_not_contains "$install_lists" '"php${PHP_VERSION}-mysqli"'
assert_not_contains "$script" 'PCKGS=('
# Legacy packages must not be installed. The bare "php${pv}" meta package is exempt: the installer pins its
# sub-packages instead of naming the meta package.
pv='${PHP_VERSION}'
for pkg in sendmail sendmail-bin build-essential zlib1g-dev libpcre3 libpcre3-dev libcurl3-openssl-dev \
  mcrypt "php${pv}-cgi" "php${pv}-dev" php-all-dev libapache2-mod-php "libapache2-mod-php${pv}" \
  gcc g++ make cpp libtool dpkg-dev libapache2-mod-fcgid apache2-suexec-pristine "php${pv}-imap" php-pear php-mail php-mail-mime "php${pv}"; do
  assert_not_contains "$install_lists" "\"$pkg\""
done

# The generic purge framework is gone: the installer only installs its explicit package lists and never removes
# packages, so a package the installer did not install is never touched.
assert_not_contains "$script" 'purge_safely'
assert_not_contains "$script" 'purge_extras'
assert_not_contains "$script" 'REMOVE_PCKGS'
assert_not_contains "$packages_sh" 'purge_safely'
assert_not_contains "$packages_sh" 'purge_extras'
assert_not_contains "$packages_sh" 'REMOVE_PCKGS'

# suphp is abandoned and unsafe; the default vhost is removed so only the managed sites answer. The CRS version is
# pinned in the shared module, and the staging/development engine is a dedicated variable
# (MODSEC_NONPROD_ENGINE) with On as its default; an older MODSEC_RULE_ENGINE would change the global engine instead.
assert_not_contains "$script" ' suphp '
assert_contains "$script" 'a2dissite 000-default'
assert_contains "$modsecurity_sh" 'CRS_VERSION=4.31.0'
assert_contains "$script" 'MODSEC_NONPROD_ENGINE=On'
assert_not_contains "$script" 'MODSEC_RULE_ENGINE'

# Behavioural check of the ModSecurity configuration function against a fake root.
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
# apachectl configtest is stubbed: CONFIGTEST lists the results of successive calls (default: always ok). The
# stub counts prior calls in $work/calls and indexes that space-separated list, repeating the last entry when the
# list is shorter, which is how "fail then ok" drives the rollback path. warn_later records the non-fatal message
# instead of collecting it.
run_modsec() {
  : >"$work/calls"
  local run_backup
  run_backup=$(mktemp -d "$work/backup.XXXXXX")
  (
    warn_later() { echo "warn: $*" >>"$work/calls"; }
    apachectl() {
      local results=${CONFIGTEST:-ok} n
      n=$(grep -c '^apachectl' "$work/calls" || true)
      echo "apachectl $*" >>"$work/calls"
      read -ra r <<<"$results"; [[ "${r[$n]:-${r[-1]}}" == ok ]]
    }
    systemctl() { echo "systemctl $*" >>"$work/calls"; }
    set -E; trap 'exit 1' ERR
    . scripts/lib/24.04/shared/common.sh
    . scripts/lib/24.04/shared/engine.sh
    export MODSEC_CONF_DIR="$work/modsecurity"
    export MODSEC_APACHE_MODS_DIR="$work/apache2/mods-available"
    export MODSEC_LOGROTATE_DIR="$work/logrotate.d"
    export MODSEC_LOG_DIR="$work/log"
    export MODSEC_BAD_BOT_SCRIPT=/bin/true
    export MODSEC_BAD_BOT_INCLUDE="$work/bad-bot-include"
    export MODSEC_OWNER="$me" MODSEC_GROUP="$grp" ENGINE_DRY_RUN=0
    . scripts/lib/24.04/setup/modsecurity.sh
    engine_init 0 "$run_backup" || exit 1
    _modsecurity_apply_config fresh
  ) >/dev/null 2>"$work/err"
}

mkdir -p "$work/modsecurity" "$work/apache2/mods-available"
echo 'SecRuleEngine DetectionOnly' >"$work/modsecurity/modsecurity.conf-recommended"
echo 'old' >"$work/modsecurity/modsecurity.conf"

run_modsec || fail "modsecurity block failed: $(<"$work/err")"
# The generated global config must enable the engine even though the distro's recommended base starts in
# DetectionOnly. The distro file is preserved as .orig and the recommended content becomes the active base.
conf=$(<"$work/modsecurity/lyquix.conf")
for directive in 'SecRuleEngine On' 'SecRequestBodyLimit 67108864' 'SecRequestBodyNoFilesLimit 131072' \
  'SecRequestBodyInMemoryLimit 131072' 'SecResponseBodyLimit 1048576' 'SecAuditEngine RelevantOnly' \
  'SecAuditLog /var/log/apache2/modsec_audit.log' 'SecAuditLogParts ABIJDEFHZ' 'SecAuditLogType Serial'; do
  grep -qxF "$directive" <<<"$conf" || fail "missing [$directive] in: $conf"
done
assert_not_contains "$conf" 'DetectionOnly'
assert_eq 'old' "$(<"$work/modsecurity/modsecurity.conf.orig")" "original modsecurity.conf preserved"
assert_eq 'SecRuleEngine DetectionOnly' "$(<"$work/modsecurity/modsecurity.conf")" "recommended base installed"

sec2=$(<"$work/apache2/mods-available/security2.conf")
assert_contains "$sec2" "Include $work/modsecurity/modsecurity.conf"
assert_contains "$sec2" "Include $work/modsecurity/lyquix.conf"
assert_contains "$sec2" "IncludeOptional $work/modsecurity/owasp-crs-setup.conf"
assert_contains "$sec2" "IncludeOptional $work/modsecurity/rules/*.conf"
# CRS plugin order: config and before-rules ahead of the CRS rules, after-rules behind them. OWASP CRS requires
# this; a plugin loaded on the wrong side silently stops matching (before) or fails to adjust the verdict (after).
order=$(grep -o 'IncludeOptional .*' <<<"$sec2" | sed "s#IncludeOptional $work/modsecurity/##")
assert_eq $'owasp-crs-setup.conf\nplugins/*-config.conf\nplugins/*-before.conf\nrules/*.conf\nplugins/*-after.conf' "$order" "CRS include order"
# The body limit matches Apache's LimitRequestBody, so uploads PHP accepts are not cut by ModSecurity
assert_contains "$(<templates/24.04/apache2/security.conf.tpl)" 'LimitRequestBody 67108864'
# Apache checks the new configuration before it is reloaded.
assert_eq $'apachectl configtest\nsystemctl reload apache2' "$(<"$work/calls")" "configtest before reload"

# Rerun is idempotent and does not clobber the preserved original
run_modsec || fail "modsecurity rerun failed"
assert_eq "$sec2" "$(<"$work/apache2/mods-available/security2.conf")" "security2.conf stable on rerun"
assert_eq 'old' "$(<"$work/modsecurity/modsecurity.conf.orig")" "original still preserved"

# The global engine is never DetectionOnly, whatever the staging window setting
assert_not_contains "$(<"$work/modsecurity/lyquix.conf")" 'DetectionOnly'
grep -qxF 'SecRuleEngine On' "$work/modsecurity/lyquix.conf" || fail "global SecRuleEngine On missing"

# A configuration Apache rejects is rolled back before anything is reloaded. modsecurity.conf has an .orig and
# is restored from it; lyquix.conf has no .orig and is removed.
printf 'PREVIOUS security2\n' >"$work/apache2/mods-available/security2.conf"
printf 'PREVIOUS lyquix\n' >"$work/modsecurity/lyquix.conf"
printf 'PREVIOUS base\n' >"$work/modsecurity/modsecurity.conf"
CONFIGTEST="fail ok" run_modsec || fail "rollback run failed: $(<"$work/err")"
assert_eq "$sec2" "$(<"$work/apache2/mods-available/security2.conf")" "security2.conf restored from .orig"
[[ ! -e "$work/modsecurity/lyquix.conf" ]] || fail "lyquix.conf kept without an .orig"
assert_eq 'old' "$(<"$work/modsecurity/modsecurity.conf")" "modsecurity.conf restored from .orig"
calls=$(<"$work/calls")
assert_eq 2 "$(grep -c '^apachectl configtest' <<<"$calls")" "configtest after rollback"
assert_contains "$calls" 'warn: Apache rejected the new ModSecurity configuration'
assert_eq 1 "$(grep -c '^systemctl reload apache2' <<<"$calls")" "reload only after the restored config tested ok"
[[ "$(grep -n '^systemctl' <<<"$calls" | cut -d: -f1)" -gt "$(grep -n '^apachectl' <<<"$calls" | tail -1 | cut -d: -f1)" ]] \
  || fail "reload before the passing configtest"
# Files that did not exist before are removed again on rollback
rm -f "$work/modsecurity/lyquix.conf"
CONFIGTEST="fail ok" run_modsec || fail "rollback run (new file) failed"
[[ ! -e "$work/modsecurity/lyquix.conf" ]] || fail "new lyquix.conf kept after rollback"
# If even the restored configuration fails, the run stops and nothing is reloaded
CONFIGTEST="fail fail" run_modsec && fail "a configuration Apache rejects after rollback must stop the run"
assert_not_contains "$(<"$work/calls")" 'systemctl reload'
CONFIGTEST=ok run_modsec || fail "recovery run failed"

rm "$work/modsecurity/modsecurity.conf-recommended"
if run_modsec; then fail "missing recommended config accepted"; fi

# Staging/development-only engine override: written outside the global config, included only by their vhosts. The
# extraction starts at the domain/site-group setup and ends before the directory creation, so it includes the
# nonprod module call and the shared sites_render_vhost loop.
sed -n '/^# Declare associative array of domains\./,/^# Create directories; only the web directories/p' scripts/lib/24.04/setup/main.sh \
  | sed -e "s#/etc/modsecurity#$work/modsecurity#g" -e "s#/etc/apache2/sites-available#$work/sites#g" >"$work/vhosts.sh"
[[ -s "$work/vhosts.sh" ]] || fail "could not extract the virtual host block"
# The block reads the domain variables the installer sets after prompting; the fixture keeps production and the
# staging/dev names distinct so the plain "prod.test" include check cannot pass by accident. Exporting the engine
# only when an argument is given also tests the default value.
run_vhosts() { # run_vhosts [ENGINE]
  local engine=${1:-On}
  sed "s/^MODSEC_NONPROD_ENGINE=.*/MODSEC_NONPROD_ENGINE=$engine/" "$work/vhosts.sh" >"$work/vhosts.run.sh"
  (
    . scripts/lib/24.04/shared/common.sh
    . scripts/lib/24.04/shared/engine.sh
    export MODSEC_CONF_DIR="$work/modsecurity" MODSEC_OWNER="$me" MODSEC_GROUP="$grp" ENGINE_DRY_RUN=0
    . scripts/lib/24.04/setup/modsecurity.sh
    . scripts/lib/24.04/setup/sites.sh
    domain=prod.test stg_domain=stg.test dev_domain=dev.test canonical_host=www.prod.test alternate_host=prod.test
    set -E; trap 'exit 1' ERR
    engine_init 0 "$work/vhost-backup" || exit 1
    . "$work/vhosts.run.sh"
  ) >/dev/null 2>"$work/err"
}
mkdir -p "$work/sites"
run_vhosts || fail "vhost block failed: $(<"$work/err")"
assert_eq 'SecRuleEngine On' "$(grep -h SecRuleEngine "$work/modsecurity/lyquix-nonprod.conf" | tr -d '\t')" "nonprod default is On"
run_vhosts DetectionOnly || fail "DetectionOnly vhost run failed"
assert_eq 'SecRuleEngine DetectionOnly' "$(grep -h SecRuleEngine "$work/modsecurity/lyquix-nonprod.conf" | tr -d '\t')" "nonprod DetectionOnly applied"
assert_contains "$(<"$work/modsecurity/lyquix-nonprod.conf")" '<IfModule security2_module>'
include="IncludeOptional /etc/modsecurity/lyquix-nonprod.conf"
assert_contains "$(<"$work/sites/stg.test.conf")" "$include"
assert_contains "$(<"$work/sites/dev.test.conf")" "$include"
# Production must not include the nonprod file and must not set an engine at all: its engine is the global On.
assert_not_contains "$(<"$work/sites/prod.test.conf")" 'lyquix-nonprod'
assert_not_contains "$(<"$work/sites/prod.test.conf")" 'SecRuleEngine'
# Off is a plausible operator typo but would disable the WAF on a non-production site; only On/DetectionOnly are
# accepted so the staging window cannot silently become "no protection".
if run_vhosts Off; then fail "invalid MODSEC_NONPROD_ENGINE accepted"; fi
assert_contains "$(<"$work/err")" 'MODSEC_NONPROD_ENGINE must be On or DetectionOnly'
# site-setup.sh uses the same shared renderer and must keep the nonprod/maintenance includes
sites_sh=$(<scripts/lib/24.04/setup/sites.sh)
assert_contains "$(<scripts/sbin/24.04/site-setup.sh)" 'sites_render_vhost'
assert_contains "$sites_sh" 'IncludeOptional /etc/modsecurity/lyquix-nonprod.conf'
assert_contains "$sites_sh" 'IncludeOptional /etc/apache2/conf-available/maintenance.conf'

echo "test-packages: ok"
