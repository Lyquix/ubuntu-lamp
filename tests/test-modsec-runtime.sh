#!/usr/bin/env bash
# Version: 6.0.0
# ModSecurity runtime suite: runs the shared ModSecurity config function and the
# installer's per-vhost steps against a real Apache + mod_security2 and proves the rollout policy:
# during the observation window production blocks while staging/development use
# DetectionOnly (log-only), and after switching the non-prod engine to On all
# environments block. It also proves a CRS-style plugin "before" rule loaded
# ahead of the rules can exclude a path (wp-admin) from a rule by id.
#
# The installer snippets are extracted verbatim and retargeted from /etc,
# /var/log and /srv/www into a temp tree. The fake site tree and the real
# modsecurity.conf-recommended/unicode.mapping are copied in; apachectl and
# systemctl are no-ops, while the real Apache process enforces the rules.
# External tools: real Apache with the listed modules, mod_security2.so and its
# libs, curl, python3. MODSEC_TEST_ROOT may point at a `dpkg -x` extraction of
# libapache2-mod-security2 + liblua5.1-0 + libyajl2 when the module is not
# installed system-wide; otherwise the suite skips (or fails in strict mode).

set -Eeuo pipefail
cd "$(dirname "$0")/.."
. tests/lib.sh

# Runtime check that the installer's ModSecurity layout enforces on production while staging and
# development can observe (DetectionOnly). MODSEC_TEST_ROOT may point at a `dpkg -x` of
# libapache2-mod-security2 (+ liblua5.1-0, libyajl2) when the module is not installed system-wide.
APACHE_BIN=${APACHE_BIN:-/usr/sbin/apache2}
APACHE_MODS=${APACHE_MODS:-/usr/lib/apache2/modules}
root=${MODSEC_TEST_ROOT:-}
modsec_so="$APACHE_MODS/mod_security2.so"
recommended=/etc/modsecurity/modsecurity.conf-recommended
unicode=/etc/modsecurity/unicode.mapping
if [[ ! -f $modsec_so && -n $root ]]; then
  # A dpkg-extracted tree keeps libs under usr/lib/x86_64-linux-gnu; put that on
  # the loader path so Apache can dlopen mod_security2 without a system install.
  modsec_so="$root/usr/lib/apache2/modules/mod_security2.so"
  recommended="$root/etc/modsecurity/modsecurity.conf-recommended"
  unicode="$root/etc/modsecurity/unicode.mapping"
  export LD_LIBRARY_PATH="$root/usr/lib/x86_64-linux-gnu${LD_LIBRARY_PATH:+:$LD_LIBRARY_PATH}"
fi
mods=(mpm_event authz_core authz_host mime dir env unique_id)
ok=1
for m in "${mods[@]}"; do [[ -f "$APACHE_MODS/mod_$m.so" ]] || ok=0; done
for f in "$modsec_so" "$recommended" "$unicode"; do [[ -f $f ]] || ok=0; done
for tool in curl python3; do command -v "$tool" >/dev/null || ok=0; done
[[ -x "$APACHE_BIN" ]] || ok=0
if (( ! ok )); then
  skip "modsecurity runtime test (need $APACHE_BIN, mod_security2.so, its libs, curl, python3; set MODSEC_TEST_ROOT)"
fi
if ldd "$modsec_so" 2>/dev/null | grep -q 'not found'; then skip "modsecurity runtime test (mod_security2.so libraries missing)"; fi

# tmp must be traversable by the Apache worker user, which serves the fake sites.
tmp=$(mktemp -d); chmod 755 "$tmp"
srv="$tmp/srv"; www="$srv/www"
mkdir -p "$srv/logs" "$srv/run" "$srv/data" "$srv/sites" "$srv/modsecurity/rules" "$srv/apache2/mods-available" "$www"
stop_apache() { [[ -f "$srv/run/apache.pid" ]] && "$APACHE_BIN" -f "$srv/httpd.conf" -k stop >/dev/null 2>&1 || true; }
trap 'stop_apache; rm -rf "$tmp"' EXIT
port=$(python3 -c 'import socket; s=socket.socket(); s.bind(("127.0.0.1",0)); print(s.getsockname()[1])')

# Reuse the distro's recommended base config (so the real SecRuleEngine, audit
# and body handling settings load) but redirect its log path. unicode.mapping is
# required by mod_security2 at startup.
sed "s#/var/log/apache2#$srv/logs#g" "$recommended" >"$srv/modsecurity/modsecurity.conf-recommended"
cp "$unicode" "$srv/modsecurity/unicode.mapping"
# A deterministic rule with id 1000001: phase 2, deny with 403, log "test
# attack". All assertions key off this id, including the plugin exclusion below.
cat >"$srv/modsecurity/rules/test.conf" <<'EOF'
SecRule ARGS "@contains attackpayload" "id:1000001,phase:2,deny,status:403,log,msg:'test attack'"
EOF
# A CRS-style plugin: its before-rules file must load ahead of the rules (like the WordPress exclusions plugin).
# ctl:ruleRemoveById in phase 1 has to be registered before phase 2 runs for
# the exclusion to take effect; Include order is what makes that happen.
mkdir -p "$srv/modsecurity/plugins"
cat >"$srv/modsecurity/plugins/test-plugin-before.conf" <<'EOF'
SecRule REQUEST_URI "@beginsWith /wp-admin/" "id:9999001,phase:1,pass,nolog,ctl:ruleRemoveById=1000001"
EOF

# Apply the shared ModSecurity config function and the installer's virtual host
# step to the fake root. retarget rewrites every absolute path and the "*:80"
# listener so the extracted vhost snippet can run unprivileged.
repo=$PWD
retarget() {
  sed -e "s#/etc/modsecurity#$srv/modsecurity#g" -e "s#/etc/apache2/mods-available#$srv/apache2/mods-available#g" \
    -e "s#/etc/apache2/sites-available#$srv/sites#g" -e "s#/var/log/apache2#$srv/logs#g" \
    -e "s#/var/cache/modsecurity#$srv/data#g" -e "s#/srv/www#$www#g" -e "s#\*:80#127.0.0.1:$port#g"
}
cat >"$tmp/modsec-lib.sh" <<EOF
export MODSEC_CONF_DIR="$srv/modsecurity"
export MODSEC_APACHE_MODS_DIR="$srv/apache2/mods-available"
export MODSEC_AUDIT_LOG="$srv/logs/modsec_audit.log"
export MODSEC_DATA_DIR="$srv/data"
export MODSEC_OWNER="\$(id -un)" MODSEC_GROUP="\$(id -gn)" ENGINE_DRY_RUN=0
. "$repo/scripts/lib/24.04/shared/common.sh"
. "$repo/scripts/lib/24.04/shared/engine.sh"
. "$repo/scripts/lib/24.04/setup/modsecurity.sh"
engine_init 0 "$srv/engine-backup" || exit 1
EOF
printf '_modsecurity_apply_config fresh\n' >"$tmp/modsec.sh"
sed -n '/^# Declare associative array of domains\./,/^# Create directories; only the web directories/p' scripts/lib/24.04/setup/main.sh \
  | retarget >"$tmp/vhosts.sh"
grep -q 'lyquix-nonprod.conf' "$tmp/vhosts.sh" || fail "could not extract the installer's virtual host steps"
retarget scripts/lib/24.04/setup/sites.sh >"$tmp/sites.sh"

# build runs the installer snippets for one NONPROD_ENGINE value (DetectionOnly
# or On) and assembles a matching httpd.conf. die/log/apachectl/systemctl are
# stubbed; the installer code only needs to write files. The vhost step is
# sourced before the modsec step, the same order as the installer.
build() { # build NONPROD_ENGINE
  local engine=$1
  rm -f "$srv/sites"/*.conf "$srv/logs"/*
  sed "s/^MODSEC_NONPROD_ENGINE=.*/MODSEC_NONPROD_ENGINE=$engine/" "$tmp/vhosts.sh" >"$tmp/vhosts.run.sh"
  (
    die() { echo "die: $*" >&2; exit 1; }
    log_msg() { :; }; warn_later() { echo "warn: $*" >&2; }
    apachectl() { return 0; }; systemctl() { return 0; }
    domain=prod.test stg_domain=stg.test dev_domain=dev.test canonical_host=www.prod.test alternate_host=prod.test
    for d in "$domain" "$stg_domain" "$dev_domain"; do mkdir -p "$www/$d/public_html/wp-admin" "$www/$d/logs"; echo "ok $d" >"$www/$d/public_html/index.html"; echo "admin $d" >"$www/$d/public_html/wp-admin/index.html"; done
    . "$tmp/modsec-lib.sh"
    . "$tmp/sites.sh"
    . "$tmp/vhosts.run.sh"
    . "$tmp/modsec.sh"
  ) >/dev/null
  {
    for m in mpm_event authz_core authz_host mime dir env unique_id; do echo "LoadModule ${m}_module $APACHE_MODS/mod_$m.so"; done
    echo "LoadModule security2_module $modsec_so"
    # security2.conf is written by the extracted installer step into the fake
    # mods-available tree; including it loads the module config and the rules in
    # production order. The sites wildcard then picks up the generated prod /
    # staging / development vhosts.
    cat <<CONF
ServerRoot "$srv"
ServerName localhost
PidFile "$srv/run/apache.pid"
Mutex file:$srv/run
ErrorLog "$srv/logs/error.log"
LogLevel warn
LogFormat "%h %>s" combined
Listen 127.0.0.1:$port
TypesConfig /dev/null
<Directory />
	AllowOverride None
	Require all denied
</Directory>
<Directory "$www">
	Require all granted
</Directory>
Include "$srv/apache2/mods-available/security2.conf"
Include "$srv/sites/*.conf"
CONF
  } >"$srv/httpd.conf"
}

# status requests the same URL with Host set, because all three test vhosts
# share one listener; the path defaults to / and is used to trigger the rule.
status() { curl -s -o /dev/null -w '%{http_code}' --max-time 10 -H "Host: $1" "http://127.0.0.1:$port/${2:-}"; }
start() {
  "$APACHE_BIN" -t -f "$srv/httpd.conf" >"$srv/test.log" 2>&1 || { cat "$srv/test.log" >&2; fail "apache2 -t rejected the generated ModSecurity configuration"; }
  "$APACHE_BIN" -f "$srv/httpd.conf" -k start >"$srv/start.log" 2>&1 || { cat "$srv/start.log" >&2; fail "apache2 failed to start"; }
  for _ in $(seq 1 50); do curl -s -o /dev/null "http://127.0.0.1:$port/" && return 0; sleep 0.1; done
  fail "apache2 did not answer"
}
stop() { stop_apache; for _ in $(seq 1 50); do [[ -f "$srv/run/apache.pid" ]] || break; sleep 0.1; done; }

# Observation window: staging and development observe, production still blocks.
# This is the core policy: DetectionOnly must not change the status code, and
# the attack must still appear in the staging audit log. The installer's global
# file must say On while the nonprod include overrides only those vhosts.
build DetectionOnly
grep -q 'SecRuleEngine DetectionOnly' "$srv/modsecurity/lyquix-nonprod.conf" || fail "nonprod file lacks DetectionOnly"
grep -q 'SecRuleEngine On' "$srv/modsecurity/lyquix.conf" || fail "global engine is not On"
start
attack='?q=attackpayload'
assert_eq 200 "$(status prod.test)" "production clean request"
assert_eq 403 "$(status prod.test "$attack")" "production must block during the staging observation window"
assert_eq 200 "$(status stg.test)" "staging clean request"
assert_eq 200 "$(status stg.test "$attack")" "staging observes (DetectionOnly) without blocking"
assert_eq 200 "$(status dev.test "$attack")" "development observes (DetectionOnly) without blocking"
grep -q 'test attack' "$www/stg.test/logs/error.log" || fail "staging did not log the observed attack"
stop

# After the window: everything enforces. The clean request still returns 200,
# so the 403s are rule matches, not an accidentally always-deny vhost.
build On
start
assert_eq 403 "$(status prod.test "$attack")" "production blocks"
assert_eq 403 "$(status stg.test "$attack")" "staging blocks after the window"
assert_eq 403 "$(status dev.test "$attack")" "development blocks after the window"
assert_eq 200 "$(status stg.test)" "staging clean request still served"
# The same attack under /wp-admin/ must pass: the plugin's phase-1
# ctl:ruleRemoveById=1000001 was loaded before test.conf, so the phase-2 deny
# no longer matches. This is the ordering assertion for plugin before-rules.
assert_eq 200 "$(status prod.test "wp-admin/$attack")" "plugin before-rules exclusion is loaded ahead of the rules"

echo "PASS: modsecurity per-vhost runtime"
