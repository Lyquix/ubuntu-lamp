#!/usr/bin/env bash
# Version: 6.0.0
set -Eeuo pipefail
cd "$(dirname "$0")/.."
. tests/lib.sh
. scripts/lib/24.04/shared/common.sh
. scripts/lib/24.04/migrate/report.sh

work=$(mktemp -d); trap 'rm -rf "$work"' EXIT
printf 'curl\napache2\nmytool\nnginx\nredis-tools\n' >"$work/manual"
printf 'Package: curl\nPackage: apache2\nPackage: redis-tools\nPackage: openssh-server\n' >"$work/base"
printf 'curl\napache2\nredis-tools\n' >"$work/required"
assert_eq "mytool nginx" "$(migrate_report_package_diff "$work/manual" "$work/base" "$work/required" | tr '\n' ' ' | sed 's/ $//')"

mkdir -p "$work/mods" "$work/cron.d" "$work/systemd" "$work/etc-lyquix" "$work/localbin"
printf 'curl\napache2\nmytool\n' >"$work/manual-installed"
printf 'headers\nmpm_event\nphp8.3\n' >"$work/expected_mods"
for m in headers.load mpm_event.load custom.load; do : >"$work/mods/$m"; done
assert_eq "custom" "$(migrate_report_enabled_extras "$work/mods" "$work/expected_mods")"
cat >"$work/crontab" <<'CRON'
# BEGIN lyquix-lamp managed block
* * * * * /usr/local/sbin/wp-cron.sh
# END lyquix-lamp managed block
15 2 * * * /root/mytask.sh
CRON
printf '* * * * * root /usr/local/bin/custom\n' >"$work/cron.d/custom"
printf '[Service]\nExecStart=/usr/local/bin/custom\n' >"$work/systemd/custom.service"
printf 'CUSTOM=1\n' >"$work/etc-lyquix/custom.env"
printf '#!/bin/sh\n' >"$work/localbin/custom-tool"
cat >"$work/stub-aptmark" <<'SH'
#!/usr/bin/env bash
printf 'curl\napache2\nmytool\n'
SH
cat >"$work/stub-dpkg" <<'SH'
#!/usr/bin/env bash
printf 'curl\napache2\nmytool\n'
SH
chmod +x "$work/stub-aptmark" "$work/stub-dpkg"
cat >"$work/dryrun" <<'RUN'
Extra lines in /etc/apache2/conf-available/lyquix.conf:
  Header set X-Custom "PASSWORD=mysecret"
RUN
export MIGRATE_APT_MARK_BIN="$work/stub-aptmark" MIGRATE_DPKG_QUERY_BIN="$work/stub-dpkg"
export MIGRATE_INITIAL_STATUS_FILE="$work/base" MIGRATE_CRONTAB_FILE="$work/crontab"
export MIGRATE_CRON_D_DIR="$work/cron.d" MIGRATE_SYSTEMD_DIR="$work/systemd"
export MIGRATE_LYQUIX_ETC_DIR="$work/etc-lyquix" MIGRATE_LOCAL_BIN_DIR="$work/localbin"
export MIGRATE_UPDATE_DRYRUN_OUTPUT="$work/dryrun"
export APACHE_MODS_ENABLED="$work/mods" APACHE_CONF_ENABLED="$work/conf-enabled"
export MIGRATE_SKIP_APACHE_DISCOVERY=1 MIGRATE_PHP_CONF_DIR="$work/php/fpm/conf.d"
# Keep every other scanned location inside the sandbox too.
export APACHE_CONF_AVAILABLE="$work/conf-available" SITES_ENABLED_DIR="$work/sites-enabled"
export MIGRATE_LOCAL_SBIN_DIR="$work/localsbin" MODSEC_CONF_DIR="$work/modsecurity"
export MIGRATE_FAIL2BAN_JAIL_DIR="$work/jail.d" SECURITY_SSHD_DROPIN_DIR="$work/sshd.d"
export MIGRATE_MYSQL_ETC_DIR="$work/mysql" MIGRATE_PHP_POOL_DIR="$work/php/fpm/pool.d"
export MIGRATE_SETUP_ENV_FILE="$work/setup.env" TAILNET_ENV_FILE="$work/tailnet.env"
export FIREWALL_RULES_DIR="$work/iptables" MIGRATE_APT_CACHE_BIN="$work/stub-aptcache"
export MIGRATE_IPTABLES_SAVE_BIN="$work/stub-save4" MIGRATE_IP6TABLES_SAVE_BIN="$work/stub-save6"
SETUP_ENV_OWNER="$(id -un):$(id -gn)"; export SETUP_ENV_OWNER
printf '#!/bin/sh\nexit 1\n' >"$work/stub-save4"
cp "$work/stub-save4" "$work/stub-save6"
cp "$work/stub-save4" "$work/stub-aptcache"
chmod +x "$work/stub-save4" "$work/stub-save6" "$work/stub-aptcache"
mkdir -p "$work/conf-enabled" "$work/php/fpm/conf.d" "$work/php/fpm/pool.d" "$work/php/mods-available"
printf 'custom=1\n' >"$work/conf-enabled/custom.conf"
migrate_report_generate "$work/report" "$work/report.log" >/dev/null
assert_file_mode "$work/report" 600
grep -q 'mytool' "$work/report" || fail "extra package missing"
grep -q 'cron.d/custom' "$work/report" || fail "custom cron missing"
grep -q 'systemd/custom.service' "$work/report" || fail "custom unit missing"
grep -q 'custom.env' "$work/report" || fail "unexpected lyquix file missing"
grep -q 'custom-tool' "$work/report" || fail "unmanaged local script missing"
grep -q 'X-Custom' "$work/report" || fail "managed extra line missing"
grep -q 'mysecret' "$work/report" && fail "secret leaked"
grep -q 'wp-cron.sh' "$work/report" && fail "managed crontab line reported"
grep -q 'mytask.sh' "$work/report" || fail "unmanaged crontab line missing"
assert_file_mode "$work/report.log" 600
assert_contains "$(<"$work/report.log")" 'mytask.sh'

# Databases that stay behind get their own section in the report and the log.
migrate_report_append_databases "$work/report" "$work/report.log"
assert_not_contains "$(<"$work/report")" 'Databases that are not migrated'
out=$(migrate_report_append_databases "$work/report" "$work/report.log" shop $'odd\033name')
for text in "$out" "$(<"$work/report")" "$(<"$work/report.log")"; do
  assert_contains "$text" $'== Databases that are not migrated ==\nshop\nodd?name'
done
assert_file_mode "$work/report" 600

# Secrets in the common command-line and URL forms never survive redaction.
for line in \
  'PASSWORD="hunter2 hunter2"' \
  "'DB_PASSWORD' => 'hunter2'," \
  'mysqldump -u root -phunter2 db' \
  'curl -u admin:hunter2 https://example.com/' \
  'curl https://admin:hunter2@example.com/' \
  'curl https://example.com/deploy.php?t=hunter2&b=main' \
  'tool --password hunter2' \
  'curl -H "Authorization: Bearer hunter2" https://example.com/' \
  'SetEnv API_TOKEN hunter2' \
  'curl -uadmin:hunter2 https://example.com/' \
  "curl -u 'admin:hun hunter2' https://example.com/" \
  "mysql -p'hun hunter2' db" \
  'mysqldump -p"hun hunter2" db' \
  'curl -H "Bearer hunter2" https://example.com/' \
  'redis-cli -a hunter2 ping' \
  'redis-cli -h 10.0.0.1 -a "hun hunter2" ping' \
  'sshpass -p hunter2 ssh -p 22 host' \
  "sshpass -p 'hun hunter2' ssh host" \
  'PGPWD=hunter2 psql' \
  "define('DB_PASSWORD', 'hunter2');" \
  'define( "AUTH_SALT", "hun hunter2" );' \
  'curl -u "$API_USER":hunter2 https://example.com/' \
  'curl --user "admin":hunter2 https://example.com/' \
  "curl -u 'admin':hunter2 https://example.com/" \
  'curl -uad"min":"hun hunter2" https://example.com/' \
  'curl -u "$API_USER:"hunter2 https://example.com/' \
  'curl -u "admin:a\"hunter2" https://example.com/' \
  "curl -u 'admin:ab'\\''hunter2' https://example.com/" \
  "curl -u admin:ab\\'hunter2 https://example.com/" \
  'mysql -p"a\"hunter2" db' \
  'PASSWORD="a\"hunter2"' \
  "define('DB_PASSWORD', 'a\\'hunter2');"; do
  assert_not_contains "$(migrate_report_redact "$line")" hunter2
done
assert_eq 'curl --user "admin":<redacted> https://example.com/' \
  "$(migrate_report_redact 'curl --user "admin":hunter2 https://example.com/')"

mkdir -p "$work/conf-available" "$work/sites-enabled" "$work/localsbin" "$work/modsecurity/crs" \
  "$work/jail.d" "$work/sshd.d" "$work/mysql/conf.d" "$work/mysql/mysql.conf.d"
: >"$work/conf-available/lyquix.conf"
: >"$work/conf-available/vendor.conf"
: >"$work/sites-enabled/custom-site.conf"
php="$work/php/fpm/conf.d"
: >"$php/99-lyquix.ini"
: >"$php/50-custom.ini"
for module in redis imap foo; do
  : >"$work/php/mods-available/$module.ini"
  ln -s "../../mods-available/$module.ini" "$php/20-$module.ini"
done
: >"$work/outside.ini"
ln -s "$work/outside.ini" "$php/30-redis.ini"
: >"$work/php/fpm/pool.d/www.conf"
: >"$work/php/fpm/pool.d/shop.conf"
: >"$work/localsbin/site-update.sh"
: >"$work/localsbin/my-admin.sh"
: >"$work/localbin/wp"
for f in modsecurity/lyquix.conf modsecurity/custom-rules.conf jail.d/lyquix.conf jail.d/custom-jail.conf \
  sshd.d/60-lyquix.conf sshd.d/70-custom.conf mysql/mysql.conf.d/zz-lyquix.cnf mysql/conf.d/custom.cnf; do
  : >"$work/$f"
done
mkdir -p "$work/systemd/apache2.service.d"
: >"$work/systemd/apache2.service.d/override.conf"
migrate_report_generate "$work/report" >/dev/null
report=$(<"$work/report")
for expected in "$work/conf-available/vendor.conf" 'custom-site.conf' "$php/50-custom.ini" "$php/20-imap.ini" "$php/20-foo.ini" "$php/30-redis.ini" \
  "$work/php/fpm/pool.d/shop.conf" \
  "$work/localsbin/my-admin.sh" "$work/modsecurity/custom-rules.conf" "$work/jail.d/custom-jail.conf" \
  "$work/sshd.d/70-custom.conf" "$work/mysql/conf.d/custom.cnf"; do
  assert_contains "$report" "$expected"
done
for managed in "$work/conf-available/lyquix.conf" 99-lyquix.ini 20-redis.ini pool.d/www.conf site-update.sh \
  "$work/localbin/wp" "$work/modsecurity/lyquix.conf" "$work/jail.d/lyquix.conf" 60-lyquix.conf zz-lyquix.cnf \
  apache2.service.d/override.conf; do
  assert_not_contains "$report" "$managed"
done

# Standard sites found by discovery are not reported; other enabled vhosts are.
export SITES_WEB_ROOT="$work/www" MIGRATE_SKIP_APACHE_DISCOVERY=0
for pair in example.com:production stg.example.com:staging dev.example.com:development; do
  domain=${pair%:*}
  mkdir -p "$work/www/$domain/public_html"
  printf '<VirtualHost *:80>\n  ServerName %s\n  DocumentRoot %s\n  SetEnv WPCONFIG_ENVNAME %s\n</VirtualHost>\n' \
    "$domain" "$work/www/$domain/public_html" "${pair#*:}" >"$work/sites-enabled/$domain.conf"
done
printf '<? echo "short tag";\n' >"$work/www/example.com/public_html/legacy-short.php"
printf '<?php echo "normal";\n' >"$work/www/example.com/public_html/modern.php"
assert_eq "$work/www/example.com/public_html/legacy-short.php" "$(short_open_tag_scan "$work/www")"
migrate_report_generate "$work/report-short-tags" >/dev/null
assert_contains "$(<"$work/report-short-tags")" 'PHP short open tags (disabled on the new server)'
assert_contains "$(<"$work/report-short-tags")" "$work/www/example.com/public_html/legacy-short.php"
assert_not_contains "$(<"$work/report-short-tags")" 'modern.php'
assert_eq "$work/sites-enabled/custom-site.conf" "$(migrate_report_vhosts)"

# Extra lines relative to an expected file are printed redacted.
printf 'Listen 80\n' >"$work/expected.conf"
printf 'Listen 80\nSetEnv API_TOKEN hunter2\n' >"$work/live.conf"
assert_eq 'SetEnv API_TOKEN <redacted>' "$(migrate_report_extra_lines "$work/live.conf" "$work/expected.conf")"
# Without an installer package list the baseline comes from seed metapackages and priorities; packages the
# setup installs for the recorded options are not extra.
cat >"$work/stub-aptmark" <<'SH'
#!/usr/bin/env bash
printf '%s\n' bash openssh-server ubuntu-server linux-generic iptables-persistent tailscale curl mytool
SH
cat >"$work/stub-dpkg" <<'SH'
#!/usr/bin/env bash
printf 'required bash\noptional mytool\n'
SH
cat >"$work/stub-aptcache" <<'SH'
#!/usr/bin/env bash
[[ "$2" == ubuntu-server ]] || exit 100
printf 'ubuntu-server\n  Depends: openssh-server\n |Recommends: <virtual-thing>\n'
SH
printf 'SETUP_VERSION=6.0.0\nCONFIGURE_WORDPRESS=1\nMYSQL_MODE=local\nUSE_TAILNET=1\nDEPLOY_ENABLED=0\n' >"$work/setup.env"
chmod 600 "$work/setup.env"
export MIGRATE_INITIAL_STATUS_FILE="$work/no-such-file"
packages=$(migrate_report_packages)
assert_contains "$packages" 'installer package list unavailable'
assert_eq mytool "$(grep -v '^(' <<<"$packages")"
printf 'SETUP_VERSION=6.0.0\nCONFIGURE_WORDPRESS=1\nMYSQL_MODE=local\nUSE_TAILNET=0\nDEPLOY_ENABLED=0\n' >"$work/setup.env"
assert_contains "$(migrate_report_packages)" tailscale
sed -i 's/USE_TAILNET=0/USE_TAILNET=1/' "$work/setup.env"

# Firewall: setup rules in iptables-save spelling are silent, operator rules are listed.
printf 'TAILNET_CIDR4="100.64.0.0/10"\nTAILNET_CIDR6="fd7a:115c:a1e0::/48"\n' >"$work/tailnet.env"
mkdir -p "$work/iptables"
cat >"$work/iptables/rules.v4" <<'RULES'
*filter
:INPUT DROP [0:0]
:FORWARD DROP [0:0]
:OUTPUT ACCEPT [0:0]
-A INPUT -i lo -j ACCEPT
-A INPUT -s 100.64.0.0/10 -p tcp --dport 22 -i tailscale0 -j ACCEPT
-A INPUT -p tcp --dport 8080 -j ACCEPT
-A INPUT -j DROP
COMMIT
RULES
cat >"$work/stub-save4" <<'SH'
#!/usr/bin/env bash
cat <<'RULES'
*nat
:PREROUTING ACCEPT [0:0]
-A PREROUTING -p tcp -m tcp --dport 8443 -j REDIRECT --to-ports 443
COMMIT
*filter
:INPUT DROP [12:900]
:FORWARD DROP [0:0]
:OUTPUT ACCEPT [5:300]
:f2b-sshd - [0:0]
:ts-input - [0:0]
-A INPUT -j ts-input
-A INPUT -p tcp -m multiport --dports 22 -j f2b-sshd
-A INPUT -i lo -j ACCEPT
-A INPUT -m conntrack --ctstate RELATED,ESTABLISHED -j ACCEPT
-A INPUT -s 100.64.0.0/10 -i tailscale0 -p tcp -m tcp --dport 22 -j ACCEPT
-A INPUT -p tcp -m tcp --dport 80 -j ACCEPT
-A INPUT -p tcp -m tcp --dport 443 -j ACCEPT
-A INPUT -p icmp -j ACCEPT
-A INPUT -s 203.0.113.7/32 -j DROP
-A INPUT ! -s 100.64.0.0/10 -p tcp -m tcp --dport 80 -j ACCEPT
-A INPUT -p udp -m udp --dport 41641 -j ACCEPT
-A INPUT -j DROP
COMMIT
RULES
SH
assert_eq 'Saved IPv4 rules not from the setup:
filter: -A INPUT -p tcp --dport 8080 -j ACCEPT
Live IPv4 rules not from the setup:
nat: -A PREROUTING -p tcp -m tcp --dport 8443 -j REDIRECT --to-ports 443
filter: -A INPUT -s 203.0.113.7/32 -j DROP
filter: -A INPUT ! -s 100.64.0.0/10 -p tcp -m tcp --dport 80 -j ACCEPT
Saved IPv6 rules not from the setup:
(saved rules unavailable)
Live IPv6 rules not from the setup:
(live rules unavailable)' "$(migrate_report_firewall)"
migrate_report_generate "$work/report" >/dev/null
assert_contains "$(<"$work/report")" '203.0.113.7'
# Unknown tailnet CIDRs cannot render the setup rules, so every rule is listed rather than none.
rm "$work/tailnet.env"
report=$(migrate_report_firewall)
assert_contains "$report" 'cannot render the setup IPv4 rules'
assert_contains "$report" 'filter: -A INPUT -i lo -j ACCEPT'
assert_contains "$report" '203.0.113.7'
echo "PASS: migrate report"
