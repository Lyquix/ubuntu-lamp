#!/usr/bin/env bash
# Version: 6.0.0
# End to end: wp-cron.sh against a real Apache serving a production site with
# the real production .htaccess (assembled like deploy-config.php does). The
# bare ServerName is redirected to www.<domain>, so wp-cron.sh must request the
# www alias to succeed. A control run with the alias removed reproduces the old
# failure (301), proving the assertion is about behavior, not just config text.
#
# No application server is faked: Apache loads the real templates, serves a
# static wp-cron.php, and uses a throwaway self-signed certificate. A curl
# wrapper adds --cacert and a port-less Host header (as a request to :443 would
# have) while still logging the arguments wp-cron.sh passed.
# External tools: real Apache with the listed modules, curl, openssl, php,
# python3 and flock; otherwise the suite skips (or fails in strict mode).

set -Eeuo pipefail
cd "$(dirname "$0")/.."
repo=$PWD
. tests/lib.sh
. scripts/lib/24.04/shared/common.sh

# Probe everything up front so a missing tool produces one clear skip instead of
# a confusing failure halfway through the Apache setup.
APACHE_BIN=${APACHE_BIN:-/usr/sbin/apache2}
APACHE_MODS=${APACHE_MODS:-/usr/lib/apache2/modules}
mods=(mpm_event authz_core authz_host mime dir env rewrite ssl socache_shmcb)
ok=1
for m in "${mods[@]}"; do [[ -f "$APACHE_MODS/mod_$m.so" ]] || ok=0; done
for tool in curl openssl php python3 flock; do command -v "$tool" >/dev/null || ok=0; done
[[ -x "$APACHE_BIN" ]] || ok=0
(( ok )) || skip "wp-cron runtime test (need $APACHE_BIN, modules ${mods[*]}, curl, openssl, php, python3, flock)"

# tmp must be traversable by the Apache worker user; the auth and key material
# live under 0700 subdirectories where needed.
tmp=$(mktemp -d)
cron_script="$tmp/wp-cron.sh"
sed -e "s#^LIB_DIR=.*#LIB_DIR=$repo/scripts/lib/24.04#" -e "s#^LOG_FILE=.*#LOG_FILE=$tmp/wp-cron.log#" "$repo/scripts/sbin/24.04/wp-cron.sh" >"$cron_script"
chmod 755 "$cron_script"; chmod 755 "$tmp"
srv="$tmp/srv"; www="$tmp/www"; mkdir -p "$srv/logs" "$srv/run" "$srv/sites" "$tmp/locks" "$tmp/auth" "$tmp/bin"
chmod 700 "$tmp/auth"
stop_apache() { [[ -f "$srv/run/apache.pid" ]] && "$APACHE_BIN" -f "$srv/httpd.conf" -k stop >/dev/null 2>&1 || true; }
trap 'stop_apache; rm -rf "$tmp"' EXIT

# The template's "RewriteCond %{SERVER_PORT} 80" is an unanchored regex, so avoid ports containing "80"
# (e.g. 8080 or 18080) or the production redirect would fire on an https request.
port=$(python3 -c '
import socket
while True:
    s = socket.socket(); s.bind(("127.0.0.1", 0)); p = s.getsockname()[1]; s.close()
    if "80" not in str(p): print(p); break')

# The certificate must cover both names because curl validates the URL host
# against the SAN (SNI) even though --resolve points it at 127.0.0.1.
domain=example.net
cat >"$tmp/san.cnf" <<EOF
[req]
distinguished_name = dn
[dn]
[san]
subjectAltName = DNS:$domain,DNS:www.$domain
EOF
openssl req -x509 -newkey rsa:2048 -nodes -days 1 -subj "/CN=$domain" -extensions san -config "$tmp/san.cnf" \
  -keyout "$srv/key.pem" -out "$srv/cert.pem" >/dev/null 2>&1

# Production site: real templates, assembled in the deploy order (environment,
# redirects, 404, base). Using the same templates rather than a hand-written
# .htaccess keeps the redirect/canonical behavior under test in sync with what
# the installer actually deploys.
root="$www/$domain/public_html"; mkdir -p "$root"
render_template templates/24.04/public_html/htaccess.production.tpl "$tmp/production" 0644 PRODUCTION_CANONICAL="www.$domain"
render_template templates/24.04/public_html/htaccess.redirects.tpl "$tmp/redirects" 0644
render_template templates/24.04/public_html/htaccess.404.tpl "$tmp/404" 0644
render_template templates/24.04/public_html/htaccess.base.tpl "$tmp/base" 0644
cat "$tmp/production" <(echo) "$tmp/redirects" <(echo) "$tmp/404" <(echo) "$tmp/base" >"$root/.htaccess"
printf "<?php\ndefine('DISABLE_WP_CRON', true);\n" >"$root/wp-config.php"
echo "cron ran" >"$root/wp-cron.php"
echo "index" >"$root/index.php"

# One vhost file, read both by Apache and by wp-cron.sh (as /etc/apache2/sites-enabled would be).
# It binds to 127.0.0.1 so the test never exposes a port publicly; the
# WPCONFIG_ENVNAME/CANONICAL_HOST SetEnv lines are what the script parses.
cat >"$srv/sites/$domain.conf" <<CONF
<VirtualHost 127.0.0.1:$port>
	ServerName $domain
	ServerAlias www.$domain
	DocumentRoot $root/
	SetEnv WPCONFIG_ENVNAME production
	SetEnv WPCONFIG_CANONICAL_HOST www.$domain
	SSLEngine on
	SSLCertificateFile "$srv/cert.pem"
	SSLCertificateKeyFile "$srv/key.pem"
</VirtualHost>
CONF
{
  for m in "${mods[@]}"; do echo "LoadModule ${m}_module $APACHE_MODS/mod_$m.so"; done
  cat <<CONF
ServerRoot "$srv"
ServerName localhost
PidFile "$srv/run/apache.pid"
Mutex file:$srv/run
ErrorLog "$srv/logs/error.log"
LogLevel warn
Listen 127.0.0.1:$port
TypesConfig /dev/null
DirectoryIndex index.php
SSLSessionCache shmcb:$srv/run/ssl_scache(512000)
<Directory />
	AllowOverride None
	Require all denied
</Directory>
<Directory "$www">
	AllowOverride All
	Options FollowSymLinks
	Require all granted
</Directory>
Include "$srv/sites/*.conf"
CONF
} >"$srv/httpd.conf"

"$APACHE_BIN" -t -f "$srv/httpd.conf" >"$srv/test.log" 2>&1 || { cat "$srv/test.log" >&2; fail "apache2 -t rejected the test configuration"; }
if ! "$APACHE_BIN" -f "$srv/httpd.conf" -k start >"$srv/start.log" 2>&1; then
  cat "$srv/start.log" >&2; skip "wp-cron runtime test (apache2 cannot run here)"
fi
for _ in $(seq 1 50); do curl -sk -o /dev/null "https://127.0.0.1:$port/" && break; sleep 0.1; done

# On a server the request goes to port 443, so the Host header has no port; the test port is dropped from the
# Host header to match (the production rewrite compares the full HTTP_HOST).
# The fixture really redirects the bare name and serves the www name; -cacert
# makes curl trust the throwaway CA.
code() { curl -s -o /dev/null -w '%{http_code} %{redirect_url}' --cacert "$srv/cert.pem" --max-time 10 -H "Host: $1" --resolve "$1:$port:127.0.0.1" "https://$1:$port/wp-cron.php?doing_wp_cron"; }
assert_eq "301 https://www.$domain/wp-cron.php?doing_wp_cron" "$(code "$domain")" "bare production name is redirected"
assert_eq "200 " "$(code "www.$domain")" "www production name is served"

# The real curl, trusting the test CA (a server has a publicly trusted certificate) and sending the Host header
# without the test port, as a request to port 443 would. It logs the arguments
# first, then execs curl so wp-cron.sh sees genuine exit/status behavior.
cat >"$tmp/bin/curl" <<EOF
#!/bin/bash
printf '%s\n' "\$*" >>"$tmp/curl.log"
host=""
for a in "\$@"; do case "\$a" in https://*) host=\${a#https://}; host=\${host%%[:/]*} ;; esac; done
exec curl --cacert "$srv/cert.pem" -H "Host: \$host" "\$@"
EOF
chmod +x "$tmp/bin/curl"

run_cron() {
  env SITES_ENABLED_DIR="$srv/sites" SITE_AUTH_DIR="$tmp/auth" LOCK_DIR="$tmp/locks" \
    WEB_ROOT="$www" DETECT_PHP="$repo/scripts/lib/24.04/wp/wp-cron-detect.php" CURL_BIN="$tmp/bin/curl" TMPDIR="$tmp" "$cron_script" "$@"
}
# The assertions cover both sides: the log says success AND the curl argv proves
# the request actually used the www alias with --resolve (not a lucky redirect
# followed by curl).
run_cron || fail "wp-cron.sh failed"
log=$(<"$tmp/wp-cron.log")
assert_contains "$log" "site=$domain env=production status=ok http=200"
assert_contains "$(<"$tmp/curl.log")" "--resolve www.$domain:$port:127.0.0.1"
assert_contains "$(<"$tmp/curl.log")" "https://www.$domain:$port/wp-cron.php?doing_wp_cron"

# Control: without the www alias the same site fails on the redirect, which is
# what every production site did before. Removing both ServerAlias and the
# canonical SetEnv makes the script use its legacy www.<ServerName> guess; the
# still-rendered production .htaccess redirects that request, yielding 301.
sed -i '/ServerAlias/d;/WPCONFIG_CANONICAL_HOST/d' "$srv/sites/$domain.conf"
: >"$tmp/wp-cron.log"
run_cron || fail "wp-cron.sh failed (control)"
assert_contains "$(<"$tmp/wp-cron.log")" "site=$domain env=production status=failed reason=http-status http=301"

echo "PASS: wp-cron runtime"
