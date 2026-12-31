#!/usr/bin/env bash
# Version: 6.0.0
# Apache runtime hardening suite: renders the installer's own conf-enabled drop-ins,
# loads them in a real Apache,
# and proves the policy at runtime: TLS 1.2/1.3 negotiate, a disallowed TLS 1.2
# cipher and TLS 1.1 are refused, security headers are present, caching headers
# are absent, and LimitRequestLine/FieldSize actually return 414/400.
#
# The installer edits are extracted verbatim with sed and retargeted to a temp
# tree, so this tests the deployed config rather than a copy. A control server
# with TLS 1.1 enabled proves the local OpenSSL client can negotiate it before
# the suite claims the hardened server rejected it; if the client cannot, only
# the config line is asserted instead of a false runtime claim.
# External tools: real Apache with the listed modules, curl, openssl, perl,
# python3; otherwise the suite skips (or fails under LYQUIX_TEST_STRICT=1).

set -Eeuo pipefail
cd "$(dirname "$0")/.."
. tests/lib.sh
. scripts/lib/24.04/shared/common.sh

# Probe every dependency up front; a partial environment would produce a
# confusing mid-test failure instead of one clear skip.
APACHE_BIN=${APACHE_BIN:-/usr/sbin/apache2}
APACHE_MODS=${APACHE_MODS:-/usr/lib/apache2/modules}
mods=(mpm_event authz_core authz_host access_compat setenvif env headers reqtimeout mime dir rewrite ssl socache_shmcb remoteip alias)
ok=1
for m in "${mods[@]}"; do [[ -f "$APACHE_MODS/mod_$m.so" ]] || ok=0; done
for tool in curl openssl perl python3; do command -v "$tool" >/dev/null || ok=0; done
[[ -x "$APACHE_BIN" ]] || ok=0
if (( ! ok )); then
  skip "apache runtime hardening test (need $APACHE_BIN, modules ${mods[*]} in $APACHE_MODS, curl, openssl, perl, python3)"
fi

# tmp must be traversable by the Apache worker user (it serves files from here).
tmp=$(mktemp -d); chmod 755 "$tmp"
srv="$tmp/srv"; www="$srv/www"; mkdir -p "$srv/logs" "$srv/run" "$www/site"
stop_apache() { [[ -f "$srv/run/apache.pid" ]] && "$APACHE_BIN" -f "$srv/httpd.conf" -k stop >/dev/null 2>&1 || true; }
trap 'stop_apache; rm -rf "$tmp"' EXIT

port=$(python3 -c 'import socket; s=socket.socket(); s.bind(("127.0.0.1",0)); print(s.getsockname()[1])')
openssl req -x509 -newkey rsa:2048 -nodes -days 1 -subj "/CN=localhost" \
  -keyout "$srv/key.pem" -out "$srv/cert.pem" >/dev/null 2>&1
echo "static file" >"$www/site/static.txt"
echo "index-html" >"$www/site/index.html"
echo "index-php" >"$www/site/index.php"

# Render the installer's templates and combine them into the same single conf file the installer produces.
confdir="$srv/conf"
mkdir -p "$confdir" "$srv/custom.d"
render_template templates/24.04/apache2/secrets.conf.tpl "$confdir/secrets.conf" 0600 \
  ENC_KEY="$(printf 'ab%.0s' {1..32})" ENC_IV="$(printf 'cd%.0s' {1..16})"
render_template templates/24.04/apache2/security.conf.tpl "$confdir/security.conf" 0600 \
  PQ_TLS_GROUPS=
sed -i "s#/etc/apache2/custom.d/remoteip-trusted-proxies.conf#$srv/custom.d/remoteip-trusted-proxies.conf#" \
  "$confdir/security.conf"
render_template templates/24.04/apache2/directory.conf.tpl "$confdir/directory.conf" 0600 \
  SRV_WWW_DIR="$www/" BAD_BOT_INCLUDE="$srv/custom.d/apache-bad-bot-blocker.conf"
render_template templates/24.04/apache2/tuning.conf.tpl "$confdir/tuning.conf" 0600 \
  STARTSERVERS=2 SERVERLIMIT=2 MINSPARETHREADS=21 MAXSPARETHREADS=64 \
  THREADLIMIT=64 THREADSPERCHILD=32 MAXREQUESTWORKERS=64
( umask 077; {
  cat "$confdir/secrets.conf"; printf '\n'
  cat "$confdir/security.conf"; printf '\n'
  cat "$confdir/directory.conf"; printf '\n'
  cat "$confdir/tuning.conf"
} >"$confdir/lyquix.conf" )
generated=$(<"$confdir/lyquix.conf")

# The bad-bot include is optional: the installer must not seed the file, and apache2 -t below must still pass.
[[ ! -e "$srv/custom.d/apache-bad-bot-blocker.conf" ]] || fail "installer must not seed the bad-bot include"
assert_contains "$generated" 'IncludeOptional '"$srv"'/custom.d/apache-bad-bot-blocker.conf'

# The generated files must contain the hardened values, and must not contain the caching or obsolete directives
# the installer is supposed to remove.
assert_contains "$generated" 'MaxKeepAliveRequests 200'
assert_contains "$generated" 'KeepAliveTimeout 5'
assert_contains "$generated" 'Timeout 60'
assert_contains "$generated" 'SSLProtocol -all +TLSv1.2 +TLSv1.3'
assert_contains "$generated" 'LimitRequestLine 8190'
assert_not_contains "$generated" 'X-XSS-Protection'
assert_not_contains "$generated" 'Expires'

# Wrapper config: load only the needed modules, then Include the single managed conf file so the installer's policy
# is part of the running server. The <Directory $www/> block grants access to the test file; the global
# <Directory /> deny stays as a backstop.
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
SSLSessionCache shmcb:$srv/run/ssl_scache(512000)
<Directory />
	AllowOverride None
	Require all denied
</Directory>
# Reproduce the stock dir.conf list; the tuning drop-in must replace it, not append to it.
DirectoryIndex index.html index.cgi index.pl index.php index.xhtml index.htm
Include "$confdir/lyquix.conf"
<VirtualHost 127.0.0.1:$port>
	ServerName localhost
	DocumentRoot "$www/site"
	SSLEngine on
	SSLCertificateFile "$srv/cert.pem"
	SSLCertificateKeyFile "$srv/key.pem"
	RewriteEngine On
	RewriteCond %{REMOTE_ADDR} ^203\\.0\\.113\\.10$
	RewriteRule ^/remoteip$ /remoteip-trusted [R=302,L]
	RewriteRule ^/remoteip$ /remoteip-untrusted [R=302,L]
</VirtualHost>
CONF
} >"$srv/httpd.conf"

if ! "$APACHE_BIN" -t -f "$srv/httpd.conf" >"$srv/test.log" 2>&1; then
  cat "$srv/test.log" >&2; fail "apache2 -t rejected the installer-generated configuration"
fi

# The server's own OpenSSL config must not hide the Apache directives (Ubuntu sets MinProtocol TLSv1.2).
# An empty OPENSSL_CONF stops the distro crypto policy from refusing TLS 1.1
# before Apache ever sees the handshake, which would make the control useless.
: >"$srv/empty-openssl.cnf"
start_apache() { # <conf>
  OPENSSL_CONF="$srv/empty-openssl.cnf" "$APACHE_BIN" -f "$1" -k start >"$srv/start.log" 2>&1 || return 1
  for _ in $(seq 1 50); do curl -sk -o /dev/null "https://127.0.0.1:$port/" && return 0; sleep 0.1; done
}
connect() { echo | timeout 15 openssl s_client -connect "127.0.0.1:$port" -servername localhost "$@" 2>&1 || true; }

# Control: the same config but with TLS 1.1 allowed must negotiate TLS 1.1, proving the probe can detect it.
# Without this, "TLS 1.1 refused" could just mean the client or its OpenSSL
# config cannot do TLS 1.1. SECLEVEL=0 is needed for the legacy cipher.
{ cat "$srv/httpd.conf"; printf 'SSLProtocol -all +TLSv1.1 +TLSv1.2\nSSLCipherSuite ALL:@SECLEVEL=0\n'; } >"$srv/httpd-control.conf"
if ! start_apache "$srv/httpd-control.conf"; then
  cat "$srv/start.log" >&2; skip "apache runtime hardening test (apache2 cannot run here)"
fi
control_out=$(connect -tls1_1 -cipher 'ALL:@SECLEVEL=0')
# Wait for the control server to exit before rebinding the same port for the
# hardened server; otherwise start_apache can fail with EADDRINUSE.
"$APACHE_BIN" -f "$srv/httpd-control.conf" -k stop >/dev/null 2>&1 || true
for _ in $(seq 1 50); do [[ -f "$srv/run/apache.pid" ]] || break; sleep 0.1; done

if ! start_apache "$srv/httpd.conf"; then
  cat "$srv/start.log" >&2; fail "apache2 failed to start with the installer-generated configuration"
fi

# DirectoryIndex is a list directive: a later file appends to the stock list unless it resets it first. The tuning
# drop-in must make index.php win over index.html, which the stock list would otherwise serve first.
assert_eq "index-php" "$(curl -sk --max-time 10 "https://127.0.0.1:$port/")" "DirectoryIndex precedence"

connect() { echo | timeout 15 openssl s_client -connect "127.0.0.1:$port" -servername localhost "$@" 2>&1 || true; }

# TLS 1.2 must negotiate an ECDHE cipher from the configured list; a server
# that silently fell back to a static-RSA cipher or another protocol fails here.
out=$(connect -tls1_3)
assert_contains "$out" 'New, TLSv1.3, Cipher is'
out=$(connect -tls1_2)
assert_contains "$out" 'New, TLSv1.2, Cipher is ECDHE-'
# A TLS 1.2 cipher outside the configured list must be refused
out=$(connect -tls1_2 -cipher 'AES128-SHA:@SECLEVEL=0')
assert_not_contains "$out" 'Cipher is AES128-SHA'

# TLS 1.1 must be refused by the server, but only claim that if the control shows the client can negotiate it.
# Otherwise the local OpenSSL distro policy (MinProtocol) would already block
# the handshake, and asserting "protocol version alert" would be meaningless.
out=$(connect -tls1_1 -cipher 'ALL:@SECLEVEL=0')
if [[ "$control_out" == *'Protocol  : TLSv1.1'* && "$control_out" != *'New, (NONE)'* ]]; then
  assert_contains "$out" 'alert protocol version'
  assert_contains "$out" 'New, (NONE), Cipher is (NONE)'
  echo "OK: server rejected TLS 1.1 (control server with TLS 1.1 enabled negotiated it)"
else
  echo "NOTE: local OpenSSL client cannot negotiate TLS 1.1; not claiming server-side rejection, asserting config only"
  assert_contains "$generated" 'SSLProtocol -all +TLSv1.2 +TLSv1.3'
fi

# Headers: the lowercase form is checked because Apache/curl casing is not part
# of the contract, and the negative checks prove mod_expires/headers did not add
# caching or the obsolete X-XSS-Protection.
headers=$(curl -skI --max-time 10 "https://127.0.0.1:$port/static.txt")
assert_contains "$headers" '200'
assert_contains "$headers" 'X-Content-Type-Options: nosniff'
assert_contains "$headers" 'Strict-Transport-Security'
assert_not_contains "${headers,,}" $'\nexpires:'
assert_not_contains "${headers,,}" $'\ncache-control:'
assert_not_contains "${headers,,}" 'x-xss-protection'

# Request limits are enforced at runtime: a 9000-char URI must be rejected with
# 414 (LimitRequestLine) and a 9000-char header with 400 (LimitRequestFieldSize),
# proving the directives are active rather than merely present in the file.
long=$(python3 -c 'print("a"*9000)')
assert_eq 414 "$(curl -sk -o /dev/null -w '%{http_code}' --max-time 10 "https://127.0.0.1:$port/$long")" "LimitRequestLine"
assert_eq 400 "$(curl -sk -o /dev/null -w '%{http_code}' --max-time 10 -H "X-Big: $long" "https://127.0.0.1:$port/static.txt")" "LimitRequestFieldSize"

# mod_remoteip is enabled in every case, but inert until the optional trusted-proxy file configures a header.
# The main server has no provider file, so a spoofed header must be ignored.
location=$(curl -sk -o /dev/null -w '%{redirect_url}' --max-time 10 -H 'CF-Connecting-IP: 203.0.113.10' \
  "https://127.0.0.1:$port/remoteip")
assert_eq "https://127.0.0.1:$port/remoteip-untrusted" "$location" "unconfigured mod_remoteip changed REMOTE_ADDR"

# With the loopback test client trusted via the optional include, the configured header is accepted, proving the
# include path and mod_remoteip configuration work without forcing a provider in the managed template.
"$APACHE_BIN" -f "$srv/httpd.conf" -k stop >/dev/null 2>&1 || true
for _ in $(seq 1 50); do [[ -f "$srv/run/apache.pid" ]] || break; sleep 0.1; done
cat >"$srv/custom.d/remoteip-trusted-proxies.conf" <<'CONF'
RemoteIPHeader CF-Connecting-IP
RemoteIPTrustedProxy 127.0.0.1
CONF
trusted_conf="$srv/httpd-trusted.conf"
cp "$srv/httpd.conf" "$trusted_conf"
if ! OPENSSL_CONF="$srv/empty-openssl.cnf" "$APACHE_BIN" -f "$trusted_conf" -k start >"$srv/start-trusted.log" 2>&1; then
  cat "$srv/start-trusted.log" >&2; fail "apache2 failed to start with a trusted test proxy"
fi
for _ in $(seq 1 50); do curl -sk -o /dev/null "https://127.0.0.1:$port/" && break; sleep 0.1; done
location=$(curl -sk -o /dev/null -w '%{redirect_url}' --max-time 10 -H 'CF-Connecting-IP: 203.0.113.10' \
  "https://127.0.0.1:$port/remoteip")
assert_eq "https://127.0.0.1:$port/remoteip-trusted" "$location" "trusted CF-Connecting-IP header was not restored"
location=$(curl -sk -o /dev/null -w '%{redirect_url}' --max-time 10 -H 'X-Forwarded-For: 203.0.113.10' \
  "https://127.0.0.1:$port/remoteip")
assert_eq "https://127.0.0.1:$port/remoteip-untrusted" "$location" "X-Forwarded-For must not be used when RemoteIPHeader is CF-Connecting-IP"
"$APACHE_BIN" -f "$trusted_conf" -k stop >/dev/null 2>&1 || true

# Maintenance mode runtime: SetEnvIf makes production visible during mod_rewrite (SetEnv alone is too late).
# The "bad" vhost keeps only SetEnv to prove this test catches the original ordering bug.
maint_port=$(python3 -c 'import socket; s=socket.socket(); s.bind(("127.0.0.1",0)); print(s.getsockname()[1])')
maint_root="$srv/maintenance"
mkdir -p "$maint_root/good" "$maint_root/bad"
printf 'static-good\n' >"$maint_root/good/static.txt"
printf 'static-bad\n' >"$maint_root/bad/static.txt"
printf '<?php pragma\n' >"$maint_root/good/dynamic.php"
printf '<?php pragma\n' >"$maint_root/bad/dynamic.php"
printf '<html><body>maintenance-fixture</body></html>\n' >"$maint_root/maintenance.html"
sed "s#/etc/lyquix/maintenance.html#$maint_root/maintenance.html#" \
  templates/24.04/apache2/maintenance.conf.tpl >"$maint_root/maintenance.conf"
{
  for m in "${mods[@]}"; do echo "LoadModule ${m}_module $APACHE_MODS/mod_$m.so"; done
  cat <<CONF
ServerRoot "$srv"
ServerName localhost
PidFile "$srv/run/apache-maint.pid"
Mutex file:$srv/run
ErrorLog "$srv/logs/maint-error.log"
LogLevel warn
Listen 127.0.0.1:$maint_port
TypesConfig /dev/null
UseCanonicalName Off
<VirtualHost 127.0.0.1:$maint_port>
	ServerName good.example
	DocumentRoot "$maint_root/good"
	SetEnv WPCONFIG_ENVNAME production
	SetEnvIf Request_URI "^" WPCONFIG_ENVNAME=production
	Include "$maint_root/maintenance.conf"
</VirtualHost>
<VirtualHost 127.0.0.1:$maint_port>
	ServerName bad.example
	DocumentRoot "$maint_root/bad"
	SetEnv WPCONFIG_ENVNAME production
	Include "$maint_root/maintenance.conf"
</VirtualHost>
CONF
} >"$maint_root/httpd.conf"
assert_exit_code 0 "$APACHE_BIN" -t -f "$maint_root/httpd.conf" >/dev/null 2>&1
if ! "$APACHE_BIN" -f "$maint_root/httpd.conf" -k start >"$maint_root/start.log" 2>&1; then
  cat "$maint_root/start.log" >&2; fail "apache2 failed to start for maintenance runtime check"
fi
for _ in $(seq 1 50); do curl -s -o /dev/null -H 'Host: good.example' "http://127.0.0.1:$maint_port/static.txt" && break; sleep 0.1; done
assert_eq "503" "$(curl -s -o "$maint_root/body" -w '%{http_code}' --max-time 10 -H 'Host: good.example' "http://127.0.0.1:$maint_port/missing")" "SetEnvIf production maintenance 503"
assert_contains "$(<"$maint_root/body")" 'maintenance-fixture'
assert_eq "200" "$(curl -s -o /dev/null -w '%{http_code}' --max-time 10 -H 'Host: good.example' "http://127.0.0.1:$maint_port/static.txt")" "static file stays available in maintenance"
assert_eq "503" "$(curl -s -o /dev/null -w '%{http_code}' --max-time 10 -H 'Host: good.example' "http://127.0.0.1:$maint_port/dynamic.php")" "dynamic PHP route gets maintenance"
assert_eq "404" "$(curl -s -o /dev/null -w '%{http_code}' --max-time 10 -H 'Host: bad.example' "http://127.0.0.1:$maint_port/missing")" "SetEnv alone must not satisfy maintenance rewrite"
"$APACHE_BIN" -f "$maint_root/httpd.conf" -k stop >/dev/null 2>&1 || true

echo "PASS: apache runtime hardening"
