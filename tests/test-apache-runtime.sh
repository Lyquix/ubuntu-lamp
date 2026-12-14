#!/usr/bin/env bash
# Apache runtime hardening suite: applies the installer's own apache2.conf edit
# block to an Ubuntu-style config, loads that generated config in a real Apache,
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

# Probe every dependency up front; a partial environment would produce a
# confusing mid-test failure instead of one clear skip.
APACHE_BIN=${APACHE_BIN:-/usr/sbin/apache2}
APACHE_MODS=${APACHE_MODS:-/usr/lib/apache2/modules}
mods=(mpm_event authz_core authz_host access_compat setenvif headers reqtimeout mime dir rewrite ssl socache_shmcb)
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

# An Ubuntu-style apache2.conf, then the installer's own edit steps (extracted from lamp-ubuntu24.sh) applied to it.
# The sed range runs from the MaxKeepAliveRequests edit to the mods-available
# deflate guard; dropping the last line excludes the guard itself. Paths are
# retargeted so the snippet edits the temp config, not /etc/apache2.
conf="$srv/apache2.conf"
cat >"$conf" <<CONF
Timeout 300
KeepAlive On
MaxKeepAliveRequests 100
KeepAliveTimeout 5
#<Directory /srv/>
#	Options Indexes FollowSymLinks
#	AllowOverride None
#	Require all granted
#</Directory>
CONF
{
  printf '. "%s/scripts/lib/common.sh"\n' "$PWD"
  printf 'TEMPLATE_DIR="%s/templates"\n' "$PWD"
  printf 'SETUP_DIR="%s"\n' "$srv"
  sed -n '/^echo "Changing MaxKeepAliveRequests/,/^if \[ ! -f \/etc\/apache2\/mods-available\/deflate.conf.orig/p' lamp-ubuntu24.sh \
    | sed '$d' | sed "s#/etc/apache2/apache2.conf#$conf#g; s#/srv/www/#$www/#g; s#/etc/apache2/custom.d#$srv/custom.d#g"
} >"$srv/apply.sh"
grep -q 'apache-bad-bot-blocker.conf' "$srv/apply.sh" || fail "could not extract the installer's apache2.conf edit steps"
assert_exit_code 0 bash "$srv/apply.sh" >/dev/null
# The bad-bot include is optional: the installer must not seed the file, and apache2 -t below must still pass.
[[ ! -e "$srv/custom.d/apache-bad-bot-blocker.conf" ]] || fail "installer must not seed the bad-bot include"
assert_contains "$(<"$conf")" 'IncludeOptional '"$srv"'/custom.d/apache-bad-bot-blocker.conf'
cp "$conf" "$srv/apache2.after-first"
assert_exit_code 0 bash "$srv/apply.sh" >/dev/null
if ! cmp -s "$srv/apache2.after-first" "$conf"; then
  diff -u "$srv/apache2.after-first" "$conf" >&2 || true
  fail "reapplying the installer's Apache edits was not idempotent"
fi
generated=$(<"$conf")

# The generated file must contain the hardened values, and must not contain the
# caching or obsolete directives the installer is supposed to remove.
assert_contains "$generated" 'MaxKeepAliveRequests 200'
assert_contains "$generated" 'KeepAliveTimeout 5'
assert_contains "$generated" 'Timeout 60'
assert_contains "$generated" 'SSLProtocol -all +TLSv1.2 +TLSv1.3'
assert_contains "$generated" 'LimitRequestLine 8190'
assert_not_contains "$generated" 'X-XSS-Protection'
assert_not_contains "$generated" 'Expires'

# Wrapper config: load only the needed modules, then Include the generated
# apache2.conf so the installer's edits are part of the running server. The
# installer's retargeted <Directory $www> block grants access to the test file;
# the global <Directory /> deny stays as a backstop.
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
Include "$conf"
<VirtualHost 127.0.0.1:$port>
	ServerName localhost
	DocumentRoot "$www/site"
	SSLEngine on
	SSLCertificateFile "$srv/cert.pem"
	SSLCertificateKeyFile "$srv/key.pem"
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

echo "PASS: apache runtime hardening"
