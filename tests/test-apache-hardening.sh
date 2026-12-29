#!/usr/bin/env bash
# Version: 6.0.0
# Apache hardening policy suite: static checks that the installer writes the
# intended TLS policy (TLS 1.2/1.3 only, an explicit modern cipher list, no
# server cipher preference, session tickets off), request limits that blunt
# slowloris/oversized-request abuse, and the security headers the app expects.
# It also proves caching is left to the WordPress plugin (no mod_expires) and
# that the obsolete X-XSS-Protection header is gone.
#
# No server is started: every assertion reads scripts/lib/24.04/setup/main.sh, so this suite is
# fast and runs anywhere. Runtime behavior is covered by test-apache-runtime.sh.
# External tools: bash, grep.

set -Eeuo pipefail
cd "$(dirname "$0")/.."
. tests/lib.sh

script=$(<scripts/lib/24.04/setup/main.sh)
apache_module=$(<scripts/lib/24.04/setup/apache.sh)
apache_security=$(<templates/24.04/apache2/security.conf.tpl)
apache_tuning=$(<templates/24.04/apache2/tuning.conf.tpl)
apache_srv_www=$(<templates/24.04/apache2/directory.conf.tpl)

# TLS: the negative assertion matters because a plain "SSLProtocol TLSv1.2"
# line would *replace* the default and silently drop TLS 1.3. The policy lives
# in the security template now, not in an installer heredoc.
assert_contains "$apache_security" 'SSLProtocol -all +TLSv1.2 +TLSv1.3'
assert_contains "$apache_security" 'SSLCipherSuite ECDHE-ECDSA-AES128-GCM-SHA256:ECDHE-RSA-AES128-GCM-SHA256:ECDHE-ECDSA-AES256-GCM-SHA384:ECDHE-RSA-AES256-GCM-SHA384:ECDHE-ECDSA-CHACHA20-POLY1305:ECDHE-RSA-CHACHA20-POLY1305:DHE-RSA-AES128-GCM-SHA256:DHE-RSA-AES256-GCM-SHA384'
assert_contains "$apache_security" 'SSLHonorCipherOrder off'
assert_contains "$apache_security" 'SSLSessionTickets off'
assert_not_contains "$apache_security" 'SSLProtocol TLSv1.2'
# Post-quantum hybrid key exchange is rendered on 26.04, where Apache uses OpenSSL 3.5. Ubuntu 24.04 links
# OpenSSL 3.0 and would reject the group name, so the 24.04 profile passes an empty value.
assert_contains "$apache_security" '{{PQ_TLS_GROUPS}}'
release24=$(<scripts/lib/24.04/shared/release.sh)
release26=$(<scripts/lib/26.04/shared/release.sh)
assert_contains "$release24" 'PQ_TLS_GROUPS='
assert_not_contains "$release24" 'SSLOpenSSLConfCmd'
assert_contains "$release26" 'SSLOpenSSLConfCmd Groups X25519MLKEM768:X25519:prime256v1:secp384r1'
assert_contains "$apache_module" 'PQ_TLS_GROUPS="${PQ_TLS_GROUPS:-}"'

# The managed settings are one conf-enabled drop-in, not edits to apache2.conf or the stock module conffiles.
# Secrets, security, directory and tuning templates are rendered to private temp files and combined into lyquix.conf.
assert_contains "$apache_module" 'render_template "$TEMPLATE_DIR/apache2/secrets.conf.tpl" "$tmp/secrets.conf" 0600'
assert_contains "$apache_module" 'render_template "$TEMPLATE_DIR/apache2/security.conf.tpl" "$tmp/security.conf" 0600'
assert_contains "$apache_module" 'render_template "$TEMPLATE_DIR/apache2/directory.conf.tpl" "$tmp/directory.conf" 0600'
assert_contains "$apache_module" 'render_template "$TEMPLATE_DIR/apache2/tuning.conf.tpl" "$tmp/tuning.conf" 0600'
assert_contains "$apache_module" 'engine_manage_file "$APACHE_CONF" "$tmp/lyquix.conf" 0600'
assert_contains "$apache_module" 'chmod 600 "$out"'
assert_contains "$apache_module" 'APACHE_CONFS_ENABLE=(lyquix)'
assert_contains "$apache_module" 'a2enconf "${APACHE_CONFS_ENABLE[@]}"'
for source in "$script" "$apache_module"; do
  assert_not_contains "$source" 'a2enconf lyquix-security'
  assert_not_contains "$source" 'a2enconf lyquix-srv-www'
  assert_not_contains "$source" 'a2enconf lyquix-tuning'
  assert_not_contains "$source" 'lyquix-security.conf'
  assert_not_contains "$source" 'lyquix-srv-www.conf'
  assert_not_contains "$source" 'lyquix-tuning.conf'
  assert_not_contains "$source" 'apache2.conf.orig'
  assert_not_contains "$source" 'mods-available/deflate.conf'
  assert_not_contains "$source" 'mods-available/mime.conf'
  assert_not_contains "$source" 'mods-available/dir.conf'
  assert_not_contains "$source" 'mods-available/mpm_event.conf'
  assert_not_contains "$source" 'replace_apache_setting'
  assert_not_contains "$source" 'FIND='
  assert_not_contains "$source" 'REPLACE='
done

# Timeouts and request limits live in the security drop-in.
assert_contains "$apache_security" 'MaxKeepAliveRequests 200'
assert_contains "$apache_security" 'KeepAliveTimeout 5'
assert_contains "$apache_security" 'Timeout 60'
assert_contains "$apache_security" 'RequestReadTimeout header=20-40,MinRate=500 body=20,MinRate=500'
assert_contains "$apache_security" 'LimitRequestBody 67108864'
assert_contains "$apache_security" 'LimitRequestFields 100'
assert_contains "$apache_security" 'LimitRequestFieldSize 8190'
assert_contains "$apache_security" 'LimitRequestLine 8190'

# MPM sizing, compression, font MIME types and the PHP directory index are in the tuning drop-in.
for needle in 'StartServers		{{STARTSERVERS}}' 'ServerLimit		{{SERVERLIMIT}}' \
  'ThreadsPerChild		{{THREADSPERCHILD}}' 'MaxRequestWorkers	{{MAXREQUESTWORKERS}}' \
  'AddOutputFilterByType DEFLATE image/svg+xml' 'AddOutputFilterByType DEFLATE application/x-font-woff2' \
  'AddType application/x-font-woff2 .woff2' 'DirectoryIndex disabled' 'DirectoryIndex index.php'; do
  assert_contains "$apache_tuning" "$needle"
done

# Remote visitor IPs: mod_remoteip is always enabled, trusts the published Cloudflare ranges, and leaves room
# for other reverse proxies without trusting arbitrary client headers.
for range in 173.245.48.0/20 103.21.244.0/22 103.22.200.0/22 103.31.4.0/22 141.101.64.0/18 \
  108.162.192.0/18 190.93.240.0/20 188.114.96.0/20 197.234.240.0/22 198.41.128.0/17 162.158.0.0/15 \
  104.16.0.0/13 104.24.0.0/14 172.64.0.0/13 131.0.72.0/22 \
  2400:cb00::/32 2606:4700::/32 2803:f800::/32 2405:b500::/32 2405:8100::/32 2a06:98c0::/29 2c0f:f248::/32; do
  assert_contains "$apache_security" "RemoteIPTrustedProxy $range"
done
assert_contains "$apache_security" 'RemoteIPHeader X-Forwarded-For'
assert_contains "$apache_security" 'IncludeOptional /etc/apache2/custom.d/remoteip-trusted-proxies.conf'

# Only the modules that implement these policies are enabled: reqtimeout for
# the request limits, headers for the security headers. expires must stay off
# because mod_expires would fight the WordPress caching plugin.
assert_contains "$apache_module" 'APACHE_MODULES_ENABLE=(headers rewrite ssl proxy_fcgi setenvif mpm_event http2 security2 reqtimeout remoteip)'
assert_contains "$apache_module" 'a2enmod "${APACHE_MODULES_ENABLE[@]}"'
assert_not_contains "$apache_module" ' expires'
if grep -nE '^[[:space:]]*a2enmod [a-z]' scripts/lib/24.04/setup/main.sh scripts/lib/24.04/setup/apache.sh; then
  fail "module enable lists must come from APACHE_MODULES_ENABLE"
fi

if grep -nE 'Expires(Active|Default|ByType)' templates/24.04/apache2/security.conf.tpl templates/24.04/apache2/directory.conf.tpl; then
  fail "Apache Expires directives must not be present (caching is owned by the WordPress plugin)"
fi

# X-XSS-Protection is deliberately not set (obsolete and can introduce
# side-channels); every required header must be present, including the CSP
# report-only header used to roll out a policy without breaking the site.
assert_not_contains "$apache_srv_www" 'X-XSS-Protection'
for header in X-Content-Type-Options X-Frame-Options Strict-Transport-Security Referrer-Policy Content-Security-Policy-Report-Only; do
  assert_contains "$apache_srv_www" "Header set $header"
done
echo "PASS: apache hardening"
