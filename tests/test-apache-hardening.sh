#!/usr/bin/env bash
# Apache hardening policy suite: static checks that the installer writes the
# intended TLS policy (TLS 1.2/1.3 only, an explicit modern cipher list, no
# server cipher preference, session tickets off), request limits that blunt
# slowloris/oversized-request abuse, and the security headers the app expects.
# It also proves caching is left to the WordPress plugin (no mod_expires) and
# that the obsolete X-XSS-Protection header is gone.
#
# No server is started: every assertion reads lamp-ubuntu24.sh, so this suite is
# fast and runs anywhere. Runtime behavior is covered by test-apache-runtime.sh.
# External tools: bash, grep.

set -Eeuo pipefail
cd "$(dirname "$0")/.."
. tests/lib.sh

script=$(<lamp-ubuntu24.sh)
apache_security=$(<templates/apache2/apache2-security.conf.tpl)
apache_srv_www=$(<templates/apache2/apache2-srv-www.conf.tpl)

# TLS: the negative assertion matters because a plain "SSLProtocol TLSv1.2"
# line would *replace* the default and silently drop TLS 1.3. The policy lives
# in the security template now, not in an installer heredoc.
assert_contains "$apache_security" 'SSLProtocol -all +TLSv1.2 +TLSv1.3'
assert_contains "$apache_security" 'SSLCipherSuite ECDHE-ECDSA-AES128-GCM-SHA256:ECDHE-RSA-AES128-GCM-SHA256:ECDHE-ECDSA-AES256-GCM-SHA384:ECDHE-RSA-AES256-GCM-SHA384:ECDHE-ECDSA-CHACHA20-POLY1305:ECDHE-RSA-CHACHA20-POLY1305:DHE-RSA-AES128-GCM-SHA256:DHE-RSA-AES256-GCM-SHA384'
assert_contains "$apache_security" 'SSLHonorCipherOrder off'
assert_contains "$apache_security" 'SSLSessionTickets off'
assert_not_contains "$apache_security" 'SSLProtocol TLSv1.2'

# Request limits: the installer uses replace_apache_setting for these scalar
# directives, so asserting the helper calls catches both a wrong value and a
# directive that would be appended instead of replacing Ubuntu's default.
assert_contains "$script" "replace_apache_setting /etc/apache2/apache2.conf '^\\s*MaxKeepAliveRequests \\s*\\d*' 'MaxKeepAliveRequests 200'"
assert_contains "$script" "replace_apache_setting /etc/apache2/apache2.conf '^\\s*KeepAliveTimeout \\s*\\d*' 'KeepAliveTimeout 5'"
assert_contains "$script" 'replace_apache_setting /etc/apache2/mods-available/mpm_event.conf'
assert_not_contains "$script" 'FIND='
assert_not_contains "$script" 'REPLACE='
assert_contains "$apache_security" 'RequestReadTimeout header=20-40,MinRate=500 body=20,MinRate=500'
assert_contains "$apache_security" 'LimitRequestBody 67108864'
assert_contains "$apache_security" 'LimitRequestFields 100'
assert_contains "$apache_security" 'LimitRequestFieldSize 8190'
assert_contains "$apache_security" 'LimitRequestLine 8190'

# Only the modules that implement these policies are enabled: reqtimeout for
# the request limits, headers for the security headers. expires must stay off
# because mod_expires would fight the WordPress caching plugin.
a2enmod_line=$(grep -E '^a2enmod ' lamp-ubuntu24.sh)
assert_contains "$a2enmod_line" ' reqtimeout'
assert_not_contains "$a2enmod_line" ' expires'
assert_contains "$a2enmod_line" ' headers'

if grep -nE 'Expires(Active|Default|ByType)' templates/apache2/apache2-security.conf.tpl templates/apache2/apache2-srv-www.conf.tpl; then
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
