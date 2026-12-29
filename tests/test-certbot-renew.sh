#!/usr/bin/env bash
# Version: 6.0.0
# Proves certbot-renew.sh is a clean no-op when cron runs it before any managed certificate is configured:
# no production vhost, no SSL vhost, or only non-Certbot certificates must exit 0 without requiring a log
# directory, creating output directories, or invoking certbot.
set -Eeuo pipefail
cd "$(dirname "$0")/.."
. tests/lib.sh

work=$(mktemp -d); trap 'rm -rf "$work"' EXIT
repo=$PWD
script_copy="$work/certbot-renew.sh"
sed "s|^LIB_DIR=/usr/local/lib/lyquix$|LIB_DIR=\"$repo/scripts/lib/24.04\"|" scripts/sbin/24.04/certbot-renew.sh >"$script_copy"
grep -qF "LIB_DIR=\"$repo/scripts/lib/24.04\"" "$script_copy" || fail "could not point certbot-renew at the checkout"

run_renew() { # run_renew SITES_DIR
  local sites=$1
  SITES_ENABLED_DIR="$sites" bash "$script_copy" >"$work/out" 2>"$work/err"
}

# 1. A fresh server has no enabled vhosts yet. Cron must not fail looking for a production log directory.
sites1="$work/sites-empty"
mkdir -p "$sites1"
run_renew "$sites1" || fail "certbot-renew failed with no vhosts: $(<"$work/err")"
assert_eq "" "$(<"$work/out")" "no stdout without certificates"
assert_eq "" "$(<"$work/err")" "no stderr without certificates"
[[ -z "$(find "$work" -name 'certbot-renew.log' -print -quit)" ]] || fail "no-certificate run created a log file"

# 2. Production vhost exists but has no certificate. The script must exit 0 without creating the log directory
#    or writing an empty status block.
sites2="$work/sites-production-no-cert"
logdir2="$work/logs-not-created"
mkdir -p "$sites2"
cat >"$sites2/example.com.conf" <<EOF
<VirtualHost *:80>
	ServerName www.example.com
	DocumentRoot /srv/www/example.com/public_html
	SetEnv WPCONFIG_ENVNAME production
	SetEnvIf Request_URI "^" WPCONFIG_ENVNAME=production
	CustomLog $logdir2/access.log combined
</VirtualHost>
EOF
run_renew "$sites2" || fail "certbot-renew failed with a production vhost but no certs: $(<"$work/err")"
assert_eq "" "$(<"$work/out")" "no stdout with production vhost and no certs"
assert_eq "" "$(<"$work/err")" "no stderr with production vhost and no certs"
[[ ! -e "$logdir2" ]] || fail "no-certificate run created the log directory $logdir2"

# 3. Custom (non-Certbot) SSL certificate paths are not managed lineages, so the run is still a no-op.
sites3="$work/sites-custom-cert"
logdir3="$work/logs-custom-cert"
mkdir -p "$sites3"
cat >"$sites3/example.com-le-ssl.conf" <<EOF
<IfModule mod_ssl.c>
<VirtualHost *:443>
	ServerName www.example.com
	DocumentRoot /srv/www/example.com/public_html
	SetEnv WPCONFIG_ENVNAME production
	SetEnvIf Request_URI "^" WPCONFIG_ENVNAME=production
	CustomLog $logdir3/access.log combined
	SSLCertificateFile /etc/ssl/certs/example.com.pem
	SSLCertificateKeyFile /etc/ssl/private/example.com.key
</VirtualHost>
</IfModule>
EOF
run_renew "$sites3" || fail "certbot-renew failed with only a custom certificate: $(<"$work/err")"
assert_eq "" "$(<"$work/out")" "no stdout with custom certificate"
assert_eq "" "$(<"$work/err")" "no stderr with custom certificate"
[[ ! -e "$logdir3" ]] || fail "custom-certificate run created the log directory $logdir3"

echo "PASS: certbot renew no-certificate cron"
