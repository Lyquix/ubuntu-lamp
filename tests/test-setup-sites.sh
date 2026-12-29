#!/usr/bin/env bash
# Version: 6.0.0
# Tests for the shared sites setup module: multi-group discovery (generated config maps and
# unambiguous fallback), vhost template merge with explicit keep/discard and trusted Certbot
# redirects, paired Certbot SSL vhost mirroring, bundle rendering/preservation/compare and the
# optional confirmed copy into live sites.
set -Eeuo pipefail
cd "$(dirname "$0")/.."
. tests/lib.sh

work=$(mktemp -d); trap 'rm -rf "$work"' EXIT
me=$(id -un); grp=$(id -gn)
stubs="$work/bin"; state="$work/state"
mkdir -p "$stubs" "$state"
calls="$state/calls"
: >"$calls"
export PATH="$stubs:$PATH" TMPDIR="$state" FAKE_CALLS="$calls"

cat >"$stubs/apache2ctl" <<'EOF'
#!/usr/bin/env bash
printf 'apache2ctl %s\n' "$*" >>"$FAKE_CALLS"
exit "${FAKE_APACHECTL_RC:-0}"
EOF
cat >"$stubs/apachectl" <<'EOF'
#!/usr/bin/env bash
printf 'apachectl %s\n' "$*" >>"$FAKE_CALLS"
exit "${FAKE_APACHECTL_RC:-0}"
EOF
cat >"$stubs/systemctl" <<'EOF'
#!/usr/bin/env bash
printf 'systemctl %s\n' "$*" >>"$FAKE_CALLS"
exit "${FAKE_SYSTEMCTL_RC:-0}"
EOF
cat >"$stubs/service" <<'EOF'
#!/usr/bin/env bash
printf 'service %s\n' "$*" >>"$FAKE_CALLS"
exit "${FAKE_SERVICE_RC:-0}"
EOF
cat >"$stubs/certbot" <<'EOF'
#!/usr/bin/env bash
printf 'certbot %s\n' "$*" >>"$FAKE_CALLS"
exit 99
EOF
cat >"$stubs/htpasswd" <<'EOF'
#!/usr/bin/env bash
printf 'htpasswd %s\n' "$*" >>"$FAKE_CALLS"
file=$2 user=$3
read -r pass || true
printf '%s:{stub-%s}\n' "$user" "$pass" >"$file"
EOF
cat >"$stubs/curl" <<'EOF'
#!/usr/bin/env bash
printf 'curl %s\n' "$*" >>"$FAKE_CALLS"
out=""
while [[ $# -gt 0 ]]; do
  [[ "$1" == -o ]] && { out=$2; shift; }
  shift
done
printf '<?php // downloaded deploy fixture\n' >"$out"
EOF
chmod +x "$stubs"/*

. scripts/lib/24.04/shared/common.sh
. scripts/lib/24.04/shared/engine.sh

export TEMPLATE_DIR="$PWD/templates/24.04"
export SITES_ENABLED_DIR="$work/apache/sites-enabled"
export SITES_WEB_ROOT="$work/srv/www"
export SITE_AUTH_DIR="$work/etc/lyquix/site-auth"
export SITES_OWNER="$me"
export SITES_GROUP="$grp"
export SITE_OWNER="$me"
export SITE_GROUP="$grp"
export WEB_USER="$me"
export LOG_GROUP="$grp"
export ENGINE_DRY_RUN=1
mkdir -p "$SITES_ENABLED_DIR" "$work/apache/sites-available" "$SITES_WEB_ROOT" "$SITE_AUTH_DIR"
chmod 700 "$SITE_AUTH_DIR"
AVAIL="$work/apache/sites-available"
WEB="$SITES_WEB_ROOT"

. scripts/lib/24.04/setup/sites.sh
sites_module=$(<scripts/lib/24.04/setup/sites.sh)
# SetEnv runs after the rewrite phase; SetEnvIf makes production visible to maintenance.conf during mod_rewrite.
assert_contains "$sites_module" 'SetEnvIf Request_URI "^" WPCONFIG_ENVNAME=production'
assert_contains "$sites_module" '${base_key[$best_path]}'
assert_not_contains "$sites_module" '$base_key[$best_path]'

reset_calls() { : >"$calls"; }
line_number() { grep -nF -- "$1" "$calls" | head -n 1 | cut -d: -f1; }

# --- Fixture: two generated site groups (alpha and beta) with live generated files ---------------
# Live files are rendered from the real templates so bundle rendering can prove exact preservation
# of ciphertexts, salts, tokens, Basic-auth material and DISABLED state.
make_live_group() { # group prod stg dev canonical prefix
  local group=$1 prod=$2 stg=$3 dev=$4 canonical=$5 prefix=$6
  local live="$work/live-$group" env site
  mkdir -p "$live"
  local -a salt_names=(AUTH_KEY SECURE_AUTH_KEY LOGGED_IN_KEY NONCE_KEY AUTH_SALT SECURE_AUTH_SALT LOGGED_IN_SALT NONCE_SALT)
  local -a salt_args=() args=()
  for s in "${salt_names[@]}"; do salt_args+=("$s=${prefix}-salt-cipher-$s"); done
  args=(
    PRODUCTION_DOMAIN="$prod" STAGING_DOMAIN="$stg" DEVELOPMENT_DOMAIN="$dev"
    PRODUCTION_DBNAME="${prefix}-dbname-prod-cipher" STAGING_DBNAME="${prefix}-dbname-stg-cipher" DEVELOPMENT_DBNAME="${prefix}-dbname-dev-cipher"
    PRODUCTION_DBUSER="${prefix}-dbuser-prod-cipher" STAGING_DBUSER="${prefix}-dbuser-stg-cipher" DEVELOPMENT_DBUSER="${prefix}-dbuser-dev-cipher"
    PRODUCTION_DBPASS="${prefix}-dbpass-prod-cipher" STAGING_DBPASS="${prefix}-dbpass-stg-cipher" DEVELOPMENT_DBPASS="${prefix}-dbpass-dev-cipher"
    PRODUCTION_DBHOST="localhost" STAGING_DBHOST="db.stage.internal:3307" DEVELOPMENT_DBHOST="localhost"
  )
  render_template "$TEMPLATE_DIR/public_html/wp-secrets.php.tpl" "$live/wp-secrets.php" 0600 "${args[@]}" "${salt_args[@]}"
  render_template "$TEMPLATE_DIR/public_html/wp-config.php.tpl" "$live/wp-config.php" 0600 TABLE_PREFIX="wp_${prefix}_"
  render_template "$TEMPLATE_DIR/public_html/htaccess.base.tpl" "$live/.htaccess" 0600
  render_template "$TEMPLATE_DIR/public_html/htaccess.404.tpl" "$live/.htaccess.404" 0600
  render_template "$TEMPLATE_DIR/public_html/htaccess.redirects.tpl" "$live/.htaccess.redirects" 0600
  render_template "$TEMPLATE_DIR/public_html/htaccess.development.tpl" "$live/.htaccess.development" 0600 DEVELOPMENT_DOMAIN="$dev"
  render_template "$TEMPLATE_DIR/public_html/htaccess.staging.tpl" "$live/.htaccess.staging" 0600 STAGING_DOMAIN="$stg"
  render_template "$TEMPLATE_DIR/public_html/htaccess.production.tpl" "$live/.htaccess.production" 0600 PRODUCTION_CANONICAL="$canonical"
  render_template "$TEMPLATE_DIR/public_html/deploy-config.php.tpl" "$live/deploy-config.php" 0600 \
    PRODUCTION_DOMAIN="$prod" STAGING_DOMAIN="$stg" DEVELOPMENT_DOMAIN="$dev" \
    PRODUCTION_BRANCH_LITERAL="$(php_literal main)" \
    STAGING_BRANCH_LITERAL="$(php_literal staging)" \
    DEVELOPMENT_BRANCH_LITERAL="$(php_literal development)" \
    PRODUCTION_TOKEN="${prefix}-token-prod-cipher" \
    STAGING_TOKEN="${prefix}-token-stg-cipher" \
    DEVELOPMENT_TOKEN="${prefix}-token-dev-cipher" \
    GITADDR_LITERAL="$(php_literal "git@github.com:acme/$prefix.git")"
  sed -i "s/define('DISABLED', false);/define('DISABLED', true);/" "$live/deploy-config.php"
  printf '<?php // %s live deploy handler\n' "$prefix" >"$live/deploy.php"
  printf '%s:$apr1$fixture$hash-%s\n' "$prefix" "$prefix" >"$live/.htpasswd"
  chmod 600 "$live"/*
  local site_auth_file="$SITE_AUTH_DIR/$stg.env"
  printf 'AUTH_USER=%s\nAUTH_PASSWORD=review-%s\n' "$prefix" "$prefix" >"$site_auth_file"
  chmod 600 "$site_auth_file"
  printf 'AUTH_USER=%s\nAUTH_PASSWORD=review-%s\n' "$prefix" "$prefix" >"$SITE_AUTH_DIR/$dev.env"
  chmod 600 "$SITE_AUTH_DIR/$dev.env"
  for site in "$prod" "$stg" "$dev"; do
    mkdir -p "$WEB/$site/public_html"
    cp -a "$live"/. "$WEB/$site/public_html/"
    cp -a "$live/.htpasswd" "$WEB/$site/.htpasswd"
    chmod 440 "$WEB/$site/public_html"/* "$WEB/$site/public_html"/.htaccess*
    chmod 640 "$WEB/$site/.htpasswd"
  done
}
make_live_group alpha alpha.example.com stg.alpha.example.com dev.alpha.example.com www.alpha.example.com alpha
make_live_group beta beta.example.org stg.beta.example.org dev.beta.example.org www.beta.example.org beta

add_managed_vhost() { # NAME CONTENT
  local name=$1 content=$2
  printf '%s\n' "$content" >"$AVAIL/$name.conf"
  chmod 644 "$AVAIL/$name.conf"
  ln -s "$AVAIL/$name.conf" "$SITES_ENABLED_DIR/$name.conf"
}
base_prod() { # domain canonical alias errorlog [extra...]
  local domain=$1 canonical=$2 alias=$3 errlog=$4; shift 4
  local block="<VirtualHost *:80>
	ServerName $canonical
	ServerAlias $alias
	DocumentRoot $WEB/$domain/public_html/
	ErrorLog $errlog
	CustomLog $WEB/$domain/logs/access.log combined
	SetEnv WPCONFIG_ENVNAME production
	IncludeOptional /etc/apache2/conf-available/maintenance.conf
	SetEnv WPCONFIG_CANONICAL_HOST $canonical"
  for line in "$@"; do block+=$'\n\t'"$line"; done
  block+=$'\n</VirtualHost>'
  printf '%s' "$block"
}
base_nonprod() { # env domain
  local env=$1 domain=$2
  printf '<VirtualHost *:80>
	ServerName %s
	DocumentRoot %s/%s/public_html/
	ErrorLog %s/%s/logs/error.log
	CustomLog %s/%s/logs/access.log combined
	SetEnv WPCONFIG_ENVNAME %s
	IncludeOptional /etc/modsecurity/lyquix-nonprod.conf
</VirtualHost>' "$domain" "$WEB" "$domain" "$WEB" "$domain" "$WEB" "$domain" "$env"
}

# Alpha production base has a stale ErrorLog, an operator extra (requires keep/discard) and the
# Certbot HTTPS redirect block (trusted, must not prompt).
add_managed_vhost alpha.example.com "$(base_prod alpha.example.com www.alpha.example.com alpha.example.com /old/error.log \
  'Header always set X-Custom "1"' \
  'RewriteEngine on' \
  'RewriteCond %{SERVER_NAME} =alpha.example.com' \
  'RewriteRule ^ https://www.alpha.example.com%{REQUEST_URI} [R=301,L]')"
add_managed_vhost stg.alpha.example.com "$(base_nonprod staging stg.alpha.example.com)"
add_managed_vhost dev.alpha.example.com "$(base_nonprod development dev.alpha.example.com)"
add_managed_vhost beta.example.org "$(base_prod beta.example.org www.beta.example.org beta.example.org "$WEB/beta.example.org/logs/error.log")"
add_managed_vhost stg.beta.example.org "$(base_nonprod staging stg.beta.example.org)"
add_managed_vhost dev.beta.example.org "$(base_nonprod development dev.beta.example.org)"

# Alpha Certbot SSL vhost: wrapped in <IfModule mod_ssl.c>, missing maintenance include, swapped
# ServerName/ServerAlias, and one unexpected extra line that must still prompt on apply.
cat >"$AVAIL/alpha.example.com-le-ssl.conf" <<EOF
<IfModule mod_ssl.c>
<VirtualHost *:443>
	ServerName alpha.example.com
	ServerAlias www.alpha.example.com
	DocumentRoot $WEB/alpha.example.com/public_html/
	ErrorLog /old/ssl-error.log
	CustomLog $WEB/alpha.example.com/logs/access.log combined
	SetEnv WPCONFIG_ENVNAME production
	SetEnv WPCONFIG_CANONICAL_HOST www.alpha.example.com
	Header always set X-Ssl-Custom "1"
	SSLCertificateFile /etc/letsencrypt/live/alpha.example.com/fullchain.pem
	SSLCertificateKeyFile /etc/letsencrypt/live/alpha.example.com/privkey.pem
	Include /etc/letsencrypt/options-ssl-apache.conf
	SSLProtocol all -SSLv3
	SSLHonorCipherOrder on
	RewriteEngine on
	RewriteCond %{SERVER_NAME} =alpha.example.com [OR]
	RewriteCond %{SERVER_NAME} =www.alpha.example.com
	RewriteRule ^ https://%{SERVER_NAME}%{REQUEST_URI} [END,NE,R=permanent]
</VirtualHost>
</IfModule>
EOF
chmod 644 "$AVAIL/alpha.example.com-le-ssl.conf"
ln -s "$AVAIL/alpha.example.com-le-ssl.conf" "$SITES_ENABLED_DIR/alpha.example.com-le-ssl.conf"

# Beta Certbot SSL vhost uses the www.<domain>-le-ssl.conf filename and is missing the canonical marker.
cat >"$AVAIL/www.beta.example.org-le-ssl.conf" <<EOF
<IfModule mod_ssl.c>
<VirtualHost *:443>
	ServerName www.beta.example.org
	ServerAlias beta.example.org
	DocumentRoot $WEB/beta.example.org/public_html/
	ErrorLog $WEB/beta.example.org/logs/error.log
	CustomLog $WEB/beta.example.org/logs/access.log combined
	SetEnv WPCONFIG_ENVNAME production
	SSLCertificateFile /etc/letsencrypt/live/beta.example.org/fullchain.pem
	SSLCertificateKeyFile /etc/letsencrypt/live/beta.example.org/privkey.pem
	Include /etc/letsencrypt/options-ssl-apache.conf
</VirtualHost>
</IfModule>
EOF
chmod 644 "$AVAIL/www.beta.example.org-le-ssl.conf"
ln -s "$AVAIL/www.beta.example.org-le-ssl.conf" "$SITES_ENABLED_DIR/www.beta.example.org-le-ssl.conf"

# Custom vanity production vhosts sharing the alpha document root: their SSL vhost is unpaired,
# must never be modified, and its missing production maintenance include is only reported.
cat >"$AVAIL/vanity.example.net.conf" <<EOF
<VirtualHost *:80>
	ServerName vanity.example.net
	ServerAlias www.vanity.example.net
	DocumentRoot $WEB/alpha.example.com/public_html/
	SetEnv WPCONFIG_ENVNAME production
</VirtualHost>
EOF
chmod 644 "$AVAIL/vanity.example.net.conf"
ln -s "$AVAIL/vanity.example.net.conf" "$SITES_ENABLED_DIR/vanity.example.net.conf"
cat >"$AVAIL/vanity.example.net-le-ssl.conf" <<EOF
<IfModule mod_ssl.c>
<VirtualHost *:443>
	ServerName vanity.example.net
	DocumentRoot $WEB/alpha.example.com/public_html/
	SetEnv WPCONFIG_ENVNAME production
	SSLCertificateFile /etc/letsencrypt/live/vanity.example.net/fullchain.pem
	SSLCertificateKeyFile /etc/letsencrypt/live/vanity.example.net/privkey.pem
</VirtualHost>
</IfModule>
EOF
chmod 644 "$AVAIL/vanity.example.net-le-ssl.conf"
ln -s "$AVAIL/vanity.example.net-le-ssl.conf" "$SITES_ENABLED_DIR/vanity.example.net-le-ssl.conf"

# --- Discovery -----------------------------------------------------------------------------------
sites_discover || fail "sites_discover failed"
groups_sorted=$(printf '%s\n' "${SITE_GROUPS[@]}" | sort | tr '\n' ' ')
assert_eq 'alpha.example.com beta.example.org ' "$groups_sorted" "discovered site groups"
assert_contains "${SITE_GROUP_ENVIRONMENTS[alpha.example.com]}" 'production'
assert_contains "${SITE_GROUP_ENVIRONMENTS[alpha.example.com]}" 'staging'
assert_contains "${SITE_GROUP_ENVIRONMENTS[alpha.example.com]}" 'development'
assert_contains "${SITE_GROUP_ENVIRONMENTS[beta.example.org]}" 'production staging development'
assert_eq 'alpha.example.com' "${SITE_ENV_DOMAIN[alpha.example.com:production]}" "alpha production domain"
assert_eq 'stg.alpha.example.com' "${SITE_ENV_DOMAIN[alpha.example.com:staging]}" "alpha staging domain"
assert_eq 'dev.alpha.example.com' "${SITE_ENV_DOMAIN[alpha.example.com:development]}" "alpha development domain"
assert_eq "$WEB/alpha.example.com/public_html" "${SITE_ENV_DOCROOT[alpha.example.com:production]}" "alpha production docroot"
assert_eq "$SITES_ENABLED_DIR/alpha.example.com.conf" "${SITE_ENV_VHOST[alpha.example.com:production]}" "alpha vhost path association"
assert_eq "$AVAIL/alpha.example.com.conf" "${SITE_ENV_VHOST_TARGET[alpha.example.com:production]}" "alpha vhost target association"
assert_eq 'www.alpha.example.com' "${SITE_GROUP_CANONICAL[alpha.example.com]}" "alpha canonical host"
assert_eq 'www.beta.example.org' "${SITE_GROUP_CANONICAL[beta.example.org]}" "beta canonical host"
assert_eq 'beta.example.org' "${SITE_ENV_DOMAIN[beta.example.org:production]}" "beta production domain"
assert_eq "$WEB/beta.example.org/public_html" "${SITE_ENV_DOCROOT[beta.example.org:production]}" "beta production docroot"

# Non-WP/no-deploy fallback: only unambiguous production/staging/development triples form a group.
fallback_enabled="$work/fallback/sites-enabled"; fallback_root="$work/fallback/www"; fallback_avail="$work/fallback/sites-available"
mkdir -p "$fallback_enabled" "$fallback_avail" "$fallback_root"
for env_name in production staging development; do
  case "$env_name" in
  production) domain=gamma.example.net ;;
  staging) domain=stg.gamma.example.net ;;
  development) domain=dev.gamma.example.net ;;
  esac
  mkdir -p "$fallback_root/$domain/public_html"
  printf '<VirtualHost *:80>\n\tServerName %s\n\tDocumentRoot %s/%s/public_html/\n\tSetEnv WPCONFIG_ENVNAME %s\n</VirtualHost>\n' \
    "$domain" "$fallback_root" "$domain" "$env_name" >"$fallback_avail/$domain.conf"
  ln -s "$fallback_avail/$domain.conf" "$fallback_enabled/$domain.conf"
done
# An unmatched staging vhost must not be guessed into the only production group.
mkdir -p "$fallback_root/orphan.example.org/public_html"
printf '<VirtualHost *:80>\n\tServerName orphan.example.org\n\tDocumentRoot %s/orphan.example.org/public_html/\n\tSetEnv WPCONFIG_ENVNAME staging\n</VirtualHost>\n' \
  "$fallback_root" >"$fallback_avail/orphan.example.org.conf"
ln -s "$fallback_avail/orphan.example.org.conf" "$fallback_enabled/orphan.example.org.conf"
fallback_out=$(
  export SITES_ENABLED_DIR="$fallback_enabled" SITES_WEB_ROOT="$fallback_root"
  sites_discover
  printf 'GROUPS=%s\n' "${SITE_GROUPS[*]}"
  printf 'ENVS=%s\n' "${SITE_GROUP_ENVIRONMENTS[gamma.example.net]:-}"
  printf 'PROD=%s\n' "${SITE_ENV_DOMAIN[gamma.example.net:production]:-}"
  printf 'STG=%s\n' "${SITE_ENV_DOMAIN[gamma.example.net:staging]:-}"
  printf 'DEV=%s\n' "${SITE_ENV_DOMAIN[gamma.example.net:development]:-}"
  printf 'DOCROOT=%s\n' "${SITE_ENV_DOCROOT[gamma.example.net:production]:-}"
)
assert_contains "$fallback_out" 'GROUPS=gamma.example.net'
assert_not_contains "$fallback_out" 'orphan.example.org'
assert_contains "$fallback_out" 'ENVS=production staging development'
assert_contains "$fallback_out" 'PROD=gamma.example.net'
assert_contains "$fallback_out" 'STG=stg.gamma.example.net'
assert_contains "$fallback_out" 'DEV=dev.gamma.example.net'
assert_contains "$fallback_out" "DOCROOT=$fallback_root/gamma.example.net/public_html"

# Re-discover the main fixture for pairing and vhost tests.
sites_discover || fail "sites_discover main fixture failed"
sites_certbot_ssl_vhosts || fail "sites_certbot_ssl_vhosts failed"
assert_eq 2 "${#SITES_SSL_VHOSTS[@]}" "two paired Certbot SSL vhosts"
assert_eq 1 "${#SITES_SSL_UNPAIRED[@]}" "one unpaired custom SSL vhost"
assert_contains "${SITES_SSL_UNPAIRED[*]}" 'vanity.example.net-le-ssl.conf'
assert_eq "$AVAIL/alpha.example.com.conf" "${SITES_SSL_BASE_VHOST[$SITES_ENABLED_DIR/alpha.example.com-le-ssl.conf]}" "alpha SSL paired base"
assert_eq "$AVAIL/beta.example.org.conf" "${SITES_SSL_BASE_VHOST[$SITES_ENABLED_DIR/www.beta.example.org-le-ssl.conf]}" "www beta SSL paired base"
assert_eq 'alpha.example.com:production' "${SITES_SSL_GROUP_ENV[$SITES_ENABLED_DIR/alpha.example.com-le-ssl.conf]}" "alpha SSL group/env"
assert_eq 'beta.example.org:production' "${SITES_SSL_GROUP_ENV[$SITES_ENABLED_DIR/www.beta.example.org-le-ssl.conf]}" "beta SSL group/env"

# --- Vhost check/apply: dry run never prompts or modifies ----------------------------------------
alpha_base_before=$(sha256sum "$AVAIL/alpha.example.com.conf" | awk '{print $1}')
alpha_ssl_before=$(sha256sum "$AVAIL/alpha.example.com-le-ssl.conf" | awk '{print $1}')
vanity_before=$(sha256sum "$AVAIL/vanity.example.net-le-ssl.conf" | awk '{print $1}')
reset_calls
check_out=$(sites_check </dev/null 2>&1) || fail "sites_check failed: $check_out"
assert_contains "$check_out" "Sites check: outdated $AVAIL/alpha.example.com.conf"
assert_contains "$check_out" "Extra lines in $AVAIL/alpha.example.com.conf:"
assert_contains "$check_out" 'Header always set X-Custom "1"'
assert_not_contains "$check_out" $'  \tRewriteEngine on'
assert_not_contains "$check_out" $'  \tRewriteRule ^ https://www.alpha.example.com%{REQUEST_URI} [R=301,L]'
assert_contains "$check_out" "Sites check: outdated $AVAIL/alpha.example.com-le-ssl.conf"
assert_contains "$check_out" "Extra lines in $AVAIL/alpha.example.com-le-ssl.conf:"
assert_contains "$check_out" 'Header always set X-Ssl-Custom "1"'
assert_contains "$check_out" 'missing IncludeOptional /etc/apache2/conf-available/maintenance.conf'
assert_contains "$check_out" 'vanity.example.net-le-ssl.conf'
# Trusted Certbot lines are not listed as extras (the diff may still show them as context).
assert_not_contains "$check_out" $'  \tSSLCertificateFile /etc/letsencrypt/live/alpha.example.com/fullchain.pem'
assert_not_contains "$check_out" $'  \tInclude /etc/letsencrypt/options-ssl-apache.conf'
assert_not_contains "$check_out" $'  \t</IfModule>'
assert_eq "$alpha_base_before" "$(sha256sum "$AVAIL/alpha.example.com.conf" | awk '{print $1}')" "check modified base vhost"
assert_eq "$alpha_ssl_before" "$(sha256sum "$AVAIL/alpha.example.com-le-ssl.conf" | awk '{print $1}')" "check modified SSL vhost"
assert_eq "$vanity_before" "$(sha256sum "$AVAIL/vanity.example.net-le-ssl.conf" | awk '{print $1}')" "check modified custom SSL vhost"
assert_eq '' "$(grep -E '^(apache2ctl|apachectl|systemctl|service|certbot) ' "$calls" || true)" "check ran service commands"

# Dry-run apply lists extras without prompting and writes nothing.
reset_calls
dry_out=$(ENGINE_DRY_RUN=1 sites_apply </dev/null 2>&1) || fail "sites_apply dry run failed: $dry_out"
assert_contains "$dry_out" 'Header always set X-Custom "1"'
assert_eq "$alpha_base_before" "$(sha256sum "$AVAIL/alpha.example.com.conf" | awk '{print $1}')" "dry run modified base vhost"
assert_eq '' "$(grep -E '^(apache2ctl|apachectl|systemctl|service|certbot) ' "$calls" || true)" "dry run ran service commands"

# Apply with keep preserves the unexpected extra lines, fixes managed lines, mirrors them into the
# paired SSL vhost within <IfModule mod_ssl.c>, validates with apache2ctl before reloading, and
# never touches the unpaired vanity SSL vhost or runs certbot.
vanity_base_before=$(sha256sum "$AVAIL/vanity.example.net.conf" | awk '{print $1}')
reset_calls
engine_init 0 "$work/backup-sites" || fail "engine_init failed"
export ENGINE_DRY_RUN=0
printf 'keep\nkeep\nkeep\n' | sites_apply >"$work/apply-keep.out" 2>&1 || fail "sites_apply keep failed: $(<"$work/apply-keep.out")"
[[ -L "$SITES_ENABLED_DIR/alpha.example.com.conf" ]] || fail "sites_apply replaced the enabled symlink"
base_after=$(<"$AVAIL/alpha.example.com.conf")
assert_contains "$base_after" "ErrorLog $WEB/alpha.example.com/logs/error.log"
assert_not_contains "$base_after" '/old/error.log'
assert_contains "$base_after" 'Header always set X-Custom "1"'
assert_contains "$base_after" 'RewriteEngine on'
assert_contains "$base_after" 'RewriteRule ^ https://www.alpha.example.com%{REQUEST_URI} [R=301,L]'
assert_contains "$base_after" $'\tSetEnv WPCONFIG_ENVNAME production'
assert_contains "$base_after" $'\tSetEnvIf Request_URI "^" WPCONFIG_ENVNAME=production'
ssl_after=$(<"$AVAIL/alpha.example.com-le-ssl.conf")
assert_contains "$ssl_after" '<IfModule mod_ssl.c>'
assert_contains "$ssl_after" '</IfModule>'
assert_eq 1 "$(grep -c '</IfModule>' <<<"$ssl_after")" "one closing IfModule tag"
assert_contains "$ssl_after" $'\tServerName www.alpha.example.com'
assert_contains "$ssl_after" $'\tServerAlias alpha.example.com'
assert_contains "$ssl_after" "DocumentRoot $WEB/alpha.example.com/public_html/"
assert_contains "$ssl_after" "ErrorLog $WEB/alpha.example.com/logs/error.log"
assert_contains "$ssl_after" "CustomLog $WEB/alpha.example.com/logs/access.log combined"
assert_contains "$ssl_after" $'\tSetEnv WPCONFIG_ENVNAME production'
assert_contains "$ssl_after" $'\tSetEnvIf Request_URI "^" WPCONFIG_ENVNAME=production'
assert_contains "$ssl_after" 'IncludeOptional /etc/apache2/conf-available/maintenance.conf'
assert_contains "$ssl_after" $'\tSetEnv WPCONFIG_CANONICAL_HOST www.alpha.example.com'
assert_contains "$ssl_after" 'Header always set X-Ssl-Custom "1"'
assert_contains "$ssl_after" 'SSLCertificateFile /etc/letsencrypt/live/alpha.example.com/fullchain.pem'
assert_contains "$ssl_after" 'SSLCertificateKeyFile /etc/letsencrypt/live/alpha.example.com/privkey.pem'
assert_contains "$ssl_after" 'Include /etc/letsencrypt/options-ssl-apache.conf'
assert_contains "$ssl_after" 'SSLProtocol all -SSLv3'
assert_contains "$ssl_after" 'RewriteRule ^ https://%{SERVER_NAME}%{REQUEST_URI} [END,NE,R=permanent]'
beta_ssl_after=$(<"$AVAIL/www.beta.example.org-le-ssl.conf")
assert_contains "$beta_ssl_after" $'\tSetEnv WPCONFIG_ENVNAME production'
assert_contains "$beta_ssl_after" $'\tSetEnvIf Request_URI "^" WPCONFIG_ENVNAME=production'
assert_contains "$beta_ssl_after" $'\tSetEnv WPCONFIG_CANONICAL_HOST www.beta.example.org'
assert_contains "$beta_ssl_after" $'\tIncludeOptional /etc/apache2/conf-available/maintenance.conf'
assert_eq "$vanity_before" "$(sha256sum "$AVAIL/vanity.example.net-le-ssl.conf" | awk '{print $1}')" "sites_apply modified unpaired custom SSL vhost"
assert_eq "$vanity_base_before" "$(sha256sum "$AVAIL/vanity.example.net.conf" | awk '{print $1}')" "sites_apply modified custom vanity base vhost"
run_log=$(<"$calls")
assert_contains "$run_log" 'apache2ctl configtest'
assert_contains "$run_log" 'systemctl reload apache2'
test_line=$(line_number 'apache2ctl configtest')
reload_line=$(line_number 'systemctl reload apache2')
[[ -n "$test_line" && -n "$reload_line" && "$test_line" -lt "$reload_line" ]] || fail "configtest did not run before reload: $run_log"
assert_not_contains "$run_log" 'certbot '
assert_eq 1 "$(grep -c '^apache2ctl configtest$' <<<"$run_log")" "configtest ran once for the vhost batch"

# A second apply with the same configuration requires no rewrite and does not reload.
reset_calls
engine_init 0 "$work/backup-sites2" || fail "engine_init 2 failed"
printf 'keep\nkeep\n' | sites_apply >"$work/apply-clean.out" 2>&1 || fail "clean sites_apply failed: $(<"$work/apply-clean.out")"
assert_eq '' "$(grep -E '^(apache2ctl|apachectl|systemctl|service|certbot) ' "$calls" || true)" "clean apply ran service commands"

# Discard removes the unexpected extra line after explicit confirmation while keeping trusted lines.
EXTRA_LINE=$'\tHeader always set X-Discard "1"' perl -0pi -e 's{\n</VirtualHost>}{\n$ENV{EXTRA_LINE}\n</VirtualHost>} or die "insert failed\n"' "$AVAIL/alpha.example.com.conf"
reset_calls
engine_init 0 "$work/backup-discard" || fail "engine_init discard failed"
printf 'discard\nkeep\n' | sites_apply >"$work/apply-discard.out" 2>&1 || fail "sites_apply discard failed: $(<"$work/apply-discard.out")"
assert_not_contains "$(<"$AVAIL/alpha.example.com.conf")" 'X-Discard'
assert_not_contains "$(<"$AVAIL/alpha.example.com.conf")" 'Header always set X-Custom "1"'
assert_contains "$(<"$AVAIL/alpha.example.com.conf")" 'RewriteEngine on'

# After the extra Header line is gone, the trusted Certbot redirect lines in the base HTTP vhost
# require no prompt at all (only the SSL vhost's preserved extra consumes a keep answer).
reset_calls
engine_init 0 "$work/backup-trusted" || fail "engine_init trusted failed"
printf 'keep\n' | sites_apply >"$work/apply-trusted.out" 2>&1 || fail "sites_apply trusted-only failed: $(<"$work/apply-trusted.out")"
assert_not_contains "$(<"$work/apply-trusted.out")" "Extra lines in $AVAIL/alpha.example.com.conf:"
assert_contains "$(<"$work/apply-trusted.out")" "Extra lines in $AVAIL/alpha.example.com-le-ssl.conf:"
assert_contains "$(<"$AVAIL/alpha.example.com.conf")" 'RewriteEngine on'
assert_eq '' "$(grep -E '^(apache2ctl|apachectl|systemctl|service|certbot) ' "$calls" || true)" "trusted-only apply ran service commands"

# Configtest failure stops before reload and returns non-zero.
EXTRA_LINE=$'\tHeader always set X-Trigger "1"' perl -0pi -e 's{\n</VirtualHost>}{\n$ENV{EXTRA_LINE}\n</VirtualHost>} or die "insert failed\n"' "$AVAIL/alpha.example.com.conf"
reset_calls
engine_init 0 "$work/backup-fail" || fail "engine_init failcase failed"
export FAKE_APACHECTL_RC=1
status=0
printf 'discard\nkeep\n' | sites_apply >"$work/apply-fail.out" 2>&1 || status=$?
unset FAKE_APACHECTL_RC
assert_eq 1 "$status" "sites_apply must fail when configtest fails"
assert_contains "$(<"$calls")" 'apache2ctl configtest'
assert_not_contains "$(<"$calls")" 'systemctl reload apache2'
# Keep the fixture predictable for the bundle tests by making the base vhost match again.
EXTRA_LINE=$'\tHeader always set X-Trigger "1"' perl -0pi -e 's{\n\Q$ENV{EXTRA_LINE}\E\n}{}' "$AVAIL/alpha.example.com.conf"

# --- Bundle render, preservation, compare and optional copy --------------------------------------
sites_discover || fail "sites_discover before bundle failed"
live_hashes_before=$(find "$WEB" "$SITE_AUTH_DIR" -type f -print0 | sort -z | xargs -0 sha256sum)
setup="$work/setup-bundle"; mkdir -p "$setup"; chmod 700 "$setup"
sites_bundle_render "$setup" || fail "sites_bundle_render failed"
# Only per-site bundle files exist under $SETUP_DIR/<site>/, all 0600.
[[ -z "$(find "$setup" -maxdepth 1 -type f)" ]] || fail "bundle wrote files directly under SETUP_DIR"
for group in alpha.example.com beta.example.org; do
  for f in wp-config.php wp-secrets.php .htaccess .htaccess.404 .htaccess.redirects .htaccess.production .htaccess.staging .htaccess.development deploy-config.php deploy.php .htpasswd credentials.txt; do
    [[ -f "$setup/$group/$f" ]] || fail "bundle missing $group/$f"
    assert_file_mode "$setup/$group/$f" 600
  done
  for f in "$setup/$group/site-auth"/*.env; do
    [[ -f "$f" ]] || fail "bundle missing paired site-auth for $group"
    assert_file_mode "$f" 600
  done
done
assert_file_mode "$setup/alpha.example.com" 700
assert_eq "$(find "$WEB" "$SITE_AUTH_DIR" -type f -print0 | sort -z | xargs -0 sha256sum)" "$live_hashes_before" "bundle render modified live files"

alpha_secrets=$(<"$setup/alpha.example.com/wp-secrets.php")
assert_contains "$alpha_secrets" 'alpha-dbname-prod-cipher'
assert_contains "$alpha_secrets" 'alpha-dbpass-stg-cipher'
assert_contains "$alpha_secrets" 'alpha-salt-cipher-AUTH_KEY'
assert_contains "$alpha_secrets" "'staging' => 'db.stage.internal:3307'"
# M6: values with a quote or backslash are re-escaped on render, so the secrets file round-trips and stays valid PHP.
assert_eq "pa\\\\ss\\'wd" "$(_sites_php_escape "pa\\ss'wd")" "php escape helper"
quote_backup="$work/quote-backup"; mkdir -p "$quote_backup"
for site in alpha.example.com stg.alpha.example.com dev.alpha.example.com; do
  f="$WEB/$site/public_html/wp-secrets.php"
  cp -p "$f" "$quote_backup/$site.php"; chmod u+w "$f"
  perl -pi -e "s/alpha-dbpass-stg-cipher/pa\\\\\\\\ss\\\\'wd/" "$f"
done
assert_contains "$(<"$WEB/alpha.example.com/public_html/wp-secrets.php")" "'staging' => 'pa\\\\ss\\'wd'"
sites_discover || fail "sites_discover with quoted secret failed"
quote_setup="$work/setup-quote"; mkdir -p "$quote_setup"; chmod 700 "$quote_setup"
sites_bundle_render "$quote_setup" || fail "sites_bundle_render with quoted secret failed"
assert_eq "$(grep -F "'staging' => 'pa" "$WEB/alpha.example.com/public_html/wp-secrets.php")" \
  "$(grep -F "'staging' => 'pa" "$quote_setup/alpha.example.com/wp-secrets.php")" "quoted DB password round-trips unchanged"
assert_eq "$(_sites_parse_wp_secrets_file "$WEB/alpha.example.com/public_html/wp-secrets.php")" \
  "$(_sites_parse_wp_secrets_file "$quote_setup/alpha.example.com/wp-secrets.php")" "parsed secrets identical after render"
if command -v php >/dev/null 2>&1; then
  php -l "$quote_setup/alpha.example.com/wp-secrets.php" >/dev/null || fail "rendered wp-secrets.php with quoted secret is not valid PHP"
fi
for site in alpha.example.com stg.alpha.example.com dev.alpha.example.com; do
  cp -p "$quote_backup/$site.php" "$WEB/$site/public_html/wp-secrets.php"
done
sites_discover || fail "sites_discover after quote restore failed"
assert_contains "$(<"$setup/alpha.example.com/wp-config.php")" "\$table_prefix = 'wp_alpha_';"
assert_contains "$(<"$setup/beta.example.org/wp-config.php")" "\$table_prefix = 'wp_beta_';"
alpha_deploy=$(<"$setup/alpha.example.com/deploy-config.php")
assert_contains "$alpha_deploy" "define('DISABLED', true);"
assert_contains "$alpha_deploy" 'alpha-token-prod-cipher'
assert_contains "$alpha_deploy" "git@github.com:acme/alpha.git"
assert_contains "$alpha_deploy" "'staging' => 'staging'"
assert_eq "$(<"$WEB/alpha.example.com/.htpasswd")" "$(<"$setup/alpha.example.com/.htpasswd")" "bundle preserved .htpasswd"
assert_eq "$(<"$SITE_AUTH_DIR/stg.alpha.example.com.env")" "$(<"$setup/alpha.example.com/site-auth/stg.alpha.example.com.env")" "bundle preserved staging site-auth"
assert_eq "$(<"$SITE_AUTH_DIR/dev.alpha.example.com.env")" "$(<"$setup/alpha.example.com/site-auth/dev.alpha.example.com.env")" "bundle preserved development site-auth"
assert_eq "$(<"$WEB/alpha.example.com/public_html/deploy.php")" "$(<"$setup/alpha.example.com/deploy.php")" "bundle preserved deploy.php"
beta_deploy=$(<"$setup/beta.example.org/deploy-config.php")
assert_contains "$beta_deploy" "define('DISABLED', true);"
assert_contains "$beta_deploy" 'beta-token-dev-cipher'

# Compare is read-only and clean when live files match the rendered bundle.
reset_calls
compare_clean=$(sites_bundle_compare "$setup" 2>&1) || fail "sites_bundle_compare clean failed: $compare_clean"
assert_not_contains "$compare_clean" 'differs'
assert_eq "$live_hashes_before" "$(find "$WEB" "$SITE_AUTH_DIR" -type f -print0 | sort -z | xargs -0 sha256sum)" "clean compare modified live files"
assert_not_contains "$(<"$calls")" 'htpasswd'

# Drift in a live config file and in paired site-auth is reported (without secret contents) and never fixed.
chmod 640 "$WEB/alpha.example.com/public_html/.htaccess"
printf '\n# live drift\n' >>"$WEB/alpha.example.com/public_html/.htaccess"
printf 'AUTH_PASSWORD=rotated-secret-value\n' >"$SITE_AUTH_DIR/stg.alpha.example.com.env"
chmod 600 "$SITE_AUTH_DIR/stg.alpha.example.com.env"
live_hash_drift=$(sha256sum "$WEB/alpha.example.com/public_html/.htaccess" "$SITE_AUTH_DIR/stg.alpha.example.com.env" | awk '{print $1}' | tr '\n' ' ')
compare_out=$(sites_bundle_compare "$setup" 2>&1) || fail "sites_bundle_compare drift failed: $compare_out"
assert_contains "$compare_out" "$WEB/alpha.example.com/public_html/.htaccess differs"
assert_contains "$compare_out" "$SITE_AUTH_DIR/stg.alpha.example.com.env differs"
assert_not_contains "$compare_out" 'rotated-secret-value'
assert_eq "$live_hash_drift" "$(sha256sum "$WEB/alpha.example.com/public_html/.htaccess" "$SITE_AUTH_DIR/stg.alpha.example.com.env" | awk '{print $1}' | tr '\n' ' ')" "compare changed drifted live files"

# Optional copy prompt defaults to no on Enter/EOF and asks once.
reset_calls
export ENGINE_DRY_RUN=0
printf '\n' | sites_bundle_prompt_copy "$setup" >"$work/copy-no.out" 2>&1 || fail "prompt copy default no failed"
assert_contains "$(<"$work/copy-no.out")" 'not copied'
assert_contains "$(<"$WEB/alpha.example.com/public_html/.htaccess")" 'live drift'
assert_contains "$(<"$SITE_AUTH_DIR/stg.alpha.example.com.env")" 'rotated-secret-value'
assert_not_contains "$(<"$calls")" 'htpasswd'
# EOF also means no, without aborting.
reset_calls
sites_bundle_prompt_copy "$setup" </dev/null >"$work/copy-eof.out" 2>&1 || fail "prompt copy EOF failed"
assert_contains "$(<"$work/copy-eof.out")" 'not copied'
assert_contains "$(<"$WEB/alpha.example.com/public_html/.htaccess")" 'live drift'

# Answering yes copies the bundle with installer ownership/modes and paired site-auth.
reset_calls
printf 'y\n' | sites_bundle_prompt_copy "$setup" >"$work/copy-yes.out" 2>&1 || fail "prompt copy yes failed: $(<"$work/copy-yes.out")"
assert_eq "$(<"$setup/alpha.example.com/.htaccess")" "$(<"$WEB/alpha.example.com/public_html/.htaccess")" "copy installed .htaccess"
assert_eq "$(<"$setup/alpha.example.com/wp-config.php")" "$(<"$WEB/alpha.example.com/public_html/wp-config.php")" "copy installed wp-config.php"
assert_eq "$(<"$setup/alpha.example.com/.htpasswd")" "$(<"$WEB/alpha.example.com/.htpasswd")" "copy installed .htpasswd"
assert_eq "$(<"$setup/alpha.example.com/site-auth/stg.alpha.example.com.env")" "$(<"$SITE_AUTH_DIR/stg.alpha.example.com.env")" "copy installed site-auth"
for d in alpha.example.com stg.alpha.example.com dev.alpha.example.com; do
  assert_file_mode "$WEB/$d/public_html/wp-config.php" 440
  assert_file_mode "$WEB/$d/public_html/.htaccess" 440
  assert_file_mode "$WEB/$d/.htpasswd" 640
done
assert_file_mode "$SITE_AUTH_DIR/stg.alpha.example.com.env" 600
assert_file_mode "$SITE_AUTH_DIR/dev.alpha.example.com.env" 600

# --- Edge fixtures: strict fallback, deploy-config-only discovery, filename-only pairing, custom SSL ---
make_live_nonwp() { # ROOT AUTHROOT group prod stg dev canonical
  local root=$1 auth=$2 group=$3 prod=$4 stg=$5 dev=$6 canonical=$7
  local live="$work/edge-live-$group" site
  rm -rf "$live"; mkdir -p "$live"
  render_template "$TEMPLATE_DIR/public_html/htaccess.nonwordpress.tpl" "$live/.htaccess" 0600
  render_template "$TEMPLATE_DIR/public_html/htaccess.404.tpl" "$live/.htaccess.404" 0600
  render_template "$TEMPLATE_DIR/public_html/htaccess.redirects.tpl" "$live/.htaccess.redirects" 0600
  render_template "$TEMPLATE_DIR/public_html/htaccess.development.tpl" "$live/.htaccess.development" 0600 DEVELOPMENT_DOMAIN="$dev"
  render_template "$TEMPLATE_DIR/public_html/htaccess.staging.tpl" "$live/.htaccess.staging" 0600 STAGING_DOMAIN="$stg"
  render_template "$TEMPLATE_DIR/public_html/htaccess.production.tpl" "$live/.htaccess.production" 0600 PRODUCTION_CANONICAL="$canonical"
  printf '%s:$apr1$edge$hash-%s\n' "$group" "$group" >"$live/.htpasswd"
  chmod 600 "$live"/.htaccess* "$live/.htpasswd"
  for site in "$prod" "$stg" "$dev"; do
    mkdir -p "$root/$site/public_html"
    cp -a "$live"/. "$root/$site/public_html/"
    cp -a "$live/.htpasswd" "$root/$site/.htpasswd"
    chmod 600 "$root/$site/public_html"/.htaccess* "$root/$site/.htpasswd"
  done
  mkdir -p "$auth"; chmod 700 "$auth"
  printf 'AUTH_USER=%s\nAUTH_PASSWORD=review-%s\n' "$group" "$group" >"$auth/$stg.env"
  chmod 600 "$auth/$stg.env"
  printf 'AUTH_USER=%s\nAUTH_PASSWORD=review-%s\n' "$group" "$group" >"$auth/$dev.env"
  chmod 600 "$auth/$dev.env"
}

# Deploy-config-only site group (no wp-secrets.php) is discovered from the generated environment map.
deploy_root="$work/deployonly"
mkdir -p "$deploy_root/sites-enabled" "$deploy_root/sites-available" "$deploy_root/www"
for pair in "deploy.example.com:production" "stg.deploy.example.com:staging" "dev.deploy.example.com:development"; do
  d=${pair%%:*}; e=${pair##*:}
  mkdir -p "$deploy_root/www/$d/public_html"
  printf '<VirtualHost *:80>\n\tServerName %s\n\tDocumentRoot %s/www/%s/public_html/\n\tSetEnv WPCONFIG_ENVNAME %s\n</VirtualHost>\n' \
    "$d" "$deploy_root" "$d" "$e" >"$deploy_root/sites-available/$d.conf"
  ln -s "$deploy_root/sites-available/$d.conf" "$deploy_root/sites-enabled/$d.conf"
done
cat >"$deploy_root/www/deploy.example.com/public_html/deploy-config.php" <<'PHP'
<?php
$environment = [
  'deploy.example.com' => 'production',
  'www.deploy.example.com' => 'production',
  'stg.deploy.example.com' => 'staging',
  'dev.deploy.example.com' => 'development'
];
PHP
deploy_out=$(
  export SITES_ENABLED_DIR="$deploy_root/sites-enabled" SITES_WEB_ROOT="$deploy_root/www" SITE_AUTH_DIR="$work/deployonly-auth"
  sites_discover
  printf 'GROUPS=%s\nENVS=%s\nPROD=%s\nSTG=%s\nDEV=%s\n' \
    "${SITE_GROUPS[*]}" "${SITE_GROUP_ENVIRONMENTS[deploy.example.com]:-}" \
    "${SITE_ENV_DOMAIN[deploy.example.com:production]:-}" \
    "${SITE_ENV_DOMAIN[deploy.example.com:staging]:-}" \
    "${SITE_ENV_DOMAIN[deploy.example.com:development]:-}"
)
assert_contains "$deploy_out" 'GROUPS=deploy.example.com'
assert_contains "$deploy_out" 'ENVS=production staging development'
assert_contains "$deploy_out" 'PROD=deploy.example.com'
assert_contains "$deploy_out" 'STG=stg.deploy.example.com'
assert_contains "$deploy_out" 'DEV=dev.deploy.example.com'

# Edge main fixture: non-WP fallback sites (pre, delta), an incomplete mapped group, a custom production
# vhost, a production-only fallback candidate, and custom (non -le-ssl) production SSL vhosts.
edge="$work/edge"
mkdir -p "$edge/sites-enabled" "$edge/sites-available" "$edge/www" "$edge/site-auth"
chmod 700 "$edge/site-auth"
SITES_ENABLED_DIR="$edge/sites-enabled"
SITES_WEB_ROOT="$edge/www"
SITE_AUTH_DIR="$edge/site-auth"
AVAIL="$edge/sites-available"
WEB="$edge/www"
make_live_nonwp "$edge/www" "$edge/site-auth" pre pre.example.net stg.pre.example.net dev.pre.example.net www.pre.example.net
make_live_nonwp "$edge/www" "$edge/site-auth" delta delta.example.net stg.delta.example.net dev.delta.example.net www.delta.example.net
add_managed_vhost pre.example.net "$(base_prod pre.example.net www.pre.example.net pre.example.net "$edge/www/pre.example.net/logs/error.log")"
add_managed_vhost stg.pre.example.net "$(base_nonprod staging stg.pre.example.net)"
add_managed_vhost dev.pre.example.net "$(base_nonprod development dev.pre.example.net)"
add_managed_vhost delta.example.net "$(base_prod delta.example.net www.delta.example.net delta.example.net "$edge/www/delta.example.net/logs/error.log")"
add_managed_vhost stg.delta.example.net "$(base_nonprod staging stg.delta.example.net)"
add_managed_vhost dev.delta.example.net "$(base_nonprod development dev.delta.example.net)"
# Certbot SSL vhost whose DocumentRoot and ServerName drifted: filename prefix pairing must still match.
cat >"$AVAIL/delta.example.net-le-ssl.conf" <<EOF
<IfModule mod_ssl.c>
<VirtualHost *:443>
	ServerName drifted.example.net
	ServerAlias drift.example.net
	DocumentRoot $edge/www/drifted/public_html/
	ErrorLog /wrong/delta-error.log
	CustomLog /wrong/delta-access.log combined
	SetEnv WPCONFIG_ENVNAME production
	SSLCertificateFile /etc/letsencrypt/live/delta.example.net/fullchain.pem
	SSLCertificateKeyFile /etc/letsencrypt/live/delta.example.net/privkey.pem
	Include /etc/letsencrypt/options-ssl-apache.conf
</VirtualHost>
</IfModule>
EOF
chmod 644 "$AVAIL/delta.example.net-le-ssl.conf"
ln -s "$AVAIL/delta.example.net-le-ssl.conf" "$edge/sites-enabled/delta.example.net-le-ssl.conf"
# Incomplete mapped group (production only): discovered, but bundle rendering must skip it, not abort.
mkdir -p "$edge/www/incomplete.example.com/public_html"
cat >"$edge/www/incomplete.example.com/public_html/deploy-config.php" <<'PHP'
<?php
$environment = [
  'incomplete.example.com' => 'production',
  'www.incomplete.example.com' => 'production'
];
define('DISABLED', false);
PHP
add_managed_vhost incomplete.example.com "$(base_prod incomplete.example.com www.incomplete.example.com incomplete.example.com "$edge/www/incomplete.example.com/logs/error.log")"
# Custom production vhost whose ServerName does not correspond to its docroot basename: ignored.
mkdir -p "$edge/www/myapp/public_html"
render_template "$TEMPLATE_DIR/public_html/htaccess.nonwordpress.tpl" "$edge/www/myapp/public_html/.htaccess" 0600
cat >"$AVAIL/app.example.com.conf" <<EOF
<VirtualHost *:80>
	ServerName app.example.com
	DocumentRoot $edge/www/myapp/public_html/
	SetEnv WPCONFIG_ENVNAME production
</VirtualHost>
EOF
chmod 644 "$AVAIL/app.example.com.conf"
ln -s "$AVAIL/app.example.com.conf" "$edge/sites-enabled/app.example.com.conf"
# Production-only fallback candidate with matching names and generated artifact: no complete triple -> skip.
mkdir -p "$edge/www/solo.example.org/public_html"
render_template "$TEMPLATE_DIR/public_html/htaccess.nonwordpress.tpl" "$edge/www/solo.example.org/public_html/.htaccess" 0600
cat >"$AVAIL/solo.example.org.conf" <<EOF
<VirtualHost *:80>
	ServerName www.solo.example.org
	ServerAlias solo.example.org
	DocumentRoot $edge/www/solo.example.org/public_html/
	SetEnv WPCONFIG_ENVNAME production
	SetEnv WPCONFIG_CANONICAL_HOST www.solo.example.org
</VirtualHost>
EOF
chmod 644 "$AVAIL/solo.example.org.conf"
ln -s "$AVAIL/solo.example.org.conf" "$edge/sites-enabled/solo.example.org.conf"
# Custom production SSL vhost not named *-le-ssl.conf: unpaired, reported, never modified.
cat >"$AVAIL/legacy-ssl.conf" <<EOF
<VirtualHost *:443>
	ServerName legacy.example.net
	DocumentRoot $edge/www/pre.example.net/public_html/
	SetEnv WPCONFIG_ENVNAME production
	SSLCertificateFile /etc/letsencrypt/live/legacy.example.net/fullchain.pem
	SSLCertificateKeyFile /etc/letsencrypt/live/legacy.example.net/privkey.pem
</VirtualHost>
EOF
chmod 644 "$AVAIL/legacy-ssl.conf"
ln -s "$AVAIL/legacy-ssl.conf" "$edge/sites-enabled/legacy-ssl.conf"

sites_discover || fail "edge sites_discover failed"
edge_groups_sorted=$(printf '%s\n' "${SITE_GROUPS[@]}" | sort | tr '\n' ' ')
assert_contains "$edge_groups_sorted" 'delta.example.net'
assert_contains "$edge_groups_sorted" 'pre.example.net'
assert_contains "$edge_groups_sorted" 'incomplete.example.com'
assert_not_contains "$edge_groups_sorted" 'app.example.com'
assert_not_contains "$edge_groups_sorted" 'myapp'
assert_not_contains "$edge_groups_sorted" 'solo.example.org'
assert_contains "${SITE_GROUP_ENVIRONMENTS[pre.example.net]}" 'production staging development'
assert_contains "${SITE_GROUP_ENVIRONMENTS[delta.example.net]}" 'production staging development'
assert_eq 'production' "${SITE_GROUP_ENVIRONMENTS[incomplete.example.com]}" "incomplete mapped group envs"
assert_eq "$edge/www/pre.example.net/public_html" "${SITE_ENV_DOCROOT[pre.example.net:production]}" "non-WP fallback docroot"
[[ -z "${SITE_ENV_VHOST_TARGET[app.example.com:production]:-}" && -z "${SITE_ENV_VHOST_TARGET[myapp:production]:-}" ]] || fail "custom production vhost became a managed group env"
[[ -z "${SITE_ENV_VHOST_TARGET[solo.example.org:production]:-}" ]] || fail "production-only fallback candidate became a managed group"

# Pairing: filename-only match pairs despite drifted DocumentRoot; non-le-ssl custom SSL is unpaired/reported.
sites_certbot_ssl_vhosts >"$work/edge-pair.out" 2>&1 || fail "edge sites_certbot_ssl_vhosts failed"
edge_pair_out=$(<"$work/edge-pair.out")
assert_contains "${SITES_SSL_VHOSTS[*]:-}" 'delta.example.net-le-ssl.conf'
assert_eq "$AVAIL/delta.example.net.conf" "${SITES_SSL_BASE_VHOST[$edge/sites-enabled/delta.example.net-le-ssl.conf]:-}" "filename-only SSL pairing base"
assert_eq 'delta.example.net:production' "${SITES_SSL_GROUP_ENV[$edge/sites-enabled/delta.example.net-le-ssl.conf]:-}" "filename-only SSL pairing group/env"
assert_contains "${SITES_SSL_UNPAIRED[*]:-}" 'legacy-ssl.conf'
assert_contains "$edge_pair_out" "production SSL vhost $edge/sites-enabled/legacy-ssl.conf is missing IncludeOptional /etc/apache2/conf-available/maintenance.conf"

app_hash=$(sha256sum "$AVAIL/app.example.com.conf" | awk '{print $1}')
solo_hash=$(sha256sum "$AVAIL/solo.example.org.conf" | awk '{print $1}')
legacy_hash=$(sha256sum "$AVAIL/legacy-ssl.conf" | awk '{print $1}')
edge_check=$(sites_check 2>&1) || fail "edge sites_check failed: $edge_check"
assert_contains "$edge_check" "Sites check: outdated $AVAIL/delta.example.net-le-ssl.conf"
assert_contains "$edge_check" 'legacy-ssl.conf'
assert_contains "$edge_check" 'maintenance.conf'
assert_not_contains "$edge_check" "$AVAIL/app.example.com.conf"
assert_not_contains "$edge_check" "$AVAIL/solo.example.org.conf"
assert_eq "$app_hash" "$(sha256sum "$AVAIL/app.example.com.conf" | awk '{print $1}')" "check modified custom production vhost"
assert_eq "$solo_hash" "$(sha256sum "$AVAIL/solo.example.org.conf" | awk '{print $1}')" "check modified production-only fallback vhost"
assert_eq "$legacy_hash" "$(sha256sum "$AVAIL/legacy-ssl.conf" | awk '{print $1}')" "check modified custom SSL vhost"

# Non-WP update bundle rendering preserves .htpasswd/site-auth, skips incomplete groups, and renders no WP files.
edge_setup="$edge/setup"; mkdir -p "$edge_setup"; chmod 700 "$edge_setup"
edge_live_before=$(find "$edge/www" "$edge/site-auth" -type f -print0 | sort -z | xargs -0 sha256sum)
edge_render=$(sites_bundle_render "$edge_setup" 2>&1) || fail "edge non-WP bundle render failed: $edge_render"
assert_contains "$edge_render" 'skipping incomplete site group incomplete.example.com'
for group in pre.example.net delta.example.net; do
  [[ -f "$edge_setup/$group/.htaccess" ]] || fail "non-WP bundle missing $group/.htaccess"
  [[ ! -e "$edge_setup/$group/wp-config.php" && ! -e "$edge_setup/$group/wp-secrets.php" ]] || fail "non-WP bundle wrote WordPress files for $group"
  assert_file_mode "$edge_setup/$group/.htaccess" 600
  assert_contains "$(<"$edge_setup/$group/.htaccess")" 'sites without WordPress'
  assert_file_mode "$edge_setup/$group/.htpasswd" 600
  assert_eq "$(<"$edge/www/$group/.htpasswd")" "$(<"$edge_setup/$group/.htpasswd")" "non-WP bundle preserved .htpasswd for $group"
done
[[ ! -e "$edge_setup/incomplete.example.com" ]] || fail "incomplete group got a bundle directory"
[[ ! -e "$edge_setup/app.example.com" && ! -e "$edge_setup/solo.example.org" ]] || fail "custom/solo vhost got a bundle directory"
assert_eq "$edge_live_before" "$(find "$edge/www" "$edge/site-auth" -type f -print0 | sort -z | xargs -0 sha256sum)" "edge bundle render modified live files"
edge_compare=$(sites_bundle_compare "$edge_setup" 2>&1) || fail "edge bundle compare failed: $edge_compare"
assert_not_contains "$edge_compare" 'differs'
assert_contains "$edge_compare" 'skipping incomplete site group incomplete.example.com'

# Edge apply mirrors the filename-paired SSL vhost and never rewrites custom/solo/legacy vhosts.
reset_calls
engine_init 0 "$work/backup-edge" || fail "edge engine_init failed"
export ENGINE_DRY_RUN=0
sites_apply </dev/null >"$work/edge-apply.out" 2>&1 || fail "edge sites_apply failed: $(<"$work/edge-apply.out")"
delta_ssl_after=$(<"$AVAIL/delta.example.net-le-ssl.conf")
assert_contains "$delta_ssl_after" "DocumentRoot $edge/www/delta.example.net/public_html/"
assert_contains "$delta_ssl_after" $'\tServerName www.delta.example.net'
assert_contains "$delta_ssl_after" $'\tServerAlias delta.example.net'
assert_contains "$delta_ssl_after" $'\tIncludeOptional /etc/apache2/conf-available/maintenance.conf'
assert_contains "$delta_ssl_after" $'\tSetEnv WPCONFIG_CANONICAL_HOST www.delta.example.net'
assert_contains "$delta_ssl_after" 'SSLCertificateFile /etc/letsencrypt/live/delta.example.net/fullchain.pem'
assert_contains "$delta_ssl_after" 'Include /etc/letsencrypt/options-ssl-apache.conf'
assert_eq "$app_hash" "$(sha256sum "$AVAIL/app.example.com.conf" | awk '{print $1}')" "apply rewrote custom production vhost"
assert_eq "$solo_hash" "$(sha256sum "$AVAIL/solo.example.org.conf" | awk '{print $1}')" "apply rewrote production-only fallback vhost"
assert_eq "$legacy_hash" "$(sha256sum "$AVAIL/legacy-ssl.conf" | awk '{print $1}')" "apply rewrote custom SSL vhost"
assert_contains "$(<"$AVAIL/app.example.com.conf")" 'ServerName app.example.com'
assert_contains "$(<"$AVAIL/app.example.com.conf")" "DocumentRoot $edge/www/myapp/public_html/"

# Fresh-group/vhost helper parity: the installer and site-setup use this same renderer instead of heredocs.
fresh_vhost="$work/fresh-vhost.conf"
sites_set_fresh_group fresh.example.com fresh.example.com stg.fresh.example.com dev.fresh.example.com www.fresh.example.com \
  || fail "sites_set_fresh_group failed"
sites_render_vhost "$fresh_vhost" fresh.example.com production 0 || fail "sites_render_vhost production failed"
assert_contains "$(<"$fresh_vhost")" '<VirtualHost *:80>'
assert_contains "$(<"$fresh_vhost")" 'ServerName www.fresh.example.com'
assert_contains "$(<"$fresh_vhost")" 'ServerAlias fresh.example.com'
assert_contains "$(<"$fresh_vhost")" 'DocumentRoot /srv/www/fresh.example.com/public_html/'
assert_contains "$(<"$fresh_vhost")" 'SetEnv WPCONFIG_CANONICAL_HOST www.fresh.example.com'
sites_render_vhost "$fresh_vhost" fresh.example.com staging 0 || fail "sites_render_vhost staging failed"
assert_contains "$(<"$fresh_vhost")" 'ServerName stg.fresh.example.com'
assert_contains "$(<"$fresh_vhost")" 'IncludeOptional /etc/modsecurity/lyquix-nonprod.conf'
assert_not_contains "$(<"$fresh_vhost")" 'ServerAlias'

echo "PASS: setup sites"
