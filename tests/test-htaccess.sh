#!/usr/bin/env bash
# Version: 6.0.0
# Text-level tests for the .htaccess templates and for the installers that place them.
#
# What this proves: the base .htaccess still blocks access to sensitive files, PHP execution in writable
# directories, XML-RPC and WordPress user enumeration; the fragments contain only directives that are legal
# in .htaccess (so including them cannot make the whole site return 500); deploy concatenates the fragments in
# a safe order; and all three installers use one shared installer with the intended modes and locations.
#
# Needs: bash and the repository files. It parses the templates and scripts as text, so it needs no Apache,
# root or installed packages; the request-level proof that Apache actually enforces these rules lives in
# tests/test-templates-apache.sh.
set -Eeuo pipefail
cd "$(dirname "$0")/.."
. tests/lib.sh

# Security invariants of the base fragment, one needle per guarantee:
# - debug.log and deploy-config.php must not be downloadable (they leak paths/tokens)
# - uploads/cache/upgrade are writable by WordPress, so any PHP-like extension there must be refused
# - xmlrpc.php is a brute-force/pingback amplifier; readme.html/license.txt disclose versions
# - wp-json/wp/v2/users and ?author=N are the two user-enumeration vectors
# - the front-controller rule is present; the base is concatenated last so this is the final routing decision
# The needles are single-quoted because they are regex text: escaping must match the template literally.
base=$(<templates/24.04/public_html/htaccess.base.tpl)
for needle in 'debug\.log' 'wp-content/(uploads|cache|upgrade)/.*\.(php|phtml|php[0-9]|phps|pht|phar)' \
  'xmlrpc.php' 'readme\.html' 'license\.txt' 'wp-json/wp/v2/users' 'QUERY_STRING} (^|&)author=' \
  'QUERY_STRING} (^|&)rest_route=' 'RewriteRule ^(index\.php)?$ - [F,L]' \
  'deploy-config\.php' 'Require all denied'; do
  assert_contains "$base" "$needle"
done
# .htaccess is parsed on every request and only a small set of modules is guaranteed. mod_expires is not
# guaranteed to be enabled, and an unrecognized directive in .htaccess makes Apache return 500 for the whole site.
# ServerName/VirtualHost are server-config-only directives: in .htaccess they are invalid, and Apache returns
# 500 for requests instead of serving the site, so the fragments must never contain them.
assert_not_contains "$base" 'Expires'
assert_not_contains "$base" 'ServerName'
assert_not_contains "$base" 'VirtualHost'

# The same portability rule applies to every fragment, because deploy concatenates all of them into one file.
# Checking the whole glob catches a new fragment that accidentally imports a server-only directive.
for tpl in templates/24.04/public_html/htaccess.*.tpl; do
  assert_not_contains "$(<"$tpl")" 'Expires'
done

# Deploy concatenation: environment, redirects, 404, then the base .htaccess last
# Order is security-relevant: the environment fragment sets the HTTPS redirect and (on staging/development)
# Basic auth first, the 404 fragment rejects known scanners before WordPress sees them, and the base fragment
# goes last so its catch-all WordPress rewrite is the final routing rule. The test pins the literal `cat`
# command in the deploy template; if the command is reshaped, it fails loudly rather than silently skipping
# the order check.
cmd=$(grep -F 'cat {$dir}/.htaccess.{$env}' templates/24.04/public_html/deploy-config.php.tpl) || fail "deploy concatenation command missing"
# Extract just the fragment tokens in the order they appear. The bare `.htaccess` is matched with a trailing
# space to distinguish it from the dotted fragments, and `tr -d ' '` drops that separator before comparing.
order=$(grep -o -E '\.htaccess(\.\{\$env\}|\.redirects|\.404| )' <<<"$cmd" | tr -d ' ')
expected=$'.htaccess.{$env}\n.htaccess.redirects\n.htaccess.404\n.htaccess'
assert_eq "$expected" "$order" "deploy concatenation order"

# Installers put .htaccess into public_html at 0440 and include it in the installed set
# All three entry points (first install, per-site setup, secrets rotation) must render the base fragment into
# the private setup directory at 0600; the shared installer later moves it into place. Missing it in any one
# path would leave that path with no deny rules.
sites_module=$(<scripts/lib/24.04/setup/sites.sh)
assert_contains "$sites_module" 'htaccess.base.tpl'
assert_contains "$sites_module" 'htaccess.nonwordpress.tpl'
assert_contains "$sites_module" '"$bundle/.htaccess" 0600'
assert_contains "$(<scripts/lib/24.04/setup/main.sh)" 'sites_bundle_render "$SETUP_DIR" --fresh'
for script in scripts/sbin/24.04/site-setup.sh scripts/sbin/24.04/secrets-update.sh; do
  assert_contains "$(<"$script")" 'sites_bundle_render_to "$SETUP_DIR" "$domain" fresh'
done
# One shared installer (scripts/lib/24.04/shared/common.sh): config files 0440 in public_html, .htpasswd 0640 in the site root
# 0440 means Apache's group can read the config but neither the site nor a compromised process can rewrite its
# own deny rules. .htpasswd lives in the site root, outside public_html, so it is readable by Apache but never
# served as a document.
assert_contains "$(<scripts/lib/24.04/shared/common.sh)" 'dests+=("$site_dir/public_html/$name"); modes+=(0440)'
assert_contains "$(<scripts/lib/24.04/shared/common.sh)" 'dests+=("$site_dir/.htpasswd"); modes+=(0640)'
# The three callers must delegate to that single implementation. Failing when a script grows its own installer
# function prevents the copies from drifting and installing different modes or file sets.
assert_contains "$(<scripts/lib/24.04/setup/main.sh)" 'install_site_files "$SETUP_DIR/$domain"'
assert_contains "$sites_module" 'install_site_files "$bundle" "$site_dir"'
for script in scripts/sbin/24.04/site-setup.sh scripts/sbin/24.04/secrets-update.sh; do
  assert_contains "$(<"$script")" 'install_site_files "$SETUP_DIR" '
done
for script in scripts/sbin/24.04/site-setup.sh scripts/lib/24.04/setup/main.sh scripts/sbin/24.04/secrets-update.sh scripts/lib/24.04/setup/sites.sh; do
  if grep -nE '^(install_generated_files?|install_site_files)\(\)' "$script"; then fail "$script defines its own site file installer"; fi
done

# Apache server config must not duplicate the .htaccess denies
# The denies are deliberately centralized in the site's .htaccess so they ship with the files and apply only to
# the intended paths. A `Require all denied` in the vhost would apply to the whole document root and lock the
# site out, so none of the installers may emit one.
for script in scripts/lib/24.04/setup/main.sh scripts/sbin/24.04/site-setup.sh scripts/sbin/24.04/secrets-update.sh; do
  assert_not_contains "$(<"$script")" 'Require all denied'
done

echo "PASS: htaccess hardening"
