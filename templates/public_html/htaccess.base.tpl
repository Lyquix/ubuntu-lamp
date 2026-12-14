# Version: 6.0.0
# =============================================================================
# Base .htaccess fragment for the Lyquix Ubuntu LAMP setup
# =============================================================================
# Rendered from this template by the installer, site-setup.sh or
# secrets-update.sh and installed as <site>/public_html/.htaccess (0440
# root:www-data, readable by the web user, writable only by root). The site must
# be served with AllowOverride enabled or none of these rules apply.
#
# Deploy order: deploy-config.php reassembles .htaccess after every rsync in
# this order:
#   1. .htaccess.<environment>  (production, staging or development)
#   2. .htaccess.redirects      (site-specific redirects)
#   3. .htaccess.404            (early 404 responses)
#   4. .htaccess                (this file, last)
# This file is last so its deny rules end up in every assembled file. Rules
# here must not set cache lifetimes: page, browser and object caching are owned
# by the WordPress caching plugin, so the server does not compete with it.
#
# At setup the base is installed as .htaccess and the other fragments are
# installed beside it; they are only concatenated when deploy-config.php runs
# its post-rsync step. Until the first deploy, only the rules in this file are
# active, so the first deploy is what enables the environment redirects and
# (on staging/development) Basic auth.
# =============================================================================

# Block PHP execution in writable directories
# uploads, cache and upgrade are writable by WordPress and plugins. Without
# this rule, an uploaded .php file would be executed by PHP-FPM. [F] returns
# 403, [L] stops rewriting and [NC] matches the extension case-insensitively.
# PHP-FPM also restricts execution to .php (security.limit_extensions), which
# covers the alternative extensions but not a .php file; this rule is the layer
# that travels with the site and stops that case.
<IfModule mod_rewrite.c>
RewriteEngine On
RewriteRule ^wp-content/(uploads|cache|upgrade)/.*\.(php|phtml|php[0-9]|phps|pht|phar)$ - [F,L,NC]
</IfModule>

# Block user enumeration: REST API users (/wp-json/... and ?rest_route=...) and ?author=N on / and /index.php,
# wherever the parameter appears in the query string
# These rules must stay above the WordPress block below: the WordPress
# catch-all ends the rewrite pass with [L], so any security rule placed after it
# would never run for a virtual path.
<IfModule mod_rewrite.c>
RewriteEngine On
# Pretty-permalink form, including the PATH_INFO form /index.php/wp-json/...
RewriteRule ^(index\.php/)?wp-json/wp/v2/users(/.*)?$ - [F,L,NC]
# Query-string REST form (?rest_route=/wp/v2/users, plain or percent-encoded).
# The route is chosen by the parameter, so match it on any path. (^|&) keeps
# lookalike parameters such as coauthor= from matching.
RewriteCond %{QUERY_STRING} (^|&)rest_route=(/|%2F)+wp(/|%2F)+v2(/|%2F)+users [NC]
RewriteRule ^ - [F,L]
# Author archives expose the login name (?author=N). Limit the rule to / and
# /index.php so other pages that happen to take an author parameter are not
# blocked. QUERY_STRING is not URL-decoded here, so %31-style values still
# match [^&]; the boundary check prevents matching author= inside another name.
RewriteCond %{QUERY_STRING} (^|&)author=[^&] [NC]
RewriteRule ^(index\.php)?$ - [F,L]
</IfModule>

# BEGIN WordPress
# Standard WordPress front controller. Keep the BEGIN/END markers: WordPress
# core and some plugins look for them when they rewrite this file.
# - E=HTTP_AUTHORIZATION passes the Authorization header to PHP; FastCGI drops
#   it by default, which would break Basic auth and application passwords.
# - existing files and directories are served directly
# - everything else is routed to index.php
<IfModule mod_rewrite.c>
RewriteEngine On
RewriteRule .* - [E=HTTP_AUTHORIZATION:%{HTTP:Authorization}]
RewriteBase /
RewriteRule ^index\.php$ - [L]
RewriteCond %{REQUEST_FILENAME} !-f
RewriteCond %{REQUEST_FILENAME} !-d
RewriteRule . /index.php [L]
</IfModule>
# END WordPress

# Deny access to sensitive files
# FilesMatch compares the base name, so this covers the WordPress config, the
# generated secrets and deploy config, debug.log, readme/license files that
# reveal versions, dotfiles (including .htaccess and .env) and common
# editor/backup/dump suffixes. Direct web access is denied even if PHP or the
# web server would otherwise serve the file. See AuthMerging in the staging and
# development fragments: Basic auth must not replace these denies.
<FilesMatch "(^\.|wp-config\.php|wp-secrets\.php|deploy-config\.php|debug\.log|readme\.html|license\.txt|\.(bak|orig|swp|sql|env)$)">
	Require all denied
</FilesMatch>

# Disable XML-RPC
# xmlrpc.php is a common brute-force and pingback-abuse entry point; the block
# editor uses the REST API, so nothing in a normal site needs it.
<Files "xmlrpc.php">
	Require all denied
</Files>
