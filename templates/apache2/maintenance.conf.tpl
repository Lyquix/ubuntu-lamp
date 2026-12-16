# Version: 6.0.0
# Static production maintenance configuration for site-sync.sh.
# Normally named maintenance.conf.disabled; site-sync.sh renames it to
# maintenance.conf during a production launch and back when maintenance ends.
# Production vhosts include /etc/apache2/conf-available/maintenance.conf via
# IncludeOptional. Static files remain available; PHP and dynamic routes get the
# formatted 503 maintenance page.
RewriteEngine On

RewriteCond %{ENV:WPCONFIG_ENVNAME} ^production$
RewriteCond %{REQUEST_URI} \.(?:php[0-9]?|phtml|phar)(?:/|$) [NC]
RewriteRule ^ - [R=503,L]

RewriteCond %{ENV:WPCONFIG_ENVNAME} ^production$
RewriteCond %{REQUEST_URI} !^/maintenance$
RewriteCond %{DOCUMENT_ROOT}%{REQUEST_URI} !-f
RewriteRule ^ - [R=503,L]

ErrorDocument 503 /maintenance
Alias /maintenance /etc/lyquix/maintenance.html
