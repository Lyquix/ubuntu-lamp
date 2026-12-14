# Version: 6.0.0
# =============================================================================
# Production environment fragment
# =============================================================================
# Rendered as .htaccess.production with the PRODUCTION_CANONICAL placeholder
# (the canonical host chosen at setup: www.<domain> by default, or the bare
# domain). Concatenated first by deploy-config.php, before redirects, the 404
# fragment and the base .htaccess.
#
# Production is the public site, so it has no Basic auth. The base fragment
# still denies config files, secrets, logs and XML-RPC for everyone.
# =============================================================================

# Redirect domain and force SSL #
# Condition 1 matches any host that is not exactly the canonical host; [OR]
# combines it with condition 2, so the redirect fires when either the host is
# wrong or the request is still plain HTTP. [NC] makes the host comparison
# case-insensitive (host names are case-insensitive).
# The SERVER_PORT comparison is an unanchored regex, so it also matches other
# ports that contain "80"; production is served on 80 and 443.
# $1 keeps the path, and Apache appends the original query string, so deep
# links survive. 301 is permanent, so browsers and clients cache it: only use
# it for the canonical host. WP-Cron requests production as the canonical host
# recorded in the vhost, so it does not receive a redirect.
RewriteEngine On
RewriteCond %{HTTP_HOST} !^{{PRODUCTION_CANONICAL}}$ [OR,NC]
RewriteCond %{SERVER_PORT} 80
RewriteRule ^(.*)$ https://{{PRODUCTION_CANONICAL}}/$1 [R=301,L]
