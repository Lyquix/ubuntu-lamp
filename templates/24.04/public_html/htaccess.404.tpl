# Version: 6.0.0
# =============================================================================
# Early 404 fragment
# =============================================================================
# Rendered as .htaccess.404 and concatenated third by deploy-config.php:
# environment fragment, redirects, this file, then the base .htaccess last.
#
# Answering autodiscover probes here keeps them away from WordPress, which would
# otherwise route the request through index.php and answer it as a page (or log
# it as a normal 404). [R=404] returns the status, [L] stops rewriting and the
# "-" substitution means no file name is produced.
RewriteEngine On
RewriteRule ^autodiscover/autodiscover.xml(.*)?$ - [L,R=404]
