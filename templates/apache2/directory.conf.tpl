# Version: 6.0.0
<Directory {{SRV_WWW_DIR}}>
	# Managed by lamp-ubuntu.sh. Options disable directory indexes and
	# server-side includes while allowing .htaccess. The bad-bot include is
	# optional, so Apache starts before the generator has written the file. Until
	# then the IfFile fallback grants access, because the stock configuration
	# denies everything outside the configured directories.
	Options +FollowSymLinks -Indexes -Includes
	AllowOverride all
	IncludeOptional {{BAD_BOT_INCLUDE}}
	<IfFile !{{BAD_BOT_INCLUDE}}>
		Require all granted
	</IfFile>

	# Restrict CORS to the request host instead of a wildcard. HOST_SET marks
	# requests that reached this block so the env= conditions apply only here.
	SetEnvIf Host ".*" HOST_SET=$0
	Header set Access-Control-Allow-Origin "https://%{HTTP_HOST}e" env=HOST_SET
	Header set Timing-Allow-Origin: "https://%{HTTP_HOST}e" env=HOST_SET
	Header set Timing-Allow-Origin: "*"

	# Basic response hardening. HSTS is sent over HTTPS; the report-only CSP
	# lets a site roll out a policy without breaking pages while violations are
	# collected by the browser/tooling.
	Header set X-Content-Type-Options "nosniff"
	Header set X-Frame-Options "sameorigin"
	Header unset X-Powered-By
	Header unset Server
	Header set Strict-Transport-Security "max-age=31536000; includeSubDomains; preload"
	Header set Referrer-Policy "same-origin"
	Header set Content-Security-Policy-Report-Only "default-src 'self'; script-src 'self' 'unsafe-inline' 'unsafe-eval' https:; style-src 'self' 'unsafe-inline' https:; img-src 'self' data: https:; font-src 'self' data: https:; connect-src 'self' https:; frame-src 'self' https:; object-src 'none';"

	# Let the WordPress caching plugin own validators and cache lifetimes.
	Header unset Last-Modified
	Header unset ETag
	FileETag None
</Directory>
