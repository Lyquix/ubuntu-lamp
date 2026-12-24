#!/usr/bin/env bash
# Version: 6.0.0
# Tests the Apache and MySQL templates, first as rendered text and then by running a real Apache instance.
#
# What this proves: every template renders completely and keeps its required directives; production redirects
# to the canonical host without requiring auth, while staging/development require Basic auth over HTTPS; and,
# in the request-level section, Apache actually enforces the assembled .htaccess: sensitive files and PHP in
# uploads are denied, WordPress user enumeration is blocked in all its encodings, lookalike parameters still
# work, and an authenticated staging/development user cannot bypass the denies.
#
# Needs: bash and the repository for the text checks; the request-level section additionally needs apache2,
# its modules (rewrite, auth*, mime, dir, ssl, socache), curl, openssl and python3 for a free port. Everything
# runs from a mktemp directory on loopback, so no root, DNS or system service changes are required. If the
# runtime pieces are missing the file skips as a whole; LYQUIX_TEST_STRICT=1 turns that into a failure.
set -Eeuo pipefail
cd "$(dirname "$0")/.."
. tests/lib.sh
. scripts/lib/24.04/shared/common.sh

tmp=$(mktemp -d); trap 'rm -rf "$tmp"' EXIT

# Render each fragment with representative inputs. Production is rendered twice (www canonical and bare) because
# the canonical choice changes both the redirect target and the host-negation condition. my.cnf gets fixed
# sizing values so the rendered formatting is deterministic.
render_template templates/24.04/public_html/htaccess.base.tpl "$tmp/base" 644
render_template templates/24.04/public_html/htaccess.404.tpl "$tmp/404" 644
render_template templates/24.04/public_html/htaccess.redirects.tpl "$tmp/redirects" 644
render_template templates/24.04/public_html/htaccess.production.tpl "$tmp/production" 644 PRODUCTION_CANONICAL=www.example.com
render_template templates/24.04/public_html/htaccess.production.tpl "$tmp/production-bare" 644 PRODUCTION_CANONICAL=example.com
render_template templates/24.04/public_html/htaccess.staging.tpl "$tmp/staging" 644 STAGING_DOMAIN=stg.example.com
render_template templates/24.04/public_html/htaccess.development.tpl "$tmp/development" 644 DEVELOPMENT_DOMAIN=dev.example.com
render_template templates/24.04/mysql/zz-lyquix.cnf.tpl "$tmp/my.cnf" 644 \
  INNODB_BUFFER_POOL_SIZE_MB=2867 INNODB_BUFFER_POOL_INSTANCES=2 \
  INNODB_REDO_LOG_CAPACITY_BYTES=1501560832 MAX_CONNECTIONS=70

# A leftover {{NAME}} means a template gained a placeholder that the installer does not supply. Shipping that
# file would put the literal text into an Apache directive or a MySQL value.
for f in base 404 redirects production production-bare staging development my.cnf; do
  if grep -q '{{' "$tmp/$f"; then fail "unresolved placeholder in $f"; fi
done

# The rendered base must still contain the same invariants as the source template. Rendering goes through Perl,
# so this also proves substitution did not disturb the escaped regex text.
base=$(<"$tmp/base")
for needle in 'debug\.log' 'wp-content/(uploads|cache|upgrade)/' 'xmlrpc.php' 'wp-json/wp/v2/users' \
  'QUERY_STRING} (^|&)author=' 'QUERY_STRING} (^|&)rest_route=' 'deploy-config\.php' 'wp-config\.php' 'wp-secrets\.php' '# BEGIN WordPress' '# END WordPress'; do
  assert_contains "$base" "$needle"
done
assert_contains "$base" 'Require all denied'
# Same portability constraints as tests/test-htaccess.sh: no mod_expires and no server-config-only directives,
# because these fragments are included from .htaccess and an unknown directive would 500 the whole site.
assert_not_contains "$base" 'Expires'
assert_not_contains "$base" 'ServerName'
assert_not_contains "$base" 'VirtualHost'

# The 404 fragment exists to stop Windows autodiscover probes before they reach WordPress; redirects is the
# per-site 301 list. Their markers are checked so an empty/renamed fragment cannot silently disable the include.
assert_contains "$(<"$tmp/404")" 'autodiscover'
assert_contains "$(<"$tmp/redirects")" '# Redirects'

# Production with a www canonical: redirect any other host (including the bare domain) and any plain-HTTP
# request to https://www.<domain>. The `!^www...$` condition is what prevents a redirect loop when the request
# already has the canonical host. Production is public, so it must have no AuthType directive at all.
production=$(<"$tmp/production")
assert_contains "$production" 'RewriteRule ^(.*)$ https://www.example.com/$1 [R=301,L]'
assert_contains "$production" '!^www.example.com$'
assert_not_contains "$production" 'AuthType'

# Bare canonical: the redirect target and the loop-prevention condition both switch to example.com.
production_bare=$(<"$tmp/production-bare")
assert_contains "$production_bare" 'RewriteRule ^(.*)$ https://example.com/$1 [R=301,L]'
assert_contains "$production_bare" '!^example.com$'
assert_not_contains "$production_bare" 'AuthType'

# Staging and development share one template shape, so iterate over "name:domain" pairs: %%:* is the part
# before the first colon, #*: the part after it. The `$` before `1` is escaped in the double-quoted expectation
# because it must match the literal `$1` in the RewriteRule. AuthMerging And is essential: with auth satisfied,
# the base .htaccess denies must still apply, so authz from the vhost and this fragment are ANDed rather than
# the inner section replacing the outer one.
for env in staging:stg.example.com development:dev.example.com; do
  content=$(<"$tmp/${env%%:*}"); domain=${env#*:}
  assert_contains "$content" "RewriteRule ^(.*)\$ https://$domain/\$1 [R=301,L]"
  assert_contains "$content" "!^$domain\$"
  assert_contains "$content" "AuthUserFile /srv/www/$domain/.htpasswd"
  assert_contains "$content" 'AuthType Basic'
  assert_contains "$content" 'Require valid-user'
  assert_contains "$content" 'AuthMerging And'
done

# The MySQL template's sizing placeholders and aligned formatting are pinned here. The security-relevant values:
# mysqlx=0 removes the unused X Protocol listener, local_infile=0 blocks LOAD DATA LOCAL (a malicious server or
# injected SQL could otherwise read files on the client), bind-address keeps MySQL off the network, and
# max_connect_errors limits connection-flood brute forcing. tmpdir stays on the MySQL data volume, not /tmp.
cnf=$(<"$tmp/my.cnf")
for needle in 'innodb_buffer_pool_size         = 2867M' 'innodb_buffer_pool_instances    = 2' \
  'innodb_redo_log_capacity        = 1501560832' 'max_connections                 = 70' \
  'mysqlx                          = 0' 'local_infile                    = 0' \
  'max_connect_errors              = 100' 'tmpdir                          = /var/lib/mysql/tmp' \
  'bind-address                    = 127.0.0.1' '[mysqld]' '[mysqldump]'; do
  assert_contains "$cnf" "$needle"
done

# --- Request-level tests: real apache2 with the assembled .htaccess fragments and AllowOverride All ---
# Grepping cannot prove Apache semantics: query-string regex matching, percent-decoding, case-insensitive
# comparisons, FilesMatch precedence and AuthMerging all depend on the server. This section boots a throwaway
# Apache as an unprivileged user, with its own ServerRoot, ports and logs under mktemp.
APACHE_BIN=${APACHE_BIN:-/usr/sbin/apache2}
APACHE_MODS=${APACHE_MODS:-/usr/lib/apache2/modules}
# Both paths are overridable so the suite can run on distributions/containers that place them elsewhere.
apache_ok=1
# Exactly the modules the fragments and the fake vhosts need; checking the .so files lets the suite skip cleanly
# when a minimal image lacks, say, ssl instead of failing with an opaque Apache startup error.
for m in rewrite authz_core authz_host authz_user authn_core authn_file auth_basic mime dir ssl socache_shmcb; do
  [[ -f "$APACHE_MODS/mod_$m.so" ]] || apache_ok=0
done
for tool in curl openssl; do command -v "$tool" >/dev/null || apache_ok=0; done
[[ -x "$APACHE_BIN" ]] || apache_ok=0
if (( ! apache_ok )); then
  skip "request-level .htaccess tests (need $APACHE_BIN, modules in $APACHE_MODS, curl, openssl)"
fi

# The templates' "RewriteCond %{SERVER_PORT} 80" is an unanchored regex, so avoid test ports containing "80"
# If the test listened on 8080 or 18080, the condition would match the substring "80" and redirect a request
# that this suite expects to be served directly with 200. Python binds port 0 to let the kernel pick a free
# port, then closes the socket; the tiny race before Apache binds it is acceptable for a local test.
free_port() {
  python3 -c '
import socket
while True:
    s = socket.socket(); s.bind(("127.0.0.1", 0)); p = s.getsockname()[1]; s.close()
    if "80" not in str(p): print(p); break'
}
http_port=$(free_port); https_port=$(free_port)
srv="$tmp/srv"; mkdir -p "$srv/logs" "$srv/run"
# mktemp creates the parent 700; Apache's worker processes need to traverse it to reach the docroots and logs.
chmod 755 "$tmp" "$srv"

# Self-signed certificate for the HTTPS vhost (curl uses -k, so the CN/content does not matter). The htpasswd
# entry uses apr1 because that is the hash format Apache's Basic auth accepts; the credential is throwaway.
openssl req -x509 -newkey rsa:2048 -nodes -days 1 -subj "/CN=localhost" \
  -keyout "$srv/key.pem" -out "$srv/cert.pem" >/dev/null 2>&1
printf 'reviewer:%s\n' "$(openssl passwd -apr1 s3cret)" >"$srv/htpasswd"

# Environment name -> production hostname. Staging/development use their real domains so the vhost name and the
# Host header in req() agree.
declare -A env_domain=([production]=www.example.com [staging]=stg.example.com [development]=dev.example.com)
{
  # Load exactly the modules checked above. mpm_event is the worker model the pool sizes assume.
  for m in mpm_event authz_core authz_host authz_user authn_core authn_file auth_basic mime dir rewrite ssl socache_shmcb; do
    echo "LoadModule ${m}_module $APACHE_MODS/mod_$m.so"
  done
  # Keep every mutable path under $srv so the test never touches /etc or /var. TypesConfig /dev/null makes MIME
  # handling independent of the host's mime.types. The root <Directory /> deny is Apache's safe default; the
  # per-site vhosts below grant access explicitly.
  cat <<CONF
ServerRoot "$srv"
ServerName localhost
PidFile "$srv/run/apache.pid"
Mutex file:$srv/run
ErrorLog "$srv/logs/error.log"
LogLevel warn
Listen 127.0.0.1:$http_port
Listen 127.0.0.1:$https_port
TypesConfig /dev/null
DirectoryIndex index.php
UseCanonicalName On
SSLSessionCache shmcb:$srv/run/ssl_scache(512000)
<Directory />
	AllowOverride None
	Require all denied
</Directory>
CONF
  for env in production staging development; do
    root="$srv/$env"
    mkdir -p "$root/wp-content/uploads"
    # A minimal site containing exactly the paths under test: every protected name, plus a benign upload (200)
    # and a PHP file inside uploads that must be refused by rewrite before PHP would run it.
    for f in index.php wp-config.php wp-secrets.php deploy-config.php debug.log readme.html license.txt xmlrpc.php \
      .env backup.sql wp-content/uploads/ok.txt wp-content/uploads/shell.php; do printf 'content of %s\n' "$f" >"$root/$f"; done
    # Assemble like deploy-config.php: environment, redirects, 404, then the base .htaccess
    # `<(echo)` inserts a newline between fragments because a fragment may not end with one; without it a
    # closing directive and the next opening line would be glued together. sed rewrites the template's
    # hard-coded /srv/www/<domain>/.htpasswd path to the test's temporary file so Basic auth can succeed without
    # creating system directories.
    domain=${env_domain[$env]}
    cat "$tmp/$env" <(echo) "$tmp/redirects" <(echo) "$tmp/404" <(echo) "$tmp/base" \
      | sed "s#/srv/www/$domain/.htpasswd#$srv/htpasswd#" >"$root/.htaccess"
    # AllowOverride All is what makes the .htaccess above take effect. Each environment gets both an HTTP and an
    # HTTPS vhost on the same loopback address; Apache selects between them by port and Host header, which is
    # why req() always sets Host explicitly.
    cat <<CONF
<Directory "$root">
	AllowOverride All
	Options FollowSymLinks
	Require all granted
</Directory>
<VirtualHost 127.0.0.1:$http_port>
	ServerName $domain:$http_port
	DocumentRoot "$root"
</VirtualHost>
<VirtualHost 127.0.0.1:$https_port>
	ServerName $domain:$https_port
	DocumentRoot "$root"
	SSLEngine on
	SSLCertificateFile "$srv/cert.pem"
	SSLCertificateKeyFile "$srv/key.pem"
</VirtualHost>
CONF
  done
} >"$srv/httpd.conf"

# Stop only if a pid file exists; errors are ignored because cleanup must not mask the test's own failure. The
# trap covers assertion failures too, so a failed expectation cannot leave an Apache process holding ports.
stop_apache() { [[ -f "$srv/run/apache.pid" ]] && "$APACHE_BIN" -f "$srv/httpd.conf" -k stop >/dev/null 2>&1 || true; }
trap 'stop_apache; rm -rf "$tmp"' EXIT
# Validate the generated config before starting: a typo should fail as a config error, not as a confusing
# "server did not come up" later.
assert_exit_code 0 "$APACHE_BIN" -t -f "$srv/httpd.conf" >/dev/null 2>&1
if ! "$APACHE_BIN" -f "$srv/httpd.conf" -k start >"$srv/start.log" 2>&1; then
  # A container may lack a usable MPM or permission to bind; that is an environment limitation, so show the log
  # and skip rather than reporting a template failure. Strict mode still refuses to call this a pass.
  cat "$srv/start.log" >&2; skip "request-level .htaccess tests (apache2 cannot run here)"
fi
# apachectl returns after forking, so poll briefly until the listener answers. The curl failure is in an OR list,
# which keeps errexit from aborting during the expected "not up yet" iterations.
for _ in $(seq 1 50); do curl -s -o /dev/null "http://127.0.0.1:$http_port/" && break; sleep 0.1; done

# req <env> <http|https> <path> [auth] -> prints "<status>"
# The Host header selects the vhost (all three share 127.0.0.1). -k accepts the self-signed cert; -s suppresses
# progress; -o /dev/null discards the body so only the status code is compared. --max-time stops a hung request
# from wedging the suite.
req() {
  local env=$1 scheme=$2 path=$3 auth=${4:-} port=$http_port args=()
  [[ "$scheme" == https ]] && port=$https_port
  [[ -n "$auth" ]] && args+=(-u reviewer:s3cret)
  curl -sk -o /dev/null -w '%{http_code}' --max-time 10 "${args[@]}" -H "Host: ${env_domain[$env]}" \
    "$scheme://127.0.0.1:$port$path"
}
expect() { # expected-status env scheme path [auth]
  local expected=$1; shift
  assert_eq "$expected" "$(req "$@")" "request $*"
}

# Paths that must return 403 in every environment regardless of authentication: config/secret files, logs,
# version-disclosing files, XML-RPC, dotfiles, SQL dumps, and executable code in a writable uploads directory.
protected=(/wp-config.php /wp-secrets.php /deploy-config.php /debug.log /readme.html /license.txt /xmlrpc.php /.env /backup.sql
  /wp-content/uploads/shell.php)

for env in production staging development; do
  # Plain HTTP on a non-80 port: no redirect, no Basic auth (the port-80 redirect handles that in production)
  # The redirect condition matches port 80 only, and the staging/development auth block is scoped to `HTTPS on`,
  # so plain HTTP here is intentionally served. This proves the denies hold even on the unauthenticated vhost.
  expect 200 "$env" http /
  expect 200 "$env" http /about
  expect 200 "$env" http /wp-content/uploads/ok.txt
  for path in "${protected[@]}"; do expect 403 "$env" http "$path"; done
  expect 403 "$env" http /wp-json/wp/v2/users
  expect 403 "$env" http /wp-json/wp/v2/users/1
  expect 403 "$env" http '/?author=1'
  # Both enumeration forms, wherever the parameter is in the query string, on / and /index.php
  # Each entry exercises a different bypass attempt: author/rest_route as a later parameter, on index.php, on a
  # rewritten path (/about), percent-encoded values and slashes, uppercase parameter/value, and the /index.php/
  # path prefix. All must still be 403, which is what proves the NC flags and the (^|&) anchoring work.
  for q in '/?x=1&author=1' '/index.php?author=1' '/index.php?x=1&author=2' '/?author=%31' '/about?author=1' \
    '/?rest_route=/wp/v2/users' '/?rest_route=/wp/v2/users/1' '/index.php?rest_route=/wp/v2/users' \
    '/?x=1&rest_route=/wp/v2/users' '/?rest_route=%2Fwp%2Fv2%2Fusers' '/?REST_ROUTE=/WP/V2/USERS' '/index.php/wp-json/wp/v2/users'; do
    expect 403 "$env" http "$q"
  done
  # Lookalike parameters and other REST routes are not blocked
  # This is the over-blocking guard: coauthor plugins and unrelated query parameters must keep working, and the
  # posts endpoint is a legitimate REST route. A rule that denies these would break real sites.
  for q in '/?coauthor=1' '/?x=author=1' '/?authorx=1' '/?rest_route=/wp/v2/posts' '/?x=rest_route=/wp/v2/users'; do
    expect 200 "$env" http "$q"
  done
  expect 200 "$env" http /wp-json/wp/v2/posts
  # autodiscover is forced to 404 by the 404 fragment before WordPress can handle it.
  expect 404 "$env" http /autodiscover/autodiscover.xml
done

# Production redirects to https://www.<domain>
# A bare-domain request on the HTTP port must get a 301 whose Location preserves both path and query string.
# curl does not follow the redirect here; %{redirect_url} prints the Location it would have followed.
location=$(curl -s -o /dev/null -w '%{redirect_url}' -H 'Host: example.com' "http://127.0.0.1:$http_port/path?x=1")
assert_eq "https://www.example.com/path?x=1" "$location" "production redirect target"

# Staging/development over HTTPS: Basic auth is required, and an authenticated user must still hit the denies
# Without credentials the auth challenge (401) may arrive before the file deny (403), so the unauthenticated
# protected-path check accepts either status. With credentials, the deny must win: a 200 there would mean
# logging in bypasses the .htaccess denies, so only 403 is accepted. Enumeration stays blocked even when
# authenticated, while legitimate routes still work.
for env in staging development; do
  expect 401 "$env" https /
  expect 401 "$env" https /about
  expect 200 "$env" https / auth
  expect 200 "$env" https /about auth
  expect 200 "$env" https /wp-content/uploads/ok.txt auth
  for path in "${protected[@]}"; do
    status=$(req "$env" https "$path")
    [[ "$status" == 401 || "$status" == 403 ]] || fail "unauthenticated https $env $path returned $status"
    expect 403 "$env" https "$path" auth
  done
  expect 403 "$env" https /wp-json/wp/v2/users auth
  expect 403 "$env" https /wp-json/wp/v2/users/1 auth
  expect 403 "$env" https '/?author=1' auth
  expect 200 "$env" https /wp-json/wp/v2/posts auth
  expect 404 "$env" https /autodiscover/autodiscover.xml auth
done
# Production over HTTPS has no Basic auth, only the denies
# The public site must serve its front page to anonymous visitors while still refusing the config file.
expect 200 production https /
expect 403 production https /wp-config.php

echo "PASS: apache and mysql templates"
