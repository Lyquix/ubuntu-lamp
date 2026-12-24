#!/usr/bin/env bash
# Version: 6.0.0
# wp-cron suite: proves wp-cron.sh parses Apache vhosts, runs only sites whose
# wp-config.php actively defines DISABLE_WP_CRON=true (via the tokenizer-based
# detector), picks the canonical host/scheme/port, pins the connection to
# 127.0.0.1 with --resolve (so SNI/Host stay correct without touching DNS),
# sends Basic auth only to staging/development and only through a curl config on
# stdin, deduplicates document roots, serializes sweeps and per-site runs with
# locks keyed on the resolved document root, and never leaks credentials.
#
# Fakes: curl (records argv and the stdin config, returns 200/301/500, can be
# slow), plus fixture vhost files under tests/fixtures/wp-cron copied into a
# temp sites-enabled. The real PHP detector/tokenizer runs, but no web server or
# network is used. Installer/logrotate wiring is checked statically.
# External tools: bash, php with tokenizer, flock, coreutils; logrotate is used
# for the stanza validation only when installed.

set -Eeuo pipefail
cd "$(dirname "$0")/.."
repo=$PWD
. tests/lib.sh

# Static contract checks: the fetcher must not follow redirects (a redirect is
# treated as a failure), must fail on HTTP errors, must time out, must pass the
# credential config on stdin (-K -), and must never put credentials in argv.
script=$(<scripts/sbin/24.04/wp-cron.sh)
bash -n scripts/sbin/24.04/wp-cron.sh
assert_contains "$script" 'flock -n 9'
assert_contains "$script" 'flock -n 8'
assert_contains "$script" '--resolve "$req_host:$port:127.0.0.1"'
assert_contains "$script" '--fail'
assert_contains "$script" '--max-time "$MAX_TIME"'
assert_contains "$script" '-K -'
assert_not_contains "$script" '--user '
assert_not_contains "$script" '-u "'
assert_not_contains "$script" 'source '
assert_not_contains "$script" '--location'

# Installer integration: a per-minute cron entry, a logrotate rule, the
# detector installed beside the script, DISABLE_WP_CRON set in the WordPress
# template, and the same site-auth writer used by site-setup (so fresh installs
# create the staging credentials this script expects).
lamp=$(<scripts/lib/24.04/setup/main.sh)
cron_module=$(<scripts/lib/24.04/setup/cron.sh)
sites_module=$(<scripts/lib/24.04/setup/sites.sh)
cron_template=$(<templates/24.04/cron/root-crontab.tpl)
assert_contains "$cron_template" '{{WP_CRON_JOB}}'
assert_not_contains "$cron_template" 'wp-cron.sh'
assert_contains "$cron_module" '* * * * * /usr/local/sbin/wp-cron.sh'
assert_contains "$cron_module" 'CONFIGURE_WORDPRESS'
assert_not_contains "$cron_module" "sed -i -e '/WordPress cron/d'"
assert_contains "$cron_module" 'render_template "$TEMPLATE_DIR/$CRON_TEMPLATE"'
assert_contains "$cron_module" 'lyquix-wp-cron'
assert_contains "$cron_module" '/var/log/lyquix/wp-cron.log {'
assets_sh=$(<scripts/lib/24.04/setup/assets.sh)
assert_contains "$lamp" 'assets_apply'
assert_contains "$assets_sh" 'resolved_assets "$LYQUIX_ASSET_ROOT" "$LYQUIX_UBUNTU_RELEASE"'
assert_contains "$assets_sh" 'install_asset "$src" "$dest" "$mode"'
assert_contains "$(<templates/24.04/public_html/wp-config.php.tpl)" "define('DISABLE_WP_CRON', true);"
# A fresh install writes the staging/development Basic auth that this script reads
assert_contains "$sites_module" 'write_site_auth "$SITE_AUTH_DIR" "$domain" "$user" "$pass"'
site_setup=$(<scripts/sbin/24.04/site-setup.sh)
assert_contains "$site_setup" 'sites_bundle_install_site_auth_dir'
assert_contains "$sites_module" 'sites_bundle_install_site_auth_dir'
assert_not_contains "$site_setup" 'prodsecret'

# The detector needs PHP and its tokenizer; skip cleanly (or fail under
# LYQUIX_TEST_STRICT=1) rather than producing a false pass without PHP.
command -v php >/dev/null || skip "php not installed"
php -r 'exit(function_exists("token_get_all") ? 0 : 1);' || skip "php tokenizer not installed"

tmp=$(mktemp -d)
cron_script="$tmp/wp-cron.sh"
sed -e "s#^LIB_DIR=.*#LIB_DIR=$repo/scripts/lib/24.04#" -e "s#^LOG_FILE=.*#LOG_FILE=$tmp/wp-cron.log#" "$repo/scripts/sbin/24.04/wp-cron.sh" >"$cron_script"
second_script="$tmp/wp-cron-second.sh"
sed -e "s#^LIB_DIR=.*#LIB_DIR=$repo/scripts/lib/24.04#" -e "s#^LOG_FILE=.*#LOG_FILE=$tmp/second.log#" "$repo/scripts/sbin/24.04/wp-cron.sh" >"$second_script"
chmod 755 "$cron_script" "$second_script"
trap 'rm -rf "$tmp"' EXIT
mkdir -p "$tmp/bin" "$tmp/sites" "$tmp/auth" "$tmp/locks" "$tmp/www"
chmod 700 "$tmp/auth"

# Vhost fixtures are copied with their document-root placeholders expanded, so
# the same files can describe sites inside the temp web root and sites that
# escape it. A symlink enables staging twice under a second name: the script
# must treat both names as one site.
for f in tests/fixtures/wp-cron/sites-enabled/*.conf; do
  sed -e "s#@ROOT@#$tmp/www#g" -e "s#@OUTSIDE@#$tmp/outside#g" "$f" >"$tmp/sites/$(basename "$f")"
done
# The same site enabled twice under another name must be handled once
ln -s staging.example.com.conf "$tmp/sites/zz-duplicate.conf"

# Site matrix: the two loops build every site tree. Runnable names get a
# wp-config that disables cron; the remaining names are deliberately broken
# variants (false/commented define, missing config, insecure auth, unknown env,
# bound address, symlinked config) used by the skip assertions below.
mkdir_site() { mkdir -p "$tmp/www/$1/public_html"; }
config() { printf '<?php\n%s\n' "$2" >"$tmp/www/$1/public_html/wp-config.php"; }
for site in example.com bare.example.com staging.example.com dev.example.com alt.example.com badauth.example.com plain.example.com nowp.example.com; do mkdir_site "$site"; done
for site in bound.example.com noenv.example.com qa.example.com linkcfg.example.com; do mkdir_site "$site"; config "$site" "define('DISABLE_WP_CRON', true);"; done
for site in example.com bare.example.com staging.example.com dev.example.com alt.example.com badauth.example.com; do config "$site" "define('DISABLE_WP_CRON', true);"; done
config plain.example.com "// define('DISABLE_WP_CRON', true);
define('DISABLE_WP_CRON', false);"

# Document roots outside /srv/www/<site>/public_html, by path and through symlinks.
# The escape cases guard against a vhost (or a symlink) making the cron endpoint
# read a wp-config.php from an attacker-controlled directory.
outside_config() { mkdir -p "$(dirname "$1")"; printf "<?php\ndefine('DISABLE_WP_CRON', true);\n" >"$1"; }
outside_config "$tmp/outside/outside.example.com/public_html/wp-config.php"
outside_config "$tmp/outside-trav/public_html/wp-config.php"
outside_config "$tmp/outside/linkpub/public_html/wp-config.php"
outside_config "$tmp/outside/linksite/public_html/wp-config.php"
outside_config "$tmp/outside/cfg.php"
mkdir -p "$tmp/www/linkpub.example.com"
ln -s "$tmp/outside/linksite" "$tmp/www/linksite.example.com"
ln -s "$tmp/outside/linkpub/public_html" "$tmp/www/linkpub.example.com/public_html"
ln -sf "$tmp/outside/cfg.php" "$tmp/www/linkcfg.example.com/public_html/wp-config.php"
mkdir -p "$tmp/www/aliasing.example.com"
ln -s "$tmp/www/example.com/public_html" "$tmp/www/aliasing.example.com/public_html"

# Basic auth for staging (with characters that need escaping), and for production, which must never be read.
# badauth is mode 0644, which the script must reject rather than use: a
# group/world-readable credentials file is treated as unusable.
STG_PASS='pa\ss"w0rd'
( umask 077; printf 'AUTH_USER=stg\nAUTH_PASSWORD=%s\n' "$STG_PASS" >"$tmp/auth/staging.example.com.env" )
( umask 077; printf 'AUTH_USER=prod\nAUTH_PASSWORD=prodsecret\n' >"$tmp/auth/example.com.env" )
( umask 077; printf 'AUTH_USER=bad\nAUTH_PASSWORD=badsecret\n' >"$tmp/auth/badauth.example.com.env" )
chmod 644 "$tmp/auth/badauth.example.com.env"

# Fake curl. It records every argument line and captures the config passed with
# -K - under a filename keyed by host. The URL host selects 301/500/slow
# behavior, and the exit-22/500 path mirrors real curl --fail.
cat >"$tmp/bin/curl" <<'S'
#!/bin/bash
# Fake curl: records arguments and the config read from stdin
host=""
for a in "$@"; do case "$a" in http*://*) host=${a#*://}; host=${host%%[/:]*} ;; esac; done
printf '%s\n' "$*" >>"$FAKE_CURL_LOG"
for a in "$@"; do
  if [[ "$a" == "-K" ]]; then cat >"$FAKE_CURL_STDIN.$host"; fi
done
[[ "$FAKE_CURL_SLOW" != "$host" ]] || sleep 2
if [[ "$FAKE_CURL_REDIRECT" == "$host" ]]; then printf 301; exit 0; fi
if [[ "$FAKE_CURL_FAIL" == "$host" ]]; then echo "curl: (22) The requested URL returned error: 500" >&2; printf 500; exit 22; fi
printf 200
S
chmod +x "$tmp/bin/curl"

# run isolates each sweep: request/log files are truncated, and every path
# (sites, auth, lock, web root, detector, fake curl) is injected so the test
# never reads the host's configuration. FAKE_CURL_* selects failure modes.
run() { # run [args...] -> output in $out, rc in $rc
  : >"$tmp/curl.log"; : >"$tmp/wp-cron.log"; rm -f "$tmp"/curl.stdin.*
  out=$(env SITES_ENABLED_DIR="$tmp/sites" SITE_AUTH_DIR="$tmp/auth" LOCK_DIR="$tmp/locks" WEB_ROOT="$tmp/www" \
    \
    FAKE_CURL_REDIRECT="${FAKE_CURL_REDIRECT:-}" DETECT_PHP="$repo/scripts/lib/24.04/wp/wp-cron-detect.php" CURL_BIN="$tmp/bin/curl" TMPDIR="$tmp" \
    FAKE_CURL_LOG="$tmp/curl.log" FAKE_CURL_STDIN="$tmp/curl.stdin" FAKE_CURL_FAIL="${FAKE_CURL_FAIL:-}" FAKE_CURL_SLOW="${FAKE_CURL_SLOW:-}" \
    "$cron_script" "$@" 2>&1) && rc=0 || rc=$?
  curl_log=$(<"$tmp/curl.log")
  log=$(<"$tmp/wp-cron.log")
}
requests() { grep -c . "$tmp/curl.log" || true; }

# --- Full sweep
# Five requests: example.com (one https request despite the :80 twin), staging
# (once despite the duplicate vhost), dev (once although shared.example.com
# serves the same document root), alt, and bare.
run
assert_eq 0 "$rc" "sweep exit: $out"
assert_eq "" "$out" "cron runs must be quiet"
# example.com (one https request despite the :80 twin), staging (once despite the duplicate), dev
# (once although shared.example.com serves the same document root), alt
assert_eq 5 "$(requests)" "request count: $curl_log"
# Production is requested as the canonical host recorded by the vhost: the production .htaccess
# redirects every other name, so the bare name could never succeed. --resolve
# keeps the Host/SNI canonical while the connection goes to 127.0.0.1.
assert_contains "$curl_log" '--resolve www.example.com:443:127.0.0.1'
assert_contains "$curl_log" 'https://www.example.com/wp-cron.php?doing_wp_cron'
assert_not_contains "$curl_log" 'https://example.com/'
assert_not_contains "$curl_log" ' example.com:443'
assert_not_contains "$curl_log" 'http://example.com'
assert_not_contains "$curl_log" 'http://www.example.com'
# A production site without a www alias keeps its ServerName
assert_contains "$curl_log" 'https://alt.example.com:8443/wp-cron.php?doing_wp_cron'
# SetEnv WPCONFIG_CANONICAL_HOST wins over the www alias: the bare name is canonical
assert_contains "$curl_log" 'http://bare.example.com/wp-cron.php?doing_wp_cron'
assert_not_contains "$curl_log" 'https://www.bare.example.com'

# Two names for one document root: only the first (in file order) is triggered.
# The shared name is listed after dev in the fixture, so dev wins; asserting the
# absence of shared.example.com proves deduplication, not just a skipped request.
assert_not_contains "$curl_log" 'shared.example.com'
assert_contains "$curl_log" '--resolve staging.example.com:80:127.0.0.1'
assert_contains "$curl_log" 'http://staging.example.com/wp-cron.php?doing_wp_cron'
assert_contains "$curl_log" '--resolve dev.example.com:80:127.0.0.1'
assert_contains "$curl_log" '--resolve alt.example.com:8443:127.0.0.1'
assert_contains "$curl_log" 'https://alt.example.com:8443/wp-cron.php?doing_wp_cron'
assert_not_contains " $curl_log" ' -L '
assert_not_contains "$curl_log" '--location'
for flag in --fail '--max-time 60' --silent '--noproxy *'; do assert_contains "$curl_log" "$flag"; done
# Not run: DISABLE_WP_CRON false/commented, no wp-config, invalid ServerName, insecure auth file.
# A wildcard or commented-out ServerName must not be treated as a hostname.
assert_not_contains "$curl_log" 'plain.example.com'
assert_not_contains "$curl_log" 'nowp.example.com'
assert_not_contains "$curl_log" 'badauth.example.com'
assert_not_contains "$curl_log" '*.example.com'
assert_not_contains "$curl_log" 'commented.example.com'

# Document roots outside the web root or escaping through symlinks are never read or requested.
# These are negative assertions for every host, followed by the specific skip
# reason so a silent "no request" cannot hide a different bug.
for site in outside traversal linkpub linksite linkcfg aliasing relative bound noenv qa; do
  assert_not_contains "$curl_log" "$site.example.com"
done
assert_contains "$log" 'site=linkpub.example.com status=skipped reason=docroot-symlink-escape'
assert_contains "$log" 'site=linksite.example.com status=skipped reason=docroot-symlink-escape'
assert_contains "$log" 'site=aliasing.example.com status=skipped reason=docroot-symlink-escape'
assert_contains "$log" 'site=linkcfg.example.com status=skipped reason=wp-config-symlink-escape'
# Missing or unrecognized environments are skipped with a warning and never get credentials.
# "qa" is a valid-looking WordPress environment but not one this script knows,
# so it must not fall through to a default credential path.
assert_contains "$log" 'level=warn site=noenv.example.com env=unknown status=skipped reason=unknown-environment'
assert_contains "$log" 'level=warn site=qa.example.com env=qa status=skipped reason=unknown-environment'
# A virtual host bound to a specific address is not reachable through 127.0.0.1
assert_contains "$log" 'level=warn site=bound.example.com status=skipped reason=bound-address bind=10.0.0.1'

# Production: no auth, even though a production site-auth file exists.
# Conversely staging gets credentials only through the curl config on stdin, so
# argv (visible in ps) and the URL never contain them.
prod_line=$(grep 'https://www.example.com/' "$tmp/curl.log")
assert_not_contains "$prod_line" '-K'
[[ ! -e "$tmp/curl.stdin.example.com" && ! -e "$tmp/curl.stdin.www.example.com" ]] || fail "production received an auth config"
# Staging: credentials only through the curl config on stdin
stg_line=$(grep 'staging.example.com' "$tmp/curl.log")
assert_contains "$stg_line" '-K -'
assert_eq 'user = "stg:pa\\ss\"w0rd"' "$(<"$tmp/curl.stdin.staging.example.com")" "staging curl config"
# Development has no site-auth file: no auth is sent
assert_not_contains "$(grep 'dev.example.com' "$tmp/curl.log")" '-K'
# No secrets in argv, logs or output
for secret in 'w0rd' prodsecret badsecret; do
  assert_not_contains "$curl_log" "$secret"
  assert_not_contains "$log" "$secret"
  assert_not_contains "$out" "$secret"
done
# Structured log: a timestamped info line, one line per site despite the
# duplicate vhost, and auth=yes only where credentials were actually sent.
assert_contains "$log" 'site=example.com env=production status=ok http=200'
assert_contains "$log" 'site=staging.example.com env=staging status=ok http=200'
assert_contains "$log" 'auth=yes'
assert_contains "$log" 'site=badauth.example.com env=staging status=skipped reason=site-auth-unusable'
assert_eq 1 "$(grep -c 'site=staging.example.com' <<<"$log")" "duplicate vhost logged once"
grep -Eq '^ts=[0-9T:+-]+ level=info site=example.com ' <<<"$log" || fail "log line format: $log"

# --- Failures are logged and do not stop other sites
# One site's curl exit 22 must not prevent the remaining four requests.
FAKE_CURL_FAIL=dev.example.com run
assert_eq 0 "$rc" "failure exit"
assert_eq 5 "$(requests)" "other sites still run after a failure"
assert_contains "$log" 'site=dev.example.com env=development status=failed curl_rc=22 http=500'
assert_contains "$log" 'site=example.com env=production status=ok'

# --- A redirect (or any non-2xx with a zero curl exit) is a failure
# --fail makes curl exit nonzero on 4xx/5xx; a 301 still exits 0, so the script
# must check the HTTP status itself and log reason=http-status.
FAKE_CURL_REDIRECT=www.example.com run
assert_eq 0 "$rc" "redirect exit"
assert_contains "$log" 'site=example.com env=production status=failed reason=http-status http=301'
assert_not_contains "$log" 'site=example.com env=production status=ok'
assert_contains "$log" 'site=dev.example.com env=development status=ok'

# --- Global lock: a sweep still running makes the next one skip
# The lock fd is held by the test shell; a skipped sweep exits 0 (cron should
# not alert) and sends no requests. Releasing the fd lets the next sweep run.
exec 7>"$tmp/locks/lyquix-wp-cron.lock"
flock -n 7
run
exec 7>&-
assert_eq 0 "$rc" "global lock skip exit"
assert_eq 0 "$(requests)" "no requests while the global lock is held"
assert_contains "$log" 'status=skipped reason=previous-run-still-active'
run
assert_eq 5 "$(requests)" "runs again once the lock is released"

# --- Per-site lock: only the locked site is skipped
# 4 of 5 requests still run; --once on the locked site also honors the same
# lock, so a manual run cannot race the cron sweep.
exec 7>"$tmp/locks/lyquix-wp-cron.staging.example.com.lock"
flock -n 7
run
assert_eq 4 "$(requests)" "locked site skipped, others run"
assert_contains "$log" 'site=staging.example.com env=staging status=skipped reason=site-locked'
run --once staging.example.com
exec 7>&-
assert_eq 0 "$(requests)" "--once honours the site lock"
assert_contains "$log" 'reason=site-locked'

# --- The site lock is keyed on the resolved document root: another name for the same site waits for it too.
# Holding dev's lock (the first name) must also block shared.example.com, and
# the lock file must be named after the document root, not the ServerName.
exec 7>"$tmp/locks/lyquix-wp-cron.dev.example.com.lock"
flock -n 7
run --once shared.example.com
exec 7>&-
assert_eq 0 "$(requests)" "a second name of a locked site must not trigger concurrently"
assert_contains "$log" 'site=shared.example.com env=development status=skipped reason=site-locked'
run --once shared.example.com
assert_eq 1 "$(requests)" "the second name runs once the lock is free"
[[ ! -e "$tmp/locks/lyquix-wp-cron.shared.example.com.lock" ]] || fail "lock named after the ServerName instead of the document root"
# Concurrent sweeps of both names through --once: the slow first request holds the docroot lock
FAKE_CURL_SLOW=dev.example.com run --once dev.example.com &
sleep 0.5
second=$(env SITES_ENABLED_DIR="$tmp/sites" SITE_AUTH_DIR="$tmp/auth" LOCK_DIR="$tmp/locks" WEB_ROOT="$tmp/www" FAKE_CURL_REDIRECT= \
  DETECT_PHP="$repo/scripts/lib/24.04/wp/wp-cron-detect.php" CURL_BIN="$tmp/bin/curl" TMPDIR="$tmp" FAKE_CURL_LOG="$tmp/second-curl.log" \
  FAKE_CURL_STDIN="$tmp/second-stdin" FAKE_CURL_FAIL= FAKE_CURL_SLOW= "$second_script" --once shared.example.com 2>&1 || true)
wait
assert_contains "$(<"$tmp/second.log")" 'site=shared.example.com env=development status=skipped reason=site-locked'
[[ ! -s "$tmp/second-curl.log" ]] || fail "second name of a running site made a request"
rm -f "$tmp/second.log" "$tmp/second-curl.log"

# --- --once
# --once accepts both separated and --once= forms, returns 1 for an unknown
# site, still applies DISABLE_WP_CRON detection, and returns 2 (usage error) for a
# missing/empty site rather than silently doing a full sweep.
run --once staging.example.com
assert_eq 0 "$rc" "--once exit"
assert_eq 1 "$(requests)" "--once request count"
assert_contains "$curl_log" 'staging.example.com'
run --once=dev.example.com
assert_eq 1 "$(requests)" "--once= request count"
run --once nosuch.example.com
assert_eq 1 "$rc" "--once unknown site exit"
assert_contains "$log" 'reason=unknown-site'
run --once plain.example.com
assert_eq 0 "$(requests)" "--once does not bypass DISABLE_WP_CRON detection"
run --once
assert_eq 2 "$rc" "--once without a site"
run --once=
assert_eq 2 "$rc" "--once= with an empty site must not fall through to a sweep"
assert_eq 0 "$(requests)" "--once= sends no requests"
run --once ""
assert_eq 2 "$rc" "--once with an empty site"
assert_eq 0 "$(requests)" "--once with an empty site sends no requests"

# --- --dry-run: no requests, no log file, no locks
# Output is the only side effect: it shows the URL/resolve/auth decision and
# every skip reason, which is how an operator debugs a site without triggering
# wp-cron or writing state.
rm -f "$tmp/locks"/*
run --dry-run
assert_eq 0 "$rc" "dry-run exit"
assert_eq 0 "$(requests)" "dry-run sends no requests"
assert_eq "" "$log" "dry-run writes no log file"
assert_contains "$out" 'site=example.com env=production status=dry-run url=https://www.example.com/wp-cron.php?doing_wp_cron resolve=www.example.com:443:127.0.0.1 auth=no'
assert_contains "$out" 'site=shared.example.com status=skipped reason=duplicate-docroot same-as=dev.example.com'
assert_contains "$out" 'site=staging.example.com env=staging status=dry-run url=http://staging.example.com/wp-cron.php?doing_wp_cron resolve=staging.example.com:80:127.0.0.1 auth=yes'
assert_contains "$out" 'site=dev.example.com env=development status=dry-run'
assert_contains "$out" 'site=plain.example.com status=skipped reason=disable-cron-not-set'
assert_contains "$out" 'site=nowp.example.com status=skipped reason=no-wp-config'
assert_contains "$out" 'site=outside.example.com status=skipped reason=docroot-outside-web-root'
assert_contains "$out" 'site=traversal.example.com status=skipped reason=docroot-outside-web-root'
assert_contains "$out" 'site=relative.example.com status=skipped reason=docroot-outside-web-root'
assert_contains "$out" 'site=linkpub.example.com status=skipped reason=docroot-symlink-escape'
assert_not_contains "$out" 'w0rd'
assert_not_contains "$out" 'prodsecret'
[[ -z "$(ls "$tmp/locks")" ]] || fail "dry-run created lock files: $(ls "$tmp/locks")"
run --dry-run --once staging.example.com
assert_contains "$out" 'site=staging.example.com'
assert_not_contains "$out" 'dev.example.com'

# --- Overlapping sweeps: the second skips while the first request is still running
# The first sweep sleeps in the fake curl for dev; by the time the second starts
# (0.5s later) the global lock is held and no second request may be made.
rm -f "$tmp/locks"/*
FAKE_CURL_SLOW=dev.example.com run &
sleep 0.5
second=$(env SITES_ENABLED_DIR="$tmp/sites" SITE_AUTH_DIR="$tmp/auth" LOCK_DIR="$tmp/locks" WEB_ROOT="$tmp/www" FAKE_CURL_REDIRECT= \
  DETECT_PHP="$repo/scripts/lib/24.04/wp/wp-cron-detect.php" CURL_BIN="$tmp/bin/curl" TMPDIR="$tmp" FAKE_CURL_LOG="$tmp/second-curl.log" \
  FAKE_CURL_STDIN="$tmp/second-stdin" FAKE_CURL_FAIL= FAKE_CURL_SLOW= "$second_script" 2>&1 || true)
wait
assert_contains "$(<"$tmp/second.log")" 'reason=previous-run-still-active'
[[ ! -s "$tmp/second-curl.log" ]] || fail "overlapping sweep made requests"

# --- Credentials never leak to the TLS twin that has no SetEnv (production env comes from its plain vhost).
# Every captured stdin config is concatenated and checked: no production
# password may appear on any host, including the https :443 twin.
assert_not_contains "$(cat "$tmp/curl.stdin."* 2>/dev/null || true)" 'prodsecret'

# The installed logrotate stanza is valid: the block is extracted from the
# installer and run through logrotate's debug parser with a temp state file.
# "size 100M" (not weekly) and "rotate 8" are the intended retention policy.
if command -v logrotate >/dev/null; then
  ( . scripts/lib/24.04/shared/common.sh; . scripts/lib/24.04/shared/engine.sh; . scripts/lib/24.04/setup/cron.sh
    _cron_expected_wp_cron_logrotate "$tmp/lyquix-wp-cron.logrotate" )
  assert_contains "$(<"$tmp/lyquix-wp-cron.logrotate")" 'rotate 8'
  assert_contains "$(<"$tmp/lyquix-wp-cron.logrotate")" 'size 100M'
  assert_not_contains "$(<"$tmp/lyquix-wp-cron.logrotate")" 'weekly'
  logrotate -d -s "$tmp/logrotate.state" "$tmp/lyquix-wp-cron.logrotate" >"$tmp/logrotate.out" 2>&1 || fail "logrotate rejected the config: $(<"$tmp/logrotate.out")"
fi

echo "wp-cron tests passed"
