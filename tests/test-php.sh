#!/usr/bin/env bash
# Version: 6.0.0
# Tests set_php_ini (the ini editor in scripts/lib/24.04/common.sh) and the PHP hardening directives that
# scripts/lib/24.04/installer.sh applies through it.
#
# What this proves: set_php_ini replaces active and commented-out directives in place, appends keys that are
# absent, and is idempotent; the installer applies the documented hardening values to a managed FPM conf.d
# file, the FPM pool and OPcache, and does not edit the stock php.ini.
#
# Needs: perl (set_php_ini is a perl one-liner) and the repository files. php is optional: when present it
# parses the edited ini with the real PHP binary, catching syntax/typo problems that text assertions cannot.
# No root or installed PHP packages are needed because the installer is inspected as text, not executed.
set -Eeuo pipefail
cd "$(dirname "$0")/.."
. tests/lib.sh
. scripts/lib/24.04/common.sh

tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT

# set_php_ini replaces existing (or commented) lines in place and appends missing keys
# The fixture mixes every shape the editor must handle: a plain active key, a commented key written without
# spaces, a commented key with an empty value, an already-hardened value, and an unrelated key that must be
# left untouched. Real php.ini files contain all of these, so only testing a clean file would miss bugs.
ini="$tmp/php.ini"
printf '%s\n' 'short_open_tag = On' ';cgi.fix_pathinfo=1' ';session.cookie_samesite =' \
  'session.use_strict_mode = 0' 'output_buffering = 4096' > "$ini"
set_php_ini "$ini" short_open_tag Off
set_php_ini "$ini" cgi.fix_pathinfo 0
set_php_ini "$ini" session.cookie_samesite Lax
set_php_ini "$ini" session.use_strict_mode 1
# expose_php is absent from the fixture, so this also proves the append path, not just the replace path.
set_php_ini "$ini" expose_php Off
# Calling twice mirrors a re-run of the installer: an existing key must be updated in place, never appended
# again, or repeated installs would slowly fill php.ini with duplicate, conflicting directives.
set_php_ini "$ini" session.cookie_secure 1
set_php_ini "$ini" session.cookie_secure 1
content=$(<"$ini")
# grep -qxF matches a whole line literally. The values contain dots, so a regex match could pass on a
# different directive (for example a comment mentioning the key).
assert_line() { grep -qxF -- "$1" "$ini" || fail "missing line [$1] in $ini"; }
assert_line 'short_open_tag = Off'
# The negative assertions matter as much as the positive ones: leaving the old active setting in place would
# let PHP's last-wins parsing keep the insecure value even though the new line was also added.
assert_not_contains "$content" 'short_open_tag = On'
assert_line 'cgi.fix_pathinfo = 0'
assert_not_contains "$content" 'cgi.fix_pathinfo=1'
assert_line 'session.cookie_samesite = Lax'
assert_line 'session.use_strict_mode = 1'
assert_not_contains "$content" 'session.use_strict_mode = 0'
# output_buffering was not passed to set_php_ini; preserving it proves the editor rewrites only the requested
# key instead of regenerating the file.
assert_line 'output_buffering = 4096'
assert_line 'expose_php = Off'
assert_eq 1 "$(grep -c '^session.cookie_secure' "$ini")" "cookie_secure appears once"
assert_line 'session.cookie_secure = 1'
# Let the real PHP parser load the edited file. `-n` ignores the host's php.ini so the result reflects this
# file alone; `-c` points PHP at it. ini_get returns "" for a boolean Off directive, so empty output is the
# expected hardened state rather than a missing value.
if command -v php >/dev/null; then
  assert_eq "" "$(php -n -c "$ini" -r 'echo ini_get("expose_php");')" "expose_php Off"
  assert_eq "" "$(php -n -c "$ini" -r 'echo ini_get("short_open_tag");')" "short_open_tag Off"
fi

# Installer applies the hardened values to a managed FPM conf.d file, the pool and OPcache.
# The installer is checked as text on purpose: running it would reconfigure the machine. The literals include
# ${PHP_VERSION} because that is how the path is written in the script, which also pins that the directive is
# applied to the versioned PHP tree rather than a hard-coded version.
script=$(<scripts/lib/24.04/installer.sh)
assert_contains "$script" 'PHP_INI_FILE="/etc/php/${PHP_VERSION}/fpm/conf.d/99-lyquix.ini"'
assert_not_contains "$script" 'set_php_ini /etc/php/${PHP_VERSION}/fpm/php.ini'
assert_not_contains "$script" 'php.ini.orig'
# expose_php: do not advertise the PHP version in responses/headers.
assert_contains "$script" 'set_php_ini "$PHP_INI_FILE" expose_php Off'
# short_open_tag: remove the <? ambiguity that can hide code from linters and clash with XML declarations.
assert_contains "$script" 'set_php_ini "$PHP_INI_FILE" short_open_tag Off'
# cgi.fix_pathinfo=0: stop PHP walking up a path to find a script behind a misconfigured proxy_fcgi setup,
# which is how an uploaded file can otherwise be made to execute.
assert_contains "$script" 'set_php_ini "$PHP_INI_FILE" cgi.fix_pathinfo 0'
# Session hardening: reject attacker-supplied IDs (fixation), never accept IDs from URLs, keep the cookie
# away from JavaScript, send it only over HTTPS, and make it SameSite=Lax as a CSRF mitigation.
assert_contains "$script" 'set_php_ini "$PHP_INI_FILE" session.use_strict_mode 1'
assert_contains "$script" 'set_php_ini "$PHP_INI_FILE" session.use_only_cookies 1'
assert_contains "$script" 'set_php_ini "$PHP_INI_FILE" session.cookie_httponly 1'
assert_contains "$script" 'set_php_ini "$PHP_INI_FILE" session.cookie_secure 1'
assert_contains "$script" 'set_php_ini "$PHP_INI_FILE" session.cookie_samesite Lax'
# PHP's own session ID generator is used. The sid_length and sid_bits_per_character overrides are deprecated in
# PHP 8.4+, so they must not be managed on either release.
assert_not_contains "$script" 'session.sid_length'
assert_not_contains "$script" 'session.sid_bits_per_character'
# FPM-level extension limit: only .php may execute. This backs up the .htaccess rule that blocks PHP in
# writable uploads directories, so a rewrite misconfiguration does not turn uploads into code execution.
assert_contains "$script" 'set_php_ini /etc/php/${PHP_VERSION}/fpm/pool.d/www.conf security.limit_extensions .php'
# The pool sizing values are scalar settings like the managed PHP ini ones; they must use set_php_ini too, not the
# anchored perl substitution that could leave a second conflicting line behind.
assert_contains "$script" 'set_php_ini /etc/php/${PHP_VERSION}/fpm/pool.d/www.conf pm.max_children "$PM_MAX_CHILDREN"'
assert_contains "$script" 'set_php_ini /etc/php/${PHP_VERSION}/fpm/pool.d/www.conf pm.start_servers "$PM_START_SERVERS"'
assert_contains "$script" 'set_php_ini /etc/php/${PHP_VERSION}/fpm/pool.d/www.conf pm.min_spare_servers "$PM_MIN_SPARE"'
assert_contains "$script" 'set_php_ini /etc/php/${PHP_VERSION}/fpm/pool.d/www.conf pm.max_spare_servers "$PM_MAX_SPARE"'
assert_contains "$script" 'set_php_ini /etc/php/${PHP_VERSION}/fpm/pool.d/www.conf pm.max_requests 1000'
assert_not_contains "$script" 'perl -pi -e "s/$FIND/$REPLACE/m" /etc/php/${PHP_VERSION}/fpm/pool.d/www.conf'
# Request/upload sizing and reporting: every scalar PHP value must go through set_php_ini, because the old
# anchored perl -pi substitutions could append a second, conflicting value instead of replacing the managed one.
assert_contains "$script" 'set_php_ini "$PHP_INI_FILE" output_buffering Off'
assert_contains "$script" 'set_php_ini "$PHP_INI_FILE" max_execution_time 60'
# The error_reporting value is single-quoted at the call site: it contains & and ~, which bash would otherwise
# interpret as backgrounding and tilde expansion instead of passing them to set_php_ini. E_STRICT is not a valid
# error level in PHP 8.4+.
assert_contains "$script" "set_php_ini \"\$PHP_INI_FILE\" error_reporting 'E_ALL & ~E_NOTICE & ~E_DEPRECATED'"
assert_not_contains "$script" '~E_STRICT'
assert_contains "$script" 'set_php_ini "$PHP_INI_FILE" post_max_size 50M'
assert_contains "$script" 'set_php_ini "$PHP_INI_FILE" upload_max_filesize 50M'
assert_contains "$script" 'set_php_ini "$PHP_INI_FILE" max_input_vars 10000'
# log_errors_max_len has had no effect since PHP 8.0 (the limit is fixed at 1024 bytes), so the installer must
# not pretend to manage it.
assert_not_contains "$script" 'log_errors_max_len'
# OPcache is configured in a FPM-only conf.d file so the same path works whether the distribution ships a separate
# opcache package (24.04) or bundles it into PHP (26.04). Timestamp validation makes a deploy take effect without
# waiting for a manual cache reset, at the cost of a stat per revalidate_freq seconds rather than per request.
assert_contains "$script" 'PHP_OPCACHE_INI="/etc/php/${PHP_VERSION}/fpm/conf.d/99-lyquix-opcache.ini"'
assert_contains "$script" 'set_php_ini "$PHP_OPCACHE_INI" opcache.enable 1'
assert_contains "$script" 'set_php_ini "$PHP_OPCACHE_INI" opcache.validate_timestamps 1'
assert_contains "$script" 'set_php_ini "$PHP_OPCACHE_INI" opcache.revalidate_freq 2'
assert_not_contains "$script" 'mods-available/opcache.ini'
assert_not_contains "$script" 'set_php_ini "$PHP_OPCACHE_INI" opcache.enable_cli'
# A leftover "opcache.enable = 0" would be parsed last and win over the enabled line.
assert_not_contains "$script" 'opcache.enable 0'
# The opcache package is a 24.04 dependency, not a package the installer names; 26.04 does not have it.
assert_not_contains "$script" '"php${PHP_VERSION}-opcache"'
# Guard against a regression that reintroduces the insecure default as an explicit value elsewhere in the
# installer (for example an old perl substitution that still writes short_open_tag = On).
assert_not_contains "$script" 'short_open_tag = On'
