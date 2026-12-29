#!/usr/bin/env bash
# Version: 6.0.0
# Unit tests for scripts/lib/24.04/shared/common.sh, the helper library every installer and updater sources.
#
# What this proves: the validation helpers reject injection-shaped values while accepting real ones; logging
# and the ERR trap behave under errexit; values survive encryption/decryption and template substitution
# byte-for-byte (including shell/Perl metacharacters); downloads are checksum-verified before use; the state
# directory is private; PHP literals cannot break out of their quotes; and canonical-host selection and
# detection follow the documented precedence.
#
# Needs: openssl (rand_hex), php (encrypt_value and the independent decrypt snippets) and python3 (the CIDR
# validator delegates to the ipaddress module). This suite does not skip when php is missing: the library
# itself requires php for encryption, so a php-less host cannot safely run the installer and should fail
# loudly rather than appear green.
set -Eeuo pipefail
cd "$(dirname "$0")/.."
. tests/lib.sh
. scripts/lib/24.04/shared/common.sh

# Validation pairs: each accepted real-world value is followed by the closest injection/typo variant that
# must be rejected. Too-permissive validators let a value reach a filesystem path, an SQL statement or a
# firewall rule; too-strict ones break legitimate installs. The domain case includes ../ path traversal,
# the DB identifier case shows that a dash cannot be used unquoted in SQL, and the hostname case shows that a
# space cannot appear in a tailnet machine name.
assert_exit_code 0 validate_domain "example.com"
assert_exit_code 1 validate_domain "../etc/passwd"
assert_exit_code 0 validate_db_identifier "example_stg"
assert_exit_code 1 validate_db_identifier "example-stg"
# WordPress table prefixes allow letters, digits and underscores; quotes/whitespace cannot enter wp-config.php.
assert_exit_code 0 validate_table_prefix "wp_"
assert_exit_code 0 validate_table_prefix "custom_wp_42"
assert_exit_code 1 validate_table_prefix "wp-bad"
assert_exit_code 1 validate_table_prefix "wp_bad';"
assert_exit_code 1 validate_table_prefix ""
assert_exit_code 0 validate_tailnet_hostname "client01"
assert_exit_code 1 validate_tailnet_hostname "client 01"
# CIDR validation is family-aware. A syntactically valid network of the wrong family must be rejected
# (192.0.2.0/24 passed as IPv6), otherwise an IPv4 rule could end up in the IPv6 ruleset. Missing prefixes,
# out-of-range masks (IPv4 /33, IPv6 /129) and garbage must all fail instead of being treated as a host route.
assert_exit_code 0 validate_cidr "192.0.2.0/24" 4
assert_exit_code 1 validate_cidr "192.0.2.0/33" 4
assert_exit_code 0 validate_cidr "2001:db8::/48" 6
assert_exit_code 1 validate_cidr "999.1.1.1/8" 4
assert_exit_code 1 validate_cidr "192.0.2.0" 4
assert_exit_code 1 validate_cidr "a:b/zzz" 6
assert_exit_code 1 validate_cidr "2001:db8::zz/48" 6
assert_exit_code 1 validate_cidr "192.0.2.0/24" 6
assert_exit_code 1 validate_cidr "2001:db8::/129" 6

# The log helpers run between steps guarded by `set -e`; a redirected stream must not make an otherwise
# successful step fail. Discarding the output here proves they still return 0.
log_msg "quiet under set -e" >/dev/null
log_error "quiet under set -e" 2>/dev/null

# With LOG_FILE set, each message is also appended with a timestamp. Assert only on the message body so
# the test does not depend on the timestamp format or the caller's locale.
logfile=$(mktemp)
LOG_FILE="$logfile" log_msg "logged line" >/dev/null
assert_contains "$(cat "$logfile")" "logged line"
rm -f "$logfile"

# The ERR trap reports the source file and line of the failure and exits with the original status. It can only
# be tested in a child shell: installing it here would terminate this suite on the first expected failure.
# `|| true` keeps the child's nonzero status from tripping errexit; the assertions inspect its output instead.
trapscript=$(mktemp)
cat > "$trapscript" <<'EOF'
set -Eeuo pipefail
LYQUIX_ENTRYPOINT=1
. scripts/lib/24.04/shared/common.sh
trap trap_err ERR
false
EOF
trap_out=$(bash "$trapscript" 2>&1 || true)
assert_contains "$trap_out" "failed at $trapscript:5"
rm -f "$trapscript"

# Empty stdin (EOF) must fall back to the default: default y means yes, default n means no. The calls are in
# `if` conditions because a return of 1 is expected and would otherwise abort the suite under errexit.
if ask_yes_no "Continue?" y <<<''; then :; else fail "ask_yes_no default y must return 0 on empty input"; fi
if ask_yes_no "Continue?" n <<<''; then fail "ask_yes_no default n must return 1 on empty input"; fi

# Ciphertext format is <32 hex chars IV>:<base64 ciphertext>. The IV is generated per value, so the test pins
# the shape rather than a value. Decrypting with a standalone php/openssl snippet (not encrypt_value) proves
# the format is interoperable with the generated wp-secrets.php that will read it later.
key=$(rand_hex 32)
value=$(encrypt_value 'p@ss/w&rd$' "$key")
[[ "$value" =~ ^[0-9a-f]{32}:[A-Za-z0-9+/=]+$ ]] || fail "bad ciphertext format"

decrypted=$(php -r '
$v=$argv[1]; $k=hex2bin($argv[2]);
[$iv,$c]=explode(":",$v,2);
echo openssl_decrypt(base64_decode($c), "AES-256-CBC", $k, OPENSSL_RAW_DATA, hex2bin($iv));
' "$value" "$key")
assert_eq 'p@ss/w&rd$' "$decrypted"

# Passwords are not line-oriented: newlines, tabs and a literal $HOME must come back unchanged. If any stage
# treated the value as shell input or split it on newlines, an installer would silently store a different
# password than the user entered.
multiline=$'line one\nline two\n\tindented $HOME'
value=$(encrypt_value "$multiline" "$key")
decrypted=$(php -r '
$v=$argv[1]; $k=hex2bin($argv[2]);
[$iv,$c]=explode(":",$v,2);
echo openssl_decrypt(base64_decode($c), "AES-256-CBC", $k, OPENSSL_RAW_DATA, hex2bin($iv));
' "$value" "$key")
assert_eq "$multiline" "$decrypted"

# render_template substitutes through Perl. The fixture therefore uses characters that are special to Perl
# substitutions and to shells: $& is Perl's whole-match variable, / is the s/// delimiter, and the base64
# alphabet adds + and =. Values are passed as KEY=VALUE arguments (with values single-quoted by the caller)
# so the shell never re-expands them. Mode 600 is asserted because rendered output can contain secrets.
tpl=$(mktemp); out=$(mktemp)
printf 'A={{A}} B={{B}}\n' > "$tpl"
render_template "$tpl" "$out" 600 A='$&/@+' B='base64+/='
assert_eq 'A=$&/@+ B=base64+/=' "$(cat "$out")"
assert_file_mode "$out" 600
rm -f "$tpl" "$out"

# Fail closed: an unresolved placeholder must remove the output and fail, never ship a config containing
# {{MISSING}} (Apache or PHP would then use the literal placeholder as a path or value).
tpl=$(mktemp); out=$(mktemp)
printf '{{MISSING}}\n' > "$tpl"
if (render_template "$tpl" "$out" 600) >/dev/null 2>&1; then
  fail "render_template must reject unresolved placeholders"
fi
rm -f "$tpl" "$out"

# A malformed KEY=VALUE argument is a caller bug. Failing here prevents the corresponding placeholder from
# being left behind silently and surfacing later in a broken production config.
tpl=$(mktemp); out=$(mktemp)
printf '{{A}}\n' > "$tpl"
if (render_template "$tpl" "$out" 600 NOEQUALS) >/dev/null 2>&1; then
  fail "render_template must reject arguments without ="
fi
rm -f "$tpl" "$out"

# download_verified must verify the checksum before installing the file. The stub curl replaces the network:
# it parses -o and copies a known local file there. The good-checksum case proves the happy path; the bad and
# empty checksum cases prove the file is rejected instead of installed. The stub source travels through an
# environment variable because the stub is a quoted heredoc and cannot expand it itself.
src=$(mktemp); printf 'verified\n' > "$src"
sum=$(sha256sum "$src" | awk '{print $1}')
dest=$(mktemp)
fakebin=$(mktemp -d)
cat > "$fakebin/curl" <<'EOF'
#!/usr/bin/env bash
while [[ $# -gt 0 ]]; do
  case "$1" in -o) dest=$2; shift ;; esac
  shift
done
cp "$FAKE_CURL_SOURCE" "$dest"
EOF
chmod +x "$fakebin/curl"
PATH="$fakebin:$PATH" FAKE_CURL_SOURCE="$src" \
  download_verified "https://example.invalid" "$dest" "$sum"
assert_eq 'verified' "$(cat "$dest")"
if (PATH="$fakebin:$PATH" FAKE_CURL_SOURCE="$src" \
  download_verified "https://example.invalid" "$dest" \
  "0000000000000000000000000000000000000000000000000000000000000000") >/dev/null 2>&1; then
  fail "download_verified must reject a bad checksum"
fi
if (PATH="$fakebin:$PATH" FAKE_CURL_SOURCE="$src" \
  download_verified "https://example.invalid" "$dest" "") >/dev/null 2>&1; then
  fail "download_verified must reject an empty checksum"
fi
rm -rf "$src" "$dest" "$fakebin"

# php_literal is the intended path for free-form strings embedded in generated PHP (branches, git addresses).
# Expected values document the escaping order: backslash first, then apostrophe, so a\b becomes 'a\\b' and
# "it's" becomes 'it\'s'. Backslash-first is required or the added backslashes would escape themselves.
assert_eq "'plain'" "$(php_literal plain)" "php_literal plain value"
assert_eq "'it\\'s'" "$(php_literal "it's")" "php_literal escapes apostrophes"
assert_eq "'a\\\\b'" "$(php_literal 'a\b')" "php_literal escapes backslashes"
# Round-trip through PHP itself with a payload that tries to close the single-quoted string and execute code.
# Equality proves the escaping is actually safe, not merely visually plausible. This helper does not require
# php, so the check is conditional even though earlier sections already need php for encryption.
if command -v php >/dev/null; then
  tricky="x'; die('pwned'); //\\'\$y"
  assert_eq "$tricky" "$(php -r "echo $(php_literal "$tricky");")" "php_literal round-trips through php"
fi

# Short-open-tag scan warns only for <? tags, not <?php, <?= or <?xml.
short_dir=$(mktemp -d)
printf '<? echo 1;\n' >"$short_dir/legacy.php"
printf '<?php echo 1;\n' >"$short_dir/normal.php"
printf '<?= $x ?>\n' >"$short_dir/echo.php"
printf '<?xml version="1.0"?>\n' >"$short_dir/xml.php"
assert_eq "$short_dir/legacy.php" "$(short_open_tag_scan "$short_dir")"
rm -rf "$short_dir"

# Shared prompt wrappers. The validator receives the candidate as its only argument; ask_valid must not
# shadow the caller's variable (the first version did, which made a valid hostname loop forever at EOF).
host=""
ask_valid "Hostname: " host validate_tailnet_hostname "bad hostname" <<<'web1'
assert_eq web1 "$host" "ask_valid stores a valid hostname"
domain=""
ask_domain "Domain: " domain <<<$'bad_domain\nExample.COM'
assert_eq example.com "$domain" "ask_domain lower-cases and validates"
dbname=""
ask_db_identifier "Database: " dbname <<<'my_db'
assert_eq my_db "$dbname" "ask_db_identifier accepts a valid name"
dbuser=""
ask_db_username "User: " dbuser <<<'my_user'
assert_eq my_user "$dbuser" "ask_db_username accepts a valid name"

# New installs default to a random prefix; Enter accepts it, and wp_ or a custom prefix can still be chosen.
generated_prefix=$(generate_table_prefix)
[[ "$generated_prefix" =~ ^wp_[0-9a-f]{8}_$ ]] || fail "generated table prefix shape: $generated_prefix"
prefix=""
ask_table_prefix "Prefix: " prefix <<<'' >/dev/null
[[ "$prefix" =~ ^wp_[0-9a-f]{8}_$ ]] || fail "ask_table_prefix did not accept generated default: $prefix"
ask_table_prefix "Prefix: " prefix <<<'wp_' >/dev/null
assert_eq wp_ "$prefix" "ask_table_prefix accepts wp_"
ask_table_prefix "Prefix: " prefix <<<$'bad-prefix\ncustom_wp_' >/dev/null 2>&1
assert_eq custom_wp_ "$prefix" "ask_table_prefix rejects invalid then accepts custom"
tmp_wpconfig=$(mktemp)
printf "<?php\n// \$table_prefix = 'commented_';';\n\$table_prefix = 'custom_wp_';\n" >"$tmp_wpconfig"
assert_eq custom_wp_ "$(wp_config_table_prefix "$tmp_wpconfig")" "wp_config_table_prefix reads active assignment"
printf "<?php\n// \$table_prefix = 'commented_';\n" >"$tmp_wpconfig"
assert_exit_code 1 wp_config_table_prefix "$tmp_wpconfig"
rm -f "$tmp_wpconfig"
( declare -A domains=([production]=example.com [staging]=stg.example.com [development]=dev.example.com); check_unique_domains )
if ( declare -A domains=([production]=example.com [staging]=example.com [development]=dev.example.com); check_unique_domains ) 2>/dev/null; then
  fail "check_unique_domains must reject a duplicate environment"
fi
( environments=(production staging development); declare -A dbusers=([production]=a [staging]=b [development]=c); check_unique_db_users )
if ( environments=(production staging development); declare -A dbusers=([production]=a [staging]=a [development]=c); check_unique_db_users ) 2>/dev/null; then
  fail "check_unique_db_users must reject a shared account"
fi

# Shared maintenance helpers: production log discovery and site-auth parsing.
log_root=$(mktemp -d)
mkdir -p "$log_root/sites" "$log_root/logs"
printf 'SetEnv WPCONFIG_ENVNAME production\nCustomLog %s/access.log combined\n' "$log_root/logs" >"$log_root/sites/example.com.conf"
assert_eq "$log_root/logs" "$(find_production_log_dir "$log_root/sites")" "find_production_log_dir"
if find_production_log_dir "$log_root/missing" >/dev/null 2>&1; then fail "find_production_log_dir must fail when no production vhost exists"; fi
printf 'SetEnv WPCONFIG_ENVNAME production\n' >"$log_root/sites/example.com.conf"
if find_production_log_dir "$log_root/sites" >/dev/null 2>&1; then fail "find_production_log_dir must ignore a production vhost without CustomLog"; fi
rm -rf "$log_root"

auth_root=$(mktemp -d)
printf 'AUTH_USER=example\nAUTH_PASSWORD=secret\n' >"$auth_root/example.com.env"
chmod 600 "$auth_root/example.com.env"
read_site_auth "$auth_root" example.com
assert_eq example "$site_auth_user" "read_site_auth user"
assert_eq secret "$site_auth_password" "read_site_auth password"
chmod 644 "$auth_root/example.com.env"
if read_site_auth "$auth_root" example.com; then fail "read_site_auth must reject a world-readable file"; fi
rm -rf "$auth_root"

# Canonical production hostname: default www, explicit bare, and detection for existing sites
# The bare-domain case is only reachable when the caller passes the bare domain as the default (existing
# sites), which is why both defaults are exercised. The answer only chooses the redirect/vhost host; the
# site directory keeps the bare domain either way, so the functions return a host rather than rename anything.
assert_eq www.example.com "$(printf 'y\n' | choose_canonical_host example.com www.example.com)" "canonical default www accepted"
assert_eq example.com "$(printf 'n\n' | choose_canonical_host example.com www.example.com)" "canonical default www declined"
assert_eq example.com "$(printf 'y\n' | choose_canonical_host example.com example.com)" "canonical bare accepted"
assert_eq www.example.com "$(printf 'n\n' | choose_canonical_host example.com example.com)" "canonical bare declined"
# resolve_canonical_hosts must also derive the opposite host, because both names belong in the vhost.
resolve_canonical_hosts example.com www.example.com <<<'n'
assert_eq example.com "$canonical_host" "resolve_canonical_hosts canonical"
assert_eq www.example.com "$alternate_host" "resolve_canonical_hosts alternate"
# Detection: an explicit SetEnv in the vhost wins; a missing or invalid marker falls back to the www default.
canonical_dir=$(mktemp -d)
mkdir -p "$canonical_dir/vhosts"
printf 'SetEnv WPCONFIG_CANONICAL_HOST example.com\n' >"$canonical_dir/vhosts/example.com.conf"
assert_eq example.com "$(detect_canonical_host example.com "$canonical_dir/vhosts")" "detect from vhost"
rm "$canonical_dir/vhosts/example.com.conf"
assert_eq www.example.com "$(detect_canonical_host example.com "$canonical_dir/vhosts")" "default when vhost is absent"
printf 'SetEnv WPCONFIG_CANONICAL_HOST invalid.example\n' >"$canonical_dir/vhosts/example.com.conf"
assert_eq www.example.com "$(detect_canonical_host example.com "$canonical_dir/vhosts")" "default when marker is invalid"
rm -rf "$canonical_dir"


printf 'common tests passed\n'
