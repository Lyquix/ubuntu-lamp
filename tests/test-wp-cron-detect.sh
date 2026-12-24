#!/usr/bin/env bash
# Version: 6.0.0
# wp-cron detector suite: proves wp-cron-detect.php prints 1 only for an active
# define('DISABLE_WP_CRON', true|TRUE|1) in wp-config.php, ignores comments,
# strings, heredocs, inline HTML and method/static calls, models PHP's
# first-definition-wins and literal-dead-branch rules, never executes the file,
# and still prints 0 with exit 2 on usage errors (so callers can treat output
# as a boolean without special-casing failures).
#
# No external services are faked: each case writes a tiny wp-config.php to a
# temp dir and runs the real PHP detector. PHP with the tokenizer extension is
# required; without it the suite skips (or fails under LYQUIX_TEST_STRICT=1).
# External tools: bash, php (tokenizer).

set -Eeuo pipefail
cd "$(dirname "$0")/.."
. tests/lib.sh

command -v php >/dev/null || skip "php not installed"
php -r 'exit(function_exists("token_get_all") ? 0 : 1);' || skip "php tokenizer not installed"

tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT

# detect wraps a body in <?php and returns the detector's stdout (0 or 1);
# check compares it to the expected boolean.
detect() { # detect BODY -> prints detector output for a wp-config with that body
  printf '<?php\n%s\n' "$1" >"$tmp/wp-config.php"
  php scripts/lib/24.04/wp/wp-cron-detect.php "$tmp/wp-config.php"
}
check() { assert_eq "$1" "$(detect "$2")" "$2"; }

# Active definitions: case variants of true/TRUE/1, double quotes, odd spacing,
# multiline, uppercase DEFINE, a fully-qualified call, the usual guarded
# pattern, and a comment between arguments. All must report 1.
check 1 "define('DISABLE_WP_CRON', true);"
check 1 "define('DISABLE_WP_CRON', TRUE);"
check 1 "define('DISABLE_WP_CRON', True);"
check 1 "define('DISABLE_WP_CRON', 1);"
check 1 'define("DISABLE_WP_CRON", true);'
check 1 "define( 'DISABLE_WP_CRON' ,   true )  ;"
check 1 $'define(\n\t\'DISABLE_WP_CRON\',\n\ttrue\n);'
check 1 "DEFINE('DISABLE_WP_CRON', true);"
check 1 "\\define('DISABLE_WP_CRON', true);"
check 1 "if (!defined('DISABLE_WP_CRON')) { define('DISABLE_WP_CRON', true); }"
check 1 "define('DISABLE_WP_CRON', /* always */ true);"
check 1 "// define('DISABLE_WP_CRON', false);
define('DISABLE_WP_CRON', true);"

# Not enabled: false/0, the string 'true', numbers other than 1, expressions,
# variables, other constant names, and non-definition calls. The strict value
# check matters because define(..., 'true') is a truthy string but semantically
# not the boolean the script looks for.
check 0 "define('DISABLE_WP_CRON', false);"
check 0 "define('DISABLE_WP_CRON', FALSE);"
check 0 "define('DISABLE_WP_CRON', 0);"
check 0 "define('DISABLE_WP_CRON', 'true');"
check 0 'define("DISABLE_WP_CRON", "true");'
check 0 "define('DISABLE_WP_CRON', 10);"
check 0 "define('DISABLE_WP_CRON', true && false);"
check 0 "define('DISABLE_WP_CRON', \$x);"
check 0 "define('DISABLE_WP_CRON_OTHER', true);"
check 0 "define('XDISABLE_WP_CRON', true);"
check 0 "define('WP_DEBUG', true);"
check 0 "\$wpdb->define('DISABLE_WP_CRON', true);"
check 0 "Foo::define('DISABLE_WP_CRON', true);"
check 0 "const DISABLE_WP_CRON_X = true;"
check 0 ""

# Ignored: comments, strings, heredocs, inline HTML. The final fixture opens
# with literal text before <?php, mimicking a file whose first line is HTML;
# the detector must not treat that text as code.
check 0 "// define('DISABLE_WP_CRON', true);"
check 0 "# define('DISABLE_WP_CRON', true);"
check 0 "/* define('DISABLE_WP_CRON', true); */"
check 0 $'/**\n * define(\'DISABLE_WP_CRON\', true);\n */'
check 0 "\$x = \"define('DISABLE_WP_CRON', true);\";"
check 0 "\$x = 'define(\\'DISABLE_WP_CRON\\', true);';"
check 0 $'$x = <<<EOT\ndefine(\'DISABLE_WP_CRON\', true);\nEOT;\n'
printf 'define("DISABLE_WP_CRON", true);\n<?php define("DISABLE_WP_CRON", false);\n' >"$tmp/html.php"
assert_eq 0 "$(php scripts/lib/24.04/wp/wp-cron-detect.php "$tmp/html.php")" "inline html is ignored"

# The first definition wins, as in PHP: a later define is a no-op at runtime,
# so the detector must follow the first one even when it is false.
check 0 "define('DISABLE_WP_CRON', false); define('DISABLE_WP_CRON', true);"
check 1 "define('DISABLE_WP_CRON', true); define('DISABLE_WP_CRON', false);"

# Nullsafe, method and static calls are not definitions. The second and third
# cases put a real define after a fake one, proving the fake is not counted.
check 0 "\$o?->define('DISABLE_WP_CRON', true);"
check 0 "\$o?->define('DISABLE_WP_CRON', true); define('DISABLE_WP_CRON', false);"
check 1 "\$o?->define('DISABLE_WP_CRON', false); define('DISABLE_WP_CRON', true);"

# Statically dead branches are ignored: a dead false before a live true, and a
# dead true alone. Only literal false/0/null/!true are recognized; the
# conditional cases after this block document where that static analysis stops.
check 1 "if (false) { define('DISABLE_WP_CRON', false); }
define('DISABLE_WP_CRON', true);"
check 1 "if (0) define('DISABLE_WP_CRON', false);
define('DISABLE_WP_CRON', true);"
check 1 "if (FALSE) { if (\$x) { define('DISABLE_WP_CRON', false); } } define('DISABLE_WP_CRON', true);"
check 1 "if (!true) { define('DISABLE_WP_CRON', false); } else { define('DISABLE_WP_CRON', true); }"
check 0 "if (false) { define('DISABLE_WP_CRON', true); }"
check 0 "if (null) define('DISABLE_WP_CRON', true);"
check 0 "if (false) { define('DISABLE_WP_CRON', true); } define('DISABLE_WP_CRON', false);"
# Documented limits: other conditions are not evaluated. A variable condition is
# treated as live (so a false there wins), and define() inside a function body
# is ignored rather than counted because call sites are not modeled; these
# fixtures pin that best-effort behavior so changes are deliberate.
check 1 "if (\$prod) { define('DISABLE_WP_CRON', false); } define('DISABLE_WP_CRON', true);"
check 0 "if (\$x) { define('DISABLE_WP_CRON', false); } else { define('DISABLE_WP_CRON', true); }"
check 1 "function f() { define('DISABLE_WP_CRON', false); } define('DISABLE_WP_CRON', true);"
check 0 "\$x && define('DISABLE_WP_CRON', false);"

# The generated template is detected: first just the define line, then the whole
# template appended after <?php. The second call ignores the detector's exit
# status so the stdout assertion runs; the value must still be 1.
sed -n '/^define(.DISABLE_WP_CRON/p' templates/24.04/public_html/wp-config.php.tpl >"$tmp/body.txt"
assert_eq 1 "$(detect "$(<"$tmp/body.txt")")" "wp-config template"
printf '<?php\n' >"$tmp/tpl.php"; cat templates/24.04/public_html/wp-config.php.tpl >>"$tmp/tpl.php"
assert_eq 1 "$(php scripts/lib/24.04/wp/wp-cron-detect.php "$tmp/tpl.php" 2>/dev/null || true)" "full template"

# Detection never executes the file. The fixture would create $tmp/executed if
# it were included/required; after detection that file must not exist.
printf '<?php\ntouch(%s);\ndefine("DISABLE_WP_CRON", true);\n' "'$tmp/executed'" >"$tmp/exec.php"
assert_eq 1 "$(php scripts/lib/24.04/wp/wp-cron-detect.php "$tmp/exec.php")" "exec fixture"
[[ ! -e "$tmp/executed" ]] || fail "detector executed the file"

# Usage errors still print 0, so a caller using command substitution cannot
# mistake an error for "cron enabled"; the exit status stays 2 for diagnosis.
out=$(php scripts/lib/24.04/wp/wp-cron-detect.php "$tmp/missing.php" 2>/dev/null) && rc=0 || rc=$?
assert_eq 0 "$out" "missing file output"
assert_eq 2 "$rc" "missing file exit"
out=$(php scripts/lib/24.04/wp/wp-cron-detect.php 2>/dev/null) && rc=0 || rc=$?
assert_eq 0 "$out" "no argument output"
assert_eq 2 "$rc" "no argument exit"

echo "wp-cron-detect tests passed"
