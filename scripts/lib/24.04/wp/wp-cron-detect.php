<?php
// Version: 6.0.0
/**
 * wp-cron-detect.php - statically decide whether a wp-config.php disables
 * WordPress's page-load cron.
 *
 * PURPOSE
 *   wp-cron.sh runs every minute and must request /wp-cron.php only for sites
 *   that set WordPress's DISABLE_WP_CRON switch. This detector answers that
 *   question without loading WordPress: it tokenizes wp-config.php and looks for
 *   an active define('DISABLE_WP_CRON', true|1).
 *
 * WHO RUNS IT / INSTALLED PATH
 *   Installed as /usr/local/lib/lyquix/wp/wp-cron-detect.php (root:root 0644)
 *   and called as `php wp-cron-detect.php <wp-config.php>` by
 *   /usr/local/sbin/wp-cron.sh for every enabled site, once a minute.
 *
 * INPUT / OUTPUT
 *   argv[1]: path to a wp-config.php. Exactly one argument is required.
 *   stdout: "1\n" when page-load cron is disabled, "0\n" otherwise (including errors).
 *   stderr: usage or tokenizer errors only.
 *   exit:   0 on success, 2 for usage or an unreadable file.
 *
 * SECURITY / WHY STATIC
 *   wp-config.php belongs to the site and contains database credentials and
 *   salts, and wp-cron.sh runs as root. The file is therefore tokenized, never
 *   included or evaluated: the "never executes the file" test in
 *   tests/test-wp-cron-detect.sh enforces that. The tokenizer already treats
 *   comments, strings and heredocs as data, so a commented-out or quoted define
 *   cannot enable the system trigger. Method calls ($a->define(), $a?->define(), A::define())
 *   and declarations are not definitions and are skipped.
 *
 * PRECEDENCE / LIMITS OF STATIC DETECTION
 *   The result is a best effort; nothing is evaluated.
 *   - An unconditional definition (top level, not under if/else/loops/
 *     functions) decides, and the first one wins as in PHP. Without one, the
 *     first conditional definition decides, so the usual
 *     `if (!defined('DISABLE_WP_CRON')) define('DISABLE_WP_CRON', true);` counts.
 *   - Blocks under a literal `if (false|0|null|!true)` are dead and ignored;
 *     `else` branches of a literal `if (true)` and any other condition
 *     (variables, constants, function calls) are not evaluated. If a
 *     conditional definition would actually run before an unconditional one,
 *     PHP's first define wins but this detector prefers the unconditional one;
 *     that corner is intentionally not modelled.
 *   - Values other than the literals true/TRUE/1 (variables, 'true',
 *     expressions) are not enabled, because deciding their value would require
 *     evaluation. A define with a third argument is accepted: the value must
 *     still be followed by ')' or ','.
 *   - The tokenizer extension must be present; if it is not, the detector
 *     prints 0 and exits 2 so wp-cron.sh skips the site instead of guessing.
 *
 * RELATED FILES
 *   scripts/sbin/24.04/wp-cron.sh (caller), templates/24.04/public_html/wp-config.php.tpl (sets the
 *   constant), tests/test-wp-cron-detect.sh (behaviour and documented limits).
 */

// --- Environment and argument checks -----------------------------------------
// token_get_all() is part of the tokenizer extension. It is enabled by default
// but can be compiled out; without it there is no safe way to parse the file, so
// fail closed (0 = page-load cron not disabled) and report the real reason.
if (!function_exists('token_get_all')) {
	fwrite(STDERR, "wp-cron-detect: the PHP tokenizer extension is required\n");
	echo "0\n";
	exit(2);
}

// Exactly one readable regular file argument. is_file() rejects directories,
// devices and FIFOs (which could block a root-run cron job); is_readable()
// turns a permission problem into the documented usage error instead of a PHP
// warning. Both failure modes still print 0 so a caller that ignores the exit
// code treats the site as "page-load cron not disabled" (fail closed).
if ($argc !== 2 || !is_file($argv[1]) || !is_readable($argv[1])) {
	fwrite(STDERR, "usage: wp-cron-detect.php <wp-config.php>\n");
	echo "0\n";
	exit(2);
}

// A read error after the checks (for example a file removed in the race) is
// handled the same way: report 0 to stdout, 2 to the shell. The caller suppresses
// stderr and only compares stdout with "1", so the site is skipped.
$source = file_get_contents($argv[1]);
if ($source === false) {
	echo "0\n";
	exit(2);
}

// --- Tokenizer pass ----------------------------------------------------------
// token_get_all() returns punctuation as plain strings and everything else as
// [id, text, line] arrays. It is called without TOKEN_PARSE on purpose: a
// wp-config with a syntax error must still be inspectable, not throw. Whitespace
// and comments are dropped because they cannot affect the scan; strings and
// heredocs remain single tokens, so a define inside them is never mistaken for a
// call. Token line numbers are kept but not used.
$tokens = array();
foreach (token_get_all($source) as $token) {
	if (is_array($token) && in_array($token[0], array(T_WHITESPACE, T_COMMENT, T_DOC_COMMENT), true)) {
		continue;
	}
	$tokens[] = $token;
}

// --- Token helpers -----------------------------------------------------------
// tok_text TOKEN: return the source text of a token.
//   Args: a token (array or punctuation string). Globals: none. Returns: the
//   text; punctuation is returned unchanged. Used for lookahead comparisons where
//   only the spelling matters.
function tok_text($token) {
	return is_array($token) ? $token[1] : $token;
}

// define() is a global function, but PHP 8 tokenizes a leading backslash form
// (\define) as T_NAME_FULLY_QUALIFIED while older versions use T_STRING after a
// namespace separator. Accepting both keeps the detector correct on the PHP
// versions the LAMP installer supports.
$define_names = array(T_STRING);
if (defined('T_NAME_FULLY_QUALIFIED')) {
	$define_names[] = T_NAME_FULLY_QUALIFIED;
}

// is_open_brace TOKEN: return true for a token that opens a brace context.
//   Args: token. Globals: none. Returns: bool. Besides the literal '{', the
//   tokenizer emits T_CURLY_OPEN / T_DOLLAR_OPEN_CURLY_BRACES for interpolation
//   inside double-quoted strings ("{$var}", "${var}"). Counting those keeps the
//   depth balanced: their closing '}' would otherwise be mistaken for the end of
//   a real block.
function is_open_brace($token) {
	return $token === '{' || (is_array($token) && in_array($token[0], array(T_CURLY_OPEN, T_DOLLAR_OPEN_CURLY_BRACES), true));
}

// skip_body TOKENS INDEX: return the index just after the statement or block
//   that starts at INDEX.
//   Args: token array, start index. Globals: none. Returns: an index in
//   [INDEX, count(TOKENS)]; count(TOKENS) means "ran to the end".
//   A block is skipped by brace depth (using is_open_brace so interpolated
//   braces do not confuse it); a brace-less controlled statement is skipped to
//   the next ';'. This is what lets strip_dead_branches remove the whole dead
//   body, including nested if/else blocks, instead of only its first statement.
// Index of the token after the statement or block that starts at $i
function skip_body($tokens, $i) {
	$count = count($tokens);
	if ($i < $count && $tokens[$i] === '{') {
		$depth = 0;
		for (; $i < $count; $i++) {
			if (is_open_brace($tokens[$i])) {
				$depth++;
			} elseif ($tokens[$i] === '}') {
				$depth--;
				if ($depth === 0) {
					return $i + 1;
				}
			}
		}
		return $count;
	}
	for (; $i < $count; $i++) {
		if ($tokens[$i] === ';') {
			return $i + 1;
		}
	}
	return $count;
}

// strip_dead_branches TOKENS: drop the body of every `if (false|0|null|!true)`
//   so dead definitions are not counted.
//   Args: token array. Globals: none. Returns: a new token array.
//   Only a literal condition with no other tokens is recognised: false, 0, null,
//   !true and a negated non-zero number are statically dead without evaluating
//   anything. Any variable/constant/function condition is left untouched and its
//   defines are treated as conditional, which is the documented limit.
//   The whole controlled statement is removed, and an `else` immediately before
//   the removed `if` is popped too: `else if (false) ...` would otherwise be
//   left as an `else` with no statement, and the following tokens would be
//   attributed to the wrong branch.
function strip_dead_branches($tokens) {
	$out = array();
	$count = count($tokens);
	for ($i = 0; $i < $count; $i++) {
		$t = $tokens[$i];
		if (is_array($t) && $t[0] === T_IF && $i + 3 < $count && $tokens[$i + 1] === '(') {
			$j = $i + 2;
			$negated = false;
			if ($tokens[$j] === '!') {
				$negated = true;
				$j++;
			}
			$lit = $tokens[$j];
			$dead = false;
			if (is_array($lit) && isset($tokens[$j + 1]) && $tokens[$j + 1] === ')') {
				$word = strtolower(ltrim($lit[1], '\\'));
				if ($negated) {
					$dead = ($lit[0] === T_STRING && $word === 'true') || ($lit[0] === T_LNUMBER && $lit[1] !== '0');
				} else {
					$dead = in_array($word, array('false', 'null'), true) || ($lit[0] === T_LNUMBER && $lit[1] === '0');
				}
			}
			if ($dead) {
				$i = skip_body($tokens, $j + 2) - 1;
				// An `else` that led into this `if` has nothing left to control
				if (!empty($out) && is_array($out[count($out) - 1]) && $out[count($out) - 1][0] === T_ELSE) {
					array_pop($out);
				}
				continue;
			}
		}
		$out[] = $t;
	}
	return $out;
}

$tokens = strip_dead_branches($tokens);

// --- Definition scan ---------------------------------------------------------
// Tokens that can legitimately precede a top-level define() call: the opening
// tag, a closing tag/inline HTML boundary, or the ';'/'}' handled below. If the
// previous token is an operator or another expression, the define is part of a
// conditional expression and is not unconditional.
$statement_start = array(T_OPEN_TAG, T_CLOSE_TAG, T_INLINE_HTML);
// Tokens that prove the following "define" is not the global function: a method
// or static call, a nullsafe call (PHP 8), a function declaration, or a class
// instantiation. Those must never be counted as DISABLE_WP_CRON definitions.
$object_ops = array(T_OBJECT_OPERATOR, T_DOUBLE_COLON, T_FUNCTION, T_NEW);
if (defined('T_NULLSAFE_OBJECT_OPERATOR')) {
	$object_ops[] = T_NULLSAFE_OBJECT_OPERATOR;
}

// PHP's first define() wins, so remember the first unconditional definition and,
// separately, the first conditional one. The unconditional result is preferred
// when both exist; see the header for the corner this does not model.
$first_unconditional = null;
$first_conditional = null;
$depth = 0;
$count = count($tokens);
for ($i = 0; $i < $count; $i++) {
	$t = $tokens[$i];
	// Track block depth so a define inside an if/loop/function can be classified
	// as conditional. is_open_brace() also counts string-interpolation braces,
	// keeping the count balanced for "{$var}" in double-quoted strings.
	if (is_open_brace($t)) {
		$depth++;
		continue;
	}
	if ($t === '}') {
		$depth--;
		continue;
	}
	// Cheap candidate filter: an identifier-like token spelled define (with an
	// optional leading namespace separator, case-insensitive). The index check
	// guarantees the argument tokens below exist; the optional token after the
	// value is read with ?? because a define at the very end of the file has none.
	if (!is_array($t) || !in_array($t[0], $define_names, true) || strtolower(ltrim($t[1], '\\')) !== 'define' || $i + 4 >= $count) {
		continue;
	}
	// A method call, static call or declaration named define is not the function
	if ($i > 0 && is_array($tokens[$i - 1]) && in_array($tokens[$i - 1][0], $object_ops, true)) {
		continue;
	}
	// The global function is called directly, never indexed or used as a value.
	if (tok_text($tokens[$i + 1]) !== '(') {
		continue;
	}
	// The first argument must be the single/double-quoted literal DISABLE_WP_CRON.
	// substr(..., 1, -1) drops the quotes; a constant or concatenation cannot be
	// resolved statically and is ignored.
	$name = $tokens[$i + 2];
	if (!is_array($name) || $name[0] !== T_CONSTANT_ENCAPSED_STRING || substr($name[1], 1, -1) !== 'DISABLE_WP_CRON') {
		continue;
	}
	if (tok_text($tokens[$i + 3]) !== ',') {
		continue;
	}
	$value = $tokens[$i + 4];
	// A ')' means a two-argument call; a ',' means the third (case-insensitive)
	// argument follows, which is still a valid define and does not change the
	// value. Any other following token means the value is an expression such as
	// "true && false", so it is not treated as active.
	$after = tok_text($tokens[$i + 5] ?? '');
	$active = false;
	if (is_array($value) && ($after === ')' || $after === ',')) {
		// Only literal true/TRUE and the integer 1 enable cron. A 'true' with a
		// leading backslash is normalised by ltrim. Other literals, variables,
		// strings and expressions deliberately do not.
		if (in_array($value[0], $define_names, true) && strtolower(ltrim($value[1], '\\')) === 'true') {
			$active = true;
		} elseif ($value[0] === T_LNUMBER && $value[1] === '1') {
			$active = true;
		}
	}
	// Unconditional means top level and preceded by a statement boundary: the
	// start of the file, a ';', the '}' that closed a previous block, or an
	// open/close tag. Note that a define after a top-level `if (...) {...}` block
	// is still unconditional: the block does not gate the statement that follows.
	$prev = $i > 0 ? $tokens[$i - 1] : null;
	$unconditional = $depth === 0 && ($prev === null || $prev === ';' || $prev === '}'
		|| (is_array($prev) && in_array($prev[0], $statement_start, true)));
	if ($unconditional && $first_unconditional === null) {
		$first_unconditional = $active;
	} elseif (!$unconditional && $first_conditional === null) {
		$first_conditional = $active;
	}
}

// --- Result ------------------------------------------------------------------
// An unconditional definition is the strongest evidence; otherwise the first
// conditional one decides. No definition at all prints 0. The trailing newline
// keeps the output shell-friendly, and exit 0 separates "answered" from the
// usage/read errors above (which exit 2).
$result = $first_unconditional !== null ? $first_unconditional : ($first_conditional !== null && $first_conditional);
echo $result ? "1\n" : "0\n";
exit(0);
