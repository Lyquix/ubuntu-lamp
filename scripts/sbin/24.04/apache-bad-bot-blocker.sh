#!/bin/bash
# Version: 6.0.0

# --- File header -------------------------------------------------------------
# apache-bad-bot-blocker.sh - build and install the Apache bad-bot access rules.
#
# PURPOSE
#   Combine the upstream mitchellkrogza/apache-ultimate-bad-bot-blocker lists
#   (latest master) with the operator-maintained lists in /etc/lyquix/bad-bot/
#   into the single Apache include
#   /etc/apache2/custom.d/apache-bad-bot-blocker.conf. lamp-ubuntu.sh pulls
#   that include into its <Directory /srv/www/> block; this generator only
#   writes the include and reloads Apache.
#
# WHO RUNS IT / SCHEDULE
#   Installed as /usr/local/sbin/apache-bad-bot-blocker.sh (root:root 0750) and
#   run as root from the Lyquix managed crontab block every day at 05:00. The
#   installer also runs it once, so a fresh server starts with live rules.
#
# INPUTS
#   Upstream, downloaded on every run (never pinned; see fetch_upstream):
#     .../apache-ultimate-bad-bot-blocker/master/_generator_lists/
#       bad-user-agents.list  bad-referrers.list
#       bad-ip-addresses.list good-user-agents.list
#   Local, one entry per line, '#' starts a comment line:
#     /etc/lyquix/bad-bot/allow-user-agents.list  allow-referrers.list  allow-ips.list
#     /etc/lyquix/bad-bot/deny-user-agents.list   deny-referrers.list   deny-ips.list
#   The six files are seeded on first use. The seeded allow list keeps the AI
#   crawlers that the upstream deny list contains (OpenAI, Anthropic, ...)
#   reachable without editing upstream data.
#   Environment overrides exist for tests only: LIB_DIR, BAD_BOT_CONF_DIR,
#   BAD_BOT_DEST, BAD_BOT_APACHE_CONF, BAD_BOT_LOG_FILE, BAD_BOT_LOCK_FILE and
#   BAD_BOT_ALLOW_NONROOT.
#
# OUTPUTS
#   - /etc/apache2/custom.d/apache-bad-bot-blocker.conf (0644), replaced only
#     after Apache itself has accepted the candidate.
#   - /var/log/lyquix/apache-bad-bot-blocker.log (0640): start/done lines,
#     ignored entries, validation and reload failures.
#   - Exit 0 after a successful install, an unchanged file, or a concurrent run;
#     non-zero when a download, validation or reload fails. In that case the
#     previously installed include stays (or is put back) in place.
#
# ENTRY FORMAT AND REGEX HANDLING
#   Local user agent and referrer entries are literal, case-insensitive
#   substrings; the script escapes them. For user agents a word boundary is
#   added only at an end of the entry that is a word character, so
#   "ExampleBot/" matches "ExampleBot/1.0" and "+http://crawler.example"
#   matches inside "(compatible; +http://crawler.example/bot)".
#   Upstream user agent entries are already regular expressions and keep their
#   upstream form, wrapped in \b. Local referrers are plain substrings and stay
#   unanchored, matching what the old globalblacklist did.
#   Distinct patterns are never merged: only byte-identical patterns are
#   de-duplicated. \d and \D, or \b and a literal b, remain separate rules, so
#   one allow entry cannot silently widen or narrow another pattern.
#
# PRECEDENCE (cross-category, implemented by the nested Require blocks)
#   1. An address in allow-ips (and loopback) is always served.
#   2. Otherwise an address in a deny list (deny-ips or upstream bad IPs) is
#      refused, even when its user agent or referrer is allow-listed.
#   3. Otherwise an allowed user agent or referrer is served, even when another
#      user agent or referrer pattern denies it.
#   4. Otherwise a denied user agent or referrer is refused; everything else is
#      served.
#   The IP checks therefore sit outside the user agent/referrer RequireAny: an
#   allow-listed bot cannot bypass an IP ban, and an explicitly allowed IP
#   cannot be banned by its user agent.
#
# SAFETY MODEL
#   - The candidate is tested by Apache before anything live changes: a copy of
#     the main Apache configuration that includes the candidate is checked with
#     `apachectl -t -f`. That staged test is authoritative because Apache uses
#     PCRE2, while the Perl/Python checks here are only a preliminary filter
#     that keeps a single bad line out of the candidate.
#   - Candidate and rollback copy are created next to DEST, so each swap is a
#     same-filesystem rename and a crash cannot leave a half-written include.
#   - After the swap, `apachectl configtest` and `service apache2 reload` are
#     checked; on failure the previous include is restored before exiting
#     non-zero. An unchanged generation does not touch or reload Apache.
#   - Input is treated as untrusted: length, control characters, quotes,
#     dollars, malformed escapes and invalid IPs are rejected (read_entries).
#
# RELATED FILES
#   scripts/lib/24.04/shared/common.sh (logging, die, require_root),
#   lamp-ubuntu.sh (installs this script, includes the generated file,
#   configures the 05:00 cron entry and logrotate),
#   tests/test-bad-bot.sh (unit and real-Apache checks).

# --- Shell options and runtime configuration ---------------------------------
# -E makes the ERR trap fire inside functions and subshells, -e stops on the
# first unchecked failure, -u catches a misspelled variable and -o pipefail
# makes a failure anywhere in a pipeline (not only the last command) fatal.
# Failing loudly is safe here because the live include is only replaced after
# validation; aborting early simply keeps yesterday's rules in service.

# Authorized entry point for the library guard.
LYQUIX_ENTRYPOINT=1

set -Eeuo pipefail
# The generated include must stay readable by Apache; no private data is stored
# in it, so a normal 022 umask is enough and makes the install modes explicit.
umask 022
# Data processing (sort, awk, grep) must not change with the operator locale:
# the lists are byte-oriented and the generated file order is compared with cmp.
export LC_ALL=C

# --- Upstream source ---------------------------------------------------------
# Always use the latest upstream lists. These are data-only lists parsed line by line;
# there is no code execution risk in consuming them, and pinning them would defeat the
# daily update. A malformed upstream entry is rejected by the staged Apache test
# before it reaches the live include; the list content is still trusted for policy,
# so a compromised upstream could still change which bots match.
ABBB_BASE="https://raw.githubusercontent.com/mitchellkrogza/apache-ultimate-bad-bot-blocker/master/_generator_lists"
ABBB_LISTS=(bad-user-agents.list bad-referrers.list bad-ip-addresses.list good-user-agents.list)

# --- Local paths -------------------------------------------------------------
# Paths can be overridden for local tests only. Each variable has a production
# default so the installed script needs no environment at all; tests point
# them into a temporary tree to avoid touching the real server.
LIB_DIR=/usr/local/lib/lyquix
CONF_DIR="${BAD_BOT_CONF_DIR:-/etc/lyquix/bad-bot}"
DEST="${BAD_BOT_DEST:-/etc/apache2/custom.d/apache-bad-bot-blocker.conf}"
APACHE_MAIN_CONF="${BAD_BOT_APACHE_CONF:-/etc/apache2/apache2.conf}"
LOG_FILE="${BAD_BOT_LOG_FILE:-/var/log/lyquix/apache-bad-bot-blocker.log}"
LOCK_FILE="${BAD_BOT_LOCK_FILE:-/var/run/apache-bad-bot-blocker.lock}"

# --- Bootstrap: shared library, root check, log and lock ---------------------
# common.sh supplies die(), require_root(), trap_err() and the log helpers. It is
# installed by the same installer as this script, so a missing file means the
# server is half installed: report the fix instead of continuing.
[[ -r "$LIB_DIR/shared/common.sh" ]] || { echo "Missing $LIB_DIR/shared/common.sh, run lamp-ubuntu.sh first" >&2; exit 1; }
. "$LIB_DIR/shared/common.sh"
trap trap_err ERR
# BAD_BOT_ALLOW_NONROOT exists only so the test suite can exercise validation
# without root. A production run must be root: it rewrites an Apache include and
# reloads the service.
if [[ "${BAD_BOT_ALLOW_NONROOT:-0}" != 1 ]]; then require_root; fi
install -d -m 750 "$(dirname "$LOG_FILE")"

# 0640 keeps the log out of world read; logrotate recreates it as 640 root:root.
touch "$LOG_FILE" && chmod 640 "$LOG_FILE" || die "cannot create $LOG_FILE"
# blog MESSAGE...
#   Append one ISO-8601 timestamped line to LOG_FILE. Arguments: the message.
#   Globals: LOG_FILE. Returns: the printf status; a write failure is fatal
#   through the ERR trap, because a silent log hides cron failures.
blog() { printf '%s %s\n' "$(date -Iseconds)" "$*" >>"$LOG_FILE"; }

# --- Single-run lock ---------------------------------------------------------
# A daily cron run can overlap a manual run or a slow upstream download. A
# non-blocking exclusive lock makes the later invocation a no-op instead of
# letting two processes race on the staged file and the Apache reload. Exiting
# 0 is intentional: for cron, "another run is already doing the work" is not a
# failure worth an email.
exec 9>"$LOCK_FILE" || die "cannot open lock file $LOCK_FILE"
if ! flock -n 9; then blog "another run is in progress, exiting"; exit 0; fi

# --- Scratch directory and cleanup ------------------------------------------
# Every intermediate file lives under WORK, so a single EXIT trap can remove the
# scratch data even when validation or reload aborts the run. STAGED and
# PREVIOUS are global because install_generated updates them and cleanup must
# see the latest values.
WORK=$(mktemp -d "${TMPDIR:-/tmp}/lyquix.XXXXXX") || die "cannot create temp dir"
STAGED=""
PREVIOUS=""
# cleanup: EXIT trap with no arguments. Removes WORK and any candidate or
# rollback file that was not renamed into place. Globals: WORK, STAGED,
# PREVIOUS. Its status is not used by the trap, so it cannot change the run
# result or mask the original failure.
cleanup() { rm -rf "$WORK"; [[ -z "$STAGED" ]] || rm -f "$STAGED"; [[ -z "$PREVIOUS" ]] || rm -f "$PREVIOUS"; }
trap cleanup EXIT
: >"$WORK/ignored.txt"

# --- Invalid-entry accounting ------------------------------------------------
# Entries are read inside pipelines (subshells), so ignored entries are counted in a file:
# a variable incremented in a pipeline would be lost with the subshell. The count
# is reported at the end of the run, giving operators a signal that some lines
# were silently unusable.
# note_ignored MESSAGE: increment the counter and log a warning. Args: message.
# Globals: WORK, LOG_FILE (via blog). Returns: 0.
note_ignored() { printf 'x\n' >>"$WORK/ignored.txt"; blog "WARN: $1"; }
# skip FILE LINE REASON: format a per-line warning for read_entries. Args are
# the file basename, the 1-based line number and the reason; delegates to
# note_ignored. Returns: 0.
skip() { note_ignored "ignoring invalid entry in $1 line $2: $3"; }

# --- Local list seeding ------------------------------------------------------
# seed_local_lists: create CONF_DIR and any missing allow/deny list.
#   Args: none. Globals: CONF_DIR. Returns: 0; install/cat/chmod failures abort
#   through the ERR trap.
# Existing files are never overwritten, so operator edits survive upgrades. The
# AI crawler defaults are allow entries because the upstream list denies them
# and many sites depend on those crawlers; an explicit local allow entry is the
# supported way to keep a bot reachable. The other lists start with only a
# comment header, so an empty local list cannot accidentally deny or allow
# anything.
seed_local_lists() {
  install -d -m 750 "$CONF_DIR"
  local name
  for name in allow-user-agents allow-referrers allow-ips deny-user-agents deny-referrers deny-ips; do
    [[ -e "$CONF_DIR/$name.list" ]] && continue
    case "$name" in
      allow-user-agents)
        cat >"$CONF_DIR/$name.list" <<'EOF'
# /etc/lyquix/bad-bot/allow-user-agents.list
# Add bots that must never be blocked. One literal, case-insensitive substring per line.
OpenAI
ChatGPT-User
ClaudeBot
Claude-Web
GPTBot
OAI-SearchBot
Claude-User
Claude-SearchBot
anthropic-ai
EOF
        ;;
      *)
        printf '# /etc/lyquix/bad-bot/%s.list\n# One entry per line. Allow entries always win over deny entries.\n' "$name" >"$CONF_DIR/$name.list"
        ;;
    esac
    chmod 640 "$CONF_DIR/$name.list"
  done
}

# --- Input validation --------------------------------------------------------
# trim_line VAR: strip CR and surrounding whitespace from the value of VAR.
#   Args: the name of a variable (indirect expansion). Globals: none; the named
#   variable is modified in place with printf -v. Returns: 0.
#   CR is stripped because the lists are often edited on Windows; surrounding
#   whitespace is stripped so a trailing space cannot become part of a pattern.
#   Internal whitespace is preserved on purpose (user agent strings contain it).
trim_line() {
  local v=${!1}
  v=${v%$'\r'}
  v=${v#"${v%%[![:space:]]*}"}
  v=${v%"${v##*[![:space:]]}"}
  printf -v "$1" '%s' "$v"
}

# read_entries FILE KIND: print the valid entries (KIND literal|regex|ip), report the rest in the log
#   Args: FILE to read, KIND selecting the validation rules. Globals: none
#   (skip/note_ignored write to WORK and LOG_FILE). Returns: 0; a missing file
#   is treated as empty, which is not an error because seeding creates all six.
#   One line per entry; blank lines and lines whose first character is '#' are
#   skipped. The validation is deliberately conservative because every accepted
#   line is interpolated into a root-loaded Apache directive:
#     - over 256 characters, or any non-printable character, is rejected;
#     - '"' and '$' are rejected: a quote could close the generated argument
#       and inject a directive, and '$' has no legitimate place in these lists;
#     - literal entries must not contain a backslash (they are escaped later);
#     - regex entries may use a backslash only as an escape pair, so a trailing
#       backslash cannot escape the generated closing quote;
#     - ip entries are only shape-checked here; normalize_ips later rejects
#       impossible addresses and host bits.
read_entries() {
  local file=$1 kind=$2 line n=0 clean
  [[ -f "$file" ]] || return 0
  while IFS= read -r line || [[ -n "$line" ]]; do
    n=$((n + 1))
    clean=$line; trim_line clean
    [[ -z "$clean" || "$clean" == \#* ]] && continue
    if [[ ${#clean} -gt 256 || "$clean" == *[![:print:]]* || "$clean" == *\"* || "$clean" == *\$* ]]; then
      skip "$(basename "$file")" "$n" "unsupported character or length"; continue
    fi
    case "$kind" in
      literal)
        if [[ "$clean" == *\\* ]]; then skip "$(basename "$file")" "$n" "backslash"; continue; fi ;;
      regex)
        # backslash only as an escape pair: \X where X is neither a backslash nor a quote
        local rest=${clean//\\[!\\]/}
        if [[ "$rest" == *\\* ]]; then skip "$(basename "$file")" "$n" "malformed escape"; continue; fi ;;
      ip)
        if ! [[ "$clean" =~ ^[0-9A-Fa-f:.]+(/[0-9]{1,3})?$ ]]; then skip "$(basename "$file")" "$n" "not an IP address"; continue; fi ;;
    esac
    printf '%s\n' "$clean"
  done <"$file"
}

# --- Pattern generation ------------------------------------------------------
# escape_literals: literal entries on stdin -> regex-escaped entries.
#   Args: none (stdin). Globals: none. Returns: the Perl status; output is one
#   escaped entry per line.
#   Referrers are matched as plain substrings, so every non-word character is
#   escaped to make it literal. No word boundary is added: a referrer pattern is
#   a fragment of a URL and may legitimately start or end in punctuation.
escape_literals() { perl -pe 's/([^A-Za-z0-9_\n])/\\$1/g'; }

# ua_pattern_local: literal entries on stdin -> user agent patterns, with a word boundary only at word-character ends
#   Args: none (stdin). Globals: none. Returns: the Perl status.
#   The entry is regex-escaped, then (?:\b) is added only when the first/last
#   character is a word character. A trailing '/' or a leading '+' cannot be
#   adjacent to a word boundary, so requiring one there would make the entry
#   unmatchable (for example "ExampleBot/" must still match "ExampleBot/1.0").
#   The non-capturing group keeps the boundary from changing capture numbering.
ua_pattern_local() {
  perl -ne 'chomp; my $e = $_; $e =~ s/([^A-Za-z0-9_])/\\$1/g;
    my $pre = /^\w/ ? q{(?:\b)} : q{}; my $post = /\w$/ ? q{(?:\b)} : q{};
    print $pre . $e . $post . "\n"'
}

# ua_pattern_upstream: upstream regular expressions on stdin -> user agent patterns (upstream wrapping)
#   Args: none (stdin). Globals: none. Returns: the sed status.
#   Upstream entries are already PCRE fragments (for example "1h4x\.com"), so
#   they must not be escaped again; only the documented \b wrapper is added.
#   Keeping the upstream form means future upstream regex changes need no local
#   parser change.
ua_pattern_upstream() { sed 's/.*/(?:\\b)&(?:\\b)/'; }

# --- Preliminary regex and IP validation -------------------------------------
# check_regexes: PRELIMINARY filter, drops (and reports) patterns Perl cannot compile.
# Perl and Apache's PCRE2 differ, so Apache's staged config test remains the authority.
#   Args: none (stdin). Globals: WORK. Returns: 0; compilable patterns go to
#   stdout, failures are written to WORK/bad-regex.txt and logged.
#   This filter exists only to keep an obviously broken line out of the candidate
#   and to name it in the log. It is not a compatibility oracle: a construct such
#   as \N{U+41} can compile in Perl yet be rejected by PCRE2, which is exactly
#   why validate_candidate() still runs Apache on the final file.
check_regexes() {
  perl -ne 'chomp; if (eval { qr/$_/; 1 }) { print "$_\n" } else { print STDERR "$_\n" }' 2>"$WORK/bad-regex.txt"
  if [[ -s "$WORK/bad-regex.txt" ]]; then
    while IFS= read -r line; do note_ignored "ignoring invalid regular expression: $line"; done <"$WORK/bad-regex.txt"
  fi
}

# normalize_ips: validated addresses/ranges on stdin -> canonical form, one per line
#   Args: none (stdin). Globals: WORK. Returns: the python3 status; rejected
#   values are written to WORK/bad-ip.txt for report_bad_ips.
#   ipaddress with strict=True rejects a range whose host bits are set (for
#   example 10.0.0.1/8) instead of silently widening it to 10.0.0.0/8; a typo
#   must not ban or allow a whole network. A /0 prefix is rejected separately:
#   it would match every address and make the whole allow/deny branch pointless.
#   A single address is printed without a prefix, a real range as a network.
normalize_ips() {
  python3 -c '
import ipaddress, sys
for line in sys.stdin:
    value = line.strip()
    try:
        net = ipaddress.ip_network(value, strict=True)
    except ValueError:
        sys.stderr.write(value + "\n")
        continue
    if net.prefixlen == 0:
        sys.stderr.write(value + "\n")
        continue
    print(net.network_address if net.num_addresses == 1 else net)
' 2>"$WORK/bad-ip.txt"
}

# report_bad_ips: log every value collected by the last normalize_ips run.
#   Args: none. Globals: WORK. Returns: 0. Called after each IP pipeline because
#   the pipeline's last stage runs in a subshell; a file is the only reliable way
#   to carry the rejected values back to the main shell.
report_bad_ips() {
  if [[ -s "$WORK/bad-ip.txt" ]]; then
    while IFS= read -r line; do note_ignored "ignoring invalid IP entry: $line"; done <"$WORK/bad-ip.txt"
  fi
}

# --- List assembly helpers ---------------------------------------------------
# subtract ALLOW DENY: deny patterns byte-identical to an allow pattern are dropped.
# Distinct patterns are kept (\d and \D are different); Apache precedence decides overlaps.
#   Args: ALLOW file, DENY file. Globals: none. Returns: awk status.
#   Only an exact byte match is removed, because deciding that two different
#   regexes are equivalent needs a regex engine and could silently change which
#   bots match. The nested Require blocks already let an allow match win, so
#   overlapping-but-different patterns are safe and remain visible in the file.
subtract() {
  awk 'FILENAME == ARGV[1] { allow[$0] = 1; next }
       !($0 in allow)' "$1" "$2"
}

# dedupe: remove repeated lines, keeping the first occurrence and input order.
#   Args: none (stdin). Globals: none. Returns: awk status.
#   Stable order matters: generate() overwrites the same DEST every day and
#   install_generated() compares with cmp. Sorting here would reorder directives
#   and cause a needless Apache reload on every run.
dedupe() { awk '!seen[$0]++'; }

# --- Upstream download -------------------------------------------------------
# fetch_upstream: download the four upstream lists into WORK.
#   Args: none. Globals: ABBB_BASE, ABBB_LISTS, WORK. Returns: 0 when all four
#   downloads succeed; never on failure: die aborts before the live include is
#   touched, so the previous rules stay active. That is preferable to installing
#   an empty or partial block list.
#   -f turns an HTTP error into a failure, -sS keeps the cron log quiet but still
#   shows the error, and the retry/timeout options absorb transient CDN failures.
fetch_upstream() {
  local name
  for name in "${ABBB_LISTS[@]}"; do
    curl -fsSL --retry 3 --connect-timeout 10 --max-time 120 "$ABBB_BASE/$name" -o "$WORK/$name" \
      || die "cannot download $ABBB_BASE/$name"
  done
}

# --- List assembly -----------------------------------------------------------
# build_lists: turn the four upstream lists and the six local lists into the
# files consumed by generate().
#   Args: none. Globals: WORK, CONF_DIR. Returns: 0 when the pipelines complete;
#   individual invalid lines are reported and excluded, they do not abort the
#   update. A missing local list is empty, not an error.
#   User agents are treated differently per source: upstream is already regex
#   and gets only the \b wrapper, local entries are literal and get escaped plus
#   conditional boundaries. Referrers are literal from both sources. IPs are
#   shape-checked, canonicalized and sorted.
#   Each deny list is then reduced by subtract(), so a byte-identical allow
#   pattern is not emitted as a deny too. Different-but-overlapping patterns
#   stay and are resolved by Apache's Require nesting.
build_lists() {
  # user agents (upstream lists are already regex-escaped, local entries are literal); patterns are kept as distinct entries
  { read_entries "$WORK/good-user-agents.list" regex | ua_pattern_upstream
    read_entries "$CONF_DIR/allow-user-agents.list" literal | ua_pattern_local; } | check_regexes | dedupe >"$WORK/allow-ua.txt"
  { read_entries "$WORK/bad-user-agents.list" regex | ua_pattern_upstream
    read_entries "$CONF_DIR/deny-user-agents.list" literal | ua_pattern_local; } | check_regexes | dedupe >"$WORK/deny-ua.all"
  subtract "$WORK/allow-ua.txt" "$WORK/deny-ua.all" >"$WORK/deny-ua.txt"

  # referrers (literal everywhere)
  read_entries "$CONF_DIR/allow-referrers.list" literal | escape_literals | dedupe >"$WORK/allow-ref.txt"
  { read_entries "$WORK/bad-referrers.list" literal
    read_entries "$CONF_DIR/deny-referrers.list" literal; } | escape_literals | dedupe >"$WORK/deny-ref.all"
  subtract "$WORK/allow-ref.txt" "$WORK/deny-ref.all" >"$WORK/deny-ref.txt"

  # IP addresses. sort -u makes the output deterministic; report_bad_ips runs
  # after each pipeline because normalize_ips reports through a file.
  read_entries "$CONF_DIR/allow-ips.list" ip | normalize_ips | sort -u >"$WORK/allow-ip.txt"
  report_bad_ips
  { read_entries "$WORK/bad-ip-addresses.list" ip
    read_entries "$CONF_DIR/deny-ips.list" ip; } | normalize_ips | sort -u >"$WORK/deny-ip.all"
  report_bad_ips
  # -x is exact line match: an allow network removes only the same network from
  # the deny list, never a different range that happens to share a prefix.
  # grep exits 1 when every deny line was removed; that is a valid result, so it
  # is ignored rather than treated as a failure.
  grep -vxFf "$WORK/allow-ip.txt" "$WORK/deny-ip.all" >"$WORK/deny-ip.txt" || true
}

# --- Configuration generation ------------------------------------------------
# emit_require KEYWORD FILE: "Require KEYWORD a b c ..." with 50 addresses per line
#   Args: KEYWORD (for example "Require ip" or a tab-prefixed "Require not ip")
#   and FILE with one address per line. Globals: none. Returns: 0.
#   xargs -r suppresses the command when FILE is empty: without it an empty list
#   would emit a bare "Require ip" line and Apache would reject the whole
#   candidate. Fifty addresses per line keeps the generated file readable while
#   still producing a single directive.
emit_require() {
  xargs -r -n 50 <"$2" | sed "s/^/\t$1 /"
}

# generate OUT: write the complete Apache include to OUT.
#   Args: output path. Globals: WORK, CONF_DIR. Returns: 0 (redirection
#   failures are fatal through the ERR trap).
#   The emitted structure implements the precedence documented in the header:
#
#     <RequireAny>                         served if any branch succeeds:
#       Require ip loopback/allow-ips      -> explicitly allowed address
#       <RequireAll>                       -> otherwise all of:
#         Require all granted
#         Require not ip deny-ips          -> address is not denied
#         <RequireAny>                     -> and one of:
#           Require env good_bot             allowed user agent
#           Require env good_ref             allowed referrer
#           <RequireAll>                     or neither denied:
#             Require all granted
#             Require not env bad_bot
#             Require not env spam_ref
#           </RequireAll>
#         </RequireAny>
#       </RequireAll>
#     </RequireAny>
#
#   The IP allow branch is first, so an explicitly allowed address is served even
#   if its user agent is denied. The IP deny sits outside the user agent/referrer
#   AllowAny, so an allowed bot cannot bypass it. Inside the final AllowAny the
#   allow branches come first, so an allow match wins over a deny match.
#   Each RequireAll starts with `Require all granted` because a RequireAll that
#   contains only negated directives denies every request; the unconditional
#   grant is the neutral positive condition that lets the negations express
#   "none of these match".
#   BrowserMatchNoCase/SetEnvIfNoCase set the env vars in the earlier section;
#   Apache evaluates those per request before this authorization phase.
generate() {
  local out=$1
  {
    printf '# Generated by apache-bad-bot-blocker.sh, do not edit: changes are overwritten.\n'
    printf '# Upstream lists: apache-ultimate-bad-bot-blocker master (latest)\n'
    printf '# Local lists: %s/{allow,deny}-{user-agents,referrers,ips}.list (allow wins over deny)\n\n' "$CONF_DIR"
    printf '# Allowed user agents and referrers\n'
    sed 's/.*/BrowserMatchNoCase "&" good_bot/' "$WORK/allow-ua.txt"
    sed 's/.*/SetEnvIfNoCase Referer "&" good_ref/' "$WORK/allow-ref.txt"
    printf '\n# Denied user agents and referrers\n'
    sed 's/.*/BrowserMatchNoCase "&" bad_bot/' "$WORK/deny-ua.txt"
    sed 's/.*/SetEnvIfNoCase Referer "&" spam_ref/' "$WORK/deny-ref.txt"
    printf '\n# Access rules. Order of precedence:\n'
    printf '#   allowed IP > denied IP > allowed user agent/referrer > denied user agent/referrer\n'
    printf '<RequireAny>\n'
    printf '\tRequire ip 127.0.0.1 ::1\n'
    emit_require "Require ip" "$WORK/allow-ip.txt"
    printf '\t<RequireAll>\n'
    printf '\t\tRequire all granted\n'
    emit_require "\tRequire not ip" "$WORK/deny-ip.txt"
    printf '\t\t<RequireAny>\n'
    printf '\t\t\tRequire env good_bot\n'
    printf '\t\t\tRequire env good_ref\n'
    printf '\t\t\t<RequireAll>\n'
    printf '\t\t\t\tRequire all granted\n'
    printf '\t\t\t\tRequire not env bad_bot\n'
    printf '\t\t\t\tRequire not env spam_ref\n'
    printf '\t\t\t</RequireAll>\n'
    printf '\t\t</RequireAny>\n'
    printf '\t</RequireAll>\n'
    printf '</RequireAny>\n'
  } >"$out"
}

# --- Generated file verification ---------------------------------------------
# verify_generated FILE: defence in depth, only the directives this script emits
#   may appear in the generated file.
#   Args: FILE to check. Globals: LOG_FILE (via blog). Returns: 0 when every
#   line matches one of the allowed shapes; 1 (and a log entry with the first
#   3 offending lines) otherwise. The caller dies before install_generated.
#   The input validation above is the first line of defence; this allow-list is
#   the second. A bug, an unexpected sed expansion or a future list format must
#   never be able to inject an arbitrary directive into a file loaded by Apache
#   as root. Quotes are excluded from the value classes, so a value cannot end
#   the argument early.
verify_generated() {
  local file=$1 bad
  bad=$(grep -vnE \
    -e '^[[:space:]]*$' \
    -e '^#' \
    -e '^BrowserMatchNoCase "[^"]+" (good_bot|bad_bot)$' \
    -e '^SetEnvIfNoCase Referer "[^"]+" (good_ref|spam_ref)$' \
    -e '^[[:space:]]*</?(RequireAny|RequireAll)>$' \
    -e '^[[:space:]]+Require (all granted|env good_bot|env good_ref|not env bad_bot|not env spam_ref)$' \
    -e '^[[:space:]]+Require (not )?ip [0-9A-Fa-f:./ ]+$' \
    "$file" || true)
  [[ -z "$bad" ]] || { blog "ERROR: generated file has unexpected lines: $(printf '%s' "$bad" | head -n 3 | tr '\n' ' ')"; return 1; }
}

# --- Staged Apache validation ------------------------------------------------
# validate_candidate FILE: Apache checks a copy of its main configuration that includes FILE
# (in place of the live include) before anything live is touched.
#   Args: candidate file, already staged next to DEST. Globals: APACHE_MAIN_CONF,
#   DEST, WORK. Returns: 0 when `apachectl -t -f` accepts the generated test
#   config; dies otherwise, with the live file still untouched.
#   DEST is not modified here, so a rejected candidate changes nothing. The live
#   include path in the main configuration is replaced by the candidate path;
#   paths are passed through the environment and quoted with \Q...\E so regex
#   metacharacters in a path cannot break the substitution. If the main config
#   does not mention DEST at all (first install or a hand-modified config), the
#   candidate is appended in a <Directory /srv/www/> block so the test exercises
#   the same context as the real include.
#   Apache is the only authority for directive syntax and PCRE2 compatibility;
#   the Perl check in check_regexes is deliberately not trusted as final.
validate_candidate() {
  local cand=$1 conf="$WORK/apache-candidate.conf"
  [[ -r "$APACHE_MAIN_CONF" ]] || die "cannot read Apache main configuration: $APACHE_MAIN_CONF"
  BB_LIVE="$DEST" BB_CAND="$cand" perl -pe 'BEGIN { $l = $ENV{BB_LIVE}; $c = $ENV{BB_CAND} } s/\Q$l\E/$c/g' "$APACHE_MAIN_CONF" >"$conf"
  if ! grep -qF "$cand" "$conf"; then
    # the main configuration does not include the live file: test it in the /srv/www/ context
    printf '\n<Directory /srv/www/>\n\tInclude "%s"\n</Directory>\n' "$cand" >>"$conf"
  fi
  if ! apachectl -t -f "$conf" >"$WORK/candidate-test.txt" 2>&1; then
    blog "ERROR: Apache rejected the candidate configuration, live file left unchanged: $(tr '\n' ' ' <"$WORK/candidate-test.txt")"
    die "Apache rejected the new bad-bot configuration; live file left unchanged"
  fi
}

# --- Install, configtest and reload with rollback ----------------------------
# install_generated: install WORK/apache-bad-bot-blocker.conf as DEST, validate,
# reload Apache, and roll back on failure.
#   Args: none. Globals: DEST, WORK, STAGED, PREVIOUS (the last two are read by
#   the EXIT trap). Returns: 0 on success or when the content is unchanged; dies
#   on failure, either with nothing live changed (staging/validation failed) or
#   after restoring the previous file (configtest/reload failed).
#   Order matters:
#     1. stage a 0644 candidate next to DEST and let Apache validate it;
#     2. keep a rollback copy of the current DEST (only if one existed);
#     3. rename the candidate over DEST (atomic, same filesystem);
#     4. run the live configtest and reload;
#     5. restore the old file (or remove a first-install file) if either fails.
#   The rename is what makes the live switch atomic; the rollback copy is only a
#   second line of defence for failures in steps 4-5.
#   A symlink or non-regular DEST is refused: a root-run generator must not be
#   tricked into replacing an arbitrary path through a planted symlink.
install_generated() {
  local dest_dir had=0
  dest_dir=$(dirname "$DEST")
  install -d -m 755 "$dest_dir"
  if [[ -e "$DEST" || -L "$DEST" ]]; then
    [[ -f "$DEST" && ! -L "$DEST" ]] || die "refusing to replace $DEST: not a regular file"
    # An unchanged generation must not trigger an Apache reload: the daily cron
    # would otherwise reload Apache 365 times a year for nothing.
    if cmp -s "$WORK/apache-bad-bot-blocker.conf" "$DEST"; then blog "no changes, configuration left as is"; return 0; fi
    had=1
  fi
  # Candidate and rollback copy live next to the destination so every swap is a same-filesystem rename
  STAGED=$(mktemp "$dest_dir/.apache-bad-bot-blocker.conf.XXXXXX") || die "cannot stage $DEST"
  install -m 0644 "$WORK/apache-bad-bot-blocker.conf" "$STAGED"
  validate_candidate "$STAGED"

  if (( had )); then
    # cp -p preserves the previous file's mode/owner/timestamps, so a rollback
    # restores exactly what Apache was already serving.
    PREVIOUS=$(mktemp "$dest_dir/.apache-bad-bot-blocker.conf.prev.XXXXXX") || die "cannot keep a rollback copy of $DEST"
    cp -p "$DEST" "$PREVIOUS"
  fi
  mv -f "$STAGED" "$DEST"; STAGED=""

  # restore_previous: put the old DEST back (or remove a file created by this
  # first install). Args: none. Globals: had (captured from install_generated),
  # PREVIOUS, DEST. Returns: the mv/rm status; clears PREVIOUS so cleanup does
  # not try to remove an already moved file.
  restore_previous() {
    if (( had )); then mv -f "$PREVIOUS" "$DEST"; PREVIOUS=""; else rm -f "$DEST"; fi
  }
  if ! apachectl configtest >"$WORK/configtest.txt" 2>&1; then
    blog "ERROR: apachectl configtest rejected the live configuration, previous file restored: $(tr '\n' ' ' <"$WORK/configtest.txt")"
    restore_previous
    die "apachectl configtest failed; previous bad-bot configuration restored"
  fi
  if ! service apache2 reload >"$WORK/reload.txt" 2>&1; then
    blog "ERROR: apache2 reload failed, previous file restored: $(tr '\n' ' ' <"$WORK/reload.txt")"
    restore_previous
    # Reload once more so the running Apache also picks up the restored file.
    # A second failure is ignored here: the original error is what the operator
    # needs to see, and die reports it below.
    service apache2 reload >/dev/null 2>&1 || true
    die "apache2 reload failed; previous bad-bot configuration restored"
  fi
  [[ -z "$PREVIOUS" ]] || { rm -f "$PREVIOUS"; PREVIOUS=""; }
  blog "installed $DEST and reloaded Apache"
}

# --- Main --------------------------------------------------------------------
# The order is intentional: seed local files first so the server has usable
# lists even if the download fails, then fetch, assemble, write and verify the
# candidate, and only then touch the live include. Every step before
# install_generated can fail without affecting the running configuration.
blog "start (upstream master)"
seed_local_lists
fetch_upstream
build_lists
generate "$WORK/apache-bad-bot-blocker.conf"
verify_generated "$WORK/apache-bad-bot-blocker.conf" || die "generated configuration failed verification"
install_generated
blog "done: allow ua=$(wc -l <"$WORK/allow-ua.txt") deny ua=$(wc -l <"$WORK/deny-ua.txt") allow ref=$(wc -l <"$WORK/allow-ref.txt") deny ref=$(wc -l <"$WORK/deny-ref.txt") allow ip=$(wc -l <"$WORK/allow-ip.txt") deny ip=$(wc -l <"$WORK/deny-ip.txt") ignored=$(wc -l <"$WORK/ignored.txt")"
