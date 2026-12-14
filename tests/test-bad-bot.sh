#!/usr/bin/env bash
# Bad-bot blocker suite: proves apache-bad-bot-blocker.sh seeds safe lists,
# downloads the upstream lists from the latest master URLs, generates
# allow-before-deny Apache rules, stages and validates a candidate without
# touching the live file, keeps the previous config on any failure, and runs
# exactly once from cron. The real-Apache section then proves the generated
# precedence at request time: an allow-listed IP beats an IP deny, while an IP
# deny beats an allow-listed user agent/referrer.
#
# Fakes: curl (serves tests/fixtures/bad-bot by URL basename, records downloads
# and can fail), apachectl (records configtest, captures the candidate config
# and the live file at -t time, can reject either test), service and crontab.
# Installer snippets are extracted verbatim from lamp-ubuntu24.sh and run
# against a temp Apache tree, so the wiring is tested, not reimplemented.
# External tools: bash, sed, grep, awk, find, flock, curl. The final runtime
# phases need a real Apache (mod_setenvif), a non-loopback address and a free
# local port; otherwise they are skipped as a group.

set -Eeuo pipefail
cd "$(dirname "$0")/.."
. tests/lib.sh

repo=$PWD
fixtures=$repo/tests/fixtures/bad-bot
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
mkdir -p "$work/lib"
script=$work/apache-bad-bot-blocker.sh
sed "s#^LIB_DIR=.*#LIB_DIR=$work/lib#" "$repo/scripts/sbin/apache-bad-bot-blocker.sh" >"$script"

assert_exit_code 0 bash -n "$script"

# Real common.sh is copied in so the generator uses the same die/log helpers as
# in production; only the external commands are faked. The fake curl maps each
# URL to a fixture by basename, which keeps the expected content stable while
# still asserting which URLs were requested.
mkdir -p "$work/lib" "$work/bin" "$work/etc"
cp scripts/lib/common.sh "$work/lib/common.sh"
cat >"$work/bin/curl" <<'FAKE'
#!/bin/bash
out=""; url=""
while [[ $# -gt 0 ]]; do
  case "$1" in
    -o) out=$2; shift ;;
    http*) url=$1 ;;
  esac
  shift
done
printf '%s\n' "$url" >>"$FAKE_DOWNLOADS"
[[ "${FAKE_DOWNLOAD_FAIL:-0}" != 1 ]] || { echo "curl: (22) download failed" >&2; exit 22; }
cp "$FIXTURES/$(basename "$url")" "$out"
FAKE
chmod +x "$work/bin/curl"
# Fake apachectl. On "-t" it snapshots both the candidate passed with -f and the
# file currently at $BAD_BOT_DEST, so the test can prove the new config is
# validated from a staged path while the old one is still live. Separate fail
# switches cover candidate rejection and the post-apply "apachectl configtest".
cat >"$work/bin/apachectl" <<'FAKE'
#!/bin/bash
echo "apachectl $*" >>"$FAKE_CALLS"
if [[ "$1" == -t ]]; then
  # candidate test: keep the config it was given and what was live at that moment
  cp "$3" "$FAKE_CANDIDATE_CONF"
  cat "$BAD_BOT_DEST" >"$FAKE_LIVE_DURING" 2>/dev/null || echo MISSING >"$FAKE_LIVE_DURING"
  [[ "${FAKE_CANDIDATE_FAIL:-0}" != 1 ]] || { echo "AH00526: Syntax error" >&2; exit 1; }
  exit 0
fi
[[ "${FAKE_CONFIGTEST_FAIL:-0}" != 1 ]] || { echo "AH00526: Syntax error" >&2; exit 1; }
FAKE
cat >"$work/bin/service" <<'FAKE'
#!/bin/bash
echo "service $*" >>"$FAKE_CALLS"
[[ "${FAKE_RELOAD_FAIL:-0}" != 1 ]] || exit 1
FAKE
chmod +x "$work/bin/apachectl" "$work/bin/service"

export FIXTURES=$fixtures FAKE_DOWNLOADS=$work/downloads FAKE_CALLS=$work/calls
export FAKE_CANDIDATE_CONF=$work/candidate.conf FAKE_LIVE_DURING=$work/live-during
dest=$work/etc/apache-bad-bot-blocker.conf
main_conf=$work/etc/apache2.conf
# Minimal main config shaped like the real one: the include sits inside
# <Directory /srv/www/>, so the staged-path assertion is made against a
# realistic Include location rather than a bare file.
printf '<Directory /srv/www/>\n\tInclude "%s"\n</Directory>\n' "$dest" >"$main_conf"
conf_dir=$work/etc/lyquix/bad-bot
log=$work/log/apache-bad-bot-blocker.log

# BAD_BOT_ALLOW_NONROOT=1 is the documented test switch that bypasses the
# root-only guard; TMPDIR confines the generator's work directory.
run() { # run [VAR=value ...]
  env PATH="$work/bin:$PATH" BAD_BOT_ALLOW_NONROOT=1 BAD_BOT_CONF_DIR="$conf_dir" \
    BAD_BOT_DEST="$dest" BAD_BOT_APACHE_CONF="$main_conf" BAD_BOT_LOG_FILE="$log" BAD_BOT_LOCK_FILE="$work/lock" TMPDIR="$work" "$@" bash "$script"
}
# Per-run call/download logs; leftovers counts staging dotfiles the generator
# must always clean up, even on failure.
reset() { : >"$work/downloads"; : >"$work/calls"; }
leftovers() { find "$work/etc" -maxdepth 1 -name '.bad-bot*' | wc -l; }
conf() { cat "$dest"; }

# --- first run: local lists are seeded and the AI bots are allow-listed ---------------------------
# Seeding must create every list (including empty ones) so the operator has a
# place to add entries, and the AI crawlers must be allowed out of the box.
reset
run >/dev/null 2>&1 || fail "first run failed: $(tail -n 5 "$log")"
for bot in OpenAI ChatGPT-User ClaudeBot Claude-Web; do
  grep -qx "$bot" "$conf_dir/allow-user-agents.list" || fail "$bot missing from seeded allow-user-agents.list"
done
for name in allow deny; do for kind in user-agents referrers ips; do
  [[ -f "$conf_dir/$name-$kind.list" ]] || fail "missing seeded $name-$kind.list"
done; done
assert_file_mode "$conf_dir/allow-user-agents.list" 640
assert_file_mode "$log" 640
out=$(conf)
assert_contains "$out" 'BrowserMatchNoCase "(?:\b)ClaudeBot(?:\b)" good_bot'
assert_contains "$out" 'BrowserMatchNoCase "(?:\b)OpenAI(?:\b)" good_bot'
assert_contains "$out" 'BrowserMatchNoCase "(?:\b)ChatGPT\-User(?:\b)" good_bot'
assert_not_contains "$out" 'ClaudeBot(?:\b)" bad_bot'
assert_not_contains "$out" 'OpenAI(?:\b)" bad_bot'
# Empty allow lists must not swallow the upstream deny lists: the upstream
# entries are still emitted when the local allow lists contain only the seeds.
assert_contains "$out" 'SetEnvIfNoCase Referer "000free\.us" spam_ref'
assert_contains "$out" 'BrowserMatchNoCase "(?:\b)1h4x\.com(?:\b)" bad_bot'
assert_contains "$out" $'\t\tRequire not ip 192.0.2.10 198.51.100.0/24'

# Upstream URLs are the latest master lists, with no fixed checksums (the
# project publishes no stable hash); pinning a hash here would break daily
# updates. A regression to the old globalblacklist bundle is caught instead.
assert_eq 4 "$(wc -l <"$work/downloads")" "number of downloads"
while read -r url; do
  [[ "$url" =~ ^https://raw\.githubusercontent\.com/mitchellkrogza/apache-ultimate-bad-bot-blocker/master/_generator_lists/[a-z-]+\.list$ ]] || fail "not latest master url: $url"
done <"$work/downloads"
assert_not_contains "$(<"$work/downloads")" globalblacklist
assert_contains "$(<"$work/calls")" 'apachectl configtest'
assert_contains "$(<"$work/calls")" 'service apache2 reload'

# --- second run: fixture overrides ---------------------------------------------------------------
# Copying only the fixtures over the seeded lists leaves the AI allow entries
# absent unless re-added, which exercises both merging and allow-wins-subtraction.
cp "$fixtures"/allow-*.list "$fixtures"/deny-*.list "$conf_dir/"
cp "$dest" "$work/before.conf"
reset
run >/dev/null 2>&1 || fail "run with fixtures failed: $(tail -n 5 "$log")"
out=$(conf)

# The candidate is tested through the main config, from a staged file, while the
# old file is still live. Apache validates the whole config, so a broken include
# must be caught before the live file is replaced.
assert_contains "$(<"$work/calls")" 'apachectl -t -f'
cmp -s "$work/before.conf" "$work/live-during" || fail "live file changed before Apache validated the candidate"
assert_contains "$(<"$work/candidate.conf")" "Include \"$work/etc/.apache-bad-bot-blocker.conf."
assert_not_contains "$(<"$work/candidate.conf")" "Include \"$dest\""
assert_eq 0 "$(leftovers)" "staging leftovers"

# allow rules and structure
assert_contains "$out" 'BrowserMatchNoCase "(?:\b)ClaudeBot(?:\b)" good_bot'
assert_contains "$out" 'BrowserMatchNoCase "(?:\b)Claude\-Web(?:\b)" good_bot'
assert_contains "$out" 'BrowserMatchNoCase "(?:\b)Googlebot(?:\b)" good_bot'
assert_contains "$out" 'BrowserMatchNoCase "(?:\b)Jakarta\ Commons(?:\b)" good_bot'
assert_contains "$out" 'SetEnvIfNoCase Referer "trusted\.example\.com" good_ref'
assert_contains "$out" $'\tRequire env good_bot'
assert_contains "$out" $'\tRequire env good_ref'
assert_contains "$out" $'\tRequire ip 127.0.0.1 ::1'
assert_contains "$out" $'\tRequire ip 203.0.113.7'

# deny rules
assert_contains "$out" 'BrowserMatchNoCase "(?:\b)1h4x\.com(?:\b)" bad_bot'
assert_contains "$out" 'BrowserMatchNoCase "(?:\b)Evil\ Scraper(?:\b)" bad_bot'
assert_contains "$out" 'BrowserMatchNoCase "(?:\b)Bad\ Local\.Bot(?:\b)" bad_bot'
assert_contains "$out" 'SetEnvIfNoCase Referer "000free\.us" spam_ref'
assert_contains "$out" 'SetEnvIfNoCase Referer "local\-spam\.example" spam_ref'
assert_contains "$out" $'\t\tRequire not env bad_bot'
assert_contains "$out" $'\t\tRequire not env spam_ref'
assert_contains "$out" $'\t\tRequire not ip 192.0.2.10 192.0.2.99 198.51.100.0/24 2001:db8::bad'

# Allow wins: no deny-only entry for an allow-listed bot, referrer or IP. The
# generator subtracts allow entries from the deny lists, so precedence is
# structural rather than dependent on Apache evaluating one branch first.
assert_not_contains "$out" 'ClaudeBot(?:\b)" bad_bot'
assert_not_contains "$out" 'Claude\-Web(?:\b)" bad_bot'
assert_not_contains "$out" 'openai"'
assert_not_contains "$out" 'trusted\.example\.com" spam_ref'
assert_not_contains "$out" 'Require not ip 192.0.2.10 198.51.100.0/24 203.0.113.7'
# GPTBot stays denied upstream; the allow-list structure (not the deny list) decides for matching agents
assert_contains "$out" 'BrowserMatchNoCase "(?:\b)GPTBot(?:\b)" bad_bot'

# Allow rules come before deny rules, and the good_bot branch is outside the deny RequireAll.
# Order is asserted explicitly because Apache evaluates Require directives in
# blocks, and a later broad deny would otherwise shadow the allow branch.
allow_line=$(grep -n 'good_bot$' <<<"$out" | head -n 1 | cut -d: -f1)
deny_line=$(grep -n 'bad_bot$' <<<"$out" | head -n 1 | cut -d: -f1)
(( allow_line < deny_line )) || fail "allow rules must precede deny rules"
# IP deny sits outside the UA/referrer allow branch, which only decides after
# the IP checks passed: a denied address must stay blocked even when it sends
# an allow-listed user agent (verified against real Apache below).
ip_deny_line=$(grep -n 'Require not ip' <<<"$out" | head -n 1 | cut -d: -f1)
env_allow_line=$(grep -n 'Require env good_bot' <<<"$out" | head -n 1 | cut -d: -f1)
(( ip_deny_line < env_allow_line )) || fail "IP deny must be evaluated before the user agent allow branch"
assert_contains "$out" $'\t\t\tRequire env good_bot'

# Distinct patterns are not merged (\d vs \D), and local literals only get \b at
# word-character ends. These fixtures guard the escaping rules: a literal ending
# in "/" must not receive a trailing \b (which would only match before a word
# character), and ExampleGoodBot/ must not also match ExampleGoodBot-2.
assert_contains "$out" 'BrowserMatchNoCase "(?:\b)Scraper\d(?:\b)" bad_bot'
assert_contains "$out" 'BrowserMatchNoCase "(?:\b)Scraper\D(?:\b)" bad_bot'
assert_contains "$out" 'BrowserMatchNoCase "(?:\b)ExampleGoodBot\/" good_bot'
assert_contains "$out" 'BrowserMatchNoCase "\+http\:\/\/goodcrawler\.example(?:\b)" good_bot'
assert_contains "$out" 'BrowserMatchNoCase "(?:\b)Example\/Bad\/" bad_bot'
assert_contains "$out" 'BrowserMatchNoCase "(?:\b)ExampleGoodBot(?:\b)" bad_bot'

# Injection and malformed entries never reach the config. The final whitelist
# grep rejects any directive the generator was not supposed to emit, so a new
# unescaped line cannot slip in unnoticed.
assert_not_contains "$out" 'pwned'
assert_not_contains "$out" 'back'
assert_not_contains "$out" 'quoted'
assert_not_contains "$out" '$('
assert_not_contains "$out" '300.1.1.1'
assert_not_contains "$out" 'not-an-ip'
assert_not_contains "$out" '10.0.0.1/8'
assert_not_contains "$out" '0.0.0.0'
assert_contains "$(<"$log")" 'WARN: ignoring invalid entry in deny-user-agents.list'
assert_contains "$(<"$log")" 'WARN: ignoring invalid IP entry'
if grep -vE '^[[:space:]]*$|^#|^BrowserMatchNoCase "|^SetEnvIfNoCase Referer "|^[[:space:]]*</?Require(Any|All)>$|^[[:space:]]+Require ' "$dest"; then
  fail "unexpected directive in generated file"
fi
assert_file_mode "$dest" 644

# --- unchanged output does not reload ------------------------------------------------------------
# Regenerating identical content must not bounce Apache: the generator compares
# before reloading, and "no changes" is logged instead.
reset
run >/dev/null 2>&1 || fail "idempotent run failed"
assert_not_contains "$(<"$work/calls")" 'service apache2 reload'
assert_contains "$(<"$log")" 'no changes'

# --- failure handling keeps the previous config --------------------------------------------------
# good.conf is the last known-good include. Every induced failure below must
# leave it byte-identical, must not reload Apache, and must not leave staging
# dotfiles behind.
cp "$dest" "$work/good.conf"
echo 'EvilBot' >>"$conf_dir/deny-user-agents.list"

# A candidate Apache rejects never becomes live: the old include stays untouched and nothing is reloaded.
# FAKE_CANDIDATE_FAIL only fails "apachectl -t -f" (candidate), not the
# external configtest, so this isolates the pre-replace validation.
reset
run FAKE_CANDIDATE_FAIL=1 >/dev/null 2>&1 && fail "candidate rejection must fail the run"
cmp -s "$work/good.conf" "$dest" || fail "rejected candidate replaced the live file"
cmp -s "$work/good.conf" "$work/live-during" || fail "live file differed while the candidate was tested"
assert_not_contains "$(<"$work/calls")" 'apachectl configtest'
assert_not_contains "$(<"$work/calls")" 'service apache2 reload'
assert_contains "$(<"$log")" 'Apache rejected the candidate configuration'
assert_eq 0 "$(leftovers)" "staging leftovers after rejected candidate"

# configtest failure happens after the swap, so the previous config must be
# restored; reload must not run. The same rollback contract is checked for a
# reload failure and for a failed download (before any Apache call).
reset
run FAKE_CONFIGTEST_FAIL=1 >/dev/null 2>&1 && fail "configtest failure must fail the run"
cmp -s "$work/good.conf" "$dest" || fail "previous config not restored after configtest failure"
assert_not_contains "$(<"$work/calls")" 'service apache2 reload'
assert_contains "$(<"$log")" 'configtest rejected'
assert_eq 0 "$(leftovers)" "rollback copy left behind"

reset
run FAKE_RELOAD_FAIL=1 >/dev/null 2>&1 && fail "reload failure must fail the run"
cmp -s "$work/good.conf" "$dest" || fail "previous config not restored after reload failure"
assert_eq 0 "$(leftovers)" "rollback copy left behind after reload failure"

reset
run FAKE_DOWNLOAD_FAIL=1 >/dev/null 2>&1 && fail "download failure must fail the run"
cmp -s "$work/good.conf" "$dest" || fail "config changed after download failure"
assert_eq 0 "$(wc -l <"$work/calls")" "no apache calls after download failure"

# First-run failures must not create the include at all: there is no previous
# file to restore, so a rejected candidate must leave no live file.
rm -f "$dest"
run FAKE_CANDIDATE_FAIL=1 >/dev/null 2>&1 && fail "candidate rejection must fail the first run"
[[ ! -e "$dest" ]] || fail "rejected first candidate became live"
run FAKE_CONFIGTEST_FAIL=1 >/dev/null 2>&1 && fail "configtest failure must fail the first run"
[[ ! -e "$dest" ]] || fail "rejected first config left in place"
assert_eq 0 "$(leftovers)" "staging leftovers"

# --- a successful run picks up the new entry -----------------------------------------------------
reset
run >/dev/null 2>&1 || fail "recovery run failed"
assert_contains "$(conf)" 'BrowserMatchNoCase "(?:\b)EvilBot(?:\b)" bad_bot'

# --- lock: a concurrent run does nothing ---------------------------------------------------------
# The subshell holds fd 8 on the same lock path; the generator must exit
# quietly without replacing the file.
cp "$dest" "$work/good.conf"
echo 'OtherBot' >>"$conf_dir/deny-user-agents.list"
reset
(
  exec 8>"$work/lock"
  flock -n 8
  run >/dev/null 2>&1
)
cmp -s "$work/good.conf" "$dest" || fail "locked run changed the config"
assert_contains "$(<"$log")" 'another run is in progress'

# --- non-root runs are refused unless the test switch is set -------------------------------------
# Production runs as root; the earlier calls all set BAD_BOT_ALLOW_NONROOT=1.
# This invocation omits it and must be rejected before any change (only
# meaningful when the suite itself is unprivileged).
if [[ $EUID -ne 0 ]]; then
  env PATH="$work/bin:$PATH" BAD_BOT_CONF_DIR="$conf_dir" BAD_BOT_DEST="$dest" \
    BAD_BOT_LOG_FILE="$log" BAD_BOT_LOCK_FILE="$work/lock" bash "$script" >/dev/null 2>&1 && fail "non-root run must be refused"
fi

# --- real Apache: validation, runtime behaviour and cross-category precedence --------------------
# This section runs the same generator against a throwaway Apache that listens
# on a non-loopback address: a loopback client would match the always-allowed
# 127.0.0.1 rule, and the client address must be listable in deny-ips. Each
# phase rewrites the lists, regenerates, restarts and probes the status code.
apache_bin=${APACHE_BIN:-/usr/sbin/apache2}
apache_mods=${APACHE_MODS:-/usr/lib/apache2/modules}
non_loopback=$(hostname -I 2>/dev/null | tr ' ' '\n' | grep -E '^[0-9]+\.' | grep -v '^127\.' | head -n 1 || true)
if [[ -x "$apache_bin" && -r "$apache_mods/mod_setenvif.so" && -n "$non_loopback" ]]; then
  srv=$work/apache; mkdir -p "$srv/www" "$srv/run" "$srv/bin"; echo ok >"$srv/www/index.html"
  rt_dest=$srv/apache-bad-bot-blocker.conf; rt_conf=$srv/httpd.conf; rt_lists=$srv/lists
  # Random high port avoids collisions with a developer's running Apache.
  port=$((20000 + RANDOM % 20000))
  {
    # Minimal module set: MPM for concurrency, authorization, SetEnvIf for the
    # BrowserMatch/SetEnvIfNoCase rules, and dir for the index.
    for m in mpm_event authz_core authz_host setenvif dir; do echo "LoadModule ${m}_module $apache_mods/mod_$m.so"; done
    cat <<CONF
ServerRoot "$srv"
ServerName localhost
PidFile "$srv/run/apache.pid"
Mutex file:$srv/run
ErrorLog "$srv/error.log"
Listen $port
DocumentRoot "$srv/www"
<Directory /srv/www/>
	Require all denied
</Directory>
<Directory "$srv/www">
	Include "$rt_dest"
</Directory>
CONF
  } >"$rt_conf"
  # apachectl for the generator: real Apache, on the real test configuration.
  # Only "configtest" is translated; the "-t -f <candidate>" call passes through
  # unchanged, so the generator validates its staged candidate with real PCRE.
  cat >"$srv/bin/apachectl" <<'FAKE'
#!/bin/bash
case "$1" in configtest) shift; set -- -t -f "$RT_CONF" "$@" ;; esac
exec "$APACHE_BIN" "$@"
FAKE
  cp "$work/bin/service" "$srv/bin/service"; chmod +x "$srv/bin/apachectl" "$srv/bin/service"
  rt_run() { run PATH="$srv/bin:$work/bin:$PATH" RT_CONF="$rt_conf" APACHE_BIN="$apache_bin" BAD_BOT_APACHE_CONF="$rt_conf" \
    BAD_BOT_DEST="$rt_dest" BAD_BOT_CONF_DIR="$rt_lists" "$@"; }
  # rt_start waits for the port instead of assuming Apache is ready, and
  # rt_stop waits for the PID file to disappear so the next phase can rebind.
  rt_start() {
    "$apache_bin" -k start -f "$rt_conf" >"$srv/start.log" 2>&1 || return 1
    for _ in $(seq 1 50); do curl -s -o /dev/null "http://$non_loopback:$port/" && return 0; sleep 0.1; done
    return 1
  }
  rt_stop() {
    [[ -f "$srv/run/apache.pid" ]] || return 0
    "$apache_bin" -k stop -f "$rt_conf" >/dev/null 2>&1 || true
    for _ in $(seq 1 50); do [[ -f "$srv/run/apache.pid" ]] || break; sleep 0.1; done
  }
  trap 'rt_stop; rm -rf "$work"' EXIT
  code() { curl -s -o /dev/null -w '%{http_code}' --max-time 10 "$@" "http://$non_loopback:$port/"; }
  fresh_lists() { rm -rf "$rt_lists"; mkdir -p "$rt_lists"; cp "$fixtures"/allow-*.list "$fixtures"/deny-*.list "$rt_lists/"; }

  # phase 1: the fixture lists, client address not listed anywhere. Each code
  # pins one rule: allow-listed agent, upstream deny, local deny, regex \d vs
  # \D, literal punctuation at both ends, and referrer precedence.
  fresh_lists; reset
  rt_run >/dev/null 2>&1 || fail "real apache run failed: $(tail -n 5 "$log")"
  if rt_start; then
    assert_eq 200 "$(code -A 'Mozilla/5.0')" "normal agent"
    assert_eq 200 "$(code -A 'ClaudeBot/1.0')" "ClaudeBot is allow-listed"
    assert_eq 200 "$(code -A 'Mozilla/5.0 (compatible; GPTBot/1.1; +https://openai.com/gptbot)')" "OpenAI crawler is allow-listed"
    assert_eq 200 "$(code -A 'Googlebot/2.1')" "upstream good bot"
    assert_eq 403 "$(code -A '1h4x.com')" "upstream bad bot"
    assert_eq 403 "$(code -A 'Bad Local.Bot')" "local deny entry"
    assert_eq 403 "$(code -A 'Scraper1')" "upstream pattern Scraper\\d"
    assert_eq 403 "$(code -A 'ScraperX')" "upstream pattern Scraper\\D is not merged away"
    assert_eq 403 "$(code -A 'Example/Bad/1.0')" "local deny entry ending in punctuation matches literally"
    assert_eq 200 "$(code -A 'ExampleGoodBot/1.0')" "local allow entry ending in punctuation matches literally"
    assert_eq 403 "$(code -A 'ExampleGoodBot-2')" "allow entry 'ExampleGoodBot/' does not cover ExampleGoodBot-2"
    assert_eq 200 "$(code -A 'Mozilla (compatible; +http://goodcrawler.example/bot) goodcrawler')" "local allow entry starting with punctuation"
    assert_eq 403 "$(code -A 'goodcrawler/1.0')" "local deny entry"
    assert_eq 403 "$(code -e 'http://000free.us/x')" "bad referrer"
    assert_eq 200 "$(code -A 'ClaudeBot' -e 'http://000free.us/x')" "allow wins over bad referrer"
    assert_eq 200 "$(code -e 'http://trusted.example.com/x')" "allowed referrer"
    rt_stop
  else
    cat "$srv/start.log" >&2; skip_part "bad-bot runtime check (apache2 cannot run here)"
  fi

  # phase 2: the client address is in a deny list; IP deny beats an allowed user agent.
  # The non-loopback address is added at runtime, so the same request that
  # returned 200 for ClaudeBot in phase 1 must now be 403.
  fresh_lists; echo "$non_loopback" >>"$rt_lists/deny-ips.list"
  rt_run >/dev/null 2>&1 || fail "real apache run failed (ip deny): $(tail -n 5 "$log")"
  if rt_start; then
    assert_eq 403 "$(code -A 'ClaudeBot/1.0')" "denied IP with an allow-listed user agent"
    assert_eq 403 "$(code -A 'Mozilla/5.0')" "denied IP"
    rt_stop

    # phase 3: explicitly allow-listed IP wins over the IP deny and over user agent deny.
    # Both lists now contain the address; the generator subtracts allow from
    # deny, so the denial must disappear from the generated file.
    echo "$non_loopback" >>"$rt_lists/allow-ips.list"
    rt_run >/dev/null 2>&1 || fail "real apache run failed (ip allow): $(tail -n 5 "$log")"
    rt_start || fail "apache did not start (ip allow)"
    assert_eq 200 "$(code -A 'Mozilla/5.0')" "allow-listed IP"
    assert_eq 200 "$(code -A '1h4x.com')" "allow-listed IP beats user agent deny"
    rt_stop
  fi

  # phase 4: a candidate that passes the Perl check but not Apache's PCRE2 never
  # becomes live. \N{U+41} is valid Perl syntax for "A" but unsupported by
  # Apache's regex engine, so only the real candidate test can reject it.
  fx_bad=$work/fx-bad; rm -rf "$fx_bad"; cp -r "$fixtures" "$fx_bad"
  printf '%s\n' '\N{U+41}' >>"$fx_bad/bad-user-agents.list"
  cp "$rt_dest" "$work/rt-before.conf"
  rt_run FIXTURES="$fx_bad" >/dev/null 2>&1 && fail "Apache-rejected candidate must fail the run"
  cmp -s "$work/rt-before.conf" "$rt_dest" || fail "Apache-rejected candidate became live"
  assert_contains "$(<"$log")" 'Apache rejected the candidate configuration'
  assert_eq 0 "$(find "$srv" -maxdepth 1 -name '.bad-bot*' | wc -l)" "staging leftovers (real apache)"
  if rt_start; then
    assert_eq 200 "$(code -A 'Mozilla/5.0')" "old include still serves after a rejected candidate"
    rt_stop
  fi
else
  skip_part "bad-bot runtime check (no apache2 or non-loopback address)"
fi

# --- installer: the /srv/www/ block is replaced in place, reruns are idempotent ------------------
# Extract the installer's block verbatim and retarget /etc/apache2 paths into
# the temp tree. Running the real snippet (instead of a copy) catches drift
# between the installer and this test.
block_script=$work/srv-block.sh
{
  printf '. "%s/scripts/lib/common.sh"\n' "$PWD"
  printf 'TEMPLATE_DIR="%s/templates"\n' "$PWD"
  printf 'SETUP_DIR="%s"\n' "$work"
  sed -n '/^# The bad-bot blocker file carries/,/^if \[ ! -f \/etc\/apache2\/mods-available\/deflate.conf.orig/p' lamp-ubuntu24.sh | sed '$d' \
    | sed "s#/etc/apache2/apache2.conf#$work/installer-apache2.conf#g; s#/etc/apache2/custom.d#$work/custom.d#g"
} >"$block_script"
grep -q 'SRV_WWW_BLOCK' "$block_script" || fail "could not extract the installer's /srv/www/ block step"
count() { grep -cE "$1" "$work/installer-apache2.conf" || true; }
check_single_block() {
  assert_eq 1 "$(count '^<Directory /srv/www/>$')" "number of /srv/www/ blocks"
  assert_eq 1 "$(count 'IncludeOptional .*custom\.d/apache-bad-bot-blocker\.conf')" "number of bad-bot includes"
  # Exactly one indent: the two-tab Require inside the <IfFile !blocker> fallback applies only while the file is absent.
  assert_eq 0 "$(count '^[[:space:]]Require all granted')" "top-level Require all granted would override the blocker"
}
# Start from a stock apache2.conf with no /srv/www block. After the first run there must be exactly one block
# and one include; a second run must be byte-identical.
cat >"$work/installer-apache2.conf" <<'CONF'
Timeout 300
#<Directory /srv/>
#	Options Indexes FollowSymLinks
#	AllowOverride None
#	Require all granted
#</Directory>

# AccessFileName .htaccess
CONF
assert_exit_code 0 bash "$block_script"
check_single_block
assert_contains "$(<"$work/installer-apache2.conf")" '# AccessFileName .htaccess'
# The include is optional: the installer no longer seeds the blocker file, so Apache must not depend on it.
[[ ! -e "$work/custom.d/apache-bad-bot-blocker.conf" ]] || fail "installer must not create a bad-bot placeholder"
cp "$work/installer-apache2.conf" "$work/after-first.conf"
assert_exit_code 0 bash "$block_script"
check_single_block
cmp -s "$work/after-first.conf" "$work/installer-apache2.conf" || fail "rerun changed the managed /srv/www configuration"

# --- installer: the bad-bot cron job is scheduled exactly once -----------------------------------
# Fake crontab reads/writes a file. The installer snippet is extracted from
# lamp-ubuntu24.sh and sourced twice: the 05:00 entry must be installed once, not
# duplicated, and unrelated jobs must survive untouched.
mkdir -p "$work/cron"
cat >"$work/bin/crontab" <<'FAKE'
#!/bin/bash
if [[ "$1" == -l ]]; then cat "$FAKE_CRONTAB"; else cp "$1" "$FAKE_CRONTAB"; fi
FAKE
chmod +x "$work/bin/crontab"
sed -n '/^CRON_BLOCK=/,/^rm -f "\$CRON_BLOCK"/p' lamp-ubuntu24.sh >"$work/cron.sh"
grep -q 'crontab_install_block "$CRON_BLOCK"' "$work/cron.sh" || fail "could not extract the installer's cron step"
export FAKE_CRONTAB=$work/crontab.txt
printf '%s\n' '0 1 * * * /usr/bin/other-job' >"$FAKE_CRONTAB"
repo_dir=$PWD
for _ in 1 2; do
  (cd "$work/cron" && PATH="$work/bin:$PATH" SETUP_DIR="$work/cron" TEMPLATE_DIR="$repo_dir/templates" bash -c '. "$1/scripts/lib/common.sh"; . "$2"' _ "$repo_dir" "$work/cron.sh" >/dev/null) \
    || fail "installer cron step failed"
done
assert_eq 1 "$(grep -c 'apache-bad-bot-blocker.sh' "$FAKE_CRONTAB")" "bad-bot cron entries"
assert_eq 1 "$(grep -c '^0 5 \* \* \* /usr/local/sbin/apache-bad-bot-blocker.sh$' "$FAKE_CRONTAB")" "bad-bot cron entry"
assert_eq 1 "$(grep -c 'other-job' "$FAKE_CRONTAB")" "unrelated cron entry kept"

# --- installer wiring ----------------------------------------------------------------------------
# Static checks on the final installer: the generator is installed and included,
# a failed run produces an end-of-run warning, the cron entry is present, and the log has a rotation rule.
installer=$(<lamp-ubuntu24.sh)
srv_www=$(<templates/apache2/apache2-srv-www.conf.tpl)
cron_template=$(<templates/cron/root-crontab.tpl)
assert_contains "$installer" 'apache-bad-bot-blocker.sh'
assert_contains "$srv_www" 'IncludeOptional {{BAD_BOT_INCLUDE}}'
# Until the generator writes the file, the stock "Require all denied" would 403 every site, so the template grants
# access only while the include is absent.
assert_contains "$srv_www" '<IfFile !{{BAD_BOT_INCLUDE}}>'
assert_contains "$installer" 'BAD_BOT_INCLUDE=/etc/apache2/custom.d/apache-bad-bot-blocker.conf'
# Bad-bot must not block Apache startup: no placeholder file is created and nothing depends on one.
assert_not_contains "$installer" 'BAD_BOT_PLACEHOLDER'
assert_not_contains "$installer" 'bad-bot blocker left the allow-all placeholder'
# A failed generator is repeated as a warning at the end of the run
assert_contains "$installer" 'warn_later "bad-bot blocker failed'
assert_not_contains "$installer" 'bad-bot blocker failed, see /var/log/lyquix/apache-bad-bot-blocker.log; Apache continues without it"'
assert_contains "$cron_template" '{{BAD_BOT_JOB}}'
assert_contains "$installer" '0 5 * * * /usr/local/sbin/apache-bad-bot-blocker.sh'
assert_contains "$installer" '/etc/logrotate.d/apache-bad-bot-blocker'
assert_contains "$installer" '/var/log/lyquix/apache-bad-bot-blocker.log'

echo "PASS: bad-bot generator"
