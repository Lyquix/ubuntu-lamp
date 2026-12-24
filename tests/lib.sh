#!/usr/bin/env bash
# Version: 6.0.0
# Shared assertion helpers and skip policy for the test suites. This file tests nothing on its own; it defines
# how the other suites decide pass/fail and how they report a prerequisite they cannot satisfy.
#
# What it lets the suites prove: a check either gets exactly the expected value, mode, or exit status, or the
# suite fails with a message naming both the expectation and what was observed.
#
# Needs: bash and GNU coreutils (`stat -c`). It deliberately enables only `set -u`: the test files already set
# `-Eeuo pipefail`, and sourcing this file must not silently change the shell options a suite chose.
set -u

# Test suites are authorized development entry points for the sourced production libraries.
LYQUIX_ENTRYPOINT=1

# Assertions exit on the first failure. Later assertions usually depend on earlier setup (a rendered file, a
# decryptable value), so continuing after a failure would produce a cascade of misleading errors instead of
# the root cause. The helper prints to stderr so redirected stdout cannot hide it.
fail() { printf 'FAIL: %s\n' "$*" >&2; exit 1; }

# assert_eq EXPECTED ACTUAL [MESSAGE]
# Both arguments are assigned to locals before the comparison so the failure message can show the expected
# and observed values side by side. The caller controls the optional message for context.
assert_eq() {
  local expected=$1 actual=$2 message=${3:-values differ}
  [[ "$expected" == "$actual" ]] || fail "$message: expected [$expected], got [$actual]"
}

# assert_contains HAYSTACK NEEDLE [MESSAGE]
# Uses a glob comparison, not grep: the needle is matched literally, which matters because most needles in
# these suites are Apache/Perl regex text containing `.` `[` `(` and friends that must not be reinterpreted.
assert_contains() {
  local haystack=$1 needle=$2 message=${3:-}
  if [[ -n "$message" ]]; then
    [[ "$haystack" == *"$needle"* ]] || fail "$message: expected [$needle] in [$haystack]"
  else
    [[ "$haystack" == *"$needle"* ]] || fail "expected [$needle] in [$haystack]"
  fi
}

# assert_not_contains HAYSTACK NEEDLE [MESSAGE]
# The negative counterpart, used to prove an insecure or unportable directive has not been reintroduced.
assert_not_contains() {
  local haystack=$1 needle=$2 message=${3:-}
  if [[ -n "$message" ]]; then
    [[ "$haystack" != *"$needle"* ]] || fail "$message: did not expect [$needle] in [$haystack]"
  else
    [[ "$haystack" != *"$needle"* ]] || fail "did not expect [$needle] in [$haystack]"
  fi
}

# assert_file_mode PATH MODE
# `stat -c '%a'` prints the permission bits without a leading zero, so callers pass 600/644/440, not 0600.
# This is how the suites prove generated secrets and site configs landed with restrictive modes.
assert_file_mode() {
  local path=$1 mode=$2 actual
  actual=$(stat -c '%a' "$path")
  assert_eq "$mode" "$actual" "mode for $path"
}

# assert_exit_code EXPECTED COMMAND...
# The status is captured with `|| actual=$?` because calling a command expected to fail as a plain command
# under `set -e` would abort the test before it could compare the status. The remaining arguments are the
# command, so quoting and argument boundaries are preserved when it is invoked.
assert_exit_code() {
  local expected=$1; shift
  local actual=0
  "$@" || actual=$?
  assert_eq "$expected" "$actual" "exit code for: $*"
}

# skip MESSAGE: end the test as skipped. LYQUIX_TEST_STRICT=1 (the release gate) turns every skip into a failure,
# so a release is never cut from a machine that could not run a check.
# A whole-file skip exits 0 because the missing tool makes the entire suite inapplicable on this host. That is
# an honest green only outside strict mode; on a release host the check must actually run, hence the failure.
skip() {
  if [[ "${LYQUIX_TEST_STRICT:-0}" == 1 ]]; then fail "skipped in strict mode (LYQUIX_TEST_STRICT=1): $*"; fi
  printf 'SKIP: %s\n' "$*"
  exit 0
}
# skip_part MESSAGE: like skip, but the rest of the test file still runs
# Used when only one independent check needs the missing tool (for example shellcheck); the checks that can
# run still do, so a host without the optional dependency still exercises everything else.
skip_part() {
  if [[ "${LYQUIX_TEST_STRICT:-0}" == 1 ]]; then fail "skipped in strict mode (LYQUIX_TEST_STRICT=1): $*"; fi
  printf 'SKIP: %s\n' "$*"
}

# repo_asset AREA REL [UBUNTU=24.04] -> newest repo asset for the requested effective-Ubuntu release
repo_asset() {
  local area=$1 rel=$2 target=${3:-24.04} ver found=""
  for ver in $(ls -d "$area"/*/ 2>/dev/null | awk -F/ '{print $(NF-1)}' | sort -V); do
    [[ "$(printf '%s\n%s\n' "$ver" "$target" | sort -V | head -n 1)" == "$ver" ]] || continue
    [[ -f "$area/$ver/$rel" ]] && found="$area/$ver/$rel"
  done
  [[ -n "$found" ]] || return 1
  printf '%s\n' "$found"
}
