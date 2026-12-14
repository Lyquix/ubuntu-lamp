#!/usr/bin/env bash
# Version: 6.0.0
# Static syntax gate for every shell and PHP file tracked by git.
#
# What this proves: no tracked shell script has a parse error (bash -n), no tracked shell script has a
# ShellCheck error-severity finding when shellcheck is available, and every tracked PHP file passes `php -l` when
# php is available. It needs only the tracked file list, so it is the cheapest gate in the suite and a quick
# first check when debugging, without root, services or the test fixtures.
#
# Needs: git (the file lists come from the index, so untracked scratch files are ignored and new files are
# covered as soon as they are added) and a repository checkout. shellcheck and php are optional: each missing
# tool skips only its own check via skip_part, while strict mode turns those skips into failures.
set -Eeuo pipefail
cd "$(dirname "$0")/.."
. tests/lib.sh

# Map every tracked *.sh, not `find`: that avoids scanning vendor/build output and keeps the list identical for
# every developer and CI job. mapfile runs in the current shell, so later checks see the full array.
mapfile -t scripts < <(git ls-files '*.sh')
for script in "${scripts[@]}"; do
  assert_exit_code 0 bash -n "$script"
done

# ShellCheck at error severity for every shell script (SHELLCHECK may point at a binary outside PATH)
# Only errors, not style warnings: the suite should catch real defects (constructs that prevent a script from
# running correctly) without forcing a particular formatting style. Output is captured and printed
# only when the check fails, keeping a clean run quiet. The command is inside `if !`, so its failure does not
# trip errexit before the output is reported.
shellcheck_bin=${SHELLCHECK:-$(command -v shellcheck || true)}
if [[ -n "$shellcheck_bin" && -x "$shellcheck_bin" ]]; then
  if ! out=$("$shellcheck_bin" -S error "${scripts[@]}" 2>&1); then
    printf '%s\n' "$out" >&2
    fail "shellcheck -S error reported errors"
  fi
else
  # skip_part, not skip: the bash -n pass above already ran, so the rest of this file is still meaningful.
  skip_part "shellcheck not installed (set SHELLCHECK or install shellcheck)"
fi

# php -l parses without executing, so it is safe for templates and generated fixtures. Process substitution is
# used instead of a pipe so the loop stays in this shell: a pipeline would run it in a subshell and any assert
# failure inside would not affect the test's exit status.
if command -v php >/dev/null; then
  while IFS= read -r php; do
    assert_exit_code 0 php -l "$php"
  done < <(git ls-files '*.php')
else
  skip_part "php not installed, php -l not run"
fi

# Positive sentinel: proves the harness itself works and the file reached the end. Without it, a future edit
# that removed every check would still exit 0 and look like a pass (especially on a host where both optional
# tools were skipped).
assert_eq "harness" "harness"
