#!/usr/bin/env bash
# Version: 6.0.0
# Test entry point: runs every tests/test-*.sh in its own bash process and reports the aggregate status.
#
# What this proves: the repository still satisfies every guarantee asserted by the individual suites. Running
# each suite in a child process means a suite that fails (or skips as a whole) cannot abort the others, which
# keeps one broken area from hiding the state of the rest.
#
# Needs: bash and a checkout of the repository. The runner itself needs no root or services: suites that depend
# on Apache, PHP, openssl or other tools skip themselves (see tests/lib.sh). For a release gate set
# LYQUIX_TEST_STRICT=1, which turns those skips into failures so a machine that cannot run a check is not
# mistaken for a passing one.
set -Eeuo pipefail
# Every suite uses repo-relative paths for scripts and templates, so normalize the working directory before
# the loop regardless of where the caller invoked this from.
cd "$(dirname "$0")/.."
status=0
for test_file in tests/test-*.sh; do
  printf '== %s\n' "$test_file"
  # The `|| status=1` is what keeps errexit from stopping the run at the first failure; because the command
  # is part of an OR list, a failing suite only records the status and the remaining suites still execute.
  bash "$test_file" || status=1
done
exit "$status"
