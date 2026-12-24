#!/usr/bin/env bash
# Version: 6.0.0
# Shared server sizing helpers in common.sh: memory budget split, PHP-FPM capacity,
# Apache event-MPM derivation and the updater's default-preserving variant.
set -Eeuo pipefail
cd "$(dirname "$0")/.."
. tests/lib.sh
. scripts/lib/24.04/shared/common.sh

# 2048 MB host: 256 MB OS reserve, 25% DB budget, 75% web budget (85% PHP / 15% Apache).
sizing_memory_budget 2048 0
assert_eq 1792 "$AVAIL_MB" "available memory"
assert_eq 448 "$DB_MB" "database budget"
assert_eq 1344 "$WEB_MB" "web budget"
assert_eq 1142 "$PHP_BUDGET_MB" "PHP budget"
assert_eq 201 "$APACHE_BUDGET_MB" "Apache budget"
assert_eq 11 "$PM_MAX_CHILDREN" "PHP-FPM children"

# Apache MPM derivation: ceil(11*5/4)=14 -> round up to 32 -> 1 server limit, 11 min spare, fixed thread count.
sizing_compute_apache 11 4
assert_eq 14 "$RAW_MAX_REQ_WORKERS" "raw worker request"
assert_eq 32 "$MAXREQUESTWORKERS" "max request workers"
assert_eq 1 "$SERVERLIMIT" "server limit"
assert_eq 2 "$STARTSERVERS" "start servers capped at 2"
assert_eq 11 "$MINSPARETHREADS" "min spare threads"
assert_eq 32 "$MAXSPARETHREADS" "max spare threads"
assert_eq 64 "$THREADLIMIT" "thread limit"
assert_eq 32 "$THREADSPERCHILD" "threads per child"

# Small host clamp for the updater's variant: memory at/below the OS reserve yields no budget and one child.
sizing_memory_budget 200 1
assert_eq 0 "$AVAIL_MB" "clamped available memory"
assert_eq 0 "$DB_MB" "clamped database budget"
assert_eq 1 "$PM_MAX_CHILDREN" "minimum one PHP child"
sizing_compute_apache "$PM_MAX_CHILDREN" 1
assert_eq 1 "$STARTSERVERS" "single CPU start servers"
assert_eq 32 "$MAXREQUESTWORKERS" "minimum rounded worker count"

# Updater defaults preserve explicit caller/test overrides; sizing_load_defaults only fills missing values.
( DB_MB=448 PM_MAX_CHILDREN=4 CPUS=2; export DB_MB PM_MAX_CHILDREN CPUS
  sizing_load_defaults
  assert_eq 448 "$DB_MB" "preset DB budget kept"
  assert_eq 4 "$PM_MAX_CHILDREN" "preset PHP children kept"
  assert_eq 2 "$CPUS" "preset CPU count kept" )

echo "PASS: setup sizing"
