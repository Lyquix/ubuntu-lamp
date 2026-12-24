#!/usr/bin/env bash
# Version: 6.0.0
# Entry-point guard: sourced libraries must refuse direct execution and sourcing without the entry-point marker,
# while executable entry points set the marker before sourcing any library.
set -Eeuo pipefail
cd "$(dirname "$0")/.."
. tests/lib.sh

# Every shell library under scripts/lib carries the guard. The SSH forced-command wrapper is the one script there
# that is executed rather than sourced (and sources nothing), so the guard would stop it from running.
while IFS= read -r file; do
  [[ "$file" == scripts/lib/24.04/setup/migrate-ssh-wrapper.sh ]] && continue
  assert_contains "$(<"$file")" 'Entry-point guard: executable entry points set LYQUIX_ENTRYPOINT=1' "$file is missing the library guard"
  assert_contains "$(<"$file")" 'if [[ "${BASH_SOURCE[0]}" == "$0" || "${LYQUIX_ENTRYPOINT:-}" != 1 ]]; then' "$file guard condition changed"
done < <(find scripts/lib -type f -name '*.sh' | sort)

# Every executable entry point sets the authorized marker before sourcing libraries.
for file in lamp-ubuntu.sh scripts/sbin/24.04/*.sh; do
  assert_contains "$(<"$file")" 'LYQUIX_ENTRYPOINT=1' "$file does not mark itself as an entry point"
done

# Direct execution fails even when the marker is supplied in the environment.
out=$(env LYQUIX_ENTRYPOINT=1 bash scripts/lib/24.04/shared/common.sh 2>&1) && fail "direct execution of a library must fail"
assert_contains "$out" 'is a library and must be sourced from a Lyquix entry point'
out=$(env -u LYQUIX_ENTRYPOINT bash -c '. scripts/lib/24.04/shared/common.sh' 2>&1) && fail "sourcing a library without the marker must fail"
assert_contains "$out" 'is a library and must be sourced from a Lyquix entry point'
env -u LYQUIX_ENTRYPOINT LYQUIX_ENTRYPOINT=1 bash -c '. scripts/lib/24.04/shared/common.sh; declare -F log_msg >/dev/null' \
  || fail "a marked entry point must be able to source a library"

echo "PASS: entry-point guard"
