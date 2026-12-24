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
  [[ "$file" == scripts/lib/24.04/migrate/ssh-wrapper.sh ]] && continue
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

# Workflow layout invariants: command entry points stay thin, forward to their workflow entry function, and
# sourced workflow libraries use prefixed function names so helpers cannot collide in the shared shell namespace.
sync_entry=$(<scripts/sbin/24.04/site-sync.sh)
if grep -nE '^[[:space:]]*[a-zA-Z_][a-zA-Z0-9_]*[[:space:]]*\(\)' <<<"$sync_entry"; then
  fail "site-sync.sh entrypoint must not define shell functions"
fi
grep -qxF 'sync_main "$@"' <<<"$sync_entry" || fail "site-sync.sh entrypoint must call sync_main \"\$@\""

[[ -n "$(grep -hE '^[[:space:]]*[a-zA-Z_][a-zA-Z0-9_]*[[:space:]]*\(\)' scripts/lib/24.04/sync/*.sh || true)" ]] \
  || fail "no function definitions found in scripts/lib/24.04/sync/*.sh"
for file in scripts/lib/24.04/sync/*.sh; do
  while IFS= read -r def; do
    name=${def#"${def%%[![:space:]]*}"}
    [[ "$name" =~ ^_?sync_[a-zA-Z0-9_]+\(\) ]] || fail "$file defines unprefixed function: $def"
  done < <(grep -E '^[[:space:]]*[a-zA-Z_][a-zA-Z0-9_]*[[:space:]]*\(\)' "$file" || true)
done

update_entry=$(<scripts/sbin/24.04/site-update.sh)
if grep -nE '^[[:space:]]*[a-zA-Z_][a-zA-Z0-9_]*[[:space:]]*\(\)' <<<"$update_entry"; then
  fail "site-update.sh entrypoint must not define shell functions"
fi
grep -qxF 'update_main "$@"' <<<"$update_entry" || fail "site-update.sh entrypoint must call update_main \"\$@\""

[[ -n "$(grep -hE '^[[:space:]]*[a-zA-Z_][a-zA-Z0-9_]*[[:space:]]*\(\)' scripts/lib/24.04/update/*.sh || true)" ]] \
  || fail "no function definitions found in scripts/lib/24.04/update/*.sh"
for file in scripts/lib/24.04/update/*.sh; do
  while IFS= read -r def; do
    name=${def#"${def%%[![:space:]]*}"}
    [[ "$name" =~ ^_?update_[a-zA-Z0-9_]+\(\) ]] || fail "$file defines unprefixed function: $def"
  done < <(grep -E '^[[:space:]]*[a-zA-Z_][a-zA-Z0-9_]*[[:space:]]*\(\)' "$file" || true)
done

[[ -n "$(grep -hE '^[[:space:]]*[a-zA-Z_][a-zA-Z0-9_]*[[:space:]]*\(\)' scripts/lib/24.04/migrate/*.sh || true)" ]] \
  || fail "no function definitions found in scripts/lib/24.04/migrate/*.sh"
for file in scripts/lib/24.04/migrate/*.sh; do
  while IFS= read -r def; do
    name=${def#"${def%%[![:space:]]*}"}
    [[ "$name" =~ ^_?migrate_[a-zA-Z0-9_]+\(\) ]] || fail "$file defines unprefixed function: $def"
  done < <(grep -E '^[[:space:]]*[a-zA-Z_][a-zA-Z0-9_]*[[:space:]]*\(\)' "$file" || true)
done

ssh_gateway=$(<scripts/sbin/24.04/ssh-gateway.sh)
if grep -nE '^[[:space:]]*[a-zA-Z_][a-zA-Z0-9_]*[[:space:]]*\(\)' <<<"$ssh_gateway"; then
  fail "ssh-gateway.sh entrypoint must not define shell functions"
fi
grep -qxF 'migrate_main gateway "$@"' <<<"$ssh_gateway" || fail "ssh-gateway.sh must call migrate_main gateway \"\$@\""
site_migrate=$(<scripts/sbin/24.04/site-migrate.sh)
if grep -nE '^[[:space:]]*[a-zA-Z_][a-zA-Z0-9_]*[[:space:]]*\(\)' <<<"$site_migrate"; then
  fail "site-migrate.sh entrypoint must not define shell functions"
fi
assert_contains "$site_migrate" '. "$LIB_DIR/migrate/main.sh"' "site-migrate.sh must source \$LIB_DIR/migrate/main.sh"
grep -qxF 'migrate_main source' <<<"$site_migrate" || fail "site-migrate.sh must call migrate_main source"
assert_contains "$(<lamp-ubuntu.sh)" 'migrate_main target manifest "$MIGRATE_MANIFEST"'
assert_contains "$(<lamp-ubuntu.sh)" 'migrate_main target resume "$MIGRATE_TARGET_SESSION_DIR"'

[[ -f scripts/lib/24.04/migrate/main.sh ]] || fail "missing scripts/lib/24.04/migrate/main.sh"

echo "PASS: entry-point guard"
