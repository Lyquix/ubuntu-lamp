#!/usr/bin/env bash
# Version: 6.0.0
set -Eeuo pipefail
cd "$(dirname "$0")/.."
. tests/lib.sh
. scripts/lib/24.04/shared/common.sh
. scripts/lib/24.04/shared/setupenv.sh

work=$(mktemp -d); trap 'rm -rf "$work"' EXIT
export SETUP_ENV_OWNER="$(id -un):$(id -gn)"
file="$work/setup.env"
( umask 077; setup_env_write "$file" 6.0.0 1 local 1 1 )
assert_eq 'SETUP_VERSION=6.0.0' "$(sed -n '1p' "$file")"
assert_contains "$(<"$file")" 'CONFIGURE_WORDPRESS=1'
assert_contains "$(<"$file")" 'MYSQL_MODE=local'
assert_contains "$(<"$file")" 'USE_TAILNET=1'
assert_contains "$(<"$file")" 'DEPLOY_ENABLED=1'
assert_file_mode "$file" 600
setup_env_read "$file"
assert_eq 6.0.0 "$SETUP_VERSION"
assert_eq local "$MYSQL_MODE"
# Invalid values and unknown keys fail.
printf 'SETUP_VERSION=6.0.0\nCONFIGURE_WORDPRESS=yes\n' >"$file"
assert_exit_code 1 bash -c 'LYQUIX_ENTRYPOINT=1; . scripts/lib/24.04/shared/common.sh; . scripts/lib/24.04/shared/setupenv.sh; setup_env_read "$1"' _ "$file"
printf 'SETUP_VERSION=6.0.0\nCONFIGURE_WORDPRESS=1\nMYSQL_MODE=local\nUSE_TAILNET=1\nDEPLOY_ENABLED=1\nEXTRA=1\n' >"$file"
assert_exit_code 1 bash -c 'LYQUIX_ENTRYPOINT=1; . scripts/lib/24.04/shared/common.sh; . scripts/lib/24.04/shared/setupenv.sh; setup_env_read "$1"' _ "$file"
echo "PASS: setup env"
