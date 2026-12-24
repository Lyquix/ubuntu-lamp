#!/usr/bin/env bash
# Version: 6.0.0
set -Eeuo pipefail
cd "$(dirname "$0")/.."
. tests/lib.sh
. scripts/lib/24.04/shared/versioning.sh

work=$(mktemp -d); trap 'rm -rf "$work"' EXIT
printf 'ID=ubuntu\nVERSION_ID="26.04"\n' >"$work/os-release"
assert_eq 26.04 "$(ubuntu_release_effective "$work/os-release")" "ubuntu release parse"
printf 'ID=ubuntu\nVERSION_ID="22.04"\n' >"$work/old-release"
assert_exit_code 1 bash -c 'LYQUIX_ENTRYPOINT=1; . scripts/lib/24.04/shared/versioning.sh; ubuntu_release_effective "$1"' _ "$work/old-release"
assert_eq 0 "$(ubuntu_version_le 24.04 26.04; echo $?)" "24.04 <= 26.04"
assert_eq 1 "$(ubuntu_version_le 26.04 24.04; echo $?)" "26.04 not <= 24.04"

mkdir -p "$work/tree/scripts/lib/24.04/shared" "$work/tree/scripts/lib/26.04/shared" \
  "$work/tree/scripts/lib/26.04/sub" "$work/tree/scripts/sbin/24.04" \
  "$work/tree/templates/24.04/a" "$work/tree/templates/26.04/a"
echo base24 >"$work/tree/scripts/lib/24.04/shared/common.sh"
echo lib24 >"$work/tree/scripts/lib/24.04/only24.sh"
echo base26 >"$work/tree/scripts/lib/26.04/shared/common.sh"
echo new >"$work/tree/scripts/lib/26.04/sub/new.sh"
echo cmd24 >"$work/tree/scripts/sbin/24.04/site-sync.sh"
echo tpl24 >"$work/tree/templates/24.04/a/b.tpl"
echo tpl26 >"$work/tree/templates/26.04/a/b.tpl"
assert_eq "$work/tree/scripts/lib/26.04/shared/common.sh" \
  "$(resolve_asset "$work/tree" scripts/lib shared/common.sh 26.04)" "26.04 override wins"
assert_eq "$work/tree/scripts/lib/24.04/only24.sh" \
  "$(resolve_asset "$work/tree" scripts/lib only24.sh 28.04)" "future release inherits 24.04"
assert_eq 1 "$(resolve_asset "$work/tree" scripts/lib missing.sh 26.04 >/dev/null; echo $?)" "missing asset fails"
resolved=$(resolved_assets "$work/tree" 26.04)
assert_contains "$resolved" "scripts/lib/shared/common.sh"$'\t'"$work/tree/scripts/lib/26.04/shared/common.sh"
assert_contains "$resolved" "scripts/lib/only24.sh"$'\t'"$work/tree/scripts/lib/24.04/only24.sh"
assert_contains "$resolved" "templates/a/b.tpl"$'\t'"$work/tree/templates/26.04/a/b.tpl"
validate_asset_root "$work/tree" 26.04
echo "PASS: versioning"
