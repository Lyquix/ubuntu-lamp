#!/usr/bin/env bash
# Version: 6.0.0
# Shared release-tag and archive helper suite: proves the GitHub tags API response is parsed and version-sorted, only
# vX.Y.Z tags are accepted, malformed tags are ignored, the archive URL is constructed only from a valid tag, and
# archive-local versioning/asset resolution and validated archive downloads use the archive tree.
set -Eeuo pipefail
cd "$(dirname "$0")/.."
. tests/lib.sh
. scripts/lib/24.04/shared/tags.sh
. scripts/lib/24.04/shared/archive.sh

assert_eq 'https://api.github.com/repos/Lyquix/ubuntu-lamp/tags?per_page=100' "$RELEASE_TAGS_URL" "default tags URL"

work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
export CURL_LOG="$work/curl.log"
: >"$CURL_LOG"
curl() {
  printf '%s\n' "$*" >>"$CURL_LOG"
  [[ "${CURL_FAIL:-0}" != 1 ]] || return 1
  printf '%s\n' "$TAGS_JSON"
}
export TAGS_JSON='[{"name":"v6.10.0"},{"name":"v6.2.0"},{"name":"v6.0.0"},{"name":"v6.1.0-rc1"},{"name":"6.1.0"},{"name":"v7"},{"name":"v6.1.0"}]'

expected=$'v6.0.0\nv6.1.0\nv6.2.0\nv6.10.0'
assert_eq "$expected" "$(tags_list)" "tags are parsed, filtered and version-sorted"
assert_eq 'v6.10.0' "$(tags_latest)" "latest tag is the highest version"
assert_contains "$(<"$CURL_LOG")" 'https://api.github.com/repos/Lyquix/ubuntu-lamp/tags?per_page=100'
assert_contains "$(<"$CURL_LOG")" '--retry 3'

assert_eq '6.0.0' "$(tag_version v6.0.0)" "bare version"
assert_eq '6.10.0' "$(tag_version v6.10.0)" "multi-digit version"
assert_exit_code 1 tag_version 6.10.0
assert_exit_code 1 tag_version v6.10.0-rc1
assert_eq "" "$(tag_version v6.10.0-beta || true)" "malformed tag prints nothing"

assert_eq 'https://github.com/Lyquix/ubuntu-lamp/archive/refs/tags/v6.10.0.tar.gz' \
  "$(tag_archive_url v6.10.0)" "archive URL"
assert_exit_code 1 tag_archive_url 6.10.0
assert_exit_code 1 tag_archive_url v6.10.0-rc1

# A failed API request must fail the pipeline rather than looking like an empty tag list.
CURL_FAIL=1
if tags_list >"$work/out" 2>/dev/null; then fail "curl failure must propagate"; fi
[[ ! -s "$work/out" ]] || fail "failed tags request produced output"

# --- Archive versioning selection and archive-local asset resolution ----------------------------------------
tree="$work/tree"
mkdir -p "$tree/scripts/lib/24.04/shared" "$tree/scripts/lib/26.04/shared"
cp scripts/lib/24.04/shared/versioning.sh "$tree/scripts/lib/24.04/shared/versioning.sh"
cp scripts/lib/24.04/shared/versioning.sh "$tree/scripts/lib/26.04/shared/versioning.sh"
printf 'asset-24\n' >"$tree/scripts/lib/24.04/asset.sh"
printf 'asset-26\n' >"$tree/scripts/lib/26.04/asset.sh"

assert_eq "$tree/scripts/lib/24.04/shared/versioning.sh" \
  "$(archive_select_versioning "$tree" 24.04)" "newest versioning script <= latest target"
assert_eq "$tree/scripts/lib/26.04/shared/versioning.sh" \
  "$(archive_select_versioning "$tree" 26.04)" "newest versioning script for newer target"
assert_eq "$tree/scripts/lib/24.04/shared/versioning.sh" \
  "$(archive_select_versioning "$tree" 25.10)" "newest versioning script for interim target"
assert_exit_code 1 archive_select_versioning "$tree" 22.04
assert_eq "$tree/scripts/lib/24.04/asset.sh" \
  "$(archive_asset "$tree" scripts/lib asset.sh 24.04)" "archive asset from effective tree"
assert_eq "$tree/scripts/lib/26.04/asset.sh" \
  "$(archive_asset "$tree" scripts/lib asset.sh 26.04)" "archive asset from newest tree"
assert_exit_code 1 archive_asset "$tree" scripts/lib missing.sh 24.04

# --- Validated tag archive download and extraction -----------------------------------------------------------
make_archive_tarball() { # make_archive_tarball TAG OUT [WITH_VERSIONING]
  local tag=$1 out=$2 with_versioning=${3:-1}
  local root="$work/archive-src/ubuntu-lamp-${tag#v}"
  rm -rf "$work/archive-src"
  mkdir -p "$root/scripts/lib/24.04/shared" "$root/scripts/sbin/24.04" "$root/templates/24.04"
  if [[ "$with_versioning" == 1 ]]; then
    cp scripts/lib/24.04/shared/versioning.sh "$root/scripts/lib/24.04/shared/versioning.sh"
  fi
  cp scripts/lib/24.04/shared/common.sh "$root/scripts/lib/24.04/shared/common.sh"
  printf '#!/usr/bin/env bash\n' >"$root/scripts/sbin/24.04/site-update.sh"
  printf 'template\n' >"$root/templates/24.04/stub.tpl"
  tar -czf "$out" -C "$work/archive-src" "ubuntu-lamp-${tag#v}"
}
mkdir -p "$work/archives"
make_archive_tarball v6.1.0 "$work/archives/v6.1.0.tar.gz"
make_archive_tarball v6.2.0 "$work/archives/v6.2.0.tar.gz" 0
printf 'ID=ubuntu\nVERSION_ID="24.04"\nPRETTY_NAME="Ubuntu 24.04 LTS"\n' >"$work/os-release"
archive_curl_log="$work/archive-curl.log"
: >"$archive_curl_log"
curl() {
  local out="" url=""
  while [[ $# -gt 0 ]]; do
    case "$1" in
      -o) out=$2; shift ;;
      http://*|https://*) url=$1 ;;
    esac
    shift
  done
  printf '%s\n' "$url" >>"$archive_curl_log"
  local tagfile=${url##*/}
  [[ -f "$work/archives/$tagfile" ]] || return 1
  cp "$work/archives/$tagfile" "$out"
}
unset UPDATE_UBUNTU_VERSION || true
export OS_RELEASE="$work/os-release"
download_dest="$work/download-dest"
download_root=$(archive_download_tag v6.1.0 "$download_dest")
assert_eq "$download_dest/ubuntu-lamp-6.1.0" "$download_root" "archive_download_tag prints extracted root"
assert_file_mode "$download_dest" 700
[[ ! -e "$download_dest/v6.1.0.tar.gz" ]] || fail "archive tarball was not removed after extraction"
assert_contains "$(<"$archive_curl_log")" 'https://github.com/Lyquix/ubuntu-lamp/archive/refs/tags/v6.1.0.tar.gz'

assert_exit_code 1 archive_download_tag 6.1.0 "$work/download-invalid-tag"
assert_exit_code 1 archive_download_tag v6.1.0
bad_dest="$work/download-bad"
rc=0
archive_download_tag v6.2.0 "$bad_dest" >"$work/out" 2>"$work/err" || rc=$?
assert_eq 1 "$rc" "archive without shared/versioning.sh must be rejected"
assert_contains "$(<"$work/err")" 'versioned asset directories'
[[ ! -s "$work/out" ]] || fail "rejected archive printed an archive root"

echo "PASS: release tags"
