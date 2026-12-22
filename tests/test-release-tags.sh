#!/usr/bin/env bash
# Version: 6.0.0
# Shared release-tag helper suite: proves the GitHub tags API response is parsed and version-sorted, only vX.Y.Z tags
# are accepted, malformed tags are ignored, and the archive URL is constructed only from a valid tag.
set -Eeuo pipefail
cd "$(dirname "$0")/.."
. tests/lib.sh
. scripts/lib/24.04/release-tags.sh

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
assert_eq "$expected" "$(release_tags_list)" "tags are parsed, filtered and version-sorted"
assert_eq 'v6.10.0' "$(release_latest_tag)" "latest tag is the highest version"
assert_contains "$(<"$CURL_LOG")" 'https://api.github.com/repos/Lyquix/ubuntu-lamp/tags?per_page=100'
assert_contains "$(<"$CURL_LOG")" '--retry 3'

assert_eq '6.0.0' "$(release_tag_version v6.0.0)" "bare version"
assert_eq '6.10.0' "$(release_tag_version v6.10.0)" "multi-digit version"
assert_exit_code 1 release_tag_version 6.10.0
assert_exit_code 1 release_tag_version v6.10.0-rc1
assert_eq "" "$(release_tag_version v6.10.0-beta || true)" "malformed tag prints nothing"

assert_eq 'https://github.com/Lyquix/ubuntu-lamp/archive/refs/tags/v6.10.0.tar.gz' \
  "$(release_archive_url v6.10.0)" "archive URL"
assert_exit_code 1 release_archive_url 6.10.0
assert_exit_code 1 release_archive_url v6.10.0-rc1

# A failed API request must fail the pipeline rather than looking like an empty tag list.
CURL_FAIL=1
if release_tags_list >"$work/out" 2>/dev/null; then fail "curl failure must propagate"; fi
[[ ! -s "$work/out" ]] || fail "failed tags request produced output"

echo "PASS: release tags"
