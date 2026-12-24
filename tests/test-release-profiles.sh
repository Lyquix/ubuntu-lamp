#!/usr/bin/env bash
# Version: 6.0.0
set -Eeuo pipefail
cd "$(dirname "$0")/.."
. tests/lib.sh
( . scripts/lib/24.04/shared/release.sh
  assert_eq 24.04 "$UBUNTU_RELEASE"
  assert_eq 8.3 "$PHP_VERSION"
  assert_eq "/etc/ImageMagick-6/policy.xml" "$IMAGEMAGICK_POLICY" )
( . scripts/lib/26.04/shared/release.sh
  assert_eq 26.04 "$UBUNTU_RELEASE"
  assert_eq resolute "$UBUNTU_CODENAME"
  assert_eq 8.5 "$PHP_VERSION"
  assert_eq "/etc/ImageMagick-7/policy.xml" "$IMAGEMAGICK_POLICY"
  assert_eq 'SSLOpenSSLConfCmd Groups X25519MLKEM768:X25519:prime256v1:secp384r1' "$PQ_TLS_GROUPS" )
cmp -s templates/26.04/imagemagick/policy.xml.tpl templates/24.04/imagemagick/policy.xml.tpl && fail "26.04 policy must be the ImageMagick-7 override"
# M4: the installed layout is flat (/usr/local/lib/lyquix/shared/release.sh), with no sibling 24.04 directory. The 26.04
# profile must still load there and produce the same values as the in-tree profile.
flat=$(mktemp -d); trap 'rm -rf "$flat"' EXIT
cp scripts/lib/26.04/shared/release.sh "$flat/release.sh"
vars='UBUNTU_RELEASE UBUNTU_CODENAME PHP_VERSION IMAGEMAGICK_POLICY IMAGEMAGICK_TEMPLATE PQ_TLS_GROUPS TAILNET_UBUNTU_SUITE'
dump() { for v in $vars; do printf '%s=%s\n' "$v" "${!v-<unset>}"; done; }
tree_values=$( . scripts/lib/26.04/shared/release.sh; dump )
flat_values=$( set -u; . "$flat/release.sh"; dump ) || fail "26.04 release.sh does not load from a flat layout"
assert_eq "$tree_values" "$flat_values" "flat-layout 26.04 profile values"
assert_not_contains "$flat_values" '<unset>'
echo "PASS: release profiles"
