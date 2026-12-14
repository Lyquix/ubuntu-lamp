#!/usr/bin/env bash
# Version: 6.0.0
# Ubuntu release gate: proves the installer accepts only 24.04 and 26.04, rejects other releases before the welcome
# prompt or asset download, and keeps the release differences in one profile block. The full 24.04 and 26.04 paths
# are exercised by test-lamp-flow.sh and test-lamp-flow-26.sh.
set -Eeuo pipefail
cd "$(dirname "$0")/.."
. tests/lib.sh

script=$(<lamp-ubuntu.sh)

# One profile, two supported releases. The values below are the contract the rest of the installer consumes.
assert_contains "$script" 'case "${ID:-}:${VERSION_ID:-}" in'
assert_contains "$script" 'ubuntu:24.04)'
assert_contains "$script" 'UBUNTU_CODENAME=noble'
assert_contains "$script" 'PHP_VERSION=8.3'
assert_contains "$script" 'IMAGEMAGICK_POLICY=/etc/ImageMagick-6/policy.xml'
assert_contains "$script" 'IMAGEMAGICK_TEMPLATE=policy-6.xml.tpl'
assert_contains "$script" 'ubuntu:26.04)'
assert_contains "$script" 'UBUNTU_CODENAME=resolute'
assert_contains "$script" 'PHP_VERSION=8.5'
assert_contains "$script" 'IMAGEMAGICK_POLICY=/etc/ImageMagick-7/policy.xml'
assert_contains "$script" 'IMAGEMAGICK_TEMPLATE=policy-7.xml.tpl'
assert_contains "$script" "PQ_TLS_GROUPS='SSLOpenSSLConfCmd Groups X25519MLKEM768:X25519:prime256v1:secp384r1'"
assert_contains "$script" 'Unsupported Ubuntu release'
assert_contains "$script" 'This installer supports Ubuntu 24.04 and 26.04.'

# Run the real preflight with a fake /etc/os-release. The root check is neutralized and the os-release path is
# retargeted, but the profile code itself is unchanged. An unsupported release must stop before the welcome prompt
# and before the bootstrap download.
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
sed -e 's/^if \[\[ \$EUID -ne 0 \]\]; then$/if false; then/' \
  -e "s#/etc/os-release#$work/os-release#g" lamp-ubuntu.sh >"$work/lamp-ubuntu.sh"
grep -q '^if false; then$' "$work/lamp-ubuntu.sh" || fail "could not neutralise the root check"
printf 'ID=ubuntu\nVERSION_ID="25.10"\nVERSION_CODENAME=questing\nPRETTY_NAME="Ubuntu 25.10"\n' >"$work/os-release"
out=$(bash "$work/lamp-ubuntu.sh" </dev/null 2>&1) && rc=0 || rc=$?
assert_eq 1 "$rc" "unsupported release exit code"
assert_contains "$out" 'Unsupported Ubuntu release: Ubuntu 25.10'
assert_contains "$out" 'This installer supports Ubuntu 24.04 and 26.04.'
assert_not_contains "$out" 'Lyquix LAMP server setup'
assert_not_contains "$out" 'bundle.tar.gz'

echo "PASS: Ubuntu release gate"
