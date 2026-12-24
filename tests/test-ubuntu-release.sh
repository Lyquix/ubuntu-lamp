#!/usr/bin/env bash
# Version: 6.0.0
# Ubuntu release gate: proves the launcher rejects non-Ubuntu and releases below 24.04 before any download or
# install, accepts newer numeric releases >= 24.04 by resolving the newest effective-Ubuntu assets (with 24.04
# inherited), and keeps the per-release values in the versioned release profiles. The full 24.04 and 26.04 flows
# are exercised by test-lamp-flow.sh and test-lamp-flow-26.sh.
set -Eeuo pipefail
cd "$(dirname "$0")/.."
. tests/lib.sh

launcher=$(<lamp-ubuntu.sh)
release24=$(<scripts/lib/24.04/shared/release.sh)
release26=$(<scripts/lib/26.04/shared/release.sh)

# The launcher parses the release itself and validates it before anything is downloaded or sourced.
assert_contains "$launcher" 'OS_RELEASE=/etc/os-release'
assert_contains "$launcher" '[[ "$ID" == ubuntu && "$VERSION_ID" =~ ^[0-9]{2}\.[0-9]{2}$ ]]'
assert_contains "$launcher" 'ubuntu_release_effective'
assert_contains "$launcher" 'Unsupported Ubuntu release'
assert_contains "$launcher" 'This installer supports Ubuntu 24.04 and newer.'
assert_not_contains "$launcher" 'case "${ID:-}:${VERSION_ID:-}" in'
assert_not_contains "$launcher" 'PHP_VERSION=8.3'
assert_not_contains "$launcher" 'IMAGEMAGICK_POLICY=/etc'
assert_not_contains "$launcher" 'case "$UBUNTU_RELEASE"'

# Release-specific values live in the versioned release profiles, with 26.04 overriding only what differs.
assert_contains "$release24" 'UBUNTU_RELEASE=24.04'
assert_contains "$release24" 'UBUNTU_CODENAME=noble'
assert_contains "$release24" 'PHP_VERSION=8.3'
assert_contains "$release24" 'IMAGEMAGICK_POLICY=/etc/ImageMagick-6/policy.xml'
assert_contains "$release24" 'IMAGEMAGICK_TEMPLATE=imagemagick/policy.xml.tpl'
assert_contains "$release24" 'PQ_TLS_GROUPS='
assert_contains "$release24" 'TAILNET_UBUNTU_SUITE=noble'
assert_contains "$release26" '. "$_lyquix_release_dir/../../24.04/shared/release.sh"'
assert_contains "$release26" 'UBUNTU_RELEASE=26.04'
assert_contains "$release26" 'UBUNTU_CODENAME=resolute'
assert_contains "$release26" 'PHP_VERSION=8.5'
assert_contains "$release26" 'IMAGEMAGICK_POLICY=/etc/ImageMagick-7/policy.xml'
assert_contains "$release26" "PQ_TLS_GROUPS='SSLOpenSSLConfCmd Groups X25519MLKEM768:X25519:prime256v1:secp384r1'"
assert_contains "$release26" 'TAILNET_UBUNTU_SUITE=resolute'

# Build a tag archive fixture with 24.04 baseline assets and 26.04 overrides. The stub installer records the sourced
# release profile values, the launcher handoff variables and the resolved assets chosen for the host release.
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
fixture="$work/fixture/src/ubuntu-lamp-6.1.0"
mkdir -p "$fixture/scripts/lib/24.04/shared" "$fixture/scripts/lib/24.04/setup" \
  "$fixture/scripts/lib/26.04/shared" \
  "$fixture/scripts/sbin/24.04" "$fixture/templates/24.04/apache2" "$fixture/templates/26.04/apache2"
cp scripts/lib/24.04/shared/versioning.sh scripts/lib/24.04/shared/release.sh "$fixture/scripts/lib/24.04/shared/"
cp scripts/lib/26.04/shared/release.sh "$fixture/scripts/lib/26.04/shared/"
echo tpl24 >"$fixture/templates/24.04/apache2/a.tpl"
echo tpl26 >"$fixture/templates/26.04/apache2/a.tpl"
echo cmd >"$fixture/scripts/sbin/24.04/site-setup.sh"
cat >"$fixture/scripts/lib/24.04/shared/common.sh" <<'EOF'
trap_err() { exit 1; }
EOF
cat >"$fixture/scripts/lib/24.04/setup/main.sh" <<'EOF'
setup_main() {
  {
    printf 'release_var=%s\n' "$UBUNTU_RELEASE"
    printf 'codename=%s\n' "$UBUNTU_CODENAME"
    printf 'php=%s\n' "$PHP_VERSION"
    printf 'im_template=%s\n' "$IMAGEMAGICK_TEMPLATE"
    printf 'suite=%s\n' "$TAILNET_UBUNTU_SUITE"
    printf 'pq=%s\n' "$PQ_TLS_GROUPS"
    printf 'env_release=%s\n' "$LYQUIX_UBUNTU_RELEASE"
    printf 'env_version=%s\n' "$LYQUIX_SETUP_VERSION"
    while IFS=$'\t' read -r key src; do
      printf 'asset=%s source=%s\n' "$key" "$src"
    done < <(resolved_assets "$LYQUIX_ASSET_ROOT" "$LYQUIX_UBUNTU_RELEASE")
  } >>"$LOG"
}
EOF
bundle="$work/bundle.tar.gz"
tar -czf "$bundle" -C "$work/fixture/src" ubuntu-lamp-6.1.0

# Neutralize only the root guard and point the launcher at a fake os-release; the release validation itself is
# unchanged.
sed -e 's/^\[\[ \$EUID -eq 0 \]\] ||/true ||/' \
  -e "s#^OS_RELEASE=/etc/os-release#OS_RELEASE=$work/os-release#" lamp-ubuntu.sh >"$work/launcher.sh"
grep -q '^true ||' "$work/launcher.sh" || fail "could not neutralise the root check"

# run_case NAME ID VERSION PRETTY_NAME -> rc; leaves output in $case_dir/out, installer log in $case_dir/install.log
# and curl calls in $case_dir/curl.log.
run_case() {
  local name=$1 id=$2 version=$3 pretty=$4
  case_dir="$work/$name"
  mkdir -p "$case_dir/tmp"
  : >"$case_dir/install.log"
  : >"$case_dir/curl.log"
  printf 'ID=%s\nVERSION_ID="%s"\nPRETTY_NAME="%s"\n' "$id" "$version" "$pretty" >"$work/os-release"
  (
    cd "$case_dir"
    export LOG="$case_dir/install.log" CURL_LOG="$case_dir/curl.log" TMPDIR="$case_dir/tmp" BUNDLE="${bundle_override:-$bundle}"
    export TAGS_JSON="${tags_json:-[{\"name\":\"v6.1.0\"}]}"
    curl() {
      printf '%s\n' "$*" >>"$CURL_LOG"
      local out="" url=""
      while [[ $# -gt 0 ]]; do
        case "$1" in -o) out=$2; shift ;; -*) ;; *) url=$1 ;; esac
        shift
      done
      case "$url" in
        *api.github.com/repos/Lyquix/ubuntu-lamp/tags*)
          printf '%s\n' "$TAGS_JSON" >"$out" ;;
        *archive/refs/tags/*.tar.gz)
          cp "$BUNDLE" "$out" ;;
        *) return 1 ;;
      esac
    }
    set -- # the sourced launcher must not see this helper's arguments
    . "$work/launcher.sh"
  ) >"$case_dir/out" 2>&1
}

# Non-Ubuntu and releases below 24.04 stop before any download or install.
run_case old 22.04 22.04 'Ubuntu 22.04 LTS' && rc=0 || rc=$?
[[ $rc -ne 0 ]] || fail "Ubuntu 22.04 must be rejected"
assert_contains "$(<"$case_dir/out")" 'Unsupported Ubuntu release: Ubuntu 22.04 LTS'
assert_contains "$(<"$case_dir/out")" 'This installer supports Ubuntu 24.04 and newer.'
[[ ! -s "$case_dir/install.log" && ! -s "$case_dir/curl.log" ]] || fail "unsupported release downloaded or installed"

run_case nonubuntu debian 24.04 'Debian GNU/Linux 12' && rc=0 || rc=$?
[[ $rc -ne 0 ]] || fail "non-Ubuntu release must be rejected"
assert_contains "$(<"$case_dir/out")" 'Unsupported Ubuntu release: Debian GNU/Linux 12'
[[ ! -s "$case_dir/install.log" && ! -s "$case_dir/curl.log" ]] || fail "non-Ubuntu release downloaded or installed"

# A newer numeric release accepts the legacy 24.04 assets when it is below 26.04.
run_case new2410 ubuntu 25.10 'Ubuntu 25.10' && rc=0 || rc=$?
assert_eq 0 "$rc" "Ubuntu 25.10 launcher exit"
log2510=$(<"$case_dir/install.log")
assert_contains "$log2510" 'release_var=24.04'
assert_contains "$log2510" 'codename=noble'
assert_contains "$log2510" 'php=8.3'
assert_contains "$log2510" 'env_release=25.10'
assert_contains "$log2510" 'env_version=6.1.0'
grep -qE '^asset=templates/apache2/a\.tpl source=.*/templates/24\.04/apache2/a\.tpl$' <<<"$log2510" \
  || fail "25.10 did not resolve the 24.04 template"
assert_not_contains "$log2510" '26.04'

# A newer release inherits 26.04 overrides while keeping inherited 24.04 files.
run_case new2804 ubuntu 28.04 'Ubuntu 28.04' && rc=0 || rc=$?
assert_eq 0 "$rc" "Ubuntu 28.04 launcher exit"
log2804=$(<"$case_dir/install.log")
assert_contains "$log2804" 'release_var=26.04'
assert_contains "$log2804" 'codename=resolute'
assert_contains "$log2804" 'php=8.5'
assert_contains "$log2804" 'env_release=28.04'
assert_contains "$log2804" 'env_version=6.1.0'
grep -qE '^asset=templates/apache2/a\.tpl source=.*/templates/26\.04/apache2/a\.tpl$' <<<"$log2804" \
  || fail "28.04 did not resolve the 26.04 template override"
grep -qE '^asset=scripts/lib/shared/common\.sh source=.*/scripts/lib/24\.04/shared/common\.sh$' <<<"$log2804" \
  || fail "28.04 did not inherit the 24.04 library"

# I5: an empty or malformed tags response and an archive missing a required library both stop with a message.
tags_json='[]'
run_case notags ubuntu 24.04 'Ubuntu 24.04 LTS' && rc=0 || rc=$?
[[ $rc -ne 0 ]] || fail "empty tags response must fail"
assert_contains "$(<"$case_dir/out")" 'no valid vX.Y.Z release tag found'
[[ ! -s "$case_dir/install.log" ]] || fail "installer ran without a release tag"
tags_json='<html>rate limited</html>'
run_case badtags ubuntu 24.04 'Ubuntu 24.04 LTS' && rc=0 || rc=$?
[[ $rc -ne 0 ]] || fail "malformed tags response must fail"
assert_contains "$(<"$case_dir/out")" 'no valid vX.Y.Z release tag found'
unset tags_json
noinstaller="$work/noinstaller"
cp -a "$work/fixture" "$noinstaller"
rm "$noinstaller/src/ubuntu-lamp-6.1.0/scripts/lib/24.04/setup/main.sh"
tar -czf "$work/noinstaller.tar.gz" -C "$noinstaller/src" ubuntu-lamp-6.1.0
bundle_override="$work/noinstaller.tar.gz"
run_case noinstaller ubuntu 24.04 'Ubuntu 24.04 LTS' && rc=0 || rc=$?
[[ $rc -ne 0 ]] || fail "missing setup/main.sh must fail"
assert_contains "$(<"$case_dir/out")" 'release v6.1.0 has no scripts/lib/setup/main.sh for Ubuntu 24.04'
unset bundle_override

echo "PASS: Ubuntu release gate"
