#!/usr/bin/env bash
# Version: 6.0.0
# Tag-chain, archive and delta-runner suite for the update workflow in scripts/lib/24.04/update/main.sh and the thin
# scripts/sbin/24.04/site-update.sh entry point.
#
# The bootstrap is exercised with stubbed curl and local tag archives: tag discovery and chain selection,
# downgrade refusal, help/root/setup.env failures, archive URL and temporary-directory hygiene, archive and
# asset-tree validation, same-version drift runs, per-tag execution order with apt handoff, and the
# updates/<version>/update.sh check/apply runner (including failure stopping the chain without advancing
# SETUP_VERSION). No network or root is required; only the root guard and installed library directory are
# redirected for the sandbox.
set -Eeuo pipefail
cd "$(dirname "$0")/.."
. tests/lib.sh

REPO=$PWD
script_rel=scripts/sbin/24.04/site-update.sh
[[ -f "$script_rel" ]] || fail "missing $script_rel"
script_src=$(<"$script_rel")

# --- Static contract ----------------------------------------------------------------------------------------
assert_contains "$script_src" 'Version: 6.0.0'
assert_contains "$script_src" 'LYQUIX_ENTRYPOINT=1'
assert_contains "$script_src" 'update_main "$@"'
assert_contains "$script_src" 'shared/versioning.sh'
assert_contains "$script_src" 'update/main.sh'
assert_not_contains "$script_src" 'archive/refs/heads/master'

main_src=$(<scripts/lib/24.04/update/main.sh)
assert_contains "$main_src" 'Version: 6.0.0'
assert_contains "$main_src" 'Usage: site-update.sh [--dry-run] [-h|--help]'
for required in '--dry-run' 'update_discover_tags' 'update_semver_le' 'update_version_chain' \
  'update_run_delta' 'archive_download_tag' \
  'LYQUIX_UPDATE_ARCHIVE_ROOT' 'LYQUIX_UPDATE_TARGET_TAG' 'LYQUIX_UPDATE_FROM_TAG' 'LYQUIX_UPDATE_APT_DONE'; do
  assert_contains "$main_src" "$required"
done
assert_not_contains "$main_src" 'archive/refs/heads/master'

archive_src=$(<scripts/lib/24.04/shared/archive.sh)
for required in 'archive_select_versioning' 'archive_asset' 'archive_download_tag' 'tag_archive_url'; do
  assert_contains "$archive_src" "$required"
done
assert_not_contains "$archive_src" 'archive/refs/heads/master'

work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
me=$(id -un)
grp=$(id -gn)
export SETUP_ENV_OWNER="$me:$grp"
mkdir -p "$work/bin" "$work/archives" "$work/cases" "$work/os-release.d" 2>/dev/null || true
cat >"$work/os-release" <<'EOF'
ID=ubuntu
VERSION_ID="24.04"
PRETTY_NAME="Ubuntu 24.04 LTS"
EOF

# --- Stub curl executable (inherited by the bootstrap and the archives' update scripts) ---------------------
cat >"$work/bin/curl" <<'EOF'
#!/usr/bin/env bash
set -euo pipefail
printf '%s\n' "$*" >>"$CURL_LOG"
if [[ "${CURL_FAIL:-0}" == 1 ]]; then exit 1; fi
out=""
url=""
while [[ $# -gt 0 ]]; do
  case "$1" in
    -o) out=$2; shift ;;
    http://*|https://*) url=$1 ;;
  esac
  shift
done
emit() { if [[ -n "$out" ]]; then cat >"$out"; else cat; fi; }
case "$url" in
  *api.github.com/repos/Lyquix/ubuntu-lamp/tags*)
    emit <"$TAGS_FILE" ;;
  *archive/refs/tags/*.tar.gz)
    tagfile=${url##*/}
    tag=${tagfile%.tar.gz}
    if [[ "${BAD_ARCHIVE_FOR:-}" == "$tag" ]]; then
      printf 'not a tar archive\n' | emit
    else
      [[ -f "$ARCHIVE_DIR/$tagfile" ]] || exit 1
      emit <"$ARCHIVE_DIR/$tagfile"
    fi ;;
  *) exit 1 ;;
esac
EOF
chmod 755 "$work/bin/curl"

write_tags() { # write_tags FILE JSON
  printf '%s\n' "$2" >"$1"
}
write_tags "$work/tags.json" \
  '[{"name":"v6.0.0"},{"name":"v6"},{"name":"v6.1.0-rc1"},{"name":"6.1.0"},{"name":"v6.1.0"},{"name":"v6.2.0"}]'
write_tags "$work/tags-latest-610.json" \
  '[{"name":"v6.0.0"},{"name":"v6.1.0"},{"name":"v6.1.0-rc1"},{"name":"v6"}]'

write_setup_env() { # write_setup_env FILE VERSION
  local file=$1 version=$2
  (
    umask 077
    printf 'SETUP_VERSION=%s\nCONFIGURE_WORDPRESS=1\nMYSQL_MODE=local\nUSE_TAILNET=0\nDEPLOY_ENABLED=1\n' "$version" >"$file"
  )
  chmod 600 "$file"
}

make_runnable() { # make_runnable SRC DEST
  local src=$1 dest=$2
  cp "$src" "$dest"
  chmod 755 "$dest"
}
SITE_UPDATE="$work/site-update.sh"
make_runnable "$script_rel" "$SITE_UPDATE"
# Neutralized flat library copy used by CLI runs (the thin entrypoint resolves update/main.sh through LIB_DIR).
lib_copy="$work/lib-copy"
mkdir -p "$lib_copy"
cp -R scripts/lib/24.04/. "$lib_copy/"
sed -i 's/^\[\[ \$EUID -eq 0 \]\] ||/true ||/' "$lib_copy/update/main.sh"
grep -q '^true ||' "$lib_copy/update/main.sh" || fail "could not neutralise root check in update/main.sh"

new_case() { # new_case NAME -> prints directory
  local dir="$work/cases/$1"
  rm -rf "$dir"
  mkdir -p "$dir/tmp"
  : >"$dir/curl.log"
  : >"$dir/update.log"
  : >"$dir/delta.log"
  printf '%s\n' "$dir"
}

# run_script SCRIPT CASE_DIR [ENV=VAL...] -- [ARGS...]
# Runs a site-update script copy with the installed libs pointing at the checkout, a fake /etc/os-release, the
# per-case setup.env and private TMPDIR, and the stub curl on PATH. stdin is /dev/null so any accidental prompt
# fails instead of hanging (and proves --dry-run asks nothing).
run_script() {
  local script=$1 case_dir=$2
  shift 2
  local -a extra_env=()
  while [[ $# -gt 0 && "$1" != -- ]]; do
    extra_env+=("$1")
    shift
  done
  [[ $# -gt 0 && "$1" == -- ]] && shift
  local rc=0
  (
    cd "$REPO"
    env PATH="$work/bin:$PATH" \
      LIB_DIR="${RUN_LIB_DIR:-$lib_copy}" \
      SETUP_ENV_FILE="$case_dir/setup.env" \
      OS_RELEASE="$work/os-release" \
      SETUP_ENV_OWNER="$SETUP_ENV_OWNER" \
      TMPDIR="$case_dir/tmp" \
      CURL_LOG="$case_dir/curl.log" \
      TAGS_FILE="$work/tags.json" \
      ARCHIVE_DIR="$work/archives" \
      UPDATE_LOG="$case_dir/update.log" \
      DELTA_LOG="$case_dir/delta.log" \
      DELTA_MARKER="$case_dir/delta.marker" \
      "${extra_env[@]}" \
      bash "$script" "$@"
  ) < /dev/null >"$case_dir/out" 2>&1 || rc=$?
  return "$rc"
}

# --- Fixture archives ----------------------------------------------------------------------------------------
# Stub archive: carries a minimal valid versioned asset tree and a site-update.sh that records the internal
# environment, its own archive path, and the temp-dir mode. Each archive bakes its fixture tag into the log line.
make_stub_archive() { # make_stub_archive TAG [ARCHIVE_DIR]
  local tag=$1 archives_dir=${2:-$work/archives}
  local root_name="ubuntu-lamp-${tag#v}"
  local src="$work/build-stub-$tag"
  local root="$src/$root_name"
  rm -rf "$src"
  mkdir -p "$root/scripts/lib/24.04/shared" "$root/scripts/sbin/24.04" "$root/templates/24.04"
  cp scripts/lib/24.04/shared/versioning.sh "$root/scripts/lib/24.04/shared/"
  printf '# stub common\n' >"$root/scripts/lib/24.04/shared/common.sh"
  printf 'tpl\n' >"$root/templates/24.04/stub.tpl"
  cat >"$root/scripts/sbin/24.04/site-update.sh" <<EOF
#!/usr/bin/env bash
set -euo pipefail
root=\${LYQUIX_UPDATE_ARCHIVE_ROOT:?}
parent=\$(dirname "\$root")
printf 'fixture=$tag tag=%s from=%s apt=%s args=%s root=%s script=%s mode=%s\n' \\
  "\${LYQUIX_UPDATE_TARGET_TAG:-}" "\${LYQUIX_UPDATE_FROM_TAG:-}" "\${LYQUIX_UPDATE_APT_DONE:-}" \\
  "\$*" "\$root" "\$0" "\$(stat -c '%a' "\$parent")" >>"\$UPDATE_LOG"
if [[ "\${FAIL_TARGET:-}" == "\${LYQUIX_UPDATE_TARGET_TAG:-}" ]]; then exit 1; fi
EOF
  chmod 755 "$root/scripts/sbin/24.04/site-update.sh"
  mkdir -p "$archives_dir"
  tar -czf "$archives_dir/$tag.tar.gz" -C "$src" "$root_name"
}

# Real archive: carries the real site-update.sh plus the archive libraries, and a fixture delta script when
# requested. The delta logs its args and environment and writes DELTA_MARKER only on a successful --apply.
make_real_archive() { # make_real_archive TAG [WITH_DELTA=1] [ARCHIVE_DIR] [DELTA_MODE]
  local tag=$1 with_delta=${2:-1} archives_dir=${3:-$work/archives} delta_mode=${4:-755}
  local root_name="ubuntu-lamp-${tag#v}"
  local src="$work/build-real-$tag-$with_delta-$delta_mode"
  local root="$src/$root_name"
  rm -rf "$src"
  mkdir -p "$root/scripts/lib/24.04/shared" "$root/scripts/lib/24.04/setup" \
    "$root/scripts/lib/24.04/update" "$root/scripts/sbin/24.04" \
    "$root/templates/24.04" "$root/updates/${tag#v}"
  cp scripts/lib/24.04/shared/common.sh scripts/lib/24.04/shared/setupenv.sh \
    scripts/lib/24.04/shared/tags.sh scripts/lib/24.04/shared/versioning.sh \
    scripts/lib/24.04/shared/release.sh scripts/lib/24.04/shared/archive.sh \
    "$root/scripts/lib/24.04/shared/"
  cp scripts/lib/24.04/update/main.sh "$root/scripts/lib/24.04/update/main.sh"
  sed -i 's/^\[\[ \$EUID -eq 0 \]\] ||/true ||/' "$root/scripts/lib/24.04/update/main.sh"
  grep -q '^true ||' "$root/scripts/lib/24.04/update/main.sh" \
    || fail "could not neutralise root check in archive update/main.sh"
  printf 'tpl\n' >"$root/templates/24.04/stub.tpl"
  # The real updater refuses to apply an archive without the convergence pass, so every real archive ships a
  # stub of it (lock, apt prompt, check and apply are no-ops here; the delta runner is what these cases test).
  cat >"$root/scripts/lib/24.04/update/converge.sh" <<'EOF'
update_check_all() { return 0; }
update_apply_all() { return 0; }
update_acquire_lock() { return 0; }
update_release_lock() { return 0; }
update_prompt_apt() { return 0; }
EOF
  make_runnable "$script_rel" "$root/scripts/sbin/24.04/site-update.sh"
  if [[ "$with_delta" == 1 ]]; then
    cat >"$root/updates/${tag#v}/update.sh" <<'EOF'
#!/usr/bin/env bash
set -euo pipefail
printf 'delta tag=%s from=%s args=%s engine=%s apt=%s root=%s\n' \
  "${LYQUIX_UPDATE_TARGET_TAG:-}" "${LYQUIX_UPDATE_FROM_TAG:-}" "$*" \
  "${ENGINE_DRY_RUN:-}" "${LYQUIX_UPDATE_APT_DONE:-}" "${LYQUIX_UPDATE_ARCHIVE_ROOT:-}" >>"$DELTA_LOG"
if [[ "${DELTA_FAIL_VERSION:-}" == "${LYQUIX_UPDATE_TARGET_TAG#v}" ]]; then exit 1; fi
case "${1:-}" in
  --check) exit 0 ;;
  --apply)
    printf '%s applied\n' "${LYQUIX_UPDATE_TARGET_TAG#v}" >>"$DELTA_MARKER"
    exit 0 ;;
  *) exit 2 ;;
esac
EOF
    chmod "$delta_mode" "$root/updates/${tag#v}/update.sh"
  else
    rmdir "$root/updates/${tag#v}"
    rmdir "$root/updates"
  fi
  mkdir -p "$archives_dir"
  tar -czf "$archives_dir/$tag.tar.gz" -C "$src" "$root_name"
}

assert_temp_cleaned() { # assert_temp_cleaned CASE_DIR
  local dir=$1
  [[ -z "$(ls -A "$dir/tmp")" ]] || fail "temporary directories remain under $dir/tmp: $(ls -A "$dir/tmp" | tr '\n' ' ')"
}
assert_no_archive_roots() { # assert_no_archive_roots CASE_DIR
  local dir=$1 root
  while IFS= read -r root; do
    [[ -n "$root" ]] || continue
    [[ ! -e "$root" && ! -e "$(dirname "$root")" ]] || fail "archive temp path not removed: $root"
  done < <(sed -n 's/.* root=\([^ ]*\).*/\1/p' "$dir/update.log" "$dir/delta.log" 2>/dev/null || true)
}

# --- Function contract --------------------------------------------------------------------------------------
. scripts/lib/24.04/shared/common.sh
. scripts/lib/24.04/shared/tags.sh
. scripts/lib/24.04/update/main.sh

assert_exit_code 0 update_semver_le 6.2.0 6.10.0
assert_exit_code 0 update_semver_le 6.2.0 6.2.0
assert_exit_code 1 update_semver_le 6.10.0 6.2.0
assert_exit_code 1 update_semver_le 6.2.0 6.2
assert_exit_code 1 update_semver_le v6.10.0 v6.2.0

TAGS_JSON='[{"name":"v6.0.0"},{"name":"v6"},{"name":"v6.1.0-rc1"},{"name":"6.1.0"},{"name":"v6.1.0"},{"name":"v6.2.0"}]'
curl() { printf '%s\n' "$TAGS_JSON"; }
assert_eq $'v6.0.0\nv6.1.0\nv6.2.0' "$(update_discover_tags)" "malformed tags ignored and tags sorted"
curl() { return 1; }
if update_discover_tags >"$work/discover-fail.out" 2>&1; then fail "tag discovery failure must propagate"; fi
assert_contains "$(<"$work/discover-fail.out")" 'release tags'

UPDATE_TAGS=$'v6.0.0\nv6.1.0\nv6.2.0\nv6.10.0'
assert_eq $'6.1.0\n6.2.0\n6.10.0' "$(update_version_chain 6.0.0 v6.10.0)" "ascending version chain"
assert_eq '' "$(update_version_chain 6.10.0 v6.10.0)" "same-version chain is empty"
assert_exit_code 1 update_version_chain 6.10.0 v6.2.0 2>/dev/null
assert_exit_code 1 update_version_chain 6.0.0 v9.9.9 2>/dev/null
assert_exit_code 1 update_version_chain six v6.2.0 2>/dev/null
if update_version_chain 6.10.0 v6.2.0 >"$work/downgrade-home.out" 2>&1; then fail "downgrade must be refused"; fi
assert_contains "$(<"$work/downgrade-home.out")" 'downgrade'
if update_version_chain 6.0.0 v9.9.9 >"$work/unknown-home.out" 2>&1; then fail "unknown target must be refused"; fi
assert_contains "$(<"$work/unknown-home.out")" 'unknown target'

# --- CLI contract: help, unknown options, non-root, setup.env validation ------------------------------------
c=$(new_case help)
run_script "$script_rel" "$c" -- --help
assert_eq 0 "$?" "help exit code"
assert_contains "$(<"$c/out")" 'Usage: site-update.sh [--dry-run] [-h|--help]'
assert_contains "$(<"$c/out")" '--dry-run'
assert_contains "$(<"$c/out")" '--help'
[[ ! -s "$c/curl.log" ]] || fail "help queried the network"
[[ ! -s "$c/update.log" ]] || fail "help ran an updater"
c=$(new_case help-short)
run_script "$script_rel" "$c" -- -h
assert_eq 0 "$?" "-h exit code"
assert_contains "$(<"$c/out")" 'Usage: site-update.sh'

c=$(new_case unknown-option)
rc=0
run_script "$script_rel" "$c" -- --bogus || rc=$?
[[ $rc -ne 0 ]] || fail "unknown option must be rejected"
assert_contains "$(<"$c/out")" 'Unknown option'
[[ ! -s "$c/curl.log" ]] || fail "unknown option queried the network"

c=$(new_case nonroot)
write_setup_env "$c/setup.env" 6.0.0
if [[ ${EUID:-$(id -u)} -ne 0 ]]; then
  rc=0
  RUN_LIB_DIR="$REPO/scripts/lib/24.04" run_script "$script_rel" "$c" -- --dry-run || rc=$?
else
  # Running the suite as root: force only the root-guard branch to fail so the same error path is exercised.
  rootfail_lib="$work/lib-rootfail"
  mkdir -p "$rootfail_lib"
  cp -R scripts/lib/24.04/. "$rootfail_lib/"
  sed -i 's/^\[\[ \$EUID -eq 0 \]\] ||/false ||/' "$rootfail_lib/update/main.sh"
  grep -q '^false ||' "$rootfail_lib/update/main.sh" || fail "could not force root guard failure in update/main.sh"
  rc=0
  RUN_LIB_DIR="$rootfail_lib" run_script "$script_rel" "$c" -- --dry-run || rc=$?
fi
[[ $rc -ne 0 ]] || fail "non-root run must fail"
assert_contains "$(<"$c/out")" 'root'
[[ ! -s "$c/curl.log" ]] || fail "non-root run queried the network"
[[ ! -s "$c/update.log" ]] || fail "non-root run executed an updater"

c=$(new_case missing-env)
rc=0
run_script "$SITE_UPDATE" "$c" -- --dry-run || rc=$?
[[ $rc -ne 0 ]] || fail "missing setup.env must fail"
assert_contains "$(<"$c/out")" 'missing setup.env'
[[ ! -s "$c/curl.log" ]] || fail "missing setup.env should fail before tag discovery"

c=$(new_case invalid-env)
printf 'SETUP_VERSION=6.0.0\nCONFIGURE_WORDPRESS=yes\n' >"$c/setup.env"
chmod 600 "$c/setup.env"
rc=0
run_script "$SITE_UPDATE" "$c" -- --dry-run || rc=$?
[[ $rc -ne 0 ]] || fail "invalid setup.env must fail"
assert_contains "$(<"$c/out")" 'invalid setup.env'
[[ ! -s "$c/curl.log" ]] || fail "invalid setup.env should fail before tag discovery"

# --- Tag-chain, archive URL and temp-dir behaviour ----------------------------------------------------------
for tag in v6.0.0 v6.1.0 v6.2.0; do make_stub_archive "$tag"; done

c=$(new_case chain-dry-run)
write_setup_env "$c/setup.env" 6.0.0
run_script "$SITE_UPDATE" "$c" -- --dry-run
assert_eq 0 "$?" "chain dry-run exit"
out=$(<"$c/out")
assert_contains "$out" 'Target release tag: v6.2.0'
assert_contains "$out" '6.1.0 6.2.0'
curl_log=$(<"$c/curl.log")
assert_contains "$curl_log" 'https://api.github.com/repos/Lyquix/ubuntu-lamp/tags?per_page=100'
assert_contains "$curl_log" 'https://github.com/Lyquix/ubuntu-lamp/archive/refs/tags/v6.1.0.tar.gz'
assert_contains "$curl_log" 'https://github.com/Lyquix/ubuntu-lamp/archive/refs/tags/v6.2.0.tar.gz'
assert_not_contains "$curl_log" 'archive/refs/tags/v6.0.0.tar.gz'
assert_not_contains "$curl_log" 'archive/refs/tags/v6.tar.gz'
assert_not_contains "$curl_log" 'rc1'
update_log=$(<"$c/update.log")
line1=$(sed -n '1p' <<<"$update_log")
line2=$(sed -n '2p' <<<"$update_log")
assert_contains "$line1" 'fixture=v6.1.0 tag=v6.1.0 from=v6.0.0'
assert_contains "$line1" 'args=--dry-run'
assert_contains "$line1" 'mode=700'
assert_contains "$line1" 'script='
assert_contains "$line1" '/ubuntu-lamp-6.1.0/scripts/sbin/24.04/site-update.sh'
assert_contains "$line2" 'fixture=v6.2.0 tag=v6.2.0 from=v6.1.0'
assert_contains "$line2" 'args=--dry-run'
assert_contains "$line2" '/ubuntu-lamp-6.2.0/scripts/sbin/24.04/site-update.sh'
assert_eq 2 "$(wc -l <"$c/update.log")" "one updater invocation per chain step"
assert_temp_cleaned "$c"
assert_no_archive_roots "$c"

# Same version as newest tag: still download and run that tag's updater for drift check, with no delta.
c=$(new_case same-version-dry-run)
write_setup_env "$c/setup.env" 6.2.0
run_script "$SITE_UPDATE" "$c" -- --dry-run
assert_eq 0 "$?" "same-version dry-run exit"
assert_contains "$(<"$c/curl.log")" 'https://github.com/Lyquix/ubuntu-lamp/archive/refs/tags/v6.2.0.tar.gz'
assert_contains "$(<"$c/update.log")" 'fixture=v6.2.0 tag=v6.2.0 from=v6.2.0 apt= args=--dry-run'
assert_eq 1 "$(wc -l <"$c/update.log")" "same-version updater invoked once"
assert_temp_cleaned "$c"

# Current version beyond the newest tag (downgrade) is refused before any archive download.
c=$(new_case downgrade)
write_setup_env "$c/setup.env" 6.3.0
rc=0
run_script "$SITE_UPDATE" "$c" -- --dry-run || rc=$?
[[ $rc -ne 0 ]] || fail "downgrade must fail"
assert_contains "$(<"$c/out")" 'downgrade'
assert_not_contains "$(<"$c/curl.log")" 'archive/refs/tags/'
[[ ! -s "$c/update.log" ]] || fail "downgrade ran an updater"

# A malformed-only tag response is refused without any archive download.
c=$(new_case malformed-tags)
write_setup_env "$c/setup.env" 6.0.0
alt_tags="$work/tags-malformed.json"
write_tags "$alt_tags" '[{"name":"v6"},{"name":"6.1.0"},{"name":"v6.1.0-rc1"}]'
rc=0
run_script "$SITE_UPDATE" "$c" "TAGS_FILE=$alt_tags" -- --dry-run || rc=$?
[[ $rc -ne 0 ]] || fail "malformed-only tags must fail"
assert_not_contains "$(<"$c/curl.log")" 'archive/refs/tags/'
[[ ! -s "$c/update.log" ]] || fail "malformed-only tags ran an updater"

# Invalid archive aborts before any delta/updater and cleans its temp dir.
c=$(new_case invalid-archive)
write_setup_env "$c/setup.env" 6.0.0
rc=0
run_script "$SITE_UPDATE" "$c" "BAD_ARCHIVE_FOR=v6.1.0" -- --dry-run || rc=$?
[[ $rc -ne 0 ]] || fail "invalid archive must fail"
assert_contains "$(<"$c/out")" 'extract'
[[ ! -s "$c/update.log" ]] || fail "invalid archive ran an updater"
assert_temp_cleaned "$c"

# Missing versioned asset tree aborts before any delta/updater.
badarch="$work/archives-bad-tree"
rm -rf "$work/build-bad-tree" "$badarch"
mkdir -p "$work/build-bad-tree/ubuntu-lamp-6.1.0" "$badarch"
printf 'no tree\n' >"$work/build-bad-tree/ubuntu-lamp-6.1.0/README"
tar -czf "$badarch/v6.1.0.tar.gz" -C "$work/build-bad-tree" ubuntu-lamp-6.1.0
c=$(new_case missing-tree)
write_setup_env "$c/setup.env" 6.0.0
rc=0
run_script "$SITE_UPDATE" "$c" "ARCHIVE_DIR=$badarch" -- --dry-run || rc=$?
[[ $rc -ne 0 ]] || fail "archive without versioned tree must fail"
assert_contains "$(<"$c/out")" 'versioned asset'
[[ ! -s "$c/update.log" ]] || fail "missing-tree archive ran an updater"
assert_temp_cleaned "$c"

# Archive root must be the ubuntu-lamp-X.Y.Z directory matching the tag.
badroot="$work/archives-bad-root"
rm -rf "$work/build-bad-root" "$badroot"
root_src="$work/build-stub-v6.1.0"
mkdir -p "$work/build-bad-root" "$badroot"
cp -r "$root_src/ubuntu-lamp-6.1.0" "$work/build-bad-root/ubuntu-lamp-9.9.9"
tar -czf "$badroot/v6.1.0.tar.gz" -C "$work/build-bad-root" ubuntu-lamp-9.9.9
c=$(new_case wrong-root)
write_setup_env "$c/setup.env" 6.0.0
rc=0
run_script "$SITE_UPDATE" "$c" "ARCHIVE_DIR=$badroot" -- --dry-run || rc=$?
[[ $rc -ne 0 ]] || fail "archive with wrong root must fail"
assert_contains "$(<"$c/out")" 'archive root'
[[ ! -s "$c/update.log" ]] || fail "wrong-root archive ran an updater"
assert_temp_cleaned "$c"

# --- Chain re-exec/child boundary and apt-done handoff ------------------------------------------------------
c=$(new_case chain-apply)
write_setup_env "$c/setup.env" 6.0.0
run_script "$SITE_UPDATE" "$c" --
assert_eq 0 "$?" "chain apply exit"
update_log=$(<"$c/update.log")
assert_eq 2 "$(wc -l <<<"$update_log")" "apply chain invoked each tag"
line1=$(sed -n '1p' <<<"$update_log")
line2=$(sed -n '2p' <<<"$update_log")
assert_contains "$line1" 'fixture=v6.1.0 tag=v6.1.0 from=v6.0.0'
assert_contains "$line1" 'fixture=v6.1.0'
assert_not_contains "$line1" 'args=--dry-run'
assert_contains "$line2" 'fixture=v6.2.0 tag=v6.2.0 from=v6.1.0'
# Legacy minimal archives have no convergence updater and never prompted/ran apt, so the parent must not
# hand off the apt-done flag and suppress apt in a later step.
assert_not_contains "$line2" 'apt=1'
assert_contains "$line2" 'apt= args='
assert_not_contains "$line2" 'args=--dry-run'
assert_temp_cleaned "$c"
assert_no_archive_roots "$c"

# An incoming apt-done flag is passed to every re-exec/child step, including the first.
c=$(new_case chain-apt-done)
write_setup_env "$c/setup.env" 6.0.0
run_script "$SITE_UPDATE" "$c" "LYQUIX_UPDATE_APT_DONE=1" --
assert_eq 0 "$?" "chain apply with apt flag exit"
assert_eq 2 "$(grep -c 'apt=1' "$c/update.log")" "apt-done flag passed to every step"
assert_temp_cleaned "$c"

# --- Delta runner with real archive updater and updates/<version>/update.sh ---------------------------------
make_real_archive v6.1.0 1
make_real_archive v6.2.0 1

# Dry-run: delta --check only, ENGINE_DRY_RUN=1, no setup.env or marker mutation.
c=$(new_case delta-dry-run)
write_setup_env "$c/setup.env" 6.0.0
before_env=$(sha256sum "$c/setup.env")
run_script "$SITE_UPDATE" "$c" -- --dry-run
assert_eq 0 "$?" "delta dry-run exit"
delta_log=$(<"$c/delta.log")
assert_eq 2 "$(wc -l <<<"$delta_log")" "dry-run ran delta check for each chain step"
assert_contains "$delta_log" 'tag=v6.1.0 from=v6.0.0 args=--check engine=1'
assert_contains "$delta_log" 'tag=v6.2.0 from=v6.1.0 args=--check engine=1'
assert_not_contains "$delta_log" 'args=--apply'
[[ ! -e "$c/delta.marker" ]] || fail "delta dry-run applied changes"
assert_eq "$before_env" "$(sha256sum "$c/setup.env")" "dry-run changed setup.env"
assert_temp_cleaned "$c"
assert_no_archive_roots "$c"

# Apply: delta --apply, versions advance in order, options preserved, temp cleaned.
c=$(new_case delta-apply)
write_setup_env "$c/setup.env" 6.0.0
run_script "$SITE_UPDATE" "$c" --
assert_eq 0 "$?" "delta apply exit"
delta_log=$(<"$c/delta.log")
assert_eq 4 "$(wc -l <<<"$delta_log")" "apply ran delta check then apply for each chain step"
delta_log=$(grep -- 'args=--apply' <<<"$delta_log")
line1=$(sed -n '1p' <<<"$delta_log")
line2=$(sed -n '2p' <<<"$delta_log")
assert_contains "$line1" 'tag=v6.1.0 from=v6.0.0 args=--apply engine=0'
assert_contains "$line2" 'tag=v6.2.0 from=v6.1.0 args=--apply engine=0'
assert_eq $'6.1.0 applied\n6.2.0 applied' "$(<"$c/delta.marker")" "delta apply order"
assert_eq 'SETUP_VERSION=6.2.0' "$(sed -n '1p' "$c/setup.env")"
assert_contains "$(<"$c/setup.env")" 'CONFIGURE_WORDPRESS=1'
assert_contains "$(<"$c/setup.env")" 'MYSQL_MODE=local'
assert_contains "$(<"$c/setup.env")" 'USE_TAILNET=0'
assert_contains "$(<"$c/setup.env")" 'DEPLOY_ENABLED=1'
assert_file_mode "$c/setup.env" 600
assert_temp_cleaned "$c"
assert_no_archive_roots "$c"

# A failing delta in dry-run stops the chain and does not touch setup.env.
c=$(new_case delta-check-fail)
write_setup_env "$c/setup.env" 6.0.0
before_env=$(sha256sum "$c/setup.env")
rc=0
run_script "$SITE_UPDATE" "$c" "DELTA_FAIL_VERSION=6.1.0" -- --dry-run || rc=$?
[[ $rc -ne 0 ]] || fail "failing delta check must stop the chain"
assert_contains "$(<"$c/out")" 'delta'
assert_eq "$before_env" "$(sha256sum "$c/setup.env")" "failed check changed setup.env"
assert_eq 1 "$(wc -l <"$c/delta.log")" "failing check must stop chain"
assert_temp_cleaned "$c"

# A failing delta apply stops the chain before SETUP_VERSION advances (first step).
c=$(new_case delta-apply-fail-first)
write_setup_env "$c/setup.env" 6.0.0
before_env=$(<"$c/setup.env")
rc=0
run_script "$SITE_UPDATE" "$c" "DELTA_FAIL_VERSION=6.1.0" -- || rc=$?
[[ $rc -ne 0 ]] || fail "failing delta apply must stop the chain"
assert_contains "$(<"$c/out")" 'delta'
assert_eq 'SETUP_VERSION=6.0.0' "$(sed -n '1p' "$c/setup.env")" "failed delta advanced setup version"
assert_eq "$before_env" "$(<"$c/setup.env")" "failed delta changed setup.env"
[[ ! -e "$c/delta.marker" ]] || fail "failed delta applied a marker"
assert_eq 1 "$(wc -l <"$c/delta.log")" "chain continued after failed first delta"
assert_temp_cleaned "$c"

# A failing delta in a later step leaves the earlier version recorded and never invokes the next tag.
c=$(new_case delta-apply-fail-second)
write_setup_env "$c/setup.env" 6.0.0
rc=0
run_script "$SITE_UPDATE" "$c" "DELTA_FAIL_VERSION=6.2.0" -- || rc=$?
[[ $rc -ne 0 ]] || fail "failing second delta must stop the chain"
assert_eq 'SETUP_VERSION=6.1.0' "$(sed -n '1p' "$c/setup.env")" "partial chain version marker"
assert_eq '6.1.0 applied' "$(<"$c/delta.marker")" "second delta must not apply"
assert_eq 3 "$(wc -l <"$c/delta.log")" "second delta invoked in order (6.1.0 check+apply, 6.2.0 check fails)"
assert_temp_cleaned "$c"

# Missing update.sh is optional: no delta runs for that version, apply still advances.
mixed="$work/archives-mixed"
make_real_archive v6.1.0 0 "$mixed"
make_real_archive v6.2.0 1 "$mixed"
c=$(new_case delta-optional)
write_setup_env "$c/setup.env" 6.0.0
run_script "$SITE_UPDATE" "$c" "ARCHIVE_DIR=$mixed" --
assert_eq 0 "$?" "apply without delta script exit"
assert_eq 2 "$(wc -l <"$c/delta.log")" "only version with delta ran it (check and apply)"
assert_eq 1 "$(grep -c -- 'args=--apply' "$c/delta.log")" "only version with delta applied it"
assert_contains "$(<"$c/delta.log")" 'tag=v6.2.0 from=v6.1.0 args=--apply'
assert_eq 'SETUP_VERSION=6.2.0' "$(sed -n '1p' "$c/setup.env")"

# A present but non-executable update.sh is rejected before running it.
noexec="$work/archives-noexec"
make_real_archive v6.1.0 1 "$noexec" 644
c=$(new_case delta-noexec)
write_setup_env "$c/setup.env" 6.0.0
rc=0
run_script "$SITE_UPDATE" "$c" "ARCHIVE_DIR=$noexec" "TAGS_FILE=$work/tags-latest-610.json" -- || rc=$?
[[ $rc -ne 0 ]] || fail "non-executable delta must fail"
assert_contains "$(<"$c/out")" 'not executable'
assert_eq 'SETUP_VERSION=6.0.0' "$(sed -n '1p' "$c/setup.env")" "non-executable delta advanced version"
[[ ! -s "$c/delta.log" ]] || fail "non-executable delta was executed"
assert_temp_cleaned "$c"

# M7: an archive without update/converge.sh is refused on apply (no lock, confirmation or rollback), before its
# delta runs; a dry run still reports it.
noconv="$work/archives-noconv"
make_real_archive v6.1.0 1 "$noconv"
for t in v6.1.0; do
  tar -xzf "$noconv/$t.tar.gz" -C "$work"
  rm -f "$work/ubuntu-lamp-${t#v}/scripts/lib/24.04/update/converge.sh"
  tar -czf "$noconv/$t.tar.gz" -C "$work" "ubuntu-lamp-${t#v}"
  rm -rf "$work/ubuntu-lamp-${t#v}"
done
c=$(new_case no-convergence-apply)
write_setup_env "$c/setup.env" 6.0.0
rc=0
run_script "$SITE_UPDATE" "$c" "ARCHIVE_DIR=$noconv" "TAGS_FILE=$work/tags-latest-610.json" -- || rc=$?
[[ $rc -ne 0 ]] || fail "archive without converge.sh must be refused on apply"
assert_contains "$(<"$c/out")" 'release v6.1.0 archive has no update/converge.sh; refusing to apply it'
[[ ! -e "$c/delta.marker" && ! -s "$c/delta.log" ]] || fail "delta ran for an archive without convergence support"
assert_eq 'SETUP_VERSION=6.0.0' "$(sed -n '1p' "$c/setup.env")" "refused archive advanced setup.env"
assert_temp_cleaned "$c"
c=$(new_case no-convergence-dry-run)
write_setup_env "$c/setup.env" 6.0.0
run_script "$SITE_UPDATE" "$c" "ARCHIVE_DIR=$noconv" "TAGS_FILE=$work/tags-latest-610.json" -- --dry-run
assert_eq 0 "$?" "dry run of an archive without converge.sh"
assert_contains "$(<"$c/out")" 'skipping convergence checks'

echo "PASS: site update chain"
