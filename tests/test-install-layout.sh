#!/usr/bin/env bash
# Version: 6.0.0
# Proves the installer is standalone-only: lamp-ubuntu.sh always stages assets from the master archive,
# installs them root-owned outside /srv/www, and aborts cleanly when the bundle cannot be downloaded, is not an
# archive, or lacks an asset directory.
#
# Needs: bash and tar. The bootstrap block is extracted and run with curl/install stubbed, so nothing touches the
# real system and no root is required.
set -Eeuo pipefail
cd "$(dirname "$0")/.."
. tests/lib.sh

# Read the installer once; every static assertion below inspects this text instead of executing the script.
script=$(<lamp-ubuntu.sh)

# Production mode is standalone only: assets always come from the master archive, and the destination variables
# are set before anything is installed.
assert_not_contains "$script" 'if [[ -r "$SCRIPT_DIR/scripts/lib/common.sh"'
assert_not_contains "$script" 'LYQUIX_ASSET_ROOT'
assert_contains "$script" 'LIB_DIR=/usr/local/lib/lyquix'
assert_contains "$script" 'SBIN_DIR=/usr/local/sbin'
assert_contains "$script" 'TEMPLATE_DIR="$LIB_DIR/templates"'
assert_contains "$script" 'for asset in "$ASSET_ROOT"/scripts/lib/*; do'
assert_contains "$script" 'for asset in "$ASSET_ROOT"/scripts/sbin/*; do'
assert_contains "$script" 'find "$ASSET_ROOT/templates" -type f -print0'
assert_contains "$script" '. "$ASSET_ROOT/scripts/lib/common.sh"'
assert_contains "$script" 'trap trap_err ERR'
assert_contains "$script" 'https://github.com/Lyquix/ubuntu-lamp/archive/refs/heads/master.tar.gz'
assert_contains "$script" 'ASSET_ROOT="$ASSET_DIR/ubuntu-lamp-master"'
# The archive check also requires the library that is sourced next.
assert_contains "$script" '[[ -d "$1/scripts/lib" && -d "$1/scripts/sbin" && -d "$1/templates" && -f "$1/scripts/lib/common.sh" && -r "$1/scripts/lib/common.sh" ]]'
assert_eq 1 "$(grep -c 'asset_root_ok "$ASSET_ROOT" ||' lamp-ubuntu.sh)" "the archive is validated"

# The assets intentionally track the tip of master: no release tags, pinned refs, bundle manifest or hard-coded
# checksum may creep back in, or the bundle the behavioural checks below exercise is no longer the one shipped.
assert_not_contains "$script" 'LYQUIX_REF'
assert_not_contains "$script" 'LYQUIX_LAMP_SHA256'
assert_not_contains "$script" 'SHA256SUMS'
assert_not_contains "$script" 'Lyquix/ubuntu-lamp/releases'
assert_not_contains "$script" 'LYQUIX_BUNDLE_CLEANUP'
assert_not_contains "$script" 'raw.githubusercontent.com/Lyquix/ubuntu-lamp'

# Installed assets live under /usr/local, not in a document root: the library, PHP helpers and templates are
# 0644 data, while the sbin utilities are 0750 so only root can execute them. The three loops install every file
# in each asset directory, so a helper added later cannot be silently left out of a standalone install.
assert_contains "$script" 'install -d -m 755 -o root -g root "$LIB_DIR" "$TEMPLATE_DIR" "$SBIN_DIR"'
assert_contains "$script" 'install_asset "$asset" "$LIB_DIR/$(basename "$asset")" 0644'
assert_contains "$script" 'install_asset "$asset" "$SBIN_DIR/$(basename "$asset")" 0750'
assert_contains "$script" 'install_asset "$asset" "$TEMPLATE_DIR/$rel" 0644'
assert_contains "$script" '  - /usr/local/lib/lyquix/wp-cli-bootstrap.php'

# Root-run utilities and PHP helpers must never live under /srv/www or be fetched from raw.githubusercontent at
# run time: either would put executable code in a web-served tree or make the install depend on a second download.
for utility in site-setup.sh secrets-update.sh file-permissions.sh daily-backup.sh certbot-renew.sh apache-bad-bot-blocker.sh wp-cli-bootstrap.php; do
  assert_not_contains "$script" "/srv/www/$utility"
  assert_not_contains "$script" "raw.githubusercontent.com/Lyquix/ubuntu-lamp/master/$utility"
done

# The installer must never chown these utilities to www-data; a web-writable script executed by root is a
# privilege escalation path.
if grep -nE 'chown +www-data(:www-data)? +/srv/www/[a-z-]+\.(sh|php)' lamp-ubuntu.sh; then
  fail "root-run utility chowned to www-data under /srv/www"
fi

# The local checkout must actually contain every file the installer copies; a missing asset would only show up
# on a fresh machine, where the download fallback would silently mask the gap.
for asset in scripts/sbin/site-setup.sh scripts/sbin/secrets-update.sh scripts/sbin/file-permissions.sh \
  scripts/sbin/daily-backup.sh scripts/sbin/certbot-renew.sh scripts/sbin/apache-bad-bot-blocker.sh scripts/sbin/wp-cron.sh \
  scripts/sbin/site-sync.sh \
  scripts/lib/common.sh scripts/lib/tailnet.sh scripts/lib/firewall.sh scripts/lib/wp-cli-bootstrap.php scripts/lib/wp-cron-detect.php; do
  [[ -f "$asset" ]] || fail "missing asset: $asset"
done
find templates -type f | grep -q . || fail "missing templates"

# Syntax-check the installer and every shipped shell asset before relying on any of them.
assert_exit_code 0 bash -n lamp-ubuntu.sh
for script_file in scripts/sbin/*.sh scripts/lib/*.sh; do
  assert_exit_code 0 bash -n "$script_file"
done

# Every install in the bootstrap section must set both owner and group: inheriting the caller's identity would
# leave root-run files owned by whoever launched the script (or by www-data after a sudo -u mistake).
if sed -n '/^ASSET_DIR=/,/^DIVIDER=/p' lamp-ubuntu.sh | grep -E '^ *install -m [0-9]+ '; then
  fail "raw install in the bootstrap; use install_asset"
fi
assert_contains "$(<scripts/lib/common.sh)" 'local src=$1 dest=$2 mode=$3 owner=${4:-root} group=${5:-root}'
assert_contains "$(<scripts/lib/common.sh)" 'install -D -m "$mode" -o "$owner" -g "$group" "$src" "$dest"'

# Generated setup files contain secrets (DB passwords, salts, webhook tokens); the web user must not be able to
# read or replace them, even recursively.
if grep -nE 'chown +(-R +)?www-data(:www-data)? +\$SETUP_DIR' lamp-ubuntu.sh; then
  fail "generated setup files chowned to www-data"
fi

# Behavioural checks of the bootstrap block with stubbed externals. The block is cut out of the installer and run
# in a temp directory so the real download/extract/install path is exercised without root or network.
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
sed -n '/^ASSET_DIR=/,/^DIVIDER=/p' lamp-ubuntu.sh | sed '$d' >"$work/block.sh"

# Build a tarball shaped like the GitHub master archive: the asset root is ubuntu-lamp-master/, so the installer's
# ASSET_ROOT="$ASSET_DIR/ubuntu-lamp-master" check has something real to find. "missing-lib" omits the whole
# scripts/lib directory to prove the layout check rejects a bundle that has the other asset directories.
make_bundle() { # make_bundle DIR [missing-lib|missing-common]
  local root="$1/ubuntu-lamp-master"
  mkdir -p "$root/scripts/sbin" "$root/templates"
  if [[ "${2:-}" == missing-common ]]; then
    mkdir -p "$root/scripts/lib"; echo '<?php' >"$root/scripts/lib/wp-cron-detect.php"
  elif [[ "${2:-}" != missing-lib ]]; then
    mkdir -p "$root/scripts/lib"
    printf '%s\n' 'trap_err() { exit 1; }' 'install_asset() { install -D -m "$3" -o "${4:-root}" -g "${5:-root}" "$1" "$2"; }' 'echo sourced >>"$LOG.sourced"' >"$root/scripts/lib/common.sh"
  fi
  mkdir -p "$root/templates/apache2"
  echo template >"$root/templates/a.tpl"
  echo template >"$root/templates/apache2/a.tpl"
  echo command >"$root/scripts/sbin/site-setup.sh"
  tar -czf "$1/bundle.tar.gz" -C "$1" ubuntu-lamp-master
}

# Run the extracted block with curl and install stubbed; the stubs only record their argv, so the caller can
# inspect what would have been downloaded and installed. MODE simulates the three download failure classes:
# dlfail (network error), badarchive (a response that is not a tar file) and ok (success). A sourced common.sh
# leaves a marker, which proves the block only sources from a validated asset root.
run_block() { # run_block DIR MODE -> rc; logs in DIR/install.log, .curl, .sourced
  local dir=$1 mode=$2
  rm -f "$dir/install.log"*; : >"$dir/install.log"
  mkdir -p "$dir/sandbox"
  cp "$work/block.sh" "$dir/sandbox/run.sh"
  (
    cd "$dir"
    export LOG="$dir/install.log" BUNDLE="$dir/bundle.tar.gz" MODE="$mode"
    curl() {
      printf '%s\n' "$*" >>"$LOG.curl"
      [[ "$MODE" != dlfail ]] || return 1
      local out=""
      while [[ $# -gt 0 ]]; do [[ "$1" == -o ]] && out=$2; shift; done
      if [[ "$MODE" == badarchive ]]; then printf 'not a tar archive\n' >"$out"; else cp "$BUNDLE" "$out"; fi
    }
    install() { printf '%s\n' "$*" >>"$LOG"; }
    export -f curl install
    . ./sandbox/run.sh
  ) >/dev/null 2>&1
}

# Assemble one bundle and run the block against it, leaving the scenario directory in $scenario_dir so the
# assertions can read the recorded logs. Each scenario gets its own directory to keep the runs independent.
scenario() { # scenario NAME BUNDLE_MODE MODE
  local dir="$work/$1"
  make_bundle "$dir" "$2"
  run_block "$dir" "$3" && rc=0 || rc=$?
  scenario_dir=$dir
}

# Happy path: the library keeps its readable 0644 mode, the utility its root-only 0750 mode, the downloaded
# common.sh is sourced, and the installer uses the master archive rather than a pinned ref.
scenario good none ok
assert_eq 0 "$rc" "good bundle exit"
grep -q -- '-D -m 0644 -o root -g root .*scripts/lib/common.sh /usr/local/lib/lyquix/common.sh' "$scenario_dir/install.log" \
  || fail "good bundle did not install the library"
grep -q -- '-D -m 0750 -o root -g root .*scripts/sbin/site-setup.sh /usr/local/sbin/site-setup.sh' "$scenario_dir/install.log" \
  || fail "good bundle did not install the utilities"
grep -q -- '-D -m 0644 -o root -g root .*templates/apache2/a.tpl /usr/local/lib/lyquix/templates/apache2/a.tpl' "$scenario_dir/install.log" \
  || fail "good bundle did not preserve the template subdirectory"
[[ -s "$scenario_dir/install.log.sourced" ]] || fail "bundled common.sh was not sourced"
grep -q 'archive/refs/heads/master.tar.gz' "$scenario_dir/install.log.curl" || fail "latest master archive URL not used"
# The extraction directory is recovered from the curl -o argument: it must be gone afterwards, or every install
# would leave a root-owned copy of the bundle (and its secrets-handling code) behind in /tmp.
bundle_dir=$(sed -n 's#.* -o \(/tmp/lyquix\.[A-Za-z0-9]*\)/bundle\.tar\.gz.*#\1#p' "$scenario_dir/install.log.curl")
[[ -n "$bundle_dir" && ! -e "$bundle_dir" ]] || fail "temporary bundle directory was not removed: $bundle_dir"

# A structurally valid archive that lacks scripts/lib must be rejected before anything is installed or sourced;
# otherwise a partial checkout would run with the wrong (or no) shared helpers.
scenario missinglib missing-lib ok
[[ $rc -ne 0 ]] || fail "a bundle without scripts/lib must abort"
[[ ! -s "$scenario_dir/install.log" ]] || fail "install ran without scripts/lib"
[[ ! -e "$scenario_dir/install.log.sourced" ]] || fail "common.sh sourced without scripts/lib"

# scripts/lib exists but holds no common.sh: the archive must be rejected before anything is installed, rather
# than failing later when the missing library is sourced.
scenario missingcommon missing-common ok
[[ $rc -ne 0 ]] || fail "a bundle without scripts/lib/common.sh must abort"
[[ ! -s "$scenario_dir/install.log" ]] || fail "install ran without scripts/lib/common.sh"

# A 200 response that is not a tar file must fail at extraction, not be installed as if it were the bundle.
scenario badarchive none badarchive
[[ $rc -ne 0 ]] || fail "an invalid archive must abort"
[[ ! -s "$scenario_dir/install.log" ]] || fail "install ran after an invalid archive"
[[ ! -e "$scenario_dir/install.log.sourced" ]] || fail "common.sh sourced after an invalid archive"

# A failed download must stop the install, not silently continue with whatever was already on disk.
scenario dlfail none dlfail
[[ $rc -ne 0 ]] || fail "download failure must abort"
[[ ! -s "$scenario_dir/install.log" ]] || fail "install ran after download failure"
[[ ! -e "$scenario_dir/install.log.sourced" ]] || fail "common.sh sourced after download failure"
