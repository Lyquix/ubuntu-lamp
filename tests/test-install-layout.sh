#!/usr/bin/env bash
# Version: 6.0.0
# Proves the fresh-install entry is a thin tag-based launcher: it selects the newest vX.Y.Z tag from the GitHub API,
# downloads that tag's archive, resolves effective-Ubuntu assets, validates the archive, hands the environment to the
# versioned setup/main.sh installer, installs versioned assets under /usr/local/lib/lyquix and /usr/local/sbin outside
# /srv/www, and aborts cleanly on every failure before sourcing or installing anything.
#
# Needs: bash and tar. The launcher is run with curl/install stubbed against a fixture archive, so nothing touches
# the real system and no root is required.
set -Eeuo pipefail
cd "$(dirname "$0")/.."
. tests/lib.sh

[[ -f scripts/lib/24.04/setup/main.sh ]] || fail "missing scripts/lib/24.04/setup/main.sh"
launcher=$(<lamp-ubuntu.sh)
installer=$(<scripts/lib/24.04/setup/main.sh)
versioning=$(<scripts/lib/24.04/shared/versioning.sh)
script="$launcher"$'\n'"$installer"$'\n'"$versioning"

# The launcher selects releases from tags and the versioned tree, never the old master archive.
assert_contains "$script" 'https://api.github.com/repos/Lyquix/ubuntu-lamp/tags'
assert_contains "$script" 'archive/refs/tags/$LATEST_TAG.tar.gz'
assert_contains "$script" 'asset_version_dirs'
assert_contains "$script" 'resolved_assets'
assert_not_contains "$script" 'archive/refs/heads/master.tar.gz'
assert_contains "$script" 'scripts/lib/24.04/shared/versioning.sh'
assert_not_contains "$launcher" 'if [[ -r "$SCRIPT_DIR/scripts/lib/common.sh"'
assert_not_contains "$launcher" 'for asset in "$ASSET_ROOT"/scripts/lib/*; do'
assert_not_contains "$installer" 'for asset in "$ASSET_ROOT"/scripts/lib/*; do'

# Launcher contract: validate the archive, resolve the versioned libraries, export the handoff variables and call the
# installer entry once.
assert_contains "$launcher" 'validate_asset_root "$ASSET_ROOT" "$VERSION_ID"'
assert_contains "$launcher" '. "$VERSIONING"'
assert_contains "$launcher" 'resolve_asset "$ASSET_ROOT" scripts/lib shared/common.sh "$VERSION_ID"'
assert_contains "$launcher" 'resolve_asset "$ASSET_ROOT" scripts/lib shared/release.sh "$VERSION_ID"'
assert_contains "$launcher" 'resolve_asset "$ASSET_ROOT" scripts/lib setup/main.sh "$VERSION_ID"'
assert_contains "$launcher" 'export LYQUIX_ASSET_ROOT=$ASSET_ROOT'
assert_contains "$launcher" 'export LYQUIX_TEMP_DIR=$ASSET_DIR'
assert_contains "$launcher" 'export LYQUIX_SETUP_VERSION=${LATEST_TAG#v}'
assert_contains "$launcher" 'export LYQUIX_UBUNTU_RELEASE=$VERSION_ID'
assert_eq 1 "$(grep -c '^setup_main$' lamp-ubuntu.sh)" "launcher calls setup_main once"
assert_not_contains "$launcher" 'STAGE 2 - ENCRYPTION KEY'
assert_contains "$launcher" 'Unsupported Ubuntu release'

# Installer contract: the versioned body installs the resolved assets under root-owned system paths via the assets
# module.
assets_sh=$(<scripts/lib/24.04/setup/assets.sh)
assert_contains "$installer" 'setup_main() {'
assert_contains "$installer" 'LIB_DIR=/usr/local/lib/lyquix'
assert_contains "$installer" 'SBIN_DIR=/usr/local/sbin'
assert_contains "$installer" 'TEMPLATE_DIR="$LIB_DIR/templates"'
assert_contains "$installer" 'assets_apply'
assert_contains "$assets_sh" 'scripts/lib/*)  dest="$LIB_DIR/${key#scripts/lib/}"; mode=0644 ;;'
assert_contains "$assets_sh" 'scripts/sbin/*) dest="$SBIN_DIR/${key#scripts/sbin/}"; mode=0750 ;;'
assert_contains "$assets_sh" 'templates/*)    dest="$TEMPLATE_DIR/${key#templates/}"; mode=0644 ;;'
assert_contains "$assets_sh" 'install_asset "$src" "$dest" "$mode"'
assert_contains "$assets_sh" 'resolved_assets "$LYQUIX_ASSET_ROOT" "$LYQUIX_UBUNTU_RELEASE"'
assert_contains "$installer" '. "$LIB_DIR/shared/setupenv.sh"'
assert_contains "$installer" 'setup_env_write /etc/lyquix/setup.env "$LYQUIX_SETUP_VERSION"'
assert_contains "$installer" '  - /usr/local/lib/lyquix/wp/wp-cli-bootstrap.php'

# The legacy mutable bootstrap and pinned-ref experiments must not creep back in.
for forbidden in 'LYQUIX_REF' 'LYQUIX_LAMP_SHA256' 'SHA256SUMS' 'Lyquix/ubuntu-lamp/releases' \
  'LYQUIX_BUNDLE_CLEANUP' 'raw.githubusercontent.com/Lyquix/ubuntu-lamp'; do
  assert_not_contains "$script" "$forbidden"
done

# Root-run utilities and PHP helpers must never live under /srv/www or be fetched from raw.githubusercontent at
# run time: either would put executable code in a web-served tree or make the install depend on a second download.
for utility in site-setup.sh site-update.sh secrets-update.sh file-permissions.sh daily-backup.sh certbot-renew.sh apache-bad-bot-blocker.sh wp-cli-bootstrap.php; do
  assert_not_contains "$script" "/srv/www/$utility"
  assert_not_contains "$script" "raw.githubusercontent.com/Lyquix/ubuntu-lamp/master/$utility"
done

# The installer must never chown these utilities to www-data; a web-writable script executed by root is a
# privilege-escalation path.
if grep -nE 'chown +www-data(:www-data)? +/srv/www/[a-z-]+\.(sh|php)' lamp-ubuntu.sh scripts/lib/24.04/setup/main.sh; then
  fail "root-run utility chowned to www-data under /srv/www"
fi

# The local checkout must actually contain every file the installer ships; a missing asset would only show up on a
# fresh machine, where the tag download would silently mask the gap.
for asset in \
  scripts/lib/24.04/setup/main.sh \
  scripts/lib/24.04/shared/common.sh scripts/lib/24.04/shared/engine.sh scripts/lib/24.04/shared/merge.sh \
  scripts/lib/24.04/shared/setupenv.sh scripts/lib/24.04/shared/versioning.sh \
  scripts/lib/24.04/shared/release.sh scripts/lib/24.04/shared/tags.sh scripts/lib/24.04/shared/archive.sh \
  scripts/lib/26.04/shared/release.sh \
  scripts/sbin/24.04/site-setup.sh scripts/sbin/24.04/site-update.sh \
  scripts/sbin/24.04/secrets-update.sh scripts/sbin/24.04/file-permissions.sh \
  scripts/sbin/24.04/daily-backup.sh scripts/sbin/24.04/certbot-renew.sh scripts/sbin/24.04/apache-bad-bot-blocker.sh \
  scripts/sbin/24.04/wp-cron.sh scripts/sbin/24.04/site-sync.sh \
  scripts/lib/24.04/setup/tailnet.sh scripts/lib/24.04/setup/firewall.sh \
  scripts/lib/24.04/wp/wp-cli-bootstrap.php scripts/lib/24.04/wp/wp-cron-detect.php \
  scripts/lib/24.04/setup/packages.sh scripts/lib/24.04/setup/assets.sh scripts/lib/24.04/setup/system.sh \
  scripts/lib/24.04/setup/apache.sh scripts/lib/24.04/setup/php.sh scripts/lib/24.04/setup/wpcli.sh \
  scripts/lib/24.04/setup/mysql.sh \
  scripts/lib/24.04/setup/modsecurity.sh scripts/lib/24.04/setup/security.sh \
  scripts/lib/24.04/setup/cron.sh scripts/lib/24.04/setup/sites.sh \
  scripts/lib/24.04/update/main.sh scripts/lib/24.04/update/converge.sh \
  scripts/lib/24.04/sync/main.sh scripts/lib/24.04/sync/config.sh \
  scripts/lib/24.04/sync/preflight.sh scripts/lib/24.04/sync/transfer.sh \
  scripts/sbin/24.04/site-migrate.sh scripts/sbin/24.04/ssh-gateway.sh \
  scripts/lib/24.04/migrate/main.sh scripts/lib/24.04/migrate/common.sh scripts/lib/24.04/migrate/report.sh \
  scripts/lib/24.04/migrate/gateway.sh scripts/lib/24.04/migrate/ssh-wrapper.sh \
  scripts/lib/24.04/migrate/payload.sh scripts/lib/24.04/migrate/transfer.sh \
  scripts/lib/24.04/migrate/source.sh scripts/lib/24.04/migrate/target.sh; do
  [[ -f "$asset" ]] || fail "missing asset: $asset"
done
# The sudoers rule and the forced command name installed paths, so the asset mapping must produce them.
resolved=$(LYQUIX_ENTRYPOINT=1 bash -c '. scripts/lib/24.04/shared/versioning.sh; resolved_assets "$PWD" 24.04' | cut -f1)
for key in \
  scripts/lib/shared/common.sh scripts/lib/shared/engine.sh scripts/lib/shared/merge.sh \
  scripts/lib/shared/setupenv.sh scripts/lib/shared/versioning.sh scripts/lib/shared/release.sh \
  scripts/lib/shared/tags.sh scripts/lib/shared/archive.sh \
  scripts/lib/wp/wp-cli-bootstrap.php scripts/lib/wp/wp-cron-detect.php \
  scripts/lib/migrate/main.sh scripts/lib/migrate/ssh-wrapper.sh \
  scripts/sbin/site-migrate.sh scripts/sbin/ssh-gateway.sh; do
  grep -qxF "$key" <<<"$resolved" || fail "not installed by the asset stage: $key"
done
migrate_source=$(<scripts/lib/24.04/migrate/source.sh)
assert_contains "$migrate_source" '/usr/local/sbin/ssh-gateway.sh'
assert_contains "$migrate_source" '/usr/local/lib/lyquix/migrate/ssh-wrapper.sh'
find templates -type f | grep -q . || fail "missing templates"

# Syntax-check the launcher, installer and every shipped shell asset before relying on any of them.
assert_exit_code 0 bash -n lamp-ubuntu.sh
for script_file in scripts/sbin/24.04/*.sh scripts/lib/24.04/*.sh \
  scripts/lib/24.04/{shared,setup,sync,update,migrate}/*.sh scripts/lib/26.04/*.sh \
  scripts/lib/26.04/shared/*.sh; do
  [[ -f "$script_file" ]] || continue
  assert_exit_code 0 bash -n "$script_file"
done

# Every install in the asset stage must set both owner and group: inheriting the caller's identity would leave
# root-run files owned by whoever launched the script (or by www-data after a sudo -u mistake).
if sed -n '/^#   STAGE 1 - BOOTSTRAP AND SHARED ASSETS/,/^DIVIDER=/p' scripts/lib/24.04/setup/main.sh \
  | grep -E '^ *install -m [0-9]+ '; then
  fail "raw install in the asset stage; use install_asset"
fi
assert_contains "$(<scripts/lib/24.04/shared/common.sh)" 'local src=$1 dest=$2 mode=$3 owner=${4:-root} group=${5:-root}'
assert_contains "$(<scripts/lib/24.04/shared/common.sh)" 'install -D -m "$mode" -o "$owner" -g "$group" "$src" "$dest"'

# Generated setup files contain secrets (DB passwords, salts, webhook tokens); the web user must not be able to
# read or replace them, even recursively.
if grep -nE 'chown +(-R +)?www-data(:www-data)? +\$SETUP_DIR' lamp-ubuntu.sh scripts/lib/24.04/setup/main.sh; then
  fail "generated setup files chowned to www-data"
fi

# --- Behavioural checks with stubbed externals ---------------------------------------------------------------
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT

# Build a tag archive fixture whose root is ubuntu-lamp-6.1.0 (or the requested root name). The fixture carries
# real versioning.sh and release.sh plus a stub common.sh/setup/main.sh: the latter records the exported handoff
# variables and installs the resolved assets with the same destination mapping the real installer uses.
make_fixture() { # make_fixture DIR KIND [ROOT_NAME]
  local dir=$1 kind=$2 root_name=${3:-ubuntu-lamp-6.1.0}
  local root="$dir/src/$root_name"
  mkdir -p "$root"
  if [[ "$kind" != missing-tree ]]; then
    mkdir -p "$root/scripts/lib/24.04/shared" "$root/scripts/lib/24.04/setup" "$root/scripts/lib/26.04" \
      "$root/scripts/sbin/24.04" \
      "$root/templates/24.04/apache2" "$root/templates/26.04/apache2"
    cp scripts/lib/24.04/shared/versioning.sh "$root/scripts/lib/24.04/shared/"
    cp scripts/lib/24.04/shared/release.sh "$root/scripts/lib/24.04/shared/"
    echo lib24 >"$root/scripts/lib/24.04/only24.sh"
    echo lib26 >"$root/scripts/lib/26.04/override.sh"
    echo command >"$root/scripts/sbin/24.04/site-setup.sh"
    echo command >"$root/scripts/sbin/24.04/site-update.sh"
    echo tpl24 >"$root/templates/24.04/apache2/a.tpl"
    echo tpl26 >"$root/templates/26.04/apache2/a.tpl"
    if [[ "$kind" != missing-common ]]; then
      cat >"$root/scripts/lib/24.04/shared/common.sh" <<'EOF'
echo "common-sourced" >>"$LOG"
trap_err() { exit 1; }
install_asset() { printf '%s\t%s\t%s\n' "$1" "$2" "$3" >>"$LOG"; }
EOF
      cat >"$root/scripts/lib/24.04/setup/main.sh" <<'EOF'
echo "installer-sourced" >>"$LOG"
setup_main() {
  printf 'version=%s\n' "$LYQUIX_SETUP_VERSION" >>"$LOG"
  printf 'release=%s\n' "$LYQUIX_UBUNTU_RELEASE" >>"$LOG"
  printf 'asset_root=%s\n' "$LYQUIX_ASSET_ROOT" >>"$LOG"
  printf 'temp_dir=%s\n' "$LYQUIX_TEMP_DIR" >>"$LOG"
  while IFS=$'\t' read -r key src; do
    case "$key" in
      scripts/lib/*)  dest="/usr/local/lib/lyquix/${key#scripts/lib/}"; mode=0644 ;;
      scripts/sbin/*) dest="/usr/local/sbin/${key#scripts/sbin/}"; mode=0750 ;;
      templates/*)    dest="/usr/local/lib/lyquix/templates/${key#templates/}"; mode=0644 ;;
      *) continue ;;
    esac
    install_asset "$src" "$dest" "$mode"
  done < <(resolved_assets "$LYQUIX_ASSET_ROOT" "$LYQUIX_UBUNTU_RELEASE")
  echo "installer-ran" >>"$LOG"
}
EOF
    fi
  fi
  tar -czf "$dir/bundle.tar.gz" -C "$dir/src" "$root_name"
}

# Run the launcher copy with a fake /etc/os-release and stubbed curl. MODE controls the failure class: ok, apifail,
# malformed-tag, badarchive. The log and output are left in DIR for the assertions.
run_launcher() { # run_launcher DIR MODE [OS_VERSION]
  local dir=$1 mode=$2 os_version=${3:-24.04}
  printf 'ID=ubuntu\nVERSION_ID="%s"\nPRETTY_NAME="Ubuntu %s LTS"\n' \
    "$os_version" "$os_version" >"$dir/os-release"
  mkdir -p "$dir/tmp"
  : >"$dir/install.log"
  : >"$dir/curl.log"
  sed -e 's/^\[\[ \$EUID -eq 0 \]\] ||/true ||/' \
    -e "s#/etc/os-release#$dir/os-release#g" lamp-ubuntu.sh >"$dir/launcher.sh"
  grep -q '^true ||' "$dir/launcher.sh" || fail "could not neutralise the root check"
  (
    cd "$dir"
    export LOG="$dir/install.log" MODE="$mode" BUNDLE="$dir/bundle.tar.gz" TMPDIR="$dir/tmp"
    TAGS_JSON='[{"name":"v6.0.0"},{"name":"v6.1.0"}]'
    curl() {
      printf '%s\n' "$*" >>"$dir/curl.log"
      [[ "$MODE" != apifail ]] || return 1
      local out="" url=""
      while [[ $# -gt 0 ]]; do
        case "$1" in -o) out=$2; shift ;; -*) ;; *) url=$1 ;; esac
        shift
      done
      case "$url" in
        *api.github.com/repos/Lyquix/ubuntu-lamp/tags*)
          if [[ "$MODE" == malformed-tag ]]; then
            printf '%s\n' '[{"name":"v6"},{"name":"6.1.0"},{"name":"v6.1.0-rc1"}]' >"$out"
          else
            printf '%s\n' "$TAGS_JSON" >"$out"
          fi ;;
        *archive/refs/tags/*.tar.gz)
          if [[ "$MODE" == badarchive ]]; then printf 'not a tar archive\n' >"$out"; else cp "$BUNDLE" "$out"; fi ;;
        *) return 1 ;;
      esac
    }
    set -- # the sourced launcher must not see this helper's arguments
    . ./launcher.sh
  ) >"$dir/out" 2>&1
}

scenario() { # scenario NAME KIND MODE [ROOT_NAME] [OS_VERSION]
  local dir="$work/$1"
  make_fixture "$dir" "$2" "${4:-ubuntu-lamp-6.1.0}"
  run_launcher "$dir" "$3" "${5:-24.04}" && rc=0 || rc=$?
  scenario_dir=$dir
}

assert_no_install() { # assert_no_install DIR
  [[ ! -s "$1/install.log" ]] || fail "installer was sourced or ran: $(<"$1/install.log")"
}

assert_temp_cleaned() { # assert_temp_cleaned DIR
  local temp
  temp=$(grep -oE -- '-o [^ ]+/(tags\.json|bundle\.tar\.gz)' "$1/curl.log" | head -1 \
    | sed -e 's#^-o ##' -e 's#/[^/]*$##')
  [[ -n "$temp" && ! -e "$temp" ]] || fail "temporary asset directory was not removed: $temp"
}

# Happy path: v6.1.0 is the newest valid tag; the 24.04 tree is chosen, assets are flattened, the handoff variables
# are exported, and the temporary extraction directory is removed on exit.
scenario good ok ok
assert_eq 0 "$rc" "good launcher exit"
assert_contains "$(<"$scenario_dir/curl.log")" 'https://api.github.com/repos/Lyquix/ubuntu-lamp/tags?per_page=100'
assert_contains "$(<"$scenario_dir/curl.log")" 'archive/refs/tags/v6.1.0.tar.gz'
good_log=$(<"$scenario_dir/install.log")
assert_contains "$good_log" 'common-sourced'
assert_contains "$good_log" 'installer-sourced'
assert_contains "$good_log" 'installer-ran'
assert_contains "$good_log" 'version=6.1.0'
assert_contains "$good_log" 'release=24.04'
grep -qE '^asset_root=.*/ubuntu-lamp-6\.1\.0$' <<<"$good_log" || fail "asset root is not the tag archive root"
grep -q $'/scripts/lib/24.04/shared/common.sh\t/usr/local/lib/lyquix/shared/common.sh\t0644$' <<<"$good_log" \
  || fail "common.sh not installed flattened from 24.04"
grep -q $'/scripts/lib/24.04/only24.sh\t/usr/local/lib/lyquix/only24.sh\t0644$' <<<"$good_log" \
  || fail "24.04-only library not installed"
grep -q $'/scripts/sbin/24.04/site-setup.sh\t/usr/local/sbin/site-setup.sh\t0750$' <<<"$good_log" \
  || fail "sbin utility not installed flattened with 0750"
grep -q $'/scripts/sbin/24.04/site-update.sh\t/usr/local/sbin/site-update.sh\t0750$' <<<"$good_log" \
  || fail "site-update.sh not installed flattened with 0750"
grep -q $'/templates/24.04/apache2/a.tpl\t/usr/local/lib/lyquix/templates/apache2/a.tpl\t0644$' <<<"$good_log" \
  || fail "template not installed flattened from 24.04"
assert_not_contains "$good_log" '26.04/'
temp_dir=$(sed -n 's/^temp_dir=//p' <<<"$good_log")
[[ -n "$temp_dir" && ! -e "$temp_dir" ]] || fail "temporary asset directory was not removed: $temp_dir"
assert_temp_cleaned "$scenario_dir"

# 26.04: the override tree wins for files it provides while the 24.04 tree is inherited for the rest.
scenario good26 ok ok ubuntu-lamp-6.1.0 26.04
assert_eq 0 "$rc" "26.04 launcher exit"
log26=$(<"$scenario_dir/install.log")
assert_contains "$log26" 'version=6.1.0'
assert_contains "$log26" 'release=26.04'
grep -q $'/scripts/lib/26.04/override.sh\t/usr/local/lib/lyquix/override.sh\t0644$' <<<"$log26" \
  || fail "26.04 library override not installed"
grep -q $'/templates/26.04/apache2/a.tpl\t/usr/local/lib/lyquix/templates/apache2/a.tpl\t0644$' <<<"$log26" \
  || fail "26.04 template override not installed"
grep -q $'/scripts/lib/24.04/shared/common.sh\t/usr/local/lib/lyquix/shared/common.sh\t0644$' <<<"$log26" \
  || fail "24.04 library not inherited on 26.04"

# Failure classes: each exits non-zero before the installer is sourced or anything is installed.
scenario apifail ok apifail
[[ $rc -ne 0 ]] || fail "API failure must abort"
assert_no_install "$scenario_dir"

scenario malformed ok malformed-tag
[[ $rc -ne 0 ]] || fail "malformed-only tag response must abort"
assert_no_install "$scenario_dir"
assert_not_contains "$(<"$scenario_dir/curl.log")" 'archive/refs/tags/'

scenario oldubuntu ok ok ubuntu-lamp-6.1.0 22.04
[[ $rc -ne 0 ]] || fail "Ubuntu < 24.04 must abort"
assert_contains "$(<"$scenario_dir/out")" 'Unsupported Ubuntu release: Ubuntu 22.04 LTS'
assert_contains "$(<"$scenario_dir/out")" 'This installer supports Ubuntu 24.04 and newer.'
assert_no_install "$scenario_dir"
[[ ! -s "$scenario_dir/curl.log" ]] || fail "unsupported release queried GitHub tags"

scenario missingtree missing-tree ok
[[ $rc -ne 0 ]] || fail "archive without a versioned asset tree must abort"
assert_no_install "$scenario_dir"

scenario missingcommon missing-common ok
[[ $rc -ne 0 ]] || fail "archive without common.sh must abort"
assert_no_install "$scenario_dir"

scenario badarchive ok badarchive
[[ $rc -ne 0 ]] || fail "an invalid archive must abort"
assert_no_install "$scenario_dir"
assert_temp_cleaned "$scenario_dir"

scenario wrongroot ok ok not-lamp-6.1.0
[[ $rc -ne 0 ]] || fail "archive without an ubuntu-lamp-* root must abort"
assert_no_install "$scenario_dir"

# Nested directories install to their relative paths and obsolete installed files are removed only on apply.
asset_work=$(mktemp -d)
trap 'rm -rf "$work" "$asset_work"' EXIT
asset_fixture="$asset_work/archive"
mkdir -p "$asset_fixture/scripts/lib/24.04/shared" \
  "$asset_fixture/scripts/lib/24.04/setup" \
  "$asset_fixture/scripts/lib/24.04/wp" \
  "$asset_fixture/scripts/sbin/24.04" \
  "$asset_fixture/templates/24.04"
cp scripts/lib/24.04/shared/common.sh "$asset_fixture/scripts/lib/24.04/shared/common.sh"
cp scripts/lib/24.04/setup/assets.sh "$asset_fixture/scripts/lib/24.04/setup/assets.sh"
printf 'bootstrap\n' >"$asset_fixture/scripts/lib/24.04/wp/wp-cli-bootstrap.php"
printf 'detector\n' >"$asset_fixture/scripts/lib/24.04/wp/wp-cron-detect.php"
printf '#!/usr/bin/env bash\n' >"$asset_fixture/scripts/sbin/24.04/site-update.sh"
printf 'tpl\n' >"$asset_fixture/templates/24.04/stub.tpl"
asset_lib="$asset_work/lib"; asset_sbin="$asset_work/sbin"; asset_tpl="$asset_work/templates"
asset_wpcli="$asset_work/wp-cli/config.yml"
mkdir -p "$asset_lib/setup" "$asset_lib/shared" "$asset_sbin" "$asset_work/wp-cli"
printf 'old\n' >"$asset_lib/common.sh"
printf 'old\n' >"$asset_lib/setup/update-run.sh"
printf 'old\n' >"$asset_lib/wp-cli-bootstrap.php"
printf 'old\n' >"$asset_lib/wp-cron-detect.php"
printf 'require:\n  - %s\n# keep-this-line\n' "$asset_lib/wp-cli-bootstrap.php" >"$asset_wpcli"
chmod 600 "$asset_wpcli"
printf 'old\n' >"$asset_sbin/site-migrate-gateway.sh"
printf 'keep\n' >"$asset_lib/setup/apache.sh"
mkdir -p "$asset_lib/setup/migrate-common.sh"
printf 'keep\n' >"$asset_work/link-target"
ln -s "$asset_work/link-target" "$asset_lib/release.sh"
(
  export LYQUIX_ENTRYPOINT=1
  . scripts/lib/24.04/shared/common.sh
  . scripts/lib/24.04/shared/versioning.sh
  . scripts/lib/24.04/setup/assets.sh
  export LYQUIX_ASSET_ROOT="$asset_fixture" LYQUIX_UBUNTU_RELEASE=24.04
  export LIB_DIR="$asset_lib" SBIN_DIR="$asset_sbin" TEMPLATE_DIR="$asset_tpl"
  export WPCLI_CONFIG_FILE="$asset_wpcli"
  export ASSET_OWNER="$(id -un)" ASSET_GROUP="$(id -gn)" ENGINE_DRY_RUN=1
  assets_check
  assets_apply
) >/dev/null
[[ -f "$asset_lib/common.sh" && -f "$asset_lib/setup/update-run.sh" && -L "$asset_lib/release.sh" ]] \
  || fail "check/dry-run removed obsolete assets"
[[ -f "$asset_sbin/site-migrate-gateway.sh" ]] || fail "check/dry-run removed obsolete sbin asset"
[[ -f "$asset_lib/wp-cli-bootstrap.php" && -f "$asset_lib/wp-cron-detect.php" ]] \
  || fail "check/dry-run removed old WP helpers"
grep -qF "$asset_lib/wp-cli-bootstrap.php" "$asset_wpcli" || fail "check/dry-run rewrote WP-CLI config"
[[ ! -e "$asset_lib/shared/common.sh" && ! -e "$asset_lib/wp/wp-cli-bootstrap.php" ]] \
  || fail "check/dry-run installed a new asset"
(
  export LYQUIX_ENTRYPOINT=1
  . scripts/lib/24.04/shared/common.sh
  . scripts/lib/24.04/shared/versioning.sh
  . scripts/lib/24.04/setup/assets.sh
  export LYQUIX_ASSET_ROOT="$asset_fixture" LYQUIX_UBUNTU_RELEASE=24.04
  export LIB_DIR="$asset_lib" SBIN_DIR="$asset_sbin" TEMPLATE_DIR="$asset_tpl"
  export WPCLI_CONFIG_FILE="$asset_wpcli"
  export ASSET_OWNER="$(id -un)" ASSET_GROUP="$(id -gn)" ENGINE_DRY_RUN=0
  assets_apply
) >/dev/null
[[ -f "$asset_lib/shared/common.sh" ]] || fail "nested shared asset not installed"
[[ -f "$asset_lib/wp/wp-cli-bootstrap.php" && -f "$asset_lib/wp/wp-cron-detect.php" ]] \
  || fail "nested WP assets not installed"
[[ ! -e "$asset_lib/common.sh" && ! -e "$asset_lib/setup/update-run.sh" && ! -e "$asset_sbin/site-migrate-gateway.sh" ]] \
  || fail "obsolete installed assets not cleaned"
[[ ! -e "$asset_lib/wp-cli-bootstrap.php" && ! -e "$asset_lib/wp-cron-detect.php" ]] \
  || fail "old WP helpers not cleaned"
[[ ! -L "$asset_lib/release.sh" ]] || fail "obsolete installed symlink not cleaned"
[[ -f "$asset_work/link-target" ]] || fail "obsolete symlink target was removed"
[[ -f "$asset_lib/setup/apache.sh" ]] || fail "unrelated existing library removed"
[[ -d "$asset_lib/setup/migrate-common.sh" ]] || fail "directory at obsolete path was removed"
grep -qF "$asset_lib/wp/wp-cli-bootstrap.php" "$asset_wpcli" || fail "WP-CLI bootstrap path not migrated"
grep -qF '# keep-this-line' "$asset_wpcli" || fail "WP-CLI config lost unrelated lines"
grep -qF "$asset_lib/wp-cli-bootstrap.php" "$asset_wpcli" && fail "old WP-CLI bootstrap path kept"
assert_file_mode "$asset_wpcli" 600
assert_file_mode "$asset_lib/shared/common.sh" 644
assert_file_mode "$asset_lib/wp/wp-cli-bootstrap.php" 644
assert_file_mode "$asset_sbin/site-update.sh" 750

# A failed asset install aborts before obsolete files are removed.
asset_fail="$asset_work/fail"
asset_fail_lib="$asset_fail/lib"; asset_fail_sbin="$asset_fail/sbin"; asset_fail_tpl="$asset_fail/templates"
asset_fail_wpcli="$asset_fail/wp-cli/config.yml"
mkdir -p "$asset_fail_lib/setup" "$asset_fail_sbin" "$asset_fail/wp-cli"
printf 'old\n' >"$asset_fail_lib/common.sh"
printf 'old\n' >"$asset_fail_lib/setup/update-run.sh"
printf 'old\n' >"$asset_fail_lib/wp-cli-bootstrap.php"
printf 'old\n' >"$asset_fail_sbin/site-migrate-gateway.sh"
printf 'require:\n  - %s\n' "$asset_fail_lib/wp-cli-bootstrap.php" >"$asset_fail_wpcli"
rc=0
(
  export LYQUIX_ENTRYPOINT=1
  . scripts/lib/24.04/shared/common.sh
  . scripts/lib/24.04/shared/versioning.sh
  . scripts/lib/24.04/setup/assets.sh
  export LYQUIX_ASSET_ROOT="$asset_fixture" LYQUIX_UBUNTU_RELEASE=24.04
  export LIB_DIR="$asset_fail_lib" SBIN_DIR="$asset_fail_sbin" TEMPLATE_DIR="$asset_fail_tpl"
  export WPCLI_CONFIG_FILE="$asset_fail_wpcli"
  export ASSET_OWNER="$(id -un)" ASSET_GROUP="$(id -gn)" ENGINE_DRY_RUN=0
  install() {
    local arg
    for arg in "$@"; do
      if [[ "$arg" == "$asset_fail_sbin/site-update.sh" ]]; then
        return 1
      fi
    done
    command install "$@"
  }
  assets_apply
) >/dev/null 2>&1 || rc=$?
[[ $rc -ne 0 ]] || fail "assets_apply must fail when an asset install fails"
[[ -f "$asset_fail_lib/shared/common.sh" ]] || fail "failed-install fixture did not reach the install step"
[[ -f "$asset_fail_lib/common.sh" && -f "$asset_fail_lib/setup/update-run.sh" && -f "$asset_fail_sbin/site-migrate-gateway.sh" ]] \
  || fail "obsolete assets removed after a failed install"
[[ -f "$asset_fail_lib/wp-cli-bootstrap.php" ]] || fail "old WP helper removed after a failed install"
grep -qF "$asset_fail_lib/wp-cli-bootstrap.php" "$asset_fail_wpcli" \
  || fail "WP-CLI config rewritten after a failed install"
rm -rf "$asset_work"

echo "PASS: install layout"
