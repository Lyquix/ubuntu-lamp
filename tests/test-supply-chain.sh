#!/usr/bin/env bash
# Version: 6.0.0
# Supply-chain suite: proves the installer pins the OWASP CRS and the WordPress
# rule-exclusions plugin to an exact version and SHA-256, allows only the
# trusted mutable "master" deploy.php download while the launcher pulls tagged
# ubuntu-lamp archives, and swaps the CRS tree atomically: old rules/setup are
# backed up, new ones become active, and a failed download or rename leaves or
# restores the old set.
#
# The downloader is faked to copy local tarballs laid out like the real
# releases, and the shared ModSecurity module's CRS/plugin install functions
# are run against a temp tree. No network access is required.
# External tools: bash, tar, sed, grep, coreutils.

set -Eeuo pipefail
cd "$(dirname "$0")/.."
. tests/lib.sh

# Static checks first: these depend only on the installer source and catch a
# reverted pin even when the behavioural section cannot run.
script=$(<scripts/lib/24.04/setup/main.sh)
modsecurity_sh=$(<scripts/lib/24.04/setup/modsecurity.sh)
launcher=$(<lamp-ubuntu.sh)

# Assets come from tagged releases, never the mutable master branch archive.
assert_contains "$launcher" 'https://api.github.com/repos/Lyquix/ubuntu-lamp/tags'
assert_contains "$launcher" 'archive/refs/tags/$LATEST_TAG.tar.gz'
assert_not_contains "$launcher" 'archive/refs/heads/master.tar.gz'
assert_not_contains "$script" 'archive/refs/heads/master.tar.gz'
assert_not_contains "$script" 'Lyquix/ubuntu-lamp/releases'
assert_not_contains "$script" 'SHA256SUMS'

# Version and checksum must be updated together; the exact download_verified
# call is checked so the hash cannot be pinned for a different artifact.
assert_contains "$modsecurity_sh" 'CRS_VERSION=4.31.0'
assert_contains "$modsecurity_sh" 'CRS_SHA256=70e8c32ea5b57962a9081c74b738a498dcd299b1fc32099de6444b8ca5cdd8f5'
assert_contains "$modsecurity_sh" 'download_verified "https://github.com/coreruleset/coreruleset/releases/download/v${CRS_VERSION}/coreruleset-${CRS_VERSION}-minimal.tar.gz" \
	"$CRS_TMP/coreruleset.tar.gz" "$CRS_SHA256"'
# CRS WordPress rule exclusions plugin: pinned tag and SHA-256
assert_contains "$modsecurity_sh" 'CRS_WP_VERSION=1.2.0'
assert_contains "$modsecurity_sh" 'CRS_WP_SHA256=8a1fc80dcf6030b13f856dcaa72dcac898b4375fe5a41689ed96d6e895929439'
assert_contains "$modsecurity_sh" 'download_verified "https://github.com/coreruleset/wordpress-rule-exclusions-plugin/archive/refs/tags/v${CRS_WP_VERSION}.tar.gz" \
	"$CRS_WP_TMP/plugin.tar.gz" "$CRS_WP_SHA256"'
assert_not_contains "$modsecurity_sh" 'owasp-modsecurity-crs/archive'
# Moving-ref downloads and plain /tmp paths are rejected: a mutable source
# cannot be verified, and a predictable temp dir allows symlink attacks.
assert_not_contains "$modsecurity_sh" 'master.zip'
assert_not_contains "$modsecurity_sh" 'wget '
assert_not_contains "$modsecurity_sh" '/tmp/coreruleset'
assert_not_contains "$modsecurity_sh" 'rm -rf /etc/modsecurity/rules"'

# WP-CLI is pinned to one release and verified against the upstream-published SHA-256.
wpcli_sh=$(<scripts/lib/24.04/setup/wpcli.sh)
assert_contains "$wpcli_sh" 'WPCLI_VERSION:=3.0.1'
assert_contains "$wpcli_sh" 'WPCLI_SHA256:=9fa301a5a49818abc77f5a0c70656978487cefc53150c1abc3ac2562d733a161'
assert_contains "$wpcli_sh" 'https://github.com/wp-cli/wp-cli/releases/download/v${WPCLI_VERSION}/wp-cli-${WPCLI_VERSION}.phar'
assert_contains "$wpcli_sh" 'download_verified "$WPCLI_URL" "$tmp/wp" "$WPCLI_SHA256"'
assert_not_contains "$wpcli_sh" 'raw.githubusercontent.com/wp-cli'
assert_not_contains "$wpcli_sh" 'wp-cli/builds'

# Only the trusted php-git-deploy script may be fetched from master for
# execution; the launcher's ubuntu-lamp archive comes from a validated vX.Y.Z
# tag, and the bad-bot blocker intentionally consumes upstream data-only lists
# from master. Every other /master/ URL would be an unpinned moving dependency,
# so the allowlist is asserted across all network-using scripts.
migration=(scripts/lib/24.04/migrate/{main,common,report,gateway,ssh-wrapper,payload,transfer,source,target}.sh
  scripts/sbin/24.04/site-migrate.sh scripts/sbin/24.04/ssh-gateway.sh)
for file in "${migration[@]}"; do
  [[ -f "$file" ]] || fail "missing $file"
done
unexpected=$(grep -nE 'https?://[^ ]*/master/' "${migration[@]}" lamp-ubuntu.sh \
  scripts/lib/24.04/shared/*.sh scripts/lib/24.04/setup/*.sh \
  scripts/lib/24.04/sync/*.sh scripts/lib/24.04/update/*.sh \
  scripts/lib/24.04/migrate/*.sh scripts/lib/26.04/shared/*.sh scripts/sbin/24.04/*.sh \
  | grep -vE 'Lyquix/php-git-deploy/master/deploy\.php|Lyquix/ubuntu-lamp/archive/refs/tags/|mitchellkrogza/apache-ultimate-bad-bot-blocker/master/_generator_lists' \
  || true)
[[ -z "$unexpected" ]] || fail "unpinned master download: $unexpected"

# The command the migration source prints downloads the launcher of its own release tag, never a branch.
migrate_source=$(<scripts/lib/24.04/migrate/source.sh)
assert_contains "$migrate_source" 'tag="v${LYQUIX_SETUP_VERSION#v}"'
assert_contains "$migrate_source" 'https://raw.githubusercontent.com/Lyquix/ubuntu-lamp/%s/lamp-ubuntu.sh'
unpinned=$(grep -nF 'raw.githubusercontent.com/Lyquix/ubuntu-lamp/' "${migration[@]}" \
  | grep -vF 'Lyquix/ubuntu-lamp/%s/lamp-ubuntu.sh' || true)
[[ -z "$unpinned" ]] || fail "unpinned launcher download: $unpinned"

# Behavioural check of the CRS/plugin install functions against a fake /etc/modsecurity.
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
me=$(id -un); grp=$(id -gn)

# Release-shaped fixtures: the CRS tarball must contain the versioned top
# directory the installer renames into place, and the plugin tarball its own
# versioned directory with config/before files.
mkdir -p "$work/src/coreruleset-4.31.0/rules"
echo 'new setup' >"$work/src/coreruleset-4.31.0/crs-setup.conf.example"
echo 'new rule' >"$work/src/coreruleset-4.31.0/rules/REQUEST-901.conf"
tar -czf "$work/crs.tar.gz" -C "$work/src" coreruleset-4.31.0
mkdir -p "$work/src/wordpress-rule-exclusions-plugin-1.2.0/plugins"
for part in config before; do echo "wp $part" >"$work/src/wordpress-rule-exclusions-plugin-1.2.0/plugins/wordpress-rule-exclusions-$part.conf"; done
tar -czf "$work/wp.tar.gz" -C "$work/src" wordpress-rule-exclusions-plugin-1.2.0

# run_crs invokes the shared module functions in a subshell with
# download_verified faked. MODE selects a failure: dlfail fails the download;
# mvfail makes only the final rename into $work/etc/rules fail, after the new
# rules were staged, which exercises the restore path.
run_crs() { # run_crs MODE
  local backup
  backup=$(mktemp -d "$work/backup.XXXXXX")
  (
    export MODE=$1 TMPDIR="$work"
    . scripts/lib/24.04/shared/common.sh
    . scripts/lib/24.04/shared/engine.sh
    export MODSEC_CONF_DIR="$work/etc" MODSEC_OWNER="$me" MODSEC_GROUP="$grp" ENGINE_DRY_RUN=0
    . scripts/lib/24.04/setup/modsecurity.sh
    download_verified() {
      echo "$1 $3" >>"$work/dl.log"; [[ $MODE != dlfail ]] || return 1
      case "$1" in *wordpress-rule-exclusions*) cp "$work/wp.tar.gz" "$2" ;; *) cp "$work/crs.tar.gz" "$2" ;; esac
    }
    if [[ $MODE == mvfail ]]; then
      mv() { if [[ ${*: -1} == "$work/etc/rules" && $1 == "$work"/etc/.rules-new.* ]]; then return 1; fi; command mv "$@"; }
    fi
    engine_init 0 "$backup" || exit 1
    _modsecurity_install_crs || exit 1
    _modsecurity_install_plugin || exit 1
  ) >/dev/null 2>&1
}
# seed installs a recognizable old state: a LOCAL.conf rule that must be backed
# up (not left active) and a setup file that must be preserved on failure.
seed() {
  rm -rf "$work/etc"; mkdir -p "$work/etc/rules"
  echo 'local rule' >"$work/etc/rules/LOCAL.conf"
  echo 'local setup' >"$work/etc/owasp-crs-setup.conf"
}

seed
rm -f "$work/dl.log"
run_crs ok
# The URL/checksum pair is asserted from the download log, proving the pinned
# values were passed to download_verified rather than merely present in source.
grep -q 'wordpress-rule-exclusions-plugin/archive/refs/tags/v1.2.0.tar.gz 8a1fc80dcf6030b13f856dcaa72dcac898b4375fe5a41689ed96d6e895929439' "$work/dl.log" \
  || fail "CRS WordPress plugin URL/checksum pair not used: $(<"$work/dl.log")"
assert_eq 'wp config' "$(<"$work/etc/plugins/wordpress-rule-exclusions-config.conf")" "plugin config installed"
assert_eq 'wp before' "$(<"$work/etc/plugins/wordpress-rule-exclusions-before.conf")" "plugin before-rules installed"
grep -q 'coreruleset-4.31.0-minimal.tar.gz 70e8c32ea5b57962a9081c74b738a498dcd299b1fc32099de6444b8ca5cdd8f5' "$work/dl.log" \
  || fail "CRS download URL/checksum pair not used: $(<"$work/dl.log")"
assert_eq 'new rule' "$(<"$work/etc/rules/REQUEST-901.conf")" "new rules installed"
[[ ! -e "$work/etc/rules/LOCAL.conf" ]] || fail "old rule left in active rules"
assert_eq 'new setup' "$(<"$work/etc/owasp-crs-setup.conf")" "new setup installed"
# Backups: the rules tree gets a suffixed directory, the setup a sibling
# .setup suffix; both must still hold the old content. No staging dirs remain.
backup=$(ls -d "$work"/etc/rules.bak.* | grep -v '\.setup$')
assert_eq 'local rule' "$(<"$backup/LOCAL.conf")" "old rules backed up"
assert_eq 'local setup' "$(<"$backup.setup")" "old setup backed up"
assert_eq 0 "$(ls -d "$work"/etc/.rules-new.* 2>/dev/null | wc -l)" "staging leftovers"

# Same installed CRS/plugin versions are a no-op: no network download and no new timestamped backup.
assert_eq '4.31.0' "$(<"$work/etc/.lyquix-crs-version")" "CRS version marker"
assert_eq '1.2.0' "$(<"$work/etc/.lyquix-crs-plugin-version")" "CRS plugin version marker"
backup_count_before=$(find "$work/etc" -maxdepth 1 -name 'rules.bak.*' | wc -l)
: >"$work/dl.log"
run_crs ok || fail "cached CRS rerun failed"
assert_eq '' "$(<"$work/dl.log")" "same-version CRS/plugin rerun downloaded again"
assert_eq "$backup_count_before" "$(find "$work/etc" -maxdepth 1 -name 'rules.bak.*' | wc -l)" "cached rerun created a new backup"

# Updating to a different version replaces the old set and prunes older timestamped backups.
printf 'old backup\n' >"$work/etc/old-marker"
mkdir -p "$work/etc/rules.bak.20000101000000"
printf 'old rule\n' >"$work/etc/rules.bak.20000101000000/LOCAL.conf"
printf 'old setup\n' >"$work/etc/rules.bak.20000101000000.setup"
printf '4.30.0\n' >"$work/etc/.lyquix-crs-version"
: >"$work/dl.log"
run_crs ok || fail "CRS version update failed"
grep -q 'coreruleset-4.31.0-minimal.tar.gz' "$work/dl.log" || fail "changed CRS version was not downloaded"
[[ ! -e "$work/etc/rules.bak.20000101000000" ]] || fail "old rules backup was not pruned"
[[ ! -e "$work/etc/rules.bak.20000101000000.setup" ]] || fail "old setup backup was not pruned"
assert_eq 1 "$(find "$work/etc" -maxdepth 1 -name 'rules.bak.*' ! -name '*.setup' | wc -l)" "only the newest backup should remain"
assert_eq '4.31.0' "$(<"$work/etc/.lyquix-crs-version")" "updated CRS version marker"

seed
# Download failure must abort before touching the active rules or setup; the
# old files are the assertion, not just the exit code.
run_crs dlfail && fail "download failure must abort"
assert_eq 'local rule' "$(<"$work/etc/rules/LOCAL.conf")" "rules untouched after download failure"
assert_eq 'local setup' "$(<"$work/etc/owasp-crs-setup.conf")" "setup untouched after download failure"

seed
# A failed swap must restore the old rules/setup and leave no partial new rule
# active. This is the atomicity guarantee: a half-installed CRS could leave
# ModSecurity without its setup or its rules.
run_crs mvfail && fail "swap failure must abort"
assert_eq 'local rule' "$(<"$work/etc/rules/LOCAL.conf")" "rules restored after swap failure"
assert_eq 'local setup' "$(<"$work/etc/owasp-crs-setup.conf")" "setup restored after swap failure"
[[ ! -e "$work/etc/rules/REQUEST-901.conf" ]] || fail "partial new rules left active"

echo "PASS: supply chain"
