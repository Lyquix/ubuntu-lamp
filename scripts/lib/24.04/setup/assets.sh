#!/usr/bin/env bash
# shellcheck shell=bash
# Version: 6.0.0
# Installed asset module for the setup/update flow. Sourced, never executed.
#
# Resolves the effective-Ubuntu asset tree (scripts/lib, scripts/sbin,
# templates) and maps each key to its canonical installed destination:
#   scripts/lib/*  -> $LIB_DIR/*       0644
#   scripts/sbin/* -> $SBIN_DIR/*      0750
#   templates/*    -> $TEMPLATE_DIR/*  0644
# assets_check reports missing, outdated, mode and owner drift without changing
# anything; assets_apply installs the resolved files with install_asset, rewrites
# the old WP-CLI bootstrap path when upgrading a WordPress host, and removes
# obsolete files left by older installed layouts only after all installs succeed.

# Entry-point guard: executable entry points set LYQUIX_ENTRYPOINT=1 before sourcing libraries.
if [[ "${BASH_SOURCE[0]}" == "$0" || "${LYQUIX_ENTRYPOINT:-}" != 1 ]]; then
  echo "ERROR: ${BASH_SOURCE[0]##*/} is a library and must be sourced from a Lyquix entry point" >&2
  exit 1
fi

_assets_script_dir=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
if ! declare -F log_msg >/dev/null 2>&1; then
  for _assets_dep in "$_assets_script_dir/../shared/common.sh" "$_assets_script_dir/../../24.04/shared/common.sh"; do
    if [[ -f "$_assets_dep" ]]; then
      # shellcheck source=../shared/common.sh
      . "$_assets_dep"
      break
    fi
  done
fi
if ! declare -F resolved_assets >/dev/null 2>&1; then
  for _assets_dep in "$_assets_script_dir/../shared/versioning.sh" "$_assets_script_dir/../../24.04/shared/versioning.sh"; do
    if [[ -f "$_assets_dep" ]]; then
      # shellcheck source=../shared/versioning.sh
      . "$_assets_dep"
      break
    fi
  done
fi
unset _assets_script_dir _assets_dep

: "${LIB_DIR:=/usr/local/lib/lyquix}"
: "${SBIN_DIR:=/usr/local/sbin}"
TEMPLATE_DIR="${TEMPLATE_DIR:-$LIB_DIR/templates}"
: "${ASSET_OWNER:=root}"
: "${ASSET_GROUP:=root}"
: "${ENGINE_DRY_RUN:=1}"

# _assets_key_destination KEY
# Print "DEST<TAB>MODE" for a resolved asset key, or return 1 for keys outside
# the installed areas.
_assets_key_destination() {
  local key=$1 dest mode
  case "$key" in
    scripts/lib/*)  dest="$LIB_DIR/${key#scripts/lib/}"; mode=0644 ;;
    scripts/sbin/*) dest="$SBIN_DIR/${key#scripts/sbin/}"; mode=0750 ;;
    templates/*)    dest="$TEMPLATE_DIR/${key#templates/}"; mode=0644 ;;
    *) return 1 ;;
  esac
  printf '%s\t%s\n' "$dest" "$mode"
}

# Old installed locations from before the workflow-directory reorganization and the wp/ helper directory move.
# Only regular files and symlinks at these exact paths are removed during assets_apply.
_assets_obsolete_paths() {
  local path
  for path in \
    "$LIB_DIR/common.sh" "$LIB_DIR/setupenv.sh" "$LIB_DIR/versioning.sh" \
    "$LIB_DIR/release.sh" "$LIB_DIR/release-tags.sh" "$LIB_DIR/installer.sh" \
    "$LIB_DIR/tailnet.sh" "$LIB_DIR/firewall.sh" \
    "$LIB_DIR/wp-cli-bootstrap.php" "$LIB_DIR/wp-cron-detect.php" \
    "$LIB_DIR/setup/engine.sh" "$LIB_DIR/setup/merge.sh" \
    "$LIB_DIR/setup/update-run.sh" \
    "$LIB_DIR/setup/migrate-common.sh" "$LIB_DIR/setup/migrate-report.sh" \
    "$LIB_DIR/setup/migrate-payload.sh" "$LIB_DIR/setup/migrate-transfer.sh" \
    "$LIB_DIR/setup/migrate-gateway.sh" "$LIB_DIR/setup/migrate-ssh-wrapper.sh" \
    "$LIB_DIR/setup/migrate-source.sh" "$LIB_DIR/setup/migrate-target.sh" \
    "$SBIN_DIR/site-migrate-gateway.sh"; do
    printf '%s\tfile\n' "$path"
  done
}

# _assets_migrate_wp_cli_config
# Existing WordPress installations use /var/www/.wp-cli/config.yml with the old flat bootstrap path. Before
# removing the obsolete root helper files, replace that path with the new wp/ location atomically, preserving
# the file mode/owner and any unrelated lines. WPCLI_CONFIG_FILE is a test override; production uses the
# www-data-owned config written by the installer and target provisioning.
_assets_migrate_wp_cli_config() {
  local config=${WPCLI_CONFIG_FILE:-/var/www/.wp-cli/config.yml}
  local old="${LIB_DIR%/}/wp-cli-bootstrap.php" new="${LIB_DIR%/}/wp/wp-cli-bootstrap.php"
  local dir base tmp mode owner line
  [[ -f "$config" && ! -L "$config" ]] || return 0
  grep -qF -- "$old" "$config" || return 0
  dir=$(dirname -- "$config")
  base=$(basename -- "$config")
  if ! tmp=$(umask 077; mktemp "$dir/.$base.XXXXXX"); then
    log_error "assets_apply: cannot create temporary WP-CLI config in $dir"
    return 1
  fi
  if ! { while IFS= read -r line || [[ -n "$line" ]]; do
      printf '%s\n' "${line//"$old"/"$new"}"
    done <"$config" >"$tmp"; }; then
    rm -f -- "$tmp"
    log_error "assets_apply: cannot rewrite WP-CLI config $config"
    return 1
  fi
  if ! mode=$(stat -c '%a' "$config") || ! owner=$(stat -c '%u:%g' "$config") || ! chmod "$mode" "$tmp"; then
    rm -f -- "$tmp"
    log_error "assets_apply: cannot preserve attributes of WP-CLI config $config"
    return 1
  fi
  if [[ "$(stat -c '%u:%g' "$tmp")" != "$owner" ]] && ! chown "$owner" "$tmp"; then
    rm -f -- "$tmp"
    log_error "assets_apply: cannot preserve owner of WP-CLI config $config"
    return 1
  fi
  if ! mv -f -- "$tmp" "$config"; then
    rm -f -- "$tmp"
    log_error "assets_apply: cannot replace WP-CLI config $config"
    return 1
  fi
  log_msg "Migrated WP-CLI bootstrap path in $config"
  return 0
}

# _assets_cleanup_obsolete
# Remove regular files and symlinks at the obsolete paths listed by _assets_obsolete_paths. Directories and
# all other paths are left untouched; a removal failure aborts assets_apply.
_assets_cleanup_obsolete() {
  local path kind
  while IFS=$'\t' read -r path kind; do
    [[ "$kind" == file ]] || continue
    if [[ -L "$path" || -f "$path" ]]; then
      log_msg "Removing obsolete asset: $path"
      rm -f -- "$path" || return 1
    fi
  done < <(_assets_obsolete_paths)
  return 0
}

# assets_resolve
# Print the resolved asset list ("KEY<TAB>SOURCE" lines) for the running
# Ubuntu release. In fresh installs and updates LYQUIX_ASSET_ROOT points at the
# validated tag archive; the installed tree is the destination side of the
# comparison.
assets_resolve() {
  if [[ -z "${LYQUIX_ASSET_ROOT:-}" || -z "${LYQUIX_UBUNTU_RELEASE:-}" ]]; then
    log_error "assets_resolve: LYQUIX_ASSET_ROOT and LYQUIX_UBUNTU_RELEASE are required"
    return 1
  fi
  resolved_assets "$LYQUIX_ASSET_ROOT" "$LYQUIX_UBUNTU_RELEASE"
}

# Return 0 when DEST is a regular non-symlink with MODE/owner and the same SHA-256 as SRC.
_assets_file_matches() { # SRC DEST MODE
  local src=$1 dest=$2 mode=$3 src_sum dest_sum
  [[ -f "$dest" && ! -L "$dest" ]] || return 1
  [[ "$(stat -c '%a' "$dest")" == "${mode#0}" ]] || return 1
  [[ "$(stat -c '%U:%G' "$dest")" == "${ASSET_OWNER}:${ASSET_GROUP}" ]] || return 1
  src_sum=$(sha256sum -- "$src" | awk '{print $1}')
  dest_sum=$(sha256sum -- "$dest" | awk '{print $1}')
  [[ "$src_sum" == "$dest_sum" ]]
}

# assets_check
# Report every missing, outdated, mode-mismatched or owner-mismatched installed
# asset without changing the system. Returns 0 after reporting drift; returns 1
# only when the asset tree cannot be resolved.
assets_check() {
  local resolved key src spec dest mode
  local actual_mode actual_owner src_sum dest_sum
  if ! resolved=$(assets_resolve); then
    return 1
  fi
  [[ -n "$resolved" ]] || { log_error "assets_check: no assets resolved"; return 1; }
  while IFS=$'\t' read -r key src; do
    [[ -n "$key" ]] || continue
    spec=$(_assets_key_destination "$key") || continue
    IFS=$'\t' read -r dest mode <<<"$spec"
    if [[ ! -e "$dest" && ! -L "$dest" ]]; then
      log_msg "Asset missing: $dest"
      continue
    fi
    if [[ ! -f "$dest" || -L "$dest" ]]; then
      log_msg "Asset missing (not a regular file): $dest"
      continue
    fi
    actual_mode=$(stat -c '%a' "$dest")
    if [[ "$actual_mode" != "${mode#0}" ]]; then
      log_msg "Asset mode mismatch: $dest (expected ${mode#0}, found $actual_mode)"
    fi
    actual_owner=$(stat -c '%U:%G' "$dest")
    if [[ "$actual_owner" != "${ASSET_OWNER}:${ASSET_GROUP}" ]]; then
      log_msg "Asset owner mismatch: $dest (expected ${ASSET_OWNER}:${ASSET_GROUP}, found $actual_owner)"
    fi
    src_sum=$(sha256sum -- "$src" | awk '{print $1}')
    dest_sum=$(sha256sum -- "$dest" | awk '{print $1}')
    if [[ "$src_sum" != "$dest_sum" ]]; then
      log_msg "Asset outdated: $dest"
      diff -u --label "$dest" --label "$src" "$dest" "$src" || true
    fi
  done <<<"$resolved"
  return 0
}

# assets_apply
# Install the resolved assets to their canonical paths with modes 0644/0750 and
# owner/group ASSET_OWNER:ASSET_GROUP (root:root by default), using
# install_asset. Files already matching content, mode and owner are left
# untouched. In dry-run mode (ENGINE_DRY_RUN=1) this is read-only.
assets_apply() {
  if [[ "${ENGINE_DRY_RUN:-1}" == 1 ]]; then
    assets_check
    return $?
  fi
  local resolved key src spec dest mode
  if ! resolved=$(assets_resolve); then
    return 1
  fi
  [[ -n "$resolved" ]] || { log_error "assets_apply: no assets resolved"; return 1; }
  if ! install -d -m 755 -o "$ASSET_OWNER" -g "$ASSET_GROUP" "$LIB_DIR" "$TEMPLATE_DIR" "$SBIN_DIR"; then
    log_error "assets_apply: cannot create asset directories"
    return 1
  fi
  while IFS=$'\t' read -r key src; do
    [[ -n "$key" ]] || continue
    spec=$(_assets_key_destination "$key") || continue
    IFS=$'\t' read -r dest mode <<<"$spec"
    if _assets_file_matches "$src" "$dest" "$mode"; then
      continue
    fi
    if [[ -e "$dest" || -L "$dest" ]]; then
      log_msg "Updating asset: $dest"
    else
      log_msg "Installing asset: $dest"
    fi
    if ! install_asset "$src" "$dest" "$mode" "$ASSET_OWNER" "$ASSET_GROUP"; then
      log_error "assets_apply: failed to install $dest"
      return 1
    fi
  done <<<"$resolved"
  _assets_migrate_wp_cli_config || return 1
  _assets_cleanup_obsolete || return 1
  return 0
}
