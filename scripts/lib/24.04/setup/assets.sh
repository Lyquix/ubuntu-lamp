#!/usr/bin/env bash
# shellcheck shell=bash
# Version: 6.0.0
# Installed asset module for the setup/update flow. Sourced, never executed.
#
# Resolves the effective-Ubuntu asset tree (scripts/lib, scripts/sbin,
# templates) and maps each key to its canonical flattened destination:
#   scripts/lib/*  -> $LIB_DIR/*       0644
#   scripts/sbin/* -> $SBIN_DIR/*      0750
#   templates/*    -> $TEMPLATE_DIR/*  0644
# assets_check reports missing, outdated, mode and owner drift without changing
# anything; assets_apply installs the resolved files with install_asset.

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

# assets_resolve
# Print the resolved asset list ("KEY<TAB>SOURCE" lines) for the running
# Ubuntu release. In fresh installs and updates LYQUIX_ASSET_ROOT points at the
# validated tag archive; the installed flattened tree is the destination side
# of the comparison.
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
  return 0
}
