#!/usr/bin/env bash
# shellcheck shell=bash
# Version: 6.0.0
# WP-CLI setup module for the setup/update flow. Sourced, never executed.
#
# Installs a pinned WP-CLI phar into /usr/local/bin/wp after verifying its SHA-256 through download_verified.
# wpcli_check reports missing, outdated, mode and owner drift without network access; wpcli_apply installs or
# repairs the binary through the shared engine so a failed update can roll it back.

# Entry-point guard: executable entry points set LYQUIX_ENTRYPOINT=1 before sourcing libraries.
if [[ "${BASH_SOURCE[0]}" == "$0" || "${LYQUIX_ENTRYPOINT:-}" != 1 ]]; then
  echo "ERROR: ${BASH_SOURCE[0]##*/} is a library and must be sourced from a Lyquix entry point" >&2
  exit 1
fi

_wpcli_script_dir=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
if ! declare -F log_msg >/dev/null 2>&1; then
  for _wpcli_dep in "$_wpcli_script_dir/../shared/common.sh" "$_wpcli_script_dir/../../24.04/shared/common.sh"; do
    if [[ -f "$_wpcli_dep" ]]; then
      # shellcheck source=../shared/common.sh
      . "$_wpcli_dep"
      break
    fi
  done
fi
if ! declare -F engine_manage_file >/dev/null 2>&1; then
  for _wpcli_dep in "$_wpcli_script_dir/../shared/engine.sh" "$_wpcli_script_dir/../../24.04/shared/engine.sh"; do
    if [[ -f "$_wpcli_dep" ]]; then
      # shellcheck source=../shared/engine.sh
      . "$_wpcli_dep"
      break
    fi
  done
fi
unset _wpcli_script_dir _wpcli_dep

: "${WPCLI_BIN:=/usr/local/bin/wp}"
: "${WPCLI_OWNER:=root}"
: "${WPCLI_GROUP:=root}"
: "${WPCLI_VERSION:=3.0.1}"
# SHA-256 of wp-cli-3.0.1.phar from the official GitHub release (published sha256 asset).
: "${WPCLI_SHA256:=9fa301a5a49818abc77f5a0c70656978487cefc53150c1abc3ac2562d733a161}"
: "${WPCLI_URL:=https://github.com/wp-cli/wp-cli/releases/download/v${WPCLI_VERSION}/wp-cli-${WPCLI_VERSION}.phar}"
: "${ENGINE_DRY_RUN:=1}"

# True when PATH is a regular non-symlink file with MODE and WPCLI_OWNER:WPCLI_GROUP.
_wpcli_attributes_match() { # PATH MODE
  local path=$1 mode=$2
  [[ -f "$path" && ! -L "$path" ]] || return 1
  [[ "$(stat -c '%a' "$path")" == "${mode#0}" ]] || return 1
  [[ "$(stat -c '%U:%G' "$path")" == "${WPCLI_OWNER}:${WPCLI_GROUP}" ]] || return 1
  return 0
}

# True when PATH has the expected SHA-256 and non-symlink regular file type.
_wpcli_content_matches() { # PATH
  local path=$1 actual
  [[ -f "$path" && ! -L "$path" ]] || return 1
  actual=$(sha256sum -- "$path" 2>/dev/null | awk '{print $1}') || return 1
  [[ "$actual" == "$WPCLI_SHA256" ]]
}

# wpcli_check
# Read-only report of missing, outdated, mode and owner drift for the pinned WP-CLI binary.
wpcli_check() {
  local actual_mode actual_owner
  if [[ ! -e "$WPCLI_BIN" && ! -L "$WPCLI_BIN" ]]; then
    log_msg "Wpcli check: missing $WPCLI_BIN"
    return 0
  fi
  if [[ ! -f "$WPCLI_BIN" || -L "$WPCLI_BIN" ]]; then
    log_msg "Wpcli check: missing (not a regular file) $WPCLI_BIN"
    return 0
  fi
  if ! _wpcli_content_matches "$WPCLI_BIN"; then
    log_msg "Wpcli check: outdated $WPCLI_BIN (expected WP-CLI $WPCLI_VERSION)"
  fi
  actual_mode=$(stat -c '%a' "$WPCLI_BIN") || return 1
  if [[ "$actual_mode" != 755 ]]; then
    log_msg "Wpcli check: mode mismatch $WPCLI_BIN (expected 755, found $actual_mode)"
  fi
  actual_owner=$(stat -c '%U:%G' "$WPCLI_BIN") || return 1
  if [[ "$actual_owner" != "${WPCLI_OWNER}:${WPCLI_GROUP}" ]]; then
    log_msg "Wpcli check: owner mismatch $WPCLI_BIN (expected ${WPCLI_OWNER}:${WPCLI_GROUP}, found $actual_owner)"
  fi
  return 0
}

# _wpcli_apply_core MODE(fresh|update)
_wpcli_apply_core() {
  local mode=$1 tmp
  if [[ "$mode" != fresh && "$mode" != update ]]; then
    log_error "wpcli: unknown mode $mode"
    return 1
  fi
  if [[ -L "$WPCLI_BIN" || ( -e "$WPCLI_BIN" && ! -f "$WPCLI_BIN" ) ]]; then
    log_error "wpcli: refusing to manage non-regular file $WPCLI_BIN"
    return 1
  fi
  if [[ -f "$WPCLI_BIN" ]] && _wpcli_content_matches "$WPCLI_BIN" && _wpcli_attributes_match "$WPCLI_BIN" 0755; then
    log_msg "WP-CLI $WPCLI_VERSION is already installed at $WPCLI_BIN"
    return 0
  fi
  if ! tmp=$(umask 077; mktemp -d "${TMPDIR:-/tmp}/lyquix-wpcli.XXXXXX"); then
    log_error "wpcli: cannot create temporary directory"
    return 1
  fi
  if ! download_verified "$WPCLI_URL" "$tmp/wp" "$WPCLI_SHA256"; then
    rm -rf "$tmp"
    log_error "wpcli: cannot download WP-CLI $WPCLI_VERSION"
    return 1
  fi
  if ! engine_manage_file "$WPCLI_BIN" "$tmp/wp" 0755 "$WPCLI_OWNER" "$WPCLI_GROUP" exact; then
    rm -rf "$tmp"
    log_error "wpcli: cannot install $WPCLI_BIN"
    return 1
  fi
  rm -rf "$tmp"
  return 0
}

# Update-mode entry point: dry-run calls wpcli_check; otherwise install or repair the pinned binary.
wpcli_apply() {
  if [[ "${ENGINE_DRY_RUN:-1}" == 1 ]]; then
    wpcli_check
    return $?
  fi
  _wpcli_apply_core update
}

# Fresh-install entry point: dry-run calls wpcli_check; otherwise install the pinned binary.
wpcli_apply_fresh() {
  if [[ "${ENGINE_DRY_RUN:-1}" == 1 ]]; then
    wpcli_check
    return $?
  fi
  _wpcli_apply_core fresh
}
