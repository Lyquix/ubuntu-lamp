#!/usr/bin/env bash
# Version: 6.0.0
#
# versioning.sh - effective-Ubuntu asset resolution for the Lyquix Ubuntu LAMP tree.
#
# Sourced, never executed. This file only defines functions; sourcing it does not touch the host.
# It is used by the launcher, the updater and the installer to decide which versioned asset applies
# to a running Ubuntu release:
#   - assets live under scripts/lib/<NN.NN>/, scripts/sbin/<NN.NN>/ and templates/<NN.NN>/
#   - every version directory <= the running Ubuntu release participates, in ascending order
#   - a newer tree overrides the same relative path; all other files are inherited from older trees
#
# Symlinked version directories and asset files are skipped (never returned or installed) so a link
# in an archive cannot redirect execution or reads outside the resolved asset tree.

# Entry-point guard: executable entry points set LYQUIX_ENTRYPOINT=1 before sourcing libraries.
if [[ "${BASH_SOURCE[0]}" == "$0" || "${LYQUIX_ENTRYPOINT:-}" != 1 ]]; then
  echo "ERROR: ${BASH_SOURCE[0]##*/} is a library and must be sourced from a Lyquix entry point" >&2
  exit 1
fi

# ubuntu_version_le A B
# Return 0 when Ubuntu release A is less than or equal to release B. Both arguments are NN.NN
# strings; sort -V provides the numeric version order (24.04 < 24.10 < 26.04).
ubuntu_version_le() { # ubuntu_version_le A B -> 0 when A <= B
  [[ "$(printf '%s\n%s\n' "$1" "$2" | sort -V | head -n 1)" == "$1" ]]
}

# ubuntu_release_effective [OS_RELEASE_FILE]
# Print the effective Ubuntu release for the host, read from OS_RELEASE_FILE (default /etc/os-release)
# as data, never sourced. Requires ID=ubuntu, a VERSION_ID of NN.NN, and 24.04 <= VERSION_ID.
#
# The current implementation is the identity for supported releases: it prints VERSION_ID unchanged
# (24.04 -> 24.04, 26.04 -> 26.04, ...). The launcher checks that this result equals VERSION_ID, so
# introducing a non-identity mapping for an interim release requires updating the launcher as well.
#
# Prints nothing and returns 1 for any unsupported or unreadable input.
ubuntu_release_effective() { # ubuntu_release_effective [OS_RELEASE_FILE]
  local file=${1:-/etc/os-release} id version
  [[ -r "$file" ]] || return 1
  id=$(sed -n 's/^ID=//p' "$file" | head -n 1 | tr -d '"')
  version=$(sed -n 's/^VERSION_ID=//p' "$file" | head -n 1 | tr -d '"')
  [[ "$id" == ubuntu && "$version" =~ ^[0-9]{2}\.[0-9]{2}$ ]] || return 1
  ubuntu_version_le 24.04 "$version" || return 1
  printf '%s\n' "$version"
}

# asset_version_dirs ROOT AREA TARGET
# Print the version directory names (NN.NN) under ROOT/AREA that are <= TARGET, one per line in
# ascending version order. ROOT/AREA and each version directory must be real directories, not
# symlinks; a missing or symlinked AREA returns 1. Non-matching entries are ignored, and an existing
# AREA with no eligible version directory succeeds with empty output.
asset_version_dirs() { # asset_version_dirs ROOT AREA TARGET
  local root=$1 area=$2 target=$3 dir ver
  [[ -d "$root/$area" && ! -L "$root/$area" ]] || return 1
  for dir in "$root/$area"/[0-9][0-9].[0-9][0-9]; do
    [[ -d "$dir" && ! -L "$dir" ]] || continue
    ver=${dir##*/}
    ubuntu_version_le "$ver" "$target" && printf '%s\n' "$ver"
  done | sort -V
}

# resolve_asset ROOT AREA RELPATH TARGET
# Print the full path of the newest applicable copy of one asset: the highest version directory
# (<= TARGET) under ROOT/AREA that contains RELPATH as a regular, non-symlink file. Returns 1 and
# prints nothing when no eligible version directory contains it.
# A symlinked candidate is skipped, so an older regular copy (if one exists) wins.
resolve_asset() { # resolve_asset ROOT AREA RELPATH TARGET -> prints newest matching source
  local root=$1 area=$2 rel=$3 target=$4 ver found="" found_path=""
  while IFS= read -r ver; do
    if [[ -f "$root/$area/$ver/$rel" && ! -L "$root/$area/$ver/$rel" ]]; then
      found_path="$root/$area/$ver/$rel"
    fi
  done < <(asset_version_dirs "$root" "$area" "$target")
  [[ -n "$found_path" ]] || return 1
  printf '%s\n' "$found_path"
}

# resolved_assets ROOT TARGET
# Print the complete flattened asset map for ROOT as "AREA/RELPATH<TAB>SOURCE" lines sorted by path.
# For each of scripts/lib, scripts/sbin and templates, files from eligible version directories are
# merged in ascending order, with a newer file replacing the same relative path from an older tree.
# Only regular, non-symlink files are included.
resolved_assets() { # resolved_assets ROOT TARGET -> AREA/RELPATH<TAB>SOURCE sorted by path
  local root=$1 target=$2 area ver file rel key
  local -A chosen=()
  for area in scripts/lib scripts/sbin templates; do
    while IFS= read -r ver; do
      while IFS= read -r -d '' file; do
        rel=${file#"$root/$area/$ver/"}
        key="$area/$rel"
        chosen["$key"]=$file
      done < <(find "$root/$area/$ver" -type f ! -type l -print0)
    done < <(asset_version_dirs "$root" "$area" "$target")
  done
  for key in "${!chosen[@]}"; do
    printf '%s\t%s\n' "$key" "${chosen[$key]}"
  done | sort
}

# validate_asset_root ROOT TARGET
# Check the minimum archive shape required before running code from ROOT: scripts/lib/shared/common.sh
# must resolve for TARGET, and the resolved map must contain at least one scripts/sbin/ asset and at
# least one templates/ asset. Other entrypoints (shared/release.sh, setup/main.sh, other setup/ modules,
# update/converge.sh) are resolved by their callers with specific error messages. Returns 0 when
# valid, 1 otherwise.
validate_asset_root() { # validate_asset_root ROOT TARGET
  local root=$1 target=$2 assets line has_sbin=0 has_templates=0
  resolve_asset "$root" scripts/lib shared/common.sh "$target" >/dev/null || return 1
  # Capture the map once and scan it in-shell. Piping resolved_assets into `grep -q` could fail
  # under pipefail with SIGPIPE if grep exits early on a large asset tree.
  assets=$(resolved_assets "$root" "$target") || return 1
  while IFS= read -r line; do
    case "$line" in
      scripts/sbin/*) has_sbin=1 ;;
      templates/*) has_templates=1 ;;
    esac
  done <<< "$assets"
  [[ $has_sbin -eq 1 && $has_templates -eq 1 ]]
}
