#!/usr/bin/env bash
# shellcheck shell=bash
# Version: 6.0.0
#
# archive.sh - shared release archive helpers for the tag-chain updater.
#
# Sourced, never executed. Provides versioned versioning selection inside a downloaded tag archive, archive-local
# asset resolution using the archive's own versioning helpers, and validated archive download/extraction.

# Entry-point guard: executable entry points set LYQUIX_ENTRYPOINT=1 before sourcing libraries.
if [[ "${BASH_SOURCE[0]}" == "$0" || "${LYQUIX_ENTRYPOINT:-}" != 1 ]]; then
  echo "ERROR: ${BASH_SOURCE[0]##*/} is a library and must be sourced from a Lyquix entry point" >&2
  exit 1
fi

_archive_script_dir=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
if ! declare -F log_error >/dev/null 2>&1; then . "$_archive_script_dir/common.sh"; fi
if ! declare -F ubuntu_release_effective >/dev/null 2>&1; then . "$_archive_script_dir/versioning.sh"; fi
if ! declare -F tag_archive_url >/dev/null 2>&1; then . "$_archive_script_dir/tags.sh"; fi
unset _archive_script_dir

# archive_select_versioning ROOT TARGET: newest scripts/lib/<ver>/shared/versioning.sh <= TARGET
archive_select_versioning() {
  local root=$1 target=$2 dir ver versioning=""
  for dir in "$root"/scripts/lib/[0-9][0-9].[0-9][0-9]; do
    [[ -d "$dir" && ! -L "$dir" ]] || continue
    ver=${dir##*/}
    [[ -f "$dir/shared/versioning.sh" && ! -L "$dir/shared/versioning.sh" ]] || continue
    if [[ "$(printf '%s\n%s\n' "$ver" "$target" | sort -V | head -n 1)" == "$ver" ]]; then
      versioning="$dir/shared/versioning.sh"
    fi
  done
  [[ -n "$versioning" ]] || return 1
  printf '%s\n' "$versioning"
}

# archive_asset ROOT AREA RELPATH TARGET: resolve an archive asset with the archive's own versioning.sh.
archive_asset() { # ROOT AREA RELPATH TARGET
  local root=$1 area=$2 rel=$3 target=$4 versioning
  versioning=$(archive_select_versioning "$root" "$target") || return 1
  (
    # shellcheck source=/dev/null
    . "$versioning"
    resolve_asset "$root" "$area" "$rel" "$target"
  )
}

# archive_download_tag TAG DEST: download and extract TAG into a private DEST, validate its archive root and
# effective-Ubuntu asset tree, and print the extracted archive root. DEST is created 0700 when needed.
archive_download_tag() { # TAG DEST
  local tag=${1:-} dest=${2:-} target url archive root versioning top_count
  [[ "$tag" =~ ^v[0-9]+\.[0-9]+\.[0-9]+$ ]] || { log_error "invalid release tag: ${tag:-}"; return 1; }
  [[ -n "$dest" ]] || { log_error "archive_download_tag: destination directory is required"; return 1; }
  target=${UPDATE_UBUNTU_VERSION:-}
  if [[ -z "$target" ]]; then
    if declare -F ubuntu_release_effective >/dev/null 2>&1; then
      target=$(ubuntu_release_effective "${OS_RELEASE:-/etc/os-release}") || {
        log_error "Unsupported Ubuntu release; this updater supports Ubuntu 24.04 and newer."; return 1; }
    else
      log_error "archive_download_tag: Ubuntu release is not resolved"; return 1
    fi
  fi
  declare -F tag_archive_url >/dev/null 2>&1 || { log_error "archive_download_tag: tags helper is not loaded"; return 1; }
  ( umask 077; mkdir -p -- "$dest" ) || { log_error "cannot create temporary directory: $dest"; return 1; }
  chmod 700 "$dest" || { log_error "cannot secure temporary directory: $dest"; return 1; }
  url=$(tag_archive_url "$tag") || { log_error "invalid release tag: $tag"; return 1; }
  archive="$dest/$tag.tar.gz"
  curl -fsSL --retry 3 --connect-timeout 10 --max-time 120 "$url" -o "$archive" \
    || { log_error "cannot download release $tag archive"; return 1; }
  tar --no-same-owner --no-same-permissions -xzf "$archive" -C "$dest" \
    || { log_error "cannot extract release $tag archive"; return 1; }
  rm -f -- "$archive"
  root="$dest/ubuntu-lamp-${tag#v}"
  [[ -d "$root" && ! -L "$root" ]] \
    || { log_error "release $tag archive has an unexpected archive root (expected ubuntu-lamp-${tag#v})"; return 1; }
  top_count=$(find "$dest" -mindepth 1 -maxdepth 1 -print | wc -l)
  [[ "$top_count" -eq 1 ]] || { log_error "release $tag archive has an unexpected archive root layout"; return 1; }
  versioning=$(archive_select_versioning "$root" "$target") \
    || { log_error "release $tag archive is missing versioned asset directories"; return 1; }
  if ! ( . "$versioning" && validate_asset_root "$root" "$target" ) >/dev/null 2>&1; then
    log_error "release $tag archive is missing versioned asset directories"
    return 1
  fi
  printf '%s\n' "$root"
}
