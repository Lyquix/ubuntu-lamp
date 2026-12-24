#!/usr/bin/env bash
# Version: 6.0.0
# Update entrypoint; check/update flow and bootstrap live in update/main.sh.
LYQUIX_ENTRYPOINT=1
set -Eeuo pipefail
LIB_DIR="${LIB_DIR:-/usr/local/lib/lyquix}"
OS_RELEASE="${OS_RELEASE:-/etc/os-release}"
if [[ -n "${LYQUIX_UPDATE_ARCHIVE_ROOT:-}" ]]; then
  root=$LYQUIX_UPDATE_ARCHIVE_ROOT
  [[ -d "$root" && ! -L "$root" ]] || { echo "ERROR: LYQUIX_UPDATE_ARCHIVE_ROOT is not a directory" >&2; exit 1; }
  host_ver=$(sed -n 's/^VERSION_ID=//p' "$OS_RELEASE" | head -n 1 | tr -d '"')
  [[ "$host_ver" =~ ^[0-9]{2}\.[0-9]{2}$ ]] || { echo "ERROR: cannot read Ubuntu release from $OS_RELEASE" >&2; exit 1; }
  main_file=""
  for d in "$root"/scripts/lib/[0-9][0-9].[0-9][0-9]; do
    [[ -d "$d" && ! -L "$d" ]] || continue
    [[ -f "$d/shared/versioning.sh" && ! -L "$d/shared/versioning.sh" && -f "$d/update/main.sh" && ! -L "$d/update/main.sh" ]] || continue
    ver=${d##*/}
    [[ "$(printf '%s\n%s\n' "$ver" "$host_ver" | sort -V | head -n 1)" == "$ver" ]] || continue
    main_file="$d/update/main.sh"
  done
  [[ -n "$main_file" ]] || { echo "ERROR: release archive has no usable update/main.sh for Ubuntu $host_ver" >&2; exit 1; }
  . "$main_file"
else
  [[ -r "$LIB_DIR/update/main.sh" ]] || { echo "Missing $LIB_DIR/update/main.sh, run lamp-ubuntu.sh first" >&2; exit 1; }
  . "$LIB_DIR/update/main.sh"
fi
update_main "$@"
