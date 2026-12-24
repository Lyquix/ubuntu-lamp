#!/bin/bash
# Version: 6.0.0
#
# Ubuntu 24.04 / 26.04 (and newer) LAMP installer launcher (Lyquix)
# https://github.com/Lyquix/ubuntu-lamp
#
# This script is a thin launcher. It validates the running Ubuntu release, resolves the newest vX.Y.Z release tag
# from the GitHub tags API, downloads that tag's archive into a private temporary directory, validates the
# effective-Ubuntu asset tree, sources the shared libraries and hands off to the versioned installer. Nothing is
# installed or sourced from an unvalidated archive.
#
# Asset resolution is provided by the archive's newest versioning script (for 24.04, scripts/lib/24.04/shared/versioning.sh; or a
# newer scripts/lib/<version>/shared/versioning.sh whose effective Ubuntu release is <= the running release).
# The installer itself lives in scripts/lib/24.04/setup/main.sh and is invoked once through setup_main.
#
# With --migrate '<base64-manifest>' (printed by the source server) the launcher runs the site migration instead of
# the fresh install. An interrupted migration on this server is detected and offered for continuation first.

# Authorized entry point for the library guard.
LYQUIX_ENTRYPOINT=1

set -Eeuo pipefail

# --- Environment checks (must pass before anything is downloaded or changed) ---

[[ $EUID -eq 0 ]] || { echo "This script must be run as root!" >&2; exit 1; }

# Read the release fields without sourcing os-release; only Ubuntu >= 24.04 is supported.
OS_RELEASE=/etc/os-release
[[ -r "$OS_RELEASE" ]] || { echo "cannot read $OS_RELEASE; Ubuntu 24.04 or newer is required" >&2; exit 1; }
ID=$(sed -n 's/^ID=//p' "$OS_RELEASE" | head -n 1 | tr -d '"')
VERSION_ID=$(sed -n 's/^VERSION_ID=//p' "$OS_RELEASE" | head -n 1 | tr -d '"')
PRETTY_NAME=$(sed -n 's/^PRETTY_NAME=//p' "$OS_RELEASE" | head -n 1 | tr -d '"')
[[ "$ID" == ubuntu && "$VERSION_ID" =~ ^[0-9]{2}\.[0-9]{2}$ ]] || {
  echo "Unsupported Ubuntu release: ${PRETTY_NAME:-unknown}. This installer supports Ubuntu 24.04 and newer." >&2; exit 1; }
[[ "$(printf '%s\n24.04\n' "$VERSION_ID" | sort -V | head -n 1)" == 24.04 ]] || {
  echo "Unsupported Ubuntu release: ${PRETTY_NAME:-unknown}. This installer supports Ubuntu 24.04 and newer." >&2; exit 1; }

# --- Arguments and interrupted migration ---

# MIGRATE_MODE: 0 fresh install, 1 migration from a manifest, 2 continue an interrupted migration.
MIGRATE_MODE=0 MIGRATE_MANIFEST="" MIGRATE_TARGET_SESSION_DIR=""
usage() { echo "Usage: lamp-ubuntu.sh [--migrate '<base64-manifest>']" >&2; exit 2; }
case "${1-}" in
  "") [[ $# -eq 0 ]] || usage ;;
  --migrate) [[ $# -eq 2 ]] || usage; MIGRATE_MODE=1; MIGRATE_MANIFEST=$2 ;;
  *) echo "Unknown argument: $1" >&2; usage ;;
esac

# The state files are read as data. Detection happens before anything is downloaded.
interrupted=()
state_root=${MIGRATE_STATE_ROOT:-/var/lib/lyquix/site-migrate}
for d in "${state_root%/}"/*; do
  [[ -d "$d/state" && ! -L "$d" ]] || continue
  [[ "$(cat "$d/state/role" 2>/dev/null || true)" == target \
    && "$(cat "$d/state/status" 2>/dev/null || true)" == active ]] || continue
  interrupted+=("$d")
done
if (( ${#interrupted[@]} > 1 )); then
  echo "multiple interrupted target migration sessions found; inspect ${interrupted[0]%/*}" >&2
  exit 1
fi
if (( ${#interrupted[@]} == 1 )); then
  d=${interrupted[0]}
  printf 'Interrupted target migration session found: %s\n  state: %s  release: %s\n' "${d##*/}" \
    "$(cat "$d/state/milestone" 2>/dev/null || echo unknown)" \
    "$(cat "$d/state/release_tag" 2>/dev/null || echo unknown)"
  while :; do
    read -rp 'Continue this session? [Y/n] ' answer || answer=n
    case "${answer:-y}" in
      [Yy]*) MIGRATE_MODE=2; MIGRATE_TARGET_SESSION_DIR=$d; break ;;
      [Nn]*) exit 0 ;;
      *) echo "Please answer y or n" >&2 ;;
    esac
  done
fi

# --- Download workspace ---
#
# ASSET_DIR is the private temporary directory created for this run. It holds the downloaded tags JSON,
# the release tarball and the extracted archive, and is removed by the EXIT trap when the run ends.
# ASSET_ROOT (set below) is the extracted repository root inside ASSET_DIR, i.e. the parent of scripts/
# and templates/ for the downloaded tag. Both refer to the downloaded release, not to code already on
# the host (installed helpers live under /usr/local/lib/lyquix and /usr/local/sbin).

ASSET_DIR=$(mktemp -d "${TMPDIR:-/tmp}/lyquix.XXXXXX") || { echo "cannot create temp dir" >&2; exit 1; }
cleanup_bootstrap() { [[ -z "${ASSET_DIR:-}" ]] || rm -rf "$ASSET_DIR"; }
trap cleanup_bootstrap EXIT

# A continued migration uses the release it started with. Otherwise resolve the newest strict vX.Y.Z tag from the
# GitHub tags API (numeric version sort; other tag names ignored).
if (( MIGRATE_MODE == 2 )); then
  LATEST_TAG=$(cat "$MIGRATE_TARGET_SESSION_DIR/state/release_tag" 2>/dev/null) || LATEST_TAG=""
  [[ "$LATEST_TAG" =~ ^v?[0-9]+\.[0-9]+\.[0-9]+$ ]] \
    || { echo "missing or invalid release in $MIGRATE_TARGET_SESSION_DIR" >&2; exit 1; }
  LATEST_TAG=v${LATEST_TAG#v}
else
  TAGS_API="https://api.github.com/repos/Lyquix/ubuntu-lamp/tags?per_page=100"
  curl -fsSL --retry 3 --connect-timeout 10 --max-time 120 "$TAGS_API" -o "$ASSET_DIR/tags.json" \
    || { echo "cannot query Lyquix/ubuntu-lamp tags" >&2; exit 1; }
  LATEST_TAG=$(grep -oE '"name"[[:space:]]*:[[:space:]]*"v[0-9]+\.[0-9]+\.[0-9]+"' "$ASSET_DIR/tags.json" \
    | sed -E 's/.*"(v[0-9]+\.[0-9]+\.[0-9]+)".*/\1/' | sort -Vu | tail -n 1) || true
  [[ -n "$LATEST_TAG" ]] || { echo "no valid vX.Y.Z release tag found" >&2; exit 1; }
fi

# Download that tag's source archive, extract it inside ASSET_DIR, and locate its repository root.
curl -fsSL --retry 3 --connect-timeout 10 --max-time 120 \
  "https://github.com/Lyquix/ubuntu-lamp/archive/refs/tags/$LATEST_TAG.tar.gz" \
  -o "$ASSET_DIR/bundle.tar.gz" || { echo "cannot download release $LATEST_TAG archive" >&2; exit 1; }
tar -xzf "$ASSET_DIR/bundle.tar.gz" -C "$ASSET_DIR" || { echo "cannot extract release $LATEST_TAG archive" >&2; exit 1; }
ASSET_ROOT=$(find "$ASSET_DIR" -mindepth 1 -maxdepth 1 -type d -name 'ubuntu-lamp-*' | head -n 1)
[[ -n "$ASSET_ROOT" && -d "$ASSET_ROOT" ]] || { echo "release archive has no repository root" >&2; exit 1; }

# --- Load and validate the archive's versioning helpers ---
#
# Sourcing the archive's versioning.sh defines the asset-resolution functions used below and exported
# to the installer: ubuntu_version_le, ubuntu_release_effective, asset_version_dirs, resolve_asset,
# resolved_assets and validate_asset_root. Everything is resolved from a version directory <= VERSION_ID.

# Source the newest versioning.sh whose effective Ubuntu version is <= the running release.
VERSIONING=""
for d in "$ASSET_ROOT"/scripts/lib/[0-9][0-9].[0-9][0-9]; do
  [[ -d "$d" && -f "$d/shared/versioning.sh" ]] || continue
  ver=${d##*/}
  [[ "$(printf '%s\n%s\n' "$ver" "$VERSION_ID" | sort -V | head -n 1)" == "$ver" ]] || continue
  VERSIONING="$d/shared/versioning.sh"
done
[[ -n "$VERSIONING" ]] || { echo "release $LATEST_TAG has no usable effective-Ubuntu versioning asset" >&2; exit 1; }
. "$VERSIONING"
# Confirm the running release maps to itself under the chosen versioning script. The current helper
# is the identity for supported releases; a future non-identity effective mapping would require
# updating this equality check in the launcher.
EFFECTIVE_RELEASE=$(ubuntu_release_effective "$OS_RELEASE") || {
  echo "Unsupported Ubuntu release: ${PRETTY_NAME:-unknown}. This installer supports Ubuntu 24.04 and newer." >&2; exit 1; }
[[ "$EFFECTIVE_RELEASE" == "$VERSION_ID" ]] || {
  echo "Unsupported Ubuntu release: ${PRETTY_NAME:-unknown}. This installer supports Ubuntu 24.04 and newer." >&2; exit 1; }
# Require the versioned tree to resolve at least shared/common.sh, one scripts/sbin asset and one template.
validate_asset_root "$ASSET_ROOT" "$VERSION_ID" \
  || { echo "release $LATEST_TAG archive is missing versioned asset directories" >&2; exit 1; }

# --- Source the entrypoint libraries from the validated archive ---

# Resolve each entrypoint through the effective-Ubuntu overlay; resolve_asset rejects symlinks.
COMMON=$(resolve_asset "$ASSET_ROOT" scripts/lib shared/common.sh "$VERSION_ID") \
  || { echo "release $LATEST_TAG has no scripts/lib/shared/common.sh for Ubuntu $VERSION_ID" >&2; exit 1; }
RELEASE=$(resolve_asset "$ASSET_ROOT" scripts/lib shared/release.sh "$VERSION_ID") \
  || { echo "release $LATEST_TAG has no scripts/lib/shared/release.sh for Ubuntu $VERSION_ID" >&2; exit 1; }
INSTALLER=$(resolve_asset "$ASSET_ROOT" scripts/lib setup/main.sh "$VERSION_ID") \
  || { echo "release $LATEST_TAG has no scripts/lib/setup/main.sh for Ubuntu $VERSION_ID" >&2; exit 1; }
# common.sh must load first: it defines log_error and trap_err used by the ERR trap below.
. "$COMMON"
trap trap_err ERR
. "$RELEASE"

# Export the downloaded archive location and run context; the installer and the migration resolve and copy the
# remaining versioned assets from LYQUIX_ASSET_ROOT and record LYQUIX_SETUP_VERSION in setup.env.
export LYQUIX_ASSET_ROOT=$ASSET_ROOT
export LYQUIX_TEMP_DIR=$ASSET_DIR
export LYQUIX_SETUP_VERSION=${LATEST_TAG#v}
export LYQUIX_UBUNTU_RELEASE=$VERSION_ID

if (( MIGRATE_MODE != 0 )); then
  for module in shared/engine shared/merge \
    setup/assets setup/packages setup/system setup/apache setup/php \
    setup/mysql setup/modsecurity setup/security setup/cron setup/sites \
    shared/setupenv setup/tailnet setup/firewall \
    setup/migrate-common setup/migrate-payload setup/migrate-transfer setup/migrate-target; do
    module_src=$(resolve_asset "$ASSET_ROOT" scripts/lib "$module.sh" "$VERSION_ID") \
      || { echo "release $LATEST_TAG has no scripts/lib/$module.sh for Ubuntu $VERSION_ID" >&2; exit 1; }
    . "$module_src"
  done
  if (( MIGRATE_MODE == 1 )); then
    migrate_target_main manifest "$MIGRATE_MANIFEST"
  else
    migrate_target_main resume "$MIGRATE_TARGET_SESSION_DIR"
  fi
  exit 0
fi

. "$INSTALLER"
setup_main
