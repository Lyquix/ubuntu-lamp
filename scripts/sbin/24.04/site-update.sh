#!/usr/bin/env bash
# Version: 6.0.0
#
# site-update.sh - check and update an existing Lyquix Ubuntu LAMP server to the newest vX.Y.Z release.
#
# Usage: site-update.sh [--dry-run] [-h|--help]
#
# The installed script is a small tag-chain bootstrap. It strictly parses /etc/lyquix/setup.env, discovers the
# valid vX.Y.Z release tags, refuses downgrades, and builds the ascending chain of versions newer than the
# installed SETUP_VERSION through the newest tag (or the current tag alone for a same-version drift run). For
# each step it downloads that tag's archive over HTTPS into a private 0700 temporary directory, validates the
# archive root and effective-Ubuntu asset tree, and executes the updater copy that came from that archive with
# internal environment variables. The archive updater sources the libraries, templates and version delta script
# from the same verified archive, so code always comes from the release tag rather than drifted installed files.
#
# Internal environment (set by the bootstrap for re-exec/child invocations):
#   LYQUIX_UPDATE_ARCHIVE_ROOT  extracted tag archive root for this step
#   LYQUIX_UPDATE_TARGET_TAG    release tag handled by this step (vX.Y.Z)
#   LYQUIX_UPDATE_FROM_TAG      previous release tag (vX.Y.Z)
#   LYQUIX_UPDATE_APT_DONE=1    package update already performed earlier in the chain
#   UPDATE_DEFER_BUNDLE_COPY=1  non-final chain step: defer the optional live bundle copy prompt
#
# Test/automation path overrides: LIB_DIR, SETUP_ENV_FILE, OS_RELEASE and TMPDIR. Assigned libraries,
# templates and delta scripts are never evaluated as shell text: only verified archive files are sourced or
# executed, and update.sh is executed directly after checking that it is a regular executable file.

# Authorized entry point for the library guard.
LYQUIX_ENTRYPOINT=1

set -Eeuo pipefail

LIB_DIR="${LIB_DIR:-/usr/local/lib/lyquix}"
SETUP_ENV_FILE="${SETUP_ENV_FILE:-/etc/lyquix/setup.env}"
OS_RELEASE="${OS_RELEASE:-/etc/os-release}"
UPDATE_TMP_DIRS=()

# Minimal logging fallbacks allow the helper functions to be sourced and unit-tested before the shared library is
# loaded; the real common.sh definitions replace them when the bootstrap or archive updater starts.
if ! declare -F log_msg >/dev/null 2>&1; then
  log_msg() { printf '%s\n' "$*"; }
fi
if ! declare -F log_error >/dev/null 2>&1; then
  log_error() { printf 'ERROR: %s\n' "$*" >&2; }
fi

# update_usage: print the accepted command line. Help is handled before any root, setup.env or network access.
update_usage() {
  cat <<'EOF'
Usage: site-update.sh [--dry-run] [-h|--help]

Check this server against the newest Lyquix Ubuntu LAMP release tag and update it.

Options:
  --dry-run   Report the version chain and pending changes without making changes or asking questions.
  -h, --help  Show this help and exit.

Must be run as root. The installed setup version is read from /etc/lyquix/setup.env; downgrades are refused.
EOF
}

update_require_root() {
[[ $EUID -eq 0 ]] || { echo "This script must be run as root!" >&2; exit 1; }
}

# update_host_ubuntu_version: validate the running Ubuntu release before any archive code is used and print it.
update_host_ubuntu_version() {
  local file=${OS_RELEASE:-/etc/os-release} id version_id pretty
  if [[ ! -r "$file" ]]; then
    echo "ERROR: cannot read $file; Ubuntu 24.04 or newer is required" >&2
    return 1
  fi
  id=$(sed -n 's/^ID=//p' "$file" | head -n 1 | tr -d '"')
  version_id=$(sed -n 's/^VERSION_ID=//p' "$file" | head -n 1 | tr -d '"')
  pretty=$(sed -n 's/^PRETTY_NAME=//p' "$file" | head -n 1 | tr -d '"')
  if [[ "$id" != ubuntu || ! "$version_id" =~ ^[0-9]{2}\.[0-9]{2}$ ]] \
    || [[ "$(printf '%s\n24.04\n' "$version_id" | sort -V | head -n 1)" != 24.04 ]]; then
    echo "ERROR: Unsupported Ubuntu release: ${pretty:-unknown}. This updater supports Ubuntu 24.04 and newer." >&2
    return 1
  fi
  printf '%s\n' "$version_id"
}

# update_load_installed_libs: load the root-owned helpers needed for bootstrap discovery and setup.env parsing.
update_load_installed_libs() {
  local file
  for file in shared/common.sh shared/setupenv.sh shared/tags.sh shared/versioning.sh; do
    if [[ ! -f "$LIB_DIR/$file" || -L "$LIB_DIR/$file" ]]; then
      echo "ERROR: missing installed library: $LIB_DIR/$file" >&2
      return 1
    fi
  done
  # shellcheck source=/dev/null
  . "$LIB_DIR/shared/common.sh"
  # shellcheck source=/dev/null
  . "$LIB_DIR/shared/setupenv.sh"
  # shellcheck source=/dev/null
  . "$LIB_DIR/shared/tags.sh"
  # shellcheck source=/dev/null
  . "$LIB_DIR/shared/versioning.sh"
}

# update_read_setup_env: parse SETUP_ENV_FILE strictly as data and report missing/invalid files clearly.
update_read_setup_env() {
  if [[ ! -f "$SETUP_ENV_FILE" || -L "$SETUP_ENV_FILE" ]]; then
    log_error "missing setup.env: $SETUP_ENV_FILE"
    return 1
  fi
  if ! setup_env_read "$SETUP_ENV_FILE"; then
    log_error "invalid setup.env: $SETUP_ENV_FILE"
    return 1
  fi
  return 0
}

# update_discover_tags: print validated vX.Y.Z tags ascending using the shared release-tags helper.
update_discover_tags() {
  local tags line
  local -a valid=()
  if ! tags=$(tags_list); then
    log_error "cannot discover Lyquix/ubuntu-lamp release tags"
    return 1
  fi
  while IFS= read -r line; do
    if [[ "$line" =~ ^v[0-9]+\.[0-9]+\.[0-9]+$ ]]; then
      valid+=("$line")
    fi
  done <<<"$tags"
  if (( ${#valid[@]} == 0 )); then
    log_error "no valid vX.Y.Z release tags found"
    return 1
  fi
  printf '%s\n' "${valid[@]}" | sort -V
}

# update_semver_le A B: return 0 when A <= B using version sort; accept optional leading v.
update_semver_le() {
  local a=${1:-} b=${2:-}
  a=${a#v}
  b=${b#v}
  if [[ ! "$a" =~ ^[0-9]+\.[0-9]+\.[0-9]+$ || ! "$b" =~ ^[0-9]+\.[0-9]+\.[0-9]+$ ]]; then
    return 1
  fi
  [[ "$(printf '%s\n%s\n' "$a" "$b" | sort -V | head -n 1)" == "$a" ]]
}

# update_version_chain CURRENT LATEST: print bare versions newer than CURRENT through LATEST in ascending order.
# Uses UPDATE_TAGS when already discovered; otherwise queries release tags. Empty output means CURRENT == LATEST.
update_version_chain() {
  local current=${1:-} latest=${2:-} tags line version
  local -a sorted=() chain=()
  current=${current#v}
  latest=${latest#v}
  if [[ ! "$current" =~ ^[0-9]+\.[0-9]+\.[0-9]+$ ]]; then
    log_error "invalid current setup version: ${1:-}"
    return 1
  fi
  if [[ ! "$latest" =~ ^[0-9]+\.[0-9]+\.[0-9]+$ ]]; then
    log_error "invalid target tag: ${2:-}"
    return 1
  fi
  if [[ -n "${UPDATE_TAGS:-}" ]]; then
    tags=$UPDATE_TAGS
  else
    if ! tags=$(update_discover_tags); then
      return 1
    fi
  fi
  local found_latest=0
  while IFS= read -r line; do
    if [[ "$line" =~ ^v[0-9]+\.[0-9]+\.[0-9]+$ ]]; then
      sorted+=("$line")
      if [[ "${line#v}" == "$latest" ]]; then
        found_latest=1
      fi
    fi
  done <<<"$tags"
  if [[ "$found_latest" != 1 ]]; then
    log_error "unknown target tag: $latest"
    return 1
  fi
  if ! update_semver_le "$current" "$latest"; then
    log_error "refusing to downgrade from $current to $latest"
    return 1
  fi
  if (( ${#sorted[@]} == 0 )); then
    return 0
  fi
  while IFS= read -r line; do
    [[ -n "$line" ]] || continue
    version=${line#v}
    if update_semver_le "$version" "$latest" && ! update_semver_le "$version" "$current"; then
      chain+=("$version")
    fi
  done < <(printf '%s\n' "${sorted[@]}" | sort -V)
  if (( ${#chain[@]} > 0 )); then
    printf '%s\n' "${chain[@]}"
  fi
  return 0
}

# update_select_archive_versioning ROOT TARGET: print the newest versioned versioning.sh in an archive for TARGET.
update_select_archive_versioning() {
  local root=$1 target=$2 dir ver versioning=""
  for dir in "$root"/scripts/lib/[0-9][0-9].[0-9][0-9]; do
    if [[ ! -d "$dir" || -L "$dir" ]]; then
      continue
    fi
    ver=${dir##*/}
    if [[ ! -f "$dir/shared/versioning.sh" || -L "$dir/shared/versioning.sh" ]]; then
      continue
    fi
    if [[ "$(printf '%s\n%s\n' "$ver" "$target" | sort -V | head -n 1)" == "$ver" ]]; then
      versioning="$dir/shared/versioning.sh"
    fi
  done
  if [[ -z "$versioning" ]]; then
    return 1
  fi
  printf '%s\n' "$versioning"
}

# update_archive_asset ROOT AREA RELPATH TARGET: resolve an archive asset with the archive's own versioning.sh.
update_archive_asset() {
  local root=$1 area=$2 rel=$3 target=$4 versioning
  if ! versioning=$(update_select_archive_versioning "$root" "$target"); then
    return 1
  fi
  (
    # shellcheck source=/dev/null
    . "$versioning"
    resolve_asset "$root" "$area" "$rel" "$target"
  )
}

# update_download_tag TAG DEST: download and extract TAG into a private DEST, validate its archive root and
# effective-Ubuntu asset tree, and print the extracted archive root. DEST is created 0700 when needed.
update_download_tag() {
  local tag=${1:-} dest=${2:-} target url archive root versioning top_count
  if [[ ! "$tag" =~ ^v[0-9]+\.[0-9]+\.[0-9]+$ ]]; then
    log_error "invalid release tag: ${tag:-}"
    return 1
  fi
  if [[ -z "$dest" ]]; then
    log_error "update_download_tag: destination directory is required"
    return 1
  fi
  target=${UPDATE_UBUNTU_VERSION:-}
  if [[ -z "$target" ]]; then
    if declare -F ubuntu_release_effective >/dev/null 2>&1; then
      if ! target=$(ubuntu_release_effective "$OS_RELEASE"); then
        log_error "Unsupported Ubuntu release; this updater supports Ubuntu 24.04 and newer."
        return 1
      fi
    else
      log_error "update_download_tag: Ubuntu release is not resolved"
      return 1
    fi
  fi
  if ! declare -F tag_archive_url >/dev/null 2>&1; then
    log_error "update_download_tag: tags helper is not loaded"
    return 1
  fi
  if ! ( umask 077; mkdir -p -- "$dest" ); then
    log_error "cannot create temporary directory: $dest"
    return 1
  fi
  if ! chmod 700 "$dest"; then
    log_error "cannot secure temporary directory: $dest"
    return 1
  fi
  if ! url=$(tag_archive_url "$tag"); then
    log_error "invalid release tag: $tag"
    return 1
  fi
  archive="$dest/$tag.tar.gz"
  if ! curl -fsSL --retry 3 --connect-timeout 10 --max-time 120 "$url" -o "$archive"; then
    log_error "cannot download release $tag archive"
    return 1
  fi
  if ! tar --no-same-owner --no-same-permissions -xzf "$archive" -C "$dest"; then
    log_error "cannot extract release $tag archive"
    return 1
  fi
  rm -f -- "$archive"
  root="$dest/ubuntu-lamp-${tag#v}"
  if [[ ! -d "$root" || -L "$root" ]]; then
    log_error "release $tag archive has an unexpected archive root (expected ubuntu-lamp-${tag#v})"
    return 1
  fi
  top_count=$(find "$dest" -mindepth 1 -maxdepth 1 -print | wc -l)
  if [[ "$top_count" -ne 1 ]]; then
    log_error "release $tag archive has an unexpected archive root layout"
    return 1
  fi
  if ! versioning=$(update_select_archive_versioning "$root" "$target"); then
    log_error "release $tag archive is missing versioned asset directories"
    return 1
  fi
  if ! ( # shellcheck source=/dev/null
    . "$versioning" && validate_asset_root "$root" "$target" ) >/dev/null 2>&1; then
    log_error "release $tag archive is missing versioned asset directories"
    return 1
  fi
  printf '%s\n' "$root"
}

# update_run_delta TAG MODE: run this archive's updates/<version>/update.sh with --check or --apply.
# A missing update.sh is allowed (no structural delta); a non-regular, symlinked or non-executable one fails.
update_run_delta() {
  local tag=${1:-} mode=${2:-} version flag engine_dry root delta
  version=${tag#v}
  if [[ ! "$version" =~ ^[0-9]+\.[0-9]+\.[0-9]+$ ]]; then
    log_error "update_run_delta: invalid tag: ${tag:-}"
    return 1
  fi
  case "$mode" in
    check | --check | dry-run | --dry-run) flag=--check; engine_dry=1 ;;
    apply | --apply) flag=--apply; engine_dry=0 ;;
    *)
      log_error "update_run_delta: invalid mode: ${mode:-}"
      return 1
      ;;
  esac
  root=${LYQUIX_UPDATE_ARCHIVE_ROOT:-}
  if [[ -z "$root" || ! -d "$root" || -L "$root" ]]; then
    log_error "update_run_delta: LYQUIX_UPDATE_ARCHIVE_ROOT is not a directory"
    return 1
  fi
  delta="$root/updates/$version/update.sh"
  if [[ ! -e "$delta" && ! -L "$delta" ]]; then
    return 0
  fi
  if [[ ! -f "$delta" || -L "$delta" ]]; then
    log_error "invalid version delta script for $version: $delta"
    return 1
  fi
  if [[ ! -x "$delta" ]]; then
    log_error "version delta script for $version is not executable: $delta"
    return 1
  fi
  log_msg "Running version delta for $version ($flag)"
  if ! (
    cd "$root" || exit 1
    export LYQUIX_UPDATE_ARCHIVE_ROOT="$root"
    export LYQUIX_ASSET_ROOT="$root"
    export LYQUIX_UPDATE_TARGET_TAG="v$version"
    export ENGINE_DRY_RUN="$engine_dry"
    if [[ -n "${UPDATE_UBUNTU_VERSION:-}" ]]; then
      export LYQUIX_UBUNTU_RELEASE="$UPDATE_UBUNTU_VERSION"
    fi
    exec "$delta" "$flag"
  ); then
    log_error "version delta failed for $version ($flag); stopping"
    return 1
  fi
  return 0
}

update_cleanup_one() {
  local target=$1 dir
  local -a keep=()
  if (( ${#UPDATE_TMP_DIRS[@]} > 0 )); then
    for dir in "${UPDATE_TMP_DIRS[@]}"; do
      if [[ "$dir" == "$target" ]]; then
        rm -rf -- "$dir"
      else
        keep+=("$dir")
      fi
    done
  fi
  if (( ${#keep[@]} > 0 )); then
    UPDATE_TMP_DIRS=("${keep[@]}")
  else
    UPDATE_TMP_DIRS=()
  fi
}

update_cleanup_tmp() {
  local dir
  if (( ${#UPDATE_TMP_DIRS[@]} > 0 )); then
    for dir in "${UPDATE_TMP_DIRS[@]}"; do
      if [[ -n "$dir" ]]; then
        rm -rf -- "$dir"
      fi
    done
  fi
  UPDATE_TMP_DIRS=()
}

# update_archive_main DRY_RUN: run the updater code that came from the downloaded tag archive.
update_archive_main() {
  local dry_run=$1 root=${LYQUIX_UPDATE_ARCHIVE_ROOT:-} target_tag=${LYQUIX_UPDATE_TARGET_TAG:-}
  local host_version versioning common_file setupenv_file target_version from_tag from_version
  local update_run_file="" has_convergence=0
  if [[ -z "$root" || ! -d "$root" || -L "$root" ]]; then
    echo "ERROR: LYQUIX_UPDATE_ARCHIVE_ROOT is not a directory" >&2
    return 1
  fi
  if [[ -z "$target_tag" ]]; then
    if [[ "${root##*/}" =~ ^ubuntu-lamp-([0-9]+\.[0-9]+\.[0-9]+)$ ]]; then
      target_tag="v${BASH_REMATCH[1]}"
    fi
  fi
  if [[ ! "$target_tag" =~ ^v[0-9]+\.[0-9]+\.[0-9]+$ ]]; then
    echo "ERROR: invalid or missing LYQUIX_UPDATE_TARGET_TAG: ${target_tag:-}" >&2
    return 1
  fi
  if ! host_version=$(update_host_ubuntu_version); then
    return 1
  fi
  if ! versioning=$(update_select_archive_versioning "$root" "$host_version"); then
    echo "ERROR: release $target_tag archive is missing versioned asset directories" >&2
    return 1
  fi
  # shellcheck source=/dev/null
  . "$versioning"
  if ! ubuntu_release_effective "$OS_RELEASE" >/dev/null; then
    echo "ERROR: Unsupported Ubuntu release; this updater supports Ubuntu 24.04 and newer." >&2
    return 1
  fi
  UPDATE_UBUNTU_VERSION=$host_version
  if ! validate_asset_root "$root" "$host_version"; then
    echo "ERROR: release $target_tag archive is missing versioned asset directories" >&2
    return 1
  fi
  if ! common_file=$(resolve_asset "$root" scripts/lib shared/common.sh "$host_version"); then
    echo "ERROR: release $target_tag archive is missing shared/common.sh" >&2
    return 1
  fi
  if ! setupenv_file=$(resolve_asset "$root" scripts/lib shared/setupenv.sh "$host_version"); then
    echo "ERROR: release $target_tag archive is missing shared/setupenv.sh" >&2
    return 1
  fi
  # shellcheck source=/dev/null
  . "$common_file"
  # shellcheck source=/dev/null
  . "$setupenv_file"
  update_read_setup_env || return 1
  target_version=${target_tag#v}
  if [[ -n "${LYQUIX_UPDATE_FROM_TAG:-}" ]]; then
    from_tag="v${LYQUIX_UPDATE_FROM_TAG#v}"
    from_version=${from_tag#v}
    if [[ ! "$from_version" =~ ^[0-9]+\.[0-9]+\.[0-9]+$ ]]; then
      log_error "invalid LYQUIX_UPDATE_FROM_TAG: ${LYQUIX_UPDATE_FROM_TAG}"
      return 1
    fi
  else
    from_version=$SETUP_VERSION
    from_tag="v$from_version"
  fi
  export LYQUIX_UPDATE_ARCHIVE_ROOT="$root"
  export LYQUIX_ASSET_ROOT="$root"
  export LYQUIX_UBUNTU_RELEASE="$host_version"
  export LYQUIX_UPDATE_TARGET_TAG="$target_tag"
  export LYQUIX_UPDATE_FROM_TAG="$from_tag"
  if update_run_file=$(resolve_asset "$root" scripts/lib setup/update-run.sh "$host_version" 2>/dev/null); then
    if [[ ! -f "$update_run_file" || -L "$update_run_file" ]]; then
      log_error "release $target_tag archive has an invalid setup/update-run.sh"
      return 1
    fi
    has_convergence=1
  fi
  if (( has_convergence )); then
    # shellcheck source=/dev/null
    . "$update_run_file"
  fi
  if (( dry_run )); then
    log_msg "Checking release $target_tag (from $from_tag) from archive $root"
    if [[ "$from_version" != "$target_version" ]]; then
      update_run_delta "$target_tag" check || return 1
    fi
    if (( has_convergence )); then
      export ENGINE_DRY_RUN=1
      update_check_all || return 1
    else
      log_msg "Release $target_tag archive has no setup/update-run.sh; skipping convergence checks"
    fi
    log_msg "Dry run complete for $target_tag; no changes made."
    return 0
  fi
  log_msg "Updating to release $target_tag (from $from_tag) from archive $root"
  if (( ! has_convergence )); then
    log_error "release $target_tag archive has no setup/update-run.sh; refusing to apply it without the lock, confirmation and rollback support of the convergence pass"
    return 1
  fi
  export ENGINE_DRY_RUN=0
  update_acquire_lock || return 1
  if ! update_prompt_apt; then
    update_release_lock || true
    return 1
  fi
  if [[ "$from_version" != "$target_version" ]]; then
    if ! update_run_delta "$target_tag" check; then
      update_release_lock || true
      return 1
    fi
    if ! update_run_delta "$target_tag" apply; then
      update_release_lock || true
      return 1
    fi
  fi
  update_apply_all || return 1
  if ! setup_env_write "$SETUP_ENV_FILE" "$target_version" "$CONFIGURE_WORDPRESS" "$MYSQL_MODE" "$USE_TAILNET" "$DEPLOY_ENABLED"; then
    log_error "cannot write setup.env: $SETUP_ENV_FILE"
    return 1
  fi
  log_msg "Setup version advanced to $target_version"
  if declare -F update_print_summary >/dev/null 2>&1; then
    update_print_summary "$target_version"
  fi
  return 0
}

# update_bootstrap_main DRY_RUN: discover tags, build the chain, download each tag archive and execute its updater.
update_bootstrap_main() {
  local dry_run=$1 current_version latest chain version tag from_tag tmp archive_root updater chain_display
  local step_index=0 step_count=0 step_convergence=0
  local -a steps=() cmd_env=() extra_args=()
  UPDATE_TMP_DIRS=()
  trap update_cleanup_tmp EXIT
  update_load_installed_libs || return 1
  if ! UPDATE_UBUNTU_VERSION=$(update_host_ubuntu_version); then
    return 1
  fi
  if ! ubuntu_release_effective "$OS_RELEASE" >/dev/null; then
    log_error "Unsupported Ubuntu release; this updater supports Ubuntu 24.04 and newer."
    return 1
  fi
  update_read_setup_env || return 1
  current_version=$SETUP_VERSION
  if ! chain=$(update_discover_tags); then
    return 1
  fi
  UPDATE_TAGS=$chain
  latest=$(printf '%s\n' "$chain" | tail -n 1)
  if [[ -z "$latest" ]]; then
    log_error "no valid vX.Y.Z release tags found"
    return 1
  fi
  if ! chain=$(update_version_chain "$current_version" "$latest"); then
    return 1
  fi
  log_msg "Current setup version: $current_version"
  log_msg "Target release tag: $latest"
  chain_display=${chain//$'\n'/ }
  log_msg "Version chain: ${chain_display:-none}"
  if [[ -n "$chain" ]]; then
    mapfile -t steps <<<"$chain"
  else
    steps=("${latest#v}")
  fi
  from_tag="v$current_version"
  step_count=${#steps[@]}
  for version in "${steps[@]}"; do
    step_index=$((step_index + 1))
    tag="v$version"
    if ! tmp=$(mktemp -d "${TMPDIR:-/tmp}/lyquix-update.XXXXXX"); then
      log_error "cannot create temporary directory"
      return 1
    fi
    if ! chmod 700 "$tmp"; then
      rm -rf -- "$tmp"
      log_error "cannot secure temporary directory: $tmp"
      return 1
    fi
    UPDATE_TMP_DIRS+=("$tmp")
    if ! archive_root=$(update_download_tag "$tag" "$tmp"); then
      update_cleanup_one "$tmp"
      return 1
    fi
    if ! updater=$(update_archive_asset "$archive_root" scripts/sbin site-update.sh "$UPDATE_UBUNTU_VERSION"); then
      log_error "release $tag archive is missing site-update.sh"
      update_cleanup_one "$tmp"
      return 1
    fi
    if [[ -z "$updater" || ! -f "$updater" || -L "$updater" ]]; then
      log_error "release $tag archive has an invalid site-update.sh"
      update_cleanup_one "$tmp"
      return 1
    fi
    step_convergence=0
    if update_archive_asset "$archive_root" scripts/lib setup/update-run.sh "$UPDATE_UBUNTU_VERSION" >/dev/null 2>&1; then
      step_convergence=1
    fi
    cmd_env=(LYQUIX_UPDATE_ARCHIVE_ROOT="$archive_root" LYQUIX_UPDATE_TARGET_TAG="$tag" LYQUIX_UPDATE_FROM_TAG="$from_tag")
    if [[ -n "${LYQUIX_UPDATE_APT_DONE:-}" ]]; then
      cmd_env+=(LYQUIX_UPDATE_APT_DONE="$LYQUIX_UPDATE_APT_DONE")
    fi
    if (( ! dry_run && step_index < step_count )); then
      cmd_env+=(UPDATE_DEFER_BUNDLE_COPY=1)
    fi
    extra_args=()
    if (( dry_run )); then
      extra_args+=(--dry-run)
      log_msg "Checking release $tag (from $from_tag)"
    else
      log_msg "Updating to release $tag (from $from_tag)"
    fi
    if ! env "${cmd_env[@]}" bash "$updater" "${extra_args[@]}"; then
      update_cleanup_one "$tmp"
      log_error "update failed for release $tag; stopping"
      return 1
    fi
    update_cleanup_one "$tmp"
    from_tag="$tag"
    if (( ! dry_run )) && (( step_convergence )); then
      # Only mark apt done after a convergence step actually prompted/ran it;
      # legacy archives skip convergence and must not suppress the next step.
      export LYQUIX_UPDATE_APT_DONE=1
    fi
  done
  return 0
}

main() {
  local dry_run=0 help=0 arg
  for arg in "$@"; do
    case "$arg" in
      --dry-run) dry_run=1 ;;
      -h | --help) help=1 ;;
      -*) echo "Unknown option: $arg" >&2; update_usage >&2; exit 1 ;;
      *) echo "Unexpected argument: $arg" >&2; update_usage >&2; exit 1 ;;
    esac
  done
  if (( help )); then
    update_usage
    return 0
  fi
  update_require_root
  if [[ -n "${LYQUIX_UPDATE_ARCHIVE_ROOT:-}" ]]; then
    update_archive_main "$dry_run"
  else
    update_bootstrap_main "$dry_run"
  fi
}

if [[ "${BASH_SOURCE[0]}" == "$0" ]]; then
  main "$@"
fi
