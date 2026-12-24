#!/usr/bin/env bash
# shellcheck shell=bash
# Version: 6.0.0
# Package module for the setup/update flow. Sourced, never executed.
#
# The package arrays are the single source of truth for the apt packages the
# installer and updater manage. Option-dependent packages are selected by
# packages_required from MYSQL_MODE, CONFIGURE_WORDPRESS, USE_TAILNET and
# DEPLOY_ENABLED; packages_check reports missing packages and
# packages_install_missing installs only those missing. packages_update_system
# runs apt-get update/upgrade only in apply mode (ENGINE_DRY_RUN=0).

# Entry-point guard: executable entry points set LYQUIX_ENTRYPOINT=1 before sourcing libraries.
if [[ "${BASH_SOURCE[0]}" == "$0" || "${LYQUIX_ENTRYPOINT:-}" != 1 ]]; then
  echo "ERROR: ${BASH_SOURCE[0]##*/} is a library and must be sourced from a Lyquix entry point" >&2
  exit 1
fi

_packages_script_dir=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
if ! declare -F log_msg >/dev/null 2>&1; then
  for _packages_dep in "$_packages_script_dir/../shared/common.sh" "$_packages_script_dir/../../24.04/shared/common.sh"; do
    if [[ -f "$_packages_dep" ]]; then
      # shellcheck source=../shared/common.sh
      . "$_packages_dep"
      break
    fi
  done
fi
if [[ -z "${PHP_VERSION:-}" ]]; then
  _packages_lib_dir=$(cd -- "$_packages_script_dir/.." && pwd)
  _packages_release=""
  if [[ -n "${LYQUIX_UBUNTU_RELEASE:-}" ]]; then
    for _packages_dep in "$_packages_lib_dir/shared/versioning.sh" "$_packages_lib_dir/../24.04/shared/versioning.sh" "$_packages_lib_dir/../../24.04/shared/versioning.sh"; do
      if [[ -f "$_packages_dep" ]]; then
        # shellcheck source=../shared/versioning.sh
        . "$_packages_dep"
        break
      fi
    done
    if declare -F ubuntu_version_le >/dev/null 2>&1; then
      for _packages_dir in "$_packages_lib_dir"/../[0-9][0-9].[0-9][0-9]; do
        [[ -f "$_packages_dir/shared/release.sh" ]] || continue
        if ubuntu_version_le "${_packages_dir##*/}" "$LYQUIX_UBUNTU_RELEASE"; then
          _packages_release="$_packages_dir/shared/release.sh"
        fi
      done
    fi
  fi
  if [[ -z "$_packages_release" ]]; then
    for _packages_dep in "$_packages_lib_dir/shared/release.sh" "$_packages_lib_dir/../../24.04/shared/release.sh"; do
      if [[ -f "$_packages_dep" ]]; then
        _packages_release=$_packages_dep
        break
      fi
    done
  fi
  if [[ -n "$_packages_release" ]]; then
    # shellcheck source=../shared/release.sh
    . "$_packages_release"
  fi
  unset _packages_lib_dir _packages_dir _packages_versioning
fi
unset _packages_script_dir _packages_dep _packages_release

ENGINE_DRY_RUN=${ENGINE_DRY_RUN:-1}

# Package groups mirroring the installer package lists. Keep these quoted array
# literals in sync with the installer stages (utilities, Apache, PHP, MySQL).
PACKAGES_UTILITIES=("curl" "vim" "openssl" "git" "htop" "nload" "nethogs" "zip" "unzip" "mysqltuner" "psmisc" "memcached" "redis-server" "redis-tools" "fail2ban" "software-properties-common" "goaccess")
PACKAGES_UNATTENDED_UPGRADES=("unattended-upgrades")
PACKAGES_APACHE=("apache2" "apachetop" "libapache2-mod-security2")
PACKAGES_PHP=("imagemagick" "php${PHP_VERSION}-common" "php${PHP_VERSION}-gd" "php${PHP_VERSION}-mysql" "php${PHP_VERSION}-mysqli" "php${PHP_VERSION}-cli" "php${PHP_VERSION}-fpm" "php${PHP_VERSION}-zip" "php-imagick" "php${PHP_VERSION}-curl" "php${PHP_VERSION}-mbstring" "php${PHP_VERSION}-bcmath" "php${PHP_VERSION}-xml" "php${PHP_VERSION}-soap" "php${PHP_VERSION}-intl" "php-apcu" "php${PHP_VERSION}-memcached" "php${PHP_VERSION}-redis" "composer")
PACKAGES_MYSQL_CLIENT=("mysql-client")
PACKAGES_MYSQL_SERVER=("mysql-server")
PACKAGES_TAILSCALE=("tailscale")
# Certbot is installed as a snap by the installer (core, certbot); WordPress and
# the PHP deploy script need no apt packages beyond the base stack.

# packages_required
# Print the required package names, one per line, for the release profile and
# the current MYSQL_MODE (local|external), CONFIGURE_WORDPRESS (0|1),
# USE_TAILNET (0|1) and DEPLOY_ENABLED (0|1) options. Returns 1 on an invalid
# option value.
packages_required() {
  local mysql_mode=${MYSQL_MODE:-local}
  local configure_wordpress=${CONFIGURE_WORDPRESS:-1}
  local use_tailnet=${USE_TAILNET:-0}
  local deploy_enabled=${DEPLOY_ENABLED:-0}
  case "$mysql_mode" in
  local | external) ;;
  *)
    log_error "packages_required: MYSQL_MODE must be local or external"
    return 1
    ;;
  esac
  case "$configure_wordpress" in
  0 | 1) ;;
  *)
    log_error "packages_required: CONFIGURE_WORDPRESS must be 0 or 1"
    return 1
    ;;
  esac
  case "$use_tailnet" in
  0 | 1) ;;
  *)
    log_error "packages_required: USE_TAILNET must be 0 or 1"
    return 1
    ;;
  esac
  case "$deploy_enabled" in
  0 | 1) ;;
  *)
    log_error "packages_required: DEPLOY_ENABLED must be 0 or 1"
    return 1
    ;;
  esac

  local -a packages=()
  packages+=("${PACKAGES_UTILITIES[@]}" "${PACKAGES_UNATTENDED_UPGRADES[@]}" "${PACKAGES_APACHE[@]}"
    "${PACKAGES_PHP[@]}" "${PACKAGES_MYSQL_CLIENT[@]}")
  if [[ "$mysql_mode" == local ]]; then
    packages+=("${PACKAGES_MYSQL_SERVER[@]}")
  fi
  if [[ "$use_tailnet" == 1 ]]; then
    packages+=("${PACKAGES_TAILSCALE[@]}")
  fi
  # CONFIGURE_WORDPRESS and DEPLOY_ENABLED are recorded options but do not
  # change the apt package set: the web tier is always installed and git is in
  # the utilities group for deploy.

  local -A seen=()
  local pkg
  for pkg in "${packages[@]}"; do
    [[ -z "${seen[$pkg]:-}" ]] || continue
    seen[$pkg]=1
    printf '%s\n' "$pkg"
  done
  return 0
}

# _packages_is_installed PKG
# True when dpkg-query reports PKG as installed.
_packages_is_installed() {
  local pkg=$1 status line installed=0
  status=$(dpkg-query -W -f='${Status}\n' "$pkg" 2>/dev/null) || return 1
  while IFS= read -r line; do
    case "$line" in
    "install ok installed" | "hold ok installed") installed=1 ;;
    esac
  done <<<"$status"
  [[ "$installed" == 1 ]]
}

# packages_check [PKG...]
# Print the missing package names, one per line, for the given packages or for
# packages_required when no arguments are given. Read-only; returns 0 when the
# check completed (even if packages are missing) and 1 on invalid input.
packages_check() {
  local -a targets=()
  if [[ $# -gt 0 ]]; then
    targets=("$@")
  else
    local required pkg
    required=$(packages_required) || return 1
    while IFS= read -r pkg; do
      [[ -n "$pkg" ]] && targets+=("$pkg")
    done <<<"$required"
  fi
  PACKAGES_MISSING=()
  local pkg
  for pkg in "${targets[@]}"; do
    if ! _packages_is_installed "$pkg"; then
      PACKAGES_MISSING+=("$pkg")
      printf '%s\n' "$pkg"
    fi
  done
  return 0
}

# packages_install_missing [PKG...]
# Install only the missing packages (from PKG... or packages_required), one apt-get
# invocation per package so a failure names the package and does not prevent the
# remaining packages from being installed. Continues through the list and returns
# 1 if any install failed. In dry run mode (ENGINE_DRY_RUN=1) nothing is installed
# and apt-get is never called.
packages_install_missing() {
  local missing_out pkg failed=0
  if ! missing_out=$(packages_check "$@"); then
    return 1
  fi
  local -a missing=()
  while IFS= read -r pkg; do
    [[ -n "$pkg" ]] && missing+=("$pkg")
  done <<<"$missing_out"
  if [[ ${#missing[@]} -eq 0 ]]; then
    log_msg "All required packages are installed"
    return 0
  fi
  if [[ "${ENGINE_DRY_RUN:-1}" == 1 ]]; then
    log_msg "Dry run: missing packages: ${missing[*]}"
    return 0
  fi
  export NEEDRESTART_MODE=a
  for pkg in "${missing[@]}"; do
    log_msg "Installing missing package: $pkg"
    if ! apt-get -y -q --no-install-recommends install "$pkg"; then
      log_error "packages_install_missing: apt-get install failed for: $pkg"
      failed=1
    fi
  done
  return "$failed"
}

# packages_update_system
# Refresh the apt index and upgrade installed packages. Runs only in apply mode
# (ENGINE_DRY_RUN=0); dry runs just report what would happen.
packages_update_system() {
  if [[ "${ENGINE_DRY_RUN:-1}" == 1 ]]; then
    log_msg "Dry run: would run apt-get update and apt-get upgrade"
    return 0
  fi
  export NEEDRESTART_MODE=a
  log_msg "Repository update..."
  if ! apt-get -y -q --fix-missing update; then
    log_error "packages_update_system: apt-get update failed"
    return 1
  fi
  log_msg "Upgrade installed packages..."
  if ! apt-get -y -q upgrade; then
    log_error "packages_update_system: apt-get upgrade failed"
    return 1
  fi
  return 0
}
