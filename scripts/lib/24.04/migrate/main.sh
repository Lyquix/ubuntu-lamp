#!/usr/bin/env bash
# shellcheck shell=bash
# Version: 6.0.0
# Migration workflow entry library. Sourced by the source command entrypoint, the target launcher in migration
# mode and the internal SSH gateway entrypoint; it loads the required shared and role-specific libraries on
# demand and dispatches work to migrate_source_main, migrate_target_main or migrate_gateway_main.
#
# migrate_main ROLE [ARGS...]
#   source   Run the source-side migration command: check root, offer to resume an interrupted session and
#            start or continue the migration flow in source.sh.
#   target   Run the target-side migration flow in target.sh (manifest preflight or resume). The launcher has
#            already sourced the shared setup modules that target provisioning needs.
#   gateway  Run the restricted SSH gateway command set in gateway.sh for the internal gateway entrypoint.

# Entry-point guard: executable entry points set LYQUIX_ENTRYPOINT=1 before sourcing libraries.
if [[ "${BASH_SOURCE[0]}" == "$0" || "${LYQUIX_ENTRYPOINT:-}" != 1 ]]; then
  echo "ERROR: ${BASH_SOURCE[0]##*/} is a library and must be sourced from a Lyquix entry point" >&2
  exit 1
fi

_migrate_main_dir=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)

# _migrate_main_load_file FILE FUNCTION
# Source FILE unless FUNCTION is already defined. This keeps every entry path lazy: a role only loads the
# libraries it uses, while libraries already loaded by the caller (for example the launcher's setup modules)
# are not sourced twice.
_migrate_main_load_file() { # FILE FUNCTION
  local file=$1 function=$2
  if ! declare -F "$function" >/dev/null 2>&1; then
    # shellcheck source=/dev/null
    . "$file"
  fi
}

# _migrate_main_source
# Source-side CLI flow: root check, interrupted-session prompt and dispatch to resume or a new migration.
_migrate_main_source() {
  local rc=0
  _migrate_main_load_file "$_migrate_main_dir/../shared/common.sh" log_msg
  _migrate_main_load_file "$_migrate_main_dir/../shared/setupenv.sh" setup_env_read
  _migrate_main_load_file "$_migrate_main_dir/common.sh" migrate_state_init
  _migrate_main_load_file "$_migrate_main_dir/payload.sh" migrate_payload_discover_source
  _migrate_main_load_file "$_migrate_main_dir/report.sh" migrate_report_generate
  _migrate_main_load_file "$_migrate_main_dir/transfer.sh" migrate_transfer_build_allowlist
  _migrate_main_load_file "$_migrate_main_dir/source.sh" migrate_source_main
  migrate_require_root || return 1
  migrate_prompt_resume source || rc=$?
  case "$rc" in
    0) migrate_source_resume "$MIGRATE_RESUME_DIR" ;;
    1) return 0 ;; # Declined: the session stays available.
    2) migrate_source_main ;;
    *) return 1 ;;
  esac
}

# _migrate_main_target
# Target-side flow: load the migration modules and delegate manifest/resume handling to target.sh. The shared
# setup modules are expected to be sourced by the launcher because target provisioning calls them directly.
_migrate_main_target() {
  _migrate_main_load_file "$_migrate_main_dir/../shared/common.sh" log_msg
  _migrate_main_load_file "$_migrate_main_dir/../shared/setupenv.sh" setup_env_read
  _migrate_main_load_file "$_migrate_main_dir/../shared/versioning.sh" ubuntu_release_effective
  _migrate_main_load_file "$_migrate_main_dir/common.sh" migrate_state_init
  _migrate_main_load_file "$_migrate_main_dir/payload.sh" migrate_payload_validate
  _migrate_main_load_file "$_migrate_main_dir/transfer.sh" migrate_transfer_build_allowlist
  _migrate_main_load_file "$_migrate_main_dir/target.sh" migrate_target_main
  migrate_target_main "$@"
}

# _migrate_main_gateway
# Restricted gateway flow for the root gateway entrypoint: only common logging and the gateway command set
# are loaded, preserving the narrow privilege boundary.
_migrate_main_gateway() {
  _migrate_main_load_file "$_migrate_main_dir/../shared/common.sh" log_msg
  _migrate_main_load_file "$_migrate_main_dir/gateway.sh" migrate_gateway_main
  migrate_gateway_main "$@"
}

# migrate_main ROLE [ARGS...]
# Dispatch to the requested migration role. Unknown or missing roles return 1 after an explanatory error.
migrate_main() { # ROLE [ARGS...]
  local role=${1:-}
  if (( $# > 0 )); then shift; fi
  _migrate_main_load_file "$_migrate_main_dir/../shared/common.sh" log_msg
  case "$role" in
    source) _migrate_main_source ;;
    target) _migrate_main_target "$@" ;;
    gateway) _migrate_main_gateway "$@" ;;
    *)
      log_error "migrate_main: expected role source, target or gateway"
      return 1
      ;;
  esac
}
