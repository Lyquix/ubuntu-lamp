#!/usr/bin/env bash
# shellcheck shell=bash
# Version: 6.0.0
# Plan/apply engine for the setup/update modules. Sourced, never executed.
#
# Functions:
#   engine_init DRY_RUN BACKUP_DIR
#   engine_manage_file PATH EXPECTED_FILE MODE OWNER GROUP POLICY [TRUSTED_EXTRAS_REGEX_FILE]
#   engine_backup_file PATH
#   engine_checkpoint_begin
#   engine_rollback_checkpoint
#   engine_rollback_session
#   engine_rollback_module
#   engine_validate_command LABEL CMD...
#   engine_summary
#
# Paths passed to engine_manage_file are absolute paths. In dry-run mode no
# backup directory, manifest, temp file next to a destination, or target file is
# created; only redacted previews and extra-line listings are printed. Existing
# files are backed up once per session under $ENGINE_BACKUP_DIR/files/<abs path>
# before the first replacement, preserving the original bytes, mode, and owner.

# Entry-point guard: executable entry points set LYQUIX_ENTRYPOINT=1 before sourcing libraries.
if [[ "${BASH_SOURCE[0]}" == "$0" || "${LYQUIX_ENTRYPOINT:-}" != 1 ]]; then
  echo "ERROR: ${BASH_SOURCE[0]##*/} is a library and must be sourced from a Lyquix entry point" >&2
  exit 1
fi

_engine_script_dir=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
if ! declare -F merge_template_file >/dev/null 2>&1; then
  # shellcheck source=merge.sh
  . "$_engine_script_dir/merge.sh"
fi
if ! declare -F log_msg >/dev/null 2>&1; then
  # shellcheck source=common.sh
  . "$_engine_script_dir/common.sh"
fi
unset _engine_script_dir

ENGINE_DRY_RUN=${ENGINE_DRY_RUN:-1}
ENGINE_BACKUP_DIR=${ENGINE_BACKUP_DIR:-}
ENGINE_MANIFEST=${ENGINE_MANIFEST:-}
ENGINE_CHANGES=${ENGINE_CHANGES:-0}
ENGINE_CHECKPOINT_FILES=()
ENGINE_CHANGED_FILES=()
ENGINE_CHECKPOINT_START=0

# engine_init DRY_RUN BACKUP_DIR
# Reset engine counters and checkpoint lists. In apply mode (DRY_RUN=0) create
# BACKUP_DIR and BACKUP_DIR/files as 0700 directories and an empty 0600 manifest.
# In dry-run mode only the globals are set; nothing is written to disk.
engine_init() {
  local dry_run=${1:-} backup_dir=${2:-}
  case "$dry_run" in
  1 | true) ENGINE_DRY_RUN=1 ;;
  0 | false) ENGINE_DRY_RUN=0 ;;
  *)
    log_error "engine_init: DRY_RUN must be 0 or 1"
    return 1
    ;;
  esac
  [[ -n "$backup_dir" ]] || { log_error "engine_init: BACKUP_DIR is required"; return 1; }
  ENGINE_BACKUP_DIR=${backup_dir%/}
  ENGINE_MANIFEST="$ENGINE_BACKUP_DIR/manifest"
  ENGINE_CHANGES=0
  ENGINE_CHECKPOINT_FILES=()
  ENGINE_CHANGED_FILES=()
  ENGINE_CHECKPOINT_START=0
  if [[ "$ENGINE_DRY_RUN" == 1 ]]; then
    return 0
  fi
  if ! ( umask 077; mkdir -p -- "$ENGINE_BACKUP_DIR/files" ); then
    log_error "engine_init: cannot create backup directory $ENGINE_BACKUP_DIR"
    return 1
  fi
  if ! chmod 700 "$ENGINE_BACKUP_DIR" "$ENGINE_BACKUP_DIR/files"; then
    log_error "engine_init: cannot set backup directory modes"
    return 1
  fi
  if ! ( umask 077; : >"$ENGINE_MANIFEST" ); then
    log_error "engine_init: cannot create backup manifest $ENGINE_MANIFEST"
    return 1
  fi
  if ! chmod 600 "$ENGINE_MANIFEST"; then
    log_error "engine_init: cannot set backup manifest mode"
    return 1
  fi
  return 0
}

# _engine_ensure_manifest
# Create the manifest privately when engine_backup_file is used without init.
_engine_ensure_manifest() {
  if [[ ! -e "$ENGINE_MANIFEST" ]]; then
    ( umask 077; : >"$ENGINE_MANIFEST" ) || return 1
    chmod 600 "$ENGINE_MANIFEST" || return 1
  fi
  return 0
}

# engine_backup_file PATH
# Copy an existing PATH into $ENGINE_BACKUP_DIR/files${PATH}, preserving mode and
# owner, and append PATH to the manifest. Absent paths (new files) are a no-op.
# The first backup for a path is kept for the whole session so rollback restores
# the pre-update content, not an intermediate rewrite. Dry-run is a no-op.
engine_backup_file() {
  local path=${1:-} target parent
  [[ -n "$path" ]] || { log_error "engine_backup_file: PATH is required"; return 1; }
  [[ "${ENGINE_DRY_RUN:-1}" == 1 ]] && return 0
  [[ -n "${ENGINE_BACKUP_DIR:-}" ]] || { log_error "engine_backup_file: BACKUP_DIR is not set"; return 1; }
  if [[ ! -e "$path" && ! -L "$path" ]]; then
    return 0
  fi
  if [[ -d "$path" && ! -L "$path" ]]; then
    log_error "engine_backup_file: refusing to back up directory $path"
    return 1
  fi
  target="$ENGINE_BACKUP_DIR/files$path"
  if [[ -e "$target" || -L "$target" ]]; then
    return 0
  fi
  parent=$(dirname -- "$target")
  if ! ( umask 077; mkdir -p -- "$parent" ) || ! chmod 700 "$parent"; then
    log_error "engine_backup_file: cannot create backup directory for $path"
    return 1
  fi
  if ! cp -a --remove-destination -- "$path" "$target"; then
    log_error "engine_backup_file: cannot back up $path"
    return 1
  fi
  if ! _engine_ensure_manifest; then
    log_error "engine_backup_file: cannot create backup manifest"
    return 1
  fi
  if ! printf '%s\n' "$path" >>"$ENGINE_MANIFEST"; then
    log_error "engine_backup_file: cannot append to backup manifest"
    return 1
  fi
  return 0
}

# _engine_list_extras PATH EXTRAS_FILE
# Print the extra live lines for PATH after applying the same secret redaction
# used by diff_redacted, so keep/discard decisions never echo plaintext secrets.
_engine_list_extras() {
  local path=$1 extras=$2 line
  log_msg "Extra lines in $path:"
  while IFS= read -r line || [[ -n "$line" ]]; do
    log_msg "  $line"
  done < <(_diff_redact_file "$extras")
}

# _engine_stage_install PATH CANDIDATE MODE OWNER GROUP
# Write CANDIDATE to a private temp file in PATH's directory, apply owner/group
# and mode, then rename it over PATH atomically (same filesystem).
_engine_stage_install() {
  local path=$1 candidate=$2 mode=$3 owner=$4 group=$5
  local dir base stage
  dir=$(dirname -- "$path")
  base=$(basename -- "$path")
  if [[ ! -d "$dir" ]]; then
    if ! mkdir -p -- "$dir"; then
      log_error "engine_manage_file: cannot create directory $dir"
      return 1
    fi
  fi
  if ! stage=$(umask 077; mktemp -- "$dir/.${base}.lyquix-new.XXXXXX"); then
    log_error "engine_manage_file: cannot create temporary file for $path"
    return 1
  fi
  if ! cp -- "$candidate" "$stage"; then
    rm -f -- "$stage" || true
    log_error "engine_manage_file: cannot stage content for $path"
    return 1
  fi
  if ! chown "${owner}:${group}" "$stage"; then
    rm -f -- "$stage" || true
    log_error "engine_manage_file: cannot set owner ${owner}:${group} on $path"
    return 1
  fi
  if ! chmod "$mode" "$stage"; then
    rm -f -- "$stage" || true
    log_error "engine_manage_file: cannot set mode $mode on $path"
    return 1
  fi
  if ! mv -f -- "$stage" "$path"; then
    rm -f -- "$stage" || true
    log_error "engine_manage_file: cannot replace $path"
    return 1
  fi
  return 0
}

# _engine_record_change PATH
# Remember PATH in the session list and the current checkpoint list.
_engine_record_change() {
  local path=$1 i found=0
  for ((i = 0; i < ${#ENGINE_CHANGED_FILES[@]}; i++)); do
    if [[ "${ENGINE_CHANGED_FILES[$i]}" == "$path" ]]; then
      found=1
      break
    fi
  done
  if [[ $found -eq 0 ]]; then
    ENGINE_CHANGED_FILES+=("$path")
  fi
  found=0
  for ((i = 0; i < ${#ENGINE_CHECKPOINT_FILES[@]}; i++)); do
    if [[ "${ENGINE_CHECKPOINT_FILES[$i]}" == "$path" ]]; then
      found=1
      break
    fi
  done
  if [[ $found -eq 0 ]]; then
    ENGINE_CHECKPOINT_FILES+=("$path")
  fi
}

# engine_manage_file PATH EXPECTED_FILE MODE OWNER GROUP POLICY [TRUSTED_EXTRAS_REGEX_FILE]
# Plan or apply one managed file. POLICY is template, directive, or exact.
# Template merges use merge_template_file and explicitly prompt for non-trusted
# extras in apply mode (keep/discard; EOF fails before writing); dry-run lists
# extras without prompting. Directive uses merge_directive_file. Exact compares
# bytes with cmp. Differences are previewed with diff_redacted in both modes.
# Apply backs up an existing file, replaces it atomically, and records it for the
# current checkpoint. Absent files are installed without a backup entry and are
# removed on rollback. Returns 1 on any failure (including EOF at the prompt).
engine_manage_file() {
  local path=${1:-} expected=${2:-} mode=${3:-} owner=${4:-root} group=${5:-} policy=${6:-}
  local trusted=${7:-${ENGINE_TRUSTED_EXTRAS_REGEX_FILE:-}}
  local workdir candidate extras discard prompt_status=0
  [[ -n "$path" && -n "$expected" ]] || {
    log_error "engine_manage_file: PATH and EXPECTED_FILE are required"
    return 1
  }
  [[ -f "$expected" ]] || { log_error "engine_manage_file: expected file not found: $expected"; return 1; }
  [[ -n "$mode" ]] || { log_error "engine_manage_file: MODE is required"; return 1; }
  [[ -n "$owner" ]] || owner=root
  [[ -n "$group" ]] || group=$owner
  case "$policy" in
  template | directive | exact) ;;
  *)
    log_error "engine_manage_file: unknown policy '$policy'"
    return 1
    ;;
  esac
  if [[ -d "$path" && ! -L "$path" ]]; then
    log_error "engine_manage_file: refusing to manage directory $path"
    return 1
  fi
  if ! workdir=$(umask 077; mktemp -d "${TMPDIR:-/tmp}/lyquix-engine.XXXXXX"); then
    log_error "engine_manage_file: cannot create temporary directory"
    return 1
  fi
  candidate="$workdir/candidate"
  extras="$workdir/extras"
  if ! ( umask 077; : >"$candidate"; : >"$extras" ); then
    rm -rf -- "$workdir" || true
    log_error "engine_manage_file: cannot create temporary files"
    return 1
  fi

  # New file: install expected directly; there is no live content to merge.
  if [[ ! -e "$path" && ! -L "$path" ]]; then
    if ! cp -- "$expected" "$candidate"; then
      rm -rf -- "$workdir" || true
      log_error "engine_manage_file: cannot read $expected"
      return 1
    fi
    ENGINE_CHANGES=$((ENGINE_CHANGES + 1))
    if [[ "${ENGINE_DRY_RUN:-1}" == 1 ]]; then
      log_msg "Add: $path"
      diff_redacted /dev/null "$candidate"
      rm -rf -- "$workdir" || true
      return 0
    fi
    if ! engine_backup_file "$path" || ! _engine_stage_install "$path" "$candidate" "$mode" "$owner" "$group"; then
      ENGINE_CHANGES=$((ENGINE_CHANGES - 1))
      rm -rf -- "$workdir" || true
      return 1
    fi
    _engine_record_change "$path"
    log_msg "Added: $path"
    rm -rf -- "$workdir" || true
    return 0
  fi

  case "$policy" in
  template)
    discard="$workdir/candidate.discard"
    if ! merge_template_file "$expected" "$path" "$candidate" "$extras" "$trusted" "$discard"; then
      rm -rf -- "$workdir" || true
      log_error "engine_manage_file: template merge failed for $path"
      return 1
    fi
    if [[ -s "$extras" ]]; then
      _engine_list_extras "$path" "$extras"
      if [[ "${ENGINE_DRY_RUN:-1}" != 1 ]]; then
        prompt_status=0
        prompt_extra_lines "$candidate" "$extras" "$discard" || prompt_status=$?
        case "${PROMPT_EXTRA_RESULT:-}" in
        keep) ;;
        discard) ;;
        eof)
          rm -rf -- "$workdir" || true
          log_error "engine_manage_file: aborted: no answer for extra lines in $path"
          return 1
          ;;
        *)
          rm -rf -- "$workdir" || true
          log_error "engine_manage_file: cannot resolve extra lines in $path"
          return 1
          ;;
        esac
      fi
    fi
    ;;
  directive)
    if ! merge_directive_file "$expected" "$path" "$candidate"; then
      rm -rf -- "$workdir" || true
      log_error "engine_manage_file: directive merge failed for $path"
      return 1
    fi
    ;;
  exact)
    if ! cp -- "$expected" "$candidate"; then
      rm -rf -- "$workdir" || true
      log_error "engine_manage_file: cannot read $expected"
      return 1
    fi
    ;;
  esac

  if cmp -s -- "$path" "$candidate"; then
    rm -rf -- "$workdir" || true
    return 0
  fi

  ENGINE_CHANGES=$((ENGINE_CHANGES + 1))
  if [[ "${ENGINE_DRY_RUN:-1}" == 1 ]]; then
    diff_redacted "$path" "$candidate"
    rm -rf -- "$workdir" || true
    return 0
  fi
  diff_redacted "$path" "$candidate"
  if ! engine_backup_file "$path" || ! _engine_stage_install "$path" "$candidate" "$mode" "$owner" "$group"; then
    ENGINE_CHANGES=$((ENGINE_CHANGES - 1))
    rm -rf -- "$workdir" || true
    return 1
  fi
  _engine_record_change "$path"
  log_msg "Updated: $path"
  rm -rf -- "$workdir" || true
  return 0
}

# engine_checkpoint_begin
# Start a new rollback checkpoint. Files changed after this call are restored by
# engine_rollback_checkpoint; earlier changes stay in the session list.
engine_checkpoint_begin() {
  ENGINE_CHECKPOINT_START=${#ENGINE_CHANGED_FILES[@]}
  ENGINE_CHECKPOINT_FILES=()
  return 0
}

# _engine_restore_from_backup BACKUP_PATH DEST
# Restore DEST atomically from BACKUP_PATH, preserving the backup's mode/owner.
_engine_restore_from_backup() {
  local backup=$1 dest=$2 dir base stage
  dir=$(dirname -- "$dest")
  base=$(basename -- "$dest")
  if [[ ! -d "$dir" ]]; then
    if ! mkdir -p -- "$dir"; then
      log_error "engine_rollback_checkpoint: cannot create directory $dir"
      return 1
    fi
  fi
  if ! stage=$(umask 077; mktemp -- "$dir/.${base}.lyquix-rollback.XXXXXX"); then
    log_error "engine_rollback_checkpoint: cannot create temporary file for $dest"
    return 1
  fi
  if ! cp -a --remove-destination -- "$backup" "$stage"; then
    rm -f -- "$stage" || true
    return 1
  fi
  if ! mv -f -- "$stage" "$dest"; then
    rm -f -- "$stage" || true
    return 1
  fi
  return 0
}

# engine_rollback_checkpoint
# Restore every file changed since engine_checkpoint_begin: backed-up files get
# their original bytes/mode/owner back, newly added files are removed. Prints a
# summary of restored/removed paths and clears the current checkpoint list.
engine_rollback_checkpoint() {
  local i path backup restored=0 removed=0 failed=0 count=${#ENGINE_CHECKPOINT_FILES[@]}
  local -a files=()
  local -a kept=()
  if [[ $count -eq 0 ]]; then
    log_msg "Rollback: no files changed since the last checkpoint"
    return 0
  fi
  for ((i = 0; i < count; i++)); do
    files+=("${ENGINE_CHECKPOINT_FILES[$i]}")
  done
  for ((i = ${#files[@]} - 1; i >= 0; i--)); do
    path=${files[$i]}
    backup="$ENGINE_BACKUP_DIR/files$path"
    if [[ -e "$backup" || -L "$backup" ]]; then
      if _engine_restore_from_backup "$backup" "$path"; then
        log_msg "Restored: $path"
        restored=$((restored + 1))
      else
        log_error "engine_rollback_checkpoint: failed to restore $path"
        failed=$((failed + 1))
      fi
    elif [[ -e "$path" || -L "$path" ]]; then
      if rm -f -- "$path"; then
        log_msg "Removed: $path"
        removed=$((removed + 1))
      else
        log_error "engine_rollback_checkpoint: failed to remove $path"
        failed=$((failed + 1))
      fi
    else
      log_msg "Removed: $path"
      removed=$((removed + 1))
    fi
  done
  ENGINE_CHECKPOINT_FILES=()
  for ((i = 0; i < ENGINE_CHECKPOINT_START && i < ${#ENGINE_CHANGED_FILES[@]}; i++)); do
    kept+=("${ENGINE_CHANGED_FILES[$i]}")
  done
  ENGINE_CHANGED_FILES=("${kept[@]}")
  ENGINE_CHECKPOINT_START=${#ENGINE_CHANGED_FILES[@]}
  log_msg "Rollback complete: $restored restored, $removed removed"
  if [[ $failed -gt 0 ]]; then
    return 1
  fi
  return 0
}

# engine_rollback_session
# Restore every file changed since engine_init, across all module checkpoints. This is the complete rollback used
# when a later module of an update step fails after earlier modules already changed files.
engine_rollback_session() {
  local i path backup restored=0 removed=0 failed=0 count=${#ENGINE_CHANGED_FILES[@]}
  local -a files=()
  if [[ $count -eq 0 ]]; then
    log_msg "Rollback: no files changed in the update session"
    return 0
  fi
  for ((i = 0; i < count; i++)); do
    files+=("${ENGINE_CHANGED_FILES[$i]}")
  done
  for ((i = ${#files[@]} - 1; i >= 0; i--)); do
    path=${files[$i]}
    backup="$ENGINE_BACKUP_DIR/files$path"
    if [[ -e "$backup" || -L "$backup" ]]; then
      if _engine_restore_from_backup "$backup" "$path"; then
        log_msg "Restored: $path"
        restored=$((restored + 1))
      else
        log_error "engine_rollback_session: failed to restore $path"
        failed=$((failed + 1))
      fi
    elif [[ -e "$path" || -L "$path" ]]; then
      if rm -f -- "$path"; then
        log_msg "Removed: $path"
        removed=$((removed + 1))
      else
        log_error "engine_rollback_session: failed to remove $path"
        failed=$((failed + 1))
      fi
    else
      log_msg "Removed: $path"
      removed=$((removed + 1))
    fi
  done
  ENGINE_CHANGED_FILES=()
  ENGINE_CHECKPOINT_FILES=()
  ENGINE_CHECKPOINT_START=0
  log_msg "Rollback complete: $restored restored, $removed removed"
  ((failed == 0))
}

# engine_rollback_module
# Module-level alias for engine_rollback_checkpoint used by orchestration code.
engine_rollback_module() {
  engine_rollback_checkpoint "$@"
}

# engine_validate_command LABEL CMD...
# Run CMD with its arguments; return 0 on success. On a non-zero status log an
# error naming LABEL (never the command line, which may contain secrets) and
# return 1. The caller rolls back the module checkpoint on failure.
engine_validate_command() {
  local label=${1:-validation} rc=0
  if [[ $# -gt 0 ]]; then shift; fi
  if [[ $# -eq 0 ]]; then
    log_error "engine_validate_command: $label: no command given"
    return 1
  fi
  "$@" || rc=$?
  if [[ $rc -ne 0 ]]; then
    log_error "Validation failed: $label (exit $rc)"
    return 1
  fi
  return 0
}

# engine_summary
# Print a short secret-free summary of the planned/applied changes and, for
# apply runs, the backup directory holding the manifest and original files.
engine_summary() {
  if [[ "${ENGINE_DRY_RUN:-1}" == 1 ]]; then
    log_msg "Engine summary: $ENGINE_CHANGES change(s) planned"
  else
    log_msg "Engine summary: $ENGINE_CHANGES change(s) applied"
    if [[ -n "${ENGINE_BACKUP_DIR:-}" ]]; then
      log_msg "Backups: $ENGINE_BACKUP_DIR"
    fi
  fi
  return 0
}
