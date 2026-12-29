#!/usr/bin/env bash
# shellcheck shell=bash
# Version: 6.0.0
# ModSecurity setup module for the setup/update flow. Sourced, never executed.
#
# Installs the pinned OWASP Core Rule Set and WordPress exclusions plugin with
# checksum verification and atomic replacement, manages the non-production
# engine override, renders the ModSecurity configuration files through the
# shared engine, validates with apachectl configtest (restoring the previous
# .orig files on rejection), and runs the bad-bot blocker hook.

# Entry-point guard: executable entry points set LYQUIX_ENTRYPOINT=1 before sourcing libraries.
if [[ "${BASH_SOURCE[0]}" == "$0" || "${LYQUIX_ENTRYPOINT:-}" != 1 ]]; then
  echo "ERROR: ${BASH_SOURCE[0]##*/} is a library and must be sourced from a Lyquix entry point" >&2
  exit 1
fi

_modsecurity_script_dir=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
if ! declare -F log_msg >/dev/null 2>&1; then
  for _modsec_dep in "$_modsecurity_script_dir/../shared/common.sh" "$_modsecurity_script_dir/../../24.04/shared/common.sh"; do
    if [[ -f "$_modsec_dep" ]]; then
      # shellcheck source=../shared/common.sh
      . "$_modsec_dep"
      break
    fi
  done
fi
if ! declare -F engine_manage_file >/dev/null 2>&1; then
  for _modsec_dep in "$_modsecurity_script_dir/../shared/engine.sh" "$_modsecurity_script_dir/../../24.04/shared/engine.sh"; do
    if [[ -f "$_modsec_dep" ]]; then
      # shellcheck source=../shared/engine.sh
      . "$_modsec_dep"
      break
    fi
  done
fi
unset _modsecurity_script_dir _modsec_dep

if ! declare -F warn_later >/dev/null 2>&1; then
  declare -ga WARNINGS=()
  # Log a non-fatal warning and append it to the final summary list.
  warn_later() { log_error "$*"; WARNINGS+=("$*"); }
fi

: "${MODSEC_CONF_DIR:=/etc/modsecurity}"
: "${MODSEC_RULES_DIR:=$MODSEC_CONF_DIR/rules}"
: "${MODSEC_CRS_SETUP:=$MODSEC_CONF_DIR/owasp-crs-setup.conf}"
: "${MODSEC_BASE_CONF:=$MODSEC_CONF_DIR/modsecurity.conf}"
: "${MODSEC_BASE_RECOMMENDED:=$MODSEC_CONF_DIR/modsecurity.conf-recommended}"
: "${MODSEC_APP_CONF:=$MODSEC_CONF_DIR/lyquix.conf}"
: "${MODSEC_NONPROD_CONF:=$MODSEC_CONF_DIR/lyquix-nonprod.conf}"
: "${MODSEC_PLUGINS_DIR:=$MODSEC_CONF_DIR/plugins}"
: "${MODSEC_APACHE_MODS_DIR:=/etc/apache2/mods-available}"
: "${MODSEC_SECURITY2_CONF:=$MODSEC_APACHE_MODS_DIR/security2.conf}"
: "${MODSEC_LOGROTATE_DIR:=/etc/logrotate.d}"
: "${MODSEC_BAD_BOT_LOGROTATE:=$MODSEC_LOGROTATE_DIR/apache-bad-bot-blocker}"
: "${MODSEC_LOG_DIR:=/var/log/lyquix}"
: "${MODSEC_BAD_BOT_LOG:=$MODSEC_LOG_DIR/apache-bad-bot-blocker.log}"
: "${MODSEC_BAD_BOT_SCRIPT:=/usr/local/sbin/apache-bad-bot-blocker.sh}"
: "${MODSEC_BAD_BOT_INCLUDE:=/etc/apache2/custom.d/apache-bad-bot-blocker.conf}"
: "${MODSEC_AUDIT_LOG:=/var/log/apache2/modsec_audit.log}"
: "${MODSEC_DATA_DIR:=/var/cache/modsecurity}"
: "${MODSEC_OWNER:=root}"
: "${MODSEC_GROUP:=root}"
: "${MODSEC_NONPROD_ENGINE:=On}"
: "${ENGINE_DRY_RUN:=1}"

# Pinned OWASP Core Rule Set and WordPress rule-exclusions plugin releases.
CRS_VERSION=4.31.0
CRS_SHA256=70e8c32ea5b57962a9081c74b738a498dcd299b1fc32099de6444b8ca5cdd8f5
CRS_WP_VERSION=1.2.0
CRS_WP_SHA256=8a1fc80dcf6030b13f856dcaa72dcac898b4375fe5a41689ed96d6e895929439

# True when PATH is a regular non-symlink file with MODE and MODSEC_OWNER:MODSEC_GROUP.
_modsecurity_attributes_match() { # PATH MODE
  local path=$1 mode=$2
  [[ -f "$path" && ! -L "$path" ]] || return 1
  [[ "$(stat -c '%a' "$path")" == "${mode#0}" ]] || return 1
  [[ "$(stat -c '%U:%G' "$path")" == "${MODSEC_OWNER}:${MODSEC_GROUP}" ]] || return 1
  return 0
}

# Repair mode/owner drift on a managed ModSecurity file.
_modsecurity_enforce_attributes() { # PATH MODE
  local path=$1 mode=$2 actual_mode actual_owner
  [[ -e "$path" && ! -L "$path" ]] || { log_error "modsecurity: missing $path"; return 1; }
  actual_mode=$(stat -c '%a' "$path") || return 1
  if [[ "$actual_mode" != "${mode#0}" ]]; then chmod "$mode" "$path" || return 1; fi
  actual_owner=$(stat -c '%U:%G' "$path") || return 1
  if [[ "$actual_owner" != "${MODSEC_OWNER}:${MODSEC_GROUP}" ]]; then
    chown "${MODSEC_OWNER}:${MODSEC_GROUP}" "$path" || return 1
  fi
  return 0
}

# Compare a whole-file managed config byte-for-byte and report mode/owner drift.
_modsecurity_check_file() { # PATH EXPECTED MODE
  local path=$1 expected=$2 mode=$3 actual_mode actual_owner
  if [[ ! -e "$path" && ! -L "$path" ]]; then
    log_msg "Modsecurity check: missing $path"
    return 0
  fi
  if [[ ! -f "$path" || -L "$path" ]]; then
    log_msg "Modsecurity check: missing (not a regular file) $path"
    return 0
  fi
  if ! cmp -s "$expected" "$path"; then
    log_msg "Modsecurity check: outdated $path"
    diff -u --label "$path" --label expected "$path" "$expected" || true
  fi
  actual_mode=$(stat -c '%a' "$path") || return 1
  if [[ "$actual_mode" != "${mode#0}" ]]; then
    log_msg "Modsecurity check: mode mismatch $path (expected ${mode#0}, found $actual_mode)"
  fi
  actual_owner=$(stat -c '%U:%G' "$path") || return 1
  if [[ "$actual_owner" != "${MODSEC_OWNER}:${MODSEC_GROUP}" ]]; then
    log_msg "Modsecurity check: owner mismatch $path (expected ${MODSEC_OWNER}:${MODSEC_GROUP}, found $actual_owner)"
  fi
  return 0
}

# Print the redacted extra lines found in a managed template file.
_modsecurity_list_extras() { # PATH EXTRAS
  local path=$1 extras=$2 line
  log_msg "Extra lines in $path:"
  while IFS= read -r line || [[ -n "$line" ]]; do
    log_msg "  $line"
  done < <(_diff_redact_file "$extras")
}

# Check a template-managed ModSecurity file by merging expected into live; report extras, redacted diff and attrs.
_modsecurity_check_managed_file() { # PATH EXPECTED MODE
  local path=$1 expected=$2 mode=$3 actual_mode actual_owner tmp candidate extras
  if [[ ! -e "$path" && ! -L "$path" ]]; then
    log_msg "Modsecurity check: missing $path"
    return 0
  fi
  if [[ ! -f "$path" || -L "$path" ]]; then
    log_msg "Modsecurity check: missing (not a regular file) $path"
    return 0
  fi
  if ! tmp=$(umask 077; mktemp -d "${TMPDIR:-/tmp}/lyquix-modsec-check.XXXXXX"); then
    log_error "modsecurity: cannot create temporary directory"
    return 1
  fi
  candidate="$tmp/candidate"
  extras="$tmp/extras"
  : >"$candidate"; : >"$extras"
  if ! merge_template_file "$expected" "$path" "$candidate" "$extras" "${ENGINE_TRUSTED_EXTRAS_REGEX_FILE:-}"; then
    rm -rf "$tmp"
    log_error "modsecurity: template merge failed for $path"
    return 1
  fi
  if [[ -s "$extras" ]]; then
    _modsecurity_list_extras "$path" "$extras"
  fi
  if ! cmp -s "$path" "$candidate"; then
    log_msg "Modsecurity check: outdated $path"
    diff_redacted "$path" "$candidate"
  fi
  actual_mode=$(stat -c '%a' "$path") || { rm -rf "$tmp"; return 1; }
  if [[ "$actual_mode" != "${mode#0}" ]]; then
    log_msg "Modsecurity check: mode mismatch $path (expected ${mode#0}, found $actual_mode)"
  fi
  actual_owner=$(stat -c '%U:%G' "$path") || { rm -rf "$tmp"; return 1; }
  if [[ "$actual_owner" != "${MODSEC_OWNER}:${MODSEC_GROUP}" ]]; then
    log_msg "Modsecurity check: owner mismatch $path (expected ${MODSEC_OWNER}:${MODSEC_GROUP}, found $actual_owner)"
  fi
  rm -rf "$tmp"
  return 0
}

# Print the list of files covered by ModSecurity module snapshots and rollback.
_modsecurity_managed_paths() {
  printf '%s\n' \
    "$MODSEC_BASE_CONF" \
    "$MODSEC_SECURITY2_CONF" \
    "$MODSEC_APP_CONF" \
    "$MODSEC_NONPROD_CONF" \
    "$MODSEC_CRS_SETUP" \
    "$MODSEC_PLUGINS_DIR/wordpress-rule-exclusions-config.conf" \
    "$MODSEC_PLUGINS_DIR/wordpress-rule-exclusions-before.conf"
}

# Encode an absolute path into a safe snapshot filename.
_modsecurity_path_snapshot_name() { # PATH
  printf '%s' "$1" | tr '/' '_'
}

# Copy managed ModSecurity files into SNAPDIR with a manifest recording present/absent state.
_modsecurity_snapshot_managed() { # SNAPDIR
  local snapdir=$1 path name
  mkdir -p "$snapdir/files" || return 1
  : >"$snapdir/manifest" || return 1
  while IFS= read -r path; do
    [[ -n "$path" ]] || continue
    name=$(_modsecurity_path_snapshot_name "$path")
    if [[ -e "$path" || -L "$path" ]]; then
      if [[ -d "$path" && ! -L "$path" ]]; then
        log_error "modsecurity: refusing to snapshot directory $path"
        return 1
      fi
      cp -a -- "$path" "$snapdir/files/$name" || return 1
      : >"$snapdir/files/$name.present" || return 1
    fi
    printf '%s\n' "$path" >>"$snapdir/manifest" || return 1
  done < <(_modsecurity_managed_paths)
  return 0
}

# Restore managed files from SNAPDIR, deleting paths that were absent at snapshot time.
_modsecurity_restore_snapshot() { # SNAPDIR
  local snapdir=$1 path name
  [[ -f "$snapdir/manifest" ]] || return 0
  while IFS= read -r path; do
    [[ -n "$path" ]] || continue
    name=$(_modsecurity_path_snapshot_name "$path")
    if [[ -f "$snapdir/files/$name.present" ]]; then
      mkdir -p "$(dirname -- "$path")" || return 1
      cp -a --remove-destination -- "$snapdir/files/$name" "$path" || return 1
    else
      rm -f -- "$path" || return 1
    fi
  done <"$snapdir/manifest"
  return 0
}

# Print a deterministic SHA-256 fingerprint of installed CRS rules/setup, or 'absent' when neither exists.
_modsecurity_crs_fingerprint() {
  if [[ ! -d "$MODSEC_RULES_DIR" && ! -f "$MODSEC_CRS_SETUP" ]]; then
    printf 'absent'
    return 0
  fi
  {
    if [[ -d "$MODSEC_RULES_DIR" ]]; then
      (
        cd "$MODSEC_RULES_DIR" || exit 1
        find . -type f -print0 | sort -z | xargs -0 -r sha256sum
      ) || return 1
    fi
    if [[ -f "$MODSEC_CRS_SETUP" ]]; then
      sha256sum "$MODSEC_CRS_SETUP" || return 1
    fi
  } | sha256sum | awk '{print $1}'
}

# Print a deterministic SHA-256 fingerprint of installed WordPress exclusion plugin files, or 'absent'.
_modsecurity_plugin_fingerprint() {
  local config="$MODSEC_PLUGINS_DIR/wordpress-rule-exclusions-config.conf"
  local before="$MODSEC_PLUGINS_DIR/wordpress-rule-exclusions-before.conf"
  if [[ ! -f "$config" || ! -f "$before" || -L "$config" || -L "$before" ]]; then
    printf 'absent'
    return 0
  fi
  { sha256sum -- "$config" "$before" || exit 1; } | sha256sum | awk '{print $1}'
}

# Read a stored fingerprint marker, or print nothing when it is missing/unsafe.
_modsecurity_read_fingerprint() { # FILE
  local file=$1 value=""
  [[ -f "$file" && ! -L "$file" ]] || return 0
  value=$(tr -d '[:space:]' <"$file" 2>/dev/null) || value=""
  printf '%s' "$value"
}

# Print expected /etc/modsecurity/lyquix.conf content (global engine On, body and audit limits).
_modsecurity_expected_lyquix() {
  cat <<EOF
SecRuleEngine On
SecRequestBodyAccess On
SecRequestBodyLimit 67108864
SecRequestBodyNoFilesLimit 131072
SecRequestBodyInMemoryLimit 131072
SecResponseBodyLimit 1048576
SecAuditEngine RelevantOnly
SecAuditLog ${MODSEC_AUDIT_LOG}
SecAuditLogParts ABIJDEFHZ
SecAuditLogType Serial
EOF
}

# Print expected security2.conf with ordered CRS/plugin includes.
_modsecurity_expected_security2() {
  printf '<IfModule security2_module>\n'
  printf '\tSecDataDir %s\n' "$MODSEC_DATA_DIR"
  printf '\tInclude %s/modsecurity.conf\n' "$MODSEC_CONF_DIR"
  printf '\tInclude %s/lyquix.conf\n' "$MODSEC_CONF_DIR"
  printf '\tIncludeOptional %s/owasp-crs-setup.conf\n' "$MODSEC_CONF_DIR"
  printf '\tIncludeOptional %s/plugins/*-config.conf\n' "$MODSEC_CONF_DIR"
  printf '\tIncludeOptional %s/plugins/*-before.conf\n' "$MODSEC_CONF_DIR"
  printf '\tIncludeOptional %s/rules/*.conf\n' "$MODSEC_CONF_DIR"
  printf '\tIncludeOptional %s/plugins/*-after.conf\n' "$MODSEC_CONF_DIR"
  printf '</IfModule>\n'
}

# Write the non-production SecRuleEngine override file for ENGINE.
_modsecurity_expected_nonprod() { # ENGINE OUTFILE
  local engine=$1 out=$2
  printf '<IfModule security2_module>\n\tSecRuleEngine %s\n</IfModule>\n' "$engine" >"$out"
}

# Write the expected bad-bot blocker logrotate stanza to OUTFILE.
_modsecurity_expected_bad_bot_logrotate() { # OUTFILE
  local out=$1
  cat >"$out" <<'EOT'
/var/log/lyquix/apache-bad-bot-blocker.log {
	weekly
	missingok
	rotate 8
	compress
	notifempty
	create 640 root root
}
EOT
}

# _modsecurity_live_nonprod_engine
# Print the SecRuleEngine value (On, DetectionOnly or Off) of the live staging/development
# override, or return 1 when the file is absent or holds no recognised value.
_modsecurity_live_nonprod_engine() {
  local value
  [[ -f "$MODSEC_NONPROD_CONF" && ! -L "$MODSEC_NONPROD_CONF" ]] || return 1
  value=$(sed -n -E 's/^[[:space:]]*SecRuleEngine[[:space:]]+(On|DetectionOnly|Off)[[:space:]]*$/\1/p' "$MODSEC_NONPROD_CONF" | head -n 1)
  [[ -n "$value" ]] || return 1
  printf '%s\n' "$value"
}

# modsecurity_apply_nonprod_engine [ENGINE]
# Write the staging/development SecRuleEngine override (0644). Only On and
# DetectionOnly are accepted so a typo cannot silently disable the WAF. With
# MODSEC_NONPROD_PRESERVE_LIVE=1 (update mode) and no explicit ENGINE, a valid live
# value (On, DetectionOnly or Off) is kept so an update never changes the operator's
# observation-window setting.
modsecurity_apply_nonprod_engine() {
  local engine=${1:-} live tmp before attrs_changed=0
  MODSEC_NONPROD_CHANGED=0
  if [[ -z "$engine" ]]; then
    engine=${MODSEC_NONPROD_ENGINE:-On}
    if [[ "${MODSEC_NONPROD_PRESERVE_LIVE:-0}" == 1 ]] && live=$(_modsecurity_live_nonprod_engine); then
      engine=$live
    fi
  fi
  case "$engine" in
  On | DetectionOnly) ;;
  Off)
    if [[ "${MODSEC_NONPROD_PRESERVE_LIVE:-0}" != 1 || "$(_modsecurity_live_nonprod_engine || true)" != Off ]]; then
      log_error "MODSEC_NONPROD_ENGINE must be On or DetectionOnly"
      return 1
    fi
    ;;
  *)
    log_error "MODSEC_NONPROD_ENGINE must be On or DetectionOnly"
    return 1
    ;;
  esac
  if ! tmp=$(umask 077; mktemp "${TMPDIR:-/tmp}/lyquix-modsec-nonprod.XXXXXX"); then
    log_error "modsecurity: cannot create temporary file"
    return 1
  fi
  _modsecurity_expected_nonprod "$engine" "$tmp" || { rm -f "$tmp"; return 1; }
  if ! install -d -m 755 -o "$MODSEC_OWNER" -g "$MODSEC_GROUP" "$MODSEC_CONF_DIR"; then
    rm -f "$tmp"
    log_error "modsecurity: cannot create $MODSEC_CONF_DIR"
    return 1
  fi
  if [[ -e "$MODSEC_NONPROD_CONF" ]] && ! _modsecurity_attributes_match "$MODSEC_NONPROD_CONF" 0644; then attrs_changed=1; fi
  before=$ENGINE_CHANGES
  if ! engine_manage_file "$MODSEC_NONPROD_CONF" "$tmp" 0644 "$MODSEC_OWNER" "$MODSEC_GROUP" template; then
    rm -f "$tmp"
    return 1
  fi
  rm -f "$tmp"
  _modsecurity_enforce_attributes "$MODSEC_NONPROD_CONF" 0644 || return 1
  if (( ENGINE_CHANGES > before )) || (( attrs_changed )); then MODSEC_NONPROD_CHANGED=1; fi
  return 0
}

# Print the installed CRS version from the local marker or the rule/setup headers, or return 1.
_modsecurity_installed_crs_version() {
  local marker="$MODSEC_CONF_DIR/.lyquix-crs-version" file version
  if [[ -f "$marker" && ! -L "$marker" ]]; then
    version=$(tr -d '[:space:]' <"$marker" 2>/dev/null) || return 1
    [[ -n "$version" ]] || return 1
    printf '%s' "$version"
    return 0
  fi
  for file in "$MODSEC_RULES_DIR/REQUEST-901-INITIALIZATION.conf" "$MODSEC_CRS_SETUP"; do
    [[ -f "$file" && ! -L "$file" ]] || continue
    version=$(sed -nE "s/.*ver='OWASP_CRS\\/([0-9.]+)'.*/\\1/p" "$file" | head -n 1)
    [[ -n "$version" ]] || continue
    printf '%s' "$version"
    return 0
  done
  return 1
}

# Print the installed CRS WordPress plugin version from its marker, or return 1.
_modsecurity_installed_plugin_version() {
  local marker="$MODSEC_CONF_DIR/.lyquix-crs-plugin-version" version
  [[ -f "$marker" && ! -L "$marker" ]] || return 1
  version=$(tr -d '[:space:]' <"$marker" 2>/dev/null) || return 1
  [[ -n "$version" ]] || return 1
  printf '%s' "$version"
}

# Write a small root-owned version marker atomically.
_modsecurity_write_version_marker() { # FILE VERSION
  local file=$1 version=$2 tmp
  tmp=$(umask 022; mktemp "$MODSEC_CONF_DIR/.$(basename "$file").XXXXXX") || return 1
  if ! { printf '%s\n' "$version" >"$tmp" && chmod 644 "$tmp" && chown "$MODSEC_OWNER:$MODSEC_GROUP" "$tmp" && mv -f "$tmp" "$file"; }; then
    rm -f "$tmp"
    return 1
  fi
  return 0
}

# Remove older timestamped rules backups, keeping none before the current backup is created.
_modsecurity_prune_crs_backups() {
  local path
  for path in "$MODSEC_CONF_DIR"/rules.bak.*; do
    [[ -e "$path" || -L "$path" ]] || continue
    rm -rf -- "$path" || { log_error "modsecurity: cannot remove old CRS backup $path"; return 1; }
  done
  return 0
}

# _modsecurity_install_crs
# Download, verify and atomically replace the pinned CRS rules and setup file.
_modsecurity_install_crs() {
  local CRS_TMP crs_src crs_stage crs_backup rules_had=0 setup_had=0
  local installed_fp stored_fp
  installed_fp=$(_modsecurity_crs_fingerprint || printf 'absent')
  stored_fp=$(_modsecurity_read_fingerprint "$MODSEC_CONF_DIR/.lyquix-crs-fingerprint")
  if [[ "$(_modsecurity_installed_crs_version || true)" == "$CRS_VERSION" \
    && -n "$stored_fp" && "$installed_fp" == "$stored_fp" && "$installed_fp" != absent \
    && -d "$MODSEC_RULES_DIR" && -s "$MODSEC_CRS_SETUP" ]] \
    && find "$MODSEC_RULES_DIR" -maxdepth 1 -type f -name '*.conf' -print -quit 2>/dev/null | grep -q .; then
    log_msg "OWASP CRS $CRS_VERSION is already installed; skipping download"
    return 0
  fi
  echo "Downloading OWASP rules for ModSecurity..."
  if ! CRS_TMP=$(mktemp -d "${TMPDIR:-/tmp}/lyquix.XXXXXX"); then
    log_error "cannot create CRS temp dir"
    return 1
  fi
  if ! download_verified "https://github.com/coreruleset/coreruleset/releases/download/v${CRS_VERSION}/coreruleset-${CRS_VERSION}-minimal.tar.gz" \
	"$CRS_TMP/coreruleset.tar.gz" "$CRS_SHA256"; then
    rm -rf "$CRS_TMP"
    log_error "cannot download CRS archive"
    return 1
  fi
  if ! tar -xzf "$CRS_TMP/coreruleset.tar.gz" -C "$CRS_TMP"; then
    rm -rf "$CRS_TMP"
    log_error "cannot extract CRS archive"
    return 1
  fi
  crs_src="$CRS_TMP/coreruleset-${CRS_VERSION}"
  if [[ ! -f "$crs_src/crs-setup.conf.example" || ! -d "$crs_src/rules" ]]; then
    rm -rf "$CRS_TMP"
    log_error "CRS archive has unexpected layout"
    return 1
  fi
  if ! install -d -m 755 -o "$MODSEC_OWNER" -g "$MODSEC_GROUP" "$MODSEC_CONF_DIR"; then
    rm -rf "$CRS_TMP"
    log_error "cannot create $MODSEC_CONF_DIR"
    return 1
  fi
  if ! crs_stage=$(mktemp -d "$MODSEC_CONF_DIR/.rules-new.XXXXXX"); then
    rm -rf "$CRS_TMP"
    log_error "cannot stage CRS rules"
    return 1
  fi
  if ! cp -r "$crs_src/rules/." "$crs_stage/" || ! install -m 644 "$crs_src/crs-setup.conf.example" "$crs_stage.setup"; then
    rm -rf "$CRS_TMP" "$crs_stage" "$crs_stage.setup"
    log_error "cannot stage CRS files"
    return 1
  fi
  chmod 755 "$crs_stage"
  # Prune older timestamped backups before creating the one backup for this replacement.
  if ! _modsecurity_prune_crs_backups; then
    rm -rf "$CRS_TMP" "$crs_stage" "$crs_stage.setup"
    return 1
  fi
  # Existing rules/setup are moved to a timestamped backup and restored on any late failure.
  crs_backup="$MODSEC_CONF_DIR/rules.bak.$(date +%Y%m%d%H%M%S)"
  while [[ -e "$crs_backup" || -e "$crs_backup.setup" ]]; do
    crs_backup="${crs_backup}_$RANDOM"
  done
  if [[ -e "$MODSEC_RULES_DIR" ]]; then
    if ! mv "$MODSEC_RULES_DIR" "$crs_backup"; then
      rm -rf "$CRS_TMP" "$crs_stage" "$crs_stage.setup"
      log_error "cannot back up existing CRS rules"
      return 1
    fi
    rules_had=1
    echo "Existing ModSecurity rules saved to $crs_backup"
  fi
  if [[ -e "$MODSEC_CRS_SETUP" ]]; then
    if ! cp -p "$MODSEC_CRS_SETUP" "$crs_backup.setup"; then
      _modsecurity_crs_restore "$CRS_TMP" "$crs_stage" "$crs_backup" "$rules_had" "$setup_had"
      log_error "cannot install CRS rules; previous rules restored"
      return 1
    fi
    setup_had=1
    echo "Existing CRS setup saved to $crs_backup.setup"
  fi
  if ! mv "$crs_stage" "$MODSEC_RULES_DIR" || ! mv -f "$crs_stage.setup" "$MODSEC_CRS_SETUP"; then
    _modsecurity_crs_restore "$CRS_TMP" "$crs_stage" "$crs_backup" "$rules_had" "$setup_had"
    log_error "cannot install CRS rules; previous rules restored"
    return 1
  fi
  if ! _modsecurity_write_version_marker "$MODSEC_CONF_DIR/.lyquix-crs-version" "$CRS_VERSION" \
    || ! _modsecurity_write_version_marker "$MODSEC_CONF_DIR/.lyquix-crs-fingerprint" \
      "$(_modsecurity_crs_fingerprint || printf 'absent')"; then
    rm -rf "$CRS_TMP"
    log_error "cannot record the installed CRS version"
    return 1
  fi
  rm -rf "$CRS_TMP"
  return 0
}

# Clean up staged CRS files and restore the previous rules/setup after a failed install.
_modsecurity_crs_restore() { # TMP STAGE BACKUP RULES_HAD SETUP_HAD
  local tmp=$1 stage=$2 backup=$3 rules_had=$4 setup_had=$5
  rm -rf "$MODSEC_RULES_DIR" "$stage" "$stage.setup"
  if [[ $rules_had -eq 1 ]]; then mv "$backup" "$MODSEC_RULES_DIR" || true; fi
  if [[ $setup_had -eq 1 ]]; then mv -f "$backup.setup" "$MODSEC_CRS_SETUP" || true; fi
  rm -rf "$tmp"
}

# _modsecurity_install_plugin
# Download, verify and install the pinned CRS WordPress rule exclusions plugin.
_modsecurity_install_plugin() {
  local CRS_WP_TMP plugin_src part candidate
  local plugin_fp stored_plugin_fp
  plugin_fp=$(_modsecurity_plugin_fingerprint || printf 'absent')
  stored_plugin_fp=$(_modsecurity_read_fingerprint "$MODSEC_CONF_DIR/.lyquix-crs-plugin-fingerprint")
  if [[ "$(_modsecurity_installed_plugin_version || true)" == "$CRS_WP_VERSION" \
    && -n "$stored_plugin_fp" && "$plugin_fp" == "$stored_plugin_fp" && "$plugin_fp" != absent \
    && -s "$MODSEC_PLUGINS_DIR/wordpress-rule-exclusions-config.conf" \
    && -s "$MODSEC_PLUGINS_DIR/wordpress-rule-exclusions-before.conf" ]]; then
    log_msg "CRS WordPress plugin $CRS_WP_VERSION is already installed; skipping download"
    return 0
  fi
  echo "Installing the CRS WordPress rule exclusions plugin..."
  if ! CRS_WP_TMP=$(mktemp -d "${TMPDIR:-/tmp}/lyquix.XXXXXX"); then
    log_error "cannot create CRS plugin temp dir"
    return 1
  fi
  if ! download_verified "https://github.com/coreruleset/wordpress-rule-exclusions-plugin/archive/refs/tags/v${CRS_WP_VERSION}.tar.gz" \
	"$CRS_WP_TMP/plugin.tar.gz" "$CRS_WP_SHA256"; then
    rm -rf "$CRS_WP_TMP"
    log_error "cannot download the CRS WordPress plugin"
    return 1
  fi
  if ! tar -xzf "$CRS_WP_TMP/plugin.tar.gz" -C "$CRS_WP_TMP"; then
    rm -rf "$CRS_WP_TMP"
    log_error "cannot extract the CRS WordPress plugin"
    return 1
  fi
  plugin_src="$CRS_WP_TMP/wordpress-rule-exclusions-plugin-${CRS_WP_VERSION}/plugins"
  if [[ ! -f "$plugin_src/wordpress-rule-exclusions-config.conf" || ! -f "$plugin_src/wordpress-rule-exclusions-before.conf" ]]; then
    rm -rf "$CRS_WP_TMP"
    log_error "CRS WordPress plugin archive has unexpected layout"
    return 1
  fi
  if ! install -d -m 755 -o "$MODSEC_OWNER" -g "$MODSEC_GROUP" "$MODSEC_PLUGINS_DIR"; then
    rm -rf "$CRS_WP_TMP"
    log_error "cannot create $MODSEC_PLUGINS_DIR"
    return 1
  fi
  for part in config before; do
    candidate="$CRS_WP_TMP/wordpress-rule-exclusions-$part.conf"
    if ! cp "$plugin_src/wordpress-rule-exclusions-$part.conf" "$candidate"; then
      rm -rf "$CRS_WP_TMP"
      log_error "cannot stage the CRS WordPress plugin"
      return 1
    fi
    if ! engine_manage_file "$MODSEC_PLUGINS_DIR/wordpress-rule-exclusions-$part.conf" "$candidate" \
      0644 "$MODSEC_OWNER" "$MODSEC_GROUP" exact; then
      rm -rf "$CRS_WP_TMP"
      log_error "cannot install the CRS WordPress plugin"
      return 1
    fi
    _modsecurity_enforce_attributes "$MODSEC_PLUGINS_DIR/wordpress-rule-exclusions-$part.conf" 0644 || {
      rm -rf "$CRS_WP_TMP"
      return 1
    }
  done
  if ! _modsecurity_write_version_marker "$MODSEC_CONF_DIR/.lyquix-crs-plugin-version" "$CRS_WP_VERSION" \
    || ! _modsecurity_write_version_marker "$MODSEC_CONF_DIR/.lyquix-crs-plugin-fingerprint" \
      "$(_modsecurity_plugin_fingerprint || printf 'absent')"; then
    rm -rf "$CRS_WP_TMP"
    log_error "cannot record the installed CRS WordPress plugin version"
    return 1
  fi
  rm -rf "$CRS_WP_TMP"
  return 0
}

# _modsecurity_rollback
# Restore every managed ModSecurity file from its .orig copy, or remove the
# file when it was newly created (the new lyquix.conf has no .orig).
_modsecurity_rollback() {
  local f orig
  for f in "$MODSEC_SECURITY2_CONF" "$MODSEC_BASE_CONF" "$MODSEC_APP_CONF"; do
    orig="$f.orig"
    if [[ -e "$orig" ]]; then
      cp -p "$orig" "$f" || true
    else
      rm -f "$f" || true
    fi
  done
}

# _modsecurity_apply_config MODE(fresh|update) [SNAPSHOT_DIR] [FORCE_VALIDATE]
_modsecurity_apply_config() {
  local mode=$1 snapshot_dir=${2:-} force_validate=${3:-0}
  local tmp before config_changed=0 attrs_changed=0 auto_snapshot=""
  local security2_policy=template app_policy=template validate=0
  echo "Configuring ModSecurity..."
  if [[ ! -f "$MODSEC_BASE_RECOMMENDED" ]]; then
    log_error "missing $MODSEC_BASE_RECOMMENDED"
    return 1
  fi
  if [[ "$mode" == update && -z "$snapshot_dir" ]]; then
    if ! auto_snapshot=$(umask 077; mktemp -d "${TMPDIR:-/tmp}/lyquix-modsec-snapshot.XXXXXX"); then
      log_error "modsecurity: cannot create temporary snapshot directory"
      return 1
    fi
    if ! _modsecurity_snapshot_managed "$auto_snapshot"; then
      rm -rf "$auto_snapshot"
      log_error "modsecurity: cannot snapshot the previous ModSecurity files"
      return 1
    fi
    snapshot_dir=$auto_snapshot
  fi
  if ! tmp=$(umask 077; mktemp -d "${TMPDIR:-/tmp}/lyquix-modsec.XXXXXX"); then
    [[ -n "$auto_snapshot" ]] && rm -rf "$auto_snapshot"
    log_error "modsecurity: cannot create temporary directory"
    return 1
  fi
  if ! _modsecurity_expected_lyquix >"$tmp/lyquix.conf" \
    || ! _modsecurity_expected_security2 >"$tmp/security2.conf"; then
    rm -rf "$tmp"
    [[ -n "$auto_snapshot" ]] && rm -rf "$auto_snapshot"
    log_error "modsecurity: cannot render configuration"
    return 1
  fi
  chmod 644 "$tmp/lyquix.conf" "$tmp/security2.conf"
  if [[ ! -f "$MODSEC_SECURITY2_CONF.orig" && -f "$MODSEC_SECURITY2_CONF" ]]; then
    echo "Backing up original ModSecurity configuration file to $MODSEC_SECURITY2_CONF.orig"
    cp "$MODSEC_SECURITY2_CONF" "$MODSEC_SECURITY2_CONF.orig" || {
      rm -rf "$tmp"
      [[ -n "$auto_snapshot" ]] && rm -rf "$auto_snapshot"
      return 1
    }
  fi
  if [[ ! -f "$MODSEC_BASE_CONF.orig" && -f "$MODSEC_BASE_CONF" ]]; then
    cp -p "$MODSEC_BASE_CONF" "$MODSEC_BASE_CONF.orig" || {
      rm -rf "$tmp"
      [[ -n "$auto_snapshot" ]] && rm -rf "$auto_snapshot"
      return 1
    }
  fi
  install -d -m 755 -o "$MODSEC_OWNER" -g "$MODSEC_GROUP" "$MODSEC_CONF_DIR" "$MODSEC_APACHE_MODS_DIR" \
    || {
      rm -rf "$tmp"
      [[ -n "$auto_snapshot" ]] && rm -rf "$auto_snapshot"
      return 1
    }

  for f in "$MODSEC_BASE_CONF" "$MODSEC_SECURITY2_CONF" "$MODSEC_APP_CONF"; do
    if [[ -e "$f" ]] && ! _modsecurity_attributes_match "$f" 0644; then attrs_changed=1; fi
  done
  if [[ "$mode" == fresh ]]; then
    security2_policy=exact
    app_policy=exact
  fi
  before=$ENGINE_CHANGES
  if ! engine_manage_file "$MODSEC_BASE_CONF" "$MODSEC_BASE_RECOMMENDED" 0644 "$MODSEC_OWNER" "$MODSEC_GROUP" exact \
    || ! engine_manage_file "$MODSEC_SECURITY2_CONF" "$tmp/security2.conf" 0644 "$MODSEC_OWNER" "$MODSEC_GROUP" "$security2_policy" \
    || ! engine_manage_file "$MODSEC_APP_CONF" "$tmp/lyquix.conf" 0644 "$MODSEC_OWNER" "$MODSEC_GROUP" "$app_policy"; then
    rm -rf "$tmp"
    [[ -n "$auto_snapshot" ]] && rm -rf "$auto_snapshot"
    return 1
  fi
  _modsecurity_enforce_attributes "$MODSEC_BASE_CONF" 0644 \
    && _modsecurity_enforce_attributes "$MODSEC_SECURITY2_CONF" 0644 \
    && _modsecurity_enforce_attributes "$MODSEC_APP_CONF" 0644 \
    || {
      rm -rf "$tmp"
      [[ -n "$auto_snapshot" ]] && rm -rf "$auto_snapshot"
      return 1
    }
  if (( ENGINE_CHANGES > before )); then config_changed=1; fi
  if (( attrs_changed )); then config_changed=1; fi
  rm -rf "$tmp"

  if [[ "$mode" == fresh ]]; then
    validate=1
  elif (( config_changed || force_validate )); then
    validate=1
  fi
  if (( ! validate )); then
    [[ -n "$auto_snapshot" ]] && rm -rf "$auto_snapshot"
    return 0
  fi
  if apachectl configtest; then
    if ! systemctl reload apache2; then
      [[ -n "$auto_snapshot" ]] && rm -rf "$auto_snapshot"
      return 1
    fi
    log_msg "ModSecurity configuration loaded"
  else
    if [[ "$mode" == update && -n "$snapshot_dir" ]]; then
      if ! _modsecurity_restore_snapshot "$snapshot_dir"; then
        log_error "modsecurity: failed to restore the previous ModSecurity files"
        [[ -n "$auto_snapshot" ]] && rm -rf "$auto_snapshot"
        return 1
      fi
    else
      _modsecurity_rollback
    fi
    if apachectl configtest; then
      if ! systemctl reload apache2; then
        [[ -n "$auto_snapshot" ]] && rm -rf "$auto_snapshot"
        return 1
      fi
      warn_later "Apache rejected the new ModSecurity configuration; the previous ModSecurity files were restored (the new CRS rules stay in $MODSEC_CONF_DIR/rules)"
    else
      log_error "Apache rejects the configuration even after restoring the previous ModSecurity files; fix it before reloading Apache"
      [[ -n "$auto_snapshot" ]] && rm -rf "$auto_snapshot"
      return 1
    fi
  fi
  [[ -n "$auto_snapshot" ]] && rm -rf "$auto_snapshot"
  return 0
}

# _modsecurity_apply_bad_bot
_modsecurity_apply_bad_bot() {
  local tmp
  echo "Set up Bad Bot Blocker..."
  if ! install -d -m 750 -o "$MODSEC_OWNER" -g "$MODSEC_GROUP" "$MODSEC_LOG_DIR"; then
    log_error "modsecurity: cannot create $MODSEC_LOG_DIR"
    return 1
  fi
  if ! install -d -m 755 -o "$MODSEC_OWNER" -g "$MODSEC_GROUP" "$MODSEC_LOGROTATE_DIR"; then
    log_error "modsecurity: cannot create $MODSEC_LOGROTATE_DIR"
    return 1
  fi
  if ! tmp=$(umask 077; mktemp "${TMPDIR:-/tmp}/lyquix-bad-bot-logrotate.XXXXXX"); then
    log_error "modsecurity: cannot create temporary file"
    return 1
  fi
  _modsecurity_expected_bad_bot_logrotate "$tmp" || { rm -f "$tmp"; return 1; }
  if ! engine_manage_file "$MODSEC_BAD_BOT_LOGROTATE" "$tmp" 0644 "$MODSEC_OWNER" "$MODSEC_GROUP" template; then
    rm -f "$tmp"
    return 1
  fi
  rm -f "$tmp"
  _modsecurity_enforce_attributes "$MODSEC_BAD_BOT_LOGROTATE" 0644 || return 1
  # Creates /etc/lyquix/bad-bot/*.list then builds and loads the optional Apache include. Failure is not fatal.
  if ! "$MODSEC_BAD_BOT_SCRIPT"; then
    warn_later "bad-bot blocker failed, see $MODSEC_BAD_BOT_LOG; Apache continues WITHOUT bad-bot blocking until $MODSEC_BAD_BOT_SCRIPT succeeds"
  fi
  return 0
}

# modsecurity_check
# Read-only report of ModSecurity configuration, CRS/plugin and bad-bot drift.
modsecurity_check() {
  local tmp
  if [[ ! -f "$MODSEC_BASE_RECOMMENDED" ]]; then
    log_error "modsecurity: missing $MODSEC_BASE_RECOMMENDED"
    return 1
  fi
  if ! tmp=$(umask 077; mktemp -d "${TMPDIR:-/tmp}/lyquix-modsec-check.XXXXXX"); then
    log_error "modsecurity: cannot create temporary directory"
    return 1
  fi
  _modsecurity_expected_lyquix >"$tmp/lyquix.conf" || { rm -rf "$tmp"; return 1; }
  _modsecurity_expected_security2 >"$tmp/security2.conf" || { rm -rf "$tmp"; return 1; }
  local nonprod_engine
  nonprod_engine=$(_modsecurity_live_nonprod_engine 2>/dev/null) || nonprod_engine=${MODSEC_NONPROD_ENGINE:-On}
  _modsecurity_expected_nonprod "$nonprod_engine" "$tmp/nonprod.conf" || { rm -rf "$tmp"; return 1; }
  _modsecurity_expected_bad_bot_logrotate "$tmp/bad-bot-logrotate" || { rm -rf "$tmp"; return 1; }
  chmod 644 "$tmp/lyquix.conf" "$tmp/security2.conf" "$tmp/nonprod.conf" "$tmp/bad-bot-logrotate"

  _modsecurity_check_managed_file "$MODSEC_NONPROD_CONF" "$tmp/nonprod.conf" 0644 || { rm -rf "$tmp"; return 1; }
  _modsecurity_check_file "$MODSEC_BASE_CONF" "$MODSEC_BASE_RECOMMENDED" 0644 || { rm -rf "$tmp"; return 1; }
  _modsecurity_check_managed_file "$MODSEC_SECURITY2_CONF" "$tmp/security2.conf" 0644 || { rm -rf "$tmp"; return 1; }
  _modsecurity_check_managed_file "$MODSEC_APP_CONF" "$tmp/lyquix.conf" 0644 || { rm -rf "$tmp"; return 1; }

  if [[ ! -d "$MODSEC_RULES_DIR" ]]; then
    log_msg "Modsecurity check: missing $MODSEC_RULES_DIR"
  elif ! find "$MODSEC_RULES_DIR" -maxdepth 1 -type f -name '*.conf' -print -quit 2>/dev/null | grep -q .; then
    log_msg "Modsecurity check: $MODSEC_RULES_DIR has no rule files"
  fi
  if [[ ! -s "$MODSEC_CRS_SETUP" ]]; then
    log_msg "Modsecurity check: missing $MODSEC_CRS_SETUP"
  fi
  local part
  for part in config before; do
    if [[ ! -s "$MODSEC_PLUGINS_DIR/wordpress-rule-exclusions-$part.conf" ]]; then
      log_msg "Modsecurity check: missing $MODSEC_PLUGINS_DIR/wordpress-rule-exclusions-$part.conf"
    fi
  done
  local actual_mode actual_owner
  if [[ ! -d "$MODSEC_LOG_DIR" || -L "$MODSEC_LOG_DIR" ]]; then
    log_msg "Modsecurity check: missing $MODSEC_LOG_DIR"
  else
    actual_mode=$(stat -c '%a' "$MODSEC_LOG_DIR") || { rm -rf "$tmp"; return 1; }
    if [[ "$actual_mode" != 750 ]]; then
      log_msg "Modsecurity check: mode mismatch $MODSEC_LOG_DIR (expected 750, found $actual_mode)"
    fi
    actual_owner=$(stat -c '%U:%G' "$MODSEC_LOG_DIR") || { rm -rf "$tmp"; return 1; }
    if [[ "$actual_owner" != "${MODSEC_OWNER}:${MODSEC_GROUP}" ]]; then
      log_msg "Modsecurity check: owner mismatch $MODSEC_LOG_DIR (expected ${MODSEC_OWNER}:${MODSEC_GROUP}, found $actual_owner)"
    fi
  fi
  if [[ ! -d "$MODSEC_LOGROTATE_DIR" || -L "$MODSEC_LOGROTATE_DIR" ]]; then
    log_msg "Modsecurity check: missing $MODSEC_LOGROTATE_DIR"
  else
    actual_mode=$(stat -c '%a' "$MODSEC_LOGROTATE_DIR") || { rm -rf "$tmp"; return 1; }
    if [[ "$actual_mode" != 755 ]]; then
      log_msg "Modsecurity check: mode mismatch $MODSEC_LOGROTATE_DIR (expected 755, found $actual_mode)"
    fi
    actual_owner=$(stat -c '%U:%G' "$MODSEC_LOGROTATE_DIR") || { rm -rf "$tmp"; return 1; }
    if [[ "$actual_owner" != "${MODSEC_OWNER}:${MODSEC_GROUP}" ]]; then
      log_msg "Modsecurity check: owner mismatch $MODSEC_LOGROTATE_DIR (expected ${MODSEC_OWNER}:${MODSEC_GROUP}, found $actual_owner)"
    fi
  fi
  _modsecurity_check_managed_file "$MODSEC_BAD_BOT_LOGROTATE" "$tmp/bad-bot-logrotate" 0644 || { rm -rf "$tmp"; return 1; }
  if [[ ! -f "$MODSEC_BAD_BOT_SCRIPT" ]]; then
    log_msg "Modsecurity check: missing $MODSEC_BAD_BOT_SCRIPT"
  fi
  if [[ ! -f "$MODSEC_BAD_BOT_INCLUDE" ]]; then
    log_msg "Modsecurity check: missing $MODSEC_BAD_BOT_INCLUDE"
  fi
  rm -rf "$tmp"
  return 0
}

# _modsecurity_apply_core MODE(fresh|update)
_modsecurity_apply_core() {
  local mode=$1 snapshot="" crs_before crs_after plugin_before apache_changed=0 rc=0
  if [[ "$mode" == update ]]; then
    if ! snapshot=$(umask 077; mktemp -d "${TMPDIR:-/tmp}/lyquix-modsec-snapshot.XXXXXX"); then
      log_error "modsecurity: cannot create temporary snapshot directory"
      return 1
    fi
    if ! _modsecurity_snapshot_managed "$snapshot"; then
      rm -rf "$snapshot"
      log_error "modsecurity: cannot snapshot the previous ModSecurity files"
      return 1
    fi
  fi
  crs_before=$(_modsecurity_crs_fingerprint) || rc=1
  if (( rc == 0 )); then
    if ! _modsecurity_install_crs; then rc=1; fi
  fi
  if (( rc == 0 )); then
    crs_after=$(_modsecurity_crs_fingerprint) || rc=1
  fi
  if (( rc == 0 )) && [[ "$crs_before" != "$crs_after" ]]; then apache_changed=1; fi
  if (( rc == 0 )); then
    plugin_before=$ENGINE_CHANGES
    if ! _modsecurity_install_plugin; then rc=1; fi
  fi
  if (( rc == 0 )); then
    if (( ENGINE_CHANGES > plugin_before )); then apache_changed=1; fi
  fi
  if (( rc == 0 )); then
    if [[ "$mode" == fresh ]]; then
      if ! modsecurity_apply_nonprod_engine; then rc=1; fi
    elif ! MODSEC_NONPROD_PRESERVE_LIVE=1 modsecurity_apply_nonprod_engine; then
      rc=1
    fi
  fi
  if (( rc == 0 )) && [[ "${MODSEC_NONPROD_CHANGED:-0}" == 1 ]]; then apache_changed=1; fi
  if (( rc == 0 )); then
    if ! _modsecurity_apply_config "$mode" "$snapshot" "$apache_changed"; then rc=1; fi
  fi
  if (( rc == 0 )); then
    if ! _modsecurity_apply_bad_bot; then rc=1; fi
  fi
  if [[ -n "$snapshot" ]]; then rm -rf "$snapshot"; fi
  return "$rc"
}

# Update-mode entry point: dry-run calls modsecurity_check; otherwise run _modsecurity_apply_core update.
modsecurity_apply() {
  if [[ "${ENGINE_DRY_RUN:-1}" == 1 ]]; then
    modsecurity_check
    return $?
  fi
  _modsecurity_apply_core update
}

# Fresh-install entry point: dry-run calls modsecurity_check; otherwise run _modsecurity_apply_core fresh.
modsecurity_apply_fresh() {
  if [[ "${ENGINE_DRY_RUN:-1}" == 1 ]]; then
    modsecurity_check
    return $?
  fi
  _modsecurity_apply_core fresh
}
