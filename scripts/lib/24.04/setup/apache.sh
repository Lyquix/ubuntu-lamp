#!/usr/bin/env bash
# shellcheck shell=bash
# Version: 6.0.0
# Apache setup module for the setup/update flow. Sourced, never executed.
#
# Renders the combined /etc/apache2/conf-available/lyquix.conf from the
# secrets, security, directory and tuning templates, manages the Apache
# systemd restart override, the enabled module/conf state and the Apache
# logrotate drop-in. apache_check is read-only; apache_apply converges an
# existing server; apache_apply_fresh preserves the fresh-install command order.

# Entry-point guard: executable entry points set LYQUIX_ENTRYPOINT=1 before sourcing libraries.
if [[ "${BASH_SOURCE[0]}" == "$0" || "${LYQUIX_ENTRYPOINT:-}" != 1 ]]; then
  echo "ERROR: ${BASH_SOURCE[0]##*/} is a library and must be sourced from a Lyquix entry point" >&2
  exit 1
fi

_apache_script_dir=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
if ! declare -F log_msg >/dev/null 2>&1; then
  for _apache_dep in "$_apache_script_dir/../shared/common.sh" "$_apache_script_dir/../../24.04/shared/common.sh"; do
    if [[ -f "$_apache_dep" ]]; then
      # shellcheck source=../shared/common.sh
      . "$_apache_dep"
      break
    fi
  done
fi
if ! declare -F engine_manage_file >/dev/null 2>&1; then
  for _apache_dep in "$_apache_script_dir/../shared/engine.sh" "$_apache_script_dir/../../24.04/shared/engine.sh"; do
    if [[ -f "$_apache_dep" ]]; then
      # shellcheck source=../shared/engine.sh
      . "$_apache_dep"
      break
    fi
  done
fi
if ! declare -F sizing_compute_apache >/dev/null 2>&1; then
  for _apache_dep in "$_apache_script_dir/../shared/common.sh" "$_apache_script_dir/../../24.04/shared/common.sh"; do
    if [[ -f "$_apache_dep" ]]; then
      # shellcheck source=../shared/common.sh
      . "$_apache_dep"
      break
    fi
  done
fi
unset _apache_script_dir _apache_dep

: "${TEMPLATE_DIR:=/usr/local/lib/lyquix/templates}"
: "${APACHE_CONF:=/etc/apache2/conf-available/lyquix.conf}"
: "${APACHE_LOGROTATE:=/etc/logrotate.d/apache2}"
: "${APACHE_SYSTEMD_OVERRIDE:=/etc/systemd/system/apache2.service.d/override.conf}"
: "${APACHE_MODS_ENABLED:=/etc/apache2/mods-enabled}"
: "${APACHE_CONF_ENABLED:=/etc/apache2/conf-enabled}"
: "${APACHE_CUSTOM_DIR:=/etc/apache2/custom.d}"
: "${SRV_WWW_DIR:=/srv/www/}"
: "${BAD_BOT_INCLUDE:=/etc/apache2/custom.d/apache-bad-bot-blocker.conf}"
: "${WPCLI_ENV_FILE:=/etc/lyquix/wpcli.env}"
: "${APACHE_OWNER:=root}"
: "${APACHE_GROUP:=root}"
: "${ENGINE_DRY_RUN:=1}"

APACHE_MODULES_DISABLE=(mpm_prefork)
APACHE_MODULES_ENABLE=(headers rewrite ssl proxy_fcgi setenvif mpm_event http2 security2 reqtimeout remoteip)
APACHE_CONFS_DISABLE=(security)
APACHE_CONFS_ENABLE=(lyquix)

# Managed site-log rotation stanzas. Kept verbatim from the installer; the stanzas
# are replaced on every run so they cannot accumulate.
APACHE_SITE_LOGROTATE="$(
	cat <<'EOF'
/srv/www/*/logs/access.log {
	monthly
	missingok
	rotate 12
	compress
	notifempty
	create 640 www-data adm
}
/srv/www/*/logs/error.log {
	size 100M
	missingok
	rotate 4
	compress
	notifempty
	create 640 www-data adm
}
EOF
)"

# Read WPCONFIG_ENCKEY/IV from an Apache conf (SetEnv lines) or env file; first match or empty.
_apache_read_enc_material() { # FILE FMT NAME
  local file=$1 format=$2 name=$3
  [[ -f "$file" && ! -L "$file" ]] || return 0
  if [[ "$format" == apache ]]; then
    awk -v n="$name" '$1=="SetEnv" && $2==n {print $3; exit}' "$file"
  else
    sed -n "s/^$name=//p" "$file" | head -n 1
  fi
}

# Return 0 when NAME.load or NAME.conf exists in Apache mods-enabled.
_apache_enabled_module() { # NAME
  local name=$1
  [[ -e "$APACHE_MODS_ENABLED/$name.load" || -e "$APACHE_MODS_ENABLED/$name.conf" ]]
}

# Return 0 when NAME.conf exists in Apache conf-enabled.
_apache_enabled_conf() { # NAME
  local name=$1
  [[ -e "$APACHE_CONF_ENABLED/$name.conf" ]]
}

# _apache_enforce_attributes PATH MODE
# Repair mode and owner drift even when file content already matches.
_apache_enforce_attributes() {
  local path=$1 mode=$2 actual_mode actual_owner
  [[ -e "$path" && ! -L "$path" ]] || { log_error "apache: missing $path"; return 1; }
  actual_mode=$(stat -c '%a' "$path") || return 1
  if [[ "$actual_mode" != "${mode#0}" ]]; then chmod "$mode" "$path" || return 1; fi
  actual_owner=$(stat -c '%U:%G' "$path") || return 1
  if [[ "$actual_owner" != "${APACHE_OWNER}:${APACHE_GROUP}" ]]; then
    chown "${APACHE_OWNER}:${APACHE_GROUP}" "$path" || return 1
  fi
  return 0
}

# Write the Apache systemd restart override (Restart=always, RestartSec=5s) to OUTFILE (0644).
_apache_expected_systemd() { # OUTFILE
  local out=$1
  cat >"$out" <<'EOF'
[Service]
Restart=always
RestartSec=5s
EOF
  chmod 644 "$out"
}

# _apache_render_expected OUTFILE
# Render the combined lyquix.conf from the four templates. When ENC_KEY/ENC_IV
# are not already supplied (update mode), the existing values from the live
# configuration or the WP-CLI env file are preserved so secrets do not rotate.
_apache_render_expected() {
  local out=$1 key=${ENC_KEY:-} iv=${ENC_IV:-} tmp
  if [[ -z "$key" || -z "$iv" ]]; then
    key=$(_apache_read_enc_material "$APACHE_CONF" apache WPCONFIG_ENCKEY)
    iv=$(_apache_read_enc_material "$APACHE_CONF" apache WPCONFIG_ENCIV)
  fi
  if [[ -z "$key" || -z "$iv" ]]; then
    key=$(_apache_read_enc_material "$WPCLI_ENV_FILE" env WPCONFIG_ENCKEY)
    iv=$(_apache_read_enc_material "$WPCLI_ENV_FILE" env WPCONFIG_ENCIV)
  fi
  if [[ -z "$key" || -z "$iv" ]]; then
    log_error "apache: encryption key/IV not found; set ENC_KEY and ENC_IV"
    return 1
  fi
  if [[ ! -f "$TEMPLATE_DIR/apache2/secrets.conf.tpl" || ! -f "$TEMPLATE_DIR/apache2/security.conf.tpl" \
    || ! -f "$TEMPLATE_DIR/apache2/directory.conf.tpl" || ! -f "$TEMPLATE_DIR/apache2/tuning.conf.tpl" ]]; then
    log_error "apache: missing Apache configuration templates under $TEMPLATE_DIR/apache2"
    return 1
  fi
  _apache_ensure_tuning || return 1
  if ! tmp=$(umask 077; mktemp -d "${TMPDIR:-/tmp}/lyquix-apache.XXXXXX"); then
    log_error "apache: cannot create temporary directory"
    return 1
  fi
  if ! render_template "$TEMPLATE_DIR/apache2/secrets.conf.tpl" "$tmp/secrets.conf" 0600 \
      ENC_KEY="$key" ENC_IV="$iv" \
    || ! render_template "$TEMPLATE_DIR/apache2/security.conf.tpl" "$tmp/security.conf" 0600 \
      PQ_TLS_GROUPS="${PQ_TLS_GROUPS:-}" \
    || ! render_template "$TEMPLATE_DIR/apache2/directory.conf.tpl" "$tmp/directory.conf" 0600 \
      SRV_WWW_DIR="$SRV_WWW_DIR" BAD_BOT_INCLUDE="$BAD_BOT_INCLUDE" \
    || ! render_template "$TEMPLATE_DIR/apache2/tuning.conf.tpl" "$tmp/tuning.conf" 0600 \
      STARTSERVERS="$STARTSERVERS" SERVERLIMIT="$SERVERLIMIT" MINSPARETHREADS="$MINSPARETHREADS" \
      MAXSPARETHREADS="$MAXSPARETHREADS" THREADLIMIT="$THREADLIMIT" THREADSPERCHILD="$THREADSPERCHILD" \
      MAXREQUESTWORKERS="$MAXREQUESTWORKERS"; then
    rm -rf -- "$tmp"
    log_error "apache: cannot render combined configuration"
    return 1
  fi
  if ! ( umask 077; {
      cat "$tmp/secrets.conf"
      printf '\n'
      cat "$tmp/security.conf"
      printf '\n'
      cat "$tmp/directory.conf"
      printf '\n'
      cat "$tmp/tuning.conf"
    } >"$out" ); then
    rm -rf -- "$tmp"
    log_error "apache: cannot write combined configuration"
    return 1
  fi
  rm -rf -- "$tmp"
  chmod 600 "$out"
}

# _apache_ensure_tuning
# Use the caller's precomputed MPM values when present; otherwise derive
# them from PM_MAX_CHILDREN and CPUS through sizing_compute_apache (common.sh).
_apache_ensure_tuning() {
  if [[ -n "${STARTSERVERS:-}" && -n "${SERVERLIMIT:-}" && -n "${MINSPARETHREADS:-}" \
    && -n "${MAXSPARETHREADS:-}" && -n "${THREADLIMIT:-}" && -n "${THREADSPERCHILD:-}" \
    && -n "${MAXREQUESTWORKERS:-}" ]]; then
    return 0
  fi
  local pm=${PM_MAX_CHILDREN:-}
  [[ "$pm" =~ ^[0-9]+$ && "$pm" -ge 1 ]] || {
    log_error "apache: PM_MAX_CHILDREN is required"
    return 1
  }
  if ! declare -F sizing_compute_apache >/dev/null 2>&1; then
    log_error "apache: sizing helpers are unavailable"
    return 1
  fi
  sizing_compute_apache "$pm" "${CPUS:-$(nproc)}"
  return 0
}

# _apache_render_logrotate LIVE OUTFILE
# Transform the live logrotate file exactly like the installer did: remove
# previously managed site stanzas, then append the current ones.
_apache_render_logrotate() {
  local live=$1 out=$2
  if [[ -f "$live" && ! -L "$live" ]]; then
    cp -- "$live" "$out" || return 1
    APACHE_SITE_LOGROTATE="$APACHE_SITE_LOGROTATE" perl -0pi -e '
      s{^/srv/www/\*/logs/access\.log \{\n.*?^\}\n/srv/www/\*/logs/error\.log \{\n.*?^\}\n\n?}{}msg;
      $_ .= "\n" unless /\n\z/ || $_ eq "";
      $_ .= "$ENV{APACHE_SITE_LOGROTATE}\n";
    ' "$out" || return 1
  else
    ( umask 022; printf '%s\n' "$APACHE_SITE_LOGROTATE" >"$out" ) || return 1
  fi
  chmod 644 "$out"
}

# Check the systemd override exists as a regular 0644 root-owned file with expected content.
_apache_check_systemd() {
  local expected actual_mode actual_owner
  if [[ ! -e "$APACHE_SYSTEMD_OVERRIDE" && ! -L "$APACHE_SYSTEMD_OVERRIDE" ]]; then
    log_msg "Apache check: missing $APACHE_SYSTEMD_OVERRIDE"
    return 0
  fi
  if [[ ! -f "$APACHE_SYSTEMD_OVERRIDE" || -L "$APACHE_SYSTEMD_OVERRIDE" ]]; then
    log_msg "Apache check: missing (not a regular file) $APACHE_SYSTEMD_OVERRIDE"
    return 0
  fi
  actual_mode=$(stat -c '%a' "$APACHE_SYSTEMD_OVERRIDE") || return 1
  if [[ "$actual_mode" != 644 ]]; then
    log_msg "Apache check: mode mismatch $APACHE_SYSTEMD_OVERRIDE (expected 644, found $actual_mode)"
  fi
  actual_owner=$(stat -c '%U:%G' "$APACHE_SYSTEMD_OVERRIDE") || return 1
  if [[ "$actual_owner" != "${APACHE_OWNER}:${APACHE_GROUP}" ]]; then
    log_msg "Apache check: owner mismatch $APACHE_SYSTEMD_OVERRIDE (expected ${APACHE_OWNER}:${APACHE_GROUP}, found $actual_owner)"
  fi
  expected=$(umask 077; mktemp "${TMPDIR:-/tmp}/lyquix-apache-systemd.XXXXXX") || return 1
  _apache_expected_systemd "$expected" || { rm -f "$expected"; return 1; }
  if ! cmp -s "$expected" "$APACHE_SYSTEMD_OVERRIDE"; then
    log_msg "Apache check: outdated $APACHE_SYSTEMD_OVERRIDE"
    diff -u --label "$APACHE_SYSTEMD_OVERRIDE" --label expected "$APACHE_SYSTEMD_OVERRIDE" "$expected" || true
  fi
  rm -f "$expected"
  return 0
}

# Report modules/confs that are enabled when they should be disabled, or missing when required.
_apache_check_modules_confs() {
  local m c
  for m in "${APACHE_MODULES_DISABLE[@]}"; do
    if _apache_enabled_module "$m"; then log_msg "Apache check: module $m should be disabled"; fi
  done
  for m in "${APACHE_MODULES_ENABLE[@]}"; do
    if ! _apache_enabled_module "$m"; then log_msg "Apache check: module $m is not enabled"; fi
  done
  for c in "${APACHE_CONFS_DISABLE[@]}"; do
    if _apache_enabled_conf "$c"; then log_msg "Apache check: conf $c should be disabled"; fi
  done
  for c in "${APACHE_CONFS_ENABLE[@]}"; do
    if ! _apache_enabled_conf "$c"; then log_msg "Apache check: conf $c is not enabled"; fi
  done
  return 0
}

# Report missing/wrong mode/owner for /etc/apache2/custom.d (0755 root:root).
_apache_check_custom_dir() {
  local actual_mode actual_owner
  if [[ ! -d "$APACHE_CUSTOM_DIR" || -L "$APACHE_CUSTOM_DIR" ]]; then
    log_msg "Apache check: missing $APACHE_CUSTOM_DIR"
    return 0
  fi
  actual_mode=$(stat -c '%a' "$APACHE_CUSTOM_DIR") || return 1
  if [[ "$actual_mode" != 755 ]]; then
    log_msg "Apache check: mode mismatch $APACHE_CUSTOM_DIR (expected 755, found $actual_mode)"
  fi
  actual_owner=$(stat -c '%U:%G' "$APACHE_CUSTOM_DIR") || return 1
  if [[ "$actual_owner" != "${APACHE_OWNER}:${APACHE_GROUP}" ]]; then
    log_msg "Apache check: owner mismatch $APACHE_CUSTOM_DIR (expected ${APACHE_OWNER}:${APACHE_GROUP}, found $actual_owner)"
  fi
}

# Render expected combined lyquix.conf and compare the live copy by template merge, listing extras redacted.
_apache_check_conf() {
  local expected candidate extras tmp
  expected=$(umask 077; mktemp "${TMPDIR:-/tmp}/lyquix-apache-conf.XXXXXX") || return 1
  candidate=$(umask 077; mktemp "${TMPDIR:-/tmp}/lyquix-apache-candidate.XXXXXX") || { rm -f "$expected"; return 1; }
  extras=$(umask 077; mktemp "${TMPDIR:-/tmp}/lyquix-apache-extras.XXXXXX") || { rm -f "$expected" "$candidate"; return 1; }
  if ! _apache_render_expected "$expected"; then
    rm -f "$expected" "$candidate" "$extras"
    return 1
  fi
  if [[ ! -e "$APACHE_CONF" && ! -L "$APACHE_CONF" ]]; then
    log_msg "Apache check: missing $APACHE_CONF"
    rm -f "$expected" "$candidate" "$extras"
    return 0
  fi
  if [[ ! -f "$APACHE_CONF" || -L "$APACHE_CONF" ]]; then
    log_msg "Apache check: missing (not a regular file) $APACHE_CONF"
    rm -f "$expected" "$candidate" "$extras"
    return 0
  fi
  if ! merge_template_file "$expected" "$APACHE_CONF" "$candidate" "$extras" "${ENGINE_TRUSTED_EXTRAS_REGEX_FILE:-}"; then
    rm -f "$expected" "$candidate" "$extras"
    log_error "apache: template merge failed for $APACHE_CONF"
    return 1
  fi
  if [[ -s "$extras" ]]; then
    log_msg "Extra lines in $APACHE_CONF:"
    while IFS= read -r line || [[ -n "$line" ]]; do
      log_msg "  $line"
    done < <(_diff_redact_file "$extras")
  fi
  if ! cmp -s "$APACHE_CONF" "$candidate"; then
    log_msg "Apache check: outdated $APACHE_CONF"
    diff_redacted "$APACHE_CONF" "$candidate"
  fi
  tmp=$(stat -c '%a' "$APACHE_CONF" 2>/dev/null || true)
  if [[ -n "$tmp" && "$tmp" != 600 ]]; then
    log_msg "Apache check: mode mismatch $APACHE_CONF (expected 600, found $tmp)"
  fi
  tmp=$(stat -c '%U:%G' "$APACHE_CONF" 2>/dev/null || true)
  if [[ -n "$tmp" && "$tmp" != "${APACHE_OWNER}:${APACHE_GROUP}" ]]; then
    log_msg "Apache check: owner mismatch $APACHE_CONF (expected ${APACHE_OWNER}:${APACHE_GROUP}, found $tmp)"
  fi
  rm -f "$expected" "$candidate" "$extras"
  return 0
}

# Compare WPCONFIG_ENCKEY/IV in lyquix.conf with the WP-CLI env file and report mismatch or missing values.
_apache_check_secrets() {
  local key iv env_key env_iv
  [[ -f "$APACHE_CONF" && ! -L "$APACHE_CONF" ]] || return 0
  key=$(_apache_read_enc_material "$APACHE_CONF" apache WPCONFIG_ENCKEY)
  iv=$(_apache_read_enc_material "$APACHE_CONF" apache WPCONFIG_ENCIV)
  if [[ -e "$WPCLI_ENV_FILE" || -L "$WPCLI_ENV_FILE" ]]; then
    env_key=$(_apache_read_enc_material "$WPCLI_ENV_FILE" env WPCONFIG_ENCKEY)
    env_iv=$(_apache_read_enc_material "$WPCLI_ENV_FILE" env WPCONFIG_ENCIV)
    if [[ -z "$key" || -z "$iv" || -z "$env_key" || -z "$env_iv" || "$key" != "$env_key" || "$iv" != "$env_iv" ]]; then
      log_msg "Apache check: encryption key/IV mismatch between $APACHE_CONF and $WPCLI_ENV_FILE"
    fi
  elif [[ -z "$key" || -z "$iv" ]]; then
    log_msg "Apache check: encryption key/IV missing from $APACHE_CONF"
  fi
  return 0
}

# Render expected /etc/logrotate.d/apache2 site stanzas from the live file and report drift/mode/owner.
_apache_check_logrotate() {
  local candidate actual_mode actual_owner
  candidate=$(umask 077; mktemp "${TMPDIR:-/tmp}/lyquix-apache-logrotate.XXXXXX") || return 1
  if ! _apache_render_logrotate "$APACHE_LOGROTATE" "$candidate"; then
    rm -f "$candidate"
    log_error "apache: cannot render logrotate configuration"
    return 1
  fi
  if [[ ! -e "$APACHE_LOGROTATE" && ! -L "$APACHE_LOGROTATE" ]]; then
    log_msg "Apache check: missing $APACHE_LOGROTATE"
  elif [[ ! -f "$APACHE_LOGROTATE" || -L "$APACHE_LOGROTATE" ]]; then
    log_msg "Apache check: missing (not a regular file) $APACHE_LOGROTATE"
  else
    if ! cmp -s "$candidate" "$APACHE_LOGROTATE"; then
      log_msg "Apache check: outdated $APACHE_LOGROTATE"
      diff -u --label "$APACHE_LOGROTATE" --label expected "$APACHE_LOGROTATE" "$candidate" || true
    fi
    actual_mode=$(stat -c '%a' "$APACHE_LOGROTATE") || { rm -f "$candidate"; return 1; }
    if [[ "$actual_mode" != 644 ]]; then
      log_msg "Apache check: mode mismatch $APACHE_LOGROTATE (expected 644, found $actual_mode)"
    fi
    actual_owner=$(stat -c '%U:%G' "$APACHE_LOGROTATE") || { rm -f "$candidate"; return 1; }
    if [[ "$actual_owner" != "${APACHE_OWNER}:${APACHE_GROUP}" ]]; then
      log_msg "Apache check: owner mismatch $APACHE_LOGROTATE (expected ${APACHE_OWNER}:${APACHE_GROUP}, found $actual_owner)"
    fi
  fi
  rm -f "$candidate"
  return 0
}

# Fail unless FILE has both key/IV and, when WP-CLI env exists, its key/IV matches that copy.
_apache_verify_secrets_file() { # FILE [LABEL]
  local conf=$1 label=${2:-$1} key iv env_key env_iv
  [[ -f "$conf" && ! -L "$conf" ]] || { log_error "apache: missing $conf"; return 1; }
  key=$(_apache_read_enc_material "$conf" apache WPCONFIG_ENCKEY)
  iv=$(_apache_read_enc_material "$conf" apache WPCONFIG_ENCIV)
  if [[ -z "$key" || -z "$iv" ]]; then
    log_error "encryption key/IV missing from $label"
    return 1
  fi
  if [[ -e "$WPCLI_ENV_FILE" || -L "$WPCLI_ENV_FILE" ]]; then
    env_key=$(_apache_read_enc_material "$WPCLI_ENV_FILE" env WPCONFIG_ENCKEY)
    env_iv=$(_apache_read_enc_material "$WPCLI_ENV_FILE" env WPCONFIG_ENCIV)
    if [[ -z "$env_key" || -z "$env_iv" || "$key" != "$env_key" || "$iv" != "$env_iv" ]]; then
      log_error "encryption key/IV mismatch between $label and $WPCLI_ENV_FILE"
      return 1
    fi
  fi
  return 0
}

# Verify WPCONFIG_ENCKEY/IV in the live APACHE_CONF against the WP-CLI env file.
_apache_verify_secrets() {
  _apache_verify_secrets_file "$APACHE_CONF"
}

# Read-only report of Apache systemd override, module/conf state, combined conf, secrets, custom.d and logrotate.
apache_check() {
  _apache_check_systemd || return 1
  _apache_check_modules_confs || return 1
  _apache_check_conf || return 1
  _apache_check_secrets || return 1
  _apache_check_custom_dir || return 1
  _apache_check_logrotate || return 1
  return 0
}

# _apache_snapshot_file FILE SNAPDIR
_apache_snapshot_file() {
  local path=$1 snapdir=$2 name
  name=${path//\//_}
  if [[ -e "$path" || -L "$path" ]]; then
    [[ -f "$path" && ! -L "$path" ]] || { log_error "apache: refusing to manage non-regular file $path"; return 1; }
    cp -a -- "$path" "$snapdir/$name" || return 1
    printf '%s\n' "$name" >"$snapdir/$name.present"
  fi
  return 0
}

# Restore PATH from the snapshot taken by _apache_snapshot_file, or remove it if it was absent.
_apache_restore_snapshot() {
  local path=$1 snapdir=$2 name
  name=${path//\//_}
  if [[ -f "$snapdir/$name.present" ]]; then
    cp -a --remove-destination -- "$snapdir/$name" "$path" || return 1
  else
    rm -f -- "$path" || return 1
  fi
  return 0
}

# _apache_apply_core MODE(fresh|update)
_apache_apply_core() {
  local mode=$1 tmp snapdir before changed=0
  local snap_paths=() path
  if ! tmp=$(umask 077; mktemp -d "${TMPDIR:-/tmp}/lyquix-apache-apply.XXXXXX"); then
    log_error "apache: cannot create temporary directory"
    return 1
  fi
  if ! _apache_expected_systemd "$tmp/systemd.override" \
    || ! _apache_render_expected "$tmp/lyquix.conf" \
    || ! _apache_render_logrotate "$APACHE_LOGROTATE" "$tmp/apache2.logrotate"; then
    rm -rf "$tmp"
    return 1
  fi
  # Verify the rendered secrets against the WP-CLI env copy before any file or service change.
  if ! _apache_verify_secrets_file "$tmp/lyquix.conf" "$APACHE_CONF"; then
    rm -rf "$tmp"
    return 1
  fi
  snapdir="$tmp/snapshot"
  mkdir -p "$snapdir" || { rm -rf "$tmp"; return 1; }
  for path in "$APACHE_SYSTEMD_OVERRIDE" "$APACHE_CONF" "$APACHE_LOGROTATE"; do
    _apache_snapshot_file "$path" "$snapdir" || { rm -rf "$tmp"; return 1; }
    snap_paths+=("$path")
  done

  if [[ "$mode" == update ]]; then
    local m c systemd_changed=0 conf_changed=0 logrotate_changed=0
    local -a enable_modules=() enable_confs=()
    before=$ENGINE_CHANGES
    if [[ ! -d "$(dirname "$APACHE_SYSTEMD_OVERRIDE")" ]]; then
      mkdir -p "$(dirname "$APACHE_SYSTEMD_OVERRIDE")" || { rm -rf "$tmp"; return 1; }
    fi
    engine_manage_file "$APACHE_SYSTEMD_OVERRIDE" "$tmp/systemd.override" 0644 "$APACHE_OWNER" "$APACHE_GROUP" exact \
      || { rm -rf "$tmp"; return 1; }
    _apache_enforce_attributes "$APACHE_SYSTEMD_OVERRIDE" 0644 || { rm -rf "$tmp"; return 1; }
    if (( ENGINE_CHANGES > before )); then systemd_changed=1; before=$ENGINE_CHANGES; fi
    engine_manage_file "$APACHE_CONF" "$tmp/lyquix.conf" 0600 "$APACHE_OWNER" "$APACHE_GROUP" template \
      || { rm -rf "$tmp"; return 1; }
    _apache_enforce_attributes "$APACHE_CONF" 0600 || { rm -rf "$tmp"; return 1; }
    if (( ENGINE_CHANGES > before )); then conf_changed=1; before=$ENGINE_CHANGES; fi
    if ! _apache_verify_secrets_file "$APACHE_CONF"; then
      for path in "${snap_paths[@]}"; do _apache_restore_snapshot "$path" "$snapdir" || true; done
      rm -rf "$tmp"
      return 1
    fi
    engine_manage_file "$APACHE_LOGROTATE" "$tmp/apache2.logrotate" 0644 "$APACHE_OWNER" "$APACHE_GROUP" exact \
      || { rm -rf "$tmp"; return 1; }
    _apache_enforce_attributes "$APACHE_LOGROTATE" 0644 || { rm -rf "$tmp"; return 1; }
    if (( ENGINE_CHANGES > before )); then logrotate_changed=1; fi
    if [[ ! -d "$APACHE_CUSTOM_DIR" || -L "$APACHE_CUSTOM_DIR" ]]; then
      install -d -m 755 -o "$APACHE_OWNER" -g "$APACHE_GROUP" "$APACHE_CUSTOM_DIR" || { rm -rf "$tmp"; return 1; }
      changed=1
    else
      if [[ "$(stat -c '%a' "$APACHE_CUSTOM_DIR")" != 755 ]]; then
        chmod 755 "$APACHE_CUSTOM_DIR" || { rm -rf "$tmp"; return 1; }
        changed=1
      fi
      if [[ "$(stat -c '%U:%G' "$APACHE_CUSTOM_DIR")" != "${APACHE_OWNER}:${APACHE_GROUP}" ]]; then
        chown "${APACHE_OWNER}:${APACHE_GROUP}" "$APACHE_CUSTOM_DIR" || { rm -rf "$tmp"; return 1; }
        changed=1
      fi
    fi
    # Modules and confs are converged in the installer's order.
    for m in "${APACHE_MODULES_DISABLE[@]}"; do
      if _apache_enabled_module "$m"; then
        a2dismod "$m" || { rm -rf "$tmp"; return 1; }
        changed=1
      fi
    done
    for m in "${APACHE_MODULES_ENABLE[@]}"; do
      if ! _apache_enabled_module "$m"; then enable_modules+=("$m"); fi
    done
    if (( ${#enable_modules[@]} > 0 )); then
      a2enmod "${enable_modules[@]}" || { rm -rf "$tmp"; return 1; }
      changed=1
    fi
    for c in "${APACHE_CONFS_DISABLE[@]}"; do
      if _apache_enabled_conf "$c"; then
        a2disconf "$c" || { rm -rf "$tmp"; return 1; }
        changed=1
      fi
    done
    for c in "${APACHE_CONFS_ENABLE[@]}"; do
      if ! _apache_enabled_conf "$c"; then enable_confs+=("$c"); fi
    done
    if (( ${#enable_confs[@]} > 0 )); then
      a2enconf "${enable_confs[@]}" || { rm -rf "$tmp"; return 1; }
      changed=1
    fi
    if (( systemd_changed || conf_changed || logrotate_changed || changed )); then
      if (( systemd_changed )); then
        systemctl daemon-reload || { rm -rf "$tmp"; return 1; }
      fi
      if ! systemctl is-enabled --quiet apache2 >/dev/null 2>&1; then
        systemctl enable apache2 || { rm -rf "$tmp"; return 1; }
      fi
      if command -v apachectl >/dev/null 2>&1; then
        if ! apachectl configtest; then
          for path in "${snap_paths[@]}"; do _apache_restore_snapshot "$path" "$snapdir" || true; done
          log_error "Apache configuration is invalid; the previous configuration was restored"
          rm -rf "$tmp"
          return 1
        fi
      fi
      if (( systemd_changed || conf_changed || logrotate_changed || changed )); then
        systemctl reload apache2 || { rm -rf "$tmp"; return 1; }
      fi
    fi
    rm -rf "$tmp"
    return 0
  fi

  # Fresh-install path mirrors the original installer command order.
  mkdir -p "$(dirname "$APACHE_SYSTEMD_OVERRIDE")" || { rm -rf "$tmp"; return 1; }
  engine_manage_file "$APACHE_SYSTEMD_OVERRIDE" "$tmp/systemd.override" 0644 "$APACHE_OWNER" "$APACHE_GROUP" exact || { rm -rf "$tmp"; return 1; }
  _apache_enforce_attributes "$APACHE_SYSTEMD_OVERRIDE" 0644 || { rm -rf "$tmp"; return 1; }
  systemctl daemon-reload || { rm -rf "$tmp"; return 1; }
  systemctl enable apache2 || { rm -rf "$tmp"; return 1; }
  systemctl restart apache2 || { rm -rf "$tmp"; return 1; }
  echo "Apache modules..."
  a2dismod "${APACHE_MODULES_DISABLE[@]}" || { rm -rf "$tmp"; return 1; }
  a2enmod "${APACHE_MODULES_ENABLE[@]}" || { rm -rf "$tmp"; return 1; }
  echo "Apache configurations..."
  a2disconf "${APACHE_CONFS_DISABLE[@]}" || { rm -rf "$tmp"; return 1; }
  echo "Encryption key and IV for Apache ($APACHE_CONF, 0600 root:root)..."
  engine_manage_file "$APACHE_CONF" "$tmp/lyquix.conf" 0600 "$APACHE_OWNER" "$APACHE_GROUP" exact || { rm -rf "$tmp"; return 1; }
  _apache_enforce_attributes "$APACHE_CONF" 0600 || { rm -rf "$tmp"; return 1; }
  if ! _apache_verify_secrets; then
    _apache_restore_snapshot "$APACHE_CONF" "$snapdir" || true
    rm -rf "$tmp"
    return 1
  fi
  a2enconf "${APACHE_CONFS_ENABLE[@]}" || { rm -rf "$tmp"; return 1; }
  log_msg "Created $APACHE_CONF (0600 root:root)"
  echo "Adding security settings, TLS, and request limits..."
  install -d -m 755 -o "$APACHE_OWNER" -g "$APACHE_GROUP" "$APACHE_CUSTOM_DIR" || { rm -rf "$tmp"; return 1; }
  echo "Updating memory settings..."
  echo "Adding <Directory $SRV_WWW_DIR> configuration for /srv/www..."
  engine_manage_file "$APACHE_LOGROTATE" "$tmp/apache2.logrotate" 0644 "$APACHE_OWNER" "$APACHE_GROUP" exact || { rm -rf "$tmp"; return 1; }
  _apache_enforce_attributes "$APACHE_LOGROTATE" 0644 || { rm -rf "$tmp"; return 1; }
  rm -rf "$tmp"
  return 0
}

# Update-mode entry point: dry-run calls apache_check; otherwise converge and reload only on changes.
apache_apply() {
  if [[ "${ENGINE_DRY_RUN:-1}" == 1 ]]; then
    apache_check
    return $?
  fi
  _apache_apply_core update
}

# Fresh-install entry point: dry-run calls apache_check; otherwise converge in installer command order.
apache_apply_fresh() {
  if [[ "${ENGINE_DRY_RUN:-1}" == 1 ]]; then
    apache_check
    return $?
  fi
  _apache_apply_core fresh
}
