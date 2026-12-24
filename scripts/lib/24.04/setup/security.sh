#!/usr/bin/env bash
# shellcheck shell=bash
# Version: 6.0.0
# Security setup module for the setup/update flow. Sourced, never executed.
#
# Owns the ImageMagick raster-only policy, sshd forwarding hardening, tailnet
# state verification and repair, the atomic firewall integration and the
# fail2ban jail. The fresh installer applies ImageMagick through
# security_apply_image_policy before ModSecurity and then calls
# security_apply_fresh for SSH/tailnet/firewall/fail2ban; update mode calls
# security_check/security_apply. Update tailnet handling verifies the existing
# enrollment and repairs tailnet.env from live facts without re-enrolling.

# Entry-point guard: executable entry points set LYQUIX_ENTRYPOINT=1 before sourcing libraries.
if [[ "${BASH_SOURCE[0]}" == "$0" || "${LYQUIX_ENTRYPOINT:-}" != 1 ]]; then
  echo "ERROR: ${BASH_SOURCE[0]##*/} is a library and must be sourced from a Lyquix entry point" >&2
  exit 1
fi

_security_script_dir=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
if ! declare -F log_msg >/dev/null 2>&1; then
  for _security_dep in "$_security_script_dir/../shared/common.sh" "$_security_script_dir/../../24.04/shared/common.sh"; do
    if [[ -f "$_security_dep" ]]; then
      # shellcheck source=../shared/common.sh
      . "$_security_dep"
      break
    fi
  done
fi
if ! declare -F engine_manage_file >/dev/null 2>&1; then
  for _security_dep in "$_security_script_dir/../shared/engine.sh" "$_security_script_dir/../../24.04/shared/engine.sh"; do
    if [[ -f "$_security_dep" ]]; then
      # shellcheck source=../shared/engine.sh
      . "$_security_dep"
      break
    fi
  done
fi
if [[ -z "${IMAGEMAGICK_POLICY:-}" || -z "${IMAGEMAGICK_TEMPLATE:-}" || -z "${PHP_VERSION:-}" ]]; then
  for _security_dep in "$_security_script_dir/../shared/release.sh" "$_security_script_dir/../../24.04/shared/release.sh"; do
    if [[ -f "$_security_dep" ]]; then
      # shellcheck source=../shared/release.sh
      . "$_security_dep"
      break
    fi
  done
  if [[ -z "${IMAGEMAGICK_POLICY:-}" || -z "${IMAGEMAGICK_TEMPLATE:-}" || -z "${PHP_VERSION:-}" ]]; then
    for _security_release in "$_security_script_dir"/../../[0-9][0-9].[0-9][0-9]; do
      if [[ -f "$_security_release/shared/release.sh" ]]; then
        # shellcheck source=/dev/null
        . "$_security_release/shared/release.sh"
      fi
    done
  fi
fi
unset _security_dep _security_release

if ! declare -F warn_later >/dev/null 2>&1; then
  declare -ga WARNINGS=()
  # Log a non-fatal warning and append it to the final summary list.
  warn_later() { log_error "$*"; WARNINGS+=("$*"); }
fi

: "${TEMPLATE_DIR:=/usr/local/lib/lyquix/templates}"
: "${IMAGEMAGICK_POLICY:=/etc/ImageMagick-6/policy.xml}"
: "${IMAGEMAGICK_TEMPLATE:=imagemagick/policy.xml.tpl}"
: "${PHP_VERSION:=8.3}"
: "${SECURITY_OWNER:=root}"
: "${SECURITY_GROUP:=root}"
: "${SECURITY_SSHD_CONFIG:=/etc/ssh/sshd_config}"
: "${SECURITY_SSHD_ORIG:=$SECURITY_SSHD_CONFIG.orig}"
: "${SECURITY_SSHD_DROPIN_DIR:=/etc/ssh/sshd_config.d}"
: "${SECURITY_TAILNET_ENV_FILE:=${TAILNET_ENV_FILE:-/etc/lyquix/tailnet.env}}"
: "${TAILNET_ENV_FILE:=$SECURITY_TAILNET_ENV_FILE}"
: "${SECURITY_SETUP_ENV_FILE:=/etc/lyquix/setup.env}"
: "${SECURITY_TAILNET_LIB:=}"
: "${SECURITY_FIREWALL_LIB:=}"
# In archive/fresh-update context resolve the helper libraries from the validated
# asset tree, falling back to the installed copies for standalone use. Explicit
# environment overrides always win.
if [[ -n "${LYQUIX_ASSET_ROOT:-}" && -n "${LYQUIX_UBUNTU_RELEASE:-}" ]] \
  && declare -F resolve_asset >/dev/null 2>&1; then
  if [[ -z "$SECURITY_TAILNET_LIB" ]]; then
    SECURITY_TAILNET_LIB=$(resolve_asset "$LYQUIX_ASSET_ROOT" scripts/lib setup/tailnet.sh "$LYQUIX_UBUNTU_RELEASE" 2>/dev/null || true)
  fi
  if [[ -z "$SECURITY_FIREWALL_LIB" ]]; then
    SECURITY_FIREWALL_LIB=$(resolve_asset "$LYQUIX_ASSET_ROOT" scripts/lib setup/firewall.sh "$LYQUIX_UBUNTU_RELEASE" 2>/dev/null || true)
  fi
fi
: "${SECURITY_TAILNET_LIB:=/usr/local/lib/lyquix/setup/tailnet.sh}"
: "${SECURITY_FIREWALL_LIB:=/usr/local/lib/lyquix/setup/firewall.sh}"
: "${SECURITY_IPTABLES_DIR:=/etc/iptables}"
: "${SECURITY_FAIL2BAN_JAIL:=/etc/fail2ban/jail.local}"
: "${SECURITY_FAIL2BAN_CLIENT:=fail2ban-client}"
: "${SECURITY_IPTABLES_SAVE:=iptables-save}"
: "${SECURITY_IP6TABLES_SAVE:=ip6tables-save}"
: "${ENGINE_DRY_RUN:=1}"

IM_POLICY=$IMAGEMAGICK_POLICY
IMAGEMAGICK_POLICY_TEMPLATE="$TEMPLATE_DIR/$IMAGEMAGICK_TEMPLATE"

# True when PATH is a regular non-symlink file with MODE and SECURITY_OWNER:SECURITY_GROUP.
_security_attributes_match() { # PATH MODE
  local path=$1 mode=$2
  [[ -f "$path" && ! -L "$path" ]] || return 1
  [[ "$(stat -c '%a' "$path")" == "${mode#0}" ]] || return 1
  [[ "$(stat -c '%U:%G' "$path")" == "${SECURITY_OWNER}:${SECURITY_GROUP}" ]] || return 1
  return 0
}

# Repair mode/owner drift on a managed security file.
_security_enforce_attributes() { # PATH MODE
  local path=$1 mode=$2 actual_mode actual_owner
  [[ -e "$path" && ! -L "$path" ]] || { log_error "security: missing $path"; return 1; }
  actual_mode=$(stat -c '%a' "$path") || return 1
  if [[ "$actual_mode" != "${mode#0}" ]]; then chmod "$mode" "$path" || return 1; fi
  actual_owner=$(stat -c '%U:%G' "$path") || return 1
  if [[ "$actual_owner" != "${SECURITY_OWNER}:${SECURITY_GROUP}" ]]; then
    chown "${SECURITY_OWNER}:${SECURITY_GROUP}" "$path" || return 1
  fi
  return 0
}

# Source setupenv.sh from adjacent copies when setup_env_read is not available.
_security_ensure_setupenv() {
  if declare -F setup_env_read >/dev/null 2>&1; then
    return 0
  fi
  local dep
  for dep in "$_security_script_dir/../shared/setupenv.sh" "$_security_script_dir/../../24.04/shared/setupenv.sh"; do
    if [[ -f "$dep" ]]; then
      # shellcheck source=../shared/setupenv.sh
      . "$dep"
      return 0
    fi
  done
  return 1
}

# --- ImageMagick policy ---

_security_image_check() {
  local actual_mode actual_owner tmp expected candidate extras line
  local IMAGEMAGICK_POLICY_TEMPLATE="$TEMPLATE_DIR/$IMAGEMAGICK_TEMPLATE"
  if [[ ! -e "$IM_POLICY" && ! -L "$IM_POLICY" ]]; then
    log_msg "Security check: missing $IM_POLICY"
    return 0
  fi
  if [[ ! -f "$IM_POLICY" || -L "$IM_POLICY" ]]; then
    log_msg "Security check: missing (not a regular file) $IM_POLICY"
    return 0
  fi
  if [[ ! -f "$IMAGEMAGICK_POLICY_TEMPLATE" ]]; then
    log_error "security: missing ImageMagick policy template $IMAGEMAGICK_POLICY_TEMPLATE"
    return 1
  fi
  if ! tmp=$(umask 077; mktemp -d "${TMPDIR:-/tmp}/lyquix-im-policy.XXXXXX"); then
    log_error "security: cannot create temporary directory"
    return 1
  fi
  expected="$tmp/expected"
  candidate="$tmp/candidate"
  extras="$tmp/extras"
  : >"$candidate"; : >"$extras"
  if ! render_template "$IMAGEMAGICK_POLICY_TEMPLATE" "$expected" 0644 2>/dev/null; then
    rm -rf "$tmp"
    log_error "security: cannot render ImageMagick policy template"
    return 1
  fi
  if ! merge_template_file "$expected" "$IM_POLICY" "$candidate" "$extras" "${ENGINE_TRUSTED_EXTRAS_REGEX_FILE:-}"; then
    rm -rf "$tmp"
    log_error "security: template merge failed for $IM_POLICY"
    return 1
  fi
  if [[ -s "$extras" ]]; then
    log_msg "Extra lines in $IM_POLICY:"
    while IFS= read -r line || [[ -n "$line" ]]; do
      log_msg "  $line"
    done < <(_diff_redact_file "$extras")
  fi
  if ! cmp -s "$IM_POLICY" "$candidate"; then
    log_msg "Security check: outdated $IM_POLICY"
    diff -u --label "$IM_POLICY" --label expected "$IM_POLICY" "$candidate" || true
  fi
  rm -rf "$tmp"
  actual_mode=$(stat -c '%a' "$IM_POLICY") || return 1
  if [[ "$actual_mode" != 644 ]]; then
    log_msg "Security check: mode mismatch $IM_POLICY (expected 644, found $actual_mode)"
  fi
  actual_owner=$(stat -c '%U:%G' "$IM_POLICY") || return 1
  if [[ "$actual_owner" != "${SECURITY_OWNER}:${SECURITY_GROUP}" ]]; then
    log_msg "Security check: owner mismatch $IM_POLICY (expected ${SECURITY_OWNER}:${SECURITY_GROUP}, found $actual_owner)"
  fi
  if [[ ! -f "$IM_POLICY.orig" ]]; then
    log_msg "Security check: missing $IM_POLICY.orig"
  fi
  return 0
}

# _security_image_apply MODE(fresh|update)
_security_image_apply() {
  local mode=$1 tmp changed=0 attrs_changed=0 before
  local IMAGEMAGICK_POLICY_TEMPLATE="$TEMPLATE_DIR/$IMAGEMAGICK_TEMPLATE"
  echo "Restricting ImageMagick to the web raster formats..."
  if [[ ! -f "$IM_POLICY" ]]; then
    log_error "ImageMagick policy not found: $IM_POLICY"
    return 1
  fi
  if [[ ! -f "$IMAGEMAGICK_POLICY_TEMPLATE" ]]; then
    log_error "security: missing ImageMagick policy template $IMAGEMAGICK_POLICY_TEMPLATE"
    return 1
  fi
  if [ ! -f "$IM_POLICY.orig" ]; then
    echo "Backing up the original ImageMagick policy to $IM_POLICY.orig"
    cp -a "$IM_POLICY" "$IM_POLICY.orig" || return 1
  fi
  if ! tmp=$(umask 077; mktemp "${TMPDIR:-/tmp}/lyquix-im-policy-new.XXXXXX"); then
    log_error "security: cannot create temporary file"
    return 1
  fi
  if ! render_template "$IMAGEMAGICK_POLICY_TEMPLATE" "$tmp" 0644; then
    rm -f "$tmp"
    return 1
  fi
  if [[ -e "$IM_POLICY" ]] && ! _security_attributes_match "$IM_POLICY" 0644; then attrs_changed=1; fi
  local policy=template
  if [[ "$mode" == fresh ]]; then policy=exact; fi
  before=$ENGINE_CHANGES
  if ! engine_manage_file "$IM_POLICY" "$tmp" 0644 "$SECURITY_OWNER" "$SECURITY_GROUP" "$policy"; then
    rm -f "$tmp"
    return 1
  fi
  rm -f "$tmp"
  chmod 0644 "$IM_POLICY" || return 1
  chown root:root "$IM_POLICY" || return 1
  if (( ENGINE_CHANGES > before )); then changed=1; fi
  if (( attrs_changed )); then changed=1; fi
  if [[ "$mode" == fresh ]] || (( changed )); then
    service php${PHP_VERSION}-fpm reload || {
      log_error "security: could not reload php${PHP_VERSION}-fpm"
      return 1
    }
  fi
  return 0
}

# Mode-aware public entry for the ImageMagick policy: dry-run checks; fresh replaces whole file, update uses managed template merge.
security_apply_image_policy() {
  local mode=update
  case "${1:-}" in
  "" | update | --update) mode=update ;;
  fresh | --fresh) mode=fresh ;;
  *)
    log_error "security_apply_image_policy: unknown mode '$1'"
    return 1
    ;;
  esac
  if [[ "${ENGINE_DRY_RUN:-1}" == 1 ]]; then
    _security_image_check
    return $?
  fi
  _security_image_apply "$mode"
}

# --- sshd hardening ---

_security_sshd_candidate() { # OUTFILE
  local out=$1
  cp -- "$SECURITY_SSHD_CONFIG" "$out" || return 1
  sed -i \
    -e 's/^[#[:space:]]*AllowAgentForwarding.*/AllowAgentForwarding no/' \
    -e 's/^[#[:space:]]*X11Forwarding.*/X11Forwarding no/' \
    "$out" || return 1
  return 0
}

# Read-only report of sshd forwarding directives, mode/owner and presence of sshd_config.orig.
_security_sshd_check() {
  local candidate actual_mode actual_owner
  if [[ ! -e "$SECURITY_SSHD_CONFIG" && ! -L "$SECURITY_SSHD_CONFIG" ]]; then
    log_msg "Security check: missing $SECURITY_SSHD_CONFIG"
    return 0
  fi
  if [[ ! -f "$SECURITY_SSHD_CONFIG" || -L "$SECURITY_SSHD_CONFIG" ]]; then
    log_msg "Security check: missing (not a regular file) $SECURITY_SSHD_CONFIG"
    return 0
  fi
  if ! candidate=$(umask 077; mktemp "${TMPDIR:-/tmp}/lyquix-sshd-check.XXXXXX"); then
    log_error "security: cannot create temporary file"
    return 1
  fi
  if ! _security_sshd_candidate "$candidate"; then
    rm -f "$candidate"
    return 1
  fi
  if ! cmp -s "$SECURITY_SSHD_CONFIG" "$candidate"; then
    log_msg "Security check: outdated $SECURITY_SSHD_CONFIG"
    diff -u --label "$SECURITY_SSHD_CONFIG" --label expected "$SECURITY_SSHD_CONFIG" "$candidate" || true
  fi
  rm -f "$candidate"
  actual_mode=$(stat -c '%a' "$SECURITY_SSHD_CONFIG") || return 1
  if [[ "$actual_mode" != 644 ]]; then
    log_msg "Security check: mode mismatch $SECURITY_SSHD_CONFIG (expected 644, found $actual_mode)"
  fi
  actual_owner=$(stat -c '%U:%G' "$SECURITY_SSHD_CONFIG") || return 1
  if [[ "$actual_owner" != "${SECURITY_OWNER}:${SECURITY_GROUP}" ]]; then
    log_msg "Security check: owner mismatch $SECURITY_SSHD_CONFIG (expected ${SECURITY_OWNER}:${SECURITY_GROUP}, found $actual_owner)"
  fi
  if [[ ! -f "$SECURITY_SSHD_ORIG" ]]; then
    log_msg "Security check: missing $SECURITY_SSHD_ORIG"
  fi
  return 0
}

# _security_sshd_apply MODE(fresh|update)
_security_sshd_apply() {
  local mode=$1 tmp snap="" changed=0 attrs_changed=0 before
  if [[ ! -f "$SECURITY_SSHD_CONFIG" || -L "$SECURITY_SSHD_CONFIG" ]]; then
    log_error "security: missing $SECURITY_SSHD_CONFIG"
    return 1
  fi
  if ! tmp=$(umask 077; mktemp -d "${TMPDIR:-/tmp}/lyquix-sshd-apply.XXXXXX"); then
    log_error "security: cannot create temporary directory"
    return 1
  fi
  if [ ! -f "$SECURITY_SSHD_ORIG" ]; then
    echo "Backing up original SSH configuration file to $SECURITY_SSHD_ORIG"
    cp -a "$SECURITY_SSHD_CONFIG" "$SECURITY_SSHD_ORIG" || { rm -rf "$tmp"; return 1; }
  fi
  cp -a "$SECURITY_SSHD_CONFIG" "$tmp/previous" || { rm -rf "$tmp"; return 1; }
  snap="$tmp/previous"
  if ! _security_sshd_candidate "$tmp/candidate"; then
    rm -rf "$tmp"
    return 1
  fi
  if ! _security_attributes_match "$SECURITY_SSHD_CONFIG" 0644; then attrs_changed=1; fi
  before=$ENGINE_CHANGES
  if ! engine_manage_file "$SECURITY_SSHD_CONFIG" "$tmp/candidate" 0644 "$SECURITY_OWNER" "$SECURITY_GROUP" exact; then
    rm -rf "$tmp"
    return 1
  fi
  if ! _security_enforce_attributes "$SECURITY_SSHD_CONFIG" 0644; then
    rm -rf "$tmp"
    return 1
  fi
  if (( ENGINE_CHANGES > before )); then changed=1; fi
  if (( attrs_changed )); then changed=1; fi
  if [[ "$mode" != fresh ]] && (( ! changed )); then
    rm -rf "$tmp"
    return 0
  fi
  if command -v sshd >/dev/null 2>&1; then
    if ! sshd -t -f "$SECURITY_SSHD_CONFIG"; then
      cp -a --remove-destination "$snap" "$SECURITY_SSHD_CONFIG" || true
      rm -rf "$tmp"
      log_error "sshd -t rejects $SECURITY_SSHD_CONFIG after disabling agent/X11 forwarding; fix it (the original is $SECURITY_SSHD_ORIG) before reloading SSH"
      return 1
    fi
    if ! systemctl reload ssh && ! service ssh reload; then
      warn_later "could not reload the SSH service; AllowAgentForwarding no / X11Forwarding no apply at the next SSH restart ('systemctl reload ssh')"
    fi
  fi
  rm -rf "$tmp"
  return 0
}

# --- Tailnet state ---

_security_resolve_tailnet_mode() {
  local val
  if [[ -n "${USE_TAILNET:-}" ]]; then
    case "$USE_TAILNET" in
    0 | 1)
      printf '%s' "$USE_TAILNET"
      return 0
      ;;
    *)
      log_error "security: USE_TAILNET must be 0 or 1"
      return 1
      ;;
    esac
  fi
  local file=$SECURITY_SETUP_ENV_FILE
  [[ -f "$file" && ! -L "$file" ]] || {
    log_error "security: cannot determine USE_TAILNET (missing $file)"
    return 1
  }
  _security_ensure_setupenv || {
    log_error "security: setupenv.sh is not available to read $file"
    return 1
  }
  val=$( ( setup_env_read "$file" >/dev/null 2>&1 && printf '%s' "${USE_TAILNET:-}" ) ) || {
    log_error "security: cannot read USE_TAILNET from $file"
    return 1
  }
  case "$val" in
  0 | 1) printf '%s' "$val" ;;
  *)
    log_error "security: invalid USE_TAILNET in $file"
    return 1
    ;;
  esac
}

# _security_tailnet_parse_env FILE
# Parse the data-only tailnet.env into _SEC_ENV_* globals. Returns 1 for a
# missing/unsafe/malformed file or unknown keys.
_security_tailnet_parse_env() {
  local file=$1 line key value
  _SEC_ENV_CIDR4="" _SEC_ENV_CIDR6="" _SEC_ENV_USER=""
  [[ -f "$file" && ! -L "$file" && -r "$file" ]] || return 1
  while IFS= read -r line || [[ -n "$line" ]]; do
    [[ "$line" =~ ^[[:space:]]*$ || "$line" =~ ^[[:space:]]*# ]] && continue
    [[ "$line" == *=* ]] || return 1
    key=${line%%=*}
    value=${line#*=}
    key=${key//[[:space:]]/}
    value=${value#\"}
    value=${value%\"}
    case "$key" in
    TAILNET_CIDR4) _SEC_ENV_CIDR4=$value ;;
    TAILNET_CIDR6) _SEC_ENV_CIDR6=$value ;;
    TAILNET_USER) _SEC_ENV_USER=$value ;;
    *) return 1 ;;
    esac
  done <"$file"
  [[ -n "$_SEC_ENV_CIDR4" && -n "$_SEC_ENV_CIDR6" && -n "$_SEC_ENV_USER" ]]
}

# Validate the shared SSH username: lowercase, 1-32 chars, not root or www-data.
_security_valid_tailnet_user() {
  [[ "$1" =~ ^[a-z_][a-z0-9_-]{0,31}$ && "$1" != root && "$1" != www-data ]]
}

# Validate CIDR4, CIDR6 and shared username for tailnet.env.
_security_tailnet_env_valid() { # CIDR4 CIDR6 USER
  validate_cidr "${1:-}" 4 && validate_cidr "${2:-}" 6 && _security_valid_tailnet_user "${3:-}"
}

# Extract the tailscale0 SSH source CIDR for FAMILY from saved or live rules.
_security_cidr_from_rules() { # FILE FAMILY
  local file=$1 family=$2 line arg
  [[ -f "$file" && -r "$file" ]] || return 1
  while IFS= read -r line; do
    [[ "$line" == *"-i tailscale0"* && "$line" == *"--dport 22"* ]] || continue
    local -a tokens=()
    read -ra tokens <<<"$line"
    local i
    for ((i = 0; i < ${#tokens[@]}; i++)); do
      if [[ "${tokens[$i]}" == "-s" && $((i + 1)) -lt ${#tokens[@]} ]]; then
        arg=${tokens[$((i + 1))]}
        if validate_cidr "$arg" "$family" 2>/dev/null; then
          printf '%s' "$arg"
          return 0
        fi
      fi
    done
  done <"$file"
  return 1
}

# _security_tailnet_live_facts
# Best-effort reconstruction of non-secret tailnet state from live host facts:
# the sshd drop-ins created by tailnet_sshd, the persisted firewall rules, or
# the restricted authorized_keys entries.
_security_tailnet_live_facts() {
  _SEC_LIVE_USER="" _SEC_LIVE_CIDR4="" _SEC_LIVE_CIDR6=""
  local dropin_dir=$SECURITY_SSHD_DROPIN_DIR
  if [[ -f "$dropin_dir/60-lyquix.conf" ]]; then
    _SEC_LIVE_USER=$(awk 'tolower($1)=="match" && tolower($2)=="user" {print $3; exit}' "$dropin_dir/60-lyquix.conf")
  fi
  if [[ -z "$_SEC_LIVE_USER" && -f "$dropin_dir/01-lyquix-root.conf" ]]; then
    _SEC_LIVE_USER=$(awk 'tolower($1)=="allowusers" {for (i=2; i<=NF; i++) if ($i != "root") {print $i; exit}}' "$dropin_dir/01-lyquix-root.conf")
  fi
  _security_valid_tailnet_user "$_SEC_LIVE_USER" || _SEC_LIVE_USER=""

  _SEC_LIVE_CIDR4=$(_security_cidr_from_rules "$SECURITY_IPTABLES_DIR/rules.v4" 4 || true)
  _SEC_LIVE_CIDR6=$(_security_cidr_from_rules "$SECURITY_IPTABLES_DIR/rules.v6" 6 || true)

  if [[ (-z "$_SEC_LIVE_CIDR4" || -z "$_SEC_LIVE_CIDR6") && -n "$_SEC_LIVE_USER" ]]; then
    local home keys line opts addr
    local -a addrs
    if home=$(getent passwd "$_SEC_LIVE_USER" 2>/dev/null | cut -d: -f6) && [[ -n "$home" ]]; then
      keys="$home/.ssh/authorized_keys"
      if [[ -f "$keys" && -r "$keys" ]]; then
        while IFS= read -r line; do
          [[ "$line" == *'from="'* ]] || continue
          [[ "$line" =~ from=\"([^\"]+)\" ]] || continue
          opts=${BASH_REMATCH[1]}
          IFS=, read -ra addrs <<<"$opts"
          for addr in "${addrs[@]}"; do
            if [[ -z "$_SEC_LIVE_CIDR4" ]] && validate_cidr "$addr" 4 2>/dev/null; then
              _SEC_LIVE_CIDR4=$addr
            elif [[ -z "$_SEC_LIVE_CIDR6" ]] && validate_cidr "$addr" 6 2>/dev/null; then
              _SEC_LIVE_CIDR6=$addr
            fi
          done
          [[ -n "$_SEC_LIVE_CIDR4" && -n "$_SEC_LIVE_CIDR6" ]] && break
        done <"$keys"
      fi
    fi
  fi
  return 0
}

# Resolve tailnet mode, inspect live enrollment/facts and tailnet.env, report drift and populate TAILNET_* globals.
_security_tailnet_check() {
  local use_tailnet file=$SECURITY_TAILNET_ENV_FILE mode owner
  use_tailnet=$(_security_resolve_tailnet_mode) || return 1
  if [[ "$use_tailnet" == 0 ]]; then
    if [[ -e "$file" || -L "$file" ]]; then
      log_msg "Security check: $file exists but USE_TAILNET=0"
    fi
    TAILNET_CIDR4="" TAILNET_CIDR6="" TAILNET_USER=""
    return 0
  fi
  if ! command -v tailscale >/dev/null 2>&1; then
    log_msg "Security check: tailscale is not installed (tailnet mode requires existing enrollment)"
  elif ! tailscale status >/dev/null 2>&1; then
    log_msg "Security check: tailscale status failed (not enrolled or not connected)"
  fi
  _security_tailnet_live_facts

  local env_usable=0 env_drift=0
  if [[ ! -e "$file" && ! -L "$file" ]]; then
    log_msg "Security check: missing $file"
    env_drift=1
  elif [[ ! -f "$file" || -L "$file" ]]; then
    log_msg "Security check: $file invalid or unsafe"
    env_drift=1
  elif ! _security_tailnet_parse_env "$file"; then
    log_msg "Security check: $file invalid or unsafe"
    env_drift=1
  else
    if ! _security_tailnet_env_valid "$_SEC_ENV_CIDR4" "$_SEC_ENV_CIDR6" "$_SEC_ENV_USER"; then
      log_msg "Security check: $file has invalid tailnet values"
      env_drift=1
    else
      env_usable=1
    fi
    mode=$(stat -c '%a' "$file") || return 1
    if [[ "$mode" != 644 ]]; then
      log_msg "Security check: mode mismatch $file (expected 644, found $mode)"
    fi
    owner=$(stat -c '%U:%G' "$file") || return 1
    if [[ "$owner" != "${SECURITY_OWNER}:${SECURITY_GROUP}" ]]; then
      log_msg "Security check: owner mismatch $file (expected ${SECURITY_OWNER}:${SECURITY_GROUP}, found $owner)"
    fi
    if [[ -n "$_SEC_LIVE_USER" && "$_SEC_ENV_USER" != "$_SEC_LIVE_USER" ]]; then
      log_msg "Security check: $file TAILNET_USER=$_SEC_ENV_USER differs from live tailnet user $_SEC_LIVE_USER"
      env_drift=1
    fi
    if [[ -n "$_SEC_LIVE_CIDR4" && "$_SEC_ENV_CIDR4" != "$_SEC_LIVE_CIDR4" ]]; then
      log_msg "Security check: $file TAILNET_CIDR4=$_SEC_ENV_CIDR4 differs from live tailnet CIDR $_SEC_LIVE_CIDR4"
      env_drift=1
    fi
    if [[ -n "$_SEC_LIVE_CIDR6" && "$_SEC_ENV_CIDR6" != "$_SEC_LIVE_CIDR6" ]]; then
      log_msg "Security check: $file TAILNET_CIDR6=$_SEC_ENV_CIDR6 differs from live tailnet CIDR $_SEC_LIVE_CIDR6"
      env_drift=1
    fi
  fi
  if [[ -n "$_SEC_LIVE_USER" && -n "$_SEC_LIVE_CIDR4" && -n "$_SEC_LIVE_CIDR6" ]] \
    && _security_tailnet_env_valid "$_SEC_LIVE_CIDR4" "$_SEC_LIVE_CIDR6" "$_SEC_LIVE_USER"; then
    TAILNET_CIDR4=$_SEC_LIVE_CIDR4 TAILNET_CIDR6=$_SEC_LIVE_CIDR6 TAILNET_USER=$_SEC_LIVE_USER
  elif (( env_usable )); then
    TAILNET_CIDR4=$_SEC_ENV_CIDR4 TAILNET_CIDR6=$_SEC_ENV_CIDR6 TAILNET_USER=$_SEC_ENV_USER
  else
    TAILNET_CIDR4="" TAILNET_CIDR6="" TAILNET_USER=""
    if (( env_drift )); then
      log_msg "Security check: cannot repair $file from live tailnet facts (missing sshd user or firewall/authorized_keys CIDRs)"
    fi
  fi
  return 0
}

# _security_tailnet_apply MODE(fresh|update) USE_TAILNET
_security_tailnet_apply() {
  local mode=$1 use_tailnet=$2 file=$SECURITY_TAILNET_ENV_FILE
  if [[ "$mode" == fresh ]]; then
    if [[ ! -f "$SECURITY_TAILNET_LIB" ]]; then
      log_error "security: missing $SECURITY_TAILNET_LIB"
      return 1
    fi
    . "$SECURITY_TAILNET_LIB"
    if (( use_tailnet )); then
      tailnet_setup
    else
      TAILNET_CIDR4="" TAILNET_CIDR6="" TAILNET_USER=""
    fi
    return 0
  fi

  if (( ! use_tailnet )); then
    if [[ -e "$file" || -L "$file" ]]; then
      if declare -F engine_backup_file >/dev/null 2>&1; then
        engine_backup_file "$file" || return 1
      fi
      if ! rm -f "$file"; then
        log_error "security: cannot remove stale $file"
        return 1
      fi
      if declare -F _engine_record_change >/dev/null 2>&1; then _engine_record_change "$file"; fi
      log_msg "Removed stale $file (USE_TAILNET=0)"
    fi
    TAILNET_CIDR4="" TAILNET_CIDR6="" TAILNET_USER=""
    return 0
  fi

  if ! command -v tailscale >/dev/null 2>&1; then
    log_error "security: tailscale is not installed; cannot verify the existing tailnet enrollment"
    return 1
  fi
  if ! tailscale status >/dev/null 2>&1; then
    log_error "security: tailnet is not connected (tailscale status failed); refusing to re-enroll without a pre-auth key"
    return 1
  fi
  _security_tailnet_live_facts

  local env_usable=0 env_drift=0
  if [[ -f "$file" && ! -L "$file" ]] && _security_tailnet_parse_env "$file" \
    && _security_tailnet_env_valid "$_SEC_ENV_CIDR4" "$_SEC_ENV_CIDR6" "$_SEC_ENV_USER"; then
    env_usable=1
  fi
  local live_complete=0
  if [[ -n "$_SEC_LIVE_USER" && -n "$_SEC_LIVE_CIDR4" && -n "$_SEC_LIVE_CIDR6" ]] \
    && _security_tailnet_env_valid "$_SEC_LIVE_CIDR4" "$_SEC_LIVE_CIDR6" "$_SEC_LIVE_USER"; then
    live_complete=1
  fi
  local desired_user desired_cidr4 desired_cidr6
  if (( live_complete )); then
    desired_user=$_SEC_LIVE_USER desired_cidr4=$_SEC_LIVE_CIDR4 desired_cidr6=$_SEC_LIVE_CIDR6
  elif (( env_usable )); then
    desired_user=$_SEC_ENV_USER desired_cidr4=$_SEC_ENV_CIDR4 desired_cidr6=$_SEC_ENV_CIDR6
  else
    log_error "security: cannot determine tailnet user/CIDRs from $file or verified live tailnet facts; run tailnet_setup manually"
    return 1
  fi

  if (( ! env_usable )); then env_drift=1; fi
  if (( live_complete && env_usable )); then
    if [[ "$_SEC_ENV_USER" != "$desired_user" || "$_SEC_ENV_CIDR4" != "$desired_cidr4" || "$_SEC_ENV_CIDR6" != "$desired_cidr6" ]]; then
      env_drift=1
    fi
  fi
  if (( env_drift )); then
    if (( ! live_complete )); then
      log_error "security: cannot repair $file from verified live tailnet facts; missing sshd user or firewall/authorized_keys CIDRs"
      return 1
    fi
    local tmp
    if ! tmp=$(umask 077; mktemp "${TMPDIR:-/tmp}/lyquix-tailnet-env.XXXXXX"); then
      log_error "security: cannot create temporary file"
      return 1
    fi
    {
      printf '# Managed by lamp-ubuntu.sh\n'
      printf 'TAILNET_CIDR4="%s"\nTAILNET_CIDR6="%s"\nTAILNET_USER="%s"\n' "$desired_cidr4" "$desired_cidr6" "$desired_user"
    } >"$tmp" || { rm -f "$tmp"; return 1; }
    chmod 644 "$tmp"
    if ! install -d -m 755 -o "$SECURITY_OWNER" -g "$SECURITY_GROUP" "$(dirname "$file")"; then
      rm -f "$tmp"
      return 1
    fi
    if ! engine_manage_file "$file" "$tmp" 0644 "$SECURITY_OWNER" "$SECURITY_GROUP" exact; then
      rm -f "$tmp"
      return 1
    fi
    rm -f "$tmp"
    _security_enforce_attributes "$file" 0644 || return 1
    log_msg "Repaired $file from verified live tailnet facts"
  elif [[ -f "$file" && ! -L "$file" ]] && ! _security_attributes_match "$file" 0644; then
    _security_enforce_attributes "$file" 0644 || return 1
  fi
  TAILNET_CIDR4=$desired_cidr4 TAILNET_CIDR6=$desired_cidr6 TAILNET_USER=$desired_user
  return 0
}

# --- Firewall ---

_security_source_firewall() {
  if declare -F firewall_setup >/dev/null 2>&1; then
    return 0
  fi
  if [[ ! -f "$SECURITY_FIREWALL_LIB" ]]; then
    log_error "security: missing firewall library $SECURITY_FIREWALL_LIB"
    return 1
  fi
  # shellcheck source=/dev/null
  . "$SECURITY_FIREWALL_LIB"
}

# Set FIREWALL_MODE=tailnet for USE_TAILNET=1, otherwise public.
_security_set_firewall_mode() { # USE_TAILNET
  if [[ "$1" == 1 ]]; then
    FIREWALL_MODE=tailnet
  else
    FIREWALL_MODE=public
  fi
}

# _security_live_filter FAMILY
# Print the live filter table for FAMILY. Returns 1 when it cannot be read or has no
# *filter section (nothing can be verified then, which is not treated as drift).
_security_live_filter() {
  local cmd out
  if [[ "$1" == 4 ]]; then cmd=$SECURITY_IPTABLES_SAVE; else cmd=$SECURITY_IP6TABLES_SAVE; fi
  command -v "$cmd" >/dev/null 2>&1 || return 1
  out=$("$cmd" -t filter 2>/dev/null) || return 1
  grep -q '^\*filter$' <<<"$out" || return 1
  printf '%s\n' "$out"
}

# _security_firewall_detect_udp
# Tailnet mode: the UDP 41641 choice is never persisted anywhere but the rules, so read
# it back from the saved rules.v4 and the live IPv4 table. A pre-set
# FIREWALL_TAILSCALE_UDP wins. When there is nothing to read (no saved rules and no
# readable live table) the variable stays unset so firewall_setup asks.
_security_firewall_detect_udp() {
  [[ "${FIREWALL_MODE:-}" == tailnet ]] || return 0
  [[ -z "${FIREWALL_TAILSCALE_UDP+x}" ]] || return 0
  local port=${FIREWALL_TS_UDP_PORT:-41641} saved="${FIREWALL_RULES_DIR:-/etc/iptables}/rules.v4" live known=0 udp=0
  local re="-p udp .*--dport $port( |\$)"
  if [[ -f "$saved" && ! -L "$saved" && -s "$saved" ]]; then
    known=1
    if grep -Eq -- "$re" "$saved"; then udp=1; fi
  fi
  if live=$(_security_live_filter 4); then
    known=1
    if grep -Eq -- "$re" <<<"$live"; then udp=1; fi
  fi
  if (( known )); then FIREWALL_TAILSCALE_UDP=$udp; fi
  return 0
}

# _security_firewall_drift USE_TAILNET
# Return 0 when the saved or live firewall differs from the desired rules, 1 when they
# match. Saved rules are compared byte-for-byte with the rendered rules (content, mode
# and owner); the live table is only compared where it can be read: INPUT policy DROP,
# the tailnet SSH CIDR present, and UDP 41641 open exactly when desired.
_security_firewall_drift() {
  local use_tailnet=$1 tmp fam saved live cidr port=${FIREWALL_TS_UDP_PORT:-41641} drift=0
  _security_set_firewall_mode "$use_tailnet"
  _security_source_firewall || return 0
  if [[ "$use_tailnet" == 1 ]] && ! _security_tailnet_env_valid "${TAILNET_CIDR4:-}" "${TAILNET_CIDR6:-}" "${TAILNET_USER:-}"; then
    return 0
  fi
  _security_firewall_detect_udp
  tmp=$(umask 077; mktemp -d "${TMPDIR:-/tmp}/lyquix-fw-drift.XXXXXX") || return 0
  if ! firewall_render_rules "$tmp/rules.v4" 4 "${TAILNET_CIDR4:-}" \
    || ! firewall_render_rules "$tmp/rules.v6" 6 "${TAILNET_CIDR6:-}"; then
    rm -rf "$tmp"
    return 0
  fi
  for fam in 4 6; do
    saved="${FIREWALL_RULES_DIR:-/etc/iptables}/rules.v$fam"
    if [[ ! -f "$saved" || -L "$saved" ]] || ! cmp -s "$saved" "$tmp/rules.v$fam" \
      || ! _security_attributes_match "$saved" 0600; then
      drift=1
    fi
    if live=$(_security_live_filter "$fam"); then
      grep -q '^:INPUT DROP' <<<"$live" || drift=1
      if [[ "$use_tailnet" == 1 ]]; then
        if [[ "$fam" == 4 ]]; then cidr=${TAILNET_CIDR4:-}; else cidr=${TAILNET_CIDR6:-}; fi
        grep -Fq -- "$cidr" <<<"$live" || drift=1
        if [[ "$fam" == 4 ]]; then
          if [[ "${FIREWALL_TAILSCALE_UDP:-0}" == 1 ]]; then
            grep -Eq -- "-p udp .*--dport $port( |\$)" <<<"$live" || drift=1
          else
            ! grep -Eq -- "-p udp .*--dport $port( |\$)" <<<"$live" || drift=1
          fi
        fi
      fi
    fi
  done
  rm -rf "$tmp"
  (( drift ))
}

# Render expected IPv4/IPv6 rules and compare saved rules files; report outdated/mode/owner drift.
_security_firewall_check() { # USE_TAILNET
  local use_tailnet=$1 tmp fam expected actual extra owner
  _security_set_firewall_mode "$use_tailnet"
  _security_source_firewall || return 1
  _security_firewall_detect_udp
  if [[ "$use_tailnet" == 1 ]] && ! _security_tailnet_env_valid "${TAILNET_CIDR4:-}" "${TAILNET_CIDR6:-}" "${TAILNET_USER:-}"; then
    log_msg "Security check: cannot verify firewall rules without valid tailnet CIDRs"
    return 0
  fi
  if ! tmp=$(umask 077; mktemp -d "${TMPDIR:-/tmp}/lyquix-fw-check.XXXXXX"); then
    log_error "security: cannot create temporary directory"
    return 1
  fi
  if ! firewall_render_rules "$tmp/rules.v4" 4 "${TAILNET_CIDR4:-}" \
    || ! firewall_render_rules "$tmp/rules.v6" 6 "${TAILNET_CIDR6:-}"; then
    rm -rf "$tmp"
    log_error "security: cannot render firewall rules for comparison"
    return 1
  fi
  for fam in 4 6; do
    expected="$tmp/rules.v$fam"
    actual="${FIREWALL_RULES_DIR:-/etc/iptables}/rules.v$fam"
    if [[ ! -e "$actual" && ! -L "$actual" ]]; then
      log_msg "Security check: missing $actual"
      continue
    fi
    if [[ ! -f "$actual" || -L "$actual" ]]; then
      log_msg "Security check: missing (not a regular file) $actual"
      continue
    fi
    if ! cmp -s "$actual" "$expected"; then
      log_msg "Security check: outdated $actual"
      diff -u --label "$actual" --label expected "$actual" "$expected" || true
    fi
    extra=$(stat -c '%a' "$actual") || { rm -rf "$tmp"; return 1; }
    if [[ "$extra" != 600 ]]; then
      log_msg "Security check: mode mismatch $actual (expected 600, found $extra)"
    fi
    owner=$(stat -c '%U:%G' "$actual") || { rm -rf "$tmp"; return 1; }
    if [[ "$owner" != "${SECURITY_OWNER}:${SECURITY_GROUP}" ]]; then
      log_msg "Security check: owner mismatch $actual (expected ${SECURITY_OWNER}:${SECURITY_GROUP}, found $owner)"
    fi
  done
  rm -rf "$tmp"
  return 0
}

# Apply firewall rules via firewall_setup (fresh always; update only on drift) and record SECURITY_FIREWALL_REAPPLIED.
_security_firewall_apply() { # MODE USE_TAILNET
  local mode=$1 use_tailnet=$2 rc=0
  SECURITY_FIREWALL_REAPPLIED=0
  _security_set_firewall_mode "$use_tailnet"
  _security_source_firewall || return 1
  if [[ "$mode" != fresh ]] && ! _security_firewall_drift "$use_tailnet"; then
    log_msg "Firewall rules already match; not re-applying"
    return 0
  fi
  echo "Setting up firewall rules..."
  SECURITY_FIREWALL_REAPPLIED=1
  firewall_setup || rc=$?
  if (( rc != 0 )); then
    warn_later "the firewall step did not complete (exit $rc). Read the messages above: they say whether the live rules were left unchanged, restored, or are live but unsaved. Fix the cause or rebuild the host."
    if [[ "$mode" != fresh ]]; then
      return 1
    fi
  fi
  return 0
}

# --- fail2ban ---

_security_fail2ban_expected() { # OUTFILE
  local out=$1
  {
    printf '[DEFAULT]\n'
    firewall_fail2ban_ignoreip
    printf '%s\n' \
      '[sshd]' \
      'enabled = true' \
      'mode = aggressive' \
      '' \
      '[apache-auth]' \
      'enabled = true' \
      '' \
      '[apache-badbots]' \
      'enabled = true' \
      '' \
      '[apache-noscript]' \
      'enabled = true' \
      '' \
      '[apache-overflows]' \
      'enabled = true' \
      '' \
      '[apache-nohome]' \
      'enabled = true' \
      '' \
      '[apache-botsearch]' \
      'enabled = true' \
      '' \
      '[apache-fakegooglebot]' \
      'enabled = true' \
      '' \
      '[apache-modsecurity]' \
      'enabled = true' \
      '' \
      '[apache-shellshock]' \
      'enabled = true' \
      '' \
      '[php-url-fopen]' \
      'enabled = true'
  } >"$out"
}

# Template-merge expected jail.local and report extras, redacted drift and mode/owner; needs valid CIDRs in tailnet mode.
_security_fail2ban_check() { # USE_TAILNET
  local use_tailnet=$1 tmp candidate extras
  _security_set_firewall_mode "$use_tailnet"
  _security_source_firewall || return 1
  if [[ "$use_tailnet" == 1 ]] && ! _security_tailnet_env_valid "${TAILNET_CIDR4:-}" "${TAILNET_CIDR6:-}" "${TAILNET_USER:-}"; then
    log_msg "Security check: cannot verify fail2ban ignoreip without valid tailnet CIDRs"
    return 0
  fi
  if [[ ! -e "$SECURITY_FAIL2BAN_JAIL" && ! -L "$SECURITY_FAIL2BAN_JAIL" ]]; then
    log_msg "Security check: missing $SECURITY_FAIL2BAN_JAIL"
    return 0
  fi
  if [[ ! -f "$SECURITY_FAIL2BAN_JAIL" || -L "$SECURITY_FAIL2BAN_JAIL" ]]; then
    log_msg "Security check: missing (not a regular file) $SECURITY_FAIL2BAN_JAIL"
    return 0
  fi
  if ! tmp=$(umask 077; mktemp -d "${TMPDIR:-/tmp}/lyquix-f2b-check.XXXXXX"); then
    log_error "security: cannot create temporary directory"
    return 1
  fi
  _security_fail2ban_expected "$tmp/jail.local" || { rm -rf "$tmp"; return 1; }
  candidate="$tmp/candidate"
  extras="$tmp/extras"
  : >"$candidate"; : >"$extras"
  if ! merge_template_file "$tmp/jail.local" "$SECURITY_FAIL2BAN_JAIL" "$candidate" "$extras" "${ENGINE_TRUSTED_EXTRAS_REGEX_FILE:-}"; then
    rm -rf "$tmp"
    log_error "security: template merge failed for $SECURITY_FAIL2BAN_JAIL"
    return 1
  fi
  if [[ -s "$extras" ]]; then
    log_msg "Extra lines in $SECURITY_FAIL2BAN_JAIL:"
    while IFS= read -r line || [[ -n "$line" ]]; do
      log_msg "  $line"
    done < <(_diff_redact_file "$extras")
  fi
  if ! cmp -s "$SECURITY_FAIL2BAN_JAIL" "$candidate"; then
    log_msg "Security check: outdated $SECURITY_FAIL2BAN_JAIL"
    diff_redacted "$SECURITY_FAIL2BAN_JAIL" "$candidate"
  fi
  local mode owner
  mode=$(stat -c '%a' "$SECURITY_FAIL2BAN_JAIL") || { rm -rf "$tmp"; return 1; }
  if [[ "$mode" != 644 ]]; then
    log_msg "Security check: mode mismatch $SECURITY_FAIL2BAN_JAIL (expected 644, found $mode)"
  fi
  owner=$(stat -c '%U:%G' "$SECURITY_FAIL2BAN_JAIL") || { rm -rf "$tmp"; return 1; }
  if [[ "$owner" != "${SECURITY_OWNER}:${SECURITY_GROUP}" ]]; then
    log_msg "Security check: owner mismatch $SECURITY_FAIL2BAN_JAIL (expected ${SECURITY_OWNER}:${SECURITY_GROUP}, found $owner)"
  fi
  rm -rf "$tmp"
  return 0
}

# Render/install jail.local, validate with fail2ban-client -t (restoring previous on failure) and restart when changed/reapplied.
_security_fail2ban_apply() { # MODE USE_TAILNET
  local mode=$1 use_tailnet=$2 tmp changed=0 attrs_changed=0 before had_previous=0
  echo "Setting up fail2ban jails rules..."
  _security_set_firewall_mode "$use_tailnet"
  _security_source_firewall || return 1
  if ! tmp=$(umask 077; mktemp -d "${TMPDIR:-/tmp}/lyquix-f2b-apply.XXXXXX"); then
    log_error "security: cannot create temporary directory"
    return 1
  fi
  _security_fail2ban_expected "$tmp/jail.local" || { rm -rf "$tmp"; return 1; }
  if [[ -f "$SECURITY_FAIL2BAN_JAIL" && ! -L "$SECURITY_FAIL2BAN_JAIL" ]]; then
    cp -a "$SECURITY_FAIL2BAN_JAIL" "$tmp/previous" || { rm -rf "$tmp"; return 1; }
    had_previous=1
  fi
  if ! install -d -m 755 -o "$SECURITY_OWNER" -g "$SECURITY_GROUP" "$(dirname "$SECURITY_FAIL2BAN_JAIL")"; then
    rm -rf "$tmp"
    return 1
  fi
  if [[ -e "$SECURITY_FAIL2BAN_JAIL" ]] && ! _security_attributes_match "$SECURITY_FAIL2BAN_JAIL" 0644; then attrs_changed=1; fi
  before=$ENGINE_CHANGES
  if ! engine_manage_file "$SECURITY_FAIL2BAN_JAIL" "$tmp/jail.local" 0644 "$SECURITY_OWNER" "$SECURITY_GROUP" template; then
    rm -rf "$tmp"
    return 1
  fi
  if ! _security_enforce_attributes "$SECURITY_FAIL2BAN_JAIL" 0644; then
    rm -rf "$tmp"
    return 1
  fi
  if (( ENGINE_CHANGES > before )); then changed=1; fi
  if (( attrs_changed )); then changed=1; fi
  if [[ "$mode" == fresh ]] || (( changed )) || [[ "${SECURITY_FIREWALL_REAPPLIED:-0}" == 1 ]]; then
    if command -v "$SECURITY_FAIL2BAN_CLIENT" >/dev/null 2>&1; then
      if ! "$SECURITY_FAIL2BAN_CLIENT" -t >/dev/null 2>&1; then
        if [[ $had_previous -eq 1 ]]; then
          cp -a --remove-destination "$tmp/previous" "$SECURITY_FAIL2BAN_JAIL" || true
        else
          rm -f "$SECURITY_FAIL2BAN_JAIL" || true
        fi
        rm -rf "$tmp"
        log_error "fail2ban configuration is invalid; the previous configuration was restored"
        return 1
      fi
    fi
    if ! service fail2ban restart; then
      warn_later "fail2ban did not restart with $SECURITY_FAIL2BAN_JAIL; check 'fail2ban-client -t' and 'journalctl -u fail2ban'"
    fi
  fi
  rm -rf "$tmp"
  return 0
}

# --- Public-mode SSH warning ---

_security_public_warning() { # USE_TAILNET
  local use_tailnet=$1 setting
  if (( ! use_tailnet )) && command -v sshd >/dev/null 2>&1; then
    if SSHD_EFFECTIVE=$(sshd -T -f "$SECURITY_SSHD_CONFIG" 2>/dev/null); then
      SSHD_WEAK=()
      for setting in 'passwordauthentication yes' 'kbdinteractiveauthentication yes' 'permitrootlogin yes'; do
        if grep -qix "$setting" <<<"$SSHD_EFFECTIVE"; then SSHD_WEAK+=("$setting"); fi
      done
      if (( ${#SSHD_WEAK[@]} )); then
        warn_later "public mode does not enforce key-only SSH and sshd currently allows: ${SSHD_WEAK[*]}. Port 22 is open to the internet: install your SSH keys, then set PasswordAuthentication no, KbdInteractiveAuthentication no and PermitRootLogin prohibit-password (and/or allowlist your addresses in the firewall)"
      fi
    else
      warn_later "public mode: could not read the effective sshd settings (sshd -T); check that SSH password and root-password logins are disabled"
    fi
  fi
  return 0
}

# --- Host apply orchestration ---

_security_host_apply() { # MODE
  local mode=$1 use_tailnet
  if [[ "$mode" == fresh ]]; then
    use_tailnet=${USE_TAILNET:-}
    case "$use_tailnet" in
    0 | 1) ;;
    *)
      log_error "security: USE_TAILNET must be 0 or 1"
      return 1
      ;;
    esac
  else
    use_tailnet=$(_security_resolve_tailnet_mode) || return 1
    USE_TAILNET=$use_tailnet
  fi
  _security_sshd_apply "$mode" || return 1
  _security_tailnet_apply "$mode" "$use_tailnet" || return 1
  _security_firewall_apply "$mode" "$use_tailnet" || return 1
  _security_fail2ban_apply "$mode" "$use_tailnet" || return 1
  _security_public_warning "$use_tailnet"
  return 0
}

# Public read-only host security check: ImageMagick, sshd, tailnet, firewall and fail2ban.
security_check() {
  _security_image_check || return 1
  _security_sshd_check || return 1
  _security_tailnet_check || return 1
  local use_tailnet
  use_tailnet=$(_security_resolve_tailnet_mode) || return 1
  _security_firewall_check "$use_tailnet" || return 1
  _security_fail2ban_check "$use_tailnet" || return 1
  return 0
}

# Update-mode entry point: dry-run calls security_check; otherwise update ImageMagick then host security.
security_apply() {
  if [[ "${ENGINE_DRY_RUN:-1}" == 1 ]]; then
    security_check
    return $?
  fi
  _security_image_apply update || return 1
  _security_host_apply update
}

# Fresh installer host portion (SSH, tailnet, firewall, fail2ban). The fresh
# installer applies ImageMagick via security_apply_image_policy --fresh before
# ModSecurity, preserving the original Stage 10 order.
security_apply_fresh() {
  if [[ "${ENGINE_DRY_RUN:-1}" == 1 ]]; then
    security_check
    return $?
  fi
  _security_host_apply fresh
}
