#!/usr/bin/env bash
# Version: 6.0.0
# sync/config.sh - site-sync environment discovery and optional site-sync.env rule parsing/validation.
# Sourced by site-sync.sh after sync/main.sh. Discovers enabled production/staging/development vhosts, reads
# include/exclude rules and hook settings as data and validates the resulting site configuration.

# Entry-point guard: executable entry points set LYQUIX_ENTRYPOINT=1 before sourcing libraries.
if [[ "${BASH_SOURCE[0]}" == "$0" || "${LYQUIX_ENTRYPOINT:-}" != 1 ]]; then
  echo "ERROR: ${BASH_SOURCE[0]##*/} is a library and must be sourced from a Lyquix entry point" >&2
  exit 1
fi
# sync_discover_environments
# Read enabled Apache vhosts to discover each environment's SITE_DIR and URL.
# Every vhost must set WPCONFIG_ENVNAME; DocumentRoot under
# WEB_ROOT/<domain>/public_html gives the site directory, and ServerName or
# WPCONFIG_CANONICAL_HOST gives the https base URL. Dies if an environment is
# missing or vhosts conflict on DocumentRoot.
sync_discover_environments() {
  local f env docroot server canon host site_dir found_any=0
  VHOST_FILES=()
  VHOST_ENVS=()
  SITE_DIR=()
  URL=()
  URL_HOST=()
  [[ -d "$SITES_ENABLED_DIR" && ! -L "$SITES_ENABLED_DIR" ]] || die "Apache sites-enabled directory not found: $SITES_ENABLED_DIR"
  shopt -s nullglob
  for f in "$SITES_ENABLED_DIR"/*.conf; do
    [[ -f "$f" ]] || continue
    found_any=1
    env=$(sed -nE 's/^[[:space:]]*SetEnv[[:space:]]+WPCONFIG_ENVNAME[[:space:]]+([a-z]+)[[:space:]]*$/\1/p' "$f" | head -n 1)
    [[ -n "$env" ]] || die "vhost $f does not set SetEnv WPCONFIG_ENVNAME (production|staging|development)"
    sync_env_is_valid "$env" || die "vhost $f sets invalid WPCONFIG_ENVNAME: $env"
    VHOST_FILES+=("$f")
    VHOST_ENVS+=("$env")

    docroot=$(sed -nE 's/^[[:space:]]*DocumentRoot[[:space:]]+([^[:space:]]+).*/\1/p' "$f" | head -n 1)
    [[ -n "$docroot" ]] || continue
    docroot=${docroot%/}
    [[ "$docroot" == "$WEB_ROOT/"* && "$docroot" == */public_html ]] || continue
    site_dir=${docroot%/public_html}
    if [[ -n "${SITE_DIR[$env]:-}" && "${SITE_DIR[$env]}" != "$site_dir" ]]; then
      die "conflicting DocumentRoot for $env environment: ${SITE_DIR[$env]} and $site_dir"
    fi
    SITE_DIR[$env]=$site_dir

    server=$(sed -nE 's/^[[:space:]]*ServerName[[:space:]]+([^[:space:]]+).*/\1/p' "$f" | head -n 1)
    canon=$(sed -nE 's/^[[:space:]]*SetEnv[[:space:]]+WPCONFIG_CANONICAL_HOST[[:space:]]+([^[:space:]]+).*/\1/p' "$f" | head -n 1)
    host=${canon:-$server}
    if [[ -z "${URL[$env]:-}" && -n "$host" ]]; then
      URL_HOST[$env]=$host
      URL[$env]="https://$host"
    fi
  done
  (( found_any )) || die "no enabled Apache vhosts found in $SITES_ENABLED_DIR"
  for env in development staging production; do
    [[ -n "${SITE_DIR[$env]:-}" ]] || die "no enabled Apache vhost found for $env with DocumentRoot under $WEB_ROOT"
    [[ -n "${URL[$env]:-}" ]] || die "no ServerName or WPCONFIG_CANONICAL_HOST found for $env"
  done
}

# sync_verify_mysql_admin_cnf
# Verify MYSQL_CNF_FILE is a regular non-symlink owned by root:root (or current
# user in unprivileged tests) with mode 0600/0400. mysql/mysqldump use this
# existing admin option file directly; passwords never appear in argv or logs.
sync_verify_mysql_admin_cnf() {
  local file=$1 meta expected mode
  [[ -e "$file" ]] || die "MySQL admin credentials not found: $file"
  [[ -f "$file" && ! -L "$file" ]] || die "$file must be a regular file"
  meta=$(stat -c '%U:%G %a' "$file" 2>/dev/null) || die "cannot inspect $file"
  expected="root:root"
  [[ ${EUID:-$(id -u)} -eq 0 ]] || expected="$(id -un):$(id -gn)"
  mode=${meta##* }
  [[ "${meta% *}" == "$expected" ]] || die "$file must be owned by $expected"
  [[ "$mode" == 600 || "$mode" == 400 ]] || die "$file must be mode 0600 or 0400"
}

# sync_read_wp_secret FILE ENV FIELD
# Load existing wp-secrets.php through PHP with WPCONFIG_ENVNAME set, loading
# WPCONFIG_ENCKEY/IV from WPCLI_ENV_FILE or /etc/lyquix/wpcli.env like WP-CLI.
# Prints the requested field (DB_NAME) or returns nonzero.
sync_read_wp_secret() { # sync_read_wp_secret FILE ENV FIELD
  local file=$1 env=$2 field=$3
  [[ -f "$file" && -r "$file" ]] || return 1
  env WPCONFIG_ENVNAME="$env" php -r '
	$env_file = getenv("WPCLI_ENV_FILE") ?: "/etc/lyquix/wpcli.env";
	if (is_readable($env_file)) {
		$ini = parse_ini_file($env_file);
		if (is_array($ini)) foreach ($ini as $k => $v) if (getenv($k) === false) putenv("$k=$v");
	}
	require $argv[1];
	if (!isset($_WP_SECRETS[$argv[2]]) || $_WP_SECRETS[$argv[2]] === "") exit(3);
	echo $_WP_SECRETS[$argv[2]];
  ' "$file" "$field"
}

# sync_read_deploy_branch FILE ENV
# Load existing deploy-config.php with WPCONFIG_ENVNAME set and print the first
# entry of its serialized BRANCH constant for deploy.php --branch.
sync_read_deploy_branch() { # sync_read_deploy_branch FILE ENV
  local file=$1 env=$2
  [[ -f "$file" && -r "$file" ]] || return 1
  env WPCONFIG_ENVNAME="$env" php -r '
	require $argv[1];
	$value = defined("BRANCH") ? BRANCH : "";
	$b = @unserialize($value);
	if (is_array($b) && isset($b[0]) && $b[0] !== "") { echo $b[0]; exit(0); }
	if (is_string($value) && $value !== "") { echo $value; exit(0); }
	exit(3);
  ' "$file"
}

# sync_parse_section_header HEADER
# Validate and append one INI-like section header. Tokens may include default,
# launch/sync, source=ENV and target=ENV; [default target=production] is accepted
# as the no-action target-specific scope. Hooks are allowed only in pure [default].
sync_parse_section_header() {
  local hdr=$1 action="" source="" target="" is_default=0 saw_default=0 tok
  local -a parts=()
  read -r -a parts <<<"$hdr"
  (( ${#parts[@]} > 0 )) || die "empty section header in $CONFIG_FILE"
  for tok in "${parts[@]}"; do
    case "$tok" in
      default)
        (( saw_default == 0 )) || die "duplicate default token in [$hdr]"
        saw_default=1
        ;;
      launch|sync)
        [[ -z "$action" ]] || die "duplicate action in [$hdr]"
        action=$tok
        ;;
      source=*)
        [[ -z "$source" ]] || die "duplicate source in [$hdr]"
        source=${tok#source=}
        sync_env_is_valid "$source" || die "invalid source in [$hdr]: $source"
        ;;
      target=*)
        [[ -z "$target" ]] || die "duplicate target in [$hdr]"
        target=${tok#target=}
        sync_env_is_valid "$target" || die "invalid target in [$hdr]: $target"
        ;;
      *) die "invalid section token '$tok' in [$hdr]" ;;
    esac
  done
  if (( saw_default )) && [[ -z "$action" && -z "$source" && -z "$target" ]]; then
    is_default=1
  fi
  CFG_ACTION+=("$action")
  CFG_SOURCE+=("$source")
  CFG_TARGET+=("$target")
  CFG_IS_DEFAULT+=("$is_default")
  CFG_FILES_INCLUDE+=("")
  CFG_FILES_EXCLUDE+=("")
  CFG_DB_TABLES_INCLUDE+=("")
  CFG_DB_TABLES_EXCLUDE+=("")
  CFG_BEFORE_MIGRATION+=("")
  CFG_AFTER_MIGRATION+=("")
  CFG_SECTIONS=$((CFG_SECTIONS + 1))
}

# sync_assign_config_key SECTION KEY VALUE
# Validate VALUE tokens and append them (newline-separated) to the matching
# CFG_<KEY>[SECTION] array. Keys are whitelisted; mixed include/exclude is checked
# after the whole file is parsed. Hook keys are rejected outside pure [default].
sync_assign_config_key() {
  local section=$1 key=$2 value=$3
  local -a tokens=() line_tokens=()
  local line tok arrname="CFG_$key" existing="" joined=""
  local -n arr="$arrname"
  case "$key" in
    FILES_INCLUDE|FILES_EXCLUDE|DB_TABLES_INCLUDE|DB_TABLES_EXCLUDE) ;;
    BEFORE_MIGRATION|AFTER_MIGRATION)
      [[ "${CFG_IS_DEFAULT[$section]}" == 1 ]] || die "$key is only valid in the [default] section"
      ;;
    *) die "unsupported config key '$key' in $CONFIG_FILE" ;;
  esac
  while IFS= read -r line; do
    line=${line#"${line%%[![:space:]]*}"}
    line=${line%"${line##*[![:space:]]}"}
    [[ -n "$line" && "$line" != \#* ]] || continue
    read -r -a line_tokens <<<"$line"
    for tok in "${line_tokens[@]}"; do tokens+=("$tok"); done
  done <<<"$value"
  (( ${#tokens[@]} > 0 )) || die "empty value for $key in $CONFIG_FILE"
  case "$key" in
    BEFORE_MIGRATION|AFTER_MIGRATION)
      (( ${#tokens[@]} == 1 )) || die "$key accepts exactly one script path"
      [[ -z "${arr[$section]:-}" ]] || die "$key may only be configured once in [default]"
      ;;
  esac
  for tok in "${tokens[@]}"; do
    case "$key" in
      FILES_INCLUDE|FILES_EXCLUDE)
        [[ "$tok" != /* ]] || die "$key pattern must be relative to public_html: $tok"
        [[ "/$tok/" != *"/../"* ]] || die "$key pattern must not contain ..: $tok"
        ;;
      DB_TABLES_INCLUDE|DB_TABLES_EXCLUDE)
        [[ "$tok" =~ ^[A-Za-z0-9_.*?-]+$ ]] || die "invalid table pattern for $key: $tok"
        ;;
      BEFORE_MIGRATION|AFTER_MIGRATION)
        [[ "$tok" =~ ^/[A-Za-z0-9._/-]+$ && "$tok" != *"/../"* ]] || die "hook path must be an absolute path without ..: $tok"
        ;;
    esac
    joined+="${joined:+$'\n'}$tok"
  done
  existing=${arr[$section]:-}
  if [[ -n "$existing" ]]; then arr[$section]="$existing"$'\n'"$joined"; else arr[$section]="$joined"; fi
}

# sync_load_site_config
# Optional /etc/lyquix/site-sync.env override file. If absent, rules default to
# all tables/public_html and no hooks. If present it must be a regular root-owned
# 0600/0400 file parsed as INI-like sections, never sourced. Rejects unknown
# sections/keys, invalid patterns, hooks outside [default], and any config that
# mixes include and exclude rules for the same category.
sync_load_site_config() {
  local line trimmed key value quote="" pending_key="" pending_val="" section=-1 idx
  local has_fi=0 has_fe=0 has_di=0 has_de=0
  CFG_SECTIONS=0
  CFG_ACTION=(); CFG_SOURCE=(); CFG_TARGET=(); CFG_IS_DEFAULT=()
  CFG_FILES_INCLUDE=(); CFG_FILES_EXCLUDE=(); CFG_DB_TABLES_INCLUDE=(); CFG_DB_TABLES_EXCLUDE=()
  CFG_BEFORE_MIGRATION=(); CFG_AFTER_MIGRATION=()
  if [[ ! -e "$CONFIG_FILE" && ! -L "$CONFIG_FILE" ]]; then
    return 0
  fi
  [[ -f "$CONFIG_FILE" && ! -L "$CONFIG_FILE" ]] || die "$CONFIG_FILE must be a regular file (not a symlink)"
  local meta expected mode
  meta=$(stat -c '%U:%G %a' "$CONFIG_FILE" 2>/dev/null) || die "cannot inspect $CONFIG_FILE"
  expected="root:root"
  [[ ${EUID:-$(id -u)} -eq 0 ]] || expected="$(id -un):$(id -gn)"
  mode=${meta##* }
  [[ "${meta% *}" == "$expected" ]] || die "$CONFIG_FILE must be owned by $expected"
  [[ "$mode" == 600 || "$mode" == 400 ]] || die "$CONFIG_FILE must be mode 0600 or 0400"

  while IFS= read -r line || [[ -n "$line" ]]; do
    line=${line%$'
'}
    if [[ -n "$pending_key" ]]; then
      pending_val+=$'\n'"$line"
      if [[ "$line" =~ [[:space:]]*$ ]]; then
        trimmed=${line%"${line##*[![:space:]]}"}
      else
        trimmed=$line
      fi
      if [[ "$trimmed" == *"$quote" ]]; then
        pending_val=${pending_val%"$quote"}
        sync_assign_config_key "$section" "$pending_key" "$pending_val"
        pending_key=""
        pending_val=""
      fi
      continue
    fi
    trimmed=${line#"${line%%[![:space:]]*}"}
    trimmed=${trimmed%"${trimmed##*[![:space:]]}"}
    [[ -z "$trimmed" || "$trimmed" == \#* ]] && continue
    if [[ "$trimmed" =~ ^\[(.*)\]$ ]]; then
      sync_parse_section_header "${BASH_REMATCH[1]}"
      section=$((CFG_SECTIONS - 1))
      continue
    fi
    (( section >= 0 )) || die "config key outside a section in $CONFIG_FILE"
    [[ "$trimmed" == *=* ]] || die "invalid config line in $CONFIG_FILE: $trimmed"
    key=${trimmed%%=*}
    key=${key%"${key##*[![:space:]]}"}
    value=${trimmed#*=}
    value=${value#"${value%%[![:space:]]*}"}
    local first=${value:0:1}
    if [[ "$first" == '"' || "$first" == "'" ]]; then
      quote=$first
      value=${value:1}
      if [[ "$value" == *"$quote"* ]]; then
        trimmed=${value%"${value##*[![:space:]]}"}
        [[ "$trimmed" == *"$quote" ]] || die "stray quote in $key in $CONFIG_FILE"
        value=${trimmed%"$quote"}
        [[ "$value" != *"$quote"* ]] || die "stray quote in $key in $CONFIG_FILE"
      else
        pending_key=$key
        pending_val=$value
        continue
      fi
    fi
    value=${value%"${value##*[![:space:]]}"}
    sync_assign_config_key "$section" "$key" "$value"
  done <"$CONFIG_FILE"
  [[ -z "$pending_key" ]] || die "unterminated quoted value for $pending_key in $CONFIG_FILE"

  for ((idx = 0; idx < CFG_SECTIONS; idx++)); do
    [[ -n "${CFG_FILES_INCLUDE[$idx]}" ]] && has_fi=1
    [[ -n "${CFG_FILES_EXCLUDE[$idx]}" ]] && has_fe=1
    [[ -n "${CFG_DB_TABLES_INCLUDE[$idx]}" ]] && has_di=1
    [[ -n "${CFG_DB_TABLES_EXCLUDE[$idx]}" ]] && has_de=1
  done
  if (( has_fi && has_fe )); then die "$CONFIG_FILE cannot contain both FILES_INCLUDE and FILES_EXCLUDE rules"; fi
  if (( has_di && has_de )); then die "$CONFIG_FILE cannot contain both DB_TABLES_INCLUDE and DB_TABLES_EXCLUDE rules"; fi
}

# sync_merge_rule_list SECTION ARRAY_NAME DEST_ARRAY_NAME
# Append every newline-separated token of ARRAY_NAME[SECTION] to the named global
# destination array. Used while resolving all sections matching this operation.
sync_merge_rule_list() {
  local section=$1 src_name=$2 dest_name=$3 line
  local -n src="$src_name"
  local -n dest="$dest_name"
  [[ -n "${src[$section]:-}" ]] || return 0
  while IFS= read -r line; do
    [[ -n "$line" ]] && dest+=("$line")
  done <<<"${src[$section]}"
}

# sync_resolve_site_config
# Walk every parsed section whose action/source/target filters all match the
# current operation. Matching file rules, table rules and hooks are cumulative
# (union). Include and exclude were already prevented from coexisting globally.
# Hooks are read only from pure [default] sections.
sync_resolve_site_config() {
  local i
  EFFECTIVE_FILES_MODE="all"
  EFFECTIVE_DB_MODE="all"
  EFFECTIVE_FILES_PATTERNS=()
  EFFECTIVE_DB_PATTERNS=()
  EFFECTIVE_BEFORE=()
  EFFECTIVE_AFTER=()
  for ((i = 0; i < CFG_SECTIONS; i++)); do
    [[ -z "${CFG_ACTION[$i]}" || "${CFG_ACTION[$i]}" == "$OP" ]] || continue
    [[ -z "${CFG_SOURCE[$i]}" || "${CFG_SOURCE[$i]}" == "$SOURCE_ENV" ]] || continue
    [[ -z "${CFG_TARGET[$i]}" || "${CFG_TARGET[$i]}" == "$TARGET_ENV" ]] || continue
    if [[ -n "${CFG_FILES_INCLUDE[$i]}" ]]; then
      EFFECTIVE_FILES_MODE="include"
      sync_merge_rule_list "$i" CFG_FILES_INCLUDE EFFECTIVE_FILES_PATTERNS
    elif [[ -n "${CFG_FILES_EXCLUDE[$i]}" ]]; then
      EFFECTIVE_FILES_MODE="exclude"
      sync_merge_rule_list "$i" CFG_FILES_EXCLUDE EFFECTIVE_FILES_PATTERNS
    fi
    if [[ -n "${CFG_DB_TABLES_INCLUDE[$i]}" ]]; then
      EFFECTIVE_DB_MODE="include"
      sync_merge_rule_list "$i" CFG_DB_TABLES_INCLUDE EFFECTIVE_DB_PATTERNS
    elif [[ -n "${CFG_DB_TABLES_EXCLUDE[$i]}" ]]; then
      EFFECTIVE_DB_MODE="exclude"
      sync_merge_rule_list "$i" CFG_DB_TABLES_EXCLUDE EFFECTIVE_DB_PATTERNS
    fi
    if [[ "${CFG_IS_DEFAULT[$i]}" == 1 ]]; then
      sync_merge_rule_list "$i" CFG_BEFORE_MIGRATION EFFECTIVE_BEFORE
      sync_merge_rule_list "$i" CFG_AFTER_MIGRATION EFFECTIVE_AFTER
    fi
  done
}

# sync_validate_hook_scripts
# Every effective BEFORE_MIGRATION/AFTER_MIGRATION script must be an absolute
# path to a root-owned (or current user in unprivileged tests) regular executable
# file that is a symlink-free and not group/world writable.
sync_validate_hook_scripts() {
  local hook owner group perm expected expected_group
  expected="root"; expected_group="root"
  [[ ${EUID:-$(id -u)} -eq 0 ]] || { expected="$(id -un)"; expected_group="$(id -gn)"; }
  for hook in "${EFFECTIVE_BEFORE[@]}" "${EFFECTIVE_AFTER[@]}"; do
    [[ -f "$hook" && ! -L "$hook" ]] || die "hook script is not a regular non-symlink file: $hook"
    owner=$(stat -c '%U' "$hook") || die "cannot stat hook: $hook"
    group=$(stat -c '%G' "$hook") || die "cannot stat hook: $hook"
    perm=$(stat -c '%a' "$hook") || die "cannot stat hook: $hook"
    [[ "$owner" == "$expected" && "$group" == "$expected_group" ]] || die "hook $hook must be owned by $expected:$expected_group"
    (( (8#$perm & 8#022) == 0 && (8#$perm & 8#100) != 0 )) || die "hook $hook must be executable and not group/world writable"
  done
}
