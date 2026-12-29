#!/usr/bin/env bash
# shellcheck shell=bash
# Version: 6.0.0
# Unmanaged configuration report for site migration. Sourced, never executed.
#
# Lists what the Lyquix setup does not own, so the operator can copy it by hand. Discovery is read-only and
# best-effort (missing directories and tools are skipped); only the report and optional log are written.

# Entry-point guard: executable entry points set LYQUIX_ENTRYPOINT=1 before sourcing libraries.
if [[ "${BASH_SOURCE[0]}" == "$0" || "${LYQUIX_ENTRYPOINT:-}" != 1 ]]; then
  echo "ERROR: ${BASH_SOURCE[0]##*/} is a library and must be sourced from a Lyquix entry point" >&2
  exit 1
fi

_MIGRATE_REPORT_DIR=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
if ! declare -F log_msg >/dev/null 2>&1; then
  # shellcheck source=../shared/common.sh
  . "$_MIGRATE_REPORT_DIR/../shared/common.sh"
fi
if ! declare -F merge_template_file >/dev/null 2>&1; then
  # shellcheck source=../shared/merge.sh
  . "$_MIGRATE_REPORT_DIR/../shared/merge.sh"
fi
if ! declare -F packages_required >/dev/null 2>&1; then
  # shellcheck source=../setup/packages.sh
  . "$_MIGRATE_REPORT_DIR/../setup/packages.sh"
fi
if ! declare -p APACHE_MODULES_ENABLE >/dev/null 2>&1; then
  # shellcheck source=../setup/apache.sh
  . "$_MIGRATE_REPORT_DIR/../setup/apache.sh"
fi

# Filter stdin, replacing values that look like secrets with <redacted>.
_migrate_report_redact_stream() {
  local name="(PASSWORD|SECRET|TOKEN|KEY|PASS|PWD)[A-Za-z0-9_]*"
  # Quoted strings with backslash escapes, as in shell double quotes and PHP literals.
  local dq='"(\\.|[^"\\])*"' cq="'(\\\\.|[^'\\\\])*'"
  # One shell word, including quoted parts that contain spaces and escaped characters.
  local part="'[^']*'|$dq|\\\\.|[^[:space:]'\"\\\\]"
  local word="($part)+"
  # A user name given to -u, which may be partly or fully quoted.
  local user="('[^':]*'|\"(\\\\.|[^\"\\\\:])*\"|\\\\.|[^[:space:]:'\"\\\\])+"
  local flag="(^|[[:space:]])(-u|--user)[[:space:]=]*"
  sed -E \
    -e "s/(define[[:space:]]*\([[:space:]]*[\"'][A-Za-z0-9_]*(PASSWORD|SECRET|TOKEN|KEY|PASS|PWD|SALT)[A-Za-z0-9_]*[\"'][[:space:]]*,[[:space:]]*)($dq|$cq|[^),]+)/\1<redacted>/Ig" \
    -e "s/($name[\"']?[[:space:]]*(=>|=|:)[[:space:]]*)($dq|$cq)/\1<redacted>/Ig" \
    -e "s/($name[[:space:]]*[=:][[:space:]]*)[^[:space:]]+/\1<redacted>/Ig" \
    -e "s/(SetEnv[[:space:]]+[A-Za-z0-9_]*$name[[:space:]]+)[^[:space:]]+/\1<redacted>/Ig" \
    -e "s/(--(password|pass|secret|token|api-key)[[:space:]]+)$word/\1<redacted>/Ig" \
    -e "s/(Authorization:[[:space:]]*)[^\"']+/\1<redacted>/Ig" \
    -e "s/(Bearer[[:space:]]+)[^[:space:]\"'<]+/\1<redacted>/Ig" \
    -e "s#(://[^/[:space:]:@]+:)[^/[:space:]@]+@#\1<redacted>@#g" \
    -e "s/([?&](t|sig|auth)=)[^&[:space:]\"']+/\1<redacted>/g" \
    -e "/(mysql|mariadb)/ s/((^|[[:space:]])-p)$word/\1<redacted>/g" \
    -e "/redis-cli/ s/((^|[[:space:]])-a[[:space:]]*)$word/\1<redacted>/g" \
    -e "s/(sshpass([[:space:]]+-[veP])*[[:space:]]+-p[[:space:]]*)$word/\1<redacted>/g" \
    -e "s/($flag\"(\\\\.|[^\"\\\\:])*:)(\\\\.|[^\"\\\\])*\"($part)*/\1<redacted>\"/g" \
    -e "s/($flag'[^':]*:)[^']*'($part)*/\1<redacted>'/g" \
    -e "s/($flag$user:)$word/\1<redacted>/g"
}

# Redact secret-looking values from one report line.
migrate_report_redact() { # LINE
  printf '%s\n' "$1" | _migrate_report_redact_stream
}

# List manually installed packages that are not part of the baseline or required sets.
migrate_report_package_diff() { # MANUAL_FILE BASELINE_FILE REQUIRED_FILE
  LC_ALL=C comm -23 \
    <(LC_ALL=C comm -23 <(LC_ALL=C sort -u "$1") <(LC_ALL=C sort -u "$2")) \
    <(LC_ALL=C sort -u "$3")
}

# Sets the feature choices recorded on this host. Call from a subshell.
_migrate_report_load_options() {
  local file=${MIGRATE_SETUP_ENV_FILE:-/etc/lyquix/setup.env}
  if [[ -f "$file" ]] && . "$_MIGRATE_REPORT_DIR/../shared/setupenv.sh" && setup_env_read "$file"; then
    return 0
  fi
  if [[ -f "${TAILNET_ENV_FILE:-/etc/lyquix/tailnet.env}" ]]; then USE_TAILNET=1; fi
}

# Prints the packages the setup installs on this host.
_migrate_report_required_packages() (
  _migrate_report_load_options
  packages_required || exit 1
  # Installed by firewall.sh, outside packages.sh.
  printf 'iptables-persistent\nnetfilter-persistent\n'
)

# Approximates a fresh server install when the installer package list is absent: Ubuntu seed metapackages with
# their dependencies, plus packages of base system priority.
_migrate_report_seed_baseline() {
  local apt_cache=${MIGRATE_APT_CACHE_BIN:-apt-cache} seed
  for seed in ubuntu-minimal ubuntu-standard ubuntu-server-minimal ubuntu-server ubuntu-wsl cloud-init; do
    printf '%s\n' "$seed"
    "$apt_cache" depends "$seed" 2>/dev/null | sed -nE 's/^[ |]*(Pre-Depends|Depends|Recommends): ([^<]+)$/\2/p'
  done
  "${MIGRATE_DPKG_QUERY_BIN:-dpkg-query}" -W -f='${Priority} ${Package}\n' 2>/dev/null |
    awk '$1 ~ /^(required|important|standard)$/ { print $2 }'
}

# Report installed packages outside the setup baseline and required package sets.
migrate_report_packages() {
  local manual base required
  local apt_mark=${MIGRATE_APT_MARK_BIN:-apt-mark}
  local status=${MIGRATE_INITIAL_STATUS_FILE:-/var/log/installer/initial-status.gz}
  manual=$(mktemp) || return 1
  base=$(mktemp) || { rm -f "$manual"; return 1; }
  required=$(mktemp) || { rm -f "$manual" "$base"; return 1; }
  if command -v "$apt_mark" >/dev/null 2>&1; then
    "$apt_mark" showmanual >"$manual" 2>/dev/null || printf '(package list unavailable)\n'
  else
    "${MIGRATE_DPKG_QUERY_BIN:-dpkg-query}" -W -f='${Package}\n' >"$manual" 2>/dev/null \
      || printf '(package list unavailable)\n'
  fi
  if [[ -r "$status" ]]; then
    if [[ "$status" == *.gz ]]; then
      gzip -dc "$status" | sed -n 's/^Package: //p' >"$base"
    else
      sed -n 's/^Package: //p' "$status" >"$base"
    fi
  else
    printf '(installer package list unavailable, baseline derived from Ubuntu server metapackages and priorities)\n'
    _migrate_report_seed_baseline >"$base"
  fi
  _migrate_report_required_packages >"$required" || printf '(setup package list unavailable)\n'
  # Kernel and boot loader packages depend on the hosting platform.
  migrate_report_package_diff "$manual" "$base" "$required" |
    grep -vE '^(linux-(generic|virtual|aws|azure|gcp|kvm|image-|headers-|modules-)|grub-|shim-signed$)' || true
  rm -f "$manual" "$base" "$required"
}

# Prints enabled module/conf names that are neither expected nor enabled by a stock Ubuntu Apache.
migrate_report_enabled_extras() { # ENABLED_DIR EXPECTED_LIST_FILE
  local dir=$1 expected=$2 entry name
  local standard=" access_compat alias auth_basic authn_core authn_file authz_core authz_host authz_user autoindex deflate dir env filter mime mpm_event negotiation proxy reqtimeout setenvif socache_shmcb status unique_id localized-error-pages security "
  for entry in "$dir"/*; do
    [[ -e "$entry" || -L "$entry" ]] || continue
    name=${entry##*/}
    name=${name%.load}
    name=${name%.conf}
    [[ "$standard" != *" $name "* ]] || continue
    grep -qxF -- "$name" "$expected" 2>/dev/null || printf '%s\n' "$name"
  done | LC_ALL=C sort -u
}

# Print redacted extra lines that a managed file has beyond its template.
migrate_report_extra_lines() { # PATH EXPECTED_FILE [TRUSTED_REGEX]
  local path=$1 expected=$2 trusted=${3:-} tmp rc=0
  [[ -f "$path" && -f "$expected" ]] || return 0
  tmp=$(umask 077; mktemp -d) || return 1
  if merge_template_file "$expected" "$path" "$tmp/out" "$tmp/extras" "$trusted"; then
    _diff_redact_file "$tmp/extras" | _migrate_report_redact_stream
  else
    rc=1
  fi
  rm -rf "$tmp"
  return "$rc"
}

# Prints enabled vhost basenames that belong to a discovered standard site.
_migrate_report_standard_vhosts() (
  # shellcheck source=../setup/sites.sh
  . "$_MIGRATE_REPORT_DIR/../setup/sites.sh" &&
    _sites_scan_vhosts >/dev/null &&
    sites_discover >/dev/null &&
    sites_certbot_ssl_vhosts >/dev/null || exit 1
  for key in "${!SITE_ENV_VHOST[@]}"; do
    basename -- "${SITE_ENV_VHOST[$key]}"
    basename -- "${SITE_ENV_VHOST_TARGET[$key]:-${SITE_ENV_VHOST[$key]}}"
  done
  for key in "${SITES_SSL_VHOSTS[@]}"; do basename -- "$key"; done
)

# Report enabled Apache vhosts that the setup does not manage.
migrate_report_vhosts() {
  local dir=${SITES_ENABLED_DIR:-/etc/apache2/sites-enabled} expected="" file
  if [[ "${MIGRATE_SKIP_APACHE_DISCOVERY:-0}" == 1 ]] || ! expected=$(_migrate_report_standard_vhosts); then
    printf '(site discovery unavailable, all enabled vhosts are listed)\n'
    expected=""
  fi
  for file in "$dir"/*.conf; do
    [[ -e "$file" || -L "$file" ]] || continue
    grep -qxF -- "${file##*/}" <<<"$expected" || printf '%s\n' "$file"
  done
}

# Prints the indented "Extra lines in" blocks of the update dry run output.
_migrate_report_dryrun_extras() {
  local file=${MIGRATE_UPDATE_DRYRUN_OUTPUT:-} tmp
  if [[ -z "$file" || ! -r "$file" ]]; then
    printf '(no update dry run output, extra lines in managed files are reported by the site-update.sh dry run)\n'
    return 0
  fi
  tmp=$(umask 077; mktemp) || return 1
  awk '/^Extra lines in / { block = 1; print; next }
    block && /^[[:space:]]+[^[:space:]]/ { print; next }
    { block = 0 }' "$file" >"$tmp"
  _diff_redact_file "$tmp"
  rm -f "$tmp"
}

# Report Apache modules, configs and directives not owned by the setup.
migrate_report_apache() {
  local expected module name file
  local mods_dir=${APACHE_MODS_ENABLED:-/etc/apache2/mods-enabled}
  local conf_dir=${APACHE_CONF_ENABLED:-/etc/apache2/conf-enabled}
  local available_dir=${APACHE_CONF_AVAILABLE:-/etc/apache2/conf-available}
  expected=$(mktemp) || return 1

  for module in "${APACHE_MODULES_ENABLE[@]}"; do
    [[ " ${APACHE_MODULES_DISABLE[*]} " == *" $module "* ]] || printf '%s\n' "$module"
  done >"$expected"
  printf 'Extra enabled modules:\n'
  migrate_report_enabled_extras "$mods_dir" "$expected"

  printf '%s\n' lyquix "php${PHP_VERSION:-8.3}-fpm" security charset javascript-common \
    other-vhosts-access-log serve-cgi-bin >"$expected"
  printf 'Extra enabled confs:\n'
  migrate_report_enabled_extras "$conf_dir" "$expected"
  rm -f "$expected"

  printf 'Extra conf-available files:\n'
  for file in "$available_dir"/*; do
    [[ -e "$file" || -L "$file" ]] || continue
    name=${file##*/}
    case "$name" in
    lyquix.conf | security.conf | charset.conf | javascript-common.conf | other-vhosts-access-log.conf | \
      serve-cgi-bin.conf | localized-error-pages.conf | php*-fpm.conf | maintenance.conf | maintenance.conf.disabled) ;;
    *) printf '%s\n' "$file" ;;
    esac
  done

  printf 'Extra vhosts:\n'
  migrate_report_vhosts
}

# Report extra PHP configs, pools and modules outside the managed PHP setup.
migrate_report_php_files() {
  local dir=${MIGRATE_PHP_CONF_DIR:-/etc/php/${PHP_VERSION:-8.3}/fpm/conf.d}
  local pool_dir=${MIGRATE_PHP_POOL_DIR:-/etc/php/${PHP_VERSION:-8.3}/fpm/pool.d}
  local file target module mods_dir
  # Modules enabled by the setup's PHP packages and their dependencies.
  local expected=" apcu bcmath calendar ctype curl dom exif ffi fileinfo ftp gd gettext iconv igbinary imagick intl mbstring memcached msgpack mysqli mysqlnd opcache pdo pdo_mysql phar posix readline redis shmop simplexml soap sockets sysvmsg sysvsem sysvshm tokenizer xml xmlreader xmlwriter xsl zip "
  mods_dir=$(readlink -f -- "$dir/../../mods-available" 2>/dev/null) || mods_dir=""
  for file in "$dir"/*; do
    if [[ -L "$file" ]]; then
      target=$(readlink -f -- "$file" 2>/dev/null) || target=""
      module=${target##*/}
      module=${module%.ini}
      [[ "$target" == "$mods_dir/$module.ini" && -f "$target" && "$expected" == *" $module "* ]] && continue
    else
      [[ -f "$file" ]] || continue
      case "${file##*/}" in 99-lyquix.ini | 99-lyquix-opcache.ini) continue ;; esac
    fi
    printf '%s\n' "$file"
  done
  _migrate_report_unlisted "$pool_dir" www.conf
}

# Prints the rules and chain policies of an iptables-save file that are not in the reference rules file. Chains
# that Tailscale and fail2ban maintain themselves are ignored.
_migrate_report_rule_diff() { # REFERENCE CANDIDATE
  awk '
    function norm(line,    tok, group, n, count, i, j, tmp, out) {
      sub(/RELATED,ESTABLISHED/, "ESTABLISHED,RELATED", line)
      n = split(line, tok, " ")
      count = 0
      for (i = 1; i <= n; i++) {
        if (tok[i] ~ /^--?[A-Za-z]/ && !(count && group[count] == "!")) group[++count] = tok[i]
        else if (tok[i] == "!" || !count) group[++count] = tok[i]
        else if (group[count] == "!") group[count] = "! " tok[i]
        else group[count] = group[count] " " tok[i]
      }
      for (i = 2; i <= count; i++) {
        tmp = group[i]
        for (j = i - 1; j >= 1 && group[j] > tmp; j--) group[j + 1] = group[j]
        group[j + 1] = tmp
      }
      out = ""
      for (i = 1; i <= count; i++)
        if (group[i] !~ /^-m (tcp|udp|conntrack|icmp|icmp6)$/) out = out " " group[i]
      return out
    }
    /^\*/ { table = substr($0, 2); next }
    FILENAME == ARGV[1] {
      if (/^:/) reference[table, substr($1, 2) " " $2] = 1
      else if (/^-A /) reference[table, norm($0)] = 1
      next
    }
    /^:/ {
      chain = substr($1, 2)
      if (chain ~ /^(ts-|f2b-)/) next
      if (table == "filter" ? !((table, chain " " $2) in reference) : $2 != "ACCEPT")
        print table ": policy " chain " " $2
      next
    }
    /^-A / {
      if ($0 ~ /(^| )(ts-[a-z]+|f2b-[^ ]+)( |$)/) next
      if (!((table, norm($0)) in reference)) print table ": " $0
    }' "$1" "$2"
}

# Lists saved and live firewall rules that the setup would not render.
migrate_report_firewall() (
  _migrate_report_load_options
  # shellcheck source=../setup/firewall.sh
  . "$_MIGRATE_REPORT_DIR/../setup/firewall.sh" || exit 1
  if [[ "${USE_TAILNET:-0}" == 1 ]]; then FIREWALL_MODE=tailnet; else FIREWALL_MODE=public; fi
  FIREWALL_TAILSCALE_UDP=1
  TAILNET_CIDR4="" TAILNET_CIDR6=""
  tmp=$(umask 077; mktemp -d) || exit 1
  trap 'rm -rf "$tmp"' EXIT
  for family in 4 6; do
    cidr=""
    if [[ "$FIREWALL_MODE" == tailnet ]]; then
      firewall_load_env || true
      if [[ "$family" == 4 ]]; then cidr=$TAILNET_CIDR4; else cidr=$TAILNET_CIDR6; fi
    fi
    if ! (firewall_render_rules "$tmp/reference" "$family" "$cidr") 2>/dev/null; then
      printf '(cannot render the setup IPv%s rules, all rules are listed)\n' "$family"
      : >"$tmp/reference"
    fi
    if [[ "$family" == 4 ]]; then
      save=${MIGRATE_IPTABLES_SAVE_BIN:-iptables-save}
    else
      save=${MIGRATE_IP6TABLES_SAVE_BIN:-ip6tables-save}
    fi
    printf 'Saved IPv%s rules not from the setup:\n' "$family"
    if [[ -r "$FIREWALL_RULES_DIR/rules.v$family" ]]; then
      _migrate_report_rule_diff "$tmp/reference" "$FIREWALL_RULES_DIR/rules.v$family"
    else
      printf '(saved rules unavailable)\n'
    fi
    printf 'Live IPv%s rules not from the setup:\n' "$family"
    if "$save" >"$tmp/live" 2>/dev/null; then
      _migrate_report_rule_diff "$tmp/reference" "$tmp/live"
    else
      printf '(live rules unavailable)\n'
    fi
  done
)

# Prints files and links directly in DIR whose names match none of the managed glob patterns.
_migrate_report_unlisted() { # DIR [PATTERN...]
  local dir=$1 file pattern
  shift
  for file in "$dir"/* "$dir"/.[!.]*; do
    [[ -L "$file" || -f "$file" ]] || continue
    for pattern in "$@"; do
      # shellcheck disable=SC2053
      [[ "${file##*/}" != $pattern ]] || continue 2
    done
    printf '%s\n' "$file"
  done
}

# Report unmanaged files in ModSecurity, fail2ban, sshd and MySQL directories.
migrate_report_other_service_files() {
  local mysql_dir=${MIGRATE_MYSQL_ETC_DIR:-/etc/mysql}
  _migrate_report_unlisted "${MODSEC_CONF_DIR:-/etc/modsecurity}" lyquix.conf lyquix-nonprod.conf security2.conf \
    crs-setup.conf owasp-crs-setup.conf modsecurity.conf modsecurity.conf-recommended unicode.mapping '*.orig'
  _migrate_report_unlisted "${MIGRATE_FAIL2BAN_JAIL_DIR:-/etc/fail2ban/jail.d}" lyquix.conf defaults-debian.conf
  _migrate_report_unlisted "${SECURITY_SSHD_DROPIN_DIR:-/etc/ssh/sshd_config.d}" '01-*.conf' 50-cloud-init.conf \
    60-lyquix.conf
  _migrate_report_unlisted "$mysql_dir/conf.d" zz-lyquix.cnf mysqld.cnf mysql.cnf mysqldump.cnf
  _migrate_report_unlisted "$mysql_dir/mysql.conf.d" zz-lyquix.cnf mysqld.cnf mysql.cnf
}

# Report root crontab entries outside the managed block and custom systemd units.
migrate_report_cron_systemd() {
  local systemd_dir=${MIGRATE_SYSTEMD_DIR:-/etc/systemd/system} crontab="" file

  printf 'Root crontab entries outside the managed block:\n'
  if [[ -n "${MIGRATE_CRONTAB_FILE:-}" ]]; then
    if [[ -r "$MIGRATE_CRONTAB_FILE" ]]; then crontab=$(<"$MIGRATE_CRONTAB_FILE"); fi
  else
    crontab=$(crontab -l 2>/dev/null) || crontab=""
  fi
  awk '/^# BEGIN lyquix-lamp managed block/ { managed = 1; next }
    /^# END lyquix-lamp managed block/ { managed = 0; next }
    !managed && !/^[[:space:]]*(#|$)/' <<<"$crontab" | _migrate_report_redact_stream

  printf 'Cron.d files:\n'
  _migrate_report_unlisted "${MIGRATE_CRON_D_DIR:-/etc/cron.d}" .placeholder e2scrub_all php

  printf 'Systemd units and drop-ins:\n'
  [[ -d "$systemd_dir" ]] || return 0
  # Symlinks are unit enablement and masks; snap units are generated by snapd.
  find "$systemd_dir" -type f ! -name 'snap.*' ! -name 'snap-*' \
    ! -path "$systemd_dir/apache2.service.d/override.conf" \
    ! -path "$systemd_dir/mysql.service.d/override.conf" 2>/dev/null | LC_ALL=C sort
}

# Report PHP files using short open tags, which the target's managed PHP configuration disables.
migrate_report_php_short_tags() {
  local root=${SITES_WEB_ROOT:-/srv/www} file count=0
  while IFS= read -r file; do
    [[ -n "$file" ]] || continue
    printf '%s\n' "$file"
    count=$((count + 1))
  done < <(short_open_tag_scan "$root")
  (( count > 0 )) || printf '(none)\n'
}

# Report unexpected files under /etc/lyquix and unmanaged local scripts.
migrate_report_other_files() {
  local etc_dir=${MIGRATE_LYQUIX_ETC_DIR:-/etc/lyquix} entry dir

  printf 'Unexpected files under %s:\n' "$etc_dir"
  for entry in "$etc_dir"/* "$etc_dir"/.[!.]*; do
    [[ -e "$entry" || -L "$entry" ]] || continue
    case "${entry##*/}" in
    setup.env | features.env | tailnet.env | wpcli.env | maintenance.html | site-sync.env | site-auth) ;;
    *) printf '%s\n' "$entry" ;;
    esac
  done

  printf 'Local commands:\n'
  for dir in "${MIGRATE_LOCAL_BIN_DIR:-/usr/local/bin}" "${MIGRATE_LOCAL_SBIN_DIR:-/usr/local/sbin}"; do
    _migrate_report_unlisted "$dir" site-update.sh site-setup.sh secrets-update.sh file-permissions.sh \
      daily-backup.sh certbot-renew.sh apache-bad-bot-blocker.sh site-sync.sh wp-cron.sh site-migrate.sh \
      ssh-gateway.sh wp
  done
}

# Print a report section title and run its collector function.
_migrate_report_section() { # TITLE FUNCTION
  printf '\n== %s ==\n' "$1"
  "$2" || printf '(section incomplete)\n'
}

# Add the databases that stay behind to a generated report, print them and copy them to the log. Database names are
# not secrets, but MySQL allows any character in them.
migrate_report_append_databases() { # OUTFILE LOGFILE NAME...
  local out=$1 log=$2 text
  shift 2
  (( $# > 0 )) || return 0
  [[ -f "$out" && ! -L "$out" && ! -L "$log" ]] || { log_error "unsafe report or log path"; return 1; }
  text=$(printf '\n== Databases that are not migrated ==\n'; printf '%s\n' "${@//[[:cntrl:]]/?}") || return 1
  printf '\n%s\n' "$text" >>"$out" && ( umask 077; printf '\n%s\n' "$text" >>"$log" ) || return 1
  printf '%s\n' "$text"
}

# Generate the root-only unmanaged configuration report and optional log.
migrate_report_generate() { # OUTFILE [LOGFILE]
  local out=$1 log=${2:-} tmp
  if [[ -L "$out" || -d "$out" || ( -n "$log" && -L "$log" ) ]]; then
    log_error "migrate_report_generate: unsafe report or log path"
    return 1
  fi
  tmp=$(umask 077; mktemp "$(dirname -- "$out")/.report.XXXXXX") || return 1
  {
    printf 'Unmanaged configuration report\n'
    printf 'These items are not migrated, review them and copy what is needed manually.\n'
    _migrate_report_section 'Extra packages' migrate_report_packages
    _migrate_report_section 'Apache' migrate_report_apache
    _migrate_report_section 'PHP' migrate_report_php_files
    _migrate_report_section 'ModSecurity, fail2ban, sshd and MySQL files' migrate_report_other_service_files
    _migrate_report_section 'Firewall rules' migrate_report_firewall
    _migrate_report_section 'Cron and systemd' migrate_report_cron_systemd
    _migrate_report_section 'PHP short open tags (disabled on the new server)' migrate_report_php_short_tags
    _migrate_report_section 'Other files' migrate_report_other_files
    _migrate_report_section 'Extra lines in managed configuration' _migrate_report_dryrun_extras
  } | _migrate_report_redact_stream >"$tmp" && chmod 600 "$tmp" && mv -f "$tmp" "$out" || {
    rm -f "$tmp"
    log_error "migrate_report_generate: cannot write $out"
    return 1
  }
  cat -- "$out"
  if [[ -n "$log" ]]; then
    ( umask 077; cat -- "$out" >>"$log" ) || return 1
  fi
}
