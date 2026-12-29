#!/usr/bin/env bash
# shellcheck shell=bash
# Version: 6.0.0

# =============================================================================
# common.sh - shared shell library for the Lyquix Ubuntu LAMP tooling.
#
# This file is sourced, never executed. It only defines variables and functions,
# so sourcing it has no side effects on the host. It is installed as
# /usr/local/lib/lyquix/shared/common.sh (root:root 0644) and sourced by:
#   - the versioned installer (scripts/lib/<version>/setup/main.sh), run by
#     lamp-ubuntu.sh from the newest tagged release archive it downloads;
#   - the installed helpers under /usr/local/sbin (site setup, secrets, permissions,
#     backup, certificate renewal, bad-bot, WP-Cron and site update) through $LIB_DIR.
#
# Main responsibilities:
#   - logging, fatal errors and the ERR trap used by the installer;
#   - interactive prompts and strict input validators (domains, database
#     identifiers, passwords, tailnet hostnames, CIDRs);
#   - quoting/escaping for SQL, MySQL option files and PHP literals;
#   - MySQL sizing and credential/config-file handling with strict ownership
#     and symlink checks;
#   - secret generation/encryption, template rendering and verified downloads;
#   - site file installation, ownership restoration and log permissions;
#   - the root crontab managed block.
#
# Conventions: helpers that produce a value print it on stdout; helpers that
# report success return 0/1 and log through log_error. The installer and most
# callers run under `set -Eeuo pipefail`, so a failed command normally aborts the
# run instead of being silently ignored.
# =============================================================================

# Entry-point guard: executable entry points set LYQUIX_ENTRYPOINT=1 before sourcing libraries.
if [[ "${BASH_SOURCE[0]}" == "$0" || "${LYQUIX_ENTRYPOINT:-}" != 1 ]]; then
  echo "ERROR: ${BASH_SOURCE[0]##*/} is a library and must be sourced from a Lyquix entry point" >&2
  exit 1
fi

# --- Logging, errors and privilege checks ---

# log_msg MESSAGE...
# Print MESSAGE to stdout and, when LOG_FILE is non-empty, append the
# same text prefixed with an ISO-8601 timestamp to that file. The caller is
# responsible for creating the log file and its directory. Returns the status
# of the log append (normally 0); a write error is propagated rather than hidden.
log_msg() {
  printf '%s\n' "$*"
  if [[ -n "${LOG_FILE:-}" ]]; then printf '%s %s\n' "$(date -Iseconds)" "$*" >>"$LOG_FILE"; fi
}

# log_error MESSAGE...
# Print "ERROR: MESSAGE" to stderr and mirror it (timestamped) to
# LOG_FILE when configured. Used both for fatal problems (through die)
# and for problems a caller handles itself. Normally returns 0.
log_error() {
  printf 'ERROR: %s\n' "$*" >&2
  if [[ -n "${LOG_FILE:-}" ]]; then printf '%s ERROR: %s\n' "$(date -Iseconds)" "$*" >>"$LOG_FILE"; fi
}

# die MESSAGE...
# Log MESSAGE as an error and terminate the whole installer with status 1.
# Callers pass a message that names the failed operation; destructive helpers
# are expected to have restored their previous state before calling die.
die() { log_error "$*"; exit 1; }
# trap_err
# ERR trap installed by the top-level installer (trap trap_err ERR). Captures $?
# first, because every following command would overwrite it, then reports the
# source file and line of the failing command (BASH_SOURCE[1] and
# BASH_LINENO[0] skip this handler itself) and exits with the original status.
# Under `set -E` the trap also fires for failures inside functions and
# subshells, so no step can fail silently.
trap_err() { local rc=$?; log_error "failed at ${BASH_SOURCE[1]:-unknown}:${BASH_LINENO[0]} (exit $rc)"; exit "$rc"; }
# log_separator
# Print the 80-character "=" rule used by the block-oriented maintenance logs
# (daily-backup and certbot-renew). Keeping it here means both tools, and any
# future block logger, produce the same visual separator.
log_separator() { printf '=%.0s' {1..80}; }

# require_root
# Abort unless the effective UID is 0. EUID is used when available and id -u is
# the fallback. Most helpers write under /etc, /root or /srv, so running them
# unprivileged must fail before anything is attempted.
require_root() { [[ "${EUID:-$(id -u)}" -eq 0 ]] || die "This script must be run as root"; }

# migrate_lock_active
# Return 0 when the site-migration lock file exists and is held by an active
# flock (MIGRATE_LOCK_FILE, default /run/lock/lyquix-site-migrate.lock). Return
# 1 when the file is absent or unheld. If flock is unavailable, an existing lock
# file is treated as active so sync/update refuse conservatively.
migrate_lock_active() {
  local lock=${MIGRATE_LOCK_FILE:-/run/lock/lyquix-site-migrate.lock}
  [[ -e "$lock" || -L "$lock" ]] || return 1
  command -v flock >/dev/null 2>&1 || return 0
  ! flock -n "$lock" true 2>/dev/null
}

# --- Interactive prompts and domain validation ---

# ask_nonempty PROMPT VAR
# Prompt until a non-empty answer is entered and store it in the variable named
# by VAR. printf -v is used, so the answer is assigned literally (no eval, no
# glob expansion, no word splitting). Reads stdin, so it can be scripted. An
# empty answer is rejected and re-asked; end of input (EOF/Ctrl-D) makes read
# fail, which aborts callers running under errexit.
ask_nonempty() {
  local prompt=$1 var=$2 value
  while :; do read -rp "$prompt" value; [[ -n "$value" ]] && break; printf 'Value may not be empty\n' >&2; done
  printf -v "$var" '%s' "$value"
}

# ask_yes_no PROMPT [DEFAULT]
# Ask a yes/no question and return 0 for yes, 1 for no. DEFAULT is "n" unless
# it starts with y/Y, in which case Enter selects yes; the hint ([y/N] or [Y/n])
# shows the active default. Invalid answers are re-asked. Reads stdin, so tests
# can feed answers on a pipe; EOF aborts callers running under errexit.
ask_yes_no() {
  local prompt=$1 default=${2:-n} answer hint='[y/N]'
  [[ "$default" == [Yy] ]] && hint='[Y/n]'
  while :; do
    read -rp "$prompt $hint " answer; answer=${answer:-$default}
    case "$answer" in [Yy]*) return 0 ;; [Nn]*) return 1 ;; *) printf 'Please answer y or n\n' >&2 ;; esac
  done
}

# ask_valid PROMPT VAR VALIDATOR [ERROR]
# Read a non-empty value, run VALIDATOR (a function taking the value as its
# only argument) and store the value in VAR only after it passes. Invalid input
# prints ERROR (default "Invalid value") and re-asks. This centralizes the
# "prompt until valid" loop used by the domain/database/hostname prompts.
ask_valid() {
  local prompt=$1 var=$2 validator=$3 error=${4:-Invalid value} answer
  while :; do
    ask_nonempty "$prompt" answer
    "$validator" "$answer" && break
    printf '%s\n' "$error" >&2
  done
  printf -v "$var" '%s' "$answer"
}

# ask_password PROMPT VAR
# Read a password twice without echo, then store it in VAR. Rejects empty input,
# characters that cannot be represented safely in SQL/option files (see
# validate_password_chars) and a confirmation mismatch, re-prompting each time.
# The value is never logged, never placed in argv and never written by this
# function; the caller decides where the secret goes. EOF or a read failure
# aborts callers running under errexit.
ask_password() {
  local prompt=$1 var=$2 first second
  while :; do
    read -rsp "$prompt" first; printf '\n'
    read -rsp "Repeat password: " second; printf '\n'
    [[ -n "$first" ]] || { printf 'Password may not be empty\n' >&2; continue; }
    validate_password_chars "$first" || { printf 'Password may not contain a single quote, a backslash, control characters or newlines\n' >&2; continue; }
    [[ "$first" == "$second" ]] || { printf 'Passwords do not match\n' >&2; continue; }
    break
  done
  printf -v "$var" '%s' "$first"
}

# validate_domain NAME
# Return 0 for a lowercase DNS name with at least one dot, labels of 1-63
# characters and a 2-63 letter TLD. The strict lowercase rule keeps the name
# safe as the /srv/www/<domain> directory name and in Apache/MySQL identifiers.
validate_domain() { [[ "$1" =~ ^([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$ ]]; }

# ask_domain PROMPT VAR
# Read a non-empty domain, lower-case it, validate it with validate_domain and
# store it in the variable named by VAR. Invalid input is reported and re-asked,
# so the caller only ever sees a valid lowercase name. Reads stdin.
ask_domain() {
  local prompt=$1 var=$2 entered
  while :; do
    ask_nonempty "$prompt" entered
    entered=${entered,,}
    if validate_domain "$entered"; then break; fi
    printf 'Invalid domain name\n' >&2
  done
  printf -v "$var" '%s' "$entered"
}

# ask_db_identifier PROMPT VAR
# Read a MySQL database name and store it in VAR. Only letters, digits and
# underscores are accepted (max 64), because the name is used as a quoted
# identifier and as part of generated configuration.
ask_db_identifier() {
  ask_valid "$1" "$2" validate_db_identifier 'Use only letters, digits and underscore (max 64 characters)'
}

# ask_db_username PROMPT VAR
# Read a MySQL user name and store it in VAR. The limits mirror MySQL's 32-
# character user name length; quotes and other identifier punctuation are
# rejected here rather than escaped later.
ask_db_username() {
  ask_valid "$1" "$2" validate_db_username 'Use only letters, digits and underscore (max 32 characters)'
}

# validate_table_prefix PREFIX
# Return 0 for a WordPress table prefix made of letters, digits and underscores (1-64 characters). The prefix
# is embedded in wp-config.php and used in SQL table names, so punctuation, quotes and whitespace are rejected.
validate_table_prefix() { [[ "$1" =~ ^[A-Za-z0-9_]{1,64}$ ]]; }

# generate_table_prefix
# Print a random WordPress table prefix in the form wp_<8 hex>_ for a new installation.
generate_table_prefix() {
  local random
  random=$(rand_hex 4) || return 1
  printf 'wp_%s_' "$random"
}

# ask_table_prefix PROMPT VAR [DEFAULT]
# Prompt for a WordPress table prefix, offering DEFAULT (generated when omitted) on Enter and validating the
# chosen value with validate_table_prefix. Stores the accepted prefix in VAR.
ask_table_prefix() {
  local prompt=$1 var=$2 default=${3:-} answer
  [[ -n "$default" ]] || default=$(generate_table_prefix) || die "cannot generate a WordPress table prefix"
  validate_table_prefix "$default" || die "invalid default WordPress table prefix: $default"
  while :; do
    read -rp "$prompt [$default]: " answer || return 1
    answer=${answer:-$default}
    validate_table_prefix "$answer" && break
    printf 'Use only letters, digits and underscores (max 64 characters)\n' >&2
  done
  printf -v "$var" '%s' "$answer"
}

# wp_config_table_prefix FILE
# Print the active $table_prefix value from a WordPress wp-config.php, parsed as data without executing PHP.
# Returns 1 when the file is missing, contains no active valid prefix assignment, or has an invalid value.
wp_config_table_prefix() {
  local file=$1 prefix=""
  [[ -f "$file" && ! -L "$file" && -r "$file" ]] || return 1
  prefix=$(perl - "$file" <<'PERL'
use strict;
use warnings;
my ($file) = @ARGV;
open my $fh, '<', $file or exit 1;
while (my $line = <$fh>) {
  next if $line =~ /^\s*(?:#|\/\/|\*)/;
  if ($line =~ /^\s*\$table_prefix\s*=\s*(['"])([A-Za-z0-9_]{1,64})\1\s*;/) {
    print $2;
    close $fh;
    exit 0;
  }
}
close $fh;
exit 1;
PERL
) || return 1
  validate_table_prefix "$prefix" || return 1
  printf '%s' "$prefix"
}

# check_unique_domains
# Require production, staging and development to be three different names and
# reserve www.<production> (the default production alias) for production. Dies
# on a conflict. Reads the caller's `domains` associative array.
check_unique_domains() {
  local p=${domains[production]} s=${domains[staging]} d=${domains[development]}
  [[ "$p" != "$s" && "$p" != "$d" && "$s" != "$d" ]] \
    || die "production, staging and development domains must all be different"
  [[ "$s" != "www.$p" && "$d" != "www.$p" ]] \
    || die "staging and development domains may not be www.$p (production alias)"
}

# check_unique_db_users
# Reject two environments sharing a MySQL account. Rotation and rollback address
# an account by name, so a shared account would make rolling back one environment
# change the other environment's password too. Dies on a duplicate.
check_unique_db_users() {
  local a b
  for a in "${environments[@]}"; do
    for b in "${environments[@]}"; do
      [[ "$a" < "$b" ]] || continue
      [[ "${dbusers[$a]}" != "${dbusers[$b]}" ]] \
        || die "the $a and $b environments use the same database user, use a different user for each environment"
    done
  done
}

# --- Canonical hostname selection ---

# choose_canonical_host DOMAIN [DEFAULT_CANONICAL]
# Interactively choose which production hostname is canonical and print it
# (without a trailing newline). Only the bare domain or www.<domain> is offered;
# a DEFAULT outside those two spellings is normalized to www.<domain>. The bare
# domain always remains the site directory name (/srv/www/<domain>); only
# redirects and vhost names use the answer. Reads stdin; returns 0.
choose_canonical_host() { # DOMAIN [DEFAULT_CANONICAL]
  local domain=$1 default=${2:-www.$1}
  [[ "$default" == "$domain" || "$default" == "www.$domain" ]] || default="www.$domain"
  if [[ "$default" == "$domain" ]]; then
    if ask_yes_no "Use $domain (bare domain) as the canonical production hostname?" y; then
      printf '%s' "$domain"
    else
      printf 'www.%s' "$domain"
    fi
  else
    if ask_yes_no "Use www.$domain as the canonical production hostname?" y; then
      printf 'www.%s' "$domain"
    else
      printf '%s' "$domain"
    fi
  fi
}

# resolve_canonical_hosts DOMAIN [DEFAULT_CANONICAL]
# Set the globals canonical_host (chosen production hostname) and
# alternate_host (the other spelling). Templates use them for redirects,
# cookies and host detection. Calls choose_canonical_host, so it reads stdin.
resolve_canonical_hosts() { # DOMAIN [DEFAULT_CANONICAL]
  local domain=$1
  canonical_host=$(choose_canonical_host "$domain" "${2:-www.$domain}")
  if [[ "$canonical_host" == www.* ]]; then
    alternate_host=${canonical_host#www.}
  else
    alternate_host=www.$canonical_host
  fi
}

# detect_canonical_host DOMAIN [VHOST_DIR]
# Print the canonical host recorded in an existing production vhost's
# SetEnv WPCONFIG_CANONICAL_HOST, or www.<domain> when the vhost is absent or
# has no valid marker. VHOST_DIR defaults to /etc/apache2/sites-available.
# Only the two accepted spellings are printed, never arbitrary file content.
detect_canonical_host() { # DOMAIN [VHOST_DIR]
  local domain=$1 vhost_dir=${2:-/etc/apache2/sites-available} host
  host=$(awk '$1=="SetEnv" && $2=="WPCONFIG_CANONICAL_HOST" {print $3; exit}' "$vhost_dir/$domain.conf" 2>/dev/null || true)
  if [[ "$host" == "$domain" || "$host" == "www.$domain" ]]; then
    printf '%s' "$host"
  else
    printf 'www.%s' "$domain"
  fi
}

# validate_db_identifier NAME
# MySQL database name: 1-64 characters from [A-Za-z0-9_].
validate_db_identifier() { [[ "$1" =~ ^[A-Za-z0-9_]{1,64}$ ]]; }

# validate_db_username NAME
# MySQL account name: 1-32 characters from [A-Za-z0-9_], matching MySQL's
# account-name length limit.
validate_db_username() { [[ "$1" =~ ^[A-Za-z0-9_]{1,32}$ ]]; }

# validate_password_chars VALUE
# Return 0 when VALUE can be embedded in a single-quoted SQL literal (sql_str)
# and a double-quoted option-file value (cnf_quote). Rejects empty values,
# control characters (including newlines), single quotes and backslashes,
# whose escaping differs between those contexts or depends on NO_BACKSLASH_ESCAPES.
validate_password_chars() { [[ -n "$1" && "$1" != *[[:cntrl:]]* && "$1" != *\'* && "$1" != *\\* ]]; }

# validate_tailnet_hostname LABEL
# One lowercase DNS label (letter/digit at both ends, interior hyphens, max 63
# characters). Tailnet hostnames are single labels rather than FQDNs; the value
# becomes the Tailscale --hostname argument.
validate_tailnet_hostname() { [[ "$1" =~ ^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$ ]]; }

# validate_cidr VALUE FAMILY
# Return 0 when VALUE is a CIDR block of address family FAMILY (4 or 6).
# python3's ipaddress module parses it with strict=False (host bits are
# normalized), rejecting malformed values, bad prefix lengths and a family
# mismatch. Requires python3 and dies when it is missing. Callers must never
# interpolate an unvalidated CIDR into iptables or a firewall file.
validate_cidr() {
  local value=$1 family=$2
  command -v python3 >/dev/null || die "validate_cidr: python3 is required"
  python3 -c '
import ipaddress, sys
value, family = sys.argv[1], int(sys.argv[2])
if "/" not in value: sys.exit(1)
try:
    net = ipaddress.ip_network(value, strict=False)
except ValueError:
    sys.exit(1)
sys.exit(0 if net.version == family else 1)
' "$value" "$family"
}

# --- SQL/PHP quoting and MySQL sizing ---

# sql_str VALUE
# Escape VALUE for use inside a single-quoted SQL literal under the default
# sql_mode. Backslashes are doubled first, then single quotes are escaped, so an
# input backslash cannot consume the escape added for a quote. The result is
# printed without surrounding quotes; the caller adds them.
sql_str() {
  local value=${1//\\/\\\\}
  value=${value//\'/\\\'}
  printf '%s' "$value"
}

# cnf_quote VALUE
# Quote VALUE for a double-quoted MySQL option-file value (for example the
# password in /root/.my.cnf). Backslashes and double quotes are escaped, and the
# returned string includes the surrounding double quotes, so spaces, # and ;
# inside the value are not parsed as comments or separators.
cnf_quote() {
  local value=${1//\\/\\\\}
  value=${value//\"/\\\"}
  printf '"%s"' "$value"
}

# --- Server sizing (CPU/memory budgets for PHP-FPM, Apache and MySQL) ---

# Sizing constants shared by the fresh installer and the updater. The fresh
# installer sets them in sizing_compute; the fallbacks here keep callers that
# only need one helper working with the same values.
: "${PHP_CHILD_MB:=96}"      # Average RSS per PHP-FPM child (MB)
: "${OS_MB:=256}"            # Reserve for OS/other (MB)
: "${APACHE_TPC:=32}"        # Apache ThreadsPerChild
: "${APACHE_HEADROOM_NUM:=5}" # Apache MaxRequestWorkers ~ PHP * 1.25 (5/4)
: "${APACHE_HEADROOM_DEN:=4}"
: "${APACHE_MINSPARE_PCT:=33}" # ~33% of MaxRequestWorkers
: "${FPM_START_PCT:=20}"       # ~20% of max_children
: "${FPM_MIN_SPARE_PCT:=10}"   # ~10% of max_children
: "${FPM_MAX_SPARE_PCT:=30}"   # ~30% of max_children
: "${FPM_MAX_REQUESTS:=1000}"

# sizing_ceil_div A B
# Integer division rounded up.
sizing_ceil_div() { echo $(( ($1 + $2 - 1) / $2 )); }

# sizing_round_up_to_multiple X M
# Smallest multiple of M at least X.
sizing_round_up_to_multiple() { echo $(( (( $1 + $2 - 1) / $2) * $2 )); }

# sizing_memory_budget SYSMEM_MB [CLAMP_NONNEGATIVE]
# Split SYSMEM_MB into the database/web/PHP/Apache budgets (OS reserve first,
# then DB 25% / Web 75%; within Web PHP 85% / Apache 15%) and derive
# PM_MAX_CHILDREN with a floor of one. Sets AVAIL_MB, DB_MB, WEB_MB,
# PHP_BUDGET_MB, APACHE_BUDGET_MB and PM_MAX_CHILDREN. With
# CLAMP_NONNEGATIVE=1, a host at or below the OS reserve gets AVAIL_MB=0
# (preserving the updater's historical behavior); otherwise the subtraction is
# literal as in the fresh installer. Pure arithmetic; returns 0.
sizing_memory_budget() {
  local sysmem=$1 clamp=${2:-0} avail
  if (( clamp )) && (( sysmem <= OS_MB )); then
    avail=0
  else
    avail=$(( sysmem - OS_MB ))
  fi
  AVAIL_MB=$avail
  DB_MB=$(( AVAIL_MB * 25 / 100 ))
  WEB_MB=$(( AVAIL_MB - DB_MB ))
  PHP_BUDGET_MB=$(( WEB_MB * 85 / 100 ))
  APACHE_BUDGET_MB=$(( WEB_MB * 15 / 100 ))
  PM_MAX_CHILDREN=$(( PHP_BUDGET_MB / PHP_CHILD_MB ))
  (( PM_MAX_CHILDREN < 1 )) && PM_MAX_CHILDREN=1
  return 0
}

# sizing_compute_apache PM_MAX_CHILDREN CPUS
# Derive Apache event-MPM settings from the PHP-FPM capacity and CPU count:
# allow ~25% more workers than PHP children, round to a ThreadsPerChild
# multiple, cap StartServers at 2, and set MinSpareThreads to ~33% of
# MaxRequestWorkers. Sets RAW_MAX_REQ_WORKERS, MAXREQUESTWORKERS, SERVERLIMIT,
# STARTSERVERS, MINSPARETHREADS, MAXSPARETHREADS, THREADLIMIT and
# THREADSPERCHILD. Pure arithmetic; returns 0.
sizing_compute_apache() {
  local pm=$1 cpus=$2
  RAW_MAX_REQ_WORKERS=$(sizing_ceil_div $(( pm * APACHE_HEADROOM_NUM )) "$APACHE_HEADROOM_DEN")
  MAXREQUESTWORKERS=$(sizing_round_up_to_multiple "$RAW_MAX_REQ_WORKERS" "$APACHE_TPC")
  SERVERLIMIT=$(sizing_ceil_div "$MAXREQUESTWORKERS" "$APACHE_TPC")
  STARTSERVERS=$(( cpus > 2 ? 2 : cpus ))
  MINSPARETHREADS=$(sizing_ceil_div $(( MAXREQUESTWORKERS * APACHE_MINSPARE_PCT )) 100)
  MAXSPARETHREADS=$MAXREQUESTWORKERS
  THREADLIMIT=$(( APACHE_TPC * 2 ))
  THREADSPERCHILD=$APACHE_TPC
  return 0
}

# sizing_compute
# Detect host CPU/RAM and set every sizing global used by the fresh installer
# and its Apache/PHP-FPM/MySQL modules: CPUS, SYSMEM, the memory budgets,
# PM_MAX_CHILDREN and the Apache MPM globals. Returns 0.
sizing_compute() {
  CPUS=$(nproc)
  SYSMEM=$(grep MemTotal /proc/meminfo | awk '{ printf "%d", $2/1024 }') # MB
  sizing_memory_budget "$SYSMEM" 0
  sizing_compute_apache "$PM_MAX_CHILDREN" "$CPUS"
  return 0
}

# sizing_load_defaults
# Updater-friendly variant: preserve caller-supplied CPUS, DB_MB and
# PM_MAX_CHILDREN (tests/overrides) and derive DB_MB/PM_MAX_CHILDREN from host
# memory only when either is missing, using the same budgets as the fresh
# installer. Returns 0.
sizing_load_defaults() {
  : "${CPUS:=$(nproc 2>/dev/null || echo 1)}"
  if [[ -z "${DB_MB:-}" || -z "${PM_MAX_CHILDREN:-}" ]]; then
    local mem_kb=0 sysmem=0 saved_db=${DB_MB:-} saved_pm=${PM_MAX_CHILDREN:-}
    mem_kb=$(awk '/^MemTotal:/{print $2; exit}' /proc/meminfo 2>/dev/null || echo 0)
    sysmem=$(( ${mem_kb:-0} / 1024 ))
    sizing_memory_budget "$sysmem" 1
    [[ -n "$saved_db" ]] && DB_MB=$saved_db
    [[ -n "$saved_pm" ]] && PM_MAX_CHILDREN=$saved_pm
  fi
  return 0
}

# mysql_sizing DB_BUDGET_MB MAX_CHILDREN
# Derive MySQL settings from the database memory budget and the PHP-FPM process
# limit. Sets these globals:
#   INNODB_BUFFER_POOL_SIZE_MB  70% of the budget, clamped to 128..8192
#   INNODB_BUFFER_POOL_INSTANCES pool size / 1024, at least 1
#   INNODB_REDO_LOG_CAPACITY_MB  pool size / 4, clamped to 64..1024
#   INNODB_REDO_LOG_CAPACITY_BYTES  two redo log files' worth, in bytes
#   MAX_CONNECTIONS             max_children + 20, clamped to 50..200
# Pure arithmetic; always returns 0. The clamps keep small test VMs and large
# hosts on values supported by the MySQL packages.
mysql_sizing() {
  local db_mb=$1 max_children=$2
  INNODB_BUFFER_POOL_SIZE_MB=$(( db_mb * 70 / 100 ))
  (( INNODB_BUFFER_POOL_SIZE_MB < 128 )) && INNODB_BUFFER_POOL_SIZE_MB=128
  (( INNODB_BUFFER_POOL_SIZE_MB > 8192 )) && INNODB_BUFFER_POOL_SIZE_MB=8192
  INNODB_BUFFER_POOL_INSTANCES=$(( INNODB_BUFFER_POOL_SIZE_MB / 1024 ))
  (( INNODB_BUFFER_POOL_INSTANCES < 1 )) && INNODB_BUFFER_POOL_INSTANCES=1
  INNODB_REDO_LOG_CAPACITY_MB=$(( INNODB_BUFFER_POOL_SIZE_MB / 4 ))
  (( INNODB_REDO_LOG_CAPACITY_MB < 64 )) && INNODB_REDO_LOG_CAPACITY_MB=64
  (( INNODB_REDO_LOG_CAPACITY_MB > 1024 )) && INNODB_REDO_LOG_CAPACITY_MB=1024
  INNODB_REDO_LOG_CAPACITY_BYTES=$(( INNODB_REDO_LOG_CAPACITY_MB * 2 * 1024 * 1024 ))
  MAX_CONNECTIONS=$(( max_children + 20 ))
  (( MAX_CONNECTIONS < 50 )) && MAX_CONNECTIONS=50
  (( MAX_CONNECTIONS > 200 )) && MAX_CONNECTIONS=200
  return 0
}

# --- MySQL credential files and config activation ---

# Owner expected on MySQL option files. root:root because the file contains the MySQL root password.
MYSQL_CNF_OWNER=root:root

# verify_mysql_cnf FILE [OWNER]
# Return 0 only when FILE is a regular file (not a symlink), mode 0600 and owned
# by OWNER (default MYSQL_CNF_OWNER). Read-only: it proves a credential file is
# safe before the caller relies on it.
verify_mysql_cnf() {
  local file=$1 owner=${2:-$MYSQL_CNF_OWNER}
  [[ -f "$file" && ! -L "$file" ]] || return 1
  [[ "$(stat -c '%a' "$file")" == 600 ]] || return 1
  [[ "$(stat -c '%U:%G' "$file")" == "$owner" ]] || return 1
}

# secure_mysql_cnf [FILE] [OWNER]
# Enforce the credential-file policy on an existing file: refuse symlinks and
# non-regular files, chmod 600, chown OWNER, then verify again. Each step is
# checked and a failure is returned, so an ERR trap or an explicit || handler
# stops the run instead of leaving the password readable by others. Used for
# /root/.my.cnf, which holds the MySQL root password and is read with
# mysql --defaults-extra-file so HOME does not matter. FILE defaults to
# /root/.my.cnf and OWNER to MYSQL_CNF_OWNER.
secure_mysql_cnf() {
  local file=${1:-/root/.my.cnf} owner=${2:-$MYSQL_CNF_OWNER}
  [[ -f "$file" && ! -L "$file" ]] || return 1
  chmod 600 "$file" || return 1
  chown "$owner" "$file" || return 1
  verify_mysql_cnf "$file" "$owner"
}

# write_mysql_cnf FILE PASSWORD [OWNER] [HOST] [PORT] [USER]
# Write the MySQL client option file without exposing the password: refuse a
# symlink or non-regular target and a symlinked parent directory, create a 0600
# temp file with mktemp in the same directory, write the client, mysqldump and
# mysqladmin sections using cnf_quote, chmod/chown it, rename it over FILE and
# verify the result. PASSWORD only travels through cnf_quote (no argv, no log).
# A failure before the rename removes the temp file and leaves the previous FILE
# in place; a failure of the final verification is returned so the caller treats
# it as fatal. HOST, PORT and USER default to localhost, 3306 and root and point
# the same file at an external server; they are validated because they are
# written unquoted. Returns 0 on success, 1 otherwise.
write_mysql_cnf() {
  local file=$1 password=$2 owner=${3:-$MYSQL_CNF_OWNER}
  local host=${4:-localhost} port=${5:-3306} user=${6:-root} dir tmp quoted section
  [[ "$host" =~ ^[A-Za-z0-9._:-]+$ ]] || { log_error "refusing to write $file: invalid MySQL host"; return 1; }
  valid_tcp_port "$port" || { log_error "refusing to write $file: invalid MySQL port"; return 1; }
  [[ "$user" =~ ^[A-Za-z0-9._@-]+$ ]] || { log_error "refusing to write $file: invalid MySQL user"; return 1; }
  dir=$(dirname "$file")
  if [[ -L "$file" || ( -e "$file" && ! -f "$file" ) ]]; then log_error "refusing to write $file: not a regular file"; return 1; fi
  [[ -d "$dir" && ! -L "$dir" ]] || { log_error "refusing to write $file: $dir is not a directory"; return 1; }
  tmp=$(mktemp "$dir/.my.cnf.XXXXXX") || return 1
  quoted=$(cnf_quote "$password")
  {
    for section in client mysqldump mysqladmin; do
      printf '[%s]\nhost=%s\nport=%s\nuser=%s\npassword=%s\n\n' "$section" "$host" "$port" "$user" "$quoted"
    done
  } >"$tmp" && chmod 600 "$tmp" && chown "$owner" "$tmp" && mv -f "$tmp" "$file" || { rm -f "$tmp"; return 1; }
  verify_mysql_cnf "$file" "$owner"
}

# valid_tcp_port VALUE
# Return 0 when VALUE is a decimal TCP port from 1 to 65535 (at most five digits, so the arithmetic below cannot
# overflow or be fed an expression).
valid_tcp_port() { [[ "$1" =~ ^[0-9]{1,5}$ ]] && (( 10#$1 >= 1 && 10#$1 <= 65535 )); }

# mysql_cnf_host [FILE]
# Print the host a MySQL option file (default /root/.my.cnf) connects to: the first host= value of its [client]
# section (or of the top of the file), with surrounding quotes and spaces removed. A readable file without a host
# line prints "localhost", which is what the mysql client uses then. The file is parsed with awk and never sourced.
# Returns 1 when FILE is missing, a symlink or unreadable.
mysql_cnf_host() {
  local file=${1:-/root/.my.cnf}
  [[ -f "$file" && ! -L "$file" && -r "$file" ]] || return 1
  awk -v q="'" '
    /^[[:space:]]*\[/ { s = $0; gsub(/[[:space:]]/, "", s); gsub(/^\[|\]$/, "", s); section = s; next }
    (section == "" || section == "client") && /^[[:space:]]*host[[:space:]]*=/ {
      v = $0; sub(/^[^=]*=/, "", v); gsub(/^[[:space:]"]+|[[:space:]"]+$/, "", v)
      gsub("^" q "+|" q "+$", "", v)
      print v; found = 1; exit
    }
    END { if (!found) print "localhost" }' "$file"
}

# mysql_cnf_port [FILE]
# Print the port a MySQL option file (default /root/.my.cnf) connects to: the first port= value of its [client]
# section (or of the top of the file). Prints 3306 when the file has no port line. Returns 1 when FILE is missing,
# a symlink or unreadable.
mysql_cnf_port() {
  local file=${1:-/root/.my.cnf}
  [[ -f "$file" && ! -L "$file" && -r "$file" ]] || return 1
  awk '
    /^[[:space:]]*\[/ { s = $0; gsub(/[[:space:]]/, "", s); gsub(/^\[|\]$/, "", s); section = s; next }
    (section == "" || section == "client") && /^[[:space:]]*port[[:space:]]*=/ {
      v = $0; sub(/^[^=]*=/, "", v); gsub(/^[[:space:]"]+|[[:space:]"]+$/, "", v)
      print v; found = 1; exit
    }
    END { if (!found) print "3306" }' "$file"
}

# mysql_host_is_local HOST
# True for the names that reach a server on this host: localhost, 127.0.0.1 and ::1.
mysql_host_is_local() { [[ "$1" == localhost || "$1" == 127.0.0.1 || "$1" == ::1 ]]; }

# mysql_db_host_value HOST PORT
# Print the value a MySQL client (and WordPress DB_HOST) uses: HOST, or HOST:PORT when PORT is not 3306.
mysql_db_host_value() {
  local host=$1 port=$2
  if [[ "$port" == 3306 ]]; then printf '%s' "$host"; else printf '%s:%s' "$host" "$port"; fi
}

# --- Installed feature selections ---

# Non-secret record of the installer's WordPress choice, read by site-setup.sh and secrets-update.sh so they follow
# the same choice. Same ownership policy as the MySQL option file.
FEATURES_ENV_FILE=/etc/lyquix/features.env

# write_features_env FILE CONFIGURE_WORDPRESS [OWNER]
# Write "CONFIGURE_WORDPRESS=0|1" to FILE (0600, OWNER default MYSQL_CNF_OWNER) through FILE.new and a
# rename. The parent directory is created 0755 when missing; a symlink or non-regular FILE is refused. Returns 0 on
# success, 1 otherwise (the previous FILE is left in place).
write_features_env() {
  local file=$1 wp=$2 owner=${3:-$MYSQL_CNF_OWNER} dir new
  [[ "$wp" == 0 || "$wp" == 1 ]] || { log_error "refusing to write $file: CONFIGURE_WORDPRESS must be 0 or 1"; return 1; }
  dir=$(dirname "$file"); new="$file.new"
  if [[ -L "$file" || ( -e "$file" && ! -f "$file" ) || -L "$new" ]]; then log_error "refusing to write $file: not a regular file"; return 1; fi
  if [[ ! -d "$dir" ]]; then mkdir -p "$dir" && chmod 0755 "$dir" || return 1; fi
  [[ -d "$dir" && ! -L "$dir" ]] || { log_error "refusing to write $file: $dir is not a directory"; return 1; }
  rm -f "$new"
  { ( umask 077; set -o noclobber; printf 'CONFIGURE_WORDPRESS=%s\n' "$wp" >"$new" ) \
    && chmod 600 "$new" && chown "$owner" "$new" && mv -f "$new" "$file"; } || { rm -f "$new"; return 1; }
  verify_mysql_cnf "$file" "$owner"
}

# load_features_env [FILE]
# Set CONFIGURE_WORDPRESS from FILE (default FEATURES_ENV_FILE). The file is parsed, never sourced; blank
# lines and comments are ignored and any other key is an error. A missing file means a server installed before the
# file existed, which always had WordPress: CONFIGURE_WORDPRESS=1. An unsafe (not 0600, wrong owner, symlink),
# incomplete or invalid file returns 1 and changes nothing.
load_features_env() {
  local file=${1:-$FEATURES_ENV_FILE} line wp=""
  if [[ ! -e "$file" && ! -L "$file" ]]; then CONFIGURE_WORDPRESS=1; return 0; fi
  verify_mysql_cnf "$file" || { log_error "$file must be a regular file with mode 0600 owned by $MYSQL_CNF_OWNER"; return 1; }
  while IFS= read -r line || [[ -n "$line" ]]; do
    [[ -z "$line" || "$line" == \#* ]] && continue
    case "$line" in
      CONFIGURE_WORDPRESS=0 | CONFIGURE_WORDPRESS=1) wp=${line#*=} ;;
      *) log_error "unexpected line in $file"; return 1 ;;
    esac
  done <"$file"
  [[ -n "$wp" ]] || { log_error "CONFIGURE_WORDPRESS missing from $file"; return 1; }
  CONFIGURE_WORDPRESS=$wp
}

# activate_mysql_config STAGED CONF OWNER VALIDATOR [ARGS...]
# Install a MySQL config that can only be validated at its final path:
#   1. STAGED must be a regular, non-symlink file.
#   2. STAGED is moved over CONF (replacing any file already there), chmod 0640,
#      chowned OWNER, then VALIDATOR runs with its ARGS.
#   3. A failure removes CONF and returns 1; a previous file at CONF is not restored.
# The validator is executed directly, never through eval.
activate_mysql_config() {
  local staged=$1 conf=$2 owner=$3 ok=1
  shift 3
  [[ -f "$staged" && ! -L "$staged" ]] || { log_error "staged MySQL config missing: $staged"; return 1; }
  { mv -f "$staged" "$conf" && chmod 0640 "$conf" && chown "$owner" "$conf" && "$@"; } || ok=0
  if (( ok == 0 )); then
    rm -f "$conf"
    log_error "new MySQL config rejected and removed"
    return 1
  fi
  return 0
}

# --- Secret generation, templates and verified downloads ---

# rand_hex BYTES
# Print BYTES random bytes as lowercase hex using openssl rand. Callers usually
# capture the output; it is used for encryption keys.
rand_hex() { openssl rand -hex "$1"; }

# encrypt_value PLAINTEXT KEY
# Encrypt PLAINTEXT with AES-256-CBC using the 64-hex-character KEY and a fresh
# random IV; print "<hex iv>:<base64 ciphertext>". Key and plaintext are fed to
# a constant PHP program through stdin, so neither appears in argv or in the
# process list. php is required; a malformed key or an encryption failure is
# fatal via die. This is the ciphertext format the site templates expect.
encrypt_value() {
  local plaintext=$1 key=$2 out
  [[ "$key" =~ ^[0-9a-fA-F]{64}$ ]] || die "encrypt_value: key must be 64 hex characters"
  command -v php >/dev/null || die "encrypt_value: php is required"
  out=$(printf '%s\n%s' "$key" "$plaintext" | php -r '
$in = stream_get_contents(STDIN);
$key = hex2bin(substr($in, 0, 64));
$iv = random_bytes(16);
$cipher = openssl_encrypt(substr($in, 65), "AES-256-CBC", $key, OPENSSL_RAW_DATA, $iv);
if ($cipher === false) { fwrite(STDERR, "openssl_encrypt failed\n"); exit(1); }
echo bin2hex($iv), ":", base64_encode($cipher);
') || die "encrypt_value failed"
  printf '%s' "$out"
}

# php_literal VALUE
# Quote VALUE as a single-quoted PHP string literal for the *_LITERAL template
# placeholders. Backslashes are escaped before apostrophes, so the PHP parser
# recovers exactly the original bytes. A single-quoted PHP string performs no
# interpolation, so $, backticks and braces stay literal.
php_literal() {
  local value=$1
  value=${value//\\/\\\\}
  value=${value//\'/\\\'}
  printf "'%s'" "$value"
}

# set_php_ini FILE KEY VALUE
# Set "KEY = VALUE" in a php.ini-style file: replace the first matching line
# (active or commented) and drop later duplicates, or append the assignment when
# nothing matches. The rewrite happens in FILE.lyquix-tmp and is copied back with
# cat (not renamed), so the inode, owner and mode of the original file are
# preserved. Dies when the file is missing or the rewrite fails; the temp file is
# removed after a successful copy.
set_php_ini() {
  local file=$1 key=$2 value=$3
  [[ -f "$file" ]] || die "ini file not found: $file"
  local tmp="$file.lyquix-tmp"
  PHP_INI_KEY="$key" PHP_INI_VALUE="$value" perl -ne '
    BEGIN { $k = $ENV{PHP_INI_KEY}; $v = $ENV{PHP_INI_VALUE}; $seen = 0 }
    if (/^\s*;?\s*\Q$k\E\s*=/) { print "$k = $v\n" unless $seen; $seen = 1; next }
    print;
    END { print "$k = $v\n" unless $seen }
  ' "$file" >"$tmp" || { rm -f "$tmp"; die "failed to set $key in $file"; }
  cat "$tmp" >"$file" && rm -f "$tmp"
}

# render_template TEMPLATE OUTPUT MODE [KEY=VALUE...]
# Render {{KEY}} placeholders from the KEY=VALUE pairs. Keys must look like
# uppercase shell variable names and are exported as TPL_KEY; perl substitutes
# by exact name, so $, backticks and quotes in a value are data, not code. The
# subshell runs with umask 077 so OUTPUT is private even before the final chmod.
# A placeholder without a value is left literal and makes rendering fail (the
# partial output is deleted), catching typos instead of shipping {{...}} in a
# config. MODE (e.g. 0440) is applied last.
render_template() {
  local tpl=$1 out=$2 mode=$3 pair key value
  shift 3
  [[ -f "$tpl" ]] || die "template not found: $tpl"
  for pair in "$@"; do
    [[ "$pair" == *=* ]] || die "invalid template argument (expected KEY=VALUE): $pair"
    key=${pair%%=*}; value=${pair#*=}
    [[ "$key" =~ ^[A-Z][A-Z0-9_]*$ ]] || die "invalid template key: $key"
    export "TPL_$key=$value"
  done
  ( umask 077; perl -pe 's/\{\{([A-Z][A-Z0-9_]*)\}\}/exists $ENV{"TPL_$1"} ? $ENV{"TPL_$1"} : "{{$1}}"/ge' "$tpl" >"$out" ) \
    || die "failed to render $tpl"
  for pair in "$@"; do key=${pair%%=*}; unset "TPL_$key"; done
  if grep -qE '\{\{[A-Z][A-Z0-9_]*\}\}' "$out"; then rm -f "$out"; die "unresolved placeholder: $out"; fi
  chmod "$mode" "$out"
}

# download_verified URL DEST SHA256
# Download URL to a private temp file with curl (fail on HTTP errors, retries,
# connection and total timeouts), verify the SHA-256 checksum, then install it
# as DEST with mode 0644 (owned by the invoking user, root in the installer). An
# empty checksum is rejected: every remote asset must be pinned, so a
# compromised mirror cannot inject content. The temp file is removed on download
# or checksum failure and after a successful install; failures die (a failed
# install aborts and can leave the 0600 temp file behind).
download_verified() {
  local url=$1 dest=$2 sum=$3 tmp
  [[ -n "$sum" ]] || die "checksum required: $url"
  tmp=$(mktemp "${TMPDIR:-/tmp}/lyquix.XXXXXX") || die "mktemp failed"
  if ! curl -fsSL --retry 3 --connect-timeout 10 --max-time 120 "$url" -o "$tmp"; then
    rm -f "$tmp"; die "download failed: $url"
  fi
  if ! printf '%s  %s\n' "$sum" "$tmp" | sha256sum -c - >/dev/null 2>&1; then
    rm -f "$tmp"; die "checksum failed: $url"
  fi
  install -m 0644 "$tmp" "$dest"; rm -f "$tmp"
}

# install_asset SRC DEST MODE [OWNER] [GROUP]
# Install SRC as DEST with the given mode and owner/group, creating parent
# directories (install -D). Defaults to root:root; used for files that are not
# rendered templates.
install_asset() {
  local src=$1 dest=$2 mode=$3 owner=${4:-root} group=${5:-root}
  install -D -m "$mode" -o "$owner" -g "$group" "$src" "$dest"
}

# setup_dir_create
# Create and print a private (0700) staging directory named lamp-setup-XXXXXX.
# The parent defaults to /root (mktemp -d /root/lamp-setup-XXXXXX) and can be
# overridden with SETUP_PARENT_DIR for tests. Rendered configs contain secrets,
# so the default location keeps them where unprivileged users cannot read them.
# Dies if creation fails.
setup_dir_create() {
  local dir parent=${SETUP_PARENT_DIR:-}
  if [[ -z "$parent" ]]; then parent=/root/; fi
  parent=${parent%/}
  dir=$(mktemp -d "$parent/lamp-setup-XXXXXX") || die "cannot create setup directory"
  chmod 700 "$dir"
  printf '%s' "$dir"
}

# find_production_log_dir [SITES_ENABLED_DIR]
# Print the directory of the first CustomLog in the first enabled vhost whose
# SetEnv WPCONFIG_ENVNAME is production. daily-backup and certbot-renew place
# their logs beside the site logs so logrotate and monitoring already know the
# location. SITES_ENABLED_DIR defaults to /etc/apache2/sites-enabled. Returns 1
# when no production vhost has a CustomLog; callers decide whether that is fatal.
find_production_log_dir() {
  local dir=${1:-/etc/apache2/sites-enabled} conf custom_log
  for conf in "$dir"/*.conf; do
    [[ -f "$conf" ]] || continue
    if grep -q 'SetEnv WPCONFIG_ENVNAME production' "$conf" 2>/dev/null; then
      custom_log=$(awk '/^[[:space:]]*CustomLog[[:space:]]/{print $2; exit}' "$conf")
      if [[ -n "$custom_log" ]]; then
        dirname "$custom_log"
        return 0
      fi
    fi
  done
  return 1
}

# short_open_tag_scan DIR
# Print paths under DIR with PHP files that use the short open tag (<? not followed by php, = or xml), one per line.
# Read-only and tolerant of missing directories/binary files; used by update and migration preflight warnings because
# the managed PHP configuration enforces short_open_tag Off.
short_open_tag_scan() {
  local dir=$1
  [[ -d "$dir" && ! -L "$dir" ]] || return 0
  grep -rIlE --include='*.php' --include='*.phtml' --include='*.inc' '<\?([^p=x]|$)' -- "$dir" 2>/dev/null || true
}

# --- URL and site file helpers ---

# url_encode VALUE
# Percent-encode VALUE for a URL query string or form body. Unreserved
# characters (A-Z a-z 0-9 . ~ _ -) are kept and every other byte becomes %XX.
# LC_ALL=C makes ${#value} and ${value:i:1} count bytes, so multibyte UTF-8 is
# encoded correctly.
url_encode() {
  local LC_ALL=C value=$1 out="" c i
  for ((i = 0; i < ${#value}; i++)); do
    c=${value:i:1}
    case "$c" in
    [A-Za-z0-9.~_-]) out+=$c ;;
    *) out+=$(printf '%%%02X' "'$c") ;;
    esac
  done
  printf '%s' "$out"
}

# --- Generated site files: installation and permissions ---

# Generated site files are owned by root and readable by the web group only: config and deploy files 0440 in
# public_html, .htpasswd 0640 in the site root.
SITE_OWNER=root
SITE_GROUP=www-data
WEB_USER=www-data
LOG_GROUP=adm
SITE_CONFIG_FILES=(wp-config.php wp-secrets.php .htaccess .htaccess.404 .htaccess.redirects .htaccess.production .htaccess.staging .htaccess.development)
# The generated set without WordPress (no wp-config.php/wp-secrets.php); callers assign it to SITE_CONFIG_FILES.
SITE_NONWP_CONFIG_FILES=(.htaccess .htaccess.404 .htaccess.redirects .htaccess.production .htaccess.staging .htaccess.development)
SITE_DEPLOY_FILES=(deploy-config.php deploy.php)

# install_site_files SETUP_DIR SITE_DIR [--force] [--backup DIR]
# Install generated files from SETUP_DIR into SITE_DIR (e.g.
# /srv/www/example.com):
#   - files listed in SITE_CONFIG_FILES and any deploy-config.php/deploy.php
#     present in SETUP_DIR go to SITE_DIR/public_html as root:www-data 0440;
#   - .htpasswd goes to SITE_DIR as root:www-data 0640.
#
# SITE_DIR/public_html must be a real directory (not a symlink). Every source
# must be a regular, non-symlink file. Destinations must not be directories or
# symlinks; existing files are refused unless --force. With --backup DIR,
# existing destinations are copied into DIR (created 0700) before any change.
#
# All checks and backup complete before anything is staged. Each file is copied
# next to its destination as <dest>.lyquix-new and renamed into place, so the web
# server never serves a half-written config and a failed check or copy leaves the
# site untouched. A failed rename stops the run without rolling back files
# already renamed. SITE_FILES_TOUCHED lists the basenames of destinations
# processed. Returns 0 on success, 1 after logging the first problem.
install_site_files() {
  local setup_dir=${1:-} site_dir=${2:-} force=0 backup_dir="" name src dest i
  local -a names=() srcs=() dests=() modes=() staged=() existing=()
  [[ -n "$setup_dir" && -n "$site_dir" ]] || { log_error "install_site_files: SETUP_DIR and SITE_DIR are required"; return 1; }
  shift 2
  while [[ $# -gt 0 ]]; do
    case "$1" in
    --force) force=1 ;;
    --backup) [[ -n "${2:-}" ]] || { log_error "install_site_files: --backup needs a directory"; return 1; }; backup_dir=$2; shift ;;
    "") ;;
    *) log_error "install_site_files: unknown option $1"; return 1 ;;
    esac
    shift
  done
  SITE_FILES_TOUCHED=()
  [[ -d "$site_dir/public_html" && ! -L "$site_dir/public_html" ]] || { log_error "install_site_files: $site_dir/public_html is not a directory"; return 1; }
  names=("${SITE_CONFIG_FILES[@]}")
  for name in "${SITE_DEPLOY_FILES[@]}"; do
    if [[ -e "$setup_dir/$name" || -L "$setup_dir/$name" ]]; then names+=("$name"); fi
  done
  for name in "${names[@]}" .htpasswd; do
    src="$setup_dir/$name"
    [[ -f "$src" && ! -L "$src" ]] || { log_error "install_site_files: missing or invalid source $src"; return 1; }
    srcs+=("$src")
    if [[ "$name" == .htpasswd ]]; then dests+=("$site_dir/.htpasswd"); modes+=(0640); else dests+=("$site_dir/public_html/$name"); modes+=(0440); fi
  done
  for dest in "${dests[@]}"; do
    if [[ -d "$dest" ]]; then log_error "install_site_files: destination is a directory: $dest"; return 1; fi
    if [[ -L "$dest" ]]; then log_error "install_site_files: destination is a symlink: $dest"; return 1; fi
    if [[ -e "$dest" ]]; then existing+=("$dest"); fi
  done
  if [[ ${#existing[@]} -gt 0 && $force -eq 0 ]]; then
    log_error "refusing to overwrite existing files (use --force): ${existing[*]}"
    return 1
  fi
  if [[ -n "$backup_dir" && ${#existing[@]} -gt 0 ]]; then
    install -d -m 700 "$backup_dir" || { log_error "install_site_files: cannot create $backup_dir"; return 1; }
    for dest in "${existing[@]}"; do
      cp -a --remove-destination "$dest" "$backup_dir/$(basename "$dest")" || { log_error "install_site_files: cannot back up $dest"; return 1; }
    done
  fi
  for i in "${!srcs[@]}"; do
    if ! install -m "${modes[$i]}" -o "$SITE_OWNER" -g "$SITE_GROUP" "${srcs[$i]}" "${dests[$i]}.lyquix-new"; then
      log_error "install_site_files: failed to copy ${srcs[$i]}"
      rm -f "${staged[@]}" "${dests[$i]}.lyquix-new"
      return 1
    fi
    staged+=("${dests[$i]}.lyquix-new")
  done
  for i in "${!dests[@]}"; do
    SITE_FILES_TOUCHED+=("$(basename "${dests[$i]}")")
    if ! mv -f "${staged[$i]}" "${dests[$i]}"; then
      log_error "install_site_files: failed to install ${dests[$i]}"
      rm -f "${staged[@]}"
      return 1
    fi
  done
  log_msg "Installed generated files to $site_dir"
}

# restore_site_file_ownership SITE_DIR
# Re-apply root:www-data and the read-only modes (0440 for config and deploy
# files, 0640 for .htpasswd) after a recursive chown (file-permissions.sh) may
# have handed them to the web user. Missing files and symlinks are skipped.
# Returns 0 when every existing file was fixed, 1 otherwise.
restore_site_file_ownership() { # restore_site_file_ownership SITE_DIR
  local site_dir=$1 name f rc=0
  for name in "${SITE_CONFIG_FILES[@]}" "${SITE_DEPLOY_FILES[@]}"; do
    f="$site_dir/public_html/$name"
    [[ -f "$f" && ! -L "$f" ]] || continue
    { chown "$SITE_OWNER:$SITE_GROUP" "$f" && chmod 0440 "$f"; } || rc=1
  done
  f="$site_dir/.htpasswd"
  if [[ -f "$f" && ! -L "$f" ]]; then
    { chown "$SITE_OWNER:$SITE_GROUP" "$f" && chmod 0640 "$f"; } || rc=1
  fi
  return "$rc"
}

# secure_site_logs SITE_DIR
# Create SITE_DIR/logs as www-data:adm 0750 when missing and force that mode and
# owner when it exists; existing regular files directly in it become 0640. The
# logs can contain webhook URLs with deploy tokens (deploy.php writes deploy.log
# as www-data), so the directory must not be readable by other users. A symlinked
# logs directory is refused because it could point at /etc. Returns 0 on success,
# 1 if the directory is a symlink, install fails, or a chmod/chown/find fails.
secure_site_logs() { # secure_site_logs SITE_DIR
  local logs="$1/logs" rc=0
  [[ ! -L "$logs" ]] || { log_error "secure_site_logs: $logs is a symlink"; return 1; }
  install -d -m 750 -o "$WEB_USER" -g "$LOG_GROUP" "$logs" || return 1
  chmod 750 "$logs" && chown "$WEB_USER:$LOG_GROUP" "$logs" || rc=1
  find "$logs" -maxdepth 1 -type f -exec chmod 640 {} + || rc=1
  return "$rc"
}

# write_site_auth DIR DOMAIN USER PASSWORD
# Write DIR/<domain>.env (normally /etc/lyquix/site-auth/<domain>.env, root
# 0600) with AUTH_USER/AUTH_PASSWORD for the staging and development basic auth,
# read (parsed, never sourced) by wp-cron.sh. The directory is created 0700, a
# symlink or non-regular target is refused, and the file is written through a
# 0600 temp file in the same directory before the rename, so the password is
# never briefly readable by others. Returns 0 on success, 1 on validation or
# write failure.
write_site_auth() { # write_site_auth DIR DOMAIN USER PASSWORD
  local dir=$1 domain=$2 user=$3 pass=$4 file tmp
  validate_domain "$domain" || { log_error "write_site_auth: invalid domain"; return 1; }
  install -d -m 700 "$dir" || return 1
  file="$dir/$domain.env"
  if [[ -L "$file" || ( -e "$file" && ! -f "$file" ) ]]; then log_error "write_site_auth: $file is not a regular file"; return 1; fi
  tmp=$(umask 077; mktemp "$dir/.site-auth.XXXXXX") || return 1
  { printf 'AUTH_USER=%s\nAUTH_PASSWORD=%s\n' "$user" "$pass" >"$tmp" && chmod 600 "$tmp" && mv -f "$tmp" "$file"; } || { rm -f "$tmp"; return 1; }
}

# read_site_auth DIR DOMAIN
# Read DIR/<domain>.env (the file written by write_site_auth) without sourcing
# it. Sets site_auth_user and site_auth_password. Returns:
#   0 loaded and usable;
#   1 absent (staging/development commonly have no auth file);
#   2 unusable (symlink, non-regular file, wrong mode/owner, missing value,
#     control character, or ':' in the user name).
# The owner must be the current EUID and the mode 0600, so another user cannot
# inject credentials into a root-run cron job. Parsing, not evaluating, the file
# keeps a malicious value from executing shell code.
read_site_auth() { # read_site_auth DIR DOMAIN
  local dir=$1 domain=$2 file line key value mode owner
  file="$dir/$domain.env"
  site_auth_user=""
  site_auth_password=""
  [[ -e "$file" || -L "$file" ]] || return 1
  [[ -f "$file" && ! -L "$file" ]] || return 2
  read -r mode owner < <(stat -c '%a %u' "$file")
  [[ "$mode" == 600 && "$owner" == "$EUID" ]] || return 2
  while IFS= read -r line || [[ -n "$line" ]]; do
    key=${line%%=*}
    value=${line#*=}
    case "$key" in
    AUTH_USER) site_auth_user=$value ;;
    AUTH_PASSWORD) site_auth_password=$value ;;
    esac
  done <"$file"
  [[ -n "$site_auth_user" && -n "$site_auth_password" ]] || return 2
  [[ "$site_auth_user$site_auth_password" != *[[:cntrl:]]* && "$site_auth_user" != *:* ]] || return 2
  return 0
}

# mysql_secure_sql
# Print (stdout) the SQL equivalent of mysql_secure_installation: drop
# anonymous accounts, allow root only from localhost/127.0.0.1/::1, and drop the
# test database and its grants. The caller pipes this into mysql running with
# --defaults-extra-file=/root/.my.cnf, so the password is not on the command
# line. The single-quoted heredoc keeps the SQL LIKE pattern and its escape
# literal for MySQL.
mysql_secure_sql() {
  cat <<'SQL'
DELETE FROM mysql.user WHERE User='';
DELETE FROM mysql.user WHERE User='root' AND Host NOT IN ('localhost', '127.0.0.1', '::1');
DROP DATABASE IF EXISTS test;
DELETE FROM mysql.db WHERE Db='test' OR Db='test\\_%';
FLUSH PRIVILEGES;
SQL
}

# --- Root crontab management ---

# Root crontab entries owned by the installer live between two markers; a rerun replaces the block so nothing
# is scheduled twice.
CRON_BEGIN='# BEGIN lyquix-lamp managed block (do not edit, rerun lamp-ubuntu.sh)'
CRON_END='# END lyquix-lamp managed block'
# crontab_strip_managed (stdin -> stdout)
# Remove the current managed block from a crontab, leaving unmanaged entries
# intact (`cat -s` squeezes runs of blank lines in the result). Used by
# crontab_install_block so a rerun replaces its own block.
crontab_strip_managed() { # crontab_strip_managed < crontab > crontab-without-managed-entries
  awk -v b="$CRON_BEGIN" -v e="$CRON_END" '
    $0 == b { skip = 1; next }
    $0 == e { skip = 0; next }
    !skip' | cat -s
}

# crontab_install_block BLOCK_FILE
# Install the root crontab as: the current crontab minus its managed block, then
# exactly one block containing BLOCK_FILE, framed by the BEGIN/END markers. The
# new crontab is built in a 0600 temp file and loaded with `crontab FILE`; the
# previous crontab is only replaced when that command succeeds. The temp file is
# removed afterwards. Returns 1 when BLOCK_FILE is missing or crontab fails.
crontab_install_block() { # crontab_install_block BLOCK_FILE (installs the root crontab with exactly one managed block)
  local block=$1 tmp rc=0
  [[ -f "$block" ]] || { log_error "crontab_install_block: missing $block"; return 1; }
  tmp=$(umask 077; mktemp "${TMPDIR:-/tmp}/lyquix.XXXXXX") || return 1
  {
    { crontab -l 2>/dev/null || true; } | crontab_strip_managed
    printf '%s\n' "$CRON_BEGIN"
    cat "$block"
    printf '%s\n' "$CRON_END"
  } >"$tmp" && crontab "$tmp" || rc=1
  rm -f "$tmp"
  return "$rc"
}
