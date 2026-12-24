#!/bin/bash
# Version: 6.0.0

# =============================================================================
# daily-backup.sh - nightly database + web backup for Lyquix LAMP servers
# =============================================================================
#
# PURPOSE
#   Produce a consistent SQL dump and a compressed archive of every site
#   directory under WEB_DIR, keep daily/weekly/monthly copies, and optionally
#   mirror the result to an S3 mount. The structured log is consumed by the
#   Lyquix AI Security plugin, which alerts when a run fails or stops producing
#   fresh backups.
#
# SCHEDULE / INSTALLED PATH
#   lamp-ubuntu.sh installs this file as /usr/local/sbin/daily-backup.sh
#   (root:root, mode 0750) and adds one managed root-crontab entry:
#       30 0 * * * /usr/local/sbin/daily-backup.sh
#   The log is rotated by /etc/logrotate.d/daily-backup.
#
# INPUTS
#   WEB_DIR             web root, default /srv/www
#   BACKUP_DIR          output directory, default /var/backups/lyquix
#   MYSQL_DUMP          SQL dump path, default $BACKUP_DIR/daily.sql
#   WEB_ARCHIVE         site archive path, default $BACKUP_DIR/daily.tar.gz
#   MY_CNF              MySQL client credentials, default ~/.my.cnf (0600/0400)
#   ENV_FILE            optional per-server settings, default
#                       /etc/daily-backup.env
#   SITES_ENABLED_DIR   Apache vhosts used only to discover the log directory
#   S3_MOUNT_POINT      optional S3 mount, default /s3backup
#   LOCK_FILE           lock path, default /var/run/daily-backup.lock
#   LOG_FILE            explicit log path override
#   BACKUP_DATABASES_INCLUDE / BACKUP_DATABASES_EXCLUDE
#                       space-separated databases to dump or omit (ENV_FILE
#                       only; mutually exclusive)
#   BACKUP_SITES_INCLUDE / BACKUP_SITES_EXCLUDE
#                       space-separated site directory names under WEB_DIR to
#                       archive or omit (ENV_FILE only; mutually exclusive)
#   BACKUP_FILES_INCLUDE / BACKUP_FILES_EXCLUDE
#                       path patterns relative to WEB_DIR, one per line,
#                       included or excluded inside the selected sites
#                       (ENV_FILE only; mutually exclusive)
#
# OUTPUTS
#   $BACKUP_DIR/daily.sql and daily.tar.gz       replaced on every run
#   $BACKUP_DIR/weekly.*  (Sundays)              retention copies
#   $BACKUP_DIR/monthly.* (1st of the month)     retention copies
#   $BACKUP_DIR/daily.sql.tar.gz                 compressed dump for offsite
#                                                (only when the S3 mount exists)
#   $S3_MOUNT_POINT/{daily,weekly,monthly}.*     only when the S3 mount exists
#   A structured block (step=..., run_status=...) in the discovered
#   daily-backup.log. A concurrent run that loses the lock writes its skip
#   notice to daily-backup.log.skipped so it cannot interleave with the active
#   run's block.
#
# LOCKING
#   One non-blocking flock on LOCK_FILE serialises runs. Contention is a clean
#   skip (exit 0) because tomorrow's cron run will retry. A lock file that
#   cannot be opened is an error (exit 1): the job cannot prove that another
#   run is not already writing the same artifacts.
#
# LOGGING / FAILURE HANDLING
#   Database dump and web archive are primary stages: failure sets
#   run_status=error and the script exits 1. Optimization and retention copies
#   are secondary: failure only downgrades the run to warning (or is already
#   covered by a primary error). The offsite copy is primary when configured: a
#   configured S3 target that cannot be mounted or written is an error. Stages
#   are independent and never abort one another, so one unreadable
#   site or an unavailable S3 mount still leaves as much restorable data as
#   possible. Logging is best effort; an unresolvable log path disables the log
#   but never blocks the backup.
#
# SECURITY RATIONALE
#   - umask 077 plus explicit chmod 600 keeps artifacts private; BACKUP_DIR is
#     forced to the required owner and mode 0700.
#   - The env file is parsed as data, never evaluated as shell. It must be a
#     regular file (not a symlink), owned by root:root in production, mode
#     0600/0400, and every line must validate before any setting is applied.
#     This prevents privilege escalation through a writable or linked file.
#   - BACKUP_DIR must not be a symlink, and artifacts are removed and recreated
#     rather than overwritten, so a pre-existing file, hard link or link target
#     cannot redirect the write or preserve permissive attributes.
#   - The offsite copy runs when the S3 mount directory exists. Backups are not
#     encrypted client-side, so the bucket must be private and use server-side
#     encryption.
#
# RELATED FILES
#   lamp-ubuntu.sh (install, cron entry, logrotate), certbot-renew.sh (shares
#   the production-vhost log-discovery convention), /etc/logrotate.d/daily-backup,
#   /etc/logrotate.d/mysql-backup, README.md ("Backups").
# =============================================================================

# Only -u: every stage checks exit codes explicitly so an expected failure does
# not abort the remaining stages. set -e would stop the run at the first broken
# optional step and defeat the independent-stage design.

# Authorized entry point for the library guard.
LYQUIX_ENTRYPOINT=1

set -u
# Create anything this script writes as private from the moment it exists;
# later chmod calls are defence in depth against pre-existing files.
umask 077
# Shared helpers (log separator and production-vhost log discovery). The
# structured key=value logger below stays local because it is the backup
# contract consumed by the monitoring plugin, not a generic log line.
LIB_DIR=/usr/local/lib/lyquix
[[ -r "$LIB_DIR/shared/common.sh" ]] || { echo "Missing $LIB_DIR/shared/common.sh, run lamp-ubuntu.sh first" >&2; exit 1; }
. "$LIB_DIR/shared/common.sh"

# --- Configuration defaults -------------------------------------------------
# Defaults match the layout installed by lamp-ubuntu.sh. Tests override them
# through the environment, so keep the ${VAR:-default} form.
WEB_DIR="${WEB_DIR:-/srv/www}"
BACKUP_DIR="${BACKUP_DIR:-/var/backups/lyquix}"
MYSQL_DUMP="${MYSQL_DUMP:-$BACKUP_DIR/daily.sql}"
WEB_ARCHIVE="${WEB_ARCHIVE:-$BACKUP_DIR/daily.tar.gz}"

# Required owner of BACKUP_DIR and ENV_FILE. Production runs as root and
# requires root:root; there is no override. The non-root branch exists only so
# the local test suite can exercise the script as an unprivileged user.
if [[ $EUID -eq 0 ]]; then
    REQUIRED_OWNER="root:root"
else
    REQUIRED_OWNER="$(id -un):$(id -gn)"   # test-only
fi
S3_MOUNT_POINT="${S3_MOUNT_POINT:-/s3backup}"
LOCK_FILE="${LOCK_FILE:-/var/run/daily-backup.lock}"
MY_CNF="${MY_CNF:-$HOME/.my.cnf}"
LOG_FILE=""
SITES_ENABLED_DIR="${SITES_ENABLED_DIR:-/etc/apache2/sites-enabled}"
# An 80-column marker keeps rotated log blocks visually separated.
SEPARATOR="$(log_separator)"

# --- Per-server settings ----------------------------------------------------
# One script for every server; differences live in an optional root-owned
# file (default /etc/daily-backup.env, root:root, mode 0600 or 0400) of plain
# KEY=VALUE lines. It is parsed, never sourced. Without the file, every
# database and every "$WEB_DIR"/*/public_html directory is backed up. Allowed:
#   BACKUP_DATABASES_INCLUDE / BACKUP_DATABASES_EXCLUDE
#                     space-separated database names to dump instead of all,
#                     or to omit from all (managed MySQL/RDS users cannot dump
#                     the mysql schema)
#   BACKUP_SITES_INCLUDE / BACKUP_SITES_EXCLUDE
#                     space-separated site directory names under WEB_DIR to
#                     archive or omit; each selected site needs public_html
#   BACKUP_FILES_INCLUDE / BACKUP_FILES_EXCLUDE
#                     path patterns relative to WEB_DIR, one per line,
#                     included or excluded inside the selected sites (big
#                     asset folders, caches); patterns are prefixed with
#                     WEB_DIR/ and may not start with / or contain .. segments
#   LOG_FILE          log path, when it cannot be found from the Apache vhost
# Each include/exclude pair is mutually exclusive. Values may be wrapped in
# single or double quotes (file patterns may span several lines inside the
# quotes). $, backticks and backslashes are rejected.
ENV_FILE="${ENV_FILE:-/etc/daily-backup.env}"
BACKUP_DATABASES_INCLUDE="${BACKUP_DATABASES_INCLUDE:-}"
BACKUP_DATABASES_EXCLUDE="${BACKUP_DATABASES_EXCLUDE:-}"
BACKUP_SITES_INCLUDE="${BACKUP_SITES_INCLUDE:-}"
BACKUP_SITES_EXCLUDE="${BACKUP_SITES_EXCLUDE:-}"
BACKUP_FILES_INCLUDE="${BACKUP_FILES_INCLUDE:-}"
BACKUP_FILES_EXCLUDE="${BACKUP_FILES_EXCLUDE:-}"
# Populated by load_env_file when the file is rejected; reported after the lock
# is acquired so the message lands in the run's own log block.
env_error=""

# --- Env-file parser --------------------------------------------------------
# Apply one validated KEY/VALUE pair. The key must already have passed the
# whitelist in load_env_file; this dispatcher is intentionally not generic
# variable assignment, which would let a config file set PATH or IFS.
# Args: KEY VALUE. Globals written: the settings below. Always returns 0.
set_env_value() { # key value
    case "$1" in
        BACKUP_DATABASES_INCLUDE) BACKUP_DATABASES_INCLUDE="$2" ;;
        BACKUP_DATABASES_EXCLUDE) BACKUP_DATABASES_EXCLUDE="$2" ;;
        BACKUP_SITES_INCLUDE)     BACKUP_SITES_INCLUDE="$2" ;;
        BACKUP_SITES_EXCLUDE)     BACKUP_SITES_EXCLUDE="$2" ;;
        BACKUP_FILES_INCLUDE)     BACKUP_FILES_INCLUDE="$2" ;;
        BACKUP_FILES_EXCLUDE)     BACKUP_FILES_EXCLUDE="$2" ;;
        LOG_FILE)                 LOG_FILE="$2" ;;
    esac
}

# Read and validate the optional env file without executing it.
#
# The file is untrusted input even though it should be root-owned: a mistake in
# its ownership, mode or content must not run code as root. Checks, in order:
#   1. not a symlink (otherwise ownership/mode would describe the target),
#   2. owned by REQUIRED_OWNER,
#   3. mode 0600 or 0400,
#   4. readable,
#   5. only blank/comment lines and whitelisted KEY=VALUE lines.
# Values are collected in `pending` and only applied after the entire file has
# validated, so a bad line cannot leave a partially applied configuration.
# Quoted values may contain spaces; only the file pattern keys may span lines.
# A value containing $, a backtick or a backslash is rejected as a
# defence-in-depth measure against shell-like constructs.
#
# Args: FILE. Globals read: REQUIRED_OWNER. Globals written: env_error on
# failure, and settings via set_env_value on success.
# Returns: 0 when applied, 1 with env_error set when rejected.
load_env_file() {
    local file="$1" meta mode line key value q pair pat
    local -A pending=()
    [[ ! -L "$file" ]] || { env_error="$file must not be a symlink"; return 1; }
    meta=$(stat -c '%U:%G %a' "$file" 2>/dev/null) || { env_error="cannot stat $file"; return 1; }
    [[ "${meta% *}" == "$REQUIRED_OWNER" ]] || { env_error="$file must be owned by $REQUIRED_OWNER"; return 1; }
    mode="${meta##* }"
    [[ "$mode" == "600" || "$mode" == "400" ]] || { env_error="$file mode must be 0600 or 0400"; return 1; }
    [[ -r "$file" ]] || { env_error="cannot read $file"; return 1; }

    # Line parser: reject anything that is not an allowed assignment. This is a
    # whitelist, so future shell syntax (export, arrays, command substitution)
    # fails closed instead of being interpreted.
    while IFS= read -r line || [[ -n "$line" ]]; do
        [[ "$line" =~ ^[[:space:]]*(#.*)?$ ]] && continue
        if [[ "$line" =~ ^[[:space:]]*(BACKUP_DATABASES_INCLUDE|BACKUP_DATABASES_EXCLUDE|BACKUP_SITES_INCLUDE|BACKUP_SITES_EXCLUDE|BACKUP_FILES_INCLUDE|BACKUP_FILES_EXCLUDE|LOG_FILE)=(.*)$ ]]; then
            key="${BASH_REMATCH[1]}"; value="${BASH_REMATCH[2]}"
        else
            env_error="unsupported line in $file"; return 1
        fi
        q="${value:0:1}"
        # Quoted value: consume continuation lines until the closing quote. The
        # accumulated text is stripped of the quotes, and any quote left inside
        # is treated as stray rather than silently truncating the value.
        if [[ "$q" == "'" || "$q" == '"' ]]; then
            value="${value:1}"
            while [[ "$value" != *"$q" ]]; do
                IFS= read -r line || { env_error="unterminated quote for $key"; return 1; }
                value+=$'\n'"$line"
            done
            value="${value%"$q"}"
            [[ "$value" != *"$q"* ]] || { env_error="stray quote in $key"; return 1; }
        fi
        if [[ "$value" == *'$'* || "$value" == *'`'* || "$value" == *'\'* ]]; then
            env_error="forbidden character in $key"; return 1
        fi
        # Only the file pattern lists are allowed to be multi-line values.
        if [[ "$key" != BACKUP_FILES_INCLUDE && "$key" != BACKUP_FILES_EXCLUDE && "$value" == *$'\n'* ]]; then
            env_error="multi-line value not allowed for $key"; return 1
        fi
        # File patterns are relative to WEB_DIR. Reject absolute patterns and
        # any ".." path segment so prefixing can never resolve outside WEB_DIR.
        if [[ "$key" == BACKUP_FILES_INCLUDE || "$key" == BACKUP_FILES_EXCLUDE ]]; then
            while IFS= read -r pat; do
                [[ -n "${pat//[[:space:]]/}" ]] || continue
                if [[ "$pat" == /* ]]; then
                    env_error="$key pattern must be relative to $WEB_DIR"; return 1
                fi
                if [[ "/$pat/" == *"/../"* ]]; then
                    env_error="$key pattern must not contain .. path segments"; return 1
                fi
            done <<< "$value"
        fi
        pending[$key]="$value"
    done < "$file"

    # Each category accepts include or exclude, never both.
    for pair in DATABASES SITES FILES; do
        if [[ -n "${pending[BACKUP_${pair}_INCLUDE]:-}" && -n "${pending[BACKUP_${pair}_EXCLUDE]:-}" ]]; then
            env_error="BACKUP_${pair}_INCLUDE and BACKUP_${pair}_EXCLUDE are mutually exclusive"; return 1
        fi
    done

    # Commit only after the whole file validated (last duplicate wins).
    for key in "${!pending[@]}"; do set_env_value "$key" "${pending[$key]}"; done
}

# A missing env file is normal (defaults apply). A rejected file is recorded in
# env_error and logged as an error later, but the backup still runs with
# defaults: producing a backup with default paths is safer than producing none.
if [[ -e "$ENV_FILE" ]]; then
    load_env_file "$ENV_FILE" || true
fi

# --- Scope settings ---------------------------------------------------------
# Convert the validated configuration into arrays once. Database and site lists
# are whitespace-separated; file patterns are one per line with whitespace-only
# lines ignored so an empty quoted value adds no empty pattern. File patterns
# are relative to WEB_DIR and are prefixed with it before matching.
db_mode="all"
db_names=()
db_exclude_names=()
if [[ -n "$BACKUP_DATABASES_INCLUDE" ]]; then
    db_mode="include"
    read -r -a db_names <<< "$BACKUP_DATABASES_INCLUDE"
elif [[ -n "$BACKUP_DATABASES_EXCLUDE" ]]; then
    db_mode="exclude"
    read -r -a db_exclude_names <<< "$BACKUP_DATABASES_EXCLUDE"
fi

sites_mode="all"
site_include_names=()
site_exclude_names=()
if [[ -n "$BACKUP_SITES_INCLUDE" ]]; then
    sites_mode="include"
    read -r -a site_include_names <<< "$BACKUP_SITES_INCLUDE"
elif [[ -n "$BACKUP_SITES_EXCLUDE" ]]; then
    sites_mode="exclude"
    read -r -a site_exclude_names <<< "$BACKUP_SITES_EXCLUDE"
fi

file_mode="none"
file_include_patterns=()
file_exclude_patterns=()
if [[ -n "$BACKUP_FILES_INCLUDE" ]]; then
    while IFS= read -r pattern; do
        [[ -n "${pattern//[[:space:]]/}" ]] && file_include_patterns+=("${WEB_DIR%/}/$pattern")
    done <<< "$BACKUP_FILES_INCLUDE"
    [[ ${#file_include_patterns[@]} -gt 0 ]] && file_mode="include"
elif [[ -n "$BACKUP_FILES_EXCLUDE" ]]; then
    while IFS= read -r pattern; do
        [[ -n "${pattern//[[:space:]]/}" ]] && file_exclude_patterns+=("${WEB_DIR%/}/$pattern")
    done <<< "$BACKUP_FILES_EXCLUDE"
    [[ ${#file_exclude_patterns[@]} -gt 0 ]] && file_mode="exclude"
fi

# --- Log path discovery -----------------------------------------------------
# Same discovery convention as certbot-renew.sh: find the vhost containing
# 'SetEnv WPCONFIG_ENVNAME production', take the second field of its first
# CustomLog directive, and put daily-backup.log in that directory. This keeps
# backup logs with the other site logs so existing logrotate/monitoring sees
# them. LOG_FILE from the env file takes precedence.
LOG_ENABLED=1

if [[ -z "$LOG_FILE" ]] && log_dir=$(find_production_log_dir "$SITES_ENABLED_DIR"); then
    LOG_FILE="$log_dir/daily-backup.log"
fi

# Logging is diagnostic and must never stop a backup. If the destination cannot
# be found, created or written, warn on stderr and continue with the log
# disabled; the security plugin will then rely on its missing-heartbeat check.
if [[ -z "$LOG_FILE" ]]; then
    echo "WARNING: Cannot determine the backup log path (no production vhost with a CustomLog under $SITES_ENABLED_DIR). The backup will run without a structured log." >&2
    LOG_ENABLED=0
elif ! mkdir -p "$(dirname "$LOG_FILE")" 2>/dev/null; then
    echo "WARNING: Cannot create the backup log directory for $LOG_FILE. The backup will run without a structured log." >&2
    LOG_ENABLED=0
elif { [[ -f "$LOG_FILE" ]] && [[ ! -w "$LOG_FILE" ]]; } || { [[ ! -f "$LOG_FILE" ]] && [[ ! -w "$(dirname "$LOG_FILE")" ]]; }; then
    echo "WARNING: The backup log destination is not writable: $LOG_FILE. The backup will run without a structured log." >&2
    LOG_ENABLED=0
fi

# overall_status is monotonic: error outranks warning, and warning is only
# applied while the run is still ok. raise() is the only place that changes it.
overall_status="ok"
run_ts=$(date -Iseconds)
start_epoch=$(date +%s)

# --- Logging helpers --------------------------------------------------------
# Append one structured line. When logging is disabled this is a no-op so a
# logging problem can never fail a stage. Globals read: LOG_ENABLED, LOG_FILE.
# Returns the append status (normally 0).
log() {
    [[ $LOG_ENABLED -eq 1 ]] || return 0
    printf '%s\n' "$*" >> "$LOG_FILE"
}

# Fold a stage outcome into the overall run status. Error always wins; warning
# only downgrades ok. Args: error|warning. Globals written: overall_status.
# Returns 0 (an unrecognised severity is ignored).
raise() {
    case "$1:$overall_status" in
        error:*)    overall_status="error" ;;
        warning:ok) overall_status="warning" ;;
    esac
}

# Log a successful stage. Args: NAME [DURATION_SECONDS] [SIZE_BYTES]. The
# optional fields are omitted rather than logged empty so the collector can
# distinguish "not measured" from zero. Returns the log append status (normally
# 0).
step_ok() { # name [duration_seconds] [size_bytes]
    local line="step=$1 status=ok"
    [[ -n "${2:-}" ]] && line+=" duration_seconds=$2"
    [[ -n "${3:-}" ]] && line+=" size_bytes=$3"
    log "$line"
}

# Log a failed stage. Args: NAME EXIT_CODE [DURATION_SECONDS] [ERROR].
# The error text is flattened to one line and cut to 300 characters so a
# multi-line database or tar message cannot forge additional log fields.
# Returns the log append status (normally 0).
step_error() { # name exit_code [duration_seconds] [error]
    local line="step=$1 status=error exit_code=$2"
    [[ -n "${3:-}" ]] && line+=" duration_seconds=$3"
    [[ -n "${4:-}" ]] && line+=" error=\"$(printf '%s' "$4" | tr '\n' ' ' | cut -c1-300)\""
    log "$line"
}

# Log a stage that was deliberately not attempted. Args: NAME REASON.
# The reason is a stable token (for example backup_dir_missing) rather than
# free text, so the collector can classify skips. Returns the log append status
# (normally 0).
step_skipped() { log "step=$1 status=skipped reason=$2"; }

# Copy an artifact so the destination is always a fresh, private regular file.
# Remove first: overwriting in place would keep a pre-existing mode, owner or
# hard-link relationship, and could expose the new content through an existing
# link. Args: SRC DST. Returns non-zero if remove, copy or chmod fails.
secure_copy() { # src dst
    # Remove first so a pre-existing destination cannot keep its old mode or
    # hard-link/inode attributes; the new artifact is always created 0600.
    rm -f -- "$2" && cp -- "$1" "$2" && chmod 600 -- "$2"
}

# Force one or more paths to mode 0600. Kept as a named helper so call sites can
# turn a permission failure into an explicit step failure instead of ignoring
# it. Args: PATH... Returns 0 on success.
secure_chmod() { chmod 600 -- "$@"; }

# Log an optional stage that is disabled by configuration (for example S3
# without a mount point). Args: NAME REASON. Returns the log append status
# (normally 0).
step_disabled() { log "step=$1 status=disabled reason=$2"; }

# --- Lock: the only hard stop ----------------------------------------------
# fd 9 is held for the whole run. flock is advisory and released by the kernel
# when the process exits, so there is no stale-PID logic. The file content is
# irrelevant; only the open descriptor matters. A file that cannot be opened is
# an error, not contention: without it the script cannot guarantee exclusive
# access to the shared artifacts. Unlike contention, an open failure is reported
# in the main log so the collector sees run_status=error; stderr always gets the
# notice.
if ! { exec 9>"$LOCK_FILE"; } 2>/dev/null; then
    notice="run_status=error reason=lock_open_failed"
    if [[ $LOG_ENABLED -eq 1 ]]; then
        {
            echo "$SEPARATOR"
            echo "[$run_ts]"
            echo "$notice"
            echo "[$(date -Iseconds)] END"
            echo "$SEPARATOR"
        } >> "$LOG_FILE" 2>/dev/null
    fi
    echo "$notice: cannot open $LOCK_FILE" >&2
    exit 1
fi
if ! flock -n 9; then
    # Never touch the active run's log block: write the skip notice beside
    # the main log so the collector, which reads only $LOG_FILE, cannot see
    # an interleaved block. If logging is unavailable, the notice goes to stderr.
    # A skipped run is a normal, successful cron outcome (exit 0), not an error.
    notice="run_status=skipped reason=already_running"
    if [[ $LOG_ENABLED -eq 1 ]]; then
        {
            echo "$SEPARATOR"
            echo "[$run_ts]"
            echo "$notice"
            echo "[$(date -Iseconds)] END"
            echo "$SEPARATOR"
        } >> "${LOG_FILE}.skipped" 2>/dev/null || echo "$notice" >&2
    else
        echo "$notice" >&2
    fi
    exit 0
fi
# The lock is held, so this run owns the log block from here to the summary.
log "$SEPARATOR"
log "[$run_ts]"
step_ok lock
# A rejected env file is reported only now, when the message can be written to
# this run's block. Defaults are still used, but the run is marked failed so the
# misconfiguration is visible and fixed.
if [[ -n "$env_error" ]]; then
    step_error env_file 1 "" "$env_error; settings ignored"; raise error
fi

# --- Preconditions ----------------------------------------------------------
# MySQL credentials come from MY_CNF through the client's default file lookup.
# They must exist and be private (0600/0400); a world-readable credentials file
# is treated as a failure, and the DB stages are skipped rather than run without
# a trustworthy login.
my_cnf_ok=0
my_cnf_mode=$(stat -c %a "$MY_CNF" 2>/dev/null || true)
if [[ -f "$MY_CNF" ]] && [[ "$my_cnf_mode" == "600" || "$my_cnf_mode" == "400" ]]; then
    my_cnf_ok=1; step_ok my_cnf
else
    step_error my_cnf 1 "" "missing or permissions are not 600 or 400"; raise error
fi

# Prepare the backup directory as the required owner with mode 0700. Refuse a
# symlink first: install/stat would otherwise follow it and the check could
# approve a directory outside the intended tree. Re-stat afterwards because
# install(1) is a convenience, not the security boundary: both owner and mode
# must match exactly before any artifact is written.
backup_dir_ok=0
owner_user="${REQUIRED_OWNER%%:*}"; owner_group="${REQUIRED_OWNER##*:}"
if [[ ! -L "$BACKUP_DIR" ]] \
    && err=$(install -d -m 700 -o "$owner_user" -g "$owner_group" "$BACKUP_DIR" 2>&1) \
    && [[ "$(stat -c '%U:%G %a' "$BACKUP_DIR" 2>/dev/null)" == "$REQUIRED_OWNER 700" ]]; then
    backup_dir_ok=1; step_ok backup_dir
else
    step_error backup_dir 1 "" "cannot prepare $BACKUP_DIR as $REQUIRED_OWNER 0700 (not a symlink) ${err:-}"; raise error
fi

# The web root must exist before tar is asked to archive site directories.
web_dir_ok=0
if [[ -d "$WEB_DIR" ]]; then
    web_dir_ok=1; step_ok web_dir
else
    step_error web_dir 1 "" "directory not found"; raise error
fi

# A live server is required for the database stages. mysqladmin reads MY_CNF
# implicitly, so this also proves that the credentials work. If the config file
# was rejected, skip the ping with that reason instead of producing a second,
# misleading authentication error.
mysql_ok=0
if [[ $my_cnf_ok -eq 1 ]]; then
    if mysqladmin ping >/dev/null 2>&1; then
        mysql_ok=1; step_ok mysql_ping
    else
        step_error mysql_ping 1 "" "mysqladmin ping failed"; raise error
    fi
else
    step_skipped mysql_ping my_cnf_invalid
fi

# One reason token drives every downstream DB skip, so the collector can tell
# "credentials unusable" from "server unreachable" without parsing messages.
db_skip_reason=""
if [[ $mysql_ok -ne 1 ]]; then
    if [[ $my_cnf_ok -ne 1 ]]; then
        db_skip_reason="my_cnf_invalid"
    else
        db_skip_reason="mysql_unreachable"
    fi
fi

# Resolve the database selection once for both optimize and dump. Include lists
# are used as-is; exclude lists need the server's database list, minus exact
# matches and the virtual schemas mysqldump --all-databases skips anyway.
db_list_error=""
if [[ $mysql_ok -eq 1 && "$db_mode" == "exclude" ]]; then
    out=$(mysql -NBe 'SHOW DATABASES' 2>&1); rc=$?
    if [[ $rc -ne 0 ]]; then
        db_list_error="cannot list databases: $(printf '%s' "$out" | tr '\n' ' ' | cut -c1-200)"
    else
        declare -A db_excluded=()
        for name in "${db_exclude_names[@]}"; do db_excluded["$name"]=1; done
        while IFS= read -r name; do
            [[ -n "$name" ]] || continue
            case "$name" in information_schema|performance_schema|ndbinfo) continue ;; esac
            [[ -n "${db_excluded[$name]:-}" ]] && continue
            db_names+=("$name")
        done <<< "$out"
    fi
fi

# --- Optimize (secondary) ---------------------------------------------------
# Table optimization can reduce dump size and is helpful but not required for a
# restorable backup, so a failure is only a warning.
if [[ $mysql_ok -eq 1 ]]; then
    t=$(date +%s)
    if [[ -n "$db_list_error" ]]; then
        step_error mysqlcheck 1 $(( $(date +%s) - t )) "$db_list_error"; raise warning
    elif [[ "$db_mode" != "all" && ${#db_names[@]} -eq 0 ]]; then
        step_skipped mysqlcheck no_databases
    else
        if [[ "$db_mode" == "all" ]]; then
            mysqlcheck -Aos >/dev/null 2>&1; rc=$?
        else
            mysqlcheck -os --databases "${db_names[@]}" >/dev/null 2>&1; rc=$?
        fi
        if [[ $rc -eq 0 ]]; then
            step_ok mysqlcheck $(( $(date +%s) - t ))
        else
            step_error mysqlcheck "$rc" $(( $(date +%s) - t )) "mysqlcheck failed"; raise warning
        fi
    fi
else
    step_skipped mysqlcheck "$db_skip_reason"
fi

# --- Database dump (primary) ------------------------------------------------
# Remove the old dump before writing: mysqldump via > would truncate anyway, but
# removing also breaks any hard link and guarantees a fresh inode with the umask
# applied. A failed dump can leave a partial file; it is forced to 0600 below
# and is never promoted to weekly/monthly or offsite because dump_ok stays 0.
#
# The redirect order is deliberate: 2>&1 sends stderr into the captured command
# substitution, then > sends only stdout to the dump file. Reversing them would
# mix error text into the SQL and could hide the failure.
#
# --single-transaction gives InnoDB a consistent snapshot without locking the
# whole server; --quick streams rows instead of buffering them. The explicit
# database mode adds flags needed by managed MySQL/RDS accounts that cannot
# read the mysql schema or take global locks: --no-tablespaces avoids PROCESS,
# --lock-tables=false avoids LOCK TABLES, and --set-gtid-purged=OFF keeps the
# dump restorable on a server without GTID state.
dump_ok=0
if [[ $mysql_ok -eq 1 && $backup_dir_ok -eq 1 ]]; then
    t=$(date +%s)
    rm -f -- "$MYSQL_DUMP"
    if [[ -n "$db_list_error" ]]; then
        rc=1; err="$db_list_error"
    elif [[ "$db_mode" != "all" && ${#db_names[@]} -eq 0 ]]; then
        rc=1; err="no databases selected"
    elif [[ "$db_mode" == "all" ]]; then
        err=$(mysqldump --all-databases --single-transaction --quick 2>&1 > "$MYSQL_DUMP"); rc=$?
    else
        err=$(mysqldump --databases "${db_names[@]}" --single-transaction --quick --no-tablespaces --lock-tables=false --set-gtid-purged=OFF 2>&1 > "$MYSQL_DUMP"); rc=$?
    fi
    d=$(( $(date +%s) - t ))
    # Enforce privacy even if umask was changed by a caller or the dump failed
    # halfway. A chmod failure is a real artifact-integrity failure, so it turns
    # an otherwise successful dump into an error.
    [[ ! -e "$MYSQL_DUMP" ]] || secure_chmod "$MYSQL_DUMP" 2>/dev/null || { rc=1; err="chmod 600 failed on $MYSQL_DUMP"; }
    if [[ $rc -eq 0 ]]; then
        dump_ok=1
        step_ok mysqldump "$d" "$(stat -c %s "$MYSQL_DUMP" 2>/dev/null || echo 0)"
    else
        step_error mysqldump "$rc" "$d" "$err"; raise error
    fi
else
    # No dump means the backup set is incomplete, so this is an error even when
    # a preceding precondition already raised one; raise() is idempotent.
    if [[ $mysql_ok -ne 1 ]]; then step_skipped mysqldump "$db_skip_reason"
    else step_skipped mysqldump backup_dir_missing; fi
    raise error
fi

# --- Web archive (primary) --------------------------------------------------
# Select site public_html directories according to BACKUP_SITES_INCLUDE or
# BACKUP_SITES_EXCLUDE (default: every "$WEB_DIR"/*/public_html). debug.log is
# always excluded because WordPress can leave very large debug logs that are
# not part of the restorable site. File patterns are relative to WEB_DIR and
# have been prefixed with WEB_DIR/: exclude patterns go to tar --exclude, while
# include patterns are matched with find -path so `*` matches across '/', like
# tar's exclude matching. Patterns with spaces survive as array elements.
#
# Only */public_html directories are archived, not the whole site tree: logs,
# .htpasswd and other server-managed files live outside public_html and should
# not be copied offsite. tar stores paths without the leading slash, so the
# archive restores relative to the directory chosen by the operator.
web_ok=0
if [[ $web_dir_ok -eq 1 && $backup_dir_ok -eq 1 ]]; then
    t=$(date +%s)
    site_err=""
    site_paths=()
    case "$sites_mode" in
        include)
            for site_name in "${site_include_names[@]}"; do
                site_path="$WEB_DIR/$site_name/public_html"
                if [[ -d "$site_path" ]]; then
                    site_paths+=("$site_path")
                else
                    site_err="included site not found: $site_name"
                    break
                fi
            done
            ;;
        exclude)
            declare -A site_excluded=()
            for site_name in "${site_exclude_names[@]}"; do site_excluded["$site_name"]=1; done
            for site_path in "$WEB_DIR"/*/public_html; do
                [[ -d "$site_path" ]] || continue
                site_dir="${site_path%/public_html}"
                site_name="${site_dir##*/}"
                [[ -n "${site_excluded[$site_name]:-}" ]] && continue
                site_paths+=("$site_path")
            done
            ;;
        all)
            for site_path in "$WEB_DIR"/*/public_html; do
                [[ -d "$site_path" ]] && site_paths+=("$site_path")
            done
            ;;
    esac
    [[ -z "$site_err" && ${#site_paths[@]} -eq 0 ]] && site_err="no sites selected"

    # Replace rather than overwrite in place, for the same inode/privacy reason
    # as the SQL dump.
    rm -f -- "$WEB_ARCHIVE"
    err=""; rc=0
    if [[ -n "$site_err" ]]; then
        rc=2; err="$site_err"
    elif [[ "$file_mode" == "include" ]]; then
        # GNU tar has no creation-time include pattern; build a NUL-separated
        # member list with find and pass it to tar with --null. The redirect
        # order captures find's stderr while sending its stdout to the file.
        find_expr=( \( )
        first=1
        for pattern in "${file_include_patterns[@]}"; do
            [[ $first -eq 1 ]] || find_expr+=( -o )
            find_expr+=( -path "$pattern" )
            first=0
        done
        find_expr+=( \) ! -path '*/wp-content/debug.log' -print0 )
        file_list=$(mktemp /tmp/lyquix.XXXXXX 2>/dev/null) || { rc=2; file_list=""; err="cannot create temporary file list"; }
        if [[ -n "$file_list" ]]; then
            find_err=$(find "${site_paths[@]}" "${find_expr[@]}" 2>&1 > "$file_list"); find_rc=$?
            if [[ $find_rc -ne 0 ]]; then
                rc=2; err="$find_err"
            elif [[ ! -s "$file_list" ]]; then
                rc=2; err="no files matched include patterns"
            else
                err=$(tar --null --no-recursion -czf "$WEB_ARCHIVE" -T "$file_list" 2>&1); rc=$?
            fi
            rm -f -- "$file_list"
        fi
    else
        tar_args=(--exclude='*/wp-content/debug.log')
        if [[ "$file_mode" == "exclude" ]]; then
            for pattern in "${file_exclude_patterns[@]}"; do
                tar_args+=(--exclude="$pattern")
            done
        fi
        err=$(tar -czf "$WEB_ARCHIVE" "${tar_args[@]}" "${site_paths[@]}" 2>&1); rc=$?
    fi
    d=$(( $(date +%s) - t ))
    [[ ! -e "$WEB_ARCHIVE" ]] || secure_chmod "$WEB_ARCHIVE" 2>/dev/null || { rc=2; err="chmod 600 failed on $WEB_ARCHIVE"; }
    # tar exit 1 means a file changed while it was read (busy logs/caches);
    # the archive is still complete, so only exit 2+ is a failure.
    if [[ $rc -le 1 ]]; then
        web_ok=1
        step_ok web_archive "$d" "$(stat -c %s "$WEB_ARCHIVE" 2>/dev/null || echo 0)"
    else
        step_error web_archive "$rc" "$d" "$err"; raise error
    fi
else
    if [[ $web_dir_ok -ne 1 ]]; then step_skipped web_archive web_dir_missing
    else step_skipped web_archive backup_dir_missing; fi
    raise error
fi

# --- Weekly / monthly retention copies (secondary) --------------------------
# The cron job runs daily at 00:30. On Sundays (date +%w == 0) the current
# artifacts are also written as weekly.*; on the 1st (date +%d == 01) as
# monthly.*. The daily files remain in place; these are extra snapshots. The
# .sql retention files are also rotated/compressed by
# /etc/logrotate.d/mysql-backup; the tar.gz copies are left in place.
#
# copy_period copies only artifacts that succeeded. `attempted` counts those,
# `failed` counts copy errors. No artifacts at all means the primary stages
# already failed, so the period is skipped instead of raising a duplicate error.
# If only one artifact exists, the copies that can be made are reported as ok;
# the missing primary artifact still drives run_status=error. A partial copy
# failure is secondary: there is still a usable daily backup, so it downgrades
# the run to warning rather than failing it.
copy_period() { # weekly|monthly
    local period="$1" attempted=0 failed=0
    if [[ $dump_ok -eq 1 ]]; then
        attempted=$(( attempted + 1 ))
        secure_copy "$MYSQL_DUMP" "$BACKUP_DIR/$period.sql" || failed=$(( failed + 1 ))
    fi
    if [[ $web_ok -eq 1 ]]; then
        attempted=$(( attempted + 1 ))
        secure_copy "$WEB_ARCHIVE" "$BACKUP_DIR/$period.tar.gz" || failed=$(( failed + 1 ))
    fi
    if [[ $attempted -eq 0 ]]; then
        step_skipped "$period" daily_artifact_missing
    elif [[ $failed -gt 0 ]]; then
        step_error "$period" 1 "" "$failed copy(ies) failed"; raise warning
    else
        step_ok "$period"
    fi
}
if [[ "$(date +%w)" -eq 0 ]]; then copy_period weekly; else step_skipped weekly not_sunday; fi
if [[ "$(date +%d)" == "01" ]]; then copy_period monthly; else step_skipped monthly not_first_of_month; fi

# --- Offsite copy (primary when configured) ---------------------------------
# Enabled by the presence of the S3 mount directory. Files are not encrypted
# client-side, so the bucket must be private with server-side encryption (for
# s3fs: no public ACL, use_sse). Nothing is mounted or copied when the
# directory does not exist; a configured target that fails to mount or copy is
# an error.
if [[ ! -d "$S3_MOUNT_POINT" ]]; then
    step_disabled s3 no_mount_point
else
    s3_ok=1
    s3_synced=0
    # Mount lazily, then verify again: mount(8) can return success without the
    # path actually becoming a mount point. s3_ok records the transport state,
    # while s3_synced records whether at least one artifact was copied.
    mountpoint -q "$S3_MOUNT_POINT" || mount "$S3_MOUNT_POINT" 2>/dev/null || s3_ok=0
    mountpoint -q "$S3_MOUNT_POINT" || s3_ok=0

    # The SQL dump is compressed into a single tar.gz for transport. It is
    # created only after a successful dump, and a failure to create or chmod it
    # disables the offsite step; the local daily.sql is left untouched.
    if [[ $s3_ok -eq 1 && $dump_ok -eq 1 ]]; then
        { rm -f -- "$MYSQL_DUMP.tar.gz" && tar -czf "$MYSQL_DUMP.tar.gz" "$MYSQL_DUMP" 2>/dev/null && secure_chmod "$MYSQL_DUMP.tar.gz"; } || s3_ok=0
        if [[ $s3_ok -eq 1 ]]; then
            # daily is replaced every run; weekly/monthly are refreshed only on
            # their day, so a failed run on another day cannot delete history.
            secure_copy "$MYSQL_DUMP.tar.gz" "$S3_MOUNT_POINT/daily.sql.tar.gz" && s3_synced=1 || s3_ok=0
            [[ "$(date +%w)" -eq 0 ]] && { secure_copy "$MYSQL_DUMP.tar.gz" "$S3_MOUNT_POINT/weekly.sql.tar.gz" && s3_synced=1 || s3_ok=0; }
            [[ "$(date +%d)" == "01" ]] && { secure_copy "$MYSQL_DUMP.tar.gz" "$S3_MOUNT_POINT/monthly.sql.tar.gz" && s3_synced=1 || s3_ok=0; }
        fi
    fi
    # The web archive is already compressed; copy it directly under the same
    # daily/weekly/monthly naming scheme.
    if [[ $s3_ok -eq 1 && $web_ok -eq 1 ]]; then
        secure_copy "$WEB_ARCHIVE" "$S3_MOUNT_POINT/daily.tar.gz" && s3_synced=1 || s3_ok=0
        [[ "$(date +%w)" -eq 0 ]] && { secure_copy "$WEB_ARCHIVE" "$S3_MOUNT_POINT/weekly.tar.gz" && s3_synced=1 || s3_ok=0; }
        [[ "$(date +%d)" == "01" ]] && { secure_copy "$WEB_ARCHIVE" "$S3_MOUNT_POINT/monthly.tar.gz" && s3_synced=1 || s3_ok=0; }
    fi

    if [[ $s3_ok -eq 1 && $s3_synced -eq 1 ]]; then
        step_ok s3
    elif [[ $s3_ok -eq 1 ]]; then
        # Mount is usable but there was nothing to copy: primary steps already
        # raised the error, so do not raise again.
        step_skipped s3 daily_artifact_missing
    else
        step_error s3 1 "" "mount or copy failed"; raise error
    fi
fi

# --- Summary ----------------------------------------------------------------
# Close the block that the collector parses. finished_at and duration cover the
# whole run, including stages that were skipped. Warnings exit 0: they need
# attention but still produced a usable backup; only error exits 1.
log "run_status=$overall_status"
log "finished_at=$(date -Iseconds) duration_seconds=$(( $(date +%s) - start_epoch ))"
log "[END]"
log "$SEPARATOR"
# Blank line separates consecutive blocks when the log is read by a human.
log ""

[[ "$overall_status" == "error" ]] && exit 1
exit 0
