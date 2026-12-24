#!/usr/bin/env bash
# Version: 6.0.0
# --- File header -------------------------------------------------------------
# wp-cron.sh - run WordPress cron for every enabled site that sets
# DISABLE_WP_CRON.
#
# PURPOSE
#   WordPress normally fires due cron events on front-end page loads. The
#   generated wp-config.php sets WordPress's DISABLE_WP_CRON switch to true, so
#   core no longer spawns cron on a page load. This job reads the same define to
#   select sites and requests each selected site's /wp-cron.php over HTTP from
#   127.0.0.1 once a minute, so due events do not depend on a visitor arriving.
#
# WHO RUNS IT / SCHEDULE
#   Installed as /usr/local/sbin/wp-cron.sh (root:root 0750) and started every
#   minute by the managed root-crontab block from templates/24.04/cron/root-crontab.tpl. The script needs root to
#   read the 0600 site-auth files and write the log; the HTTP request itself runs as
#   www-data inside Apache, so WordPress never executes as root.
#
# USAGE
#   wp-cron.sh [--dry-run] [--once <site>]
#     --dry-run      print what would run; no locks, requests or log writes
#     --once <site>  handle only the site with this ServerName. The global sweep
#                    lock is skipped, but the per-site lock still applies.
#
# INPUTS
#   - /etc/apache2/sites-enabled/*.conf: ServerName, ServerAlias, DocumentRoot,
#     SetEnv WPCONFIG_ENVNAME / WPCONFIG_CANONICAL_HOST, bind address, port and
#     SSLEngine. They are parsed as text; Apache is not queried.
#   - /srv/www/<name>/public_html/wp-config.php (or the WordPress-supported
#     copy one level up) and the static detector wp-cron-detect.php.
#   - /etc/lyquix/site-auth/<ServerName>.env for staging/development (root
#     0600, AUTH_USER/AUTH_PASSWORD), written by site-setup.sh and
#     secrets-update.sh through common.sh write_site_auth().
#   - Environment overrides for tests and unusual layouts: SITES_ENABLED_DIR,
#     SITE_AUTH_DIR, WEB_ROOT, LOG_FILE, LOCK_DIR, DETECT_PHP, PHP_BIN,
#     CURL_BIN, MAX_TIME, VERBOSE.
#
# OUTPUTS
#   - One HTTP request per eligible site/document root to
#     <scheme>://<request-host>[:port]/wp-cron.php?doing_wp_cron, connected to
#     127.0.0.1 through curl --resolve so no DNS or public interface is used.
#   - /var/log/lyquix/wp-cron.log with structured key=value lines. It is created
#     private (umask 077) and logrotate recreates it as 640 root:root; on a dry
#     run the same lines go to stdout and the log is not touched.
#   - Exit 0 after a sweep (individual site failures are logged and do not stop
#     the others), 1 for startup failures or an unknown --once site, 2 for usage.
#
# SECURITY AND CORRECTNESS RATIONALE
#   - Virtual hosts are keyed by resolved document root, not by ServerName: two
#     names for one site (www/non-www, an extra alias) must never run cron
#     concurrently. The global lock serialises sweeps; a per-document-root lock
#     serialises one site across sweeps and manual --once runs.
#   - DocumentRoot must be exactly $WEB_ROOT/<name>/public_html, also after
#     realpath: a vhost that points outside the web root, or a symlinked
#     public_html/wp-config.php, is skipped and logged instead of being read.
#   - Only wildcard, _default_, 0.0.0.0, 127.0.0.1 and localhost binds are
#     requested. A vhost bound to a specific address is reported as unreachable
#     over loopback rather than guessed at.
#   - The hostname stays in the URL/Host header while the connection goes to
#     127.0.0.1, so the site sees its normal name (WordPress and the .htaccess
#     redirects depend on it) without depending on public DNS or hairpin NAT.
#   - Basic auth is read without executing the auth file, and only from a regular
#     file (no symlink) with mode 0600 owned by the current user. Credentials are
#     passed to curl through a config on stdin (-K -), never on the command line
#     or in the log, and are never logged.
#   - Production never receives credentials, even if a site-auth file exists. A
#     missing or unrecognized environment is skipped (fail closed), so a new
#     vhost cannot silently inherit credentials or be triggered unauthenticated.
#   - Redirects are not followed and any non-2xx response is a failure: a
#     production .htaccess redirect means the request used the wrong host, not
#     that cron ran.
#
# RELATED FILES
#   scripts/lib/24.04/wp/wp-cron-detect.php (static DISABLE_WP_CRON detection),
#   scripts/lib/24.04/shared/common.sh (write_site_auth and log helpers),
#   templates/24.04/public_html/wp-config.php.tpl (defines DISABLE_WP_CRON),
#   lamp-ubuntu.sh (installs this script, the cron.d entry and logrotate),
#   tests/test-wp-cron.sh and tests/test-wp-cron-runtime.sh.
# --- Shell options -----------------------------------------------------------
# -u turns a misspelled variable into a hard error instead of an empty value
# that could silently skip a site. There is deliberately no -e: one failing site
# must be logged and must not abort the rest of the sweep; every failure that
# matters is checked explicitly below.

# Authorized entry point for the library guard.
LYQUIX_ENTRYPOINT=1

set -u
# Any file created implicitly (temporary curl error capture, lock files) is
# private by default; the log directory is created separately with 0750.
umask 077
# Shared helper for the site-auth file format written by common.sh's
# write_site_auth. The structured one-line logger below stays local because its
# key=value format is the contract consumed by the monitoring plugin.
LIB_DIR=/usr/local/lib/lyquix
[[ -r "$LIB_DIR/shared/common.sh" ]] || { echo "Missing $LIB_DIR/shared/common.sh, run lamp-ubuntu.sh first" >&2; exit 1; }
. "$LIB_DIR/shared/common.sh"

# --- Configuration defaults and CLI parsing ---------------------------------
# Every path has a production default, so cron needs no environment. The
# overrides exist for tests and for a non-standard layout; all are resolved once
# at startup so a later change cannot make two functions disagree.
SITES_ENABLED_DIR="${SITES_ENABLED_DIR:-/etc/apache2/sites-enabled}"
SITE_AUTH_DIR="${SITE_AUTH_DIR:-/etc/lyquix/site-auth}"
WEB_ROOT="${WEB_ROOT:-/srv/www}"
LOG_FILE=/var/log/lyquix/wp-cron.log
LOCK_DIR="${LOCK_DIR:-/run/lock}"
DETECT_PHP="${DETECT_PHP:-/usr/local/lib/lyquix/wp/wp-cron-detect.php}"
PHP_BIN="${PHP_BIN:-php}"
CURL_BIN="${CURL_BIN:-curl}"
MAX_TIME="${MAX_TIME:-60}"
VERBOSE="${VERBOSE:-0}"

DRY_RUN=0
ONCE_SITE=""
# Field separator for the parsed vhost records. A unit separator cannot occur in
# a hostname, path or SetEnv value, so splitting with IFS="$SEP" cannot collide
# with data the way a space, colon or comma could.
SEP=$'\037'

# usage: print the one-line synopsis to stderr.
#   Args: none. Globals: ${0##*/} (basename shown in the message). Returns: 0;
#   the caller decides whether the exit status is 0 (--help) or 2 (bad usage).
usage() { printf 'usage: %s [--dry-run] [--once <site>]\n' "${0##*/}" >&2; }

# Both --once SITE and --once=SITE are accepted (the tests and cron wrappers use
# both forms). An empty value is rejected instead of falling through to a full
# sweep, and an unknown option is a usage error so a typo in cron is noticed.
while [[ $# -gt 0 ]]; do
	case "$1" in
	--dry-run) DRY_RUN=1 ;;
	--once)
		[[ $# -ge 2 && -n "$2" ]] || { usage; exit 2; }
		ONCE_SITE=$2
		shift
		;;
	--once=*)
		ONCE_SITE=${1#--once=}
		[[ -n "$ONCE_SITE" ]] || { usage; exit 2; }
		;;
	-h | --help) usage; exit 0 ;;
	*) usage; exit 2 ;;
	esac
	shift
done

# --- Logging helpers ---------------------------------------------------------
# Values are logged as key=value; keep them on one line without secrets
# clean VALUE: sanitise untrusted text for a log line.
#   Args: one value. Globals: none. Returns: 0; prints the value with every
#   character outside a conservative safe set replaced by '?' and truncates it
#   to 200 characters. This prevents a newline or quote in a vhost name or a
#   curl error message from forging a second log record or breaking parsing.
clean() { printf '%s' "$1" | tr -c '[:alnum:]._:/@=,+ -' '?' | cut -c1-200; }

# log LEVEL KEY=VALUE...
#   Args: level first, then already formatted key=value fields. Globals:
#   DRY_RUN, LOG_FILE. Returns: 0. In a dry run the line goes to stdout and the
#   real log is untouched. Otherwise it is appended to LOG_FILE; if that append
#   fails, the same line goes to stderr so a full disk does not hide failures.
log() { # log LEVEL KEY=VALUE...
	local level=$1 line
	shift
	line="ts=$(date -Iseconds) level=$level $*"
	if [[ $DRY_RUN -eq 1 ]]; then
		printf '%s\n' "$line"
	elif ! printf '%s\n' "$line" >>"$LOG_FILE" 2>/dev/null; then
		printf '%s\n' "$line" >&2
	fi
}

# note KEY=VALUE...: log an informational line only in a dry run or with
#   VERBOSE=1. Args: key=value fields. Globals: DRY_RUN, VERBOSE (via log).
#   Returns: 0. Routine skips (no wp-config, DISABLE_WP_CRON not set, a duplicate
#   document root) are kept out of the normal log to keep it focused on state
#   changes and failures; dry-run still explains them.
note() { if [[ $DRY_RUN -eq 1 || "$VERBOSE" == 1 ]]; then log info "$@"; fi; }

# The log directory is root-managed, but a failed mkdir must not kill the run
# before log() has a chance to report it to stderr.
if [[ $DRY_RUN -eq 0 ]]; then
	install -d -m 750 "$(dirname "$LOG_FILE")" 2>/dev/null || true
fi

# --- Virtual host parsing ----------------------------------------------------
# parse_vhosts: print one SEP-delimited record for every <VirtualHost> block in
# SITES_ENABLED_DIR/*.conf.
#   Args: none. Globals: SITES_ENABLED_DIR, SEP. Returns: 0; one line per block.
#   Field order: file, ServerName, DocumentRoot, WPCONFIG_ENVNAME, ssl, port,
#   bind address, WPCONFIG_CANONICAL_HOST.
#   The parser is intentionally a small awk state machine:
#     - only lines inside <VirtualHost ...> ... </VirtualHost> are considered,
#       and blank/comment lines are ignored;
#     - the first ServerName and DocumentRoot in a block win, which keeps a
#       hand-edited duplicate deterministic (the generated vhosts have one each);
#     - <VirtualHost addr:port> supplies the bind address and port; a bare port
#       is also detected so an SSL vhost is known from its port;
#     - SSLEngine on marks the block as TLS even on a non-standard port;
#     - SetEnv values are recorded without their quotes.
#   Reading the files as text avoids running Apache -S, which is slower, can
#   require root, and produces output that is harder to parse than these
#   generated files; a parsing miss shows up as a missing site in the log.
parse_vhosts() {
	local file
	for file in "$SITES_ENABLED_DIR"/*.conf; do
		[[ -f "$file" ]] || continue
		awk -v sep="$SEP" '
			function strip(v) { gsub(/^["\047]|["\047]$/, "", v); return v }
			{
				line = $0
				sub(/^[ \t]+/, "", line)
				if (line == "" || line ~ /^#/) next
				n = split(line, a, /[ \t]+/)
				d = tolower(a[1])
				if (d == "<virtualhost") {
					invh = 1; name = ""; root = ""; envname = ""; canonical = ""; ssl = 0; port = 80
					addr = a[2]; sub(/>.*$/, "", addr)
					ahost = addr
					if (addr ~ /:[0-9]+$/) { port = addr; sub(/^.*:/, "", port); sub(/:[0-9]+$/, "", ahost) }
					if (ahost == "") ahost = "*"
					if (port == 443) ssl = 1
					next
				}
				if (d == "</virtualhost>") {
					if (invh) printf "%s%s%s%s%s%s%s%s%s%s%s%s%s%s%s\n", FILENAME, sep, name, sep, root, sep, envname, sep, ssl, sep, port, sep, ahost, sep, canonical
					invh = 0
					next
				}
				if (!invh) next
				if (d == "servername" && name == "") { name = strip(a[2]); sub(/:[0-9]+$/, "", name) }
				else if (d == "documentroot" && root == "") { root = strip(a[2]); sub(/\/+$/, "", root) }
				else if (d == "setenv" && a[2] == "WPCONFIG_ENVNAME") envname = strip(a[3])
				else if (d == "setenv" && a[2] == "WPCONFIG_CANONICAL_HOST") canonical = tolower(strip(a[3]))
				else if (d == "sslengine" && tolower(a[2]) == "on") ssl = 1
			}' "$file"
	done
}

# valid_host HOST: accept only a DNS-shaped hostname.
#   Args: candidate ServerName. Globals: none. Returns: 0/1.
#   The name reaches a URL, a curl --resolve argument and the site-auth filename,
#   so wildcards, spaces, slashes, leading dots and other non-DNS shapes are
#   rejected before use. Starting and ending with an alphanumeric keeps '.',
#   '..' and an empty label out; interior dots/hyphens are normal DNS.
valid_host() { [[ "$1" =~ ^[A-Za-z0-9]([A-Za-z0-9.-]*[A-Za-z0-9])?$ ]]; }

# reachable_bind ADDRESS: decide whether a request to 127.0.0.1 can reach
#   the vhost. Args: the <VirtualHost> address without its port. Globals: none.
#   Returns: 0 for '*', '_default_', 0.0.0.0, 127.0.0.1 and localhost; 1
#   otherwise. A vhost bound only to a public or private interface address would
#   not answer on loopback, so it is reported instead of being requested and
#   logged as a spurious connection failure.
reachable_bind() { [[ "$1" == '*' || "$1" == _default_ || "$1" == 0.0.0.0 || "$1" == 127.0.0.1 || "$1" == localhost ]]; }

# --- Group virtual hosts by ServerName ---------------------------------------
# site_rec[host]       root, env, ssl and port of the chosen twin
# site_ssl[host]       1 when the chosen twin is TLS
# site_env[host]       first non-empty WPCONFIG_ENVNAME among the twins
# site_unreach[host]   bind address of a vhost that cannot be reached on loopback

# site_canonical[host] last non-empty WPCONFIG_CANONICAL_HOST among the twins
# site_order           first-seen order, so duplicate-docroot handling is stable
# A TLS twin is preferred because its record carries the HTTPS port and scheme;
# the plain twin may be the only one with SetEnv, so environment and the
# canonical host are merged across both. A host that has a reachable twin is not
# reported in the unreachable pass below.
declare -A site_rec=() site_ssl=() site_env=() site_unreach=() site_canonical=()
site_order=()
while IFS="$SEP" read -r _file host root envname ssl port bind canonical; do
	[[ -n "$host" && -n "$root" ]] || continue
	valid_host "$host" || { note "site=$(clean "$host") status=skipped reason=invalid-servername"; continue; }
	if ! reachable_bind "$bind"; then
		site_unreach[$host]=$bind
		continue
	fi
	if [[ -z "${site_rec[$host]+x}" ]]; then
		site_order+=("$host")
		site_rec[$host]="$root$SEP$envname$SEP$ssl$SEP$port"
		site_ssl[$host]=$ssl
	elif [[ "$ssl" == 1 && "${site_ssl[$host]}" != 1 ]]; then
		site_rec[$host]="$root$SEP$envname$SEP$ssl$SEP$port"
		site_ssl[$host]=1
	fi
	# A virtual host without SetEnv takes the environment of its twin; the canonical host of both twins counts.
	[[ -z "$envname" || -n "${site_env[$host]:-}" ]] || site_env[$host]=$envname
	[[ -z "$canonical" ]] || site_canonical[$host]=$canonical
done < <(parse_vhosts)

# Report bind-only failures once per host, and only when no other twin was
# reachable. The ONCE_SITE filter keeps a targeted run quiet about other sites.
for host in "${!site_unreach[@]}"; do
	[[ -z "${site_rec[$host]+x}" ]] || continue
	if [[ -z "$ONCE_SITE" || "$ONCE_SITE" == "$host" ]]; then
		log warn "site=$host status=skipped reason=bound-address bind=$(clean "${site_unreach[$host]}") (not reachable through 127.0.0.1)"
	fi
done

# --- Document root and wp-config resolution ----------------------------------
# check_docroot ROOT: validate the vhost DocumentRoot and resolve it.
#   Args: ROOT as written in the vhost. Globals: WEB_ROOT. Sets the globals
#   site_real_root (resolved DOCROOT) and site_real_base (resolved
#   $WEB_ROOT/<name>), but only on a successful return.
#   Returns:
#     0  valid: the path is exactly $WEB_ROOT/<name>/public_html and resolves
#        there after realpath;
#     1  outside the web root, not in the expected shape, or not resolvable:
#        routine, ignored;
#     2  a symlink/path escape: the resolved path is not the expected one, which
#        is security-relevant and reported.
#   WEB_ROOT itself is resolved because /srv/www can be a mount point or a
#   symlink; comparing resolved paths prevents a symlinked public_html from
#   making this root-run script read another site's (or an arbitrary) config.
#   The name pattern excludes '/', so it cannot traverse, and requires an
#   alphanumeric first character so '.' and '..' are not valid names.
check_docroot() {
	local root=$1 rest name real web_real
	[[ "$root" == "$WEB_ROOT"/* ]] || return 1
	rest=${root#"$WEB_ROOT"/}
	[[ "$rest" =~ ^([A-Za-z0-9][A-Za-z0-9._-]*)/public_html$ ]] || return 1
	name=${BASH_REMATCH[1]}
	web_real=$(realpath -e -- "$WEB_ROOT" 2>/dev/null) || return 1
	real=$(realpath -e -- "$root" 2>/dev/null) || return 1
	[[ "$real" == "$web_real/$name/public_html" ]] || return 2
	site_real_root=$real
	site_real_base="$web_real/$name"
	return 0
}

# wpconfig_path DOCROOT: locate the WordPress config for a site.
#   Args: DOCROOT. Globals: none. Returns: 0 and prints the path when found,
#   1 otherwise.
#   WordPress itself supports wp-config.php one level above the document root,
#   but only when that directory is not another WordPress install. The
#   wp-settings.php check mirrors that rule: without it, a parent directory that
#   happens to contain a WordPress tree would be picked up by mistake.
wpconfig_path() { # wpconfig_path DOCROOT
	if [[ -f "$1/wp-config.php" ]]; then
		printf '%s\n' "$1/wp-config.php"
	elif [[ -f "$(dirname "$1")/wp-config.php" && ! -f "$(dirname "$1")/wp-settings.php" ]]; then
		printf '%s\n' "$(dirname "$1")/wp-config.php"
	else
		return 1
	fi
}

# curl_quote VALUE: escape a value for a double-quoted curl config entry.
#   Args: one value. Globals: none. Returns: 0 and prints the escaped value.
#   Backslashes are doubled first, then double quotes are escaped, so the result
#   can be embedded as user = "<value>" in the config written to curl stdin. The
#   order matters: escaping quotes first would leave the newly added backslashes
#   unescaped.
curl_quote() { local v=${1//\\/\\\\}; printf '%s' "${v//\"/\\\"}"; }

# --- Canonical host and request execution ------------------------------------
# The name a request must use: production's .htaccess redirects everything except the canonical hostname,
# which the production vhost records in SetEnv WPCONFIG_CANONICAL_HOST. Other environments keep ServerName.
#   Args: SERVERNAME, ENVNAME. Globals: site_canonical. Returns: 0 and prints the host name.
request_host() { # request_host SERVERNAME ENVNAME
	local host=$1 envname=$2
	if [[ "$envname" == production && -n "${site_canonical[$host]:-}" ]]; then
		printf '%s' "${site_canonical[$host]}"
	else
		printf '%s' "$host"
	fi
}

# run_site HOST: validate and trigger one site (runs in its own subshell when
# started by the sweep).
#   Args: HOST is a ServerName key of site_rec. Globals read: site_rec,
#   site_env, site_real_* (set by check_docroot), DRY_RUN, LOCK_DIR, MAX_TIME,
#   PHP_BIN, DETECT_PHP, CURL_BIN. Returns: 0 for every per-site outcome,
#   including skips and request failures, so the sweep continues; fatal startup
#   problems are handled once before the sweep.
#   Order of checks is a security funnel:
#     1. resolve and confine the document root;
#     2. locate wp-config.php and prove it resolves inside that site;
#     3. ask the detector whether cron is actually disabled (never execute it);
#     4. apply the environment/credential policy;
#     5. only then take the site lock and make the request.
#   A site that fails any check is logged with a stable reason= value and never
#   receives a request, so a misconfigured vhost cannot make the root cron read
#   or contact something it should not.
run_site() { # run_site HOST (runs in its own subshell when started by the sweep)
	local host=$1 root envname ssl port scheme default_port url config config_real detected auth_rc use_auth=0 rc
	local site_real_root site_real_base real req_host
	IFS="$SEP" read -r root envname ssl port <<<"${site_rec[$host]}"
	# The TLS twin may omit SetEnv: fall back to the environment recorded from
	# the plain twin instead of treating the site as unknown.
	envname=${envname:-${site_env[$host]:-}}
	if [[ "$ssl" == 1 ]]; then
		scheme=https
		default_port=443
	else
		scheme=http
		default_port=80
	fi
	req_host=$(request_host "$host" "$envname")
	url="$scheme://$req_host"
	# Omit the port on the standard port so Host and the production rewrite see
	# the same value a normal browser would send.
	[[ "$port" == "$default_port" ]] || url="$url:$port"
	url="$url/wp-cron.php?doing_wp_cron"

	# The document root must be $WEB_ROOT/<name>/public_html, also after symlinks are resolved
	check_docroot "$root"
	rc=$?
	if [[ $rc -eq 1 ]]; then
		note "site=$host status=skipped reason=docroot-outside-web-root"
		return 0
	elif [[ $rc -ne 0 ]]; then
		log error "site=$host status=skipped reason=docroot-symlink-escape"
		return 0
	fi
	if ! config=$(wpconfig_path "$site_real_root"); then
		note "site=$host status=skipped reason=no-wp-config"
		return 0
	fi
	# Re-resolve the config: an ordinary file is fine, but a symlink that leaves
	# the site (for example to /etc or another site) is an escape and would make
	# the root-run detector read a file that site does not own.
	config_real=$(realpath -e -- "$config" 2>/dev/null)
	if [[ "$config_real" != "$site_real_root/wp-config.php" && "$config_real" != "$site_real_base/wp-config.php" ]]; then
		log error "site=$host status=skipped reason=wp-config-symlink-escape"
		return 0
	fi
	# The detector only tokenizes the file. Any answer other than exactly "1"
	# (a commented/false define, a detector error, missing tokenizer) is treated
	# as "cron not disabled" and the site is skipped: fail closed.
	detected=$("$PHP_BIN" "$DETECT_PHP" "$config_real" 2>/dev/null)
	if [[ "$detected" != 1 ]]; then
		note "site=$host status=skipped reason=disable-cron-not-set"
		return 0
	fi

	# Staging and development sit behind Basic auth; production never receives credentials;
	# a missing or unrecognized environment never gets credentials and is not triggered
	# For staging/development a missing auth file only disables the auth header (the
	# request may then be refused by the site's own Basic auth), while an unusable
	# file is an error: silently continuing would hide a permissions problem.
	# An unknown environment is skipped rather than guessed, so a new vhost cannot
	# be triggered without an explicit production/staging/development marker.
	case "$envname" in
	production) ;;
	staging | development)
		read_site_auth "$SITE_AUTH_DIR" "$host"
		auth_rc=$?
		case "$auth_rc" in
		0) use_auth=1 ;;
		2)
			log error "site=$host env=$envname status=skipped reason=site-auth-unusable"
			return 0
			;;
		*) note "site=$host env=$envname auth=missing" ;;
		esac
		;;
	*)
		log warn "site=$host env=$(clean "${envname:-unknown}") status=skipped reason=unknown-environment"
		return 0
		;;
	esac

	if [[ $DRY_RUN -eq 1 ]]; then
		log info "site=$host env=${envname:-unknown} status=dry-run url=${url} resolve=$req_host:${port}:127.0.0.1 auth=$([[ $use_auth -eq 1 ]] && echo yes || echo no)"
		return 0
	fi

	# One request per site at a time, also against a manual --once: the lock is named after the resolved
	# document root ($WEB_ROOT/<name>/public_html), so every ServerName of one site shares it.
	# FD 8 is per-subshell, so two different sites can run concurrently while two
	# names of the same site cannot.
	exec 8>"$LOCK_DIR/lyquix-wp-cron.${site_real_base##*/}.lock" || { log error "site=$host status=failed reason=lock-open"; return 0; }
	if ! flock -n 8; then
		log warn "site=$host env=${envname:-unknown} status=skipped reason=site-locked"
		return 0
	fi

	local start end http rc err_file err args
	err_file=$(mktemp "${TMPDIR:-/tmp}/wp-cron.XXXXXX") || { log error "site=$host status=failed reason=mktemp"; return 0; }
	# curl options, and why each is needed:
	#   -q                  ignore root's ~/.curlrc, which could change any option;
	#   --silent --show-error  quiet cron output, but keep errors;
	#   --fail              HTTP >= 400 becomes a non-zero exit;
	#   --noproxy '*'       a proxy environment variable must not intercept a
	#                       loopback request (and would see the Basic auth);
	#   --proto "=$scheme"  allow exactly http or https, no silent upgrade;
	#   --max-time          a hung site cannot hold the sweep for ever;
	#   --resolve           connect to 127.0.0.1 while keeping the real Host name;
	#   --output /dev/null  the body is irrelevant and could be huge;
	#   --write-out         return only the status code for the log.
	args=(-q --silent --show-error --fail --noproxy '*' --proto "=$scheme" --max-time "$MAX_TIME"
		--resolve "$req_host:$port:127.0.0.1" --user-agent lyquix-wp-cron
		--output /dev/null --write-out '%{http_code}')
	start=$(date +%s%N)
	if [[ $use_auth -eq 1 ]]; then
		# Credentials go through a curl config on stdin (-K -): they are not in
		# argv (/proc/<pid>/cmdline is world-readable) and not in the log. The
		# config syntax requires escaping, done by curl_quote.
		http=$(printf 'user = "%s:%s"\n' "$(curl_quote "$site_auth_user")" "$(curl_quote "$site_auth_password")" |
			"$CURL_BIN" "${args[@]}" -K - "$url" 2>"$err_file")
	else
		http=$("$CURL_BIN" "${args[@]}" "$url" 2>"$err_file" </dev/null)
	fi
	rc=$?
	end=$(date +%s%N)
	# curl errors can be long and multi-line; clean() keeps the log parsable.
	err=$(clean "$(head -c 400 "$err_file")")
	rm -f "$err_file"
	if [[ $rc -eq 0 && ! "$http" =~ ^2[0-9][0-9]$ ]]; then
		# Redirects are not followed and are never a success. --fail only treats
		# >= 400 as an error, so a 3xx needs this explicit check; rc=100 is a
		# local sentinel that distinguishes "wrong HTTP status" from a curl error.
		rc=100
	fi
	if [[ $rc -eq 0 ]]; then
		log info "site=$host env=${envname:-unknown} status=ok http=$(clean "$http") ms=$(((end - start) / 1000000)) auth=$([[ $use_auth -eq 1 ]] && echo yes || echo no)"
	else
		log error "site=$host env=${envname:-unknown} status=failed $([[ $rc -eq 100 ]] && echo reason=http-status || echo "curl_rc=$rc") http=$(clean "$http") ms=$(((end - start) / 1000000)) auth=$([[ $use_auth -eq 1 ]] && echo yes || echo no) err=\"$err\""
	fi
	return 0
}

# --- Target selection and global lock ----------------------------------------
targets=()
if [[ -n "$ONCE_SITE" ]]; then
	# --once names a ServerName that must exist as a reachable vhost. An unknown
	# name is a hard error (1) so a typo in a manual command is not silent.
	if [[ -z "${site_rec[$ONCE_SITE]+x}" ]]; then
		log error "site=$(clean "$ONCE_SITE") status=failed reason=unknown-site"
		exit 1
	fi
	targets=("$ONCE_SITE")
else
	# One target per resolved document root: the first ServerName (in file order) wins
	# A second name for an already seen root is skipped with a note, so cron runs
	# once per site even when www/non-www or an extra alias are enabled. Hosts
	# that fail check_docroot are still added to targets so run_site() can log
	# their skip reason; only successfully resolved roots are deduplicated.
	declare -A seen_root=()
	for host in "${site_order[@]}"; do
		IFS="$SEP" read -r root _rest <<<"${site_rec[$host]}"
		if check_docroot "$root"; then
			if [[ -n "${seen_root[$site_real_root]:-}" ]]; then
				note "site=$host status=skipped reason=duplicate-docroot same-as=${seen_root[$site_real_root]}"
				continue
			fi
			seen_root[$site_real_root]=$host
		fi
		targets+=("$host")
	done
	if [[ $DRY_RUN -eq 0 ]]; then
		# The global lock keeps two minute-cron sweeps from overlapping when a
		# slow site pushes one run past the next minute. It is non-blocking and
		# exits 0: the work is already being done by the other run. --once skips
		# this lock on purpose, but run_site still takes the per-site lock.
		exec 9>"$LOCK_DIR/lyquix-wp-cron.lock" || { log error "status=failed reason=global-lock-open"; exit 1; }
		if ! flock -n 9; then
			log warn "status=skipped reason=previous-run-still-active"
			exit 0
		fi
	fi
fi

# Missing tools are startup failures, not per-site skips: without php the
# detector cannot decide anything, and without curl no site can be triggered.
# Checked only when there is work, so a server with no sites needs neither tool.
if [[ ${#targets[@]} -gt 0 ]]; then
	command -v "$PHP_BIN" >/dev/null 2>&1 || { log error "status=failed reason=php-missing"; exit 1; }
	command -v "$CURL_BIN" >/dev/null 2>&1 || { log error "status=failed reason=curl-missing"; exit 1; }
	[[ -r "$DETECT_PHP" ]] || { log error "status=failed reason=detector-missing"; exit 1; }
fi

# --- Dispatch ----------------------------------------------------------------
# A dry run is sequential and side-effect free. A real sweep starts one
# background subshell per site; 9>&- closes the inherited global-lock descriptor
# so a child cannot keep the sweep lock open after the parent exits. Each child
# takes its own FD 8 site lock. wait collects them; run_site always returns 0,
# and per-site failures are already in the log.
for host in "${targets[@]}"; do
	if [[ $DRY_RUN -eq 1 ]]; then
		run_site "$host"
	else
		( run_site "$host" ) 9>&- &
	fi
done
wait
exit 0
