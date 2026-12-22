#!/bin/bash
# Version: 6.0.0
#
# secrets-update.sh - rotate database passwords and regenerate the site configuration bundle.
#
# Purpose:
#   For existing sites created by site-setup.sh (or lamp-ubuntu.sh), collect the domains and
#   database credentials again, generate a fresh wp-config.php, wp-secrets.php, .htaccess*,
#   .htpasswd, deploy-config.php and deploy.php bundle, and optionally change the MySQL passwords
#   and install the new files into all three environments in one run.
#   It is not a fresh-install script and takes no options; it cannot be limited to one environment.
#   It only applies to WordPress servers: when /etc/lyquix/features.env (written by lamp-ubuntu.sh)
#   records CONFIGURE_WORDPRESS=0 there is no wp-secrets.php to rotate and the script stops before
#   any change. A missing file means WordPress (servers installed before the file existed).
#
# Who runs it:
#   root, interactively, normally as /usr/local/sbin/secrets-update.sh (root:root 0750, installed
#   by lamp-ubuntu.sh). There are no command-line options.
#
# Inputs and prompts:
#   - confirmation, main/staging/development domains (the canonical production host is detected
#     and can be changed), and database name/user/password for each environment;
#   - whether to rotate the database passwords and install the new files;
#   - the git repository URL and the branch of each environment;
#   - WPCONFIG_ENCKEY/WPCONFIG_ENCIV from /etc/apache2/conf-available/lyquix.conf, or
#     manual entry if the include is missing.
#   /root/.my.cnf supplies MySQL root access and identifies the server: a local host uses
#   localhost application accounts, an external one uses the recorded host/port and accounts from
#   any host.
#
# Generated files and side effects:
#   - a new root-only /root/lamp-setup-* directory with the complete bundle, credentials.txt,
#     secrets-update.log and previous/ backups of the files it replaces;
#   - /etc/lyquix/site-auth/<staging|development domain>.env is always rewritten, even when the
#     operator declines the rotation, because wp-cron.sh reads it;
#   - if rotation is accepted, all three MySQL users get the entered passwords and all three sites
#     receive the new files. Environments are processed production -> staging -> development; a
#     failure stops the run and rolls back only the failing environment (earlier ones stay new);
#   - WordPress salts are new, so existing WordPress logins are invalidated.
#
# Security rationale:
#   The bundle is generated and validated completely before MySQL is touched. The current
#   passwords are read and decrypted first so a failed install can be rolled back. Plaintext
#   database and WordPress secrets live only in shell variables: wp-secrets.php and deploy-config.php
#   contain AES-256-CBC ciphertext, SQL travels through stdin, MySQL output is suppressed (it can
#   echo the statement on errors), and neither the log nor the console receives a secret. The deploy tokens
#   and the static htpasswd password are written only to the root-only credentials.txt. Bundle
#   files are 0600 in /root and installed as root:www-data 0440/0640.
#
# Related files:
#   scripts/lib/24.04/common.sh, templates/24.04/*.tpl, scripts/sbin/24.04/site-setup.sh,
#   scripts/sbin/24.04/file-permissions.sh, scripts/sbin/24.04/wp-cron.sh.

# Fail fast: -e stops on an unchecked command, -u rejects unset variables, -o pipefail keeps the
# status of a failing pipeline stage, and -E makes trap_err run inside functions and subshells too.
set -Eeuo pipefail

# --- Bootstrap: shared library, error trap and required privileges --------------------------
# The library and templates are installed by lamp-ubuntu.sh in a fixed root-owned location.
# common.sh provides logging, prompts, validation, encryption, template rendering, MySQL option
# file checks, install_site_files() and the generated-file lists used throughout this script.
LIB_DIR=/usr/local/lib/lyquix
[[ -r "$LIB_DIR/common.sh" ]] || { echo "Missing $LIB_DIR/common.sh, run lamp-ubuntu.sh first" >&2; exit 1; }
. "$LIB_DIR/common.sh"
trap trap_err ERR

# The script changes MySQL and replaces files in /srv/www; root is mandatory.
require_root

TEMPLATE_DIR="$LIB_DIR/templates"
SECRETS_CONF=/etc/apache2/conf-available/lyquix.conf
MYSQL_CNF=/root/.my.cnf
# Derive the connection facts from the option file the installer already wrote. Local servers use
# localhost users; an external server uses the recorded host/port and application users from any host.
MYSQL_HOST=$(mysql_cnf_host "$MYSQL_CNF") || die "cannot read $MYSQL_CNF; run lamp-ubuntu.sh first"
MYSQL_PORT=$(mysql_cnf_port "$MYSQL_CNF") || die "cannot read $MYSQL_CNF; run lamp-ubuntu.sh first"
if mysql_host_is_local "$MYSQL_HOST"; then
	MYSQL_MODE=local
	MYSQL_HOST=localhost
	MYSQL_ACCOUNT_HOST=localhost
else
	MYSQL_MODE=external
	MYSQL_ACCOUNT_HOST=%
fi
SITE_ROOT=/srv/www
# The complete set that must exist in the bundle and is installed into every site. .htpasswd is in
# the site root; the other files go into public_html.
SITE_FILES=(wp-config.php wp-secrets.php .htaccess .htaccess.404 .htaccess.redirects .htaccess.production .htaccess.staging .htaccess.development deploy-config.php deploy.php .htpasswd)
SITE_AUTH_DIR=/etc/lyquix/site-auth
DIVIDER="\n***************************************\n\n"

# --- Domain input and validation ------------------------------------------------------------


# load_encryption_key [SECRETS_CONF]
#   Read WPCONFIG_ENCKEY and WPCONFIG_ENCIV from the root-only Apache include, asking for both only
#   when either is missing. The key is never rotated here: existing wp-secrets.php files must stay
#   decryptable, and a new key would silently invalidate them.
#   Globals set: ENC_KEY, ENC_IV. Returns 0 after both match 64/32 hex characters; dies otherwise,
#   before a setup directory or any output file is created.
load_encryption_key() {
	local conf=${1:-$SECRETS_CONF}
	# Read only the two SetEnv directives; an absent/unreadable file yields empty values so the
	# operator gets the manual-entry prompt instead of an immediate abort.
	ENC_KEY=$(awk '$1=="SetEnv" && $2=="WPCONFIG_ENCKEY" {print $3; exit}' "$conf" 2>/dev/null || true)
	ENC_IV=$(awk '$1=="SetEnv" && $2=="WPCONFIG_ENCIV" {print $3; exit}' "$conf" 2>/dev/null || true)
	if [[ -z "$ENC_KEY" || -z "$ENC_IV" ]]; then
		printf '%b' "$DIVIDER"
		echo "WARNING: Encryption keys (ENC_KEY and/or ENC_IV) could not be read from $conf."
		ask_nonempty "Please enter the Encryption Key (WPCONFIG_ENCKEY, 64 hex characters): " ENC_KEY
		ask_nonempty "Please enter the Encryption Initialization Vector (WPCONFIG_ENCIV, 32 hex characters): " ENC_IV
	fi
	[[ "$ENC_KEY" =~ ^[0-9a-fA-F]{64}$ ]] || die "invalid ENC_KEY"
	[[ "$ENC_IV" =~ ^[0-9a-fA-F]{32}$ ]] || die "invalid ENC_IV"
}

# ask_domains
#   Prompt for the production domain and the staging/development domains. The canonical production
#   hostname is read from the existing vhost or production .htaccess and offered for confirmation,
#   so a rerun keeps the current redirect direction unless the operator changes it. Sets the global
#   `domains` array and canonical_host, then validates uniqueness. Returns 0; input errors re-prompt.
ask_domains() {
	local canonical_default
	ask_domain "Please enter the main domain (e.g. example.com, without www): " domain
	canonical_default=$(detect_canonical_host "$domain" "${VHOST_DIR:-/etc/apache2/sites-available}")
	canonical_host=$(choose_canonical_host "$domain" "$canonical_default")

	stg_domain="stg.$domain"
	echo "Suggested staging domain: $stg_domain"
	ask_yes_no "Would you like to keep this as your staging domain?" y || ask_domain "Enter your staging domain: " stg_domain

	dev_domain="dev.$domain"
	echo "Suggested development domain: $dev_domain"
	ask_yes_no "Would you like to keep this as your development domain?" y || ask_domain "Enter your development domain: " dev_domain

	log_msg "Main domain: $domain"
	log_msg "Canonical production hostname: $canonical_host"
	log_msg "Staging domain: $stg_domain"
	log_msg "Development domain: $dev_domain"

	domains=([production]=$domain [staging]=$stg_domain [development]=$dev_domain)
	check_unique_domains
}

# ask_credentials
#   Prompt for the database name, user and password of every environment with the same validation
#   as site-setup.sh: names use only letters/digits/underscore, passwords are read hidden and
#   repeated and may not contain quotes, backslashes or control characters, because they are
#   embedded in quoted SQL string literals. Fills the dbnames/dbusers/dbpasss arrays declared by
#   main. Returns 0; invalid input re-prompts.
ask_credentials() {
	local env suffix
	for env in "${environments[@]}"; do
		case "$env" in staging) suffix="_stg" ;; development) suffix="_dev" ;; *) suffix="" ;; esac
		printf '\nPlease set name for the %s database, user and password\n' "$env"
		ask_db_identifier "${env^} database name (recommended: use domain without TLD${suffix:+ followed by $suffix}): " dbnames[$env]
		ask_db_username "${env^} database user (recommended: use same as database name): " dbusers[$env]
		ask_password "${env^} database password: " dbpasss[$env]
	done
}

# check_unique_db_users
#   Reject two environments sharing a MySQL account. Rotation and rollback address an account by
#   user name, so a shared account would make rolling back one environment change the other
#   environment's password too. Each pair is compared once, in environment order; dies on a
#   duplicate, before the bundle is generated or MySQL is touched.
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

# --- Reading and decrypting stored secrets --------------------------------------------------
# read_live_secret FILE GROUP KEY
#   Print the stored, still-encrypted value of KEY inside the GROUP block of a generated
#   wp-secrets.php. PHP parses the file, so the extraction follows the same syntax WordPress will
#   use instead of a fragile shell regex. Prints nothing and returns 1 when the file, group or key
#   is missing or unreadable; the caller converts that into a "no database was changed" error.
read_live_secret() {
	php -r '
$src = @file_get_contents($argv[1]);
if ($src === false) exit(1);
if (!preg_match("/\x27" . preg_quote($argv[2], "/") . "\x27\s*=>\s*\[(.*?)\]/s", $src, $block)) exit(1);
if (!preg_match("/\x27" . preg_quote($argv[3], "/") . "\x27\s*=>\s*\x27([^\x27]*)\x27/", $block[1], $m)) exit(1);
echo $m[1];
' "$1" "$2" "$3"
}

# decrypt_value VALUE KEY LEGACY_IV
#   Decrypt a value produced by encrypt_value(). Current values have the form
#   "iv_hex:cipher_base64" with a fresh per-value IV; files written by older releases are plain
#   base64 with the fixed IV, which is why LEGACY_IV is still accepted. KEY and LEGACY_IV are fed
#   through stdin, not argv, so they are not visible in the process list.
#   Prints the plaintext. Returns 1 for malformed input, a wrong key/IV or an empty result; callers
#   treat all three as "cannot read the current credentials" and stop before changing anything.
decrypt_value() {
	printf '%s\n%s\n%s' "$2" "$3" "$1" | php -r '
[$key, $legacy_iv, $value] = explode("\n", stream_get_contents(STDIN), 3);
if (preg_match("/^([0-9a-fA-F]{32}):(.+)$/", $value, $m)) { $iv = $m[1]; $cipher = $m[2]; } else { $iv = $legacy_iv; $cipher = $value; }
$plain = openssl_decrypt($cipher, "AES-256-CBC", hex2bin($key), 0, hex2bin($iv));
if ($plain === false || $plain === "") exit(1);
echo $plain;
'
}

# read_old_credentials
#   Read and decrypt the current DB_USER and DB_PASSWORD of every live site before anything is
#   changed, storing the passwords in old_dbpasss[env]. It also verifies that each live site uses
#   exactly the database user entered in this run: rolling back a different account would change an
#   account the site does not use (or fail to restore the real one).
#   Globals read: MYSQL_CNF, SITE_ROOT, domains, dbusers_plain, ENC_KEY, ENC_IV.
#   Globals set: old_dbpasss. Returns 0; dies on a missing/unreadable/undecryptable file or a user
#   mismatch. Every failure message ends with "no database was changed", the guarantee the caller
#   relies on before it starts rotating. Ordering is critical: this must finish before the first
#   password change, otherwise a later install failure could not be rolled back.
read_old_credentials() {
	local env file enc user
	secure_mysql_cnf "$MYSQL_CNF" || die "$MYSQL_CNF is missing or cannot be secured (0600 root:root), it is created by lamp-ubuntu.sh"
	for env in "${environments[@]}"; do
		file="$SITE_ROOT/${domains[$env]}/public_html/wp-secrets.php"
		[[ -f "$file" && ! -L "$file" ]] || die "cannot read the current configuration of the $env site ($file), no database was changed"
		enc=$(read_live_secret "$file" DB_USER "$env") || die "cannot find DB_USER of the $env site in $file, no database was changed"
		user=$(decrypt_value "$enc" "$ENC_KEY" "$ENC_IV") || die "cannot decrypt DB_USER of the $env site, no database was changed"
		[[ "$user" == "${dbusers_plain[$env]}" ]] \
			|| die "the $env site uses a different database user than the one entered, the password of another account cannot be rolled back; no database was changed"
		enc=$(read_live_secret "$file" DB_PASSWORD "$env") || die "cannot find DB_PASSWORD of the $env site in $file, no database was changed"
		old_dbpasss[$env]=$(decrypt_value "$enc" "$ENC_KEY" "$ENC_IV") || die "cannot decrypt DB_PASSWORD of the $env site, no database was changed"
	done
	log_msg "Read the current database credentials of every site (not logged)"
}

# --- MySQL password changes ------------------------------------------------------------------
# alter_user USER PASSWORD
#   Change the password of USER@MYSQL_ACCOUNT_HOST (localhost on a local server). MySQL authenticates with /root/.my.cnf and the ALTER
#   statement is read from stdin, so neither the MySQL root password nor the new account password
#   appears in argv. stderr is captured because MySQL can echo the failing statement; only the
#   numeric error code is reported, and stdout is discarded.
#   Returns 0 on success, 1 on failure. The caller decides whether the failure is fatal without a
#   rollback (the password change itself failed) or requires restoring the old password (a later
#   install failed).
alter_user() {
	local user=$1 pass=$2 err rc=0 code
	err=$(mysql --defaults-extra-file="$MYSQL_CNF" 2>&1 >/dev/null <<EOF
ALTER USER '$(sql_str "$user")'@'$(sql_str "$MYSQL_ACCOUNT_HOST")' IDENTIFIED BY '$(sql_str "$pass")';
EOF
	) || rc=$?
	if ((rc != 0)); then
		code=$(grep -oE -m1 'ERROR [0-9]+' <<<"$err" || true)
		log_error "MySQL ALTER USER failed (${code:-no error code}, MySQL output suppressed)"
		return 1
	fi
}

# site_dest ENV NAME
#   Print the live destination of one generated file. .htpasswd lives in the site root, outside
#   public_html, so Apache can use it but a visitor cannot download it; all other names go into
#   public_html. Pure function: no globals are changed, returns 0.
site_dest() {
	local env=$1 name=$2
	if [[ "$name" == .htpasswd ]]; then
		printf '%s' "$SITE_ROOT/${domains[$env]}/.htpasswd"
	else
		printf '%s' "$SITE_ROOT/${domains[$env]}/public_html/$name"
	fi
}

# --- Preflight, install and rollback helpers -------------------------------------------------
# preflight_site_files
#   Check, without changing anything, that every site's public_html is a real directory, that all
#   generated files exist as regular non-symlink files in the setup directory, and that no live
#   destination is a directory or symlink. This runs before the first password change, so a path
#   problem cannot leave MySQL and the site files out of sync.
#   No arguments. Globals read: SETUP_DIR, SITE_ROOT, domains, environments, SITE_FILES.
#   Returns 0; dies on the first problem.
preflight_site_files() {
	local env name dest site
	for env in "${environments[@]}"; do
		site="$SITE_ROOT/${domains[$env]}"
		[[ -d "$site/public_html" && ! -L "$site/public_html" ]] || die "$site/public_html is not a directory"
		for name in "${SITE_FILES[@]}"; do
			[[ -f "$SETUP_DIR/$name" && ! -L "$SETUP_DIR/$name" ]] || die "missing or invalid generated file: $SETUP_DIR/$name"
			dest=$(site_dest "$env" "$name")
			[[ ! -d "$dest" && ! -L "$dest" ]] || die "refusing to install over a directory or symlink: $dest"
		done
	done
}

# install_site_env ENV
#   Install the validated bundle into one site with install_site_files() (root:www-data 0440/0640,
#   --force --backup). Existing files are copied to the root-only setup directory first; the
#   installer validates and stages every copy before renaming, so a failed check or copy leaves the
#   site intact. A failure during the rename phase can leave a partial install, which is why the
#   caller keeps TOUCHED and rolls back.
#   TOUCHED is reset first and then filled from SITE_FILES_TOUCHED, the installer's exact list of
#   names that may have been renamed into place, so a later rollback restores exactly those.
#   Returns the installer's status; globals set: TOUCHED.
install_site_env() {
	local env=$1 rc=0
	TOUCHED=()
	install_site_files "$SETUP_DIR" "$SITE_ROOT/${domains[$env]}" --force --backup "$SETUP_DIR/previous/${domains[$env]}" || rc=$?
	TOUCHED=("${SITE_FILES_TOUCHED[@]}")
	return "$rc"
}

# restore_site_env ENV
#   Undo install_site_env for the names in TOUCHED. If a previous version exists under
#   $SETUP_DIR/previous/<domain>, it is copied next to the destination and renamed over it, which
#   replaces the file atomically; if the file did not exist before, the destination is removed.
#   A failure on one file does not stop the other files, but sets the return status to 1 so the
#   caller can report an incomplete rollback instead of claiming success.
#   Globals read: TOUCHED, SETUP_DIR, domains. Returns 0 when every file was restored, 1 otherwise.
restore_site_env() {
	local env=$1 name dest tmp backup_dir rc=0
	backup_dir="$SETUP_DIR/previous/${domains[$env]}"
	for name in "${TOUCHED[@]}"; do
		dest=$(site_dest "$env" "$name")
		tmp="$dest.lyquix-new"
		if [[ -e "$backup_dir/$name" ]]; then
			{ cp -a "$backup_dir/$name" "$tmp" && mv -f "$tmp" "$dest"; } || { rm -f "$tmp"; rc=1; }
		else
			rm -f "$tmp" "$dest" || rc=1
		fi
	done
	return "$rc"
}

# report_rotation FAILED_ENV ROTATED_ENV...
#   Report a three-way summary after a failure: environments already rotated and installed, the one
#   that failed, and the ones never attempted. The fixed environment order keeps the message stable
#   and warns the operator that earlier sites are now new while later ones are still old.
#   No globals are changed. Returns 0.
report_rotation() {
	local failed=$1 env
	shift
	local -a rotated=("$@") done_list=() failed_list=() pending=()
	for env in "${environments[@]}"; do
		if [[ " ${rotated[*]} " == *" $env "* ]]; then
			done_list+=("$env")
		elif [[ "$env" == "$failed" ]]; then
			failed_list+=("$env")
		else
			pending+=("$env")
		fi
	done
	log_error "Rotated (new password and new files installed): ${done_list[*]:-none}"
	log_error "Failed: ${failed_list[*]:-none}"
	log_error "Not changed (not attempted): ${pending[*]:-none}"
}

# rotate_and_install
#   Preflight, then process every environment in the fixed order. For each one: change the MySQL
#   password, install the new files, and only then move on. Keeping the old password in
#   old_dbpasss is what makes the install step reversible.
#   If the ALTER fails, no file was installed for that environment; the run stops and reports the
#   earlier successes. If the install fails, the touched files are restored first and then the old
#   database password, so files and database match again. Environments already rotated stay new;
#   report_rotation() makes that explicit. A failed rollback is CRITICAL because files and password
#   may now disagree.
#   Globals read: environments, domains, dbusers_plain, dbpasss_plain, old_dbpasss.
#   Returns 0 after all three; dies on any failure.
rotate_and_install() {
	local env rollback_ok
	local -a rotated=()
	# Nothing is changed if any site or destination fails these checks.
	preflight_site_files
	for env in "${environments[@]}"; do
		log_msg "Rotating the $env environment"
		if ! alter_user "${dbusers_plain[$env]}" "${dbpasss_plain[$env]}"; then
			report_rotation "$env" "${rotated[@]}"
			die "the password of the $env database user was not changed; $env keeps its current files"
		fi
		if ! install_site_env "$env"; then
			rollback_ok=1
			log_error "Installing the new files for the $env site failed, rolling back"
			# Order matters: restore the files while the new password is still in place, then put
			# the old password back. The destination backup is the source of truth for the rollback.
			restore_site_env "$env" || rollback_ok=0
			alter_user "${dbusers_plain[$env]}" "${old_dbpasss[$env]}" || rollback_ok=0
			report_rotation "$env" "${rotated[@]}"
			if ((rollback_ok)); then
				die "the $env site was rolled back to its previous files and database password"
			fi
			die "CRITICAL: the rollback of the $env site was incomplete, its files and database password may not match; previous files are in $SETUP_DIR/previous/${domains[$env]}"
		fi
		rotated+=("$env")
		log_msg "Rotated the $env environment and installed its files"
	done
}

# --- New bundle generation -------------------------------------------------------------------
# generate_secret_files
#   Render the new bundle into the already-created root-only $SETUP_DIR. Takes no arguments.
#   Globals read: SETUP_DIR, TEMPLATE_DIR, ENC_KEY, domains, dbnames, dbusers, dbpasss (already
#   encrypted by main), canonical_host, SITE_AUTH_DIR. Globals set: none outside the function;
#   salts and deploy tokens stay local.
#   Returns 0 after every file is written; failures exit through die() or the ERR trap.
#   Ordering: the salts are fetched and checked before any template is rendered, and deploy.php is
#   downloaded into a private temporary file and renamed into place, so a failed download cannot
#   leave a partial webhook behind. .htpasswd and the site-auth files are rewritten here too; this
#   is why even a declined rotation can affect wp-cron until the new bundle is installed.
generate_secret_files() {
	local env salt value tmp branch_q gitaddr branch stg_branch dev_branch HTUSER HTPASS SALTS CREDENTIALS_FILE
	local -a salt_names=(AUTH_KEY SECURE_AUTH_KEY LOGGED_IN_KEY NONCE_KEY AUTH_SALT SECURE_AUTH_SALT LOGGED_IN_SALT NONCE_SALT) salt_args=()
	local -A branches tokens dbhosts

	# The database values are already ciphertext (main encrypted them before generation), but the
	# newly downloaded WordPress salts still need encrypt_value() here. Neither form is ever logged.
	echo "Get WordPress salts"
	SALTS=$(curl -fsS https://api.wordpress.org/secret-key/1.1/salt/) || die "cannot download WordPress salts"
	for salt in "${salt_names[@]}"; do
		value=$(printf '%s\n' "$SALTS" | grep "'$salt'" | awk -F"'" '{print $4}')
		[[ -n "$value" ]] || die "missing WordPress salt: $salt"
		salt_args+=("$salt=$(encrypt_value "$value" "$ENC_KEY")")
	done
	log_msg "Generated and encrypted WordPress keys and salts (not logged)"

	# DB_HOST is stored in clear text and does not change on rotation: each environment keeps the host of its
	# live wp-secrets.php (an external MySQL server), or the server address derived from MYSQL_HOST/MYSQL_PORT when the file or key is absent.
	for env in production staging development; do
		dbhosts[$env]=$(read_live_secret "$SITE_ROOT/${domains[$env]}/public_html/wp-secrets.php" DB_HOST "$env" 2>/dev/null) || dbhosts[$env]=$(mysql_db_host_value "$MYSQL_HOST" "$MYSQL_PORT")
		[[ "${dbhosts[$env]}" =~ ^[A-Za-z0-9._:-]+$ ]] || dbhosts[$env]=$(mysql_db_host_value "$MYSQL_HOST" "$MYSQL_PORT")
	done

	# wp-secrets.php gets the already-encrypted database names/users/passwords plus the freshly
	# encrypted salts. The domain-to-environment map is what makes one file safe to install in all
	# three sites: each site selects its own block at runtime.
	printf '%b' "$DIVIDER"
	echo "Create $SETUP_DIR/wp-secrets.php file"
	render_template "$TEMPLATE_DIR/public_html/wp-secrets.php.tpl" "$SETUP_DIR/wp-secrets.php" 0600 \
		PRODUCTION_DOMAIN="${domains[production]}" \
		STAGING_DOMAIN="${domains[staging]}" \
		DEVELOPMENT_DOMAIN="${domains[development]}" \
		PRODUCTION_DBNAME="${dbnames[production]}" \
		STAGING_DBNAME="${dbnames[staging]}" \
		DEVELOPMENT_DBNAME="${dbnames[development]}" \
		PRODUCTION_DBUSER="${dbusers[production]}" \
		STAGING_DBUSER="${dbusers[staging]}" \
		DEVELOPMENT_DBUSER="${dbusers[development]}" \
		PRODUCTION_DBPASS="${dbpasss[production]}" \
		STAGING_DBPASS="${dbpasss[staging]}" \
		DEVELOPMENT_DBPASS="${dbpasss[development]}" \
		PRODUCTION_DBHOST="${dbhosts[production]}" \
		STAGING_DBHOST="${dbhosts[staging]}" \
		DEVELOPMENT_DBHOST="${dbhosts[development]}" \
		"${salt_args[@]}"

	# wp-config.php contains no secrets but is still 0600 in the bundle and 0440 after installation,
	# so a compromised site cannot rewrite bootstrap code or the paths it includes.
	echo "Create $SETUP_DIR/wp-config.php file"
	render_template "$TEMPLATE_DIR/public_html/wp-config.php.tpl" "$SETUP_DIR/wp-config.php" 0600

	# The .htaccess fragments are kept separate: php-git-deploy concatenates environment, redirects,
	# 404 and base rules in that order, so each concern can be regenerated without editing the others.
	echo "Create .htaccess files"
	render_template "$TEMPLATE_DIR/public_html/htaccess.base.tpl" "$SETUP_DIR/.htaccess" 0600
	render_template "$TEMPLATE_DIR/public_html/htaccess.404.tpl" "$SETUP_DIR/.htaccess.404" 0600
	render_template "$TEMPLATE_DIR/public_html/htaccess.redirects.tpl" "$SETUP_DIR/.htaccess.redirects" 0600
	render_template "$TEMPLATE_DIR/public_html/htaccess.development.tpl" "$SETUP_DIR/.htaccess.development" 0600 DEVELOPMENT_DOMAIN="${domains[development]}"
	render_template "$TEMPLATE_DIR/public_html/htaccess.staging.tpl" "$SETUP_DIR/.htaccess.staging" 0600 STAGING_DOMAIN="${domains[staging]}"
	render_template "$TEMPLATE_DIR/public_html/htaccess.production.tpl" "$SETUP_DIR/.htaccess.production" 0600 PRODUCTION_CANONICAL="$canonical_host"

	# Credentials the operator needs later (htpasswd password and webhook URLs) are written to a
	# separate 0600 file, never to the log. The subshell umask closes the file at creation and the
	# explicit chmod keeps the mode even if the caller's umask was unusual.
	CREDENTIALS_FILE="$SETUP_DIR/credentials.txt"
	( umask 077; : >"$CREDENTIALS_FILE" )
	chmod 600 "$CREDENTIALS_FILE"

	# Create .htpasswd (site Basic auth) and the site-auth files read only by wp-cron.
	# The username is the second-level label of the main domain (example.com -> example); the
	# password is the documented static "review", which keeps casual visitors out of staging and
	# development. It is not a secret. These files are rewritten on every run, even when rotation
	# is declined, so wp-cron.sh must be given the matching .htpasswd (or the old site-auth files
	# restored) if the operator does not install the new bundle.
	printf '%b' "$DIVIDER"
	echo "Create .htpasswd file"
	HTUSER=$(printf '%s\n' "$domain" | awk -F'.' '{print $(NF-1)}')
	HTPASS=review
	( umask 077; printf '%s\n' "$HTPASS" | htpasswd -ic "$SETUP_DIR/.htpasswd" "$HTUSER" )
	chmod 600 "$SETUP_DIR/.htpasswd"
	# write_site_auth() writes root:root 0600 files atomically and refuses symlinks. Production has
	# no site-auth file because it is not Basic-auth protected.
	for env in staging development; do
		write_site_auth "$SITE_AUTH_DIR" "${domains[$env]}" "$HTUSER" "$HTPASS" || die "cannot write $SITE_AUTH_DIR/${domains[$env]}.env"
	done
	printf 'htpasswd user: %s\nhtpasswd password: %s\n' "$HTUSER" "$HTPASS" >>"$CREDENTIALS_FILE"
	log_msg "Created .htpasswd for user $HTUSER and $SITE_AUTH_DIR files (password saved in $CREDENTIALS_FILE)"

	# PHP Deploy script config. The repository can be HTTPS or SSH; no credentials are collected
	# here, so an SSH deploy key or an authorized remote must already be arranged. Branch names are
	# free text and are quoted with php_literal() below rather than interpolated raw.
	printf '%b' "$DIVIDER"
	echo "Enter the git repository address"
	echo "You may use HTTPS URL like https://github.com/username/reponame.git"
	echo "or SSH address like git@bitbucket.org:username/reponame.git"
	ask_nonempty "Enter git repository address: " gitaddr
	ask_nonempty "Enter the production branch name (e.g. master, or main): " branch
	ask_nonempty "Enter the staging branch name (e.g. staging): " stg_branch
	ask_nonempty "Enter the development branch name (e.g. development): " dev_branch
	branches=([production]=$branch [staging]=$stg_branch [development]=$dev_branch)

	echo "Create $SETUP_DIR/deploy-config.php file"
	# A fresh 32-byte token per environment guards the webhook. The token is encrypted for
	# deploy-config.php; the complete URL, including Basic-auth user/password for the protected
	# staging/development sites, goes only to credentials.txt. Branches are URL-encoded for the
	# query string while the template keeps the literal name for php-git-deploy to compare.
	for env in "${environments[@]}"; do
		value=$(rand_hex 32)
		branch_q=$(url_encode "${branches[$env]}")
		if [[ "$env" == "production" ]]; then
			printf '%s webhook: https://%s/deploy.php?t=%s&b=%s\n' "$env" "$canonical_host" "$value" "$branch_q" >>"$CREDENTIALS_FILE"
		else
			printf '%s webhook: https://%s:%s@%s/deploy.php?t=%s&b=%s\n' "$env" "$HTUSER" "$HTPASS" "${domains[$env]}" "$value" "$branch_q" >>"$CREDENTIALS_FILE"
		fi
		tokens[$env]=$(encrypt_value "$value" "$ENC_KEY")
	done
	log_msg "Generated deploy tokens (webhook URLs saved in $CREDENTIALS_FILE)"

	# The *_LITERAL placeholders are single-quoted PHP strings from php_literal(), so quotes or
	# backslashes in the repository URL or branch names cannot break out of the generated PHP.
	render_template "$TEMPLATE_DIR/public_html/deploy-config.php.tpl" "$SETUP_DIR/deploy-config.php" 0600 \
		PRODUCTION_DOMAIN="${domains[production]}" \
		STAGING_DOMAIN="${domains[staging]}" \
		DEVELOPMENT_DOMAIN="${domains[development]}" \
		PRODUCTION_BRANCH_LITERAL="$(php_literal "${branches[production]}")" \
		STAGING_BRANCH_LITERAL="$(php_literal "${branches[staging]}")" \
		DEVELOPMENT_BRANCH_LITERAL="$(php_literal "${branches[development]}")" \
		PRODUCTION_TOKEN="${tokens[production]}" \
		STAGING_TOKEN="${tokens[staging]}" \
		DEVELOPMENT_TOKEN="${tokens[development]}" \
		GITADDR_LITERAL="$(php_literal "$gitaddr")"

	# The webhook handler comes from the trusted Lyquix repository. Download to a private temporary
	# file in the same directory (same filesystem) and rename it only on success, so a network or
	# PHP failure can never leave a partial deploy.php that Apache would execute.
	echo "Download php-git-deploy script..."
	tmp=$(mktemp "$SETUP_DIR/deploy.php.XXXXXX") || die "cannot create a temporary file in $SETUP_DIR"
	if ! curl -fsSL https://raw.githubusercontent.com/Lyquix/php-git-deploy/master/deploy.php -o "$tmp"; then
		rm -f "$tmp"; die "cannot download deploy.php"
	fi
	chmod 600 "$tmp"
	mv -f "$tmp" "$SETUP_DIR/deploy.php" || { rm -f "$tmp"; die "cannot create deploy.php"; }
}

# --- Bundle validation -----------------------------------------------------------------------
# validate_bundle
#   Verify the complete bundle before MySQL is touched. For every name in SITE_FILES: it must be a
#   regular, non-symlink, non-empty file at mode 0600 (the bundle lives under /root and must never
#   be world-readable). The four PHP files must pass php -l. Finally each encrypted DB_NAME,
#   DB_USER and DB_PASSWORD read back from the generated wp-secrets.php must decrypt to the
#   plaintext entered in this run, which catches a wrong key/IV or a template substitution bug.
#   Uses dbnames_plain, dbusers_plain, dbpasss_plain, ENC_KEY, ENC_IV.
#   Returns 0; dies on the first failure. Nothing on a live site has been changed at this point.
validate_bundle() {
	local env name f enc
	for name in "${SITE_FILES[@]}"; do
		f="$SETUP_DIR/$name"
		[[ -f "$f" && ! -L "$f" && -s "$f" ]] || die "missing or empty generated file: $f"
		[[ "$(stat -c '%a' "$f")" == 600 ]] || die "generated file is not mode 0600: $f"
	done
	# A syntax error in wp-config.php, wp-secrets.php or either deploy file would take the site down
	# (or silently disable the webhook), so parse them with the same PHP binary before installation.
	for name in wp-secrets.php wp-config.php deploy-config.php deploy.php; do
		php -l "$SETUP_DIR/$name" >/dev/null 2>&1 || die "PHP syntax check failed for the generated $name"
	done
	# Round-trip each credential: this proves the ciphertext in the file can be read with the key/IV
	# that will be live in Apache, not merely that a template was rendered.
	for env in "${environments[@]}"; do
		enc=$(read_live_secret "$SETUP_DIR/wp-secrets.php" DB_NAME "$env") || die "DB_NAME of $env missing from the generated wp-secrets.php"
		[[ "$(decrypt_value "$enc" "$ENC_KEY" "$ENC_IV")" == "${dbnames_plain[$env]}" ]] || die "generated DB_NAME of $env does not decrypt to the entered value"
		enc=$(read_live_secret "$SETUP_DIR/wp-secrets.php" DB_USER "$env") || die "DB_USER of $env missing from the generated wp-secrets.php"
		[[ "$(decrypt_value "$enc" "$ENC_KEY" "$ENC_IV")" == "${dbusers_plain[$env]}" ]] || die "generated DB_USER of $env does not decrypt to the entered value"
		enc=$(read_live_secret "$SETUP_DIR/wp-secrets.php" DB_PASSWORD "$env") || die "DB_PASSWORD of $env missing from the generated wp-secrets.php"
		[[ "$(decrypt_value "$enc" "$ENC_KEY" "$ENC_IV")" == "${dbpasss_plain[$env]}" ]] || die "generated DB_PASSWORD of $env does not decrypt to the entered value"
	done
	log_msg "Validated the generated files (not logged)"
}

# --- Main orchestration ----------------------------------------------------------------------
# main
#   Interactive entry point. Declares the global arrays and the fixed environment order, collects
#   domains and credentials, keeps plaintext copies for MySQL (the generated files only receive
#   ciphertext), asks whether to rotate, captures the current passwords needed for rollback, then
#   encrypts the values, generates and validates the bundle, and finally rotates and installs when
#   requested.
#   No arguments. Returns 0 on success; die() or the ERR trap exits 1. The final summary always
#   says whether the live sites changed, because declining still regenerates the bundle and the
#   site-auth files.
main() {
	local env rotate=0
	environments=(production staging development)
	declare -gA domains dbnames dbusers dbpasss dbnames_plain dbusers_plain dbpasss_plain old_dbpasss

	# The rotation reads and rewrites wp-secrets.php, which only exists on a WordPress server. Stop
	# before the first prompt, file or database change when the installer recorded WordPress as off.
	load_features_env || die "cannot use ${FEATURES_ENV_FILE}, fix or remove it"
	if (( ! CONFIGURE_WORDPRESS )); then
		die "WordPress is disabled on this server (${FEATURES_ENV_FILE}), so there is no wp-secrets.php to rotate; nothing was changed. Use site-setup.sh to regenerate the site files and database passwords"
	fi

	# Welcome and instructions. Declining the first question is a normal exit and changes nothing.
	printf '%b' "$DIVIDER"
	echo "Lyquix LAMP server Secrets Update script"
	printf '%b' "$DIVIDER"

	ask_yes_no "Continue?" y || exit 0

	# Load and validate the key before creating the setup directory: a missing or malformed key must
	# not leave an empty root-only directory or a log behind.
	load_encryption_key

	# Create the root-only setup directory (mktemp under /root, 0700) and its log. Every generated
	# file and the credentials file will live here; nothing is written under /srv/www except the
	# installed copies. LOG_FILE routes the shared logger to this file.
	SETUP_DIR=$(setup_dir_create)
	LOG_FILE="$SETUP_DIR/secrets-update.log"
	( umask 077; : >"$LOG_FILE" )
	chmod 600 "$LOG_FILE"
	log_msg "Setup directory: $SETUP_DIR (0700, root only)"

	# Domains, credentials and the shared-account check all run before generation. A mistake here
	# costs nothing because no site or database has been touched yet.
	ask_domains
	ask_credentials
	check_unique_db_users

	# Keep the plaintext values for the SQL statement and for rollback. Only the encrypted copies
	# (dbnames/dbusers/dbpasss) are passed to the templates, so the files never contain plaintext.
	for env in "${environments[@]}"; do
		dbnames_plain[$env]="${dbnames[$env]}"
		dbusers_plain[$env]="${dbusers[$env]}"
		dbpasss_plain[$env]="${dbpasss[$env]}"
	done

	# The current passwords must be known before anything changes, so a failed rotation can be
	# undone. This is deliberately before generation and encryption: if an old file cannot be read
	# or decrypted, the run stops while both the database and every site are still untouched.
	if ask_yes_no "Would you like to update the database passwords and install the new files in the sites?" y; then
		rotate=1
		read_old_credentials
	fi

	# Encrypt only after the rollback values are safely in memory. Each value gets its own random
	# IV (encrypt_value), so the same password is different in every generated file and on every run.
	for env in "${environments[@]}"; do
		dbnames[$env]=$(encrypt_value "${dbnames_plain[$env]}" "$ENC_KEY")
		dbusers[$env]=$(encrypt_value "${dbusers_plain[$env]}" "$ENC_KEY")
		dbpasss[$env]=$(encrypt_value "${dbpasss_plain[$env]}" "$ENC_KEY")
	done
	log_msg "Encrypted database credentials (not logged)"

	# Generate and validate the complete bundle first; MySQL is only touched once it is ready. The
	# validation includes PHP lint and a decrypt round-trip, so a bad key/IV stops the run here.
	generate_secret_files
	validate_bundle

	# Rotation is optional: without it the operator gets a validated bundle to copy later, and the
	# database passwords and live site files are left exactly as they are.
	if ((rotate)); then
		rotate_and_install
	fi

	# Final summary. It is written to the console (the log already has the details) and must make
	# clear that a declined run still rewrote the site-auth files, so wp-cron credentials may not
	# match until the new .htpasswd is installed or the old site-auth files are restored.
	printf '%b' "$DIVIDER"
	echo "The script executing has finished!"
	echo "Please check the log file $LOG_FILE for any errors."
	echo "Credentials and webhook URLs are in $SETUP_DIR/credentials.txt"
	if ((rotate)); then
		echo "The new files were installed in each site; the previous files are in $SETUP_DIR/previous"
	else
		echo "The database passwords and the sites were not changed. Copy the files from $SETUP_DIR to each site when ready"
	fi
	echo "Copy wp-config.php and wp-secrets.php to your local environment if needed"
}

# Start the interactive flow; "$@" is currently unused because the script accepts no options.
main "$@"
