#!/bin/bash
# Version: 6.0.0
#
# site-setup.sh - add a production, staging and development site to an existing LAMP server.
#
# Purpose:
#   Creates the Apache virtual hosts, directory tree, MySQL databases/users and the generated
#   WordPress and release files for one domain plus its staging and development environments.
#   /etc/lyquix/features.env (written by lamp-ubuntu.sh) records whether WordPress was selected;
#   without WordPress no salts are fetched, no wp-config.php/wp-secrets.php is generated and the
#   sites get the generic .htaccess, while the databases, deploy files and Basic auth are unchanged.
#   A missing file means WordPress (servers installed before the file existed).
#   It is the post-install companion of lamp-ubuntu.sh: the base server, PHP, Apache modules,
#   firewall and Certbot must already be provisioned. The new vhosts start on HTTP; obtain their
#   certificates with the normal issuance step (for example `certbot --apache`) afterwards. The
#   twice-daily certbot-renew.sh only renews lineages that already exist.
#
# Who runs it:
#   root, interactively, from a console or root shell. lamp-ubuntu.sh installs this file as
#   /usr/local/sbin/site-setup.sh (root:root, mode 0750) and it is normally started from there.
#   It takes no command-line options and asks for every value it needs.
#
# Inputs and prompts:
#   - the main domain and the staging/development domains (lower-cased and validated);
#   - database name, user and password for each of the three environments;
#   - the git repository URL and the branch used by each environment;
#   - WPCONFIG_ENCKEY and WPCONFIG_ENCIV only when they cannot be read from the Apache include
#     (normally /etc/apache2/conf-available/lyquix.conf, see setup_site_files).
#   MySQL root access comes from /root/.my.cnf, the shared library from $LIB_DIR/common.sh and
#   the templates from $LIB_DIR/templates. The same option file supplies the DB_HOST and tells the
#   script whether the server is local or external; local servers use localhost accounts, external
#   servers use the recorded host/port and application users from any host.
#
# Generated files and side effects:
#   - /etc/apache2/sites-available/<domain>.conf for production, staging and development
#     (existing files are first copied to <name>.conf.bak), then the sites are enabled and
#     Apache is reloaded;
#   - /srv/www/<domain>/public_html (owned by the web user) and a secured logs/ directory;
#   - one MySQL database and one application user per environment, with the entered password
#     always (re)set so the generated files match the database. The user is created for localhost
#     on a local server, or for any host ('%') on an external one;
#   - a new root-only /root/lamp-setup-* directory holding the rendered bundle, a 0600
#     credentials.txt, the site-setup log and previous/ copies of replaced site files;
#   - /etc/lyquix/site-auth/<staging|development domain>.env for wp-cron.sh;
#   - the generated files are installed into every site by install_site_files() (scripts/lib/24.04).
#     Without WordPress the run stops before any change if a target site still has
#     public_html/wp-config.php, so a live WordPress site is never given the generic .htaccess.
#
# Security rationale:
#   Secrets are never put on a command line or written to the log: SQL statements go through
#   stdin and database values, WordPress salts and deploy tokens are encrypted (AES-256-CBC with
#   a random IV) before they are rendered. The bundle is created under /root with 0600 files, and
#   the installed copies keep root:www-data ownership with mode 0440 (0640 for .htpasswd): the web
#   server can read what PHP needs but the web user can never modify configuration or the generated
#   deploy files. public_html and logs/ are the only parts owned by the web user, which limits
#   where a compromised site can write.
#
# Related files:
#   scripts/lib/24.04/common.sh, templates/24.04/*.tpl, lamp-ubuntu.sh, scripts/sbin/24.04/secrets-update.sh,
#   scripts/sbin/24.04/file-permissions.sh, scripts/sbin/24.04/wp-cron.sh.

# Fail fast: -e stops on an unchecked command, -u rejects unset variables, -o pipefail keeps the
# status of a failing pipeline stage, and -E makes trap_err run inside functions and subshells too.
set -Eeuo pipefail

# --- Bootstrap: shared library, error trap and required privileges --------------------------
# The library and templates are installed by lamp-ubuntu.sh in a fixed root-owned location.
# Sourcing common.sh provides logging, prompts, validation, encryption, template rendering and
# install_site_files(), so this script never redefines those helpers itself.
LIB_DIR=/usr/local/lib/lyquix
[[ -r "$LIB_DIR/common.sh" ]] || { echo "Missing $LIB_DIR/common.sh, run lamp-ubuntu.sh first" >&2; exit 1; }
. "$LIB_DIR/common.sh"
trap trap_err ERR

# Every action below changes Apache, MySQL or /srv/www; refuse to run without root.
require_root

TEMPLATE_DIR="$LIB_DIR/templates"
SITE_AUTH_DIR=/etc/lyquix/site-auth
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
# CONFIGURE_WORDPRESS from /etc/lyquix/features.env (1 when the file is absent). Without WordPress the generated
# set has no wp-config.php/wp-secrets.php, which is what install_site_files() and the checks below use.
load_features_env || die "cannot use ${FEATURES_ENV_FILE}, fix or remove it"
if (( ! CONFIGURE_WORDPRESS )); then
	SITE_CONFIG_FILES=("${SITE_NONWP_CONFIG_FILES[@]}")
fi
SITE_ROOT=/srv/www
DIVIDER="\n***************************************\n\n"

# --- Welcome and confirmation ---------------------------------------------------------------
# The operator can abort before the first prompt; declining is a normal exit, not an error.
printf '%b' "$DIVIDER"
echo "Lyquix LAMP server Add Site script"
printf '%b' "$DIVIDER"

ask_yes_no "Continue?" y || exit 0

# --- Domain input and validation ------------------------------------------------------------

# Run SQL from stdin as MySQL root; credentials come from /root/.my.cnf, never from the process
# arguments (ps and the shell history must not reveal the MySQL root password). The caller pipes a
# heredoc into it, and the exit status is mysql's, so a failed statement aborts via the ERR trap.
mysql_root() { mysql --defaults-extra-file="$MYSQL_CNF"; }


# --- Apache virtual hosts and site directories ----------------------------------------------
printf '%b' "$DIVIDER"
echo "VIRTUAL HOSTS"
echo "The script will setup the base virtual hosts configuration. Using the main domain name it will:"
echo " * Setup configuration files for the production site, e.g. example.com with alias www.example.com"
echo " * Setup staging and development environments e.g. stg.example.com and dev.example.com"
echo " * Setup the necessary directories"

# The bare domain is the identity and the directory name; the canonical host is only the name used
# in the vhost's ServerName and in redirects. detect_canonical_host() reuses the choice recorded in
# an existing vhost or production .htaccess, so a rerun does not silently flip the canonical name.
ask_domain "Please enter the main domain (e.g. example.com, without www): " domain
resolve_canonical_hosts "$domain" "$(detect_canonical_host "$domain")"
echo "Canonical production hostname: $canonical_host (the other name redirects to it)"
echo "The site directory stays /srv/www/$domain regardless of the canonical hostname."

# Suggest conventional names but let the operator override them; ask_domain validates and
# lower-cases an override. The staging/development values are checked for collisions below.
stg_domain="stg.$domain"
echo "Suggested staging domain: $stg_domain"
ask_yes_no "Would you like to keep this as your staging domain?" y || ask_domain "Enter your staging domain: " stg_domain

dev_domain="dev.$domain"
echo "Suggested development domain: $dev_domain"
ask_yes_no "Would you like to keep this as your development domain?" y || ask_domain "Enter your development domain: " dev_domain

echo "Main domain: $domain"
echo "Canonical production hostname: $canonical_host"
echo "Staging domain: $stg_domain"
echo "Development domain: $dev_domain"

# One associative array maps the fixed environment labels to the chosen domains, so every later
# loop can use the same labels and never relies on naming conventions.
declare -A domains=(
	[production]=$domain
	[staging]=$stg_domain
	[development]=$dev_domain
)
check_unique_domains

# Environment order is significant: it is the order of all later loops, the order used in the
# generated wp-secrets.php, and (in secrets-update.sh) the rotation order production -> staging ->
# development, so production is rotated first and a failure leaves the later environments alone.
environments=(production staging development)

# refuse_live_wordpress
#   Without WordPress, die when any target site still has public_html/wp-config.php: the generic
#   .htaccess would replace the rules that site depends on. Runs before the first vhost, database
#   or file change, and again before installation. Globals read: CONFIGURE_WORDPRESS, SITE_ROOT,
#   domains, environments. Returns 0 when WordPress is enabled or no site has wp-config.php.
refuse_live_wordpress() {
	local env site
	if (( CONFIGURE_WORDPRESS )); then return 0; fi
	for env in "${environments[@]}"; do
		site="$SITE_ROOT/${domains[$env]}"
		if [[ -e "$site/public_html/wp-config.php" || -L "$site/public_html/wp-config.php" ]]; then
			die "WordPress is disabled on this server (${FEATURES_ENV_FILE}) but $site is a WordPress site (public_html/wp-config.php exists); nothing was changed. Remove WordPress from the site first, or rerun lamp-ubuntu.sh with WordPress enabled"
		fi
	done
}
refuse_live_wordpress

# Keep the last vhost files before overwriting them. This is a plain .bak copy (not a rollback
# mechanism) and a rerun replaces the previous backup, which is intentional: the operator asked
# for the new configuration and the setup directory holds the generated files and credentials.
for env in "${environments[@]}"; do
	if [ -f "/etc/apache2/sites-available/${domains[$env]}.conf" ]; then
		echo "Backing up existing virtual host configuration file to /etc/apache2/sites-available/${domains[$env]}.conf.bak"
		cp "/etc/apache2/sites-available/${domains[$env]}.conf" "/etc/apache2/sites-available/${domains[$env]}.conf.bak"
	fi
done

# Production: the canonical hostname is ServerName and the other name is a ServerAlias, so both
# names resolve to WordPress; the production .htaccess redirects the alias to the canonical host.
# WPCONFIG_CANONICAL_HOST is exported for the generated files and wp-cron.sh.
cat >"/etc/apache2/sites-available/$domain.conf" <<EOF
<VirtualHost *:80>
	ServerName $canonical_host
	ServerAlias $alternate_host
	DocumentRoot /srv/www/$domain/public_html/
	ErrorLog /srv/www/$domain/logs/error.log
	CustomLog /srv/www/$domain/logs/access.log combined
	SetEnv WPCONFIG_ENVNAME production
	IncludeOptional /etc/apache2/conf-available/maintenance.conf
	SetEnv WPCONFIG_CANONICAL_HOST $canonical_host
</VirtualHost>
EOF

# Staging and development are HTTP vhosts like production (certbot adds TLS later) but include
# the non-production ModSecurity policy, which can be relaxed for plugin debugging without
# weakening production. They have no ServerAlias and their own document root and logs.
cat >"/etc/apache2/sites-available/$stg_domain.conf" <<EOF
<VirtualHost *:80>
	ServerName $stg_domain
	DocumentRoot /srv/www/$stg_domain/public_html/
	ErrorLog /srv/www/$stg_domain/logs/error.log
	CustomLog /srv/www/$stg_domain/logs/access.log combined
	SetEnv WPCONFIG_ENVNAME staging
	IncludeOptional /etc/modsecurity/lyquix-nonprod.conf
</VirtualHost>
EOF

# Development vhost; comments above the staging block apply here too.
cat >"/etc/apache2/sites-available/$dev_domain.conf" <<EOF
<VirtualHost *:80>
	ServerName $dev_domain
	DocumentRoot /srv/www/$dev_domain/public_html/
	ErrorLog /srv/www/$dev_domain/logs/error.log
	CustomLog /srv/www/$dev_domain/logs/access.log combined
	SetEnv WPCONFIG_ENVNAME development
	IncludeOptional /etc/modsecurity/lyquix-nonprod.conf
</VirtualHost>
EOF

# Create directories; public_html is owned by the web user, installed config files are never
# touched. This chown is deliberate and limited to public_html: WordPress needs to write uploads
# and caches there. The logs/ directory is closed to other users (www-data:adm 0750, files
# 0640) because Apache access logs carry deploy webhook tokens in their query strings.
for env in "${environments[@]}"; do
	mkdir -p "/srv/www/${domains[$env]}/public_html"
	chown www-data:www-data "/srv/www/${domains[$env]}/public_html"
	secure_site_logs "/srv/www/${domains[$env]}"
done

# Enable the new vhosts and reload rather than restart, so unrelated sites stay available. a2ensite
# is idempotent, which makes a rerun safe; the reload applies the new configuration.
for env in "${environments[@]}"; do
	a2ensite "${domains[$env]}"
done
service apache2 reload

# --- MySQL databases and users ---------------------------------------------------------------
# Each environment gets its own database and application user (for MYSQL_ACCOUNT_HOST). The operator supplies all three names
# and passwords because an existing site may already use them; validation rejects characters that
# would need quoting in an identifier, while ask_password rejects quotes, backslashes and control
# characters that would complicate SQL string literals.
printf '%b' "$DIVIDER"
echo "MYSQL"
echo "Setup databases and users"
# /root/.my.cnf is the only place the MySQL root password is stored. Verify it is a regular 0600
# root-owned file before the first statement; it is written by lamp-ubuntu.sh on a fresh server.
secure_mysql_cnf "$MYSQL_CNF" || die "$MYSQL_CNF is missing or cannot be secured (0600 root:root), it is created by lamp-ubuntu.sh"

declare -A dbnames dbusers dbpasss
for env in "${environments[@]}"; do
	case "$env" in staging) suffix="_stg" ;; development) suffix="_dev" ;; *) suffix="" ;; esac
	printf '\nPlease set name for the %s database, user and password\n' "$env"
	ask_db_identifier "${env^} database name (recommended: use domain without TLD${suffix:+ followed by $suffix}): " dbnames[$env]
	ask_db_username "${env^} database user (recommended: use same as database name): " dbusers[$env]
	ask_password "${env^} database password: " dbpasss[$env]
done

# provision_database ENV
#   Create (or keep) the database and the MYSQL_ACCOUNT_HOST user of ENV and set the user's password to the
#   value just entered. CREATE IF NOT EXISTS and ALTER make this idempotent across reruns; ALTER is
#   what guarantees that an existing user matches the newly generated wp-secrets.php. Privileges
#   are limited to that one database, and identifiers are validated before reaching here.
#   Globals read: dbnames, dbusers, dbpasss, MYSQL_CNF. Globals set: none.
#   The SQL goes through a heredoc on stdin (mysql_root), with passwords escaped by sql_str(), so
#   no credential appears in the process list. Returns mysql's status; a failure aborts the run.
provision_database() {
	local env=$1
	log_msg "Create database ${dbnames[$env]}, user ${dbusers[$env]} and grant privileges..."
	mysql_root <<EOF
CREATE DATABASE IF NOT EXISTS \`${dbnames[$env]}\`;
CREATE USER IF NOT EXISTS '${dbusers[$env]}'@'$MYSQL_ACCOUNT_HOST' IDENTIFIED BY '$(sql_str "${dbpasss[$env]}")';
ALTER USER '${dbusers[$env]}'@'$MYSQL_ACCOUNT_HOST' IDENTIFIED BY '$(sql_str "${dbpasss[$env]}")';
GRANT ALL PRIVILEGES ON \`${dbnames[$env]}\`.* TO '${dbusers[$env]}'@'$MYSQL_ACCOUNT_HOST';
EOF
}

# Provision all three in the fixed environment order. A failure here exits before any bundle is
# generated, so no site file can point at a user that was not created.
for env in "${environments[@]}"; do
	provision_database "$env"
done

# Restart (not just reload) MySQL after provisioning. Account changes apply immediately, but a
# restart also closes connections that still authenticated with a previous password, so the new
# files are installed against a clean connection state.
# An external server is not ours to restart.
if [[ "$MYSQL_MODE" == local ]]; then
	echo "Restart MySQL..."
	service mysql restart
fi

# --- Generated bundle: secrets, WordPress files and deploy configuration --------------------
# generate_site_files
#   Render the complete bundle for all three environments into the already-created, root-only
#   $SETUP_DIR. Takes no arguments.
#   Globals read: SETUP_DIR, TEMPLATE_DIR, ENC_KEY, domains, dbnames, dbusers, dbpasss,
#   canonical_host, SITE_AUTH_DIR. Globals set: none outside the function; the encrypted database
#   values, tokens and salts stay in locals so they cannot leak through a later expansion.
#   Returns 0 after every file is written; failures exit through die() or the ERR trap.
#   Ordering matters: credentials are encrypted before any rendering, and the WordPress salts are
#   fetched and checked before templates are written, so no failure can leave plaintext or a
#   half-rendered secret in the bundle. Each file is created 0600; install_site_files() later
#   installs copies as root:www-data 0440 (0640 for .htpasswd) without changing the setup copies.
#   Without WordPress (CONFIGURE_WORDPRESS=0) the database values are not encrypted, no salts are
#   fetched, the two WordPress files are not rendered and .htaccess comes from the generic template.
#
#   The bundle is:
#     wp-secrets.php        encrypted database names/users/passwords per environment, plus salts (WordPress only)
#     wp-config.php         non-secret WordPress configuration (WordPress only)
#     .htaccess*            base (WordPress or generic), 404 and redirects fragments plus per-environment fragments
#     .htpasswd             Basic-auth file for staging/development (static review password)
#     deploy-config.php     php-git-deploy configuration with encrypted webhook tokens
#     deploy.php            upstream php-git-deploy webhook
#     credentials.txt       values the operator must copy elsewhere: htpasswd and webhook URLs
generate_site_files() {
	local env salt value branch_q gitaddr branch stg_branch dev_branch HTUSER HTPASS SALTS CREDENTIALS_FILE
	local -a salt_names=(AUTH_KEY SECURE_AUTH_KEY LOGGED_IN_KEY NONCE_KEY AUTH_SALT SECURE_AUTH_SALT LOGGED_IN_SALT NONCE_SALT) salt_args=()
	local -A enc_dbnames enc_dbusers enc_dbpasss branches tokens

	log_msg "Setup directory: $SETUP_DIR (0700, root only)"

	if (( CONFIGURE_WORDPRESS )); then
		# Encrypt database credentials for the template. encrypt_value() uses AES-256-CBC with a fresh
		# random IV per value and emits "iv_hex:cipher_base64", so the same password produces different
		# ciphertext on every run and the database name/user are not readable from wp-secrets.php.
		# The plaintext remains in this shell's variables for the SQL step only and is never logged.
		for env in "${environments[@]}"; do
			enc_dbnames[$env]=$(encrypt_value "${dbnames[$env]}" "$ENC_KEY")
			enc_dbusers[$env]=$(encrypt_value "${dbusers[$env]}" "$ENC_KEY")
			enc_dbpasss[$env]=$(encrypt_value "${dbpasss[$env]}" "$ENC_KEY")
		done
		log_msg "Encrypted database credentials (not logged)"

		# WordPress salts are fetched over HTTPS, parsed by name and encrypted like the database values.
		# A missing or malformed response is fatal: silently shipping old salts would weaken session
		# and nonce protection. New salts also invalidate existing WordPress logins, which is expected
		# when a site is (re)created.
		echo "Get WordPress salts"
		SALTS=$(curl -fsS https://api.wordpress.org/secret-key/1.1/salt/) || die "cannot download WordPress salts"
		for salt in "${salt_names[@]}"; do
			value=$(printf '%s\n' "$SALTS" | grep "'$salt'" | awk -F"'" '{print $4}')
			[[ -n "$value" ]] || die "missing WordPress salt: $salt"
			salt_args+=("$salt=$(encrypt_value "$value" "$ENC_KEY")")
		done
		log_msg "Generated and encrypted WordPress keys and salts (not logged)"

		# wp-secrets.php maps each domain to its environment and holds the encrypted database values
		# and salts (plus the non-sensitive DB_HOST and debug flags from the template). render_template()
		# fails on any unresolved placeholder rather than writing a file WordPress would load with a
		# literal {{...}} in it.
		printf '%b' "$DIVIDER"
		echo "Create $SETUP_DIR/wp-secrets.php file"
		render_template "$TEMPLATE_DIR/public_html/wp-secrets.php.tpl" "$SETUP_DIR/wp-secrets.php" 0600 \
			PRODUCTION_DOMAIN="${domains[production]}" \
			STAGING_DOMAIN="${domains[staging]}" \
			DEVELOPMENT_DOMAIN="${domains[development]}" \
			PRODUCTION_DBNAME="${enc_dbnames[production]}" \
			STAGING_DBNAME="${enc_dbnames[staging]}" \
			DEVELOPMENT_DBNAME="${enc_dbnames[development]}" \
			PRODUCTION_DBUSER="${enc_dbusers[production]}" \
			STAGING_DBUSER="${enc_dbusers[staging]}" \
			DEVELOPMENT_DBUSER="${enc_dbusers[development]}" \
			PRODUCTION_DBPASS="${enc_dbpasss[production]}" \
			STAGING_DBPASS="${enc_dbpasss[staging]}" \
			DEVELOPMENT_DBPASS="${enc_dbpasss[development]}" \
			PRODUCTION_DBHOST="$(mysql_db_host_value "$MYSQL_HOST" "$MYSQL_PORT")" \
			STAGING_DBHOST="$(mysql_db_host_value "$MYSQL_HOST" "$MYSQL_PORT")" \
			DEVELOPMENT_DBHOST="$(mysql_db_host_value "$MYSQL_HOST" "$MYSQL_PORT")" \
			"${salt_args[@]}"

		# Create wp-config.php file
		echo "Create $SETUP_DIR/wp-config.php file"
		render_template "$TEMPLATE_DIR/public_html/wp-config.php.tpl" "$SETUP_DIR/wp-config.php" 0600
	fi

	# Create .htaccess files: the WordPress rules, or the generic rules without WordPress.
	echo "Create .htaccess files"
	if (( CONFIGURE_WORDPRESS )); then
		render_template "$TEMPLATE_DIR/public_html/htaccess.base.tpl" "$SETUP_DIR/.htaccess" 0600
	else
		render_template "$TEMPLATE_DIR/public_html/htaccess.nonwordpress.tpl" "$SETUP_DIR/.htaccess" 0600
	fi
	render_template "$TEMPLATE_DIR/public_html/htaccess.404.tpl" "$SETUP_DIR/.htaccess.404" 0600
	render_template "$TEMPLATE_DIR/public_html/htaccess.redirects.tpl" "$SETUP_DIR/.htaccess.redirects" 0600
	render_template "$TEMPLATE_DIR/public_html/htaccess.development.tpl" "$SETUP_DIR/.htaccess.development" 0600 DEVELOPMENT_DOMAIN="${domains[development]}"
	render_template "$TEMPLATE_DIR/public_html/htaccess.staging.tpl" "$SETUP_DIR/.htaccess.staging" 0600 STAGING_DOMAIN="${domains[staging]}"
	render_template "$TEMPLATE_DIR/public_html/htaccess.production.tpl" "$SETUP_DIR/.htaccess.production" 0600 PRODUCTION_CANONICAL="$canonical_host"

	# Credentials the operator needs later (htpasswd password and webhook URLs) are written to a
	# separate 0600 file, never to the log. The subshell umask closes the file at creation; the
	# explicit chmod keeps the mode even if the caller's umask was unusual.
	CREDENTIALS_FILE="$SETUP_DIR/credentials.txt"
	( umask 077; : >"$CREDENTIALS_FILE" )
	chmod 600 "$CREDENTIALS_FILE"

	# Create .htpasswd (site Basic auth) and the site-auth files read only by wp-cron.
	# The username is the second-level label of the main domain (example.com -> example), which is
	# stable when the site later gains or changes subdomains. The password is the documented static
	# "review" used only to keep casual visitors out of staging/development; it is not a secret and
	# is stored in credentials.txt so the operator can hand it to reviewers.
	printf '%b' "$DIVIDER"
	echo "Create .htpasswd file"
	HTUSER=$(printf '%s\n' "$domain" | awk -F'.' '{print $(NF-1)}')
	HTPASS=review
	( umask 077; printf '%s\n' "$HTPASS" | htpasswd -ic "$SETUP_DIR/.htpasswd" "$HTUSER" )
	chmod 600 "$SETUP_DIR/.htpasswd"
	# wp-cron.sh authenticates to the protected staging/development sites through these root-only
	# files; production has no site-auth file because it is not Basic-auth protected.
	for env in staging development; do
		write_site_auth "$SITE_AUTH_DIR" "${domains[$env]}" "$HTUSER" "$HTPASS" || die "cannot write $SITE_AUTH_DIR/${domains[$env]}.env"
	done
	printf 'htpasswd user: %s\nhtpasswd password: %s\n' "$HTUSER" "$HTPASS" >>"$CREDENTIALS_FILE"
	log_msg "Created .htpasswd for user $HTUSER and $SITE_AUTH_DIR files (password saved in $CREDENTIALS_FILE)"

	# PHP Deploy script config. The repository can be HTTPS or SSH; no credentials are collected
	# here, so an SSH deploy key or a public/authorized HTTPS remote must already be arranged.
	# Branch names are free text and are quoted with php_literal() below, never interpolated raw.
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
	# One random 32-byte token per environment guards the deploy webhook. The token is encrypted
	# for deploy-config.php, while the complete webhook URL (including the Basic-auth user and
	# password for staging/development) is written only to credentials.txt. Branches are
	# URL-encoded because they may contain "/" or spaces; the template stores the literal branch
	# name as well, so php-git-deploy can compare the requested branch with the configured one.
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

	# deploy-config.php receives the encrypted tokens, domains, branches and repository URL. The
	# *_LITERAL placeholders are single-quoted PHP strings produced by php_literal(), so quotes or
	# backslashes in operator input cannot break out of the generated PHP.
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

	# The upstream webhook handler is downloaded only from the trusted Lyquix repository and is
	# restricted to 0600 like the rest of the bundle. This flow writes directly to the final name, so a
	# failed download aborts before installation.
	echo "Download php-git-deploy script..."
	curl -fsSL https://raw.githubusercontent.com/Lyquix/php-git-deploy/master/deploy.php -o "$SETUP_DIR/deploy.php" || die "cannot download deploy.php"
	chmod 600 "$SETUP_DIR/deploy.php"
}

# --- Bundle installation into the sites ------------------------------------------------------
# install_all_site_files
#   Copy the generated files into each site with install_site_files() from the shared library:
#   configuration files become root:www-data 0440 under public_html, .htpasswd becomes
#   root:www-data 0640 in the site root. Existing files are saved first in the root-only setup
#   directory, and the setup copies are kept for the operator.
#   No arguments. Globals read: SETUP_DIR, SITE_ROOT, domains, environments, SITE_CONFIG_FILES and
#   SITE_DEPLOY_FILES (from common.sh; SITE_CONFIG_FILES has no WordPress files without WordPress).
#   Globals set: none.
#   Returns 0 after all sites are installed; dies on the first missing/invalid file, missing site
#   directory or failed install. Both validation loops run before the first site is touched, so a
#   typo in one domain cannot leave an earlier site half-updated.
install_all_site_files() {
	local env site name
	refuse_live_wordpress
	for name in "${SITE_CONFIG_FILES[@]}" "${SITE_DEPLOY_FILES[@]}" .htpasswd; do
		[[ -f "$SETUP_DIR/$name" && ! -L "$SETUP_DIR/$name" ]] || die "missing or invalid generated file: $SETUP_DIR/$name"
	done
	for env in "${environments[@]}"; do
		site="$SITE_ROOT/${domains[$env]}"
		[[ -d "$site/public_html" && ! -L "$site/public_html" ]] || die "$site/public_html is not a directory"
	done
	for env in "${environments[@]}"; do
		site="$SITE_ROOT/${domains[$env]}"
		# --force is justified because this script just generated the bundle; --backup preserves the
		# previous live files per domain. install_site_files() checks and stages every copy before
		# renaming, so a failed check or copy leaves that site untouched; an unlikely failed rename
		# stops the run with the error. This initial flow has no rollback (secrets-update.sh does).
		install_site_files "$SETUP_DIR" "$site" --force --backup "$SETUP_DIR/previous/${domains[$env]}" || die "failed to install the generated files to $site"
	done
}

# --- Encryption key discovery and orchestration --------------------------------------------
# setup_site_files [SECRETS_CONF]
#   Read WPCONFIG_ENCKEY and WPCONFIG_ENCIV from the Apache include (default:
#   /etc/apache2/conf-available/lyquix.conf). If either is missing, the operator must type
#   both values or skip file generation. A key is never generated implicitly: an existing site
#   may still have wp-secrets.php encrypted with the old key, and replacing it would make those
#   files undecryptable.
#   Globals set: SKIP_FILES, ENC_KEY, ENC_IV, SETUP_DIR, LOG_FILE, LOG_FILE.
#   Returns 0 in both the generate and skip paths; dies on an invalid choice or key format.
#   The setup directory and log are created only when generation will run, so "skip" leaves no
#   empty root-only directory behind. Key/IV format is validated before the first file is written.
setup_site_files() {
	local conf=${1:-/etc/apache2/conf-available/lyquix.conf} choice
	SKIP_FILES=0
	# Parse only the two SetEnv lines, ignoring comments and unrelated directives. A missing or
	# unreadable file yields empty strings rather than aborting, so the operator gets the menu.
	ENC_KEY=$(awk '$1=="SetEnv" && $2=="WPCONFIG_ENCKEY" {print $3; exit}' "$conf" 2>/dev/null || true)
	ENC_IV=$(awk '$1=="SetEnv" && $2=="WPCONFIG_ENCIV" {print $3; exit}' "$conf" 2>/dev/null || true)
	if [[ -z "$ENC_KEY" || -z "$ENC_IV" ]]; then
		printf '%b' "$DIVIDER"
		echo "WARNING: Encryption keys (ENC_KEY and/or ENC_IV) could not be read from $conf."
		echo "  [1] Enter ENC_KEY and ENC_IV manually"
		echo "  [2] Skip creation of wp-secrets, wp-config, htaccess, htpasswd, and deploy files"
		read -rp "Choice [1-2]: " choice
		case "$choice" in
		1)
			# Manual entry is the recovery path when the include was lost. The same hex validation
			# as the configured values is applied below, after the menu.
			ask_nonempty "Please enter the Encryption Key (64 hex characters): " ENC_KEY
			ask_nonempty "Please enter the Encryption Initialization Vector (32 hex characters): " ENC_IV
			;;
		2) SKIP_FILES=1 ;;
		*) die "Invalid choice" ;;
		esac
	fi

	if [[ $SKIP_FILES -eq 0 ]]; then
		[[ "$ENC_KEY" =~ ^[0-9a-fA-F]{64}$ ]] || die "invalid ENC_KEY"
		[[ "$ENC_IV" =~ ^[0-9a-fA-F]{32}$ ]] || die "invalid ENC_IV"
		# mktemp under /root with mode 0700; the log is created through umask 077 and chmod 600 so
		# failure messages are root-only too. LOG_FILE makes the shared logger append here.
		SETUP_DIR=$(setup_dir_create)
		LOG_FILE="$SETUP_DIR/site-setup.log"
		( umask 077; : >"$LOG_FILE" )
		chmod 600 "$LOG_FILE"
		# Generate the whole bundle first; installation validates every file and every site before
		# touching one, so generation errors cannot leave a partially updated server.
		generate_site_files
		install_all_site_files
		echo "Files were installed to each site. Root-only copies and credentials.txt are in $SETUP_DIR"
		if (( CONFIGURE_WORDPRESS )); then
			echo "Copy wp-config.php and wp-secrets.php from there to your local environment if needed."
		fi
	else
		echo "Skipping the creation of wp-secrets, wp-config, htaccess, htpasswd, and deploy files."
	fi
}

# Start the interactive flow after all functions are defined.
setup_site_files

# --- The end ---------------------------------------------------------------------------------
# The prompt keeps the window open when the script is launched from a desktop terminal; errors
# have already been printed by the shared logger.
printf '%b' "$DIVIDER"
echo "The script executing has finished. Please check messages for any errors."
read -rp "Press ENTER to continue" || true
