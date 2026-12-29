#!/usr/bin/env bash
# Version: 6.0.0
#
# Ubuntu 24.04 / 26.04 LAMP installer (Lyquix)
# https://github.com/Lyquix/ubuntu-lamp
#
# WHAT THIS SCRIPT DOES
#   Turns a freshly provisioned Ubuntu 24.04 or 26.04 host into a LAMP server: Apache 2.4 with the event MPM and
#   PHP-FPM, PHP 8.3 (24.04) or 8.5 (26.04) with a conservative php.ini and an FPM pool sized to the host's memory,
#   MySQL sized to the same budget, Certbot, unattended upgrades, fail2ban, ModSecurity with the OWASP Core Rule
#   Set, a bad-bot blocker, system cron for WordPress and daily backups, and production/staging/development virtual
#   hosts under /srv/www. It also renders the WordPress configuration files, salts, database credentials, .htaccess
#   variants, basic auth material and optional git-deploy configuration, then installs (or leaves for the operator)
#   those files.
#
# WHO RUNS IT
#   root, directly or through sudo, via the lamp-ubuntu.sh launcher, because every stage writes to /etc, /srv,
#   /usr/local, the root crontab and the MySQL server. The run is interactive: it asks before continuing and
#   prompts for the hostname, time zone, main domain, database names/users/passwords, and whether to configure the
#   PHP deploy script. The MySQL, WordPress and tailnet questions are asked when their stage begins, next to the
#   code they control. Do not run it on a host that already serves traffic.
#
# FRESH-SERVER ONLY
#   This script installs one fresh Ubuntu 24.04 or 26.04 host. It is not a reconfiguration or repair tool: if a
#   run fails, fix the cause or rebuild the host and run it again from a clean system. The prompts and file writes
#   assume the distribution defaults; existing site files, MySQL credentials and encryption material are not reused.
#
# ASSETS
#   The lamp-ubuntu.sh launcher downloads the latest vX.Y.Z tag archive into a private temporary directory, validates
#   the effective-Ubuntu versioned asset tree and sources the shared library. This installer then installs the
#   resolved assets under /usr/local/lib/lyquix and /usr/local/sbin, owned by root; nothing is executed from a
#   web-writable tree. A checkout is only needed for development and the test suite.
#
# WHAT IT WRITES
#   System packages and services; /etc/apache2 (with .orig backups), /etc/php, /etc/mysql, /etc/modsecurity,
#   the ImageMagick policy, /etc/sysctl.d, /etc/logrotate.d, /etc/fail2ban and /etc/cron.d;
#   /etc/lyquix/features.env (the non-secret WordPress choice read by site-setup.sh and secrets-update.sh) and
#   /etc/lyquix/setup.env (the installed version and feature choices read by site-update.sh); site trees under
#   /srv/www; a managed block in root's crontab; and a root-only setup directory (0700) holding the run log (0600),
#   generated WordPress/deploy files (0600) and credentials.txt. Encryption material is never written to the log;
#   the Apache secrets include and the WP-CLI environment file are readable only by root and the web group, and
#   generated site files are not web-writable.
#
# SECURITY AND ORDERING (why the stages are in this order)
#   The launcher validates the release and archive before this installer is sourced or anything is installed. The
#   encryption key/IV are generated and cross-checked before Apache or the generated files use them. Apache modules
#   and the secrets include are enabled before the virtual hosts that depend on them. PHP is installed after Apache
#   is configured, and the php-fpm Apache configuration is enabled only once the PHP packages provide it. New MySQL
#   and ModSecurity configurations are staged and validated before the live files are replaced, with rollback paths
#   if Apache or mysqld rejects them. The security stage runs after the sites, databases and generated files exist:
#   the tailnet is set up before the firewall (the firewall allows SSH only over the tailnet and needs its address
#   ranges), and fail2ban is configured after the firewall so its ignore list can use the same ranges. The
#   bad-bot include is optional, so Apache starts without it, and its generator runs in the security stage so a
#   failure leaves the site serving without bad-bot blocking and a warning. The root crontab is rendered last, from
#   the features that were selected and installed. Error paths are deliberate: expected non-zero commands are
#   guarded, everything else aborts via the ERR trap.
#
# MAIN STAGES
#    1. Bootstrap and shared assets
#    2. Encryption key
#    3. Base system
#    4. Utilities and unattended upgrades
#    5. Web tier: Apache and PHP
#    6. Certbot
#    7. MySQL server
#    8. MySQL client and databases
#    9. WordPress and deploy
#   10. Security
#   11. Backups
#   12. Root crontab
#   13. Warnings and final status

# Entry-point guard: executable entry points set LYQUIX_ENTRYPOINT=1 before sourcing libraries.
if [[ "${BASH_SOURCE[0]}" == "$0" || "${LYQUIX_ENTRYPOINT:-}" != 1 ]]; then
  echo "ERROR: ${BASH_SOURCE[0]##*/} is a library and must be sourced from a Lyquix entry point" >&2
  exit 1
fi

# Interactive fresh-install orchestrator for the versioned setup stages (1-13).
setup_main() {
# Welcome and instructions. The launcher has already validated the release tag archive; this is the first
# interactive check before any asset is installed or any system file is changed.
printf '\n\n********************************************************************************\n\n'
printf 'Lyquix LAMP server setup on Ubuntu %s\n' "${LYQUIX_UBUNTU_RELEASE:-$UBUNTU_RELEASE}"
printf '\n\n********************************************************************************\n\n'
answer=""
while :; do
	read -rp "Continue? [Y/n] " answer
	answer=${answer:-y}
	case "$answer" in
	[Yy]*) break ;;
	[Nn]*) exit 0 ;;
	*) printf 'Please answer y or n\n' >&2 ;;
	esac
done

#
#  ▄▄▄▄▄▄▄ ▄▄▄▄▄▄▄▄▄   ▄▄▄▄    ▄▄▄▄▄▄▄   ▄▄▄▄▄▄▄     ▄▄▄▄
# █████▀▀▀ ▀▀▀███▀▀▀ ▄██▀▀██▄ ███▀▀▀▀▀  ███▀▀▀▀▀   ▄█████
#  ▀████▄     ███    ███  ███ ███       ███▄▄         ███
#    ▀████    ███    ███▀▀███ ███  ███▀ ███           ███
# ███████▀    ███    ███  ███ ▀██████▀  ▀███████      ███
#
#   STAGE 1 - BOOTSTRAP AND SHARED ASSETS
#

# Destinations are fixed system paths, set before installation so every later stage uses the same locations.
LIB_DIR=/usr/local/lib/lyquix
SBIN_DIR=/usr/local/sbin
TEMPLATE_DIR="$LIB_DIR/templates"

# ---- Shared helpers and installed assets ----

# Problems that do not stop the run are repeated at the end so they are not lost in the output.
# warn_later logs the message immediately and records it for the final summary. It is used only for conditions
# the run can survive; anything that would leave the server in an unsafe or inconsistent state calls die.
WARNINGS=()
# Log a non-fatal warning and append it to the final summary list.
warn_later() { log_error "$*"; WARNINGS+=("$*"); }

# Source the shared setup modules from the resolved versioned asset tree and install the resolved library,
# templates and root-run utilities before any stage needs them. They live under root-owned paths so later boot/cron
# jobs and Apache never depend on the checkout or on a web-writable tree. The launcher resolved each versioned file
# for this host release; libraries, PHP helpers and templates are installed as root-owned 0644 data (read-only
# shared code) under their workflow directories, and the sbin utilities as root-owned 0750 so only root can execute them.
ENGINE_DRY_RUN=0
for setup_module in assets packages system apache php wpcli mysql modsecurity security cron sites; do
  setup_module_src=$(resolve_asset "$LYQUIX_ASSET_ROOT" scripts/lib "setup/${setup_module}.sh" "$LYQUIX_UBUNTU_RELEASE") \
    || die "cannot resolve setup/${setup_module}.sh"
  # shellcheck source=/dev/null
  . "$setup_module_src"
done
unset setup_module setup_module_src

assets_apply || die "cannot install shared assets"

# Load the strict setup.env writer from the installed root-owned copy.
. "$LIB_DIR/shared/setupenv.sh"

# Visual separator used between prompts and stage output.
DIVIDER="\n\n********************************************************************************\n\n"

#
#  ▄▄▄▄▄▄▄ ▄▄▄▄▄▄▄▄▄   ▄▄▄▄    ▄▄▄▄▄▄▄   ▄▄▄▄▄▄▄   ▄▄▄▄▄▄▄
# █████▀▀▀ ▀▀▀███▀▀▀ ▄██▀▀██▄ ███▀▀▀▀▀  ███▀▀▀▀▀   ▀▀▀▀████
#  ▀████▄     ███    ███  ███ ███       ███▄▄         ▄██▀
#    ▀████    ███    ███▀▀███ ███  ███▀ ███         ▄███▄▄▄
# ███████▀    ███    ███  ███ ▀██████▀  ▀███████   ████████
#
#   STAGE 2 - ENCRYPTION KEY
#

# This script takes no options. It is a fresh-server installer: if a run fails, fix the cause or rebuild the host;
# existing site files and encryption material are not reused.

# The same key/IV must exist in two places: the Apache include used at request time (managed by the Apache setup
# module at /etc/apache2/conf-available/lyquix.conf) and the WP-CLI environment file used by command-line jobs.
WPCLI_ENV_FILE=/etc/lyquix/wpcli.env

# True if ADDR lists HOST as any name in the hosts file (comments ignored).
# Arguments: ADDR, HOST, optional FILE (default /etc/hosts). Comments start at the first token beginning with "#",
# aliases after the address all count, and the address must match exactly. Exit status 0 means found; the awk END
# block converts an unset "found" flag to status 1. Used to append hostname mappings only when they are missing.
hosts_has_entry() { # hosts_has_entry ADDR HOST [FILE]
	awk -v a="$1" -v h="$2" '
		{ n = NF; for (i = 1; i <= NF; i++) if ($i ~ /^#/) { n = i - 1; break } }
		n >= 2 && $1 == a { for (i = 2; i <= n; i++) if ($i == h) found = 1 }
		END { exit !found }' "${3:-/etc/hosts}"
}

#
#  ▄▄▄▄▄▄▄ ▄▄▄▄▄▄▄▄▄   ▄▄▄▄    ▄▄▄▄▄▄▄   ▄▄▄▄▄▄▄   ▄▄▄▄▄▄▄
# █████▀▀▀ ▀▀▀███▀▀▀ ▄██▀▀██▄ ███▀▀▀▀▀  ███▀▀▀▀▀   ▀▀▀▀████
#  ▀████▄     ███    ███  ███ ███       ███▄▄        ▄▄██▀
#    ▀████    ███    ███▀▀███ ███  ███▀ ███            ███▄
# ███████▀    ███    ███  ███ ▀██████▀  ▀███████   ███████▀
#
#   STAGE 3 - BASE SYSTEM
#

# Each optional feature asks its own question when its stage begins. Nothing is decided here: the base system,
# utilities and web tier run first, then the operator chooses MySQL, WordPress and tailnet behavior in context.

printf $DIVIDER
# Create the root-only setup directory and log file (secrets are never logged). setup_dir_create comes from the
# shared library and creates a 0700 directory; the log is truncated under umask 077 and then forced to 0600, so
# earlier runs cannot leak into this one and no other user can read it. LOG_FILE switches the shared
# logger to this file for the rest of the run.
SETUP_DIR=$(setup_dir_create)
LOG_FILE="$SETUP_DIR/lamp-ubuntu.log"
( umask 077; : >"$LOG_FILE" )
chmod 600 "$LOG_FILE"
log_msg "Created setup directory $SETUP_DIR (0700) and log file $LOG_FILE (0600)"

# Initialize the shared plan/apply engine in apply mode so module file writes use the same atomic staging,
# ownership and backup handling as the update utility. The backup directory stays inside the root-only setup dir.
engine_init 0 "$SETUP_DIR/engine-backup" || die "cannot initialize the setup engine"

# Generate the key before anything encrypts or writes it. This is a fresh install: there is no previous key to
# reuse. The values stay in shell variables and are never logged.
echo "Generating AES-256-CBC encryption key and initialization vector in hexadecimal"
ENC_KEY=$(rand_hex 32)
ENC_IV=$(rand_hex 16)
log_msg "Generated encryption key and IV (not logged)"

# Apply the fresh base-system pieces through the shared system module: www-data setup, the sysctl drop-in, the
# /etc/lyquix skeleton and the maintenance assets. Fresh mode skips the update-only unattended-upgrades and
# features.env steps here; unattended-upgrades is reconfigured in Stage 4 after its package is installed, and
# features.env is written in the WordPress stage after the operator chooses.
printf $DIVIDER
system_apply --fresh || die "failed to apply base system settings"

# WP-CLI jobs run as www-data and need the same key/IV as Apache to decrypt wp-secrets.php. The directory is
# 0755 root:root and the file 0640 root:www-data: the web group can read but not modify it. Created before the
# Apache include so both copies exist before either is validated below.
printf $DIVIDER
echo "Creating WP-CLI secrets file (/etc/lyquix/wpcli.env) for CLI decryption"
( umask 077; cat > "$WPCLI_ENV_FILE" <<EOF
WPCONFIG_ENCKEY=$ENC_KEY
WPCONFIG_ENCIV=$ENC_IV
EOF
)
chown root:www-data "$WPCLI_ENV_FILE"
chmod 640 "$WPCLI_ENV_FILE"
log_msg "Wrote $WPCLI_ENV_FILE (640 root:www-data)"

# Set the hostname. A single lowercase label is required by the tailnet setup and by certificate/hostname
# conventions, so validate before writing. /etc/hostname and the running hostname are changed together; the
# loopback aliases are appended only when hosts_has_entry does not already find them, which avoids duplicate
# accumulating duplicate lines.
printf $DIVIDER
echo "HOSTNAME"
echo "Pick a hostname that identifies this server."
ask_valid "Hostname: " host validate_tailnet_hostname "Hostname must be a single lowercase label (a-z, 0-9, hyphens)"
echo "$host" >/etc/hostname
hostname -F /etc/hostname
if ! hosts_has_entry 127.0.1.1 "$host"; then
	printf '127.0.1.1       %s\n' "$host" >>/etc/hosts
fi
if ! hosts_has_entry ::1 "$host"; then
	printf '::1             %s\n' "$host" >>/etc/hosts
fi

# Set the time zone. dpkg-reconfigure is interactive by design: the operator sees the same UI as on a normal
# Ubuntu install, and cron/backup/certificate times are interpreted in the selected zone.
printf $DIVIDER
echo "TIME ZONE"
echo "Please select the correct time zone. e.g. US > Eastern Time"
read -p "Please ENTER to continue "
dpkg-reconfigure tzdata

#
#  ▄▄▄▄▄▄▄ ▄▄▄▄▄▄▄▄▄   ▄▄▄▄    ▄▄▄▄▄▄▄   ▄▄▄▄▄▄▄   ▄▄▄  ▄▄▄
# █████▀▀▀ ▀▀▀███▀▀▀ ▄██▀▀██▄ ███▀▀▀▀▀  ███▀▀▀▀▀   ███  ███
#  ▀████▄     ███    ███  ███ ███       ███▄▄      ███▄▄███
#    ▀████    ███    ███▀▀███ ███  ███▀ ███         ▀▀▀████
# ███████▀    ███    ███  ███ ▀██████▀  ▀███████       ████
#
#   STAGE 4 - UTILITIES AND UNATTENDED UPGRADES
#

# Install and update software
printf $DIVIDER
echo "INSTALL AND UPDATE SOFTWARE"
echo "Now the script will update Ubuntu and install all the necessary software."
read -p "Please ENTER to continue "

# Do not prompt asking about restarting. NEEDRESTART_MODE=a answers "automatic" for services restarted by apt,
# so an unattended package upgrade cannot block the installer waiting on a debconf prompt.
export NEEDRESTART_MODE=a
# Refresh the package index (--fix-missing tolerates a stale cache entry) and upgrade what the base image already
# has before adding anything. The shared packages module installs only missing packages with --no-install-recommends
# from the arrays defined in setup/packages.sh, keeping the dependency set predictable.
echo "Repository update..."
packages_update_system || die "cannot update system packages"
echo "Installing utilities..."
packages_install_missing "${PACKAGES_UTILITIES[@]}" || die "cannot install utility packages"
# Set up unattended upgrades. The noninteractive reconfigure accepts the defaults, which enable periodic security
# updates without asking questions during this run.
printf $DIVIDER
echo "Set up unattended Upgrades..."
packages_install_missing "${PACKAGES_UNATTENDED_UPGRADES[@]}" || die "cannot install unattended-upgrades"
system_apply_unattended_upgrades || die "cannot configure unattended-upgrades"

#
#  ▄▄▄▄▄▄▄ ▄▄▄▄▄▄▄▄▄   ▄▄▄▄    ▄▄▄▄▄▄▄   ▄▄▄▄▄▄▄   ▄▄▄▄▄▄▄▄
# █████▀▀▀ ▀▀▀███▀▀▀ ▄██▀▀██▄ ███▀▀▀▀▀  ███▀▀▀▀▀   ███▀▀▀▀▀
#  ▀████▄     ███    ███  ███ ███       ███▄▄      ██████▄
#    ▀████    ███    ███▀▀███ ███  ███▀ ███            ████
# ███████▀    ███    ███  ███ ▀██████▀  ▀███████   ██████▀
#
#   STAGE 5 - WEB TIER - APACHE AND PHP
#

# Apache packages belong here, with the rest of the web tier. They are installed before the service, modules and
# virtual hosts so every later Apache command has the package-provided binaries and configuration.
echo "Installing Apache..."
packages_install_missing "${PACKAGES_APACHE[@]}" || die "cannot install Apache packages"

# APACHE configuration
printf $DIVIDER
echo "APACHE CONFIGURATION"

# The shared Apache module manages the systemd override, modules/confs, combined
# lyquix.conf (secrets/security/directory/tuning) and logrotate stanzas.
# Size PHP-FPM, Apache and MySQL from the host's CPU/RAM using the shared sizing helpers in common.sh.
sizing_compute || die "cannot compute server sizing"

# Apply the web server configuration through the shared Apache module. It renders the
# combined lyquix.conf (secrets/security/directory/tuning), manages the systemd
# override, modules/confs and the Apache logrotate stanzas.
apache_apply_fresh || die "cannot apply Apache configuration"

# ---- Virtual hosts and site directories ----

# Virtual Hosts. The domain is validated before it is used in file paths and Apache directives, so a malformed
# value cannot escape /etc/apache2 or /srv/www. The bare domain always names the site directory; the operator
# chooses which production hostname (bare or www) is canonical, and the other name is configured as an alias.
printf $DIVIDER
echo "VIRTUAL HOSTS"
echo "The script will setup the base virtual hosts configuration. Using the main domain name it will:"
echo " * Setup configuration files for the production site, e.g. example.com with alias www.example.com"
echo " * Setup staging and development environments e.g. stg.example.com and dev.example.com"
echo " * Setup the necessary directories"

ask_domain "Please enter the main domain (e.g. example.com, without www): " domain
# Reuse the canonical hostname from an existing vhost/.htaccess when possible, otherwise default to www and ask.
# Sets canonical_host and alternate_host for the production vhost and the generated redirect file.
resolve_canonical_hosts "$domain"
printf 'Canonical production hostname: %s (the other name redirects to it)\n' "$canonical_host"

# Default staging/development names to stg./dev. prefixes; accepting the default is the common path, and a custom
# value is validated only after the operator types it (the derived default is already valid).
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

# Declare associative array of domains. Every later stage (vhosts, generated files, install loop) indexes this
# array by environment name, which keeps the three environments from drifting apart.
declare -A domains=(
	[production]=$domain
	[staging]=$stg_domain
	[development]=$dev_domain
)
check_unique_domains
# Populate the shared site-group arrays used by both vhost rendering and bundle generation.
sites_set_fresh_group "$domain" "$domain" "$stg_domain" "$dev_domain" "$canonical_host" \
  || die "cannot initialize the site group"

# ModSecurity mode for staging and development only. Production always enforces (global SecRuleEngine On).
# For the 48 hour observation window, edit /etc/modsecurity/lyquix-nonprod.conf to DetectionOnly, then set it
# back to On and reload Apache. Only the two accepted values are allowed, so a typo cannot silently disable the
# engine; the file is 0644 because Apache reads it as root but it contains no secrets.
MODSEC_NONPROD_ENGINE=On
modsecurity_apply_nonprod_engine || die "MODSEC_NONPROD_ENGINE must be On or DetectionOnly"

# Render the production/staging/development base vhosts through the shared sites module so fresh installs,
# site-setup.sh, and update convergence use byte-identical managed vhosts.
for env in production staging development; do
  sites_render_vhost "/etc/apache2/sites-available/${domains[$env]}.conf" "$domain" "$env" 0 \
    || die "cannot render the $env virtual host"
done

# Create directories; only the web directories belong to www-data (no recursive chown: that would hand
# the installed root-owned config files back to the web user). secure_site_logs creates/repairs the logs directory
# as 0750 and existing log files as 0640 before Apache starts writing to them.
for site_domain in "$domain" "$stg_domain" "$dev_domain"; do
	mkdir -p "/srv/www/$site_domain/public_html"
	chown www-data:www-data "/srv/www/$site_domain" "/srv/www/$site_domain/public_html"
	secure_site_logs "/srv/www/$site_domain"
done

# Enable sites; the distribution default site is not used. Enabling before the reload means the new vhosts are
# active in one step; a failed enable aborts via the ERR trap.
a2dissite 000-default
a2ensite $domain
a2ensite $stg_domain
a2ensite $dev_domain
service apache2 reload
# Apache creates new log files world-readable; the directory is closed, and the files are made 0640 as well.
# Run the helper again after the reload because the first call may have run before Apache created the files.
for site_domain in "$domain" "$stg_domain" "$dev_domain"; do
	secure_site_logs "/srv/www/$site_domain"
done

# ---- PHP, PHP-FPM and OPcache ----

# PHP
printf $DIVIDER
echo "PHP"
echo "The script will install and configure PHP"

echo "Installing PHP..."
packages_install_missing "${PACKAGES_PHP[@]}" || die "cannot install PHP packages"

# Apply the managed PHP ini, FPM pool, OPcache and php-fpm Apache conf through the shared
# PHP module. It validates the configuration and restarts PHP-FPM/Apache with the same order
# the fresh installer used.
php_apply_fresh || die "cannot configure PHP"

# Install the pinned WP-CLI phar after PHP and curl are available; it is used by site-sync.sh and operators.
wpcli_apply_fresh || die "cannot install WP-CLI"

#
#  ▄▄▄▄▄▄▄ ▄▄▄▄▄▄▄▄▄   ▄▄▄▄    ▄▄▄▄▄▄▄   ▄▄▄▄▄▄▄     ▄▄▄▄▄▄
# █████▀▀▀ ▀▀▀███▀▀▀ ▄██▀▀██▄ ███▀▀▀▀▀  ███▀▀▀▀▀   ▄███▀▀▀▀
#  ▀████▄     ███    ███  ███ ███       ███▄▄      ███████▄
#    ▀████    ███    ███▀▀███ ███  ███▀ ███        ███  ███
# ███████▀    ███    ███  ███ ▀██████▀  ▀███████   ▀██████▀
#
#   STAGE 6 - CERTBOT
#

# Install CertBot once the web tier is complete, so its snap refresh does not interleave with the Apache/PHP apt
# installs. The snap is used instead of the distribution package so the certificate client is current; --classic
# is required for its access to the system, and the symlink puts it on the PATH used by certbot-renew.sh. Only the
# client and its renewal job are installed here: the first certificate for each domain is issued manually.
printf $DIVIDER
echo "Install CertBot..."
snap install core
snap refresh core
snap install --classic certbot
ln -sf /snap/bin/certbot /usr/bin/certbot

# The renewal log is rotated with the same group-readable, not world-readable modes as the site logs; the shared
# cron module owns the managed logrotate drop-in (Stage 11 converges it again with the other logrotate files).
echo "Creating certbot-renew.log file rotation and compression file"
cron_apply_certbot_logrotate || die "cannot configure certbot-renew logrotate"

#
#  ▄▄▄▄▄▄▄ ▄▄▄▄▄▄▄▄▄   ▄▄▄▄    ▄▄▄▄▄▄▄   ▄▄▄▄▄▄▄   ▄▄▄▄▄▄▄▄
# █████▀▀▀ ▀▀▀███▀▀▀ ▄██▀▀██▄ ███▀▀▀▀▀  ███▀▀▀▀▀   ████████
#  ▀████▄     ███    ███  ███ ███       ███▄▄          ▄██▀
#    ▀████    ███    ███▀▀███ ███  ███▀ ███           ███
# ███████▀    ███    ███  ███ ▀██████▀  ▀███████      ███
#
#   STAGE 7 - MYSQL SERVER
#

# Install MySQL
printf $DIVIDER
echo "Install MySQL"

# Credentials for every mysql client call live in /root/.my.cnf (0600, root only), for a local and an external
# server alike; the backup and maintenance scripts read the same file, so a remote host in it is all they need.
MYSQL_CNF=/root/.my.cnf

# The MySQL choice is asked here, with the MySQL code, instead of at the top of the script.
ask_yes_no "Install MySQL server on this host?" y && INSTALL_MYSQL=1 || INSTALL_MYSQL=0
MYSQL_MODE=external
if (( INSTALL_MYSQL )); then MYSQL_MODE=local; fi

# The MySQL connection inputs are host, port, admin user and admin password. MYSQL_ACCOUNT_HOST is derived:
# it is the @host in 'dbuser'@'host', i.e. where MySQL sees the web server's connections come from.
MYSQL_HOST="localhost"
MYSQL_PORT=3306
MYSQL_ADMIN_USER="root"
MYSQL_ADMIN_PASSWORD=""
MYSQL_ACCOUNT_HOST="localhost"

if (( INSTALL_MYSQL )); then
	# MySQL is installed after the web tier has been sized, because mysql_sizing below needs the final
	# PM_MAX_CHILDREN value to choose a matching max_connections.
	echo "Installing MySQL server and client..."
	packages_install_missing "${PACKAGES_MYSQL_SERVER[@]}" "${PACKAGES_MYSQL_CLIENT[@]}" \
		|| die "cannot install MySQL server and client"

	# The shared mysql module sizes and validates the drop-in (restoring the previous
	# configuration on failure), creates the datadir tmpdir and systemd override, and
	# enables/restarts the service before credentials are changed.
	echo "Render memory-aware MySQL configuration to /etc/mysql/mysql.conf.d/zz-lyquix.cnf"
	mysql_apply_fresh || die "MySQL configuration is invalid, the previous configuration was kept"
	mysql_initialize_root_credentials || die "cannot initialize MySQL root credentials"
else
	# External server: only the client is installed; the connection prompts, /root/.my.cnf
	# write and connection validation live in the shared mysql module.
	echo "Installing MySQL client for the external server..."
	packages_install_missing "${PACKAGES_MYSQL_CLIENT[@]}" || die "cannot install MySQL client"
	mysql_configure_external_connection || die "cannot configure the external MySQL connection"
fi

#
#  ▄▄▄▄▄▄▄ ▄▄▄▄▄▄▄▄▄   ▄▄▄▄    ▄▄▄▄▄▄▄   ▄▄▄▄▄▄▄    ▄▄▄▄▄▄
# █████▀▀▀ ▀▀▀███▀▀▀ ▄██▀▀██▄ ███▀▀▀▀▀  ███▀▀▀▀▀   ███▀▀███
#  ▀████▄     ███    ███  ███ ███       ███▄▄       ██▄▄██
#    ▀████    ███    ███▀▀███ ███  ███▀ ███        ███  ███
# ███████▀    ███    ███  ███ ▀██████▀  ▀███████   ▀██████▀
#
#   STAGE 8 - MYSQL CLIENT AND DATABASES
#

# The client was installed above (with the server, or alone for an external server) and /root/.my.cnf points at
# the server in both modes, so the databases and users are created the same way for either.
printf $DIVIDER
echo "Setup databases and users"

# Collect one database name, user and password per environment through the shared MySQL prompt helper.
declare -A dbnames dbusers dbpasss
environments=(production staging development)
mysql_ask_site_credentials
check_unique_db_users

# Prepare the encrypted bundle inputs first, then create/update each database and user through the shared
# provisioning helper (SQL via stdin on /root/.my.cnf; never in argv/logs).
sites_prepare_db_credentials "$domain" "$ENC_KEY" || die "cannot encrypt database credentials"
for env in "${environments[@]}"; do
	echo "Processing environment: $env"
	mysql_site_provision_database "$env" || die "cannot create database and user for $env"
done
unset dbnames dbusers dbpasss

if (( INSTALL_MYSQL )); then
	echo "Restart MySQL..."
	service mysql restart
fi

#
#  ▄▄▄▄▄▄▄ ▄▄▄▄▄▄▄▄▄   ▄▄▄▄    ▄▄▄▄▄▄▄   ▄▄▄▄▄▄▄    ▄▄▄▄▄▄
# █████▀▀▀ ▀▀▀███▀▀▀ ▄██▀▀██▄ ███▀▀▀▀▀  ███▀▀▀▀▀   ███▀▀███
#  ▀████▄     ███    ███  ███ ███       ███▄▄      ███▄▄███
#    ▀████    ███    ███▀▀███ ███  ███▀ ███         ▀▀▀████
# ███████▀    ███    ███  ███ ▀██████▀  ▀███████   ██████▀
#
#   STAGE 9 - WORDPRESS AND DEPLOY
#

# The WordPress choice is asked here, with the WordPress code.
ask_yes_no "Configure WordPress files and WP-Cron?" y && CONFIGURE_WORDPRESS=1 || CONFIGURE_WORDPRESS=0

# Record the choice for site-setup.sh and secrets-update.sh. This is a plain root-only file, not an environment
# variable; a missing file means WordPress, which keeps older servers unchanged.
write_features_env /etc/lyquix/features.env "$CONFIGURE_WORDPRESS" || die "cannot write /etc/lyquix/features.env"

# Without WordPress there is no wp-config.php/wp-secrets.php to install, and the root-run WP-Cron script and the
# WP-CLI helpers (installed with the other assets before the selection was known) have nothing to serve. The WP-CLI
# config would make every wp command fail on its missing bootstrap, so it goes too (the directory only if empty).
if (( ! CONFIGURE_WORDPRESS )); then
	SITE_CONFIG_FILES=("${SITE_NONWP_CONFIG_FILES[@]}")
	rm -f "$SBIN_DIR/wp-cron.sh" "$LIB_DIR/wp/wp-cron-detect.php" "$LIB_DIR/wp/wp-cli-bootstrap.php" /var/www/.wp-cli/config.yml
	if [[ -d /var/www/.wp-cli && ! -L /var/www/.wp-cli ]]; then rmdir --ignore-fail-on-non-empty /var/www/.wp-cli; fi
fi

# The shared sites module renders the generated bundle for this site from the installed templates into
# $SETUP_DIR/<site-id>/ (root-only 0600), preserving the installer's structure. The bundle is not written into
# any site tree until the install step below, and even then with restrictive modes; this keeps half-rendered
# secrets out of a web-readable location. WordPress files are generated only when WordPress is selected.
SITE_GROUP_WORDPRESS["$domain"]=$CONFIGURE_WORDPRESS

if (( CONFIGURE_WORDPRESS )); then
	# A new installation defaults to a random table prefix; the operator can accept it, enter a custom prefix,
	# or deliberately choose the WordPress default wp_.
	printf $DIVIDER
	echo "WORDPRESS TABLE PREFIX"
	table_prefix=""
	ask_table_prefix "WordPress table prefix: " table_prefix || die "cannot read the WordPress table prefix"
	SITE_GROUP_TABLE_PREFIX["$domain"]=$table_prefix

	# wp-secrets.php inputs: download and encrypt the WordPress salts through the shared sites helper.
	printf $DIVIDER
	echo "Create $SETUP_DIR/$domain/wp-secrets.php file"
	sites_fetch_encrypted_salts "$domain" "$ENC_KEY" || die "cannot prepare WordPress salts"

	# wp-config.php references wp-secrets.php instead of embedding credentials, so it is safe to diff between
	# environments and can be installed 0440 in the site.
	printf $DIVIDER
	echo "Create $SETUP_DIR/$domain/wp-config.php file"
fi

# .htaccess* files, .htpasswd and paired site-auth files are rendered by sites_bundle_render below.
printf $DIVIDER
echo "Create .htaccess files"

# Derive the Basic auth username from the second-level label of the main domain and set the static staging/
# development password. The password is recorded in the bundle credentials.txt and never logged.
printf $DIVIDER
echo "Create .htpasswd file"
SITE_AUTH_DIR=/etc/lyquix/site-auth
sites_set_basic_auth "$domain" "$domain" || die "cannot set the Basic auth credentials"
HTUSER=${SITE_GROUP_HTUSER[$domain]}
HTPASS=${SITE_GROUP_HTPASS[$domain]}

# PHP Deploy script config
# This stage is optional. When enabled it creates a dedicated SSH key for www-data, records the host keys by
# attempting a shallow clone, and collects the encrypted access tokens for deploy-config.php. The clone is expected
# to fail until the operator adds the public key to the repository; that failure is ignored on purpose, and branch
# names are URL-encoded before they become webhook parameters.
printf $DIVIDER
echo "PHP Deploy script config"

# Prompt to continue. DEPLOY_ENABLED records the answer for setup.env (Enter accepts the default yes).
DEPLOY_ENABLED=0
if ask_yes_no "Do you want to setup PHP Deploy script?" y; then
		DEPLOY_ENABLED=1
		# Get the home directory of www-data. The deploy key belongs to the web user because the deploy script
		# runs as www-data when a webhook arrives.
		WWW_DATA_HOME=$(getent passwd www-data | cut -d: -f6)

		# Create ~/.ssh directory for www-data user
		echo "Creating $WWW_DATA_HOME/.ssh directory for www-data user"
		sudo -u www-data mkdir -p $WWW_DATA_HOME/.ssh

		# Generate the deploy key. This is the identity the repository will authorize.
		echo "Creating the deployment key..."
		if [ ! -f $WWW_DATA_HOME/.ssh/php-git-deploy_key ]; then
			sudo -u www-data ssh-keygen -t rsa -N '' -f $WWW_DATA_HOME/.ssh/php-git-deploy_key
		fi

		# Point both supported hosts at the dedicated key so the deploy script never needs a personal key.
		echo "Creating a SSH config file..."
		sudo -u www-data printf "Host github.com\n\tIdentityFile ~/.ssh/php-git-deploy_key\nHost bitbucket.org\n\tIdentityFile ~/.ssh/php-git-deploy_key\n" >$WWW_DATA_HOME/.ssh/config

		echo "Enter the git repository address"
		echo "You may use HTTPS URL like https://github.com/username/reponame.git"
		echo "or SSH address like git@bitbucket.org:username/reponame.git"

		ask_nonempty "Enter git repository address: " gitaddr
		ask_nonempty "Enter the production branch name (e.g. master, or main): " branch
		ask_nonempty "Enter the staging branch name (e.g. staging): " stg_branch
		ask_nonempty "Enter the development branch name (e.g. development): " dev_branch

		# Clone the repository. The public half of the key is printed so the operator can add it as a deploy key;
		# then a shallow clone records the host key. The clone is intentionally guarded: before the key is
		# authorized GitHub/Bitbucket returns "permission denied", which must not abort the installer. The
		# temporary clone is removed immediately afterwards; only known_hosts/SSH configuration is retained.
		echo "You must copy this deployment key in your repository settings in GitHub or Bitbucket"
		log_msg "Deployment key (public):"
		log_msg "$(cat $WWW_DATA_HOME/.ssh/php-git-deploy_key.pub)"
		read -p "Press Enter when ready to continue..."
		echo "Cloning the repository to establish SSH keys"
		echo "Answer Yes when prompted and ignore the permission denied error message"
		sudo -u www-data mkdir -p $WWW_DATA_HOME/git
		# Only records the host key; a permission denied error (deploy key not yet authorized) is expected and ignored
		sudo -u www-data git clone --depth=1 --branch "$branch" "$gitaddr" $WWW_DATA_HOME/git || echo "git clone did not complete (expected until the deploy key is authorized)"
		sudo -u www-data rm -rf $WWW_DATA_HOME/git

		# One 256-bit access token per environment, generated by the shared sites helper along with the
		# encrypted deploy-config inputs and the root-only bundle credentials lines.
		echo "Create $SETUP_DIR/$domain/deploy-config.php file"
		sites_prepare_deploy_config "$domain" "$ENC_KEY" "$gitaddr" "$branch" "$stg_branch" "$dev_branch" \
			|| die "cannot prepare the PHP deploy configuration"
		log_msg "Generated deploy tokens (webhook URLs saved in $SETUP_DIR/$domain/credentials.txt)"
else
		SITE_GROUP_DEPLOY_ENABLED["$domain"]=0
fi

# The password is no longer needed in memory; the bundle .htpasswd already holds the hash.
HTPASS=""

# Render the generated bundle under the root-only setup directory with the shared sites module, then install the
# bundle files into each live site. install_site_files stages every file before replacing any of them, so a
# failure cannot leave a partially written site; the installer is for a fresh server, so replacing its own
# generated files is always correct. Paired site-auth files are written from the bundle after the live install.
printf $DIVIDER
echo "Render generated site bundle..."
sites_bundle_render "$SETUP_DIR" --fresh || die "failed to render the generated site bundle"
for env in "${environments[@]}"; do
	install_site_files "$SETUP_DIR/$domain" "/srv/www/${domains[$env]}" --force ||
		die "failed to install the generated files to /srv/www/${domains[$env]}"
done
sites_bundle_install_site_auth "$SETUP_DIR" || die "failed to install site-auth files under $SITE_AUTH_DIR"
log_msg "Created .htpasswd for user $HTUSER and $SITE_AUTH_DIR files (password saved in $SETUP_DIR/$domain/credentials.txt)"
unset SITE_GROUP_SALT SITE_ENV_DBNAME SITE_ENV_DBUSER SITE_ENV_DBPASS SITE_ENV_DEPLOY_TOKEN SITE_GROUP_CREDENTIALS_EXTRA SITE_GROUP_HTPASS

# WP-CLI bootstrap. The config is readable by www-data (644) because WP-CLI runs as the web user, but the
# required PHP file lives in root-owned /usr/local/lib and is therefore not editable by that user. The bootstrap
# loads wp-secrets.php so CLI commands can decrypt the site credentials.
if (( CONFIGURE_WORDPRESS )); then
	printf $DIVIDER
	echo "Configure WP-CLI bootstrap..."
	install -d -m 755 -o www-data -g www-data /var/www/.wp-cli
	cat >/var/www/.wp-cli/config.yml <<'EOF'
require:
  - /usr/local/lib/lyquix/wp/wp-cli-bootstrap.php
EOF
	chown www-data:www-data /var/www/.wp-cli/config.yml
	chmod 644 /var/www/.wp-cli/config.yml
fi

#
#  ▄▄▄▄▄▄▄ ▄▄▄▄▄▄▄▄▄   ▄▄▄▄    ▄▄▄▄▄▄▄   ▄▄▄▄▄▄▄     ▄▄▄▄   ▄▄▄▄
# █████▀▀▀ ▀▀▀███▀▀▀ ▄██▀▀██▄ ███▀▀▀▀▀  ███▀▀▀▀▀   ▄█████ ▄██████▄
#  ▀████▄     ███    ███  ███ ███       ███▄▄         ███ ███  ███
#    ▀████    ███    ███▀▀███ ███  ███▀ ███           ███ ███▄▄███
# ███████▀    ███    ███  ███ ▀██████▀  ▀███████      ███  ▀████▀
#
#   STAGE 10 - SECURITY
#

# ImageMagick's coder/delegate policy first, then ModSecurity with the OWASP Core Rule Set, the bad-bot blocker,
# tailnet/SSH, and the firewall and fail2ban last because both need the tailnet address ranges. The shared
# security and modsecurity modules own the managed files, validation and rollback; this stage keeps the fresh
# prompts and the stage ordering.
printf $DIVIDER
security_apply_image_policy --fresh || die "failed to apply the ImageMagick policy"

printf $DIVIDER
modsecurity_apply_fresh || die "failed to apply ModSecurity configuration"

# Tailnet access and SSH hardening. Keep a pristine copy of sshd_config once, disable agent and X11 forwarding
# in place, then hand over to the installed tailnet helper. tailnet_setup installs/joins the tailnet, may adjust
# SSH, and is interactive; the security module then applies the firewall and fail2ban using the address ranges
# it leaves in the environment.
printf "$DIVIDER"
echo "TAILNET AND SSH"
# The tailnet choice is asked here, with the SSH code.
ask_yes_no "Use the Headscale tailnet for SSH?" y && USE_TAILNET=1 || USE_TAILNET=0
security_apply_fresh || die "failed to apply security configuration"

#
#  ▄▄▄▄▄▄▄ ▄▄▄▄▄▄▄▄▄   ▄▄▄▄    ▄▄▄▄▄▄▄   ▄▄▄▄▄▄▄     ▄▄▄▄   ▄▄▄▄
# █████▀▀▀ ▀▀▀███▀▀▀ ▄██▀▀██▄ ███▀▀▀▀▀  ███▀▀▀▀▀   ▄█████ ▄█████
#  ▀████▄     ███    ███  ███ ███       ███▄▄         ███    ███
#    ▀████    ███    ███▀▀███ ███  ███▀ ███           ███    ███
# ███████▀    ███    ███  ███ ▀██████▀  ▀███████      ███    ███
#
#   STAGE 11 - BACKUPS
#

# Backup rotation for the dumps and logs written by daily-backup.sh and the private backup/log directories are
# managed by the shared cron module; the cron entries that run them are installed in the crontab stage below.
echo "Add automatic database dump and rotation..."
echo "Creating database backup rotation and compression file"
cron_apply_logrotate || die "failed to configure logrotate files"

#
#  ▄▄▄▄▄▄▄ ▄▄▄▄▄▄▄▄▄   ▄▄▄▄    ▄▄▄▄▄▄▄   ▄▄▄▄▄▄▄     ▄▄▄▄ ▄▄▄▄▄▄▄
# █████▀▀▀ ▀▀▀███▀▀▀ ▄██▀▀██▄ ███▀▀▀▀▀  ███▀▀▀▀▀   ▄█████ ▀▀▀▀████
#  ▀████▄     ███    ███  ███ ███       ███▄▄         ███    ▄██▀
#    ▀████    ███    ███▀▀███ ███  ███▀ ███           ███  ▄███▄▄▄
# ███████▀    ███    ███  ███ ▀██████▀  ▀███████      ███ ████████
#
#   STAGE 12 - ROOT CRONTAB
#

# Rendered last, from the features selected above, so every script it schedules is already installed.
# The shared cron module installs one marked block into root's crontab, preserving unrelated entries. A failure
# to install it is fatal because backups, certificate renewal and maintenance would otherwise silently never run.
cron_apply_crontab || die "cannot install the root crontab"

# Record the version that completed and the operator's choices for site-update.sh. The file is strict data,
# root-only (0600), and written only after every stage's choices are known. This runs last: if the write fails,
# the run aborts after the server is otherwise configured and without /etc/lyquix/setup.env, which site-update.sh
# requires; a failed fresh install must be fixed and rebuilt/re-run rather than patched in place.
setup_env_write /etc/lyquix/setup.env "$LYQUIX_SETUP_VERSION" \
  "$CONFIGURE_WORDPRESS" "$MYSQL_MODE" "$USE_TAILNET" "${DEPLOY_ENABLED:-0}" \
  || die "cannot write /etc/lyquix/setup.env"

#
#  ▄▄▄▄▄▄▄ ▄▄▄▄▄▄▄▄▄   ▄▄▄▄    ▄▄▄▄▄▄▄   ▄▄▄▄▄▄▄     ▄▄▄▄ ▄▄▄▄▄▄▄
# █████▀▀▀ ▀▀▀███▀▀▀ ▄██▀▀██▄ ███▀▀▀▀▀  ███▀▀▀▀▀   ▄█████ ▀▀▀▀████
#  ▀████▄     ███    ███  ███ ███       ███▄▄         ███   ▄▄██▀
#    ▀████    ███    ███▀▀███ ███  ███▀ ███           ███     ███▄
# ███████▀    ███    ███  ███ ▀██████▀  ▀███████      ███ ███████▀
#
#   STAGE 13 - WARNINGS AND FINAL STATUS
#

# Report what the operator must collect and repeat every warning collected by warn_later. The setup directory is
# root-only, so the last line tells the operator to copy anything needed for local development by hand.
printf $DIVIDER
echo "The script executing has finished!"
echo "Please check the log file $LOG_FILE for important information and any errors."
echo "Generated files and credentials are in $SETUP_DIR (root only)."
echo "Copy the files you need for your local environment from $SETUP_DIR by hand."

if [[ ${#WARNINGS[@]} -gt 0 ]]; then
	printf $DIVIDER
	echo "WARNINGS - the setup finished, but these need attention:"
	for w in "${WARNINGS[@]}"; do printf ' * %s\n' "$w"; done
fi

exit
}
