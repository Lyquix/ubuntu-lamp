#!/bin/bash
#
# Ubuntu 24.04 LAMP installer (Lyquix)
# https://github.com/Lyquix/ubuntu-lamp
#
# WHAT THIS SCRIPT DOES
#   Turns a freshly provisioned Ubuntu 24.04 host into a LAMP server: Apache 2.4 with the event MPM and PHP-FPM,
#   PHP 8.3 with a conservative php.ini and an FPM pool sized to the host's memory, MySQL sized to the same
#   budget, Certbot, unattended upgrades, fail2ban, ModSecurity with the OWASP Core Rule Set, a bad-bot blocker,
#   system cron for WordPress and daily backups, and production/staging/development virtual hosts under /srv/www.
#   It also renders the WordPress configuration files, salts, database credentials, .htaccess variants, basic
#   auth material and optional git-deploy configuration, then installs (or leaves for the operator) those files.
#
# WHO RUNS IT
#   root, directly or through sudo, because every stage writes to /etc, /srv, /usr/local, the root crontab and
#   the MySQL server. The run is interactive: it asks before continuing and prompts for the hostname, time zone,
#   main domain, database names/users/passwords, and whether to configure the PHP deploy script. The MySQL,
#   WordPress and tailnet questions are asked when their stage begins, next to the code they control. Do not run
#   it on a host that already serves traffic.
#
# FRESH-SERVER ONLY
#   This script installs one fresh Ubuntu 24.04 host. It is not a reconfiguration or repair tool: if a run fails,
#   fix the cause or rebuild the host and run it again from a clean system. The prompts and file writes assume the
#   distribution defaults; existing site files, MySQL credentials and encryption material are not reused.
#
# ASSETS
#   This script is standalone: it downloads the latest master archive of the Lyquix repository into a private
#   temporary directory, checks that the expected asset directories are present, sources the shared library and
#   removes the temporary directory on exit. Shared helpers and root-run utilities are then installed under
#   /usr/local/lib/lyquix and /usr/local/sbin, owned by root; nothing is executed from a web-writable tree.
#   A checkout is only needed for development and the test suite.
#
# WHAT IT WRITES
#   System packages and services; /etc/apache2 (with .orig backups), /etc/php, /etc/mysql, /etc/modsecurity,
#   /etc/ImageMagick-6, /etc/logrotate.d, /etc/fail2ban and /etc/cron.d; /etc/lyquix/features.env (the non-secret WordPress choice read
#   by site-setup.sh and secrets-update.sh); site trees under /srv/www; a managed block in root's crontab;
#   and a root-only setup directory (0700) holding the run log (0600), generated WordPress/deploy files (0600) and
#   credentials.txt. Encryption material is never written to the log; the Apache secrets include and the WP-CLI
#   environment file are readable only by root and the web group, and generated site files are not web-writable.
#
# SECURITY AND ORDERING (why the stages are in this order)
#   The root check and asset validation happen before anything is sourced or installed. The encryption key/IV are
#   generated and cross-checked before Apache or the generated files use them. Apache modules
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

# PREFLIGHT: root check and welcome. The numbered stages start after these checks.

# Check if script is being run by root
if [[ $EUID -ne 0 ]]; then
	echo "This script must be run as root!"
	exit 1
fi

# Welcome and instructions. This is the first interactive check, immediately after the root check and before
# anything is downloaded or changed.
printf '\n\n********************************************************************************\n\n'
printf 'Lyquix LAMP server setup on Ubuntu 24.04\n'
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

# Resolve the asset tree. The master archive is downloaded into a private temporary directory, extracted and
# validated before anything is sourced or installed.
ASSET_DIR=""
# Remove the temporary download directory created below. cleanup_bootstrap runs from the EXIT trap on every exit
# path, including failures and interrupts.
cleanup_bootstrap() {
  [[ -z "$ASSET_DIR" ]] || rm -rf "$ASSET_DIR"
}
trap cleanup_bootstrap EXIT

# Destinations are fixed system paths, set before installation so every later stage uses the same locations.
LIB_DIR=/usr/local/lib/lyquix
SBIN_DIR=/usr/local/sbin
TEMPLATE_DIR="$LIB_DIR/templates"

# asset_root_ok DIR: the three asset directories exist and the shared library that is sourced next is a readable
# regular file.
asset_root_ok() {
  [[ -d "$1/scripts/lib" && -d "$1/scripts/sbin" && -d "$1/templates" && -f "$1/scripts/lib/common.sh" && -r "$1/scripts/lib/common.sh" ]]
}
ASSET_DIR=$(mktemp -d "${TMPDIR:-/tmp}/lyquix.XXXXXX") || { echo "cannot create temp dir" >&2; exit 1; }
curl -fsSL --retry 3 --connect-timeout 10 --max-time 120 \
  "https://github.com/Lyquix/ubuntu-lamp/archive/refs/heads/master.tar.gz" \
  -o "$ASSET_DIR/bundle.tar.gz" || { echo "cannot download latest master archive" >&2; exit 1; }
tar -xzf "$ASSET_DIR/bundle.tar.gz" -C "$ASSET_DIR" || { echo "cannot extract latest master archive" >&2; exit 1; }
ASSET_ROOT="$ASSET_DIR/ubuntu-lamp-master"
asset_root_ok "$ASSET_ROOT" || { echo "latest master archive is missing an asset directory or scripts/lib/common.sh" >&2; exit 1; }
# Source the shared helpers after the asset root is known, and only then arm the ERR trap: bootstrap failures are
# handled explicitly above, while every later unguarded failure is fatal.
. "$ASSET_ROOT/scripts/lib/common.sh"
trap trap_err ERR

# ---- Shared helpers and installed assets ----

# PHP series used by packages, FPM paths, and Apache config. Override for a future upgrade.
# Keeping the series in one variable means the apt package names, php.ini paths, FPM pool and the Apache
# configuration module all move together on a future release.
PHP_VERSION=8.3

# Problems that do not stop the run are repeated at the end so they are not lost in the output.
# warn_later logs the message immediately and records it for the final summary. It is used only for conditions
# the run can survive; anything that would leave the server in an unsafe or inconsistent state calls die.
WARNINGS=()
warn_later() { log_error "$*"; WARNINGS+=("$*"); }

# Install the shared library, templates and root-run utilities before any stage needs them. They live under
# root-owned paths so later boot/cron jobs and Apache never depend on the checkout or on a web-writable tree.
# Every file in each asset directory is installed: libraries, PHP helpers and templates as root-owned 0644 data
# (read-only shared code), and the sbin utilities as root-owned 0750 so only root can execute them.
install -d -m 755 -o root -g root "$LIB_DIR" "$TEMPLATE_DIR" "$SBIN_DIR"
for asset in "$ASSET_ROOT"/scripts/lib/*; do
  install_asset "$asset" "$LIB_DIR/$(basename "$asset")" 0644
done
for asset in "$ASSET_ROOT"/scripts/sbin/*; do
  install_asset "$asset" "$SBIN_DIR/$(basename "$asset")" 0750
done
while IFS= read -r -d '' asset; do
  rel=${asset#"$ASSET_ROOT"/templates/}
  install_asset "$asset" "$TEMPLATE_DIR/$rel" 0644
done < <(find "$ASSET_ROOT/templates" -type f -print0)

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

# The same key/IV must exist in two places: an Apache include used at request time, and a WP-CLI environment file
# used by command-line jobs. Both are referenced by absolute path throughout this script.
APACHE_SECRETS_CONF=/etc/apache2/conf-available/lyquix.conf
WPCLI_ENV_FILE=/etc/lyquix/wpcli.env

# Read WPCONFIG_ENCKEY/WPCONFIG_ENCIV from the Apache conf ("SetEnv NAME value") or the WP-CLI env file ("NAME=value").
# Arguments: FILE, the source format (apache|env), and the variable NAME. A missing file prints nothing and returns
# 0. Only the first matching line is returned; the Apache parser matches the directive and name exactly.
read_enc_material() { # read_enc_material FILE apache|env NAME
	local file=$1 kind=$2 name=$3
	[[ -f "$file" ]] || return 0
	if [[ "$kind" == "apache" ]]; then
		awk -v n="$name" '$1=="SetEnv" && $2==n {print $3; exit}' "$file"
	else
		sed -n "s/^$name=//p" "$file" | head -n 1
	fi
}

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
LOG_FILE="$SETUP_DIR/lamp-ubuntu24.log"
( umask 077; : >"$LOG_FILE" )
chmod 600 "$LOG_FILE"
log_msg "Created setup directory $SETUP_DIR (0700) and log file $LOG_FILE (0600)"

# Generate the key before anything encrypts or writes it. This is a fresh install: there is no previous key to
# reuse. The values stay in shell variables and are never logged.
echo "Generating AES-256-CBC encryption key and initialization vector in hexadecimal"
ENC_KEY=$(rand_hex 32)
ENC_IV=$(rand_hex 16)
log_msg "Generated encryption key and IV (not logged)"

# WP-CLI jobs run as www-data and need the same key/IV as Apache to decrypt wp-secrets.php. The directory is
# 0755 root:root and the file 0640 root:www-data: the web group can read but not modify it. Created before the
# Apache include so both copies exist before either is validated below.
printf $DIVIDER
echo "Creating WP-CLI secrets file (/etc/lyquix/wpcli.env) for CLI decryption"
install -d -m 755 -o root -g root /etc/lyquix
( umask 077; cat > "$WPCLI_ENV_FILE" <<EOF
WPCONFIG_ENCKEY=$ENC_KEY
WPCONFIG_ENCIV=$ENC_IV
EOF
)
chown root:www-data "$WPCLI_ENV_FILE"
chmod 640 "$WPCLI_ENV_FILE"
log_msg "Wrote $WPCLI_ENV_FILE (640 root:www-data)"

# Change the swappiness to 10. Lower swap pressure keeps PHP/MySQL latency predictable on small servers.
# The edit is idempotent: replace an existing active line (including leading whitespace) or append it once, then
# apply the whole sysctl file. Comments or unrelated settings are left untouched.
printf $DIVIDER
echo "Change swappiness to 10"
if grep -q '^[[:space:]]*vm\.swappiness' /etc/sysctl.conf; then
	sed -i 's/^[[:space:]]*vm\.swappiness.*/vm.swappiness = 10/' /etc/sysctl.conf
else
	echo "vm.swappiness = 10" >>/etc/sysctl.conf
fi
sysctl -p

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

# www-data keeps its shell for root (su -s /bin/bash www-data) but has no password and no SSH access. Locking the
# password prevents interactive and SSH logins; the explicit shell keeps root's su usable for maintenance. Only
# the WordPress directories (not /srv/www as a whole) are web-owned in the virtual-host stage, so installed
# root-owned config files cannot be modified by the web process.
printf $DIVIDER
echo "WWW-DATA USER"
echo "Lock the www-data password, set home directory permissions, and keep the shell for root."
passwd -l www-data
mkdir -p /var/www
chown -R www-data:www-data /var/www
chsh -s /bin/bash www-data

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
# has before adding anything. Each package is installed separately with --no-install-recommends so the dependency
# set stays predictable and recommended extras (for example a mail transfer agent or desktop helper) are avoided.
echo "Repository update..."
apt-get -y -q --fix-missing update
echo "Upgrade installed packages..."
apt-get -y -q upgrade
echo "Installing utilities..."
PCKGS=("curl" "vim" "openssl" "git" "htop" "nload" "nethogs" "zip" "unzip" "mysqltuner" "psmisc" "memcached" "redis-server" "redis-tools" "fail2ban" "software-properties-common" "goaccess")
for PCKG in "${PCKGS[@]}"; do
	echo " * Installing $PCKG..."
	apt-get -y -q --no-install-recommends install ${PCKG}
done
# Set up unattended upgrades. The noninteractive reconfigure accepts the defaults, which enable periodic security
# updates without asking questions during this run.
printf $DIVIDER
echo "Set up unattended Upgrades..."
apt-get -y -q --no-install-recommends install unattended-upgrades
dpkg-reconfigure -f noninteractive unattended-upgrades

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
PCKGS=("apache2" "apachetop" "libapache2-mod-security2")
for PCKG in "${PCKGS[@]}"; do
	echo " * Installing $PCKG..."
	apt-get -y -q --no-install-recommends install ${PCKG}
done

# APACHE configuration
printf $DIVIDER
echo "APACHE CONFIGURATION"

# Create the systemd override directory for apache2.service if it doesn't already exist
echo "Automatic Apache server restart configuration"
mkdir -p /etc/systemd/system/apache2.service.d

# Write the override configuration to restart Apache automatically. This is intentionally unconditional and
# overwrites the whole drop-in: it is a managed file, not a place for local edits (use another drop-in for those).
cat <<EOF >/etc/systemd/system/apache2.service.d/override.conf
[Service]
Restart=always
RestartSec=5s
EOF

# Reload the systemd daemon to apply changes
systemctl daemon-reload

# Ensure Apache service is enabled to start on boot
systemctl enable apache2

# Restart Apache. This gives the later module/configuration commands a running service; the final configuration
# is applied by the reloads/restarts further down.
systemctl restart apache2

# Switch from the prefork MPM to event (required for a threaded, PHP-FPM-only setup) and enable the modules the
# virtual hosts, TLS, headers, HTTP/2 and ModSecurity need. reqtimeout backs the request timeouts set below.
echo "Apache modules..."
a2dismod mpm_prefork
a2enmod headers rewrite ssl proxy_fcgi setenvif mpm_event http2 security2 reqtimeout

# Apache configurations. Disable the distribution's stock ModSecurity configuration; the hardened ModSecurity
# configuration is installed later by this script, and leaving both enabled would load two competing rule engines.
# The PHP-FPM proxy configuration is enabled in the PHP stage, after the PHP packages provide it.
echo "Apache configurations..."
a2disconf security

# Render the key/IV include as a root-only file before enabling it. Apache reads it as root at startup; the web
# process never needs to read the file itself. The immediate read-back check proves that Apache will see exactly
# the key/IV used for the generated files, and that the WP-CLI copy still matches, before any site is created.
echo "Encryption key and IV for Apache (/etc/apache2/conf-available/lyquix.conf, 0600 root:root)..."
render_template "$TEMPLATE_DIR/apache2/lyquix.conf.tpl" "$APACHE_SECRETS_CONF" 0600 \
	ENC_KEY="$ENC_KEY" ENC_IV="$ENC_IV"
chown root:root "$APACHE_SECRETS_CONF"
a2enconf lyquix
# The Apache include and the WP-CLI env file must carry the same key/IV used to encrypt the generated files
[[ "$(read_enc_material "$APACHE_SECRETS_CONF" apache WPCONFIG_ENCKEY)" == "$ENC_KEY" \
	&& "$(read_enc_material "$APACHE_SECRETS_CONF" apache WPCONFIG_ENCIV)" == "$ENC_IV" \
	&& "$(read_enc_material "$WPCLI_ENV_FILE" env WPCONFIG_ENCKEY)" == "$ENC_KEY" \
	&& "$(read_enc_material "$WPCLI_ENV_FILE" env WPCONFIG_ENCIV)" == "$ENC_IV" ]] \
	|| die "encryption key/IV mismatch between $APACHE_SECRETS_CONF and $WPCLI_ENV_FILE"
log_msg "Created /etc/apache2/conf-available/lyquix.conf (0600 root:root)"

# Back up apache2.conf once, before the first in-place edit, so an operator can always compare against or restore
# the distribution default. The .orig file is never overwritten.
if [ ! -f /etc/apache2/apache2.conf.orig ]; then
	echo "Backing up original configuration file to /etc/apache2/apache2.conf.orig"
	cp /etc/apache2/apache2.conf /etc/apache2/apache2.conf.orig
fi

# The following edits use anchored, line-oriented substitutions so the managed values are replaced instead of
# appending duplicates. Keep-alive is shortened to bound idle worker occupancy, and the request timeout bounds
# slow clients.
echo "Changing MaxKeepAliveRequests to 200..."
replace_apache_setting /etc/apache2/apache2.conf '^\s*MaxKeepAliveRequests \s*\d*' 'MaxKeepAliveRequests 200'

echo "Changing KeepAliveTimeout to 5..."
replace_apache_setting /etc/apache2/apache2.conf '^\s*KeepAliveTimeout \s*\d*' 'KeepAliveTimeout 5'

echo "Changing Timeout to 60..."
replace_apache_setting /etc/apache2/apache2.conf '^\s*Timeout \s*\d*' 'Timeout 60'

# Insert global hardening directives at the stock "#</Directory>" anchor: disable TRACE, restrict TLS to 1.2/1.3
# with AEAD/forward-secret suites, bound slow requests and body/header sizes, and suppress version banners. These
# are server-wide defaults; the /srv/www block below adds per-site headers. Inserting at the anchor (instead of
# appending) keeps the directives inside the main server configuration and makes the edit repeatable.
echo "Adding security settings, TLS, and request limits..."
# The settings are a template so the reviewed policy lives in one place. Render it into the root-only setup
# directory, remove the previous managed copy, then insert it after the stock "#</Directory>" anchor. The
# BEGIN/END markers keep the inserted block identifiable.
render_template "$TEMPLATE_DIR/apache2/apache2-security.conf.tpl" "$SETUP_DIR/apache2-security.conf" 0600
SECURITY_BLOCK=$(<"$SETUP_DIR/apache2-security.conf")
SECURITY_BLOCK="$SECURITY_BLOCK" perl -0pi -e '
    my $block = $ENV{SECURITY_BLOCK};
    s{^# BEGIN lyquix security settings\n.*?^# END lyquix security settings\n}{}msg;
    s{^#</Directory>\n}{"#</Directory>\n\n$block\n"}me;
' /etc/apache2/apache2.conf

# The bad-bot blocker file carries the access rules for /srv/www and is written by the generator near the end of
# the run. The Include below is optional, so Apache starts and serves traffic before (or without) that file; only
# the directory that will hold it is created here.
install -d -m 755 /etc/apache2/custom.d

# Managed <Directory /srv/www/> block. Options disable directory indexes and server-side includes while allowing
# .htaccess; the bad-bot include is optional. Headers cover CORS, MIME sniffing,
# framing, HSTS, referrer policy and a report-only CSP; ETag/Last-Modified are removed so the WordPress caching
# layer controls validators. The block is built once and then replaced in place.
echo "Adding <Directory /srv/www/> configuration for /srv/www..."
# The block is a template because it is security policy, not installer logic. Render it, then replace any
# previous /srv/www block and insert the current one after the stock anchor. Keeping exactly one block matters
# because Apache merges overlapping Directory sections and a stale "Require all granted" would override the
# bad-bot deny rules.
render_template "$TEMPLATE_DIR/apache2/apache2-srv-www.conf.tpl" "$SETUP_DIR/apache2-srv-www.conf" 0600 \
	SRV_WWW_DIR=/srv/www/ BAD_BOT_INCLUDE=/etc/apache2/custom.d/apache-bad-bot-blocker.conf
SRV_WWW_BLOCK=$(<"$SETUP_DIR/apache2-srv-www.conf")
SRV_WWW_BLOCK="$SRV_WWW_BLOCK" perl -0pi -e '
    my $block = $ENV{SRV_WWW_BLOCK};
    s{^<Directory /srv/www/>\n.*?^</Directory>\n\n?}{}msg;
    unless (s{^(\#</Directory>\n)}{$1\n$block\n}m) { $_ .= "\n$block\n" }
    s{\n+\z}{\n};
' /etc/apache2/apache2.conf

# The module configuration files below are edited in place. Each gets a one-time .orig backup first, exactly like
# apache2.conf, so the distribution defaults remain available for comparison or restore.
if [ ! -f /etc/apache2/mods-available/deflate.conf.orig ]; then
	echo "Backing up original compression configuration file to /etc/apache2/mods-available/deflate.conf.orig"
	cp /etc/apache2/mods-available/deflate.conf /etc/apache2/mods-available/deflate.conf.orig
fi

# Extend the stock deflate list with SVG and web-font types, which WordPress themes commonly serve uncompressed.
# The substitution targets the first closing IfModule in the module file and leaves the rest of the file intact.
echo "Adding compression for SVG and fonts..."
replace_apache_setting /etc/apache2/mods-available/deflate.conf '<\/IfModule>' \
  '\t# Add SVG images\n\t\tAddOutputFilterByType DEFLATE image\/svg+xml\n\t\t# Add font files\n\t\tAddOutputFilterByType DEFLATE application\/x-font-woff\n\t\tAddOutputFilterByType DEFLATE application\/x-font-woff2\n\t\tAddOutputFilterByType DEFLATE application\/vnd.ms-fontobject\n\t\tAddOutputFilterByType DEFLATE application\/x-font-ttf\n\t\tAddOutputFilterByType DEFLATE application\/x-font-otf\n\t<\/IfModule>'

if [ ! -f /etc/apache2/mods-available/mime.conf.orig ]; then
	echo "Backing up original MIME configuration file to /etc/apache2/mods-available/mime.conf.orig"
	cp /etc/apache2/mods-available/mime.conf /etc/apache2/mods-available/mime.conf.orig
fi

# Register modern font MIME types so Apache negotiates them correctly and the browser can cache/compress them.
echo "Adding MIME types for font files..."
replace_apache_setting /etc/apache2/mods-available/mime.conf '<IfModule mod_mime\.c>' \
  '<IfModule mod_mime\.c>\n\n\t# Add font files\n\tAddType application\/x-font-woff2 \.woff2\n\tAddType application\/x-font-otf \.otf\n\tAddType application\/x-font-ttf \.ttf\n'

if [ ! -f /etc/apache2/mods-available/dir.conf.orig ]; then
	echo "Backing up original directory listing configuration file to /etc/apache2/mods-available/dir.conf.orig"
	cp /etc/apache2/mods-available/dir.conf /etc/apache2/mods-available/dir.conf.orig
fi

# Make PHP the front controller. The first substitution removes any existing index.php token (so the value is not
# duplicated), and the second rewrites the DirectoryIndex line to exactly one entry.
echo "Making index.php the default file for directory listing..."
replace_apache_setting /etc/apache2/mods-available/dir.conf 'index\.php ' ''
replace_apache_setting /etc/apache2/mods-available/dir.conf 'DirectoryIndex' 'DirectoryIndex index\.php'

if [ ! -f /etc/apache2/mods-available/mpm_event.conf.orig ]; then
	echo "Backing up original mpm_event configuration file to /etc/apache2/mods-available/mpm_event.conf.orig"
	cp /etc/apache2/mods-available/mpm_event.conf /etc/apache2/mods-available/mpm_event.conf.orig
fi

# Apache memory settings. The goal is to size PHP-FPM and Apache from the host's RAM without overcommitting it:
# the budget assumes a typical per-worker footprint and reserves room for the OS, then splits the remainder
# between MySQL and the web tier. The values in this block are inputs to the arithmetic that follows and stay
# constant for the run; the derived worker counts are written to the module and pool files.

PHP_CHILD_MB=96                  # Average RSS per PHP-FPM child (MB)
OS_MB=256                        # Reserve for OS/other (MB)

# Web split: DB 25%, Web 75%; within Web: PHP 85%, Apache 15%
APACHE_TPC=32                    # ThreadsPerChild
APACHE_HEADROOM_NUM=5            # Apache MaxRequestWorkers ≈ PHP * 1.25  (5/4)
APACHE_HEADROOM_DEN=4
APACHE_MINSPARE_PCT=33           # ~33% of MaxRequestWorkers

FPM_START_PCT=20                 # ~20% of max_children
FPM_MIN_SPARE_PCT=10             # ~10% of max_children
FPM_MAX_SPARE_PCT=30             # ~30% of max_children
FPM_MAX_REQUESTS=1000

# ---- Helpers ----
# ceil_div A B: integer division rounded up. Used so a budget never yields zero workers/threads.
ceil_div() { # ceil_div A B
  local a=$1 b=$2
  echo $(( (a + b - 1) / b ))
}
# round_up_to_multiple X M: smallest multiple of M at least X, because MaxRequestWorkers must divide evenly by
# ThreadsPerChild in the event MPM.
round_up_to_multiple() { # round_up_to_multiple X M
  local x=$1 m=$2
  echo $(( ((x + m - 1) / m) * m ))
}

# ---- Detect system resources ----
# nproc respects CPU affinity; MemTotal is converted from kB to MB and truncated to an integer.
CPUS=$(nproc)
SYSMEM=$(grep MemTotal /proc/meminfo | awk '{ printf "%d", $2/1024 }') # MB

# ---- Budgeting ----
# Subtract the OS reserve first, then give MySQL 25% and the web tier the rest. Within the web tier, PHP gets 85%
# and Apache's own worker overhead gets 15%. APACHE_BUDGET_MB documents that split; the Apache thread count is
# derived from the PHP capacity so Apache can proxy every FPM child plus a little headroom.
AVAIL_MB=$(( SYSMEM - OS_MB ))
DB_MB=$(( AVAIL_MB * 25 / 100 ))       # 25%
WEB_MB=$(( AVAIL_MB - DB_MB ))     # 75%

PHP_BUDGET_MB=$(( WEB_MB * 85 / 100 ))     # 85% Web
APACHE_BUDGET_MB=$(( WEB_MB * 15 / 100 ))  # 15% of Web

# ---- PHP-FPM capacity ----
# Number of concurrent PHP children that the PHP share of RAM can hold, with a floor of one so a tiny host still
# gets a working pool. The same value is reused later for MySQL's max_connections.
PM_MAX_CHILDREN=$(( PHP_BUDGET_MB / PHP_CHILD_MB ))
(( PM_MAX_CHILDREN < 1 )) && PM_MAX_CHILDREN=1

# ---- Apache sizing from FPM capacity ----
# Allow 25% more Apache workers than PHP children (proxied requests also spend time in Apache), round to a
# ThreadsPerChild multiple, and derive ServerLimit from that. StartServers is capped at two on large hosts to
# avoid a startup burst; MinSpareThreads is roughly a third of the pool; ThreadLimit leaves room for the next
# ThreadsPerChild increment without a restart.
RAW_MAX_REQ_WORKERS=$(ceil_div $(( PM_MAX_CHILDREN * APACHE_HEADROOM_NUM )) $APACHE_HEADROOM_DEN)
MAXREQUESTWORKERS=$(round_up_to_multiple $RAW_MAX_REQ_WORKERS $APACHE_TPC)
SERVERLIMIT=$(ceil_div $MAXREQUESTWORKERS $APACHE_TPC)
STARTSERVERS=$(( CPUS > 2 ? 2 : CPUS ))
MINSPARETHREADS=$(ceil_div $(( MAXREQUESTWORKERS * APACHE_MINSPARE_PCT )) 100)
MAXSPARETHREADS=$MAXREQUESTWORKERS
THREADLIMIT=$(( APACHE_TPC * 2 ))
THREADSPERCHILD=$APACHE_TPC

# Write the computed values into the module file. Each substitution is anchored to the directive name, so the
# numbers are updated in place instead of appending a second set.
echo "Updating memory settings..."
replace_apache_setting /etc/apache2/mods-available/mpm_event.conf '^\s*StartServers\s*[0-9]*' \
  "\tStartServers\t\t $STARTSERVERS\n\tServerLimit\t\t $SERVERLIMIT"
replace_apache_setting /etc/apache2/mods-available/mpm_event.conf '^\s*MinSpareThreads\s*[0-9]*' \
  "\tMinSpareThreads\t\t $MINSPARETHREADS"
replace_apache_setting /etc/apache2/mods-available/mpm_event.conf '^\s*MaxSpareThreads\s*[0-9]*' \
  "\tMaxSpareThreads\t\t $MAXSPARETHREADS"
replace_apache_setting /etc/apache2/mods-available/mpm_event.conf '^\s*ThreadLimit\s*[0-9]*' \
  "\tThreadLimit\t\t $THREADLIMIT"
replace_apache_setting /etc/apache2/mods-available/mpm_event.conf '^\s*ThreadsPerChild\s*[0-9]*' \
  "\tThreadsPerChild\t\t $THREADSPERCHILD"
replace_apache_setting /etc/apache2/mods-available/mpm_event.conf '^\s*MaxRequestWorkers\s*[0-9]*' \
  "\tMaxRequestWorkers\t\t $MAXREQUESTWORKERS"
replace_apache_setting /etc/apache2/mods-available/mpm_event.conf '^\s*MaxConnectionsPerChild\s*[0-9]*' \
  '\tMaxConnectionsPerChild\t\t 10000'

# Apache logs rotation and compression; site logs carry webhook tokens, so they are not world-readable.
# The managed stanzas are replaced on every run so they cannot accumulate.
SITE_LOGROTATE="$(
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
SITE_LOGROTATE="$SITE_LOGROTATE" perl -0pi -e '
	s{^/srv/www/\*/logs/access\.log \{\n.*?^\}\n/srv/www/\*/logs/error\.log \{\n.*?^\}\n\n?}{}msg;
	$_ .= "\n" unless /\n\z/ || $_ eq "";
	$_ .= "$ENV{SITE_LOGROTATE}\n";
' /etc/logrotate.d/apache2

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

# ModSecurity mode for staging and development only. Production always enforces (global SecRuleEngine On).
# For the 48 hour observation window, edit /etc/modsecurity/lyquix-nonprod.conf to DetectionOnly, then set it
# back to On and reload Apache. Only the two accepted values are allowed, so a typo cannot silently disable the
# engine; the file is 0644 because Apache reads it as root but it contains no secrets.
MODSEC_NONPROD_ENGINE=On
case "$MODSEC_NONPROD_ENGINE" in
On | DetectionOnly) ;;
*) die "MODSEC_NONPROD_ENGINE must be On or DetectionOnly" ;;
esac
install -d -m 755 /etc/modsecurity
cat <<EOF >/etc/modsecurity/lyquix-nonprod.conf
<IfModule security2_module>
	SecRuleEngine $MODSEC_NONPROD_ENGINE
</IfModule>
EOF
chmod 644 /etc/modsecurity/lyquix-nonprod.conf

# Production vhost: canonical name plus the alternate alias, document root and logs under the bare-domain site
# directory, and environment markers that wp-config.php uses for caching and canonical redirects. No nonprod
# ModSecurity override is included here: the global engine setting applies and stays enforcing.
VIRTUALHOST="<VirtualHost *:80>
	ServerName $canonical_host
	ServerAlias $alternate_host
	DocumentRoot /srv/www/$domain/public_html/
	ErrorLog /srv/www/$domain/logs/error.log
	CustomLog /srv/www/$domain/logs/access.log combined
	SetEnv WPCONFIG_ENVNAME production
	SetEnv WPCONFIG_CANONICAL_HOST $canonical_host
</VirtualHost>\n"
echo -e "$VIRTUALHOST" >/etc/apache2/sites-available/$domain.conf

# Staging vhost. IncludeOptional picks up the non-production ModSecurity engine override prepared above; if the
# file is missing, Apache still loads and the global setting applies.
VIRTUALHOST="<VirtualHost *:80>
	ServerName $stg_domain
	DocumentRoot /srv/www/$stg_domain/public_html/
	ErrorLog /srv/www/$stg_domain/logs/error.log
	CustomLog /srv/www/$stg_domain/logs/access.log combined
	SetEnv WPCONFIG_ENVNAME staging
	IncludeOptional /etc/modsecurity/lyquix-nonprod.conf
</VirtualHost>\n"
echo -e "$VIRTUALHOST" >/etc/apache2/sites-available/$stg_domain.conf

# Development vhost, same optional non-production ModSecurity override as staging.
VIRTUALHOST="<VirtualHost *:80>
	ServerName $dev_domain
	DocumentRoot /srv/www/$dev_domain/public_html/
	ErrorLog /srv/www/$dev_domain/logs/error.log
	CustomLog /srv/www/$dev_domain/logs/access.log combined
	SetEnv WPCONFIG_ENVNAME development
	IncludeOptional /etc/modsecurity/lyquix-nonprod.conf
</VirtualHost>\n"
echo -e "$VIRTUALHOST" >/etc/apache2/sites-available/$dev_domain.conf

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
PCKGS=("imagemagick" "php${PHP_VERSION}-common" "php${PHP_VERSION}-gd" "php${PHP_VERSION}-mysql" "php${PHP_VERSION}-mysqli" "php${PHP_VERSION}-cli" "php${PHP_VERSION}-fpm" "php${PHP_VERSION}-zip" "php-imagick" "php${PHP_VERSION}-curl" "php${PHP_VERSION}-mbstring" "php${PHP_VERSION}-bcmath" "php${PHP_VERSION}-xml" "php${PHP_VERSION}-soap" "php${PHP_VERSION}-opcache" "php${PHP_VERSION}-intl" "php-apcu" "php${PHP_VERSION}-memcached" "php${PHP_VERSION}-redis" "composer")
for PCKG in "${PCKGS[@]}"; do
	echo " * Installing $PCKG..."
	apt-get -y -q --no-install-recommends install ${PCKG}
done

# Back up the distribution php.ini once, before the in-place edits below.
if [ ! -f /etc/php/${PHP_VERSION}/fpm/php.ini.orig ]; then
	echo "Backing up PHP.ini configuration file to /etc/php/${PHP_VERSION}/fpm/php.ini.orig"
	cp /etc/php/${PHP_VERSION}/fpm/php.ini /etc/php/${PHP_VERSION}/fpm/php.ini.orig
fi

# Every scalar php.ini value goes through the shared set_php_ini helper, which replaces an active or commented
# key in place and appends the key only when it is absent, so the managed value is updated instead of
# adding a second, conflicting line. Each value is one argument; it is single-quoted at the call site only when
# it contains shell metacharacters, as error_reporting's & and ~ do.
# output_buffering=Off lets FPM stream responses and keeps output timing predictable for the caching layer.
set_php_ini /etc/php/${PHP_VERSION}/fpm/php.ini output_buffering Off
# Bound long-running requests; 60 seconds is enough for normal admin operations and keeps a stuck child from
# occupying a pool slot indefinitely.
set_php_ini /etc/php/${PHP_VERSION}/fpm/php.ini max_execution_time 60
# Report errors but omit notices/deprecations that WordPress themes and plugins commonly trigger; real errors
# still reach the log. E_STRICT no longer reports anything in PHP 8 and is kept for now so the managed value
# matches the documented 24.04 configuration.
set_php_ini /etc/php/${PHP_VERSION}/fpm/php.ini error_reporting 'E_ALL & ~E_NOTICE & ~E_STRICT & ~E_DEPRECATED'
# Allow 50 MB uploads. Apache's LimitRequestBody (64 MB) and ModSecurity's body limit (64 MB) are deliberately
# above this, so PHP's own limit is the one the application sees rather than a proxy error.
set_php_ini /etc/php/${PHP_VERSION}/fpm/php.ini post_max_size 50M
set_php_ini /etc/php/${PHP_VERSION}/fpm/php.ini upload_max_filesize 50M
# 10000 covers large menus/forms without allowing unbounded input parsing.
set_php_ini /etc/php/${PHP_VERSION}/fpm/php.ini max_input_vars 10000

# php.ini hardening: expose_php hides the version header; cgi.fix_pathinfo=0 prevents a crafted path from being
# treated as a CGI target; the session settings use strict IDs, cookies only, HttpOnly, Secure, SameSite=Lax and
# a long ID. cookie_secure sends cookies only over HTTPS, so the sites must be served over TLS; Certbot is
# installed and renewal is scheduled, but certificates still have to be issued for the domains.
set_php_ini /etc/php/${PHP_VERSION}/fpm/php.ini expose_php Off
set_php_ini /etc/php/${PHP_VERSION}/fpm/php.ini short_open_tag Off
set_php_ini /etc/php/${PHP_VERSION}/fpm/php.ini cgi.fix_pathinfo 0
set_php_ini /etc/php/${PHP_VERSION}/fpm/php.ini session.use_strict_mode 1
set_php_ini /etc/php/${PHP_VERSION}/fpm/php.ini session.use_only_cookies 1
set_php_ini /etc/php/${PHP_VERSION}/fpm/php.ini session.cookie_httponly 1
set_php_ini /etc/php/${PHP_VERSION}/fpm/php.ini session.cookie_secure 1
set_php_ini /etc/php/${PHP_VERSION}/fpm/php.ini session.cookie_samesite Lax
set_php_ini /etc/php/${PHP_VERSION}/fpm/php.ini session.sid_length 48
set_php_ini /etc/php/${PHP_VERSION}/fpm/php.ini session.sid_bits_per_character 6

# Back up the stock FPM pool once before editing it.
if [ ! -f /etc/php/${PHP_VERSION}/fpm/pool.d/www.conf.orig ]; then
	echo "Backing up PHP-FPM Pool configuration file to /etc/php/${PHP_VERSION}/fpm/pool.d/www.conf.orig"
	cp /etc/php/${PHP_VERSION}/fpm/pool.d/www.conf /etc/php/${PHP_VERSION}/fpm/pool.d/www.conf.orig
fi

# ---- PHP-FPM capacity ----
# Derive the spare-server band from the max_children value computed earlier (ceil keeps small pools from ending
# up with zero spare servers). The pool values below go through set_php_ini, which replaces the active or
# commented stock line and preserves the rest of the distribution pool file.
PM_START_SERVERS=$(ceil_div $(( PM_MAX_CHILDREN * FPM_START_PCT )) 100)
PM_MIN_SPARE=$(ceil_div $(( PM_MAX_CHILDREN * FPM_MIN_SPARE_PCT )) 100)
PM_MAX_SPARE=$(ceil_div $(( PM_MAX_CHILDREN * FPM_MAX_SPARE_PCT )) 100)

set_php_ini /etc/php/${PHP_VERSION}/fpm/pool.d/www.conf pm.max_children "$PM_MAX_CHILDREN"
set_php_ini /etc/php/${PHP_VERSION}/fpm/pool.d/www.conf pm.start_servers "$PM_START_SERVERS"
set_php_ini /etc/php/${PHP_VERSION}/fpm/pool.d/www.conf pm.min_spare_servers "$PM_MIN_SPARE"
set_php_ini /etc/php/${PHP_VERSION}/fpm/pool.d/www.conf pm.max_spare_servers "$PM_MAX_SPARE"
set_php_ini /etc/php/${PHP_VERSION}/fpm/pool.d/www.conf pm.max_requests 1000
# Only .php files may be executed by FPM; a request for another extension is rejected instead of being parsed.
set_php_ini /etc/php/${PHP_VERSION}/fpm/pool.d/www.conf security.limit_extensions .php

# OPcache is enabled for FPM and left disabled for CLI (mods-available is shared by both SAPIs' conf.d symlinks;
# caching CLI bytecode only wastes memory for one-shot commands). Timestamp validation makes a deploy take effect
# without a manual cache reset: revalidate_freq=2 means a changed file is noticed within two seconds, so the
# check runs at most twice per second instead of stat-ing every include on every request.
set_php_ini /etc/php/${PHP_VERSION}/mods-available/opcache.ini opcache.enable 1
set_php_ini /etc/php/${PHP_VERSION}/mods-available/opcache.ini opcache.enable_cli 0
set_php_ini /etc/php/${PHP_VERSION}/mods-available/opcache.ini opcache.validate_timestamps 1
set_php_ini /etc/php/${PHP_VERSION}/mods-available/opcache.ini opcache.revalidate_freq 2

# Enable PHP-FPM, and only now its Apache proxy configuration: the php${PHP_VERSION}-fpm conf is shipped by the
# PHP-FPM package installed above and does not exist before it.
systemctl enable php${PHP_VERSION}-fpm
echo "Apache configurations..."
a2enconf php${PHP_VERSION}-fpm

# Restart PHP-FPM to load the pool/ini changes, validate the Apache configuration with the FPM proxy enabled, then
# restart Apache so proxying starts against the new pool.
echo "Restarting PHP-FPM and Apache..."
service php${PHP_VERSION}-fpm restart
apachectl configtest
service apache2 restart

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

# The renewal log is rotated with the same group-readable, not world-readable modes as the site logs; the file is
# managed and rewritten on every run.
echo "Creating certbot-renew.log file rotation and compression file"
CERTBOT_RENEW_LOGROTATE="$(
	cat <<'EOF'
/srv/www/*/logs/certbot-renew.log {
	size 100M
	missingok
	rotate 4
	compress
	notifempty
	create 640 www-data adm
}
EOF
)"
echo -e "$CERTBOT_RENEW_LOGROTATE" >/etc/logrotate.d/certbot-renew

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
	# PM_MAX_CHILDREN value to choose a matching max_connections. Back up the distribution server config once.
	echo "Installing MySQL server and client..."
	apt-get -y -q --no-install-recommends install mysql-server mysql-client
	if [ ! -f /etc/mysql/mysql.conf.d/mysqld.cnf.orig ]; then
		echo "Backing up my.cnf configuration file to /etc/mysql/mysql.conf.d/mysqld.cnf.orig"
		cp /etc/mysql/mysql.conf.d/mysqld.cnf /etc/mysql/mysql.conf.d/mysqld.cnf.orig
	fi

	# mysql_sizing converts the DB memory budget and the PHP capacity into buffer-pool, log-file and connection
	# values, clamping them to safe floors/ceilings for very small and very large hosts. The rendered file is written
	# as .new first: the live file is replaced only after mysqld validates the candidate, so a bad template cannot
	# leave MySQL unable to start. The old distribution drop-in is moved aside, not deleted, by the helper.
	echo "Render memory-aware MySQL configuration to /etc/mysql/conf.d/lyquix.cnf"
	mysql_sizing "$DB_MB" "$PM_MAX_CHILDREN"
	# tmpdir lives inside the datadir: the stock AppArmor profile allows /var/lib/mysql/** only
	install -d -m 0700 -o mysql -g mysql /var/lib/mysql/tmp
	MYSQL_CONF=/etc/mysql/conf.d/lyquix.cnf
	render_template "$TEMPLATE_DIR/mysql/my.cnf.tpl" "$MYSQL_CONF.new" 0640 \
		INNODB_BUFFER_POOL_SIZE_MB="$INNODB_BUFFER_POOL_SIZE_MB" \
		INNODB_BUFFER_POOL_INSTANCES="$INNODB_BUFFER_POOL_INSTANCES" \
		INNODB_LOG_FILE_SIZE_MB="$INNODB_LOG_FILE_SIZE_MB" \
		MAX_CONNECTIONS="$MAX_CONNECTIONS"
	# activate_mysql_config installs the staged file at its final path, validates it there, and restores the previous
	# file on failure. The explicit die documents that the previous configuration is still active and the run must
	# stop before restarting mysqld.
	activate_mysql_config "$MYSQL_CONF.new" "$MYSQL_CONF" root:mysql \
		mysqld --validate-config || die "MySQL configuration is invalid, the previous configuration was kept"

	# Create the systemd override directory for mysql.service if it doesn't already exist
	mkdir -p /etc/systemd/system/mysql.service.d

	# Write the override configuration to restart MySQL automatically
	echo "Automatic MySQL server restart configuration"
	cat <<EOF >/etc/systemd/system/mysql.service.d/override.conf
[Service]
Restart=always
RestartSec=5s
EOF

	# Reload the systemd daemon to apply changes
	systemctl daemon-reload

	# Ensure MySQL service is enabled to start on boot
	systemctl enable mysql

	# Restart MySQL so the validated sizing configuration is active before accounts are changed.
	systemctl restart mysql

	# Root credentials live in /root/.my.cnf (0600, root only). The prompt disables echo; validation rejects values
	# that would be unsafe in SQL literals or in the CNF quoting (empty, single quote, backslash, control characters).
	ask_password "Enter NEW password for MySQL root: " mysqlrootpsw
	# A fresh MySQL install authenticates root through the socket. The password is never in a command line.
	mysql -u root <<SQL
ALTER USER 'root'@'localhost' IDENTIFIED WITH mysql_native_password BY '$(sql_str "$mysqlrootpsw")';
SQL

	# Write the client file atomically with 0600/root ownership, then drop the password from the shell. From here on
	# every mysql call authenticates through this file, so the password never appears in ps or the log.
	write_mysql_cnf "$MYSQL_CNF" "$mysqlrootpsw" || die "cannot write $MYSQL_CNF safely"
	unset mysqlrootpsw
	echo "$MYSQL_CNF created successfully"

	# Same result as mysql_secure_installation (no anonymous users, root local only, no test database), without prompts.
	# It runs after the CNF exists because the statements need an authenticated connection, and it is the only stage
	# that removes the preinstalled test database/accounts.
	echo "Secure MySQL installation"
	mysql_secure_sql | mysql --defaults-extra-file="$MYSQL_CNF"
	log_msg "Removed anonymous MySQL users, remote root accounts and the test database"
else
	# External server: only the client is installed. The admin account must already exist on the remote server; no
	# local mysqld, sizing, systemd override or hardening SQL is touched, and the server owner is responsible for
	# its own configuration. The password goes straight into the option file, never into a command line.
	echo "Installing MySQL client for the external server..."
	apt-get -y -q --no-install-recommends install mysql-client
	ask_nonempty "MySQL host: " MYSQL_HOST
	MYSQL_PORT=3306
	ask_yes_no "Use MySQL port 3306?" y || ask_nonempty "MySQL port: " MYSQL_PORT
	valid_tcp_port "$MYSQL_PORT" || die "invalid MySQL port: $MYSQL_PORT (use 1-65535)"
	# Canonical decimal form, so 03306 is treated as the default port below.
	MYSQL_PORT=$((10#$MYSQL_PORT))
	ask_nonempty "MySQL admin user: " MYSQL_ADMIN_USER
	ask_password "MySQL admin password: " MYSQL_ADMIN_PASSWORD
	# The application accounts are created for any host: the web server's egress address is not known here, and
	# the remote server owner can narrow this later. Local mode keeps the accounts at localhost.
	MYSQL_ACCOUNT_HOST="%"
	# WordPress takes a non-default port as host:port, which is ambiguous for an IPv6 literal.
	if [[ "$MYSQL_PORT" != 3306 && "$MYSQL_HOST" == *:* ]]; then
		die "use a host name instead of an IPv6 address with a non-default MySQL port"
	fi
	write_mysql_cnf "$MYSQL_CNF" "$MYSQL_ADMIN_PASSWORD" "$MYSQL_CNF_OWNER" \
		"$MYSQL_HOST" "$MYSQL_PORT" "$MYSQL_ADMIN_USER" || die "cannot write $MYSQL_CNF safely"
	unset MYSQL_ADMIN_PASSWORD
	mysql --defaults-extra-file="$MYSQL_CNF" -e 'SELECT 1' </dev/null >/dev/null 2>&1 ||
		die "cannot connect to MySQL at $MYSQL_HOST:$MYSQL_PORT as $MYSQL_ADMIN_USER"
	echo "$MYSQL_CNF created successfully"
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

# Collect one database name, user and password per environment. Identifiers are restricted to letters, digits
# and underscores (and usernames to MySQL's 32-character limit); passwords are read without echo and validated so
# they can be quoted safely later. Nothing entered here is written to the log; the values are kept in memory and
# encrypted before they reach a generated file.
echo "\nPlease set name for databases, users and passwords"
ask_db_identifier "Production database name (recommended: use domain without TLD, for mydomain.com use mydomain): " dbname
ask_db_username "Production database user (recommended: use same as database name, max 32 characters): " dbuser
ask_password "Production database password: " dbpass
printf "\n"
ask_db_identifier "Staging database name (recommended: use domain without TLD followed by _stg, for mydomain.com use mydomain_stg): " stgdbname
ask_db_username "Staging database user (recommended: use same as database name, max 32 characters): " stgdbuser
ask_password "Staging database password: " stgdbpass
printf "\n"
ask_db_identifier "Development database name (recommended: use domain without TLD followed by _dev, for mydomain.com use mydomain_dev): " devdbname
ask_db_username "Development database user (recommended: use same as database name, max 32 characters): " devdbuser
ask_password "Development database password: " devdbpass

# Declare associative arrays of credentials, indexed by environment name. Parallel arrays keep the name, user and
# password for one environment together without relying on positional order.
declare -A dbnames=(
	[production]=$dbname
	[staging]=$stgdbname
	[development]=$devdbname
)
declare -A dbusers=(
	[production]=$dbuser
	[staging]=$stgdbuser
	[development]=$devdbuser
)
declare -A dbpasss=(
	[production]=$dbpass
	[staging]=$stgdbpass
	[development]=$devdbpass
)

# Array of environment names. The fixed order is also the order used later for generated files and installs, so
# every loop visits production, staging and development consistently.
environments=(production staging development)
check_unique_db_users

# Encrypted copies of the credentials, used only to render wp-secrets.php. The plaintext arrays are unset after
# rendering; only these encrypted values (and their key) reach the generated file.
declare -A enc_dbnames enc_dbusers enc_dbpasss

# Loop through each environment: encrypt its credentials, then create/update the database and user. Encryption
# happens before any SQL so a failure to encrypt aborts before partial credentials are used.
for env in "${environments[@]}"; do
	echo "Processing environment: $env"

	dbname_value="${dbnames[$env]}"
	dbuser_value="${dbusers[$env]}"
	dbpass_value="${dbpasss[$env]}"

	# Encrypt database credentials (values are never logged)
	enc_dbnames[$env]=$(encrypt_value "$dbname_value" "$ENC_KEY")
	enc_dbusers[$env]=$(encrypt_value "$dbuser_value" "$ENC_KEY")
	enc_dbpasss[$env]=$(encrypt_value "$dbpass_value" "$ENC_KEY")
	log_msg "Encrypted $env database credentials (not logged)"

	# Create the database and user and set the user's password to the entered one so it matches the generated
	# files (statements via stdin, never in a command line). Privileges are limited to this one database.
	echo "Create database $dbname_value, user $dbuser_value and grant privileges..."
	mysql --defaults-extra-file="$MYSQL_CNF" <<SQL
CREATE DATABASE IF NOT EXISTS \`$dbname_value\`;
CREATE USER IF NOT EXISTS '$dbuser_value'@'$MYSQL_ACCOUNT_HOST' IDENTIFIED BY '$(sql_str "$dbpass_value")';
ALTER USER '$dbuser_value'@'$MYSQL_ACCOUNT_HOST' IDENTIFIED BY '$(sql_str "$dbpass_value")';
GRANT ALL PRIVILEGES ON \`$dbname_value\`.* TO '$dbuser_value'@'$MYSQL_ACCOUNT_HOST';
SQL
done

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
	rm -f "$SBIN_DIR/wp-cron.sh" "$LIB_DIR/wp-cron-detect.php" "$LIB_DIR/wp-cli-bootstrap.php" /var/www/.wp-cli/config.yml
	if [[ -d /var/www/.wp-cli && ! -L /var/www/.wp-cli ]]; then rmdir --ignore-fail-on-non-empty /var/www/.wp-cli; fi
fi

# Generated files are rendered from the installed templates into the root-only setup directory. They are not
# written into the site trees until the install step near the end, and even then with restrictive modes; this
# keeps half-rendered secrets out of a web-readable location.
# WordPress files are generated only when WordPress is selected.
if (( CONFIGURE_WORDPRESS )); then
	# Create wp-secrets.php file
	printf $DIVIDER
	echo "Create $SETUP_DIR/wp-secrets.php file"

	# Get WordPress salts over HTTPS and encrypt each value with the resolved key before it is placed in a template
	# argument. A missing salt aborts rather than rendering a file with an empty key; the plaintext response and loop
	# variable are discarded immediately afterwards, and only the encrypted values are retained for rendering.
	echo "Get WordPress salts"
	salt_names=("AUTH_KEY" "SECURE_AUTH_KEY" "LOGGED_IN_KEY" "NONCE_KEY" "AUTH_SALT" "SECURE_AUTH_SALT" "LOGGED_IN_SALT" "NONCE_SALT")
	SALTS=$(curl -fsS https://api.wordpress.org/secret-key/1.1/salt/) || die "cannot download WordPress salts"
	salt_args=()
	for salt in "${salt_names[@]}"; do
		value=$(printf '%s\n' "$SALTS" | grep "'$salt'" | awk -F"'" '{print $4}')
		[[ -n "$value" ]] || die "missing WordPress salt: $salt"
		salt_args+=("$salt=$(encrypt_value "$value" "$ENC_KEY")")
	done
	unset SALTS value
	log_msg "Generated and encrypted WordPress keys and salts (not logged)"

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

	# Create wp-config.php file. It references wp-secrets.php instead of embedding credentials, so it is safe to
	# diff between environments and can be installed 0440 in the site.
	printf $DIVIDER
	echo "Create $SETUP_DIR/wp-config.php file"
	render_template "$TEMPLATE_DIR/public_html/wp-config.php.tpl" "$SETUP_DIR/wp-config.php" 0600
fi

# Drop the encrypted copies and plaintext passwords now that wp-secrets.php is complete (or was not needed); later
# stages do not need them, so there is less sensitive material left in the shell environment.
unset salt_args enc_dbnames enc_dbusers enc_dbpasss dbpasss dbpass stgdbpass devdbpass

# Create .htaccess files: base rules, a custom 404, redirects, and one variant per environment. The production
# variant receives the canonical hostname; staging/development receive their domain names. All are 0600 here
# because redirects/auth rules can reveal internal hostnames.
printf $DIVIDER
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

# Credentials the operator needs (htpasswd password, webhook URLs) are kept out of the log: they go to this
# root-only file instead, after it is created under umask 077 and forced to 0600.
CREDENTIALS_FILE="$SETUP_DIR/credentials.txt"
( umask 077; : >"$CREDENTIALS_FILE" )
chmod 600 "$CREDENTIALS_FILE"

# Create .htpasswd file
printf $DIVIDER
echo "Create .htpasswd file"
# Derive the Basic auth username from the second-level label of the main domain (drop subdomains and the TLD),
# then hash the staging/development password into the file. The password is a fixed, non-production value used
# only by the staging/development Basic auth layer; it is recorded in credentials.txt for the operator and is
# never passed to the logger. wp-cron.sh later reads the same credentials from /etc/lyquix/site-auth.
HTUSER=$(echo "$domain" | awk -F'.' '{print $(NF-1)}')
HTPASS=review
( umask 077; printf '%s\n' "$HTPASS" | htpasswd -ic "$SETUP_DIR/.htpasswd" "$HTUSER" )
chmod 600 "$SETUP_DIR/.htpasswd"
# wp-cron.sh reads the staging/development Basic auth from /etc/lyquix/site-auth/<domain>.env (root 0600)
SITE_AUTH_DIR=/etc/lyquix/site-auth
for env in staging development; do
	write_site_auth "$SITE_AUTH_DIR" "${domains[$env]}" "$HTUSER" "$HTPASS" || die "cannot write $SITE_AUTH_DIR/${domains[$env]}.env"
done
printf 'htpasswd user: %s\nhtpasswd password: %s\n' "$HTUSER" "$HTPASS" >>"$CREDENTIALS_FILE"
log_msg "Created .htpasswd for user $HTUSER and $SITE_AUTH_DIR files (password saved in $CREDENTIALS_FILE)"

# PHP Deploy script config
# This stage is optional. When enabled it creates a dedicated SSH key for www-data, records the host keys by
# attempting a shallow clone, and renders deploy-config.php with one encrypted access token per environment.
# The clone is expected to fail until the operator adds the public key to the repository; that failure is ignored
# on purpose, and branch names are URL-encoded before they become webhook parameters.
printf $DIVIDER
echo "PHP Deploy script config"

# Prompt to continue
if ask_yes_no "Do you want to setup PHP Deploy script?" n; then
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

		# Declare associative array of branches, one deploy target per environment.
		declare -A branches=(
			[production]=$branch
			[staging]=$stg_branch
			[development]=$dev_branch
		)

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

		# One 256-bit access token per environment. The full webhook URL (including the token and, for
		# staging/development, the Basic auth credentials) is appended to the root-only credentials file; the
		# generated deploy-config.php only receives the encrypted token. Production has no Basic auth wrapper.
		echo "Create $SETUP_DIR/deploy-config.php file"
		declare -A tokens=()
		for env in "${environments[@]}"; do
			# Generate the access token; the webhook URL goes to the credentials file only
			ACCESS_TOKEN=$(rand_hex 32)
			branch_q=$(url_encode "${branches[$env]}")
			if [ "$env" == "production" ]; then
				printf '%s webhook: https://%s/deploy.php?t=%s&b=%s\n' "$env" "$canonical_host" "$ACCESS_TOKEN" "$branch_q" >>"$CREDENTIALS_FILE"
			else
				printf '%s webhook: https://%s:%s@%s/deploy.php?t=%s&b=%s\n' "$env" "$HTUSER" "$HTPASS" "${domains[$env]}" "$ACCESS_TOKEN" "$branch_q" >>"$CREDENTIALS_FILE"
			fi
			tokens[$env]=$(encrypt_value "$ACCESS_TOKEN" "$ENC_KEY")
			unset ACCESS_TOKEN
		done
		log_msg "Generated deploy tokens (webhook URLs saved in $CREDENTIALS_FILE)"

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
		unset tokens

		# Fetch the deploy endpoint from the trusted upstream project rather than embedding it, and keep it 0600:
		# it is copied into the site only later and runs with the web user's privileges.
		echo "Download php-git-deploy script..."
		curl -fsSL https://raw.githubusercontent.com/Lyquix/php-git-deploy/master/deploy.php -o "$SETUP_DIR/deploy.php" || die "cannot download deploy.php"
		chmod 600 "$SETUP_DIR/deploy.php"

fi

# The password is no longer needed in memory; the hash and credentials file already hold what the operator needs.
HTPASS=""

# Install the generated files into each site. install_site_files stages every file before replacing any of them, so
# a failure cannot leave a partially written site. The installer is for a fresh server, so replacing its own
# generated files is always correct; there is no operator-facing overwrite option.
for env in "${environments[@]}"; do
	install_site_files "$SETUP_DIR" "/srv/www/${domains[$env]}" --force ||
		die "failed to install the generated files to /srv/www/${domains[$env]}"
done

# WordPress logs are rotated with modes that keep them readable by the service account/group but not the world;
# this file is managed and rewritten on every run.
if (( CONFIGURE_WORDPRESS )); then
	echo "Creating WordPress debug file rotation and compression file"
	WP_LOGROTATE="$(
		cat <<'EOF'
/srv/www/*/public_html/wp-content/debug.log
/srv/www/*/public_html/wp-content/wflogs/debug.log {
	size 100M
	missingok
	rotate 4
	compress
	notifempty
	create 640 www-data www-data
}
EOF
	)"
	echo -e "$WP_LOGROTATE" >/etc/logrotate.d/wordpress
fi

# WP-CLI bootstrap. The config is readable by www-data (644) because WP-CLI runs as the web user, but the
# required PHP file lives in root-owned /usr/local/lib and is therefore not editable by that user. The bootstrap
# loads wp-secrets.php so CLI commands can decrypt the site credentials.
if (( CONFIGURE_WORDPRESS )); then
	printf $DIVIDER
	echo "Configure WP-CLI bootstrap..."
	install -d -m 755 -o www-data -g www-data /var/www/.wp-cli
	cat >/var/www/.wp-cli/config.yml <<'EOF'
require:
  - /usr/local/lib/lyquix/wp-cli-bootstrap.php
EOF
	chown www-data:www-data /var/www/.wp-cli/config.yml
	chmod 644 /var/www/.wp-cli/config.yml
fi

# WordPress cron: the root-crontab template owns the every-minute call to wp-cron.sh, so there is no separate
# /etc/cron.d file to keep in sync. The script fans out to every configured site under its own lock; this section
# only installs the log rotation and creates the log directory.
if (( CONFIGURE_WORDPRESS )); then
	printf $DIVIDER
	echo "Set up WordPress cron..."
	install -d -m 750 -o root -g root /var/log/lyquix
	cat >/etc/logrotate.d/lyquix-wp-cron <<'EOT'
/var/log/lyquix/wp-cron.log {
	size 100M
	missingok
	rotate 8
	compress
	notifempty
	create 640 root root
}
EOT
	chmod 644 /etc/logrotate.d/lyquix-wp-cron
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
# tailnet/SSH, and the firewall and fail2ban last because both need the tailnet address ranges.

# WordPress uses Imagick for raster work: thumbnails, crops, rotation and format conversion. It does not need the
# PDF, PostScript or SVG coders, and those coders reach Ghostscript and other delegates that parse untrusted
# content outside PHP. The distribution policy leaves them enabled, so install a managed allowlist for the raster
# formats WordPress accepts. The stock file is kept once as .orig; the policy is rendered from a template so the
# reviewed rules live in one place.
printf $DIVIDER
echo "Restricting ImageMagick to the web raster formats..."
IM_POLICY=/etc/ImageMagick-6/policy.xml
[[ -f "$IM_POLICY" ]] || die "ImageMagick policy not found: $IM_POLICY"
if [ ! -f "$IM_POLICY.orig" ]; then
	echo "Backing up the original ImageMagick policy to $IM_POLICY.orig"
	cp -a "$IM_POLICY" "$IM_POLICY.orig"
fi
render_template "$TEMPLATE_DIR/imagemagick/policy-6.xml.tpl" "$IM_POLICY" 0644
chown root:root "$IM_POLICY"

# PHP-FPM workers load the ImageMagick policy at startup. A graceful reload replaces the workers without dropping
# requests; CLI processes read the policy on their next start. Apache does not load Imagick in this stack.
service php${PHP_VERSION}-fpm reload

# ModSecurity with the OWASP Core Rule Set.
# Get OWASP rules for ModSecurity. The release is pinned by version and SHA-256, and download_verified checks the
# archive before it is extracted, so a compromised upstream or a truncated download aborts the run. Rules are
# staged in a hidden directory beside the live tree (same filesystem) and swapped in with mv, which is atomic.
printf $DIVIDER
echo "Downloading OWASP rules for ModSecurity..."
CRS_VERSION=4.31.0
CRS_SHA256=70e8c32ea5b57962a9081c74b738a498dcd299b1fc32099de6444b8ca5cdd8f5
CRS_TMP=$(mktemp -d "${TMPDIR:-/tmp}/lyquix.XXXXXX") || die "cannot create CRS temp dir"
download_verified "https://github.com/coreruleset/coreruleset/releases/download/v${CRS_VERSION}/coreruleset-${CRS_VERSION}-minimal.tar.gz" \
	"$CRS_TMP/coreruleset.tar.gz" "$CRS_SHA256"
tar -xzf "$CRS_TMP/coreruleset.tar.gz" -C "$CRS_TMP" || { rm -rf "$CRS_TMP"; die "cannot extract CRS archive"; }
CRS_SRC="$CRS_TMP/coreruleset-${CRS_VERSION}"
if [[ ! -f "$CRS_SRC/crs-setup.conf.example" || ! -d "$CRS_SRC/rules" ]]; then
	rm -rf "$CRS_TMP"
	die "CRS archive has unexpected layout"
fi
install -d -m 755 /etc/modsecurity
CRS_STAGE=$(mktemp -d /etc/modsecurity/.rules-new.XXXXXX) || { rm -rf "$CRS_TMP"; die "cannot stage CRS rules"; }
if ! cp -r "$CRS_SRC/rules/." "$CRS_STAGE/" || ! install -m 644 "$CRS_SRC/crs-setup.conf.example" "$CRS_STAGE.setup"; then
	rm -rf "$CRS_TMP" "$CRS_STAGE" "$CRS_STAGE.setup"
	die "cannot stage CRS files"
fi
chmod 755 "$CRS_STAGE"
# Existing rules/setup are moved to a timestamped backup and restored on any late failure. The two flags record
# whether there was something to restore, because a fresh install has no previous tree to move back.
CRS_BACKUP="/etc/modsecurity/rules.bak.$(date +%Y%m%d%H%M%S)"
CRS_SETUP_HAD=0
CRS_RULES_HAD=0
# crs_restore: called when a backup copy or the final swap fails. Removes partial staged output, moves the
# backups back when they existed, deletes the download temp dir, and exits via die. Uses CRS_STAGE, CRS_BACKUP,
# CRS_RULES_HAD, CRS_SETUP_HAD and CRS_TMP from the caller; takes no arguments and does not return.
crs_restore() {
	rm -rf /etc/modsecurity/rules "$CRS_STAGE" "$CRS_STAGE.setup"
	if [[ $CRS_RULES_HAD -eq 1 ]]; then mv "$CRS_BACKUP" /etc/modsecurity/rules; fi
	if [[ $CRS_SETUP_HAD -eq 1 ]]; then mv -f "$CRS_BACKUP.setup" /etc/modsecurity/owasp-crs-setup.conf; fi
	rm -rf "$CRS_TMP"
	die "cannot install CRS rules; previous rules restored"
}
if [[ -e /etc/modsecurity/rules ]]; then
	mv /etc/modsecurity/rules "$CRS_BACKUP" || { rm -rf "$CRS_TMP" "$CRS_STAGE" "$CRS_STAGE.setup"; die "cannot back up existing CRS rules"; }
	CRS_RULES_HAD=1
	echo "Existing ModSecurity rules saved to $CRS_BACKUP"
fi
if [[ -e /etc/modsecurity/owasp-crs-setup.conf ]]; then
	cp -p /etc/modsecurity/owasp-crs-setup.conf "$CRS_BACKUP.setup" || crs_restore
	CRS_SETUP_HAD=1
	echo "Existing CRS setup saved to $CRS_BACKUP.setup"
fi
mv "$CRS_STAGE" /etc/modsecurity/rules || crs_restore
mv -f "$CRS_STAGE.setup" /etc/modsecurity/owasp-crs-setup.conf || crs_restore
rm -rf "$CRS_TMP"

# CRS WordPress rule exclusions plugin (pinned release): without it CRS blocks normal wp-admin/editor requests.
# The tag and checksum are pinned for the same reason as CRS itself; the archive layout is checked before install,
# and only the two rule files Apache includes are copied into /etc/modsecurity/plugins.
echo "Installing the CRS WordPress rule exclusions plugin..."
CRS_WP_VERSION=1.2.0
CRS_WP_SHA256=8a1fc80dcf6030b13f856dcaa72dcac898b4375fe5a41689ed96d6e895929439
CRS_WP_TMP=$(mktemp -d "${TMPDIR:-/tmp}/lyquix.XXXXXX") || die "cannot create CRS plugin temp dir"
download_verified "https://github.com/coreruleset/wordpress-rule-exclusions-plugin/archive/refs/tags/v${CRS_WP_VERSION}.tar.gz" \
	"$CRS_WP_TMP/plugin.tar.gz" "$CRS_WP_SHA256"
tar -xzf "$CRS_WP_TMP/plugin.tar.gz" -C "$CRS_WP_TMP" || { rm -rf "$CRS_WP_TMP"; die "cannot extract the CRS WordPress plugin"; }
CRS_WP_SRC="$CRS_WP_TMP/wordpress-rule-exclusions-plugin-${CRS_WP_VERSION}/plugins"
if [[ ! -f "$CRS_WP_SRC/wordpress-rule-exclusions-config.conf" || ! -f "$CRS_WP_SRC/wordpress-rule-exclusions-before.conf" ]]; then
	rm -rf "$CRS_WP_TMP"
	die "CRS WordPress plugin archive has unexpected layout"
fi
install -d -m 755 /etc/modsecurity/plugins
for part in config before; do
	install -m 644 "$CRS_WP_SRC/wordpress-rule-exclusions-$part.conf" "/etc/modsecurity/plugins/wordpress-rule-exclusions-$part.conf" \
		|| { rm -rf "$CRS_WP_TMP"; die "cannot install the CRS WordPress plugin"; }
done
rm -rf "$CRS_WP_TMP"

echo "Configuring ModSecurity..."
[[ -f /etc/modsecurity/modsecurity.conf-recommended ]] || die "missing /etc/modsecurity/modsecurity.conf-recommended"
# Back up the distribution files once. On a failed configtest the .orig copies are restored; the new
# /etc/modsecurity/lyquix.conf has no .orig and is removed.
if [ ! -f /etc/apache2/mods-available/security2.conf.orig ] && [ -f /etc/apache2/mods-available/security2.conf ]; then
	echo "Backing up original ModSecurity configuration file to /etc/apache2/mods-available/security2.conf.orig"
	cp /etc/apache2/mods-available/security2.conf /etc/apache2/mods-available/security2.conf.orig
fi
if [ ! -f /etc/modsecurity/modsecurity.conf.orig ] && [ -f /etc/modsecurity/modsecurity.conf ]; then
	cp -p /etc/modsecurity/modsecurity.conf /etc/modsecurity/modsecurity.conf.orig
fi
MODSEC_FILES=(/etc/apache2/mods-available/security2.conf /etc/modsecurity/modsecurity.conf /etc/modsecurity/lyquix.conf)
# modsec_rollback: restore every managed file from its .orig copy, or delete the file when it has no .orig (the new
# lyquix.conf). No arguments; iterates MODSEC_FILES. Called only after a failed configtest.
modsec_rollback() {
	local f orig
	for f in "${MODSEC_FILES[@]}"; do
		orig="$f.orig"
		if [[ -e "$orig" ]]; then cp -p "$orig" "$f"; else rm -f "$f"; fi
	done
}
install -m 644 /etc/modsecurity/modsecurity.conf-recommended /etc/modsecurity/modsecurity.conf
# The request body limit matches Apache's LimitRequestBody (64 MB), above PHP's 50 MB upload limit, so a request
# rejected by PHP is not first turned into a generic ModSecurity error. Audit logging stays RelevantOnly to limit
# disk use, while the serial audit log records the parts needed to investigate a blocked request.
cat <<EOF >/etc/modsecurity/lyquix.conf
SecRuleEngine On
SecRequestBodyAccess On
SecRequestBodyLimit 67108864
SecRequestBodyNoFilesLimit 131072
SecRequestBodyInMemoryLimit 131072
SecResponseBodyLimit 1048576
SecAuditEngine RelevantOnly
SecAuditLog /var/log/apache2/modsec_audit.log
SecAuditLogParts ABIJDEFHZ
SecAuditLogType Serial
EOF
chmod 644 /etc/modsecurity/lyquix.conf
# CRS plugin order is significant: crs-setup, plugin config, plugin before-rules, CRS rules, plugin after-rules.
# Loading the exclusions before the CRS rules lets them adjust anomaly thresholds; the after-rules run last.
cat <<EOF >/etc/apache2/mods-available/security2.conf
<IfModule security2_module>
	SecDataDir /var/cache/modsecurity
	Include /etc/modsecurity/modsecurity.conf
	Include /etc/modsecurity/lyquix.conf
	IncludeOptional /etc/modsecurity/owasp-crs-setup.conf
	IncludeOptional /etc/modsecurity/plugins/*-config.conf
	IncludeOptional /etc/modsecurity/plugins/*-before.conf
	IncludeOptional /etc/modsecurity/rules/*.conf
	IncludeOptional /etc/modsecurity/plugins/*-after.conf
</IfModule>
EOF
# Validate the complete configuration before reloading a live server. On success Apache reloads. On failure the
# .orig files are restored and configtest is retried: if the old configuration is valid again, reload it and warn
# (the previously downloaded CRS tree remains active); if even that fails, stop with an explicit message because
# reloading would take the site down.
if apachectl configtest; then
	systemctl reload apache2
	log_msg "ModSecurity configuration loaded"
else
	modsec_rollback
	if apachectl configtest; then
		systemctl reload apache2
		warn_later "Apache rejected the new ModSecurity configuration; the previous ModSecurity files were restored (the new CRS rules stay in /etc/modsecurity/rules)"
	else
		die "Apache rejects the configuration even after restoring the previous ModSecurity files; fix it before reloading Apache"
	fi
fi

# Set up Bad Bots Blocker. Its runtime directory is root-only because the logs and generated lists are root
# managed; the generator itself runs from /usr/local/sbin and writes the Apache include that the /srv/www block
# already references. Log rotation keeps eight weekly compressed files.
printf $DIVIDER
echo "Set up Bad Bot Blocker..."
install -d -m 750 -o root -g root /var/log/lyquix
BAD_BOT_LOGROTATE="$(
	cat <<'EOT'
/var/log/lyquix/apache-bad-bot-blocker.log {
	weekly
	missingok
	rotate 8
	compress
	notifempty
	create 640 root root
}
EOT
)"
echo -e "$BAD_BOT_LOGROTATE" >/etc/logrotate.d/apache-bad-bot-blocker
# Creates /etc/lyquix/bad-bot/*.list (AI crawlers such as OpenAI and Claude are allow-listed), then builds and loads the config.
# Failure is not fatal: the include is optional, so Apache keeps serving, and the warning makes clear that blocking
# is inactive until the generator succeeds.
if ! /usr/local/sbin/apache-bad-bot-blocker.sh; then
	warn_later "bad-bot blocker failed, see /var/log/lyquix/apache-bad-bot-blocker.log; Apache continues WITHOUT bad-bot blocking until /usr/local/sbin/apache-bad-bot-blocker.sh succeeds"
fi

# Tailnet access and SSH hardening. Keep a pristine copy of sshd_config once, disable agent and X11 forwarding
# in place, then hand over to the
# installed tailnet helper. tailnet_setup installs/joins the tailnet, may adjust SSH, and is interactive; the
# firewall stage later relies on the address ranges it leaves in the environment.
printf "$DIVIDER"
echo "TAILNET AND SSH"
# The tailnet choice is asked here, with the SSH code.
ask_yes_no "Use the Headscale tailnet for SSH?" y && USE_TAILNET=1 || USE_TAILNET=0
if [ ! -f /etc/ssh/sshd_config.orig ]; then
	echo "Backing up original SSH configuration file to /etc/ssh/sshd_config.orig"
	cp /etc/ssh/sshd_config /etc/ssh/sshd_config.orig
fi
sed -i \
  -e 's/^[#[:space:]]*AllowAgentForwarding.*/AllowAgentForwarding no/' \
  -e 's/^[#[:space:]]*X11Forwarding.*/X11Forwarding no/' \
  /etc/ssh/sshd_config
# Make the forwarding change live in both modes (public mode never reaches tailnet_setup, which reloads sshd itself).
# A configuration sshd rejects must stop the run before anything reloads it; a failed reload only delays the change
# until the next SSH service start, so it is a warning.
if command -v sshd >/dev/null 2>&1; then
	sshd -t -f /etc/ssh/sshd_config || die "sshd -t rejects /etc/ssh/sshd_config after disabling agent/X11 forwarding; fix it (the original is /etc/ssh/sshd_config.orig) before reloading SSH"
	if ! systemctl reload ssh && ! service ssh reload; then
		warn_later "could not reload the SSH service; AllowAgentForwarding no / X11Forwarding no apply at the next SSH restart ('systemctl reload ssh')"
	fi
fi
. /usr/local/lib/lyquix/tailnet.sh
if (( USE_TAILNET )); then
	tailnet_setup
fi

# Set firewall rules (always applied: SSH is tailnet-only after the operator confirms tailnet access, or public when
# the tailnet is not used). In tailnet mode this step runs after tailnet_setup because it needs the tailnet address
# ranges. It can decline/rollback safely; its non-zero status is therefore a warning, not a fatal error. Source the installed copy, not the checkout.
printf $DIVIDER
echo "Setting up firewall rules..."
if (( USE_TAILNET )); then
	FIREWALL_MODE=tailnet
else
	FIREWALL_MODE=public
fi
. /usr/local/lib/lyquix/firewall.sh
firewall_setup || {
	warn_later "the firewall step did not complete (exit $?). Read the messages above: they say whether the live rules were left unchanged, restored, or are live but unsaved. Fix the cause or rebuild the host."
}

# Set fail2ban jails. The ignore list is built from the same tailnet ranges (loopback only without the tailnet), so this must follow tailnet_setup.
# A restart failure is reported (the jail file may be rejected) but does not undo the rest of the installation.
printf $DIVIDER
echo "Setting up fail2ban jails rules..."
# fail2ban 0.10+ has no sshd-ddos filter (a jail for it breaks the config); the sshd jail's aggressive mode covers it
FAIL2BANJAILS="[DEFAULT]\n$(firewall_fail2ban_ignoreip)\n[sshd]\nenabled = true
mode = aggressive

[apache-auth]
enabled = true

[apache-badbots]
enabled = true

[apache-noscript]
enabled = true

[apache-overflows]
enabled = true

[apache-nohome]
enabled = true

[apache-botsearch]
enabled = true

[apache-fakegooglebot]
enabled = true

[apache-modsecurity]
enabled = true

[apache-shellshock]
enabled = true

[php-url-fopen]
enabled = true
"
echo -e "$FAIL2BANJAILS" >/etc/fail2ban/jail.local
if ! service fail2ban restart; then
	warn_later "fail2ban did not restart with /etc/fail2ban/jail.local; check 'fail2ban-client -t' and 'journalctl -u fail2ban'"
fi

# Public mode leaves sshd's authentication policy to the operator: forcing key-only login here could lock out an
# operator who has no key installed. Report what is in effect instead, so a password-reachable SSH port is not
# missed.
if (( ! USE_TAILNET )) && command -v sshd >/dev/null 2>&1; then
	if SSHD_EFFECTIVE=$(sshd -T -f /etc/ssh/sshd_config 2>/dev/null); then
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

#
#  ▄▄▄▄▄▄▄ ▄▄▄▄▄▄▄▄▄   ▄▄▄▄    ▄▄▄▄▄▄▄   ▄▄▄▄▄▄▄     ▄▄▄▄   ▄▄▄▄
# █████▀▀▀ ▀▀▀███▀▀▀ ▄██▀▀██▄ ███▀▀▀▀▀  ███▀▀▀▀▀   ▄█████ ▄█████
#  ▀████▄     ███    ███  ███ ███       ███▄▄         ███    ███
#    ▀████    ███    ███▀▀███ ███  ███▀ ███           ███    ███
# ███████▀    ███    ███  ███ ▀██████▀  ▀███████      ███    ███
#
#   STAGE 11 - BACKUPS
#

# Backup rotation for the dumps and logs written by daily-backup.sh; the cron entry that runs it is installed in
# the crontab stage below.
echo "Add automatic database dump and rotation..."

# Install rotation for the backup dumps created by daily-backup.sh. "copy" rotates a copy and leaves the live
# path in place, which suits files that the next backup run rewrites in place. Daily/weekly/monthly files keep
# 7/4/12 compressed generations.
echo "Creating database backup rotation and compression file"
WP_LOGROTATE="$(
		cat <<'EOF'
# Daily
/var/backups/lyquix/daily.sql {
	daily
	missingok
	rotate 7
	compress
	copy
}

# Weekly
/var/backups/lyquix/weekly.sql {
	weekly
	missingok
	rotate 4
	compress
	copy
}

# Monthly
/var/backups/lyquix/monthly.sql {
	monthly
	missingok
	rotate 12
	compress
	copy
}
EOF
)"
echo -e "$WP_LOGROTATE" >/etc/logrotate.d/mysql-backup

echo "Creating daily-backup.log file rotation and compression file"
DAILY_BACKUP_LOGROTATE="$(
	cat <<'EOF'
/srv/www/*/logs/daily-backup.log {
	size 100M
	missingok
	rotate 4
	compress
	notifempty
	create 640 www-data adm
}
EOF
)"
echo -e "$DAILY_BACKUP_LOGROTATE" >/etc/logrotate.d/daily-backup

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
# The root crontab gets one marked block. The block
# is rendered in a 0600 temporary file under the setup directory and crontab_install_block writes it as a marked
# section of root's crontab. A failure to install it is fatal because backups, certificate renewal and
# maintenance would otherwise silently never run.
CRON_BLOCK=$(umask 077; mktemp "$SETUP_DIR/crontab-block.XXXXXX")
# Each *_JOB value is a complete entry (heading comment and job), or empty when the feature is not installed:
# wp-cron.sh exists only with WordPress and a local MySQL service exists only in local mode.
wp_cron_job=
(( CONFIGURE_WORDPRESS )) && wp_cron_job=$'# Every minute - trigger WordPress cron for sites that set DISABLE_WP_CRON\n* * * * * /usr/local/sbin/wp-cron.sh'
mysql_restart_job=
[[ "$MYSQL_MODE" == local ]] && mysql_restart_job='0 3 * * 0 service mysql restart'
backup_job=$'# Daily 00:30 - database and web backup\n30 0 * * * /usr/local/sbin/daily-backup.sh'
bad_bot_job=$'# Daily 05:00 - update the Apache bad-bot rules\n0 5 * * * /usr/local/sbin/apache-bad-bot-blocker.sh'
certbot_job=$'# Twice daily 06:00 and 18:00 - check and renew TLS certificates\n0 6,18 * * * /usr/local/sbin/certbot-renew.sh'
render_template "$TEMPLATE_DIR/cron/root-crontab.tpl" "$CRON_BLOCK" 0600 \
	WP_CRON_JOB="$wp_cron_job" \
	BACKUP_JOB="$backup_job" \
	BAD_BOT_JOB="$bad_bot_job" \
	CERTBOT_JOB="$certbot_job" \
	MYSQL_RESTART_JOB="$mysql_restart_job"
crontab_install_block "$CRON_BLOCK" || die "cannot install the root crontab"
rm -f "$CRON_BLOCK"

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
