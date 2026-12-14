# Ubuntu LAMP Setup Script

Bash scripts to automatically setup LAMP server following best practices.

Current version: `lamp-ubuntu.sh`

## Prerequisites

  * A fresh Ubuntu 24.04 or 26.04 server and root access (provider console available: Linode Lish or AWS Serial Console)
  * Optional: a Headscale pre-auth key, if the server should join the tailnet (the default; see Install choices)
  * Tailnet mode: the public SSH keys (`ssh-ed25519 AAAA... name`) of everyone who must log in. They are copy-pasted at the
    prompt (at least one is required); they replace any existing `authorized_keys` of the shared user and are never
    stored in this repository
  * Tailnet mode only: a tailnet-connected laptop to prove SSH access before the firewall closes public SSH
  * External MySQL only: the server's host, port and an existing admin account that can create databases and users

## How to use

Download and run the latest script as root. Users never choose a release tag:

```
wget https://raw.githubusercontent.com/Lyquix/ubuntu-lamp/refs/heads/master/lamp-ubuntu.sh
sudo bash lamp-ubuntu.sh
```

The script installs itself: it downloads the latest `master` archive of this repository for `scripts/lib/`,
`scripts/sbin/` and `templates/`; there is no release tag, pinned ref, or embedded checksum to update. A checkout
of this repository is only needed for development and for running the test suite, not for a production install.

### Supported releases

One script detects the Ubuntu release and rejects anything else before the welcome prompt or asset download. The
release differences live in one profile block:

| | Ubuntu 24.04 | Ubuntu 26.04 |
| --- | --- | --- |
| PHP | 8.3 | 8.5 |
| MySQL | 8.0 | 8.4 |
| ImageMagick policy | `/etc/ImageMagick-6/policy.xml` | `/etc/ImageMagick-7/policy.xml` |
| Tailscale apt suite | `noble` | `resolute` |
| Post-quantum TLS | not available (OpenSSL 3.0) | `X25519MLKEM768` enabled (OpenSSL 3.5) |

Everything else is version-independent: `/etc/sysctl.d/99-lyquix.conf`, a FPM-only OPcache file, MySQL
`innodb_redo_log_capacity`, default `caching_sha2_password` authentication and `LimitNOFILE=65535`.

### Install choices

The installer asks the MySQL, WordPress and tailnet questions when their stage begins, next to the code they control,
not all at once at the start. There is no unattended mode and no environment-variable override.

| Question (default) | Yes | No |
| --- | --- | --- |
| Configure WordPress files and WP-Cron? (yes) | `wp-config.php`, `wp-secrets.php`, WordPress `.htaccess`, WP-CLI bootstrap, WordPress log rotation and the WP-Cron job | None of those: sites get a generic `.htaccess` (no WordPress rules), and no WP-Cron job is scheduled |
| Install MySQL server on this host? (yes) | Local MySQL server, sized and hardened by the installer | External MySQL: only the client is installed (see below) |
| Use the Headscale tailnet for SSH? (yes) | Tailscale is installed and joined, the shared SSH user is created, and the firewall allows SSH only over the tailnet | Public mode (see Firewall modes) |

The three choices are independent, so all eight combinations are supported. The PHP deploy script is asked separately
(default no) and does not depend on WordPress: its files, `.htaccess` fragments and webhook configuration are
generated with or without WordPress.

**External MySQL.** The installer asks for the server host, the port (default 3306), the admin user and its password.
Application users are created for any host (`%`), because the web server's egress address is not known at install
time. No local `mysqld`, sizing, systemd override or hardening SQL is applied, and the server owner remains
responsible for the remote server's configuration. The admin credentials are written to `/root/.my.cnf` (`0600`)
exactly as for a local server. `site-setup.sh` and `secrets-update.sh` read that same file: a local host means
localhost accounts and a local `DB_HOST`; any other host means `%` accounts and the remote host/port in `DB_HOST`.
The root crontab omits the MySQL restart job in this mode.

The WordPress choice is recorded in `/etc/lyquix/features.env` (`CONFIGURE_WORDPRESS=0|1`, `0600`, no secrets) so
`site-setup.sh` follows it and `secrets-update.sh` refuses to run without WordPress.

### Firewall modes

The firewall is always applied (IPv4 and IPv6, snapshot and automatic rollback on failure). Ports 80 and 443 and ICMP
are public in both modes; everything else is dropped.

| Mode | SSH (22) | fail2ban ignore list |
| --- | --- | --- |
| Tailnet (default) | Accepted only from the tailnet ranges arriving on `tailscale0`; public SSH is closed | Loopback and the tailnet ranges |
| Public (tailnet answered no) | Accepted from anywhere | Loopback only |

Public mode skips the whole tailnet module and the lockout gate below because no access path is being closed. That
module also creates the shared SSH user and applies the sshd hardening (key-only, `AllowUsers`, no password login), so
in public mode the installer only turns off agent and X11 forwarding in `sshd_config`: you are responsible for the
SSH accounts, keys and sshd policy of the host (for example `PasswordAuthentication no` and `PermitRootLogin
prohibit-password`), and the public port 22 is protected only by those settings and fail2ban. The forwarding change
is validated with `sshd -t` and SSH is reloaded right away; at the end of the run the installer checks the effective
settings (`sshd -T`) and lists a warning when password, keyboard-interactive or root password login is still allowed.
It does not turn them off itself, because that could lock out an operator who has no key installed yet.

### Tailnet and console verification gate

In tailnet mode, before the firewall closes public SSH (port 22) the installer stops and asks you to confirm two things:

  1. From another machine on the tailnet, open a **new** terminal: `ssh <user>@<tailnet-ip>`, then `sudo -i` works.
  2. You can log in as root through the provider console (Lish / Serial Console) with the root password.

Only after both answers are yes are the rules applied (IPv4 and IPv6, snapshot and automatic rollback on failure).
If the step fails, the messages say whether the rules are unchanged, restored or live but unsaved; fix the cause and
rebuild the host.

### Break-glass

SSH root login is key-only and password login is off, so the provider console is the recovery path: Linode Lish or AWS
EC2 Serial Console, logging in as root with the root password set during setup. From there you can fix the tailnet
(`tailscale status`, `tailscale up`), or restore the previous firewall pair
(`/etc/iptables/rules.v4.prev`, `rules.v6.prev` with `iptables-restore` / `ip6tables-restore`).

### Generated paths

| Path | Content |
| --- | --- |
| `/root/lamp-setup-*` | Generated files and credentials of a run (root only, `0700`); copy what you need by hand |
| `/usr/local/lib/lyquix` | Shared library (`common.sh`, `tailnet.sh`, `firewall.sh`), templates; WordPress only: `wp-cron-detect.php`, `wp-cli-bootstrap.php` |
| `/usr/local/sbin` | `site-setup.sh`, `secrets-update.sh` (WordPress only), `file-permissions.sh`, `daily-backup.sh`, `certbot-renew.sh`, `apache-bad-bot-blocker.sh`; WordPress only: `wp-cron.sh` |
| `/var/www/.wp-cli/config.yml` | WordPress only: WP-CLI bootstrap config |
| root crontab | Managed block rendered from `templates/cron/root-crontab.tpl` (backup, WP-Cron, maintenance, bad-bot, certificate renewal) |
| `/etc/lyquix` | `features.env` (the non-secret WordPress choice, `0600`), `tailnet.env`, `site-auth/<domain>.env` (WP-Cron credentials for staging/development only, `0600`); the Basic-auth `.htpasswd` stays in each site root |
| `/var/backups/lyquix` | Database and file backups (`root:root` `0700`, files `0600`) |
| `/var/log/lyquix` | `wp-cron.log`, `apache-bad-bot-blocker.log` |

### Repository layout

  * `lamp-ubuntu.sh` — installer entry point. It is the only script in the repository root.
  * `scripts/sbin/` — command entry points installed to `/usr/local/sbin` (`site-setup.sh`, `secrets-update.sh`,
    `file-permissions.sh`, `daily-backup.sh`, `certbot-renew.sh`, `apache-bad-bot-blocker.sh`, `wp-cron.sh`).
  * `scripts/lib/` — sourced shell libraries (`common.sh`, `tailnet.sh`, `firewall.sh`) and the PHP helpers
    (`wp-cli-bootstrap.php`, `wp-cron-detect.php`), installed to `/usr/local/lib/lyquix`.
  * `templates/` — generated configuration templates, organized as `apache2/`, `public_html/`, `mysql/` and
    `cron/`.
  * `tests/` — local test suite.

The split is deliberate: `scripts/sbin/` holds executable commands with their own arguments and cron paths, while
`scripts/lib/` holds code that is sourced with `.` and has no command-line interface. `common.sh` provides the shared
prompts, validation, asset installation, log discovery, site-auth parsing, encryption, template rendering and site-file
helpers used by every installed command; `tailnet.sh` and `firewall.sh` are self-contained stages of the installer.
The libraries are installed read-only outside `PATH`, so they cannot be mistaken for commands. The structured
`key=value` loggers in `daily-backup.sh`, `certbot-renew.sh` and `wp-cron.sh` remain local because those formats are
contracts consumed by the monitoring plugin, but the commands still source `common.sh` for the shared helpers.

## What does this script do?

  * Checks that you are root and downloads the latest assets
  * Asks whether to configure WordPress, install MySQL locally and use the tailnet (see Install choices)
  * Set the hostname
  * Set the time zone
  * Update packages from repo
  * Install utility software, Apache, PHP and PHP-FPM, then Certbot, then MySQL (server or client only; see detailed list below)
  * Setup unattended upgrades
  * Lock the www-data password and keep its shell for root (`su -s /bin/bash www-data`)
  * Apache configuration (see details below)
  * PHP configuration
  * PHP-FPM configuration
  * MySQL configuration
  * Sets up production, staging and development environments and databases (local or external MySQL)
  * Encrypts database and other credentials
  * Configure log rotation
  * Automatic service restart for Apache and MySQL
  * Setup automatic daily database dump and rotation (see Backups)
  * Tailnet mode: install Tailscale and join the Headscale tailnet; create the shared SSH user; harden sshd (key-only, `AllowUsers`). Always: disable SSH agent and X11 forwarding
  * WordPress only: define WordPress's `DISABLE_WP_CRON` switch and run WordPress cron from system cron every minute (see WordPress Cron)
  * Setup firewall rules in tailnet or public mode (80/443 public; IPv4 and IPv6; see Firewall modes)
  * Setup fail2ban
  * Setup mod_security with OWASP CRS 4.31.0: production always enforces (`SecRuleEngine On`). For the 48 hour staging observation window run the installer with `MODSEC_NONPROD_ENGINE=DetectionOnly`; this only affects the staging and development virtual hosts (`/etc/modsecurity/lyquix-nonprod.conf`). Afterwards set it to `On` and reload Apache
  * Disable the default Apache site
  * Set up the Apache bad-bot blocker. The Apache include is optional (`IncludeOptional`), so Apache starts and serves
    without it; the generator runs later, in the security stage, and a failure is reported as a warning
  * Install Certbot after the web tier. First certificate issuance is manual (run `certbot` yourself once DNS points at
    the server); the installer only installs the client and schedules `certbot-renew.sh`
  * Automatically generates .htaccess, .htpasswd and deploy-config.php, plus wp-config.php and wp-secrets.php when WordPress is selected

## Installed Software

  * Utility software:
    * curl
    * vim
    * openssl
    * git
    * htop
    * nload
    * nethogs
    * zip
    * unzip
    * psmisc
    * memcached
    * redis-server, redis-tools
    * mysqltuner
    * goaccess
    * fail2ban
    * iptables-persistent
    * tailscale (signing key pinned by SHA-256)
  * Apache and modules
    * apache2
    * apachetop
    * libapache2-mod-security2
  * PHP 8.3 on 24.04 or PHP 8.5 on 26.04
    * imagemagick
    * php-imagick
    * php-apcu
    * composer
    * php<version>-fpm, -common, -gd, -mysql, -mysqli, -cli, -zip, -curl, -mbstring, -bcmath, -xml, -soap, -intl,
      -memcached, -redis
    * OPcache is `php8.3-opcache` on 24.04 and bundled into PHP 8.5 on 26.04
  * MySQL 8.0 on 24.04 or MySQL 8.4 on 26.04; server and client (local mode) or client only (external mode)
  * Certbot (snap), installed after Apache and PHP

## Security defaults

  * Tailnet mode (default): SSH only over the tailnet; the firewall drops public port 22 (IPv4 and IPv6). Public mode:
    the firewall is still applied but accepts SSH (22) from anywhere, and the tailnet module (shared SSH user, sshd
    hardening) is not run, so the operator must secure SSH accounts and keys. Tailnet mode: sshd allows only the shared
    user (and optionally `ubuntu`) with keys, root key-only, no password or keyboard-interactive login
  * Ports 80 and 443 are public; fail2ban jails for sshd and Apache, with loopback (and the tailnet ranges in tailnet mode) ignored
  * mod_security with OWASP CRS enforcing in production; `DetectionOnly` is available for staging/development only
  * Secrets are never on the command line or in logs; generated files and `/root/lamp-setup-*` are root-only
  * MySQL credentials (local root or the external admin) and the local/external connection facts are in `/root/.my.cnf` (`0600`); Apache and WP-CLI encryption material is in root-owned files
  * TLS 1.2/1.3 only, HSTS, security headers; on 26.04 the TLS 1.3 group list prefers hybrid post-quantum
    `X25519MLKEM768` with classical fallbacks. `wp-config.php` sets `DISALLOW_FILE_EDIT`, `FORCE_SSL_ADMIN`,
    `DISABLE_WP_CRON` (WordPress installs), and shows debug output only in development (it is logged to a file
    elsewhere)
  * PHP: `max_input_vars = 10000`, `expose_php Off`, strict session cookies
  * ImageMagick 6 (24.04) or 7 (26.04): only the WordPress raster formats are allowed (GIF, JPEG, PNG, WebP, AVIF,
    HEIC/HEIF, ICO, BMP, TIFF); PDF, PostScript, SVG and every delegate, filter and indirect-path coder are denied,
    with resource limits; ImageMagick 7 additionally denies its scripting, URL and video modules
  * Backups are `0600` in a `0700` root directory; the S3 copy runs when `/s3backup` exists (see Backups)
  * Standalone installs use the latest `master` assets; no release tag or checksum is embedded in the script

## Apache Configuration

`site-setup.sh` and the installer ask whether the bare domain or `www.<domain>` is the canonical production
hostname (default `www`). The production vhost, `SetEnv WPCONFIG_CANONICAL_HOST`, and the `.htaccess` redirect use
that name; the site directory, database names, and generated files stay on the bare main domain
(`/srv/www/example.com`).

  * All managed Apache settings are combined into one `0600` drop-in, `/etc/apache2/conf-available/lyquix.conf`,
    enabled once with `a2enconf lyquix`. It carries the secrets, timeouts/TLS/request limits, MPM/compression/MIME
    tuning and the `/srv/www` policy; `apache2.conf` and the stock `mods-available/*.conf` files are left untouched
  * Change the default timeout: `Timeout 60`, `KeepAliveTimeout 5`
  * TLS 1.2 and 1.3 only with AEAD/forward-secret ciphers, no session tickets, `TraceEnable off`, `ServerTokens Prod`
    from `templates/apache2/security.conf.tpl`; on 26.04 it also sets
    `SSLOpenSSLConfCmd Groups X25519MLKEM768:X25519:prime256v1:secp384r1`
  * Request limits from the same security template: `RequestReadTimeout`, `LimitRequestBody` (64 MB), field/line limits
  * Global settings for `/srv/www` come from `templates/apache2/directory.conf.tpl`: no indexes or includes,
    security headers (HSTS, `X-Content-Type-Options`, `X-Frame-Options`, `Referrer-Policy`, report-only CSP),
    `Access-Control-Allow-Origin` limited to the request host, the Apache bad-bot blocker include (`IncludeOptional`,
    so a missing file does not stop Apache), and `Last-Modified`/`ETag` removed
  * Secrets (`WPCONFIG_ENCKEY`/`WPCONFIG_ENCIV`) are in `/etc/apache2/conf-available/lyquix.conf`, not in `apache2.conf`

### Caching is owned by the WordPress plugin

The server installs no page-cache or PageSpeed module and sets no `Expires`/`Cache-Control` defaults. Page, browser and
object caching (headers, minification, preloading) are configured by the caching plugin of each WordPress site, so there
is a single owner and no conflicting rules. `memcached` and `redis-server` (with `php-memcached`, `php-redis`, `php-apcu`)
are installed as object-cache back ends the plugin can use.

  * Configure compression of svg images and font files
  * Set correct mime type for font files
  * Set correct priority of index files extensions
  * Configure memory limits based on actual server memory
  * Virtual servers configuration
  * Log rotation and compression

## PHP Configuration

`max_input_vars` is raised to `10000` (the PHP default of 1000 silently truncates large WordPress menu, Customizer and
WooCommerce forms). The managed values live in `/etc/php/<version>/fpm/conf.d/99-lyquix.ini`; the distribution
`php.ini` is left untouched. Also set: `expose_php Off`, `cgi.fix_pathinfo 0`, strict session cookies. PHP's own
session ID generator is used; the deprecated `session.sid_length` and `session.sid_bits_per_character` settings are
not set. OPcache is enabled for PHP-FPM and left at PHP's default off state for the CLI, with timestamp validation
every 2 seconds, so deployed changes are picked up within about 2 seconds without a PHP-FPM restart.

```
output_buffering = Off
max_execution_time = 60
max_input_vars = 10000
error_reporting = E_ALL & ~E_NOTICE & ~E_DEPRECATED
post_max_size = 50M
upload_max_filesize = 50M
```

OPcache (`/etc/php/<version>/fpm/conf.d/99-lyquix-opcache.ini`):

```
opcache.enable = 1
opcache.validate_timestamps = 1
opcache.revalidate_freq = 2
```

## MySQL Configuration

This section applies to a local MySQL server. With an external server the installer installs only the client and does
not touch the remote configuration (see Install choices).

Uses optimized MySQL configuration from [Fotis Evangelou](https://gist.github.com/fevangelou)
[https://gist.github.com/fevangelou/0da9941e67a9c9bb2596](https://gist.github.com/fevangelou/0da9941e67a9c9bb2596)

Memory sizing (`/etc/mysql/mysql.conf.d/zz-lyquix.cnf`): MySQL gets 25% of RAM minus a 256 MB OS reserve; the InnoDB
buffer pool is 70% of that, capped to 128 MB–8 GB (one buffer pool instance per GB); `innodb_redo_log_capacity` is
two redo logs of a quarter of the buffer pool each, capped to 64 MB–1 GB per log; `max_connections` is PHP-FPM
`pm.max_children` + 20, capped to 50–200. The systemd unit raises `LimitNOFILE` to 65535 so `open_files_limit` is
not clipped. Servers that need more than the caps must be tuned by hand.

The installer does what `mysql_secure_installation` does without prompts: it removes anonymous users, root
accounts for hosts other than `localhost`/`127.0.0.1`/`::1`, and the `test` database and its grants. Root is switched
from the package's `auth_socket` account to `caching_sha2_password`, which works on MySQL 8.0 and 8.4 and with PHP
mysqlnd; the deprecated `mysql_native_password` plugin is not used.

## WordPress Cron

Only installed when WordPress is selected. The generated `wp-config.php` defines WordPress's `DISABLE_WP_CRON` switch (`true`), so WordPress core
does not spawn cron on page loads. The managed root crontab (rendered from `templates/cron/root-crontab.tpl`) runs
`/usr/local/sbin/wp-cron.sh` every minute; it reads the same define to select sites and requests `/wp-cron.php`
from system cron instead of waiting for front-end traffic. It parses the enabled Apache virtual hosts (`ServerName`,
`DocumentRoot`, `SetEnv WPCONFIG_ENVNAME`, SSL, one request per resolved document root, TLS vhost
preferred), tokenizes each `wp-config.php` with
`/usr/local/lib/lyquix/wp-cron-detect.php`, and requests `/wp-cron.php` only for sites with an active
`DISABLE_WP_CRON` of `true`/`1`. Requests go to `127.0.0.1` through `curl --resolve`, with `--fail` and
`--max-time 60`. Production is requested as the canonical hostname recorded in the vhost's
`SetEnv WPCONFIG_CANONICAL_HOST`, because the production `.htaccess` redirects every other name to it. For older
virtual hosts without that marker, `www.<ServerName>` is used when it is a `ServerAlias`. Staging and development use the Basic auth in `/etc/lyquix/site-auth/<domain>.env`
(`0600`), passed to curl through a config on stdin, never on a command line; production never gets
credentials. A global lock skips a sweep while the previous one runs, and a per-site lock (named after the
resolved document root, so every name of one site shares it) skips a busy site. Only document roots of the form `/srv/www/<name>/public_html` are used, also after symlinks are
resolved (an escape is logged as an error); virtual hosts bound to a specific IP address are skipped
because they are not reachable through `127.0.0.1`; only `production`, `staging` and `development`
environments are triggered, and any response other than 2xx (redirects are not followed) is logged as a
failure. Detection of `DISABLE_WP_CRON` is static; its limits are described in `wp-cron-detect.php`.
Results are logged as `key=value` lines in `/var/log/lyquix/wp-cron.log` (rotated at 100 MB, 8 kept).

`wp-cron.sh --dry-run` prints what would run; `wp-cron.sh --once <site>` runs one site now.

## Backups

`daily-backup.sh` (cron, 00:30) writes to `/var/backups/lyquix` (`root:root` `0700`); every artifact
(`daily.sql`, `daily.tar.gz`, `daily.sql.tar.gz`, `weekly.*`, `monthly.*`) is `0600`. Only one run
at a time (`flock`); a lock file that cannot be opened is an error, not a skipped run. Backups are
not encrypted client-side.

Optional settings go in `/etc/daily-backup.env`, which must be `root:root` with mode `0600` or
`0400` and is parsed (never sourced). Without it, every database and every `/srv/www/*/public_html`
directory is backed up. Allowed keys:

- `BACKUP_DATABASES_INCLUDE` or `BACKUP_DATABASES_EXCLUDE`: space-separated database names to dump
  or omit.
- `BACKUP_SITES_INCLUDE` or `BACKUP_SITES_EXCLUDE`: space-separated site directory names under
  `/srv/www` to archive or omit.
- `BACKUP_FILES_INCLUDE` or `BACKUP_FILES_EXCLUDE`: patterns relative to `/srv/www` (`WEB_DIR`),
  one per line, included or excluded inside the selected sites (`*` matches across `/`). Each
  pattern is prefixed with `/srv/www/`: `example.com/public_html/wp-content/cache/*` becomes
  `/srv/www/example.com/public_html/wp-content/cache/*`. A leading `/` or a `..` path segment is
  rejected. Use a trailing `/*` to include a directory's contents. Multi-line values are allowed
  inside quotes. `*/wp-content/debug.log` is always excluded.
- `LOG_FILE`: explicit log path when it cannot be found from the Apache vhost.

Each include/exclude pair is mutually exclusive. Anything else is rejected and the whole file is
ignored (the run is logged as an error).

```bash
# /etc/daily-backup.env (root:root, mode 0600 or 0400)
BACKUP_DATABASES_EXCLUDE="old_db"
BACKUP_SITES_INCLUDE="example.com stg.example.com"
BACKUP_FILES_EXCLUDE="*/public_html/wp-content/cache/*
*/public_html/wp-content/uploads/cache/*
*/public_html/node_modules/*"
```

### S3 copy

If `/s3backup` (`S3_MOUNT_POINT`) exists, the script mounts it if needed and copies the
daily/weekly/monthly archives there. Without the directory, the run logs
`step=s3 status=disabled reason=no_mount_point` and does nothing. Backups are not encrypted
client-side; use a private bucket with server-side encryption.
