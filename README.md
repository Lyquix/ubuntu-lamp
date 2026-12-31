# Ubuntu LAMP Setup Script

Bash scripts to automatically setup LAMP server following best practices.

Version: 6.0.0

## Table of contents

- [How to use](#how-to-use)
  - [What you need before starting](#what-you-need-before-starting)
  - [Download and run](#download-and-run)
  - [Versioned asset trees](#versioned-asset-trees)
  - [Supported releases](#supported-releases)
  - [Install choices](#install-choices)
  - [Install profile (`/etc/lyquix/setup.env`)](#install-profile-etclyquixsetupenv)
  - [Firewall modes](#firewall-modes)
  - [Tailnet and console verification gate](#tailnet-and-console-verification-gate)
  - [Break-glass](#break-glass)
  - [Generated paths](#generated-paths)
  - [Repository layout](#repository-layout)
- [What does this script do?](#what-does-this-script-do)
- [Installed Software](#installed-software)
- [Security defaults](#security-defaults)
- [Apache Configuration](#apache-configuration)
  - [Caching is owned by the WordPress plugin](#caching-is-owned-by-the-wordpress-plugin)
- [PHP Configuration](#php-configuration)
- [MySQL Configuration](#mysql-configuration)
- [WordPress Cron](#wordpress-cron)
- [Backups](#backups)
  - [S3 copy](#s3-copy)
- [Sample install run](#sample-install-run)
  - [Before starting](#before-starting)
  - [Interactive walkthrough](#interactive-walkthrough)
  - [What changes when you answer no](#what-changes-when-you-answer-no)
- [Additional utilities](#additional-utilities)

## How to use

### What you need before starting

Collect or decide everything below before launching the script. It asks for each value when its stage begins, and
re-prompts invalid input.

**Always**

- A fresh Ubuntu 24.04 or 26.04 server with root access.
- Access to the provider console (Linode Lish or AWS Serial Console), including the root login you would need to
  recover access.
- The server hostname: one lowercase DNS label (`a-z`, `0-9`, hyphens; no dots), for example `web01`.
- The server time zone (region and city, entered through the normal `dpkg-reconfigure tzdata` screen).
- The main domain name (lowercase DNS name with at least one dot, for example `example.com`); it becomes the site
  directory `/srv/www/<domain>`.
- Whether `www.<domain>` or the bare domain is the canonical production hostname (default `www.<domain>`).
- Staging and development domain names: defaults are `stg.<domain>` and `dev.<domain>`; have replacements ready if
  you do not want the defaults.
- Database name, username and password for each of production, staging and development.
- Decisions on the main feature choices: WordPress files/WP-Cron (default **yes**), local MySQL server (default
  **yes**), PHP Deploy script (default **yes**), and Headscale tailnet for SSH (default **yes**).
- DNS access for the domains you will serve, so you can point them at the server and issue the first certificate
  manually with `certbot` after the installer finishes.

**If installing local MySQL (default)**

- A new MySQL root password.

**If using external MySQL**

- The existing MySQL server's host, port (default `3306`), admin username and admin password. The admin account must
  be able to create databases and users.

**If enabling the PHP Deploy script (default)**

- The git repository URL (HTTPS or SSH), the production, staging and development branch names, and access to the
  repository settings in GitHub or Bitbucket to add the deploy public key that the installer generates.

**If using the Headscale tailnet (default)**

- The Headscale login server URL, the server's tailnet hostname (defaults to
  the hostname you entered), and a Headscale pre-auth key.
- The tailnet IPv4 CIDR and IPv6 CIDR.
- The shared SSH username (lowercase letters, digits, `_` and `-`, not `root` or `www-data`) and a
  password for that user, used for `sudo` rather than SSH login.
- Whether to keep SSH key access for the cloud image user `ubuntu` (default **yes** when that user exists).
- One or more public SSH keys allowed to log in as the shared user, one per line, finished with an empty line. These
  replace any existing `authorized_keys` for that user; private keys and key options are rejected.
- A root password for the provider console if root has no usable password (normal on a fresh image). SSH root login
  remains key-only.
- Whether to open UDP `41641` for direct Tailscale connections instead of relaying through DERP (default **no**).
- A tailnet-connected laptop to test `ssh <user>@<tailnet-ip>` plus `sudo -i`, and provider console access to check
  root login. Both confirmations are required before the firewall closes public SSH.

**Input rules**

- Every password prompt asks for the value twice and hides input. Passwords cannot be empty or contain a single
  quote, backslash, control character or newline.
- Database names accept letters, digits and underscores (max 64 characters); usernames accept letters, digits and
  underscores (max 32 characters).
- Domain names are validated as lowercase DNS names; the main, staging and development domains must be distinct.
- The Headscale login server, tailnet IPv4/IPv6 CIDRs and shared SSH username have no defaults; they must be
  entered explicitly.
- At least one valid public SSH key is required in tailnet mode.

### Download and run

Download and run the latest launcher as root. Users never choose a release tag:

```
wget https://raw.githubusercontent.com/Lyquix/ubuntu-lamp/refs/heads/master/lamp-ubuntu.sh
sudo bash lamp-ubuntu.sh
```

The launcher is fetched from `master`, but it never installs `master` code. It validates the running Ubuntu release,
queries the GitHub tags API for valid `vX.Y.Z` tags, selects the newest by version order, downloads that tag's archive
over HTTPS into a private temporary directory, validates its root and effective-Ubuntu asset tree, and sources the
versioned installer and libraries from that archive. Unreleased `master` commits are never selected automatically.
There is no embedded checksum in the launcher to update. A checkout of this repository is only needed for development
and for running the test suite, not for a production install.

### Versioned asset trees

Libraries, commands and templates are organized by effective Ubuntu release:

  * `scripts/lib/<version>/shared/` — shared libraries (`common.sh`, `engine.sh`, `merge.sh`, `setupenv.sh`,
    `versioning.sh`, `release.sh`, `tags.sh`, `archive.sh`).
  * `scripts/lib/<version>/setup/` — fresh-install entry point (`main.sh`) plus provisioning modules (`packages.sh`,
    `assets.sh`, `system.sh`, `apache.sh`, `php.sh`, `mysql.sh`, `modsecurity.sh`, `security.sh`, `cron.sh`,
    `sites.sh`, `tailnet.sh`, `firewall.sh`).
  * `scripts/lib/<version>/sync/` — site-sync workflow (`main.sh`, `config.sh`, `preflight.sh`, `transfer.sh`).
  * `scripts/lib/<version>/update/` — site-update workflow (`main.sh`, `converge.sh`).
  * `scripts/lib/<version>/migrate/` — migration entry library and modules (`main.sh`, `common.sh`, `report.sh`,
    `payload.sh`, `transfer.sh`, `gateway.sh`, `ssh-wrapper.sh`, `source.sh`, `target.sh`).
  * `scripts/lib/<version>/wp/` — WordPress runtime PHP helpers (`wp-cli-bootstrap.php`, `wp-cron-detect.php`).
  * `scripts/sbin/<version>/` — thin command entry points installed to `/usr/local/sbin` (`site-update.sh`,
    `site-setup.sh`, `secrets-update.sh`, `file-permissions.sh`, `daily-backup.sh`, `certbot-renew.sh`,
    `apache-bad-bot-blocker.sh`, `site-sync.sh`, `wp-cron.sh`, `site-migrate.sh`) plus the internal `ssh-gateway.sh`
    invoked through sudo by `migrate/ssh-wrapper.sh`.
  * `templates/<version>/` — configuration templates.

For a server running Ubuntu `R`, assets from every version directory `<= R` are merged in ascending version order: a
file in a newer version tree overrides the same relative path from an older tree, and all other files are inherited.
`24.04/` is the base tree; `26.04/` currently provides the release profile override
(`scripts/lib/26.04/shared/release.sh`) and the ImageMagick 7 policy override. Installed files preserve their
workflow directories under `/usr/local/lib/lyquix/` (`shared/`, `setup/`, `sync/`, `update/`, `migrate/`, `wp/`), templates
under `/usr/local/lib/lyquix/templates/`, and commands directly under `/usr/local/sbin/`.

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
(default yes) and does not depend on WordPress: its files, `.htaccess` fragments and webhook configuration are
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

### Install profile (`/etc/lyquix/setup.env`)

At the end of a successful install the installer writes `/etc/lyquix/setup.env` (`root:root`, `0600`), the canonical
non-secret install profile and version marker. It is parsed strictly as `key=value` data (never sourced) and records:

```
SETUP_VERSION=6.0.0
CONFIGURE_WORDPRESS=0|1
MYSQL_MODE=local|external
USE_TAILNET=0|1
DEPLOY_ENABLED=0|1
```

`SETUP_VERSION` is the setup release that was installed (the `v` prefix is dropped from the tag). `site-update.sh`
requires this file, refuses downgrades and advances `SETUP_VERSION` only after every step for a release succeeds.
`features.env` remains the runtime WordPress flag read by `site-setup.sh` and `secrets-update.sh`; update cross-checks
and repairs it against `CONFIGURE_WORDPRESS`.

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
| `/root/lamp-setup-*` | Generated files, credentials, logs and update site bundles of a run (root only, `0700`); copy what you need by hand |
| `/usr/local/lib/lyquix` | Installed library tree (`shared/*.sh`, `setup/*.sh` including `setup/main.sh`, `setup/tailnet.sh` and `setup/firewall.sh`, `sync/*.sh`, `update/*.sh`, `migrate/*.sh`, and `wp/*.php`), templates under `templates/`; WordPress only: `wp/wp-cron-detect.php`, `wp/wp-cli-bootstrap.php` |
| `/usr/local/sbin` | `site-update.sh`, `site-setup.sh`, `secrets-update.sh` (WordPress only), `file-permissions.sh`, `daily-backup.sh`, `certbot-renew.sh`, `apache-bad-bot-blocker.sh`, `site-sync.sh`, `site-migrate.sh`; WordPress only: `wp-cron.sh`; internal `ssh-gateway.sh` invoked through sudo by `migrate/ssh-wrapper.sh` |
| `/var/www/.wp-cli/config.yml` | WordPress only: WP-CLI bootstrap config |
| `/usr/local/bin/wp` | Pinned WP-CLI executable (`root:root` `0755`) |
| root crontab | Managed block rendered from `templates/24.04/cron/root-crontab.tpl` (installed as `/usr/local/lib/lyquix/templates/cron/root-crontab.tpl`; backup, WP-Cron, maintenance, bad-bot, certificate renewal) |
| `/etc/lyquix` | `setup.env` (install profile and version marker, `0600`), `features.env` (the non-secret WordPress choice, `0600`), `tailnet.env`, `site-auth/<domain>.env` (WP-Cron credentials for staging/development only, `0600`), `maintenance.html` (generic 503 page); the Basic-auth `.htpasswd` stays in each site root |
| `/etc/apache2/conf-available/maintenance.conf` | Static maintenance config, disabled as `maintenance.conf.disabled` until a production launch renames it into place; included by production site/vanity vhosts |
| `/var/backups/lyquix` | Database and file backups (`root:root` `0700`, files `0600`); `site-sync/` holds pre-operation snapshots; `update/<session>/` holds per-update backups of replaced files |
| `/var/lib/lyquix/site-sync` | Root-only (`0700`) partial-hold session state and original `deploy-config.php` |
| `/var/lib/lyquix/site-update` | Root-only (`0700`) per-server update lock |
| `/var/log/lyquix` | `wp-cron.log`, `apache-bad-bot-blocker.log` |

### Repository layout

  * `lamp-ubuntu.sh` — installer launcher. It is the only script in the repository root; it resolves the newest tag
    archive and hands off to the versioned installer.
  * `scripts/sbin/24.04/` — thin command entry points installed to `/usr/local/sbin` (`site-update.sh`,
    `site-setup.sh`, `secrets-update.sh`, `file-permissions.sh`, `daily-backup.sh`, `certbot-renew.sh`,
    `apache-bad-bot-blocker.sh`, `site-sync.sh`, `wp-cron.sh`, `site-migrate.sh`) plus the internal `ssh-gateway.sh`
    invoked through sudo by `migrate/ssh-wrapper.sh`. A newer `scripts/sbin/<version>/` directory may override single
    files, but none exists today.
  * `scripts/lib/24.04/shared/` — sourced shared helpers (`common.sh`, `engine.sh`, `merge.sh`, `setupenv.sh`,
    `versioning.sh`, `release.sh`, `tags.sh`, `archive.sh`).
  * `scripts/lib/24.04/setup/` — fresh-install `main.sh` plus provisioning modules (`packages.sh`, `assets.sh`,
    `system.sh`, `apache.sh`, `php.sh`, `mysql.sh`, `modsecurity.sh`, `security.sh`, `cron.sh`, `sites.sh`,
    `tailnet.sh`, `firewall.sh`).
  * `scripts/lib/24.04/update/` — `main.sh`, `converge.sh`.
  * `scripts/lib/24.04/sync/` — `main.sh`, `config.sh`, `preflight.sh`, `transfer.sh`.
  * `scripts/lib/24.04/migrate/` — `main.sh`, `common.sh`, `report.sh`, `payload.sh`, `transfer.sh`, `gateway.sh`,
    `ssh-wrapper.sh`, `source.sh`, `target.sh`.
  * `scripts/lib/24.04/wp/` — PHP helpers (`wp-cli-bootstrap.php`, `wp-cron-detect.php`).
  * `scripts/lib/26.04/shared/release.sh` — release profile override.
  * `templates/24.04/` — generated configuration templates, organized as `apache2/`, `public_html/`, `mysql/`,
    `cron/`, `imagemagick/` and `etc/maintenance.html`. `templates/26.04/` holds overrides only (the ImageMagick 7
    policy).
  * `updates/<version>/update.sh` — optional per-release version delta scripts run by `site-update.sh` (none is
    present in 6.0.0).
  * `tests/` — local test suite.

The split is deliberate: `scripts/sbin/` holds executable commands with their own arguments and cron paths, while
`scripts/lib/` holds code that is sourced with `.` and has no command-line interface. `shared/common.sh` provides the
shared prompts, validation, asset installation, log discovery, site-auth parsing, encryption, template rendering and
site-file helpers used by every installed command; `setup/tailnet.sh` and `setup/firewall.sh` are self-contained stages
of the installer. The shared `setup/` modules drive both the fresh installer and the update workflow: each has a
read-only `check` pass and an `apply` pass with rendered diffs, backups and rollback. Managed config files are replaced
atomically through the shared engine; the firewall and fail2ban steps also keep their own snapshot/restore logic. The
libraries are installed read-only outside `PATH`, so they cannot be mistaken for commands. The structured `key=value`
loggers in `daily-backup.sh`, `certbot-renew.sh` and `wp-cron.sh` remain local because those formats are contracts
consumed by the monitoring plugin, but the commands still source `shared/common.sh` for the shared helpers.

## What does this script do?

  * Checks that you are root, resolves the newest `vX.Y.Z` release tag and downloads and validates that tag's archive
  * Installs the versioned libraries, commands and templates into `/usr/local/lib/lyquix` (preserving workflow directories) and `/usr/local/sbin`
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
  * Setup mod_security with OWASP CRS 4.31.0: production always enforces (`SecRuleEngine On`). The installer sets `SecRuleEngine On` in `/etc/modsecurity/lyquix-nonprod.conf`; for the 48 hour staging observation window edit that file to `DetectionOnly` (it only affects the staging and development virtual hosts), then set it back to `On` and reload Apache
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
    * rsync
    * WP-CLI 3.0.1 (pinned release and SHA-256, installed as `/usr/local/bin/wp`)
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
    * php<version>-fpm, -common, -gd, -mysql (provides mysqli), -cli, -zip, -curl, -mbstring, -bcmath, -xml, -soap,
      -intl, -memcached, -redis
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
  * PHP: `max_input_vars = 10000`, `memory_limit = 256M`, `short_open_tag Off`, `expose_php Off`, strict session
    cookies
  * Apache `mod_remoteip` is enabled on every server but configured only when a reverse proxy is in use. Set
    `RemoteIPHeader` plus `RemoteIPTrustedProxy`/`RemoteIPInternalProxy` in
    `/etc/apache2/custom.d/remoteip-trusted-proxies.conf`; see `docs/remoteip.md` for setup, own proxies and load
    balancers, provider headers and IP-range sources
  * WordPress database tables use a generated random prefix by default (`wp_` or a custom prefix can be entered); the
    chosen prefix is preserved by updates, secret updates, migration and sync/launch
  * ImageMagick 6 (24.04) or 7 (26.04): only the WordPress raster formats are allowed (GIF, JPEG, PNG, WebP, AVIF,
    HEIC/HEIF, ICO, BMP, TIFF); PDF, PostScript, SVG and every delegate, filter and indirect-path coder are denied,
    with resource limits; ImageMagick 7 additionally denies its scripting, URL and video modules
  * Backups are `0600` in a `0700` root directory; the S3 copy runs when `/s3backup` exists (see Backups)
  * Standalone installs resolve the newest `vX.Y.Z` tag over HTTPS and validate its effective-Ubuntu asset tree before running any archive code; unreleased `master` commits are not selected and no checksum is embedded in the launcher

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
    from `templates/24.04/apache2/security.conf.tpl` (inherited on 26.04); on 26.04 it also sets
    `SSLOpenSSLConfCmd Groups X25519MLKEM768:X25519:prime256v1:secp384r1`
  * Request limits from the same security template: `RequestReadTimeout`, `LimitRequestBody` (64 MB), field/line limits
  * Global settings for `/srv/www` come from `templates/24.04/apache2/directory.conf.tpl`: no indexes or includes,
    security headers (HSTS, `X-Content-Type-Options`, `X-Frame-Options`, `Referrer-Policy`, report-only CSP),
    `Access-Control-Allow-Origin` limited to the request host, the Apache bad-bot blocker include (`IncludeOptional`,
    so a missing file does not stop Apache), and `Last-Modified`/`ETag` removed
  * Secrets (`WPCONFIG_ENCKEY`/`WPCONFIG_ENCIV`) are in `/etc/apache2/conf-available/lyquix.conf`, not in `apache2.conf`
  * `mod_remoteip` is enabled but has no provider configured by default. Add a provider's `RemoteIPHeader` and
    origin-facing `RemoteIPTrustedProxy` CIDRs (or `RemoteIPInternalProxy` for local/private proxies and load
    balancers) in `/etc/apache2/custom.d/remoteip-trusted-proxies.conf`; see `docs/remoteip.md` for setup, own
    proxies and load balancers, the provider/header table, and official IP-range sources. Trusted proxy ranges are
    required when setting `RemoteIPHeader`; peers outside them cannot override `REMOTE_ADDR`.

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
`php.ini` is left untouched. Also set: `memory_limit 256M`, `short_open_tag Off`, `expose_php Off`,
`cgi.fix_pathinfo 0`, strict session cookies. PHP's own
session ID generator is used; the deprecated `session.sid_length` and `session.sid_bits_per_character` settings are
not set. OPcache is enabled for PHP-FPM and left at PHP's default off state for the CLI, with timestamp validation
every 2 seconds, so deployed changes are picked up within about 2 seconds without a PHP-FPM restart.

```
output_buffering = Off
max_execution_time = 60
max_input_vars = 10000
memory_limit = 256M
short_open_tag = Off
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
does not spawn cron on page loads. The managed root crontab (rendered from `templates/24.04/cron/root-crontab.tpl`) runs
`/usr/local/sbin/wp-cron.sh` every minute; it reads the same define to select sites and requests `/wp-cron.php`
from system cron instead of waiting for front-end traffic. It parses the enabled Apache virtual hosts (`ServerName`,
`DocumentRoot`, `SetEnv WPCONFIG_ENVNAME`, SSL, one request per resolved document root, TLS vhost
preferred), tokenizes each `wp-config.php` with
`/usr/local/lib/lyquix/wp/wp-cron-detect.php`, and requests `/wp-cron.php` only for sites with an active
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

## Sample install run

This walkthrough follows a complete interactive run on a fresh Ubuntu 24.04 or 26.04 server. The example enables
the PHP Deploy script, WordPress, local MySQL and the Headscale tailnet for SSH:

- WordPress files and WP-Cron: **yes**
- MySQL server on this host: **yes**
- PHP Deploy script: **yes**
- Headscale tailnet for SSH: **yes**

Passwords are shown as `********`: they are not echoed, and every password prompt asks twice (`Repeat password:`).
The tailnet login server, CIDR ranges and shared username below are example values, not defaults; the installer
requires you to enter your own. Invalid answers and mismatched passwords are re-prompted. Package-install output and
other non-interactive stage messages are summarized; exact wording beyond prompts may vary by release.

### Before starting

Have the server domain, the Headscale login server URL, the tailnet IPv4 and IPv6 CIDRs, the shared SSH username,
the Headscale pre-auth key, the public SSH keys allowed to log in, and — because the canonical run enables the
deploy script — the repository URL and branch names ready. Run as root:

```bash
wget https://raw.githubusercontent.com/Lyquix/ubuntu-lamp/refs/heads/master/lamp-ubuntu.sh
sudo bash lamp-ubuntu.sh
```

The launcher checks the Ubuntu release, resolves the newest `vX.Y.Z` tag, downloads and validates that tag's archive,
then starts the versioned installer. The installer asks for confirmation before making system changes and installs the
resolved libraries, templates and utilities from the tag archive before the remaining stages.

### Interactive walkthrough

**Welcome and base system**

```text
********************************************************************************

Lyquix LAMP server setup on Ubuntu 24.04

********************************************************************************

Continue? [Y/n] y
```

Answering `n` exits without changing the server. After confirmation the script creates the root-only
`/root/lamp-setup-XXXXXX/` directory and log, generates the encryption key/IV, creates
`/etc/lyquix/wpcli.env`, sets `vm.swappiness = 10`, and locks the `www-data` password.

```text
HOSTNAME
Pick a hostname that identifies this server.
Hostname: web01

TIME ZONE
Please select the correct time zone. e.g. US > Eastern Time
Please ENTER to continue
```

The time zone opens the normal `dpkg-reconfigure tzdata` screen; select the region and city. The hostname must be
one lowercase DNS label (`a-z`, `0-9`, hyphens). The selected time zone controls cron, backup and certificate
times.

**Software and web tier**

```text
INSTALL AND UPDATE SOFTWARE
Now the script will update Ubuntu and install all the necessary software.
Please ENTER to continue
```

The script updates the package index, upgrades installed packages, then installs the utilities, Apache, PHP and
Certbot one package at a time. Apache and PHP are configured automatically and restarted.

```text
VIRTUAL HOSTS
The script will setup the base virtual hosts configuration. Using the main domain name it will:
 * Setup configuration files for the production site, e.g. example.com with alias www.example.com
 * Setup staging and development environments e.g. stg.example.com and dev.example.com
 * Setup the necessary directories

Please enter the main domain (e.g. example.com, without www): example.com
Use www.example.com as the canonical production hostname? [Y/n] y
Canonical production hostname: www.example.com
Suggested staging domain: stg.example.com
Would you like to keep this as your staging domain? [Y/n] y
Suggested development domain: dev.example.com
Would you like to keep this as your development domain? [Y/n] y
```

The bare domain remains the site directory under `/srv/www/`; the canonical choice controls redirects and generated
`wp-config.php`/`.htaccess` content. Certbot is installed and its renewal cron/log rotation are configured, but
the first certificate is not issued by the installer.

**MySQL and databases**

```text
Install MySQL
Install MySQL server on this host? [Y/n] y
Installing MySQL server and client...
Render memory-aware MySQL configuration to /etc/mysql/mysql.conf.d/zz-lyquix.cnf
Automatic MySQL server restart configuration
Enter NEW password for MySQL root: ********
Repeat password: ********
/root/.my.cnf created successfully
Secure MySQL installation
```

Local MySQL is sized from the host's RAM and PHP-FPM capacity, validated with `mysqld --validate-config`, hardened
like `mysql_secure_installation`, and given root authentication in `/root/.my.cnf` (`0600`). Next:

```text
Setup databases and users

Please set name for databases, users and passwords
Production database name (recommended: use domain without TLD, for mydomain.com use mydomain): example
Production database user (recommended: use same as database name, max 32 characters): example
Production database password: ********
Repeat password: ********

Staging database name (recommended: use domain without TLD followed by _stg, for mydomain.com use mydomain_stg): example_stg
Staging database user (recommended: use same as database name, max 32 characters): example_stg
Staging database password: ********
Repeat password: ********

Development database name (recommended: use domain without TLD followed by _dev, for mydomain.com use mydomain_dev): example_dev
Development database user (recommended: use same as database name, max 32 characters): example_dev
Development database password: ********
Repeat password: ********

Processing environment: production
Create database example, user example and grant privileges...
Processing environment: staging
Create database example_stg, user example_stg and grant privileges...
Processing environment: development
Create database example_dev, user example_dev and grant privileges...
```

Database names and users accept letters, digits and underscores (`_`); users are capped at 32 characters.
Passwords are checked for unsafe characters and encrypted before any generated site file is written.

**WordPress and deploy script**

```text
Configure WordPress files and WP-Cron? [Y/n] y

PHP Deploy script config
Do you want to setup PHP Deploy script? [Y/n] y
Creating /var/www/.ssh directory for www-data user
Creating the deployment key...
Creating a SSH config file...
Enter the git repository address
You may use HTTPS URL like https://github.com/username/reponame.git
or SSH address like git@bitbucket.org:username/reponame.git
Enter git repository address: git@github.com:example/website.git
Enter the production branch name (e.g. master, or main): main
Enter the staging branch name (e.g. staging): staging
Enter the development branch name (e.g. development): development
You must copy this deployment key in your repository settings in GitHub or Bitbucket
ssh-rsa AAAA... www-data@web01
Press Enter when ready to continue...
Cloning the repository to establish SSH keys
Answer Yes when prompted and ignore the permission denied error message
Create /root/lamp-setup-AbCdEf/deploy-config.php file
Download php-git-deploy script...
```

Add the printed public key as a deploy key in GitHub/Bitbucket, then press Enter. If the host key is unknown, answer
`yes` to the SSH prompt. The shallow clone only records host keys; a permission-denied message before the deploy key
is authorized is expected and ignored. WordPress mode generates `wp-secrets.php` and `wp-config.php`; all modes
generate `.htaccess*`, `.htpasswd`, and (in this run) `deploy-config.php`/`deploy.php`. The staging/development
Basic-auth password and deploy webhook URLs are recorded in `credentials.txt`, not printed to the log.

**Security, tailnet, firewall and final stages**

ImageMagick's policy, ModSecurity with OWASP CRS, the WordPress exclusions plugin and the bad-bot blocker are
installed without prompts. Then:

```text
TAILNET AND SSH
Use the Headscale tailnet for SSH? [Y/n] y
Tailscale / Headscale
Headscale login server: https://headscale.example.com
Tailnet hostname for this server [web01]:
Headscale pre-auth key (not echoed): ********
Tailnet IPv4 CIDR: 192.0.2.0/24
Tailnet IPv6 CIDR: 2001:db8::/48
Shared SSH username: ops
Password for ops (used for sudo, not for SSH): ********
Repeat password: ********
Keep SSH key access for the cloud image user 'ubuntu'? [Y/n] y
Paste the public SSH keys allowed to log in as ops, one per line. Finish with an empty line.
Only public keys (e.g. ssh-ed25519 AAAA... name). They replace any existing authorized_keys; nothing is stored in the repository.
Public key: ssh-ed25519 AAAA... laptop
Public key:
Root has no usable password. Set one for Linode Lish / AWS Serial Console (SSH root login stays key-only).
Root password: ********
Repeat password: ********
```

Pressing Enter at a prompt with a bracketed default accepts it. The login server, CIDRs and shared username have
no defaults and cannot be skipped. The `ubuntu` question appears only when the cloud image has that user and the
shared username is not `ubuntu`. The root password question appears only when root has no usable password; it is
for the provider console, not SSH login. Tailscale is installed and joined, the shared user and authorized keys are
created, and sshd is switched to key-only login before the firewall runs.

```text
Setting up firewall rules...
Open UDP 41641 for direct Tailscale connections (otherwise relayed)? [y/N] n

The firewall will close public SSH (port 22); SSH will work only over the tailnet.
From a tailnet laptop, open a NEW terminal and check:
  ssh ops@<tailnet-ip>   then   sudo -i
Also make sure you can open the provider console (Linode Lish, AWS Serial Console, ...) with the root password.
Did tailnet SSH login and sudo work from another machine? [y/N] y
Can you log in through the provider console as root? [y/N] y
```

Open a new terminal from a tailnet machine and test the displayed SSH command and `sudo -i` before answering yes.
Only after both confirmations does the firewall close public SSH. If either answer is no, the firewall is not
applied, public SSH remains unchanged, and the run continues with a warning.

Fail2ban jails, backup log rotation, the managed root crontab and the final status then run without prompts:

```text
The script executing has finished!
Please check the log file /root/lamp-setup-AbCdEf/lamp-ubuntu.log for important information and any errors.
Generated files and credentials are in /root/lamp-setup-AbCdEf (root only).
Copy the files you need for your local environment from /root/lamp-setup-AbCdEf by hand.
```

If anything needed attention, the script repeats those messages under `WARNINGS - the setup finished, but these need
attention:`. After completion, point DNS at the server and issue the first certificate manually with `certbot`;
review `credentials.txt` and copy the generated site files you need from `/root/lamp-setup-*` by hand.

### What changes when you answer no

- **Use `www.example.com` as canonical? → no:** `example.com` is canonical and `www.example.com` redirects to it.
  The site directory and database names stay on the bare domain.
- **Keep staging/development defaults? → no:** the script prompts for a replacement domain and validates it.
- **Install MySQL server on this host? → no:** only `mysql-client` is installed. The script asks for `MySQL host:`,
  `Use MySQL port 3306? [Y/n]` (and a port if no), `MySQL admin user:` and `MySQL admin password:`. `/root/.my.cnf`
  points at the remote server, application accounts are created for `%`, and no local MySQL sizing, hardening,
  service override or weekly MySQL restart cron job is installed. The same database and site prompts still run.
- **Configure WordPress files and WP-Cron? → no:** the script uses the generic non-WordPress `.htaccess`, skips
  `wp-config.php`/`wp-secrets.php`, removes the WP-Cron script and WP-CLI helpers/config, and omits the WordPress
  debug and WP-Cron log rotation and cron entry. It records `CONFIGURE_WORDPRESS=0` in `/etc/lyquix/features.env`;
  `site-setup.sh` follows that choice and `secrets-update.sh` refuses to run.
- **Setup PHP Deploy script? → no:** skips the deploy-key, repository, branch and clone prompts; no
  `deploy-config.php`, `deploy.php` or webhook URLs are generated. The site `.htaccess`, `.htpasswd` and WordPress
  files still follow the other choices.
- **Use the Headscale tailnet for SSH? → no:** public mode. The whole Tailscale/Headscale prompt block, package
  install, shared-user setup, key-only sshd hardening and tailnet firewall confirmation are skipped. The firewall
  accepts SSH (22) from anywhere, fail2ban ignores only loopback, and the script only disables SSH agent/X11
  forwarding. It warns at the end if sshd still allows password, keyboard-interactive or root-password login.
- **Keep SSH key access for `ubuntu`? → no:** only the shared SSH user is allowed (plus key-only root policy).
- **Open UDP 41641 for direct Tailscale connections? → no (default):** Tailscale traffic is relayed through DERP;
  answering yes opens UDP 41641 in the firewall for direct peer connections.
- **Tailnet/console verification answers → no:** the firewall is not applied and public SSH stays unchanged; the
  installer records a warning and continues the remaining stages.
- **Invalid input:** validation errors re-prompt, and a mismatched password repeat starts the password prompt over.

## Additional utilities

The root-run maintenance utilities are installed under `/usr/local/sbin`:

  * `site-setup.sh` — provision another production/staging/development site on an existing server; interactive vhosts,
    databases/users, generated site bundle, Basic auth, site-auth and deploy configuration. See [docs/site-setup.md](docs/site-setup.md).
  * `secrets-update.sh` — rotate generated site secrets/files and optionally database passwords (WordPress only);
    validates the bundle before rotating production, staging and development with per-environment rollback. See [docs/secrets-update.md](docs/secrets-update.md).
  * `file-permissions.sh` — normalize site and log ownership/permissions after deploys or uploads while keeping
    generated config, `.htpasswd` and logs restricted. See [docs/file-permissions.md](docs/file-permissions.md).
  * `site-sync.sh` — launch (upward code + database + file copy) and sync (downward database + file copy)
    between environments on the same server; uses existing vhosts/`wp-secrets.php`/`deploy-config.php`/`/root/.my.cnf`,
    optional `/etc/lyquix/site-sync.env` table/file rules and hooks, production maintenance mode, backups,
    plan/diff preview, CLI `deploy.php` deploys and end-of-run rollback. See [docs/site-sync.md](docs/site-sync.md).
  * `site-update.sh` — check/update an existing server to the newest tagged release; version tag chain and delta
    scripts, dry-run drift report, backups, per-module rollback and optional site bundle copy. See [docs/site-update.md](docs/site-update.md).
  * `site-migrate.sh` — replicate the server onto a new host; source-to-target setup/data copy, optional secret rotation, unmanaged-config report, maintenance cutover and reboot-safe resume. See [docs/site-migrate.md](docs/site-migrate.md).
