# Changelog

Version: 6.0.0

All notable changes to the Lyquix Ubuntu LAMP setup scripts. Versions
1.0.0 through 5.9.0 were assigned retrospectively to existing commits.
6.0.0 is the first versioned baseline with a version marker in every
tracked file.

## 6.0.0 - 2026-12-14

### Added

- Ubuntu 26.04 support alongside Ubuntu 24.04, selected by one release
  profile: PHP 8.3/8.5, MySQL 8.0/8.4, ImageMagick 6/7, Tailscale
  `noble`/`resolute`, and hybrid post-quantum TLS (`X25519MLKEM768`) on
  26.04.
- Security-hardening rewrite: shared shell library, provisioning
  templates, root-run maintenance utilities, standalone fresh-server
  installer that downloads the master asset archive, and an extensive
  test suite.
- Optional WordPress setup, local or external MySQL, public or tailnet
  firewall modes, selected cron features, and maintenance scripts for
  site setup, secrets, permissions, backups, certbot renewal, bad-bot
  blocking and WP-Cron.
- Raster-only ImageMagick policies for ImageMagick 6 and 7: web image
  formats are allowed; PDF, PostScript, SVG, delegates, script modules
  and unsafe paths are denied with resource limits.
- Pinned WP-CLI 3.0.1 installation with SHA-256 verification, `rsync` in
  the package set, opt-in `mod_remoteip` trusted-proxy configuration with
  provider, proxy and load-balancer documentation, random WordPress table prefixes
  preserved across setup/update/migration/sync, and complete rollback of a
  failed update step.
- Version marker in every tracked file, a `VERSION` file, and this
  changelog.

### Changed

- Renamed `lamp-ubuntu24.sh` to `lamp-ubuntu.sh` and the templates to
  role-based names: `secrets.conf.tpl`, `security.conf.tpl`,
  `directory.conf.tpl`, `tuning.conf.tpl` and `zz-lyquix.cnf.tpl`.
- Consolidated Apache secrets, security, `/srv/www` policy and tuning
  into one `0600` `/etc/apache2/conf-available/lyquix.conf`.
- Moved PHP scalar settings to `fpm/conf.d/99-lyquix.ini` and MySQL
  sizing to `mysql.conf.d/zz-lyquix.cnf`.
- Switched to version-independent defaults: `/etc/sysctl.d/99-lyquix.conf`,
  `innodb_redo_log_capacity`, `caching_sha2_password`, `LimitNOFILE=65535`,
  and removal of `E_STRICT` and `session.sid_*` overrides.
- Kept the FPM `www.conf` edit and ModSecurity's managed include order.
- PHP's `short_open_tag` is enforced `Off`; files using `<?` short open tags must
  be converted to `<?php`. Update and migration preflights warn about affected
  PHP files.

### Fixed

- MySQL drop-in now loads after the stock `mysqld.cnf`, so settings such
  as `key_buffer_size` are no longer overridden by distribution values.
- `DirectoryIndex` now resets the inherited stock list so `index.php`
  wins over `index.html`.
- MySQL root authentication explicitly uses `caching_sha2_password`
  instead of leaving the package's `auth_socket` plugin in place.

## 5.9.0 - 2026-11-24

### Added

- Per-server environment file support in `daily-backup.sh`.
- Log rotation for daily backup and certbot renewal logs.

### Fixed

- Certbot chain validation and stale certificate discovery.
- Certbot renewal command typos and update handling.
- Backup resilience: structured run logging, isolated stage failures,
  verification, and safe lock handling.

## 5.8.0 - 2026-08-11

### Added

- WP-CLI support with the encrypted `wp-secrets` setup.
- Per-environment `.htaccess` files, 404 handling, and redirects.
- UTF-8 (`utf8mb4`) database charset.

### Fixed

- Certbot renewal typos and command handling.

## 5.7.0 - 2026-05-21

### Added

- SSH hardening.
- New `certbot-renew.sh` with updated crontab and log rotation.
- Daily backup script moved to `/usr/local/sbin`.

### Fixed

- Missing bad-bot blocker in cron.
- Daily backup ownership and scheduling comments.

## 5.6.0 - 2026-03-27

### Added

- Standalone `daily-backup.sh` consolidating backup and external backup
  logic.
- More robust bad-bot blocker script and stronger bot/spammer blocking.

### Fixed

- Backup ownership, schedule comments, and cron entries.

## 5.5.0 - 2025-10-01

### Added

- `goaccess`.
- Apache and PHP-FPM memory sizing improvements.
- `MaxConnectionsPerChild` limit.
- CORS headers and Content Security Policy security improvements.

### Fixed

- WordPress debug log rotation.
- `Expires` directive placement inside directory configuration.
- WP-CLI forced to the `local` environment for bootstrapped scripts.

## 5.4.0 - 2025-05-09

### Changed

- Removed Ubuntu 20.04 and 22.04 installer scripts.
- Prevented WordPress core auto-updates.

### Fixed

- `.htaccess` handling.
- `file-permissions.sh` improvements.

## 5.3.0 - 2025-04-01

### Added

- `secrets-update.sh` to regenerate or create site secrets.
- Timestamped generated site files under `/srv/www`.
- Local `.htaccess` fallback for missing `/wp-content/uploads` files.
- `.test` domain support and WordPress environment fallback.

### Fixed

- `site-setup.sh` behavior for existing sites and missing encryption
  material.
- Missing `$domain` in generated `wp-secrets`.
- `WPCONFIG_ENVNAME` fallback.

## 5.2.0 - 2024-11-21

### Added

- Redis server and PHP Redis extension.
- Improved security headers.

### Changed

- Disabled `mpm_prefork`.
- Removed `mod_pagespeed`.

### Fixed

- `.htaccess` and `.htpasswd` names had leading dots removed to prevent
  unintended activation under `/srv/www`.
- Deployment key display and RSA key output.
- `gitaddr` `@`-escaping.
- PHP Redis package fix and revert.
- Decrypted string trimming.
- htpasswd copy destination.

## 5.1.0 - 2024-06-14

### Added

- Automatic `deploy-config.php` generation and `deploy.php` download.
- Installer log file.
- `site-setup.sh` (renamed from `addsite.sh`) with staging/development
  domains and generated site files.
- `file-permissions.sh`.
- Ubuntu 20.04 installer brought up to date with 22.04/24.04.

### Removed

- Ubuntu 16.04 and 18.04 installer scripts.

### Fixed

- htpasswd user/domain handling.
- Local database host and `wp-config` variable name.
- `ENV:` prefix in `.htaccess`.
- Correcting indentation and code style.
- apt-get install commands.

## 5.0.1 - 2024-06-04

### Fixed

- Domain name handling when generating the htpasswd user.

## 5.0.0 - 2024-06-04

### Added

- Ubuntu 24.04 installer.
- Encrypted secrets, staging environment, and automatic generation of
  `wp-config.php`, `wp-secrets.php`, `.htaccess`, `.htpasswd` and
  `deploy-config.php`.

## 4.1.1 - 2024-04-22

### Fixed

- Disabled the default Apache documentation configuration.
- Ensured MySQL restarts automatically.
- Used `*` instead of a fixed IP in VirtualHost definitions.

## 4.1.0 - 2023-10-31

### Added

- Ubuntu 22.04 script updates.
- Swappiness tuning, MPM event with PHP-FPM, and HTTP/2.
- `mysqltuner`.

### Fixed

- Prevented scripts from prompting about service restarts.
- Allowed `OPTIONS` requests.
- Disabled default Apache server signature/token configuration.
- Increased static-file browser caching from 30 days to one year.

## 4.0.0 - 2023-01-30

### Added

- Ubuntu 22.04 installer script.

### Fixed

- Ubuntu 16.04, 18.04 and 20.04 script updates from the same release.

## 3.1.2 - 2022-08-15

### Fixed

- `mysql_secure_installation` handling for Ubuntu 20.04.

## 3.1.1 - 2021-06-03

### Fixed

- Certbot installation process for Ubuntu 20.04.
- SSL v2/v3 disabling line.

## 3.1.0 - 2021-04-30

### Added

- `addsite.sh` script for adding new sites.

### Changed

- README updated for multi-release support.

## 3.0.0 - 2021-04-30

### Added

- Ubuntu 20.04 installer script.

## 2.0.0 - 2021-04-30

### Added

- Ubuntu 16.04 installer script.

## 1.2.0 - 2021-04-13

### Added

- Composer installation.
- `mytop`.
- TLS 1.2 and 1.3 only.

### Fixed

- Composer installation switched to apt-get.

## 1.1.0 - 2020-12-15

### Added

- Weekly service restarts and monthly server restarts.
- Certbot installation and renewal cron.
- PHP 7.2 `mysqli` package.

### Fixed

- Multiline `sed` commands.
- Ubuntu 18.04 script updates and cleanup.
- README updates.

## 1.0.1 - 2020-02-26

### Fixed

- Install each package separately to avoid missing PHP packages.
- Node.js installation command.

## 1.0.0 - 2020-02-25

### Added

- Initial Ubuntu 18.04 LAMP installer and README.
