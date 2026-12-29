# Site update

Version: 6.0.0

`site-update.sh` is an additional utility installed in `/usr/local/sbin`.

`site-update.sh` updates an existing server installed from a tag release to the newest `vX.Y.Z` release
without rotating secrets or touching site content, uploads or databases. It is root only.

```bash
sudo site-update.sh --dry-run   # report only; no prompts and no changes
sudo site-update.sh             # interactive apply
```

`-h`/`--help` prints usage. There is no unattended mode.

**Tag chain.** The updater requires a valid `/etc/lyquix/setup.env`, discovers valid `vX.Y.Z` release tags, refuses to
downgrade, and builds the ascending chain of versions newer than `SETUP_VERSION` through the newest tag. If
`SETUP_VERSION` already equals the newest tag, it runs only the convergence/drift-repair pass and no version deltas.
For each step it downloads that tag's archive over HTTPS into a private `0700` temporary directory, validates the
archive root and effective-Ubuntu asset tree, and runs the `site-update.sh` from that archive. Libraries, templates,
shared modules and version delta scripts always come from the verified tag archive, not from drifted installed files.
Every archive in the chain must ship `update/converge.sh` (the convergence pass with the lock, confirmation, backups and
rollback); an archive without it is reported by `--dry-run` but refused on apply, before any of its version delta runs.

**Version delta scripts.** Each release may ship `updates/<version>/update.sh` for one-time structural changes that
declarative convergence cannot express (file moves/removals, layout or value conversions). It is run from the tag
archive with `--check` and then `--apply`; `--check` is read-only and must be idempotent. After the delta, the shared
convergence modules run in order: assets, system, Apache, PHP, WP-CLI, MySQL, ModSecurity, security, cron and sites.
`SETUP_VERSION` is written only after all steps for that version succeed, so a failed run stops and the next
invocation resumes at the last completed version. No delta script is present in 6.0.0.

**Dry run.** `--dry-run` makes no changes, creates no setup or backup directories, runs no apt or service commands and
asks no questions. It reports the target tag and version chain, missing required packages, installed asset differences
(content, mode and owner), server configuration diffs and extra lines, paired Certbot SSL vhost differences,
short-open-tag PHP warnings, and generated site bundle differences against the live files.

**Apply.** A normal interactive run:

1. Acquires the per-server lock (`/var/lib/lyquix/site-update/lock`) and refuses to run while a `site-sync.sh`
   operation or lock is active.
2. Asks once, default **no** (nothing has been changed yet; run `site-update.sh --dry-run` first to preview the
   plan): `Apply the update and run apt-get update and apt-get upgrade now? [y/N]`. On yes it runs
   `apt-get update` and `apt-get upgrade` once for the whole invocation (version re-execs skip it), then installs any
   missing required packages for the saved install profile. Declining cancels the update before any package or
   configuration changes.
3. Creates a root-only setup/log directory `/root/lamp-setup-*` (`site-update.log`) and a per-session backup under
   `/var/backups/lyquix/update/<session>/` (`0700` directories, `0600` manifest) before replacing files. Backups keep
   the original bytes, mode and owner of each replaced file.
4. Applies assets and each module with per-module checkpoints and a complete rollback on failure: when any module
   fails, every file, asset/template, Apache/PHP/MySQL/ModSecurity configuration, firewall rule, fail2ban/sshd file,
   crontab and WP-CLI binary changed by this update step is restored, and the affected services are re-validated and
   reloaded where possible. An earlier version step in a multi-version chain stays applied. Managed files go through
   the engine's atomic write and backup; the firewall, ModSecurity CRS and crontab use runtime snapshots. Configuration
   is validated before reload/restart (`apache2ctl configtest`, `php-fpm -t`, `mysqld --validate-config`, `sshd -t`,
   `fail2ban-client -t` where applicable); only changed services are reloaded/restarted, and a MySQL restart warns
   about brief downtime. The firewall is compared first and re-applied only when the saved or live rules differ from the desired
   rules; an existing UDP 41641 (direct Tailscale) choice is read back from the rules, so an unchanged firewall asks
   nothing and does not flush fail2ban bans. When a re-apply is needed, tailnet mode asks the usual two lockout
   confirmations and fail2ban is restarted afterwards. The ModSecurity engine of staging/development
   (`lyquix-nonprod.conf`: `On`, `DetectionOnly` or `Off`) keeps its current value. Existing secret plaintexts/ciphertexts are preserved when unchanged; update never rotates
   encryption keys, database passwords, WordPress salts, deploy tokens or Basic-auth values.
5. Renders the site bundle and offers the optional copy (below), then prints a secret-free summary with the setup,
   log and backup paths, warnings and manual follow-ups.

**Configuration merge and extra lines.** Template-managed server configs are rendered from the target archive and merged
line-by-line: template-owned lines are updated with resolved values (Apache `<VirtualHost>` blocks are matched and
merged per block/context; INI `[section]` headers and logrotate `{ }` stanzas are contexts too, so an extra line stays
in the section or stanza where it was; self-closing XML elements such as the ImageMagick `<policy ... />` lines are
ordinary lines), while live lines not in the template are reported as extras. In apply mode, any file with unexpected
extra lines requires an explicit `keep` or `discard` answer (no default; EOF aborts before writing). `keep` preserves
the extra lines in place; `discard` removes only the extra lines and extra blocks, leaving the template's own blocks
intact. Template merging applies to the Apache `lyquix.conf` and vhosts, `zz-lyquix.cnf`, the ModSecurity
`lyquix.conf`/`security2.conf`/non-production override, the logrotate files, fail2ban `jail.local` and the ImageMagick
`policy.xml`. Other managed files (the PHP `conf.d/99-lyquix.ini`, FPM pool and OPcache ini, `sshd_config`, systemd
overrides, sysctl) are replaced whole from the template after a diff and backup; `php.ini` itself is never touched.

**Certbot `*-le-ssl.conf` vhosts.** Enabled Certbot SSL vhosts are treated as derived mirrors of their managed base
vhost, paired by filename prefix or matching `ServerName`/`ServerAlias`, `DocumentRoot` and `WPCONFIG_ENVNAME`. The
template-owned lines (`ServerName`, `ServerAlias`, `DocumentRoot`, `ErrorLog`, `CustomLog`,
`SetEnv WPCONFIG_ENVNAME`, production `SetEnvIf Request_URI "^" WPCONFIG_ENVNAME=production`,
`WPCONFIG_CANONICAL_HOST` and the production maintenance include) are mirrored
into the SSL `*:443` block from the current rendered base vhost. These Certbot-owned lines are trusted extras and
preserved without prompting: `SSLCertificateFile`/`SSLCertificateChainFile`/`SSLCertificateKeyFile`, `Include`
of `/etc/letsencrypt/` files or `options-ssl-apache.conf`, `SSLProtocol`/`SSLCipherSuite`/`SSLHonorCipherOrder`/
`SSLSessionTickets`/`SSLOpenSSLConfCmd`, `RewriteEngine`/`RewriteCond`/`RewriteRule`, and the `<IfModule mod_ssl.c>`
wrapper. Any other line in an SSL vhost is reported and needs a keep/discard answer. Unpaired custom/vanity SSL
vhosts are left untouched (production ones missing the maintenance include are reported). Update never runs `certbot`
or modifies certificates or renewal configs; Apache is validated and reloaded only when a vhost changed.

**Site bundle and live files.** Generated site files (`wp-config.php`, preserving each site's existing custom
`$table_prefix`; `wp-secrets.php`, `.htaccess*`, `deploy-config.php`, `deploy.php`, `.htpasswd` and paired
`/etc/lyquix/site-auth/<domain>.env`) are rendered per site
group into the root-only `/root/lamp-setup-*` setup directory (`0600`) and compared against the live files. Nothing in
`/srv/www/*/public_html`, site-root `.htpasswd` or `/etc/lyquix/site-auth` is written automatically during update.
After convergence the updater asks once, default **no**: `Copy the generated site bundle to the live sites? [y/N]`. On
yes it installs the bundle using the installer's safe modes/ownership and backs up replaced site files under the
bundle's `previous/` directory. You must review the regenerated server config and site bundle files and commit the
intended changes to the corresponding site repositories yourself; update never commits to or edits repositories.
Uploads, content and databases are never touched.
