# Site migrate

Version: 6.0.0

`site-migrate.sh` is an additional utility installed in `/usr/local/sbin`.

`site-migrate.sh` replicates an existing Lyquix Ubuntu LAMP server onto a freshly provisioned replacement server. It
starts on the old (source) server, prints a one-time command to run on the bare new (target) server, copies the
standard setup, site data, databases, logs, TLS material and backups, optionally rotates generated secrets, and guides
the manual cutover. It takes no arguments and runs interactively as root. Only standard Lyquix Ubuntu LAMP servers are
supported: extra packages, services, configurations and OS changes are reported for manual handling, not migrated.

```bash
# On the old (source) server:
sudo site-migrate.sh

# On the bare new (target) server as root, using the command printed by the source:
curl -fsSL https://raw.githubusercontent.com/Lyquix/ubuntu-lamp/<tag>/lamp-ubuntu.sh -o /root/lamp-ubuntu.sh
bash /root/lamp-ubuntu.sh --migrate '<base64-manifest>'
```

The printed command downloads the `lamp-ubuntu.sh` for the source's installed release tag. The manifest is a
single-line base64 argument containing the temporary transfer address, port, user, one-time password and host-key
fingerprint; it is transport encoding, not secrecy, and the source never logs or echoes its decoded contents.
`lamp-ubuntu.sh --migrate <manifest>` is the migration mode; running `lamp-ubuntu.sh` without arguments remains the
normal fresh install. Unknown launcher arguments are rejected. Both entry points detect an interrupted migration
session on their own and resume without special flags or session IDs.

## Requirements

- **Source server:** root access, root-run; installed from a tagged release and matching the current setup shape, with
  a valid `/etc/lyquix/setup.env`. Preflight verifies `setup.env`, checks the newest valid release tag and the update
  dry-run/drift check, and, when updates or configuration drift are pending, runs `/usr/local/sbin/site-update.sh`
  interactively (with its normal prompts and confirmations). If the update fails or is aborted, migration stops before
  taking its lock, entering maintenance or creating a transfer session. `rsync` must be installed
  (`apt-get install rsync`).
- **Network:** the source needs a public IP address or a full host name that the new server can reach, and the
  firewall of its hosting provider must allow inbound TCP ports **41000-41999**: migration opens the first free port in
  that range on the server itself, but cannot change the provider's firewall.
- **Hostname:** the source hostname must be a single lowercase label (`web1`, not `web1.example.com`).
- **Target server:** root access; a freshly provisioned bare Ubuntu release supported by the installer and at least as
  new as the source. Preflight refuses a host that already has `/etc/lyquix/setup.env` or existing site data, checks
  the Ubuntu release, validates the manifest and host-key fingerprint, and confirms the transfer before changing the
  host. Supported target release pairs follow the installer profiles (Ubuntu 24.04 and 26.04; a newer target gets its
  own PHP/MySQL release profile). `rsync` is installed during provisioning.
- There is no unattended mode. Only unavoidable inputs and confirmations are prompted: supported-scenario and start
  confirmation (including the maintenance notice), acknowledgement of databases that are not migrated, the single
  secret-rotation question, confirmation of the source address and port, unmanaged-report review (including PHP
  short-open-tag warnings), interactive `site-update.sh` prompts
  when needed, target preflight confirmation, tailnet pre-auth key and the existing tailnet/console verification gate
  when the source uses the tailnet, the pre-cutover maintenance-disable confirmation, and cutover confirmations.
- Migration is serialized: it refuses to run while a `site-sync.sh`, `site-update.sh` or another migration operation
  is active, and those operations refuse while a migration lock is held.

## Checks before anything changes

The source runs these before the start confirmation, so a problem stops the migration while the sites are still in
service and without leaving a session behind:

- **Configuration:** the server is discovered read-only and its configuration goes through the same validation the
  target uses: hostname, timezone, domains, database and deploy settings, tailnet settings, SSL virtual hosts and
  secrets. Every site needs its production, staging and development environments.
- **Databases (local MySQL):** every database that is not a MySQL system schema and is not used by a discovered
  WordPress site is listed in the report and again at the start confirmation. This includes the databases the
  installer created for sites without WordPress. **They and their MySQL accounts are not migrated.** Migration only
  continues after a separate confirmation, default **no**; copy them by hand before retiring the old server. It also
  stops if the databases cannot be listed or a site uses one that does not exist.
- **Disk space:** the session filesystem (`/var/lib/lyquix`) must hold two database dumps, 10% extra and a 256 MB
  margin. Dump sizes are estimated from the table sizes MySQL reports. External MySQL needs no space for dumps.

The target validates the received configuration again before its own confirmation, and checks that its filesystems can
hold the copied files, backups, dumps and databases, with 10% extra and a 2 GB margin on each. `MIGRATE_DISK_MARGIN_KB`
overrides the margin on either server.

**Source address.** The address comes from the cloud metadata service (including AWS with IMDSv2) or else from a public
address on a network interface. Private, loopback, link-local and carrier-grade NAT addresses are never used; without
a public one you are asked for it. The address and port are shown for confirmation before maintenance starts;
answering no changes nothing. To choose the address yourself, run
`sudo MIGRATE_PUBLIC_ADDR=<address> site-migrate.sh`.

## What is copied

File transfer is rsync over the restricted temporary SSH connection through the source gateway, preserving ownership,
modes, symlinks and hard links. The target makes an initial copy of everything listed below. After the source is
quiescent in maintenance, only three things are refreshed in a final delta: local MySQL databases, `/srv/www`, and
`/var/backups/lyquix`. Everything else is copied once during the initial copy; later source changes to those files
(for example new certificates or new `/var/log/lyquix` entries) are not carried over.

Copied in the initial copy and refreshed in the final delta:

- `/srv/www` site trees: `public_html` (including uploads/content), other files at each site root, and site `logs/`
  (normalized to `www-data:adm 0750`/`0640`). The managed files that are generated for a site are excluded at their
  exact location and rendered separately; your own files with the same names elsewhere, such as
  `public_html/private/.htpasswd`, are copied.
- `/var/backups/lyquix` old file/database backups, excluding the `site-sync/` and `update/` snapshot subdirectories.
- **Local MySQL:** a consistent logical `mysqldump` (routines, triggers, events; utf8mb4/blob safe) is pulled as an
  initial copy and imported after target provisioning, then replaced by a final dump/import immediately before
  cutover. Dumps and imports use root credentials and are stored only in root-only session/setup directories. In
  external MySQL mode neither copy dumps or imports databases.

Copied once during the initial copy:

- `/etc/lyquix/site-sync.env`, `/root/lyquix` hooks/scripts, and `/etc/daily-backup.env` (copied raw; their values
  are unchanged).
- `/etc/letsencrypt` certificates, keys, accounts and renewal configuration, plus enabled Certbot
  `*-le-ssl.conf` virtual hosts and their `sites-enabled` symlinks (validated with Apache).
- `/etc/ssh/ssh_host_*` host keys, preserving the server's SSH host identity and clients' `known_hosts` trust.
  SSH is checked and reloaded on the target right after the copy, so it presents these keys before cutover.
- `/var/log/lyquix` logs.
- The deploy script's SSH files in `~www-data/.ssh`: `php-git-deploy_key`, `php-git-deploy_key.pub`, `config` and
  `known_hosts`. If deploys are enabled and there is no key, both servers warn: deploys from private SSH repositories
  then need a new key on the new server, while HTTPS repositories are not affected.

A file that disappears while it is being copied causes one retry. If it happens again, the initial copy continues with
a warning and the final copy fails.

Hostname and timezone are read from the source and configured on the target. Root, operator/shared SSH access and
tailnet facts are discovered from the source: root/shared-user password hashes, operator and extra SSH keys, tailnet
login server/CIDRs/shared user are recreated on the target. SSH host keys are copied; tailnet setup still requires the
existing new-terminal/console verification gate, and prompts for a fresh Headscale pre-auth key when needed. If the
tailnet rejects the old hostname while its node is still online, the target registers temporarily as
`<hostname>-migrate` and prints the rename step after old-node removal.

`/root/.my.cnf` is read on the source for MySQL admin connection discovery; the target writes its own file with the
same local root or external admin credentials. Application database passwords follow the rotation choice.

## What is recreated or generated

These are rebuilt on the target from discovered values, setup choices and host sizing rather than copied raw:

- `/etc/lyquix` setup/runtime files (`setup.env`, `features.env`, `tailnet.env`, `wpcli.env`, `maintenance.html`,
  `site-auth/*.env`) and the managed root crontab block.
- Apache, PHP, MySQL, ModSecurity, fail2ban, sshd, firewall/iptables, sysctl and logrotate configuration from the
  shared setup modules, including the managed base virtual hosts and maintenance configuration. Source SSH host keys
  are restored; the main `sshd_config` and drop-ins are regenerated.
- Installed libraries, templates, scripts and commands (`/usr/local/lib/lyquix`, `/usr/local/sbin`, and pinned
  WP-CLI at `/usr/local/bin/wp`) from the resolved release archive.
- Managed site files: `wp-config.php` (preserving each site's discovered custom `$table_prefix`), `wp-secrets.php`,
  `.htaccess*`, `deploy-config.php`, `deploy.php`, `.htpasswd` and `/etc/lyquix/site-auth/<domain>.env`, rendered with
  the copied or rotated values. Secret-bearing files are
  installed live into each site's `public_html`/site root with safe ownership and modes, and a copy is also written
  into the target's root-only `/root/lamp-setup-*` setup directory.

**Update your site repositories.** After migration (and especially when secrets were rotated), update and commit the
regenerated secret-bearing site files (`wp-config.php`, `wp-secrets.php`, `.htaccess*`, deploy files) in each site
repository before the next deploy; otherwise a deploy can overwrite them with stale values. The migration summary
repeats this reminder.

## What is not migrated

- Unmanaged packages, services, custom configs and ad-hoc OS changes. They are listed in the read-only,
  secret-redacted **Unmanaged configuration report**, not copied or reconciled.
- `/var/backups/lyquix/site-sync/**` and `/var/backups/lyquix/update/**` snapshots.
- `/var/lib/lyquix/site-sync/**` and `/var/lib/lyquix/site-update/**` state and locks.
- `/root/lamp-setup-*` run directories (the source copies remain on the old server).
- Root crontab entries outside the managed block, custom `/etc/cron.d` jobs, custom systemd units/timers, unrelated
  user accounts and MySQL databases/users not linked to a discovered WordPress site (listed and acknowledged at the
  start, see above).
- System logs outside `/var/log/lyquix` and `/srv/www/*/logs` (for example `/var/log/apache2`, auth and syslog).
- Unmanaged Apache vhosts/sites and custom modules/configs; only discovered standard sites are recreated.

## External MySQL

When the source uses external MySQL (`MYSQL_MODE=external`), database contents stay on the external server: no dump,
no import and no database-password rotation occur. The target configures the same external host, port and admin
credentials in `/root/.my.cnf` and the application connection settings, prints a clear notice that the database stays
external and its passwords are not rotated, and verifies connectivity with read-only checks. No application requests
or writes are made against the shared database before cutover. File data, configuration and other paths still move
normally.

External MySQL never blocks the migration. If the database server does not accept connections from the new server yet,
the target still writes the configuration and shows a warning during provisioning, again before cutover and in the
summary. Allow the new server's address on the database server and in its firewall before cutover.

## Secret rotation

After the start confirmation, migration asks one question, default **no**:
`Rotate the encryption key, salts, DB/deploy/Basic-auth secrets? [y/N]`.

- **No rotation:** the source encryption key/IV, WordPress salts, database passwords, deploy tokens and Basic-auth
  credentials are reused to render the target site files.
- **Rotation:** the target generates a fresh encryption key/IV, fresh WordPress salts, fresh local MySQL database
  passwords, fresh deploy tokens and fresh Basic-auth passwords. External MySQL database passwords are never rotated.
  SSH keys, OS password hashes and tailnet facts are preserved either way. The old server is left untouched.

## Unmanaged configuration report

Before creating temporary access, the source runs a read-only, best-effort discovery pass and writes a root-only
secret-redacted **Unmanaged configuration report** to
`/var/lib/lyquix/site-migrate/<session>/report.txt`, printing its path. It detects and lists extra installed packages
(excluding the fresh-server baseline and lamp-required packages/dependencies), extra enabled Apache modules/confs and
vhosts, extra PHP modules/confs, extra files and lines in MySQL, ModSecurity, fail2ban, sshd and firewall
configuration, non-managed cron/systemd entries and other unexpected local files/scripts under standard locations, and
local databases that are not migrated.
Secret-bearing values are redacted. The report does not change the source and its items are not copied; review it and
move anything needed manually before confirming the supported-scenario start prompt.

## Maintenance and cutover

- On start confirmation, the source enters production maintenance immediately (using the existing
  `/etc/apache2/conf-available/maintenance.conf` mechanism) and keeps it active until cutover is verified or the run is
  aborted. Staging and development are not covered by the maintenance config. A custom production SSL vhost missing the
  maintenance include is warned about and reported.
- The target enables production maintenance as its initial state before any site vhost can serve, stays in maintenance
  during provisioning, initial/final copy and database import, and disables maintenance only after all setup/copying
  is complete and the operator confirms. On confirmation it validates Apache, reloads, and the target serves the
  normal site.
- Before cutover the target checks, and stops on any failure:
  - the Apache configuration, with the ModSecurity module loaded and the SSL module when SSL virtual hosts exist;
  - the PHP-FPM, SSH (`sshd -t`) and fail2ban configuration;
  - that Apache, PHP-FPM, fail2ban and local MySQL are running, and that local MySQL accepts connections;
  - that saved IPv4 and IPv6 firewall rules exist;
  - with local MySQL, that every production site answers locally with the maintenance page (status 503) over HTTP, and
    over HTTPS if it has a Certbot virtual host.

  With external MySQL no request is sent to the sites, and a failed connection check is a warning.
- Cutover is manual — migration never swaps provider IP addresses or updates DNS APIs. Both terminals print the
  instructions: swap the provider IP and/or update the DNS A/AAAA records to the new server, restart/reboot the
  servers if required by the provider, and verify that the new server serves the normal site while the old server
  shows maintenance.
- After the operator confirms on the new server, the target reports cutover verification and finalizes: it enables
  its held scheduled work (managed crontab, WP-Cron, daily backup, Certbot renewal), writes `/etc/lyquix/setup.env`,
  cleans temporary credentials/state and prints the completion summary. The source waits for that verification and
  finalizes automatically with no prompt in a normal run: it removes maintenance (restoring its normal service),
  idempotently cleans up its temporary user, sshd, sudoers, firewall and session files, and prints the completion
  summary. If the target cannot reach the source (for example after a restart), run `sudo site-migrate.sh` on the old
  server; it detects the cutover-phase session, asks you to confirm that the new server serves the normal site while
  the old server shows maintenance, and then completes cleanup.
- The old server remains intact as a stale-data rollback point. Writes made on the new server after cutover are not on
  the old server; point traffic back only with that in mind. A failure or abort before cutover leaves source site data
  and databases untouched; the source exits maintenance and cleans temporary access, the new server remains in
  maintenance if not yet live and should be discarded/rebuilt rather than reused as a partially configured host.
- When either server fails or is stopped before cutover, it tells the other one. The source restores service first and
  keeps the temporary access open for about 10 seconds (`MIGRATE_TERMINAL_GRACE_SECONDS`) so the target can read the
  outcome. While waiting for the source, the target stops after 5 failed connections in a row
  (`MIGRATE_REMOTE_FAILURE_LIMIT`) and shows the last SSH error.

## Temporary access and security

- Session state under `/var/lib/lyquix/site-migrate/<session>/` on both servers is root-only (`0700` directories,
  `0600` files); the target also creates a root-only `/root/lamp-setup-*` directory for provisioning output, the
  generated bundle/log and the temporary manifest copy (never logged).
- Temporary source access uses a single-use random user, password and ephemeral SSH host key, a dedicated sshd
  instance/config on a port between 41000 and 41999 (the main `/etc/ssh/sshd_config` is untouched), a narrow
  temporary sudoers rule for the gateway command and a temporary firewall rule. On the first authenticated connection the gateway records the
  observed target IP and narrows the firewall rule to that IP before transfer starts. The gateway is a
  restricted token-authenticated forced-command protocol: only control-state reads/writes, config/payload retrieval and
  allowlisted read-only rsync-sender requests are accepted, with no shell, port forwarding, TTY or writes to source
  data.
- Secrets never appear in logs, terminal output, diffs, process arguments or repository files; payload, manifest and
  state are parsed as strict data and never sourced or evaluated. Source data is read-only except session/state files,
  maintenance toggling and lock state. Cleanup removes the temporary user, sshd process/config, sudoers rule, firewall
  rule, ephemeral key material and transfer spool files.

## Reboot and resume

No manifest, temporary SSH endpoint or session ID is needed to resume a cutover-phase session, and there are no
special `--resume` or session flags. After a reboot or interruption, run the normal no-argument command on the server
you are recovering:

- source: `sudo site-migrate.sh`;
- target: `sudo bash lamp-ubuntu.sh` (or `lamp-ubuntu.sh` from its downloaded location).

The command detects the persisted cutover-phase session and prints its summary. The source asks whether the new server
is serving the normal site while this server shows maintenance and offers to continue cleanup; if you answer no, it
offers to abort the migration and restore the old server (if traffic was already switched, point it back; writes made
on the new server are not on the old one). On confirmation it removes maintenance, cleans recorded temporary resources
and finalizes. On the target, if maintenance is still active it first asks you to confirm disabling maintenance, prints
the cutover instructions, and then asks whether the new server is serving normal traffic while the old server shows
maintenance; if maintenance is already disabled it asks that serving confirmation directly before finalizing. The
target ensures maintenance is disabled, enables held scheduled work, cleans temporary credentials/state and writes
`setup.env`. Both finalize idempotently and are safe to rerun after another interruption. A pre-cutover interruption is
detected as well: the source offers to clean up the session and restore service, and the target offers to remove the
persisted state (the partially configured server must be discarded or rebuilt before migrating again). Declining a
resume prompt exits without starting new work and leaves the session available for later. If several source sessions
are active, `site-migrate.sh` stops with an error and changes nothing.

## Limitations

- Requires the source server to already match the current setup release shape; run `site-update.sh` first if it does
  not. The source's Ubuntu release is not upgraded in place — the target may be the same or a newer supported release.
- Setup choices (WordPress, local/external MySQL, deploy script, tailnet) are replicated, not re-asked; only generated
  secret rotation is selectable.
- A failed or aborted pre-cutover target is not resumable; provision a fresh target and start a new migration. Only
  cutover-phase sessions resume.
- Custom packages, services, configs, OS changes, extra vhosts and other unmanaged items are not copied; handle them
  manually from the unmanaged configuration report.
- Provider IP swaps, DNS changes, restarts/reboots and final traffic cutover remain manual operations.

See also: `site-update.sh`, `site-sync.sh`, `site-setup.sh`, `secrets-update.sh` and `file-permissions.sh`.
