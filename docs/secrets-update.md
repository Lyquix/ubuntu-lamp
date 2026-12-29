# Secrets update

Version: 6.0.0

`secrets-update.sh` is an additional utility installed in `/usr/local/sbin`.

`secrets-update.sh` regenerates the full generated site bundle for existing WordPress sites and
optionally rotates the MySQL database passwords and installs the new files. It takes no
command-line options, runs interactively as root, and always covers all three environments
(`production`, `staging`, `development`); it cannot be limited to one environment.

The server must have been installed with WordPress enabled. When `/etc/lyquix/features.env`
records `CONFIGURE_WORDPRESS=0`, the script stops before any change because there is no
`wp-secrets.php` to rotate. A missing file means WordPress is enabled.

```bash
sudo secrets-update.sh
```

## Prompts and inputs

- Confirmation to continue.
- Main domain and staging/development domains; the existing canonical production hostname is
  detected and offered for confirmation.
- Database name, user and password for each environment. Database users must be distinct across
  environments so rollback can address each account independently.
- Whether to update the database passwords and install the new files (default yes).
- Git repository URL and the branch used by each environment.
- Encryption key/IV from `/etc/apache2/conf-available/lyquix.conf`, or manual entry if the include
  is missing. The encryption key/IV are never rotated; existing `wp-secrets.php` files must remain
  decryptable.

`/root/.my.cnf` supplies MySQL root access and determines local versus external MySQL mode. Local
servers use `localhost` accounts; external servers use the recorded host/port and accounts host
`%` (the remote server is not restarted).

## Generated bundle and validation

A new root-only `/root/lamp-setup-*` directory (`0700`) is created with `secrets-update.log`,
`credentials.txt`, `previous/` backups, and the complete bundle:

- `wp-config.php` (preserving the existing `$table_prefix` from the live site), `wp-secrets.php`,
  `.htaccess*` files;
- `deploy-config.php`, `deploy.php`, and `.htpasswd`;
- paired `/etc/lyquix/site-auth/<staging|development domain>.env` files.

The bundle is validated before MySQL is touched: every generated file must be a regular `0600`
non-empty file, the PHP files are linted with `php -l`, the generated `$table_prefix` must match
the existing live site, and encrypted database values are decrypted back to the entered plaintext. WordPress salts are fetched fresh on every run, so
existing WordPress logins are invalidated; deploy tokens and Basic-auth credentials are regenerated
too. Secrets never appear on command lines or in the log.

`/etc/lyquix/site-auth/<domain>.env` is always rewritten by generation, even when the operator
declines rotation, because `wp-cron.sh` reads it. If rotation is declined, the database passwords
and live site files are left untouched; the validated bundle is left in the setup directory for
manual copying.

## Rotation and rollback

When rotation is accepted, the script first reads and decrypts each live site's current
`DB_USER`/`DB_PASSWORD` and verifies that each site uses the database user entered for this run.
It then processes environments in the fixed order production → staging → development. For each
environment it changes the MySQL user password and installs the new files (`root:www-data` `0440`
under `public_html`, `.htpasswd` `0640` in the site root).

If installing the new files fails for an environment, that environment's previous files are
restored and its old database password is put back; environments already rotated remain on the new
values, and later environments are not attempted. The failure report lists rotated, failed, and
not-attempted environments; an incomplete rollback is reported as CRITICAL with the backup
directory. Previous files are retained under the root-only setup directory.

See also: `site-setup.sh` (provision a site), `site-update.sh` (align server configuration),
`file-permissions.sh` (normalize site ownership/modes).
