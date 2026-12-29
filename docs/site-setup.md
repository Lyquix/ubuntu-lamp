# Site setup

Version: 6.0.0

`site-setup.sh` is an additional utility installed in `/usr/local/sbin`.

`site-setup.sh` provisions another production, staging and development site on an existing LAMP
server. It takes no command-line options and runs interactively as root. The base server — Apache,
PHP, MySQL, ModSecurity and the shared libraries/templates — must already be provisioned by
`lamp-ubuntu.sh` or `site-update.sh`. The new virtual hosts start on HTTP; issue their TLS
certificates afterwards with the normal Certbot flow (for example `certbot --apache`).

```bash
sudo site-setup.sh
```

## Prompts and inputs

- Confirmation to continue.
- Main domain, canonical production hostname (existing choice detected when present, otherwise
  choose bare domain or `www.<domain>`), and staging/development domains (suggested
  `stg.<domain>` and `dev.<domain>`).
- WordPress table prefix (WordPress mode only): a random `wp_<8 hex>_` prefix is offered as the
  default; press Enter to accept it, or enter `wp_` or a custom prefix (letters, digits and
  underscores).
- Database name, user and password for each of production, staging and development. Names and
  passwords are validated; passwords are read without echo and repeated.
- Git repository URL and the branch used by each environment.
- Encryption key/IV only when they cannot be read from
  `/etc/apache2/conf-available/lyquix.conf`; the operator can enter them manually or skip
  generating the site configuration files (vhosts and databases are still created).

`/root/.my.cnf` supplies MySQL root access and determines local versus external MySQL mode. Local
servers use `localhost` accounts; external servers use the recorded host/port and accounts host
`%`.

## WordPress and deploy behavior

- `/etc/lyquix/features.env` controls whether WordPress files are generated. A missing file means
  WordPress is enabled.
- With WordPress: `wp-config.php` (with the chosen table prefix), `wp-secrets.php`, WordPress
  `.htaccess*` files, fresh WordPress salts and a Basic-auth `.htpasswd` are generated;
  `/etc/lyquix/site-auth/<domain>.env` is written for staging and development.
- Without WordPress: no salts, `wp-config.php` or `wp-secrets.php` are generated; the sites get
  the generic `.htaccess`, and the run refuses before changing anything if a target site already
  has `public_html/wp-config.php`.
- The PHP Deploy configuration (`deploy-config.php`, `deploy.php`, repository/branches and one
  webhook token per environment) is generated in either mode.

## What it creates

- `/etc/apache2/sites-available/<domain>.conf` for production, staging and development (existing
  files are first copied to `<name>.conf.bak`), enabled with `a2ensite` and reloaded through
  Apache.
- `/srv/www/<domain>/public_html` owned by `www-data:www-data`, and `/srv/www/<domain>/logs`
  secured as `www-data:adm` `0750` with files set to `0640`.
- One MySQL database and application user per environment, with the entered password always reset
  and privileges limited to that database. Local MySQL is restarted after provisioning; an
  external server is not restarted.
- A root-only `/root/lamp-setup-*` directory (`0700`) containing the rendered bundle (`0600`),
  `credentials.txt`, the run log, and `previous/` copies of replaced site files.
- Installed site files: `wp-config.php`, `wp-secrets.php`, `.htaccess*`, `deploy-config.php` and
  `deploy.php` as `root:www-data` `0440` under `public_html`; `.htpasswd` as `root:www-data`
  `0640` in the site root; paired `/etc/lyquix/site-auth/<domain>.env` files as root `0600`.

Validation runs before any site files are installed, so a missing bundle file or invalid target
cannot leave an earlier site updated. A failure during installation of the generated files does
not roll back earlier steps; use the vhost `.bak` files and the bundle's `previous/` copies for
recovery. Secrets are not written to logs or command lines; the generated files contain encrypted
values, and the root-only `credentials.txt` holds the deploy webhooks and Basic-auth credentials.

See also: `site-update.sh` (align an existing server), `secrets-update.sh` (rotate site
secrets/files), `file-permissions.sh` (normalize site ownership/modes).
