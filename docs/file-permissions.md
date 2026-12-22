# File permissions

Version: 6.0.0

`file-permissions.sh` is an additional utility installed in `/usr/local/sbin`.

`file-permissions.sh` normalizes ownership and permissions of site files after deploys or
uploads. It takes no command-line options and runs interactively as root.

```bash
sudo file-permissions.sh
```

## Prompts

- `Fix ALL sites? [Y/N]` — yes processes every non-symlink directory under `/srv/www`; no shows a
  numbered folder list to choose one site.
- `Fix ONLY the WordPress themes files? [Y/N]` — yes walks only each real theme directory under
  `public_html/wp-content/themes/` (symlinked theme directories are ignored); no walks the whole
  selected site tree.

The script continues after per-site warnings and prints a summary warning for any site that could
not be repaired; it exits non-zero only for a non-root start or an inaccessible site root.

## What it changes

For the ordinary site tree it sets ownership to `www-data:www-data`, regular files to `0644`, and
directories to `0755`. Symlinks are skipped (never followed), so a link cannot redirect ownership
changes outside the site.

Generated paths are pruned from the recursive walk and then explicitly restored, so a sweep can
never hand secrets or deploy configuration to the web user:

- generated config/deploy files (`wp-config.php`, `wp-secrets.php`, `.htaccess*`,
  `deploy-config.php`, `deploy.php`) become `root:www-data` `0440` under `public_html`;
- `.htpasswd` becomes `root:www-data` `0640` in the site root;
- `logs/` becomes `www-data:adm` `0750` with files directly inside set to `0640` (logs can contain
  deploy webhook tokens).

In theme-only mode the generated-file and log restoration still runs. Theme executable bits are
restored for `*.sh` files and entries (files or links) in `node_modules/.bin`. If no themes exist
in theme-only mode, the script prints a warning and does not walk the rest of the site.

See also: `site-setup.sh`, `secrets-update.sh`, and `site-update.sh`.
