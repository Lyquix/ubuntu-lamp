# Launch and sync

Version: 6.0.0

`site-sync.sh` is an additional utility installed in `/usr/local/sbin`.

`site-sync.sh` moves a site between environments on the same server. It uses the server's existing
settings and credentials instead of a new credentials file:

- enabled Apache vhosts provide `WPCONFIG_ENVNAME`, `DocumentRoot`, and
  `ServerName`/`WPCONFIG_CANONICAL_HOST`;
- each environment's `public_html/wp-secrets.php` (with `/etc/lyquix/wpcli.env`) provides the database
  name;
- `/root/.my.cnf` provides MySQL admin credentials for dump/import;
- the target `deploy-config.php` provides the target branch;
- WP-CLI (`/usr/local/bin/wp`, installed by the setup/update flow) is used when the target has
  `wp-config.php` for serialized-safe URL replacement.
- Source and target `wp-config.php` must have the same WordPress `$table_prefix`; preflight rejects a
  mismatch instead of overwriting the target configuration with a different table prefix.

```bash
# With arguments: action, source environment, target environment
site-sync.sh launch development staging
site-sync.sh launch staging production
site-sync.sh sync production staging
site-sync.sh sync staging development

# With no arguments: prompts for action (launch/sync/status/abort), then
# source and target when launch or sync is selected
site-sync.sh

# Inspect or clear an unfinished partial launch hold
site-sync.sh status
site-sync.sh abort
```

`launch` is only allowed upward (`development -> staging -> production`) and `sync` only downward;
other directions are rejected. Each operation COPIES source `public_html` files into the target,
overwriting matching paths and leaving target-only files untouched. The copy NEVER deletes files;
only `deploy.php` can delete tracked files removed from the repository. There is no default
protected-file list, and both launch and sync run `deploy.php` afterward to restore the target branch
code. Credentials never appear on command lines or in logs.

## Optional override rules (`/etc/lyquix/site-sync.env`)

The file is optional; if absent all tables and all of `public_html` are processed with no hooks.
When present it must be `root:root` with mode `0600` or `0400` and is parsed as data, never sourced.

Rules are **cumulative** across all sections whose filters match the current operation. A section
header may contain any combination of `launch`/`sync`, `source=<environment>` and
`target=<environment>`; `[default]` has no filters. `[default target=production]` is accepted as the
no-action target scope.

```ini
[default]
FILES_EXCLUDE="wp-content/cache/*"
DB_TABLES_EXCLUDE="wp_logs_*"
BEFORE_MIGRATION="/root/lyquix/hooks/before.sh"
AFTER_MIGRATION="/root/lyquix/hooks/after.sh"

[sync source=production]
FILES_EXCLUDE="wp-content/uploads/some-large-video-files/*"
DB_TABLES_EXCLUDE="wp_statistics_*"

[target=development]
FILES_EXCLUDE="wp-content/plugins/a-plugin-we-are-testing/*"
```

- `FILES_INCLUDE` / `FILES_EXCLUDE`: patterns relative to `public_html`. Include or exclude may be
  used for files, but both cannot appear in the same file (invalid ruleset). Exclude mode copies all
  source files except matches; excluded target files and all other target-only files remain
  untouched. Include mode copies only matching source paths; all other target files remain untouched.
  Neither mode deletes files; only the subsequent `deploy.php` deploy removes tracked files deleted
  in the repository.
- `DB_TABLES_INCLUDE` / `DB_TABLES_EXCLUDE`: table names or glob patterns (`wp_stats_*`). Include and
  exclude cannot both appear in the same file. Only selected tables are dumped/imported and searched
  by WP-CLI URL replacement; unselected target tables remain untouched. If the options table is
  excluded, the `home`/`siteurl` update is skipped.
- `BEFORE_MIGRATION` / `AFTER_MIGRATION`: each accepts exactly one script path (no multiline or
  multiple scripts) and is valid only in `[default]`; the script must be a root-owned regular
  executable file (no symlinks, no group/world write). It runs as root with
  `SITE_SYNC_ACTION`, `SITE_SYNC_SOURCE`, `SITE_SYNC_TARGET`, site paths/URLs, database names and
  target branch in the environment. Before runs after maintenance/backup and before DB/files changes;
  after runs after DB/files/deploy. A hook failure fails and rolls back the operation.
- Unknown keys/sections, invalid patterns, hooks outside `[default]`, and mixed include/exclude per
  category abort before any change.

Before any change the warning preview prints the resolved effective rules: exact table
exclude/include rules and selected/excluded tables, exact file include/exclude patterns, hooks, target
branch and commit, maintenance use, and one combined **final public_html changes** preview (added,
modified and deleted paths) that applies both the source file copy and the target branch code
overlay. Deletions in the preview come only from tracked files removed by the deploy; the copy itself
never deletes files.

## Disk-space check

Before making any change, `site-sync.sh` estimates peak extra space needed and checks the relevant
filesystems with `df`:

- backup filesystem (`/var/backups/lyquix/site-sync` parent): target database dump + target
  `public_html` archive;
- temporary filesystem (`TMPDIR` or `/tmp`): source database dump;
- target site filesystem: staged copy of selected source `public_html` files.

Database dumps are estimated conservatively from `information_schema` data+index size (+20% +1 MiB),
archives from target `public_html` size (+10% +1 MiB), and each filesystem adds a 10% +256 MiB
buffer. The estimate and available space are printed. If any filesystem is short, an error showing
the shortfall is logged and the script asks `Continue anyway with insufficient disk space? [y/N]`.
Declining (the default) aborts before any state, hold, maintenance, backup or deploy change;
answering yes continues.

## VirtualHost requirements

Every enabled vhost must declare its environment with:

```apache
SetEnv WPCONFIG_ENVNAME production   # or staging / development
```

Every **production** vhost (HTTP, HTTPS/Certbot and separate vanity-domain vhosts) must also include:

```apache
IncludeOptional /etc/apache2/conf-available/maintenance.conf
```

The installer and `site-setup.sh` add the include to generated production vhosts. Existing production
vhosts, Certbot SSL vhosts and separate vanity-domain vhosts need it added once. Staging, development
and sync operations do not use maintenance. Preflight fails if any enabled vhost lacks
`WPCONFIG_ENVNAME`, or if a production launch finds a production vhost missing the maintenance include.

## Maintenance mode (production launches only)

The static files are `templates/apache2/maintenance.conf.tpl` (installed/copied as
`/etc/apache2/conf-available/maintenance.conf.disabled`) and the shared page
`/etc/lyquix/maintenance.html`. There is no dynamically generated config: a production launch simply
renames `maintenance.conf.disabled` to `maintenance.conf`, validates Apache and reloads gracefully;
when finished it renames the file back to `.disabled` and reloads again. The static config matches
`WPCONFIG_ENVNAME=production`, returns `503` with the formatted page for PHP and dynamic routes, and
keeps existing static files available. If the script crashes while changes are in progress, the file
stays active deliberately so the site is not served in a mixed state. Operations are serialized with
a lock; session state is kept under `/var/lib/lyquix/site-sync`.

## Launch and sync flow

1. Every launch asks the operator to confirm the code merge was pushed to the target branch, fetches
   the branch in the target Git checkout, shows the latest commit and asks for approval. Only a
   **production** launch also disables the target webhook (`DISABLED=true` in `deploy-config.php`)
   during that wait and enters maintenance afterward; staging/development launches skip both.
2. Before changing anything, both launch and sync print a `WARNING: review the planned changes`
   block: source/target databases and selected tables, file include/exclude rules (copy semantics:
   target-only files are never deleted), hooks, target branch/commit deployed via `deploy.php`, and one
   combined final `public_html` changes preview. Launches ask for proceed confirmation after this;
   sync continues into its transaction.
3. Production launches enter maintenance. Every operation backs up the target database and entire
   `public_html` under `/var/backups/lyquix/site-sync/<session>/` (`root:root` `0700`, files `0600`).
4. The source database is dumped and imported into the target, WordPress URLs are rewritten for the
   target environment, and selected source `public_html` files are COPIED over the target (no
   files deleted by the copy; no files protected by default except copy-rule exclusions).
5. Every operation restores any held `deploy-config.php` and invokes
   `deploy.php --branch <target-branch>` as `www-data` in CLI mode, overwriting copied files with the
   target branch code and rebuilding `.htaccess`.
6. After maintenance is removed (production launch only), the script prints the validation prompt
   `Keep the changes? (answer no to roll back) [Y/n]`. Answering no performs the rollback option:
   restoring the target database, `public_html` and code from the snapshot (re-entering maintenance
   first for a production launch). If a step fails after changes start, the target is restored
   automatically; rollback failures leave maintenance in place and report the backup path. Backups are
   retained after both keep and rollback.
