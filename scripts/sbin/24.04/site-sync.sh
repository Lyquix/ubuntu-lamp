#!/bin/bash
# Version: 6.0.0
#
# site-sync.sh - launch code+data to a higher environment or sync data downward.
#
# Usage:
#   site-sync.sh launch SOURCE_ENV TARGET_ENV   # data + code promotion (development -> staging -> production)
#   site-sync.sh sync SOURCE_ENV TARGET_ENV     # data refresh (production -> staging -> development)
#   site-sync.sh                                # interactive: prompts for action (launch/sync/status/abort), then source and target for launch/sync
#   site-sync.sh status                         # show a leftover partial-hold session
#   site-sync.sh abort                          # clear a partial launch hold before finishing
#
# Direction validation:
#   sync_env_rank: development=1 < staging=2 < production=3.
#   launch requires source_rank < target_rank (development -> staging -> production).
#   sync requires source_rank > target_rank (production -> staging -> development).
#
# No site-specific credential file is required. The script reads the server's existing settings:
#   - enabled Apache vhosts: WPCONFIG_ENVNAME, DocumentRoot, ServerName / WPCONFIG_CANONICAL_HOST;
#   - the environment's public_html/wp-secrets.php (decrypted with /etc/lyquix/wpcli.env) for DB_NAME;
#   - /root/.my.cnf for MySQL admin dump/import credentials;
#   - the target's public_html/deploy-config.php for the branch name;
#   - WP-CLI (wp) when the target has wp-config.php.
# Optional override rules and hooks come from /etc/lyquix/site-sync.env (root-owned
# 0600/0400, parsed as data): cumulative INCLUDE or EXCLUDE rules for DB tables and
# public_html files scoped by action/source/target sections, plus BEFORE_MIGRATION
# and AFTER_MIGRATION scripts in [default]. Include and exclude cannot be mixed per
# category. If the file is absent all tables and public_html are processed and no
# hooks run.
#
# Full maintenance is used only for a launch into production. It works by renaming the static
# templates/24.04/apache2/maintenance.conf.tpl file between maintenance.conf.disabled and maintenance.conf
# (IncludeOptional in the production vhost), validating Apache, and reloading gracefully. Static
# assets remain available; PHP and dynamic routes receive the generic 503 maintenance page.
# Staging/development launches and all sync operations do not enter maintenance.
#
# Only a production launch disables the target deploy-config.php webhook while the code merge is
# prepared, then enters full maintenance. Staging/development launches and all sync operations skip
# both the hold and maintenance. Every operation backs up the target, imports the source database,
# rewrites WordPress URLs, mirrors the entire source public_html, invokes deploy.php in CLI
# mode as www-data for both launch and sync, and asks whether to keep the result or roll back. There is no
# default protected-file list; code deployment restores the target branch after the full copy.
# A lock serializes operations; state and backups are root-only.
# Implementation lives in $LIB_DIR/sync/ (main.sh, config.sh, preflight.sh, transfer.sh).

# Authorized entry point for the library guard.
LYQUIX_ENTRYPOINT=1
set -Eeuo pipefail
LIB_DIR="${LIB_DIR:-/usr/local/lib/lyquix}"
for f in shared/common.sh sync/main.sh sync/config.sh sync/preflight.sh sync/transfer.sh; do
  [[ -r "$LIB_DIR/$f" ]] || { echo "Missing $LIB_DIR/$f, run lamp-ubuntu.sh first" >&2; exit 1; }
  . "$LIB_DIR/$f"
done
trap trap_err ERR
require_root
sync_main "$@"
