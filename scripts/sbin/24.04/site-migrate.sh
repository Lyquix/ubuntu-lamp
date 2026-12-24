#!/usr/bin/env bash
# Version: 6.0.0
# Migrate this server to a new one. Run as root on the source server, without arguments; an interrupted
# migration is detected and offered for continuation.
#
# Thin command entrypoint: validates the command line, loads migrate/main.sh from the installed library tree
# and dispatches the source role. All migration work lives in the migrate/ libraries.
LYQUIX_ENTRYPOINT=1
set -Eeuo pipefail
if (($#)); then echo "Usage: site-migrate.sh" >&2; exit 2; fi
LIB_DIR=${LIB_DIR:-/usr/local/lib/lyquix}
[[ -r "$LIB_DIR/migrate/main.sh" ]] || { echo "Missing $LIB_DIR/migrate/main.sh, run lamp-ubuntu.sh first" >&2; exit 1; }
. "$LIB_DIR/migrate/main.sh"
migrate_main source
