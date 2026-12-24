#!/usr/bin/env bash
# Version: 6.0.0
# Root entry point for the migration gateway, invoked through sudo by migrate/ssh-wrapper.sh.
#
# Thin internal entrypoint: verifies the migration libraries are present, loads migrate/main.sh and dispatches
# the gateway role. It remains separate from site-migrate.sh to preserve the narrow sudo privilege boundary.
LYQUIX_ENTRYPOINT=1
set -Eeuo pipefail
LIB_DIR="${LIB_DIR:-/usr/local/lib/lyquix}"
[[ -r "$LIB_DIR/shared/common.sh" && -r "$LIB_DIR/migrate/main.sh" && -r "$LIB_DIR/migrate/gateway.sh" ]] \
  || { echo "missing migration libraries" >&2; exit 1; }
. "$LIB_DIR/migrate/main.sh"
migrate_main gateway "$@"
