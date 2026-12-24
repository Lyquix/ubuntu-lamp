#!/usr/bin/env bash
# Version: 6.0.0
# Root entry point for the migration gateway, invoked through sudo by migrate-ssh-wrapper.sh.
LYQUIX_ENTRYPOINT=1
set -Eeuo pipefail
LIB_DIR="${LIB_DIR:-/usr/local/lib/lyquix}"
[[ -r "$LIB_DIR/shared/common.sh" && -r "$LIB_DIR/setup/migrate-gateway.sh" ]] || { echo "missing migration libraries" >&2; exit 1; }
. "$LIB_DIR/shared/common.sh"
. "$LIB_DIR/setup/migrate-gateway.sh"
migrate_gateway_main "$@"
