#!/usr/bin/env bash
# Version: 6.0.0
# Migrate this server to a new one. Run as root on the source server, without arguments; an interrupted
# migration is detected and offered for continuation.
LYQUIX_ENTRYPOINT=1
set -Eeuo pipefail
if (($#)); then echo "Usage: site-migrate.sh" >&2; exit 2; fi
LIB_DIR=${LIB_DIR:-/usr/local/lib/lyquix}
for f in shared/common.sh shared/setupenv.sh; do . "$LIB_DIR/$f"; done
for f in migrate-common migrate-report migrate-payload migrate-transfer migrate-source; do . "$LIB_DIR/setup/$f.sh"; done
migrate_require_root
rc=0; migrate_prompt_resume source || rc=$?
case "$rc" in
  0) migrate_source_resume "$MIGRATE_RESUME_DIR" ;;
  1) ;; # Declined: the session stays available.
  2) migrate_source_main ;;
  *) exit 1 ;;
esac
