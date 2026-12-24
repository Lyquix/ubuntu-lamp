#!/usr/bin/env bash
# Version: 6.0.0
# SSH ForceCommand for the temporary migration user: runs unprivileged and hands the requested command, as data,
# to the root gateway. The command and the session token (MIGRATE_GATEWAY_TOKEN, sent by the client) go through the
# environment, never through arguments; sudoers must env_keep both variables. It lives beside the libraries but is
# executed, not sourced.
#
# Invoked by sshd as the temporary user's ForceCommand with the session directory as argv[1]. It requires
# SSH_ORIGINAL_COMMAND and sudo; MIGRATE_SUDO_BIN and MIGRATE_GATEWAY_BIN are test overrides.
set -Eeuo pipefail
session_dir=${1:?missing session directory}
[[ -n "${SSH_ORIGINAL_COMMAND:-}" ]] || exit 1
export MIGRATE_GATEWAY_COMMAND=$SSH_ORIGINAL_COMMAND
exec "${MIGRATE_SUDO_BIN:-sudo}" -n "${MIGRATE_GATEWAY_BIN:-/usr/local/sbin/ssh-gateway.sh}" \
  "$session_dir" "${SSH_CONNECTION:-unknown}"
