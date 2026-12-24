#!/usr/bin/env bash
# Version: 6.0.0
# Restricted command set the migration source exposes to the target over SSH. It runs as root on behalf of a
# temporary user, so ORIGINAL_COMMAND is untrusted input: it is split into words, never evaluated, and anything
# not explicitly accepted returns non-zero.
#
# Accepted command shapes: hello, state-get NAME, state-set NAME VALUE, payload-get NAME and
# rsync --server --sender ... PATH. The session token arrives only in MIGRATE_GATEWAY_TOKEN and rsync paths are
# checked against the session allowlist. Functions: migrate_gateway_allowed_state, migrate_gateway_token_check,
# migrate_gateway_write_state, migrate_gateway_path_allowed, migrate_gateway_rsync, migrate_gateway_main.

# Entry-point guard: executable entry points set LYQUIX_ENTRYPOINT=1 before sourcing libraries.
if [[ "${BASH_SOURCE[0]}" == "$0" || "${LYQUIX_ENTRYPOINT:-}" != 1 ]]; then
  echo "ERROR: ${BASH_SOURCE[0]##*/} is a library and must be sourced from a Lyquix entry point" >&2
  exit 1
fi

# Return 0 for state names that the target gateway may read or write.
migrate_gateway_allowed_state() { # NAME
  case "$1" in
    connected|config-ready|install-complete|initial-copy-done|ready-for-final-sync|final-sync-ready|final-sync-done|ready-for-cutover|cutover-verified|failed|aborted) return 0;;
    *) return 1;;
  esac
}

# Compare a supplied session token with the root-only token file.
migrate_gateway_token_check() { # SESSION TOKEN
  local s=$1 t=$2 expected
  [[ -f "$s/token" && ! -L "$s/token" ]] || return 1
  expected=$(<"$s/token")
  [[ -n "$expected" && "$t" == "$expected" ]]
}

# Atomically write a validated target control-state value with mode 0600.
migrate_gateway_write_state() { # SESSION NAME VALUE
  local s=$1 name=$2 value=$3 tmp
  migrate_gateway_allowed_state "$name" || return 1
  [[ "$value" =~ ^[A-Za-z0-9._:-]{1,120}$ ]] || return 1
  tmp=$(umask 077; mktemp "$s/control/target/.state.XXXXXX") || return 1
  printf '%s' "$value" >"$tmp" && chmod 600 "$tmp" && mv -f "$tmp" "$s/control/target/$name"
}

# Validate an rsync path against the session allowlist without following symlinks.
migrate_gateway_path_allowed() { # SESSION FULL_PATH
  local s=$1 full=$2 real prefix
  # The character set excludes whitespace, shell metacharacters and the wildcards rsync would expand itself.
  [[ "$full" =~ ^/[A-Za-z0-9._+:/=,@-]*$ && "$full" != *..* ]] || return 1
  real=$(realpath -m -- "$full") || return 1
  [[ -f "$s/allow" && ! -L "$s/allow" ]] || return 1
  while IFS= read -r prefix || [[ -n "$prefix" ]]; do
    [[ "$prefix" == /* ]] || continue
    prefix=$(realpath -m -- "$prefix") || return 1
    [[ "$real" == "$prefix" || "$real" == "${prefix%/}/"* ]] && return 0
  done <"$s/allow"
  return 1
}

# Accepts only "--server --sender [OPTION...] . PATH". Options are allowlisted because several rsync options
# change the source or widen what is read: -s/--protect-args takes the paths from stdin, out of reach of the
# path check, and -L/-k follow symlinks out of the allowed tree.
migrate_gateway_rsync() { # SESSION ARG...
  local s=$1; shift
  local -a args=("$@")
  local n=${#args[@]} i
  ((n >= 4)) || return 1
  [[ "${args[0]}" == --server && "${args[1]}" == --sender && "${args[n-2]}" == . ]] || return 1
  for ((i = 2; i < n - 2; i++)); do
    # Letters after "e" are the client's capability string, not options.
    [[ "${args[i]}" == --numeric-ids || "${args[i]}" =~ ^-[vlHogDtpAXrRSzxcnWI]+(e[0-9]*\.[A-Za-z]*)?$ ]] || return 1
  done
  migrate_gateway_path_allowed "$s" "${args[n-1]}" || return 1
  "${MIGRATE_RSYNC_BIN:-/usr/bin/rsync}" "${args[@]}"
}

# The token is a secret: it arrives only in MIGRATE_GATEWAY_TOKEN, never as part of the command. The SSH wrapper
# passes the command in MIGRATE_GATEWAY_COMMAND so neither shows up in process arguments or sudo's log.
migrate_gateway_main() { # SESSION CONNECTION [ORIGINAL_COMMAND]
  local s=$1 conn=$2 orig=${3-${MIGRATE_GATEWAY_COMMAND:-}} ip cmd path tmp
  local -a words=()
  [[ -d "$s" && ! -L "$s" && "$orig" == "site-migrate-gateway "* && "$orig" != *$'\n'* ]] || return 1
  read -r -a words <<<"$orig"
  cmd=${words[1]:-}
  if [[ "$cmd" == hello ]]; then
    ((${#words[@]} == 2)) || return 1
    [[ -f "$s/token" && ! -L "$s/token" ]] || return 1
    ip=${conn%% *}
    [[ "$ip" =~ ^[0-9A-Fa-f:.]+$ ]] || ip=unknown
    tmp=$(umask 077; mktemp "$s/.observed_ip.XXXXXX") || return 1
    printf '%s\n' "$ip" >"$tmp" && mv -f "$tmp" "$s/observed_ip" || return 1
    cat -- "$s/token"
    return
  fi
  migrate_gateway_token_check "$s" "${MIGRATE_GATEWAY_TOKEN:-}" || return 1
  [[ -f "$s/observed_ip" ]] || return 1
  case "$cmd" in
    state-set)
      ((${#words[@]} == 4)) || return 1
      migrate_gateway_write_state "$s" "${words[2]}" "${words[3]}" ;;
    state-get)
      ((${#words[@]} == 3)) && migrate_gateway_allowed_state "${words[2]}" || return 1
      path="$s/control/source/${words[2]}"
      [[ -f "$path" && ! -L "$path" ]] && cat -- "$path" ;;
    payload-get)
      ((${#words[@]} == 3)) || return 1
      case "${words[2]}" in config.payload|databases.sql) ;; *) return 1;; esac
      path="$s/${words[2]}"
      [[ -f "$path" && ! -L "$path" ]] && cat -- "$path" ;;
    rsync)
      migrate_gateway_rsync "$s" "${words[@]:2}" ;;
    *) return 1 ;;
  esac
}
