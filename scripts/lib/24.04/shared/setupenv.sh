# shellcheck shell=bash
# Version: 6.0.0
# Strict parser/writer for /etc/lyquix/setup.env. The env file is parsed as key=value data and never sourced as shell code.

# Entry-point guard: executable entry points set LYQUIX_ENTRYPOINT=1 before sourcing libraries.
if [[ "${BASH_SOURCE[0]}" == "$0" || "${LYQUIX_ENTRYPOINT:-}" != 1 ]]; then
  echo "ERROR: ${BASH_SOURCE[0]##*/} is a library and must be sourced from a Lyquix entry point" >&2
  exit 1
fi

SETUP_ENV_OWNER=${SETUP_ENV_OWNER:-root:root}

setup_env_write() { # setup_env_write FILE VERSION WP MYSQL_MODE TAILNET DEPLOY
  local file=$1 version=$2 wp=$3 mode=$4 tailnet=$5 deploy=$6 dir tmp owner=${SETUP_ENV_OWNER}
  [[ "$version" =~ ^[0-9]+\.[0-9]+\.[0-9]+$ ]] || { log_error "invalid setup version: $version"; return 1; }
  [[ "$wp" == 0 || "$wp" == 1 ]] || return 1
  [[ "$mode" == local || "$mode" == external ]] || return 1
  [[ "$tailnet" == 0 || "$tailnet" == 1 ]] || return 1
  [[ "$deploy" == 0 || "$deploy" == 1 ]] || return 1
  dir=$(dirname "$file")
  [[ -d "$dir" && ! -L "$dir" ]] || return 1
  tmp=$(umask 077; mktemp "$dir/.setup-env.XXXXXX") || return 1
  printf 'SETUP_VERSION=%s\nCONFIGURE_WORDPRESS=%s\nMYSQL_MODE=%s\nUSE_TAILNET=%s\nDEPLOY_ENABLED=%s\n' \
    "$version" "$wp" "$mode" "$tailnet" "$deploy" >"$tmp" || { rm -f "$tmp"; return 1; }
  chmod 600 "$tmp" && chown "$owner" "$tmp" && mv -f "$tmp" "$file" || { rm -f "$tmp"; return 1; }
  verify_mysql_cnf "$file" "$owner"
}

setup_env_read() { # setup_env_read FILE
  local file=$1 line key val ver="" wp="" mode="" tailnet="" deploy=""
  local seen_ver=0 seen_wp=0 seen_mode=0 seen_tailnet=0 seen_deploy=0
  [[ -f "$file" && ! -L "$file" ]] || { log_error "missing setup.env: $file"; return 1; }
  verify_mysql_cnf "$file" "$SETUP_ENV_OWNER" || { log_error "unsafe setup.env: $file"; return 1; }
  while IFS= read -r line || [[ -n "$line" ]]; do
    [[ -z "$line" || "$line" == \#* ]] && continue
    [[ "$line" == *=* ]] || return 1
    key=${line%%=*}; val=${line#*=}
    case "$key" in
      SETUP_VERSION) [[ "$seen_ver" == 0 ]] || return 1; seen_ver=1; ver=$val ;;
      CONFIGURE_WORDPRESS) [[ "$seen_wp" == 0 ]] || return 1; seen_wp=1; wp=$val ;;
      MYSQL_MODE) [[ "$seen_mode" == 0 ]] || return 1; seen_mode=1; mode=$val ;;
      USE_TAILNET) [[ "$seen_tailnet" == 0 ]] || return 1; seen_tailnet=1; tailnet=$val ;;
      DEPLOY_ENABLED) [[ "$seen_deploy" == 0 ]] || return 1; seen_deploy=1; deploy=$val ;;
      *) return 1 ;;
    esac
  done <"$file"
  [[ "$ver" =~ ^[0-9]+\.[0-9]+\.[0-9]+$ && "$wp" =~ ^[01]$ && ( "$mode" == local || "$mode" == external ) \
     && "$tailnet" =~ ^[01]$ && "$deploy" =~ ^[01]$ ]] || return 1
  SETUP_VERSION=$ver CONFIGURE_WORDPRESS=$wp MYSQL_MODE=$mode USE_TAILNET=$tailnet DEPLOY_ENABLED=$deploy
}
