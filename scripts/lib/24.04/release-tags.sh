# shellcheck shell=bash
# Version: 6.0.0
# GitHub release tag discovery and tag archive URL helpers shared by the launcher and site-update.sh.

# Entry-point guard: executable entry points set LYQUIX_ENTRYPOINT=1 before sourcing libraries.
if [[ "${BASH_SOURCE[0]}" == "$0" || "${LYQUIX_ENTRYPOINT:-}" != 1 ]]; then
  echo "ERROR: ${BASH_SOURCE[0]##*/} is a library and must be sourced from a Lyquix entry point" >&2
  exit 1
fi

RELEASE_TAGS_URL=${RELEASE_TAGS_URL:-https://api.github.com/repos/Lyquix/ubuntu-lamp/tags?per_page=100}
release_tag_version() { [[ "$1" =~ ^v([0-9]+\.[0-9]+\.[0-9]+)$ ]] && printf '%s\n' "${BASH_REMATCH[1]}"; }
release_tags_list() {
  curl -fsSL --retry 3 --connect-timeout 10 --max-time 120 "$RELEASE_TAGS_URL" \
    | grep -oE '"name"[[:space:]]*:[[:space:]]*"v[0-9]+\.[0-9]+\.[0-9]+"' \
    | sed -E 's/.*"(v[0-9]+\.[0-9]+\.[0-9]+)".*/\1/' | sort -Vu
}
release_latest_tag() { release_tags_list | tail -n 1; }
release_archive_url() { # release_archive_url TAG
  [[ "$1" =~ ^v[0-9]+\.[0-9]+\.[0-9]+$ ]] || return 1
  printf 'https://github.com/Lyquix/ubuntu-lamp/archive/refs/tags/%s.tar.gz\n' "$1"
}
