# shellcheck shell=bash
# Version: 6.0.0
# GitHub release tag discovery and tag archive URL helpers shared by the launcher and update workflow.
# Exposes tag_version, tags_list, tags_latest and tag_archive_url; RELEASE_TAGS_URL overrides the API endpoint
# for tests. Sourced, never executed.

# Entry-point guard: executable entry points set LYQUIX_ENTRYPOINT=1 before sourcing libraries.
if [[ "${BASH_SOURCE[0]}" == "$0" || "${LYQUIX_ENTRYPOINT:-}" != 1 ]]; then
  echo "ERROR: ${BASH_SOURCE[0]##*/} is a library and must be sourced from a Lyquix entry point" >&2
  exit 1
fi

RELEASE_TAGS_URL=${RELEASE_TAGS_URL:-https://api.github.com/repos/Lyquix/ubuntu-lamp/tags?per_page=100}
# Print the bare MAJOR.MINOR.PATCH version for a vX.Y.Z tag, or return 1 for anything else.
tag_version() { [[ "$1" =~ ^v([0-9]+\.[0-9]+\.[0-9]+)$ ]] && printf '%s\n' "${BASH_REMATCH[1]}"; }
# Query the GitHub tags API and print valid vX.Y.Z tags in ascending version order.
tags_list() {
  curl -fsSL --retry 3 --connect-timeout 10 --max-time 120 "$RELEASE_TAGS_URL" \
    | grep -oE '"name"[[:space:]]*:[[:space:]]*"v[0-9]+\.[0-9]+\.[0-9]+"' \
    | sed -E 's/.*"(v[0-9]+\.[0-9]+\.[0-9]+)".*/\1/' | sort -Vu
}
# Print the highest valid vX.Y.Z tag, or nothing when no tags are found.
tags_latest() { tags_list | tail -n 1; }
# Print the GitHub tag archive URL for a validated vX.Y.Z tag.
tag_archive_url() { # tag_archive_url TAG
  [[ "$1" =~ ^v[0-9]+\.[0-9]+\.[0-9]+$ ]] || return 1
  printf 'https://github.com/Lyquix/ubuntu-lamp/archive/refs/tags/%s.tar.gz\n' "$1"
}
