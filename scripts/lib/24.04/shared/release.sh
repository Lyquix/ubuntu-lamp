# shellcheck shell=bash
# Version: 6.0.0
# lyquix release profile for Ubuntu 24.04 (base profile inherited by newer effective Ubuntu trees).
# Sets the package, PHP, ImageMagick and tailnet defaults used by the launcher, setup modules, updater and
# migration helpers. Sourced as data, never executed.

# Entry-point guard: executable entry points set LYQUIX_ENTRYPOINT=1 before sourcing libraries.
if [[ "${BASH_SOURCE[0]}" == "$0" || "${LYQUIX_ENTRYPOINT:-}" != 1 ]]; then
  echo "ERROR: ${BASH_SOURCE[0]##*/} is a library and must be sourced from a Lyquix entry point" >&2
  exit 1
fi

UBUNTU_RELEASE=24.04
UBUNTU_CODENAME=noble
PHP_VERSION=8.3
IMAGEMAGICK_POLICY=/etc/ImageMagick-6/policy.xml
IMAGEMAGICK_TEMPLATE=imagemagick/policy.xml.tpl
PQ_TLS_GROUPS=
TAILNET_UBUNTU_SUITE=noble
