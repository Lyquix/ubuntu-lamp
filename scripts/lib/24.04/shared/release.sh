# shellcheck shell=bash
# Version: 6.0.0
# Ubuntu 24.04 release profile (base profile inherited by newer effective Ubuntu trees).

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
