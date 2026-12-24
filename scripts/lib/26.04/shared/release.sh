# shellcheck shell=bash
# Version: 6.0.0
# Ubuntu 26.04 release profile overriding the inherited 24.04 profile.

# Entry-point guard: executable entry points set LYQUIX_ENTRYPOINT=1 before sourcing libraries.
if [[ "${BASH_SOURCE[0]}" == "$0" || "${LYQUIX_ENTRYPOINT:-}" != 1 ]]; then
  echo "ERROR: ${BASH_SOURCE[0]##*/} is a library and must be sourced from a Lyquix entry point" >&2
  exit 1
fi

_lyquix_release_dir=$(dirname "${BASH_SOURCE[0]}")
if [[ -f "$_lyquix_release_dir/../../24.04/shared/release.sh" ]]; then
  . "$_lyquix_release_dir/../../24.04/shared/release.sh"
else
  # Installed flat layout (/usr/local/lib/lyquix/shared/release.sh): there is no sibling 24.04 profile, and the
  # only value this profile does not override is the policy template name.
  : "${IMAGEMAGICK_TEMPLATE:=imagemagick/policy.xml.tpl}"
fi
unset _lyquix_release_dir
UBUNTU_RELEASE=26.04
UBUNTU_CODENAME=resolute
PHP_VERSION=8.5
IMAGEMAGICK_POLICY=/etc/ImageMagick-7/policy.xml
PQ_TLS_GROUPS='SSLOpenSSLConfCmd Groups X25519MLKEM768:X25519:prime256v1:secp384r1'
TAILNET_UBUNTU_SUITE=resolute
