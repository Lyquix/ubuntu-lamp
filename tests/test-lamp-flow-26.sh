#!/usr/bin/env bash
# Version: 6.0.0
# Ubuntu 26.04 flow: runs the complete installer once against a fake 26.04 root (PHP 8.5, MySQL 8.4 semantics,
# ImageMagick 7 policy, resolute release profile). The 24.04 suite covers the remaining feature matrix.
set -Eeuo pipefail
cd "$(dirname "$0")/.."
UBUNTU_VERSION=26.04 FLOW_MATRIX=smoke exec bash tests/test-lamp-flow.sh
