#!/usr/bin/env bash
# Version consistency suite: every tracked file must carry the current version marker from VERSION, and
# CHANGELOG.md must document the current version. This is the guard for the release rule that every file is
# updated on every version bump, including files whose content did not otherwise change.
#
# Needs: bash, git and a repository checkout. The VERSION file holds the bare MAJOR.MINOR.PATCH value; every
# other tracked file contains "Version: MAJOR.MINOR.PATCH" in its native comment syntax.
# Version: 6.0.0
set -Eeuo pipefail
cd "$(dirname "$0")/.."
. tests/lib.sh

version=$(<VERSION)
[[ "$version" =~ ^[0-9]+\.[0-9]+\.[0-9]+$ ]] || fail "VERSION is not MAJOR.MINOR.PATCH: $version"
assert_contains "$(<CHANGELOG.md)" "## $version " "CHANGELOG has a section for $version"

missing=()
stale=()
while IFS= read -r file; do
  [[ "$file" == VERSION ]] && continue
  if ! grep -qF "Version: $version" "$file"; then
    missing+=("$file")
  fi
  # Any other concrete marker is stale and would make future updates ambiguous. Historical changelog headings
  # use "## x.y.z", not "Version: x.y.z", so they are not matched.
  while IFS= read -r line; do
    [[ "$line" == *"Version: $version"* ]] && continue
    [[ "$line" =~ Version:\ [0-9]+\.[0-9]+\.[0-9]+ ]] && stale+=("$file: $line")
  done < <(grep -nE 'Version: [0-9]+\.[0-9]+\.[0-9]+' "$file" || true)
done < <(git ls-files)

# New files that are still untracked carry the same version marker requirement.
for file in scripts/lib/24.04/setup/main.sh scripts/lib/24.04/setup/tailnet.sh scripts/lib/24.04/setup/firewall.sh \
  scripts/lib/24.04/shared/common.sh \
  scripts/lib/24.04/shared/engine.sh scripts/lib/24.04/shared/merge.sh \
  scripts/lib/24.04/shared/setupenv.sh scripts/lib/24.04/shared/versioning.sh \
  scripts/lib/24.04/shared/release.sh scripts/lib/24.04/shared/tags.sh scripts/lib/24.04/shared/archive.sh \
  scripts/lib/26.04/shared/release.sh \
  scripts/lib/24.04/setup/packages.sh scripts/lib/24.04/setup/assets.sh scripts/lib/24.04/setup/system.sh \
  scripts/lib/24.04/setup/apache.sh scripts/lib/24.04/setup/php.sh scripts/lib/24.04/setup/mysql.sh \
  scripts/lib/24.04/setup/modsecurity.sh scripts/lib/24.04/setup/security.sh \
  scripts/lib/24.04/setup/cron.sh scripts/lib/24.04/setup/sites.sh \
  scripts/lib/24.04/update/main.sh scripts/lib/24.04/update/converge.sh \
  scripts/lib/24.04/wp/wp-cli-bootstrap.php scripts/lib/24.04/wp/wp-cron-detect.php \
  scripts/lib/24.04/sync/{main,config,preflight,transfer}.sh \
  scripts/sbin/24.04/site-update.sh \
  scripts/lib/24.04/migrate/{main,common,report,payload,transfer,gateway,ssh-wrapper,source,target}.sh \
  scripts/sbin/24.04/site-migrate.sh scripts/sbin/24.04/ssh-gateway.sh \
  tests/migrate-fixture.sh tests/test-migrate-common.sh tests/test-migrate-gateway.sh tests/test-migrate-helpers.sh \
  tests/test-migrate-locks.sh tests/test-migrate-payload.sh tests/test-migrate-report.sh \
  tests/test-migrate-source-flow.sh tests/test-migrate-source-session.sh tests/test-migrate-transfer.sh \
  tests/test-migrate-target-preflight.sh tests/test-migrate-target-provision.sh \
  tests/test-migrate-target-complete.sh tests/test-migrate-flow.sh tests/test-migrate-resume.sh \
  tests/test-setup-cron.sh tests/test-setup-sites.sh tests/test-site-update-chain.sh \
  tests/test-site-update-apply.sh tests/test-site-update-integration.sh \
  tests/test-site-update-public-html.sh tests/test-tags.sh; do
  [[ -f "$file" ]] || fail "missing $file"
  if ! grep -qF "Version: $version" "$file"; then
    missing+=("$file")
  fi
done

# Any other untracked script, template or test under the shipped trees must carry the marker too.
while IFS= read -r file; do
  [[ -f "$file" ]] || continue
  grep -qF "Version: $version" "$file" || missing+=("$file")
done < <(git ls-files --others --exclude-standard -- scripts templates 'tests/*.sh')

if (( ${#missing[@]} )); then
  printf 'missing version marker (%s):\n' "$version" >&2
  printf '  %s\n' "${missing[@]}" >&2
  fail "files without Version: $version"
fi
if (( ${#stale[@]} )); then
  printf 'stale version markers (expected %s):\n' "$version" >&2
  printf '  %s\n' "${stale[@]}" >&2
  fail "stale version markers"
fi
echo "PASS: version markers ($version)"
