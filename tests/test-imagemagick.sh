#!/usr/bin/env bash
# Version: 6.0.0
# ImageMagick policy suite: proves the installer replaces the open distribution policy with a managed allowlist
# for the raster formats WordPress uses, and that a real ImageMagick accepts those formats while refusing PDF,
# PostScript and SVG. The policy is security-sensitive: the default policy permits delegates such as Ghostscript
# and librsvg, which process untrusted uploads outside PHP.
#
# Needs: bash and the repository for the static and template checks; the behavioural section additionally needs
# ImageMagick's `convert` and a policy.xml search path support (MAGICK_CONFIGURE_PATH). No root or services.
set -Eeuo pipefail
cd "$(dirname "$0")/.."
. tests/lib.sh
. scripts/lib/24.04/shared/common.sh

script=$(<scripts/lib/24.04/setup/main.sh)
security_sh=$(<scripts/lib/24.04/setup/security.sh)
template6=$(<templates/24.04/imagemagick/policy.xml.tpl)
template7=$(<templates/26.04/imagemagick/policy.xml.tpl)
release24=$(<scripts/lib/24.04/shared/release.sh)
release26=$(<scripts/lib/26.04/shared/release.sh)

# The policy is security configuration, so it belongs to the security stage rather than the PHP package setup.
# The release profile selects the ImageMagick 6 (24.04) or 7 (26.04) path and the resolved template path. The stock
# file is backed up once, the managed copy is 0644, and PHP-FPM reloads so new workers load it.
assert_contains "$release24" 'IMAGEMAGICK_POLICY=/etc/ImageMagick-6/policy.xml'
assert_contains "$release26" 'IMAGEMAGICK_POLICY=/etc/ImageMagick-7/policy.xml'
assert_contains "$release24" 'IMAGEMAGICK_TEMPLATE=imagemagick/policy.xml.tpl'
assert_not_contains "$release26" $'\nIMAGEMAGICK_TEMPLATE='
assert_contains "$security_sh" 'IMAGEMAGICK_POLICY_TEMPLATE="$TEMPLATE_DIR/$IMAGEMAGICK_TEMPLATE"'
assert_contains "$security_sh" 'render_template "$IMAGEMAGICK_POLICY_TEMPLATE"'
assert_contains "$security_sh" 'cp -a "$IM_POLICY" "$IM_POLICY.orig"'
assert_contains "$security_sh" 'chown root:root "$IM_POLICY"'
security_start=$(grep -n '#   STAGE 10 - SECURITY' scripts/lib/24.04/setup/main.sh | cut -d: -f1)
security_end=$(grep -n '#   STAGE 11 - BACKUPS' scripts/lib/24.04/setup/main.sh | cut -d: -f1)
image_call=$(grep -n 'security_apply_image_policy' scripts/lib/24.04/setup/main.sh | head -1 | cut -d: -f1)
policy_line=$(grep -n 'IM_POLICY=$IMAGEMAGICK_POLICY' scripts/lib/24.04/setup/security.sh | head -1 | cut -d: -f1)
fpm_reload=$(grep -n 'service php${PHP_VERSION}-fpm reload' scripts/lib/24.04/setup/security.sh | head -1 | cut -d: -f1)
[[ -n "$security_start" && -n "$security_end" && -n "$image_call" && -n "$policy_line" && -n "$fpm_reload" ]] \
  || fail "ImageMagick policy or its FPM reload is missing"
(( security_start < image_call && image_call < security_end )) \
  || fail "ImageMagick policy must be applied in the security stage"
(( policy_line < fpm_reload )) || fail "ImageMagick policy must be rendered before the FPM reload"

# Deny-all rules must come before the allowlist: ImageMagick applies the last matching policy. The common rules are
# checked in both templates; the module deny is ImageMagick 7 only.
for policy_tpl in templates/24.04/imagemagick/policy.xml.tpl templates/26.04/imagemagick/policy.xml.tpl; do
  deny_line=$(grep -nF '<policy domain="coder" rights="none" pattern="*"/>' "$policy_tpl" | cut -d: -f1)
  allow_line=$(grep -nF 'domain="coder" rights="read|write"' "$policy_tpl" | cut -d: -f1)
  [[ -n "$deny_line" && -n "$allow_line" ]] || fail "coder deny/allow rules missing from $policy_tpl"
  (( deny_line < allow_line )) || fail "coder allowlist must follow the deny-all rule in $policy_tpl"
done

# Every other escape hatch is denied: delegates (Ghostscript, librsvg, LibreOffice), filters (MSL/MVG-style
# scripting), indirect file reads and sensitive paths, plus resource limits that bound image bombs.
for policy in "$template6" "$template7"; do
  for needle in \
    '<policy domain="delegate" rights="none" pattern="*"/>' \
    '<policy domain="filter" rights="none" pattern="*"/>' \
    '<policy domain="coder" rights="none" pattern="*"/>' \
    '<policy domain="path" rights="none" pattern="@*"/>' \
    '<policy domain="path" rights="none" pattern="fd:*"/>' \
    '<policy domain="path" rights="none" pattern="/etc/*"/>' \
    '<policy domain="path" rights="none" pattern="/proc/*"/>' \
    '<policy domain="path" rights="none" pattern="/sys/*"/>' \
    '<policy domain="path" rights="none" pattern="|*"/>' \
    '<policy domain="path" rights="none" pattern="-"/>' \
    '<policy domain="resource" name="memory" value="512MiB"/>' \
    '<policy domain="resource" name="map" value="1GiB"/>' \
    '<policy domain="resource" name="disk" value="2GiB"/>' \
    '<policy domain="resource" name="width" value="16KP"/>' \
    '<policy domain="resource" name="height" value="16KP"/>'; do
    assert_contains "$policy" "$needle"
  done
done

# The raster allowlist is exactly the WordPress media set plus the formats requested for client uploads. PDF and
# every SVG/script coder stay out. ImageMagick 6 has no module policy domain; ImageMagick 7 denies its scripting,
# URL and video modules as well.
allowlist6=$(perl -0777 -ne 'print $1 if /domain="coder" rights="read\|write"\s+pattern="\{([^}]*)\}"/' \
  templates/24.04/imagemagick/policy.xml.tpl)
allowlist7=$(perl -0777 -ne 'print $1 if /domain="coder" rights="read\|write"\s+pattern="\{([^}]*)\}"/' \
  templates/26.04/imagemagick/policy.xml.tpl)
[[ -n "$allowlist6" && "$allowlist6" == "$allowlist7" ]] || fail "the two policies must share one coder allowlist"
for coder in GIF JPEG JPG JPE PNG WEBP AVIF HEIC HEIF ICO BMP TIFF; do
  assert_contains ",$allowlist6," ",$coder,"
done
for coder in PDF PS EPS SVG MSVG MVG MSL URL HTTP HTTPS; do
  assert_not_contains ",$allowlist6," ",$coder,"
done
assert_not_contains "$template6" '<policy domain="module"'
assert_contains "$template7" '<policy domain="module" rights="none" pattern="{MSL,MVG,URL,VIDEO}"/>'

# Render the template for the ImageMagick in use exactly as the installer does. A stray placeholder would make
# ImageMagick ignore the policy.
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
command -v convert >/dev/null || skip "ImageMagick convert not installed"
im_major=$(convert -version 2>/dev/null | sed -n 's/.*ImageMagick \([0-9][0-9]*\).*/\1/p' | head -1)
if [[ "$im_major" == 7 ]]; then
  policy_tpl=templates/26.04/imagemagick/policy.xml.tpl
else
  policy_tpl=templates/24.04/imagemagick/policy.xml.tpl
fi
render_template "$policy_tpl" "$work/policy.xml" 644
if grep -q '{{' "$work/policy.xml"; then fail "unresolved placeholder in policy.xml"; fi

# Behavioural checks against a real ImageMagick. MAGICK_CONFIGURE_PATH is searched before the compiled-in config
# directory on Ubuntu, so the rendered policy is loaded without replacing the host's file.
MAGICK_CONFIGURE_PATH="$work" convert -list policy >"$work/policy-list.txt" 2>&1 || fail "ImageMagick rejected the policy"
grep -qF "Path: $work/policy.xml" "$work/policy-list.txt" \
  || skip "ImageMagick does not load policies from MAGICK_CONFIGURE_PATH"

# Build a source image before the policy is active, then prove resize/thumbnail/crop and every allowed format still
# work under it. Reading the generated file back catches a coder that is allowed in name but broken in practice.
convert -size 64x64 gradient:red-blue "$work/source.png"
MAGICK_CONFIGURE_PATH="$work" convert "$work/source.png" -resize 32x32 "$work/resized.png" \
  || fail "resize is blocked by the policy"
MAGICK_CONFIGURE_PATH="$work" convert "$work/source.png" -thumbnail 16x16 "$work/thumb.png" \
  || fail "thumbnail is blocked by the policy"
MAGICK_CONFIGURE_PATH="$work" convert "$work/source.png" -crop 16x16+0+0 "$work/crop.png" \
  || fail "crop is blocked by the policy"
for fmt in jpg png gif webp bmp tiff ico; do
  MAGICK_CONFIGURE_PATH="$work" convert "$work/source.png" "$work/out.$fmt" \
    || fail "allowed format $fmt cannot be written under the policy"
  MAGICK_CONFIGURE_PATH="$work" convert "$work/out.$fmt" "$work/back-$fmt.png" \
    || fail "allowed format $fmt cannot be read under the policy"
done

# PDF, PostScript and SVG must be refused by the policy before a delegate is invoked. The file contents are
# deliberately minimal: the coder check runs before parsing, so a malformed document proves nothing is delegated.
printf '%%PDF-1.4\n1 0 obj<</Type/Catalog>>endobj\ntrailer<</Root 1 0 R>>\n%%%%EOF\n' >"$work/test.pdf"
printf '<svg xmlns="http://www.w3.org/2000/svg" width="8" height="8"><rect width="8" height="8"/></svg>\n' >"$work/test.svg"
for input in "$work/test.pdf" "$work/test.svg"; do
  if MAGICK_CONFIGURE_PATH="$work" convert "$input" "$work/blocked.png" >"$work/blocked.out" 2>&1; then
    fail "ImageMagick processed $input despite the policy"
  fi
  grep -qi 'security policy' "$work/blocked.out" \
    || fail "expected a security-policy refusal for $input: $(<"$work/blocked.out")"
done

echo "PASS: ImageMagick policy"
