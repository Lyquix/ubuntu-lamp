#!/usr/bin/env bash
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
. scripts/lib/common.sh

script=$(<lamp-ubuntu24.sh)
template=$(<templates/imagemagick/policy-6.xml.tpl)

# The policy is security configuration, so it belongs to the security stage rather than the PHP package setup.
# The stock file is backed up once, the managed copy is 0644, and PHP-FPM reloads so new workers load it.
assert_contains "$script" 'IM_POLICY=/etc/ImageMagick-6/policy.xml'
assert_contains "$script" 'render_template "$TEMPLATE_DIR/imagemagick/policy-6.xml.tpl" "$IM_POLICY" 0644'
assert_contains "$script" 'cp -a "$IM_POLICY" "$IM_POLICY.orig"'
assert_contains "$script" 'chown root:root "$IM_POLICY"'
security_start=$(grep -n '#   STAGE 10 - SECURITY' lamp-ubuntu24.sh | cut -d: -f1)
security_end=$(grep -n '#   STAGE 11 - BACKUPS' lamp-ubuntu24.sh | cut -d: -f1)
policy_line=$(grep -n 'IM_POLICY=/etc/ImageMagick-6/policy.xml' lamp-ubuntu24.sh | head -1 | cut -d: -f1)
fpm_reload=$(grep -n 'service php${PHP_VERSION}-fpm reload' lamp-ubuntu24.sh | head -1 | cut -d: -f1)
[[ -n "$security_start" && -n "$security_end" && -n "$policy_line" && -n "$fpm_reload" ]] \
  || fail "ImageMagick policy or its FPM reload is missing"
(( security_start < policy_line && policy_line < fpm_reload && fpm_reload < security_end )) \
  || fail "ImageMagick policy must be in the security stage, followed by an FPM reload"

# Deny-all rules must come before the allowlist: ImageMagick applies the last matching policy.
deny_line=$(grep -nF '<policy domain="coder" rights="none" pattern="*"/>' templates/imagemagick/policy-6.xml.tpl | cut -d: -f1)
allow_line=$(grep -nF 'domain="coder" rights="read|write"' templates/imagemagick/policy-6.xml.tpl | cut -d: -f1)
[[ -n "$deny_line" && -n "$allow_line" ]] || fail "coder deny/allow rules missing"
(( deny_line < allow_line )) || fail "coder allowlist must follow the deny-all rule"

# Every other escape hatch is denied: delegates (Ghostscript, librsvg, LibreOffice), filters (MSL/MVG-style
# scripting), indirect file reads and sensitive paths, plus resource limits that bound image bombs.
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
  assert_contains "$template" "$needle"
done

# The raster allowlist is exactly the WordPress media set plus the formats requested for client uploads. PDF and
# every SVG/script coder stay out; ImageMagick 6 has no module policy domain, so that rule belongs only in the
# future ImageMagick 7 template.
allowlist=$(perl -0777 -ne 'print $1 if /domain="coder" rights="read\|write"\s+pattern="\{([^}]*)\}"/' \
  templates/imagemagick/policy-6.xml.tpl)
[[ -n "$allowlist" ]] || fail "coder allowlist not found"
for coder in GIF JPEG JPG JPE PNG WEBP AVIF HEIC HEIF ICO BMP TIFF; do
  assert_contains ",$allowlist," ",$coder,"
done
for coder in PDF PS EPS SVG MSVG MVG MSL URL HTTP HTTPS; do
  assert_not_contains ",$allowlist," ",$coder,"
done
assert_not_contains "$template" '<policy domain="module"'

# Render the template exactly as the installer does. A stray placeholder would make ImageMagick ignore the policy.
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
render_template templates/imagemagick/policy-6.xml.tpl "$work/policy.xml" 644
if grep -q '{{' "$work/policy.xml"; then fail "unresolved placeholder in policy.xml"; fi

# Behavioural checks against a real ImageMagick. MAGICK_CONFIGURE_PATH is searched before the compiled-in config
# directory on Ubuntu, so the rendered policy is loaded without replacing the host's file.
command -v convert >/dev/null || skip "ImageMagick convert not installed"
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
