#!/usr/bin/env bash
# Version: 6.0.0
# Shared site-file helpers in scripts/lib/24.04/shared/common.sh: install_site_files, restore_site_file_ownership, secure_site_logs,
# write_site_auth, url_encode, the managed root crontab block; and file-permissions.sh, which must leave the
# generated files root-owned.
#
# Needs: bash; logrotate is optional and only used to validate the extracted stanzas. chown, install and crontab
# are stubs where root behaviour must be simulated, and all paths live under mktemp, so no root is required.
set -Eeuo pipefail
cd "$(dirname "$0")/.."
repo=$PWD
. tests/lib.sh
. scripts/lib/24.04/shared/common.sh

tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
me=$(id -un); grp=$(id -gn)

# Production defaults: root:www-data for generated files, so the web process can read but not rewrite them;
# www-data:adm for the logs directory, so the web process can write logs that only the adm group can read.
assert_eq root "$SITE_OWNER" "default site file owner"
assert_eq www-data "$SITE_GROUP" "default site file group"
assert_eq www-data "$WEB_USER" "default web user"
assert_eq adm "$LOG_GROUP" "default log group"
SITE_OWNER=$me SITE_GROUP=$grp WEB_USER=$me LOG_GROUP=$grp

# Every script uses the one installer; no script installs site files as www-data. A second install path would
# bypass the preflight/staging logic, and web-user ownership would let a compromised site rewrite its own config.
assert_contains "$(<scripts/lib/24.04/setup/main.sh)" 'install_site_files "$SETUP_DIR/$domain"'
assert_contains "$(<scripts/lib/24.04/setup/sites.sh)" 'install_site_files "$bundle" "$site_dir"'
for script in scripts/sbin/24.04/site-setup.sh scripts/sbin/24.04/secrets-update.sh; do
  assert_contains "$(<"$script")" 'install_site_files "$SETUP_DIR"'
done
for script in scripts/lib/24.04/setup/main.sh scripts/sbin/24.04/site-setup.sh scripts/sbin/24.04/secrets-update.sh scripts/lib/24.04/setup/sites.sh; do
  if grep -nE 'install( -m [0-7]+)? -o (www-data|"\$WEB_USER")' "$script"; then fail "$script installs files owned by the web user"; fi
done
if grep -nE 'chown -R www-data:www-data /srv/www *$' scripts/lib/24.04/setup/main.sh; then fail "recursive chown of /srv/www hands installed files back to www-data on a rerun"; fi

# ---- install_site_files
# make_setup writes the full set of generated config files (plus .htpasswd and any extra deploy files passed in),
# all 0600 like the real setup directory, so the installer has a realistic source tree.
setup="$tmp/setup"; site="$tmp/site"
make_setup() {
  rm -rf "$setup"; mkdir -p "$setup"
  local f
  for f in "${SITE_CONFIG_FILES[@]}" .htpasswd "$@"; do echo "new $f" >"$setup/$f"; chmod 600 "$setup/$f"; done
}
make_setup deploy-config.php deploy.php
mkdir -p "$site/public_html"
install_site_files "$setup" "$site" >/dev/null
for f in "${SITE_CONFIG_FILES[@]}" deploy-config.php deploy.php; do
  assert_file_mode "$site/public_html/$f" 440
  assert_eq "$me:$grp" "$(stat -c '%U:%G' "$site/public_html/$f")" "owner of $f"
done
assert_file_mode "$site/.htpasswd" 640
# SITE_FILES_TOUCHED is 11 names here: the 8 config files, the 2 deploy files and .htpasswd. Subtracting those
# three extras must give the config-file count, which proves nothing was omitted from the rollback list.
assert_eq "${#SITE_CONFIG_FILES[@]}" "$(( ${#SITE_FILES_TOUCHED[@]} - 3 ))" "touched list covers config, deploy files and .htpasswd"
# Existing files: refused without --force; with --backup they are saved (0700) before being replaced
echo "live" >"$site/public_html/wp-config.php.tmp"; mv "$site/public_html/wp-config.php.tmp" "$site/public_html/wp-config.php"
assert_exit_code 1 install_site_files "$setup" "$site" 2>/dev/null
assert_eq live "$(<"$site/public_html/wp-config.php")" "not overwritten without --force"
install_site_files "$setup" "$site" --force --backup "$tmp/previous" >/dev/null
assert_eq "new wp-config.php" "$(<"$site/public_html/wp-config.php")" "--force replaces"
assert_eq live "$(<"$tmp/previous/wp-config.php")" "previous file saved"
assert_file_mode "$tmp/previous" 700
# --backup without --force is still a refusal, and a missing site argument is an error, not a silent no-op.
assert_exit_code 1 install_site_files "$setup" "$site" --backup 2>/dev/null
assert_exit_code 1 install_site_files "$setup" 2>/dev/null
# A failed staging copy changes nothing and leaves no staging files. chmod 000 makes the source unreadable; when
# the suite runs as root that does not restrict reads, so the assertion is skipped in that case.
make_setup
fresh="$tmp/fresh"; mkdir -p "$fresh/public_html"
chmod 000 "$setup/.htaccess.staging"
if [[ ! -r "$setup/.htaccess.staging" ]]; then
  assert_exit_code 1 install_site_files "$setup" "$fresh" 2>/dev/null
  assert_eq "" "$(find "$fresh" -type f)" "failed install leaves the site untouched"
fi
chmod 600 "$setup/.htaccess.staging"

# ---- restore_site_file_ownership: modes back to 0440/0640 (owner as configured), other files untouched. This is
# the repair path after a plugin/theme install ran chown -R www-data; it must reset exactly the generated files,
# leave index.php and theme files alone, and not follow a symlink that replaced a generated file (which would
# chmod whatever the link points at).
chmod 666 "$site/public_html/wp-config.php" "$site/public_html/.htaccess" "$site/.htpasswd"
echo theme >"$site/public_html/index.php"; chmod 644 "$site/public_html/index.php"
ln -sf "$tmp/elsewhere" "$site/public_html/wp-secrets.php"
restore_site_file_ownership "$site"
assert_file_mode "$site/public_html/wp-config.php" 440
assert_file_mode "$site/public_html/.htaccess" 440
assert_file_mode "$site/.htpasswd" 640
assert_file_mode "$site/public_html/index.php" 644
[[ ! -e "$tmp/elsewhere" ]] || fail "symlinked generated file was followed"

# ---- secure_site_logs: 0750 directory, 0640 files. Logs contain deploy webhook URLs with bearer tokens, so the
# directory is closed to other users and a symlinked logs directory (which could point at /etc or a shared dir)
# is refused rather than chmod'ed/chowned.
mkdir -p "$site/logs"; chmod 755 "$site/logs"
echo log >"$site/logs/access.log"; chmod 644 "$site/logs/access.log"
secure_site_logs "$site"
assert_file_mode "$site/logs" 750
assert_file_mode "$site/logs/access.log" 640
secure_site_logs "$tmp/newsite"
assert_file_mode "$tmp/newsite/logs" 750
ln -s "$tmp" "$tmp/linksite-logs"; mkdir -p "$tmp/linksite"; ln -s "$tmp" "$tmp/linksite/logs"
assert_exit_code 1 secure_site_logs "$tmp/linksite" 2>/dev/null
for script in scripts/lib/24.04/setup/main.sh scripts/sbin/24.04/site-setup.sh; do assert_contains "$(<"$script")" 'secure_site_logs "/srv/www/'; done

# ---- Log rotation: site logs are created 0640, never world-readable. logrotate's `create` mode is part of the
# generated stanza, so a future edit to 0644 would silently expose the rotated deploy logs.
apache_module=$(<scripts/lib/24.04/setup/apache.sh)
if grep -nE 'create 6[0-7][4-7]' scripts/lib/24.04/setup/main.sh scripts/lib/24.04/setup/apache.sh; then
  fail "logrotate creates world-readable logs"
fi
assert_contains "$apache_module" $'/srv/www/*/logs/access.log {\n\tmonthly\n\tmissingok\n\trotate 12\n\tcompress\n\tnotifempty\n\tcreate 640 www-data adm\n}'
# Extract the heredoc inside APACHE_SITE_LOGROTATE="$(cat <<'EOF' ... EOF)" by dropping the assignment lines and
# the final ")" line, then point the paths and owner at the temp tree. -d only parses; it does not rotate anything.
if command -v logrotate >/dev/null; then
  sed -n '/^APACHE_SITE_LOGROTATE="\$($/,/^)"$/p' scripts/lib/24.04/setup/apache.sh | sed '1,2d;$d' | sed '$d' | sed "s#/srv/www#$tmp/www#g; s#www-data adm#$me $grp#" >"$tmp/site.logrotate"
  assert_contains "$(<"$tmp/site.logrotate")" 'logs/error.log {'
  logrotate -d -s "$tmp/lr.state" "$tmp/site.logrotate" >"$tmp/lr.out" 2>&1 || fail "logrotate rejected the site stanzas: $(<"$tmp/lr.out")"
fi

# ---- write_site_auth: root-only file per domain, atomic, refuses symlinks. The temp-file-and-rename keeps a
# reader from seeing a half-written password file; a symlink or a domain containing a path separator would let the
# write escape /etc/lyquix, so both are rejected.
auth="$tmp/site-auth"
write_site_auth "$auth" stg.example.com example review
assert_file_mode "$auth" 700
assert_file_mode "$auth/stg.example.com.env" 600
assert_eq $'AUTH_USER=example\nAUTH_PASSWORD=review' "$(<"$auth/stg.example.com.env")" "site-auth content"
write_site_auth "$auth" stg.example.com example other
assert_eq $'AUTH_USER=example\nAUTH_PASSWORD=other' "$(<"$auth/stg.example.com.env")" "site-auth rewritten"
ln -s "$tmp/target" "$auth/dev.example.com.env"
assert_exit_code 1 write_site_auth "$auth" dev.example.com example review 2>/dev/null
[[ ! -e "$tmp/target" ]] || fail "write_site_auth wrote through a symlink"
assert_exit_code 1 write_site_auth "$auth" '../evil' example review 2>/dev/null
assert_eq "" "$(find "$auth" -name '.site-auth.*')" "no temporary files left"

# ---- url_encode (shared by all three scripts). A branch name can contain any git ref character, so encoding is
# not optional: an unencoded & or # would split the webhook query string. The per-script grep also proves no copy
# of the function was left behind, and that tokens are hex rather than URL-unsafe base64.
assert_eq 'feature%2Fa%20b%26c%3Fd%3De' "$(url_encode 'feature/a b&c?d=e')" "url_encode"
assert_eq 'release-1.0_x~y' "$(url_encode 'release-1.0_x~y')" "url_encode safe chars"
sites_module=$(<scripts/lib/24.04/setup/sites.sh)
assert_contains "$sites_module" 'branch_q=$(url_encode "${branches[$env]}")'
assert_contains "$sites_module" 'token=$(rand_hex 32)'
for script in scripts/lib/24.04/setup/main.sh scripts/sbin/24.04/site-setup.sh scripts/sbin/24.04/secrets-update.sh; do
  assert_contains "$(<"$script")" 'sites_prepare_deploy_config'
  if grep -nE '^url_encode\(\)' "$script"; then fail "$script has its own url_encode"; fi
  if grep -n 'openssl rand -base64' "$script"; then fail "$script still makes base64 tokens"; fi
done
installer=$(<scripts/lib/24.04/setup/main.sh)

# ---- Managed root crontab block. The stub keeps the crontab in a file and reproduces `crontab -l` failing when
# none exists, which is the case that broke the old unguarded implementation. The block fixture is a small
# schedule; the tests below prove one block on a fresh root, replacement on rerun, and preservation of an
# unrelated user entry.
mkdir -p "$tmp/bin"
cat >"$tmp/bin/crontab" <<'EOF'
#!/bin/bash
if [[ "$1" == -l ]]; then [[ -f "$FAKE_CRONTAB" ]] || { echo "no crontab for root" >&2; exit 1; }; cat "$FAKE_CRONTAB"; else cp "$1" "$FAKE_CRONTAB"; fi
EOF
chmod +x "$tmp/bin/crontab"
export FAKE_CRONTAB="$tmp/crontab"
printf '# Daily 00:30 - Daily Backup\n30 0 * * * /usr/local/sbin/daily-backup.sh\n' >"$tmp/block"
# Run the helper under the same ERR trap as the installer. Exit 99 marks an accidental abort: a non-zero command
# that is expected (the first crontab -l on a fresh root) must be handled inside the helper, not by the caller.
cron_install() { ( set -E; trap 'exit 99' ERR; PATH="$tmp/bin:$PATH" crontab_install_block "$tmp/block" ); }
# A fresh root has no crontab: crontab -l fails, which must not abort under the ERR trap
rm -f "$FAKE_CRONTAB"
assert_exit_code 0 cron_install
assert_eq 1 "$(grep -c '^# BEGIN lyquix-lamp managed block' "$FAKE_CRONTAB")" "managed block written"
assert_eq 1 "$(grep -c 'daily-backup.sh' "$FAKE_CRONTAB")" "fresh: one backup entry"
# A rerun replaces the block and keeps an unrelated entry the operator added by hand.
printf '0 1 * * * /usr/bin/other-job\n' >>"$FAKE_CRONTAB"
for _ in 1 2 3; do assert_exit_code 0 cron_install; done
cron=$(<"$FAKE_CRONTAB")
assert_eq 1 "$(grep -c '^# BEGIN lyquix-lamp managed block' <<<"$cron")" "one managed block after reruns"
assert_eq 1 "$(grep -c '^# END lyquix-lamp managed block' <<<"$cron")" "one block end after reruns"
assert_eq 1 "$(grep -c 'daily-backup.sh' <<<"$cron")" "one backup entry after reruns"
assert_eq 1 "$(grep -c 'other-job' <<<"$cron")" "unrelated entry kept"
assert_not_contains "$cron" $'\n\n\n'
assert_exit_code 1 crontab_install_block "$tmp/missing" 2>/dev/null
# The shared cron module installs the installer's block
cron_module=$(<scripts/lib/24.04/setup/cron.sh)
assert_contains "$installer" 'cron_apply_crontab || die "cannot install the root crontab"'
assert_contains "$cron_module" 'crontab_install_block "$block"'
if grep -nE 'crontab -l *>' scripts/lib/24.04/setup/main.sh scripts/lib/24.04/setup/cron.sh; then fail "unguarded crontab -l"; fi

# ---- file-permissions.sh: www-data gets the site, never the generated files. The script is run from a copy whose
# The script copy points at $tmp/lib, and chown is stubbed to record its arguments: that log proves the generated files
# are never handed to the web user even transiently, which a final mode check alone could not show.
fp_lib="$tmp/lib"; mkdir -p "$fp_lib/shared"; cp scripts/lib/24.04/shared/common.sh "$fp_lib/shared/common.sh"
fp_script="$tmp/file-permissions.sh"; sed "s#^LIB_DIR=.*#LIB_DIR=$fp_lib#" scripts/sbin/24.04/file-permissions.sh >"$fp_script"
www="$tmp/www"; s1="$www/one.example.com"
mkdir -p "$s1/public_html/wp-content/themes/t1/node_modules/.bin" "$s1/logs"
for f in "${SITE_CONFIG_FILES[@]}" deploy-config.php deploy.php; do echo x >"$s1/public_html/$f"; chmod 666 "$s1/public_html/$f"; done
echo x >"$s1/.htpasswd"; chmod 666 "$s1/.htpasswd"
echo x >"$s1/public_html/index.php"; chmod 600 "$s1/public_html/index.php"
echo x >"$s1/public_html/wp-content/themes/t1/build.sh"; chmod 600 "$s1/public_html/wp-content/themes/t1/build.sh"
echo x >"$s1/logs/access.log"; chmod 644 "$s1/logs/access.log"
# chown is recorded to prove the generated files are never handed to the web user, even for a moment
cat >"$tmp/bin/chown" <<'EOF'
#!/bin/bash
printf '%s\n' "$*" >>"$CHOWN_LOG"
EOF
chmod +x "$tmp/bin/chown"
cat >"$tmp/bin/install" <<'EOF'
#!/bin/bash
args=(); while [[ $# -gt 0 ]]; do case "$1" in -o|-g) shift ;; *) args+=("$1") ;; esac; shift; done
exec /usr/bin/install "${args[@]}"
EOF
chmod +x "$tmp/bin/install"
export CHOWN_LOG="$tmp/chown.log"; : >"$CHOWN_LOG"
# fp THEMES_ONLY: 0 is a normal run (whole site), 1 is the post-plugin-install theme-only mode. SITE_ROOT and the
# owner/group are overridden because the real defaults (/srv/www, root:www-data) do not exist in the test.
fp() { # fp THEMES_ONLY
  ( PATH="$tmp/bin:$PATH"  SITE_ROOT="$www" WEB_USER=www-data SITE_OWNER=root SITE_GROUP=www-data \
    bash -c '. "$1"; fix_site "$2" "$3"' _ "$fp_script" "$s1" "$1" ) >/dev/null
}
fp 0
for f in "${SITE_CONFIG_FILES[@]}" deploy-config.php deploy.php; do
  if grep -E "^www-data:www-data( .*)? $s1/public_html/$f( |\$)" "$CHOWN_LOG"; then fail "$f handed to the web user"; fi
  grep -qxF "root:www-data $s1/public_html/$f" "$CHOWN_LOG" || fail "ownership of $f not restored to root:www-data"
  assert_file_mode "$s1/public_html/$f" 440
done
if grep -E "^www-data:www-data .*$s1/\.htpasswd" "$CHOWN_LOG"; then fail ".htpasswd handed to the web user"; fi
grep -qxF "root:www-data $s1/.htpasswd" "$CHOWN_LOG" || fail ".htpasswd ownership not restored"
assert_file_mode "$s1/.htpasswd" 640
grep -q "^www-data:www-data .*$s1/public_html/index.php" "$CHOWN_LOG" || fail "site files not handed to the web user"
assert_file_mode "$s1/public_html/index.php" 644
assert_file_mode "$s1/public_html/wp-content/themes/t1/build.sh" 755
assert_file_mode "$s1/logs" 750
assert_file_mode "$s1/logs/access.log" 640
if grep -E "^www-data:www-data .*$s1/logs/access.log" "$CHOWN_LOG"; then fail "logs walked by the recursive chown"; fi
# Theme-only mode also restores the generated files. The web user gets the theme tree (so plugin/theme updates
# work), but wp-config.php stays root-owned: "theme mode" must not mean "skip the config permissions".
chmod 666 "$s1/public_html/wp-config.php"; : >"$CHOWN_LOG"
fp 1
assert_file_mode "$s1/public_html/wp-config.php" 440
if grep -E "^www-data:www-data .*public_html/wp-config.php" "$CHOWN_LOG"; then fail "theme mode touched wp-config.php"; fi
fpscript=$(<scripts/sbin/24.04/file-permissions.sh)
assert_not_contains "$fpscript" 'chown -R www-data:www-data /srv/www/*'
assert_not_contains "$fpscript" 'chmod 440 /srv/www/'

echo "PASS: site files"
