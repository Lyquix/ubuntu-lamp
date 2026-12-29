#!/usr/bin/env bash
# Version: 6.0.0
# Whole-script run of lamp-ubuntu.sh in a sandbox: every absolute system path is moved under a fake root and the
# system commands are stubs that behave like a fresh Ubuntu 24.04 or 26.04 (no root crontab, MySQL root on socket
# auth that gets a password, a conf that does not exist, a git clone without an authorized deploy key...). The ERR
# trap is the real one, so any expected non-zero command that is not handled aborts the run. The script runs the
# feature matrix on 24.04, starting with a default install whose deploy prompt is accepted with Enter.
#
# Needs: bash, php (encryption and template rendering), perl (path retargeting) and tar; it skips when php or perl
# is missing. No root and no network: system commands are stubs and every absolute path points into a temp root.
set -Eeuo pipefail
cd "$(dirname "$0")/.."
repo=$PWD
. tests/lib.sh

# The wrapper test-lamp-flow-26.sh sets these; the default is the full 24.04 matrix. The smoke mode still runs the
# complete installer once (WordPress + local MySQL + tailnet) and then stops before the remaining feature matrix.
UBUNTU_VERSION=${UBUNTU_VERSION:-24.04}
FLOW_MATRIX=${FLOW_MATRIX:-full}
case "$UBUNTU_VERSION" in
24.04) test_php=8.3; test_imagemagick=ImageMagick-6; test_codename=noble ;;
26.04) test_php=8.5; test_imagemagick=ImageMagick-7; test_codename=resolute ;;
*) fail "unsupported test fixture version: $UBUNTU_VERSION" ;;
esac
fake_tag=v6.1.0
fake_version=${fake_tag#v}

# --- Static stage order: each stage banner appears once, in the documented sequence --------------------------
order() { grep -nF "$1" scripts/lib/24.04/setup/main.sh | head -1 | cut -d: -f1 || true; }
starts=(
  '#   STAGE 1 - BOOTSTRAP AND SHARED ASSETS'
  '#   STAGE 2 - ENCRYPTION KEY'
  '#   STAGE 3 - BASE SYSTEM'
  '#   STAGE 4 - UTILITIES AND UNATTENDED UPGRADES'
  '#   STAGE 5 - WEB TIER - APACHE AND PHP'
  '#   STAGE 6 - CERTBOT'
  '#   STAGE 7 - MYSQL SERVER'
  '#   STAGE 8 - MYSQL CLIENT AND DATABASES'
  '#   STAGE 9 - WORDPRESS AND DEPLOY'
  '#   STAGE 10 - SECURITY'
  '#   STAGE 11 - BACKUPS'
  '#   STAGE 12 - ROOT CRONTAB'
  '#   STAGE 13 - WARNINGS AND FINAL STATUS'
)
last=0
for marker in "${starts[@]}"; do
  line=$(order "$marker")
  [[ -n "$line" ]] || fail "missing stage marker: $marker"
  (( line > last )) || fail "stage out of order: $marker"
  [[ $(grep -cF "$marker" scripts/lib/24.04/setup/main.sh) -eq 1 ]] || fail "stage marker is not unique: $marker"
  last=$line
done

# Moved blocks sit in their stage: www-data with the base system, tailnet/SSH and the bad-bot/ModSecurity blocks
# in Security before the firewall and fail2ban, the crontab after the backups and the summary last.
in_order() { # in_order DESCRIPTION PATTERN... : the first match of each pattern follows the previous one
  local desc=$1 prev=0 pattern n file=${IN_ORDER_FILE:-scripts/lib/24.04/setup/main.sh}; shift
  for pattern in "$@"; do
    n=$(grep -nF -- "$pattern" "$file" | head -1 | cut -d: -f1 || true)
    [[ -n "$n" ]] || fail "$desc: missing '$pattern'"
    (( n > prev )) || fail "$desc: '$pattern' is out of order"
    prev=$n
  done
}
in_order "base system" '#   STAGE 3 - BASE SYSTEM' 'system_apply --fresh' '#   STAGE 4 - UTILITIES AND UNATTENDED UPGRADES'
in_order "security" '#   STAGE 10 - SECURITY' 'security_apply_image_policy' 'modsecurity_apply_fresh' \
  'echo "TAILNET AND SSH"' 'ask_yes_no "Use the Headscale tailnet for SSH?"' 'security_apply_fresh || die "failed to apply security configuration"' '#   STAGE 11 - BACKUPS'
in_order "backups and crontab" '#   STAGE 11 - BACKUPS' 'cron_apply_logrotate' '#   STAGE 12 - ROOT CRONTAB' \
  'cron_apply_crontab' '#   STAGE 13 - WARNINGS AND FINAL STATUS'
cron_module=$(<scripts/lib/24.04/setup/cron.sh)
assert_contains "$cron_module" '/var/backups/lyquix/daily.sql {'
assert_contains "$cron_module" 'root-crontab.tpl'
assert_contains "$cron_module" 'crontab_install_block "$block"'
in_order "wordpress stage" '#   STAGE 9 - WORDPRESS AND DEPLOY' 'sites_bundle_render "$SETUP_DIR" --fresh' \
  'install_site_files "$SETUP_DIR/$domain"' 'Configure WP-CLI bootstrap' '#   STAGE 10 - SECURITY'
# SSH: the forwarding edit is validated and reloaded before the tailnet step (both modes), and the public-mode
# authentication check runs after the firewall and fail2ban, inside the shared security module.
IN_ORDER_FILE=scripts/lib/24.04/setup/security.sh in_order "ssh" \
  "-e 's/^[#[:space:]]*X11Forwarding.*/X11Forwarding no/'" 'sshd -t -f "$SECURITY_SSHD_CONFIG"' 'systemctl reload ssh' \
  '. "$SECURITY_TAILNET_LIB"' 'firewall_setup ||' 'service fail2ban restart' 'sshd -T -f "$SECURITY_SSHD_CONFIG"'

command -v php >/dev/null || skip "lamp flow test (php not installed)"
command -v perl >/dev/null || skip "lamp flow test (perl not installed)"

W=$(mktemp -d)
trap 'rm -rf "$W"' EXIT
R="$W/root"; B="$W/bin"; S="$W/state"; A="$W/assets"
mkdir -p "$R" "$B" "$S" "$A/scripts/lib/24.04/shared" "$A/scripts/sbin/24.04" "$A/templates/24.04"

# --- Sandboxed copy of the repository: absolute paths point into the fake root -------------------------------
# Rewrite the paths the installer would touch to live under $ROOT. The negative lookbehind avoids retargeting
# strings that already carry a prefix (e.g. "$ROOT/etc") or path fragments in variables; the certbot/bad-bot
# patterns cover binaries that live in /usr/bin and /usr/sbin rather than under /usr/local. The second pass
# handles literal "\n/path" sequences inside printf strings, which the first pattern's lookbehind deliberately
# skips. Only the exact system directories listed are rewritten, so template placeholders and URLs stay intact.
retarget() {
  ROOT="$R" perl -pe 's{(?<![\w.\$\}/-])/(etc|srv|usr/local|var|root|snap)(?=/)}{$ENV{ROOT}/$1}g; s{(?<![\w.\$\}/-])/usr/bin/certbot}{$ENV{ROOT}/usr/bin/certbot}g; s{(?<![\w.\$\}/-])/usr/sbin/apache-bad-bot-blocker}{$ENV{ROOT}/usr/sbin/apache-bad-bot-blocker}g; s{(?<=\\n)/(etc|srv|usr/local|var|root|snap)(?=/)}{$ENV{ROOT}/$1}g' "$1"
}
# Assemble the versioned asset tree the curl stub packs into a fake vX.Y.Z tag archive, so the launcher exercises
# its real tag download/extract/resolve path without network access.
cp -r templates/24.04/. "$A/templates/24.04/"
cp -R scripts/lib/24.04/* "$A/scripts/lib/24.04/"
cp scripts/sbin/24.04/* "$A/scripts/sbin/24.04/"
if [[ $UBUNTU_VERSION == 26.04 ]]; then
  mkdir -p "$A/scripts/lib/26.04/shared" "$A/templates/26.04/imagemagick"
  cp scripts/lib/26.04/shared/release.sh "$A/scripts/lib/26.04/shared/release.sh"
  cp templates/26.04/imagemagick/policy.xml.tpl "$A/templates/26.04/imagemagick/"
fi
# Retarget every script asset so the installer edits and sources files under the fake root.
while IFS= read -r -d '' asset; do
  retarget "$asset" >"$asset.tmp"
  mv "$asset.tmp" "$asset"
done < <(find "$A/scripts" -type f -print0)
# Replace only the root guard so the test can run unprivileged; the grep proves the substitution matched, because
# a silently unchanged guard would make the whole run abort for the wrong reason.
retarget lamp-ubuntu.sh | sed 's/^\[\[ \$EUID -eq 0 \]\] ||/true ||/' >"$A/lamp-ubuntu.sh"
grep -q '^true ||' "$A/lamp-ubuntu.sh" || fail "could not neutralise the root check"
{
  retarget scripts/lib/24.04/shared/common.sh
  # Downloads are replaced by local archives with the expected layout (checksums are tested in test-supply-chain.sh)
  printf '%s\n' 'download_verified() { cp "$FAKE_DL/$(basename "$1")" "$2"; }'
} >"$A/scripts/lib/24.04/shared/common.sh"
# The tailnet and firewall steps are deliberately only half-working: tailnet reports CIDRs but firewall_setup
# fails, and the bad-bot blocker exits 1. The run must survive all three and list them in the final warnings;
# that is what the assertions after the run check.
mkdir -p "$A/scripts/lib/24.04/setup"
cat >"$A/scripts/lib/24.04/setup/tailnet.sh" <<'EOF'
tailnet_setup() { TAILNET_CIDR4=192.0.2.0/24; TAILNET_CIDR6=2001:db8::/48; echo "tailnet stub" >>"$FAKE_LOG"; }
EOF
cat >"$A/scripts/lib/24.04/setup/firewall.sh" <<'EOF'
firewall_setup() { echo "firewall stub mode=$FIREWALL_MODE" >>"$FAKE_LOG"; return 1; }
firewall_fail2ban_ignoreip() {
  if [[ "$FIREWALL_MODE" == public ]]; then printf 'ignoreip = 127.0.0.1/8 ::1\n'; return 0; fi
  printf 'ignoreip = 127.0.0.1/8 ::1 %s %s\n' "$TAILNET_CIDR4" "$TAILNET_CIDR6"
}
EOF
printf '#!/bin/bash\necho "bad-bot stub" >>"$FAKE_LOG"; exit 1\n' >"$A/scripts/sbin/24.04/apache-bad-bot-blocker.sh"

# Fake downloads: CRS and the WordPress plugin, with the layout the installer checks. Real archives are used so
# extraction, path checks and the plugin include-order assertions exercise the same code as production.
mkdir -p "$W/dl/src/coreruleset-4.31.0/rules" "$W/dl/src/wordpress-rule-exclusions-plugin-1.2.0/plugins"
echo '# crs setup' >"$W/dl/src/coreruleset-4.31.0/crs-setup.conf.example"
echo '# crs rule' >"$W/dl/src/coreruleset-4.31.0/rules/REQUEST-901-INITIALIZATION.conf"
for p in config before; do echo "# wp $p" >"$W/dl/src/wordpress-rule-exclusions-plugin-1.2.0/plugins/wordpress-rule-exclusions-$p.conf"; done
tar -czf "$W/dl/coreruleset-4.31.0-minimal.tar.gz" -C "$W/dl/src" coreruleset-4.31.0
tar -czf "$W/dl/v1.2.0.tar.gz" -C "$W/dl/src" wordpress-rule-exclusions-plugin-1.2.0
printf '#!/usr/bin/env php\n<?php // WP-CLI fixture\n' >"$W/dl/wp-cli-3.0.1.phar"

# --- Fake root seeded like a fresh Ubuntu 24.04 or 26.04 ---------------------------------------------------------
# The installer still edits some distro files in place (sshd_config, pool.d/www.conf, ...), so the fake
# root needs a plausible stock version of each: a missing file would take a different branch and the assertions
# would cover the wrong code path. The contents are minimal, but include every directive the installer greps for.
mkdir -p "$R/etc/ssh" "$R/etc/apache2/mods-available" "$R/etc/apache2/conf-available" "$R/etc/apache2/sites-available" \
  "$R/etc/logrotate.d" "$R/etc/php/$test_php/fpm/pool.d" "$R/etc/php/$test_php/fpm/conf.d" \
  "$R/etc/php/$test_php/mods-available" "$R/etc/mysql/mysql.conf.d" \
  "$R/etc/mysql/conf.d" "$R/etc/modsecurity" "$R/etc/fail2ban" "$R/etc/cron.d" "$R/etc/$test_imagemagick" \
  "$R/etc/sysctl.d" "$R/usr/bin" "$R/usr/sbin" "$R/root" "$R/var/lib/mysql" "$R/var/www" "$R/usr/local/sbin"
printf 'ID=ubuntu\nVERSION_ID="%s"\nVERSION_CODENAME=%s\nPRETTY_NAME="Ubuntu %s LTS"\n' \
  "$UBUNTU_VERSION" "$test_codename" "$UBUNTU_VERSION" >"$R/etc/os-release"
printf '127.0.0.1 localhost\n' >"$R/etc/hosts"
printf '#X11Forwarding yes\n#AllowAgentForwarding yes\n' >"$R/etc/ssh/sshd_config"
printf 'Timeout 300\nMaxKeepAliveRequests 100\nKeepAliveTimeout 5\n#<Directory /srv/>\n#</Directory>\n' >"$R/etc/apache2/apache2.conf"
printf '<IfModule mod_deflate.c>\n</IfModule>\n' >"$R/etc/apache2/mods-available/deflate.conf"
printf '<IfModule mod_mime.c>\n</IfModule>\n' >"$R/etc/apache2/mods-available/mime.conf"
printf 'DirectoryIndex index.html index.cgi index.pl index.php index.xhtml index.htm\n' >"$R/etc/apache2/mods-available/dir.conf"
printf '<IfModule mpm_event_module>\n\tStartServers 2\n\tMinSpareThreads 25\n\tMaxSpareThreads 75\n\tThreadLimit 64\n\tThreadsPerChild 25\n\tMaxRequestWorkers 150\n\tMaxConnectionsPerChild 0\n</IfModule>\n' >"$R/etc/apache2/mods-available/mpm_event.conf"
printf '<IfModule security2_module>\n\tIncludeOptional /etc/modsecurity/*.conf\n</IfModule>\n' >"$R/etc/apache2/mods-available/security2.conf"
printf '/var/log/apache2/*.log {\n\tdaily\n}\n' >"$R/etc/logrotate.d/apache2"
printf 'output_buffering = 4096\nmax_execution_time = 30\n;max_input_vars = 1000\nexpose_php = On\n' >"$R/etc/php/$test_php/fpm/php.ini"
printf 'pm.max_children = 5\npm.start_servers = 2\npm.min_spare_servers = 1\npm.max_spare_servers = 3\n;pm.max_requests = 500\n' >"$R/etc/php/$test_php/fpm/pool.d/www.conf"
printf 'extension=opcache.so\n' >"$R/etc/php/$test_php/mods-available/opcache.ini"
printf '[mysqld]\nuser = mysql\n' >"$R/etc/mysql/mysql.conf.d/mysqld.cnf"
printf 'SecRuleEngine DetectionOnly\n' >"$R/etc/modsecurity/modsecurity.conf-recommended"
printf '<policymap>\n  <policy domain="delegate" rights="none" pattern="URL"/>\n</policymap>\n' >"$R/etc/$test_imagemagick/policy.xml"

# --- Stubs for the system commands ---------------------------------------------------------------------------------
# Most stubs just record their arguments in $FAKE_LOG; the assertions then reconstruct order (for example that
# apachectl configtest ran before systemctl reload) without running Apache. A few reproduce the exact failures of
# a fresh server, which is what makes the ERR-trap handling meaningful.
stub() { printf '#!/bin/bash\n%s\n' "$2" >"$B/$1"; chmod +x "$B/$1"; }
for c in apt-get snap sysctl hostname dpkg-reconfigure systemctl service passwd chsh chown a2enmod a2dismod a2enconf \
  a2ensite a2dissite mysqld apachectl; do
  stub "$c" 'echo "'"$c"' $*" >>"$FAKE_LOG"'
done
# a2disconf fails for a conf that does not exist, like the real one
stub a2disconf 'echo "a2disconf $*" >>"$FAKE_LOG"
for c in "$@"; do case "$c" in security|serve-cgi-bin|charset|other-vhosts-access-log|localized-error-pages) ;; *) echo "ERROR: Conf $c does not exist!" >&2; exit 1 ;; esac; done'
# dpkg-query reports every package as not installed so packages_install_missing always exercises apt-get.
stub dpkg-query 'echo "dpkg-query $*" >>"$FAKE_LOG"
printf "unknown ok not-installed\n"'
# install without owners (the test is not root)
stub install 'args=(); while [[ $# -gt 0 ]]; do case "$1" in -o|-g) shift ;; *) args+=("$1") ;; esac; shift; done; exec /usr/bin/install "${args[@]}"'
stub getent "[[ \"\$1 \$2\" == 'passwd www-data' ]] && echo 'www-data:x:33:33:www-data:$R/var/www:/usr/sbin/nologin'"
# The sandbox runs as an unprivileged user; report the production owner for the root-only MySQL option file so
# verify_mysql_cnf exercises the real ownership policy instead of failing on the test account.
stub stat 'if [[ "$1" == -c && "$2" == "%U:%G" ]]; then echo root:root; else exec /usr/bin/stat "$@"; fi'
stub sudo '[[ "$1" == -u ]] && shift 2; exec "$@"'
stub ssh-keygen 'while [[ $# -gt 0 ]]; do [[ "$1" == -f ]] && f=$2; shift; done; echo key >"$f"; echo "ssh-rsa AAAA test" >"$f.pub"'
stub git 'echo "git $*" >>"$FAKE_LOG"; echo "git@github.com: Permission denied (publickey)." >&2; exit 128'
stub htpasswd 'read -r pass; printf "%s:{stub}\n" "$3" >"$2"'
stub curl 'url=""; out=""
while [[ $# -gt 0 ]]; do
  case "$1" in
    -o) out=$2; shift ;;
    -*) ;;
    *) url=$1 ;;
  esac
  shift
done
case "$url" in
  *api.github.com/repos/Lyquix/ubuntu-lamp/tags*)
    printf "{\"name\":\"v6.0.0\"}\n{\"name\":\"%s\"}\n" "$FAKE_TAG" >"$out"
    exit 0 ;;
  *archive/refs/tags/*.tar.gz)
    tmp=$(mktemp -d) || exit 1
    root="ubuntu-lamp-${FAKE_TAG#v}"
    mkdir -p "$tmp/$root"
    cp -a "$FAKE_ASSET_ROOT/." "$tmp/$root/"
    tar -czf "$out" -C "$tmp" "$root"
    rm -rf "$tmp"
    exit 0 ;;
  *deploy.php)
    printf "<?php // deploy\n" >"$out"; exit 0 ;;
esac
for n in AUTH_KEY SECURE_AUTH_KEY LOGGED_IN_KEY NONCE_KEY AUTH_SALT SECURE_AUTH_SALT LOGGED_IN_SALT NONCE_SALT; do printf "define(\x27%s\x27, \x27salt-%s\x27);\n" "$n" "$n"; done'
# sshd: -t validates (FAKE_SSHD_T_RC makes it reject the config), -T prints an effective policy whose password and
# root-login values come from FAKE_SSHD_PASSWORD / FAKE_SSHD_ROOT, like a stock 24.04 server by default.
stub sshd 'echo "sshd $*" >>"$FAKE_LOG"
case "$1" in
-t) exit "${FAKE_SSHD_T_RC:-0}" ;;
-T) printf "port 22\npermitrootlogin %s\npasswordauthentication %s\nkbdinteractiveauthentication no\nx11forwarding no\nallowagentforwarding no\n" "${FAKE_SSHD_ROOT:-without-password}" "${FAKE_SSHD_PASSWORD:-yes}" ;;
esac'
# Root crontab: a fresh root has none ("no crontab for root", exit 1)
stub crontab 'if [[ "$1" == -l ]]; then [[ -f "$FAKE_STATE/crontab" ]] || { echo "no crontab for root" >&2; exit 1; }; cat "$FAKE_STATE/crontab"; else cp "$1" "$FAKE_STATE/crontab"; fi'
# MySQL: root starts on socket auth (any mysql invocation works) and needs --defaults-extra-file once it has a
# password, which the stub records as a marker after ALTER USER 'root'. CREATE DATABASE/USER without IF NOT EXISTS
# fails when the object already exists, exactly like the server, so a missing guard aborts here.
cat >"$B/mysql" <<'EOF'
#!/bin/bash
args="$*"; sql=""
[[ "$args" == *" -e "* ]] || sql=$(cat)
printf '%s\n--\n%s\n==\n' "$args" "$sql" >>"$FAKE_STATE/mysql.log"
if [[ -f "$FAKE_STATE/root-has-password" ]]; then
  [[ "$args" == *--defaults-extra-file=* ]] || { echo "ERROR 1045 (28000): Access denied for user 'root'@'localhost'" >&2; exit 1; }
fi
[[ "$args" == *"-e SELECT 1"* ]] && exit 0
while IFS= read -r line; do
  if [[ "$line" =~ ^CREATE\ DATABASE\ (IF\ NOT\ EXISTS\ )?\`([^\`]+)\` ]]; then
    if grep -qxF "db ${BASH_REMATCH[2]}" "$FAKE_STATE/objects" 2>/dev/null; then
      [[ -n "${BASH_REMATCH[1]}" ]] || { echo "ERROR 1007 (HY000): Can't create database '${BASH_REMATCH[2]}'; database exists" >&2; exit 1; }
    else echo "db ${BASH_REMATCH[2]}" >>"$FAKE_STATE/objects"; fi
  elif [[ "$line" =~ ^CREATE\ USER\ (IF\ NOT\ EXISTS\ )?\'([^\']+)\' ]]; then
    if grep -qxF "user ${BASH_REMATCH[2]}" "$FAKE_STATE/objects" 2>/dev/null; then
      [[ -n "${BASH_REMATCH[1]}" ]] || { echo "ERROR 1396 (HY000): Operation CREATE USER failed" >&2; exit 1; }
    else echo "user ${BASH_REMATCH[2]}" >>"$FAKE_STATE/objects"; fi
  elif [[ "$line" =~ ^ALTER\ USER\ \'root\' ]]; then
    : >"$FAKE_STATE/root-has-password"
  fi
done <<<"$sql"
EOF
chmod +x "$B/mysql"

# --- Run -------------------------------------------------------------------------------------------------------------
# The prompt answers, in the order the installer asks: continue, hostname, timezone enter, package enter,
# production domain and confirmations, the MySQL server question, the root password (local) or the external
# server's host/port/admin credentials, database name/user/password for production, staging and development,
# the WordPress question, the deploy question (and its branch answers), and finally the tailnet question.
# The three feature globals choose the answers: WORDPRESS=1/0, MYSQL_MODE=local/external, TAILNET=1/0.
answers() { # answers DEPLOY(Y|N|D; D presses Enter to accept the default yes)
  local deploy=$1
  printf '%s\n' Y
  printf '%s\n' web1 '' '' example.com y y y
  if [[ "${MYSQL_MODE:-local}" == external ]]; then
    printf '%s\n' n db.example.com y dbadmin adminpw adminpw
  else
    printf '%s\n' y rootpw1 rootpw1
  fi
  printf '%s\n' ex ex_u p1 p1 ex_stg ex_stg_u p2 p2 ex_dev ex_dev_u p3 p3
  if [[ "${WORDPRESS:-1}" == 1 ]]; then
    printf 'y\n'
    printf '%s\n' "${TEST_TABLE_PREFIX:-}"
  else
    printf 'n\n'
  fi
  case "$deploy" in
    D) printf '\n'; printf '%s\n' 'git@github.com:acme/site.git' main staging development '' ;;
    Y) printf 'y\n'; printf '%s\n' 'git@github.com:acme/site.git' main staging development '' ;;
    N) printf 'n\n' ;;
  esac
  [[ "${TAILNET:-1}" == 1 ]] && printf 'y\n' || printf 'n\n'
  return 0
}
# Run the retargeted installer with the stubs first on PATH and the fixtures exported. The installer is fed
# answers on stdin; there are no environment-variable feature overrides. $rc and $out are left for the
# assertions, and the full output is kept.
run_lamp() { # run_lamp DEPLOY [args...] -> rc, out
  local deploy=$1; shift
  : >"$S/log"
  answers "$deploy" >"$S/answers"
  out=$(env PATH="$B:$PATH" FAKE_LOG="$S/log" FAKE_STATE="$S" FAKE_DL="$W/dl" FAKE_ASSET_ROOT="$A" FAKE_TAG="$fake_tag" \
    bash "$A/lamp-ubuntu.sh" "$@" <"$S/answers" 2>&1) && rc=0 || rc=$?
  printf "%s\n" "$out" >"$S/out"
}
# The setup directory of the run that just finished, as the installer reports it. Picking the newest
# /root/lamp-setup-* by mtime is not reliable when runs follow each other quickly.
run_setup_dir() { sed -n 's/^Generated files and credentials are in \(.*\) (root only)\.$/\1/p' "$S/out" | tail -1; }

# The feature matrix. Every run below is one cell of WordPress x MySQL x tailnet; this checks the facts that must
# follow from the three choices (WordPress files and cron, local or client-only MySQL and its /root/.my.cnf facts, tailnet
# setup against the public-SSH firewall mode and the fail2ban ignore list) so each run proves its label, whichever
# way the selections were entered. It reads the state of the run that just finished ($S/log, $S/crontab, $R).
assert_combo() { # assert_combo LABEL WORDPRESS(1|0) MYSQL(local|external) TAILNET(1|0) DEPLOY(1|0)
  local label=$1 wp=$2 db=$3 ts=$4 deploy=${5:-0} lg cron_now jail site apache_conf expected_env
  lg=$(<"$S/log"); cron_now=$(<"$S/crontab"); jail=$(<"$R/etc/fail2ban/jail.local")
  site="$R/srv/www/example.com/public_html"
  apache_conf=$(<"$R/etc/apache2/conf-available/lyquix.conf")
  assert_eq "CONFIGURE_WORDPRESS=$wp" "$(<"$R/etc/lyquix/features.env")" "[$label] features.env"
  assert_file_mode "$R/etc/lyquix/features.env" 600
  expected_env=$(printf 'SETUP_VERSION=%s\nCONFIGURE_WORDPRESS=%s\nMYSQL_MODE=%s\nUSE_TAILNET=%s\nDEPLOY_ENABLED=%s' \
    "$fake_version" "$wp" "$db" "$ts" "$deploy")
  assert_eq "$expected_env" "$(<"$R/etc/lyquix/setup.env")" "[$label] setup.env"
  assert_file_mode "$R/etc/lyquix/setup.env" 600
  # Assets are installed from the tag archive flattened under /usr/local, without version directories.
  [[ -f "$R/usr/local/lib/lyquix/setup/main.sh" && -f "$R/usr/local/lib/lyquix/shared/setupenv.sh" ]] \
    || fail "[$label] versioned assets were not installed flattened"
  [[ ! -e "$R/usr/local/lib/lyquix/24.04" ]] || fail "[$label] version directory was installed"
  # Swappiness is a managed drop-in, not an edit to the distribution's /etc/sysctl.conf.
  assert_contains "$lg" "sysctl -p $R/etc/sysctl.d/99-lyquix.conf"
  assert_contains "$(<"$R/etc/sysctl.d/99-lyquix.conf")" 'vm.swappiness = 10'
  # The Apache settings are one managed conf-available file; the stock apache2.conf and module files stay untouched.
  assert_contains "$lg" 'a2enconf lyquix'
  assert_not_contains "$lg" 'a2enconf lyquix-security'
  assert_not_contains "$lg" 'a2enconf lyquix-srv-www'
  assert_not_contains "$lg" 'a2enconf lyquix-tuning'
  assert_contains "$(<"$R/etc/apache2/apache2.conf")" 'Timeout 300'
  assert_not_contains "$(<"$R/etc/apache2/apache2.conf")" 'TraceEnable'
  assert_not_contains "$(<"$R/etc/apache2/apache2.conf")" '<Directory /srv/www/>'
  assert_contains "$apache_conf" 'SetEnv WPCONFIG_ENCKEY'
  assert_contains "$apache_conf" 'MaxKeepAliveRequests 200'
  assert_contains "$apache_conf" "<Directory $R/srv/www/>"
  assert_contains "$apache_conf" 'DirectoryIndex disabled'
  assert_contains "$apache_conf" 'DirectoryIndex index.php'
  assert_contains "$apache_conf" 'AddOutputFilterByType DEFLATE image/svg+xml'
  assert_contains "$(<"$R/etc/apache2/mods-available/mpm_event.conf")" 'StartServers 2'
  assert_contains "$(<"$R/etc/apache2/mods-available/deflate.conf")" '<IfModule mod_deflate.c>'
  assert_file_mode "$R/etc/apache2/conf-available/lyquix.conf" 600
  for conf in lyquix-security.conf lyquix-srv-www.conf lyquix-tuning.conf; do
    [[ ! -e "$R/etc/apache2/conf-available/$conf" ]] || fail "[$label] separate conf still written: $conf"
  done
  # Hybrid post-quantum key exchange is only rendered on 26.04, whose OpenSSL 3.5 understands the group name.
  if [[ $UBUNTU_VERSION == 26.04 ]]; then
    assert_contains "$apache_conf" 'SSLOpenSSLConfCmd Groups X25519MLKEM768:X25519:prime256v1:secp384r1'
  else
    assert_not_contains "$apache_conf" 'SSLOpenSSLConfCmd Groups'
  fi
  # The forwarding edit is live in both modes: validated with sshd -t, then SSH is reloaded
  assert_contains "$(<"$R/etc/ssh/sshd_config")" 'AllowAgentForwarding no'
  assert_contains "$lg" "sshd -t -f $R/etc/ssh/sshd_config"
  assert_contains "$lg" 'systemctl reload ssh'
  if [[ $wp == 1 ]]; then
    [[ -f "$site/wp-config.php" ]] || fail "[$label] wp-config.php missing"
    assert_eq 1 "$(grep -c 'wp-cron.sh' <<<"$cron_now")" "[$label] WordPress cron scheduled"
  else
    [[ ! -e "$site/wp-config.php" ]] || fail "[$label] wp-config.php written without WordPress"
    assert_eq 0 "$(grep -c 'wp-cron.sh' <<<"$cron_now")" "[$label] WordPress cron absent"
  fi
  [[ -f "$site/.htaccess" && -f "$R/srv/www/example.com/.htpasswd" ]] || fail "[$label] generated site files missing"
  if [[ $db == local ]]; then
    assert_contains "$lg" 'install mysql-server'
    assert_contains "$lg" 'install mysql-client'
    assert_contains "$cron_now" 'service mysql restart'
    assert_contains "$(<"$R/etc/systemd/system/mysql.service.d/override.conf")" 'LimitNOFILE=65535'
    [[ -f "$R/etc/mysql/mysql.conf.d/zz-lyquix.cnf" ]] || fail "[$label] local MySQL drop-in missing"
    assert_not_contains "$(<"$R/etc/mysql/mysql.conf.d/mysqld.cnf")" 'innodb_redo_log_capacity'
    assert_contains "$(<"$R/root/.my.cnf")" 'host=localhost'
    assert_not_contains "$(<"$R/root/.my.cnf")" 'host=db.example.com'
  else
    assert_contains "$lg" 'install mysql-client'
    assert_not_contains "$lg" 'mysql-server'
    assert_not_contains "$cron_now" 'service mysql restart'
    assert_contains "$(<"$R/root/.my.cnf")" 'host=db.example.com'
  fi
  if [[ $ts == 1 ]]; then
    assert_contains "$lg" 'tailnet stub'
    assert_contains "$lg" 'firewall stub mode=tailnet'
    assert_contains "$jail" 'ignoreip = 127.0.0.1/8 ::1 192.0.2.0/24 2001:db8::/48'
    # Tailnet mode is unchanged: the effective-policy check is public-mode only
    assert_not_contains "$lg" 'sshd -T'
    assert_not_contains "$(<"$S/out")" 'public mode does not enforce key-only SSH'
  else
    assert_contains "$lg" "sshd -T -f $R/etc/ssh/sshd_config"
    assert_not_contains "$lg" 'tailnet stub'
    assert_contains "$lg" 'firewall stub mode=public'
    assert_contains "$jail" 'ignoreip = 127.0.0.1/8 ::1'
    assert_not_contains "$jail" '192.0.2.0/24'
  fi
  assert_eq 1 "$(grep -c '^# BEGIN lyquix-lamp managed block' <<<"$cron_now")" "[$label] one managed cron block"
  assert_contains "$cron_now" 'daily-backup.sh'
}

# Matrix 1/4: WordPress + local MySQL + tailnet + deploy script accepted by pressing Enter at its [Y/n] prompt.
# Enter at the new table-prefix prompt accepts the generated random default.
run_lamp D
[[ $rc -eq 0 ]] || { printf '%s\n' "$out" | tail -n 30 >&2; fail "fresh install aborted (exit $rc)"; }
assert_not_contains "$out" 'failed at'
# The run finished and repeated the problems it could not fix. firewall_setup and the bad-bot blocker were made
# to fail in the stubs above, so these strings prove they are reported as warnings instead of aborting the run.
assert_contains "$out" 'The script executing has finished!'
assert_contains "$out" 'WARNINGS - the setup finished, but these need attention:'
assert_contains "$out" 'bad-bot blocker failed'
assert_contains "$out" 'the firewall step did not complete'
# Default (tailnet) mode: the tailnet is set up, the firewall runs in tailnet mode and fail2ban ignores the tailnet.
assert_contains "$(<"$S/log")" 'tailnet stub'
assert_contains "$(<"$S/log")" 'firewall stub mode=tailnet'
assert_contains "$(<"$R/etc/fail2ban/jail.local")" 'ignoreip = 127.0.0.1/8 ::1 192.0.2.0/24 2001:db8::/48'
assert_combo 'WordPress+local+tailnet' 1 local 1 1
# Production uses the default www canonical name; the site directory stays on the bare domain, which is why
# ServerName (www) and DocumentRoot (/srv/www/example.com) intentionally differ here.
assert_contains "$(<"$R/etc/apache2/sites-available/example.com.conf")" 'ServerName www.example.com'
assert_contains "$(<"$R/etc/apache2/sites-available/example.com.conf")" 'ServerAlias example.com'
assert_contains "$(<"$R/etc/apache2/sites-available/example.com.conf")" 'SetEnv WPCONFIG_CANONICAL_HOST www.example.com'
grep -qE "\\\$table_prefix = 'wp_[0-9a-f]{8}_';" "$R/srv/www/example.com/public_html/wp-config.php" \
  || fail "fresh install did not generate a random table prefix"
[[ -f "$R/usr/local/bin/wp" ]] || fail "fresh install did not install WP-CLI"
assert_file_mode "$R/usr/local/bin/wp" 755
assert_contains "$(<"$R/srv/www/example.com/public_html/.htaccess.production")" 'https://www.example.com/$1'
# a2disconf only names confs that exist on 24.04; the old apache2-conf name would fail and abort under the ERR trap.
assert_contains "$(<"$S/log")" 'a2disconf security'
assert_not_contains "$(<"$S/log")" 'apache2-conf'
# Web tier order: Apache is configured before PHP is installed, and the php-fpm Apache conf is enabled only after
# the PHP-FPM package exists. Bad-bot is optional, so no placeholder is written and Apache never needs it.
installer=$(<"$A/scripts/lib/24.04/setup/main.sh")
apache_module=$(<"$A/scripts/lib/24.04/setup/apache.sh")
php_module=$(<"$A/scripts/lib/24.04/setup/php.sh")
assert_not_contains "$installer" 'BAD_BOT_PLACEHOLDER'
php_line=$(grep -n 'Installing PHP' "$A/scripts/lib/24.04/setup/main.sh" | head -1 | cut -d: -f1)
apache_call=$(grep -n 'apache_apply_fresh' "$A/scripts/lib/24.04/setup/main.sh" | head -1 | cut -d: -f1)
php_call=$(grep -n 'php_apply_fresh' "$A/scripts/lib/24.04/setup/main.sh" | head -1 | cut -d: -f1)
(( php_line < php_call )) || fail "PHP package install must precede php_apply_fresh"
(( apache_call < php_line )) || fail "Apache must be configured before PHP is installed"
assert_contains "$apache_module" 'a2enmod "${APACHE_MODULES_ENABLE[@]}"'
assert_contains "$php_module" 'PHP_FPM_CONF_NAME:=php${PHP_VERSION}-fpm'
assert_contains "$php_module" 'a2enconf "$PHP_FPM_CONF_NAME"'
log_first=$(<"$S/log")
fpm_pkg=$(grep -n "apt-get .*install .*php${test_php}-fpm" <<<"$log_first" | head -1 | cut -d: -f1)
fpm_conf=$(grep -n "^a2enconf php${test_php}-fpm" <<<"$log_first" | head -1 | cut -d: -f1)
[[ -n "$fpm_pkg" && -n "$fpm_conf" ]] || fail "expected php${test_php}-fpm install and a2enconf in the run log"
assert_eq 1 "$(grep -c "^a2enconf php${test_php}-fpm" <<<"$log_first")" "FPM conf enabled once in a fresh run"
(( fpm_pkg < fpm_conf )) || fail "a2enconf php${test_php}-fpm ran before the PHP-FPM package was installed"
# Certbot is installed after the whole web tier so the certificate client's snap does not interleave with the
# Apache/PHP apt installs; first-time issuance stays manual, only the client and its renewal job are installed.
apache_line=$(grep -n 'apache_apply_fresh' "$A/scripts/lib/24.04/setup/main.sh" | head -1 | cut -d: -f1)
certbot_line=$(grep -n 'snap install --classic certbot' "$A/scripts/lib/24.04/setup/main.sh" | cut -d: -f1)
(( apache_line < certbot_line )) || fail "Certbot must be installed after Apache/PHP"
(( php_call < certbot_line )) || fail "Certbot must be installed after PHP"
assert_contains "$apache_module" 'systemctl restart apache2'
snap_line=$(grep -n '^snap install --classic certbot' <<<"$log_first" | head -1 | cut -d: -f1)
[[ -n "$snap_line" ]] || fail "expected the certbot snap install in the run log"
(( fpm_pkg < snap_line )) || fail "certbot snap was installed before the PHP-FPM package"
# MySQL: secured without prompts, every object created. Six rows means three databases and three users (a missing
# or duplicated environment changes the count).
mysql_log=$(<"$S/mysql.log")
assert_contains "$mysql_log" "DELETE FROM mysql.user WHERE User='';"
assert_contains "$mysql_log" 'DROP DATABASE IF EXISTS test;'
assert_eq 6 "$(grep -c '^\(db\|user\) ' "$S/objects")" "databases and users created"
# The connection facts for the maintenance scripts come from /root/.my.cnf; local values in local mode.
assert_contains "$(<"$R/root/.my.cnf")" 'host=localhost'
# Local mode is unchanged: the application accounts are localhost accounts and DB_HOST stays localhost.
assert_eq 3 "$(grep -c "^GRANT ALL PRIVILEGES .*@'localhost'" "$S/mysql.log")" "local grants for localhost"
first_secrets=$(<"$(run_setup_dir)/example.com/wp-secrets.php")
for e in production staging development; do assert_contains "$first_secrets" "'$e' => 'localhost'"; done
# Root crontab: one managed block. A fresh root has no crontab, so this also proves crontab -l was guarded and
# the block was not appended twice.
cron=$(<"$S/crontab")
assert_eq 1 "$(grep -c '^# BEGIN lyquix-lamp managed block' <<<"$cron")" "one managed cron block"
assert_eq 1 "$(grep -c 'daily-backup.sh' <<<"$cron")" "daily backup scheduled once"
assert_eq 1 "$(grep -c 'wp-cron.sh' <<<"$cron")" "WordPress cron scheduled once"
assert_eq 1 "$(grep -c 'service mysql restart' <<<"$cron")" "local MySQL restart scheduled once"
assert_not_contains "$cron" '{{'
assert_file_mode "$S/crontab" 600
# Site auth for wp-cron is root-only and exists for staging and development only: production is public, so a
# production .env would be both unnecessary and a plaintext password on the production host.
for d in stg.example.com dev.example.com; do
  assert_file_mode "$R/etc/lyquix/site-auth/$d.env" 600
  assert_eq $'AUTH_USER=example\nAUTH_PASSWORD=review' "$(<"$R/etc/lyquix/site-auth/$d.env")" "site-auth $d"
done
[[ ! -e "$R/etc/lyquix/site-auth/example.com.env" ]] || fail "production must not get a site-auth file"
# Generated files are installed read-only (0440) and root-owned; .htpasswd is 0640 and the log directory 0750 so
# neither the web user nor other local users can modify config or read webhook tokens from logs.
for d in example.com stg.example.com dev.example.com; do
  assert_file_mode "$R/srv/www/$d/public_html/wp-config.php" 440
  assert_file_mode "$R/srv/www/$d/.htpasswd" 640
  assert_file_mode "$R/srv/www/$d/logs" 750
done
# ModSecurity: plugin installed, configuration tested before the reload. The line numbers are compared rather
# than the files because a reload with a broken config would take Apache down in production.
[[ -f "$R/etc/modsecurity/plugins/wordpress-rule-exclusions-before.conf" ]] || fail "CRS WordPress plugin not installed"
log=$(<"$S/log")
[[ "$(grep -n '^apachectl configtest' <<<"$log" | head -1 | cut -d: -f1)" -lt "$(grep -n '^systemctl reload apache2' <<<"$log" | tail -1 | cut -d: -f1)" ]] \
  || fail "apache reloaded before the ModSecurity configtest"
# The deploy key is generated and the clone is attempted; without an authorized key the clone is expected to fail
# without aborting the install.
assert_contains "$(<"$S/log")" 'git clone --depth=1 --branch main git@github.com:acme/site.git'
assert_contains "$out" 'git clone did not complete'
# Webhook tokens are 256-bit hex (64 hex chars) and branch names are URL-encoded. The setup directory holds the
# credentials for the deploy configuration just entered.
setup=$(dirname "$(ls "$R"/root/lamp-setup-*/example.com/deploy-config.php)")
grep -q 'production webhook: https://www.example.com/deploy.php?t=[0-9a-f]\{64\}&b=main$' "$setup/credentials.txt" || fail "webhook token format"
[[ -f "$R/srv/www/example.com/public_html/deploy-config.php" ]] || fail "deploy-config.php not installed"
assert_file_mode "$R/srv/www/example.com/public_html/deploy-config.php" 440
# PHP ini and OPcache: the values reach the files under the fake root, the stock values they replace are gone, and
# the install left exactly one line per key. Counting lines (not just matching values) is what proves the
# commented-out max_input_vars was replaced rather than joined by a second, conflicting line.
# PHP scalar settings live in a managed FPM conf.d file; the stock php.ini is left untouched and no .orig backup
# is created for it.
php_ini=$(<"$R/etc/php/$test_php/fpm/php.ini")
assert_contains "$php_ini" 'output_buffering = 4096'
assert_contains "$php_ini" 'max_execution_time = 30'
assert_contains "$php_ini" ';max_input_vars = 1000'
assert_contains "$php_ini" 'expose_php = On'
[[ ! -e "$R/etc/php/$test_php/fpm/php.ini.orig" ]] || fail "installer created php.ini.orig for an unedited file"
php_dropin=$(<"$R/etc/php/$test_php/fpm/conf.d/99-lyquix.ini")
assert_contains "$php_dropin" 'output_buffering = Off'
assert_contains "$php_dropin" 'max_execution_time = 60'
assert_contains "$php_dropin" 'error_reporting = E_ALL & ~E_NOTICE & ~E_DEPRECATED'
assert_not_contains "$php_dropin" 'E_STRICT'
assert_contains "$php_dropin" 'post_max_size = 50M'
assert_contains "$php_dropin" 'upload_max_filesize = 50M'
assert_contains "$php_dropin" 'max_input_vars = 10000'
assert_contains "$php_dropin" 'memory_limit = 256M'
assert_contains "$php_dropin" 'expose_php = Off'
assert_contains "$php_dropin" 'short_open_tag = Off'
assert_contains "$php_dropin" 'cgi.fix_pathinfo = 0'
assert_contains "$php_dropin" 'session.use_strict_mode = 1'
assert_contains "$php_dropin" 'session.cookie_samesite = Lax'
for key in output_buffering max_execution_time error_reporting post_max_size upload_max_filesize max_input_vars; do
  assert_eq 1 "$(grep -cE "^[[:space:]]*$key[[:space:]]*=" <<<"$php_dropin")" "one $key line"
done
assert_not_contains "$php_dropin" 'log_errors_max_len'
assert_file_mode "$R/etc/php/$test_php/fpm/conf.d/99-lyquix.ini" 644
# ImageMagick: the stock policy is preserved once, and the managed policy denies every coder/delegate except the
# web raster formats. PDF and SVG are intentionally absent from the allowlist.
im_policy=$(<"$R/etc/$test_imagemagick/policy.xml")
im_orig=$(<"$R/etc/$test_imagemagick/policy.xml.orig")
assert_contains "$im_orig" '<policy domain="delegate" rights="none" pattern="URL"/>'
assert_contains "$im_policy" '<policy domain="coder" rights="none" pattern="*"/>'
assert_contains "$im_policy" '<policy domain="delegate" rights="none" pattern="*"/>'
assert_contains "$im_policy" 'pattern="{GIF,GIF87,JPEG,JPG,JPE,PNG,WEBP,AVIF,HEIC,HEIF,ICO,ICON,CUR,BMP,BMP2,BMP3,TIFF,TIFF64}"'
if [[ $test_imagemagick == ImageMagick-7 ]]; then
  assert_contains "$im_policy" '<policy domain="module" rights="none" pattern="{MSL,MVG,URL,VIDEO}"/>'
else
  assert_not_contains "$im_policy" '<policy domain="module"'
fi
assert_file_mode "$R/etc/$test_imagemagick/policy.xml" 644
assert_file_mode "$R/etc/$test_imagemagick/policy.xml.orig" 644
opcache_ini=$(<"$R/etc/php/$test_php/fpm/conf.d/99-lyquix-opcache.ini")
assert_contains "$opcache_ini" 'opcache.enable = 1'
assert_contains "$opcache_ini" 'opcache.validate_timestamps = 1'
assert_contains "$opcache_ini" 'opcache.revalidate_freq = 2'
assert_not_contains "$opcache_ini" 'opcache.enable_cli'
for key in enable validate_timestamps revalidate_freq; do
  assert_eq 1 "$(grep -cE "^[[:space:]]*opcache\.$key[[:space:]]*=" <<<"$opcache_ini")" "one opcache.$key line"
done
# The FPM pool uses the same set_php_ini helper: the commented stock pm.max_requests line is replaced, not
# duplicated, and every sizing value ends up as exactly one active line.
www_conf=$(<"$R/etc/php/$test_php/fpm/pool.d/www.conf")
for key in pm.max_children pm.start_servers pm.min_spare_servers pm.max_spare_servers pm.max_requests; do
  key_re=${key//./\\.}
  assert_eq 1 "$(grep -cE "^[[:space:]]*$key_re[[:space:]]*=" <<<"$www_conf")" "one $key line"
done
assert_contains "$www_conf" 'pm.max_requests = 1000'
assert_not_contains "$www_conf" ';pm.max_requests'

# The 26.04 wrapper runs one complete smoke install; the remaining combinations exercise the same installer with
# external MySQL, no WordPress and no tailnet, and are covered by the 24.04 matrix.
if [[ "$FLOW_MATRIX" == smoke ]]; then
  echo "PASS: lamp flow (Ubuntu $UBUNTU_VERSION smoke)"
  exit 0
fi

# External MySQL on a clean host: the server is not touched and not installed, only the client is. The prompt
# supplies the remote host/admin, /root/.my.cnf points at the remote server, the databases and users are still
# created through it, and none of the local-server steps run. The local server state is removed first so this is
# a fresh external install.
rm -f "$S/root-has-password" "$S/objects" "$S/mysql.log" "$R/root/.my.cnf"    "$R/etc/systemd/system/mysql.service.d/override.conf" "$R/etc/mysql/mysql.conf.d/zz-lyquix.cnf"
touch "$S/mysql.log"
# Matrix 2/4: WordPress + external MySQL + no tailnet (public SSH firewall mode).
TEST_TABLE_PREFIX=custom_wp_ MYSQL_MODE=external TAILNET=0 run_lamp N
[[ $rc -eq 0 ]] || { printf '%s\n' "$out" | tail -n 30 >&2; fail "external MySQL run aborted (exit $rc)"; }
assert_contains "$(<"$R/srv/www/example.com/public_html/wp-config.php")" "\$table_prefix = 'custom_wp_';"
assert_not_contains "$out" 'failed at'
# Public mode: sshd still allows password login (the stub's stock policy), which is reported, not changed
assert_contains "$out" 'public mode does not enforce key-only SSH and sshd currently allows: passwordauthentication yes'
assert_not_contains "$(<"$S/log")" 'PasswordAuthentication'
assert_combo 'WordPress+external+no tailnet' 1 external 0 0
ext_log=$(<"$S/log")
assert_contains "$ext_log" 'apt-get -y -q --no-install-recommends install mysql-client'
assert_not_contains "$ext_log" 'mysql-server'
assert_not_contains "$ext_log" 'systemctl restart mysql'
assert_not_contains "$ext_log" 'systemctl enable mysql'
assert_not_contains "$ext_log" 'service mysql restart'
ext_cron=$(<"$S/crontab")
assert_not_contains "$ext_cron" 'service mysql restart'
assert_contains "$ext_cron" 'service apache2 restart'
assert_eq 1 "$(grep -c 'daily-backup.sh' <<<"$ext_cron")" "daily backup scheduled with external MySQL"
assert_eq 1 "$(grep -c 'wp-cron.sh' <<<"$ext_cron")" "WordPress cron scheduled with external MySQL"
[[ ! -e "$R/etc/systemd/system/mysql.service.d/override.conf" ]] || fail "external run wrote the local mysql systemd override"
[[ ! -e "$R/etc/mysql/mysql.conf.d/zz-lyquix.cnf" ]] || fail "external run rendered the local mysql config"
ext_cnf=$(<"$R/root/.my.cnf")
assert_contains "$ext_cnf" 'host=db.example.com'
assert_contains "$ext_cnf" 'port=3306'
assert_contains "$ext_cnf" 'user=dbadmin'
assert_not_contains "$ext_cnf" 'host=localhost'
assert_file_mode "$R/root/.my.cnf" 600
ext_mysql=$(<"$S/mysql.log")
assert_not_contains "$ext_mysql" 'DELETE FROM mysql.user'
assert_not_contains "$ext_mysql" 'ALTER USER '"'root'"
assert_eq 6 "$(grep -c '^\(db\|user\) ' "$S/objects")" "databases and users created on the external server"
# The application accounts are created for the entered user host and wp-secrets.php points at the remote host; no
# account is bound to localhost in this mode.
for stmt in 'CREATE USER IF NOT EXISTS' 'ALTER USER' 'GRANT ALL PRIVILEGES'; do
  assert_eq 3 "$(grep -c "^$stmt .*@'%'" "$S/mysql.log")" "[$stmt] statements for the remote user host"
done
assert_not_contains "$(grep -E "^(CREATE USER|GRANT)" "$S/mysql.log")" "@'localhost'"
ext_secrets=$(<"$(run_setup_dir)/example.com/wp-secrets.php")
for e in production staging development; do assert_contains "$ext_secrets" "'$e' => 'db.example.com'"; done
assert_not_contains "$ext_secrets" "'production' => 'localhost'"

# Matrix 3/4: no WordPress + local MySQL + tailnet (deploy still selected): the WordPress-specific files, cron job, helpers and log rotation are
# absent, while the generic .htaccess, the deploy files and the site-auth files are generated. The sites are
# removed first (and the WordPress leftovers of the earlier runs with them) so every assertion describes this
# run only; the crontab is kept so the managed block is proven to be replaced without the WP-Cron entry.
# The MySQL state of the external run is removed too, so this is a clean local host.
rm -rf "$R/srv/www" "$R/var/www/.wp-cli" "$R/etc/logrotate.d/wordpress" "$R/etc/logrotate.d/lyquix-wp-cron"
rm -f "$S/root-has-password" "$S/objects" "$S/mysql.log" "$R/root/.my.cnf"
touch "$S/mysql.log"
WORDPRESS=0 run_lamp Y
[[ $rc -eq 0 ]] || { printf '%s\n' "$out" | tail -n 30 >&2; fail "non-WordPress run aborted (exit $rc)"; }
assert_not_contains "$out" 'failed at'
nwp="$R/srv/www/example.com/public_html"
for d in example.com stg.example.com dev.example.com; do
  [[ ! -e "$R/srv/www/$d/public_html/wp-config.php" ]] || fail "non-WordPress run wrote wp-config.php for $d"
  [[ ! -e "$R/srv/www/$d/public_html/wp-secrets.php" ]] || fail "non-WordPress run wrote wp-secrets.php for $d"
  [[ -f "$R/srv/www/$d/public_html/.htaccess" ]] || fail ".htaccess missing for $d"
  assert_file_mode "$R/srv/www/$d/public_html/.htaccess" 440
done
for f in wp-config.php wp-secrets.php; do
  [[ -n "$(run_setup_dir)" && ! -e "$(run_setup_dir)/example.com/$f" ]] || fail "setup directory holds $f"
done
nwp_cron=$(<"$S/crontab")
assert_not_contains "$nwp_cron" 'wp-cron.sh'
assert_not_contains "$nwp_cron" 'WordPress cron'
assert_eq 1 "$(grep -c '^# BEGIN lyquix-lamp managed block' <<<"$nwp_cron")" "one managed cron block without WordPress"
assert_eq 1 "$(grep -c 'daily-backup.sh' <<<"$nwp_cron")" "daily backup still scheduled without WordPress"
for job in apache-bad-bot-blocker.sh certbot-renew.sh 'service mysql restart'; do
  assert_eq 1 "$(grep -c -- "$job" <<<"$nwp_cron")" "cron entry [$job] without WordPress"
done
[[ ! -e "$R/usr/local/sbin/wp-cron.sh" && ! -e "$R/usr/local/lib/lyquix/wp/wp-cli-bootstrap.php" ]] || fail "WordPress helpers installed"
[[ ! -e "$R/var/www/.wp-cli/config.yml" ]] || fail "WP-CLI bootstrap configured without WordPress"
[[ ! -e "$R/etc/logrotate.d/wordpress" && ! -e "$R/etc/logrotate.d/lyquix-wp-cron" ]] || fail "WordPress log rotation installed"
[[ -f "$R/etc/logrotate.d/daily-backup" ]] || fail "non-WordPress logrotate for backups missing"
nwp_htaccess=$(<"$nwp/.htaccess")
assert_not_contains "$nwp_htaccess" 'RewriteRule'
assert_not_contains "$nwp_htaccess" 'Require all denied'
assert_not_contains "$nwp_htaccess" 'FilesMatch'
assert_not_contains "$nwp_htaccess" 'BEGIN WordPress'
assert_not_contains "$nwp_htaccess" 'wp-json'
assert_not_contains "$nwp_htaccess" 'author='
assert_not_contains "$nwp_htaccess" 'xmlrpc'
# Deploy stays independent of WordPress, with its .htaccess fragments, and the site-auth files are still written.
for f in deploy-config.php deploy.php .htaccess.production .htaccess.staging .htaccess.development .htaccess.redirects .htaccess.404; do
  [[ -f "$nwp/$f" ]] || fail "$f missing without WordPress"
done
assert_file_mode "$nwp/deploy-config.php" 440
assert_file_mode "$R/etc/lyquix/site-auth/stg.example.com.env" 600
assert_file_mode "$R/srv/www/example.com/.htpasswd" 640
assert_eq 6 "$(grep -c '^\(db\|user\) ' "$S/objects")" "databases and users created without WordPress"
assert_combo 'no WordPress+local+tailnet' 0 local 1 1

# Matrix 4/4: no WordPress + external MySQL + no tailnet. The remote server is reset to a fresh one and the local
# server's files are dropped; none of the WordPress artifacts may appear, and the deploy files are still generated.
# The local MySQL state is removed as well, so this is a clean host and no previous option file
# exists to keep. sshd is configured key-only here, so public mode has nothing to warn about.
rm -rf "$R/srv/www"
rm -f "$S/root-has-password" "$S/objects" "$S/mysql.log" "$R/etc/systemd/system/mysql.service.d/override.conf" "$R/etc/mysql/mysql.conf.d/zz-lyquix.cnf" \
  "$R/root/.my.cnf"
touch "$S/mysql.log"
export FAKE_SSHD_PASSWORD=no FAKE_SSHD_ROOT=prohibit-password
WORDPRESS=0 MYSQL_MODE=external TAILNET=0 run_lamp Y
unset FAKE_SSHD_PASSWORD FAKE_SSHD_ROOT
[[ $rc -eq 0 ]] || { printf '%s\n' "$out" | tail -n 30 >&2; fail "non-WordPress external public run aborted (exit $rc)"; }
assert_not_contains "$out" 'failed at'
assert_not_contains "$out" 'public mode does not enforce key-only SSH'
assert_combo 'no WordPress+external+no tailnet' 0 external 0 1
for f in deploy-config.php deploy.php .htaccess.production; do
  [[ -f "$nwp/$f" ]] || fail "$f missing without WordPress on an external server"
done
[[ ! -e "$R/usr/local/sbin/wp-cron.sh" && ! -e "$R/var/www/.wp-cli/config.yml" ]] || fail "WordPress helpers installed (external, no WordPress)"
assert_eq 6 "$(grep -c '^\(db\|user\) ' "$S/objects")" "databases and users created on the external server without WordPress"

# A configuration that sshd -t rejects after the forwarding edit stops the run before SSH is reloaded.
export FAKE_SSHD_T_RC=1
MYSQL_MODE=external TAILNET=0 run_lamp N
unset FAKE_SSHD_T_RC
[[ $rc -ne 0 ]] || fail "a rejected sshd configuration was accepted"
assert_contains "$out" "sshd -t rejects $R/etc/ssh/sshd_config after disabling agent/X11 forwarding"
assert_not_contains "$(<"$S/log")" 'systemctl reload ssh'
assert_not_contains "$(<"$S/log")" 'firewall stub'

echo "PASS: lamp flow"
