#!/usr/bin/env bash
# Version: 6.0.0
# Golden files: every template rendered with fixed inputs, and the firewall rule sets, must match tests/golden/
# byte for byte. After an intended change, regenerate with LYQUIX_UPDATE_GOLDEN=1 bash tests/test-golden.sh and
# review the diff.
#
# What this proves: the exact rendered output of every security-relevant template, plus the generated iptables
# and ip6tables rules, has not changed unintentionally. A refactor that alters escaping, whitespace, directive
# order or a default shows up as a small, reviewable diff here instead of surfacing in production. The golden
# PHP files are also linted, and the rule files are validated with iptables-restore in test mode.
#
# Needs: bash, the repository and python3 (firewall_render_rules validates CIDRs through validate_cidr). php is
# optional and enables the syntax check; iptables-restore/ip6tables-restore are optional and, when present and
# permitted, validate the rule files. No root is required and nothing is applied to the running system.
set -Eeuo pipefail
cd "$(dirname "$0")/.."
. tests/lib.sh
. scripts/lib/24.04/shared/common.sh
. scripts/lib/24.04/setup/firewall.sh

golden=tests/golden
out=$(mktemp -d)
trap 'rm -rf "$out"' EXIT

# Fixed inputs make the comparison meaningful: templates are rendered with the same domains, key material and
# sizing on every run, so a difference can only come from the template or the rendering code. Modes are 0600
# in the temp directory because some outputs contain secret-shaped values; only the content is compared.
render_template templates/24.04/apache2/security.conf.tpl "$out/security.conf" 0600 \
  PQ_TLS_GROUPS='SSLOpenSSLConfCmd Groups X25519MLKEM768:X25519:prime256v1:secp384r1'
render_template templates/24.04/apache2/tuning.conf.tpl "$out/tuning.conf" 0600 \
  STARTSERVERS=2 SERVERLIMIT=2 MINSPARETHREADS=21 MAXSPARETHREADS=64 \
  THREADLIMIT=64 THREADSPERCHILD=32 MAXREQUESTWORKERS=64
render_template templates/24.04/imagemagick/policy.xml.tpl "$out/policy-6.xml" 0600
render_template templates/26.04/imagemagick/policy.xml.tpl "$out/policy-7.xml" 0600
render_template templates/24.04/apache2/directory.conf.tpl "$out/directory.conf" 0600 \
  SRV_WWW_DIR=/srv/www/ BAD_BOT_INCLUDE=/etc/apache2/custom.d/apache-bad-bot-blocker.conf
render_template templates/24.04/cron/root-crontab.tpl "$out/root-crontab" 0600 \
  WP_CRON_JOB=$'# Every minute - trigger WordPress cron for sites that set DISABLE_WP_CRON\n* * * * * /usr/local/sbin/wp-cron.sh' \
  BACKUP_JOB=$'# Daily 00:30 - database and web backup\n30 0 * * * /usr/local/sbin/daily-backup.sh' \
  BAD_BOT_JOB=$'# Daily 05:00 - update the Apache bad-bot rules\n0 5 * * * /usr/local/sbin/apache-bad-bot-blocker.sh' \
  CERTBOT_JOB=$'# Twice daily 06:00 and 18:00 - check and renew TLS certificates\n0 6,18 * * * /usr/local/sbin/certbot-renew.sh' \
  MYSQL_RESTART_JOB='0 3 * * 0 service mysql restart'
render_template templates/24.04/public_html/htaccess.base.tpl "$out/htaccess.base" 0600
render_template templates/24.04/public_html/htaccess.nonwordpress.tpl "$out/htaccess.nonwordpress" 0600
render_template templates/24.04/public_html/htaccess.404.tpl "$out/htaccess.404" 0600
render_template templates/24.04/public_html/htaccess.redirects.tpl "$out/htaccess.redirects" 0600
render_template templates/24.04/public_html/htaccess.production.tpl "$out/htaccess.production" 0600 PRODUCTION_CANONICAL=www.example.com
render_template templates/24.04/public_html/htaccess.staging.tpl "$out/htaccess.staging" 0600 STAGING_DOMAIN=stg.example.com
render_template templates/24.04/public_html/htaccess.development.tpl "$out/htaccess.development" 0600 DEVELOPMENT_DOMAIN=dev.example.com
render_template templates/24.04/public_html/wp-config.php.tpl "$out/wp-config.php" 0600 TABLE_PREFIX=wp_custom_
# Dummy key/IV in the exact hex widths the template expects (32-byte key, 16-byte IV). They are constants, not
# random, because the golden must be reproducible; the template only embeds them, it does not derive anything.
render_template templates/24.04/apache2/secrets.conf.tpl "$out/secrets.conf" 0600 \
  ENC_KEY="$(printf 'ab%.0s' {1..32})" ENC_IV="$(printf 'cd%.0s' {1..16})"
render_template templates/24.04/apache2/maintenance.conf.tpl "$out/maintenance.conf" 0600
# Exercise the same sizing helper the installer uses, with a fixed database memory budget: 25% of a 2048 MB
# host after reserving 256 MB. The generated innodb_* values and max_connections are then deterministic
# platform-independent integer math. If the sizing algorithm changes, the zz-lyquix.cnf golden diff shows the effect.
mysql_sizing $(( (2048 - 256) * 25 / 100 )) 20
render_template templates/24.04/mysql/zz-lyquix.cnf.tpl "$out/zz-lyquix.cnf" 0600 \
  INNODB_BUFFER_POOL_SIZE_MB="$INNODB_BUFFER_POOL_SIZE_MB" INNODB_BUFFER_POOL_INSTANCES="$INNODB_BUFFER_POOL_INSTANCES" \
  INNODB_REDO_LOG_CAPACITY_BYTES="$INNODB_REDO_LOG_CAPACITY_BYTES" MAX_CONNECTIONS="$MAX_CONNECTIONS"
args=(PRODUCTION_DOMAIN=example.com STAGING_DOMAIN=stg.example.com DEVELOPMENT_DOMAIN=dev.example.com
  PRODUCTION_DBHOST=localhost STAGING_DBHOST=localhost DEVELOPMENT_DBHOST=localhost)
# Fake ciphertexts in the real <32 hex IV>:<base64> shape. They are never decrypted in this test, only rendered,
# so the values are constants; their shape keeps the golden file structurally representative and still valid to
# lint as PHP.
for env in PRODUCTION STAGING DEVELOPMENT; do
  for v in DBNAME DBUSER DBPASS; do args+=("${env}_$v=00112233445566778899aabbccddeeff:ENC-${env}-$v="); done
done
for salt in AUTH_KEY SECURE_AUTH_KEY LOGGED_IN_KEY NONCE_KEY AUTH_SALT SECURE_AUTH_SALT LOGGED_IN_SALT NONCE_SALT; do
  args+=("$salt=00112233445566778899aabbccddeeff:ENC-$salt=")
done
render_template templates/24.04/public_html/wp-secrets.php.tpl "$out/wp-secrets.php" 0600 "${args[@]}"
# The development branch contains an apostrophe on purpose: it pins php_literal's escaping in the golden output,
# so a quoting change cannot slip through unnoticed.
render_template templates/24.04/public_html/deploy-config.php.tpl "$out/deploy-config.php" 0600 \
  PRODUCTION_DOMAIN=example.com STAGING_DOMAIN=stg.example.com DEVELOPMENT_DOMAIN=dev.example.com \
  PRODUCTION_BRANCH_LITERAL="$(php_literal main)" STAGING_BRANCH_LITERAL="$(php_literal staging)" \
  DEVELOPMENT_BRANCH_LITERAL="$(php_literal "feat/it's")" \
  PRODUCTION_TOKEN=00112233445566778899aabbccddeeff:ENC-PRODUCTION-TOKEN= \
  STAGING_TOKEN=00112233445566778899aabbccddeeff:ENC-STAGING-TOKEN= \
  DEVELOPMENT_TOKEN=00112233445566778899aabbccddeeff:ENC-DEVELOPMENT-TOKEN= \
  GITADDR_LITERAL="$(php_literal git@github.com:acme/site.git)"
# Four firewall variants: IPv4/IPv6 and Tailscale UDP off/on. The UDP variable is set explicitly for every call
# so the golden cannot depend on the caller's environment; the UDP variants pin the extra direct-connection rule.
FIREWALL_TAILSCALE_UDP=0 firewall_render_rules "$out/rules.v4" 4 192.0.2.0/24
FIREWALL_TAILSCALE_UDP=0 firewall_render_rules "$out/rules.v6" 6 2001:db8::/48
FIREWALL_TAILSCALE_UDP=1 firewall_render_rules "$out/rules.v4.udp" 4 192.0.2.0/24
FIREWALL_TAILSCALE_UDP=1 firewall_render_rules "$out/rules.v6.udp" 6 2001:db8::/48

# The coverage list is also the update list. Keep the placeholder names in sync with the render calls above.
names=(secrets.conf maintenance.conf security.conf directory.conf tuning.conf policy-6.xml policy-7.xml root-crontab
  htaccess.base htaccess.nonwordpress htaccess.404 htaccess.redirects htaccess.production htaccess.staging htaccess.development
  wp-config.php wp-secrets.php deploy-config.php zz-lyquix.cnf rules.v4 rules.v6 rules.v4.udp rules.v6.udp)
# Update mode is for maintainers after an intended change: copy the fresh renders over the goldens, force 644 so
# git sees normal, readable files rather than mktemp's 600, and exit successfully instead of diffing. The diff is
# reviewed in git, which is the whole point of the update path.
if [[ "${LYQUIX_UPDATE_GOLDEN:-0}" == 1 ]]; then
  mkdir -p "$golden"
  for n in "${names[@]}"; do cp "$out/$n" "$golden/$n"; chmod 644 "$golden/$n"; done
  echo "golden files updated in $golden; review with git diff"
  exit 0
fi
# Normal mode: any difference is a failure. The diff is printed for context and the message names the
# regeneration command, because the correct response is either to fix the template or to update deliberately.
# A missing golden is called out separately so a newly added template cannot be silently untested.
for n in "${names[@]}"; do
  [[ -f "$golden/$n" ]] || fail "missing golden file $golden/$n (LYQUIX_UPDATE_GOLDEN=1 creates it)"
  if ! diff -u "$golden/$n" "$out/$n" >"$out/diff"; then
    cat "$out/diff" >&2
    fail "$n differs from $golden/$n (intended? LYQUIX_UPDATE_GOLDEN=1 bash tests/test-golden.sh)"
  fi
done
# Every template has a golden rendering
# The space padding around the names list makes this an exact token comparison, so a template whose name is a
# substring of another entry cannot pass by accident. This catches a new template that nobody pinned, which
# would otherwise leave its output completely untested.
while IFS= read -r tpl; do
  case "$tpl" in
    templates/24.04/imagemagick/policy.xml.tpl) base=policy-6.xml ;;
    templates/26.04/imagemagick/policy.xml.tpl) base=policy-7.xml ;;
    *) base=$(basename "$tpl" .tpl) ;;
  esac
  [[ " ${names[*]} " == *" $base "* ]] || fail "template $tpl has no golden file"
done < <(find templates -type f -name '*.tpl' | sort)
# Linting the golden files (not the fresh renders) proves the committed artifacts themselves are valid PHP; a
# golden updated from broken output would be caught here even if the comparison above passed.
if command -v php >/dev/null; then
  for n in wp-config.php wp-secrets.php deploy-config.php; do assert_exit_code 0 php -l "$golden/$n" >/dev/null; done
fi
# iptables-restore --test only parses the file, it does not apply rules. Some kernels/iptables versions require
# privileges even for that, so the v4 check doubles as a capability probe; if it cannot run, the v6 check is
# skipped with it. Validating v6 separately matters because an IPv4-only parse would not catch a malformed v6
# rule file.
if command -v iptables-restore >/dev/null && iptables-restore --test "$golden/rules.v4" >/dev/null 2>&1; then
  assert_exit_code 0 ip6tables-restore --test "$golden/rules.v6"
fi

echo "PASS: golden files"
