#!/usr/bin/env bash
# Version: 6.0.0
# Tests launch/sync: black-box execution of site-sync.sh with stubbed system commands,
# temporary sites, database state, deploy CLI stub and Apache maintenance trace.
set -Eeuo pipefail
cd "$(dirname "$0")/.."
. tests/lib.sh

repo=$PWD
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT

mkdir -p "$work/lib" "$work/lib/shared" "$work/lib/sync" "$work/bin" "$work/trace"
cp scripts/lib/24.04/shared/common.sh "$work/lib/shared/common.sh"
cp scripts/lib/24.04/sync/main.sh scripts/lib/24.04/sync/config.sh \
  scripts/lib/24.04/sync/preflight.sh scripts/lib/24.04/sync/transfer.sh "$work/lib/sync/"
cp -r templates/24.04 "$work/lib/templates"
sed 's/^require_root$/:/' scripts/sbin/24.04/site-sync.sh >"$work/site-sync.sh"
chmod +x "$work/site-sync.sh"
script=$work/site-sync.sh

export TEST_WORK="$work" TRACE="$work/trace"

cat >"$work/bin/apache2ctl" <<'STUB'
#!/usr/bin/env bash
printf 'apache2ctl %s\n' "$*" >>"$TRACE/cmd.log"
if [[ "$1" == configtest && -f "$SITE_SYNC_MAINTENANCE_CONF" ]]; then
  cp "$SITE_SYNC_MAINTENANCE_CONF" "$TRACE/maintenance-at-configtest.conf"
  printf 'active\n' >>"$TRACE/maintenance-states"
else
  printf 'inactive\n' >>"$TRACE/maintenance-states"
fi
exit "${APACHE_CONFIGTEST_FAIL:-0}"
STUB
cat >"$work/bin/systemctl" <<'STUB'
#!/usr/bin/env bash
printf 'systemctl %s\n' "$*" >>"$TRACE/cmd.log"
if [[ "$*" == *'reload apache2'* ]]; then
  if [[ -f "$SITE_SYNC_MAINTENANCE_CONF" ]]; then printf 'live\n' >>"$TRACE/maintenance-states"; else printf 'normal\n' >>"$TRACE/maintenance-states"; fi
fi
exit "${SYSTEMCTL_RELOAD_FAIL:-0}"
STUB
cat >"$work/bin/mysqldump" <<'STUB'
#!/usr/bin/env bash
printf 'mysqldump %s\n' "$*" >>"$TRACE/cmd.log"
db=""; seen=0
for a in "$@"; do
  case "$a" in --*) ;; *)
    if (( !seen )); then db=$a; seen=1; fi ;;
  esac
done
cat "$TEST_WORK/dbstate/$db.sql"
STUB
cat >"$work/bin/mysql" <<'STUB'
#!/usr/bin/env bash
printf 'mysql %s\n' "$*" >>"$TRACE/cmd.log"
db=""
for a in "$@"; do case "$a" in --*) ;; *) db=$a ;; esac; done
if [[ " $* " == *" information_schema.tables "* ]]; then
  cat "$TEST_WORK/dbsize/$db.size" 2>/dev/null || printf '1048576\n'
  exit 0
fi
if [[ " $* " == *" -NBe "* || " $* " == *" SHOW TABLES "* ]]; then
  cat "$TEST_WORK/tables/$db.tables" 2>/dev/null || true
  exit 0
fi
cat >"$TEST_WORK/dbstate/$db.sql"
STUB
cat >"$work/bin/wp" <<'STUB'
#!/usr/bin/env bash
printf 'wp %s\n' "$*" >>"$TRACE/cmd.log"
exit 0
STUB
cat >"$work/bin/runuser" <<'STUB'
#!/usr/bin/env bash
printf 'runuser %s\n' "$*" >>"$TRACE/cmd.log"
shift 3
if [[ "$1" == git ]]; then
  if [[ " $* " == *" fetch "* ]]; then exit 0; fi
  if [[ " $* " == *" ls-tree "* ]]; then cat "$TEST_WORK/git-ls-tree" 2>/dev/null || true; exit 0; fi
  if [[ " $* " == *" diff --name-status "* ]]; then cat "$TEST_WORK/git-name-status" 2>/dev/null || true; exit 0; fi
  if [[ " $* " == *" rev-parse "* ]]; then printf 'abc1234def5678901234567890abcdef12345678\n'; exit 0; fi
  if [[ " $* " == *" log "* ]]; then printf 'abc1234 Merge development into staging\n'; exit 0; fi
  exit 0
fi
if [[ "$1" == env ]]; then shift; fi
if [[ "$*" == *'deploy.php'* ]]; then
  printf 'deploy %s\n' "$*" >>"$TRACE/deploy.log"
  s=""
  for a in "$@"; do [[ "$a" == */deploy.php ]] && s=$a; done
  [[ -n "$s" ]] && printf 'abc1234\n' >"$(dirname "$s")/VERSION"
  echo 'Deploy complete'
  exit 0
fi
if [[ "$*" == *'wp '* || "$1" == wp ]]; then
  printf 'wp-run %s\n' "$*" >>"$TRACE/wp.log"
  exit 0
fi
printf 'other-runuser %s\n' "$*" >>"$TRACE/cmd.log"
exit 0
STUB
cat >"$work/bin/df" <<'STUB'
#!/usr/bin/env bash
if [[ -n "${FAKE_DF_KB:-}" ]]; then
  printf 'Filesystem 1024-blocks Used Available Capacity Mounted on\n'
  printf 'fake 999999999 0 %s 0%% /\n' "$FAKE_DF_KB"
  exit 0
fi
exec /usr/bin/df "$@"
STUB
chmod +x "$work/bin"/*

reset_world() {
  rm -rf "$work/www" "$work/state" "$work/backups" "$work/sites" "$work/dbstate" "$work/tables" "$work/dbsize" "$work/trace" "$work/lock" \
    "$work/maintenance.conf" "$work/maintenance.conf.disabled" "$work/maintenance.html" "$work/my.cnf" \
    "$work/site-sync.env" "$work/hooks" "$work/hook.log" "$work/git-ls-tree" "$work/git-name-status"
  mkdir -p "$work/www" "$work/sites" "$work/dbstate" "$work/tables" "$work/dbsize" "$work/trace"
  printf '[client]\nhost=localhost\nuser=root\n' >"$work/my.cnf"
  chmod 600 "$work/my.cnf"
  make_site production example.com prod
  make_site staging stg.example.com stg
  make_site development dev.example.com dev
  make_vhost production example.com www.example.com www.example.com
  make_vhost staging stg.example.com stg.example.com ""
  make_vhost development dev.example.com dev.example.com ""
  cat >"$work/sites/vanity.example.com.conf" <<EOF
<VirtualHost *:80>
    ServerName vanity.example.com
    SetEnv WPCONFIG_ENVNAME production
    IncludeOptional $work/maintenance.conf
</VirtualHost>
EOF
  printf 'OLD_PROD_DB\n' >"$work/dbstate/example.sql"
  printf 'OLD_STG_DB\n' >"$work/dbstate/example_stg.sql"
  printf 'OLD_DEV_DB\n' >"$work/dbstate/example_dev.sql"
  printf 'wp_options\nwp_posts\nwp_users\n' >"$work/tables/example.tables"
  printf 'wp_options\nwp_posts\nwp_users\n' >"$work/tables/example_stg.tables"
  printf 'wp_options\nwp_posts\nwp_users\n' >"$work/tables/example_dev.tables"
  printf '1048576\n' >"$work/dbsize/example.size"
  printf '1048576\n' >"$work/dbsize/example_stg.size"
  printf '1048576\n' >"$work/dbsize/example_dev.size"
}

make_site() { # make_site ENV DOMAIN TAG
  local env=$1 domain=$2 tag=$3 site="$work/www/$2"
  mkdir -p "$site/public_html/wp-content/uploads/2026" "$site/logs" "$site/git"
  printf "<?php\n// %s wp-config\n\$table_prefix = 'custom_wp_';\n" "$tag" >"$site/public_html/wp-config.php"
  cat >"$site/public_html/wp-secrets.php" <<'PHP'
<?php
$env = getenv('WPCONFIG_ENVNAME') ?: 'production';
$dbs = ['production' => 'example', 'staging' => 'example_stg', 'development' => 'example_dev'];
$_WP_SECRETS = ['DB_NAME' => $dbs[$env] ?? 'unknown'];
PHP
  cat >"$site/public_html/deploy-config.php" <<'PHP'
<?php
// generated deploy config (same bundle in all environments on a server)
$env = getenv('WPCONFIG_ENVNAME') ?: 'production';
$branches = ['production' => 'main', 'staging' => 'staging', 'development' => 'development'];
define('DISABLED', false);
define('BRANCH', serialize([$branches[$env] ?? 'main']));
PHP
  chmod 440 "$site/public_html/deploy-config.php"
  printf '<?php // deploy script\n' >"$site/public_html/deploy.php"
  chmod 440 "$site/public_html/deploy.php"
  printf 'old-%s\n' "$tag" >"$site/public_html/wp-content/uploads/2026/$tag.txt"
  printf 'extra-%s\n' "$tag" >"$site/public_html/wp-content/uploads/2026/extra-$tag.txt"
  printf 'oldversion\n' >"$site/public_html/VERSION"
  printf '<?php // target config %s\n' "$tag" >"$site/public_html/.htaccess"
}

make_vhost() { # make_vhost ENV DOMAIN SERVERNAME CANONICAL
  local extra=""
  [[ -n "$4" ]] && extra="    SetEnv WPCONFIG_CANONICAL_HOST $4"$'\n'
  {
    printf '<VirtualHost *:80>\n'
    printf '    ServerName %s\n' "$3"
    [[ "$1" == production ]] && printf '    ServerAlias %s\n' "$2"
    printf '    DocumentRoot %s/public_html/\n' "$work/www/$2"
    printf '    SetEnv WPCONFIG_ENVNAME %s\n' "$1"
    printf '%s' "$extra"
    if [[ "$1" == production ]]; then
      printf '    IncludeOptional %s\n' "$work/maintenance.conf"
    fi
    printf '</VirtualHost>\n'
  } >"$work/sites/$2.conf"
}

run_site_sync() { # run_site_sync ARGS... ; stdin flows to script; output in RUN_OUT, status in RUN_RC
  local rc=0
  RUN_OUT=$(
    PATH="$work/bin:$PATH" \
    LIB_DIR="$work/lib" \
    SITE_SYNC_WEB_ROOT="$work/www" \
    SITE_SYNC_MYSQL_CNF="$work/my.cnf" \
    SITE_SYNC_CONFIG="$work/site-sync.env" \
    SITE_SYNC_STATE_DIR="$work/state" \
    SITE_SYNC_BACKUP_ROOT="$work/backups" \
    SITE_SYNC_LOCK_FILE="$work/lock" \
    SITE_SYNC_MAINTENANCE_CONF="$work/maintenance.conf" \
    SITE_SYNC_MAINTENANCE_DISABLED="$work/maintenance.conf.disabled" \
    SITE_SYNC_MAINTENANCE_PAGE="$work/maintenance.html" \
    SITE_SYNC_SITES_ENABLED_DIR="$work/sites" \
    SITE_SYNC_TEMPLATE_DIR="$work/lib/templates" \
    bash "$script" "$@" 2>&1
  ) || rc=$?
  RUN_RC=$rc
}

assert_config_untouched() {
  grep -q "define('DISABLED', false);" "$work/www/$1/public_html/deploy-config.php" || fail "deploy-config not restored for $1"
}

# --- 1. Existing settings discovery and preflight failures --------------------
reset_world
rm -f "$work/my.cnf"
run_site_sync launch development staging <<<'n'
[[ $RUN_RC -ne 0 ]] || fail "missing MySQL admin credentials must fail"
assert_contains "$RUN_OUT" 'my.cnf'
[[ ! -e "$work/state/session.env" && ! -e "$work/maintenance.conf" ]] || fail "state created without credentials"

reset_world
rm -f "$work/www/stg.example.com/public_html/wp-secrets.php"
run_site_sync sync production staging <<<'y'
[[ $RUN_RC -ne 0 ]] || fail "missing wp-secrets.php must fail"
assert_contains "$RUN_OUT" 'wp-secrets.php'
assert_config_untouched stg.example.com

reset_world
sed -i "s/custom_wp_/different_wp_/" "$work/www/stg.example.com/public_html/wp-config.php"
run_site_sync sync production staging <<<'y'
[[ $RUN_RC -ne 0 ]] || fail "mismatched WordPress table prefixes must fail"
assert_contains "$RUN_OUT" 'table prefixes differ'
assert_config_untouched stg.example.com
[[ ! -e "$work/state/session.env" && ! -e "$work/maintenance.conf" ]] || fail "prefix mismatch left state"

reset_world
printf "<?php\n// no prefix\n" >"$work/www/stg.example.com/public_html/wp-config.php"
run_site_sync sync production staging <<<'y'
[[ $RUN_RC -ne 0 ]] || fail "unreadable WordPress table prefix must fail"
assert_contains "$RUN_OUT" 'cannot read a valid WordPress table prefix'
assert_config_untouched stg.example.com

reset_world
sed -i '/SetEnv WPCONFIG_ENVNAME/d' "$work/sites/dev.example.com.conf"
run_site_sync sync production development <<<'y'
[[ $RUN_RC -ne 0 ]] || fail "vhost without environment marker must fail"
assert_contains "$RUN_OUT" 'WPCONFIG_ENVNAME'

reset_world
run_site_sync sync development production <<<'y'
[[ $RUN_RC -ne 0 ]] || fail "upward sync direction must be rejected"
assert_contains "$RUN_OUT" 'direction'
run_site_sync launch staging development <<<'y'
[[ $RUN_RC -ne 0 ]] || fail "downward launch direction must be rejected"
assert_contains "$RUN_OUT" 'direction'

reset_world
sed -i '/IncludeOptional/d' "$work/sites/vanity.example.com.conf"
run_site_sync launch development production <<<'y'
[[ $RUN_RC -ne 0 ]] || fail "missing maintenance include on production vanity vhost must fail"
assert_contains "$RUN_OUT" 'vanity.example.com.conf'
assert_config_untouched example.com
[[ ! -e "$work/maintenance.conf" && ! -e "$work/state/session.env" ]] || fail "preflight failure left state"

# --- 2. No-argument interactive selection -------------------------------------
reset_world
run_site_sync <<'EOF'
launch
development
production
n
EOF
assert_contains "$RUN_OUT" 'Action'
assert_contains "$RUN_OUT" 'Source environment'
assert_contains "$RUN_OUT" 'Target environment'
assert_contains "$RUN_OUT" 'not changed'
assert_config_untouched example.com
[[ ! -e "$work/maintenance.conf" && ! -e "$work/state/session.env" ]] || fail "interactive abort left state"
[[ ! -e "$work/trace/maintenance-at-configtest.conf" ]] || fail "staging launch must not enable maintenance"

run_site_sync <<<'status'
assert_eq 0 "$RUN_RC" "interactive status exit: $RUN_OUT"
assert_contains "$RUN_OUT" 'Action (launch/sync/status/abort)'
assert_contains "$RUN_OUT" 'No active site-sync session'
run_site_sync <<<'abort'
assert_eq 0 "$RUN_RC" "interactive abort exit: $RUN_OUT"
assert_contains "$RUN_OUT" 'Action (launch/sync/status/abort)'
assert_contains "$RUN_OUT" 'No active site-sync session'
assert_not_contains "$RUN_OUT" 'Source environment'

# --- 3. Launch production: partial hold, static maintenance, finish, keep -----
reset_world
printf 'source-only\n' >"$work/www/dev.example.com/public_html/source-only.txt"
printf 'target-only\n' >"$work/www/example.com/public_html/target-only.txt"
fifo="$work/in"; mkfifo "$fifo"
(
  set +e
  PATH="$work/bin:$PATH" LIB_DIR="$work/lib" \
  SITE_SYNC_WEB_ROOT="$work/www" SITE_SYNC_MYSQL_CNF="$work/my.cnf" \
  SITE_SYNC_CONFIG="$work/site-sync.env" \
  SITE_SYNC_STATE_DIR="$work/state" SITE_SYNC_BACKUP_ROOT="$work/backups" \
  SITE_SYNC_LOCK_FILE="$work/lock" SITE_SYNC_MAINTENANCE_CONF="$work/maintenance.conf" \
  SITE_SYNC_MAINTENANCE_DISABLED="$work/maintenance.conf.disabled" \
  SITE_SYNC_MAINTENANCE_PAGE="$work/maintenance.html" SITE_SYNC_SITES_ENABLED_DIR="$work/sites" \
  SITE_SYNC_TEMPLATE_DIR="$work/lib/templates" \
  bash "$script" launch development production <"$fifo" >"$work/launch.out" 2>&1
  echo $? >"$work/launch.rc"
) &
bg=$!
exec 3>"$fifo"
for _ in $(seq 1 100); do
  grep -q 'Merge the code into branch' "$work/launch.out" 2>/dev/null && break
  sleep 0.05
done
grep -q 'Merge the code into branch' "$work/launch.out" || fail "launch did not reach merge prompt: $(cat "$work/launch.out" 2>/dev/null)"
grep -q "define('DISABLED', true);" "$work/www/example.com/public_html/deploy-config.php" || fail "partial hold did not disable production webhook"
[[ ! -e "$work/maintenance.conf" ]] || fail "partial hold should not enable full maintenance"
printf 'y\ny\ny\n\ny\n' >&3
exec 3>&-
wait "$bg"
assert_eq 0 "$(<"$work/launch.rc")" "production launch exit: $(<"$work/launch.out")"
out=$(<"$work/launch.out")
assert_contains "$out" 'abc1234'
assert_contains "$out" 'Keep the changes'
assert_contains "$out" 'WARNING: review the planned changes'
assert_contains "$out" "target database 'example'"
assert_contains "$out" "source database 'example_dev'"
assert_contains "$out" "source public_html"
assert_contains "$out" 'the copy NEVER deletes files'
assert_contains "$out" "branch 'main'"
assert_contains "$(<"$work/www/example.com/public_html/wp-config.php")" 'custom_wp_'
assert_contains "$out" 'Final public_html changes (current target -> final target):'
assert_contains "$out" 'Added:'
assert_contains "$out" 'Modified:'
assert_contains "$out" 'Deleted:'
assert_not_contains "$out" 'Matched rules:'
assert_config_untouched example.com
[[ ! -e "$work/maintenance.conf" ]] || fail "active maintenance.conf left after launch"
[[ -f "$work/maintenance.conf.disabled" ]] || fail "disabled maintenance.conf missing after launch"
[[ -f "$work/maintenance.html" ]] || fail "generic maintenance page missing"
[[ ! -e "$work/state/session.env" ]] || fail "session state left after keep"

backup_dir=$(find "$work/backups" -mindepth 1 -maxdepth 1 -type d | head -1)
[[ -n "$backup_dir" ]] || fail "no backup directory"
grep -q 'OLD_PROD_DB' "$backup_dir/target.sql" || fail "target DB backup missing"
tar -tzf "$backup_dir/public_html.tar.gz" | grep -q 'wp-content/uploads/2026/prod.txt' || fail "target file backup missing"

grep -q 'OLD_DEV_DB' "$work/dbstate/example.sql" || fail "source DB not imported into production"
grep -q 'search-replace' "$work/trace/wp.log" || fail "WP URL search-replace was not run"
grep -q 'https://dev.example.com' "$work/trace/wp.log" || fail "source URL not used in rewrite"
grep -q 'https://www.example.com' "$work/trace/wp.log" || fail "target URL not used in rewrite"

[[ -f "$work/www/example.com/public_html/wp-content/uploads/2026/dev.txt" ]] || fail "source upload missing in production"
[[ -f "$work/www/example.com/public_html/wp-content/uploads/2026/prod.txt" ]] || fail "target-only production upload was deleted"
[[ -f "$work/www/example.com/public_html/wp-content/uploads/2026/extra-prod.txt" ]] || fail "target-only production upload was deleted"
[[ -f "$work/www/example.com/public_html/source-only.txt" ]] || fail "whole public_html was not copied to production"
[[ -f "$work/www/example.com/public_html/target-only.txt" ]] || fail "target-only public_html file was deleted by copy"

# The static maintenance config was active without dynamic generation.
[[ -f "$work/maintenance.conf.disabled" ]] || fail "disabled maintenance conf missing"
grep -q 'RewriteCond %{ENV:WPCONFIG_ENVNAME} \^production\$' "$work/trace/maintenance-at-configtest.conf" || fail "production maintenance condition missing"
grep -q 'R=503' "$work/trace/maintenance-at-configtest.conf" || fail "maintenance 503 rule missing"
grep -q 'ErrorDocument 503 /maintenance' "$work/trace/maintenance-at-configtest.conf" || fail "maintenance page missing"
grep -q 'Alias /maintenance /etc/lyquix/maintenance.html' "$work/trace/maintenance-at-configtest.conf" || fail "maintenance alias missing"
assert_not_contains "$(<"$work/trace/maintenance-at-configtest.conf")" '__lyquix_maintenance'
grep -q 'deploy.php' "$work/trace/deploy.log" || fail "deploy.php CLI not invoked"
grep -q -- '--branch main' "$work/trace/deploy.log" || fail "deploy CLI branch wrong"
grep -q 'apache2ctl configtest' "$work/trace/cmd.log" || fail "apache configtest not run"
grep -q 'systemctl reload apache2' "$work/trace/cmd.log" || fail "apache reload not run"

# --- 4. Launch staging does not use maintenance ------------------------------
reset_world
run_site_sync launch development staging <<'EOF'
y
y
y
y
EOF
assert_eq 0 "$RUN_RC" "staging launch exit: $RUN_OUT"
assert_contains "$RUN_OUT" 'No maintenance or deploy hold is required for a staging launch'
assert_contains "$RUN_OUT" 'Merge the code into branch'
assert_contains "$RUN_OUT" 'Latest commit on staging'
assert_contains "$RUN_OUT" 'Keep the changes'
assert_contains "$RUN_OUT" 'WARNING: review the planned changes'
assert_contains "$RUN_OUT" "target database 'example_stg'"
assert_contains "$RUN_OUT" "branch 'staging'"
assert_not_contains "$RUN_OUT" 'Production launch: disabling target webhook'
assert_config_untouched stg.example.com
grep -q 'OLD_DEV_DB' "$work/dbstate/example_stg.sql" || fail "staging launch did not import source DB"
[[ -f "$work/www/stg.example.com/public_html/wp-content/uploads/2026/dev.txt" ]] || fail "staging launch upload missing"
grep -q -- '--branch staging' "$work/trace/deploy.log" || fail "staging branch deploy wrong"
if grep -Eq '^(apache2ctl|systemctl)' "$work/trace/cmd.log"; then fail "staging launch must not enable maintenance/reload Apache"; fi
[[ ! -e "$work/maintenance.conf" && ! -e "$work/maintenance.conf.disabled" ]] || fail "staging launch created maintenance files"

# --- 5. Launch production rollback re-enters maintenance and restores ---------
reset_world
run_site_sync launch staging production <<'EOF'
y
y
y
n
EOF
assert_eq 0 "$RUN_RC" "production rollback exit: $RUN_OUT"
assert_contains "$RUN_OUT" 'rolled back'
grep -q 'OLD_PROD_DB' "$work/dbstate/example.sql" || fail "rollback did not restore production DB"
[[ -f "$work/www/example.com/public_html/wp-content/uploads/2026/prod.txt" ]] || fail "rollback did not restore production upload"
[[ ! -e "$work/www/example.com/public_html/wp-content/uploads/2026/stg.txt" ]] || fail "rollback left staging upload"
[[ "$(cat "$work/www/example.com/public_html/VERSION")" == 'oldversion' ]] || fail "rollback did not restore code"
assert_config_untouched example.com
[[ ! -e "$work/maintenance.conf" && -f "$work/maintenance.conf.disabled" ]] || fail "maintenance state wrong after rollback"
[[ "$(grep -c 'apache2ctl configtest' "$work/trace/cmd.log")" -ge 4 ]] || fail "rollback did not re-enter maintenance"

# --- 6. Production launch abort before finish removes hold and leaves no state -
reset_world
run_site_sync launch development production <<<'n'
[[ $RUN_RC -ne 0 ]] || true
assert_contains "$RUN_OUT" 'not changed'
assert_config_untouched example.com
[[ ! -e "$work/maintenance.conf" && ! -e "$work/state/session.env" ]] || fail "aborted launch left state"
grep -q 'OLD_PROD_DB' "$work/dbstate/example.sql" || fail "aborted launch changed target DB"

# --- 7. Sync down production -> staging: data only, no maintenance/code -------
reset_world
printf 'prod-upload\n' >"$work/www/example.com/public_html/wp-content/uploads/2026/prod.txt"
run_site_sync sync production staging <<<'y'
assert_eq 0 "$RUN_RC" "sync exit: $RUN_OUT"
assert_contains "$RUN_OUT" 'Keep the changes'
assert_contains "$RUN_OUT" 'WARNING: review the planned changes'
assert_contains "$RUN_OUT" "target database 'example_stg'"
assert_contains "$RUN_OUT" "source database 'example'"
assert_contains "$RUN_OUT" "branch 'staging'"
grep -q 'deploy.php' "$work/trace/deploy.log" || fail "sync did not invoke deploy.php CLI"
grep -q -- '--branch staging' "$work/trace/deploy.log" || fail "sync deploy branch wrong"
assert_config_untouched stg.example.com
grep -q 'OLD_PROD_DB' "$work/dbstate/example_stg.sql" || fail "sync did not import production DB"
[[ -f "$work/www/stg.example.com/public_html/wp-content/uploads/2026/prod.txt" ]] || fail "sync did not copy prod uploads"
[[ -f "$work/www/stg.example.com/public_html/wp-content/uploads/2026/stg.txt" ]] || fail "sync deleted a target-only upload"
grep -q 'https://www.example.com' "$work/trace/wp.log" || fail "sync target URL missing"
grep -q 'https://stg.example.com' "$work/trace/wp.log" || fail "sync source URL missing"
if grep -Eq '^(apache2ctl|systemctl)' "$work/trace/cmd.log"; then fail "sync must not use maintenance/reload Apache"; fi
[[ ! -e "$work/maintenance.conf" && ! -e "$work/maintenance.conf.disabled" ]] || fail "sync created maintenance files"
[[ ! -e "$work/state/session.env" ]] || fail "session state left after sync"

# --- 8. Sync validation no rolls back without maintenance ---------------------
reset_world
run_site_sync sync production staging <<'EOF'
n
EOF
assert_eq 0 "$RUN_RC" "sync rollback exit: $RUN_OUT"
assert_contains "$RUN_OUT" 'rolled back'
grep -q 'OLD_STG_DB' "$work/dbstate/example_stg.sql" || fail "sync rollback DB failed"
[[ -f "$work/www/stg.example.com/public_html/wp-content/uploads/2026/stg.txt" ]] || fail "sync rollback files failed"
[[ "$(cat "$work/www/stg.example.com/public_html/VERSION")" == 'oldversion' ]] || fail "sync rollback code failed"
if grep -Eq '^(apache2ctl|systemctl)' "$work/trace/cmd.log"; then fail "sync rollback must not use maintenance"; fi


# --- 9. Optional site-sync.env: invalid mixed include/exclude is rejected ------
reset_world
cat >"$work/site-sync.env" <<'EOF'
[default]
FILES_EXCLUDE="wp-content/cache/*"
[target=development]
FILES_INCLUDE="wp-content/uploads/*"
EOF
chmod 600 "$work/site-sync.env"
run_site_sync sync production development <<<'y'
[[ $RUN_RC -ne 0 ]] || fail "mixed FILES_INCLUDE/FILES_EXCLUDE must be rejected"
assert_contains "$RUN_OUT" 'cannot contain both FILES_INCLUDE and FILES_EXCLUDE'
assert_config_untouched example.com
[[ ! -e "$work/state/session.env" ]] || fail "invalid config left state"

reset_world
cat >"$work/site-sync.env" <<'EOF'
[target=production]
BEFORE_MIGRATION="/tmp/not-allowed.sh"
EOF
chmod 600 "$work/site-sync.env"
run_site_sync launch development production <<<'y'
[[ $RUN_RC -ne 0 ]] || fail "hook outside [default] must be rejected"
assert_contains "$RUN_OUT" 'only valid in the [default] section'

reset_world
cat >"$work/site-sync.env" <<'EOF'
[default]
BEFORE_MIGRATION="/tmp/hook-one.sh /tmp/hook-two.sh"
EOF
chmod 600 "$work/site-sync.env"
run_site_sync sync production staging <<<'y'
[[ $RUN_RC -ne 0 ]] || fail "multiple hooks must be rejected"
assert_contains "$RUN_OUT" 'BEFORE_MIGRATION accepts exactly one script path'

# --- 10. Cumulative exclusions across default/source/target scopes ------------
reset_world
printf 'wp_options\nwp_posts\nwp_users\nwp_old_data\nwp_logs\n' >"$work/tables/example.tables"
cat >"$work/site-sync.env" <<'EOF'
[default]
FILES_EXCLUDE="wp-content/cache/*"
DB_TABLES_EXCLUDE="wp_old_*"

[sync source=production]
FILES_EXCLUDE="wp-content/uploads/videos/*"
DB_TABLES_EXCLUDE="wp_logs"

[target=development]
FILES_EXCLUDE="wp-content/plugins/test-plugin/*"
EOF
chmod 600 "$work/site-sync.env"
mkdir -p "$work/www/example.com/public_html/wp-content/cache" \
  "$work/www/example.com/public_html/wp-content/uploads/videos" \
  "$work/www/example.com/public_html/wp-content/plugins/test-plugin" \
  "$work/www/dev.example.com/public_html/wp-content/plugins/test-plugin" \
  "$work/www/dev.example.com/public_html/wp-content/cache" \
  "$work/www/dev.example.com/public_html/wp-content/uploads/videos"
printf 'src cache\n' >"$work/www/example.com/public_html/wp-content/cache/src-cache.txt"
printf 'big video\n' >"$work/www/example.com/public_html/wp-content/uploads/videos/big.mp4"
printf 'plugin source\n' >"$work/www/example.com/public_html/wp-content/plugins/test-plugin/source.txt"
printf 'keep upload\n' >"$work/www/example.com/public_html/wp-content/uploads/keep.txt"
printf 'dev cache keep\n' >"$work/www/dev.example.com/public_html/wp-content/cache/dev-keep.txt"
printf 'dev video keep\n' >"$work/www/dev.example.com/public_html/wp-content/uploads/videos/dev-keep.mp4"
printf 'dev plugin keep\n' >"$work/www/dev.example.com/public_html/wp-content/plugins/test-plugin/dev-existing.txt"
printf 'extra dev\n' >"$work/www/dev.example.com/public_html/wp-content/uploads/extra-dev.txt"
printf 'old dev\n' >"$work/www/dev.example.com/public_html/old-dev.txt"
run_site_sync sync production development <<<'y'
assert_eq 0 "$RUN_RC" "exclusion sync exit: $RUN_OUT"
assert_contains "$RUN_OUT" 'wp-content/cache/*'
assert_contains "$RUN_OUT" 'wp-content/uploads/videos/*'
assert_contains "$RUN_OUT" 'wp-content/plugins/test-plugin/*'
assert_contains "$RUN_OUT" 'ALL EXCEPT rules: wp_old_* wp_logs'
assert_contains "$RUN_OUT" 'Excluded tables (2):'
assert_contains "$RUN_OUT" 'wp_old_data'
assert_contains "$RUN_OUT" 'wp_logs'
assert_contains "$RUN_OUT" 'Final public_html changes (current target -> final target):'
assert_contains "$RUN_OUT" '+ wp-content/uploads/keep.txt'
assert_not_contains "$RUN_OUT" '- wp-content/uploads/extra-dev.txt'
assert_not_contains "$RUN_OUT" '- old-dev.txt'
assert_not_contains "$RUN_OUT" 'Matched rules:'
# Excluded target files stay untouched; excluded source files are not copied.
[[ -f "$work/www/dev.example.com/public_html/wp-content/cache/dev-keep.txt" ]] || fail "excluded target cache removed"
[[ ! -e "$work/www/dev.example.com/public_html/wp-content/cache/src-cache.txt" ]] || fail "excluded source cache copied"
[[ -f "$work/www/dev.example.com/public_html/wp-content/uploads/videos/dev-keep.mp4" ]] || fail "excluded target video removed"
[[ ! -e "$work/www/dev.example.com/public_html/wp-content/uploads/videos/big.mp4" ]] || fail "excluded source video copied"
[[ -f "$work/www/dev.example.com/public_html/wp-content/plugins/test-plugin/dev-existing.txt" ]] || fail "excluded target plugin removed"
[[ ! -e "$work/www/dev.example.com/public_html/wp-content/plugins/test-plugin/source.txt" ]] || fail "excluded source plugin copied"
[[ -f "$work/www/dev.example.com/public_html/wp-content/uploads/keep.txt" ]] || fail "copied source upload missing"
[[ -f "$work/www/dev.example.com/public_html/wp-content/uploads/extra-dev.txt" ]] || fail "copy deleted target-only upload"
[[ -f "$work/www/dev.example.com/public_html/old-dev.txt" ]] || fail "copy deleted target-only file"
# Table exclude rules filtered dump tables and WP search-replace scope.
dump_line=$(grep '^mysqldump .* example ' "$work/trace/cmd.log" | head -1)
assert_contains "$dump_line" 'wp_options wp_posts wp_users'
assert_not_contains "$dump_line" 'wp_old_data'
assert_not_contains "$dump_line" 'wp_logs'
assert_contains "$(cat "$work/trace/wp.log")" 'wp_options wp_posts wp_users'
assert_not_contains "$(cat "$work/trace/wp.log")" 'wp_old_data'
assert_not_contains "$(cat "$work/trace/wp.log")" 'wp_logs'

# --- 11. Include mode, default hooks, unified preview with code overlay --------
reset_world
mkdir -p "$work/hooks"
cat >"$work/hooks/before.sh" <<'SH'
#!/usr/bin/env bash
printf 'before %s %s %s %s %s\n' "$SITE_SYNC_ACTION" "$SITE_SYNC_SOURCE" "$SITE_SYNC_TARGET" "$SITE_SYNC_SOURCE_DB" "$SITE_SYNC_TARGET_DB" >>"$TEST_WORK/hook.log"
SH
cat >"$work/hooks/after.sh" <<'SH'
#!/usr/bin/env bash
printf 'after %s %s %s %s %s\n' "$SITE_SYNC_ACTION" "$SITE_SYNC_SOURCE" "$SITE_SYNC_TARGET" "$SITE_SYNC_SOURCE_DB" "$SITE_SYNC_TARGET_DB" >>"$TEST_WORK/hook.log"
SH
chmod 700 "$work/hooks/before.sh" "$work/hooks/after.sh"
cat >"$work/site-sync.env" <<EOF
[default]
FILES_INCLUDE="wp-content/uploads/*"
DB_TABLES_INCLUDE="wp_options wp_posts"
BEFORE_MIGRATION="$work/hooks/before.sh"
AFTER_MIGRATION="$work/hooks/after.sh"
EOF
chmod 600 "$work/site-sync.env"
printf 'app.php\n' >"$work/git-ls-tree"
printf 'A\tapp.php\n' >"$work/git-name-status"
mkdir -p "$work/www/example.com/public_html/wp-content/cache" \
  "$work/www/dev.example.com/public_html/wp-content/plugins/dev-plugin"
printf 'source included\n' >"$work/www/example.com/public_html/wp-content/uploads/source-include.txt"
printf 'not included\n' >"$work/www/example.com/public_html/wp-content/cache/notincluded.txt"
printf 'old included\n' >"$work/www/dev.example.com/public_html/wp-content/uploads/old-include.txt"
printf 'dev plugin\n' >"$work/www/dev.example.com/public_html/wp-content/plugins/dev-plugin/dev-only.txt"
printf 'dev top\n' >"$work/www/dev.example.com/public_html/dev-only.txt"
run_site_sync sync production development <<<'y'
assert_eq 0 "$RUN_RC" "include sync exit: $RUN_OUT"
assert_contains "$RUN_OUT" 'Copy only source paths matching INCLUDE rules:'
assert_contains "$RUN_OUT" 'wp-content/uploads/*'
assert_contains "$RUN_OUT" 'Tables: INCLUDE rules: wp_options wp_posts'
assert_contains "$RUN_OUT" 'Selected tables (2):'
assert_contains "$RUN_OUT" "$work/hooks/before.sh"
assert_contains "$RUN_OUT" "$work/hooks/after.sh"
assert_contains "$RUN_OUT" 'Running before migration hook'
assert_contains "$RUN_OUT" 'Running after migration hook'
# Final preview merges source copy and branch code overlay.
assert_contains "$RUN_OUT" '+ wp-content/uploads/source-include.txt'
assert_contains "$RUN_OUT" '+ app.php'
assert_not_contains "$RUN_OUT" '- wp-content/uploads/old-include.txt'
# Hook context and ordering.
[[ "$(sed -n '1p' "$work/hook.log")" == 'before sync production development example example_dev' ]] || fail "before hook context wrong: $(cat "$work/hook.log")"
[[ "$(sed -n '2p' "$work/hook.log")" == 'after sync production development example example_dev' ]] || fail "after hook context wrong: $(cat "$work/hook.log")"
# Include mode touches only matching paths; everything else on target remains.
[[ -f "$work/www/dev.example.com/public_html/wp-content/uploads/source-include.txt" ]] || fail "included source upload missing"
[[ -f "$work/www/dev.example.com/public_html/wp-content/uploads/old-include.txt" ]] || fail "copy deleted target-only upload in include mode"
[[ ! -e "$work/www/dev.example.com/public_html/wp-content/cache/notincluded.txt" ]] || fail "non-included source copied"
[[ -f "$work/www/dev.example.com/public_html/wp-content/plugins/dev-plugin/dev-only.txt" ]] || fail "non-included target plugin removed"
[[ -f "$work/www/dev.example.com/public_html/dev-only.txt" ]] || fail "non-included target top-level file removed"
dump_line=$(grep '^mysqldump .* example ' "$work/trace/cmd.log" | head -1)
assert_contains "$dump_line" 'wp_options wp_posts'
assert_not_contains "$dump_line" 'wp_users'

# --- 12. Hook failure triggers automatic rollback ------------------------------
reset_world
mkdir -p "$work/hooks"
cat >"$work/hooks/fail.sh" <<'SH'
#!/usr/bin/env bash
exit 7
SH
chmod 700 "$work/hooks/fail.sh"
cat >"$work/site-sync.env" <<EOF
[default]
AFTER_MIGRATION="$work/hooks/fail.sh"
EOF
chmod 600 "$work/site-sync.env"
run_site_sync sync production staging <<<'y'
[[ $RUN_RC -ne 0 ]] || fail "failing hook must fail operation"
assert_contains "$RUN_OUT" 'after migration hook failed'
assert_contains "$RUN_OUT" 'rolled back'
grep -q 'OLD_STG_DB' "$work/dbstate/example_stg.sql" || fail "hook rollback DB failed"
[[ -f "$work/www/stg.example.com/public_html/wp-content/uploads/2026/stg.txt" ]] || fail "hook rollback files failed"
[[ "$(cat "$work/www/stg.example.com/public_html/VERSION")" == 'oldversion' ]] || fail "hook rollback code failed"
assert_config_untouched stg.example.com


# --- 13. Disk-space preflight warns and requires confirmation ---------------
reset_world
export FAKE_DF_KB=1024
run_site_sync sync production staging <<<'n'
unset FAKE_DF_KB
[[ $RUN_RC -ne 0 ]] || fail "declining insufficient disk space must abort"
assert_contains "$RUN_OUT" 'Disk space check'
assert_contains "$RUN_OUT" 'Not enough disk space'
assert_contains "$RUN_OUT" 'Continue'
assert_config_untouched stg.example.com
grep -q 'OLD_STG_DB' "$work/dbstate/example_stg.sql" || fail "declined disk check changed target DB"
[[ ! -e "$work/state/session.env" ]] || fail "declined disk check left state"

reset_world
export FAKE_DF_KB=1024
run_site_sync sync production staging <<'EOF'
y
y
EOF
unset FAKE_DF_KB
assert_eq 0 "$RUN_RC" "disk-space override exit: $RUN_OUT"
assert_contains "$RUN_OUT" 'Not enough disk space'
grep -q 'OLD_PROD_DB' "$work/dbstate/example_stg.sql" || fail "disk override did not complete sync"

echo "PASS: site sync"
