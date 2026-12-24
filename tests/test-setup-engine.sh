#!/usr/bin/env bash
# Version: 6.0.0
# Tests for the shared setup plan/apply engine, backups, validation, and rollback.
set -Eeuo pipefail
cd "$(dirname "$0")/.."
. tests/lib.sh
. scripts/lib/24.04/shared/merge.sh
. scripts/lib/24.04/shared/engine.sh

work=$(mktemp -d); trap 'rm -rf "$work"' EXIT
mkdir -p "$work/etc"

# Non-root test host: record privileged owner changes instead of applying them.
chown_log="$work/chown.log"
: >"$chown_log"
chown() {
  printf '%s\n' "$*" >>"$chown_log"
  return 0
}

# --- Dry run on an exact-policy file prints a redacted diff and writes nothing. ---
config="$work/etc/app.conf"
expected="$work/expected.conf"
dry_secret=0123456789abcdef0123456789abcdef
expected_secret=fedcba9876543210fedcba9876543210
printf '%s\n' '# config' "SetEnv WPCONFIG_ENCKEY $dry_secret" 'Option old' >"$config"
printf '%s\n' '# config' "SetEnv WPCONFIG_ENCKEY $expected_secret" 'Option new' >"$expected"
chmod 0640 "$config"
dry_before_hash=$(sha256sum "$config" | awk '{print $1}')
dry_before_mode=$(stat -c '%a' "$config")

backup_dry="$work/backup-dry"
engine_init 1 "$backup_dry" || fail "engine_init dry-run failed"
assert_eq 0 "$ENGINE_CHANGES" "dry run starts with no changes"
[[ ! -e "$backup_dry" ]] || fail "dry run created backup directory"

status=0
engine_manage_file "$config" "$expected" 0640 root www-data exact >"$work/out-dry" 2>&1 || status=$?
assert_eq 0 "$status" "dry-run manage_file failed"
assert_eq 1 "$ENGINE_CHANGES" "dry run counts the changed file"
dry_out=$(<"$work/out-dry")
assert_contains "$dry_out" '<redacted>'
assert_contains "$dry_out" 'Option new'
assert_not_contains "$dry_out" "$dry_secret"
assert_not_contains "$dry_out" "$expected_secret"
assert_eq "$dry_before_hash" "$(sha256sum "$config" | awk '{print $1}')" "dry run must not modify the file"
assert_eq "$dry_before_mode" "$(stat -c '%a' "$config")" "dry run must not modify the mode"
[[ ! -e "$backup_dry" ]] || fail "dry run created backup directory after manage_file"
assert_eq "" "$(<"$chown_log")" "dry run must not attempt ownership changes"

# --- Apply mode: backup original bytes/mode, atomic replace, manifest, redaction. ---
config2="$work/etc/app2.conf"
expected2="$work/expected2.conf"
apply_secret=aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa
apply_new_secret=bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb
printf '%s\n' '# config' "SetEnv WPCONFIG_ENCKEY $apply_secret" 'Option old' >"$config2"
printf '%s\n' '# config' "SetEnv WPCONFIG_ENCKEY $apply_new_secret" 'Option new' >"$expected2"
chmod 0640 "$config2"
cp -a "$config2" "$work/orig2"
inode_before=$(stat -c '%i' "$config2")

backup_apply="$work/backup-apply"
engine_init 0 "$backup_apply" || fail "engine_init apply failed"
assert_file_mode "$backup_apply" 700
assert_file_mode "$backup_apply/files" 700
assert_file_mode "$backup_apply/manifest" 600

status=0
engine_manage_file "$config2" "$expected2" 0600 root www-data exact >"$work/out-apply" 2>&1 || status=$?
assert_eq 0 "$status" "apply manage_file failed"
assert_eq 1 "$ENGINE_CHANGES" "apply counts the changed file"
assert_exit_code 0 cmp -s "$config2" "$expected2"
assert_file_mode "$config2" 600
inode_after=$(stat -c '%i' "$config2")
[[ "$inode_before" != "$inode_after" ]] || fail "apply replaced the file in place instead of atomically"
backup_copy="$backup_apply/files$config2"
[[ -f "$backup_copy" ]] || fail "missing backup for $config2"
assert_exit_code 0 cmp -s "$backup_copy" "$work/orig2"
assert_file_mode "$backup_copy" 640
assert_eq "$config2" "$(<"$backup_apply/manifest")" "manifest lists the backed-up path"
apply_out=$(<"$work/out-apply")
assert_contains "$apply_out" '<redacted>'
assert_not_contains "$apply_out" "$apply_secret"
assert_not_contains "$apply_out" "$apply_new_secret"
assert_contains "$(<"$chown_log")" 'root:www-data '
assert_eq 'app.conf app2.conf' "$(ls -A "$work/etc" | sort | tr '\n' ' ' | sed 's/ $//')" "no temp files left behind"

# Re-running on an unchanged file is a no-op.
status=0
engine_manage_file "$config2" "$expected2" 0600 root www-data exact >"$work/out-apply2" 2>&1 || status=$?
assert_eq 0 "$status" "idempotent apply failed"
assert_eq 1 "$ENGINE_CHANGES" "unchanged file must not increment changes"
assert_eq "$config2" "$(<"$backup_apply/manifest")" "unchanged file must not duplicate manifest entry"

# --- New file: planned in dry run, installed in apply, no backup entry. ---
newfile="$work/etc/new.conf"
expected3="$work/expected3.conf"
printf '%s\n' 'brand new config' >"$expected3"
engine_init 1 "$work/backup-dry-add" || fail "engine_init dry-run add failed"
status=0
engine_manage_file "$newfile" "$expected3" 0640 root root exact >"$work/out-dry-add" 2>&1 || status=$?
assert_eq 0 "$status" "dry-run add failed"
assert_eq 1 "$ENGINE_CHANGES" "dry-run add counts as a change"
assert_contains "$(<"$work/out-dry-add")" 'brand new config'
[[ ! -e "$newfile" ]] || fail "dry-run created the new file"

engine_init 0 "$backup_apply" || fail "engine_init apply add failed"
status=0
engine_manage_file "$newfile" "$expected3" 0640 root root exact >"$work/out-add" 2>&1 || status=$?
assert_eq 0 "$status" "apply add failed"
assert_eq 1 "$ENGINE_CHANGES" "apply add counts as a change"
assert_exit_code 0 cmp -s "$newfile" "$expected3"
assert_file_mode "$newfile" 640
[[ ! -e "$backup_apply/files$newfile" ]] || fail "new file should not have an old-content backup"
assert_eq "" "$(<"$backup_apply/manifest")" "new file must not be added to backup manifest"

# --- Template policy: explicit keep/discard prompt, EOF failure, trusted extras. ---
tpl_expected_file="$work/vhost.expected"
tpl_config="$work/etc/vhost.conf"
extra_secret=tplsecret0123456789abcdef012345
cat >"$tpl_expected_file" <<'EOF'
<VirtualHost *:80>
	ServerName www.example.com
	DocumentRoot /srv/www/example.com/public_html/
</VirtualHost>
EOF
tpl_live=$(cat <<EOF
<VirtualHost *:80>
	ServerName old.example.com
	DocumentRoot /srv/www/example.com/public_html/
	RewriteEngine on
	RewriteRule ^ https://%{HTTP_HOST}%{REQUEST_URI} [R=301,L]
	SetEnv WPCONFIG_ENCKEY $extra_secret
</VirtualHost>
EOF
)
write_template_live() {
  printf '%s\n' "$tpl_live" >"$tpl_config"
  chmod 0644 "$tpl_config"
}
write_template_live
cp -a "$tpl_config" "$work/tpl-live.saved"

# Dry run lists extras without prompting and redacts secrets in the extras listing.
engine_init 1 "$work/backup-tpl-dry" || fail "engine_init template dry failed"
status=0
engine_manage_file "$tpl_config" "$tpl_expected_file" 0644 root www-data template </dev/null >"$work/out-tpl-dry" 2>&1 || status=$?
assert_eq 0 "$status" "template dry run should not prompt or fail"
assert_eq 1 "$ENGINE_CHANGES" "template dry run counts the changed file"
tpl_dry_out=$(<"$work/out-tpl-dry")
assert_contains "$tpl_dry_out" 'RewriteRule'
assert_contains "$tpl_dry_out" '<redacted>'
assert_not_contains "$tpl_dry_out" "$extra_secret"
assert_exit_code 0 cmp -s "$tpl_config" "$work/tpl-live.saved"
[[ ! -e "$work/backup-tpl-dry" ]] || fail "template dry run created backup directory"

# Discard removes the extra lines after explicit confirmation.
write_template_live
printf 'discard\n' >"$work/answer-discard"
engine_init 0 "$work/backup-tpl-discard" || fail "engine_init template discard failed"
status=0
engine_manage_file "$tpl_config" "$tpl_expected_file" 0644 root www-data template \
  <"$work/answer-discard" >"$work/out-tpl-discard" 2>&1 || status=$?
assert_eq 0 "$status" "discard should succeed"
assert_eq 1 "$ENGINE_CHANGES" "discard counts as a change"
assert_exit_code 0 cmp -s "$tpl_config" "$tpl_expected_file"
assert_not_contains "$(<"$tpl_config")" 'RewriteEngine'
assert_not_contains "$(<"$tpl_config")" "$extra_secret"
assert_exit_code 0 cmp -s "$work/backup-tpl-discard/files$tpl_config" "$work/tpl-live.saved"
assert_eq "$tpl_config" "$(<"$work/backup-tpl-discard/manifest")"
tpl_discard_out=$(<"$work/out-tpl-discard")
assert_contains "$tpl_discard_out" '<redacted>'
assert_not_contains "$tpl_discard_out" "$extra_secret"

# Keep preserves the extra lines after explicit confirmation.
write_template_live
printf 'keep\n' >"$work/answer-keep"
engine_init 0 "$work/backup-tpl-keep" || fail "engine_init template keep failed"
status=0
engine_manage_file "$tpl_config" "$tpl_expected_file" 0644 root www-data template \
  <"$work/answer-keep" >"$work/out-tpl-keep" 2>&1 || status=$?
assert_eq 0 "$status" "keep should succeed"
assert_eq 1 "$ENGINE_CHANGES" "keep counts as a change"
tpl_kept=$(<"$tpl_config")
assert_contains "$tpl_kept" 'ServerName www.example.com'
assert_not_contains "$tpl_kept" 'ServerName old.example.com'
assert_contains "$tpl_kept" 'RewriteEngine on'
assert_contains "$tpl_kept" 'RewriteRule'
assert_contains "$tpl_kept" "$extra_secret"
assert_exit_code 0 cmp -s "$work/backup-tpl-keep/files$tpl_config" "$work/tpl-live.saved"
tpl_keep_out=$(<"$work/out-tpl-keep")
assert_contains "$tpl_keep_out" '<redacted>'
assert_not_contains "$tpl_keep_out" "$extra_secret"

# EOF fails before writing anything.
write_template_live
engine_init 0 "$work/backup-tpl-eof" || fail "engine_init template eof failed"
status=0
engine_manage_file "$tpl_config" "$tpl_expected_file" 0644 root www-data template \
  </dev/null >"$work/out-tpl-eof" 2>&1 || status=$?
assert_eq 1 "$status" "EOF at the extras prompt must fail"
assert_eq 0 "$ENGINE_CHANGES" "EOF must not count a change"
assert_exit_code 0 cmp -s "$tpl_config" "$work/tpl-live.saved"
assert_eq "" "$(<"$work/backup-tpl-eof/manifest")" "EOF must not write a backup manifest"
assert_contains "$(<"$work/out-tpl-eof")" 'ERROR:'

# Trusted extras are preserved without prompting (optional trusted regex argument).
trusted="$work/trusted-extras"
cat >"$trusted" <<'EOF'
^[[:space:]]*Rewrite(Engine|Rule)[[:space:]]
^[[:space:]]*SetEnv[[:space:]]+WPCONFIG_ENCKEY[[:space:]]
EOF
write_template_live
engine_init 0 "$work/backup-tpl-trusted" || fail "engine_init template trusted failed"
status=0
engine_manage_file "$tpl_config" "$tpl_expected_file" 0644 root www-data template "$trusted" \
  </dev/null >"$work/out-tpl-trusted" 2>&1 || status=$?
assert_eq 0 "$status" "trusted extras must not prompt"
assert_eq 1 "$ENGINE_CHANGES"
tpl_trusted=$(<"$tpl_config")
assert_contains "$tpl_trusted" 'ServerName www.example.com'
assert_contains "$tpl_trusted" 'RewriteEngine on'
assert_contains "$tpl_trusted" 'RewriteRule'
assert_contains "$tpl_trusted" "$extra_secret"

# --- Directive policy updates managed directives and preserves unrelated lines. ---
dir_expected="$work/directive.expected"
dir_config="$work/etc/php-fpm.conf"
cat >"$dir_expected" <<'EOF'
pm.max_children = 20
pm.max_requests = 500
EOF
cat >"$dir_config" <<'EOF'
[www]
user = www-data
pm.max_children = 5
custom_setting = keep-me
EOF
cp -a "$dir_config" "$work/dir.orig"
engine_init 0 "$work/backup-directive" || fail "engine_init directive failed"
status=0
engine_manage_file "$dir_config" "$dir_expected" 0644 root root directive \
  >"$work/out-directive" 2>&1 || status=$?
assert_eq 0 "$status" "directive apply failed"
assert_eq 1 "$ENGINE_CHANGES"
dir_updated=$(<"$dir_config")
assert_contains "$dir_updated" 'pm.max_children = 20'
assert_not_contains "$dir_updated" 'pm.max_children = 5'
assert_contains "$dir_updated" 'custom_setting = keep-me'
assert_contains "$dir_updated" 'pm.max_requests = 500'
assert_exit_code 0 cmp -s "$work/backup-directive/files$dir_config" "$work/dir.orig"
assert_eq "$dir_config" "$(<"$work/backup-directive/manifest")"

# --- Validation failure + checkpoint rollback restores content/mode and removes new files. ---
rb_expected="$work/rb.expected"
rb_config="$work/etc/rb.conf"
rb_new="$work/etc/rb-new.conf"
printf '%s\n' 'old content' >"$rb_config"
chmod 0644 "$rb_config"
cp -a "$rb_config" "$work/rb.orig"
printf '%s\n' 'new content' >"$rb_expected"

engine_init 0 "$work/backup-rb" || fail "engine_init rollback failed"
engine_checkpoint_begin
status=0
engine_manage_file "$rb_config" "$rb_expected" 0600 root root exact >"$work/out-rb1" 2>&1 || status=$?
assert_eq 0 "$status"
status=0
engine_manage_file "$rb_new" "$rb_expected" 0640 root www-data exact >"$work/out-rb2" 2>&1 || status=$?
assert_eq 0 "$status"
assert_eq 2 "$ENGINE_CHANGES" "both files changed before rollback"
assert_file_mode "$rb_config" 600
assert_file_mode "$rb_new" 640

status=0
engine_validate_command "rollback validation" bash -c 'exit 3' >"$work/out-val" 2>&1 || status=$?
assert_eq 1 "$status" "failing validation command must return non-zero"
assert_contains "$(<"$work/out-val")" 'rollback validation'
status=0
engine_validate_command "passing validation" true >"$work/out-val-ok" 2>&1 || status=$?
assert_eq 0 "$status" "passing validation command must succeed"

status=0
engine_rollback_checkpoint >"$work/out-rb" 2>&1 || status=$?
assert_eq 0 "$status" "rollback failed"
assert_exit_code 0 cmp -s "$rb_config" "$work/rb.orig"
assert_file_mode "$rb_config" 644
[[ ! -e "$rb_new" ]] || fail "rollback did not remove the newly added file"
rb_out=$(<"$work/out-rb")
assert_contains "$rb_out" "Restored: $rb_config"
assert_contains "$rb_out" "Removed: $rb_new"
# A second rollback is a harmless no-op after the list is cleared.
status=0
engine_rollback_checkpoint >"$work/out-rb-again" 2>&1 || status=$?
assert_eq 0 "$status" "second rollback should be a no-op success"
assert_exit_code 0 cmp -s "$rb_config" "$work/rb.orig"
[[ ! -e "$rb_new" ]] || fail "second rollback touched the new file"

# Rollback only restores files changed since the last checkpoint.
b_config="$work/etc/boundary-b.conf"
a_config="$work/etc/boundary-a.conf"
printf '%s\n' 'a old' >"$a_config"
printf '%s\n' 'b old' >"$b_config"
cp -a "$b_config" "$work/boundary-b.orig"
engine_init 0 "$work/backup-rb2" || fail "engine_init rollback boundary failed"
status=0
engine_manage_file "$a_config" "$rb_expected" 0644 root root exact >/dev/null 2>&1 || status=$?
assert_eq 0 "$status"
engine_checkpoint_begin
status=0
engine_manage_file "$b_config" "$rb_expected" 0644 root root exact >/dev/null 2>&1 || status=$?
assert_eq 0 "$status"
engine_rollback_checkpoint >/dev/null 2>&1
assert_exit_code 0 cmp -s "$b_config" "$work/boundary-b.orig"
assert_exit_code 0 cmp -s "$a_config" "$rb_expected"
# engine_rollback_module is the module-level alias for the checkpoint rollback.
engine_checkpoint_begin
status=0
engine_manage_file "$b_config" "$rb_expected" 0644 root root exact >/dev/null 2>&1 || status=$?
assert_eq 0 "$status"
engine_rollback_module >/dev/null 2>&1 || fail "engine_rollback_module failed"
assert_exit_code 0 cmp -s "$b_config" "$work/boundary-b.orig"

# --- Summary reports count and backup location without secrets. ---
summary_config="$work/etc/summary.conf"
printf '%s\n' 'summary old' >"$summary_config"
summary_expected="$work/summary.expected"
printf '%s\n' 'summary new' >"$summary_expected"
engine_init 0 "$work/backup-summary" || fail "engine_init summary failed"
status=0
engine_manage_file "$summary_config" "$summary_expected" 0644 root root exact >/dev/null 2>&1 || status=$?
assert_eq 0 "$status"
status=0
engine_summary >"$work/out-summary" 2>&1 || status=$?
assert_eq 0 "$status" "engine_summary failed"
summary_out=$(<"$work/out-summary")
assert_contains "$summary_out" '1 change'
assert_contains "$summary_out" "$work/backup-summary"

echo "PASS: setup engine"
