#!/usr/bin/env bash
# Version: 6.0.0
# Tests for the setup config merge and redacted diff helpers.
set -Eeuo pipefail
cd "$(dirname "$0")/.."
. tests/lib.sh
. scripts/lib/24.04/shared/merge.sh

work=$(mktemp -d); trap 'rm -rf "$work"' EXIT

# Template merge: managed lines are updated, extra live lines are reported and preserved.
expected="$work/expected"; live="$work/live"; out="$work/out"; extras="$work/extras"
cat >"$expected" <<'EOF'
<VirtualHost *:80>
	ServerName www.example.com
	DocumentRoot /srv/www/example.com/public_html/
</VirtualHost>
EOF
cat >"$live" <<'EOF'
<VirtualHost *:80>
	ServerName old.example.com
	DocumentRoot /srv/www/example.com/public_html/
	RewriteEngine on
	RewriteRule ^ https://%{HTTP_HOST}%{REQUEST_URI} [R=301,L]
</VirtualHost>
EOF
merge_template_file "$expected" "$live" "$out" "$extras"
assert_contains "$(<"$out")" 'ServerName www.example.com'
assert_not_contains "$(<"$out")" 'ServerName old.example.com'
assert_contains "$(<"$out")" 'RewriteEngine on'
assert_contains "$(<"$extras")" 'RewriteRule'

# Trusted extras: matching lines stay in OUTFILE and never appear in EXTRAS_FILE.
trusted="$work/trusted-regexes"
cat >"$trusted" <<'EOF'
^[[:space:]]*SSLCertificate(File|KeyFile)[[:space:]]
^[[:space:]]*Include[[:space:]]+/etc/letsencrypt/
EOF
cat >"$expected" <<'EOF'
<VirtualHost *:443>
	ServerName www.example.com
	DocumentRoot /srv/www/example.com/public_html/
</VirtualHost>
EOF
cat >"$live" <<'EOF'
<VirtualHost *:443>
	ServerName old.example.com
	DocumentRoot /srv/www/example.com/public_html/
	SSLCertificateFile /etc/letsencrypt/live/example.com/fullchain.pem
	SSLCertificateKeyFile /etc/letsencrypt/live/example.com/privkey.pem
	Include /etc/letsencrypt/options-ssl-apache.conf
	Header set X-Manual "yes"
</VirtualHost>
EOF
merge_template_file "$expected" "$live" "$out" "$extras" "$trusted"
assert_contains "$(<"$out")" 'ServerName www.example.com'
assert_not_contains "$(<"$out")" 'ServerName old.example.com'
assert_contains "$(<"$out")" 'SSLCertificateFile /etc/letsencrypt/live/example.com/fullchain.pem'
assert_contains "$(<"$out")" 'Include /etc/letsencrypt/options-ssl-apache.conf'
assert_contains "$(<"$out")" 'Header set X-Manual "yes"'
assert_contains "$(<"$extras")" 'Header set X-Manual "yes"'
assert_not_contains "$(<"$extras")" 'SSLCertificateFile'
assert_not_contains "$(<"$extras")" 'SSLCertificateKeyFile'
assert_not_contains "$(<"$extras")" '/etc/letsencrypt/'

# Wrapped Certbot SSL vhost: the VirtualHost block merges inside <IfModule mod_ssl.c>,
# while Certbot-owned lines are trusted extras and unrelated lines stay reportable.
trusted="$work/trusted-certbot-regexes"
cat >"$trusted" <<'EOF'
^[[:space:]]*(SSLCertificate(File|ChainFile|KeyFile)[[:space:]]|Include[[:space:]]+/etc/letsencrypt/|Include[[:space:]]+.*options-ssl-apache\.conf|SSL(Protocol|CipherSuite|HonorCipherOrder|SessionTickets|OpenSSLConfCmd)[[:space:]]|Rewrite(Engine|Cond|Rule)[[:space:]])
^[[:space:]]*</?IfModule([[:space:]]+mod_ssl\.c)?>
EOF
cat >"$expected" <<'EOF'
<VirtualHost *:443>
	ServerName www.example.com
	DocumentRoot /srv/www/example.com/public_html/
	ErrorLog /srv/www/example.com/logs/error.log
	CustomLog /srv/www/example.com/logs/access.log combined
	SetEnv WPCONFIG_ENVNAME production
	IncludeOptional /etc/apache2/conf-available/maintenance.conf
</VirtualHost>
EOF
cat >"$live" <<'EOF'
<IfModule mod_ssl.c>
<VirtualHost *:443>
	ServerName old.example.com
	DocumentRoot /srv/www/example.com/public_html/
	SSLCertificateFile /etc/letsencrypt/live/example.com/fullchain.pem
	SSLCertificateKeyFile /etc/letsencrypt/live/example.com/privkey.pem
	Include /etc/letsencrypt/options-ssl-apache.conf
	SSLProtocol all -SSLv3
	SetEnv WPCONFIG_ENVNAME staging
	ManualLine unexpected
</VirtualHost>
</IfModule>
EOF
merge_template_file "$expected" "$live" "$out" "$extras" "$trusted"
assert_contains "$(<"$out")" $'<IfModule mod_ssl.c>\n<VirtualHost *:443>'
assert_contains "$(<"$out")" $'</VirtualHost>\n</IfModule>'
assert_contains "$(<"$out")" 'ServerName www.example.com'
assert_not_contains "$(<"$out")" 'ServerName old.example.com'
assert_contains "$(<"$out")" 'ErrorLog /srv/www/example.com/logs/error.log'
assert_contains "$(<"$out")" 'CustomLog /srv/www/example.com/logs/access.log combined'
assert_contains "$(<"$out")" 'SetEnv WPCONFIG_ENVNAME production'
assert_not_contains "$(<"$out")" 'SetEnv WPCONFIG_ENVNAME staging'
assert_contains "$(<"$out")" 'IncludeOptional /etc/apache2/conf-available/maintenance.conf'
assert_contains "$(<"$out")" 'SSLCertificateFile /etc/letsencrypt/live/example.com/fullchain.pem'
assert_contains "$(<"$out")" 'Include /etc/letsencrypt/options-ssl-apache.conf'
assert_contains "$(<"$out")" 'SSLProtocol all -SSLv3'
assert_contains "$(<"$out")" 'ManualLine unexpected'
assert_contains "$(<"$extras")" 'ManualLine unexpected'
assert_not_contains "$(<"$extras")" 'SSLCertificateFile'
assert_not_contains "$(<"$extras")" 'Include /etc/letsencrypt/'
assert_not_contains "$(<"$extras")" 'SSLProtocol'
assert_not_contains "$(<"$extras")" 'IfModule'
assert_eq 1 "$(grep -c '^<VirtualHost \*:443>$' "$out")" "one merged SSL vhost"

# Whitespace-normalized matching, template formatting, and directive keys per block.
cat >"$expected" <<'EOF'
<VirtualHost *:80>
	ServerName   www.example.com
	SetEnv WPCONFIG_ENVNAME production
	IncludeOptional /etc/apache2/conf-available/maintenance.conf
</VirtualHost>
EOF
cat >"$live" <<'EOF'
<VirtualHost *:80>
    ServerName www.example.com
    SetEnv WPCONFIG_ENVNAME staging
    SetEnv CUSTOM_KEEP yes
    IncludeOptional /etc/modsecurity/extra.conf
</VirtualHost>
EOF
merge_template_file "$expected" "$live" "$out" "$extras"
assert_contains "$(<"$out")" $'\tServerName   www.example.com'
assert_contains "$(<"$out")" $'\tSetEnv WPCONFIG_ENVNAME production'
assert_not_contains "$(<"$out")" 'SetEnv WPCONFIG_ENVNAME staging'
assert_contains "$(<"$out")" 'SetEnv CUSTOM_KEEP yes'
assert_contains "$(<"$out")" 'IncludeOptional /etc/modsecurity/extra.conf'
assert_contains "$(<"$out")" 'IncludeOptional /etc/apache2/conf-available/maintenance.conf'
assert_contains "$(<"$extras")" 'SetEnv CUSTOM_KEEP yes'
assert_contains "$(<"$extras")" 'IncludeOptional /etc/modsecurity/extra.conf'
assert_not_contains "$(<"$extras")" 'SetEnv WPCONFIG_ENVNAME'
assert_not_contains "$(<"$extras")" 'ServerName'

# Surplus live occurrences of an expected directive key are preserved and reported, not dropped.
cat >"$expected" <<'EOF'
<VirtualHost *:80>
	ServerName www.example.com
	ServerAlias www.example.com
	Header set X-Thing "template"
</VirtualHost>
EOF
cat >"$live" <<'EOF'
<VirtualHost *:80>
	ServerName www.example.com
	ServerAlias www.example.com
	ServerAlias example.org
	Header set X-Thing "old"
	Header set X-Other "manual"
</VirtualHost>
EOF
merge_template_file "$expected" "$live" "$out" "$extras"
assert_contains "$(<"$out")" 'ServerAlias www.example.com'
assert_contains "$(<"$out")" 'ServerAlias example.org'
assert_contains "$(<"$extras")" 'ServerAlias example.org'
assert_not_contains "$(<"$extras")" 'ServerAlias www.example.com'
assert_contains "$(<"$out")" 'Header set X-Thing "template"'
assert_not_contains "$(<"$out")" 'Header set X-Thing "old"'
assert_contains "$(<"$out")" 'Header set X-Other "manual"'
assert_contains "$(<"$extras")" 'Header set X-Other "manual"'
assert_not_contains "$(<"$extras")" 'Header set X-Thing'

# Nested blocks merge in context and do not collide across sibling blocks.
cat >"$expected" <<'EOF'
<IfModule mod_dir.c>
	DirectoryIndex disabled
	DirectoryIndex index.php
</IfModule>
<IfModule mpm_event_module>
	MaxRequestWorkers 100
</IfModule>
EOF
cat >"$live" <<'EOF'
<IfModule mod_dir.c>
	DirectoryIndex index.html
	DirectoryIndex index.htm
</IfModule>
<IfModule mpm_event_module>
	MaxRequestWorkers 50
	ExtraDirective keep
</IfModule>
EOF
merge_template_file "$expected" "$live" "$out" "$extras"
assert_contains "$(<"$out")" 'DirectoryIndex disabled'
assert_contains "$(<"$out")" 'DirectoryIndex index.php'
assert_not_contains "$(<"$out")" 'DirectoryIndex index.html'
assert_not_contains "$(<"$out")" 'DirectoryIndex index.htm'
assert_contains "$(<"$out")" 'MaxRequestWorkers 100'
assert_not_contains "$(<"$out")" 'MaxRequestWorkers 50'
assert_contains "$(<"$out")" 'ExtraDirective keep'
assert_contains "$(<"$extras")" 'ExtraDirective keep'
assert_not_contains "$(<"$extras")" 'DirectoryIndex'
assert_not_contains "$(<"$extras")" 'MaxRequestWorkers'

# VirtualHosts merge per block; an unrelated block stays byte-for-byte intact and is reported.
cat >"$expected" <<'EOF'
<VirtualHost *:80>
	ServerName www.example.com
	DocumentRoot /srv/www/example.com/public_html/
</VirtualHost>
EOF
cat >"$live" <<'EOF'
<VirtualHost *:443>
	ServerName secure.example.com

	DocumentRoot /srv/www/example.com/public_html/
	SSLCertificateFile /etc/letsencrypt/live/example.com/fullchain.pem
</VirtualHost>
<VirtualHost *:80>
	ServerName old.example.com
	DocumentRoot /srv/www/example.com/public_html/
</VirtualHost>
EOF
unrelated_block=$'<VirtualHost *:443>\n\tServerName secure.example.com\n\n\tDocumentRoot /srv/www/example.com/public_html/\n\tSSLCertificateFile /etc/letsencrypt/live/example.com/fullchain.pem\n</VirtualHost>'
merge_template_file "$expected" "$live" "$out" "$extras"
assert_contains "$(<"$out")" 'ServerName www.example.com'
assert_not_contains "$(<"$out")" 'ServerName old.example.com'
assert_contains "$(<"$out")" "$unrelated_block"
assert_contains "$(<"$extras")" '<VirtualHost *:443>'
assert_contains "$(<"$extras")" 'ServerName secure.example.com'
assert_eq 1 "$(grep -c '^<VirtualHost \*:80>$' "$out")" "one merged HTTP vhost"

# Directive merge: only managed directives change; unrelated lines stay byte-identical.
cat >"$expected" <<'EOF'
# managed settings
pm.max_children = 20
pm.max_requests = 500
expose_php = Off
security.limit_extensions = .php
EOF
cat >"$live" <<'EOF'
[www]
user = www-data
; stock comment
;expose_php = On
pm.max_children = 5
custom_setting = keep-me   # trailing spaces   
pm.max_requests = 100
EOF
merge_directive_file "$expected" "$live" "$out"
assert_contains "$(<"$out")" 'pm.max_children = 20'
assert_not_contains "$(<"$out")" 'pm.max_children = 5'
assert_contains "$(<"$out")" 'pm.max_requests = 500'
assert_not_contains "$(<"$out")" 'pm.max_requests = 100'
assert_contains "$(<"$out")" ';expose_php = On'
assert_contains "$(<"$out")" 'expose_php = Off'
assert_contains "$(<"$out")" 'security.limit_extensions = .php'
assert_contains "$(<"$out")" '[www]'
assert_contains "$(<"$out")" 'user = www-data'
assert_contains "$(<"$out")" '; stock comment'
assert_contains "$(<"$out")" $'custom_setting = keep-me   # trailing spaces   \n'
assert_not_contains "$(<"$out")" '# managed settings'
merge_directive_file "$expected" "$out" "$work/out-idempotent"
assert_exit_code 0 cmp -s "$out" "$work/out-idempotent"

# Prompt: invalid input re-prompts, keep leaves extras, discard removes them, EOF fails.
cat >"$expected" <<'EOF'
<VirtualHost *:80>
	ServerName www.example.com
	DocumentRoot /srv/www/example.com/public_html/
</VirtualHost>
EOF
cat >"$live" <<'EOF'
<VirtualHost *:80>
	ServerName old.example.com
	DocumentRoot /srv/www/example.com/public_html/
	RewriteEngine on
	RewriteRule ^ https://%{HTTP_HOST}%{REQUEST_URI} [R=301,L]
</VirtualHost>
EOF
merge_template_file "$expected" "$live" "$out" "$extras"
status=0
printf 'x\nkeep\n' | prompt_extra_lines "$out" "$extras" || status=$?
assert_eq 0 "$status" "keep should return 0"
assert_contains "$(<"$out")" 'RewriteEngine on'
assert_contains "$(<"$out")" 'RewriteRule'

merge_template_file "$expected" "$live" "$out" "$extras"
status=0
printf 'discard\n' | prompt_extra_lines "$out" "$extras" || status=$?
assert_eq 1 "$status" "discard should return 1"
assert_contains "$(<"$out")" 'ServerName www.example.com'
assert_not_contains "$(<"$out")" 'RewriteEngine on'
assert_not_contains "$(<"$out")" 'RewriteRule'
assert_contains "$(<"$extras")" 'RewriteRule'

merge_template_file "$expected" "$live" "$out" "$extras"
cp "$out" "$work/out-before-eof"
status=0
prompt_extra_lines "$out" "$extras" </dev/null || status=$?
assert_eq 1 "$status" "EOF should fail"
assert_exit_code 0 cmp -s "$out" "$work/out-before-eof"
assert_contains "$(<"$out")" 'RewriteRule'

# diff_redacted hides secret values and always exits 0.
cat >"$live" <<'EOF'
# config
SetEnv WPCONFIG_ENCKEY 0123456789abcdef0123456789abcdef
SetEnv WPCONFIG_ENCIV fedcba9876543210fedcba9876543210
WPCONFIG_ENCKEY=livekeysecret
WPCONFIG_ENCIV=liveivsecret
EOF
cat >"$expected" <<'EOF'
# config updated
SetEnv WPCONFIG_ENCKEY aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa
SetEnv WPCONFIG_ENCIV bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb
WPCONFIG_ENCKEY=expectedkeysecret
WPCONFIG_ENCIV=expectedivsecret
EOF
diff_out=$(diff_redacted "$live" "$expected")
assert_contains "$diff_out" '<redacted>'
assert_contains "$diff_out" 'SetEnv WPCONFIG_ENCKEY <redacted>'
assert_contains "$diff_out" 'WPCONFIG_ENCKEY= <redacted>'
for secret in 0123456789abcdef0123456789abcdef fedcba9876543210fedcba9876543210 \
	livekeysecret liveivsecret aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa \
	bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb expectedkeysecret expectedivsecret; do
  assert_not_contains "$diff_out" "$secret"
done
# A diff that only changes secret values redacts to nothing and exits 0.
cp "$live" "$work/live-only-secret"
sed 's/0123456789abcdef0123456789abcdef/ffffffffffffffffffffffffffffffff/' "$live" >"$work/expected-only-secret"
assert_eq "" "$(diff_redacted "$work/live-only-secret" "$work/expected-only-secret")" "secret-only diff is empty after redaction"
cp "$live" "$work/live-identical"
assert_eq "" "$(diff_redacted "$live" "$work/live-identical")" "identical files produce no diff"
assert_exit_code 0 diff_redacted "$live" "$expected"

# C1: INI sections keep operator extras in their own section (keep and discard).
cat >"$expected" <<'EOF'
[mysql]
port = 3306

[mysqld]
max_connections = 50
slow_query_log = 0

[mysqldump]
quick
EOF
cat >"$live" <<'EOF'
[mysql]
port = 3306

[mysqld]
max_connections = 99
slow_query_log = 1
innodb_extra = 2

[mysqldump]
quick
EOF
merge_template_file "$expected" "$live" "$out" "$extras" "" "$work/discard"
assert_eq "[mysql]
port = 3306

[mysqld]
max_connections = 50
slow_query_log = 0
innodb_extra = 2

[mysqldump]
quick" "$(<"$out")" "mysqld extra stays in [mysqld] on keep"
assert_eq "innodb_extra = 2" "$(<"$extras")" "only the genuine extra is listed"
assert_eq "$(<"$expected")" "$(<"$work/discard")" "discard restores the template exactly"
# Removed template lines become extras inside their own section.
cat >"$live" <<'EOF'
[mysql]
port = 3306
old_client_opt = 1

[mysqld]
max_connections = 50
slow_query_log = 0
removed_in_new_release = 5

[mysqldump]
quick
EOF
merge_template_file "$expected" "$live" "$out" "$extras" "" "$work/discard"
awk '/^\[/{s=$0} /removed_in_new_release/{print s}' "$out" | grep -Fxq '[mysqld]' || fail "removed template line left [mysqld]"
awk '/^\[/{s=$0} /old_client_opt/{print s}' "$out" | grep -Fxq '[mysql]' || fail "removed template line left [mysql]"
assert_contains "$(<"$extras")" 'removed_in_new_release = 5'
# Live-only sections and lines before the first header stay out of template sections.
cat >"$live" <<'EOF'
stray_global = 1
[mysql]
port = 3306

[mysqld]
max_connections = 50
slow_query_log = 0

[mysqldump]
quick

[client]
user = x
EOF
merge_template_file "$expected" "$live" "$out" "$extras" "" "$work/discard"
assert_eq "stray_global = 1" "$(head -1 "$out")" "pre-section line stays before first header"
awk '/^\[/{s=$0} /^user = x/{print s}' "$out" | grep -Fxq '[client]' || fail "extra [client] section was not preserved intact"
assert_eq "$(<"$expected")" "$(<"$work/discard")" "discard drops pre-section line and extra section"

# C1: fail2ban jail.local extras stay in the right section.
cat >"$expected" <<'EOF'
[DEFAULT]
bantime = 1h

[sshd]
enabled = true

[php-url-fopen]
enabled = true
EOF
cat >"$live" <<'EOF'
[DEFAULT]
bantime = 1h
maxretry = 3

[sshd]
enabled = true
port = 2222

[php-url-fopen]
enabled = true
EOF
merge_template_file "$expected" "$live" "$out" "$extras" "" "$work/discard"
assert_eq "$(<"$live")" "$(<"$out")" "jail.local keep leaves operator lines where they were"
assert_eq "$(<"$expected")" "$(<"$work/discard")" "jail.local discard yields the template"

# C1: logrotate stanzas keep extras inside the braces (including script bodies).
cat >"$expected" <<'EOF'
/var/log/a/*.log {
	weekly
	rotate 4
	postrotate
		systemctl reload apache2
	endscript
}
EOF
cat >"$live" <<'EOF'
/var/log/a/*.log {
	weekly
	rotate 8
	maxsize 100M
	postrotate
		systemctl reload apache2
		logger rotated
	endscript
}
/var/log/other.log {
	daily
}
EOF
merge_template_file "$expected" "$live" "$out" "$extras" "" "$work/discard"
assert_eq '/var/log/a/*.log {
	weekly
	rotate 4
	postrotate
		systemctl reload apache2
		logger rotated
	endscript
	maxsize 100M
}
/var/log/other.log {
	daily
}' "$(<"$out")" "logrotate extras stay in their stanza"
assert_eq "$(<"$expected")" "$(<"$work/discard")" "logrotate discard yields the template"

# C2: self-closing XML elements are plain lines; a changed policy line merges cleanly.
cat >"$expected" <<'EOF'
<?xml version="1.0" encoding="UTF-8"?>
<!-- policy -->
<policymap>
  <policy domain="Undefined" rights="none"/>
  <policy domain="resource" name="memory" value="512MiB"/>
  <policy domain="coder" rights="none" pattern="*"/>
</policymap>
EOF
sed 's/512MiB/8GiB/' "$expected" >"$live"
merge_template_file "$expected" "$live" "$out" "$extras" "" "$work/discard"
assert_eq "$(<"$expected")" "$(<"$out")" "changed policy line is replaced by the template line"
assert_eq "" "$(<"$extras")" "changed policy line is not reported as an extra"
assert_eq 1 "$(grep -c '</policymap>' "$out")" "exactly one </policymap>"
sed 's#</policymap>#  <policy domain="coder" rights="read" pattern="XYZ"/>\n</policymap>#' "$expected" >"$live"
merge_template_file "$expected" "$live" "$out" "$extras" "" "$work/discard"
assert_eq "$(<"$live")" "$(<"$out")" "extra policy stays inside policymap on keep"
assert_eq '  <policy domain="coder" rights="read" pattern="XYZ"/>' "$(<"$extras")" "only the extra policy is listed"
assert_eq "$(<"$expected")" "$(<"$work/discard")" "extra policy is dropped on discard"

# I1: discard is built from the parsed structure, not raw line removal.
cat >"$expected" <<'EOF'
<Directory /srv/www>
	Options -Indexes
</Directory>
ServerTokens Prod
EOF
cat >"$live" <<'EOF'
<Directory /srv/www>
	Options -Indexes
</Directory>
<Directory /srv/www/custom>
	Options +Indexes
</Directory>
ServerTokens Prod
EOF
merge_template_file "$expected" "$live" "$out" "$extras" "" "$work/discard"
assert_eq "$(<"$expected")" "$(<"$work/discard")" "discarding an extra <Directory> keeps the template blocks intact"
assert_eq '<Directory /srv/www>
	Options -Indexes
</Directory>
ServerTokens Prod
<Directory /srv/www/custom>
	Options +Indexes
</Directory>' "$(<"$out")" "keep preserves the extra block"
cp "$out" "$work/cand"
prompt_status=0
prompt_extra_lines "$work/cand" "$extras" "$work/discard" <<<"discard" >/dev/null || prompt_status=$?
assert_eq 1 "$prompt_status" "discard returns 1"
assert_eq discard "$PROMPT_EXTRA_RESULT" "discard result"
assert_eq "$(<"$expected")" "$(<"$work/cand")" "prompt discard uses the structural candidate"
cat >"$expected" <<'EOF'
<IfModule mod_a.c>
	A on
</IfModule>
<IfModule mod_b.c>
	B on
</IfModule>
EOF
cat >"$live" <<'EOF'
<IfModule mod_a.c>
	A on
</IfModule>
<IfModule mod_b.c>
	B on
</IfModule>
<IfModule mod_c.c>
	C on
</IfModule>
EOF
merge_template_file "$expected" "$live" "$out" "$extras" "" "$work/discard"
assert_eq "$(<"$expected")" "$(<"$work/discard")" "extra IfModule dropped with its own closer"

echo "PASS: setup merge"
