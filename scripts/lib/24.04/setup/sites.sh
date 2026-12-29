#!/usr/bin/env bash
# shellcheck shell=bash
# Version: 6.0.0
# Sites setup module for the setup/update flow. Sourced, never executed.
#
# Owns site-group discovery from enabled Apache vhosts and generated site config
# maps, managed base vhost line merge, paired Certbot *-le-ssl.conf mirroring with
# trusted SSL/redirect extras, and the generated site bundle (wp-config.php,
# wp-secrets.php, .htaccess*, deploy-config.php, deploy.php, .htpasswd and paired
# site-auth files) rendered under $SETUP_DIR/<site-id>/ with mode 0600.
#
# Discovery globals (set by sites_discover):
#   SITE_GROUPS                          ordered site group ids (production domain)
#   SITE_GROUP_ENVIRONMENTS[group]       space-separated env labels found
#   SITE_GROUP_CANONICAL[group]          production canonical host
#   SITE_ENV_DOMAIN[group:env]           site domain (bare domain for production)
#   SITE_ENV_DOCROOT[group:env]          document root without a trailing slash
#   SITE_ENV_VHOST[group:env]            enabled sites-enabled vhost path
#   SITE_ENV_VHOST_TARGET[group:env]     managed target (sites-available) path
#   SITE_SSL_VHOSTS[]                    paired Certbot SSL enabled paths
#   SITES_SSL_BASE_VHOST[ssl_path]       paired managed base vhost target path
#   SITES_SSL_GROUP_ENV[ssl_path]        group:env of the paired base vhost
#   SITES_SSL_TARGET[ssl_path]           managed sites-available target of the SSL vhost
#   SITES_SSL_UNPAIRED[]                 unpaired custom/vanity SSL enabled paths
#
# Bundle value globals (fresh installer supplies written values; update mode
# discovers and preserves live ciphertexts, salts, tokens, Basic-auth values and
# deploy-config DISABLED state):
#   SITE_GROUP_WORDPRESS[group]          0|1
#   SITE_GROUP_TABLE_PREFIX[group]       WordPress table prefix (preserved in update mode)
#   SITE_ENV_DBNAME/DBUSER/DBPASS/DBHOST[group:env]
#   SITE_GROUP_SALT[group:AUTH_KEY]...   encrypted WordPress salts
#   SITE_GROUP_DEPLOY_ENABLED[group]     0|1
#   SITE_GROUP_DEPLOY_REPO[group]        git repository URL
#   SITE_GROUP_DEPLOY_DISABLED[group]    true|false
#   SITE_ENV_DEPLOY_BRANCH/TOKEN[group:env]
#   SITE_GROUP_HTUSER/HTPASS[group]      Basic auth user/password
#   SITE_GROUP_CREDENTIALS_EXTRA[group]  fresh-install credential lines
#
# Fresh installer/site-setup flow: populate the group with sites_set_fresh_group
# (plus sites_set_basic_auth, sites_prepare_db_credentials /
# sites_set_encrypted_db_credentials, sites_fetch_encrypted_salts and
# sites_prepare_deploy_config), render vhosts with sites_render_vhost and
#    sites_bundle_render "$SETUP_DIR" --fresh    (or sites_bundle_render_to for a flat bundle)
# then install_site_files to each live site and sites_bundle_install_site_auth(_dir).
# Update flow: sites_discover, sites_certbot_ssl_vhosts, sites_check/sites_apply,
# sites_bundle_render "$SETUP_DIR" (preserving live secrets), sites_bundle_compare,
# optionally sites_bundle_prompt_copy (asks once, default no).

# Entry-point guard: executable entry points set LYQUIX_ENTRYPOINT=1 before sourcing libraries.
if [[ "${BASH_SOURCE[0]}" == "$0" || "${LYQUIX_ENTRYPOINT:-}" != 1 ]]; then
  echo "ERROR: ${BASH_SOURCE[0]##*/} is a library and must be sourced from a Lyquix entry point" >&2
  exit 1
fi

_sites_script_dir=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
if ! declare -F log_msg >/dev/null 2>&1; then
  for _sites_dep in "$_sites_script_dir/../shared/common.sh" "$_sites_script_dir/../../24.04/shared/common.sh"; do
    if [[ -f "$_sites_dep" ]]; then
      # shellcheck source=../shared/common.sh
      . "$_sites_dep"
      break
    fi
  done
fi
if ! declare -F engine_manage_file >/dev/null 2>&1; then
  for _sites_dep in "$_sites_script_dir/../shared/engine.sh" "$_sites_script_dir/../../24.04/shared/engine.sh"; do
    if [[ -f "$_sites_dep" ]]; then
      # shellcheck source=../shared/engine.sh
      . "$_sites_dep"
      break
    fi
  done
fi
unset _sites_dep

: "${TEMPLATE_DIR:=/usr/local/lib/lyquix/templates}"
: "${SITES_ENABLED_DIR:=/etc/apache2/sites-enabled}"
: "${SITES_WEB_ROOT:=${SITE_ROOT:-/srv/www}}"
: "${SITE_AUTH_DIR:=/etc/lyquix/site-auth}"
: "${SITES_OWNER:=root}"
: "${SITES_GROUP:=root}"
: "${SITES_VHOST_MODE:=0644}"
: "${ENGINE_DRY_RUN:=1}"

# Discovery results and bundle inputs.
SITE_GROUPS=()
declare -g -A SITE_GROUP_ENVIRONMENTS=() SITE_GROUP_CANONICAL=() SITE_GROUP_WORDPRESS=()
declare -g -A SITE_ENV_DOMAIN=() SITE_ENV_DOCROOT=() SITE_ENV_VHOST=() SITE_ENV_VHOST_TARGET=()
SITES_SSL_VHOSTS=()
SITES_SSL_UNPAIRED=()
declare -g -A SITES_SSL_BASE_VHOST=() SITES_SSL_GROUP_ENV=() SITES_SSL_TARGET=()

declare -g -A SITE_GROUP_TABLE_PREFIX=()
declare -g -A SITE_ENV_DBNAME=() SITE_ENV_DBUSER=() SITE_ENV_DBPASS=() SITE_ENV_DBHOST=()
declare -g -A SITE_GROUP_SALT=()
declare -g -A SITE_GROUP_DEPLOY_ENABLED=() SITE_GROUP_DEPLOY_REPO=() SITE_GROUP_DEPLOY_DISABLED=()
declare -g -A SITE_ENV_DEPLOY_BRANCH=() SITE_ENV_DEPLOY_TOKEN=()
declare -g -A SITE_GROUP_HTUSER=() SITE_GROUP_HTPASS=() SITE_GROUP_CREDENTIALS_EXTRA=()

# Scan results.
_SITES_SCANNED=0
_SITES_DISCOVERED=0
_SITES_SCAN_ENABLED=() _SITES_SCAN_TARGET=() _SITES_SCAN_BIND=() _SITES_SCAN_PORT=()
_SITES_SCAN_SSL=() _SITES_SCAN_SERVERNAME=() _SITES_SCAN_ALIASES=() _SITES_SCAN_DOCROOT=()
_SITES_SCAN_ERRORLOG=() _SITES_SCAN_CUSTOMLOG=() _SITES_SCAN_ENV=() _SITES_SCAN_CANONICAL=()
_SITES_SCAN_MAINT=() _SITES_SCAN_SSL_DIRECTIVES=() _SITES_SCAN_CERTBOT=()
_SITES_SALT_NAMES=(AUTH_KEY SECURE_AUTH_KEY LOGGED_IN_KEY NONCE_KEY AUTH_SALT SECURE_AUTH_SALT LOGGED_IN_SALT NONCE_SALT)

# True for production, staging or development.
_sites_valid_env() { [[ "$1" == production || "$1" == staging || "$1" == development ]]; }

# Parse an Apache vhost file with Perl and print unit-separated records for each VirtualHost block; read-only data parse.
_sites_parse_vhost_file() { # FILE
  local file=$1
  perl - "$file" <<'PERL'
use strict;
use warnings;
my ($file) = @ARGV;
open my $fh, '<', $file or exit 0;
my $in = 0;
my %cur;
my @records;
my $is_certbot = ($file =~ m{/([^/]+)-le-ssl\.conf$}) ? 1 : 0;

sub unquote {
  my ($v) = @_;
  return '' unless defined $v;
  $v =~ s/^\s+//;
  $v =~ s/\s+$//;
  if ($v =~ /^"([^"]*)"$/ || $v =~ /^'([^']*)'$/) { $v = $1; }
  return $v;
}

sub set_defaults {
  %cur = (
    bind => '', port => '80', ssl => 0, servername => '', aliases => '',
    docroot => '', errorlog => '', customlog => '', env => '', canonical => '',
    has_maint => 0, ssl_directives => 0,
  );
}

while (my $raw = <$fh>) {
  $raw =~ s/\r?\n$//;
  my $line = $raw;
  $line =~ s/^\s+//;
  $line =~ s/\s+$//;
  next if $line eq '' || $line =~ /^#/;
  if ($line =~ /^<VirtualHost\s+([^>]+)>$/i) {
    $in = 1;
    set_defaults();
    $cur{bind} = $1;
    $cur{bind} =~ s/\s+$//;
    if ($cur{bind} =~ /:(\d+)$/) { $cur{port} = $1; }
    $cur{ssl} = 1 if $cur{port} == 443 || $is_certbot;
    next;
  }
  if ($in && $line =~ /^<\/VirtualHost\s*>$/i) {
    push @records, { %cur };
    $in = 0;
    next;
  }
  next unless $in;
  if ($line =~ /^ServerName\s+(.*)$/i) {
    my $v = unquote($1);
    $v =~ s/:\d+$//;
    $cur{servername} = lc $v;
  } elsif ($line =~ /^ServerAlias\s+(.*)$/i) {
    my @a;
    for my $tok (split /\s+/, $1) {
      $tok = unquote($tok);
      $tok =~ s/:\d+$//;
      push @a, lc $tok if length $tok;
    }
    $cur{aliases} = join(' ', @a);
  } elsif ($line =~ /^DocumentRoot\s+(.*)$/i) {
    my $v = unquote($1);
    $v =~ s{/+$}{};
    $v = '/' if $v eq '';
    $cur{docroot} = $v;
  } elsif ($line =~ /^ErrorLog\s+(.*)$/i) {
    $cur{errorlog} = unquote($1);
  } elsif ($line =~ /^CustomLog\s+(.*)$/i) {
    my $v = $1; $v =~ s/^\s+//; $v =~ s/\s+$//; $v =~ s/\s+/ /g;
    $cur{customlog} = $v;
  } elsif ($line =~ /^SetEnv\s+(\S+)\s+(\S+)/i) {
    my ($k, $v) = (uc $1, unquote($2));
    if ($k eq 'WPCONFIG_ENVNAME') { $cur{env} = lc $v; }
    elsif ($k eq 'WPCONFIG_CANONICAL_HOST') { $cur{canonical} = lc $v; $cur{canonical} =~ s/:\d+$//; }
  } elsif ($line =~ /^(?:Include|IncludeOptional)\s+(.*)$/i) {
    $cur{has_maint} = 1 if lc($1) =~ /maintenance\.conf/;
  } elsif ($line =~ /^SSLCertificate(?:File|ChainFile|KeyFile)\s+/i
        || $line =~ /^(?:SSLProtocol|SSLCipherSuite|SSLHonorCipherOrder|SSLSessionTickets|SSLOpenSSLConfCmd|SSLEngine|SSLOptions|SSLSessionCache|SSLUseStapling|SSLStapling)\b/i
        || $line =~ /^(?:Include|IncludeOptional)\s+.*(?:letsencrypt|options-ssl-apache\.conf)/i) {
    $cur{ssl_directives} = 1;
    if ($line =~ /^SSLEngine\s+on\b/i) { $cur{ssl} = 1; }
  }
}
close $fh;
for my $r (@records) {
  my $sep = "\x1f";
  print join($sep,
    $r->{bind}, $r->{port}, $r->{ssl} ? 1 : 0, $r->{servername}, $r->{aliases},
    $r->{docroot}, $r->{errorlog}, $r->{customlog}, $r->{env}, $r->{canonical},
    $r->{has_maint} ? 1 : 0, $r->{ssl_directives} ? 1 : 0, $is_certbot ? 1 : 0
  ), "\n";
}
PERL
}

# Scan enabled vhosts (following managed symlinks to their targets), parse each block and populate _SITES_SCAN_* arrays.
_sites_scan_vhosts() {
  _SITES_SCAN_ENABLED=() _SITES_SCAN_TARGET=() _SITES_SCAN_BIND=() _SITES_SCAN_PORT=()
  _SITES_SCAN_SSL=() _SITES_SCAN_SERVERNAME=() _SITES_SCAN_ALIASES=() _SITES_SCAN_DOCROOT=()
  _SITES_SCAN_ERRORLOG=() _SITES_SCAN_CUSTOMLOG=() _SITES_SCAN_ENV=() _SITES_SCAN_CANONICAL=()
  _SITES_SCAN_MAINT=() _SITES_SCAN_SSL_DIRECTIVES=() _SITES_SCAN_CERTBOT=()
  local f target bind port ssl servername aliases docroot errorlog customlog env canonical has_maint ssl_directives certbot
  for f in "$SITES_ENABLED_DIR"/*.conf; do
    [[ -e "$f" || -L "$f" ]] || continue
    [[ -f "$f" ]] || continue
    target=$f
    if [[ -L "$f" ]]; then
      target=$(readlink -f -- "$f" 2>/dev/null) || continue
    fi
    [[ -f "$target" ]] || continue
    while IFS=$'\x1f' read -r bind port ssl servername aliases docroot errorlog customlog env canonical has_maint ssl_directives certbot; do
      [[ -n "$bind" && -n "$port" ]] || continue
      _SITES_SCAN_ENABLED+=("$f")
      _SITES_SCAN_TARGET+=("$target")
      _SITES_SCAN_BIND+=("$bind")
      _SITES_SCAN_PORT+=("$port")
      _SITES_SCAN_SSL+=("$ssl")
      _SITES_SCAN_SERVERNAME+=("$servername")
      _SITES_SCAN_ALIASES+=("$aliases")
      _SITES_SCAN_DOCROOT+=("$docroot")
      _SITES_SCAN_ERRORLOG+=("$errorlog")
      _SITES_SCAN_CUSTOMLOG+=("$customlog")
      _SITES_SCAN_ENV+=("$env")
      _SITES_SCAN_CANONICAL+=("$canonical")
      _SITES_SCAN_MAINT+=("$has_maint")
      _SITES_SCAN_SSL_DIRECTIVES+=("$ssl_directives")
      _SITES_SCAN_CERTBOT+=("$certbot")
    done < <(_sites_parse_vhost_file "$f")
  done
  _SITES_SCANNED=1
}

# Extract the domain-to-environment map from generated config source safely with Perl (never executes PHP).
_sites_parse_env_map_file() { # FILE
  local file=$1
  perl - "$file" <<'PERL'
use strict;
use warnings;
my ($file) = @ARGV;
open my $fh, '<', $file or exit 1;
local $/;
my $data = <$fh>;
close $fh;
return if !defined $data;
if ($data =~ /\$environment\s*=\s*\[(.*?)\];/s) {
  my $block = $1;
  while ($block =~ /'((?:[^'\\]|\\.)*)'\s*=>\s*'(production|staging|development)'/g) {
    my ($domain, $env) = ($1, $2);
    $domain =~ s/\\([\\'])/$1/g;
    $domain = lc $domain;
    $domain =~ s/^\.+//;
    next if $domain eq '' || $domain =~ /\s/;
    print "$domain\t$env\n";
  }
}
PERL
}

# _sites_php_escape VALUE
# Escape VALUE for the inside of a single-quoted PHP string (the inverse of the unquoting done
# when wp-secrets.php is parsed), so values with a quote or backslash survive a render.
_sites_php_escape() {
  local value=$1
  value=${value//\\/\\\\}
  value=${value//\'/\\\'}
  printf '%s' "$value"
}

# Extract stored encrypted DB_* environment values and salts from generated wp-secrets.php without executing it.
_sites_parse_wp_secrets_file() { # FILE
  local file=$1
  perl - "$file" <<'PERL'
use strict;
use warnings;
my ($file) = @ARGV;
open my $fh, '<', $file or exit 1;
local $/;
my $data = <$fh>;
close $fh;
return if !defined $data;
sub unquote { my ($s) = @_; $s =~ s/\\([\\'])/$1/g; return $s; }
for my $key (qw(DB_NAME DB_USER DB_PASSWORD DB_HOST)) {
  if ($data =~ /'$key'\s*=>\s*\[(.*?)\]/s) {
    my $block = $1;
    while ($block =~ /'(production|staging|development)'\s*=>\s*'((?:[^'\\]|\\.)*)'/g) {
      print "ENV\t$1\t$key\t", unquote($2), "\n";
    }
  }
}
for my $salt (qw(AUTH_KEY SECURE_AUTH_KEY LOGGED_IN_KEY NONCE_KEY AUTH_SALT SECURE_AUTH_SALT LOGGED_IN_SALT NONCE_SALT)) {
  if ($data =~ /'$salt'\s*=>\s*'((?:[^'\\]|\\.)*)'/s) {
    print "SALT\t$salt\t", unquote($1), "\n";
  }
}
PERL
}

# Extract deploy domains, branches, encrypted tokens, repository URL and DISABLED flag without executing PHP.
_sites_parse_deploy_config_file() { # FILE
  local file=$1
  perl - "$file" <<'PERL'
use strict;
use warnings;
my ($file) = @ARGV;
open my $fh, '<', $file or exit 1;
local $/;
my $data = <$fh>;
close $fh;
return if !defined $data;
sub unquote { my ($s) = @_; $s =~ s/\\([\\'])/$1/g; return $s; }
if ($data =~ /\$environment\s*=\s*\[(.*?)\];/s) {
  my $block = $1;
  while ($block =~ /'((?:[^'\\]|\\.)*)'\s*=>\s*'(production|staging|development)'/g) {
    print "ENV\t", lc unquote($1), "\t$2\n";
  }
}
if ($data =~ /'BRANCH'\s*=>\s*\[(.*?)\]/s) {
  my $block = $1;
  while ($block =~ /'(production|staging|development)'\s*=>\s*'((?:[^'\\]|\\.)*)'/g) {
    print "BRANCH\t$1\t", unquote($2), "\n";
  }
}
if ($data =~ /'ACCESS_TOKEN'\s*=>\s*\[(.*?)\]/s) {
  my $block = $1;
  while ($block =~ /'(production|staging|development)'\s*=>\s*'((?:[^'\\]|\\.)*)'/g) {
    print "TOKEN\t$1\t", unquote($2), "\n";
  }
}
if ($data =~ /define\(\s*'REMOTE_REPOSITORY'\s*,\s*'((?:[^'\\]|\\.)*)'\s*\)/) {
  print "REPO\t", unquote($1), "\n";
}
if ($data =~ /define\(\s*'DISABLED'\s*,\s*(true|false)\s*\)/) {
  print "DISABLED\t$1\n";
}
PERL
}

# Validate DOCROOT is <SITES_WEB_ROOT>/<site>/public_html and print <site>; reject deeper or escaping paths.
_sites_parse_docroot() { # DOCROOT -> prints site_name or returns 1
  local docroot=$1 root="${SITES_WEB_ROOT%/}/" rest
  docroot=${docroot%/}
  [[ "$docroot" == "$root"*/public_html ]] || return 1
  rest=${docroot#"$root"}
  [[ "$rest" == */public_html ]] || return 1
  rest=${rest%/public_html}
  [[ -n "$rest" && "$rest" != */* ]] || return 1
  printf '%s' "$rest"
}

# Record one environment's discovered vhost, document root and canonical host in the SITE_ENV_* and group maps.
_sites_set_group_env() { # GROUP ENV DOMAIN DOCROOT ENABLED_PATH TARGET_PATH CANONICAL
  local group=$1 env=$2 domain=$3 docroot=$4 enabled=$5 target=$6 canonical=$7
  local key="$group:$env" envs
  SITE_ENV_DOMAIN["$key"]=$domain
  SITE_ENV_DOCROOT["$key"]=$docroot
  SITE_ENV_VHOST["$key"]=$enabled
  SITE_ENV_VHOST_TARGET["$key"]=$target
  envs=${SITE_GROUP_ENVIRONMENTS[$group]:-}
  case " $envs " in *" $env "*) ;; *) SITE_GROUP_ENVIRONMENTS["$group"]="${envs:+$envs }$env" ;; esac
  if [[ "$env" == production ]]; then
    if [[ -n "$canonical" ]]; then
      SITE_GROUP_CANONICAL["$group"]=$canonical
    elif [[ -z "${SITE_GROUP_CANONICAL[$group]:-}" ]]; then
      SITE_GROUP_CANONICAL["$group"]="www.$domain"
    fi
  fi
}

# True when GROUP's environment list contains ENV.
_sites_group_has_env() { # GROUP ENV
  local group=$1 env=$2
  [[ " ${SITE_GROUP_ENVIRONMENTS[$group]:-} " == *" $env "* ]]
}

# Normalize SITE_GROUP_ENVIRONMENTS order to production, staging, development.
_sites_sort_group_envs() { # GROUP
  local group=$1 env ordered="" e
  for env in production staging development; do
    if _sites_group_has_env "$group" "$env"; then ordered+="${ordered:+ }$env"; fi
  done
  SITE_GROUP_ENVIRONMENTS["$group"]=$ordered
}

# True when a scanned vhost's ServerName/ServerAlias matches any domain in DOMAIN_SET.
_sites_scan_domain_matches() { # DOMAIN_SET("a b") VHOST_INDEX
  local domains=$1 idx=$2 d
  local names=${_SITES_SCAN_SERVERNAME[$idx]:-}
  [[ -n "${_SITES_SCAN_ALIASES[$idx]}" ]] && names+=" ${_SITES_SCAN_ALIASES[$idx]}"
  for d in $domains; do
    case " $names " in *" $d "*) return 0 ;; esac
  done
  return 1
}

# True when FILE_BASE matches one of DOMAIN_SET (lowercase comparison).
_sites_scan_filename_matches() { # DOMAIN_SET FILE_BASE
  local domains=$1 file_base=${2,,} d
  for d in $domains; do
    [[ "$d" == "$file_base" ]] && return 0
  done
  return 1
}

# True when a scanned vhost's names match SITE_NAME or its www. counterpart.
_sites_vhost_name_matches_site() { # VHOST_INDEX SITE_NAME
  local idx=$1 site=${2,,}
  local names name
  names=$(_sites_name_list "$idx")
  for name in $names; do
    [[ "$name" == "$site" ]] && return 0
    if [[ "$name" == www.* && "${name#www.}" == "$site" ]]; then return 0; fi
    if [[ "$site" == www.* && "${site#www.}" == "$name" ]]; then return 0; fi
  done
  return 1
}

# Heuristic: the docroot .htaccess contains WordPress rules, the PHP-execution block or wp-config reference.
_sites_docroot_looks_wordpress() { # DOCROOT
  local ht="$1/.htaccess"
  [[ -f "$ht" && ! -L "$ht" ]] || return 1
  grep -qE 'BEGIN WordPress|Block PHP execution|wp-config\.php' "$ht" 2>/dev/null
}

# Remove all SITE_ENV_* entries and group metadata for an incomplete or untrusted group.
_sites_discard_group_envs() { # GROUP
  local group=$1 env key
  for env in production staging development; do
    key="$group:$env"
    unset "SITE_ENV_DOMAIN[$key]" "SITE_ENV_DOCROOT[$key]" "SITE_ENV_VHOST[$key]" "SITE_ENV_VHOST_TARGET[$key]"
  done
  unset "SITE_GROUP_ENVIRONMENTS[$group]" "SITE_GROUP_CANONICAL[$group]"
}

# Require production, staging and development domains and docroots for GROUP.
_sites_group_is_complete() { # GROUP
  local group=$1 env key
  for env in production staging development; do
    key="$group:$env"
    [[ -n "${SITE_ENV_DOMAIN[$key]:-}" && -n "${SITE_ENV_DOCROOT[$key]:-}" ]] || return 1
  done
  return 0
}

# sites_discover
# Scan enabled vhosts and generated config maps to populate the site group/env/domain/docroot arrays.
# Read-only; custom/unpaired vhosts (not tied to a generated config or unambiguous fallback triple)
# are ignored, leaving them untouched.
sites_discover() {
  SITE_GROUPS=()
  SITE_GROUP_ENVIRONMENTS=() SITE_GROUP_CANONICAL=() SITE_ENV_DOMAIN=() SITE_ENV_DOCROOT=()
  SITE_ENV_VHOST=() SITE_ENV_VHOST_TARGET=()
  _SITES_DISCOVERED=0
  _sites_scan_vhosts

  local -a map_order=()
  local -A map_aliases=() map_primary=() map_prod=() map_seen=() vhost_assigned=() vhost_score=()
  local -A mapped_site_names=() group_has_vhost=()
  local site_dir site_name config_file pair domain env group_name prod_candidate
  local -a pairs_domains=() pairs_envs=()

  # 1. Generated config maps (wp-secrets.php / deploy-config.php) define site groups.
  for site_dir in "$SITES_WEB_ROOT"/*/public_html; do
    [[ -d "$site_dir" ]] || continue
    site_name=${site_dir%/public_html}; site_name=${site_name##*/}
    config_file=""
    if [[ -f "$site_dir/wp-secrets.php" && ! -L "$site_dir/wp-secrets.php" ]]; then
      config_file="$site_dir/wp-secrets.php"
    elif [[ -f "$site_dir/deploy-config.php" && ! -L "$site_dir/deploy-config.php" ]]; then
      config_file="$site_dir/deploy-config.php"
    fi
    [[ -n "$config_file" ]] || continue
    pairs_domains=(); pairs_envs=()
    while IFS=$'\t' read -r domain env; do
      [[ -n "$domain" && -n "$env" ]] || continue
      pairs_domains+=("$domain"); pairs_envs+=("$env")
    done < <(_sites_parse_env_map_file "$config_file")
    (( ${#pairs_domains[@]} > 0 )) || continue
    # Choose the production domain, preferring the site directory name and then the bare domain.
    prod_candidate=""
    local idx pdom penv
    for idx in "${!pairs_domains[@]}"; do
      pdom=${pairs_domains[$idx]}; penv=${pairs_envs[$idx]}
      [[ "$penv" == production ]] || continue
      if [[ "$pdom" == "$site_name" && "$pdom" != www.* ]]; then prod_candidate=$pdom; break; fi
    done
    if [[ -z "$prod_candidate" ]]; then
      for idx in "${!pairs_domains[@]}"; do
        pdom=${pairs_domains[$idx]}; penv=${pairs_envs[$idx]}
        [[ "$penv" == production && "$pdom" != www.* ]] || continue
        prod_candidate=$pdom; break
      done
    fi
    if [[ -z "$prod_candidate" ]]; then
      for idx in "${!pairs_domains[@]}"; do
        pdom=${pairs_domains[$idx]}; penv=${pairs_envs[$idx]}
        [[ "$penv" == production ]] || continue
        prod_candidate=${pdom#www.}; break
      done
    fi
    [[ -n "$prod_candidate" ]] || prod_candidate=$site_name
    [[ "$prod_candidate" =~ ^[A-Za-z0-9][A-Za-z0-9.-]*$ ]] || continue
    group_name=$prod_candidate
    if [[ -z "${map_seen[$group_name]:-}" ]]; then
      map_seen[$group_name]=1
      map_order+=("$group_name")
    fi
    for idx in "${!pairs_domains[@]}"; do
      domain=${pairs_domains[$idx]}; env=${pairs_envs[$idx]}
      _sites_valid_env "$env" || continue
      # Append domains per env and compute a primary env domain matching a live site directory when possible.
      case " ${map_aliases[$group_name:$env]:-} " in
        *" $domain "*) ;;
        *) map_aliases["$group_name:$env"]="${map_aliases[$group_name:$env]:+${map_aliases[$group_name:$env]} }$domain" ;;
      esac
    done
    # Primary domains: production is the group id; other envs prefer a domain with a live site dir.
    for penv in production staging development; do
      local aliases=${map_aliases[$group_name:$penv]:-}
      [[ -n "$aliases" ]] || continue
      if [[ "$penv" == production ]]; then
        map_primary["$group_name:$penv"]=$group_name
      else
        local picked="" d
        for d in $aliases; do
          if [[ -d "$SITES_WEB_ROOT/$d/public_html" ]]; then picked=$d; break; fi
        done
        [[ -n "$picked" ]] || picked=${aliases%% *}
        map_primary["$group_name:$penv"]=$picked
      fi
      mapped_site_names["${map_primary[$group_name:$penv]}"]=1
      # Include all aliases as mapped site names so vanity clones of the same docroot are not
      # reclassified by the fallback logic.
      for d in $aliases; do mapped_site_names["$d"]=1; done
    done
  done

  # 2. Tie enabled base vhosts to mapped groups/environments.
  local i file_base docroot site_name2 env2 canonical2 group_match key score
  while IFS=$'\t' read -r i file_base docroot site_name2 env2 canonical2; do
    [[ -n "$i" ]] || continue
    group_match="" score=0
    for group_name in "${map_order[@]}"; do
      local aliases=${map_aliases[$group_name:$env2]:-}
      [[ -n "$aliases" ]] || continue
      local primary=${map_primary[$group_name:$env2]:-}
      [[ "$site_name2" == "$primary" ]] || continue
      local fmatch=0 dmatch=0
      _sites_scan_filename_matches "$aliases" "$file_base" && fmatch=1
      _sites_scan_domain_matches "$aliases" "$i" && dmatch=1
      if (( fmatch == 0 && dmatch == 0 )); then continue; fi
      local this_score=$((fmatch * 4 + dmatch * 2))
      if [[ "$file_base" == "$primary" ]]; then this_score=$((this_score + 3)); fi
      if [[ -z "$group_match" ]] || (( this_score > score )); then
        group_match=$group_name; score=$this_score
      fi
    done
    [[ -n "$group_match" ]] || continue
    key="$group_match:$env2"
    if [[ -n "${SITE_ENV_VHOST_TARGET[$key]:-}" ]]; then
      # Keep the best-scoring base vhost per group/environment; other matching vhosts stay untouched.
      local prior_score=${vhost_score[$key]:-0}
      if (( score <= prior_score )); then continue; fi
      vhost_assigned["${SITE_ENV_VHOST[$key]}"]=""
    fi
    vhost_score["$key"]=$score
    vhost_assigned["${_SITES_SCAN_ENABLED[$i]}"]="$key"
    _sites_set_group_env "$group_match" "$env2" "$site_name2" "$docroot" \
      "${_SITES_SCAN_ENABLED[$i]}" "${_SITES_SCAN_TARGET[$i]}" "$canonical2"
    group_has_vhost["$group_match"]=1
  done < <(
    for i in "${!_SITES_SCAN_ENABLED[@]}"; do
      [[ "${_SITES_SCAN_CERTBOT[$i]}" == 1 || "${_SITES_SCAN_SSL[$i]}" == 1 ]] && continue
      env2=${_SITES_SCAN_ENV[$i]:-}
      _sites_valid_env "$env2" || continue
      site_name2=$(_sites_parse_docroot "${_SITES_SCAN_DOCROOT[$i]}" 2>/dev/null) || continue
      file_base=$(basename "${_SITES_SCAN_ENABLED[$i]}" .conf)
      printf '%s\t%s\t%s\t%s\t%s\t%s\n' "$i" "$file_base" "${_SITES_SCAN_DOCROOT[$i]}" "$site_name2" "$env2" "${_SITES_SCAN_CANONICAL[$i]}"
    done
  )

  for group_name in "${map_order[@]}"; do
    [[ -n "${group_has_vhost[$group_name]:-}" ]] || continue
    SITE_GROUPS+=("$group_name")
    _sites_sort_group_envs "$group_name"
  done

  # 3. Unambiguous fallback for non-WordPress/no-deploy sites with no generated config maps.
  # Only accept vhosts whose docroot basename corresponds to ServerName/ServerAlias, and only form
  # a complete production/staging/development triple whose sites do not look like WordPress installs
  # with missing generated config. Custom production vhosts and incomplete candidates are ignored.
  local -a fb_indices=() fb_prod_groups=()
  local -A fb_prod_index=() fb_group_seen=() fb_site_env=()
  for i in "${!_SITES_SCAN_ENABLED[@]}"; do
    [[ "${_SITES_SCAN_CERTBOT[$i]}" == 1 || "${_SITES_SCAN_SSL[$i]}" == 1 ]] && continue
    [[ -n "${vhost_assigned[${_SITES_SCAN_ENABLED[$i]}]:-}" ]] && continue
    env2=${_SITES_SCAN_ENV[$i]:-}
    _sites_valid_env "$env2" || continue
    site_name2=$(_sites_parse_docroot "${_SITES_SCAN_DOCROOT[$i]}" 2>/dev/null) || continue
    [[ -n "${mapped_site_names[$site_name2]:-}" ]] && continue
    _sites_vhost_name_matches_site "$i" "$site_name2" || continue
    fb_indices+=("$i")
  done
  for i in "${fb_indices[@]}"; do
    [[ "${_SITES_SCAN_ENV[$i]}" == production ]] || continue
    site_name2=$(_sites_parse_docroot "${_SITES_SCAN_DOCROOT[$i]}") || continue
    [[ -z "${fb_prod_index[$site_name2]:-}" ]] || continue
    fb_prod_index["$site_name2"]="$i"
    fb_prod_groups+=("$site_name2")
  done
  # Production fallback groups are staged first; only complete triples are published.
  for group_name in "${fb_prod_groups[@]}"; do
    i=${fb_prod_index[$group_name]}
    site_name2=$(_sites_parse_docroot "${_SITES_SCAN_DOCROOT[$i]}") || continue
    canonical2=${_SITES_SCAN_CANONICAL[$i]:-}
    _sites_set_group_env "$group_name" production "$site_name2" "${_SITES_SCAN_DOCROOT[$i]}" \
      "${_SITES_SCAN_ENABLED[$i]}" "${_SITES_SCAN_TARGET[$i]}" "$canonical2"
    fb_group_seen["$group_name"]=1
  done
  # Non-production fallback vhosts are assigned only when their name unambiguously matches a
  # production fallback group (for example stg.<group> or dev.<group>) and their docroot/name match.
  for i in "${fb_indices[@]}"; do
    env2=${_SITES_SCAN_ENV[$i]}
    [[ "$env2" == production ]] && continue
    site_name2=$(_sites_parse_docroot "${_SITES_SCAN_DOCROOT[$i]}") || continue
    [[ -z "${mapped_site_names[$site_name2]:-}" ]] || continue
    local -a matches=()
    for group_name in "${fb_prod_groups[@]}"; do
      case "$env2:$site_name2" in
        staging:stg."$group_name" | staging:stage."$group_name" | development:dev."$group_name" | development:development."$group_name")
          matches+=("$group_name") ;;
      esac
    done
    (( ${#matches[@]} == 1 )) || continue
    group_name=${matches[0]}
    _sites_set_group_env "$group_name" "$env2" "$site_name2" "${_SITES_SCAN_DOCROOT[$i]}" \
      "${_SITES_SCAN_ENABLED[$i]}" "${_SITES_SCAN_TARGET[$i]}" "${_SITES_SCAN_CANONICAL[$i]:-}"
  done
  for group_name in "${fb_prod_groups[@]}"; do
    local keep_group=1 fb_env fb_key fb_docroot
    if [[ -z "${fb_group_seen[$group_name]:-}" ]] || ! _sites_group_is_complete "$group_name"; then
      keep_group=0
    fi
    if (( keep_group )); then
      for fb_env in production staging development; do
        fb_key="$group_name:$fb_env"
        fb_docroot=${SITE_ENV_DOCROOT[$fb_key]:-}
        if _sites_docroot_looks_wordpress "$fb_docroot"; then keep_group=0; break; fi
      done
    fi
    if (( keep_group )); then
      SITE_GROUPS+=("$group_name")
      _sites_sort_group_envs "$group_name"
    else
      _sites_discard_group_envs "$group_name"
    fi
  done
  _SITES_DISCOVERED=1
  return 0
}

# Print lowercase space-separated ServerName and ServerAlias names for a scanned vhost.
_sites_name_list() { # INDEX -> space-separated lower names
  local idx=$1
  local names=${_SITES_SCAN_SERVERNAME[$idx]:-}
  [[ -n "${_SITES_SCAN_ALIASES[$idx]}" ]] && names+=" ${_SITES_SCAN_ALIASES[$idx]}"
  printf '%s' "$names"
}

# True when two scanned vhosts share a ServerName or alias.
_sites_names_overlap() { # IDX_A IDX_B
  local a b n
  local -a list_a=() list_b=()
  read -ra list_a <<<"$(_sites_name_list "$1")"
  read -ra list_b <<<"$(_sites_name_list "$2")"
  for a in "${list_a[@]}"; do
    for b in "${list_b[@]}"; do
      [[ -n "$a" && "$a" == "$b" ]] && return 0
    done
  done
  return 1
}

# sites_certbot_ssl_vhosts
# Pair enabled *-le-ssl.conf vhosts with their managed base vhost by filename prefix or matching
# ServerName/ServerAlias + DocumentRoot + WPCONFIG_ENVNAME. Unpaired custom SSL vhosts are listed
# in SITES_SSL_UNPAIRED and left untouched; production ones missing maintenance.conf are reported.
sites_certbot_ssl_vhosts() {
  SITES_SSL_VHOSTS=()
  SITES_SSL_UNPAIRED=()
  SITES_SSL_BASE_VHOST=()
  SITES_SSL_GROUP_ENV=()
  SITES_SSL_TARGET=()
  if [[ "$_SITES_SCANNED" != 1 ]]; then _sites_scan_vhosts; fi
  local -A base_key=() base_target=() base_group_env=()
  local group env idx key i
  local -a base_keys=()
  for group in "${SITE_GROUPS[@]}"; do
    for env in production staging development; do
      _sites_group_has_env "$group" "$env" || continue
      key="$group:$env"
      base_keys+=("$key")
      base_key["${SITE_ENV_VHOST[$key]}"]=$key
      base_target["${SITE_ENV_VHOST[$key]}"]=${SITE_ENV_VHOST_TARGET[$key]:-${SITE_ENV_VHOST[$key]}}
      base_group_env["${SITE_ENV_VHOST[$key]}"]=$key
    done
  done

  for i in "${!_SITES_SCAN_ENABLED[@]}"; do
    local is_certbot=${_SITES_SCAN_CERTBOT[$i]:-0}
    [[ "$is_certbot" == 1 || "${_SITES_SCAN_SSL[$i]:-0}" == 1 ]] || continue
    local ssl_enabled=${_SITES_SCAN_ENABLED[$i]}
    # A managed base vhost is handled by the base merge, even if it happens to enable SSL itself.
    [[ -n "${base_key[$ssl_enabled]:-}" ]] && continue
    if [[ " ${SITES_SSL_VHOSTS[*]} " == *" $ssl_enabled "* || " ${SITES_SSL_UNPAIRED[*]} " == *" $ssl_enabled "* ]]; then
      continue
    fi
    local ssl_env=${_SITES_SCAN_ENV[$i]:-}
    # Custom SSL vhosts without the Certbot *-le-ssl.conf naming convention are never paired or
    # mirrored; they are reported (production missing maintenance) and left untouched.
    if [[ "$is_certbot" != 1 ]]; then
      SITES_SSL_UNPAIRED+=("$ssl_enabled")
      if [[ "$ssl_env" == production && "${_SITES_SCAN_MAINT[$i]:-0}" != 1 ]]; then
        log_msg "Sites check: production SSL vhost $ssl_enabled is missing IncludeOptional /etc/apache2/conf-available/maintenance.conf"
      fi
      continue
    fi
    local prefix file_base
    file_base=$(basename "$ssl_enabled" .conf)
    prefix=${file_base%-le-ssl}
    prefix=${prefix,,}
    local ssl_docroot=${_SITES_SCAN_DOCROOT[$i]%/}
    local best_path="" best_score=-1 tied=0
    for key in "${base_keys[@]}"; do
      local base_env=${key##*:}
      # Locate base scan index by enabled path.
      local found=-1 idx
      for idx in "${!_SITES_SCAN_ENABLED[@]}"; do
        if [[ "${_SITES_SCAN_ENABLED[$idx]}" == "${SITE_ENV_VHOST[$key]}" ]]; then found=$idx; break; fi
      done
      (( found >= 0 )) || continue
      local base_docroot=${_SITES_SCAN_DOCROOT[$found]%/}
      local docroot_eq=0 env_compat=0 smatch=0 fmatch=0 exact=0
      [[ "$ssl_docroot" == "$base_docroot" ]] && docroot_eq=1
      [[ -z "$ssl_env" || "$ssl_env" == "$base_env" ]] && env_compat=1
      local site_name fbase pbase
      site_name=$(_sites_parse_docroot "$base_docroot" 2>/dev/null || true)
      fbase=$(basename "${_SITES_SCAN_ENABLED[$found]}" .conf)
      pbase=$prefix
      if [[ "$prefix" == www.* ]]; then pbase=${prefix#www.}; fi
      if [[ "$prefix" == "$fbase" || "$prefix" == "$site_name" || "$pbase" == "$fbase" || "$pbase" == "$site_name" ]]; then
        fmatch=1
      fi
      if [[ "$prefix" == "$fbase" || "$pbase" == "$fbase" ]]; then exact=1; fi
      if _sites_names_overlap "$i" "$found"; then smatch=1; fi
      # Brief match rule: filename prefix OR (ServerName/ServerAlias + DocumentRoot + env).
      if (( fmatch == 0 )); then
        (( smatch == 1 && docroot_eq == 1 && env_compat == 1 )) || continue
      fi
      local score=$((fmatch * 16 + exact * 8 + smatch * 4 + docroot_eq * 2 + env_compat))
      if (( score > best_score )); then
        best_path=${SITE_ENV_VHOST[$key]}
        best_score=$score
        tied=0
      elif (( score == best_score )); then
        tied=1
      fi
    done
    if [[ -n "$best_path" && "$tied" == 0 ]]; then
      SITES_SSL_VHOSTS+=("$ssl_enabled")
      SITES_SSL_BASE_VHOST["$ssl_enabled"]=${base_target[$best_path]:-$best_path}
      SITES_SSL_GROUP_ENV["$ssl_enabled"]=${base_group_env[$best_path]:-${base_key[$best_path]}}
      SITES_SSL_TARGET["$ssl_enabled"]=${_SITES_SCAN_TARGET[$i]}
    else
      SITES_SSL_UNPAIRED+=("$ssl_enabled")
      if [[ "$ssl_env" == production && "${_SITES_SCAN_MAINT[$i]:-0}" != 1 ]]; then
        log_msg "Sites check: production SSL vhost $ssl_enabled is missing IncludeOptional /etc/apache2/conf-available/maintenance.conf"
      fi
    fi
  done
  return 0
}

# Write the trusted-extras regex file for vhost merges (Certbot SSL, redirect and IfModule lines).
_sites_write_trusted() { # OUT
  local out=$1
  cat >"$out" <<'EOF'
^[[:space:]]*(SSLCertificate(File|ChainFile|KeyFile)[[:space:]]|Include[[:space:]]+/etc/letsencrypt/|Include[[:space:]]+.*options-ssl-apache\.conf|SSL(Protocol|CipherSuite|HonorCipherOrder|SessionTickets|OpenSSLConfCmd)[[:space:]]|Rewrite(Engine|Cond|Rule)[[:space:]])
^[[:space:]]*</?IfModule([[:space:]]+mod_ssl\.c)?>
EOF
}

# Print the site directory (/srv/www/<domain>) for GROUP/ENV from its docroot or domain fallback.
_sites_site_dir_for() { # GROUP ENV
  local key="$1:$2"
  local docroot=${SITE_ENV_DOCROOT[$key]:-}
  if [[ -n "$docroot" ]]; then
    printf '%s' "${docroot%/public_html}"
  else
    printf '%s' "$SITES_WEB_ROOT/${SITE_ENV_DOMAIN[$key]:-}"
  fi
}

# Render the managed base vhost (HTTP) or managed base lines for a paired SSL vhost to OUTFILE.
_sites_expected_vhost() { # OUTFILE GROUP ENV SSL(0|1)
  local out=$1 group=$2 env=$3 ssl=$4
  local key="$group:$env" domain docroot site_dir canonical alternate opener
  domain=${SITE_ENV_DOMAIN[$key]:-}
  docroot=${SITE_ENV_DOCROOT[$key]:-}
  [[ -n "$domain" && -n "$docroot" ]] || return 1
  site_dir="$(_sites_site_dir_for "$group" "$env")"
  if [[ "$ssl" == 1 ]]; then opener='<VirtualHost *:443>'; else opener='<VirtualHost *:80>'; fi
  {
    printf '%s\n' "$opener"
    if [[ "$env" == production ]]; then
      canonical=${SITE_GROUP_CANONICAL[$group]:-}
      if [[ "$canonical" != "$domain" && "$canonical" != "www.$domain" ]]; then canonical="www.$domain"; fi
      if [[ "$canonical" == "www.$domain" ]]; then alternate=$domain; else alternate="www.$domain"; fi
      printf '\tServerName %s\n' "$canonical"
      printf '\tServerAlias %s\n' "$alternate"
      printf '\tDocumentRoot %s/\n' "$docroot"
      printf '\tErrorLog %s/logs/error.log\n' "$site_dir"
      printf '\tCustomLog %s/logs/access.log combined\n' "$site_dir"
      printf '\tSetEnv WPCONFIG_ENVNAME production\n'
      printf '\tSetEnvIf Request_URI "^" WPCONFIG_ENVNAME=production\n'
      printf '\tIncludeOptional /etc/apache2/conf-available/maintenance.conf\n'
      printf '\tSetEnv WPCONFIG_CANONICAL_HOST %s\n' "$canonical"
    else
      printf '\tServerName %s\n' "$domain"
      printf '\tDocumentRoot %s/\n' "$docroot"
      printf '\tErrorLog %s/logs/error.log\n' "$site_dir"
      printf '\tCustomLog %s/logs/access.log combined\n' "$site_dir"
      printf '\tSetEnv WPCONFIG_ENVNAME %s\n' "$env"
      printf '\tIncludeOptional /etc/modsecurity/lyquix-nonprod.conf\n'
    fi
    printf '%s\n' '</VirtualHost>'
  } >"$out"
}

# sites_set_fresh_group GROUP PRODUCTION_DOMAIN STAGING_DOMAIN DEVELOPMENT_DOMAIN CANONICAL
# Populate the site-group arrays for a fresh install or per-site setup so the same
# vhost renderer and bundle renderer used by updates can be called without
# discovery. GROUP is the production site directory name; each environment's
# docroot is /srv/www/<domain>/public_html.
sites_set_fresh_group() {
  local group=${1:-} prod=${2:-} stg=${3:-} dev=${4:-} canonical=${5:-} env domain
  [[ -n "$group" && -n "$prod" && -n "$stg" && -n "$dev" ]] || {
    log_error "sites_set_fresh_group: GROUP, PRODUCTION_DOMAIN, STAGING_DOMAIN and DEVELOPMENT_DOMAIN are required"
    return 1
  }
  SITE_GROUPS=("$group")
  SITE_GROUP_ENVIRONMENTS["$group"]="production staging development"
  SITE_GROUP_CANONICAL["$group"]=$canonical
  for env in production staging development; do
    case "$env" in
    production) domain=$prod ;;
    staging) domain=$stg ;;
    development) domain=$dev ;;
    esac
    SITE_ENV_DOMAIN["$group:$env"]=$domain
    SITE_ENV_DOCROOT["$group:$env"]="/srv/www/$domain/public_html"
  done
  return 0
}

# sites_render_vhost OUTFILE GROUP ENV [SSL]
# Write the managed base vhost for GROUP/ENV to OUTFILE. SSL=0 (default)
# renders the plain HTTP vhost; SSL=1 renders the managed base lines for a
# paired Certbot *-le-ssl.conf. This is the single vhost generator used by
# the installer, site-setup.sh and the update convergence pass.
sites_render_vhost() {
  local out=${1:-} group=${2:-} env=${3:-} ssl=${4:-0}
  [[ -n "$out" && -n "$group" && -n "$env" ]] || {
    log_error "sites_render_vhost: OUTFILE, GROUP and ENV are required"
    return 1
  }
  case "$ssl" in 0 | 1) ;; *) log_error "sites_render_vhost: SSL must be 0 or 1"; return 1 ;; esac
  _sites_expected_vhost "$out" "$group" "$env" "$ssl"
}

# Template-merge a live vhost against expected using trusted extras; report extras, redacted diff and mode/owner.
_sites_check_vhost() { # PATH EXPECTED TRUSTED
  local path=$1 expected=$2 trusted=$3 tmp candidate extras actual_mode actual_owner
  if [[ ! -e "$path" && ! -L "$path" ]]; then
    log_msg "Sites check: missing $path"
    return 0
  fi
  if [[ ! -f "$path" || -L "$path" ]]; then
    log_msg "Sites check: missing (not a regular file) $path"
    return 0
  fi
  if ! tmp=$(umask 077; mktemp -d "${TMPDIR:-/tmp}/lyquix-sites-check.XXXXXX"); then
    log_error "sites: cannot create temporary directory"
    return 1
  fi
  candidate="$tmp/candidate"; extras="$tmp/extras"
  : >"$candidate"; : >"$extras"
  if ! merge_template_file "$expected" "$path" "$candidate" "$extras" "$trusted"; then
    rm -rf "$tmp"
    log_error "sites: template merge failed for $path"
    return 1
  fi
  if [[ -s "$extras" ]]; then
    log_msg "Extra lines in $path:"
    local line
    while IFS= read -r line || [[ -n "$line" ]]; do
      log_msg "  $line"
    done < <(_diff_redact_file "$extras")
  fi
  if ! cmp -s "$path" "$candidate"; then
    log_msg "Sites check: outdated $path"
    diff_redacted "$path" "$candidate"
  fi
  actual_mode=$(stat -c '%a' "$path") || { rm -rf "$tmp"; return 1; }
  if [[ "$actual_mode" != "${SITES_VHOST_MODE#0}" ]]; then
    log_msg "Sites check: mode mismatch $path (expected ${SITES_VHOST_MODE#0}, found $actual_mode)"
  fi
  actual_owner=$(stat -c '%U:%G' "$path") || { rm -rf "$tmp"; return 1; }
  if [[ "$actual_owner" != "${SITES_OWNER}:${SITES_GROUP}" ]]; then
    log_msg "Sites check: owner mismatch $path (expected ${SITES_OWNER}:${SITES_GROUP}, found $actual_owner)"
  fi
  rm -rf "$tmp"
  return 0
}

# Repair mode/owner drift on a managed vhost file.
_sites_enforce_attributes() { # PATH MODE
  local path=$1 mode=$2 actual_mode actual_owner
  [[ -e "$path" && ! -L "$path" ]] || { log_error "sites: missing $path"; return 1; }
  actual_mode=$(stat -c '%a' "$path") || return 1
  if [[ "$actual_mode" != "${mode#0}" ]]; then chmod "$mode" "$path" || return 1; fi
  actual_owner=$(stat -c '%U:%G' "$path") || return 1
  if [[ "$actual_owner" != "${SITES_OWNER}:${SITES_GROUP}" ]]; then
    chown "${SITES_OWNER}:${SITES_GROUP}" "$path" || return 1
  fi
  return 0
}

# Refuse non-regular vhosts, converge the template through the engine with trusted extras, and enforce attributes.
_sites_apply_vhost() { # PATH EXPECTED TRUSTED
  local path=$1 expected=$2 trusted=$3
  if [[ -e "$path" && ( ! -f "$path" || -L "$path" ) ]]; then
    log_error "sites: refusing to manage non-regular file $path"
    return 1
  fi
  if ! engine_manage_file "$path" "$expected" "$SITES_VHOST_MODE" "$SITES_OWNER" "$SITES_GROUP" template "$trusted"; then
    return 1
  fi
  _sites_enforce_attributes "$path" "$SITES_VHOST_MODE" || return 1
  return 0
}

# Validate Apache config when a test tool exists and reload apache2 via systemctl or service.
_sites_reload_apache() {
  if command -v apache2ctl >/dev/null 2>&1; then
    if ! apache2ctl configtest; then
      log_error "sites: Apache configuration test failed; vhost changes were not reloaded"
      return 1
    fi
  elif command -v apachectl >/dev/null 2>&1; then
    if ! apachectl configtest; then
      log_error "sites: Apache configuration test failed; vhost changes were not reloaded"
      return 1
    fi
  fi
  if command -v systemctl >/dev/null 2>&1; then
    if ! systemctl reload apache2; then
      log_error "sites: cannot reload apache2"
      return 1
    fi
  elif command -v service >/dev/null 2>&1; then
    if ! service apache2 reload; then
      log_error "sites: cannot reload apache2"
      return 1
    fi
  fi
  return 0
}

# sites_check
# Read-only report of managed base vhost drift, paired Certbot SSL vhost drift, extra lines and
# unpaired production custom SSL vhosts missing the maintenance include. Never changes anything.
sites_check() {
  sites_discover || return 1
  sites_certbot_ssl_vhosts || return 1
  local tmp trusted group env key path expected ssl grp_env
  if ! tmp=$(umask 077; mktemp -d "${TMPDIR:-/tmp}/lyquix-sites.XXXXXX"); then
    log_error "sites: cannot create temporary directory"
    return 1
  fi
  expected="$tmp/expected"; trusted="$tmp/trusted"
  _sites_write_trusted "$trusted"
  for group in "${SITE_GROUPS[@]}"; do
    for env in production staging development; do
      _sites_group_has_env "$group" "$env" || continue
      key="$group:$env"
      path=${SITE_ENV_VHOST_TARGET[$key]:-${SITE_ENV_VHOST[$key]}}
      _sites_expected_vhost "$expected" "$group" "$env" 0 || { rm -rf "$tmp"; log_error "sites: cannot render expected vhost for $key"; return 1; }
      _sites_check_vhost "$path" "$expected" "$trusted" || { rm -rf "$tmp"; return 1; }
    done
  done
  for ssl in "${SITES_SSL_VHOSTS[@]}"; do
    grp_env=${SITES_SSL_GROUP_ENV[$ssl]:-}
    [[ -n "$grp_env" ]] || continue
    group=${grp_env%%:*}; env=${grp_env##*:}
    path=${SITES_SSL_TARGET[$ssl]:-$ssl}
    _sites_expected_vhost "$expected" "$group" "$env" 1 || { rm -rf "$tmp"; log_error "sites: cannot render expected SSL vhost for $ssl"; return 1; }
    _sites_check_vhost "$path" "$expected" "$trusted" || { rm -rf "$tmp"; return 1; }
  done
  rm -rf "$tmp"
  return 0
}

# sites_apply
# Merge managed base vhosts and paired Certbot SSL vhosts (explicit keep/discard for unexpected
# extras, trusted Certbot lines preserved), validate with apache2ctl configtest and reload Apache
# only when a vhost changed. Unpaired/custom vhosts are never touched; certbot is never run.
sites_apply() {
  if [[ "${ENGINE_DRY_RUN:-1}" == 1 ]]; then
    sites_check
    return $?
  fi
  sites_discover || return 1
  sites_certbot_ssl_vhosts || return 1
  local tmp trusted expected group env key path ssl grp_env before changed=0
  if ! tmp=$(umask 077; mktemp -d "${TMPDIR:-/tmp}/lyquix-sites-apply.XXXXXX"); then
    log_error "sites: cannot create temporary directory"
    return 1
  fi
  expected="$tmp/expected"; trusted="$tmp/trusted"
  _sites_write_trusted "$trusted"
  before=${ENGINE_CHANGES:-0}
  for group in "${SITE_GROUPS[@]}"; do
    for env in production staging development; do
      _sites_group_has_env "$group" "$env" || continue
      key="$group:$env"
      path=${SITE_ENV_VHOST_TARGET[$key]:-${SITE_ENV_VHOST[$key]}}
      _sites_expected_vhost "$expected" "$group" "$env" 0 || { rm -rf "$tmp"; log_error "sites: cannot render expected vhost for $key"; return 1; }
      _sites_apply_vhost "$path" "$expected" "$trusted" || { rm -rf "$tmp"; return 1; }
    done
  done
  for ssl in "${SITES_SSL_VHOSTS[@]}"; do
    grp_env=${SITES_SSL_GROUP_ENV[$ssl]:-}
    [[ -n "$grp_env" ]] || continue
    group=${grp_env%%:*}; env=${grp_env##*:}
    path=${SITES_SSL_TARGET[$ssl]:-$ssl}
    _sites_expected_vhost "$expected" "$group" "$env" 1 || { rm -rf "$tmp"; log_error "sites: cannot render expected SSL vhost for $ssl"; return 1; }
    _sites_apply_vhost "$path" "$expected" "$trusted" || { rm -rf "$tmp"; return 1; }
  done
  rm -rf "$tmp"
  if (( ENGINE_CHANGES > before )); then changed=1; fi
  if (( changed )); then
    _sites_reload_apache || return 1
  fi
  return 0
}

# --- Bundle discovery value loading ---

# Print the first live regular non-symlink file inside a public_html for GROUP.
_sites_live_file() { # GROUP BASENAME -> prints first live regular file path for an env
  local group=$1 name=$2 env key pub
  for env in production staging development; do
    _sites_group_has_env "$group" "$env" || continue
    key="$group:$env"
    pub=$(_sites_site_dir_for "$group" "$env")/public_html
    if [[ -f "$pub/$name" && ! -L "$pub/$name" ]]; then
      printf '%s' "$pub/$name"
      return 0
    fi
  done
  return 1
}

# sites_read_live_table_prefix GROUP
# Read the table prefix from every existing environment's wp-config.php for GROUP. All existing files must
# contain a valid active prefix and agree with each other; returns 1 with an error when missing or conflicting
# so callers never silently reset a custom prefix to wp_.
sites_read_live_table_prefix() {
  local group=$1 env file site_dir prefix seen=""
  for env in production staging development; do
    _sites_group_has_env "$group" "$env" || continue
    site_dir=$(_sites_site_dir_for "$group" "$env")
    if [[ ! -d "$site_dir/public_html" && -n "${SITE_ROOT:-}" ]]; then
      site_dir="$SITE_ROOT/${SITE_ENV_DOMAIN[$group:$env]}"
    fi
    file="$site_dir/public_html/wp-config.php"
    [[ -e "$file" || -L "$file" ]] || continue
    if [[ ! -f "$file" || -L "$file" ]]; then
      log_error "sites: unsafe wp-config.php $file"
      return 1
    fi
    if ! prefix=$(wp_config_table_prefix "$file"); then
      log_error "sites: cannot read a valid table_prefix from $file"
      return 1
    fi
    if [[ -n "$seen" && "$prefix" != "$seen" ]]; then
      log_error "sites: conflicting WordPress table prefixes for $group (${seen} vs ${prefix})"
      return 1
    fi
    seen=$prefix
  done
  [[ -n "$seen" ]] || { log_error "sites: missing wp-config.php for $group; cannot determine table prefix"; return 1; }
  printf '%s' "$seen"
}

# Print the first live regular non-symlink file at site root for GROUP (optional ENV filter).
_sites_live_site_file() { # GROUP BASENAME [ENV]
  local group=$1 name=$2 only_env=${3:-} env dir
  for env in production staging development; do
    _sites_group_has_env "$group" "$env" || continue
    [[ -z "$only_env" || "$env" == "$only_env" ]] || continue
    dir=$(_sites_site_dir_for "$group" "$env")
    if [[ -f "$dir/$name" && ! -L "$dir/$name" ]]; then
      printf '%s' "$dir/$name"
      return 0
    fi
  done
  return 1
}

# Populate missing update-mode bundle inputs from live wp-secrets.php, deploy-config.php, site-auth and heuristics.
_sites_bundle_load_group_values() { # GROUP
  local group=$1 env key file key_name value domain user pass line
  local -a envs=()
  for env in production staging development; do
    _sites_group_has_env "$group" "$env" && envs+=("$env")
  done
  if [[ -z "${SITE_GROUP_WORDPRESS[$group]:-}" ]]; then
    local wp=1
    if _sites_live_file "$group" wp-secrets.php >/dev/null 2>&1 || _sites_live_file "$group" wp-config.php >/dev/null 2>&1; then
      wp=1
    else
      local htaccess
      htaccess=$(_sites_live_file "$group" .htaccess 2>/dev/null || true)
      if [[ -n "$htaccess" ]] && grep -q 'sites without WordPress' "$htaccess" 2>/dev/null; then
        wp=0
      elif [[ -n "${CONFIGURE_WORDPRESS:-}" && "${CONFIGURE_WORDPRESS}" == 0 ]]; then
        wp=0
      elif _sites_live_file "$group" deploy-config.php >/dev/null 2>&1; then
        wp=0
      else
        wp=1
      fi
    fi
    SITE_GROUP_WORDPRESS["$group"]=$wp
  fi

  if [[ "${SITE_GROUP_WORDPRESS[$group]}" == 1 ]]; then
    if ! value=$(sites_read_live_table_prefix "$group"); then
      return 1
    fi
    SITE_GROUP_TABLE_PREFIX["$group"]=$value
    if file=$(_sites_live_file "$group" wp-secrets.php 2>/dev/null); then
      while IFS=$'\t' read -r k a b c; do
        if [[ "$k" == ENV ]]; then
          case "$b" in
          DB_NAME) SITE_ENV_DBNAME["$group:$a"]=$c ;;
          DB_USER) SITE_ENV_DBUSER["$group:$a"]=$c ;;
          DB_PASSWORD) SITE_ENV_DBPASS["$group:$a"]=$c ;;
          DB_HOST) SITE_ENV_DBHOST["$group:$a"]=$c ;;
          esac
        elif [[ "$k" == SALT ]]; then
          SITE_GROUP_SALT["$group:$a"]=$b
        fi
      done < <(_sites_parse_wp_secrets_file "$file")
    fi
    for env in "${envs[@]}"; do
      key="$group:$env"
      if [[ -z "${SITE_ENV_DBHOST[$key]:-}" ]]; then
        if declare -F mysql_db_host_value >/dev/null 2>&1 && [[ -n "${MYSQL_HOST:-}" ]]; then
          SITE_ENV_DBHOST["$key"]=$(mysql_db_host_value "$MYSQL_HOST" "${MYSQL_PORT:-3306}")
        else
          SITE_ENV_DBHOST["$key"]=localhost
        fi
      fi
    done
  fi

  if file=$(_sites_live_file "$group" deploy-config.php 2>/dev/null); then
    SITE_GROUP_DEPLOY_ENABLED["$group"]=1
    SITE_GROUP_DEPLOY_DISABLED["$group"]=false
    while IFS=$'\t' read -r key_name ename value; do
      case "$key_name" in
      BRANCH) SITE_ENV_DEPLOY_BRANCH["$group:$ename"]=$value ;;
      TOKEN) SITE_ENV_DEPLOY_TOKEN["$group:$ename"]=$value ;;
      REPO) SITE_GROUP_DEPLOY_REPO["$group"]=$ename ;;
      DISABLED) SITE_GROUP_DEPLOY_DISABLED["$group"]=$ename ;;
      ENV) : ;;
      esac
    done < <(_sites_parse_deploy_config_file "$file")
  else
    SITE_GROUP_DEPLOY_ENABLED["$group"]=0
  fi

  # Basic-auth values from live site-auth (data-only parse); fall back to the installer convention.
  for env in staging development; do
    _sites_group_has_env "$group" "$env" || continue
    domain=${SITE_ENV_DOMAIN[$group:$env]:-}
    [[ -n "$domain" ]] || continue
    file="$SITE_AUTH_DIR/$domain.env"
    if [[ -f "$file" && ! -L "$file" ]]; then
      user=""; pass=""
      while IFS= read -r line || [[ -n "$line" ]]; do
        case "$line" in
        AUTH_USER=*) user=${line#*=} ;;
        AUTH_PASSWORD=*) pass=${line#*=} ;;
        esac
      done <"$file"
      if [[ -n "$user" && -n "$pass" ]]; then
        SITE_GROUP_HTUSER["$group"]=$user
        SITE_GROUP_HTPASS["$group"]=$pass
        break
      fi
    fi
  done
  if [[ -z "${SITE_GROUP_HTUSER[$group]:-}" ]]; then
    local prod_domain=${SITE_ENV_DOMAIN[$group:production]:-${SITE_GROUP_CANONICAL[$group]:-}}
    SITE_GROUP_HTUSER["$group"]=$(printf '%s\n' "$prod_domain" | awk -F'.' '{print $(NF-1)}')
  fi
  if [[ -z "${SITE_GROUP_HTPASS[$group]:-}" ]]; then
    SITE_GROUP_HTPASS["$group"]=review
  fi
  return 0
}

# --- Fresh bundle input helpers (shared by installer, site-setup.sh, secrets-update.sh) ---

# sites_set_basic_auth GROUP PRODUCTION_DOMAIN
# Set the staging/development Basic-auth user (second-level label of the main
# domain) and the static non-secret "review" password for GROUP.
sites_set_basic_auth() {
  local group=${1:-} domain=${2:-}
  [[ -n "$group" && -n "$domain" ]] || { log_error "sites_set_basic_auth: GROUP and DOMAIN are required"; return 1; }
  SITE_GROUP_HTUSER["$group"]=$(printf '%s\n' "$domain" | awk -F'.' '{print $(NF-1)}')
  SITE_GROUP_HTPASS["$group"]=review
  return 0
}

# sites_prepare_db_credentials GROUP KEY
# Encrypt the caller's plaintext dbnames/dbusers/dbpasss arrays into the
# SITE_ENV_DBNAME/DBUSER/DBPASS bundle inputs for GROUP, using KEY. DBHOST is
# populated from MYSQL_HOST/MYSQL_PORT unless the caller already set it.
sites_prepare_db_credentials() {
  local group=${1:-} key=${2:-} env host
  [[ -n "$group" && -n "$key" ]] || { log_error "sites_prepare_db_credentials: GROUP and KEY are required"; return 1; }
  host=$(mysql_db_host_value "${MYSQL_HOST:-localhost}" "${MYSQL_PORT:-3306}")
  for env in production staging development; do
    [[ -n "${dbnames[$env]:-}" && -n "${dbusers[$env]:-}" && -n "${dbpasss[$env]:-}" ]] || {
      log_error "sites_prepare_db_credentials: missing database credentials for $env"
      return 1
    }
    SITE_ENV_DBNAME["$group:$env"]=$(encrypt_value "${dbnames[$env]}" "$key") || return 1
    SITE_ENV_DBUSER["$group:$env"]=$(encrypt_value "${dbusers[$env]}" "$key") || return 1
    SITE_ENV_DBPASS["$group:$env"]=$(encrypt_value "${dbpasss[$env]}" "$key") || return 1
    SITE_ENV_DBHOST["$group:$env"]=$host
  done
  return 0
}

# sites_set_encrypted_db_credentials GROUP
# Copy already-encrypted dbnames/dbusers/dbpasss values into the SITE_ENV_*
# bundle inputs for GROUP (secrets-update encrypts before rollback capture).
# DBHOST is populated from MYSQL_HOST/MYSQL_PORT unless the caller set it.
sites_set_encrypted_db_credentials() {
  local group=${1:-} env host
  [[ -n "$group" ]] || { log_error "sites_set_encrypted_db_credentials: GROUP is required"; return 1; }
  host=$(mysql_db_host_value "${MYSQL_HOST:-localhost}" "${MYSQL_PORT:-3306}")
  for env in production staging development; do
    [[ -n "${dbnames[$env]:-}" && -n "${dbusers[$env]:-}" && -n "${dbpasss[$env]:-}" ]] || {
      log_error "sites_set_encrypted_db_credentials: missing database credentials for $env"
      return 1
    }
    SITE_ENV_DBNAME["$group:$env"]=${dbnames[$env]}
    SITE_ENV_DBUSER["$group:$env"]=${dbusers[$env]}
    SITE_ENV_DBPASS["$group:$env"]=${dbpasss[$env]}
    [[ -n "${SITE_ENV_DBHOST[$group:$env]:-}" ]] || SITE_ENV_DBHOST["$group:$env"]=$host
  done
  return 0
}

# sites_fetch_encrypted_salts GROUP KEY
# Download the eight WordPress salts over HTTPS, require every one, encrypt each
# with KEY and store the ciphertext in SITE_GROUP_SALT[GROUP:NAME]. Returns 1 on
# download/format/encryption failure.
sites_fetch_encrypted_salts() {
  local group=${1:-} key=${2:-} salt value salts
  [[ -n "$group" && -n "$key" ]] || { log_error "sites_fetch_encrypted_salts: GROUP and KEY are required"; return 1; }
  echo "Get WordPress salts"
  salts=$(curl -fsS https://api.wordpress.org/secret-key/1.1/salt/) || {
    log_error "cannot download WordPress salts"
    return 1
  }
  for salt in "${_SITES_SALT_NAMES[@]}"; do
    value=$(printf '%s\n' "$salts" | grep "'$salt'" | awk -F"'" '{print $4}')
    [[ -n "$value" ]] || { log_error "missing WordPress salt: $salt"; return 1; }
    SITE_GROUP_SALT["$group:$salt"]=$(encrypt_value "$value" "$key") || return 1
  done
  log_msg "Generated and encrypted WordPress keys and salts (not logged)"
  return 0
}

# sites_prepare_deploy_config_tokens GROUP KEY REPO PROD_BRANCH STG_BRANCH DEV_BRANCH PROD_TOKEN STG_TOKEN DEV_TOKEN
# Populate the deploy-config bundle inputs for GROUP from plaintext webhook
# tokens (each encrypted into SITE_ENV_DEPLOY_TOKEN), branch names, repository
# URL and the operator webhook URL lines in SITE_GROUP_CREDENTIALS_EXTRA. Uses
# SITE_GROUP_CANONICAL, SITE_ENV_DOMAIN and SITE_GROUP_HTUSER/HTPASS. Returns 1
# on failure.
sites_prepare_deploy_config_tokens() {
  local group=${1:-} key=${2:-} repo=${3:-} prod=${4:-} stg=${5:-} dev=${6:-}
  local env token branch_q line canonical htuser htpass domain
  local -A branches=([production]=$prod [staging]=$stg [development]=$dev)
  local -A tokens=([production]=${7:-} [staging]=${8:-} [development]=${9:-})
  [[ -n "$group" && -n "$key" && -n "$repo" ]] || {
    log_error "sites_prepare_deploy_config: GROUP, KEY and REPO are required"
    return 1
  }
  canonical=${SITE_GROUP_CANONICAL[$group]:-}
  htuser=${SITE_GROUP_HTUSER[$group]:-}
  htpass=${SITE_GROUP_HTPASS[$group]:-}
  if [[ -z "$htuser" && -n "${SITE_ENV_DOMAIN[$group:production]:-}" ]]; then
    htuser=$(printf '%s\n' "${SITE_ENV_DOMAIN[$group:production]}" | awk -F'.' '{print $(NF-1)}')
  fi
  [[ -n "$htpass" ]] || htpass=review
  SITE_GROUP_DEPLOY_ENABLED["$group"]=1
  SITE_GROUP_DEPLOY_DISABLED["$group"]=false
  SITE_GROUP_DEPLOY_REPO["$group"]=$repo
  SITE_GROUP_CREDENTIALS_EXTRA["$group"]=""
  for env in production staging development; do
    if [[ -z "${SITE_ENV_DOMAIN[$group:$env]:-}" || -z "${branches[$env]:-}" ]]; then
      log_error "sites_prepare_deploy_config: missing domain or branch for $group:$env"
      return 1
    fi
    token=${tokens[$env]}
    [[ -n "$token" ]] || { log_error "sites_prepare_deploy_config: missing token for $group:$env"; return 1; }
    SITE_ENV_DEPLOY_BRANCH["$group:$env"]=${branches[$env]}
    branch_q=$(url_encode "${branches[$env]}") || return 1
    domain=${SITE_ENV_DOMAIN[$group:$env]}
    if [[ "$env" == production ]]; then
      line=$(printf '%s webhook: https://%s/deploy.php?t=%s&b=%s' "$env" "$canonical" "$token" "$branch_q")
    else
      line=$(printf '%s webhook: https://%s:%s@%s/deploy.php?t=%s&b=%s' \
        "$env" "$htuser" "$htpass" "$domain" "$token" "$branch_q")
    fi
    SITE_GROUP_CREDENTIALS_EXTRA["$group"]+="$line"$'\n'
    SITE_ENV_DEPLOY_TOKEN["$group:$env"]=$(encrypt_value "$token" "$key") || return 1
  done
  return 0
}

# sites_prepare_deploy_config GROUP KEY REPO PROD_BRANCH STAGING_BRANCH DEV_BRANCH
# sites_prepare_deploy_config_tokens with a new random 32-byte webhook token per
# environment.
sites_prepare_deploy_config() {
  local prod_token stg_token dev_token
  prod_token=$(rand_hex 32) && stg_token=$(rand_hex 32) && dev_token=$(rand_hex 32) || return 1
  sites_prepare_deploy_config_tokens "${1:-}" "${2:-}" "${3:-}" "${4:-}" "${5:-}" "${6:-}" \
    "$prod_token" "$stg_token" "$dev_token"
}

# --- Bundle rendering ---

_sites_bundle_render_to() { # BUNDLE GROUP MODE(fresh|update)
  local bundle=$1 group=$2 mode=$3
  local key env domain salt_name table_prefix
  local -a salt_args=()
  if [[ ! "$group" =~ ^[A-Za-z0-9][A-Za-z0-9._-]*$ ]]; then
    log_error "sites_bundle_render: unsafe site id '$group'"
    return 1
  fi
  if [[ "$mode" == update ]]; then
    _sites_bundle_load_group_values "$group" || return 1
  fi
  for env in production staging development; do
    key="$group:$env"
    if [[ -z "${SITE_ENV_DOMAIN[$key]:-}" || -z "${SITE_ENV_DOCROOT[$key]:-}" ]]; then
      log_error "sites_bundle_render: site group $group is missing the $env environment"
      return 1
    fi
  done
  if [[ -z "${SITE_GROUP_WORDPRESS[$group]:-}" ]]; then
    if [[ "${CONFIGURE_WORDPRESS:-1}" == 0 && "$mode" == fresh ]]; then
      SITE_GROUP_WORDPRESS["$group"]=0
    else
      SITE_GROUP_WORDPRESS["$group"]=1
    fi
  fi
  if [[ -L "$bundle" || ( -e "$bundle" && ! -d "$bundle" ) ]]; then
    log_error "sites_bundle_render: unsafe bundle path $bundle"
    return 1
  fi
  mkdir -p "$bundle" || { log_error "sites_bundle_render: cannot create $bundle"; return 1; }
  chmod 700 "$bundle" || return 1

  local prod=${SITE_ENV_DOMAIN[$group:production]}
  local stg=${SITE_ENV_DOMAIN[$group:staging]}
  local dev=${SITE_ENV_DOMAIN[$group:development]}
  local canonical=${SITE_GROUP_CANONICAL[$group]:-www.$prod}
  if [[ "$canonical" != "$prod" && "$canonical" != "www.$prod" ]]; then canonical="www.$prod"; fi

  if [[ "${SITE_GROUP_WORDPRESS[$group]}" == 1 ]]; then
    for env in production staging development; do
      key="$group:$env"
      if [[ -z "${SITE_ENV_DBNAME[$key]:-}" || -z "${SITE_ENV_DBUSER[$key]:-}" || -z "${SITE_ENV_DBPASS[$key]:-}" ]]; then
        log_error "sites_bundle_render: missing DB credentials for $key"
        return 1
      fi
      [[ -n "${SITE_ENV_DBHOST[$key]:-}" ]] || SITE_ENV_DBHOST["$key"]=localhost
    done
    for salt_name in "${_SITES_SALT_NAMES[@]}"; do
      if [[ -z "${SITE_GROUP_SALT[$group:$salt_name]:-}" ]]; then
        log_error "sites_bundle_render: missing WordPress salt $salt_name for $group"
        return 1
      fi
      salt_args+=("$salt_name=$(_sites_php_escape "${SITE_GROUP_SALT[$group:$salt_name]}")")
    done
    if [[ ! -f "$TEMPLATE_DIR/public_html/wp-secrets.php.tpl" ]]; then
      log_error "sites_bundle_render: missing wp-secrets.php template"
      return 1
    fi
    table_prefix=${SITE_GROUP_TABLE_PREFIX[$group]:-}
    if [[ -z "$table_prefix" ]]; then
      if [[ "$mode" == update ]]; then
        table_prefix=$(sites_read_live_table_prefix "$group") || return 1
      else
        table_prefix=$(generate_table_prefix) || return 1
      fi
      SITE_GROUP_TABLE_PREFIX["$group"]=$table_prefix
    fi
    if ! validate_table_prefix "$table_prefix"; then
      log_error "sites_bundle_render: invalid WordPress table prefix for $group"
      return 1
    fi
    render_template "$TEMPLATE_DIR/public_html/wp-secrets.php.tpl" "$bundle/wp-secrets.php" 0600 \
      PRODUCTION_DOMAIN="$prod" STAGING_DOMAIN="$stg" DEVELOPMENT_DOMAIN="$dev" \
      PRODUCTION_DBNAME="$(_sites_php_escape "${SITE_ENV_DBNAME[$group:production]}")" \
      STAGING_DBNAME="$(_sites_php_escape "${SITE_ENV_DBNAME[$group:staging]}")" \
      DEVELOPMENT_DBNAME="$(_sites_php_escape "${SITE_ENV_DBNAME[$group:development]}")" \
      PRODUCTION_DBUSER="$(_sites_php_escape "${SITE_ENV_DBUSER[$group:production]}")" \
      STAGING_DBUSER="$(_sites_php_escape "${SITE_ENV_DBUSER[$group:staging]}")" \
      DEVELOPMENT_DBUSER="$(_sites_php_escape "${SITE_ENV_DBUSER[$group:development]}")" \
      PRODUCTION_DBPASS="$(_sites_php_escape "${SITE_ENV_DBPASS[$group:production]}")" \
      STAGING_DBPASS="$(_sites_php_escape "${SITE_ENV_DBPASS[$group:staging]}")" \
      DEVELOPMENT_DBPASS="$(_sites_php_escape "${SITE_ENV_DBPASS[$group:development]}")" \
      PRODUCTION_DBHOST="$(_sites_php_escape "${SITE_ENV_DBHOST[$group:production]}")" \
      STAGING_DBHOST="$(_sites_php_escape "${SITE_ENV_DBHOST[$group:staging]}")" \
      DEVELOPMENT_DBHOST="$(_sites_php_escape "${SITE_ENV_DBHOST[$group:development]}")" \
      "${salt_args[@]}" || return 1
    render_template "$TEMPLATE_DIR/public_html/wp-config.php.tpl" "$bundle/wp-config.php" 0600 \
      TABLE_PREFIX="$table_prefix" || return 1
  fi

  local base_tpl=htaccess.base.tpl
  if [[ "${SITE_GROUP_WORDPRESS[$group]}" != 1 ]]; then base_tpl=htaccess.nonwordpress.tpl; fi
  render_template "$TEMPLATE_DIR/public_html/$base_tpl" "$bundle/.htaccess" 0600 || return 1
  render_template "$TEMPLATE_DIR/public_html/htaccess.404.tpl" "$bundle/.htaccess.404" 0600 || return 1
  render_template "$TEMPLATE_DIR/public_html/htaccess.redirects.tpl" "$bundle/.htaccess.redirects" 0600 || return 1
  render_template "$TEMPLATE_DIR/public_html/htaccess.development.tpl" "$bundle/.htaccess.development" 0600 \
    DEVELOPMENT_DOMAIN="$dev" || return 1
  render_template "$TEMPLATE_DIR/public_html/htaccess.staging.tpl" "$bundle/.htaccess.staging" 0600 \
    STAGING_DOMAIN="$stg" || return 1
  render_template "$TEMPLATE_DIR/public_html/htaccess.production.tpl" "$bundle/.htaccess.production" 0600 \
    PRODUCTION_CANONICAL="$canonical" || return 1

  # .htpasswd: preserve the live file in update mode; generate with htpasswd for fresh or missing.
  local live_htpass="" htuser=${SITE_GROUP_HTUSER[$group]:-} htpass=${SITE_GROUP_HTPASS[$group]:-}
  if [[ -z "$htuser" ]]; then htuser=$(printf '%s\n' "$prod" | awk -F'.' '{print $(NF-1)}'); fi
  if [[ -z "$htpass" ]]; then htpass=review; fi
  if [[ "$mode" == update ]]; then
    if live_htpass=$(_sites_live_site_file "$group" .htpasswd 2>/dev/null); then
      if [[ ! -f "$live_htpass" || -L "$live_htpass" ]]; then
        log_error "sites_bundle_render: refusing unsafe live $live_htpass"
        return 1
      fi
      cp -- "$live_htpass" "$bundle/.htpasswd" || return 1
      chmod 600 "$bundle/.htpasswd" || return 1
    fi
  fi
  if [[ ! -f "$bundle/.htpasswd" ]]; then
    if ! command -v htpasswd >/dev/null 2>&1; then
      log_error "sites_bundle_render: htpasswd is required to generate .htpasswd"
      return 1
    fi
    ( umask 077; printf '%s\n' "$htpass" | htpasswd -ic "$bundle/.htpasswd" "$htuser" ) || {
      log_error "sites_bundle_render: cannot create $bundle/.htpasswd"
      return 1
    }
    chmod 600 "$bundle/.htpasswd" || return 1
  fi

  # Paired site-auth files (staging/development): preserve live files in update mode.
  local auth_dir="$bundle/site-auth" auth_file live_auth
  if [[ -L "$auth_dir" || ( -e "$auth_dir" && ! -d "$auth_dir" ) ]]; then
    log_error "sites_bundle_render: unsafe bundle path $auth_dir"
    return 1
  fi
  mkdir -p "$auth_dir" || return 1
  chmod 700 "$auth_dir" || return 1
  for env in staging development; do
    key="$group:$env"
    domain=${SITE_ENV_DOMAIN[$key]}
    auth_file="$auth_dir/$domain.env"
    live_auth="$SITE_AUTH_DIR/$domain.env"
    if [[ "$mode" == update && -f "$live_auth" && ! -L "$live_auth" ]]; then
      cp -- "$live_auth" "$auth_file" || return 1
    else
      ( umask 077; printf 'AUTH_USER=%s\nAUTH_PASSWORD=%s\n' "$htuser" "$htpass" >"$auth_file" ) || return 1
    fi
    chmod 600 "$auth_file" || return 1
  done

  # credentials.txt (root-only bundle copy; never installed live).
  (
    umask 077
    printf 'htpasswd user: %s\nhtpasswd password: %s\n' "$htuser" "$htpass"
    if [[ -n "${SITE_GROUP_CREDENTIALS_EXTRA[$group]:-}" ]]; then
      printf '%s' "${SITE_GROUP_CREDENTIALS_EXTRA[$group]}"
    fi
  ) >"$bundle/credentials.txt" || return 1
  chmod 600 "$bundle/credentials.txt" || return 1

  local deploy_enabled=${SITE_GROUP_DEPLOY_ENABLED[$group]:-0}
  if [[ "$deploy_enabled" == 1 ]]; then
    local repo=${SITE_GROUP_DEPLOY_REPO[$group]:-}
    if [[ -z "$repo" ]]; then
      log_error "sites_bundle_render: missing deploy repository for $group"
      return 1
    fi
    for env in production staging development; do
      key="$group:$env"
      if [[ -z "${SITE_ENV_DEPLOY_BRANCH[$key]:-}" || -z "${SITE_ENV_DEPLOY_TOKEN[$key]:-}" ]]; then
        log_error "sites_bundle_render: missing deploy branch/token for $key"
        return 1
      fi
    done
    render_template "$TEMPLATE_DIR/public_html/deploy-config.php.tpl" "$bundle/deploy-config.php" 0600 \
      PRODUCTION_DOMAIN="$prod" STAGING_DOMAIN="$stg" DEVELOPMENT_DOMAIN="$dev" \
      PRODUCTION_BRANCH_LITERAL="$(php_literal "${SITE_ENV_DEPLOY_BRANCH[$group:production]}")" \
      STAGING_BRANCH_LITERAL="$(php_literal "${SITE_ENV_DEPLOY_BRANCH[$group:staging]}")" \
      DEVELOPMENT_BRANCH_LITERAL="$(php_literal "${SITE_ENV_DEPLOY_BRANCH[$group:development]}")" \
      PRODUCTION_TOKEN="${SITE_ENV_DEPLOY_TOKEN[$group:production]}" \
      STAGING_TOKEN="${SITE_ENV_DEPLOY_TOKEN[$group:staging]}" \
      DEVELOPMENT_TOKEN="${SITE_ENV_DEPLOY_TOKEN[$group:development]}" \
      GITADDR_LITERAL="$(php_literal "$repo")" || return 1
    local disabled=${SITE_GROUP_DEPLOY_DISABLED[$group]:-false}
    if [[ "$disabled" != true && "$disabled" != false ]]; then disabled=false; fi
    DISABLED_VALUE="$disabled" perl -0pi -e 's/define\(\x27DISABLED\x27,\s*(?:true|false)\);/define(\x27DISABLED\x27, $ENV{DISABLED_VALUE});/' \
      "$bundle/deploy-config.php" || return 1
    chmod 600 "$bundle/deploy-config.php" || return 1

    local live_deploy=""
    if [[ "$mode" == update ]]; then
      live_deploy=$(_sites_live_file "$group" deploy.php 2>/dev/null || true)
    fi
    if [[ -n "$live_deploy" && -f "$live_deploy" && ! -L "$live_deploy" ]]; then
      cp -- "$live_deploy" "$bundle/deploy.php" || return 1
      chmod 600 "$bundle/deploy.php" || return 1
    else
      if ! command -v curl >/dev/null 2>&1; then
        log_error "sites_bundle_render: curl is required to download deploy.php"
        return 1
      fi
      local deploy_tmp
      deploy_tmp=$(mktemp "$bundle/deploy.php.XXXXXX") || {
        log_error "sites_bundle_render: cannot create temporary deploy.php in $bundle"
        return 1
      }
      if ! curl -fsSL https://raw.githubusercontent.com/Lyquix/php-git-deploy/master/deploy.php -o "$deploy_tmp"; then
        rm -f "$deploy_tmp"
        log_error "sites_bundle_render: cannot download deploy.php"
        return 1
      fi
      chmod 600 "$deploy_tmp" || { rm -f "$deploy_tmp"; return 1; }
      mv -f "$deploy_tmp" "$bundle/deploy.php" || {
        rm -f "$deploy_tmp"
        log_error "sites_bundle_render: cannot create deploy.php"
        return 1
      }
    fi
  fi

  find "$bundle" -type f -exec chmod 600 {} + || return 1
  return 0
}

# Render one site group bundle into $SETUP_DIR/<group>/ through _sites_bundle_render_to.
_sites_bundle_render_group() { # SETUP_DIR GROUP MODE(fresh|update)
  local setup_dir=${1:-} group=${2:-} mode=${3:-}
  _sites_bundle_render_to "$setup_dir/$group" "$group" "$mode"
}

# sites_bundle_render_to BUNDLE GROUP [fresh|update]
# Render one site-group bundle into an existing/created BUNDLE directory.
# Public entry point for callers that do not use the per-group
# $SETUP_DIR/<group>/ layout (site-setup.sh and secrets-update.sh keep their
# traditional flat $SETUP_DIR bundle). Validation and never-write-live rules
# match sites_bundle_render.
sites_bundle_render_to() {
  local bundle=${1:-} group=${2:-} mode=${3:-fresh}
  [[ -n "$bundle" && -n "$group" ]] || { log_error "sites_bundle_render_to: BUNDLE and GROUP are required"; return 1; }
  case "$mode" in fresh | update) ;; *) log_error "sites_bundle_render_to: invalid mode '$mode'"; return 1 ;; esac
  _sites_bundle_render_to "$bundle" "$group" "$mode"
}

# sites_bundle_render SETUP_DIR [--fresh]
# Render the generated bundle for every discovered (or supplied fresh) site group under
# $SETUP_DIR/<site-id>/ with mode 0600 scheduled files; in update mode secrets, ciphertexts,
# salts, tokens, Basic-auth values and deploy-config DISABLED are preserved from live files.
# Never writes to live site or site-auth locations.
sites_bundle_render() {
  local setup_dir=${1:-} mode=update arg=${2:-}
  [[ -n "$setup_dir" ]] || { log_error "sites_bundle_render: SETUP_DIR is required"; return 1; }
  case "$arg" in
  "") ;;
  --fresh) mode=fresh ;;
  *)
    log_error "sites_bundle_render: unknown option $arg"
    return 1
    ;;
  esac
  if [[ -L "$setup_dir" || ( -e "$setup_dir" && ! -d "$setup_dir" ) ]]; then
    log_error "sites_bundle_render: unsafe setup directory $setup_dir"
    return 1
  fi
  if [[ ! -d "$setup_dir" ]]; then
    mkdir -p "$setup_dir" || { log_error "sites_bundle_render: cannot create $setup_dir"; return 1; }
    chmod 700 "$setup_dir" || return 1
  fi
  if [[ "$mode" == update ]]; then
    if [[ "${_SITES_DISCOVERED:-0}" != 1 ]]; then
      sites_discover || return 1
    fi
  fi
  if (( ${#SITE_GROUPS[@]} == 0 )); then
    log_msg "Sites bundle: no site groups discovered"
    return 0
  fi
  local group rendered=0
  for group in "${SITE_GROUPS[@]}"; do
    if ! _sites_group_is_complete "$group"; then
      log_msg "Sites bundle: skipping incomplete site group $group (requires production, staging and development)"
      continue
    fi
    _sites_bundle_render_group "$setup_dir" "$group" "$mode" || return 1
    rendered=$((rendered + 1))
  done
  log_msg "Sites bundle: rendered $rendered site(s) under $setup_dir"
  return 0
}

# sites_bundle_compare SETUP_DIR
# Read-only comparison of the rendered bundle against the live public_html files, .htpasswd and
# paired site-auth files. Reports every difference (redacted diffs for config files; site-auth and
# .htpasswd contents are not echoed) and never installs or modifies anything.
sites_bundle_compare() {
  local setup_dir=${1:-}
  [[ -n "$setup_dir" ]] || { log_error "sites_bundle_compare: SETUP_DIR is required"; return 1; }
  if [[ "${_SITES_DISCOVERED:-0}" != 1 || ${#SITE_GROUPS[@]} == 0 ]]; then
    sites_discover || return 1
  fi
  local group env key bundle pub site_dir file live auth_file domain
  local -a files=()
  for group in "${SITE_GROUPS[@]}"; do
    if ! _sites_group_is_complete "$group"; then
      log_msg "Sites bundle: skipping incomplete site group $group"
      continue
    fi
    bundle="$setup_dir/$group"
    if [[ ! -d "$bundle" || -L "$bundle" ]]; then
      log_error "Sites bundle: missing bundle directory $bundle"
      return 1
    fi
    files=()
    if [[ -f "$bundle/wp-config.php" ]]; then files+=(wp-config.php wp-secrets.php); fi
    for file in .htaccess .htaccess.404 .htaccess.redirects .htaccess.production .htaccess.staging .htaccess.development; do
      [[ -f "$bundle/$file" ]] && files+=("$file")
    done
    if [[ -f "$bundle/deploy-config.php" ]]; then
      files+=(deploy-config.php)
      [[ -f "$bundle/deploy.php" ]] && files+=(deploy.php)
    fi
    for env in production staging development; do
      _sites_group_has_env "$group" "$env" || continue
      key="$group:$env"
      pub=$(_sites_site_dir_for "$group" "$env")/public_html
      site_dir=$(_sites_site_dir_for "$group" "$env")
      for file in "${files[@]}"; do
        live="$pub/$file"
        if [[ ! -e "$live" && ! -L "$live" ]]; then
          log_msg "Sites bundle: $live missing (bundle $bundle/$file)"
        elif [[ ! -f "$live" || -L "$live" ]]; then
          log_msg "Sites bundle: $live differs from $bundle/$file"
        elif ! cmp -s -- "$live" "$bundle/$file"; then
          log_msg "Sites bundle: $live differs from $bundle/$file"
          diff_redacted "$live" "$bundle/$file"
        fi
      done
      if [[ -f "$bundle/.htpasswd" ]]; then
        live="$site_dir/.htpasswd"
        if [[ ! -e "$live" && ! -L "$live" ]]; then
          log_msg "Sites bundle: $live missing (bundle $bundle/.htpasswd)"
        elif [[ ! -f "$live" || -L "$live" ]] || ! cmp -s -- "$live" "$bundle/.htpasswd"; then
          log_msg "Sites bundle: $live differs from $bundle/.htpasswd"
        fi
      fi
    done
    if [[ -d "$bundle/site-auth" ]]; then
      for auth_file in "$bundle/site-auth"/*.env; do
        [[ -f "$auth_file" && ! -L "$auth_file" ]] || continue
        domain=$(basename "$auth_file" .env)
        live="$SITE_AUTH_DIR/$domain.env"
        if [[ ! -e "$live" && ! -L "$live" ]]; then
          log_msg "Sites bundle: $live missing (bundle $auth_file)"
        elif [[ ! -f "$live" || -L "$live" ]] || ! cmp -s -- "$live" "$auth_file"; then
          log_msg "Sites bundle: $live differs from $auth_file"
        fi
      done
    fi
  done
  return 0
}

# sites_bundle_install_site_auth_dir DIR
# Write every paired staging/development site-auth file from a bundle's
# site-auth directory to $SITE_AUTH_DIR (root 0600). Returns 0 when the
# directory is absent; 1 if any file is invalid or cannot be written.
sites_bundle_install_site_auth_dir() {
  local dir=${1:-} file domain line user pass rc=0
  [[ -n "$dir" ]] || { log_error "sites_bundle_install_site_auth_dir: directory is required"; return 1; }
  [[ -d "$dir" && ! -L "$dir" ]] || return 0
  for file in "$dir"/*.env; do
    [[ -f "$file" && ! -L "$file" ]] || continue
    domain=$(basename "$file" .env)
    validate_domain "$domain" || { log_error "sites_bundle_install_site_auth: invalid domain file $file"; rc=1; continue; }
    user=""; pass=""
    while IFS= read -r line || [[ -n "$line" ]]; do
      case "$line" in
      AUTH_USER=*) user=${line#*=} ;;
      AUTH_PASSWORD=*) pass=${line#*=} ;;
      esac
    done <"$file"
    if [[ -z "$user" || -z "$pass" ]]; then
      log_error "sites_bundle_install_site_auth: invalid site-auth file $file"
      rc=1
      continue
    fi
    if ! write_site_auth "$SITE_AUTH_DIR" "$domain" "$user" "$pass"; then
      log_error "sites_bundle_install_site_auth: cannot write $SITE_AUTH_DIR/$domain.env"
      rc=1
    fi
  done
  return "$rc"
}

# sites_bundle_install_site_auth SETUP_DIR
# Write every generated paired staging/development site-auth file to $SITE_AUTH_DIR (root 0600).
sites_bundle_install_site_auth() {
  local setup_dir=${1:-} group rc=0
  [[ -n "$setup_dir" ]] || { log_error "sites_bundle_install_site_auth: SETUP_DIR is required"; return 1; }
  if (( ${#SITE_GROUPS[@]} == 0 )); then
    sites_discover >/dev/null 2>&1 || return 1
  fi
  for group in "${SITE_GROUPS[@]}"; do
    sites_bundle_install_site_auth_dir "$setup_dir/$group/site-auth" || rc=1
  done
  return "$rc"
}

# sites_bundle_install_live SETUP_DIR [--backup]
# Install every rendered site bundle into its live site directories with install_site_files --force
# (installer ownership/modes) and write paired site-auth files. --backup saves replaced live files
# under $SETUP_DIR/<site-id>/previous/<domain>/.
sites_bundle_install_live() {
  local setup_dir=${1:-} backup=0 arg=${2:-} group env key bundle site_dir domain rc=0
  [[ -n "$setup_dir" ]] || { log_error "sites_bundle_install_live: SETUP_DIR is required"; return 1; }
  case "$arg" in
  "") ;;
  --backup) backup=1 ;;
  *)
    log_error "sites_bundle_install_live: unknown option $arg"
    return 1
    ;;
  esac
  if (( ${#SITE_GROUPS[@]} == 0 )); then
    sites_discover || return 1
  fi
  local -a saved_config=("${SITE_CONFIG_FILES[@]}")
  for group in "${SITE_GROUPS[@]}"; do
    if ! _sites_group_is_complete "$group"; then
      log_msg "Sites bundle: skipping incomplete site group $group"
      continue
    fi
    bundle="$setup_dir/$group"
    [[ -d "$bundle" && ! -L "$bundle" ]] || { log_error "sites_bundle_install_live: missing bundle $bundle"; rc=1; continue; }
    if [[ -f "$bundle/wp-config.php" ]]; then
      SITE_CONFIG_FILES=(wp-config.php wp-secrets.php .htaccess .htaccess.404 .htaccess.redirects .htaccess.production .htaccess.staging .htaccess.development)
    else
      SITE_CONFIG_FILES=("${SITE_NONWP_CONFIG_FILES[@]}")
    fi
    for env in production staging development; do
      _sites_group_has_env "$group" "$env" || continue
      key="$group:$env"
      domain=${SITE_ENV_DOMAIN[$key]:-}
      site_dir=$(_sites_site_dir_for "$group" "$env")
      if [[ ! -d "$site_dir/public_html" || -L "$site_dir/public_html" ]]; then
        log_error "sites_bundle_install_live: missing $site_dir/public_html"
        rc=1
        continue
      fi
      if (( backup )); then
        if ! install_site_files "$bundle" "$site_dir" --force --backup "$bundle/previous/$domain"; then
          rc=1
        fi
      else
        if ! install_site_files "$bundle" "$site_dir" --force; then
          rc=1
        fi
      fi
    done
  done
  SITE_CONFIG_FILES=("${saved_config[@]}")
  if (( rc != 0 )); then return 1; fi
  sites_bundle_install_site_auth "$setup_dir" || return 1
  return 0
}

# sites_bundle_prompt_copy SETUP_DIR
# Optional post-update copy. Asks once, default no, and only on an explicit yes installs the bundle
# into live sites/site-auth using install_site_files with installer modes. Dry-run never prompts.
sites_bundle_prompt_copy() {
  local setup_dir=${1:-}
  [[ -n "$setup_dir" ]] || { log_error "sites_bundle_prompt_copy: SETUP_DIR is required"; return 1; }
  if [[ "${ENGINE_DRY_RUN:-1}" == 1 ]]; then
    log_msg "Sites bundle: dry run; generated files were not copied to live sites"
    return 0
  fi
  if (( ${#SITE_GROUPS[@]} == 0 )); then
    sites_discover || return 1
  fi
  if ! ask_yes_no "Copy the generated site bundle to the live sites?" n; then
    log_msg "Sites bundle: not copied to live sites"
    return 0
  fi
  if ! sites_bundle_install_live "$setup_dir" --backup; then
    log_error "Sites bundle: failed to copy generated files to live sites"
    return 1
  fi
  log_msg "Sites bundle: copied generated files to live sites"
  return 0
}
