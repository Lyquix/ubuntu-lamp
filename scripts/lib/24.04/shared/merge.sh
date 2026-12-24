#!/usr/bin/env bash
# shellcheck shell=bash
# Version: 6.0.0
# Configuration merge and diff helpers for the setup/update modules. Sourced, never executed.
#
# Functions:
#   merge_template_file EXPECTED LIVE OUTFILE EXTRAS_FILE [TRUSTED_EXTRAS_REGEX_FILE] [DISCARD_OUTFILE]
#   merge_directive_file EXPECTED LIVE OUTFILE
#   prompt_extra_lines FILE EXTRAS_FILE
#   diff_redacted LIVE EXPECTED

# merge_template_file EXPECTED LIVE OUTFILE EXTRAS_FILE [TRUSTED_EXTRAS_REGEX_FILE] [DISCARD_OUTFILE]
# Merge template-owned lines from EXPECTED into LIVE and write the result to OUTFILE.
# Matching is whitespace-normalized (runs of whitespace collapse to one space) while
# template-owned lines are emitted with EXPECTED's formatting. Apache blocks are matched
# by opening tag and merged recursively, so keys in one block/context never replace lines
# in another block/context. INI [section] headers (running to the next header), logrotate
# "/path {" ... "}" stanzas with their postrotate/endscript bodies are contexts too, so an
# extra live line stays in the section/stanza where the operator put it. Self-closing XML
# elements (<policy ... />), declarations and comments are plain lines, never blocks. Live lines not required by EXPECTED are preserved in OUTFILE;
# those matching a regex in TRUSTED_EXTRAS_REGEX_FILE (one ERE-style regex per line, blank
# and #-comment lines ignored) are not listed in EXTRAS_FILE; all other extra lines are
# appended to EXTRAS_FILE (one raw line each) so the caller can prompt about them.
# When DISCARD_OUTFILE is given, the same merge is also written there with the untrusted
# extra lines (and whole extra blocks) dropped at the node level, so block structure
# always stays balanced; prompt_extra_lines uses it for the "discard" answer.

# Entry-point guard: executable entry points set LYQUIX_ENTRYPOINT=1 before sourcing libraries.
if [[ "${BASH_SOURCE[0]}" == "$0" || "${LYQUIX_ENTRYPOINT:-}" != 1 ]]; then
  echo "ERROR: ${BASH_SOURCE[0]##*/} is a library and must be sourced from a Lyquix entry point" >&2
  exit 1
fi

# Merge template-owned lines into a live config (full contract documented above).
merge_template_file() {
  local expected=${1:-} live=${2:-} out=${3:-} extras=${4:-} trusted=${5:-} discard_out=${6:-}
  [[ -f "$expected" && -f "$live" ]] || { printf 'merge_template_file: missing input file\n' >&2; return 1; }
  [[ -n "$out" && -n "$extras" ]] || { printf 'merge_template_file: OUTFILE and EXTRAS_FILE are required\n' >&2; return 1; }
  if [[ -n "$trusted" && ! -f "$trusted" ]]; then
    printf 'merge_template_file: trusted regex file not found: %s\n' "$trusted" >&2
    return 1
  fi
  perl - "$expected" "$live" "$out" "$extras" "$trusted" "$discard_out" <<'PERL'
use strict;
use warnings;

my ($expected_file, $live_file, $out_file, $extras_file, $trusted_file, $discard_file) = @ARGV;

sub read_lines {
  my ($file) = @_;
  open my $fh, '<', $file or die "cannot read $file: $!\n";
  local $/;
  my $data = <$fh>;
  close $fh;
  return [] if !defined $data || $data eq '';
  my @lines = split /\n/, $data, -1;
  pop @lines if @lines && $lines[-1] eq '';
  return \@lines;
}

sub norm {
  my ($line) = @_;
  my $n = $line;
  $n =~ s/^\s+//;
  $n =~ s/\s+$//;
  $n =~ s/\s+/ /g;
  return $n;
}

sub directive_key {
  my ($raw) = @_;
  my $n = norm($raw);
  return '' if $n eq '';
  return "comment:$n" if $n =~ /^[#;]/;
  if ($n =~ /^<([A-Za-z][A-Za-z0-9_.:-]*)\s(.*?)\s*\/>$/) {
    my ($tag, $attrs) = (lc $1, $2);
    my @id;
    for my $name (qw(domain name pattern)) {
      push @id, "$name=$1" if $attrs =~ /(?:^|\s)\Q$name\E="([^"]*)"/;
    }
    return "xml:$tag:" . (@id ? join(':', @id) : $n);
  }
  if ($n =~ /^([^=\s]+)\s*=/) {
    return "ini:$1";
  }
  my @tok = split /\s+/, $n;
  my $first = lc $tok[0];
  if ($first eq 'setenv') {
    return 'setenv:' . ($tok[1] // '');
  }
  if ($first eq 'include' || $first eq 'includeoptional') {
    return $first . ':' . ($tok[1] // '');
  }
  if ($first eq 'require') {
    return 'require:' . lc($tok[1] // '');
  }
  return 'dir:' . $first;
}

my @trusted;
if (defined $trusted_file && length $trusted_file) {
  open my $tfh, '<', $trusted_file or die "cannot read $trusted_file: $!\n";
  while (my $line = <$tfh>) {
    chomp $line;
    $line =~ s/\r$//;
    $line =~ s/^\s+//;
    $line =~ s/\s+$//;
    next if $line eq '' || $line =~ /^#/;
    my $re = eval { qr/$line/ };
    die "invalid trusted regex '$line': $@\n" if $@;
    push @trusted, $re;
  }
  close $tfh;
}

sub is_trusted {
  my ($line) = @_;
  for my $re (@trusted) {
    return 1 if $line =~ $re;
  }
  return 0;
}

sub parse_tree {
  my ($lines) = @_;
  my $root = { type => 'root', children => [] };
  my @stack = ($root);
  my $open_block = sub {
    my ($raw, $tag, $kind) = @_;
    my $block = {
      type => 'block',
      tag => $tag,
      kind => $kind,
      opener => $raw,
      opener_norm => norm($raw),
      children => [],
    };
    push @{$stack[-1]{children}}, $block;
    push @stack, $block;
  };
  for my $raw (@$lines) {
    my $top = $stack[-1];
    my $kind = $top->{kind} // '';

    # Script bodies (postrotate ... endscript) are opaque until endscript.
    if ($kind eq 'script') {
      if ($raw =~ /^\s*endscript\s*$/) {
        pop @stack;
        $top->{closer} = $raw;
        next;
      }
      push @{$top->{children}}, { type => 'line', raw => $raw, norm => norm($raw), key => directive_key($raw) };
      next;
    }
    if ($raw =~ /^\s*(postrotate|prerotate|firstaction|lastaction)\s*$/ && $kind eq 'brace') {
      $open_block->($raw, lc $1, 'script');
      next;
    }
    # INI section: a top-level [header] runs to the next header or end of file.
    if ($raw =~ /^\s*\[[^\[\]]+\]\s*$/ && (@stack == 1 || (@stack == 2 && $kind eq 'section'))) {
      pop @stack if $kind eq 'section';
      $open_block->($raw, 'section', 'section');
      next;
    }
    # Logrotate stanza: "/path/glob {" ... "}".
    if ($raw =~ /^\s*["']?\/[^{}]*\{\s*$/) {
      $open_block->($raw, 'brace', 'brace');
      next;
    }
    if ($raw =~ /^\s*\}\s*$/ && $kind eq 'brace') {
      pop @stack;
      $top->{closer} = $raw;
      next;
    }
    # XML-ish block. Self-closing elements, declarations and comments are plain lines.
    if ($raw =~ /^\s*<([A-Za-z][A-Za-z0-9_.:-]*)(?:\s[^>]*)?>\s*$/ && $raw !~ /\/>\s*$/) {
      $open_block->($raw, lc $1, 'xml');
      next;
    }
    if ($raw =~ /^\s*<\/([A-Za-z][A-Za-z0-9_.:-]*)\s*>\s*$/) {
      my $tag = lc $1;
      if (@stack > 1 && $kind eq 'xml' && $top->{tag} eq $tag) {
        pop @stack;
        $top->{closer} = $raw;
        next;
      }
    }
    push @{$top->{children}}, {
      type => 'line',
      raw => $raw,
      norm => norm($raw),
      key => directive_key($raw),
    };
  }
  return $root;
}

my @extras;
my $DISCARD = 0;

sub expected_info {
  my ($nodes) = @_;
  my %key_counts;
  for my $node (@$nodes) {
    next unless $node->{type} eq 'line';
    next if $node->{norm} eq '';
    my $key = directive_key($node->{raw});
    $key_counts{$key}++ if $key ne '';
  }
  return \%key_counts;
}

sub find_direct_block {
  my ($nodes, $opener_norm) = @_;
  for my $node (@$nodes) {
    next unless $node->{type} eq 'block';
    next if $node->{used} || defined $node->{rendered};
    return $node if $node->{opener_norm} eq $opener_norm;
  }
  return undef;
}

sub find_nested_vhost {
  my ($nodes, $opener_norm) = @_;
  for my $node (@$nodes) {
    next unless $node->{type} eq 'block';
    next if $node->{used} || defined $node->{rendered};
    if ($node->{tag} eq 'virtualhost' && $node->{opener_norm} eq $opener_norm) {
      return $node;
    }
    my $found = find_nested_vhost($node->{children}, $opener_norm);
    return $found if defined $found;
  }
  return undef;
}

sub render_expected_node {
  my ($node) = @_;
  return ($node->{raw}) if $node->{type} eq 'line';
  my @out = ($node->{opener});
  for my $child (@{$node->{children}}) {
    push @out, render_expected_node($child);
  }
  push @out, $node->{closer} if defined $node->{closer};
  return @out;
}

# Render a live node that the template does not own. In discard mode untrusted extra
# lines are dropped and an extra block with an untrusted opener is dropped whole, so the
# remaining tree stays balanced; blank lines and trusted lines are kept.
sub render_live_extra {
  my ($node) = @_;
  if ($node->{type} eq 'line') {
    my $raw = $node->{raw};
    return ($raw) if $node->{norm} eq '';
    return ($raw) if is_trusted($raw);
    return () if $DISCARD;
    push @extras, $raw;
    return ($raw);
  }
  if (defined $node->{rendered}) {
    return @{$node->{rendered}};
  }
  return () if $node->{used};
  my $trusted_opener = is_trusted($node->{opener});
  return () if $DISCARD && !$trusted_opener;
  my @out = ($node->{opener});
  push @extras, $node->{opener} unless $trusted_opener;
  for my $child (@{$node->{children}}) {
    push @out, render_live_extra($child);
  }
  if (defined $node->{closer}) {
    push @out, $node->{closer};
    push @extras, $node->{closer} unless is_trusted($node->{closer});
  }
  return @out;
}

sub merge_context {
  my ($exp_nodes, $live_nodes, $ctx_kind) = @_;
  my $expected_counts = expected_info($exp_nodes);
  my %consumed;
  my @out;
  my $first_section;

  for my $enode (@$exp_nodes) {
    if ($enode->{type} eq 'line') {
      push @out, $enode->{raw};
      next;
    }
    my $match = find_direct_block($live_nodes, $enode->{opener_norm});
    if (defined $match) {
      $match->{used} = 1;
      $first_section = scalar(@out) if !defined $first_section && $enode->{kind} eq 'section';
      push @out, $enode->{opener};
      push @out, merge_context($enode->{children}, $match->{children}, $enode->{kind});
      push @out, $enode->{closer} if defined $enode->{closer};
      next;
    }
    if ($enode->{tag} eq 'virtualhost') {
      my $nested = find_nested_vhost($live_nodes, $enode->{opener_norm});
      if (defined $nested) {
        $nested->{used} = 1;
        my @rendered = ($enode->{opener});
        push @rendered, merge_context($enode->{children}, $nested->{children}, $enode->{kind});
        push @rendered, $enode->{closer} if defined $enode->{closer};
        $nested->{rendered} = \@rendered;
        next;
      }
    }
    $first_section = scalar(@out) if !defined $first_section && $enode->{kind} eq 'section';
    push @out, render_expected_node($enode);
  }

  my (@line_extras, @block_extras);
  for my $lnode (@$live_nodes) {
    next if $lnode->{type} eq 'block' && $lnode->{used};
    if ($lnode->{type} eq 'line') {
      my $n = $lnode->{norm};
      next if $n eq '';
      my $k = $lnode->{key};
      if ($k ne '' && ($consumed{$k} // 0) < ($expected_counts->{$k} // 0)) {
        $consumed{$k}++;
        next;
      }
    }
    if (defined $first_section) {
      # Top-level lines must stay before the first section header.
      if (($lnode->{kind} // '') eq 'section') {
        my @sec = render_live_extra($lnode);
        unshift @sec, '' if @sec && ((@block_extras ? $block_extras[-1] : (@out ? $out[-1] : '')) =~ /\S/);
        push @block_extras, @sec;
      }
      else { push @line_extras, render_live_extra($lnode); }
    } else {
      push @block_extras, render_live_extra($lnode);
    }
  }
  if (@line_extras) {
    splice @out, $first_section, 0, @line_extras;
  }
  if (@block_extras) {
    my @trail;
    if (($ctx_kind // '') eq 'section' || ($ctx_kind // '') eq 'brace' || ($ctx_kind // '') eq 'script') {
      unshift @trail, pop @out while @out && $out[-1] =~ /^\s*$/;
    }
    push @out, @block_extras, @trail;
  }
  return @out;
}

sub run_merge {
  my ($discard) = @_;
  $DISCARD = $discard;
  @extras = ();
  my $expected_root = parse_tree(read_lines($expected_file));
  my $live_root = parse_tree(read_lines($live_file));
  my @merged = merge_context($expected_root->{children}, $live_root->{children}, 'root');
  return @merged;
}

sub write_lines {
  my ($file, @lines) = @_;
  my $data = @lines ? join("\n", @lines) . "\n" : '';
  open my $ofh, '>', $file or die "cannot write $file: $!\n";
  print {$ofh} $data;
  close $ofh or die "cannot close $file: $!\n";
}

my @merged = run_merge(0);
write_lines($out_file, @merged);
write_lines($extras_file, @extras);
if (defined $discard_file && length $discard_file) {
  my @discarded = run_merge(1);
  write_lines($discard_file, @discarded);
}
PERL
}

# merge_directive_file EXPECTED LIVE OUTFILE
# Update only the managed directives named in EXPECTED inside LIVE, preserving every
# unrelated line byte-for-byte. Active live directives whose key matches an expected
# directive are replaced in place with EXPECTED's formatting; missing managed directives
# are appended at the end. Commented/blank/unrelated lines are never modified or reported.
merge_directive_file() {
  local expected=${1:-} live=${2:-} out=${3:-}
  [[ -f "$expected" && -f "$live" ]] || { printf 'merge_directive_file: missing input file\n' >&2; return 1; }
  [[ -n "$out" ]] || { printf 'merge_directive_file: OUTFILE is required\n' >&2; return 1; }
  perl - "$expected" "$live" "$out" <<'PERL'
use strict;
use warnings;

my ($expected_file, $live_file, $out_file) = @ARGV;

sub read_lines {
  my ($file) = @_;
  open my $fh, '<', $file or die "cannot read $file: $!\n";
  local $/;
  my $data = <$fh>;
  close $fh;
  return [] if !defined $data || $data eq '';
  my @lines = split /\n/, $data, -1;
  pop @lines if @lines && $lines[-1] eq '';
  return \@lines;
}

sub norm {
  my ($line) = @_;
  my $n = $line;
  $n =~ s/^\s+//;
  $n =~ s/\s+$//;
  $n =~ s/\s+/ /g;
  return $n;
}

sub directive_key {
  my ($raw) = @_;
  my $n = norm($raw);
  return '' if $n eq '';
  return "comment:$n" if $n =~ /^[#;]/;
  if ($n =~ /^([^=\s]+)\s*=/) {
    return "ini:$1";
  }
  my @tok = split /\s+/, $n;
  my $first = lc $tok[0];
  if ($first eq 'setenv') {
    return 'setenv:' . ($tok[1] // '');
  }
  if ($first eq 'include' || $first eq 'includeoptional') {
    return $first . ':' . ($tok[1] // '');
  }
  if ($first eq 'require') {
    return 'require:' . lc($tok[1] // '');
  }
  return 'dir:' . $first;
}

my @managed;
my %by_key;
for my $raw (@{read_lines($expected_file)}) {
  my $n = norm($raw);
  next if $n eq '' || $n =~ /^[#;]/ || $n =~ /^\[.*\]$/ || $n =~ /^</;
  my $key = directive_key($raw);
  next if $key eq '' || $key =~ /^comment:/;
  my $entry = { raw => $raw, key => $key, used => 0 };
  push @managed, $entry;
  push @{$by_key{$key}}, $entry;
}

my %next_idx;
my @out;
for my $raw (@{read_lines($live_file)}) {
  my $n = norm($raw);
  if ($n eq '' || $n =~ /^[#;]/ || $n =~ /^\[.*\]$/ || $n =~ /^</) {
    push @out, $raw;
    next;
  }
  my $key = directive_key($raw);
  if (exists $by_key{$key}) {
    my $idx = $next_idx{$key} // 0;
    if ($idx < @{$by_key{$key}}) {
      my $entry = $by_key{$key}[$idx];
      push @out, $entry->{raw};
      $entry->{used} = 1;
      $next_idx{$key} = $idx + 1;
    }
    next;
  }
  push @out, $raw;
}

for my $entry (@managed) {
  push @out, $entry->{raw} unless $entry->{used};
}

my $data = @out ? join("\n", @out) . "\n" : '';
open my $ofh, '>', $out_file or die "cannot write $out_file: $!\n";
print {$ofh} $data;
close $ofh or die "cannot close $out_file: $!\n";
PERL
}

# _strip_extra_lines FILE EXTRAS_FILE
# Remove one occurrence in FILE for each raw line listed in EXTRAS_FILE, preserving order.
_strip_extra_lines() {
  local file=${1:-} extras=${2:-} tmp
  [[ -f "$file" && -f "$extras" ]] || return 1
  tmp=$(mktemp "${file}.XXXXXX") || return 1
  if ! perl - "$file" "$extras" "$tmp" <<'PERL'
use strict;
use warnings;
my ($file, $extras, $tmp) = @ARGV;
open my $xf, '<', $extras or die "cannot read $extras: $!\n";
my %count;
while (my $line = <$xf>) {
  chomp $line;
  $line =~ s/\r$//;
  $count{$line}++ if length $line;
}
close $xf;
open my $inf, '<', $file or die "cannot read $file: $!\n";
open my $outf, '>', $tmp or die "cannot write $tmp: $!\n";
while (my $line = <$inf>) {
  my $nl = ($line =~ s/\n$//) ? "\n" : '';
  if (exists $count{$line} && $count{$line} > 0) {
    $count{$line}--;
    next;
  }
  print {$outf} $line, $nl;
}
close $inf;
close $outf or die "cannot close $tmp: $!\n";
PERL
  then
    rm -f "$tmp"
    return 1
  fi
  mv -f "$tmp" "$file"
}

# prompt_extra_lines FILE EXTRAS_FILE [DISCARD_FILE]
# Explicitly ask whether extra lines should be kept or discarded (no default). FILE is the
# merged output candidate: "keep" leaves it untouched and returns 0; "discard" replaces FILE
# with DISCARD_FILE (the structure-aware candidate from merge_template_file) when given, or
# else removes the raw extra lines listed in EXTRAS_FILE from FILE, and returns 1; EOF
# returns 1 without modifying FILE. PROMPT_EXTRA_RESULT is set to keep, discard, or eof for callers that need
# to distinguish a discard choice from EOF.
prompt_extra_lines() {
  local file=${1:-} extras=${2:-} discard_file=${3:-} answer
  PROMPT_EXTRA_RESULT=""
  [[ -n "$file" && -n "$extras" ]] || return 1
  if [[ ! -s "$extras" ]]; then
    PROMPT_EXTRA_RESULT=keep
    return 0
  fi
  while :; do
    read -rp "Lines in $file not in template: keep or discard? (keep/discard): " answer || { PROMPT_EXTRA_RESULT=eof; return 1; }
    case "$answer" in
      keep) PROMPT_EXTRA_RESULT=keep; return 0 ;;
      discard)
        if [[ -n "$discard_file" ]]; then
          [[ -f "$discard_file" ]] || return 1
          cat -- "$discard_file" >"$file" || return 1
        else
          _strip_extra_lines "$file" "$extras" || return 1
        fi
        PROMPT_EXTRA_RESULT=discard
        return 1
        ;;
    esac
  done
}

# _diff_redact_file FILE
# Redact WPCONFIG key/IV values before diffing. The first expression is the required
# SetEnv/assignment pattern; the second guards the no-space NAME=value form, where the
# first expression's captured group would otherwise retain the value and leak it.
_diff_redact_file() {
  perl -pe '
    BEGIN { $secret_block = 0; }
    if (/^(\s*SetEnv\s+WPCONFIG_ENC(?:KEY|IV))(?:\s*=?\s*|\s+).*$/) {
      $_ = "$1 <redacted>\n";
      next;
    }
    if (/^(\s*WPCONFIG_ENC(?:KEY|IV)\s*=).*$/) {
      $_ = "$1 <redacted>\n";
      next;
    }
    if (/^\s*\x27(?:DB_PASSWORD|DB_PASS|ACCESS_TOKEN|WPCONFIG_ENCKEY|WPCONFIG_ENCIV)\x27\s*=>\s*\[/) {
      $secret_block = 1;
      next;
    }
    if ($secret_block) {
      if (/^(\s*\x27[^\x27]+\x27\s*=>\s*).*$/) {
        $_ = "$1\x27<redacted>\x27,\n";
        next;
      }
      if (/^\s*\],?/) { $secret_block = 0; }
      next;
    }
    if (/^(\s*\x27(?:DB_PASSWORD|DB_PASS|ACCESS_TOKEN)\x27\s*=>\s*).*$/) {
      $_ = "$1\x27<redacted>\x27,\n";
      next;
    }
    if (/^(\s*define\(\s*\x27(?:WPCONFIG_ENCKEY|WPCONFIG_ENCIV|DB_PASSWORD|ACCESS_TOKEN)\x27\s*,\s*).*$/) {
      $_ = "$1\x27<redacted>\x27);\n";
      next;
    }
    if (/^(\s*(?:password|pass|pwd)\s*=).*$/i) {
      $_ = "$1 <redacted>\n";
      next;
    }
  ' "$1"
}

# diff_redacted LIVE EXPECTED
# Print a unified diff of LIVE and EXPECTED after redacting WPCONFIG encryption key/IV lines.
# Always returns 0, whether the files differ, match, or a diff error occurs.
diff_redacted() {
  local live=${1:-} expected=${2:-}
  diff -u <(_diff_redact_file "$live") <(_diff_redact_file "$expected") || true
  return 0
}
