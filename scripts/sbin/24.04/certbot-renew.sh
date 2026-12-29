#!/bin/bash
# Version: 6.0.0
#
# =============================================================================
# certbot-renew.sh - Apache SSL certificate renewal for Lyquix LAMP servers
# =============================================================================
#
# PURPOSE
#   Replace a bare `certbot renew` cron job with a run that validates each
#   certificate first, renews only what certbot manages, and records a
#   structured status block for the Lyquix AI Security plugin. It discovers
#   certificate lineages from the active Apache vhosts instead of renewing every
#   lineage on disk, so stale or test certificates are left alone.
#
# SCHEDULE / INSTALLED PATH
#   lamp-ubuntu.sh installs this file as /usr/local/sbin/certbot-renew.sh
#   (root:root, mode 0750) and schedules it twice daily in the managed root
#   crontab:
#       0 6,18 * * * /usr/local/sbin/certbot-renew.sh
#   A different interval is fine; certbot itself refuses to renew outside its
#   own window, so extra runs are cheap. The log is rotated by
#   /etc/logrotate.d/certbot-renew.
#
# INPUTS
#   /etc/apache2/sites-enabled/*.conf          active vhost definitions
#   SetEnv WPCONFIG_ENVNAME production         selects the log directory
#   SSLCertificateFile directives              certificate discovery
#   /etc/letsencrypt/live/<name>/cert.pem      leaf certificate
#   /etc/letsencrypt/live/<name>/fullchain.pem leaf + intermediates
#   /etc/letsencrypt/renewal/<name>.conf       proves certbot manages the lineage
#   /etc/ssl/certs/ca-certificates.crt        system trust store
#   /usr/bin/certbot                          certbot with the Apache plugin
#
# OUTPUTS
#   No normal stdout/stderr output: the whole run is appended as one block to
#   certbot-renew.log in the production vhost's CustomLog directory, with
#   cert=/expires=/days=/chain_valid= lines, per-cert dry-run results and a
#   final run_status=ok|warning|critical. Certificates are renewed or reissued
#   in /etc/letsencrypt when the checks call for it.
#
# LOCKING
#   There is no script-level lock. Certbot serializes certificate operations
#   with its own lock files, and the twice-daily schedule leaves ample time for a
#   normal run; the log itself is not locked, so overlapping runs could
#   interleave. The log block is opened with one append redirection before any
#   certificate action, so an unwritable log fails the run before certbot is
#   invoked rather than leaving unlogged changes.
#
# LOGGING / FAILURE HANDLING
#   Certificate problems are reported through run_status in the log, not through
#   the process exit status; the script exits non-zero only when it cannot find
#   or write its log (a critical certificate therefore does not generate cron
#   mail; the security plugin reads the log). A failed dry-run outside the
#   emergency window changes nothing and is logged as a warning. Inside the
#   window, the script reissues without the failing domains so the remaining
#   names keep a valid certificate; if no domain can be validated it makes no
#   change and marks the run critical for manual intervention.
#
# SECURITY RATIONALE
#   - Runs as root from cron. Certbot and the CA bundle are fixed absolute
#     paths, not looked up through PATH, so a stray binary cannot be executed.
#   - Only lineages referenced by an active vhost and backed by a renewal config
#     are touched; orphaned live/ directories are skipped.
#   - A dry-run (ACME staging) precedes every real renewal, so a broken challenge
#     or DNS/CAA problem does not consume a production validation attempt.
#   - Emergency reissue uses --force-renewal only within REISSUE_DAYS of expiry,
#     and only with domains that passed validation. Dropping a failing name is a
#     deliberate trade-off: its HTTPS breaks until DNS/ACME is fixed, but the
#     other names do not go dark when the certificate expires.
#
# RELATED FILES
#   lamp-ubuntu.sh (install, cron entry, logrotate), daily-backup.sh (same
#   production-vhost log-discovery convention), /etc/logrotate.d/certbot-renew,
#   README.md (SSL section).

# Shared helpers: the block separator and production-vhost log discovery. The
# structured cert=/status= logger below stays local because its format is the
# contract consumed by the monitoring plugin.

# Authorized entry point for the library guard.
LYQUIX_ENTRYPOINT=1

LIB_DIR=/usr/local/lib/lyquix
[[ -r "$LIB_DIR/shared/common.sh" ]] || { echo "Missing $LIB_DIR/shared/common.sh, run lamp-ubuntu.sh first" >&2; exit 1; }
. "$LIB_DIR/shared/common.sh"

# =============================================================================
# CONFIGURATION — edit these values for your server
# =============================================================================

# Absolute path is intentional: cron has a minimal PATH, and this script must
# never pick up a different certbot from the caller's environment.
CERTBOT="/usr/bin/certbot"

# Days before expiry at which a failing dry-run triggers an emergency reissue
# (cert is reissued immediately, excluding the failing domains).
# Set to 3 to allow several more cron attempts before expiry.
REISSUE_DAYS=3

# =============================================================================

# 80-column marker keeps consecutive log blocks visually separate.
SEPARATOR="$(log_separator)"

# --- Certificate expiry helper ----------------------------------------------
# Print the certificate expiry date as YYYY-MM-DD, or "unknown" when the file
# is missing or openssl/date cannot parse it.
#
# Args: CERT_NAME (the lineage directory name under /etc/letsencrypt/live).
# Globals: none. Output: one line on stdout; the return code is always 0 so
# callers can use the sentinel without checking status.
#
# Called multiple times per cert (initial display, before/after renewal), so it
# deliberately re-reads the PEM each time: certbot may have replaced it.
_expiry_date() {
    local pem="/etc/letsencrypt/live/$1/cert.pem"
    [[ -f "$pem" ]] || { echo "unknown"; return; }
    local enddate
    enddate=$(openssl x509 -in "$pem" -noout -enddate 2>/dev/null | cut -d= -f2)
    [[ -z "$enddate" ]] && { echo "unknown"; return; }
    date -d "$enddate" "+%Y-%m-%d" 2>/dev/null || echo "unknown"
}

# --- Discover active certificates from Apache vhosts ------------------------
# Restrict discovery to certificates actually referenced by enabled vhosts.
# A lineage that exists only under /etc/letsencrypt (for example a removed
# site) is not renewed: it cannot serve traffic and renewing it wastes ACME
# attempts. Only SSLCertificateFile is inspected, and only paths under
# /etc/letsencrypt/live are recognized; certificates configured through
# variables or files outside sites-enabled are not discovered.
#
# Discovery runs before finding the production log path: on a fresh server
# cron can start this script before any certificate exists, and that must be a
# quiet successful no-op rather than a missing-log error.

SITES_ENABLED_DIR="${SITES_ENABLED_DIR:-/etc/apache2/sites-enabled}"
mapfile -t cert_names < <(
    grep -hE '^[[:space:]]*SSLCertificateFile[[:space:]]' "$SITES_ENABLED_DIR"/*.conf 2>/dev/null \
        | grep -o '/etc/letsencrypt/live/[^/]*' \
        | sed 's|/etc/letsencrypt/live/||' \
        | sort -u
)

# No managed certificate on this server: nothing to renew and no log block to
# write. This is a successful no-op, not an error.
[[ ${#cert_names[@]} -eq 0 ]] && exit 0

# --- Auto-detect log path from the production Apache vhost ------------------
# Finds the vhost containing 'SetEnv WPCONFIG_ENVNAME production' and places
# certbot-renew.log in the same directory as its CustomLog file.
#
# The path is not configurable here (unlike daily-backup.sh's LOG_FILE): the
# security plugin expects the log beside the site logs, and a missing log means
# certificate state cannot be reported at all. The first production vhost wins;
# if it has no CustomLog, LOG_FILE stays empty and the run fails below before any
# certificate is touched.

LOG_FILE=""
if log_dir=$(find_production_log_dir "$SITES_ENABLED_DIR"); then
    LOG_FILE="$log_dir/certbot-renew.log"
fi

# Fail closed: without a log destination there is no way to report a renewal
# failure, so do not start certbot. stderr is the only output of this script.
if [[ -z "$LOG_FILE" ]]; then
    echo "ERROR: Cannot determine log path. No vhost with 'SetEnv WPCONFIG_ENVNAME production' found in $SITES_ENABLED_DIR." >&2
    exit 1
fi

mkdir -p "$(dirname "$LOG_FILE")"
# The vhost log directory normally already exists. If it cannot be created, the
# append redirection at the end of this script fails before the group runs, so
# no certificate action is attempted without a log destination.

# --- Main run ----------------------------------------------------------------
# One timestamp and status for the whole block. overall_status starts ok and is
# promoted to warning/critical by the checks below; it is never demoted.
run_ts=$(date -Iseconds)
overall_status="ok"

# Everything the run produces is appended as a single log block. The append
# descriptor is opened before the group executes, so if the log is unwritable
# the block never runs and certbot is never invoked; this avoids unlogged
# certificate changes. Keeping all output inside the block also keeps cron mail
# quiet unless the script itself fails.
{
    echo "$SEPARATOR"
    echo "[$run_ts]"
    echo ""

    for cert_name in "${cert_names[@]}"; do

        # A live/ directory without a matching renewal/<name>.conf is orphaned;
        # certbot will never renew it, and it may hold an old expired certificate.
        # Skip silently: reporting it as a failure would make every run critical
        # because of data certbot itself no longer manages.
        [[ -f "/etc/letsencrypt/renewal/$cert_name.conf" ]] || continue

        # Whole days remaining. The subtraction truncates toward zero, so 0
        # already means "less than 24 hours left"; the status logic below treats
        # that as expired. If the PEM cannot be parsed, 9999 keeps the cert out
        # of the renewal and critical windows; chain validation still runs.
        expiry=$(_expiry_date "$cert_name")
        if [[ "$expiry" == "unknown" ]]; then
            days=9999
        else
            days=$(( ( $(date -d "$expiry" +%s) - $(date +%s) ) / 86400 ))
        fi

        chain_pem="/etc/letsencrypt/live/$cert_name/fullchain.pem"
        cert_pem="/etc/letsencrypt/live/$cert_name/cert.pem"
        # Verify the leaf, using fullchain.pem as the untrusted intermediate set.
        # openssl verify only verifies the first certificate in a file, so passing
        # fullchain.pem as the target cannot build the chain and fails (error 20).
        # This checks trust and validity dates, not the hostname; hostname
        # coverage is left to Apache and to certbot's own lineage checks.
        if [[ -f "$chain_pem" && -f "$cert_pem" ]] \
            && openssl verify -CAfile /etc/ssl/certs/ca-certificates.crt \
                 -untrusted "$chain_pem" "$cert_pem" &>/dev/null; then
            chain_valid="true"
        else
            chain_valid="false"
        fi

        # Informational: certbot's own renewal window is authoritative, so this
        # flag is reported but never used to decide whether to call certbot.
        renewal_due="no"
        (( days <= 30 )) && renewal_due="yes"

        # Status based on expiry and chain validity. Precedence matters: an
        # already-expired cert is "expired"; within the emergency window or with
        # a broken chain it is "critical"; otherwise ok. A cert already marked
        # critical is not downgraded by a later check.
        if   (( days <= 0 ));            then cert_status="expired";  overall_status="critical"
        elif (( days <= REISSUE_DAYS )); then cert_status="critical"; overall_status="critical"
        elif [[ "$chain_valid" == "false" ]]; then cert_status="critical"; overall_status="critical"
        else cert_status="ok"
        fi

        # --- Domains on this cert -------------------------------------------
        # Certbot's certificate inventory is the source of truth for the SAN
        # list. The value is a space-separated line; tr converts it to one domain
        # per line. If certbot fails or changes its output format, the array is
        # empty; the dry-run result below is still authoritative, and an
        # emergency reissue with no parsed domains falls into manual review.
        mapfile -t all_domains < <(
            $CERTBOT certificates --cert-name "$cert_name" 2>/dev/null \
                | grep -E '^\s+Domains:' \
                | head -1 \
                | sed 's/^\s*Domains:\s*//' \
                | tr ' ' '\n' \
                | grep -v '^$'
        )

        # --- Emit cert block header ------------------------------------------
        # These key=value fields are the stable interface consumed by the
        # security plugin; keep their order and spelling.
        echo "cert=$cert_name expires=$expiry days=$days renewal_due=$renewal_due chain_valid=$chain_valid"
        [[ ${#all_domains[@]} -gt 0 ]] && echo "  domains: ${all_domains[*]}"

        # --- Dry run ---------------------------------------------------------
        # Full ACME validation against the staging environment. It does not
        # modify the live certificate; a failure here indicates the real
        # renewal would fail too. Output is captured so failing domains can be
        # parsed and a diagnostic can be logged without flooding the log with
        # progress noise.
        dry_run_output=$($CERTBOT renew --dry-run --cert-name "$cert_name" --apache 2>&1)
        dry_run_exit=$?

        # Domains certbot identified as failing ACME validation (if any).
        # This depends on certbot's "Domain: <name>" diagnostic format and on
        # GNU grep's -P (PCRE) support; an unrecognised format leaves the array
        # empty and triggers the manual-review path rather than an unsafe
        # reissue.
        mapfile -t acme_bad_domains < <(
            echo "$dry_run_output" | grep -oP '(?<=Domain: )\S+'
        )

        if [[ $dry_run_exit -eq 0 ]]; then
            # ----------------------------------------------------------------
            # Dry run passed — run real renewal.
            # certbot will skip if the cert is not yet within its 30-day window.
            # Compare expiry dates before and after to detect whether a renewal
            # actually occurred. The comparison is by calendar date, which is
            # sufficient here because certbot either replaces the cert or
            # leaves it untouched.
            # ----------------------------------------------------------------
            echo "  dry_run=pass"

            expiry_before=$(_expiry_date "$cert_name")
            renew_output=$($CERTBOT renew --cert-name "$cert_name" --apache --quiet 2>&1)
            renew_exit=$?
            expiry_after=$(_expiry_date "$cert_name")

            if [[ $renew_exit -ne 0 ]]; then
                # A real renewal failure is serious even if the previously
                # issued cert is still deployed: it will expire unless the
                # cause is fixed.
                echo "  action=renewal_attempted"
                echo "  result=error"
                echo "  error: $(echo "$renew_output" | tail -5 | tr '\n' ' ')"
                cert_status="critical"
                overall_status="critical"
            elif [[ "$expiry_after" != "$expiry_before" ]]; then
                echo "  action=renewed"
                echo "  result=success new_expiry=$expiry_after"
            else
                # Exit 0 with an unchanged date means certbot considered the
                # cert outside its renewal window and did nothing. Not a failure.
                echo "  action=none"
            fi

        else
            # ----------------------------------------------------------------
            # Dry run failed — always log the failure.
            # Only attempt an emergency reissue (excluding failing domains)
            # when the cert is within REISSUE_DAYS of expiry.
            # ----------------------------------------------------------------
            echo "  dry_run=fail"
            [[ ${#acme_bad_domains[@]} -gt 0 ]] && echo "  failing_domains: ${acme_bad_domains[*]}"

            if (( days <= REISSUE_DAYS )); then
                # =============================================================
                # REISSUE WINDOW: reissue the cert, excluding failing domains.
                # The cert expires in a few days and the normal renewal path is
                # broken, so waiting for certbot's scheduled retry is no longer
                # safe. Keeping the validated names is better than letting all
                # of them expire.
                # =============================================================
                if [[ ${#acme_bad_domains[@]} -eq 0 ]]; then
                    # Dry run failed but no per-domain error was parsed
                    # (e.g. CAA record, rate limit, or a non-domain-specific error).
                    # Removing domains won't fix this; flag for manual review.
                    echo "  action=none"
                    echo "  reason=dry_run_failed_no_per_domain_error_manual_review_required"
                    cert_status="critical"
                    overall_status="critical"
                else
                    # Keep every domain certbot did not report as failing. The
                    # space-padded comparison treats the bad-domain list as a
                    # token set, so "example.com" does not match "www.example.com".
                    good_domains=()
                    for domain in "${all_domains[@]}"; do
                        [[ ! " ${acme_bad_domains[*]} " =~ " ${domain} " ]] \
                            && good_domains+=("$domain")
                    done

                    if [[ ${#good_domains[@]} -ge 1 ]]; then
                        # certonly with --cert-name targets the existing lineage
                        # and requests it with exactly the -d list, so the
                        # failing names are dropped from the certificate.
                        # --force-renewal is used only here: the cert is within
                        # days of expiry. --non-interactive guarantees cron never
                        # blocks waiting for a prompt.
                        d_flags=()
                        for domain in "${good_domains[@]}"; do d_flags+=(-d "$domain"); done

                        reissue_output=$($CERTBOT certonly \
                            --apache \
                            --cert-name "$cert_name" \
                            "${d_flags[@]}" \
                            --non-interactive \
                            --force-renewal \
                            2>&1)
                        reissue_exit=$?

                        echo "  action=reissue_without_failing_domains"
                        echo "  reissue_domains: ${good_domains[*]}"
                        if [[ $reissue_exit -eq 0 ]]; then
                            echo "  result=success new_expiry=$(_expiry_date "$cert_name")"
                        else
                            # The existing cert remains deployed; cert_status
                            # was set to critical above because the cert is
                            # inside the emergency window.
                            echo "  result=error"
                            echo "  error: $(echo "$reissue_output" | tail -5 | tr '\n' ' ')"
                            overall_status="critical"
                        fi
                    else
                        # Every domain on the cert is failing — cannot reissue with zero domains.
                        echo "  action=none"
                        echo "  reason=all_domains_failing_manual_intervention_required"
                        cert_status="critical"
                        overall_status="critical"
                    fi
                fi

            else
                # =============================================================
                # Outside the reissue window — log the failure and move on.
                # The dry_run=fail and failing_domains fields are sufficient for
                # the security plugin and admins to act on. Making no change is
                # deliberate: forcing a reissue now would not fix the underlying
                # ACME problem and would consume rate limit before the cert is
                # actually due.
                # =============================================================
                echo "  action=none"
                [[ "$cert_status" == "ok" ]] && cert_status="warning"
                [[ "$overall_status" == "ok" ]] && overall_status="warning"
            fi
        fi

        # Final resolved status for this cert
        echo "  status=$cert_status"
        echo ""
    done

    # Close the block with a run-level summary. run_status is the field the
    # security plugin reads; the script's exit status still only reflects
    # whether this block could be written.
    echo "run_status=$overall_status"
    echo "[$( date -Iseconds )] END"
    echo "$SEPARATOR"
    echo ""

} >> "$LOG_FILE"
