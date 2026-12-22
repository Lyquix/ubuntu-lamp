# Version: 6.0.0
# =============================================================================
# Root crontab jobs for the Lyquix LAMP server
# =============================================================================
# Rendered by lamp-ubuntu.sh into a root-only temporary file, then installed
# as one marked block by crontab_install_block. The installer replaces the
# block on every run, so edit this template rather than the root crontab.
#
# PATH is explicit because cron starts jobs with a minimal environment and the
# maintenance commands live in /usr/local/sbin. Each job uses an absolute path
# where possible so a future PATH change cannot select a different binary.
#
# The *_JOB placeholders are complete cron entries (heading comment plus
# job) chosen by the installer from the selected features: WP-Cron only with
# WordPress, MySQL restart only with a local MySQL server.
# =============================================================================
PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin

{{WP_CRON_JOB}}

{{BACKUP_JOB}}

{{BAD_BOT_JOB}}

{{CERTBOT_JOB}}

# Sundays 03:00 - restart Apache (and MySQL when it runs on this server)
0 3 * * 0 service apache2 restart
{{MYSQL_RESTART_JOB}}

# Sundays 03:15 - update and upgrade the OS
15 3 * * 0 apt-get update && apt-get -y upgrade

# First day of the month 03:30 - restart the server
30 3 1 * * /sbin/shutdown -r now
