<?php
// Version: 6.0.0
/**
 * wp-cli-bootstrap.php - put the WP-CLI encryption material into the environment.
 *
 * PURPOSE
 *   WP-CLI loads this file through /var/www/.wp-cli/config.yml before it
 *   bootstraps WordPress. The bootstrap publishes WPCONFIG_ENCKEY and
 *   WPCONFIG_ENCIV (and any other keys in the file) so that wp-config.php and
 *   wp-secrets.php can decrypt the generated secrets. Without this step a
 *   WP-CLI command would see only the site's encrypted values and no key.
 *
 * WHO RUNS IT / INSTALLED PATH
 *   Installed as /usr/local/lib/lyquix/wp/wp-cli-bootstrap.php (root:root
 *   0644). It must be readable by www-data because WP-CLI runs as that user;
 *   it is not an executable and is never called directly. lamp-ubuntu.sh
 *   writes the config.yml "require:" entry that loads it for every invocation.
 *
 * INPUTS
 *   WPCLI_ENV_FILE, or /etc/lyquix/wpcli.env when the variable is unset. The
 *   installer writes that file as a root:www-data 0640 ini file containing
 *   WPCONFIG_ENCKEY and WPCONFIG_ENCIV (and legacy key material).
 *
 * OUTPUTS / SIDE EFFECTS
 *   No output and no files are written. The only effect is putenv() for this
 *   process and the commands it starts.
 *
 * SECURITY RATIONALE
 *   - A missing or unreadable file is ignored here instead of aborting WP-CLI:
 *     WordPress then reports its own "key is not set" error, which is clearer
 *     than a fatal error from a bootstrap file.
 *   - An environment variable that is already set wins over the file. An
 *     operator or a wrapper can override a value explicitly, and loading the
 *     file can never silently replace a value that was deliberately exported.
 *   - The values are secrets: nothing is printed, logged or copied into a site
 *     directory. Only the root-owned env file (and the Apache SetEnv equivalent)
 *     contains them.
 *
 * RELATED FILES
 *   templates/24.04/public_html/wp-secrets.php.tpl (consumes WPCONFIG_ENCKEY/WPCONFIG_ENCIV),
 *   scripts/sbin/24.04/secrets-update.sh (rewrites the env file on key rotation),
 *   scripts/lib/24.04/setup/main.sh and scripts/lib/24.04/migrate/target.sh (write the WP-CLI config.yml).
 */

// --- Locate and load the encryption environment ------------------------------
// The installer owns the default path. The environment override exists so tests
// and alternate layouts can point at another file without editing this script.
$envFile = getenv('WPCLI_ENV_FILE') ?: '/etc/lyquix/wpcli.env';

// Only a readable file is parsed. A missing file must not stop WP-CLI: every
// command that does not need secrets (plugin list, help, ...) should still work,
// and secret-dependent commands will report the real configuration error.
if (is_readable($envFile)) {
	// parse_ini_file reads the installer's simple KEY=value form without
	// executing PHP, so a compromised env file cannot run code in this process.
	foreach (parse_ini_file($envFile) as $k => $v) {
		// Explicit environment variables take precedence over the file. This is
		// also what makes a one-off `WPCONFIG_ENCKEY=... wp ...` override work.
		if (getenv($k) === false) putenv("$k=$v");
	}
}
