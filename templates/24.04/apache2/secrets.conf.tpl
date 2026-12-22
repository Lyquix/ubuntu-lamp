# Version: 6.0.0
# =============================================================================
# Apache environment for the Lyquix WordPress secrets
# =============================================================================
# Rendered from this template into the combined /etc/apache2/conf-available/lyquix.conf
# (0600 root:root), then enabled with a2enconf and read from there by
# site-setup.sh and secrets-update.sh. Keeping the material in the root-only
# managed conf file means it is not copied into apache2.conf or other
# world-readable configuration files.
#
# SetEnv makes these values available to PHP as environment variables, i.e.
# getenv() in wp-secrets.php and deploy-config.php, not as constants or files
# in the web tree. They are encryption material: do not log them, commit them,
# or place them in a virtual host that is readable by non-root users.
#
# ENC_KEY is 64 hex characters (32 bytes) for AES-256-CBC. ENC_IV is the
# 32-hex-character fixed initialization vector kept only for decrypting values
# written by older setups (legacy format: base64 ciphertext without an IV
# prefix). New values carry their own random IV and do not use ENC_IV.
#
# The installer generates a fresh key/IV for each fresh install. Values encrypted
# with a different key cannot be decrypted with this one.
#
# Placeholders: ENC_KEY and ENC_IV are supplied by the installer.
SetEnv WPCONFIG_ENCKEY {{ENC_KEY}}
SetEnv WPCONFIG_ENCIV {{ENC_IV}}
