# BEGIN lyquix security settings
# =============================================================================
# Global Apache hardening settings
# =============================================================================
# Rendered by lamp-ubuntu24.sh and inserted into /etc/apache2/apache2.conf after
# the stock "#</Directory>" anchor. The BEGIN/END markers let a rerun delete the
# previous copy before inserting the current template, so the settings never
# accumulate. These are server-wide defaults; per-site headers and access rules
# live in the <Directory /srv/www/> template.
# =============================================================================

# Disable the TRACE method: it can echo request headers back to a client and is
# not needed by WordPress.
TraceEnable off

# TLS 1.2 and 1.3 only, with AEAD/forward-secret suites. SSLHonorCipherOrder is
# off so the client picks from this list (modern clients prefer the strongest
# suite), and session tickets are disabled to avoid a separate ticket key that
# must be protected and rotated.
SSLProtocol -all +TLSv1.2 +TLSv1.3
SSLCipherSuite ECDHE-ECDSA-AES128-GCM-SHA256:ECDHE-RSA-AES128-GCM-SHA256:ECDHE-ECDSA-AES256-GCM-SHA384:ECDHE-RSA-AES256-GCM-SHA384:ECDHE-ECDSA-CHACHA20-POLY1305:ECDHE-RSA-CHACHA20-POLY1305:DHE-RSA-AES128-GCM-SHA256:DHE-RSA-AES256-GCM-SHA384
SSLHonorCipherOrder off
SSLSessionTickets off

# Bound slow or oversized requests before they occupy a worker indefinitely:
# header/body read time, total body size (64 MB, matching PHP), and the number
# and size of request fields/lines.
RequestReadTimeout header=20-40,MinRate=500 body=20,MinRate=500
LimitRequestBody 67108864
LimitRequestFields 100
LimitRequestFieldSize 8190
LimitRequestLine 8190

# Do not advertise the Apache version or detailed server signature.
ServerSignature Off
ServerTokens Prod

# END lyquix security settings
