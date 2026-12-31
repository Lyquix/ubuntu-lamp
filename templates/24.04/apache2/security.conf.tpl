# Version: 6.0.0
# =============================================================================
# Global Apache hardening settings
# =============================================================================
# Rendered by lamp-ubuntu.sh into the combined /etc/apache2/conf-available/lyquix.conf
# and enabled with a2enconf lyquix. Apache loads conf-enabled after mods-enabled,
# so these are server-wide overrides without editing apache2.conf. Per-site headers
# and access rules come from the directory template in the same file.
# =============================================================================

# Disable the TRACE method: it can echo request headers back to a client and is
# not needed by WordPress.
TraceEnable off

# Bound idle keep-alive connections and give slow requests a shorter timeout.
MaxKeepAliveRequests 200
KeepAliveTimeout 5
Timeout 60

# TLS 1.2 and 1.3 only, with AEAD/forward-secret suites. SSLHonorCipherOrder is
# off so the client picks from this list (modern clients prefer the strongest
# suite), and session tickets are disabled to avoid a separate ticket key that
# must be protected and rotated.
SSLProtocol -all +TLSv1.2 +TLSv1.3
SSLCipherSuite ECDHE-ECDSA-AES128-GCM-SHA256:ECDHE-RSA-AES128-GCM-SHA256:ECDHE-ECDSA-AES256-GCM-SHA384:ECDHE-RSA-AES256-GCM-SHA384:ECDHE-ECDSA-CHACHA20-POLY1305:ECDHE-RSA-CHACHA20-POLY1305:DHE-RSA-AES128-GCM-SHA256:DHE-RSA-AES256-GCM-SHA384
SSLHonorCipherOrder off
SSLSessionTickets off
# Ubuntu 26.04 links mod_ssl to OpenSSL 3.5, which supports hybrid post-quantum key exchange. 24.04 links OpenSSL
# 3.0 and rejects the group name, so the installer renders this line only on 26.04.
{{PQ_TLS_GROUPS}}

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

# Optional reverse-proxy / CDN / WAF client-IP restoration. The module is loaded on every server and is inert
# until RemoteIPHeader is configured in the optional file below. Always pair RemoteIPHeader with the provider's
# RemoteIPTrustedProxy CIDRs; see README.md and docs/remoteip.md for setup details, provider headers and official
# IP-range sources. Do not set RemoteIPHeader without trusted proxy ranges.
<IfModule mod_remoteip.c>
	IncludeOptional /etc/apache2/custom.d/remoteip-trusted-proxies.conf
</IfModule>
