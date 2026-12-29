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

# Restore the original visitor address from reverse proxies. The module is harmless when no proxy is present:
# a peer that is not listed as trusted cannot override REMOTE_ADDR with a client-supplied header. Cloudflare's
# published ranges are trusted by default; other reverse proxies can add their CIDRs in the optional file below.
<IfModule mod_remoteip.c>
	RemoteIPHeader X-Forwarded-For
	RemoteIPTrustedProxy 173.245.48.0/20
	RemoteIPTrustedProxy 103.21.244.0/22
	RemoteIPTrustedProxy 103.22.200.0/22
	RemoteIPTrustedProxy 103.31.4.0/22
	RemoteIPTrustedProxy 141.101.64.0/18
	RemoteIPTrustedProxy 108.162.192.0/18
	RemoteIPTrustedProxy 190.93.240.0/20
	RemoteIPTrustedProxy 188.114.96.0/20
	RemoteIPTrustedProxy 197.234.240.0/22
	RemoteIPTrustedProxy 198.41.128.0/17
	RemoteIPTrustedProxy 162.158.0.0/15
	RemoteIPTrustedProxy 104.16.0.0/13
	RemoteIPTrustedProxy 104.24.0.0/14
	RemoteIPTrustedProxy 172.64.0.0/13
	RemoteIPTrustedProxy 131.0.72.0/22
	RemoteIPTrustedProxy 2400:cb00::/32
	RemoteIPTrustedProxy 2606:4700::/32
	RemoteIPTrustedProxy 2803:f800::/32
	RemoteIPTrustedProxy 2405:b500::/32
	RemoteIPTrustedProxy 2405:8100::/32
	RemoteIPTrustedProxy 2a06:98c0::/29
	RemoteIPTrustedProxy 2c0f:f248::/32
	IncludeOptional /etc/apache2/custom.d/remoteip-trusted-proxies.conf
</IfModule>
