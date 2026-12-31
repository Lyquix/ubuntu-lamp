# Reverse-proxy client IPs

Version: 6.0.0

`mod_remoteip` is enabled on every server, but no proxy header or trusted range is configured by default. This keeps
the module inert unless the server is behind a CDN, WAF or reverse proxy that needs the original visitor address.
Configure it in the optional file:

```apache
/etc/apache2/custom.d/remoteip-trusted-proxies.conf
```

The rendered Apache configuration includes that file through `IncludeOptional` inside an `<IfModule
mod_remoteip.c>` block. Create it as a root-owned regular file (`0644` is sufficient; it contains no secrets) and
reload Apache after editing it.

## Required configuration

For header-based deployments, always set both the provider's client-IP header and its trusted proxy ranges:

```apache
# /etc/apache2/custom.d/remoteip-trusted-proxies.conf
RemoteIPHeader CF-Connecting-IP

# Replace these examples with the provider's current published IP ranges.
RemoteIPTrustedProxy 173.245.48.0/20
RemoteIPTrustedProxy 2400:cb00::/32
```

- `RemoteIPHeader` names the header carrying the client IP. `mod_remoteip` accepts only **one** header value at
  server scope; a later `RemoteIPHeader` replaces an earlier one.
- `RemoteIPTrustedProxy` lists the provider's origin-facing/egress IPs or CIDRs; it may be repeated for every range.
  Only peers in this list are allowed to supply the header. If `RemoteIPHeader` is set without trusted proxy
  ranges, `mod_remoteip` trusts any peer that can send that header, which allows clients to spoof their IP.
- Use `RemoteIPInternalProxy` for proxies or load balancers on loopback/private/intranet addresses. It trusts
  private addresses in the forwarded chain; `RemoteIPTrustedProxy` is for publicly routable proxy egress addresses
  and does not accept private addresses as the client IP.
- Apache processes comma-separated entries in the header from right to left and stops at the first address that is
  not trusted. Every proxy hop in the chain (and the direct TCP peer) must be in one of the proxy lists, or the
  visitor IP will not be restored correctly.
- For a provider that publishes separate edge and origin-facing ranges, trust the **origin-facing** ranges (the
  addresses your server sees as the direct connection), not the edge addresses visitors connect to.

## Multiple providers or mixed headers

Only one `RemoteIPHeader` can be active per scope. If different sites on the same server use providers with different
headers (for example Cloudflare on one vhost and CloudFront on another), put `RemoteIPHeader` and the provider's
`RemoteIPTrustedProxy` lines inside that site's `<VirtualHost>` block instead of the global include. In Apache 2.4,
vhost-level values override the server-level list. If all sites use the same header, keep one `RemoteIPHeader` in
the global file and list every provider's ranges with `RemoteIPTrustedProxy`.

## Own proxies and load balancers

Use the header the proxy closest to Apache actually sets, and trust the addresses from which that proxy connects.
If you control the proxy, configure it to set or append the client address from the real TCP peer, and do not pass
through a client-supplied forwarding header unchanged.

### Reverse proxy on the same host

For nginx, HAProxy, Caddy or Apache acting as a local reverse proxy, the connection to Apache comes from loopback:

```apache
# /etc/apache2/custom.d/remoteip-trusted-proxies.conf
RemoteIPHeader X-Forwarded-For
RemoteIPInternalProxy 127.0.0.1
RemoteIPInternalProxy ::1
```

Use `RemoteIPHeader X-Real-IP` if the local proxy sends that header instead. For a proxy on another host in a private
network, add its private address or subnet (`RemoteIPInternalProxy 10.0.1.0/24`). For a publicly routable proxy,
use `RemoteIPTrustedProxy` with its egress IPs or CIDRs.

### Load balancers

- **Layer 7 / HTTP(S) load balancer:** Use the header it adds (`X-Forwarded-For` for AWS ALB, cloud HTTP load
  balancers and most ingress controllers). Trust the load balancer nodes' addresses. Managed load balancers may have
  changing node IPs; scope `RemoteIPInternalProxy` or `RemoteIPTrustedProxy` to the load balancer's subnets or
  address pool, not a broad region or `0.0.0.0/0`.
- **Layer 4 / TCP load balancer that preserves the client source IP:** Apache already sees the real visitor
  address; do not enable `mod_remoteip` for that traffic.
- **Layer 4 load balancer with PROXY protocol:** Apache 2.4.31+ can read the PROXY protocol header with
  `RemoteIPProxyProtocol On` (no `RemoteIPHeader` is needed). Configure it on the affected listener/virtual host and
  restrict the listener to the load balancer: anyone able to connect directly could send a forged PROXY header.
  `RemoteIPProxyProtocolExceptions` lets listed hosts (for example local health checks) connect without PROXY
  protocol. The setting is connection-based per listener IP and port, so enabling it for one name-based virtual host
  on a port applies to all virtual hosts on that port.

For example, an internal load balancer using PROXY protocol for one site:

```apache
<VirtualHost *:443>
    ServerName example.com
    RemoteIPProxyProtocol On
    RemoteIPProxyProtocolExceptions 127.0.0.1
    # ...
</VirtualHost>
```

If a layer 4 load balancer SNATs connections and neither preserves the source address nor sends a forwarding header
or PROXY protocol, Apache cannot recover the original client IP. Enable source preservation, PROXY protocol or an
HTTP forwarding header on the load balancer.

### CDN, own proxy and Apache

For a chain such as Cloudflare -> nginx/HAProxy -> Apache, trust every hop in the path: the CDN's origin-facing
public ranges with `RemoteIPTrustedProxy` and the local/private proxy with `RemoteIPInternalProxy`.

```apache
RemoteIPHeader X-Forwarded-For
RemoteIPTrustedProxy 173.245.48.0/20
RemoteIPTrustedProxy 2400:cb00::/32
RemoteIPInternalProxy 127.0.0.1
RemoteIPInternalProxy 10.0.1.0/24
```

Use `RemoteIPHeader CF-Connecting-IP` instead if the local proxy forwards Cloudflare's header after validating that
the request came from Cloudflare. Do not trust `CF-Connecting-IP` from arbitrary clients or from a local proxy that
blindly passes a client-supplied value: restrict the origin to the CDN, or have the local proxy overwrite the header
from a validated source.

## Common CDN/WAF providers

Headers and IP-range sources can change; verify the provider's current documentation when configuring a server.
For providers not listed here, use their official client-IP header and origin/egress IP range documentation.

| Provider | Client IP header(s) | Official IP ranges |
| --- | --- | --- |
| Cloudflare | `CF-Connecting-IP` (also sends `X-Forwarded-For`) | https://www.cloudflare.com/ips/ or https://api.cloudflare.com/client/v4/ips |
| AWS CloudFront | `X-Forwarded-For` | https://ip-ranges.amazonaws.com/ip-ranges.json — filter service `CLOUDFRONT_ORIGIN_FACING` |
| Fastly | `Fastly-Client-IP` or `X-Forwarded-For` | https://api.fastly.com/public-ip-list |
| Akamai | `True-Client-IP` or `X-Forwarded-For` | Akamai Origin IP ACL documentation |
| Azure Front Door / Azure CDN | `X-Azure-ClientIP` or `X-Forwarded-For` | Microsoft Azure IP Ranges and Service Tags JSON |
| Google Cloud CDN / Cloud Load Balancing / Cloud Armor | `X-Forwarded-For` | https://www.gstatic.com/ipranges/cloud.json and https://www.gstatic.com/ipranges/goog.json |
| Imperva Cloud WAF | `Incap-Client-IP` or `X-Forwarded-For` | Imperva Cloud WAF published IP ranges |
| Sucuri Firewall | `X-Sucuri-ClientIP` or `X-Forwarded-For` | https://kb.sucuri.net/firewall/whitelist/sucuri-firewall-ip-addresses |
| Bunny.net / BunnyCDN | `X-Forwarded-For` | Bunny.net published IP ranges / API |
| Vercel | `X-Forwarded-For` or `X-Real-IP` | Vercel published IP ranges / documentation |
| Netlify | `X-Nf-Client-Connection-IP` or `X-Forwarded-For` | Netlify published IP ranges / documentation |
| KeyCDN | `X-Forwarded-For` | KeyCDN published IP ranges |
| CDN77 | `X-Forwarded-For` | CDN77 published IP ranges |
| Gcore | `X-Forwarded-For` | Gcore published IP ranges |
| Alibaba Cloud CDN / WAF | `X-Forwarded-For` (also `Ali-CDN-Real-IP` on some products) | Alibaba Cloud published IP ranges / WAF docs |
| Tencent Cloud CDN / WAF | `X-Forwarded-For` | Tencent Cloud published IP ranges / WAF docs |
| Huawei Cloud CDN / WAF | `X-Forwarded-For` | Huawei Cloud published IP ranges / WAF docs |
| F5 Distributed Cloud WAF | `X-Forwarded-For` | F5 published IP ranges / docs |
| Radware Cloud WAF | `X-Forwarded-For` | Radware published IP ranges / docs |
| Fortinet FortiWeb Cloud | `X-Forwarded-For` | Fortinet published IP ranges / docs |
| Barracuda CloudGen WAF | `X-Forwarded-For` | Barracuda published IP ranges / docs |
| Wallarm | `X-Forwarded-For` | Wallarm published IP ranges / docs |

Some WAF products do not proxy traffic themselves: AWS WAF and Shield on CloudFront/ALB/API Gateway, Azure WAF on
Application Gateway, Google Cloud Armor on Cloud Load Balancing, and on-host ModSecurity/Coraza. Trust the fronting
proxy or load balancer in those cases, not the WAF product name.

## Account-specific, dedicated and private endpoints

The provider table lists shared ranges used by standard CDN/WAF plans. Not every provider offers account-specific
addresses; most standard plans only use those shared published ranges. Some providers expose dedicated addresses or
private connectivity, typically on higher plans or as an add-on:

- **Dedicated egress / static origin IPs:** Some providers assign dedicated IPs that the origin sees instead of shared
  ranges. For example, Cloudflare Dedicated CDN Egress IPs (formerly Aegis, Enterprise) uses leased IPs or BYOIP
  prefixes; leased addresses are shown in the Cloudflare dashboard under Address space > Leased IPs. If both shared and
  dedicated egress are in use, trust both; otherwise trust the assigned addresses. Availability, addresses and how
  they are exposed (dashboard, API or account team) vary by provider and plan.
- **Managed prefix lists / service tags:** AWS CloudFront origin-facing managed prefix lists, Azure service tags and
  similar mechanisms update firewall or security-group rules automatically, but Apache cannot reference them
  directly. Export the current CIDRs into `remoteip-trusted-proxies.conf` and update it when the list changes.
  Private-origin features do not always change the address Apache sees; for example, CloudFront VPC origins can still
  present CloudFront's origin-facing public addresses to the origin, so trust the actual source addresses of the path
  in use.
- **Tunnels and private connectivity:** A local tunnel connector (for example `cloudflared` for Cloudflare Tunnel) or
  a private load balancer connects to Apache from loopback or a private subnet. Trust that local/private address with
  `RemoteIPInternalProxy`, keep the provider header (`CF-Connecting-IP` or `X-Forwarded-For`) and make sure the origin
  port is reachable only through the connector/load balancer so clients cannot bypass it and spoof the header.

Check the provider's dashboard and documentation for your account and plan to determine whether the origin sees shared
ranges, account-specific addresses or a local/private endpoint. If the provider exposes an account-specific list, use
the addresses that actually reach your origin rather than assuming the global shared list applies.
