"""Anti-Auto-DoS IP safety guard-rail (IPv4 + IPv6) for SOAR containment actions.

Blocks `managed_challenge` against:
- RFC1918 private IPv4 (`10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`)
- Tailscale / Carrier-Grade NAT (`100.64.0.0/10`)
- Loopback (`127.0.0.0/8`, `::1`), unspecified (`0.0.0.0/8`, `::`), multicast, reserved
- Link-local IPv4 (`169.254.0.0/16`) and IPv6 (`fe80::/10`)
- IPv6 Unique Local Addresses (`fc00::/7`, including Tailscale IPv6 `fd7a:115c:a1e0::/48`)
- IPv4-mapped IPv6 addresses (`::ffff:0:0/96`) wrapping any blocked IPv4
- Explicit operator-configured `protected_ips` / CIDRs (`SECOPS_PROTECTED_IPS`).

Note: RFC 5737 (`192.0.2.0/24`, `198.51.100.0/24`, `203.0.113.0/24`) and RFC 3849
(`2001:db8::/32`) documentation blocks are intentionally treated as simulated external
unicast addresses so offline demos and OpSec-compliant tests can exercise the guard-rail
without embedding real public IPs.
"""

from __future__ import annotations

import ipaddress
from collections.abc import Iterable

BLOCKED_IPV4_NETWORKS = (
    ipaddress.ip_network("0.0.0.0/8"),       # Unspecified / "this" network
    ipaddress.ip_network("10.0.0.0/8"),      # RFC 1918 private
    ipaddress.ip_network("100.64.0.0/10"),   # RFC 6598 CGNAT / Tailscale
    ipaddress.ip_network("127.0.0.0/8"),     # RFC 1122 loopback
    ipaddress.ip_network("169.254.0.0/16"),  # RFC 3927 link-local
    ipaddress.ip_network("172.16.0.0/12"),   # RFC 1918 private
    ipaddress.ip_network("192.168.0.0/16"),  # RFC 1918 private
    ipaddress.ip_network("224.0.0.0/4"),     # Multicast
    ipaddress.ip_network("240.0.0.0/4"),     # Reserved / broadcast
)

BLOCKED_IPV6_NETWORKS = (
    ipaddress.ip_network("::/128"),          # Unspecified
    ipaddress.ip_network("::1/128"),         # Loopback
    ipaddress.ip_network("fc00::/7"),        # RFC 4193 Unique Local Address (ULA / Tailscale v6)
    ipaddress.ip_network("fe80::/10"),       # RFC 4291 Link-Local
    ipaddress.ip_network("ff00::/8"),        # Multicast
)


def is_infra_allowlisted(ip_str: str | None, protected_entries: Iterable[str] = ()) -> bool:
    """Return True for internal/VPN/protected IPs that must not generate detection alerts."""
    if not ip_str or not str(ip_str).strip():
        return False
    try:
        ipaddress.ip_address(str(ip_str).strip())
    except ValueError:
        return False
    return not is_ip_safe_to_challenge(ip_str, protected_entries)


def is_ip_safe_to_challenge(ip_str: str | None, protected_entries: Iterable[str] = ()) -> bool:
    """Return True ONLY if `ip_str` is a valid unicast IP outside internal/VPN and protected IPs/CIDRs."""
    if not ip_str or not str(ip_str).strip():
        return False
    try:
        addr = ipaddress.ip_address(str(ip_str).strip())
    except ValueError:
        return False

    # Unwrap IPv4-mapped IPv6 (e.g. ::ffff:10.0.0.1 or ::ffff:100.64.0.1)
    if isinstance(addr, ipaddress.IPv6Address) and addr.ipv4_mapped is not None:
        addr = addr.ipv4_mapped

    if isinstance(addr, ipaddress.IPv4Address):
        if any(addr in net for net in BLOCKED_IPV4_NETWORKS):
            return False
    else:
        if any(addr in net for net in BLOCKED_IPV6_NETWORKS):
            return False

    for raw_entry in protected_entries:
        item = str(raw_entry).strip()
        if not item:
            continue
        try:
            if "/" in item:
                net = ipaddress.ip_network(item, strict=False)
                if addr.version == net.version and addr in net:
                    return False
            else:
                prot_ip = ipaddress.ip_address(item)
                if isinstance(prot_ip, ipaddress.IPv6Address) and prot_ip.ipv4_mapped is not None:
                    prot_ip = prot_ip.ipv4_mapped
                if addr == prot_ip:
                    return False
        except ValueError:
            continue

    return True
