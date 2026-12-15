"""Fast O(log M) dual-stack (IPv4 + IPv6) CIDR lookup index using sorted intervals and bisect.

Supports arbitrary-precision Python integers for both 32-bit IPv4 and 128-bit IPv6 networks,
eliminating the IPv6 blind spot while reducing 22k+ CIDR lookups from O(N*M) to ~15 ops/IP.
"""

from __future__ import annotations

import bisect
import ipaddress
from collections.abc import Iterable


def ip_to_version_and_int(ip_str: str | None) -> tuple[int, int] | None:
    if not ip_str:
        return None
    try:
        ip = ipaddress.ip_address(ip_str.strip())
        return ip.version, int(ip)
    except ValueError:
        return None


def ipv4_to_int(ip_str: str | None) -> int | None:
    parsed = ip_to_version_and_int(ip_str)
    if parsed and parsed[0] == 4:
        return parsed[1]
    return None


class _SingleVersionIndex:
    """Sorted interval tree (prefix-max array + bisect_right) for a single IP version."""

    def __init__(self, intervals: Iterable[tuple[int, int, str]]) -> None:
        sorted_items = sorted(intervals, key=lambda x: (x[0], -x[1]))
        self._starts: list[int] = [x[0] for x in sorted_items]
        self._ends: list[int] = [x[1] for x in sorted_items]
        self._sources: list[str] = [x[2] for x in sorted_items]
        self._prefix_max_end: list[int] = []
        running_max = -1
        for end in self._ends:
            if end > running_max:
                running_max = end
            self._prefix_max_end.append(running_max)

    def __len__(self) -> int:
        return len(self._starts)

    def lookup_int(self, ip_int: int) -> set[str]:
        if not self._starts:
            return set()
        idx = bisect.bisect_right(self._starts, ip_int) - 1
        matches: set[str] = set()
        while idx >= 0 and self._prefix_max_end[idx] >= ip_int:
            if self._ends[idx] >= ip_int:
                matches.add(self._sources[idx])
            idx -= 1
        return matches


class CIDRIndex:
    """Dual-stack (IPv4 + IPv6) O(log M) Threat Intel CIDR lookup index."""

    def __init__(
        self,
        ipv4_intervals: Iterable[tuple[int, int, str]] = (),
        ipv6_intervals: Iterable[tuple[int, int, str]] = (),
    ) -> None:
        self._v4 = _SingleVersionIndex(ipv4_intervals)
        self._v6 = _SingleVersionIndex(ipv6_intervals)

    def __len__(self) -> int:
        return len(self._v4) + len(self._v6)

    def lookup(self, ip_str: str | None) -> set[str]:
        parsed = ip_to_version_and_int(ip_str)
        if parsed is None:
            return set()
        version, ip_int = parsed
        return self._v4.lookup_int(ip_int) if version == 4 else self._v6.lookup_int(ip_int)

    @classmethod
    def from_cidrs(cls, items: Iterable[tuple[str, str]]) -> CIDRIndex:
        """Build dual-stack index from `(cidr_str, source)` tuples."""
        v4: list[tuple[int, int, str]] = []
        v6: list[tuple[int, int, str]] = []
        for cidr_str, source in items:
            try:
                net = ipaddress.ip_network(cidr_str.strip(), strict=False)
            except ValueError:
                continue
            entry = (int(net.network_address), int(net.broadcast_address), source)
            if net.version == 4:
                v4.append(entry)
            else:
                v6.append(entry)
        return cls(ipv4_intervals=v4, ipv6_intervals=v6)

    @classmethod
    def from_dataframe(cls, df) -> CIDRIndex:
        if df is None or df.empty:
            return cls()
        if "cidr" in df.columns:
            return cls.from_cidrs(zip(df["cidr"].astype(str).tolist(), df["source"].astype(str).tolist()))
        return cls(
            ipv4_intervals=zip(df["ip_start_int"].tolist(), df["ip_end_int"].tolist(), df["source"].tolist())
        )
