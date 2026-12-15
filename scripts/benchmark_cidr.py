"""Reproducible benchmark: Linear O(N*M) vs. Bisect CIDRIndex O(N log M).

Simulates FireHOL-scale Threat Intel (22,500 CIDRs) matched against 5,000 unique IPs.

Usage:
    python scripts/benchmark_cidr.py
"""

from __future__ import annotations

import ipaddress
import random
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from secops_lakehouse.detection.cidr_index import CIDRIndex, ipv4_to_int  # noqa: E402


def main() -> None:
    random.seed(42)
    n_cidrs = 22_500
    n_ips = 5_000

    # Generate 22,500 synthetic /24 CIDRs
    intervals: list[tuple[int, int, str]] = []
    for i in range(n_cidrs):
        base = (10 << 24) + (i << 8)
        intervals.append((base, base + 255, "firehol_bench"))

    # Generate 5,000 test IPv4s (mix of hits and misses)
    test_ips: list[str] = []
    for _ in range(n_ips):
        if random.random() < 0.15:
            pick = random.randint(0, n_cidrs - 1)
            ip_int = (10 << 24) + (pick << 8) + random.randint(1, 254)
        else:
            ip_int = (198 << 24) + random.randint(1, 10_000_000)
        test_ips.append(str(ipaddress.IPv4Address(ip_int)))

    # 1. Linear scan O(N * M)
    t0 = time.perf_counter()
    linear_hits = 0
    for ip_str in test_ips:
        val = ipv4_to_int(ip_str)
        for s, e, _ in intervals:
            if s <= val <= e:
                linear_hits += 1
                break
    t_linear = time.perf_counter() - t0

    # 2. Bisect CIDRIndex O(M log M + N log M)
    t1 = time.perf_counter()
    idx = CIDRIndex(ipv4_intervals=intervals)
    t_build = time.perf_counter() - t1

    t2 = time.perf_counter()
    bisect_hits = sum(1 for ip_str in test_ips if idx.lookup(ip_str))
    t_bisect = time.perf_counter() - t2

    assert linear_hits == bisect_hits, f"Mismatch: {linear_hits} != {bisect_hits}"
    speedup = t_linear / t_bisect if t_bisect > 0 else float("inf")

    print(f"Benchmark ({n_cidrs:,} CIDRs x {n_ips:,} IPs | hits={bisect_hits:,})")
    print(f"  Linear O(N*M):       {t_linear * 1000:8.2f} ms")
    print(f"  Bisect build:        {t_build * 1000:8.2f} ms")
    print(f"  Bisect O(N log M):   {t_bisect * 1000:8.2f} ms")
    print(f"  Lookup Speedup:      {speedup:8.1f}x faster")


if __name__ == "__main__":
    main()
