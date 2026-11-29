"""How many attackers per arm a real Bantime run needs (the README's "What it takes" table).

Two-proportion sample size, two-sided, normal approximation. This is a planning estimate only:
Flagsmith's own inference is Bayesian and is what the results report.

    python scripts/power.py                      # the README table
    python scripts/power.py --baseline 0.4 --drop 0.08

alpha defaults to 0.025 because two treatments (ban_24h, tarpit) are each compared with one
control (ban_10m), a Bonferroni split of 0.05.
"""

from __future__ import annotations

import argparse
from math import ceil, sqrt
from statistics import NormalDist


def n_per_arm(baseline: float, drop: float, alpha: float = 0.025, power: float = 0.8) -> int:
    """Attackers per arm to detect `returned` falling from `baseline` to `baseline - drop`."""
    if not 0 < drop < baseline < 1:
        raise ValueError("need 0 < drop < baseline < 1")
    treated = baseline - drop
    pooled = (baseline + treated) / 2
    z_alpha = NormalDist().inv_cdf(1 - alpha / 2)
    z_power = NormalDist().inv_cdf(power)
    num = (z_alpha * sqrt(2 * pooled * (1 - pooled))
           + z_power * sqrt(baseline * (1 - baseline) + treated * (1 - treated)))
    return ceil(num ** 2 / drop ** 2)


def smallest_drop(n: int, baseline: float, alpha: float = 0.025, power: float = 0.8) -> float:
    """Smallest drop (whole percentage points) that `n` attackers per arm can detect."""
    for points in range(1, int(baseline * 100)):
        if n_per_arm(baseline, points / 100, alpha, power) <= n:
            return points / 100
    return baseline


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--baseline", type=float, help="share returning under ban_10m, e.g. 0.65")
    ap.add_argument("--drop", type=float, help="absolute drop to detect, e.g. 0.10")
    ap.add_argument("--alpha", type=float, default=0.025)
    ap.add_argument("--power", type=float, default=0.8)
    a = ap.parse_args()
    if a.baseline is not None and a.drop is not None:
        n = n_per_arm(a.baseline, a.drop, a.alpha, a.power)
        print(f"{n} attackers per arm, {3 * n} across three arms")
        return
    print("| Share returning under the 10-minute ban | Drop to detect | Attackers per arm | All three arms |")
    print("|---:|---:|---:|---:|")
    for baseline, drop in ((0.30, 0.10), (0.50, 0.10), (0.65, 0.10), (0.50, 0.15), (0.50, 0.05)):
        n = n_per_arm(baseline, drop, a.alpha, a.power)
        print(f"| {baseline:.0%} | {drop * 100:.0f} points | {n:,} | {3 * n:,} |")
    print(f"\nLab run 12 (about 96 per arm, 65 % baseline) could detect a drop of about "
          f"{smallest_drop(96, 0.65, a.alpha, a.power) * 100:.0f} points.")


if __name__ == "__main__":
    main()
