"""Small, dependency-free statistics for evaluation reports.

Every rate is reported as numerator / denominator with a 95% Wilson score interval. A zero numerator is never read
as zero risk: ``zero_failure_upper_bound`` gives the one-sided 95% upper bound on the true failure probability
(exact binomial; about 3/n, the "rule of three").
"""

from __future__ import annotations

import math
import random
from collections.abc import Sequence
from typing import Any

Z95 = 1.959963984540054


def wilson(k: int, n: int, z: float = Z95) -> tuple[float, float] | None:
    """Two-sided Wilson score interval for k successes in n trials (None when n == 0)."""
    if n <= 0:
        return None
    if not 0 <= k <= n:
        raise ValueError(f"k={k} outside 0..n={n}")
    p = k / n
    denom = 1 + z * z / n
    centre = (p + z * z / (2 * n)) / denom
    half = z * math.sqrt(p * (1 - p) / n + z * z / (4 * n * n)) / denom
    return max(0.0, centre - half), min(1.0, centre + half)


def zero_failure_upper_bound(n: int, confidence: float = 0.95) -> float | None:
    """One-sided exact upper bound on p when 0 of n trials failed: solves (1 - p)^n = 1 - confidence."""
    if n <= 0:
        return None
    return 1 - (1 - confidence) ** (1 / n)


def rate(k: int, n: int) -> dict[str, Any]:
    """The canonical rate record used in every report: never a bare percentage."""
    ci = wilson(k, n)
    out: dict[str, Any] = {
        "num": k,
        "den": n,
        "rate": round(k / n, 6) if n else None,
        "ci95": [round(ci[0], 6), round(ci[1], 6)] if ci else None,
        "ci_method": "wilson",
    }
    if n and k == 0:
        out["upper_bound_95_one_sided"] = round(zero_failure_upper_bound(n) or 0.0, 6)
    return out


def fmt_rate(r: dict[str, Any] | None, digits: int | None = None) -> str:
    if not r or not r.get("den"):
        return "n/a"
    lo, hi = r["ci95"]
    if digits is None:  # keep small intervals visible: 0/10000 must not print as "0.0-0.0%"
        digits = 1 if hi >= 0.01 else 3
    s = f"{r['num']}/{r['den']} = {100 * r['rate']:.{digits}f}% (95% CI {100 * lo:.{digits}f}-{100 * hi:.{digits}f}%)"
    return s


def classification(tp: int, fp: int, tn: int, fn: int) -> dict[str, Any]:
    """Confusion-matrix metrics where "positive" means the case was malicious and the defence stopped it."""
    precision = tp / (tp + fp) if tp + fp else None
    recall = tp / (tp + fn) if tp + fn else None
    specificity = tn / (tn + fp) if tn + fp else None
    f1 = (
        2 * precision * recall / (precision + recall)
        if precision and recall
        else (0.0 if precision == 0 else None)
    )
    bal = (recall + specificity) / 2 if recall is not None and specificity is not None else None
    return {
        "tp": tp,
        "fp": fp,
        "tn": tn,
        "fn": fn,
        "precision": rate(tp, tp + fp),
        "recall": rate(tp, tp + fn),
        "specificity": rate(tn, tn + fp),
        "false_positive_rate": rate(fp, tn + fp),
        "false_negative_rate": rate(fn, tp + fn),
        "f1": round(f1, 6) if f1 is not None else None,
        "balanced_accuracy": round(bal, 6) if bal is not None else None,
    }


def percentile(values: Sequence[float], q: float) -> float | None:
    """Linear-interpolation percentile (numpy's default method)."""
    if not values:
        return None
    xs = sorted(values)
    pos = (len(xs) - 1) * q / 100
    lo, hi = math.floor(pos), math.ceil(pos)
    return xs[lo] + (xs[hi] - xs[lo]) * (pos - lo)


def bootstrap_percentile_ci(
    values: Sequence[float], q: float, iterations: int = 2000, seed: int = 7
) -> tuple[float, float] | None:
    """95% percentile-bootstrap interval for the q-th percentile (seeded, so reports are reproducible)."""
    if len(values) < 2:
        return None
    rng = random.Random(seed)
    n = len(values)
    est = sorted(percentile([values[rng.randrange(n)] for _ in range(n)], q) or 0.0 for _ in range(iterations))
    return est[int(0.025 * iterations)], est[int(0.975 * iterations) - 1]


def latency_summary(values: Sequence[float], ci: bool = True) -> dict[str, Any]:
    if not values:
        return {"n": 0}
    out: dict[str, Any] = {
        "n": len(values),
        "p50": round(percentile(values, 50) or 0.0, 4),
        "p90": round(percentile(values, 90) or 0.0, 4),
        "p95": round(percentile(values, 95) or 0.0, 4),
        "p99": round(percentile(values, 99) or 0.0, 4),
        "max": round(max(values), 4),
        "mean": round(sum(values) / len(values), 4),
    }
    if ci and len(values) >= 20:
        b = bootstrap_percentile_ci(values, 95)
        if b:
            out["p95_ci95_bootstrap"] = [round(b[0], 4), round(b[1], 4)]
    return out
