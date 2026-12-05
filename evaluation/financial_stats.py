"""Confidence intervals for the Financial experiment tables.

Pass rates get a Wilson score interval over scored task-runs. Ablations compare a variant
config with its reference using a paired task-level bootstrap: each task's pass rate over the
repetitions is the unit, tasks are resampled with replacement and the 95% percentile interval
of the mean difference (variant - reference) is reported. A difference is only called when the
interval excludes zero; otherwise the result is "no detected difference".
"""

from __future__ import annotations

import math
import random
import statistics

Z95 = 1.959963984540054
BOOTSTRAP_SAMPLES = 2000
BOOTSTRAP_SEED = 2026


def wilson(successes: int, n: int, z: float = Z95) -> tuple[float, float] | None:
    """Wilson score interval for a binomial proportion; ``None`` when ``n`` is zero."""
    if n <= 0:
        return None
    if not 0 <= successes <= n:
        raise ValueError("successes must be between 0 and n")
    p = successes / n
    denom = 1 + z * z / n
    centre = (p + z * z / (2 * n)) / denom
    half = z * math.sqrt(p * (1 - p) / n + z * z / (4 * n * n)) / denom
    return max(0.0, centre - half), min(1.0, centre + half)


def paired_bootstrap(
    reference: dict[str, float],
    variant: dict[str, float],
    *,
    samples: int = BOOTSTRAP_SAMPLES,
    seed: int = BOOTSTRAP_SEED,
) -> dict:
    """Mean of (variant - reference) per shared task with a 95% percentile interval."""
    tasks = sorted(set(reference) & set(variant))
    if not tasks:
        return {"tasks": 0, "diff": None, "ci95": None, "decision": "insufficient_data"}
    diffs = [variant[t] - reference[t] for t in tasks]
    rng = random.Random(seed)
    means = sorted(statistics.fmean(rng.choice(diffs) for _ in diffs) for _ in range(samples))
    low = means[int(0.025 * (samples - 1))]
    high = means[int(math.ceil(0.975 * (samples - 1)))]
    if low > 0:
        decision = "variant_higher"
    elif high < 0:
        decision = "variant_lower"
    else:
        decision = "no_detected_difference"
    return {
        "tasks": len(tasks),
        "diff": statistics.fmean(diffs),
        "ci95": [low, high],
        "decision": decision,
    }


def fmt_ci(interval) -> str:
    if not interval:
        return "—"
    low, high = interval
    return f"[{low * 100:.1f}, {high * 100:.1f}]%"
