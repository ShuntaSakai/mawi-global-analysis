"""Exact discrete mixtures on the observed packet-count support."""
from __future__ import annotations

from collections import Counter
from fractions import Fraction
from math import lcm

from mawi_global_analysis.flow_size_ks.metrics import ks_exact

DISTANCES = ('original', 'adjusted', 'composition')


def pooled(tables):
    combined = Counter()
    for frequencies in tables.values():
        combined.update(frequencies)
    return combined


def mixture_frequencies(reference, weights):
    """Return integer masses proportional to Σ weight[c] * frequency[c,x] / n[c].

    Scaling by a common denominator preserves the exact weighted CDF. These
    masses are used as arithmetic operands, never expanded into observations.
    """
    scales = {}
    for name, weight in weights.items():
        if weight:
            total = sum(reference.get(name, {}).values())
            if not total:
                raise ValueError(f'Overall has no flows for nonzero-weight class {name}')
            scales[name] = Fraction(weight, total)
    denominator = lcm(*(scale.denominator for scale in scales.values()))
    frequencies = Counter()
    for name, scale in scales.items():
        multiplier = scale.numerator * (denominator // scale.denominator)
        for size, count in reference[name].items():
            frequencies[size] += multiplier * count
    # Positive increments give monotonicity on the full support. The mass
    # identity ensures that normalization uses the intended sum of weights.
    if any(count <= 0 for count in frequencies.values()) or \
            sum(frequencies.values()) != denominator * sum(weights.values()):
        raise ValueError('weighted CDF failed monotonicity or normalization check')
    return frequencies


def compare(overall, prefix):
    original, observed = pooled(overall), pooled(prefix)
    adjusted = mixture_frequencies(overall, {name: sum(table.values()) for name, table in prefix.items()})
    return (ks_exact(original, observed), ks_exact(adjusted, observed), ks_exact(original, adjusted))


def median(frequencies, count):
    """Standard sample median as a decimal string, including exact half-integers."""
    lower, upper = (count + 1) // 2, count // 2 + 1
    cumulative = 0
    middle = None
    for size, frequency in sorted(frequencies.items()):
        cumulative += frequency
        if middle is None and cumulative >= lower:
            middle = size
        if cumulative >= upper:
            whole, half = divmod(middle + size, 2)
            return f'{whole}.{5 if half else 0}'
    raise ValueError('frequency total is smaller than the median rank')
