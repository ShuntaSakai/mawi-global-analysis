"""Exact descriptive KS distance between packet-count frequency tables.

A frequency table maps a positive integer flow size (packets per flow) to a
positive integer number of flows. Both empirical CDFs are right-continuous step
functions, so the supremum of their absolute difference is attained at a point
of the union of both supports. The distance is computed with integer
arithmetic only and returned as an exact :class:`fractions.Fraction`.

This is a descriptive distance, not a hypothesis test: no p-value is computed.
"""
from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass
from fractions import Fraction

import numpy as np


@dataclass(frozen=True)
class KsResult:
    """Exact KS distance ``D = max_x |F_left(x) - F_right(x)|``.

    ``x_star`` is the smallest flow size at which the maximum is attained.
    ``left_cdf``/``right_cdf`` are both exact CDF values at ``x_star``.
    When ``distance`` is zero the two distributions are identical and
    ``x_star`` carries no meaning beyond being the smallest support point.
    """

    distance: Fraction
    x_star: int
    left_cdf: Fraction
    right_cdf: Fraction

    @property
    def value(self) -> float:
        return float(self.distance)


def validate_frequencies(frequencies: Mapping[int, int], label: str) -> list[tuple[int, int]]:
    """Return ``(packet_count, frequency)`` pairs sorted by packet count.

    Both keys and values must be positive Python/NumPy integers; an empty
    table is rejected because its CDF is undefined.
    """
    pairs = []
    for size, count in frequencies.items():
        if isinstance(size, bool) or isinstance(count, bool):
            raise ValueError(f'{label}: boolean frequency entry')
        if not isinstance(size, (int, np.integer)) or not isinstance(count, (int, np.integer)):
            raise ValueError(f'{label}: integer packet_count/frequency required')
        size, count = int(size), int(count)
        if size < 1 or count < 1:
            raise ValueError(f'{label}: packet_count and frequency must be positive')
        pairs.append((size, count))
    if not pairs:
        raise ValueError(f'{label}: empty frequency table')
    pairs.sort()
    return pairs


def ks_exact(left: Mapping[int, int], right: Mapping[int, int]) -> KsResult:
    """Merge two sorted integer frequency tables and return the exact KS distance.

    ``|ca/na - cb/nb|`` is compared as ``|ca*nb - cb*na|`` so no rounding occurs.
    """
    a = validate_frequencies(left, 'left')
    b = validate_frequencies(right, 'right')
    na = sum(n for _, n in a)
    nb = sum(n for _, n in b)
    i = j = ca = cb = 0
    best = -1
    best_x = best_ca = best_cb = 0
    while i < len(a) or j < len(b):
        x = min(a[i][0] if i < len(a) else b[j][0], b[j][0] if j < len(b) else a[i][0])
        if i < len(a) and a[i][0] == x:
            ca += a[i][1]
            i += 1
        if j < len(b) and b[j][0] == x:
            cb += b[j][1]
            j += 1
        diff = abs(ca * nb - cb * na)
        if diff > best:  # strict: keeps the smallest x attaining the maximum
            best, best_x, best_ca, best_cb = diff, x, ca, cb
    return KsResult(Fraction(best, na * nb), best_x, Fraction(best_ca, na), Fraction(best_cb, nb))


def ks_numpy(left: Mapping[int, int], right: Mapping[int, int]) -> float:
    """Independent floating-point implementation used only as a cross-check.

    It evaluates both ECDFs on the union support with ``searchsorted`` and does
    not share any code path with :func:`ks_exact`.
    """
    a = validate_frequencies(left, 'left')
    b = validate_frequencies(right, 'right')
    xa = np.array([x for x, _ in a], dtype=np.int64)
    xb = np.array([x for x, _ in b], dtype=np.int64)
    fa = np.cumsum(np.array([n for _, n in a], dtype=np.float64))
    fb = np.cumsum(np.array([n for _, n in b], dtype=np.float64))
    fa, fb = fa / fa[-1], fb / fb[-1]
    support = np.union1d(xa, xb)
    ia = np.searchsorted(xa, support, side='right') - 1
    ib = np.searchsorted(xb, support, side='right') - 1
    cdf_a = np.where(ia >= 0, fa[np.clip(ia, 0, None)], 0.0)
    cdf_b = np.where(ib >= 0, fb[np.clip(ib, 0, None)], 0.0)
    return float(np.max(np.abs(cdf_a - cdf_b)))


def single_packet_distance(overall: Mapping[int, int]) -> Fraction:
    """``D`` of a prefix whose flows all have one packet: ``1 - F_Overall(1)``.

    Such a prefix has ``F_Prefix(1) = 1``, so its KS distance from Overall is
    attained at ``x* = 1`` and depends only on the Overall frequencies. It serves
    as the reference value for single-packet prefixes.
    """
    return 1 - Fraction(overall.get(1, 0), sum(overall.values()))
