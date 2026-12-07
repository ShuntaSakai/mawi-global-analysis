"""Configurable rule that picks one service port for a bidirectional flow.

Dataset-independent: only the two transport ports are used (no address,
direction, capture or vantage-point assumption). Canonical ``src``/``dst``
order is the first observed direction and is irrelevant to the result, so
``choose(a, b)`` and ``choose(b, a)`` pick the same port.

Rule, applied in order (the first applicable step decides ``rule_basis``):

1. ``equal``: both ports are the same; that port is the service port.
2. ``preferred``: exactly one port is listed in ``preferred_ports`` and
   neither port is in the first tier (a well-known port still wins, so a
   client whose ephemeral port happens to be 51820 talking to 443 keeps 443).
3. ``tier``: the ports fall in different ``tiers``; the port in the lower
   tier (earlier in the list) is chosen.
4. ``lower_in_tier``: same tier (including both or neither preferred); the
   smaller port number is chosen.

The rule is loaded from a small YAML file (default
``configs/port-composition.yaml``) whose exact text and SHA-256 consumers
record for provenance. Importable by any analysis (e.g. flow-size KS).
"""
from __future__ import annotations

from dataclasses import dataclass
import hashlib
from pathlib import Path
from typing import Any

import numpy as np
import yaml

MAX_PORT = 65535
BASES = ('equal', 'preferred', 'tier', 'lower_in_tier')
BASIS_EQUAL, BASIS_PREFERRED, BASIS_TIER, BASIS_LOWER_IN_TIER = range(4)
# Which endpoint holds the service port: the first argument, the second, or both (equal ports).
SIDE_A, SIDE_B, SIDE_EQUAL = 0, 1, 2
DEFAULT_CONFIG_PATH = Path(__file__).resolve().parents[2] / 'configs' / 'port-composition.yaml'


@dataclass(frozen=True)
class ServicePortRule:
    preferred_ports: tuple[int, ...]
    tiers: tuple[tuple[int, int], ...]

    def __post_init__(self) -> None:
        for port in self.preferred_ports:
            if type(port) is not int or not 0 <= port <= MAX_PORT:
                raise ValueError(f'preferred port must be an integer in 0..{MAX_PORT}: {port!r}')
        if len(set(self.preferred_ports)) != len(self.preferred_ports):
            raise ValueError('preferred_ports must not contain duplicates')
        if not self.tiers:
            raise ValueError('tiers must not be empty')
        expected = 0
        for tier in self.tiers:
            if (len(tier) != 2 or any(type(v) is not int for v in tier)
                    or tier[0] != expected or tier[1] < tier[0]):
                raise ValueError('tiers must be ascending, contiguous [low, high] integer ranges '
                                 f'starting at 0: {self.tiers!r}')
            expected = tier[1] + 1
        if expected != MAX_PORT + 1:
            raise ValueError(f'tiers must cover 0..{MAX_PORT}: {self.tiers!r}')
        low, high = self.tiers[0]
        inert = [p for p in self.preferred_ports if low <= p <= high]
        if inert:  # step 2 never applies to a first-tier port: reject instead of silently ignoring
            raise ValueError(f'preferred port in the first tier would never apply: {inert[0]}')

    def as_dict(self) -> dict[str, Any]:
        return {'preferred_ports': list(self.preferred_ports), 'tiers': [list(t) for t in self.tiers]}


DEFAULT_RULE = ServicePortRule(preferred_ports=(51820, 1194, 4500),
                               tiers=((0, 1023), (1024, 49151), (49152, 65535)))


def parse_rule(text: str) -> ServicePortRule:
    """Parse the YAML text ``{service_port: {preferred_ports: [...], tiers: [[lo, hi], ...]}}``."""
    data = yaml.safe_load(text)
    if not isinstance(data, dict) or set(data) != {'service_port'}:
        raise ValueError('port composition config must have exactly one top-level key: service_port')
    section = data['service_port']
    if not isinstance(section, dict) or set(section) != {'preferred_ports', 'tiers'}:
        raise ValueError('service_port needs exactly preferred_ports and tiers')
    preferred, tiers = section['preferred_ports'], section['tiers']
    if not isinstance(preferred, list) or not isinstance(tiers, list) \
            or not all(isinstance(t, list) for t in tiers):
        raise ValueError('preferred_ports must be a list and tiers a list of [low, high]')
    return ServicePortRule(tuple(preferred), tuple(tuple(t) for t in tiers))


def load_rule(path: Path | None = None) -> tuple[ServicePortRule, str, str]:
    """Return ``(rule, exact text, sha256 of the text)``."""
    path = Path(path) if path is not None else DEFAULT_CONFIG_PATH
    text = path.read_text(encoding='utf-8')
    return parse_rule(text), text, hashlib.sha256(text.encode('utf-8')).hexdigest()


def _tier_index(ports: np.ndarray, rule: ServicePortRule) -> np.ndarray:
    uppers = np.array([high for _, high in rule.tiers], dtype=np.int64)
    return np.searchsorted(uppers, ports, side='left')


def classify(port_a, port_b, rule: ServicePortRule = DEFAULT_RULE) -> tuple[np.ndarray, np.ndarray, np.ndarray]:
    """Vectorized rule. Return ``(service_port, side, basis)`` arrays.

    ``side`` is :data:`SIDE_A`, :data:`SIDE_B` or :data:`SIDE_EQUAL`; ``basis``
    indexes :data:`BASES`.
    """
    a = np.asarray(port_a, dtype=np.int64)
    b = np.asarray(port_b, dtype=np.int64)
    if a.shape != b.shape:
        raise ValueError('port arrays must have the same shape')
    if ((a < 0) | (a > MAX_PORT) | (b < 0) | (b > MAX_PORT)).any():
        raise ValueError(f'port must be in 0..{MAX_PORT}')
    preferred = np.array(rule.preferred_ports, dtype=np.int64)
    pref_a, pref_b = np.isin(a, preferred), np.isin(b, preferred)
    tier_a, tier_b = _tier_index(a, rule), _tier_index(b, rule)

    equal = a == b
    by_preference = ~equal & (pref_a != pref_b) & (tier_a > 0) & (tier_b > 0)
    by_tier = ~equal & ~by_preference & (tier_a != tier_b)
    by_number = ~equal & ~by_preference & ~by_tier

    choose_a = (by_preference & pref_a) | (by_tier & (tier_a < tier_b)) | (by_number & (a < b))
    side = np.where(equal, SIDE_EQUAL, np.where(choose_a, SIDE_A, SIDE_B)).astype(np.int8)
    service = np.where(choose_a | equal, a, b)
    basis = np.select([equal, by_preference, by_tier], [BASIS_EQUAL, BASIS_PREFERRED, BASIS_TIER],
                      BASIS_LOWER_IN_TIER).astype(np.int8)
    return service, side, basis


def choose(port_a: int, port_b: int, rule: ServicePortRule = DEFAULT_RULE) -> tuple[int, int, str]:
    """Scalar form: ``(service_port, side, rule_basis name)``."""
    service, side, basis = classify([port_a], [port_b], rule)
    return int(service[0]), int(side[0]), BASES[int(basis[0])]
