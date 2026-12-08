"""Configurable rule that picks one service port for a bidirectional flow.

Dataset-independent: only the two transport ports and, optionally, which
endpoint received an observed plain TCP SYN are used (no address, capture or
vantage-point assumption). Canonical ``src``/``dst`` order is the first
observed direction and is irrelevant to the result, so swapping the two
endpoints (and the SYN side with them) picks the same port.

Rule, applied in order (the first applicable step decides ``rule_basis``):

1. ``equal``: both ports are the same; that port is the service port.
2. ``preferred``: exactly one port is listed in ``preferred_ports`` and
   neither port is in the first tier (a well-known port still wins, so a
   client whose ephemeral port happens to be 51820 talking to 443 keeps 443).
3. ``tier``: the ports fall in different ``tiers``; the port in the lower
   tier (earlier in the list) is chosen.
4. Same tier (including both or neither preferred):

   * ``syn_receiver``: if ``same_tier.tcp_syn_receiver`` and a plain SYN was
     observed, the port of the endpoint that received it.
   * otherwise ``undetermined`` (no service port; ``same_tier.otherwise:
     undetermined``) or ``lower_in_tier`` (the smaller port;
     ``same_tier.otherwise: lower_port``).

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
BASES = ('equal', 'preferred', 'tier', 'syn_receiver', 'lower_in_tier', 'undetermined')
(BASIS_EQUAL, BASIS_PREFERRED, BASIS_TIER, BASIS_SYN_RECEIVER, BASIS_LOWER_IN_TIER,
 BASIS_UNDETERMINED) = range(6)
# Which endpoint holds the service port: the first argument, the second, both
# (equal ports) or none (undetermined). SIDE_NONE is also "no SYN observed".
SIDE_A, SIDE_B, SIDE_EQUAL, SIDE_NONE = 0, 1, 2, -1
NO_PORT = -1  # service port of an undetermined flow
SAME_TIER_OTHERWISE = ('undetermined', 'lower_port')
DEFAULT_CONFIG_PATH = Path(__file__).resolve().parents[2] / 'configs' / 'port-composition.yaml'


@dataclass(frozen=True)
class ServicePortRule:
    preferred_ports: tuple[int, ...]
    tiers: tuple[tuple[int, int], ...]
    same_tier_tcp_syn_receiver: bool = True
    same_tier_otherwise: str = 'undetermined'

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
        if type(self.same_tier_tcp_syn_receiver) is not bool:
            raise ValueError('same_tier.tcp_syn_receiver must be true or false')
        if self.same_tier_otherwise not in SAME_TIER_OTHERWISE:
            raise ValueError(f'same_tier.otherwise must be one of {SAME_TIER_OTHERWISE}')

    def as_dict(self) -> dict[str, Any]:
        return {'preferred_ports': list(self.preferred_ports), 'tiers': [list(t) for t in self.tiers],
                'same_tier': {'tcp_syn_receiver': self.same_tier_tcp_syn_receiver,
                              'otherwise': self.same_tier_otherwise}}


DEFAULT_RULE = ServicePortRule(preferred_ports=(51820, 1194, 4500),
                               tiers=((0, 1023), (1024, 49151), (49152, 65535)))


def parse_rule(text: str) -> ServicePortRule:
    """Parse ``{service_port: {preferred_ports, tiers, same_tier: {tcp_syn_receiver, otherwise}}}``."""
    data = yaml.safe_load(text)
    if not isinstance(data, dict) or set(data) != {'service_port'}:
        raise ValueError('port composition config must have exactly one top-level key: service_port')
    section = data['service_port']
    if not isinstance(section, dict) or set(section) != {'preferred_ports', 'tiers', 'same_tier'}:
        raise ValueError('service_port needs exactly preferred_ports, tiers and same_tier')
    preferred, tiers, same = section['preferred_ports'], section['tiers'], section['same_tier']
    if not isinstance(preferred, list) or not isinstance(tiers, list) \
            or not all(isinstance(t, list) for t in tiers):
        raise ValueError('preferred_ports must be a list and tiers a list of [low, high]')
    if not isinstance(same, dict) or set(same) != {'tcp_syn_receiver', 'otherwise'}:
        raise ValueError('same_tier needs exactly tcp_syn_receiver and otherwise')
    return ServicePortRule(tuple(preferred), tuple(tuple(t) for t in tiers),
                           same['tcp_syn_receiver'], same['otherwise'])


def load_rule(path: Path | None = None) -> tuple[ServicePortRule, str, str]:
    """Return ``(rule, exact text, sha256 of the text)``."""
    path = Path(path) if path is not None else DEFAULT_CONFIG_PATH
    text = path.read_text(encoding='utf-8')
    return parse_rule(text), text, hashlib.sha256(text.encode('utf-8')).hexdigest()


def _tier_index(ports: np.ndarray, rule: ServicePortRule) -> np.ndarray:
    uppers = np.array([high for _, high in rule.tiers], dtype=np.int64)
    return np.searchsorted(uppers, ports, side='left')


def classify(port_a, port_b, rule: ServicePortRule = DEFAULT_RULE,
             syn_receiver_side=None) -> tuple[np.ndarray, np.ndarray, np.ndarray]:
    """Vectorized rule. Return ``(service_port, side, basis)`` arrays.

    ``syn_receiver_side`` (optional) gives per flow :data:`SIDE_A` or
    :data:`SIDE_B` for the endpoint that received an observed plain TCP SYN,
    else :data:`SIDE_NONE`. The caller is responsible for supplying it only for
    TCP. ``side`` is :data:`SIDE_A`, :data:`SIDE_B`, :data:`SIDE_EQUAL` or
    :data:`SIDE_NONE` (undetermined, service port :data:`NO_PORT`); ``basis``
    indexes :data:`BASES`.
    """
    a = np.asarray(port_a, dtype=np.int64)
    b = np.asarray(port_b, dtype=np.int64)
    if a.shape != b.shape:
        raise ValueError('port arrays must have the same shape')
    if ((a < 0) | (a > MAX_PORT) | (b < 0) | (b > MAX_PORT)).any():
        raise ValueError(f'port must be in 0..{MAX_PORT}')
    if syn_receiver_side is None:
        syn = np.full(a.shape, SIDE_NONE, dtype=np.int8)
    else:
        syn = np.asarray(syn_receiver_side, dtype=np.int8)
        if syn.shape != a.shape or not np.isin(syn, [SIDE_A, SIDE_B, SIDE_NONE]).all():
            raise ValueError('syn_receiver_side must be SIDE_A, SIDE_B or SIDE_NONE per flow')
    preferred = np.array(rule.preferred_ports, dtype=np.int64)
    pref_a, pref_b = np.isin(a, preferred), np.isin(b, preferred)
    tier_a, tier_b = _tier_index(a, rule), _tier_index(b, rule)

    equal = a == b
    by_preference = ~equal & (pref_a != pref_b) & (tier_a > 0) & (tier_b > 0)
    by_tier = ~equal & ~by_preference & (tier_a != tier_b)
    same_tier = ~equal & ~by_preference & ~by_tier
    by_syn = same_tier & (syn != SIDE_NONE) if rule.same_tier_tcp_syn_receiver else np.zeros(a.shape, bool)
    rest = same_tier & ~by_syn
    by_number = rest if rule.same_tier_otherwise == 'lower_port' else np.zeros(a.shape, bool)
    undetermined = rest & ~by_number

    choose_a = ((by_preference & pref_a) | (by_tier & (tier_a < tier_b)) | (by_syn & (syn == SIDE_A))
                | (by_number & (a < b)))
    side = np.select([equal, undetermined, choose_a], [SIDE_EQUAL, SIDE_NONE, SIDE_A], SIDE_B).astype(np.int8)
    service = np.select([undetermined, choose_a | equal], [NO_PORT, a], b)
    basis = np.select([equal, by_preference, by_tier, by_syn, by_number],
                      [BASIS_EQUAL, BASIS_PREFERRED, BASIS_TIER, BASIS_SYN_RECEIVER, BASIS_LOWER_IN_TIER],
                      BASIS_UNDETERMINED).astype(np.int8)
    return service, side, basis


def choose(port_a: int, port_b: int, rule: ServicePortRule = DEFAULT_RULE,
           syn_receiver_side: int = SIDE_NONE) -> tuple[int | None, int, str]:
    """Scalar form: ``(service_port or None, side, rule_basis name)``."""
    service, side, basis = classify([port_a], [port_b], rule, [syn_receiver_side])
    port = int(service[0])
    return (None if port == NO_PORT else port), int(side[0]), BASES[int(basis[0])]
