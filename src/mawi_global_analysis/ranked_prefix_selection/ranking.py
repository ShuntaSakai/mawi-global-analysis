"""Versioned exact top-N ranks over the shared /24 totals."""
from __future__ import annotations

import hashlib
import sqlite3
from collections.abc import Iterable

SCHEMA = 'ranked-prefix-selection-run-v1'
SELECTION_METHODS = {'flow': 'top24_flow', 'packet': 'top24_packet', 'byte': 'top24_byte'}
ALGORITHM = 'ipv4-24-exact-count-rank-v1'
SELECTION_COUNT = 30
MODE_COLUMN = {'flow': 'flows', 'packet': 'packets', 'byte': 'bytes'}


def select_prefixes(db: sqlite3.Connection, population_count: int,
                    modes: Iterable[str]) -> dict[str, tuple[int, ...]]:
    if population_count < SELECTION_COUNT:
        raise ValueError(
            f'insufficient observed IPv4 TCP/UDP /24 prefixes: need {SELECTION_COUNT}, found {population_count}')
    result = {}
    for mode in modes:
        column = MODE_COLUMN[mode]
        # All values are positive canonical decimal strings. Length followed by
        # binary lexical order compares them exactly at any supported magnitude.
        rows = db.execute(f'''
            SELECT address FROM population
            ORDER BY length({column}) DESC, {column} COLLATE BINARY DESC, address ASC
            LIMIT ?
        ''', (SELECTION_COUNT,))
        result[mode] = tuple(address for (address,) in rows)
    return result


def selection_hash(mode: str, selected: Iterable[int]) -> str:
    digest = hashlib.sha256(f'{ALGORITHM}\0{mode}\0'.encode('ascii'))
    for address in selected:
        digest.update(address.to_bytes(4, 'big'))
    return digest.hexdigest()
