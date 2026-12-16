"""Strict streamed canonical rows and disk-backed observed /24 populations."""
from __future__ import annotations

from collections import defaultdict
import csv
from decimal import Decimal, InvalidOperation
import ipaddress
from pathlib import Path
import sqlite3
from collections.abc import Iterator

from mawi_global_analysis.flow_stage import FLOW_COLUMNS


def integer(value: str, label: str, minimum: int = 0, maximum: int | None = None) -> int:
    if not value or not value.isascii() or not value.isdecimal():
        raise ValueError(f'{label}: expected unsigned integer')
    number = int(value)
    if number < minimum or (maximum is not None and number > maximum):
        raise ValueError(f'{label}: integer out of range')
    return number


def iter_flow_chunks(path: Path, chunksize: int) -> Iterator[list[dict]]:
    if type(chunksize) is not int or chunksize < 1:
        raise ValueError('chunksize must be positive')
    with Path(path).open(encoding='utf-8', newline='') as stream:
        reader = csv.DictReader(stream, strict=True)
        if tuple(reader.fieldnames or ()) != FLOW_COLUMNS:
            raise ValueError('invalid canonical flow header')
        chunk = []
        for row in reader:
            if None in row or any(v is None for v in row.values()):
                raise ValueError('invalid canonical CSV row width')
            if not row['flow_id'].strip():
                raise ValueError('empty canonical flow_id')
            version = integer(row['ip_version'], 'ip_version')
            src, dst = ipaddress.ip_address(row['src_ip']), ipaddress.ip_address(row['dst_ip'])
            if src.version != version or dst.version != version:
                raise ValueError('endpoint / ip_version mismatch')
            for name, lo, hi in [('protocol', 0, 255), ('src_port', 0, 65535), ('dst_port', 0, 65535),
                                 ('packet_count', 1, None), ('byte_count', 1, None), ('frame_byte_count', 1, None)]:
                row[name] = integer(row[name], name, lo, hi)
            if row['byte_count'] != row['frame_byte_count']:
                raise ValueError('byte_count must equal frame_byte_count')
            try:
                start, end = Decimal(row['start_time']), Decimal(row['end_time'])
                if not start.is_finite() or not end.is_finite() or start < 0 or end < start:
                    raise ValueError('invalid canonical timestamps')
            except InvalidOperation as exc:
                raise ValueError('invalid canonical timestamps') from exc
            row['ip_version'] = version
            row['src_address'], row['dst_address'] = src, dst
            chunk.append(row)
            if len(chunk) == chunksize:
                yield chunk
                chunk = []
        if chunk:
            yield chunk


def included(row: dict) -> bool:
    return row['ip_version'] == 4 and row['protocol'] in (6, 17)


def endpoints24(row: dict) -> tuple[int, int]:
    return int(row['src_address']) & 0xffffff00, int(row['dst_address']) & 0xffffff00


def _tuple_key(row: dict) -> bytes:
    # Packed network bytes canonicalize alternate IPv6 spellings. The address
    # length keeps the IPv4 and IPv6 keys distinct.
    src = row['src_address'].packed + row['src_port'].to_bytes(2, 'big')
    dst = row['dst_address'].packed + row['dst_port'].to_bytes(2, 'big')
    first, second = sorted((src, dst))
    return bytes([row['protocol']]) + first + second


def _insert_unique(db: sqlite3.Connection, chunk: list[dict]) -> None:
    try:
        db.executemany('INSERT INTO ids VALUES (?)', ((row['flow_id'],) for row in chunk))
    except sqlite3.IntegrityError as exc:
        raise ValueError('duplicate canonical flow_id') from exc
    try:
        db.executemany('INSERT INTO tuples VALUES (?)', ((_tuple_key(row),) for row in chunk))
    except sqlite3.IntegrityError as exc:
        raise ValueError('duplicate bidirectional 5-tuple') from exc


def build_population(flows: Path, db: sqlite3.Connection, *, chunksize: int) -> dict:
    # Exact, canonical decimal strings prevent SQLite from promoting overflowing
    # signed 64-bit INTEGER additions to REAL.
    db.create_function('add_counts', 2, lambda a, b: str(int(a) + int(b)), deterministic=True)
    db.executescript('''
        PRAGMA cache_size=-8192;
        PRAGMA temp_store=FILE;
        CREATE TABLE population (
            address INTEGER PRIMARY KEY, flows TEXT NOT NULL,
            packets TEXT NOT NULL, bytes TEXT NOT NULL
        );
        CREATE TABLE ids (id TEXT PRIMARY KEY) WITHOUT ROWID;
        CREATE TABLE tuples (key BLOB PRIMARY KEY) WITHOUT ROWID;
    ''')
    audit = dict(input_rows=0, included_flows=0, excluded_ipv6=0, excluded_protocol=0)
    for chunk in iter_flow_chunks(flows, chunksize):
        audit['input_rows'] += len(chunk)
        _insert_unique(db, chunk)
        totals = defaultdict(lambda: [0, 0, 0])
        for row in chunk:
            if not included(row):
                audit['excluded_ipv6' if row['ip_version'] == 6 else 'excluded_protocol'] += 1
                continue
            audit['included_flows'] += 1
            src, dst = endpoints24(row)
            for address in (src,) if src == dst else (src, dst):
                counts = totals[address]
                counts[0] += 1
                counts[1] += row['packet_count']
                counts[2] += row['byte_count']
        db.executemany('''
            INSERT INTO population VALUES (?, ?, ?, ?)
            ON CONFLICT(address) DO UPDATE SET
                flows = add_counts(population.flows, excluded.flows),
                packets = add_counts(population.packets, excluded.packets),
                bytes = add_counts(population.bytes, excluded.bytes)
        ''', ((address, *map(str, totals[address])) for address in sorted(totals)))
        db.commit()
    audit['population_count'] = db.execute('SELECT COUNT(*) FROM population').fetchone()[0]
    return audit


def iter_population(db: sqlite3.Connection) -> Iterator[tuple[int, int, int, int]]:
    for address, flows, packets, size in db.execute('SELECT * FROM population ORDER BY address'):
        yield address, int(flows), int(packets), int(size)
