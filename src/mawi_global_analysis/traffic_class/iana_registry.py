"""Read a frozen IANA Service Name and Transport Protocol Port Number CSV."""
from __future__ import annotations

import csv
from dataclasses import dataclass
from datetime import datetime
import hashlib
import io
import json
from pathlib import Path
import re

from mawi_global_analysis.service_port import MAX_PORT

SOURCE_URL = 'https://www.iana.org/assignments/service-names-port-numbers/service-names-port-numbers.csv'
_COLUMNS = ('Service Name', 'Port Number', 'Transport Protocol', 'Description')
_PORT_RANGE = re.compile(r'([0-9]+)(?:-([0-9]+))?')
_EXPLICIT_STATUS = re.compile(r'^(reserved|unassigned)\b', re.IGNORECASE)
_HISTORICAL = re.compile(r'^(de[- ]?(registered|assigned)|removed)\b', re.IGNORECASE)


@dataclass(frozen=True)
class PortRegistration:
    tier: str
    status: str
    records: tuple[tuple[str, str], ...] = ()


@dataclass(frozen=True)
class RegistrySnapshot:
    provenance: dict | None
    entries: dict[tuple[str, int], list[tuple[str, str]]]

    def lookup(self, protocol: str, port: int | None) -> PortRegistration:
        if port is None:
            return PortRegistration('none', 'undetermined')

        tier = 'system' if port < 1024 else 'user' if port < 49152 else 'dynamic'
        specific = self.entries.get((protocol, port))
        entries = specific or self.entries.get(('', port), ())
        records = tuple(sorted(set(entries)))

        if tier == 'dynamic':
            status = 'dynamic'
        elif self.provenance is None:
            status = 'unavailable'
        elif not entries:
            status = 'not_listed'
        else:
            statuses = {_entry_status(name, description, bool(specific)) for name, description in entries}
            status = next(iter(statuses)) if len(statuses) == 1 else 'other'
        return PortRegistration(tier, status, records)


def _entry_status(name: str, description: str, protocol_specific: bool) -> str:
    match = _EXPLICIT_STATUS.match(description)
    if match:
        return match[1].lower()
    if protocol_specific and name and not _HISTORICAL.match(description):
        return 'assigned'
    return 'other'


def _provenance(path: Path, raw: bytes) -> dict:
    digest = hashlib.sha256(raw).hexdigest()
    sidecar = path.with_suffix(path.suffix + '.json')
    retrieved_at = None
    if sidecar.exists():
        metadata = json.loads(sidecar.read_text(encoding='utf-8'))
        if not isinstance(metadata, dict) or metadata.get('sha256') != digest:
            raise ValueError(f'IANA registry sha256 mismatch: {sidecar}')
        if metadata.get('source_url') != SOURCE_URL:
            raise ValueError(f'IANA registry metadata requires official source_url: {sidecar}')
        retrieved_at = metadata.get('retrieved_at')
        try:
            if not isinstance(retrieved_at, str) or datetime.fromisoformat(retrieved_at).utcoffset() is None:
                raise ValueError
        except ValueError as error:
            raise ValueError(f'IANA registry metadata requires a timezone-aware retrieved_at: {sidecar}') from error
    return {'file': path.name, 'source_url': SOURCE_URL, 'retrieved_at': retrieved_at, 'sha256': digest}


def load_registry(path: Path | None) -> RegistrySnapshot:
    """Load a local CSV, optionally verifying its adjacent <file>.csv.json provenance."""
    if path is None:
        return RegistrySnapshot(None, {})

    path = Path(path).expanduser()
    raw = path.read_bytes()
    provenance = _provenance(path, raw)
    entries: dict[tuple[str, int], list[tuple[str, str]]] = {}
    with io.StringIO(raw.decode('utf-8-sig'), newline='') as stream:
        reader = csv.DictReader(stream, strict=True)
        if not set(_COLUMNS) <= set(reader.fieldnames or ()):
            raise ValueError(f'IANA registry CSV is missing required columns: {path}')
        try:
            for row in reader:
                if any(row[column] is None for column in _COLUMNS):
                    raise ValueError(f'incomplete IANA registry CSV row {reader.line_num}: {path}')
                name, port, protocol, description = (row[column].strip() for column in _COLUMNS)
                protocol = protocol.lower()
                if not port or protocol not in ('', 'tcp', 'udp'):
                    continue
                interval = _PORT_RANGE.fullmatch(port)
                if interval is None:
                    raise ValueError(f'invalid IANA port/range at row {reader.line_num}: {port!r}')
                first = int(interval[1])
                last = int(interval[2] or interval[1])
                if not 0 <= first <= last <= MAX_PORT:
                    raise ValueError(f'IANA port/range outside 0..{MAX_PORT}: {port!r}')
                entry = (name, description)
                for number in range(first, last + 1):
                    entries.setdefault((protocol, number), []).append(entry)
        except csv.Error as error:
            raise ValueError(f'invalid IANA registry CSV at row {reader.line_num}: {path}') from error
    return RegistrySnapshot(provenance, entries)
