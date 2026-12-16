"""Chunked versions of the pipeline stages that read every canonical flow.

The membership, scan-stats and scan-labels stages used to load the whole
canonical ``flows.csv`` with pandas, which does not fit in memory for a
15-minute CAIDA trace (about 2e8 flows).  The functions here read it in
chunks and write CSVs that are byte-identical to the whole-table code:

* parsing goes through the same ``pandas.read_csv`` (so floats are identical),
  per-row decisions reuse the unchanged helpers of ``membership.py``,
  ``scan_windows.py`` and ``scan_labels.py``, and every output row is written
  with ``DataFrame.to_csv`` in the original row order;
* errors are raised in the same order as the whole-table code (duplicate
  ``flow_id`` first, then endpoint parsing, then prefix parsing), and nothing
  is published unless the stage succeeds.

``membership.py``, ``scan_windows.py`` and ``scan_labels.py`` are deliberately
not modified: their checksums are part of recorded implementation identities
(Aguri two-stage caches and saved selection runs).

Memory is bounded by one chunk, plus, for scan statistics, the SYN-initiated
flows of one sender bucket.  When ``flow_id`` is not integer-typed (never the
case for pipeline-made flows) the writers fall back to the whole-table code so
the output stays identical.
"""

from __future__ import annotations

import hashlib
import heapq
import ipaddress
import os
import pickle
import re
import tempfile
from collections.abc import Iterator
from contextlib import ExitStack, contextmanager
from pathlib import Path
from typing import TextIO

import numpy as np
import pandas as pd

from mawi_global_analysis import membership as _membership
from mawi_global_analysis import scan_labels as _labels
from mawi_global_analysis import scan_windows as _windows
from mawi_global_analysis.config import ExperimentConfig


DEFAULT_CHUNK_ROWS = 1_000_000
DEFAULT_SCAN_BUCKETS = 64

# Exactly the strings ``ipaddress.IPv4Address`` accepts: four ASCII decimal
# octets 0-255 without leading zeros.
_OCTET = r"(?:25[0-5]|2[0-4][0-9]|1[0-9][0-9]|[1-9]?[0-9])"
_IPV4_TEXT = re.compile(rf"{_OCTET}(?:\.{_OCTET}){{3}}")


class _NonIntegerFlowId(Exception):
    """``flow_id`` is not int64; callers fall back to the whole-table code."""


# --------------------------------------------------------------------------
# shared helpers


@contextmanager
def _atomic_text(path: Path) -> Iterator[TextIO]:
    """Write ``path`` through a fsynced temporary file in the same directory."""
    path.parent.mkdir(parents=True, exist_ok=True)
    descriptor, name = tempfile.mkstemp(
        dir=path.parent, prefix=f".{path.name}.", suffix=".tmp"
    )
    os.close(descriptor)
    temporary = Path(name)
    try:
        with temporary.open("w", encoding="utf-8", newline="") as output:
            yield output
            output.flush()
            os.fsync(output.fileno())
        temporary.replace(path)
    finally:
        temporary.unlink(missing_ok=True)


def _write_frame_atomically(frame: pd.DataFrame, path: Path) -> None:
    with _atomic_text(path) as output:
        frame.to_csv(output, index=False)


def _header_frame(path: Path) -> pd.DataFrame:
    """An empty frame with the columns a whole-file ``read_csv`` would produce."""
    return pd.read_csv(path, nrows=0)


def _chunks(path: Path, columns, chunksize: int, **options) -> Iterator[pd.DataFrame]:
    if type(chunksize) is not int or chunksize < 1:
        raise ValueError("chunksize must be a positive integer")
    with pd.read_csv(path, usecols=list(columns), chunksize=chunksize, **options) as reader:
        for chunk in reader:
            if len(chunk):
                yield chunk


def _flow_ids(values: pd.Series) -> np.ndarray:
    if values.dtype != np.int64:
        raise _NonIntegerFlowId
    return values.to_numpy()


class _IdSequence:
    """Tracks whether flow_ids are strictly increasing (hence unique) in one pass."""

    def __init__(self) -> None:
        self.count = 0
        self.increasing = True
        self._last: int | None = None
        self._digest = hashlib.sha256()

    def add(self, ids: np.ndarray) -> None:
        if not ids.size:
            return
        if self.increasing and (
            (self._last is not None and ids[0] <= self._last)
            or not bool(np.all(ids[1:] > ids[:-1]))
        ):
            self.increasing = False
        self._last = int(ids[-1])
        self.count += int(ids.size)
        self._digest.update(ids.astype("<i8", copy=False).tobytes())

    def digest(self) -> str:
        return self._digest.hexdigest()


def _all_flow_ids(path: Path, chunksize: int) -> np.ndarray:
    parts = [_flow_ids(c["flow_id"]) for c in _chunks(path, ("flow_id",), chunksize)]
    return np.concatenate(parts) if parts else np.empty(0, dtype=np.int64)


def _has_duplicate_ids(path: Path, sequence: _IdSequence, chunksize: int) -> bool:
    if sequence.increasing:
        return False
    ids = _all_flow_ids(path, chunksize)
    return np.unique(ids).size != ids.size


# --------------------------------------------------------------------------
# membership


def write_membership(
    flows_path: Path,
    prefixes_path: Path,
    output_path: Path,
    *,
    chunksize: int = DEFAULT_CHUNK_ROWS,
) -> None:
    """Chunked ``build_membership(read_csv(flows), read_csv(prefixes)).to_csv``."""
    flows_path, prefixes_path, output_path = map(Path, (flows_path, prefixes_path, output_path))
    try:
        _write_membership_chunked(flows_path, prefixes_path, output_path, chunksize)
    except _NonIntegerFlowId:
        membership = _membership.build_membership(
            pd.read_csv(flows_path), pd.read_csv(prefixes_path)
        )
        _write_frame_atomically(membership, output_path)


def _write_membership_chunked(
    flows_path: Path, prefixes_path: Path, output_path: Path, chunksize: int
) -> None:
    _membership._require_columns(
        _header_frame(flows_path), {"flow_id", "src_ip", "dst_ip"}, "flows"
    )
    prefixes = pd.read_csv(prefixes_path)
    _membership._require_columns(prefixes, {"prefix", "selected_for_analysis"}, "prefixes")
    networks_error: ValueError | None = None
    try:
        natives = _membership._selected_networks(prefixes)
    except ValueError as error:
        natives, networks_error = [], error
    scopes = [("native", network) for network in natives] + [
        ("normalized_24", network)
        for network in _membership._normalized_24_networks(natives)
    ]
    masks = [
        (int(network.network_address), int(network.netmask)) for _, network in scopes
    ]

    sequence = _IdSequence()
    bad_endpoint: object = None
    found_bad_endpoint = False
    output_path.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(prefix=f".{output_path.name}.", dir=output_path.parent) as spill:
        spill_paths = [Path(spill) / f"scope-{i:05d}.csv" for i in range(len(scopes))]
        for path in spill_paths:
            path.touch()
        for chunk in _chunks(
            flows_path, ("flow_id", "src_ip", "dst_ip"), chunksize,
            dtype={"src_ip": object, "dst_ip": object},
        ):
            ids = _flow_ids(chunk["flow_id"])
            sequence.add(ids)
            src, src_v4, src_bad = _ipv4_endpoints(chunk["src_ip"])
            dst, dst_v4, dst_bad = _ipv4_endpoints(chunk["dst_ip"])
            if not found_bad_endpoint and (src_bad.any() or dst_bad.any()):
                # Row order, and src before dst within a row, as the original loop.
                row = int(np.flatnonzero(src_bad | dst_bad)[0])
                column = "src_ip" if src_bad[row] else "dst_ip"
                bad_endpoint = chunk[column].iloc[row]
                found_bad_endpoint = True
            if found_bad_endpoint:
                continue  # the stage will fail; only validation remains
            for (scope, network), (address, netmask), path in zip(scopes, masks, spill_paths):
                src_match = src_v4 & ((src & netmask) == address)
                dst_match = dst_v4 & ((dst & netmask) == address)
                selected = src_match | dst_match
                if not selected.any():
                    continue
                edges = pd.DataFrame(
                    {
                        "flow_id": ids[selected],
                        "analysis_scope": scope,
                        "analysis_prefix": str(network),
                        "src_match": src_match[selected],
                        "dst_match": dst_match[selected],
                    },
                    columns=_membership.MEMBERSHIP_COLUMNS,
                )
                with path.open("a", encoding="utf-8", newline="") as stream:
                    edges.to_csv(stream, index=False, header=False)

        if _has_duplicate_ids(flows_path, sequence, chunksize):
            ids = pd.Series(_all_flow_ids(flows_path, chunksize))
            duplicate_ids = ids[ids.duplicated(keep=False)]
            raise ValueError(
                "flows contain duplicate canonical flow_id values: "
                f"{duplicate_ids.drop_duplicates().tolist()!r}"
            )
        if found_bad_endpoint:
            _membership._parse_address(bad_endpoint)  # raises the original error
            raise AssertionError("endpoint rejected by the fast path but not by ipaddress")
        if networks_error is not None:
            raise networks_error

        with _atomic_text(output_path) as output:
            pd.DataFrame(columns=_membership.MEMBERSHIP_COLUMNS).to_csv(output, index=False)
            for path in spill_paths:
                with path.open("r", encoding="utf-8", newline="") as stream:
                    while block := stream.read(1 << 20):
                        output.write(block)


def _ipv4_endpoints(values: pd.Series) -> tuple[np.ndarray, np.ndarray, np.ndarray]:
    """Return (uint32 address, is IPv4, unparseable) per value, as ``ip_address(str(v))``."""
    count = len(values)
    addresses = np.zeros(count, dtype=np.uint32)
    is_v4 = values.str.fullmatch(_IPV4_TEXT).eq(True).to_numpy(dtype=bool)
    bad = np.zeros(count, dtype=bool)
    if is_v4.any():
        octets = values[is_v4].str.split(".", expand=True).astype(np.uint32).to_numpy()
        addresses[is_v4] = (
            (octets[:, 0] << 24) | (octets[:, 1] << 16) | (octets[:, 2] << 8) | octets[:, 3]
        )
    for position in np.flatnonzero(~is_v4):
        try:
            address = ipaddress.ip_address(str(values.iloc[position]))
        except ValueError:
            bad[position] = True
            continue
        if address.version == 4:  # unreachable with the strict pattern; kept for exactness
            addresses[position] = int(address)
            is_v4[position] = True
    return addresses, is_v4, bad


# --------------------------------------------------------------------------
# scan statistics


def write_scan_statistics(
    flows_path: Path,
    dataset_id: str,
    size_seconds: int | float,
    step_seconds: int | float,
    capture_start: float,
    windows_path: Path,
    summary_path: Path,
    *,
    chunksize: int = DEFAULT_CHUNK_ROWS,
    buckets: int = DEFAULT_SCAN_BUCKETS,
) -> None:
    """Chunked ``build_source_scan_windows`` and ``build_source_scan_summary``.

    Qualifying SYN-initiated flows are spilled to sender-hash buckets; each
    bucket is aggregated with vectorized code that repeats the original window
    arithmetic, and the per-bucket rows (sorted by sender) are k-way merged so
    senders appear in the same sorted order as ``groupby(sort=True)``.
    """
    flows_path, windows_path, summary_path = map(Path, (flows_path, windows_path, summary_path))
    if type(buckets) is not int or buckets < 1:
        raise ValueError("buckets must be a positive integer")
    if "\n" in dataset_id or "\r" in dataset_id:
        raise ValueError("dataset id must not contain line breaks")
    _windows._validate_geometry(size_seconds, step_seconds)
    _windows._qualifying_syn_initiated_flows(_header_frame(flows_path))  # column check
    size, step, start = float(size_seconds), float(step_seconds), float(capture_start)

    windows_path.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(prefix=".scan-stats-", dir=windows_path.parent) as work:
        work_dir = Path(work)
        spill_paths = [work_dir / f"bucket-{b:04d}.pkl" for b in range(buckets)]
        with ExitStack() as stack:
            spills = [stack.enter_context(path.open("wb")) for path in spill_paths]
            for chunk in _chunks(flows_path, sorted(_windows._REQUIRED_COLUMNS), chunksize):
                qualifying = _windows._qualifying_syn_initiated_flows(chunk)
                if qualifying.empty:
                    continue
                facts = pd.DataFrame(
                    {
                        "sender": qualifying["initial_syn_sender_ip"].astype(str).to_numpy(object),
                        "time": qualifying["first_syn_time"].to_numpy(np.float64),
                        "receiver_ip": qualifying["initial_syn_receiver_ip"].astype(str).to_numpy(object),
                        "receiver_port": _integers(qualifying["initial_syn_receiver_port"]),
                        "pattern": qualifying["observed_tcp_pattern"].astype(str).to_numpy(object),
                    }
                )
                bucket = (
                    pd.util.hash_pandas_object(facts["sender"], index=False).to_numpy()
                    % np.uint64(buckets)
                ).astype(np.int64)
                for b in np.unique(bucket):
                    pickle.dump(
                        facts.loc[bucket == b].reset_index(drop=True),
                        spills[b],
                        protocol=pickle.HIGHEST_PROTOCOL,
                    )

        window_parts, summary_parts = [], []
        for b, path in enumerate(spill_paths):
            frame = _load_bucket(path)
            path.unlink()
            if frame is None:
                continue
            windows, summary = _bucket_statistics(frame, dataset_id, size, step, start)
            window_parts.append(_write_part(windows, work_dir / f"windows-{b:04d}"))
            summary_parts.append(_write_part(summary, work_dir / f"summary-{b:04d}"))

        _merge_parts(window_parts, _windows.SCAN_WINDOW_COLUMNS, windows_path)
        _merge_parts(summary_parts, _windows.SCAN_SUMMARY_COLUMNS, summary_path)


def _integers(values: pd.Series) -> np.ndarray:
    """``int(value)`` for every element, vectorized where the dtype allows."""
    if pd.api.types.is_numeric_dtype(values.dtype):
        if values.dtype.kind == "f" and not np.isfinite(values.to_numpy()).all():
            [int(value) for value in values]  # raises the original error
        return values.to_numpy().astype(np.int64)
    return np.fromiter((int(value) for value in values), dtype=np.int64, count=len(values))


def _load_bucket(path: Path) -> pd.DataFrame | None:
    frames = []
    with path.open("rb") as stream:
        while True:
            try:
                frames.append(pickle.load(stream))
            except EOFError:
                break
    return pd.concat(frames, ignore_index=True) if frames else None


def _distinct(group: np.ndarray, value: np.ndarray, groups: int) -> np.ndarray:
    """Number of distinct ``value`` per group id."""
    if not group.size:
        return np.zeros(groups, dtype=np.int64)
    order = np.lexsort((value, group))
    group, value = group[order], value[order]
    first = np.empty(group.size, dtype=bool)
    first[0] = True
    first[1:] = (group[1:] != group[:-1]) | (value[1:] != value[:-1])
    return np.bincount(group[first], minlength=groups).astype(np.int64)


def _count(group: np.ndarray, groups: int) -> np.ndarray:
    return np.bincount(group, minlength=groups).astype(np.int64)


def _bucket_statistics(
    frame: pd.DataFrame, dataset_id: str, size: float, step: float, capture_start: float
) -> tuple[pd.DataFrame, pd.DataFrame]:
    senders = np.array(sorted(set(frame["sender"])), dtype=object)
    sender = pd.Index(senders).get_indexer(frame["sender"]).astype(np.int64)
    ip = pd.factorize(frame["receiver_ip"])[0].astype(np.int64)
    port_codes, port_values = pd.factorize(frame["receiver_port"])
    target = ip * max(len(port_values), 1) + port_codes.astype(np.int64)
    pattern = frame["pattern"].to_numpy(object)
    syn_to_rst = pattern == "syn_to_rst"
    syn_synack_rst = pattern == "syn_synack_rst"
    high = syn_to_rst | syn_synack_rst
    unanswered = pattern == "syn_only_observed"

    n = len(senders)
    summary = pd.DataFrame(
        {
            "dataset": dataset_id,
            "initial_syn_sender_ip": senders,
            "syn_initiated_flow_count": _count(sender, n),
            "unique_targets": _distinct(sender, target, n),
            "unique_dst_ips": _distinct(sender, ip, n),
            "unique_dst_ports": _distinct(sender, port_codes.astype(np.int64), n),
            "high_confidence_probe_pattern_count": _count(sender[high], n),
        },
        columns=_windows.SCAN_SUMMARY_COLUMNS,
    )

    # Window membership, repeating build_source_scan_windows' float arithmetic.
    time = frame["time"].to_numpy(np.float64)
    rows = np.flatnonzero(~(time < capture_start))
    time = time[rows]
    first = np.floor((time - size - capture_start) / step)
    last = np.floor((time - capture_start) / step)
    if not (np.isfinite(first).all() and np.isfinite(last).all()):
        raise OverflowError("cannot convert float infinity to integer")
    first = np.maximum(first.astype(np.int64) + 1, 0)
    last = last.astype(np.int64)
    span = last - first + 1
    member_rows, member_starts = [], []
    for offset in range(int(span.max()) if span.size else 0):
        candidate = np.flatnonzero(offset < span)
        index = first[candidate] + offset
        start = capture_start + index.astype(np.float64) * step
        inside = (start <= time[candidate]) & (time[candidate] < start + size)
        member_rows.append(rows[candidate[inside]])
        member_starts.append(start[inside])
    member = np.concatenate(member_rows) if member_rows else np.empty(0, dtype=np.int64)
    window_start = (
        np.concatenate(member_starts) if member_starts else np.empty(0, dtype=np.float64)
    )
    if not member.size:
        return pd.DataFrame(columns=_windows.SCAN_WINDOW_COLUMNS), summary

    member_sender = sender[member]
    order = np.lexsort((window_start, member_sender))
    member, member_sender, window_start = member[order], member_sender[order], window_start[order]
    new = np.empty(member.size, dtype=bool)
    new[0] = True
    new[1:] = (member_sender[1:] != member_sender[:-1]) | (window_start[1:] != window_start[:-1])
    group = np.cumsum(new) - 1
    groups = int(group[-1]) + 1
    heads = np.flatnonzero(new)
    member_target = target[member]

    def among(mask: np.ndarray) -> tuple[np.ndarray, np.ndarray]:
        selected = mask[member]
        return group[selected], member_target[selected]

    starts = window_start[heads]
    windows = pd.DataFrame(
        {
            "dataset": dataset_id,
            "initial_syn_sender_ip": senders[member_sender[heads]],
            "window_start": starts,
            "window_end": starts + size,
            "syn_initiated_flow_count": _count(group, groups),
            "unique_targets": _distinct(group, member_target, groups),
            "unique_dst_ips": _distinct(group, ip[member], groups),
            "unique_dst_ports": _distinct(group, port_codes.astype(np.int64)[member], groups),
            "syn_to_rst_pattern_count": _count(among(syn_to_rst)[0], groups),
            "unique_syn_to_rst_targets": _distinct(*among(syn_to_rst), groups),
            "syn_synack_rst_pattern_count": _count(among(syn_synack_rst)[0], groups),
            "high_confidence_probe_pattern_count": _count(among(high)[0], groups),
            "unique_high_confidence_targets": _distinct(*among(high), groups),
            "no_observed_response_count": _count(among(unanswered)[0], groups),
        },
        columns=_windows.SCAN_WINDOW_COLUMNS,
    )
    return windows, summary


def _write_part(frame: pd.DataFrame, stem: Path) -> tuple[Path, Path]:
    """Write CSV rows and, line for line, the sender used as the merge key."""
    rows, keys = stem.with_suffix(".csv"), stem.with_suffix(".keys")
    with rows.open("w", encoding="utf-8", newline="") as stream:
        frame.to_csv(stream, index=False, header=False)
    with keys.open("w", encoding="utf-8", newline="") as stream:
        for sender in frame["initial_syn_sender_ip"]:
            stream.write(f"{sender}\n")
    return rows, keys


def _part_lines(part: tuple[Path, Path]) -> Iterator[tuple[str, str]]:
    rows, keys = part
    with rows.open("r", encoding="utf-8", newline="") as row_stream, keys.open(
        "r", encoding="utf-8", newline=""
    ) as key_stream:
        for line in row_stream:
            key = key_stream.readline()
            if not key:
                raise RuntimeError(f"scan-stat merge keys ended early: {keys}")
            yield key[:-1], line
        if key_stream.readline():
            raise RuntimeError(f"scan-stat merge keys are longer than rows: {keys}")


def _merge_parts(parts: list[tuple[Path, Path]], columns: tuple[str, ...], path: Path) -> None:
    with _atomic_text(path) as output:
        pd.DataFrame(columns=columns).to_csv(output, index=False)
        for _, line in heapq.merge(*(_part_lines(part) for part in parts), key=lambda item: item[0]):
            output.write(line)


# --------------------------------------------------------------------------
# scan labels


def write_scan_labels(
    flows_path: Path,
    scan_windows_path: Path,
    config: ExperimentConfig,
    output_path: Path,
    *,
    chunksize: int = DEFAULT_CHUNK_ROWS,
) -> None:
    """Chunked ``build_pre_m5_flow_labels`` / ``build_flow_labels`` with ``to_csv``."""
    flows_path, scan_windows_path, output_path = map(
        Path, (flows_path, scan_windows_path, output_path)
    )
    thresholded = config.scan.strict.enabled or config.scan.broad.enabled
    try:
        if thresholded:
            _write_thresholded_labels(flows_path, scan_windows_path, config, output_path, chunksize)
        else:
            _write_pre_m5_labels(flows_path, config, output_path, chunksize)
    except _NonIntegerFlowId:
        flows = pd.read_csv(flows_path)
        labels = (
            _labels.build_flow_labels(flows, pd.read_csv(scan_windows_path), config)
            if thresholded
            else _labels.build_pre_m5_flow_labels(flows, config)
        )
        _write_frame_atomically(labels, output_path)


def _write_pre_m5_labels(
    flows_path: Path, config: ExperimentConfig, output_path: Path, chunksize: int
) -> None:
    _labels.ensure_pre_m5_labels_allowed(config)
    if "flow_id" not in _header_frame(flows_path).columns:
        raise ValueError("flows missing required scan-label column: flow_id")
    sequence = _IdSequence()
    with _atomic_text(output_path) as output:
        pd.DataFrame(columns=_labels.FLOW_LABEL_COLUMNS).to_csv(output, index=False)
        for chunk in _chunks(flows_path, ("flow_id",), chunksize):
            ids = _flow_ids(chunk["flow_id"])
            sequence.add(ids)
            labels = pd.DataFrame({"flow_id": ids})
            for column in _labels.FLOW_LABEL_COLUMNS[1:]:
                labels[column] = False
            labels.to_csv(output, index=False, header=False)
        if _has_duplicate_ids(flows_path, sequence, chunksize):
            raise ValueError("flows contain duplicate canonical flow_id values")


def _write_thresholded_labels(
    flows_path: Path,
    scan_windows_path: Path,
    config: ExperimentConfig,
    output_path: Path,
    chunksize: int,
) -> None:
    _labels._require_columns(_header_frame(flows_path), _labels._FLOW_LABEL_INPUT_COLUMNS, "flows")
    windows_error: Exception | None = None
    sources: set[str] = set()
    try:
        _labels.classify_strict_windows(_header_frame(scan_windows_path), config)
        with pd.read_csv(scan_windows_path, chunksize=chunksize) as reader:
            for chunk in reader:
                sources |= _labels.derive_scan_like_sources(
                    _labels.classify_strict_windows(chunk, config)
                )
    except (ValueError, KeyError) as error:
        windows_error = error

    sequence = _IdSequence()
    with _atomic_text(output_path) as output:
        pd.DataFrame(columns=_labels.FLOW_LABEL_COLUMNS).to_csv(output, index=False)
        for chunk in _chunks(
            flows_path, ("flow_id", "initial_syn_sender_ip", "observed_tcp_pattern"), chunksize
        ):
            ids = _flow_ids(chunk["flow_id"])
            sequence.add(ids)
            source_is_scan_like = chunk["initial_syn_sender_ip"].isin(sources)
            observed_pattern = chunk["observed_tcp_pattern"].fillna("none")
            strict = source_is_scan_like & observed_pattern.isin(_labels._STRICT_PATTERNS)
            broad = strict.copy()
            if config.scan.broad.enabled:
                broad |= source_is_scan_like & observed_pattern.eq("syn_only_observed")
            labels = pd.DataFrame({"flow_id": ids})
            labels["strict_scan_like"] = strict.to_numpy(dtype=bool)
            labels["broad_scan_like"] = broad.to_numpy(dtype=bool)
            labels["strict_removed"] = strict.to_numpy(dtype=bool)
            labels["broad_removed"] = broad.to_numpy(dtype=bool)
            labels.loc[:, _labels.FLOW_LABEL_COLUMNS].to_csv(output, index=False, header=False)
        if _has_duplicate_ids(flows_path, sequence, chunksize):
            raise ValueError("flows contain duplicate canonical flow_id values")
        if windows_error is not None:
            raise windows_error


def scan_labels_match_flows(
    labels_path: Path,
    flows_path: Path,
    *,
    thresholded: bool,
    chunksize: int = DEFAULT_CHUNK_ROWS,
) -> bool | None:
    """Chunked flow_id agreement check of a saved ``flow_labels.csv``.

    Returns ``None`` when a ``flow_id`` column is not int64, so the caller can
    use the whole-table check instead.
    """
    try:
        labels = _IdSequence()
        all_false = True
        with pd.read_csv(labels_path, chunksize=chunksize) as reader:
            for chunk in reader:
                if not len(chunk):
                    continue
                labels.add(_flow_ids(chunk["flow_id"]))
                if not thresholded and all_false:
                    all_false = bool(
                        chunk.loc[:, _labels.FLOW_LABEL_COLUMNS[1:]].eq(False).all().all()
                    )
        flows = _IdSequence()
        for chunk in _chunks(flows_path, ("flow_id",), chunksize):
            flows.add(_flow_ids(chunk["flow_id"]))
        if labels.increasing and flows.increasing:
            same = labels.count == flows.count and labels.digest() == flows.digest()
        else:
            label_ids = _all_flow_ids(labels_path, chunksize)
            flow_ids = _all_flow_ids(flows_path, chunksize)
            unique_labels, unique_flows = np.unique(label_ids), np.unique(flow_ids)
            if unique_labels.size != label_ids.size or unique_flows.size != flow_ids.size:
                return False
            same = np.array_equal(unique_labels, unique_flows)
    except _NonIntegerFlowId:
        return None
    except (OSError, ValueError, pd.errors.ParserError):
        return False
    return bool(same and (all_false or thresholded))
