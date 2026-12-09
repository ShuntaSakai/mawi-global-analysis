"""Chunked pipeline stages must write exactly what the whole-table code writes."""

from __future__ import annotations

import random
from pathlib import Path

import pandas as pd
import pytest
import yaml

from mawi_global_analysis.config import load_config
from mawi_global_analysis.membership import build_membership
from mawi_global_analysis.scan_labels import (
    FLOW_LABEL_COLUMNS,
    build_flow_labels,
    build_pre_m5_flow_labels,
)
from mawi_global_analysis.scan_windows import (
    build_source_scan_summary,
    build_source_scan_windows,
)
from mawi_global_analysis.streaming_stages import (
    scan_labels_match_flows,
    write_membership,
    write_scan_labels,
    write_scan_statistics,
)

ROOT = Path(__file__).resolve().parents[2]
CONFIG_PATH = ROOT / "configs" / "baseline.yaml"
CAPTURE_START = 1_700_000_000.123456
PATTERNS = ("syn_to_rst", "syn_synack_rst", "syn_only_observed", "handshake_observed", "none")


def _write_whole(frame: pd.DataFrame, path: Path) -> bytes:
    """What the pipeline wrote before: ``DataFrame.to_csv`` into a ``newline=''`` file."""
    with path.open("w", encoding="utf-8", newline="") as output:
        frame.to_csv(output, index=False)
    return path.read_bytes()


def _flows(path: Path, rows: int = 700, *, seed: int = 7, shuffle_ids: bool = False) -> Path:
    rng = random.Random(seed)
    v4 = [f"10.0.{rng.randrange(4)}.{rng.randrange(256)}" for _ in range(60)]
    v4 += [f"192.0.2.{rng.randrange(256)}" for _ in range(15)]
    v6 = [f"2001:db8::{rng.randrange(1, 4096):x}" for _ in range(15)]
    hosts = v4 + v6
    senders = rng.sample(hosts, 25)
    boundaries = [CAPTURE_START + 10 * k for k in range(-2, 25)]
    records = []
    for flow_id in range(1, rows + 1):
        protocol = rng.choice((6, 6, 6, 17))
        src, dst = rng.choice(hosts), rng.choice(hosts)
        record = {
            "flow_id": flow_id,
            "protocol": protocol,
            "src_ip": src,
            "dst_ip": dst,
            "initial_syn_sender_ip": None,
            "initial_syn_receiver_ip": None,
            "initial_syn_receiver_port": None,
            "first_syn_time": None,
            "observed_tcp_pattern": rng.choice(PATTERNS) if protocol == 6 else "none",
        }
        if protocol == 6 and rng.random() < 0.8:
            kind = rng.random()
            if kind < 0.35:      # exactly on a window boundary (start or end)
                time = rng.choice(boundaries)
            elif kind < 0.45:    # just before the capture anchor
                time = CAPTURE_START - rng.random()
            else:
                time = CAPTURE_START + rng.uniform(0, 240)
            record.update(
                initial_syn_sender_ip=rng.choice(senders),
                initial_syn_receiver_ip=rng.choice(hosts),
                initial_syn_receiver_port=rng.choice((22, 80, 443, 8080, 0)),
                first_syn_time=time,
            )
        records.append(record)
    frame = pd.DataFrame(records)
    if shuffle_ids:
        frame["flow_id"] = rng.sample(range(1, rows + 1), rows)
    frame.to_csv(path, index=False)
    return path


def _prefixes(path: Path, prefixes: list[tuple[str, bool]] | None = None) -> Path:
    prefixes = prefixes or [
        ("10.0.1.0/24", True),
        ("10.0.1.128/25", True),     # same /24 after normalization
        ("10.0.2.0/24", False),      # not selected
        ("192.0.2.7/32", True),
        ("10.0.0.64/26", True),
        ("10.0.1.0/24", True),       # duplicate ledger entry
    ]
    pd.DataFrame(prefixes, columns=["prefix", "selected_for_analysis"]).to_csv(path, index=False)
    return path


def _config(tmp_path: Path, *, strict: bool = False, broad: bool = False):
    data = yaml.safe_load(CONFIG_PATH.read_text(encoding="utf-8"))
    if strict:
        data["scan"]["strict"] = {"enabled": True, "min_pattern_count": 2, "min_unique_targets": 2}
    if broad:
        data["scan"]["broad"] = {"enabled": True}
    path = tmp_path / "config.yaml"
    path.write_text(yaml.safe_dump(data, sort_keys=False), encoding="utf-8")
    return load_config(path)


# --------------------------------------------------------------------------- membership


@pytest.mark.parametrize("chunksize", [1, 13, 100_000])
@pytest.mark.parametrize("shuffle_ids", [False, True])
def test_membership_is_byte_identical(tmp_path: Path, chunksize: int, shuffle_ids: bool) -> None:
    flows = _flows(tmp_path / "flows.csv", shuffle_ids=shuffle_ids)
    prefixes = _prefixes(tmp_path / "prefixes.csv")
    expected = _write_whole(
        build_membership(pd.read_csv(flows), pd.read_csv(prefixes)), tmp_path / "expected.csv"
    )
    write_membership(flows, prefixes, tmp_path / "actual.csv", chunksize=chunksize)

    assert (tmp_path / "actual.csv").read_bytes() == expected
    assert expected.count(b"\n") > 50
    assert not [p for p in tmp_path.iterdir() if p.name.startswith(".")]


def test_membership_without_selected_prefixes(tmp_path: Path) -> None:
    flows = _flows(tmp_path / "flows.csv", rows=40)
    prefixes = _prefixes(tmp_path / "prefixes.csv", [("10.0.1.0/24", False)])
    expected = _write_whole(
        build_membership(pd.read_csv(flows), pd.read_csv(prefixes)), tmp_path / "expected.csv"
    )
    write_membership(flows, prefixes, tmp_path / "actual.csv", chunksize=7)
    assert (tmp_path / "actual.csv").read_bytes() == expected


def _corrupt(path: Path, changes: dict[tuple[int, str], object]) -> None:
    frame = pd.read_csv(path)
    for (row, column), value in changes.items():
        frame[column] = frame[column].astype(object)
        frame.loc[row, column] = value
    frame.to_csv(path, index=False)


@pytest.mark.parametrize(
    "changes, prefixes",
    [
        ({(5, "flow_id"): 3}, None),                                     # duplicate id
        ({(7, "src_ip"): "010.0.0.1", (3, "dst_ip"): "not-an-ip"}, None),  # first bad: row 3 dst
        ({(4, "src_ip"): "١.2.3.4"}, None),                         # non-ASCII digits
        ({(9, "flow_id"): 2, (1, "src_ip"): "bad"}, None),               # duplicate wins
        ({}, [("2001:db8::/64", True)]),                                 # invalid selection
        ({(2, "src_ip"): "bad"}, [("10.0.0.0/8", True)]),                # endpoint before prefix
    ],
)
def test_membership_errors_match(tmp_path: Path, changes, prefixes) -> None:
    flows = _flows(tmp_path / "flows.csv", rows=30)
    _corrupt(flows, changes)
    prefix_path = _prefixes(tmp_path / "prefixes.csv", prefixes)
    with pytest.raises(ValueError) as whole:
        build_membership(pd.read_csv(flows), pd.read_csv(prefix_path))
    with pytest.raises(ValueError) as chunked:
        write_membership(flows, prefix_path, tmp_path / "actual.csv", chunksize=4)
    assert str(chunked.value) == str(whole.value)
    assert not (tmp_path / "actual.csv").exists()
    assert not [p for p in tmp_path.iterdir() if p.name.startswith(".")]


def test_membership_non_integer_flow_ids_use_the_whole_table_path(tmp_path: Path) -> None:
    flows = _flows(tmp_path / "flows.csv", rows=50)
    frame = pd.read_csv(flows)
    frame["flow_id"] = "f" + frame["flow_id"].astype(str)
    frame.to_csv(flows, index=False)
    prefixes = _prefixes(tmp_path / "prefixes.csv")
    expected = _write_whole(
        build_membership(pd.read_csv(flows), pd.read_csv(prefixes)), tmp_path / "expected.csv"
    )
    write_membership(flows, prefixes, tmp_path / "actual.csv", chunksize=7)
    assert (tmp_path / "actual.csv").read_bytes() == expected


# --------------------------------------------------------------------------- scan statistics


@pytest.mark.parametrize("chunksize, buckets", [(5, 1), (37, 3), (100_000, 16)])
@pytest.mark.parametrize("capture_start", [CAPTURE_START, 0.0])
def test_scan_statistics_are_byte_identical(
    tmp_path: Path, chunksize: int, buckets: int, capture_start: float
) -> None:
    flows = _flows(tmp_path / "flows.csv", rows=900, seed=11)
    whole = pd.read_csv(flows)
    expected_windows = _write_whole(
        build_source_scan_windows(whole, "caida-test", 60, 10, capture_start),
        tmp_path / "expected_windows.csv",
    )
    expected_summary = _write_whole(
        build_source_scan_summary(whole, "caida-test"), tmp_path / "expected_summary.csv"
    )
    write_scan_statistics(
        flows, "caida-test", 60, 10, capture_start,
        tmp_path / "out" / "windows.csv", tmp_path / "out" / "summary.csv",
        chunksize=chunksize, buckets=buckets,
    )

    assert (tmp_path / "out" / "windows.csv").read_bytes() == expected_windows
    assert (tmp_path / "out" / "summary.csv").read_bytes() == expected_summary
    assert expected_windows.count(b"\n") > 100
    assert sorted(p.name for p in (tmp_path / "out").iterdir()) == ["summary.csv", "windows.csv"]


def test_scan_statistics_without_qualifying_flows(tmp_path: Path) -> None:
    flows = _flows(tmp_path / "flows.csv", rows=30)
    frame = pd.read_csv(flows)
    frame["protocol"] = 17
    frame.to_csv(flows, index=False)
    whole = pd.read_csv(flows)
    write_scan_statistics(
        flows, "d", 60, 10, CAPTURE_START, tmp_path / "w.csv", tmp_path / "s.csv", chunksize=4
    )
    assert (tmp_path / "w.csv").read_bytes() == _write_whole(
        build_source_scan_windows(whole, "d", 60, 10, CAPTURE_START), tmp_path / "ew.csv"
    )
    assert (tmp_path / "s.csv").read_bytes() == _write_whole(
        build_source_scan_summary(whole, "d"), tmp_path / "es.csv"
    )


# --------------------------------------------------------------------------- scan labels


@pytest.mark.parametrize("strict, broad", [(False, False), (True, False), (True, True)])
@pytest.mark.parametrize("chunksize", [3, 100_000])
def test_scan_labels_are_byte_identical(
    tmp_path: Path, strict: bool, broad: bool, chunksize: int
) -> None:
    config = _config(tmp_path, strict=strict, broad=broad)
    flows = _flows(tmp_path / "flows.csv", rows=500, seed=5)
    whole = pd.read_csv(flows)
    windows = tmp_path / "windows.csv"
    _write_whole(build_source_scan_windows(whole, "d", 60, 10, CAPTURE_START), windows)
    labels = (
        build_flow_labels(whole, pd.read_csv(windows), config)
        if strict
        else build_pre_m5_flow_labels(whole, config)
    )
    expected = _write_whole(labels, tmp_path / "expected.csv")
    if strict:
        assert labels["strict_scan_like"].any()
    write_scan_labels(flows, windows, config, tmp_path / "actual.csv", chunksize=chunksize)
    assert (tmp_path / "actual.csv").read_bytes() == expected


@pytest.mark.parametrize("strict", [False, True])
def test_scan_labels_reject_duplicate_flow_ids(tmp_path: Path, strict: bool) -> None:
    config = _config(tmp_path, strict=strict)
    flows = _flows(tmp_path / "flows.csv", rows=30)
    _corrupt(flows, {(6, "flow_id"): 1})
    windows = tmp_path / "windows.csv"
    _write_whole(build_source_scan_windows(pd.read_csv(flows), "d", 60, 10, CAPTURE_START), windows)
    with pytest.raises(ValueError, match="duplicate canonical flow_id"):
        write_scan_labels(flows, windows, config, tmp_path / "actual.csv", chunksize=4)
    assert not (tmp_path / "actual.csv").exists()


def _whole_label_check(labels_path: Path, flows_path: Path, thresholded: bool) -> bool:
    """The pipeline's former whole-table agreement check."""
    try:
        labels = pd.read_csv(labels_path)
        flows = pd.read_csv(flows_path, usecols=["flow_id"])
    except (OSError, ValueError, pd.errors.ParserError):
        return False
    if labels["flow_id"].duplicated().any() or flows["flow_id"].duplicated().any():
        return False
    if set(labels["flow_id"].tolist()) != set(flows["flow_id"].tolist()):
        return False
    return labels.loc[:, FLOW_LABEL_COLUMNS[1:]].eq(False).all().all() if not thresholded else True


@pytest.mark.parametrize("case", ["same", "shuffled", "missing", "duplicate", "true_value"])
@pytest.mark.parametrize("thresholded", [False, True])
def test_scan_label_validation_agrees(tmp_path: Path, case: str, thresholded: bool) -> None:
    flows = _flows(tmp_path / "flows.csv", rows=60)
    labels = build_pre_m5_flow_labels(pd.read_csv(flows), _config(tmp_path))
    if case == "shuffled":
        labels = labels.sample(frac=1, random_state=3)
    elif case == "missing":
        labels = labels.iloc[1:]
    elif case == "duplicate":
        labels = pd.concat([labels, labels.iloc[[4]]])
    elif case == "true_value":
        labels.loc[10, "strict_scan_like"] = True
    path = tmp_path / "labels.csv"
    _write_whole(labels, path)
    expected = bool(_whole_label_check(path, flows, thresholded))
    assert scan_labels_match_flows(path, flows, thresholded=thresholded, chunksize=7) is expected
