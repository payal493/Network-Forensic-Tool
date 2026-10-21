"""Detect possible lateral movement in Zeek connection records."""

from __future__ import annotations

from collections.abc import Mapping
from numbers import Real
from typing import Any

import pandas as pd

from pipeline.baseline import is_internal


DEFAULT_TARGET_THRESHOLD = 3
DEFAULT_TIME_WINDOW_MINS = 10
_PROTOCOL_PORTS = {
    "SMB": {139, 445},
    "RDP": {3389},
}


def _parse_timestamp(value: object) -> pd.Timestamp | None:
    if value is None or pd.isna(value):
        return None
    parsed = pd.to_datetime(value, errors="coerce", utc=True)
    if pd.isna(parsed):
        return None
    return parsed


def _port(value: object) -> int | None:
    try:
        parsed = pd.to_numeric(value, errors="coerce")
        if pd.isna(parsed):
            return None
        return int(parsed)
    except (TypeError, ValueError, OverflowError):
        return None


def _uid(value: object) -> object:
    return None if pd.isna(value) else value


def _baseline_hosts(
    baseline: Mapping[str, Mapping[str, Any]],
    source: str,
) -> set[str] | None:
    if source not in baseline:
        return None
    known = baseline[source].get("known_internal_hosts", set())
    if known is None:
        return set()
    if isinstance(known, str):
        return {known}
    try:
        return {str(host) for host in known}
    except TypeError:
        return set()


def _confidence(target_count: int, threshold: int, window_mins: int) -> float:
    """Score target count and time concentration; this is not a probability."""
    target_factor = min(0.2, 0.05 * max(0, target_count - threshold + 1))
    window_factor = 0.1 if window_mins <= DEFAULT_TIME_WINDOW_MINS else 0.0
    return round(min(1.0, 0.7 + target_factor + window_factor), 2)


def detect_lateral_movement(
    conn_df: pd.DataFrame,
    baseline: Mapping[str, Mapping[str, Any]],
    target_threshold: int = DEFAULT_TARGET_THRESHOLD,
    time_window_mins: int = DEFAULT_TIME_WINDOW_MINS,
) -> list[dict[str, Any]]:
    """Find bursts of new internal SMB or RDP destinations.

    An alert is emitted for each source, service, and minimal rolling window
    containing at least ``target_threshold`` distinct unknown internal hosts.
    Connection records alone indicate suspicious network activity; they do
    not establish successful authentication or compromise.
    """
    if (
        isinstance(target_threshold, bool)
        or not isinstance(target_threshold, int)
        or target_threshold < 1
    ):
        raise ValueError("target_threshold must be at least 1")
    if (
        isinstance(time_window_mins, bool)
        or not isinstance(time_window_mins, Real)
        or time_window_mins < 0
    ):
        raise ValueError("time_window_mins must be a non-negative number")
    if conn_df.empty or not baseline:
        return []

    required = {"id.orig_h", "id.resp_h", "id.resp_p"}
    if not required.issubset(conn_df.columns):
        return []

    timestamp_column = "ts" if "ts" in conn_df.columns else None
    if timestamp_column is None:
        return []

    candidates: list[dict[str, Any]] = []
    for index, row in conn_df.iterrows():
        source = row.get("id.orig_h")
        destination = row.get("id.resp_h")
        if not isinstance(source, str) or not isinstance(destination, str):
            continue
        if not is_internal(destination):
            continue

        known_hosts = _baseline_hosts(baseline, source)
        if known_hosts is None or destination in known_hosts:
            continue

        timestamp = _parse_timestamp(row.get(timestamp_column))
        port = _port(row.get("id.resp_p"))
        if timestamp is None or port is None:
            continue

        service = next(
            (
                protocol
                for protocol, ports in _PROTOCOL_PORTS.items()
                if port in ports
            ),
            None,
        )
        if service is None:
            continue

        candidates.append(
            {
                "index": index,
                "source": source,
                "destination": destination,
                "service": service,
                "timestamp": timestamp,
                "original_timestamp": row.get(timestamp_column),
                "uid": _uid(row.get("uid")),
            }
        )

    alerts: list[dict[str, Any]] = []
    window = pd.Timedelta(minutes=time_window_mins)
    for (source, service), records in _group_candidates(candidates):
        records.sort(key=lambda record: record["timestamp"])
        right = 0
        last_alert_end: pd.Timestamp | None = None
        for left, start in enumerate(records):
            while (
                right < len(records)
                and records[right]["timestamp"] <= start["timestamp"] + window
            ):
                right += 1

            window_records = records[left:right]
            distinct_targets = {
                record["destination"] for record in window_records
            }
            if len(distinct_targets) < target_threshold:
                continue
            if last_alert_end is not None and start["timestamp"] <= last_alert_end:
                continue

            selected = _first_records_for_targets(window_records)
            alert = {
                "source_host": source,
                "targets": sorted(distinct_targets),
                "protocol": service,
                "timestamps": [
                    record["original_timestamp"] for record in selected
                ],
                "evidence_uids": [record["uid"] for record in selected],
                "confidence": _confidence(
                    len(distinct_targets), target_threshold, time_window_mins
                ),
            }
            alerts.append(alert)
            last_alert_end = start["timestamp"] + window

    return alerts


def _group_candidates(
    candidates: list[dict[str, Any]],
) -> list[tuple[tuple[str, str], list[dict[str, Any]]]]:
    grouped: dict[tuple[str, str], list[dict[str, Any]]] = {}
    for candidate in candidates:
        key = (candidate["source"], candidate["service"])
        grouped.setdefault(key, []).append(candidate)
    return list(grouped.items())


def _first_records_for_targets(
    records: list[dict[str, Any]],
) -> list[dict[str, Any]]:
    selected: list[dict[str, Any]] = []
    seen_targets: set[str] = set()
    for record in records:
        if record["destination"] not in seen_targets:
            selected.append(record)
            seen_targets.add(record["destination"])
    return selected


detect_lateral = detect_lateral_movement


__all__ = ["detect_lateral", "detect_lateral_movement"]
