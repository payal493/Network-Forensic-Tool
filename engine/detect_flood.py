"""Detect potential SYN-flood and abnormal TCP connection-rate activity."""

from __future__ import annotations

from collections.abc import Mapping
from numbers import Real
from typing import Any

import pandas as pd

from pipeline.timestamps import parse_zeek_timestamp


DEFAULT_CONNECTION_THRESHOLD = 100
DEFAULT_INCOMPLETE_THRESHOLD = 20
DEFAULT_TIME_WINDOW_SECONDS = 60
_INCOMPLETE_STATES = frozenset({"S0", "REJ", "RSTO", "RSTR", "SH", "OTH"})


def _parse_timestamp(value: object) -> pd.Timestamp | None:
    return parse_zeek_timestamp(value)


def _parse_port(value: object) -> int | None:
    try:
        parsed = pd.to_numeric(value, errors="coerce")
    except (TypeError, ValueError):
        return None
    if pd.isna(parsed):
        return None
    try:
        return int(parsed)
    except (TypeError, ValueError, OverflowError):
        return None


def _uid(value: object) -> object:
    try:
        return None if pd.isna(value) else value
    except (TypeError, ValueError):
        return value


def _validate_configuration(
    connection_threshold: object,
    incomplete_threshold: object,
    time_window_seconds: object,
) -> None:
    for name, value in (
        ("connection_threshold", connection_threshold),
        ("incomplete_threshold", incomplete_threshold),
    ):
        if (
            isinstance(value, bool)
            or not isinstance(value, int)
            or value < 1
        ):
            raise ValueError(f"{name} must be a positive integer")
    if (
        isinstance(time_window_seconds, bool)
        or not isinstance(time_window_seconds, Real)
        or time_window_seconds < 0
    ):
        raise ValueError(
            "time_window_seconds must be a non-negative number"
        )


def _confidence(
    connection_count: int,
    incomplete_count: int,
    connection_threshold: int,
    incomplete_threshold: int,
) -> float:
    rate_factor = min(
        0.4,
        max(0.0, connection_count / connection_threshold - 1.0) * 0.2,
    )
    incomplete_factor = min(
        0.3,
        max(0.0, incomplete_count / incomplete_threshold - 1.0) * 0.15,
    )
    return round(min(1.0, 0.3 + rate_factor + incomplete_factor), 2)


def detect_flood(
    conn_df: pd.DataFrame,
    connection_threshold: int = DEFAULT_CONNECTION_THRESHOLD,
    incomplete_threshold: int = DEFAULT_INCOMPLETE_THRESHOLD,
    time_window_seconds: float = DEFAULT_TIME_WINDOW_SECONDS,
) -> list[dict[str, Any]]:
    """Find concentrated, potentially abusive TCP connection activity.

    Alerts are heuristic triage signals. They indicate a potential SYN flood
    or connection-rate anomaly and do not establish a confirmed DDoS attack.
    A window alerts when either the total TCP connection count or the count of
    incomplete Zeek connection states reaches its configured threshold.
    """
    _validate_configuration(
        connection_threshold,
        incomplete_threshold,
        time_window_seconds,
    )
    if conn_df.empty:
        return []

    required = {
        "ts",
        "id.orig_h",
        "id.resp_h",
        "id.resp_p",
        "proto",
        "conn_state",
    }
    if not required.issubset(conn_df.columns):
        return []

    candidates: list[dict[str, Any]] = []
    for _, row in conn_df.iterrows():
        if str(row.get("proto", "")).lower() != "tcp":
            continue
        source = row.get("id.orig_h")
        destination = row.get("id.resp_h")
        if not isinstance(source, str) or not isinstance(destination, str):
            continue
        timestamp = _parse_timestamp(row.get("ts"))
        port = _parse_port(row.get("id.resp_p"))
        if timestamp is None or port is None:
            continue
        state = row.get("conn_state")
        state_text = state.upper() if isinstance(state, str) else ""
        candidates.append(
            {
                "source": source,
                "destination": destination,
                "port": port,
                "timestamp": timestamp,
                "original_timestamp": row.get("ts"),
                "uid": _uid(row.get("uid")),
                "record_id": _uid(row.get("record_id")),
                "incomplete": state_text in _INCOMPLETE_STATES,
            }
        )

    grouped: dict[tuple[str, str, int], list[dict[str, Any]]] = {}
    for record in candidates:
        key = (record["source"], record["destination"], record["port"])
        grouped.setdefault(key, []).append(record)

    alerts: list[dict[str, Any]] = []
    window = pd.Timedelta(seconds=float(time_window_seconds))
    for (source, destination, port), records in grouped.items():
        records.sort(key=lambda record: record["timestamp"])
        right = 0
        last_alert_end: pd.Timestamp | None = None
        for left, _ in enumerate(records):
            start = records[left]["timestamp"]
            while (
                right < len(records)
                and records[right]["timestamp"] <= start + window
            ):
                right += 1
            window_records = records[left:right]
            connection_count = len(window_records)
            incomplete_count = sum(
                record["incomplete"] for record in window_records
            )
            if (
                connection_count < connection_threshold
                and incomplete_count < incomplete_threshold
            ):
                continue
            window_end = start + window
            if last_alert_end is not None and start <= last_alert_end:
                continue
            alert_type = (
                "potential_syn_flood"
                if incomplete_count >= incomplete_threshold
                else "potential_connection_rate_anomaly"
            )
            alerts.append(
                {
                    "alert_type": alert_type,
                    "category": "ddos_flood",
                    "source_host": source,
                    "destination_ip": destination,
                    "destination_port": port,
                    "protocol": "tcp",
                    "connection_count": connection_count,
                    "incomplete_connection_count": incomplete_count,
                    "timestamp": window_records[-1]["original_timestamp"],
                    "detection_window": {
                        "start": window_records[0]["original_timestamp"],
                        "end": window_records[-1]["original_timestamp"],
                    },
                    "evidence_uids": [
                        record["uid"] for record in window_records
                    ],
                    "evidence_record_ids": [
                        record["record_id"]
                        for record in window_records
                        if record["record_id"] is not None
                    ],
                    "reason": (
                        f"Observed {connection_count} TCP connections, including "
                        f"{incomplete_count} incomplete connection(s), from "
                        f"{source} to {destination}:{port} within the "
                        f"{time_window_seconds:g}-second detection window. "
                        "This is a potential SYN flood or connection-rate "
                        "anomaly, not confirmation of a DDoS attack."
                    ),
                    "confidence": _confidence(
                        connection_count,
                        incomplete_count,
                        connection_threshold,
                        incomplete_threshold,
                    ),
                }
            )
            last_alert_end = window_end

    return alerts


detect_flood_activity = detect_flood


__all__ = [
    "DEFAULT_CONNECTION_THRESHOLD",
    "DEFAULT_INCOMPLETE_THRESHOLD",
    "DEFAULT_TIME_WINDOW_SECONDS",
    "detect_flood",
    "detect_flood_activity",
]
