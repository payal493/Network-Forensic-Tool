"""Detect potential brute-force connection activity."""

from __future__ import annotations

from collections.abc import Iterable
from numbers import Real
from typing import Any

import pandas as pd

from pipeline.timestamps import parse_zeek_timestamp


DEFAULT_ATTEMPT_THRESHOLD = 10
DEFAULT_TIME_WINDOW_SECONDS = 60
DEFAULT_AUTHENTICATION_PORTS = frozenset({21, 22, 23, 445, 3389})
_UNSUCCESSFUL_STATES = frozenset({"S0", "REJ", "RSTO", "RSTR", "OTH"})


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
    attempt_threshold: object,
    time_window_seconds: object,
    authentication_ports: object,
) -> None:
    if (
        isinstance(attempt_threshold, bool)
        or not isinstance(attempt_threshold, int)
        or attempt_threshold < 1
    ):
        raise ValueError("attempt_threshold must be a positive integer")
    if (
        isinstance(time_window_seconds, bool)
        or not isinstance(time_window_seconds, Real)
        or time_window_seconds < 0
    ):
        raise ValueError(
            "time_window_seconds must be a non-negative number"
        )
    if isinstance(authentication_ports, (str, bytes)):
        raise ValueError("authentication_ports must be an iterable of ports")
    try:
        ports = list(authentication_ports)
    except TypeError as exc:
        raise ValueError(
            "authentication_ports must be an iterable of ports"
        ) from exc
    if any(
        isinstance(port, bool)
        or not isinstance(port, int)
        or not 1 <= port <= 65535
        for port in ports
    ):
        raise ValueError(
            "authentication_ports must contain valid port integers"
        )


def _confidence(attempt_count: int, threshold: int) -> float:
    excess = max(0.0, attempt_count / threshold - 1.0)
    return round(min(1.0, 0.5 + min(0.5, excess * 0.25)), 2)


def detect_bruteforce(
    conn_df: pd.DataFrame,
    attempt_threshold: int = DEFAULT_ATTEMPT_THRESHOLD,
    time_window_seconds: float = DEFAULT_TIME_WINDOW_SECONDS,
    authentication_ports: Iterable[int] = DEFAULT_AUTHENTICATION_PORTS,
) -> list[dict[str, Any]]:
    """Find bursts of potentially unsuccessful authentication connections.

    Zeek connection states are transport-level evidence and do not prove
    authentication failures. Returned alerts are potential brute-force
    activity indicators for forensic triage, not confirmed attacks.
    """
    if isinstance(authentication_ports, (str, bytes)):
        raise ValueError("authentication_ports must be an iterable of ports")
    try:
        authentication_ports = tuple(authentication_ports)
    except TypeError as exc:
        raise ValueError(
            "authentication_ports must be an iterable of ports"
        ) from exc
    _validate_configuration(
        attempt_threshold,
        time_window_seconds,
        authentication_ports,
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

    ports = set(authentication_ports)
    candidates: list[dict[str, Any]] = []
    for _, row in conn_df.iterrows():
        if str(row.get("proto", "")).lower() != "tcp":
            continue
        source = row.get("id.orig_h")
        destination = row.get("id.resp_h")
        if not isinstance(source, str) or not isinstance(destination, str):
            continue
        port = _parse_port(row.get("id.resp_p"))
        timestamp = _parse_timestamp(row.get("ts"))
        state = row.get("conn_state")
        if (
            port not in ports
            or timestamp is None
            or not isinstance(state, str)
            or state.upper() not in _UNSUCCESSFUL_STATES
        ):
            continue
        candidates.append(
            {
                "source": source,
                "destination": destination,
                "port": port,
                "timestamp": timestamp,
                "original_timestamp": row.get("ts"),
                "uid": _uid(row.get("uid")),
                "record_id": _uid(row.get("record_id")),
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
            if len(window_records) < attempt_threshold:
                continue
            if last_alert_end is not None and start <= last_alert_end:
                continue
            alerts.append(
                {
                    "alert_type": "potential_brute_force",
                    "category": "brute_force",
                    "source_host": source,
                    "destination_ip": destination,
                    "destination_port": port,
                    "protocol": "tcp",
                    "attempt_count": len(window_records),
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
                        f"Observed {len(window_records)} unsuccessful TCP "
                        f"connection attempts from {source} to "
                        f"{destination}:{port} within the "
                        f"{time_window_seconds:g}-second detection window. "
                        "This is potential brute-force activity; connection "
                        "states do not prove authentication failures."
                    ),
                    "confidence": _confidence(
                        len(window_records),
                        attempt_threshold,
                    ),
                }
            )
            last_alert_end = start + window

    return alerts


detect_brute_force = detect_bruteforce


__all__ = [
    "DEFAULT_ATTEMPT_THRESHOLD",
    "DEFAULT_AUTHENTICATION_PORTS",
    "DEFAULT_TIME_WINDOW_SECONDS",
    "detect_bruteforce",
    "detect_brute_force",
]
