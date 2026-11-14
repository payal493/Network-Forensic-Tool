"""Detect potential vertical, horizontal, and broad port scans."""

from __future__ import annotations

from collections.abc import Mapping
from numbers import Real
from typing import Any

import pandas as pd

from pipeline.timestamps import parse_zeek_timestamp


DEFAULT_VERTICAL_THRESHOLD = 10
DEFAULT_HORIZONTAL_THRESHOLD = 10
DEFAULT_BROAD_THRESHOLD = 20
DEFAULT_BROAD_PORT_THRESHOLD = 3
DEFAULT_BROAD_DESTINATION_THRESHOLD = 3
DEFAULT_TIME_WINDOW_SECONDS = 60


def _port(value: object) -> int | None:
    try:
        parsed = pd.to_numeric(value, errors="coerce")
        if pd.isna(parsed):
            return None
        parsed = int(parsed)
    except (TypeError, ValueError, OverflowError):
        return None
    return parsed if 1 <= parsed <= 65535 else None


def _clean(value: object) -> object:
    try:
        return None if pd.isna(value) else value
    except (TypeError, ValueError):
        return value


def _validate(
    vertical_threshold: object,
    horizontal_threshold: object,
    broad_threshold: object,
    broad_port_threshold: object,
    broad_destination_threshold: object,
    time_window_seconds: object,
) -> None:
    for name, value in (
        ("vertical_threshold", vertical_threshold),
        ("horizontal_threshold", horizontal_threshold),
        ("broad_threshold", broad_threshold),
        ("broad_port_threshold", broad_port_threshold),
        ("broad_destination_threshold", broad_destination_threshold),
    ):
        if isinstance(value, bool) or not isinstance(value, int) or value < 1:
            raise ValueError(f"{name} must be a positive integer")
    if (
        isinstance(time_window_seconds, bool)
        or not isinstance(time_window_seconds, Real)
        or time_window_seconds < 0
    ):
        raise ValueError("time_window_seconds must be a non-negative number")


def _records(conn_df: pd.DataFrame) -> list[dict[str, Any]]:
    required = {"ts", "id.orig_h", "id.resp_h", "id.resp_p"}
    if conn_df.empty or not required.issubset(conn_df.columns):
        return []

    records: list[dict[str, Any]] = []
    seen: set[tuple[object, ...]] = set()
    for row in conn_df.to_dict(orient="records"):
        source = row.get("id.orig_h")
        destination = row.get("id.resp_h")
        protocol = row.get("proto")
        timestamp = parse_zeek_timestamp(row.get("ts"))
        port = _port(row.get("id.resp_p"))
        protocol = (
            protocol.strip().lower()
            if isinstance(protocol, str)
            else ""
        )
        if (
            not isinstance(source, str)
            or not source
            or not isinstance(destination, str)
            or not destination
            or protocol not in {"tcp", "udp"}
            or timestamp is None
            or port is None
        ):
            continue
        uid = _clean(row.get("uid"))
        identity = (
            "record",
            str(uid),
            str(timestamp),
            source,
            destination,
            port,
            str(_clean(row.get("id.orig_p"))),
            str(_clean(row.get("proto"))),
        )
        if identity in seen:
            continue
        seen.add(identity)
        records.append({
            "source": source,
            "destination": destination,
            "protocol": protocol,
            "port": port,
            "timestamp": timestamp,
            "original_timestamp": _clean(row.get("ts")),
            "uid": uid,
            "record_id": _clean(row.get("record_id")),
            "record": {
                key: _clean(row.get(key))
                for key in (
                    "ts",
                    "uid",
                    "record_id",
                    "id.orig_h",
                    "id.orig_p",
                    "id.resp_h",
                    "id.resp_p",
                    "proto",
                    "service",
                    "conn_state",
                    "duration",
                    "orig_bytes",
                    "resp_bytes",
                )
                if key in row
            },
        })
    return records


def _confidence(attempts: int, threshold: int, unique_count: int) -> float:
    excess = max(0.0, attempts / threshold - 1.0)
    diversity = min(0.2, max(0, unique_count - threshold) / threshold * 0.1)
    return round(min(1.0, 0.5 + min(0.3, excess * 0.2) + diversity), 2)


def _scan_alert(
    scan_type: str,
    records: list[dict[str, Any]],
    *,
    threshold: int,
    window_seconds: float,
) -> dict[str, Any]:
    source = records[0]["source"]
    protocol = records[0]["protocol"]
    destinations = sorted({record["destination"] for record in records})
    ports = sorted({record["port"] for record in records})
    destination_ip = destinations[0] if scan_type == "vertical" else None
    destination_port = ports[0] if scan_type == "horizontal" else None
    return {
        "alert_type": f"potential_{scan_type}_port_scan",
        "category": "port_scan",
        "scan_type": scan_type,
        "source_host": source,
        "protocol": protocol,
        "destination_ip": destination_ip,
        "destination_port": destination_port,
        "attempt_count": len(records),
        "unique_ports": ports,
        "unique_destinations": destinations,
        "timestamp": records[-1]["original_timestamp"],
        "detection_window": {
            "start": records[0]["original_timestamp"],
            "end": records[-1]["original_timestamp"],
        },
        "confidence": _confidence(
            len(records),
            threshold,
            len(ports) if scan_type == "vertical" else len(destinations),
        ),
        "reason": (
            f"Observed {len(records)} connection attempts from {source} "
            f"covering {len(ports)} unique destination port(s) across "
            f"{len(destinations)} destination host(s) within the "
            f"{window_seconds:g}-second detection window. This is potential "
            "port-scanning activity; connection records do not establish "
            "successful compromise."
        ),
        "evidence_uids": [
            record["uid"] for record in records if record["uid"] is not None
        ],
        "evidence_record_ids": [
            record["record_id"]
            for record in records
            if record["record_id"] is not None
        ],
        "evidence_records": [record["record"] for record in records],
    }


def _windows(
    records: list[dict[str, Any]],
    key_fields: tuple[str, ...],
    threshold: int,
    window: pd.Timedelta,
    qualifies: Any,
    scan_type: str,
    window_seconds: float,
) -> list[dict[str, Any]]:
    grouped: dict[tuple[object, ...], list[dict[str, Any]]] = {}
    for record in records:
        grouped.setdefault(
            tuple(record[field] for field in key_fields), []
        ).append(record)

    alerts: list[dict[str, Any]] = []
    for group in grouped.values():
        group.sort(key=lambda item: item["timestamp"])
        last_alert_end: pd.Timestamp | None = None
        for left, start_record in enumerate(group):
            end = left
            while (
                end < len(group)
                and group[end]["timestamp"] <= start_record["timestamp"] + window
            ):
                end += 1
            selected = group[left:end]
            if len(selected) < threshold or not qualifies(selected):
                continue
            if (
                last_alert_end is not None
                and start_record["timestamp"] <= last_alert_end
            ):
                continue
            alerts.append(_scan_alert(
                scan_type,
                selected,
                threshold=threshold,
                window_seconds=window_seconds,
            ))
            last_alert_end = start_record["timestamp"] + window
    return alerts


def detect_port_scans(
    conn_df: pd.DataFrame,
    vertical_threshold: int = DEFAULT_VERTICAL_THRESHOLD,
    horizontal_threshold: int = DEFAULT_HORIZONTAL_THRESHOLD,
    broad_threshold: int = DEFAULT_BROAD_THRESHOLD,
    broad_port_threshold: int = DEFAULT_BROAD_PORT_THRESHOLD,
    broad_destination_threshold: int = DEFAULT_BROAD_DESTINATION_THRESHOLD,
    time_window_seconds: float = DEFAULT_TIME_WINDOW_SECONDS,
) -> list[dict[str, Any]]:
    """Find potential port scans in Zeek connection records.

    Connection states are retained as evidence but are not interpreted as
    proof of a successful or unsuccessful connection.
    """
    _validate(
        vertical_threshold,
        horizontal_threshold,
        broad_threshold,
        broad_port_threshold,
        broad_destination_threshold,
        time_window_seconds,
    )
    records = _records(conn_df)
    if not records:
        return []
    window = pd.Timedelta(seconds=float(time_window_seconds))
    alerts = _windows(
        records,
        ("source", "destination", "protocol"),
        vertical_threshold,
        window,
        lambda selected: len({item["port"] for item in selected})
        >= vertical_threshold,
        "vertical",
        time_window_seconds,
    )
    alerts.extend(_windows(
        records,
        ("source", "port", "protocol"),
        horizontal_threshold,
        window,
        lambda selected: len({item["destination"] for item in selected})
        >= horizontal_threshold,
        "horizontal",
        time_window_seconds,
    ))
    alerts.extend(_windows(
        records,
        ("source", "protocol"),
        broad_threshold,
        window,
        lambda selected: (
            len({item["port"] for item in selected}) >= broad_port_threshold
            and len({item["destination"] for item in selected})
            >= broad_destination_threshold
        ),
        "broad",
        time_window_seconds,
    ))
    return alerts


detect_portscan = detect_port_scans

__all__ = [
    "DEFAULT_BROAD_DESTINATION_THRESHOLD",
    "DEFAULT_BROAD_PORT_THRESHOLD",
    "DEFAULT_BROAD_THRESHOLD",
    "DEFAULT_HORIZONTAL_THRESHOLD",
    "DEFAULT_TIME_WINDOW_SECONDS",
    "DEFAULT_VERTICAL_THRESHOLD",
    "detect_port_scans",
    "detect_portscan",
]
