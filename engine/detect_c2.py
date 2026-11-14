"""Detect potential periodic command-and-control beaconing activity."""

from __future__ import annotations

from numbers import Real
from typing import Any

import pandas as pd

from pipeline.timestamps import parse_zeek_timestamp


DEFAULT_MIN_CONNECTIONS = 6
DEFAULT_OBSERVATION_WINDOW_SECONDS = 900
DEFAULT_MIN_OBSERVATION_SECONDS = 60
DEFAULT_PERIODICITY_TOLERANCE = 0.20


def _clean(value: object) -> object:
    try:
        return None if pd.isna(value) else value
    except (TypeError, ValueError):
        return value


def _port(value: object) -> int | None:
    try:
        parsed = pd.to_numeric(value, errors="coerce")
        if pd.isna(parsed):
            return None
        parsed = int(parsed)
    except (TypeError, ValueError, OverflowError):
        return None
    return parsed if 1 <= parsed <= 65535 else None


def _duration(value: object) -> float | None:
    try:
        parsed = pd.to_numeric(value, errors="coerce")
        if pd.isna(parsed):
            return None
        parsed = float(parsed)
    except (TypeError, ValueError, OverflowError):
        return None
    return parsed if parsed >= 0 else None


def _validate(
    min_connections: object,
    observation_window_seconds: object,
    min_observation_seconds: object,
    periodicity_tolerance: object,
) -> None:
    if (
        isinstance(min_connections, bool)
        or not isinstance(min_connections, int)
        or min_connections < 3
    ):
        raise ValueError("min_connections must be an integer of at least 3")
    for name, value in (
        ("observation_window_seconds", observation_window_seconds),
        ("min_observation_seconds", min_observation_seconds),
        ("periodicity_tolerance", periodicity_tolerance),
    ):
        if (
            isinstance(value, bool)
            or not isinstance(value, Real)
            or value < 0
        ):
            raise ValueError(f"{name} must be a non-negative number")
    if periodicity_tolerance > 1:
        raise ValueError("periodicity_tolerance must not exceed 1")
    if min_observation_seconds > observation_window_seconds:
        raise ValueError(
            "min_observation_seconds must not exceed "
            "observation_window_seconds"
        )


def _records(conn_df: pd.DataFrame) -> list[dict[str, Any]]:
    required = {
        "ts",
        "id.orig_h",
        "id.resp_h",
        "id.resp_p",
        "proto",
    }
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
        protocol = protocol.strip().lower() if isinstance(protocol, str) else ""
        if (
            not isinstance(source, str)
            or not source
            or not isinstance(destination, str)
            or not destination
            or not protocol
            or timestamp is None
            or port is None
        ):
            continue

        uid = _clean(row.get("uid"))
        record_id = _clean(row.get("record_id"))
        identity = (
            ("uid", str(uid))
            if uid is not None
            else (
                "record",
                str(record_id),
                str(timestamp),
                source,
                destination,
                port,
                protocol,
            )
        )
        if identity in seen:
            continue
        seen.add(identity)
        records.append({
            "source": source,
            "destination": destination,
            "port": port,
            "protocol": protocol,
            "timestamp": timestamp,
            "original_timestamp": _clean(row.get("ts")),
            "uid": uid,
            "record_id": record_id,
            "duration": _duration(row.get("duration")),
            "record": {
                key: _clean(row.get(key))
                for key in (
                    "ts",
                    "uid",
                    "record_id",
                    "source_log",
                    "id.orig_h",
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


def _metrics(records: list[dict[str, Any]]) -> tuple[list[float], float, float]:
    intervals = [
        (current["timestamp"] - previous["timestamp"]).total_seconds()
        for previous, current in zip(records, records[1:])
    ]
    interval_series = pd.Series(intervals, dtype="float64")
    median_interval = float(interval_series.median())
    if median_interval <= 0:
        return intervals, median_interval, float("inf")
    median_deviation = float(
        (interval_series - median_interval).abs().median()
        / median_interval
    )
    return intervals, median_interval, median_deviation


def _alert(
    records: list[dict[str, Any]],
    intervals: list[float],
    median_interval: float,
    median_deviation: float,
    *,
    tolerance: float,
) -> dict[str, Any]:
    interval_series = pd.Series(intervals, dtype="float64")
    mean_interval = float(interval_series.mean())
    interval_cv = (
        float(interval_series.std(ddof=0) / mean_interval)
        if mean_interval > 0
        else float("inf")
    )
    observation_duration = (
        records[-1]["timestamp"] - records[0]["timestamp"]
    ).total_seconds()
    durations = [
        record["duration"]
        for record in records
        if record["duration"] is not None
    ]
    regularity = max(interval_cv, median_deviation)
    confidence = round(
        min(
            1.0,
            0.55
            + min(0.25, len(records) / 20)
            + max(0.0, tolerance - regularity),
        ),
        2,
    )
    source = records[0]["source"]
    destination = records[0]["destination"]
    port = records[0]["port"]
    protocol = records[0]["protocol"]
    return {
        "alert_type": "potential_c2_beaconing",
        "category": "c2_beaconing",
        "source_host": source,
        "destination_ip": destination,
        "destination_port": port,
        "protocol": protocol,
        "attempt_count": len(records),
        "observed_intervals": intervals,
        "median_interval_seconds": round(median_interval, 3),
        "interval_cv": round(interval_cv, 5),
        "median_interval_deviation": round(median_deviation, 5),
        "observation_duration_seconds": observation_duration,
        "average_duration_seconds": (
            round(sum(durations) / len(durations), 3)
            if durations
            else None
        ),
        "timestamp": records[-1]["original_timestamp"],
        "detection_window": {
            "start": records[0]["original_timestamp"],
            "end": records[-1]["original_timestamp"],
        },
        "confidence": confidence,
        "reason": (
            f"Observed {len(records)} {protocol.upper()} connections from "
            f"{source} to {destination}:{port} with a median interval of "
            f"{median_interval:g} seconds and interval CV of "
            f"{interval_cv:.3f} over {observation_duration:g} seconds. "
            "This is potential periodic beaconing activity, not confirmation "
            "of C2 infrastructure or malware."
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


def detect_c2_beaconing(
    conn_df: pd.DataFrame,
    min_connections: int = DEFAULT_MIN_CONNECTIONS,
    observation_window_seconds: float = DEFAULT_OBSERVATION_WINDOW_SECONDS,
    min_observation_seconds: float = DEFAULT_MIN_OBSERVATION_SECONDS,
    periodicity_tolerance: float = DEFAULT_PERIODICITY_TOLERANCE,
) -> list[dict[str, Any]]:
    """Find potential periodic beaconing in Zeek connection records."""
    _validate(
        min_connections,
        observation_window_seconds,
        min_observation_seconds,
        periodicity_tolerance,
    )
    records = _records(conn_df)
    if not records:
        return []

    grouped: dict[tuple[str, str, int, str], list[dict[str, Any]]] = {}
    for record in records:
        key = (
            record["source"],
            record["destination"],
            record["port"],
            record["protocol"],
        )
        grouped.setdefault(key, []).append(record)

    alerts: list[dict[str, Any]] = []
    window = pd.Timedelta(seconds=float(observation_window_seconds))
    for group in grouped.values():
        group.sort(key=lambda record: record["timestamp"])
        last_alert_end: pd.Timestamp | None = None
        for left, start_record in enumerate(group):
            right = left
            while (
                right < len(group)
                and group[right]["timestamp"]
                <= start_record["timestamp"] + window
            ):
                right += 1
            selected = group[left:right]
            if len(selected) < min_connections:
                continue
            observation_duration = (
                selected[-1]["timestamp"] - selected[0]["timestamp"]
            ).total_seconds()
            if observation_duration < min_observation_seconds:
                continue
            intervals, median_interval, median_deviation = _metrics(selected)
            interval_series = pd.Series(intervals, dtype="float64")
            mean_interval = float(interval_series.mean())
            interval_cv = (
                float(interval_series.std(ddof=0) / mean_interval)
                if mean_interval > 0
                else float("inf")
            )
            if (
                interval_cv > periodicity_tolerance
                or median_deviation > periodicity_tolerance
            ):
                continue
            if (
                last_alert_end is not None
                and start_record["timestamp"] <= last_alert_end
            ):
                continue
            alerts.append(_alert(
                selected,
                intervals,
                median_interval,
                median_deviation,
                tolerance=periodicity_tolerance,
            ))
            last_alert_end = start_record["timestamp"] + window
    return alerts


detect_c2 = detect_c2_beaconing

__all__ = [
    "DEFAULT_MIN_CONNECTIONS",
    "DEFAULT_MIN_OBSERVATION_SECONDS",
    "DEFAULT_OBSERVATION_WINDOW_SECONDS",
    "DEFAULT_PERIODICITY_TOLERANCE",
    "detect_c2",
    "detect_c2_beaconing",
]
