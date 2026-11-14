"""Detect conservative HTTP attack indicators from Zeek http.log records."""

from __future__ import annotations

import re
from collections.abc import Iterable
from numbers import Real
from typing import Any
from urllib.parse import unquote

import pandas as pd

from pipeline.timestamps import parse_zeek_timestamp


DEFAULT_ENUMERATION_THRESHOLD = 8
DEFAULT_FLOOD_THRESHOLD = 50
DEFAULT_TIME_WINDOW_SECONDS = 60
_ENUMERATION_PATHS = frozenset({
    "/admin",
    "/administrator",
    "/.env",
    "/.git",
    "/config.php",
    "/login",
    "/phpmyadmin",
    "/server-status",
    "/wp-admin",
    "/wp-login.php",
})
_SQL_PATTERNS = (
    re.compile(r"\bunion\s+(?:all\s+)?select\b", re.I),
    re.compile(r"(?:\bor\b|\band\b)\s+[\w'\"-]+\s*=\s*[\w'\"-]+", re.I),
    re.compile(
        r"(?:--|/\*|\*/|;\s*(?:select|drop|insert|update|delete)\b)",
        re.I,
    ),
)
_XSS_PATTERNS = (
    re.compile(r"<\s*script\b", re.I),
    re.compile(r"\bon(?:error|load|mouseover|focus)\s*=", re.I),
    re.compile(r"javascript\s*:", re.I),
)
_TRAVERSAL_PATTERN = re.compile(r"(?:\.\./|%2e%2e%2f|%2f\.\.%2f)", re.I)


def _clean(value: object) -> object:
    try:
        return None if pd.isna(value) else value
    except (TypeError, ValueError):
        return value


def _text(value: object) -> str:
    return value.strip() if isinstance(value, str) else ""


def _stable_record_identity(
    row: dict[str, Any],
) -> tuple[str, str, str] | None:
    record_id = _clean(row.get("record_id"))
    if record_id is not None and _text(record_id):
        return (
            "record_id",
            _text(row.get("source_log")) or "http.log",
            str(record_id),
        )

    record_offset = _clean(row.get("record_offset"))
    source_log = _text(row.get("source_log"))
    if record_offset is not None and source_log:
        return ("record_offset", source_log, str(record_offset))
    return None


def _port(value: object) -> int | None:
    try:
        parsed = pd.to_numeric(value, errors="coerce")
        if pd.isna(parsed):
            return None
        parsed = int(parsed)
    except (TypeError, ValueError, OverflowError):
        return None
    return parsed if 1 <= parsed <= 65535 else None


def _decoded_uri(value: object) -> str:
    decoded = _text(value)
    for _ in range(3):
        next_value = unquote(decoded)
        if next_value == decoded:
            break
        decoded = next_value
    return decoded


def _validate(
    enumeration_threshold: object,
    flood_threshold: object,
    time_window_seconds: object,
) -> None:
    for name, value in (
        ("enumeration_threshold", enumeration_threshold),
        ("flood_threshold", flood_threshold),
    ):
        if isinstance(value, bool) or not isinstance(value, int) or value < 1:
            raise ValueError(f"{name} must be a positive integer")
    if (
        isinstance(time_window_seconds, bool)
        or not isinstance(time_window_seconds, Real)
        or time_window_seconds < 0
    ):
        raise ValueError("time_window_seconds must be a non-negative number")


def _records(http_df: pd.DataFrame) -> list[dict[str, Any]]:
    required = {"ts", "uid", "id.orig_h", "id.resp_h", "id.resp_p"}
    if http_df.empty or not required.issubset(http_df.columns):
        return []
    records: list[dict[str, Any]] = []
    seen: set[tuple[str, ...]] = set()
    for row in http_df.to_dict(orient="records"):
        timestamp = parse_zeek_timestamp(row.get("ts"))
        source = row.get("id.orig_h")
        destination = row.get("id.resp_h")
        port = _port(row.get("id.resp_p"))
        uid = _clean(row.get("uid"))
        if (
            timestamp is None
            or not isinstance(source, str)
            or not source
            or not isinstance(destination, str)
            or not destination
            or port is None
            or uid is None
        ):
            continue
        identity = _stable_record_identity(row)
        if identity is not None:
            if identity in seen:
                continue
            seen.add(identity)
        uri = _decoded_uri(row.get("uri"))
        record = {
            "timestamp": timestamp,
            "original_timestamp": _clean(row.get("ts")),
            "source": source,
            "destination": destination,
            "port": port,
            "uid": uid,
            "record_id": _clean(row.get("record_id")),
            "uri": uri,
            "method": _text(row.get("method")).upper(),
            "host": _text(row.get("host")),
            "user_agent": _text(row.get("user_agent")),
            "record": {
                key: _clean(row.get(key))
                for key in (
                    "ts",
                    "uid",
                    "source_log",
                    "record_id",
                    "record_offset",
                    "id.orig_h",
                    "id.resp_h",
                    "id.resp_p",
                    "method",
                    "host",
                    "uri",
                    "user_agent",
                    "status_code",
                    "request_body_len",
                    "response_body_len",
                )
                if key in row
            },
        }
        records.append(record)
    return records


def _alert(
    category: str,
    records: list[dict[str, Any]],
    reason: str,
    *,
    rule: str | None = None,
) -> dict[str, Any]:
    first = records[0]
    return {
        "alert_type": f"potential_{category}",
        "category": f"http_{category}",
        "source_host": first["source"],
        "destination_ip": first["destination"],
        "destination_port": first["port"],
        "protocol": "http",
        "method": first["method"],
        "host": first["host"],
        "uri": first["uri"],
        "user_agent": first["user_agent"] or None,
        "attempt_count": len(records),
        "timestamp": records[-1]["original_timestamp"],
        "detection_window": {
            "start": records[0]["original_timestamp"],
            "end": records[-1]["original_timestamp"],
        },
        "rule": rule,
        "confidence": round(min(1.0, 0.55 + min(0.35, len(records) / 100)), 2),
        "reason": reason,
        "evidence_uids": [record["uid"] for record in records],
        "evidence_record_ids": [
            record["record_id"]
            for record in records
            if record["record_id"] is not None
        ],
        "evidence_records": [record["record"] for record in records],
        "correlated_connection_uids": [
            record["connection_uid"]
            for record in records
            if record.get("connection_uid") is not None
        ],
    }


def _group(
    records: list[dict[str, Any]],
    window_seconds: float,
) -> Iterable[list[dict[str, Any]]]:
    grouped: dict[tuple[str, str, int], list[dict[str, Any]]] = {}
    for record in records:
        grouped.setdefault(
            (record["source"], record["destination"], record["port"]),
            [],
        ).append(record)
    window = pd.Timedelta(seconds=float(window_seconds))
    for group in grouped.values():
        group.sort(key=lambda record: record["timestamp"])
        for left, start in enumerate(group):
            right = left
            while (
                right < len(group)
                and group[right]["timestamp"] <= start["timestamp"] + window
            ):
                right += 1
            yield group[left:right]


def detect_http_attacks(
    http_df: pd.DataFrame,
    connection_df: pd.DataFrame | None = None,
    enumeration_threshold: int = DEFAULT_ENUMERATION_THRESHOLD,
    flood_threshold: int = DEFAULT_FLOOD_THRESHOLD,
    time_window_seconds: float = DEFAULT_TIME_WINDOW_SECONDS,
) -> list[dict[str, Any]]:
    """Detect suspicious HTTP request indicators, not confirmed exploitation."""
    _validate(
        enumeration_threshold,
        flood_threshold,
        time_window_seconds,
    )
    records = _records(http_df)
    if not records:
        return []
    connection_uids = (
        set(connection_df["uid"].dropna().astype(str))
        if connection_df is not None
        and "uid" in connection_df.columns
        else set()
    )
    for record in records:
        if str(record["uid"]) in connection_uids:
            record["connection_uid"] = record["uid"]

    alerts: list[dict[str, Any]] = []
    grouped_alerts: dict[tuple[object, ...], dict[str, Any]] = {}

    def add_alert(alert: dict[str, Any]) -> None:
        key = (
            alert["category"],
            alert["source_host"],
            alert["destination_ip"],
            alert["destination_port"],
            alert.get("rule"),
            alert["detection_window"]["start"],
        )
        current = grouped_alerts.get(key)
        if current is None or alert["attempt_count"] > current["attempt_count"]:
            grouped_alerts[key] = alert
    for record in records:
        uri = record["uri"]
        normalized = uri.lower()
        for pattern, category, rule in (
            (_SQL_PATTERNS, "sqli", "sql_injection_pattern"),
            (_XSS_PATTERNS, "xss", "xss_pattern"),
        ):
            match = next((item.search(uri) for item in pattern if item.search(uri)), None)
            if match:
                add_alert(_alert(
                    category,
                    [record],
                    f"HTTP URI matched a potential {category.upper()} indicator.",
                    rule=rule,
                ))
                break
        if _TRAVERSAL_PATTERN.search(uri.lower()) or "../" in normalized:
            add_alert(_alert(
                "directory_traversal",
                [record],
                "HTTP URI contains a raw or encoded directory traversal pattern.",
                rule="path_traversal",
            ))

    for group in _group(records, time_window_seconds):
        paths = {
            record["uri"].split("?", 1)[0].lower()
            for record in group
        }
        enumeration_records = [
            record
            for record in group
            if record["uri"].split("?", 1)[0].lower() in _ENUMERATION_PATHS
        ]
        if len(enumeration_records) >= enumeration_threshold:
            add_alert(_alert(
                "directory_enumeration",
                enumeration_records,
                f"Observed {len(enumeration_records)} requests to "
                f"administrative or sensitive paths within the "
                f"{time_window_seconds:g}-second window.",
                rule="sensitive_path_repetition",
            ))
        if len(group) >= flood_threshold:
            add_alert(_alert(
                "request_flood",
                group,
                f"Observed {len(group)} HTTP requests within the "
                f"{time_window_seconds:g}-second window. This is separate "
                "from TCP flood detection and does not prove a denial of "
                "service attack.",
                rule="http_request_rate",
            ))
    alerts.extend(grouped_alerts.values())
    return alerts


detect_http = detect_http_attacks

__all__ = [
    "DEFAULT_ENUMERATION_THRESHOLD",
    "DEFAULT_FLOOD_THRESHOLD",
    "DEFAULT_TIME_WINDOW_SECONDS",
    "detect_http",
    "detect_http_attacks",
]
