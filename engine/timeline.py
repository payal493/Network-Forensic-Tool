"""Combine connection records and detector alerts into an incident timeline."""

from __future__ import annotations

from collections.abc import Iterable, Mapping
from typing import Any

import pandas as pd

from pipeline.timestamps import parse_zeek_timestamp


def _parse_timestamp(value: object) -> pd.Timestamp | None:
    return parse_zeek_timestamp(value)


def _first_timestamp(values: object) -> pd.Timestamp | None:
    if isinstance(values, (list, tuple)):
        parsed = [_parse_timestamp(value) for value in values]
        valid = [value for value in parsed if value is not None]
        return min(valid) if valid else None
    return _parse_timestamp(values)


def _value_or_none(value: object) -> object:
    try:
        return None if pd.isna(value) else value
    except (TypeError, ValueError):
        return value


def _connection_events(conn_df: pd.DataFrame) -> list[dict[str, Any]]:
    if conn_df.empty:
        return []
    timestamp_columns = [
        column
        for column in ("ts", "ts_conn", "ts_dns")
        if column in conn_df.columns
    ]
    if not timestamp_columns:
        return []

    events: list[dict[str, Any]] = []
    for row in conn_df.to_dict(orient="records"):
        timestamp = next(
            (
                _parse_timestamp(row.get(column))
                for column in timestamp_columns
                if _parse_timestamp(row.get(column)) is not None
            ),
            None,
        )
        if timestamp is None:
            continue
        events.append(
            {
                "event_type": "connection",
                "timestamp": timestamp,
                "source_host": _value_or_none(row.get("id.orig_h")),
                "destination_ip": _value_or_none(row.get("id.resp_h")),
                "queried_domain": _value_or_none(row.get("query")),
                "protocol": _value_or_none(row.get("proto")),
                "evidence_uid": _value_or_none(row.get("uid")),
                "severity": None,
                "confidence": None,
                "explanation": "Zeek connection record",
            }
        )
    return events


def _alert_event(
    alert: Mapping[str, Any],
    event_type: str,
) -> dict[str, Any] | None:
    timestamp = _first_timestamp(
        alert.get("timestamps", alert.get("timestamp"))
    )
    if timestamp is None:
        return None

    lateral = event_type == "lateral_movement"
    flood = event_type == "ddos_flood"
    brute_force = event_type == "brute_force"
    port_scan = event_type == "port_scan"
    c2_beaconing = event_type == "c2_beaconing"
    evidence = (
        alert.get("evidence_uids")
        if event_type in {
            "lateral_movement",
            "ddos_flood",
            "brute_force",
            "port_scan",
            "c2_beaconing",
        }
        else alert.get("evidence_uid")
    )
    event = {
        "event_type": event_type,
        "timestamp": timestamp,
        "source_host": alert.get("source_host"),
        "destination_ip": alert.get("destination_ip"),
        "queried_domain": alert.get("queried_domain"),
        "protocol": alert.get("protocol"),
        "evidence_uid": evidence,
        "severity": alert.get("severity"),
        "confidence": alert.get("confidence"),
        "explanation": alert.get("reason", f"{event_type} detection"),
    }
    if lateral:
        event["targets"] = alert.get("targets")
        event["evidence_timestamps"] = alert.get("timestamps")
    elif "outbound_bytes" in alert:
        event["outbound_bytes"] = alert["outbound_bytes"]
    elif "anomaly_indicators" in alert:
        event["anomaly_indicators"] = alert["anomaly_indicators"]
    elif flood:
        event["destination_port"] = alert.get("destination_port")
        event["connection_count"] = alert.get("connection_count")
        event["incomplete_connection_count"] = alert.get(
            "incomplete_connection_count"
        )
        event["detection_window"] = alert.get("detection_window")
    elif c2_beaconing:
        event["destination_port"] = alert.get("destination_port")
        event["attempt_count"] = alert.get("attempt_count")
        event["protocol"] = alert.get("protocol")
        event["observed_intervals"] = alert.get("observed_intervals")
        event["interval_cv"] = alert.get("interval_cv")
        event["median_interval_seconds"] = alert.get(
            "median_interval_seconds"
        )
        event["detection_window"] = alert.get("detection_window")
    elif brute_force:
        event["destination_port"] = alert.get("destination_port")
        event["attempt_count"] = alert.get("attempt_count")
        event["detection_window"] = alert.get("detection_window")
    elif port_scan:
        event["scan_type"] = alert.get("scan_type")
        event["destination_port"] = alert.get("destination_port")
        event["attempt_count"] = alert.get("attempt_count")
        event["unique_ports"] = alert.get("unique_ports")
        event["unique_destinations"] = alert.get("unique_destinations")
        event["detection_window"] = alert.get("detection_window")
    elif event_type == "http_attacks":
        event["category"] = alert.get("category")
        event["destination_port"] = alert.get("destination_port")
        event["attempt_count"] = alert.get("attempt_count")
        event["method"] = alert.get("method")
        event["uri"] = alert.get("uri")
        event["rule"] = alert.get("rule")
        event["detection_window"] = alert.get("detection_window")
    return event


def _alert_events(
    alerts: Iterable[Mapping[str, Any]] | None,
    event_type: str,
) -> list[dict[str, Any]]:
    if alerts is None:
        return []
    events: list[dict[str, Any]] = []
    for alert in alerts:
        if not isinstance(alert, Mapping):
            continue
        event = _alert_event(alert, event_type)
        if event is not None:
            events.append(event)
    return events


def build_timeline(
    conn_df: pd.DataFrame,
    lateral_alerts: Iterable[Mapping[str, Any]] | None = None,
    exfil_alerts: Iterable[Mapping[str, Any]] | None = None,
    dns_alerts: Iterable[Mapping[str, Any]] | None = None,
    flood_alerts: Iterable[Mapping[str, Any]] | None = None,
    brute_force_alerts: Iterable[Mapping[str, Any]] | None = None,
    portscan_alerts: Iterable[Mapping[str, Any]] | None = None,
    c2_beaconing_alerts: Iterable[Mapping[str, Any]] | None = None,
    http_alerts: Iterable[Mapping[str, Any]] | None = None,
) -> list[dict[str, Any]]:
    """Build a chronological timeline from records and existing alerts.

    ``conn_df`` is the DataFrame from ``pipeline.ingest.ingest_logs`` or a
    compatible connection/DNS DataFrame. Detector arguments are the lists
    returned by the lateral, exfiltration, and DNS detector functions. Invalid
    timestamps are skipped; all other evidence values are preserved.
    """
    events = _connection_events(conn_df)
    events.extend(_alert_events(lateral_alerts, "lateral_movement"))
    events.extend(_alert_events(exfil_alerts, "exfiltration"))
    events.extend(_alert_events(dns_alerts, "dns_anomaly"))
    events.extend(_alert_events(flood_alerts, "ddos_flood"))
    events.extend(_alert_events(brute_force_alerts, "brute_force"))
    events.extend(_alert_events(portscan_alerts, "port_scan"))
    events.extend(_alert_events(c2_beaconing_alerts, "c2_beaconing"))
    events.extend(_alert_events(http_alerts, "http_attacks"))

    event_order = {
        "connection": 0,
        "lateral_movement": 1,
        "exfiltration": 2,
        "dns_anomaly": 3,
        "ddos_flood": 4,
        "brute_force": 5,
        "port_scan": 6,
        "c2_beaconing": 7,
        "http_attacks": 8,
    }
    events.sort(
        key=lambda event: (
            event["timestamp"],
            event_order.get(event["event_type"], 99),
            str(event.get("evidence_uid")),
            str(event.get("source_host")),
            str(event.get("explanation")),
        )
    )
    return events


__all__ = ["build_timeline"]
