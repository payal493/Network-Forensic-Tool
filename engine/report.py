"""Serialize analysis results into portable JSON forensic reports."""

from __future__ import annotations

import json
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Mapping

import networkx as nx
import pandas as pd


def _json_safe(value: Any) -> Any:
    """Convert common analysis values into JSON-compatible values."""
    if value is None:
        return None

    if isinstance(value, (pd.Timestamp, datetime)):
        if pd.isna(value):
            return None
        timestamp = pd.Timestamp(value)
        if timestamp.tzinfo is None:
            timestamp = timestamp.tz_localize("UTC")
        else:
            timestamp = timestamp.tz_convert("UTC")
        return timestamp.isoformat().replace("+00:00", "Z")

    if isinstance(value, Mapping):
        return {str(key): _json_safe(item) for key, item in value.items()}

    if isinstance(value, (set, frozenset)):
        return sorted((_json_safe(item) for item in value), key=str)

    if isinstance(value, (list, tuple)):
        return [_json_safe(item) for item in value]

    if isinstance(value, (pd.Series,)):
        return [_json_safe(item) for item in value.tolist()]

    if isinstance(value, pd.DataFrame):
        return _json_safe(value.to_dict(orient="records"))

    if hasattr(value, "item") and callable(value.item):
        try:
            return _json_safe(value.item())
        except (ValueError, TypeError):
            pass

    try:
        if pd.isna(value):
            return None
    except (TypeError, ValueError):
        pass

    if isinstance(value, (str, int, float, bool)):
        return value

    return str(value)


def build_report(result: Mapping[str, Any]) -> dict[str, Any]:
    """Build a JSON-safe report without modifying the supplied analysis result."""
    graph = result.get("graph")
    if graph is None:
        graph = nx.DiGraph()
    if not isinstance(graph, nx.Graph):
        raise TypeError("result['graph'] must be a NetworkX graph")

    nodes = [
        {"id": node, **dict(attributes)}
        for node, attributes in graph.nodes(data=True)
    ]
    edges = [
        {
            "source": source,
            "destination": destination,
            **dict(attributes),
        }
        for source, destination, attributes in graph.edges(data=True)
    ]

    return _json_safe({
        "report_version": 1,
        "generated_at": datetime.now(timezone.utc),
        "summary": {
            "connection_count": len(result.get("connections", [])),
            "lateral_alert_count": len(result.get("lateral_alerts", [])),
            "exfil_alert_count": len(result.get("exfil_alerts", [])),
            "dns_alert_count": len(result.get("dns_alerts", [])),
            "flood_alert_count": len(result.get("flood_alerts", [])),
            "brute_force_alert_count": len(
                result.get("brute_force_alerts", [])
            ),
            "port_scan_alert_count": len(result.get("portscan_alerts", [])),
            "c2_beaconing_alert_count": len(
                result.get("c2_beaconing_alerts", [])
            ),
            "http_alert_count": len(result.get("http_alerts", [])),
            "http_record_count": len(result.get("http_records", [])),
            "timeline_event_count": len(result.get("timeline", [])),
            "graph_node_count": graph.number_of_nodes(),
            "graph_edge_count": graph.number_of_edges(),
        },
        "baseline": result.get("baseline", {}),
        "alerts": {
            "lateral_movement": result.get("lateral_alerts", []),
            "exfiltration": result.get("exfil_alerts", []),
            "dns_anomalies": result.get("dns_alerts", []),
            "ddos_flood": result.get("flood_alerts", []),
            "brute_force": result.get("brute_force_alerts", []),
            "port_scan": result.get("portscan_alerts", []),
            "c2_beaconing": result.get("c2_beaconing_alerts", []),
            "http_attacks": result.get("http_alerts", []),
        },
        "http_records": result.get("http_records", []),
        "timeline": result.get("timeline", []),
        "graph": {"nodes": nodes, "edges": edges},
    })


def save_report(
    result: Mapping[str, Any],
    output_path: str | Path,
) -> Path:
    """Write a report to an explicit path, refusing to overwrite existing files."""
    path = Path(output_path)
    if path.exists():
        raise FileExistsError(f"Report already exists: {path}")

    report = build_report(result)
    serialized = json.dumps(report, indent=2, sort_keys=True, allow_nan=False)

    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("x", encoding="utf-8") as report_file:
        report_file.write(serialized)
        report_file.write("\n")

    return path


__all__ = ["build_report", "save_report"]
