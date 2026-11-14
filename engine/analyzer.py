"""Orchestrate network ingestion, detectors, graph construction, and timeline."""

from __future__ import annotations

from pathlib import Path
from typing import Any, TypedDict

import networkx as nx
import pandas as pd

from engine.detect_dns import detect_dns_tunneling
from engine.detect_exfil import detect_exfiltration
from engine.detect_flood import detect_flood
from engine.detect_http import detect_http_attacks
from engine.detect_bruteforce import detect_bruteforce
from engine.detect_c2 import detect_c2_beaconing
from engine.detect_lateral import detect_lateral_movement
from engine.detect_portscan import detect_port_scans
from engine.graph import build_graph
from engine.timeline import build_timeline
from pipeline.baseline import DEFAULT_BASELINE_PATH, load_baseline
from pipeline.ingest import (
    DEFAULT_LOG_DIRECTORY,
    ingest_logs,
    read_http_logs,
)


class AnalysisResult(TypedDict):
    """Result returned by :func:`analyze`."""

    connections: pd.DataFrame
    baseline: dict[str, dict[str, Any]]
    lateral_alerts: list[dict[str, Any]]
    exfil_alerts: list[dict[str, Any]]
    dns_alerts: list[dict[str, Any]]
    flood_alerts: list[dict[str, Any]]
    brute_force_alerts: list[dict[str, Any]]
    portscan_alerts: list[dict[str, Any]]
    c2_beaconing_alerts: list[dict[str, Any]]
    http_records: pd.DataFrame
    http_alerts: list[dict[str, Any]]
    graph: nx.DiGraph
    timeline: list[dict[str, Any]]


def _empty_graph() -> nx.DiGraph:
    """Build an empty graph through the existing graph API."""
    return build_graph(pd.DataFrame(columns=["id.orig_h", "id.resp_h"]))


def _build_graph_safely(conn_df: pd.DataFrame) -> nx.DiGraph:
    """Return a graph, treating schema-incomplete input as no graph events."""
    if not {"id.orig_h", "id.resp_h"}.issubset(conn_df.columns):
        return _empty_graph()
    return build_graph(conn_df)


def _normalize_connection_timestamp(conn_df: pd.DataFrame) -> pd.DataFrame:
    """Provide ``ts`` from ``ts_conn`` without mutating the caller's frame."""
    normalized = conn_df.copy()
    if "ts" not in normalized.columns and "ts_conn" in normalized.columns:
        normalized["ts"] = normalized["ts_conn"]
    return normalized


def _dns_detector_input(conn_df: pd.DataFrame) -> pd.DataFrame:
    """Give DNS detection its DNS timestamp when merged logs provide one."""
    dns_input = conn_df.copy()
    if "ts_dns" in dns_input.columns:
        dns_input["ts"] = dns_input["ts_dns"]
    return dns_input


def _load_baseline(path: Path) -> dict[str, dict[str, Any]]:
    """Load a baseline when present, otherwise use an empty baseline."""
    if not path.is_file():
        return {}
    return load_baseline(path)


def analyze(
    conn_df: pd.DataFrame | None = None,
    baseline: dict[str, dict[str, Any]] | None = None,
    log_directory: str | Path = DEFAULT_LOG_DIRECTORY,
    baseline_path: str | Path = DEFAULT_BASELINE_PATH,
    http_df: pd.DataFrame | None = None,
) -> AnalysisResult:
    """Run the existing analysis pipeline and return all analysis artifacts.

    When ``conn_df`` is omitted, data is loaded with
    :func:`pipeline.ingest.ingest_logs`. When ``baseline`` is omitted, the
    JSON profile is loaded with :func:`pipeline.baseline.load_baseline` if
    ``baseline_path`` exists; otherwise an empty baseline is used. The
    connection DataFrame may be the merged ingest output, including optional
    DNS fields such as ``query`` and ``ts_dns``.

    Detector logic is not repeated here. The returned dictionary preserves
    each detector's original alert dictionaries, the graph from
    :func:`engine.graph.build_graph`, and the combined timeline from
    :func:`engine.timeline.build_timeline`.
    """
    connections = (
        ingest_logs(log_directory) if conn_df is None else conn_df.copy()
    )
    connections = _normalize_connection_timestamp(connections)
    # HTTP telemetry is independent from connection input. An explicitly
    # supplied connection frame must not disable optional http.log loading.
    http_records = (
        read_http_logs(log_directory)
        if http_df is None
        else http_df.copy()
    )
    profile = (
        _load_baseline(Path(baseline_path))
        if baseline is None
        else baseline
    )

    lateral_alerts = detect_lateral_movement(connections, profile)
    exfil_alerts = detect_exfiltration(connections, profile)
    dns_alerts = detect_dns_tunneling(_dns_detector_input(connections))
    flood_alerts = detect_flood(connections)
    brute_force_alerts = detect_bruteforce(connections)
    portscan_alerts = detect_port_scans(connections)
    c2_beaconing_alerts = detect_c2_beaconing(connections)
    http_alerts = detect_http_attacks(http_records, connections)
    graph = _build_graph_safely(connections)
    timeline = build_timeline(
        connections,
        lateral_alerts,
        exfil_alerts,
        dns_alerts,
        flood_alerts,
        brute_force_alerts,
        portscan_alerts,
        c2_beaconing_alerts,
        http_alerts,
    )

    result: AnalysisResult = {
        "connections": connections,
        "baseline": profile,
        "lateral_alerts": lateral_alerts,
        "exfil_alerts": exfil_alerts,
        "dns_alerts": dns_alerts,
        "flood_alerts": flood_alerts,
        "brute_force_alerts": brute_force_alerts,
        "portscan_alerts": portscan_alerts,
        "c2_beaconing_alerts": c2_beaconing_alerts,
        "http_records": http_records,
        "http_alerts": http_alerts,
        "graph": graph,
        "timeline": timeline,
    }
    return result


__all__ = ["AnalysisResult", "analyze"]
