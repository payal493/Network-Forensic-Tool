"""Orchestrate network ingestion, detectors, graph construction, and timeline."""

from __future__ import annotations

from pathlib import Path
from typing import Any, TypedDict

import networkx as nx
import pandas as pd

from engine.detect_dns import detect_dns_tunneling
from engine.detect_exfil import detect_exfiltration
from engine.detect_lateral import detect_lateral_movement
from engine.graph import build_graph
from engine.timeline import build_timeline
from pipeline.baseline import DEFAULT_BASELINE_PATH, load_baseline
from pipeline.ingest import DEFAULT_LOG_DIRECTORY, ingest_logs


class AnalysisResult(TypedDict):
    """Result returned by :func:`analyze`."""

    connections: pd.DataFrame
    baseline: dict[str, dict[str, Any]]
    lateral_alerts: list[dict[str, Any]]
    exfil_alerts: list[dict[str, Any]]
    dns_alerts: list[dict[str, Any]]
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
    """Normalize merged Zeek connection fields without dropping original columns."""
    normalized = conn_df.copy()

    aliases = {
        "id.orig_h": "id.orig_h_conn",
        "id.resp_h": "id.resp_h_conn",
        "id.resp_p": "id.resp_p_conn",
        "proto": "proto_conn",
    }
    for target, source in aliases.items():
        if target not in normalized.columns and source in normalized.columns:
            normalized[target] = normalized[source]

    if "ts" not in normalized.columns and "ts_conn" in normalized.columns:
        normalized["ts"] = normalized["ts_conn"]

    return normalized


def _dns_detector_input(conn_df: pd.DataFrame) -> pd.DataFrame:
    """Normalize DNS source and timestamp fields for the DNS detector."""
    dns_input = conn_df.copy()

    if "id.orig_h_dns" in dns_input.columns:
        dns_input["id.orig_h"] = dns_input["id.orig_h_dns"]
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
    include_archives: bool = False,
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
    if conn_df is None:
        if include_archives:
            connections = ingest_logs(
                log_directory, include_archives=True
            )
        else:
            # Preserve compatibility with existing callers and test doubles.
            connections = ingest_logs(log_directory)
    else:
        connections = conn_df.copy()
    connections = _normalize_connection_timestamp(connections)
    profile = (
        _load_baseline(Path(baseline_path))
        if baseline is None
        else baseline
    )

    lateral_alerts = detect_lateral_movement(connections, profile)
    exfil_alerts = detect_exfiltration(connections, profile)
    dns_alerts = detect_dns_tunneling(_dns_detector_input(connections))
    graph = _build_graph_safely(connections)
    timeline = build_timeline(
        connections,
        lateral_alerts,
        exfil_alerts,
        dns_alerts,
    )

    return {
        "connections": connections,
        "baseline": profile,
        "lateral_alerts": lateral_alerts,
        "exfil_alerts": exfil_alerts,
        "dns_alerts": dns_alerts,
        "graph": graph,
        "timeline": timeline,
    }


__all__ = ["AnalysisResult", "analyze"]
