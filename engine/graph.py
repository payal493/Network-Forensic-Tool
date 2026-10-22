"""Build and query a directed graph of Zeek connection records."""

from __future__ import annotations

import sys
from collections import deque
from datetime import datetime, timedelta
from pathlib import Path
from typing import Any, Mapping

import networkx as nx
import pandas as pd

sys.path.insert(0, "/home/payal/Network-Forensic-Tool")
from pipeline.ingest import DEFAULT_LOG_DIRECTORY, read_zeek_json


EDGE_ATTRIBUTES = (
    "ts",
    "proto",
    "orig_bytes",
    "resp_bytes",
    "uid",
    "conn_state",
)


def build_graph(conn_df: pd.DataFrame) -> nx.DiGraph:
    """Build a directed host graph while preserving repeated connection evidence.

    A DiGraph stores one edge per source/destination pair. The edge's
    top-level attributes describe the latest record, while ``connections``
    retains the available attributes from every record in input order.
    """
    graph = nx.DiGraph()
    required_columns = {"id.orig_h", "id.resp_h"}
    missing = required_columns.difference(conn_df.columns)
    if missing:
        raise ValueError(f"Missing required connection columns: {sorted(missing)}")

    for _, row in conn_df.iterrows():
        record = row.to_dict()
        source = record["id.orig_h"]
        destination = record["id.resp_h"]
        if pd.isna(source) or pd.isna(destination):
            continue

        source = str(source)
        destination = str(destination)
        connection_data = {
            attribute: record.get(attribute)
            for attribute in EDGE_ATTRIBUTES
            if attribute in record
        }

        if graph.has_edge(source, destination):
            edge_data = graph[source][destination]
            edge_data["connections"].append(connection_data.copy())
            edge_data.update(connection_data)
        else:
            graph.add_edge(
                source,
                destination,
                **connection_data,
                connections=[connection_data.copy()],
            )

    return graph


def get_new_connections(
    graph: nx.DiGraph,
    host: str,
    baseline: Mapping[str, Mapping[str, Any]],
) -> list[tuple[str, str, dict[str, Any]]]:
    """Return host edges whose destinations are not known in its baseline."""
    if host not in baseline or host not in graph:
        return []

    known_hosts = set(baseline[host].get("known_internal_hosts", set()))
    return [
        (source, destination, dict(edge_data))
        for source, destination, edge_data in graph.out_edges(host, data=True)
        if destination not in known_hosts
    ]


def _connection_time(value: Any) -> datetime | None:
    if value is None or pd.isna(value):
        return None
    timestamp = pd.to_datetime(value, errors="coerce", utc=True)
    if pd.isna(timestamp):
        return None
    return timestamp.to_pydatetime()


def get_connection_chain(
    graph: nx.DiGraph,
    start_host: str,
    time_window_mins: int = 10,
) -> list[tuple[str, str, dict[str, Any]]]:
    """Return reachable edges with records inside a time window.

    The window starts at the earliest valid timestamp among individual
    records on outgoing edges from ``start_host``. Repeated connections
    are evaluated individually during breadth-first traversal.
    """
    if start_host not in graph or time_window_mins < 0:
        return []

    def edge_records(edge_data: Mapping[str, Any]) -> list[dict[str, Any]]:
        records = edge_data.get("connections")
        if isinstance(records, list) and records:
            return [
                dict(record)
                for record in records
                if isinstance(record, Mapping)
            ]
        return [dict(edge_data)]

    outgoing_records = [
        record
        for _, _, edge_data in graph.out_edges(start_host, data=True)
        for record in edge_records(edge_data)
        if _connection_time(record.get("ts")) is not None
    ]
    if not outgoing_records:
        return []

    first_time = min(
        _connection_time(record["ts"]) for record in outgoing_records
    )
    assert first_time is not None
    end_time = first_time + timedelta(minutes=time_window_mins)

    queue = deque([start_host])
    visited_hosts = {start_host}
    chain: list[tuple[str, str, dict[str, Any]]] = []

    while queue:
        source = queue.popleft()
        for _, destination, edge_data in graph.out_edges(source, data=True):
            in_window = [
                record
                for record in edge_records(edge_data)
                if (
                    (timestamp := _connection_time(record.get("ts"))) is not None
                    and first_time <= timestamp <= end_time
                )
            ]
            if not in_window:
                continue

            selected_edge_data = dict(edge_data)
            selected_edge_data["connections"] = [
                dict(record) for record in in_window
            ]
            selected_edge_data.update(in_window[-1])

            chain.append((source, destination, selected_edge_data))
            if destination not in visited_hosts:
                visited_hosts.add(destination)
                queue.append(destination)

    return chain


__all__ = [
    "build_graph",
    "get_connection_chain",
    "get_new_connections",
]


if __name__ == "__main__":
    print("Reading conn.log...")
    conn = read_zeek_json(DEFAULT_LOG_DIRECTORY / "conn.log")
    graph = build_graph(conn)
    print(f"Total nodes: {graph.number_of_nodes()}")
    print(f"Total edges: {graph.number_of_edges()}")

    print("\nEdges:")
    for source, destination, edge_data in graph.edges(data=True):
        print(
            f"{source} -> {destination} | "
            f"timestamp: {edge_data.get('ts')} | "
            f"protocol: {edge_data.get('proto')}"
        )

    from pipeline.baseline import load_baseline

    baseline = load_baseline(Path("/home/payal/Network-Forensic-Tool/capture/baseline.json"))
    for host in baseline:
        print(f"\nNew connections for {host}:")
        for source, destination, edge_data in get_new_connections(
            graph, host, baseline
        ):
            print(
                f"{source} -> {destination} | "
                f"timestamp: {edge_data.get('ts')} | "
                f"protocol: {edge_data.get('proto')}"
            )
