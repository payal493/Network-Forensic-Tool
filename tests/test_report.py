import json
from datetime import datetime, timezone

import networkx as nx
import pandas as pd
import pytest

from engine.graph import build_graph
from engine.report import build_report, save_report


def _sample_result():
    timestamp = datetime(2026, 1, 1, 10, 0, tzinfo=timezone.utc)
    connections = pd.DataFrame([
        {
            "ts": timestamp,
            "uid": "C1",
            "id.orig_h": "10.0.0.3",
            "id.resp_h": "10.0.0.2",
            "proto": "tcp",
        },
        {
            "ts": timestamp,
            "uid": "C2",
            "id.orig_h": "10.0.0.3",
            "id.resp_h": "10.0.0.2",
            "proto": "tcp",
        },
    ])
    return {
        "connections": connections,
        "baseline": {
            "10.0.0.3": {
                "known_internal_hosts": {"10.0.0.2"},
                "avg_bytes_per_session": 100.0,
            }
        },
        "lateral_alerts": [],
        "exfil_alerts": [],
        "dns_alerts": [],
        "flood_alerts": [],
        "brute_force_alerts": [],
        "c2_beaconing_alerts": [],
        "graph": build_graph(connections),
        "timeline": [
            {
                "event_type": "connection",
                "timestamp": pd.Timestamp(timestamp),
                "evidence_uid": "C1",
            }
        ],
    }


def test_build_report_is_json_safe_and_preserves_graph_evidence():
    report = build_report(_sample_result())
    encoded = json.dumps(report, allow_nan=False)
    decoded = json.loads(encoded)

    assert decoded["summary"]["connection_count"] == 2
    assert decoded["summary"]["graph_node_count"] == 2
    assert decoded["summary"]["graph_edge_count"] == 1
    assert decoded["baseline"]["10.0.0.3"]["known_internal_hosts"] == [
        "10.0.0.2"
    ]

    edge = decoded["graph"]["edges"][0]
    assert [record["uid"] for record in edge["connections"]] == ["C1", "C2"]
    assert decoded["timeline"][0]["timestamp"] == "2026-01-01T10:00:00Z"
    assert decoded["report_version"] == 1


def test_save_report_writes_valid_json(tmp_path):
    output = tmp_path / "reports" / "incident.json"

    saved_path = save_report(_sample_result(), output)

    assert saved_path == output
    report = json.loads(output.read_text(encoding="utf-8"))
    assert report["summary"]["connection_count"] == 2


def test_save_report_refuses_to_overwrite_existing_file(tmp_path):
    output = tmp_path / "incident.json"
    output.write_text("keep this content", encoding="utf-8")

    with pytest.raises(FileExistsError):
        save_report(_sample_result(), output)

    assert output.read_text(encoding="utf-8") == "keep this content"


def test_build_report_rejects_non_networkx_graph():
    result = _sample_result()
    result["graph"] = "not a graph"

    with pytest.raises(TypeError, match="NetworkX graph"):
        build_report(result)
