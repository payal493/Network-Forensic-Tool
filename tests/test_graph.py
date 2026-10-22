import pandas as pd

from engine.graph import build_graph


def test_repeated_connections_preserve_all_evidence_records():
    conn_df = pd.DataFrame(
        [
            {
                "ts": "2026-01-01T10:00:00Z",
                "id.orig_h": "10.0.0.3",
                "id.resp_h": "10.0.0.2",
                "uid": "C1",
                "proto": "tcp",
            },
            {
                "ts": "2026-01-01T10:02:00Z",
                "id.orig_h": "10.0.0.3",
                "id.resp_h": "10.0.0.2",
                "uid": "C2",
                "proto": "tcp",
            },
            {
                "ts": "2026-01-01T10:04:00Z",
                "id.orig_h": "10.0.0.3",
                "id.resp_h": "10.0.0.2",
                "uid": "C3",
                "proto": "tcp",
            },
        ]
    )

    graph = build_graph(conn_df)

    assert graph.number_of_edges() == 1

    edge = graph["10.0.0.3"]["10.0.0.2"]
    assert [record["uid"] for record in edge["connections"]] == [
        "C1",
        "C2",
        "C3",
    ]
    assert edge["uid"] == "C3"
    assert edge["ts"] == "2026-01-01T10:04:00Z"
