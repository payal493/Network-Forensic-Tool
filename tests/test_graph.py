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


def test_connection_chain_uses_earlier_repeated_connection_timestamp():
    from engine.graph import get_connection_chain

    conn_df = pd.DataFrame(
        [
            {
                "ts": "2026-01-01T10:00:00Z",
                "id.orig_h": "10.0.0.3",
                "id.resp_h": "10.0.0.2",
                "uid": "AB-EARLY",
                "proto": "tcp",
            },
            {
                "ts": "2026-01-01T10:30:00Z",
                "id.orig_h": "10.0.0.3",
                "id.resp_h": "10.0.0.2",
                "uid": "AB-LATE",
                "proto": "tcp",
            },
            {
                "ts": "2026-01-01T10:05:00Z",
                "id.orig_h": "10.0.0.2",
                "id.resp_h": "10.0.0.4",
                "uid": "BC",
                "proto": "tcp",
            },
        ]
    )

    graph = build_graph(conn_df)
    chain = get_connection_chain(
        graph,
        start_host="10.0.0.3",
        time_window_mins=10,
    )

    assert [(source, destination) for source, destination, _ in chain] == [
        ("10.0.0.3", "10.0.0.2"),
        ("10.0.0.2", "10.0.0.4"),
    ]

    first_edge = chain[0][2]
    assert [record["uid"] for record in first_edge["connections"]] == [
        "AB-EARLY"
    ]
    assert first_edge["uid"] == "AB-EARLY"
    assert first_edge["ts"] == "2026-01-01T10:00:00Z"

    second_edge = chain[1][2]
    assert [record["uid"] for record in second_edge["connections"]] == ["BC"]
    assert second_edge["uid"] == "BC"
    assert second_edge["ts"] == "2026-01-01T10:05:00Z"
