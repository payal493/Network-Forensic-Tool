from datetime import datetime, timezone

import pandas as pd

from engine.timeline import build_timeline


BASE_TIME = datetime(2026, 1, 1, 12, 0, tzinfo=timezone.utc)


def _connections():
    return pd.DataFrame(
        [
            {
                "ts": BASE_TIME.replace(minute=5),
                "id.orig_h": "10.0.0.3",
                "id.resp_h": "10.0.0.2",
                "proto": "tcp",
                "uid": "C1",
            },
            {
                "ts": BASE_TIME.replace(minute=1),
                "id.orig_h": "10.0.0.3",
                "id.resp_h": "8.8.8.8",
                "proto": "udp",
                "uid": "C2",
            },
        ]
    )


def test_timeline_is_chronological_and_mixes_event_types():
    events = build_timeline(
        _connections(),
        exfil_alerts=[
            {
                "source_host": "10.0.0.3",
                "destination_ip": "8.8.8.8",
                "timestamp": BASE_TIME.replace(minute=2),
                "evidence_uid": "E1",
                "confidence": 0.8,
                "reason": "large outbound transfer",
            }
        ],
        dns_alerts=[
            {
                "source_host": "10.0.0.3",
                "queried_domain": "x.example.com",
                "timestamp": BASE_TIME,
                "evidence_uid": "D1",
                "confidence": 0.7,
                "reason": "multiple DNS indicators",
            }
        ],
    )
    assert [event["event_type"] for event in events] == [
        "dns_anomaly",
        "connection",
        "exfiltration",
        "connection",
    ]
    assert [event["evidence_uid"] for event in events] == ["D1", "C2", "E1", "C1"]


def test_duplicate_timestamps_use_deterministic_event_order():
    events = build_timeline(
        pd.DataFrame(
            [
                {
                    "ts": BASE_TIME,
                    "id.orig_h": "10.0.0.3",
                    "id.resp_h": "10.0.0.2",
                    "uid": "C1",
                }
            ]
        ),
        lateral_alerts=[
            {
                "source_host": "10.0.0.3",
                "targets": ["10.0.0.4"],
                "timestamps": [BASE_TIME],
                "evidence_uids": ["L1"],
                "protocol": "SMB",
            }
        ],
    )
    assert [event["event_type"] for event in events] == [
        "connection",
        "lateral_movement",
    ]


def test_lateral_alert_preserves_all_evidence_values():
    events = build_timeline(
        pd.DataFrame(),
        lateral_alerts=[
            {
                "source_host": "10.0.0.3",
                "targets": ["10.0.0.2", "10.0.0.4"],
                "timestamps": [
                    BASE_TIME.replace(minute=3),
                    BASE_TIME.replace(minute=4),
                ],
                "evidence_uids": ["L1", "L2"],
                "confidence": 0.9,
                "reason": "new SMB targets",
            }
        ],
    )
    assert events[0]["timestamp"] == pd.Timestamp(BASE_TIME.replace(minute=3))
    assert events[0]["evidence_uid"] == ["L1", "L2"]
    assert events[0]["evidence_timestamps"][1].minute == 4
    assert events[0]["targets"] == ["10.0.0.2", "10.0.0.4"]


def test_missing_optional_fields_and_invalid_timestamps_are_graceful():
    events = build_timeline(
        pd.DataFrame(
            [
                {
                    "ts": "invalid",
                    "id.orig_h": "10.0.0.3",
                    "uid": "BAD",
                }
            ]
        ),
        exfil_alerts=[{"source_host": "10.0.0.3", "timestamp": "invalid"}],
        dns_alerts=[
            {
                "source_host": "10.0.0.3",
                "queried_domain": "example.com",
                "timestamp": BASE_TIME,
            }
        ],
    )
    assert len(events) == 1
    assert events[0]["event_type"] == "dns_anomaly"
    assert events[0]["destination_ip"] is None
    assert events[0]["evidence_uid"] is None


def test_empty_inputs_return_empty_timeline():
    assert build_timeline(pd.DataFrame()) == []
    assert build_timeline(pd.DataFrame(), [], [], []) == []


def test_numeric_zeek_seconds_are_not_interpreted_as_nanoseconds():
    events = build_timeline(
        pd.DataFrame(
            [
                {
                    "ts": 1793292449,
                    "id.orig_h": "10.0.0.3",
                    "id.resp_h": "10.0.0.2",
                    "uid": "C1",
                }
            ]
        )
    )

    assert events[0]["timestamp"] == pd.Timestamp(
        "2026-10-29T16:47:29Z"
    )


def test_fractional_numeric_zeek_seconds_are_not_interpreted_as_nanoseconds():
    events = build_timeline(
        pd.DataFrame(
            [
                {
                    "ts": 1793294493.612553,
                    "id.orig_h": "10.0.0.3",
                    "id.resp_h": "10.0.0.2",
                    "uid": "C1",
                }
            ]
        )
    )

    timestamp = events[0]["timestamp"]
    assert timestamp.year == 2026
    assert timestamp != pd.Timestamp(
        "1970-01-01T00:00:01.793294493Z"
    )
    assert timestamp.strftime("%Y-%m-%dT%H:%M:%S") == (
        "2026-10-29T17:21:33"
    )
    assert abs(timestamp.microsecond - 612553) <= 1


def test_merged_dns_timestamp_column_is_supported():
    events = build_timeline(
        pd.DataFrame(
            [
                {
                    "ts_conn": BASE_TIME,
                    "ts_dns": BASE_TIME.replace(minute=6),
                    "id.orig_h": "10.0.0.3",
                    "query": "example.com",
                    "uid": "D1",
                }
            ]
        )
    )
    assert events[0]["timestamp"] == pd.Timestamp(BASE_TIME)
