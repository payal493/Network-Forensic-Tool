import json

import pandas as pd

from engine.detect_c2 import detect_c2_beaconing
from engine.live_monitor import LiveMonitor


def _record(
    number,
    *,
    timestamp=None,
    destination="10.0.0.2",
    port=443,
    source="10.0.0.3",
    protocol="tcp",
):
    return {
        "ts": 1791547200 + number * 60 if timestamp is None else timestamp,
        "uid": f"C{number}",
        "record_id": f"record-{number}",
        "id.orig_h": source,
        "id.resp_h": destination,
        "id.resp_p": port,
        "proto": protocol,
        "duration": 1.5,
    }


def _regular_records(**kwargs):
    return [_record(number, **kwargs) for number in range(6)]


def test_regular_periodic_connections_trigger_alert():
    alerts = detect_c2_beaconing(pd.DataFrame(_regular_records()))

    assert len(alerts) == 1
    assert alerts[0]["alert_type"] == "potential_c2_beaconing"
    assert alerts[0]["protocol"] == "tcp"
    assert alerts[0]["attempt_count"] == 6
    assert alerts[0]["median_interval_seconds"] == 60.0
    assert alerts[0]["interval_cv"] == 0.0


def test_irregular_connections_do_not_trigger_alert():
    timestamps = [1791547200, 1791547210, 1791547230, 1791547280, 1791547370, 1791547520]
    frame = pd.DataFrame([
        _record(number, timestamp=timestamp)
        for number, timestamp in enumerate(timestamps)
    ])

    assert detect_c2_beaconing(frame) == []


def test_insufficient_connections_do_not_trigger_alert():
    assert detect_c2_beaconing(
        pd.DataFrame(_regular_records()[:5])
    ) == []


def test_missing_and_invalid_timestamps_are_safe():
    records = _regular_records()
    records[0]["ts"] = None
    records[1]["ts"] = "not-a-timestamp"

    assert detect_c2_beaconing(pd.DataFrame(records)) == []


def test_duplicate_records_do_not_inflate_counts():
    records = _regular_records()
    alerts = detect_c2_beaconing(pd.DataFrame(records + [records[2]]))

    assert alerts[0]["attempt_count"] == 6
    assert alerts[0]["evidence_uids"] == [f"C{number}" for number in range(6)]


def test_destinations_ports_sources_and_protocols_are_grouped_separately():
    records = []
    for group_number, port in enumerate((443, 8443)):
        records.extend([
            {
                **record,
                "uid": f"TCP{group_number}-{record['uid']}",
                "record_id": f"TCP{group_number}-{record['record_id']}",
            }
            for record in _regular_records(port=port)
        ])
    records.extend([
        {
            **record,
            "uid": f"UDP-{record['uid']}",
            "record_id": f"UDP-{record['record_id']}",
        }
        for record in _regular_records(protocol="udp")
    ])
    records.extend([
        {
            **record,
            "uid": f"SOURCE-{record['uid']}",
            "record_id": f"SOURCE-{record['record_id']}",
        }
        for record in _regular_records(source="10.0.0.4")
    ])

    alerts = detect_c2_beaconing(pd.DataFrame(records))

    assert {
        (
            alert["source_host"],
            alert["destination_port"],
            alert["protocol"],
        )
        for alert in alerts
    } == {
        ("10.0.0.3", 443, "tcp"),
        ("10.0.0.3", 8443, "tcp"),
        ("10.0.0.3", 443, "udp"),
        ("10.0.0.4", 443, "tcp"),
    }


def test_evidence_uids_and_record_ids_are_preserved():
    alert = detect_c2_beaconing(
        pd.DataFrame(_regular_records())
    )[0]

    assert alert["evidence_uids"] == [f"C{number}" for number in range(6)]
    assert alert["evidence_record_ids"] == [
        f"record-{number}" for number in range(6)
    ]
    assert [record["uid"] for record in alert["evidence_records"]] == [
        f"C{number}" for number in range(6)
    ]


def test_configurable_thresholds_and_tolerance():
    assert detect_c2_beaconing(
        pd.DataFrame(_regular_records()[:5]),
        min_connections=5,
        min_observation_seconds=60,
    )
    assert detect_c2_beaconing(
        pd.DataFrame(_regular_records()),
        periodicity_tolerance=0,
    )


def test_live_monitor_deduplicates_c2_alerts(tmp_path):
    records = _regular_records()
    (tmp_path / "conn.log").write_text(
        "".join(json.dumps(record) + "\n" for record in records),
        encoding="utf-8",
    )
    monitor = LiveMonitor(
        tmp_path,
        baseline={},
        start_position="beginning",
    )

    first = monitor.poll_once()
    second = monitor.poll_once()

    assert len(first["alerts"]["c2_beaconing"]) == 1
    assert len(second["alerts"]["c2_beaconing"]) == 1
    assert any(
        event["event_type"] == "c2_beaconing"
        for event in first["report"]["timeline"]
    )


def test_live_monitor_updates_existing_c2_alert(monkeypatch, tmp_path):
    monitor = LiveMonitor(tmp_path, baseline={}, start_position="beginning")
    current = {
        "alert_type": "potential_c2_beaconing",
        "category": "c2_beaconing",
        "source_host": "10.0.0.3",
        "destination_ip": "10.0.0.2",
        "destination_port": 443,
        "protocol": "tcp",
        "attempt_count": 6,
        "timestamp": 1791547500,
        "detection_window": {
            "start": 1791547200,
            "end": 1791547500,
        },
        "evidence_uids": ["C0"],
    }
    monkeypatch.setattr(
        "engine.live_monitor._detector_for",
        lambda key: lambda frame: [current],
    )
    required = {
        "ts",
        "id.orig_h",
        "id.resp_h",
        "id.resp_p",
        "proto",
    }
    frame = pd.DataFrame([{
        "uid": "C0",
        "ts": 1791547200,
        "id.orig_h": "10.0.0.3",
        "id.resp_h": "10.0.0.2",
        "id.resp_p": 443,
        "proto": "tcp",
    }])
    monitor._run_detector("c2_beaconing", required, frame)

    current["attempt_count"] = 7
    current["evidence_uids"] = ["C0", "C1"]
    monitor._run_detector("c2_beaconing", required, pd.DataFrame([
        frame.iloc[0].to_dict(),
        {
            **frame.iloc[0].to_dict(),
            "uid": "C1",
            "ts": 1791547560,
        },
    ]))

    assert len(monitor._alerts["c2_beaconing"]) == 1
    assert monitor._alerts["c2_beaconing"][0]["attempt_count"] == 7
    assert monitor._alerts["c2_beaconing"][0]["evidence_uids"] == ["C0", "C1"]
