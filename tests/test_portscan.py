import pandas as pd

from engine.detect_portscan import detect_port_scans


def _record(number, *, destination="10.0.0.2", port=1000, source="10.0.0.3"):
    return {
        "ts": 1791547200 + number,
        "uid": f"C{number}",
        "record_id": f"record-{number}",
        "id.orig_h": source,
        "id.orig_p": 40000 + number,
        "id.resp_h": destination,
        "id.resp_p": port,
        "proto": "tcp",
        "service": None,
        "conn_state": "S0",
    }


def test_vertical_scan_preserves_evidence():
    alerts = detect_port_scans(
        pd.DataFrame([_record(i, port=1000 + i) for i in range(3)]),
        vertical_threshold=3,
        horizontal_threshold=99,
        broad_threshold=99,
    )

    alert = next(item for item in alerts if item["scan_type"] == "vertical")
    assert alert["destination_ip"] == "10.0.0.2"
    assert alert["protocol"] == "tcp"
    assert alert["unique_ports"] == [1000, 1001, 1002]
    assert alert["evidence_uids"] == ["C0", "C1", "C2"]
    assert [item["record_id"] for item in alert["evidence_records"]] == [
        "record-0", "record-1", "record-2",
    ]


def test_horizontal_scan():
    frame = pd.DataFrame([
        _record(i, destination=f"10.0.0.{i + 2}", port=443)
        for i in range(3)
    ])

    alerts = detect_port_scans(
        frame,
        vertical_threshold=99,
        horizontal_threshold=3,
        broad_threshold=99,
    )

    assert any(item["scan_type"] == "horizontal" for item in alerts)


def test_broad_scan():
    frame = pd.DataFrame([
        _record(i, destination=f"10.0.0.{i + 2}", port=1000 + i)
        for i in range(4)
    ])

    alerts = detect_port_scans(
        frame,
        vertical_threshold=99,
        horizontal_threshold=99,
        broad_threshold=4,
        broad_port_threshold=3,
        broad_destination_threshold=3,
    )

    assert any(item["scan_type"] == "broad" for item in alerts)


def test_below_threshold_and_normal_traffic_do_not_alert():
    frame = pd.DataFrame([
        _record(0, port=443),
        _record(1, port=443),
        _record(2, destination="10.0.0.4", port=443),
    ])

    assert detect_port_scans(frame) == []


def test_duplicate_records_are_ignored_and_alerts_are_deduplicated():
    records = [_record(i, port=1000 + i) for i in range(3)]
    frame = pd.DataFrame(records + [records[1]])

    alerts = detect_port_scans(
        frame,
        vertical_threshold=3,
        horizontal_threshold=99,
        broad_threshold=99,
    )

    assert len(alerts) == 1
    assert alerts[0]["attempt_count"] == 3


def test_tcp_and_udp_records_do_not_contaminate_each_other():
    frame = pd.DataFrame([
        _record(0, port=1000),
        _record(1, port=1001),
        {**_record(2, port=53), "proto": "udp"},
    ])

    assert detect_port_scans(
        frame,
        vertical_threshold=3,
        horizontal_threshold=99,
        broad_threshold=99,
    ) == []


def test_tcp_and_udp_scans_are_reported_separately():
    frame = pd.DataFrame([
        _record(i, port=1000 + i)
        for i in range(3)
    ] + [
        {**_record(i + 3, port=2000 + i), "proto": "udp"}
        for i in range(3)
    ])

    alerts = detect_port_scans(
        frame,
        vertical_threshold=3,
        horizontal_threshold=99,
        broad_threshold=99,
    )

    assert {(alert["protocol"], alert["attempt_count"]) for alert in alerts} == {
        ("tcp", 3),
        ("udp", 3),
    }


def test_missing_and_malformed_fields_are_skipped():
    frame = pd.DataFrame([
        _record(0, port="not-a-port"),
        {"ts": "invalid", "id.orig_h": None, "id.resp_h": "10.0.0.2"},
    ])

    assert detect_port_scans(frame) == []
    assert detect_port_scans(pd.DataFrame()) == []


def test_multiple_sources_are_evaluated_independently():
    frame = pd.DataFrame([
        _record(i, source=source, port=1000 + i)
        for source in ("10.0.0.3", "10.0.0.4")
        for i in range(3)
    ])

    alerts = detect_port_scans(
        frame,
        vertical_threshold=3,
        horizontal_threshold=99,
        broad_threshold=99,
    )

    assert {item["source_host"] for item in alerts} == {
        "10.0.0.3", "10.0.0.4",
    }


def test_window_expiration_prevents_alert():
    frame = pd.DataFrame([
        _record(0, port=1000),
        _record(61, port=1001),
        _record(62, port=1002),
    ])

    assert detect_port_scans(
        frame,
        vertical_threshold=3,
        horizontal_threshold=99,
        broad_threshold=99,
        time_window_seconds=60,
    ) == []


def test_configuration_validation():
    try:
        detect_port_scans(pd.DataFrame(), vertical_threshold=0)
    except ValueError as exc:
        assert "vertical_threshold" in str(exc)
    else:
        raise AssertionError("Expected invalid threshold to be rejected")
