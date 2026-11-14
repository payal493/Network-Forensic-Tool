import json
import threading
import time

import pandas as pd

from engine.live_monitor import LiveMonitor
from pipeline.live_ingest import IncrementalZeekReader


BASELINE = {
    "10.0.0.3": {
        "avg_bytes_per_session": 100,
        "known_internal_hosts": set(),
    }
}


def _record(uid, timestamp=1791547200, destination="10.0.0.2"):
    return {
        "ts": timestamp,
        "uid": uid,
        "id.orig_h": "10.0.0.3",
        "id.resp_h": destination,
        "id.resp_p": 445,
        "orig_bytes": 10,
        "resp_bytes": 20,
        "proto": "tcp",
    }


def _write(path, records):
    path.write_text(
        "".join(json.dumps(record) + "\n" for record in records),
        encoding="utf-8",
    )


def test_monitor_lifecycle_and_bounded_snapshot(tmp_path):
    conn_path = tmp_path / "conn.log"
    _write(conn_path, [_record("C1")])
    monitor = LiveMonitor(
        tmp_path,
        baseline=BASELINE,
        poll_interval_seconds=0.01,
        max_connections=1,
        start_position="beginning",
    )

    monitor.start()
    time.sleep(0.05)
    monitor.stop()
    snapshot = monitor.snapshot()

    assert snapshot["state"] == "stopped"
    assert snapshot["record_counts"]["connections"] == 1
    assert snapshot["connections"][0]["uid"] == "C1"


def test_live_epoch_seconds_are_normalized_for_analysis_only(tmp_path):
    _write(tmp_path / "conn.log", [_record("C1", timestamp=1793292449)])
    monitor = LiveMonitor(
        tmp_path,
        baseline=BASELINE,
        start_position="beginning",
    )

    snapshot = monitor.poll_once()

    assert snapshot["connections"][0]["ts"] == 1793292449
    assert snapshot["report"]["timeline"][0]["timestamp"] == (
        "2026-10-29T16:47:29Z"
    )


def test_monitor_uses_rolling_window_and_suppresses_duplicate_alerts(tmp_path):
    conn_path = tmp_path / "conn.log"
    records = [
        _record("C1", destination="10.0.0.4"),
        _record("C2", timestamp=1791547201, destination="10.0.0.5"),
        _record("C3", timestamp=1791547202, destination="10.0.0.6"),
    ]
    _write(conn_path, records)
    monitor = LiveMonitor(
        tmp_path,
        baseline=BASELINE,
        start_position="beginning",
    )

    first = monitor.poll_once()
    second = monitor.poll_once()

    assert first["detectors"]["lateral_movement"]["status"] == "completed"
    assert len(first["alerts"]["lateral_movement"]) == 1
    assert len(second["alerts"]["lateral_movement"]) == 1
    assert [item["uid"] for item in second["connections"]] == [
        "C1", "C2", "C3"
    ]

def test_monitor_reports_brute_force_alert_and_suppresses_duplicates(tmp_path):
    records = [
        {
            **_record(f"B{number}", timestamp=1791547200 + number),
            "id.resp_p": 22,
            "conn_state": "S0",
        }
        for number in range(10)
    ]
    _write(tmp_path / "conn.log", records)
    monitor = LiveMonitor(
        tmp_path,
        baseline=BASELINE,
        start_position="beginning",
    )

    first = monitor.poll_once()
    second = monitor.poll_once()

    assert first["detectors"]["brute_force"]["status"] == "completed"
    assert len(first["alerts"]["brute_force"]) == 1
    assert first["alerts"]["brute_force"][0]["attempt_count"] == 10
    assert len(second["alerts"]["brute_force"]) == 1
    assert any(
        event["event_type"] == "brute_force"
        for event in first["report"]["timeline"]
    )


def test_monitor_reports_port_scan_and_suppresses_duplicates(tmp_path):
    records = [
        {
            **_record(number, timestamp=1791547200 + number),
            "id.resp_p": 1000 + number,
        }
        for number in range(10)
    ]
    _write(tmp_path / "conn.log", records)
    monitor = LiveMonitor(
        tmp_path,
        baseline=BASELINE,
        start_position="beginning",
    )

    first = monitor.poll_once()
    second = monitor.poll_once()

    assert first["detectors"]["port_scan"]["status"] == "completed"
    assert len(first["alerts"]["port_scan"]) == 1
    assert first["alerts"]["port_scan"][0]["scan_type"] == "vertical"
    assert len(second["alerts"]["port_scan"]) == 1
    assert any(
        event["event_type"] == "port_scan"
        for event in first["report"]["timeline"]
    )


def test_port_scan_alert_updates_existing_fingerprint(monkeypatch, tmp_path):
    monitor = LiveMonitor(
        tmp_path,
        baseline=BASELINE,
        start_position="beginning",
    )
    alerts = [
        {
            "alert_type": "potential_vertical_port_scan",
            "category": "port_scan",
            "scan_type": "vertical",
            "source_host": "10.0.0.3",
            "destination_ip": "10.0.0.2",
            "attempt_count": 10,
            "unique_ports": [1000, 1001],
            "unique_destinations": ["10.0.0.2"],
            "timestamp": 1791547210,
            "detection_window": {
                "start": 1791547200,
                "end": 1791547210,
            },
            "evidence_uids": ["A"],
        },
        {
            "alert_type": "potential_vertical_port_scan",
            "category": "port_scan",
            "scan_type": "vertical",
            "source_host": "10.0.0.3",
            "destination_ip": "10.0.0.2",
            "attempt_count": 11,
            "unique_ports": [1000, 1001, 1002],
            "unique_destinations": ["10.0.0.2"],
            "timestamp": 1791547211,
            "detection_window": {
                "start": 1791547200,
                "end": 1791547211,
            },
            "evidence_uids": ["A", "B"],
        },
    ]
    current = {"alert": alerts[0]}
    monkeypatch.setattr(
        "engine.live_monitor._detector_for",
        lambda key: lambda frame: [current["alert"]],
    )
    required = {"ts", "id.orig_h", "id.resp_h", "id.resp_p"}
    first_frame = pd.DataFrame([{
        "uid": "A",
        "ts": 1791547210,
        "id.orig_h": "10.0.0.3",
        "id.resp_h": "10.0.0.2",
        "id.resp_p": 1000,
    }])
    monitor._run_detector("port_scan", required, first_frame)

    current["alert"] = alerts[1]
    second_frame = pd.DataFrame([
        first_frame.iloc[0].to_dict(),
        {
            "uid": "B",
            "ts": 1791547211,
            "id.orig_h": "10.0.0.3",
            "id.resp_h": "10.0.0.2",
            "id.resp_p": 1001,
        },
    ])
    monitor._run_detector("port_scan", required, second_frame)

    assert len(monitor._alerts["port_scan"]) == 1
    assert monitor._alerts["port_scan"][0]["attempt_count"] == 11
    assert monitor._alerts["port_scan"][0]["evidence_uids"] == ["A", "B"]
    assert {
        item["uid"]
        for item in monitor._alerts["port_scan"][0]["evidence_records"]
    } == {"A", "B"}


def test_monitor_correlates_dns_and_reports_availability(tmp_path):
    conn_path = tmp_path / "conn.log"
    dns_path = tmp_path / "dns.log"
    _write(conn_path, [_record("C1")])
    monitor = LiveMonitor(
        tmp_path,
        baseline=BASELINE,
        start_position="beginning",
    )

    unavailable = monitor.poll_once()
    assert unavailable["dns_status"] == "unavailable"
    assert unavailable["detectors"]["dns_anomaly"]["status"] == "skipped"

    _write(dns_path, [{
        "ts": 1791547201,
        "uid": "C1",
        "id.orig_h": "10.0.0.3",
        "query": "example.com",
    }])
    active = monitor.poll_once()

    assert active["dns_status"] == "active"
    assert active["connections"][0]["query"] == "example.com"
    assert active["connections"][0]["dns_source_log"] == "dns.log"
    assert active["detectors"]["dns_anomaly"]["status"] == "completed"


def test_monitor_records_detector_failure_without_calling_it_zero_alerts(
    tmp_path,
    monkeypatch,
):
    _write(tmp_path / "conn.log", [_record("C1")])
    monitor = LiveMonitor(
        tmp_path,
        baseline=BASELINE,
        start_position="beginning",
    )

    def fail_detector(*args, **kwargs):
        raise RuntimeError("controlled detector failure")

    monkeypatch.setattr("engine.live_monitor.detect_exfiltration", fail_detector)
    snapshot = monitor.poll_once()

    assert snapshot["detectors"]["exfiltration"]["status"] == "failed"
    assert "controlled detector failure" in snapshot["detectors"]["exfiltration"]["reason"]


def test_monitor_does_not_modify_supplied_baseline(tmp_path):
    _write(tmp_path / "conn.log", [_record("C1")])
    baseline = {
        "10.0.0.3": {
            "avg_bytes_per_session": 100,
            "known_internal_hosts": {"10.0.0.2"},
        }
    }
    original = {
        host: dict(profile) for host, profile in baseline.items()
    }
    monitor = LiveMonitor(
        tmp_path,
        baseline=baseline,
        start_position="beginning",
    )
    monitor.poll_once()

    assert baseline == original
    assert monitor.snapshot()["report"]["baseline"]["10.0.0.3"][
        "known_internal_hosts"
    ] == ["10.0.0.2"]


def test_distinct_missing_uid_records_have_distinct_evidence_fingerprints(
    tmp_path,
):
    records = [
        _record("A", destination="10.0.0.4"),
        _record("B", timestamp=1791547201, destination="10.0.0.5"),
        _record("C", timestamp=1791547202, destination="10.0.0.6"),
    ]
    for record in records:
        record.pop("uid")
    _write(tmp_path / "conn.log", records)
    monitor = LiveMonitor(
        tmp_path,
        baseline=BASELINE,
        start_position="beginning",
    )

    snapshot = monitor.poll_once()

    evidence = snapshot["alerts"]["lateral_movement"][0]["evidence_records"]
    assert len(evidence) == 3
    assert {item["record_id"] for item in evidence}


def test_alert_history_and_fingerprints_are_bounded(tmp_path):
    _write(tmp_path / "conn.log", [_record("C1")])
    monitor = LiveMonitor(
        tmp_path,
        baseline=BASELINE,
        max_alerts=1,
        start_position="beginning",
    )
    monitor._alerts["exfiltration"].append({"evidence_uid": "old"})
    monitor._alert_keys["exfiltration"].add("old")

    snapshot = monitor.snapshot()

    assert len(monitor._alerts["exfiltration"]) <= 1
    assert len(monitor._alert_keys["exfiltration"]) <= 1
    assert snapshot["detectors"]["exfiltration"]["alert_count"] == 0


def test_stop_timeout_exposes_stopping_state(tmp_path):
    entered = threading.Event()
    release = threading.Event()

    class BlockingReader:
        def poll(self):
            entered.set()
            release.wait()
            return type("Batch", (), {
                "connections": [],
                "dns_records": [],
                "errors": [],
                "dns_status": "unavailable",
            })()

    monitor = LiveMonitor(
        tmp_path,
        baseline=BASELINE,
        reader=BlockingReader(),
        poll_interval_seconds=0.01,
    )
    monitor.start()
    assert entered.wait(1)
    monitor.stop(timeout=0.01)
    assert monitor.snapshot()["state"] == "stopping"

    release.set()
    monitor.stop(timeout=1)
    assert monitor.snapshot()["state"] == "stopped"


def test_malformed_records_are_reported_as_ingestion_failure(tmp_path):
    path = tmp_path / "conn.log"
    path.write_text("{bad json}\n" + json.dumps(_record("VALID")) + "\n")
    monitor = LiveMonitor(
        tmp_path,
        baseline=BASELINE,
        start_position="beginning",
    )

    snapshot = monitor.poll_once()

    assert snapshot["ingestion_status"] == "failed"
    assert snapshot["ingest_errors"]
    assert [record["uid"] for record in snapshot["connections"]] == ["VALID"]


def test_ddos_alert_updates_same_burst_instead_of_duplicating(
    tmp_path,
    monkeypatch,
):
    monitor = LiveMonitor(
        tmp_path,
        baseline=BASELINE,
        start_position="beginning",
    )

    alerts = [
        {
            "alert_type": "potential_syn_flood",
            "category": "ddos_flood",
            "source_host": "10.0.0.3",
            "destination_ip": "10.0.0.2",
            "destination_port": 80,
            "protocol": "tcp",
            "connection_count": 20,
            "incomplete_connection_count": 20,
            "timestamp": 1791547210,
            "detection_window": {
                "start": 1791547200,
                "end": 1791547210,
            },
            "evidence_uids": ["A"],
            "confidence": 0.30,
        },
        {
            "alert_type": "potential_syn_flood",
            "category": "ddos_flood",
            "source_host": "10.0.0.3",
            "destination_ip": "10.0.0.2",
            "destination_port": 80,
            "protocol": "tcp",
            "connection_count": 21,
            "incomplete_connection_count": 21,
            "timestamp": 1791547211,
            "detection_window": {
                "start": 1791547200,
                "end": 1791547211,
            },
            "evidence_uids": ["A", "B"],
            "confidence": 0.31,
        },
        {
            "alert_type": "potential_syn_flood",
            "category": "ddos_flood",
            "source_host": "10.0.0.3",
            "destination_ip": "10.0.0.2",
            "destination_port": 80,
            "protocol": "tcp",
            "connection_count": 20,
            "incomplete_connection_count": 20,
            "timestamp": 1791547275,
            "detection_window": {
                "start": 1791547265,
                "end": 1791547275,
            },
            "evidence_uids": ["C"],
            "confidence": 0.30,
        },
    ]

    current = {"alert": alerts[0]}

    monkeypatch.setattr(
        "engine.live_monitor._detector_for",
        lambda key: lambda frame: [current["alert"]],
    )

    required = {
        "ts", "id.orig_h", "id.resp_h",
        "id.resp_p", "proto", "conn_state",
    }

    first_frame = pd.DataFrame([
        {
            "uid": "A",
            "ts": 1791547210,
            "id.orig_h": "10.0.0.3",
            "id.resp_h": "10.0.0.2",
            "id.resp_p": 80,
            "proto": "tcp",
            "conn_state": "RSTO",
        }
    ])
    monitor._run_detector("ddos_flood", required, first_frame)

    current["alert"] = alerts[1]
    second_frame = pd.DataFrame([
        {
            "uid": "A",
            "ts": 1791547210,
            "id.orig_h": "10.0.0.3",
            "id.resp_h": "10.0.0.2",
            "id.resp_p": 80,
            "proto": "tcp",
            "conn_state": "RSTO",
        },
        {
            "uid": "B",
            "ts": 1791547211,
            "id.orig_h": "10.0.0.3",
            "id.resp_h": "10.0.0.2",
            "id.resp_p": 80,
            "proto": "tcp",
            "conn_state": "RSTO",
        },
    ])
    monitor._run_detector("ddos_flood", required, second_frame)

    assert len(monitor._alerts["ddos_flood"]) == 1
    assert monitor._alerts["ddos_flood"][0]["connection_count"] == 21
    assert monitor._alerts["ddos_flood"][0]["evidence_uids"] == ["A", "B"]

    current["alert"] = alerts[2]
    third_frame = pd.DataFrame([
        {
            "uid": "C",
            "ts": 1791547275,
            "id.orig_h": "10.0.0.3",
            "id.resp_h": "10.0.0.2",
            "id.resp_p": 80,
            "proto": "tcp",
            "conn_state": "RSTO",
        }
    ])
    monitor._run_detector("ddos_flood", required, third_frame)

    assert len(monitor._alerts["ddos_flood"]) == 2
