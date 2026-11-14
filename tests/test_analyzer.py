import json
from datetime import datetime, timedelta, timezone

import networkx as nx
import pandas as pd

from engine.analyzer import analyze
from engine.report import build_report


BASE_TIME = datetime(2026, 1, 1, 12, 0, tzinfo=timezone.utc)
BASELINE = {
    "10.0.0.3": {
        "avg_bytes_per_session": 100,
        "known_internal_hosts": set(),
    }
}


def _data():
    return pd.DataFrame(
        [
            {
                "ts": BASE_TIME,
                "id.orig_h": "10.0.0.3",
                "id.resp_h": "10.0.0.2",
                "id.resp_p": 445,
                "orig_bytes": 10,
                "resp_bytes": 20,
                "proto": "tcp",
                "uid": "C1",
            },
            {
                "ts": BASE_TIME.replace(minute=1),
                "id.orig_h": "10.0.0.3",
                "id.resp_h": "8.8.8.8",
                "id.resp_p": 443,
                "orig_bytes": 2_000_000,
                "resp_bytes": 5,
                "proto": "tcp",
                "uid": "C2",
                "query": "www.example.com",
            },
        ]
    )


def test_normal_run_returns_alerts_graph_and_timeline():
    result = analyze(_data(), BASELINE, baseline_path="missing.json")

    assert set(result) == {
        "connections",
        "baseline",
        "lateral_alerts",
        "exfil_alerts",
        "dns_alerts",
        "flood_alerts",
        "brute_force_alerts",
        "portscan_alerts",
        "c2_beaconing_alerts",
        "http_records",
        "http_alerts",
        "graph",
        "timeline",
    }
    assert isinstance(result["graph"], nx.DiGraph)
    assert result["graph"].number_of_nodes() == 3
    assert len(result["timeline"]) >= 2
    assert result["exfil_alerts"][0]["evidence_uid"] == "C2"


def test_empty_input_is_graceful(tmp_path):
    result = analyze(
        pd.DataFrame(),
        {},
        log_directory=tmp_path,
        baseline_path="missing.json",
    )

    assert result["lateral_alerts"] == []
    assert result["exfil_alerts"] == []
    assert result["dns_alerts"] == []
    assert result["flood_alerts"] == []
    assert result["brute_force_alerts"] == []
    assert result["graph"].number_of_nodes() == 0
    assert result["timeline"] == []
    assert result["http_records"].empty
    assert result["http_alerts"] == []


def test_supplied_connections_still_load_optional_http_log(tmp_path):
    (tmp_path / "http.log").write_text(
        json.dumps({
            "ts": "2026-01-01T12:00:00Z",
            "uid": "H1",
            "id.orig_h": "10.0.0.3",
            "id.resp_h": "10.0.0.2",
            "id.resp_p": 80,
            "method": "GET",
            "uri": "/search?q=1%20UNION%20SELECT%20password",
        }) + "\n",
        encoding="utf-8",
    )

    result = analyze(
        _data(),
        BASELINE,
        log_directory=tmp_path,
        baseline_path="missing.json",
    )

    assert result["http_records"]["uid"].tolist() == ["H1"]
    assert result["http_alerts"][0]["category"] == "http_sqli"
    assert result["http_alerts"][0]["evidence_uids"] == ["H1"]


def test_flood_alert_reaches_result_timeline_and_report(monkeypatch):
    data = pd.DataFrame([
        {
            "ts": BASE_TIME + timedelta(seconds=index),
            "id.orig_h": "10.0.0.3",
            "id.resp_h": "10.0.0.2",
            "id.resp_p": 443,
            "proto": "tcp",
            "conn_state": "S0",
            "uid": f"F{index}",
        }
        for index in range(3)
    ])

    flood_alert = {
        "alert_type": "potential_syn_flood",
        "category": "ddos_flood",
        "timestamp": BASE_TIME,
        "source_host": "10.0.0.3",
        "evidence_uids": ["F0", "F1", "F2"],
        "reason": "potential SYN flood",
    }
    monkeypatch.setattr(
        "engine.analyzer.detect_flood",
        lambda *_: [flood_alert],
    )
    result = analyze(data, {}, baseline_path="missing.json")

    assert result["flood_alerts"] == [flood_alert]
    report = build_report(result)
    assert report["alerts"]["ddos_flood"][0]["evidence_uids"] == [
        "F0",
        "F1",
        "F2",
    ]
    assert report["alerts"]["ddos_flood"][0]["timestamp"] == (
        "2026-01-01T12:00:00Z"
    )
    assert any(
        event["event_type"] == "ddos_flood"
        for event in result["timeline"]
    )

def test_brute_force_alert_reaches_result_timeline_and_report(monkeypatch):
    data = pd.DataFrame([
        {
            "ts": BASE_TIME,
            "id.orig_h": "10.0.0.3",
            "id.resp_h": "10.0.0.2",
            "id.resp_p": 22,
            "proto": "tcp",
            "conn_state": "S0",
            "uid": "B0",
        }
    ])
    brute_force_alert = {
        "alert_type": "potential_brute_force",
        "category": "brute_force",
        "timestamp": BASE_TIME,
        "source_host": "10.0.0.3",
        "destination_ip": "10.0.0.2",
        "destination_port": 22,
        "attempt_count": 10,
        "evidence_uids": ["B0"],
        "reason": "potential brute-force activity",
    }
    monkeypatch.setattr(
        "engine.analyzer.detect_bruteforce",
        lambda *_: [brute_force_alert],
    )

    result = analyze(data, {}, baseline_path="missing.json")
    report = build_report(result)

    assert result["brute_force_alerts"] == [brute_force_alert]
    assert any(
        event["event_type"] == "brute_force"
        and event["evidence_uid"] == ["B0"]
        for event in result["timeline"]
    )
    assert report["alerts"]["brute_force"][0]["evidence_uids"] == ["B0"]


def test_absent_dns_data_does_not_block_analysis(tmp_path):
    data = _data().drop(columns=["query"])
    result = analyze(
        data,
        BASELINE,
        log_directory=tmp_path,
        baseline_path="missing.json",
    )

    assert result["dns_alerts"] == []
    assert len(result["timeline"]) == 3


def test_detector_integration_preserves_existing_alert_evidence(monkeypatch):
    lateral = [{
        "source_host": "10.0.0.3",
        "targets": ["10.0.0.2"],
        "protocol": "SMB",
        "timestamps": [BASE_TIME],
        "evidence_uids": ["L1"],
        "confidence": 0.8,
        "reason": "test lateral alert",
    }]
    exfil = [{
        "source_host": "10.0.0.3",
        "destination_ip": "8.8.8.8",
        "timestamp": BASE_TIME,
        "evidence_uid": "E1",
        "confidence": 0.9,
        "reason": "test exfil alert",
    }]
    dns = [{
        "source_host": "10.0.0.3",
        "queried_domain": "tunnel.example",
        "timestamp": BASE_TIME,
        "evidence_uid": "D1",
        "confidence": 0.7,
        "reason": "test DNS alert",
    }]
    monkeypatch.setattr("engine.analyzer.detect_lateral_movement", lambda *_: lateral)
    monkeypatch.setattr("engine.analyzer.detect_exfiltration", lambda *_: exfil)
    monkeypatch.setattr("engine.analyzer.detect_dns_tunneling", lambda *_: dns)

    result = analyze(_data(), BASELINE, baseline_path="missing.json")

    assert result["lateral_alerts"] == lateral
    assert result["exfil_alerts"] == exfil
    assert result["dns_alerts"] == dns
    timeline_uids = {
        uid
        for event in result["timeline"]
        for uid in (
            event["evidence_uid"]
            if isinstance(event["evidence_uid"], list)
            else [event["evidence_uid"]]
        )
    }
    assert {"L1", "E1", "D1"}.issubset(timeline_uids)


def test_analyze_loads_data_and_baseline_through_existing_apis(monkeypatch, tmp_path):
    loaded = _data()
    calls = {}

    def fake_ingest(directory):
        calls["directory"] = directory
        return loaded

    def fake_load(path):
        calls["path"] = path
        return BASELINE

    monkeypatch.setattr("engine.analyzer.ingest_logs", fake_ingest)
    monkeypatch.setattr("engine.analyzer.load_baseline", fake_load)

    baseline_path = tmp_path / "b.json"
    baseline_path.write_text("{}", encoding="utf-8")
    result = analyze(
        conn_df=None,
        baseline=None,
        log_directory="logs",
        baseline_path=baseline_path,
    )

    assert result["connections"].equals(loaded)
    assert result["baseline"] == BASELINE
    assert calls["directory"] == "logs"
    assert calls["path"] == baseline_path


def test_merged_timestamps_support_detectors_and_preserve_original_columns():
    merged = pd.DataFrame(
        [
            {
                "ts_conn": BASE_TIME,
                "ts_dns": BASE_TIME.replace(minute=7),
                "id.orig_h": "10.0.0.3",
                "id.resp_h": "10.0.0.2",
                "id.resp_p": 445,
                "orig_bytes": 10,
                "resp_bytes": 20,
                "proto": "tcp",
                "uid": "M1",
                "query": "example.com",
            },
            {
                "ts_conn": BASE_TIME.replace(minute=1),
                "ts_dns": BASE_TIME.replace(minute=8),
                "id.orig_h": "10.0.0.3",
                "id.resp_h": "8.8.8.8",
                "id.resp_p": 443,
                "orig_bytes": 2_000_000,
                "resp_bytes": 5,
                "proto": "tcp",
                "uid": "M2",
                "query": "example.com",
            },
        ]
    )

    result = analyze(merged, BASELINE, baseline_path="missing.json")

    assert "ts" in result["connections"].columns
    assert result["connections"]["ts"].tolist() == merged["ts_conn"].tolist()
    assert result["connections"]["ts_conn"].tolist() == merged["ts_conn"].tolist()
    assert result["connections"]["ts_dns"].tolist() == merged["ts_dns"].tolist()
    assert result["lateral_alerts"] == []
    assert result["exfil_alerts"][0]["evidence_uid"] == "M2"
    assert result["exfil_alerts"][0]["timestamp"] == merged.iloc[1]["ts_conn"]
    assert result["graph"]["10.0.0.3"]["8.8.8.8"]["ts"] == merged.iloc[1]["ts_conn"]
    assert result["dns_alerts"] == []


def test_dns_detector_receives_ts_dns_and_preserves_uid(monkeypatch):
    merged = pd.DataFrame(
        [
            {
                "ts_conn": BASE_TIME,
                "ts_dns": BASE_TIME.replace(minute=9),
                "id.orig_h": "10.0.0.3",
                "id.resp_h": "8.8.8.8",
                "uid": "DNS1",
                "query": "suspicious.example.com",
            }
        ]
    )
    captured = {}
    dns_alert = {
        "source_host": "10.0.0.3",
        "queried_domain": "suspicious.example.com",
        "timestamp": merged.iloc[0]["ts_dns"],
        "evidence_uid": "DNS1",
        "confidence": 0.8,
        "reason": "synthetic test alert",
    }

    def fake_dns(data):
        captured["data"] = data
        return [dns_alert]

    monkeypatch.setattr("engine.analyzer.detect_dns_tunneling", fake_dns)
    result = analyze(merged, {}, baseline_path="missing.json")

    assert captured["data"].iloc[0]["ts"] == merged.iloc[0]["ts_dns"]
    assert captured["data"].iloc[0]["ts_dns"] == merged.iloc[0]["ts_dns"]
    assert result["dns_alerts"][0]["evidence_uid"] == "DNS1"
    assert result["dns_alerts"][0]["timestamp"] == merged.iloc[0]["ts_dns"]
    assert any(
        event["event_type"] == "dns_anomaly"
        and event["evidence_uid"] == "DNS1"
        for event in result["timeline"]
    )


def test_real_lateral_detector_alert_reaches_timeline():
    lateral_data = pd.DataFrame(
        [
            {
                "ts": BASE_TIME,
                "id.orig_h": "10.0.0.3",
                "id.resp_h": "10.0.0.2",
                "id.resp_p": 445,
                "orig_bytes": 10,
                "resp_bytes": 20,
                "proto": "tcp",
                "uid": "LAT1",
            },
            {
                "ts": BASE_TIME + timedelta(minutes=2),
                "id.orig_h": "10.0.0.3",
                "id.resp_h": "10.0.0.4",
                "id.resp_p": 445,
                "orig_bytes": 10,
                "resp_bytes": 20,
                "proto": "tcp",
                "uid": "LAT2",
            },
            {
                "ts": BASE_TIME + timedelta(minutes=4),
                "id.orig_h": "10.0.0.3",
                "id.resp_h": "10.0.0.5",
                "id.resp_p": 445,
                "orig_bytes": 10,
                "resp_bytes": 20,
                "proto": "tcp",
                "uid": "LAT3",
            },
        ]
    )

    result = analyze(
        lateral_data,
        {
            "10.0.0.3": {
                "avg_bytes_per_session": 100,
                "known_internal_hosts": set(),
            }
        },
        baseline_path="missing.json",
    )

    assert len(result["lateral_alerts"]) == 1
    alert = result["lateral_alerts"][0]
    assert alert["source_host"] == "10.0.0.3"
    assert set(alert["targets"]) == {"10.0.0.2", "10.0.0.4", "10.0.0.5"}
    assert set(alert["evidence_uids"]) == {"LAT1", "LAT2", "LAT3"}

    timeline_uids = {
        uid
        for event in result["timeline"]
        for uid in (
            event["evidence_uid"]
            if isinstance(event["evidence_uid"], list)
            else [event["evidence_uid"]]
        )
    }
    assert {"LAT1", "LAT2", "LAT3"}.issubset(timeline_uids)
