import json
import threading
import time
from http.client import HTTPConnection
from pathlib import Path

import networkx as nx
import pandas as pd

from web.server import DashboardService, parse_evidence_specs
from web.server import create_server


def _write_conn_log(path):
    path.mkdir()
    (path / "conn.log").write_text(
        json.dumps({
            "ts": 1791547200,
            "uid": "C1",
            "id.orig_h": "10.0.0.3",
            "id.resp_h": "10.0.0.2",
            "id.resp_p": 443,
            "proto": "tcp",
            "orig_bytes": 100,
            "resp_bytes": 40,
        }) + "\n",
        encoding="utf-8",
    )


def test_evidence_specs_are_categorized_without_exposing_paths(tmp_path):
    evidence_path = tmp_path / "clean-capture"
    _write_conn_log(evidence_path)

    entries = parse_evidence_specs([f"clean={evidence_path}"])
    service = DashboardService(entries, tmp_path / "missing-baseline.json")

    assert service.evidence_list() == [{
        "id": "evidence-0",
        "category": "clean",
        "name": "clean-capture",
    }]


def test_dashboard_service_uses_existing_analyzer_and_report_builder(tmp_path):
    evidence_path = tmp_path / "http-capture"
    _write_conn_log(evidence_path)
    entries = parse_evidence_specs([f"http={evidence_path}"])
    service = DashboardService(entries, tmp_path / "missing-baseline.json")

    response = service.analyze_evidence("evidence-0")

    assert response["evidence"]["category"] == "http"
    assert response["report"]["report_version"] == 1
    assert response["report"]["summary"]["connection_count"] == 1
    assert response["report"]["graph"]["edges"][0]["source"] == "10.0.0.3"
    assert response["metadata"]["record_count"] == 1
    assert response["metadata"]["limitations"]
    assert response["connections"][0]["destination_port"] == 443
    assert response["connections"][0]["uid"] == "C1"
    assert response["connections"][0]["alert_categories"] == []
    assert response["metadata"]["detectors"]["lateral_movement"]["status"] == "completed"
    assert response["metadata"]["detectors"]["exfiltration"]["status"] == "completed"
    assert response["metadata"]["detectors"]["dns_anomaly"]["status"] == "skipped"
    assert response["metadata"]["detectors"]["ddos_flood"]["status"] == "skipped"
    assert response["metadata"]["detectors"]["brute_force"]["status"] == "skipped"


def test_dashboard_historical_response_preserves_brute_force_alert_data(
    tmp_path,
    monkeypatch,
):
    evidence_path = tmp_path / "brute-force-capture"
    _write_conn_log(evidence_path)
    entries = parse_evidence_specs([f"http={evidence_path}"])
    alert = {
        "alert_type": "potential_brute_force",
        "category": "brute_force",
        "source_host": "10.0.0.3",
        "destination_ip": "10.0.0.2",
        "destination_port": 22,
        "attempt_count": 10,
        "confidence": 0.9,
        "timestamp": 1791547200,
        "evidence_uids": ["B0"],
        "reason": "potential brute-force activity",
    }
    connections = pd.DataFrame([{
        "ts": 1791547200,
        "uid": "B0",
        "id.orig_h": "10.0.0.3",
        "id.resp_h": "10.0.0.2",
        "id.resp_p": 22,
        "proto": "tcp",
        "conn_state": "S0",
    }])
    monkeypatch.setattr(
        "web.server.analyze",
        lambda **_: {
            "connections": connections,
            "baseline": {},
            "lateral_alerts": [],
            "exfil_alerts": [],
            "dns_alerts": [],
            "flood_alerts": [],
            "brute_force_alerts": [alert],
            "graph": nx.DiGraph(),
            "timeline": [],
        },
    )

    response = DashboardService(
        entries,
        tmp_path / "missing-baseline.json",
    ).analyze_evidence("evidence-0")

    assert response["metadata"]["alert_count"] == 1
    assert response["metadata"]["detectors"]["brute_force"]["alert_count"] == 1
    assert response["report"]["summary"]["brute_force_alert_count"] == 1
    assert response["report"]["alerts"]["brute_force"] == [alert]


def test_evidence_specs_reject_invalid_directory(tmp_path):
    missing = tmp_path / "missing"

    try:
        parse_evidence_specs([f"archived={missing}"])
    except ValueError as exc:
        assert "not found" in str(exc)
    else:
        raise AssertionError("Expected invalid evidence path to be rejected")


class FakeMonitor:
    def __init__(self, log_directory, baseline_path):
        self.log_directory = log_directory
        self.baseline_path = baseline_path
        self.started = False
        self.stopped = False
        self._snapshot = {
            "state": "stopped",
            "last_error": None,
            "last_poll_at": None,
            "ingestion_status": "not_started",
            "dns_status": "unavailable",
            "ingest_errors": [],
            "record_counts": {"connections": 0, "dns": 0},
            "detectors": {},
            "connections": [],
            "dns_records": [],
            "alerts": {
                "lateral_movement": [],
                "exfiltration": [],
                "dns_anomaly": [],
                "ddos_flood": [],
                "brute_force": [],
            },
            "report": {},
        }

    def start(self):
        self.started = True
        self._snapshot["state"] = "running"

    def stop(self, timeout=5.0):
        self.stopped = True
        self._snapshot["state"] = "stopped"

    def snapshot(self):
        return self._snapshot


class SessionMonitor(FakeMonitor):
    instances = 0

    def __init__(self, log_directory, baseline_path):
        super().__init__(log_directory, baseline_path)
        type(self).instances += 1
        self._snapshot["session_id"] = f"session-{type(self).instances}"
        if type(self).instances == 1:
            self._snapshot["connections"] = [{
                "uid": "S1",
                "record_id": "conn.log:S1",
            }]
            self._snapshot["record_counts"] = {
                "connections": 1,
                "dns": 0,
            }
            self._snapshot["alerts"]["ddos_flood"] = [{
                "evidence_uid": "S1",
            }]


def _start_test_server(service):
    server = create_server("127.0.0.1", 0, service)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    return server, thread


def _request(server, method, path, body=None, headers=None):
    connection = HTTPConnection("127.0.0.1", server.server_port, timeout=2)
    encoded = None if body is None else json.dumps(body).encode("utf-8")
    connection.request(method, path, encoded, headers or {})
    response = connection.getresponse()
    content = response.read()
    connection.close()
    return response.status, json.loads(content)


def test_live_api_lifecycle_and_snapshot_use_injected_monitor(tmp_path):
    log_directory = tmp_path / "zeek"
    log_directory.mkdir()
    (log_directory / "conn.log").write_text("{}\n", encoding="utf-8")
    baseline = tmp_path / "baseline.json"
    baseline.write_text("{}", encoding="utf-8")
    service = DashboardService(
        [],
        baseline,
        live_log_directory=log_directory,
        monitor_factory=FakeMonitor,
    )
    server, thread = _start_test_server(service)
    try:
        status, started = _request(server, "POST", "/api/live/start")
        assert status == 200
        assert started["state"] == "running"
        status, snapshot = _request(server, "GET", "/api/live/snapshot")
        assert status == 200
        assert snapshot["state"] == "running"
        status, stopped = _request(server, "POST", "/api/live/stop")
        assert status == 200
        assert stopped["state"] == "stopped"
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=2)


def test_live_api_rejects_missing_configuration_and_duplicate_start(tmp_path):
    baseline = tmp_path / "baseline.json"
    baseline.write_text("{}", encoding="utf-8")
    service = DashboardService([], baseline)
    server, thread = _start_test_server(service)
    try:
        status, response = _request(server, "POST", "/api/live/start")
        assert status == 400
        assert "explicitly configured" in response["error"]
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=2)

    log_directory = tmp_path / "zeek"
    log_directory.mkdir()
    (log_directory / "conn.log").write_text("{}\n", encoding="utf-8")
    service = DashboardService(
        [],
        baseline,
        live_log_directory=log_directory,
        monitor_factory=FakeMonitor,
    )
    server, thread = _start_test_server(service)
    try:
        assert _request(server, "POST", "/api/live/start")[0] == 200
        status, response = _request(server, "POST", "/api/live/start")
        assert status == 409
        assert "already active" in response["error"]
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=2)


def test_sse_replays_bounded_events_and_sends_heartbeat(tmp_path):
    service = DashboardService(
        [],
        tmp_path / "baseline.json",
        event_history_size=2,
        heartbeat_seconds=0.01,
    )
    service._publish_event("status", {"state": "running"})
    service._publish_event("new-record", {"records": [{"uid": "C1"}]})
    service._publish_event("alert", {"alerts": [{"evidence_uid": "C1"}]})

    events = service.wait_for_events(2, 0)
    assert [event["event"] for event in events] == ["alert"]

    server, thread = _start_test_server(service)
    try:
        connection = HTTPConnection(
            "127.0.0.1",
            server.server_port,
            timeout=1,
        )
        connection.request("GET", "/api/live/events")
        response = connection.getresponse()
        assert response.status == 200
        payload = "".join(
            response.readline().decode("utf-8")
            for _ in range(3)
        )
        assert "event:" in payload
        connection.close()
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=2)


def test_live_sessions_are_isolated_and_preserve_monotonic_sse_ids(tmp_path):
    log_directory = tmp_path / "zeek"
    log_directory.mkdir()
    conn_path = log_directory / "conn.log"
    conn_path.write_text("unchanged\n", encoding="utf-8")
    baseline = tmp_path / "baseline.json"
    baseline.write_text("{}", encoding="utf-8")
    SessionMonitor.instances = 0
    service = DashboardService(
        [],
        baseline,
        live_log_directory=log_directory,
        monitor_factory=SessionMonitor,
    )

    first = service.live_start()
    assert first["record_counts"]["connections"] == 1
    assert first["alerts"]["ddos_flood"]
    service.live_stop()
    stopped_events = service.wait_for_events(0, 0)
    final_first_event_id = stopped_events[-1]["id"]
    assert stopped_events[-1]["data"]["state"] == "stopped"

    second = service.live_start()
    second_events = service.wait_for_events(0, 0)
    assert second["record_counts"]["connections"] == 0
    assert all(not alerts for alerts in second["alerts"].values())
    assert second_events
    assert all(
        event["id"] > final_first_event_id
        and event["data"]["session_id"] == "session-2"
        for event in second_events
    )
    assert all(
        event["data"].get("state") != "stopped"
        for event in second_events
    )
    assert service.live_snapshot()["record_counts"]["connections"] == 0
    assert conn_path.read_text(encoding="utf-8") == "unchanged\n"
    service.close()


def test_dashboard_frontend_contains_live_controls_and_event_handlers():
    root = Path(__file__).parents[1]
    html = (root / "web" / "index.html").read_text(encoding="utf-8")
    app = (root / "web" / "static" / "app.js").read_text(encoding="utf-8")

    assert 'id="start-monitoring"' in html
    assert 'id="stop-monitoring"' in html
    assert 'id="flood-alerts"' in html
    assert "ddos_flood" in app
    assert 'id="brute-force-alerts"' in html
    assert "brute_force" in app
    assert '["flood_alert_count", "DDoS / SYN Flood Alerts"]' in app
    assert "ddos_flood_alert_count" not in app
    assert '["brute_force_alert_count", "Brute Force Alerts"]' in app
    for field in (
        "Source IP",
        "Destination IP",
        "Destination port",
        "Attempts",
        "Confidence",
    ):
        assert field in app
    assert 'JSON.stringify(alert, null, 2)' in app
    assert "renderAlerts(report)" in app
    assert "resetLiveDashboard()" in app
    for container in (
        "lateral-alerts",
        "exfil-alerts",
        "dns-alerts",
        "flood-alerts",
        "brute-force-alerts",
        "port-scan-alerts",
        "c2-beaconing-alerts",
        "http-alerts",
    ):
        assert f'"#{container}"' in app
        assert f'id="{container}"' in html
    assert "state.payload = null" not in app
    assert 'new EventSource("/api/live/events")' in app
    for event_name in ("status", "new-record", "alert", "error", "heartbeat"):
        assert f'"{event_name}"' in app
    assert '"/api/live/snapshot"' in app
    assert '"/api/live/status"' in app


def test_dashboard_frontend_handles_missing_detector_metadata():
    app = (
        Path(__file__).parents[1] / "web" / "static" / "app.js"
    ).read_text(encoding="utf-8")

    assert "payload.metadata?.detectors || {}" in app
    assert "state.payload?.metadata?.detectors || {}" in app
    assert "Detector status unavailable" in app


def test_dashboard_frontend_handles_missing_individual_detector_status():
    app = (
        Path(__file__).parents[1] / "web" / "static" / "app.js"
    ).read_text(encoding="utf-8")

    assert "const safeDetector = detector || {}" in app
    assert 'const detectorStatus = safeDetector.status || "unavailable"' in app
    assert 'if (!status || typeof status !== "object")' in app
