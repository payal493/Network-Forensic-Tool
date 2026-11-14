"""Serve a dependency-free browser dashboard over the forensic pipeline."""

from __future__ import annotations

import argparse
import copy
import json
import mimetypes
import threading
import time
from collections import deque
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any, Callable, Mapping
from urllib.parse import urlparse

import pandas as pd

from engine.analyzer import analyze
from engine.live_monitor import LiveMonitor
from engine.report import build_report
from pipeline.baseline import DEFAULT_BASELINE_PATH
from pipeline.ingest import DEFAULT_LOG_DIRECTORY


EVIDENCE_CATEGORIES = ("clean", "http", "archived")
STATIC_ROOT = Path(__file__).parent
LIMITATIONS = [
    "Dataset labels describe the selected evidence set; clean does not guarantee benign traffic.",
    "Detector results are heuristic triage signals, not proof of compromise.",
    "DNS analysis depends on optional dns.log records being present and correlated.",
    "The report is generated in memory and no report file is written by the dashboard.",
]
DETECTOR_REQUIREMENTS = {
    "lateral_movement": {
        "columns": {"id.orig_h", "id.resp_h", "id.resp_p", "ts"},
        "label": "Lateral movement",
    },
    "exfiltration": {
        "columns": {"id.orig_h", "id.resp_h", "orig_bytes", "ts"},
        "label": "Exfiltration",
    },
    "dns_anomaly": {
        "columns": {"id.orig_h", "query"},
        "label": "DNS anomaly",
    },
    "ddos_flood": {
        "columns": {
            "ts",
            "id.orig_h",
            "id.resp_h",
            "id.resp_p",
            "proto",
            "conn_state",
        },
        "label": "DDoS / SYN flood",
    },
    "brute_force": {
        "columns": {
            "ts",
            "id.orig_h",
            "id.resp_h",
            "id.resp_p",
            "proto",
            "conn_state",
        },
        "label": "Potential brute-force",
    },
    "port_scan": {
        "columns": {
            "ts",
            "id.orig_h",
            "id.resp_h",
            "id.resp_p",
            "proto",
        },
        "label": "Port scan detection",
    },
    "c2_beaconing": {
        "columns": {
            "ts",
            "id.orig_h",
            "id.resp_h",
            "id.resp_p",
            "proto",
        },
        "label": "C2 beaconing",
    },
    "http_attacks": {
        "columns": {
            "ts",
            "uid",
            "id.orig_h",
            "id.resp_h",
            "id.resp_p",
        },
        "label": "HTTP attack indicators",
    },
}


def _json_safe_value(value: Any) -> Any:
    """Convert one connection field to a JSON-safe primitive."""
    if value is None:
        return None
    try:
        if pd.isna(value):
            return None
    except (TypeError, ValueError):
        pass
    if isinstance(value, pd.Timestamp):
        if value.tzinfo is None:
            value = value.tz_localize("UTC")
        else:
            value = value.tz_convert("UTC")
        return value.isoformat().replace("+00:00", "Z")
    if hasattr(value, "item") and callable(value.item):
        try:
            return _json_safe_value(value.item())
        except (TypeError, ValueError):
            pass
    if isinstance(value, (str, int, float, bool)):
        return value
    return str(value)


def _json_safe(value: Any) -> Any:
    """Recursively convert live snapshots into JSON-safe values."""
    if isinstance(value, Mapping):
        return {str(key): _json_safe(item) for key, item in value.items()}
    if isinstance(value, (list, tuple, set)):
        return [_json_safe(item) for item in value]
    return _json_safe_value(value)


def _connection_rows(result: Mapping[str, Any]) -> list[dict[str, Any]]:
    """Expose selected Zeek connection fields and their alert associations."""
    connections = result["connections"]
    alert_categories: dict[str, set[str]] = {}
    for category, alerts in (
        ("lateral_movement", result["lateral_alerts"]),
        ("exfiltration", result["exfil_alerts"]),
        ("dns_anomaly", result["dns_alerts"]),
        ("ddos_flood", result["flood_alerts"]),
        ("brute_force", result["brute_force_alerts"]),
        ("port_scan", result.get("portscan_alerts", [])),
        ("c2_beaconing", result.get("c2_beaconing_alerts", [])),
        ("http_attacks", result.get("http_alerts", [])),
    ):
        for alert in alerts:
            uids = alert.get("evidence_uids", [alert.get("evidence_uid")])
            for uid in uids:
                if uid is not None:
                    alert_categories.setdefault(str(uid), set()).add(category)

    rows: list[dict[str, Any]] = []
    for index, record in enumerate(connections.to_dict(orient="records")):
        uid = record.get("uid")
        rows.append({
            "record_id": index,
            "timestamp": _json_safe_value(
                record.get("ts", record.get("ts_conn"))
            ),
            "source_ip": _json_safe_value(record.get("id.orig_h")),
            "destination_ip": _json_safe_value(record.get("id.resp_h")),
            "destination_port": _json_safe_value(record.get("id.resp_p")),
            "protocol": _json_safe_value(record.get("proto")),
            "orig_bytes": _json_safe_value(record.get("orig_bytes")),
            "resp_bytes": _json_safe_value(record.get("resp_bytes")),
            "connection_state": _json_safe_value(record.get("conn_state")),
            "uid": _json_safe_value(uid),
            "alert_categories": sorted(
                alert_categories.get(str(uid), set())
            ),
        })
    return rows


def _detector_statuses(
    result: Mapping[str, Any],
) -> dict[str, dict[str, Any]]:
    """Describe detector execution from inputs and the completed pipeline."""
    connections = result["connections"]
    statuses: dict[str, dict[str, Any]] = {}
    for key, requirement in DETECTOR_REQUIREMENTS.items():
        input_frame = (
            result.get("http_records", pd.DataFrame())
            if key == "http_attacks"
            else connections
        )
        missing = sorted(requirement["columns"].difference(input_frame.columns))
        if (
            key == "dns_anomaly"
            and "ts" not in connections.columns
            and "ts_dns" not in connections.columns
        ):
            missing.append("ts or ts_dns")
        if missing:
            statuses[key] = {
                "status": "skipped",
                "label": requirement["label"],
                "alert_count": 0,
                "reason": (
                    "Required input fields were unavailable: "
                    + ", ".join(sorted(set(missing)))
                ),
            }
            continue

        alert_key = {
            "lateral_movement": "lateral_alerts",
            "exfiltration": "exfil_alerts",
            "dns_anomaly": "dns_alerts",
            "ddos_flood": "flood_alerts",
            "brute_force": "brute_force_alerts",
            "port_scan": "portscan_alerts",
            "c2_beaconing": "c2_beaconing_alerts",
            "http_attacks": "http_alerts",
        }[key]
        alert_count = len(result.get(alert_key, []))
        statuses[key] = {
            "status": "completed",
            "label": requirement["label"],
            "alert_count": alert_count,
            "reason": (
                "Detector completed successfully and returned no alerts."
                if alert_count == 0
                else f"Detector completed successfully and returned {alert_count} alert(s)."
            ),
        }
    return statuses


def parse_evidence_specs(specs: list[str]) -> list[dict[str, str]]:
    """Validate CLI evidence specifications and return configured entries."""
    entries: list[dict[str, str]] = []
    for index, specification in enumerate(specs):
        try:
            category, raw_path = specification.split("=", 1)
        except ValueError as exc:
            raise ValueError(
                "Evidence must use CATEGORY=PATH, for example clean=capture/clean"
            ) from exc

        category = category.strip().lower()
        path = Path(raw_path).expanduser()
        if category not in EVIDENCE_CATEGORIES:
            raise ValueError(
                f"Evidence category must be one of {EVIDENCE_CATEGORIES}"
            )
        if not path.is_dir():
            raise ValueError(f"Evidence directory not found: {path}")
        if not (path / "conn.log").is_file():
            raise ValueError(f"Evidence directory has no conn.log: {path}")

        entries.append({
            "id": f"evidence-{index}",
            "category": category,
            "name": path.name or str(path),
            "path": str(path.resolve()),
        })
    return entries


class DashboardService:
    """Expose the existing analyzer and report builder to the web handler."""

    def __init__(
        self,
        evidence: list[dict[str, str]],
        baseline_path: str | Path = DEFAULT_BASELINE_PATH,
        live_log_directory: str | Path | None = None,
        monitor_factory: Callable[..., Any] | None = None,
        event_history_size: int = 256,
        heartbeat_seconds: float = 15.0,
    ) -> None:
        if event_history_size < 1:
            raise ValueError("event_history_size must be positive")
        if heartbeat_seconds <= 0:
            raise ValueError("heartbeat_seconds must be positive")
        self._evidence = evidence
        self._baseline_path = Path(baseline_path)
        self._live_log_directory = (
            Path(live_log_directory)
            if live_log_directory is not None
            else None
        )
        self._monitor_factory = monitor_factory or LiveMonitor
        self._live_monitor: Any | None = None
        self._live_lock = threading.RLock()
        self._event_condition = threading.Condition()
        self._events: deque[dict[str, Any]] = deque(
            maxlen=event_history_size
        )
        self._next_event_id = 1
        self._event_history_size = event_history_size
        self._heartbeat_seconds = heartbeat_seconds
        self._event_thread: threading.Thread | None = None
        self._event_stop = threading.Event()
        self._last_live_snapshot: dict[str, Any] | None = None

    def evidence_list(self) -> list[dict[str, str]]:
        """Return evidence metadata without exposing filesystem paths."""
        return [
            {
                "id": item["id"],
                "category": item["category"],
                "name": item["name"],
            }
            for item in self._evidence
        ]

    def analyze_evidence(self, evidence_id: str) -> dict[str, Any]:
        """Analyze one configured evidence directory and build its report."""
        selected = next(
            (item for item in self._evidence if item["id"] == evidence_id),
            None,
        )
        if selected is None:
            raise KeyError(f"Unknown evidence id: {evidence_id}")

        started = time.perf_counter()
        result = analyze(
            log_directory=selected["path"],
            baseline_path=self._baseline_path,
        )
        report = build_report(result)
        detector_statuses = _detector_statuses(result)
        return {
            "evidence": {
                "id": selected["id"],
                "category": selected["category"],
                "name": selected["name"],
            },
            "metadata": {
                "analysis_duration_ms": round(
                    (time.perf_counter() - started) * 1000, 2
                ),
                "record_count": len(result["connections"]),
                "timeline_event_count": len(result["timeline"]),
                "alert_count": sum(
                    len(result.get(key, []))
                    for key in (
                        "lateral_alerts",
                        "exfil_alerts",
                        "dns_alerts",
                        "flood_alerts",
                        "brute_force_alerts",
                        "portscan_alerts",
                        "c2_beaconing_alerts",
                        "http_alerts",
                    )
                ),
                "limitations": LIMITATIONS,
                "detectors": detector_statuses,
            },
            "connections": _connection_rows(result),
            "report": report,
        }

    def live_start(self) -> dict[str, Any]:
        """Start one configured live monitor and its bounded event publisher."""
        with self._live_lock:
            if self._live_monitor is not None:
                state = self._safe_monitor_snapshot().get("state")
                if state in {"running", "stopping"}:
                    raise RuntimeError("Live monitoring is already active")
            if self._live_log_directory is None:
                raise ValueError(
                    "Live monitoring requires an explicitly configured "
                    "Zeek log directory"
                )
            if not self._live_log_directory.is_dir():
                raise FileNotFoundError(
                    f"Zeek log directory not found: {self._live_log_directory}"
                )
            if not (self._live_log_directory / "conn.log").is_file():
                raise FileNotFoundError(
                    f"Zeek log directory has no conn.log: "
                    f"{self._live_log_directory}"
                )
            if not self._baseline_path.is_file():
                raise FileNotFoundError(
                    f"Baseline file not found: {self._baseline_path}"
                )
            previous_thread = self._event_thread
            self._event_stop.set()
        if previous_thread is not None:
            previous_thread.join()
            if previous_thread.is_alive():
                raise TimeoutError(
                    "Previous live event publisher did not terminate"
                )
        with self._live_lock:
            with self._event_condition:
                self._events.clear()
            self._live_monitor = None
            self._event_thread = None
            monitor = self._monitor_factory(
                self._live_log_directory,
                baseline_path=self._baseline_path,
            )
            monitor.start()
            self._live_monitor = monitor
            self._last_live_snapshot = None
            self._event_stop.clear()
            self._publish_event("status", self._safe_monitor_snapshot())
            self._event_thread = threading.Thread(
                target=self._publish_live_events,
                name="dashboard-live-events",
                daemon=True,
            )
            self._event_thread.start()
            return self._safe_monitor_snapshot()

    def live_stop(self, timeout: float = 5.0) -> dict[str, Any]:
        """Stop live monitoring, raising when the worker does not terminate."""
        with self._live_lock:
            monitor = self._live_monitor
            if monitor is None:
                return {"state": "stopped"}
            monitor.stop(timeout=timeout)
            snapshot = self._safe_monitor_snapshot(monitor)
            self._event_stop.set()
            event_thread = self._event_thread
        if event_thread is not None:
            event_thread.join(timeout)
        if snapshot.get("state") == "stopping":
            self._publish_event("error", {
                "error": "Live monitor did not stop within the timeout",
                "snapshot": snapshot,
            })
            raise TimeoutError(
                "Live monitor did not stop within the requested timeout"
            )
        self._publish_event("status", snapshot)
        with self._live_lock:
            if self._live_monitor is monitor:
                self._last_live_snapshot = snapshot
                self._live_monitor = None
                self._event_thread = None
        return snapshot

    def live_snapshot(self) -> dict[str, Any]:
        with self._live_lock:
            if self._live_monitor is None:
                return copy.deepcopy(
                    self._last_live_snapshot
                    or {"state": "stopped"}
                )
            return self._safe_monitor_snapshot()

    def wait_for_events(
        self,
        last_event_id: int,
        timeout: float,
    ) -> list[dict[str, Any]]:
        with self._event_condition:
            events = [
                event for event in self._events
                if event["id"] > last_event_id
            ]
            if events:
                return copy.deepcopy(events)
            self._event_condition.wait(timeout)
            return copy.deepcopy([
                event for event in self._events
                if event["id"] > last_event_id
            ])

    def close(self) -> None:
        """Stop live monitoring during HTTP server shutdown."""
        try:
            self.live_stop()
        except (RuntimeError, TimeoutError, OSError):
            pass

    def _safe_monitor_snapshot(self, monitor: Any | None = None) -> dict[str, Any]:
        selected = monitor or self._live_monitor
        if selected is None:
            return {"state": "stopped"}
        return _json_safe(selected.snapshot())

    def _publish_event(self, event_type: str, data: Mapping[str, Any]) -> None:
        with self._event_condition:
            event = {
                "id": self._next_event_id,
                "event": event_type,
                "data": _json_safe(data),
            }
            self._next_event_id += 1
            self._events.append(event)
            self._event_condition.notify_all()

    def _publish_live_events(self) -> None:
        while not self._event_stop.wait(0.1):
            try:
                with self._live_lock:
                    monitor = self._live_monitor
                    if monitor is None:
                        return
                    snapshot = self._safe_monitor_snapshot(monitor)
            except Exception as exc:
                self._publish_event("error", {
                    "errors": [f"{type(exc).__name__}: {exc}"],
                })
                continue
            previous = self._last_live_snapshot
            if previous is None:
                self._last_live_snapshot = snapshot
                self._publish_event("status", snapshot)
                continue
            status_fields = (
                "state",
                "ingestion_status",
                "dns_status",
                "detectors",
            )
            if any(
                snapshot.get(field) != previous.get(field)
                for field in status_fields
            ):
                self._publish_event("status", snapshot)
            previous_records = {
                record.get("record_id")
                for record in previous.get("connections", [])
            }
            previous_records.update(
                record.get("record_id")
                for record in previous.get("dns_records", [])
            )
            new_records = [
                record for record in snapshot.get("connections", [])
                if record.get("record_id") not in previous_records
            ]
            new_records.extend(
                record for record in snapshot.get("dns_records", [])
                if record.get("record_id") not in previous_records
            )
            if new_records:
                self._publish_event("new-record", {"records": new_records})
            previous_alerts = {
                json.dumps(alert, sort_keys=True, default=str)
                for alerts in previous.get("alerts", {}).values()
                for alert in alerts
            }
            new_alerts = [
                alert
                for alerts in snapshot.get("alerts", {}).values()
                for alert in alerts
                if json.dumps(alert, sort_keys=True, default=str)
                not in previous_alerts
            ]
            if new_alerts:
                self._publish_event("alert", {"alerts": new_alerts})
            previous_errors = set(previous.get("ingest_errors", []))
            new_errors = [
                error for error in snapshot.get("ingest_errors", [])
                if error not in previous_errors
            ]
            if snapshot.get("last_error"):
                new_errors.append(snapshot["last_error"])
            if new_errors:
                self._publish_event("error", {"errors": new_errors})
            self._last_live_snapshot = snapshot

class DashboardHandler(BaseHTTPRequestHandler):
    """Handle dashboard assets and JSON API requests."""

    service: DashboardService

    def _send_json(self, payload: Mapping[str, Any], status: HTTPStatus) -> None:
        body = json.dumps(payload, allow_nan=False).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _send_file(self, path: Path) -> None:
        if not path.is_file() or STATIC_ROOT not in path.resolve().parents:
            self._send_json({"error": "Not found"}, HTTPStatus.NOT_FOUND)
            return
        body = path.read_bytes()
        content_type = mimetypes.guess_type(path.name)[0] or "application/octet-stream"
        self.send_response(HTTPStatus.OK)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self) -> None:
        parsed = urlparse(self.path)
        if parsed.path == "/api/health":
            self._send_json({"status": "ok"}, HTTPStatus.OK)
        elif parsed.path == "/api/evidence":
            self._send_json({"evidence": self.service.evidence_list()}, HTTPStatus.OK)
        elif parsed.path == "/api/live/status":
            self._send_json(self.service.live_snapshot(), HTTPStatus.OK)
        elif parsed.path == "/api/live/snapshot":
            self._send_json(self.service.live_snapshot(), HTTPStatus.OK)
        elif parsed.path == "/api/live/events":
            self._send_live_events()
        elif parsed.path == "/":
            self._send_file(STATIC_ROOT / "index.html")
        elif parsed.path.startswith("/static/"):
            self._send_file(STATIC_ROOT / parsed.path.removeprefix("/"))
        else:
            self._send_json({"error": "Not found"}, HTTPStatus.NOT_FOUND)

    def do_POST(self) -> None:
        parsed = urlparse(self.path)
        if parsed.path not in {"/api/analyze", "/api/live/start", "/api/live/stop"}:
            self._send_json({"error": "Not found"}, HTTPStatus.NOT_FOUND)
            return

        try:
            if parsed.path == "/api/analyze":
                length = int(self.headers.get("Content-Length", "0"))
                request = json.loads(self.rfile.read(length))
                evidence_id = request["evidence_id"]
                if not isinstance(evidence_id, str):
                    raise TypeError("evidence_id must be a string")
                response = self.service.analyze_evidence(evidence_id)
            elif parsed.path == "/api/live/start":
                response = self.service.live_start()
            else:
                response = self.service.live_stop()
        except (KeyError, TypeError, ValueError, json.JSONDecodeError) as exc:
            self._send_json({"error": str(exc)}, HTTPStatus.BAD_REQUEST)
            return
        except RuntimeError as exc:
            self._send_json({"error": str(exc)}, HTTPStatus.CONFLICT)
            return
        except TimeoutError as exc:
            self._send_json({"error": str(exc)}, HTTPStatus.GATEWAY_TIMEOUT)
            return
        except (FileNotFoundError, OSError) as exc:
            self._send_json({"error": str(exc)}, HTTPStatus.UNPROCESSABLE_ENTITY)
            return

        self._send_json(response, HTTPStatus.OK)

    def _send_live_events(self) -> None:
        try:
            last_event_id = int(self.headers.get("Last-Event-ID", "0"))
        except ValueError:
            last_event_id = 0
        self.send_response(HTTPStatus.OK)
        self.send_header("Content-Type", "text/event-stream; charset=utf-8")
        self.send_header("Cache-Control", "no-cache")
        self.send_header("Connection", "keep-alive")
        self.end_headers()
        cursor = last_event_id
        try:
            while True:
                events = self.service.wait_for_events(
                    cursor,
                    self.service._heartbeat_seconds,
                )
                if not events:
                    self.wfile.write(
                        b"event: heartbeat\ndata: {\"status\":\"connected\"}\n\n"
                    )
                    self.wfile.flush()
                    continue
                for event in events:
                    payload = json.dumps(
                        event["data"],
                        allow_nan=False,
                    )
                    message = (
                        f"id: {event['id']}\n"
                        f"event: {event['event']}\n"
                        f"data: {payload}\n\n"
                    ).encode("utf-8")
                    self.wfile.write(message)
                    cursor = event["id"]
                self.wfile.flush()
        except (BrokenPipeError, ConnectionResetError, TimeoutError):
            return

    def log_message(self, format: str, *args: object) -> None:
        print(f"[dashboard] {format % args}")


def create_server(
    host: str,
    port: int,
    service: DashboardService,
) -> ThreadingHTTPServer:
    """Create a dashboard server with the supplied service configuration."""
    handler = type(
        "ConfiguredDashboardHandler",
        (DashboardHandler,),
        {"service": service},
    )
    class DashboardHTTPServer(ThreadingHTTPServer):
        def server_close(self) -> None:
            service.close()
            super().server_close()

    return DashboardHTTPServer((host, port), handler)


def _argument_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=8000)
    parser.add_argument(
        "--baseline",
        default=str(DEFAULT_BASELINE_PATH),
        help="Existing baseline JSON path; it is read but never regenerated.",
    )
    parser.add_argument(
        "--evidence",
        action="append",
        default=[],
        metavar="CATEGORY=PATH",
        help="Evidence directory containing conn.log; repeat for clean/http/archived.",
    )
    parser.add_argument(
        "--live-log-directory",
        default=None,
        help="Explicit Zeek log directory for live monitoring.",
    )
    return parser


def main(argv: list[str] | None = None) -> None:
    parser = _argument_parser()
    arguments = parser.parse_args(argv)
    try:
        evidence = parse_evidence_specs(arguments.evidence)
    except ValueError as exc:
        parser.error(str(exc))

    service = DashboardService(
        evidence,
        arguments.baseline,
        live_log_directory=arguments.live_log_directory,
    )
    server = create_server(arguments.host, arguments.port, service)
    print(f"Dashboard available at http://{arguments.host}:{arguments.port}/")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        print("\nStopping dashboard.")
    finally:
        server.server_close()


if __name__ == "__main__":
    main()
