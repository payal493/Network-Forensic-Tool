"""Thread-safe live analysis over incrementally ingested Zeek records."""

from __future__ import annotations

import copy
import hashlib
import json
import threading
import time
from collections import deque
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Mapping

import pandas as pd

from engine.detect_bruteforce import detect_bruteforce
from engine.detect_c2 import detect_c2_beaconing
from engine.detect_dns import detect_dns_tunneling
from engine.detect_exfil import detect_exfiltration
from engine.detect_flood import detect_flood
from engine.detect_http import detect_http_attacks
from engine.detect_lateral import detect_lateral_movement
from engine.detect_portscan import detect_port_scans
from engine.report import build_report
from engine.timeline import build_timeline
from pipeline.baseline import DEFAULT_BASELINE_PATH, load_baseline
from pipeline.live_ingest import IncrementalZeekReader, LiveIngestBatch


DEFAULT_POLL_INTERVAL_SECONDS = 1.0
DEFAULT_MAX_CONNECTIONS = 2_000
DEFAULT_MAX_DNS_RECORDS = 2_000
DEFAULT_MAX_ALERTS = 500

_DETECTOR_CONFIG = {
    "lateral_movement": (
        {"id.orig_h", "id.resp_h", "id.resp_p", "ts"},
        "connections",
    ),
    "exfiltration": (
        {"id.orig_h", "id.resp_h", "orig_bytes", "ts"},
        "connections",
    ),
    "dns_anomaly": (
        {"id.orig_h", "query"},
        "dns",
    ),
    "ddos_flood": (
        {"ts", "id.orig_h", "id.resp_h", "id.resp_p", "proto", "conn_state"},
        "connections",
    ),
    "brute_force": (
        {
            "ts",
            "id.orig_h",
            "id.resp_h",
            "id.resp_p",
            "proto",
            "conn_state",
        },
        "connections",
    ),
    "port_scan": (
        {"ts", "id.orig_h", "id.resp_h", "id.resp_p", "proto"},
        "connections",
    ),
    "c2_beaconing": (
        {
            "ts",
            "id.orig_h",
            "id.resp_h",
            "id.resp_p",
            "proto",
        },
        "connections",
    ),
    "http_attacks": (
        {
            "ts",
            "uid",
            "id.orig_h",
            "id.resp_h",
            "id.resp_p",
        },
        "http",
    ),
}


def _empty_detector_status(label: str) -> dict[str, Any]:
    return {
        "status": "not_started",
        "label": label,
        "alert_count": 0,
        "total_alert_count": 0,
        "new_alert_count": 0,
        "reason": "Detector has not run yet.",
    }


class LiveMonitor:
    """Poll Zeek logs and run existing detectors over bounded rolling data."""

    def __init__(
        self,
        log_directory: str | Path,
        baseline_path: str | Path = DEFAULT_BASELINE_PATH,
        *,
        baseline: Mapping[str, Mapping[str, Any]] | None = None,
        poll_interval_seconds: float = DEFAULT_POLL_INTERVAL_SECONDS,
        max_connections: int = DEFAULT_MAX_CONNECTIONS,
        max_dns_records: int = DEFAULT_MAX_DNS_RECORDS,
        max_alerts: int = DEFAULT_MAX_ALERTS,
        reader: IncrementalZeekReader | None = None,
        start_position: str = "end",
    ) -> None:
        _validate_positive("max_connections", max_connections)
        _validate_positive("max_dns_records", max_dns_records)
        _validate_positive("max_alerts", max_alerts)
        if poll_interval_seconds <= 0:
            raise ValueError("poll_interval_seconds must be positive")

        if start_position not in {"beginning", "end"}:
            raise ValueError("start_position must be 'beginning' or 'end'")
        self.reader = reader or IncrementalZeekReader(
            log_directory,
            start_position=start_position,
        )
        self.poll_interval_seconds = poll_interval_seconds
        self.max_connections = max_connections
        self.max_dns_records = max_dns_records
        self.max_alerts = max_alerts
        self._baseline = (
            copy.deepcopy(dict(baseline))
            if baseline is not None
            else load_baseline(baseline_path)
        )
        self._connections: deque[dict[str, Any]] = deque(
            maxlen=max_connections
        )
        self._dns_records: deque[dict[str, Any]] = deque(
            maxlen=max_dns_records
        )
        self._http_records: deque[dict[str, Any]] = deque(
            maxlen=max_connections
        )
        self._alerts: dict[str, deque[dict[str, Any]]] = {
            key: deque(maxlen=max_alerts) for key in _DETECTOR_CONFIG
        }
        self._alert_keys: dict[str, set[str]] = {
            key: set() for key in _DETECTOR_CONFIG
        }
        self._lock = threading.RLock()
        self._poll_lock = threading.Lock()
        self._stop_event = threading.Event()
        self._thread: threading.Thread | None = None
        self._state = "stopped"
        self._last_error: str | None = None
        self._last_poll_at: str | None = None
        self._ingestion_status = "not_started"
        self._dns_status = "unavailable"
        self._ingest_errors: deque[str] = deque(maxlen=max_alerts)
        self._detector_statuses = {
            "lateral_movement": _empty_detector_status("Lateral movement"),
            "exfiltration": _empty_detector_status("Exfiltration"),
            "dns_anomaly": _empty_detector_status("DNS anomaly"),
            "ddos_flood": _empty_detector_status("DDoS / SYN flood"),
            "brute_force": _empty_detector_status("Potential brute-force"),
            "port_scan": _empty_detector_status("Port scan detection"),
            "c2_beaconing": _empty_detector_status("C2 beaconing"),
            "http_attacks": _empty_detector_status("HTTP attack indicators"),
        }

    def start(self) -> None:
        """Start the background polling worker, if not already running."""
        with self._lock:
            if self._thread is not None and self._thread.is_alive():
                return
            self._stop_event.clear()
            self._last_error = None
            self._state = "running"
            self._thread = threading.Thread(
                target=self._run,
                name="zeek-live-monitor",
                daemon=True,
            )
            self._thread.start()

    def stop(self, timeout: float = 5.0) -> None:
        """Stop the worker and wait briefly for it to exit."""
        with self._lock:
            thread = self._thread
            self._stop_event.set()
        if thread is not None and thread is not threading.current_thread():
            thread.join(timeout)
        with self._lock:
            if self._thread is thread and (
                thread is None or not thread.is_alive()
            ):
                self._thread = None
                if self._state != "failed":
                    self._state = "stopped"
            elif thread is not None and thread.is_alive():
                self._state = "stopping"

    def poll_once(self) -> dict[str, Any]:
        """Synchronously ingest and analyze one polling interval."""
        if not self._poll_lock.acquire(blocking=False):
            return self.snapshot()
        try:
            batch = self.reader.poll()
            with self._lock:
                self._consume_batch(batch)
                self._last_poll_at = _now()
                self._ingestion_status = (
                    "failed" if batch.errors else "completed"
                )
            return self.snapshot()
        except Exception as exc:
            with self._lock:
                self._state = "failed"
                self._last_error = f"{type(exc).__name__}: {exc}"
                self._ingestion_status = "failed"
            return self.snapshot()
        finally:
            self._poll_lock.release()

    def snapshot(self) -> dict[str, Any]:
        """Return a deep-copied, JSON-compatible live state snapshot."""
        with self._lock:
            connections = _correlate_records(
                list(self._connections),
                list(self._dns_records),
            )
            dns_records = list(self._dns_records)
            http_records = list(self._http_records)
            alerts = {
                key: list(records)
                for key, records in self._alerts.items()
            }
            connection_frame = pd.DataFrame(connections)
            dns_frame = pd.DataFrame(dns_records)
            timeline = build_timeline(
                connection_frame,
                alerts["lateral_movement"],
                alerts["exfiltration"],
                alerts["dns_anomaly"],
                alerts["ddos_flood"],
                alerts["brute_force"],
                alerts["port_scan"],
                alerts["c2_beaconing"],
                alerts["http_attacks"],
            )
            report = build_report({
                "connections": connection_frame,
                "baseline": self._baseline,
                "lateral_alerts": alerts["lateral_movement"],
                "exfil_alerts": alerts["exfiltration"],
                "dns_alerts": alerts["dns_anomaly"],
                "flood_alerts": alerts["ddos_flood"],
                "brute_force_alerts": alerts["brute_force"],
                "portscan_alerts": alerts["port_scan"],
                "c2_beaconing_alerts": alerts["c2_beaconing"],
                "http_records": pd.DataFrame(http_records),
                "http_alerts": alerts["http_attacks"],
                "graph": _build_graph(connection_frame),
                "timeline": timeline,
            })
            return {
                "state": self._state,
                "last_error": self._last_error,
                "last_poll_at": self._last_poll_at,
                "ingestion_status": self._ingestion_status,
                "dns_status": self._dns_status,
                "ingest_errors": list(self._ingest_errors),
                "record_counts": {
                    "connections": len(connections),
                    "dns": len(dns_records),
                    "http": len(http_records),
                },
                "detectors": copy.deepcopy(self._detector_statuses),
                "connections": copy.deepcopy(connections),
                "dns_records": copy.deepcopy(dns_records),
                "http_records": copy.deepcopy(http_records),
                "alerts": copy.deepcopy(alerts),
                "report": report,
            }

    def _run(self) -> None:
        try:
            while not self._stop_event.is_set():
                self.poll_once()
                self._stop_event.wait(self.poll_interval_seconds)
        finally:
            with self._lock:
                if self._thread is threading.current_thread():
                    self._thread = None
                    if self._state != "failed":
                        self._state = "stopped"

    def _consume_batch(self, batch: LiveIngestBatch) -> None:
        self._dns_status = batch.dns_status
        self._ingest_errors.extend(batch.errors)
        for record in batch.connections:
            self._connections.append(record)
        for record in batch.dns_records:
            self._dns_records.append(record)
        for record in getattr(batch, "http_records", []):
            self._http_records.append(record)

        merged = _correlate_records(
            list(self._connections),
            list(self._dns_records),
        )
        connection_frame = pd.DataFrame(merged)
        dns_frame = pd.DataFrame(list(self._dns_records))
        http_frame = pd.DataFrame(list(self._http_records))
        for key, (required, source) in _DETECTOR_CONFIG.items():
            frame = {
                "connections": connection_frame,
                "dns": dns_frame,
                "http": http_frame,
            }[source]
            self._run_detector(key, required, frame)

    def _run_detector(
        self,
        key: str,
        required: set[str],
        frame: pd.DataFrame,
    ) -> None:
        missing = sorted(required.difference(frame.columns))
        if frame.empty or missing:
            reason = (
                "Required input fields were unavailable: "
                + ", ".join(missing)
                if missing
                else "No complete records are available for evaluation."
            )
            self._detector_statuses[key] = {
                "status": "skipped",
                "label": self._detector_statuses[key]["label"],
                "alert_count": len(self._alerts[key]),
                "total_alert_count": len(self._alerts[key]),
                "new_alert_count": 0,
                "reason": reason,
            }
            return
        try:
            detector = _detector_for(key)
            if key == "lateral_movement":
                found = detector(frame, self._baseline)
            elif key == "exfiltration":
                found = detector(frame, self._baseline)
            elif key == "http_attacks":
                found = detector(
                    frame,
                    pd.DataFrame(list(self._connections)),
                )
            else:
                found = detector(frame)
        except Exception as exc:
            self._detector_statuses[key] = {
                "status": "failed",
                "label": self._detector_statuses[key]["label"],
                "alert_count": len(self._alerts[key]),
                "total_alert_count": len(self._alerts[key]),
                "new_alert_count": 0,
                "reason": f"{type(exc).__name__}: {exc}",
            }
            return

        new_count = 0
        for alert in found:
            alert = _attach_evidence_records(alert, frame)
            fingerprint = _alert_fingerprint(key, alert)

            if fingerprint in self._alert_keys[key]:
                if key in {"ddos_flood", "port_scan", "c2_beaconing"}:
                    for index, existing in enumerate(self._alerts[key]):
                        if _alert_fingerprint(key, existing) == fingerprint:
                            self._alerts[key][index] = alert
                            break
                continue

            if len(self._alerts[key]) == self.max_alerts:
                expired = self._alerts[key].popleft()
                self._alert_keys[key].discard(
                    _alert_fingerprint(key, expired)
                )

            self._alert_keys[key].add(fingerprint)
            self._alerts[key].append(alert)
            new_count += 1
        self._detector_statuses[key] = {
            "status": "completed",
            "label": self._detector_statuses[key]["label"],
            "alert_count": len(self._alerts[key]),
            "total_alert_count": len(self._alerts[key]),
            "new_alert_count": new_count,
            "reason": (
                "Detector completed successfully and returned no alerts."
                if not found
                else (
                    "Detector completed successfully; "
                    f"{new_count} new alert(s), "
                    f"{len(self._alerts[key])} retained total."
                )
            ),
        }


def _validate_positive(name: str, value: int) -> None:
    if isinstance(value, bool) or not isinstance(value, int) or value < 1:
        raise ValueError(f"{name} must be a positive integer")


def _detector_for(key: str) -> Any:
    if key == "lateral_movement":
        return detect_lateral_movement
    if key == "exfiltration":
        return detect_exfiltration
    if key == "dns_anomaly":
        return detect_dns_tunneling
    if key == "ddos_flood":
        return detect_flood
    if key == "brute_force":
        return detect_bruteforce
    if key == "port_scan":
        return detect_port_scans
    if key == "c2_beaconing":
        return detect_c2_beaconing
    if key == "http_attacks":
        return detect_http_attacks
    raise KeyError(f"Unknown detector: {key}")


def _now() -> str:
    return datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")


def _correlate_records(
    connections: list[dict[str, Any]],
    dns_records: list[dict[str, Any]],
) -> list[dict[str, Any]]:
    dns_by_uid = {
        str(record["uid"]): record
        for record in dns_records
        if record.get("uid") is not None
    }
    merged: list[dict[str, Any]] = []
    for connection in connections:
        record = dict(connection)
        dns = dns_by_uid.get(str(connection.get("uid")))
        if dns is not None:
            for key, value in dns.items():
                if key not in {"uid", "ts", "source_log", "record_offset", "record_id"}:
                    record[key] = value
            record["ts_dns"] = dns.get("ts")
            record["dns_source_log"] = dns.get("source_log")
            record["dns_record_id"] = dns.get("record_id")
        merged.append(record)
    return merged


def _build_graph(frame: pd.DataFrame) -> Any:
    from engine.graph import build_graph

    if not {"id.orig_h", "id.resp_h"}.issubset(frame.columns):
        frame = pd.DataFrame(columns=["id.orig_h", "id.resp_h"])
    return build_graph(frame)


def _alert_fingerprint(detector: str, alert: Mapping[str, Any]) -> str:
    if detector == "ddos_flood":
        identity = {
            "detector": detector,
            "alert_type": alert.get("alert_type"),
            "source_host": alert.get("source_host"),
            "destination_ip": alert.get("destination_ip"),
            "destination_port": alert.get("destination_port"),
            "protocol": alert.get("protocol"),
            "burst_start": alert.get("detection_window", {}).get("start"),
        }
    elif detector == "port_scan":
        identity = {
            "detector": detector,
            "scan_type": alert.get("scan_type"),
            "source_host": alert.get("source_host"),
            "destination_ip": alert.get("destination_ip"),
            "destination_port": alert.get("destination_port"),
            "protocol": alert.get("protocol"),
            "burst_start": alert.get("detection_window", {}).get("start"),
        }
    elif detector == "c2_beaconing":
        identity = {
            "detector": detector,
            "source_host": alert.get("source_host"),
            "destination_ip": alert.get("destination_ip"),
            "destination_port": alert.get("destination_port"),
            "protocol": alert.get("protocol"),
            "burst_start": alert.get("detection_window", {}).get("start"),
        }
    elif detector == "http_attacks":
        identity = {
            "detector": detector,
            "category": alert.get("category"),
            "source_host": alert.get("source_host"),
            "destination_ip": alert.get("destination_ip"),
            "destination_port": alert.get("destination_port"),
            "rule": alert.get("rule"),
            "burst_start": alert.get("detection_window", {}).get("start"),
        }
    else:
        identity = {
            "detector": detector,
            "source_host": alert.get("source_host"),
            "destination_ip": alert.get("destination_ip"),
            "targets": alert.get("targets"),
            "protocol": alert.get("protocol"),
            "timestamps": alert.get("timestamps", alert.get("timestamp")),
            "evidence_uids": alert.get(
                "evidence_uids",
                alert.get("evidence_uid"),
            ),
            "evidence_records": alert.get("evidence_records"),
        }

    encoded = json.dumps(identity, sort_keys=True, default=str)
    return hashlib.sha256(encoded.encode("utf-8")).hexdigest()


def _attach_evidence_records(
    alert: Mapping[str, Any],
    frame: pd.DataFrame,
) -> dict[str, Any]:
    """Keep source-log provenance alongside detector-produced evidence."""
    evidence_uids = alert.get("evidence_uids")
    if evidence_uids is None:
        evidence_uids = [alert.get("evidence_uid")]
    wanted = {
        str(uid) for uid in evidence_uids
        if uid is not None and not pd.isna(uid)
    }
    timestamps = {
        str(timestamp)
        for timestamp in alert.get(
            "timestamps",
            [alert.get("timestamp")],
        )
        if timestamp is not None
    }
    source = alert.get("source_host")
    targets = {str(target) for target in alert.get("targets", [])}
    destination = alert.get("destination_ip")
    query = alert.get("queried_domain")
    evidence_records = []
    for record in frame.to_dict(orient="records"):
        uid = record.get("uid")
        uid_match = uid is not None and str(uid) in wanted
        field_match = (
            not wanted
            and str(record.get("ts")) in timestamps
            and record.get("id.orig_h") == source
            and (
                not targets
                and destination is None
                and query is None
                or record.get("id.resp_h") in targets
                or record.get("id.resp_h") == destination
                or record.get("query") == query
            )
        )
        if not uid_match and not field_match:
            continue
        evidence_records.append({
            "uid": uid,
            "source_log": record.get("source_log"),
            "record_id": record.get("record_id"),
            "record_offset": record.get("record_offset"),
            "timestamp": record.get("ts"),
        })
    enriched = dict(alert)
    if evidence_records:
        enriched["evidence_records"] = evidence_records
    return enriched


__all__ = ["LiveMonitor"]
