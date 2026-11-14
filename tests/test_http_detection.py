import json
import pandas as pd

from engine.detect_http import detect_http_attacks
from engine.live_monitor import LiveMonitor


def _http_rows(uris, *, source="10.0.0.3", destination="10.0.0.2",
               port=80, step=1, uid_prefix="U", record_prefix="http.log"):
    return pd.DataFrame([
        {
            "ts": f"2025-01-01T00:00:{index * step:02d}Z",
            "uid": f"{uid_prefix}{index}",
            "record_id": f"{record_prefix}:{index}",
            "record_offset": index * 10,
            "source_log": "http.log",
            "id.orig_h": source,
            "id.resp_h": destination,
            "id.resp_p": port,
            "method": "GET",
            "uri": uri,
        }
        for index, uri in enumerate(uris)
    ])


def test_sqli_xss_and_traversal_indicators_are_conservative():
    frame = _http_rows([
        "/search?q=1%20UNION%20SELECT%20password",
        "/comment?q=%3Cscript%3Ealert(1)%3C/script%3E",
        "/download/../../etc/passwd",
    ])

    alerts = detect_http_attacks(frame)

    assert {alert["category"] for alert in alerts} == {
        "http_sqli",
        "http_xss",
        "http_directory_traversal",
    }


def test_standalone_semicolon_is_not_sql_injection():
    alerts = detect_http_attacks(
        _http_rows(["/search?q=ordinary;value"]),
    )

    assert alerts == []


def test_directory_enumeration_and_request_flood_have_separate_rules():
    paths = ["/admin", "/.env", "/.git", "/login", "/wp-admin"]
    enumeration = detect_http_attacks(
        _http_rows(paths),
        enumeration_threshold=5,
    )
    flood = detect_http_attacks(
        _http_rows(["/index.html"] * 5),
        flood_threshold=5,
    )

    assert enumeration[0]["category"] == "http_directory_enumeration"
    assert flood[0]["category"] == "http_request_flood"
    assert "TCP flood" in flood[0]["reason"]


def test_thresholds_and_time_window_prevent_false_positives():
    frame = _http_rows(["/admin"] * 4, step=30)

    assert detect_http_attacks(frame, enumeration_threshold=5) == []
    assert detect_http_attacks(
        frame,
        enumeration_threshold=4,
        time_window_seconds=10,
    ) == []


def test_duplicates_missing_fields_and_invalid_timestamps_are_safe():
    frame = _http_rows(["/admin", "/admin", "/admin"])
    frame = pd.concat([frame, frame.iloc[[0]]], ignore_index=True)
    frame.loc[2, "ts"] = "not-a-timestamp"
    frame.loc[3, "uri"] = None

    alerts = detect_http_attacks(frame, enumeration_threshold=2)

    assert len(alerts) == 1
    assert alerts[0]["attempt_count"] == 2
    assert alerts[0]["evidence_uids"] == ["U0", "U1"]
    assert alerts[0]["evidence_record_ids"] == [
        "http.log:0",
        "http.log:1",
    ]
    assert all(
        item["source_log"] == "http.log"
        and item["record_offset"] in {0, 10}
        for item in alerts[0]["evidence_records"]
    )


def test_sources_destinations_and_ports_are_analyzed_separately():
    frame = pd.concat([
        _http_rows(["/admin", "/admin"], source="10.0.0.3"),
        _http_rows(
            ["/admin", "/admin"],
            source="10.0.0.4",
            uid_prefix="V",
            record_prefix="http.log.2",
        ),
        _http_rows(
            ["/admin", "/admin"],
            port=8080,
            uid_prefix="W",
            record_prefix="http.log.3",
        ),
    ], ignore_index=True)

    alerts = detect_http_attacks(frame, enumeration_threshold=2)

    assert len(alerts) == 3
    assert {
        (alert["source_host"], alert["destination_port"])
        for alert in alerts
    } == {
        ("10.0.0.3", 80),
        ("10.0.0.4", 80),
        ("10.0.0.3", 8080),
    }


def test_same_uid_requests_are_not_deduplicated():
    frame = _http_rows(
        ["/admin", "/.env", "/.git"],
    )
    frame["uid"] = "SAME"

    alerts = detect_http_attacks(frame, enumeration_threshold=3)

    assert alerts[0]["category"] == "http_directory_enumeration"
    assert alerts[0]["attempt_count"] == 3
    assert alerts[0]["evidence_uids"] == ["SAME", "SAME", "SAME"]


def test_records_without_stable_identity_are_preserved_with_same_uid():
    frame = _http_rows(["/index-1", "/index-2", "/index-3"]).drop(
        columns=["record_id", "record_offset"],
    )
    frame["uid"] = "SAME"

    alerts = detect_http_attacks(frame, flood_threshold=3)

    assert len(alerts) == 1
    assert alerts[0]["category"] == "http_request_flood"
    assert alerts[0]["attempt_count"] == 3
    assert alerts[0]["evidence_uids"] == ["SAME", "SAME", "SAME"]


def test_same_uid_sensitive_paths_trigger_enumeration():
    frame = _http_rows(["/admin", "/login", "/wp-admin"])
    frame["uid"] = "SAME"

    alerts = detect_http_attacks(frame, enumeration_threshold=3)

    assert len(alerts) == 1
    assert alerts[0]["category"] == "http_directory_enumeration"
    assert [item["uri"] for item in alerts[0]["evidence_records"]] == [
        "/admin",
        "/login",
        "/wp-admin",
    ]


def test_same_uid_requests_trigger_request_rate_detection():
    frame = _http_rows(["/index.html"] * 3)
    frame["uid"] = "SAME"

    alerts = detect_http_attacks(frame, flood_threshold=3)

    assert alerts[0]["category"] == "http_request_flood"
    assert alerts[0]["attempt_count"] == 3


def test_same_uid_sqli_and_xss_requests_are_both_detected():
    frame = _http_rows([
        "/search?q=1%20UNION%20SELECT%20password",
        "/comment?q=%3Cscript%3Ealert(1)%3C/script%3E",
    ])
    frame["uid"] = "SAME"

    alerts = detect_http_attacks(frame)

    assert {alert["category"] for alert in alerts} == {
        "http_sqli",
        "http_xss",
    }


def test_exact_duplicate_with_same_record_identity_is_suppressed():
    frame = _http_rows(["/admin", "/admin", "/admin"])
    frame.loc[1, "record_id"] = "http.log:0"
    frame.loc[1, "record_offset"] = 0

    alerts = detect_http_attacks(frame, enumeration_threshold=2)

    assert len(alerts) == 1
    assert alerts[0]["attempt_count"] == 2
    assert alerts[0]["evidence_record_ids"] == [
        "http.log:0",
        "http.log:2",
    ]


def test_optional_http_log_is_ingested_and_detected_live(tmp_path):
    (tmp_path / "conn.log").write_text(
        json.dumps({
            "ts": 1735689600,
            "uid": "C1",
            "id.orig_h": "10.0.0.3",
            "id.resp_h": "10.0.0.2",
            "id.resp_p": 80,
            "proto": "tcp",
        }) + "\n",
        encoding="utf-8",
    )
    http_record = _http_rows(["/search?q=1%20UNION%20SELECT%20x"]).iloc[0]
    (tmp_path / "http.log").write_text(
        json.dumps(http_record.to_dict()) + "\n",
        encoding="utf-8",
    )

    snapshot = LiveMonitor(
        tmp_path,
        start_position="beginning",
    ).poll_once()

    assert snapshot["record_counts"]["http"] == 1
    assert snapshot["http_records"][0]["source_log"] == "http.log"
    assert snapshot["alerts"]["http_attacks"][0]["category"] == "http_sqli"
    assert snapshot["alerts"]["http_attacks"][0]["evidence_uids"] == ["U0"]
