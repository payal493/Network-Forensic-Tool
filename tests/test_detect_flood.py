from datetime import datetime, timedelta, timezone

import pandas as pd
import pytest

from engine.detect_flood import detect_flood


START = datetime(2026, 1, 1, 12, 0, tzinfo=timezone.utc)


def _record(number, *, state="SF", proto="tcp", timestamp=None):
    return {
        "ts": timestamp or START + timedelta(seconds=number),
        "uid": f"F{number}",
        "id.orig_h": "10.0.0.3",
        "id.resp_h": "10.0.0.2",
        "id.resp_p": 443,
        "proto": proto,
        "conn_state": state,
    }


def test_normal_traffic_does_not_alert():
    records = pd.DataFrame([_record(number) for number in range(3)])
    assert detect_flood(records, connection_threshold=4) == []


def test_high_connection_rate_alert_contains_evidence():
    records = pd.DataFrame([_record(number) for number in range(5)])
    alerts = detect_flood(
        records,
        connection_threshold=5,
        incomplete_threshold=5,
    )

    assert len(alerts) == 1
    assert alerts[0]["alert_type"] == "potential_connection_rate_anomaly"
    assert alerts[0]["connection_count"] == 5
    assert alerts[0]["incomplete_connection_count"] == 0
    assert alerts[0]["evidence_uids"] == [f"F{n}" for n in range(5)]
    assert "potential" in alerts[0]["reason"]


def test_many_s0_connections_alert_as_potential_syn_flood():
    records = pd.DataFrame([
        _record(number, state="S0") for number in range(3)
    ])
    alerts = detect_flood(
        records,
        connection_threshold=10,
        incomplete_threshold=3,
    )

    assert len(alerts) == 1
    assert alerts[0]["alert_type"] == "potential_syn_flood"
    assert alerts[0]["incomplete_connection_count"] == 3


def test_thresholds_are_inclusive():
    records = pd.DataFrame([_record(number) for number in range(3)])
    assert len(detect_flood(records, connection_threshold=3)) == 1
    assert detect_flood(records, connection_threshold=4) == []


def test_non_tcp_and_malformed_records_are_ignored():
    records = pd.DataFrame([
        _record(0, proto="udp"),
        _record(1, timestamp="invalid"),
        {**_record(2), "id.resp_p": "invalid"},
    ])
    assert detect_flood(records, connection_threshold=1) == []


def test_empty_and_missing_fields_are_graceful():
    assert detect_flood(pd.DataFrame()) == []
    records = pd.DataFrame([_record(0)]).drop(columns=["conn_state"])
    assert detect_flood(records) == []


def test_overlapping_windows_produce_one_alert():
    records = pd.DataFrame([_record(number) for number in range(4)])
    alerts = detect_flood(
        records,
        connection_threshold=3,
        time_window_seconds=10,
    )
    assert len(alerts) == 1


def test_separate_windows_produce_separate_alerts():
    records = pd.DataFrame([
        _record(0),
        _record(1),
        _record(2),
        _record(20),
        _record(21),
        _record(22),
    ])
    alerts = detect_flood(
        records,
        connection_threshold=3,
        time_window_seconds=5,
    )
    assert len(alerts) == 2


@pytest.mark.parametrize(
    ("kwargs", "message"),
    [
        ({"connection_threshold": 0}, "connection_threshold"),
        ({"incomplete_threshold": 0}, "incomplete_threshold"),
        ({"time_window_seconds": -1}, "time_window_seconds"),
    ],
)
def test_invalid_configuration_values(kwargs, message):
    with pytest.raises(ValueError, match=message):
        detect_flood(pd.DataFrame(), **kwargs)
