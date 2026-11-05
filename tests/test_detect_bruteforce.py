from datetime import datetime, timedelta, timezone

import pandas as pd
import pytest

from engine.detect_bruteforce import detect_bruteforce


START = datetime(2026, 1, 1, 12, 0, tzinfo=timezone.utc)


def _record(
    number,
    *,
    source="10.0.0.3",
    destination="10.0.0.2",
    port=22,
    state="S0",
    proto="tcp",
    timestamp=None,
):
    return {
        "ts": timestamp or START + timedelta(seconds=number),
        "uid": f"B{number}",
        "id.orig_h": source,
        "id.resp_h": destination,
        "id.resp_p": port,
        "proto": proto,
        "conn_state": state,
    }


def test_normal_successful_traffic_does_not_alert():
    records = pd.DataFrame([
        _record(number, state="SF") for number in range(10)
    ])
    assert detect_bruteforce(records) == []


def test_threshold_detection_includes_evidence_and_explanation():
    records = pd.DataFrame([_record(number) for number in range(10)])

    alerts = detect_bruteforce(records)

    assert len(alerts) == 1
    alert = alerts[0]
    assert alert["alert_type"] == "potential_brute_force"
    assert alert["category"] == "brute_force"
    assert alert["source_host"] == "10.0.0.3"
    assert alert["destination_ip"] == "10.0.0.2"
    assert alert["destination_port"] == 22
    assert alert["attempt_count"] == 10
    assert alert["evidence_uids"] == [f"B{number}" for number in range(10)]
    assert "potential brute-force activity" in alert["reason"]
    assert 0 < alert["confidence"] <= 1


def test_attempts_outside_window_do_not_alert():
    records = pd.DataFrame([
        _record(number * 61) for number in range(10)
    ])
    assert detect_bruteforce(records) == []


def test_source_destination_and_port_groups_are_isolated():
    records = []
    for number in range(9):
        records.extend([
            _record(number, port=22),
            _record(
                number,
                source="10.0.0.4",
                port=22,
            ),
            _record(
                number,
                destination="10.0.0.5",
                port=22,
            ),
            _record(number, port=23),
        ])
    assert detect_bruteforce(pd.DataFrame(records)) == []


def test_only_authentication_ports_and_unsuccessful_tcp_states_count():
    records = pd.DataFrame([
        _record(0, port=80),
        _record(1, proto="udp"),
        *[_record(number + 2, state="SF") for number in range(10)],
    ])
    assert detect_bruteforce(records) == []


def test_malformed_records_are_ignored():
    records = pd.DataFrame([
        _record(0, timestamp="invalid"),
        {**_record(1), "id.resp_p": "invalid"},
        {**_record(2), "conn_state": None},
    ])
    assert detect_bruteforce(records) == []


def test_empty_and_missing_fields_are_graceful():
    assert detect_bruteforce(pd.DataFrame()) == []
    records = pd.DataFrame([_record(0)]).drop(columns=["id.resp_h"])
    assert detect_bruteforce(records) == []


def test_missing_uid_is_retained_as_traceability_gap():
    records = pd.DataFrame([
        {key: value for key, value in _record(number).items() if key != "uid"}
        for number in range(10)
    ])

    alerts = detect_bruteforce(records)

    assert alerts[0]["evidence_uids"] == [None] * 10


@pytest.mark.parametrize(
    ("kwargs", "message"),
    [
        ({"attempt_threshold": 0}, "attempt_threshold"),
        ({"time_window_seconds": -1}, "time_window_seconds"),
        ({"authentication_ports": "22"}, "authentication_ports"),
        ({"authentication_ports": [0]}, "authentication_ports"),
    ],
)
def test_invalid_configuration_raises(kwargs, message):
    with pytest.raises(ValueError, match=message):
        detect_bruteforce(pd.DataFrame(), **kwargs)
