from datetime import datetime, timezone

import pandas as pd
import pytest

from engine.detect_exfil import detect_exfiltration


BASELINE = {
    "10.0.0.3": {
        "avg_bytes_per_session": 1_000,
        "known_internal_hosts": set(),
    }
}
TIMESTAMP = datetime(2026, 1, 1, 12, 0, tzinfo=timezone.utc)


def _record(
    destination="8.8.8.8",
    orig_bytes=5_000,
    resp_bytes=100,
    timestamp=TIMESTAMP,
    uid="C1",
):
    return {
        "ts": timestamp,
        "id.orig_h": "10.0.0.3",
        "id.resp_h": destination,
        "orig_bytes": orig_bytes,
        "resp_bytes": resp_bytes,
        "uid": uid,
    }


def test_normal_outbound_traffic_does_not_alert():
    alerts = detect_exfiltration(pd.DataFrame([_record()]), BASELINE)
    assert alerts == []


def test_outbound_traffic_significantly_above_baseline_alerts():
    alerts = detect_exfiltration(
        pd.DataFrame([_record(orig_bytes=10_000, resp_bytes=10_000_000)]),
        BASELINE,
        min_outbound_bytes=5_000,
    )
    assert len(alerts) == 1
    assert alerts[0]["outbound_bytes"] == 10_000
    assert alerts[0]["destination_ip"] == "8.8.8.8"
    assert alerts[0]["evidence_uid"] == "C1"
    assert 0 <= alerts[0]["confidence"] <= 1


def test_resp_bytes_are_not_counted_as_outbound_bytes():
    alerts = detect_exfiltration(
        pd.DataFrame([_record(orig_bytes=5_000, resp_bytes=10_000_000)]),
        BASELINE,
        min_outbound_bytes=5_000,
    )
    assert alerts == []


def test_internal_to_internal_traffic_does_not_alert():
    assert not detect_exfiltration(
        pd.DataFrame([_record(destination="10.0.0.2", orig_bytes=100_000_000)]),
        BASELINE,
    )


@pytest.mark.parametrize("value", [None, "not-bytes", -1])
def test_missing_or_invalid_byte_counts_are_ignored(value):
    assert not detect_exfiltration(
        pd.DataFrame([_record(orig_bytes=value)]),
        BASELINE,
        min_outbound_bytes=0,
    )


def test_empty_input_and_missing_baseline_entries_are_graceful():
    assert not detect_exfiltration(pd.DataFrame(), BASELINE)
    assert not detect_exfiltration(
        pd.DataFrame([_record()]),
        {},
    )


def test_missing_timestamp_and_uid_are_handled():
    missing_timestamp = pd.DataFrame([_record()]).drop(columns=["ts"])
    assert not detect_exfiltration(missing_timestamp, BASELINE)

    invalid_timestamp = pd.DataFrame([_record(timestamp="invalid")])
    assert not detect_exfiltration(invalid_timestamp, BASELINE)

    missing_uid = pd.DataFrame([_record(orig_bytes=10_000, uid=None)])
    alerts = detect_exfiltration(
        missing_uid,
        BASELINE,
        min_outbound_bytes=5_000,
    )
    assert alerts[0]["evidence_uid"] is None


def test_allowlisted_legitimate_high_volume_destination_is_ignored():
    alerts = detect_exfiltration(
        pd.DataFrame([_record(destination="203.0.113.10", orig_bytes=10_000_000)]),
        BASELINE,
        min_outbound_bytes=5_000,
        allowlisted_destinations={"203.0.113.10"},
    )
    assert alerts == []


@pytest.mark.parametrize(
    ("kwargs", "message"),
    [
        ({"byte_multiplier": 0}, "byte_multiplier"),
        ({"byte_multiplier": "10"}, "byte_multiplier"),
        ({"min_outbound_bytes": -1}, "min_outbound_bytes"),
        ({"min_outbound_bytes": "100"}, "min_outbound_bytes"),
    ],
)
def test_invalid_threshold_configuration(kwargs, message):
    with pytest.raises(ValueError, match=message):
        detect_exfiltration(
            pd.DataFrame([_record()]),
            BASELINE,
            **kwargs,
        )


@pytest.mark.parametrize(
    ("outbound_bytes", "expected_alerts"),
    [
        (10_000, 1),
        (9_999, 0),
    ],
)
def test_outbound_threshold_boundary(outbound_bytes, expected_alerts):
    alerts = detect_exfiltration(
        pd.DataFrame([_record(orig_bytes=outbound_bytes)]),
        BASELINE,
        byte_multiplier=10,
        min_outbound_bytes=5_000,
    )
    assert len(alerts) == expected_alerts
