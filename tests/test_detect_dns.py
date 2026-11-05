from datetime import datetime, timezone

import pandas as pd
import pytest

from engine.detect_dns import detect_dns_tunneling


TIMESTAMP = datetime(2026, 1, 1, 12, 0, tzinfo=timezone.utc)


def _record(query="www.example.com", timestamp=TIMESTAMP, uid="D1"):
    return {
        "id.orig_h": "10.0.0.3",
        "query": query,
        "ts": timestamp,
        "uid": uid,
        "qtype_name": "A",
    }


def test_normal_dns_query_does_not_alert():
    assert not detect_dns_tunneling(pd.DataFrame([_record()]))


def test_long_and_structured_subdomain_alerts():
    query = "a.b." + ("x" * 20 + ".") * 5 + "example.com"
    alerts = detect_dns_tunneling(pd.DataFrame([_record(query)]))
    assert len(alerts) == 1
    assert "long_query" in alerts[0]["anomaly_indicators"]
    assert "long_subdomain_label" in alerts[0]["anomaly_indicators"]
    assert "deep_subdomain_structure" in alerts[0]["anomaly_indicators"]


def test_high_entropy_label_alerts_when_also_long():
    query = "a9Kz2Qm7Lp4Vx8Nc1Rt6Yw3Hs5Df0Bg.example.com"
    alerts = detect_dns_tunneling(pd.DataFrame([_record(query)]))
    assert len(alerts) == 1
    assert "high_entropy_label" in alerts[0]["anomaly_indicators"]


def test_multiple_indicators_are_explained():
    query = "a.b.9fK2mQ7xP4vN8rT1zL6cH3sW5d.example.com"
    alert = detect_dns_tunneling(pd.DataFrame([_record(query)]))[0]
    assert len(alert["anomaly_indicators"]) >= 2
    assert "multiple potential tunneling indicators" in alert["reason"]
    assert 0 <= alert["confidence"] <= 1


def test_empty_and_missing_required_columns_are_graceful():
    assert not detect_dns_tunneling(pd.DataFrame())
    assert not detect_dns_tunneling(
        pd.DataFrame([_record()]).drop(columns=["query"])
    )


@pytest.mark.parametrize("query", [None, "", "not a valid domain", "."])
def test_null_and_malformed_queries_are_ignored(query):
    assert not detect_dns_tunneling(pd.DataFrame([_record(query)]))


def test_mixed_case_domain_is_normalized():
    alerts = detect_dns_tunneling(
        pd.DataFrame([_record("A.B." + "X" * 45 + ".Example.COM")])
    )
    assert alerts[0]["queried_domain"] == alerts[0]["queried_domain"].lower()


def test_invalid_timestamp_and_missing_uid_preserve_traceability():
    assert not detect_dns_tunneling(
        pd.DataFrame([_record("a.b." + "X" * 45 + ".example.com", "invalid")])
    )
    alerts = detect_dns_tunneling(
        pd.DataFrame(
            [_record("a.b." + "X" * 45 + ".example.com", uid=None)]
        )
    )
    assert alerts[0]["evidence_uid"] is None
    assert alerts[0]["timestamp"] == TIMESTAMP


def test_numeric_zeek_seconds_are_parsed_as_unix_seconds():
    alerts = detect_dns_tunneling(
        pd.DataFrame(
            [
                _record(
                    "a.b." + "X" * 45 + ".example.com",
                    timestamp=1793292449,
                )
            ]
        )
    )

    assert alerts[0]["timestamp"] == 1793292449


def test_merged_ingest_dns_timestamp_column_is_supported():
    query = "a.b." + ("x" * 20 + ".") * 5 + "example.com"
    merged_record = _record(query)
    merged_record["ts_dns"] = merged_record.pop("ts")
    merged_record["ts_conn"] = TIMESTAMP
    alerts = detect_dns_tunneling(pd.DataFrame([merged_record]))
    assert alerts[0]["timestamp"] == TIMESTAMP


def test_thresholds_are_configurable():
    query = "x" * 25 + ".example.com"
    assert not detect_dns_tunneling(pd.DataFrame([_record(query)]))
    assert detect_dns_tunneling(
        pd.DataFrame([_record(query)]),
        max_query_length=20,
        min_suspicious_label_length=20,
        entropy_threshold=4.0,
    )


@pytest.mark.parametrize(
    ("kwargs", "message"),
    [
        ({"max_query_length": 0}, "max_query_length"),
        ({"min_suspicious_label_length": 0}, "min_suspicious_label_length"),
        ({"entropy_threshold": -1}, "entropy_threshold"),
        ({"entropy_threshold": "3.5"}, "entropy_threshold"),
    ],
)
def test_invalid_configurations(kwargs, message):
    with pytest.raises(ValueError, match=message):
        detect_dns_tunneling(pd.DataFrame([_record()]), **kwargs)
