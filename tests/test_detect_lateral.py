from datetime import datetime, timedelta, timezone

import pandas as pd
import pytest

from engine.detect_lateral import detect_lateral_movement


BASELINE = {"10.0.0.3": {"known_internal_hosts": set()}}
START = datetime(2026, 1, 1, 23, 58, tzinfo=timezone.utc)


def _records(
    destinations,
    port=445,
    minute_step=2,
    start=START,
    include_optional=True,
    uids=None,
):
    rows = []
    for number, destination in enumerate(destinations):
        row = {
            "ts": start + timedelta(minutes=number * minute_step),
            "id.orig_h": "10.0.0.3",
            "id.resp_h": destination,
            "id.resp_p": port,
        }
        if include_optional:
            row.update(
                {
                    "proto": "tcp",
                    "uid": (uids[number] if uids else f"C{number + 1}"),
                    "conn_state": "S0",
                }
            )
        rows.append(row)
    return pd.DataFrame(rows)


def test_three_new_internal_smb_targets_within_window():
    alerts = detect_lateral_movement(
        _records(["10.0.0.2", "10.0.0.4", "10.0.0.5"]),
        BASELINE,
    )
    assert len(alerts) == 1
    assert alerts[0]["protocol"] == "SMB"
    assert alerts[0]["targets"] == ["10.0.0.2", "10.0.0.4", "10.0.0.5"]
    assert alerts[0]["evidence_uids"] == ["C1", "C2", "C3"]
    assert len(alerts[0]["timestamps"]) == len(alerts[0]["evidence_uids"])
    assert 0 < alerts[0]["confidence"] <= 1


def test_duplicate_connections_count_one_distinct_target():
    records = _records(
        ["10.0.0.2", "10.0.0.2", "10.0.0.4", "10.0.0.5"],
        minute_step=1,
    )
    alerts = detect_lateral_movement(records, BASELINE)
    assert len(alerts) == 1
    assert alerts[0]["targets"] == ["10.0.0.2", "10.0.0.4", "10.0.0.5"]
    assert alerts[0]["evidence_uids"] == ["C1", "C3", "C4"]


def test_overlapping_qualifying_windows_are_not_duplicated():
    alerts = detect_lateral_movement(
        _records(["10.0.0.2", "10.0.0.4", "10.0.0.5", "10.0.0.6"]),
        BASELINE,
    )
    assert len(alerts) == 1


def test_two_separate_qualifying_bursts_are_both_reported():
    first = _records(["10.0.0.2", "10.0.0.4", "10.0.0.5"], start=START)
    second = _records(
        ["10.0.0.6", "10.0.0.7", "10.0.0.8"],
        start=START + timedelta(minutes=11),
        uids=["C4", "C5", "C6"],
    )
    alerts = detect_lateral_movement(
        pd.concat([first, second], ignore_index=True),
        BASELINE,
    )
    assert len(alerts) == 2
    assert alerts[0]["targets"] == ["10.0.0.2", "10.0.0.4", "10.0.0.5"]
    assert alerts[1]["targets"] == ["10.0.0.6", "10.0.0.7", "10.0.0.8"]


def test_three_new_internal_rdp_targets_within_window():
    alerts = detect_lateral_movement(
        _records(["10.0.0.2", "10.0.0.4", "10.0.0.5"], port=3389),
        BASELINE,
    )
    assert len(alerts) == 1
    assert alerts[0]["protocol"] == "RDP"


def test_mixed_smb_and_rdp_bursts_are_grouped_by_service():
    smb = _records(["10.0.0.2", "10.0.0.4"], port=445)
    rdp = _records(
        ["10.0.0.5"],
        port=3389,
        start=START + timedelta(minutes=4),
        uids=["R1"],
    )
    alerts = detect_lateral_movement(
        pd.concat([smb, rdp], ignore_index=True),
        BASELINE,
    )
    # Detection intentionally requires three targets within one service.
    assert alerts == []


def test_only_two_new_targets_do_not_alert():
    assert not detect_lateral_movement(
        _records(["10.0.0.2", "10.0.0.4"]),
        BASELINE,
    )


def test_targets_outside_window_do_not_alert():
    assert not detect_lateral_movement(
        _records(["10.0.0.2", "10.0.0.4", "10.0.0.5"], minute_step=11),
        BASELINE,
    )


def test_previously_known_targets_do_not_alert():
    baseline = {"10.0.0.3": {"known_internal_hosts": {"10.0.0.2"}}}
    assert not detect_lateral_movement(
        _records(["10.0.0.2", "10.0.0.4", "10.0.0.5"]),
        baseline,
    )


def test_external_destinations_do_not_alert():
    assert not detect_lateral_movement(
        _records(["8.8.8.8", "1.1.1.1", "203.0.113.5"]),
        BASELINE,
    )


def test_empty_and_missing_optional_fields_are_handled():
    assert not detect_lateral_movement(pd.DataFrame(), BASELINE)
    alerts = detect_lateral_movement(
        _records(
            ["10.0.0.2", "10.0.0.4", "10.0.0.5"],
            include_optional=False,
        ),
        BASELINE,
    )
    assert alerts[0]["evidence_uids"] == [None, None, None]


def test_missing_timestamp_or_required_columns_is_ignored():
    records = _records(["10.0.0.2", "10.0.0.4", "10.0.0.5"])
    assert not detect_lateral_movement(records.drop(columns=["ts"]), BASELINE)
    assert not detect_lateral_movement(
        records.drop(columns=["id.resp_p"]),
        BASELINE,
    )


def test_invalid_timestamps_are_ignored():
    records = _records(["10.0.0.2", "10.0.0.4", "10.0.0.5"])
    records["ts"] = "not-a-timestamp"
    assert not detect_lateral_movement(records, BASELINE)


def test_missing_baseline_entry_is_ignored():
    assert not detect_lateral_movement(
        _records(["10.0.0.2", "10.0.0.4", "10.0.0.5"]),
        {},
    )


def test_missing_or_null_uid_is_preserved_as_traceability_gap():
    records = _records(
        ["10.0.0.2", "10.0.0.4", "10.0.0.5"],
        uids=["C1", None, pd.NA],
    )
    alerts = detect_lateral_movement(records, BASELINE)
    assert alerts[0]["evidence_uids"][0] == "C1"
    assert alerts[0]["evidence_uids"][1:] == [None, None]


def test_zero_time_window_requires_same_timestamp():
    records = _records(
        ["10.0.0.2", "10.0.0.4", "10.0.0.5"],
        minute_step=0,
    )
    assert len(detect_lateral_movement(records, BASELINE, time_window_mins=0)) == 1

    separated = _records(
        ["10.0.0.2", "10.0.0.4", "10.0.0.5"],
        minute_step=1,
    )
    assert not detect_lateral_movement(
        separated,
        BASELINE,
        time_window_mins=0,
    )


@pytest.mark.parametrize(
    ("kwargs", "message"),
    [
        ({"target_threshold": 0}, "target_threshold"),
        ({"target_threshold": -1}, "target_threshold"),
        ({"time_window_mins": -1}, "time_window_mins"),
        ({"time_window_mins": "10"}, "time_window_mins"),
    ],
)
def test_invalid_configuration_values(kwargs, message):
    with pytest.raises(ValueError, match=message):
        detect_lateral_movement(
            _records(["10.0.0.2", "10.0.0.4", "10.0.0.5"]),
            BASELINE,
            **kwargs,
        )


def test_out_of_order_records_produce_chronological_evidence():
    records = _records(
        ["10.0.0.2", "10.0.0.4", "10.0.0.5"],
        uids=["C1", "C2", "C3"],
    )
    shuffled = records.iloc[[2, 0, 1]].reset_index(drop=True)

    alerts = detect_lateral_movement(shuffled, BASELINE)

    assert len(alerts) == 1
    assert alerts[0]["targets"] == ["10.0.0.2", "10.0.0.4", "10.0.0.5"]
    assert alerts[0]["evidence_uids"] == ["C1", "C2", "C3"]
    assert alerts[0]["timestamps"] == sorted(alerts[0]["timestamps"])
