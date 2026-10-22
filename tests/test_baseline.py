import json

import pandas as pd
import pytest

from pipeline.baseline import (
    build_baseline,
    is_internal,
    load_baseline,
    save_baseline,
)


@pytest.mark.parametrize(
    "ip, expected",
    [
        ("10.0.0.1", True),
        ("10.0.0.2", True),
        ("10.0.0.0", False),
        ("10.0.0.255", False),
        ("10.0.1.1", False),
        ("8.8.8.8", False),
        ("fe80::1", False),
        ("invalid", False),
        (None, False),
    ],
)
def test_is_internal(ip, expected):
    assert is_internal(ip) is expected


def test_build_baseline_filters_external_sources(tmp_path):
    data = pd.DataFrame([
        {
            "ts": "2026-10-22T10:00:00Z",
            "id.orig_h": "10.0.0.1",
            "id.resp_h": "10.0.0.3",
            "proto": "tcp",
            "orig_bytes": 100,
        },
        {
            "ts": "2026-10-22T10:00:00Z",
            "id.orig_h": "8.8.8.8",
            "id.resp_h": "10.0.0.1",
            "proto": "tcp",
            "orig_bytes": 500,
        },
    ])
    output = tmp_path / "baseline.json"

    profile = build_baseline(data, output)

    assert list(profile) == ["10.0.0.1"]
    assert profile["10.0.0.1"]["avg_bytes_per_session"] == 100.0
    assert profile["10.0.0.1"]["known_internal_hosts"] == {"10.0.0.3"}
    assert output.is_file()


def test_save_and_load_baseline_round_trip(tmp_path):
    output = tmp_path / "baseline.json"
    profile = {
        "10.0.0.1": {
            "avg_connections_per_hour": 1.0,
            "avg_bytes_per_session": 100.0,
            "typical_protocols": ["tcp"],
            "known_internal_hosts": {"10.0.0.2"},
        }
    }

    save_baseline(profile, output)
    loaded = load_baseline(output)

    assert loaded["10.0.0.1"]["known_internal_hosts"] == {"10.0.0.2"}
    assert loaded["10.0.0.1"]["typical_protocols"] == ["tcp"]


def test_build_baseline_handles_empty_input(tmp_path):
    output = tmp_path / "baseline.json"

    profile = build_baseline(pd.DataFrame(), output)

    assert profile == {}
    assert json.loads(output.read_text()) == {}


def test_load_baseline_missing_file_raises(tmp_path):
    with pytest.raises(FileNotFoundError):
        load_baseline(tmp_path / "missing.json")


def test_load_baseline_invalid_json_raises(tmp_path):
    output = tmp_path / "invalid.json"
    output.write_text("{invalid")

    with pytest.raises(ValueError, match="Could not parse"):
        load_baseline(output)


def test_build_baseline_excludes_dhcp_and_external_sources(tmp_path):
    data = pd.DataFrame([
        {
            "ts": "2026-10-22T10:00:00Z",
            "id.orig_h": "10.0.0.1",
            "id.resp_h": "10.0.0.2",
            "proto": "tcp",
            "orig_bytes": 100,
        },
        {
            "ts": "2026-10-22T10:01:00Z",
            "id.orig_h": "0.0.0.0",
            "id.resp_h": "255.255.255.255",
            "proto": "udp",
            "orig_bytes": 2688,
        },
        {
            "ts": "2026-10-22T10:02:00Z",
            "id.orig_h": "8.8.8.8",
            "id.resp_h": "10.0.0.1",
            "proto": "tcp",
            "orig_bytes": 500,
        },
    ])
    output = tmp_path / "baseline.json"

    profile = build_baseline(data, output)

    assert list(profile) == ["10.0.0.1"]
    assert profile["10.0.0.1"]["avg_bytes_per_session"] == 100.0
    assert profile["10.0.0.1"]["known_internal_hosts"] == {"10.0.0.2"}
