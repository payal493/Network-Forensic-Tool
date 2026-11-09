import gzip
import json

import pandas as pd
import pytest

from pipeline.ingest import ingest_logs, read_zeek_json


def _write_jsonl(path, records):
    path.write_text(
        "".join(json.dumps(record) + "\n" for record in records),
        encoding="utf-8",
    )
    return path


def _write_gzip_jsonl(path, records):
    with gzip.open(path, "wt", encoding="utf-8") as stream:
        for record in records:
            stream.write(json.dumps(record) + "\n")
    return path


def test_reads_plain_zeek_json_and_converts_timestamp(tmp_path):
    path = _write_jsonl(
        tmp_path / "conn.log",
        [{"uid": "C1", "ts": 1760000000, "id.orig_h": "10.0.0.3"}],
    )

    result = read_zeek_json(path)

    assert result.loc[0, "uid"] == "C1"
    assert isinstance(result.loc[0, "ts"], pd.Timestamp)
    assert str(result.loc[0, "ts"].tz) == "UTC"


def test_reads_gzip_zeek_json_and_converts_timestamp(tmp_path):
    path = _write_gzip_jsonl(
        tmp_path / "conn.20:00:00-21:00:00.log.gz",
        [{"uid": "C1", "ts": 1760000000}],
    )

    result = read_zeek_json(path)

    assert result.loc[0, "uid"] == "C1"
    assert str(result.loc[0, "ts"].tz) == "UTC"


def test_plain_ingestion_merges_dns_by_uid(tmp_path):
    _write_jsonl(
        tmp_path / "conn.log",
        [
            {"uid": "C1", "ts": 1760000000, "id.orig_h": "10.0.0.3"},
            {"uid": "C2", "ts": 1760000001, "id.orig_h": "10.0.0.4"},
        ],
    )
    _write_jsonl(
        tmp_path / "dns.log",
        [{"uid": "C1", "ts": 1760000000, "query": "example.com"}],
    )

    result = ingest_logs(tmp_path)

    assert len(result) == 2
    assert result.loc[result["uid"] == "C1", "query"].iloc[0] == "example.com"
    assert pd.isna(result.loc[result["uid"] == "C2", "query"].iloc[0])


def test_missing_dns_is_optional_in_plain_mode(tmp_path, capsys):
    _write_jsonl(tmp_path / "conn.log", [{"uid": "C1", "ts": 1760000000}])

    result = ingest_logs(tmp_path)

    assert result["uid"].tolist() == ["C1"]
    assert "dns.log not found" in capsys.readouterr().out


def test_missing_connection_log_raises_clear_error(tmp_path):
    with pytest.raises(FileNotFoundError, match="conn.log"):
        ingest_logs(tmp_path)


def test_archive_mode_reads_only_selected_directory_archives(tmp_path):
    _write_gzip_jsonl(
        tmp_path / "conn.20:00:00-21:00:00.log.gz",
        [{"uid": "C1", "ts": 1760000000, "id.orig_h": "10.0.0.3"}],
    )
    _write_gzip_jsonl(
        tmp_path / "conn.21:00:00-22:00:00.log.gz",
        [{"uid": "C2", "ts": 1760003600, "id.orig_h": "10.0.0.4"}],
    )
    _write_gzip_jsonl(
        tmp_path / "dns.20:00:00-21:00:00.log.gz",
        [{"uid": "C1", "ts": 1760000000, "query": "example.com"}],
    )
    # Plain logs must not be mixed into explicit archive mode.
    _write_jsonl(tmp_path / "conn.log", [{"uid": "PLAIN", "ts": 1760000000}])

    result = ingest_logs(tmp_path, include_archives=True)

    assert set(result["uid"]) == {"C1", "C2"}
    assert result.loc[result["uid"] == "C1", "query"].iloc[0] == "example.com"
    assert pd.isna(result.loc[result["uid"] == "C2", "query"].iloc[0])


def test_archive_mode_without_dns_archives_returns_connections(tmp_path, capsys):
    _write_gzip_jsonl(
        tmp_path / "conn.20:00:00-21:00:00.log.gz",
        [{"uid": "C1", "ts": 1760000000}],
    )

    result = ingest_logs(tmp_path, include_archives=True)

    assert result["uid"].tolist() == ["C1"]
    assert "no dns.*.log.gz archives" in capsys.readouterr().out


def test_archive_mode_requires_connection_archives(tmp_path):
    with pytest.raises(FileNotFoundError, match="conn.*.log.gz"):
        ingest_logs(tmp_path, include_archives=True)


def test_malformed_gzip_log_raises_clear_error(tmp_path):
    path = tmp_path / "conn.log.gz"
    path.write_bytes(b"not a valid gzip file")

    with pytest.raises(ValueError, match="Could not parse Zeek JSON log"):
        read_zeek_json(path)


def test_gzip_reader_skips_null_padding_between_records(tmp_path):
    path = tmp_path / "conn.padding.log.gz"
    records = [
        {"uid": "C1", "ts": 1760000000},
        {"uid": "C2", "ts": 1760000001},
    ]

    with gzip.open(path, "wb") as stream:
        stream.write((json.dumps(records[0]) + "\n").encode("utf-8"))
        stream.write(b"\x00" * 64 + b"\n")
        stream.write((json.dumps(records[1]) + "\n").encode("utf-8"))

    result = read_zeek_json(path)

    assert result["uid"].tolist() == ["C1", "C2"]
    assert result["ts"].notna().all()
