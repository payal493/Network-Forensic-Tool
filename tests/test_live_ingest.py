import json
import os

from pipeline.live_ingest import IncrementalZeekReader


def _record(uid, timestamp=1791547200):
    return {
        "ts": timestamp,
        "uid": uid,
        "id.orig_h": "10.0.0.3",
        "id.resp_h": "10.0.0.2",
        "id.resp_p": 443,
        "proto": "tcp",
    }


def _line(record):
    return (json.dumps(record) + "\n").encode("utf-8")


def test_poll_reads_complete_records_once_and_preserves_identity(tmp_path):
    log_path = tmp_path / "conn.log"
    log_path.write_bytes(_line(_record("C1")))
    reader = IncrementalZeekReader(tmp_path)

    first = reader.poll()
    second = reader.poll()

    assert [record["uid"] for record in first.connections] == ["C1"]
    assert second.connections == []
    record = first.connections[0]
    assert record["source_log"] == "conn.log"
    assert record["record_offset"] == 0
    assert record["record_id"].startswith("conn.log:")


def test_start_position_end_skips_existing_records_and_reads_new_records(tmp_path):
    log_path = tmp_path / "conn.log"
    log_path.write_bytes(_line(_record("HISTORICAL")))
    reader = IncrementalZeekReader(tmp_path, start_position="end")

    assert reader.poll().connections == []
    with log_path.open("ab") as log_file:
        log_file.write(_line(_record("LIVE")))

    assert [r["uid"] for r in reader.poll().connections] == ["LIVE"]


def test_start_position_beginning_replays_existing_records(tmp_path):
    log_path = tmp_path / "conn.log"
    log_path.write_bytes(_line(_record("HISTORICAL")))
    reader = IncrementalZeekReader(tmp_path, start_position="beginning")

    assert [r["uid"] for r in reader.poll().connections] == ["HISTORICAL"]


def test_file_appearing_after_startup_is_read_from_beginning(tmp_path):
    (tmp_path / "conn.log").write_bytes(_line(_record("C1")))
    reader = IncrementalZeekReader(tmp_path, start_position="end")

    first = reader.poll()
    assert first.connections == []
    assert first.dns_status == "unavailable"

    (tmp_path / "dns.log").write_bytes(_line({
        "ts": 1791547201,
        "uid": "C1",
        "id.orig_h": "10.0.0.3",
        "query": "example.com",
    }))

    batch = reader.poll()

    assert [record["uid"] for record in batch.dns_records] == ["C1"]
    assert batch.dns_status == "active"


def test_connection_file_disappearance_resets_state_before_reappearance(
    tmp_path,
):
    log_path = tmp_path / "conn.log"
    log_path.write_bytes(_line(_record("OLD")))
    reader = IncrementalZeekReader(tmp_path, start_position="end")
    reader.poll()

    log_path.unlink()
    missing = reader.poll()
    assert any("conn.log is unavailable" in error for error in missing.errors)

    log_path.write_bytes(_line(_record("NEW")))
    batch = reader.poll()

    assert [record["uid"] for record in batch.connections] == ["NEW"]
    assert not any("rotated before" in error for error in batch.errors)


def test_poll_buffers_partial_record_until_completed(tmp_path):
    log_path = tmp_path / "conn.log"
    encoded = _line(_record("PARTIAL"))
    log_path.write_bytes(encoded[:-1])
    reader = IncrementalZeekReader(tmp_path)

    assert reader.poll().connections == []

    with log_path.open("ab") as log_file:
        log_file.write(encoded[-1:])
    batch = reader.poll()

    assert [record["uid"] for record in batch.connections] == ["PARTIAL"]


def test_truncation_resets_offset_without_replaying_old_records(tmp_path):
    log_path = tmp_path / "conn.log"
    log_path.write_bytes(_line(_record("OLD")))
    reader = IncrementalZeekReader(tmp_path)
    assert [record["uid"] for record in reader.poll().connections] == ["OLD"]

    log_path.write_bytes(_line(_record("NEW")))
    batch = reader.poll()

    assert [record["uid"] for record in batch.connections] == ["NEW"]
    assert "conn.log" in batch.truncated_logs


def test_same_size_rapid_rewrite_is_detected_without_mtime_change(tmp_path):
    log_path = tmp_path / "conn.log"
    log_path.write_bytes(_line(_record("OLD")))
    reader = IncrementalZeekReader(tmp_path)
    assert [record["uid"] for record in reader.poll().connections] == ["OLD"]

    original_stat = log_path.stat()
    log_path.write_bytes(_line(_record("NEW")))
    os.utime(
        log_path,
        ns=(original_stat.st_atime_ns, original_stat.st_mtime_ns),
    )
    batch = reader.poll()

    assert [record["uid"] for record in batch.connections] == ["NEW"]
    assert "conn.log" in batch.truncated_logs


def test_rotation_reads_new_file_and_marks_rotation(tmp_path):
    log_path = tmp_path / "conn.log"
    log_path.write_bytes(_line(_record("BEFORE")))
    reader = IncrementalZeekReader(tmp_path)
    reader.poll()

    rotated = tmp_path / "conn.log.1"
    log_path.replace(rotated)
    log_path.write_bytes(_line(_record("AFTER")))
    batch = reader.poll()

    assert [record["uid"] for record in batch.connections] == ["AFTER"]
    assert "conn.log" in batch.rotated_logs


def test_rotation_drains_unread_records_from_old_file(tmp_path):
    log_path = tmp_path / "conn.log"
    first = _line(_record("FIRST"))
    second = _line(_record("UNREAD"))
    log_path.write_bytes(first + second[:-1])
    reader = IncrementalZeekReader(tmp_path)
    assert [r["uid"] for r in reader.poll().connections] == ["FIRST"]

    log_path.replace(tmp_path / "conn.log.1")
    log_path.write_bytes(_line(_record("NEW")))
    with (tmp_path / "conn.log.1").open("ab") as log_file:
        log_file.write(second[-1:])
    batch = reader.poll()

    assert [r["uid"] for r in batch.connections] == ["UNREAD", "NEW"]


def test_rotation_preserves_partial_record_until_old_file_is_completed(tmp_path):
    log_path = tmp_path / "conn.log"
    encoded = _line(_record("PARTIAL"))
    log_path.write_bytes(encoded[:-1])
    reader = IncrementalZeekReader(tmp_path)
    assert reader.poll().connections == []

    log_path.replace(tmp_path / "conn.log.1")
    log_path.write_bytes(_line(_record("NEW")))
    rotated_path = tmp_path / "conn.log.1"
    with rotated_path.open("ab") as log_file:
        log_file.write(encoded[-1:])

    batch = reader.poll()
    assert [r["uid"] for r in batch.connections] == ["PARTIAL", "NEW"]


def test_temporary_missing_file_recovers_unread_and_partial_records(
    tmp_path,
):
    log_path = tmp_path / "conn.log"
    first = _line(_record("FIRST"))
    pending = _line(_record("PENDING"))
    unread = _line(_record("UNREAD"))
    partial = _line(_record("PARTIAL"))
    log_path.write_bytes(first + pending[:-1])
    reader = IncrementalZeekReader(tmp_path)

    initial = reader.poll()
    assert [record["uid"] for record in initial.connections] == ["FIRST"]
    first_record_id = initial.connections[0]["record_id"]

    log_path.write_bytes(first + pending + unread + partial[:-1])
    hidden_path = tmp_path / "temporarily-hidden.log"
    log_path.replace(hidden_path)

    missing = reader.poll()
    assert missing.connections == []
    assert any(
        "conn.log rotated before unread data could be drained" in error
        for error in missing.errors
    )

    rotated_path = tmp_path / "conn.log.1"
    hidden_path.replace(rotated_path)
    with rotated_path.open("ab") as log_file:
        log_file.write(partial[-1:])

    recovered = reader.poll()

    assert [record["uid"] for record in recovered.connections] == [
        "PENDING",
        "UNREAD",
        "PARTIAL",
    ]
    assert all(
        record["record_id"].split(":")[:3]
        == first_record_id.split(":")[:3]
        for record in recovered.connections
    )
    assert [record["record_offset"] for record in recovered.connections] == [
        len(first),
        len(first) + len(pending),
        len(first) + len(pending) + len(unread),
    ]
    assert reader.poll().connections == []


def test_dns_status_distinguishes_unavailable_waiting_and_active(tmp_path):
    (tmp_path / "conn.log").write_bytes(_line(_record("C1")))
    reader = IncrementalZeekReader(tmp_path)

    assert reader.poll().dns_status == "unavailable"

    dns_path = tmp_path / "dns.log"
    dns_path.write_bytes(b"")
    assert reader.poll().dns_status == "waiting"

    dns_path.write_bytes(_line({
        "ts": 1791547201,
        "uid": "C1",
        "id.orig_h": "10.0.0.3",
        "query": "example.com",
    }))
    batch = reader.poll()

    assert batch.dns_status == "active"
    assert batch.dns_records[0]["source_log"] == "dns.log"
    assert batch.dns_records[0]["uid"] == "C1"


def test_invalid_complete_line_is_reported_and_does_not_block_next_record(tmp_path):
    log_path = tmp_path / "conn.log"
    log_path.write_bytes(b"{invalid}\n" + _line(_record("VALID")))
    reader = IncrementalZeekReader(tmp_path)

    batch = reader.poll()

    assert [record["uid"] for record in batch.connections] == ["VALID"]
    assert any("invalid" in error for error in batch.errors)
