"""Incrementally read newline-delimited Zeek JSON logs."""

from __future__ import annotations

import json
import hashlib
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Literal, Union

from pipeline.ingest import DEFAULT_LOG_DIRECTORY


PathLike = Union[str, Path]
DnsStatus = Literal["active", "waiting", "unavailable"]


@dataclass
class _FileState:
    identity: tuple[int, int] | None = None
    modified_ns: int | None = None
    content_signature: str | None = None
    offset: int = 0
    size: int = 0
    partial: bytes = b""
    records_seen: int = 0


@dataclass
class LiveIngestBatch:
    """Records and operational status produced by one reader poll."""

    connections: list[dict[str, Any]] = field(default_factory=list)
    dns_records: list[dict[str, Any]] = field(default_factory=list)
    http_records: list[dict[str, Any]] = field(default_factory=list)
    dns_status: DnsStatus = "unavailable"
    rotated_logs: list[str] = field(default_factory=list)
    truncated_logs: list[str] = field(default_factory=list)
    errors: list[str] = field(default_factory=list)

    @property
    def records(self) -> list[dict[str, Any]]:
        """Return all emitted records in connection-then-DNS order."""
        return [*self.connections, *self.dns_records, *self.http_records]


class IncrementalZeekReader:
    """Read newly completed records from Zeek's current log files.

    The reader keeps offsets and an incomplete trailing line in memory. A
    fresh reader starts at the current file beginning; restart persistence is
    intentionally left to the live-monitor stage.
    """

    def __init__(
        self,
        log_directory: PathLike = DEFAULT_LOG_DIRECTORY,
        *,
        connection_log_name: str = "conn.log",
        dns_log_name: str = "dns.log",
        http_log_name: str = "http.log",
        chunk_size: int = 64 * 1024,
        start_position: Literal["beginning", "end"] = "beginning",
    ) -> None:
        if chunk_size < 1:
            raise ValueError("chunk_size must be positive")
        if start_position not in {"beginning", "end"}:
            raise ValueError(
                "start_position must be 'beginning' or 'end'"
            )
        self.log_directory = Path(log_directory)
        self.connection_log_name = connection_log_name
        self.dns_log_name = dns_log_name
        self.http_log_name = http_log_name
        self.chunk_size = chunk_size
        self.start_position = start_position
        self._initialized: set[str] = set()
        self._missing: set[str] = set()
        self._states = {
            connection_log_name: _FileState(),
            dns_log_name: _FileState(),
            http_log_name: _FileState(),
        }
        self._dns_records_seen = False

    def poll(self) -> LiveIngestBatch:
        """Read complete new records from conn.log and optional dns.log."""
        batch = LiveIngestBatch()
        connections, connection_error = self._read_log(
            self.connection_log_name,
            batch,
        )
        if connection_error:
            batch.errors.append(connection_error)
        batch.connections = connections

        dns_path = self.log_directory / self.dns_log_name
        if not dns_path.is_file():
            batch.dns_status = "unavailable"
            dns_records, dns_error = self._read_missing_log(
                self.dns_log_name,
                batch,
                report_missing=False,
            )
            batch.dns_records = dns_records
            if dns_error:
                batch.errors.append(dns_error)
            if dns_records:
                self._dns_records_seen = True
            if self._dns_records_seen:
                batch.dns_status = "active"
        else:
            dns_records, dns_error = self._read_log(self.dns_log_name, batch)
            if dns_error:
                batch.errors.append(dns_error)
            batch.dns_records = dns_records
            if dns_records:
                self._dns_records_seen = True
            batch.dns_status = (
                "active" if self._dns_records_seen else "waiting"
            )
        http_records, http_error = self._read_missing_log(
            self.http_log_name,
            batch,
            report_missing=False,
        )
        http_path = self.log_directory / self.http_log_name
        if http_path.is_file():
            http_records, http_error = self._read_log(
                self.http_log_name,
                batch,
            )
        batch.http_records = http_records
        if http_error:
            batch.errors.append(http_error)
        return batch

    def reset(self) -> None:
        """Forget offsets and buffered data without changing any log files."""
        self._states = {
            self.connection_log_name: _FileState(),
            self.dns_log_name: _FileState(),
            self.http_log_name: _FileState(),
        }
        self._initialized.clear()
        self._missing.clear()
        self._dns_records_seen = False

    def _read_log(
        self,
        log_name: str,
        batch: LiveIngestBatch,
    ) -> tuple[list[dict[str, Any]], str | None]:
        path = self.log_directory / log_name
        if not path.is_file():
            return self._read_missing_log(log_name, batch)

        state = self._states[log_name]
        rotated_records: list[dict[str, Any]] = []
        try:
            stat = path.stat()
            identity = (stat.st_dev, stat.st_ino)
            content_signature = _content_signature(path, stat.st_size)
            if log_name not in self._initialized:
                state.offset = (
                    stat.st_size
                    if self.start_position == "end"
                    and log_name not in self._missing
                    else 0
                )
                state.partial = b""
                self._initialized.add(log_name)
                self._missing.discard(log_name)
            elif state.identity is not None and identity != state.identity:
                rotated_records = self._drain_rotated_file(
                    log_name, state, batch
                )
                batch.rotated_logs.append(log_name)
                state = self._states[log_name] = _FileState()
            elif state.identity is not None and stat.st_size < state.offset:
                batch.truncated_logs.append(log_name)
                state.offset = 0
                state.size = 0
                state.partial = b""
                state.records_seen = 0
            elif (
                state.identity is not None
                and stat.st_size == state.offset
                and state.content_signature is not None
                and content_signature != state.content_signature
            ):
                batch.truncated_logs.append(log_name)
                state.offset = 0
                state.size = 0
                state.partial = b""
                state.records_seen = 0
            elif (
                state.identity is not None
                and stat.st_size <= state.offset
                and state.modified_ns is not None
                and stat.st_mtime_ns != state.modified_ns
            ):
                batch.truncated_logs.append(log_name)
                state.offset = 0
                state.size = 0
                state.partial = b""
                state.records_seen = 0
            state.identity = identity
            records, error = self._read_path(log_name, path, state, batch)
            return [*rotated_records, *records], error
        except OSError as exc:
            return [], f"{log_name} could not be read: {exc}"

    def _read_missing_log(
        self,
        log_name: str,
        batch: LiveIngestBatch,
        *,
        report_missing: bool = True,
    ) -> tuple[list[dict[str, Any]], str | None]:
        state = self._states[log_name]
        recovered: list[dict[str, Any]] = []
        if state.identity is not None:
            candidate = self._find_rotated_file(log_name, state)
            if candidate is not None:
                recovered, error = self._read_path(
                    log_name,
                    candidate,
                    state,
                    batch,
                )
                if error:
                    return recovered, error
                if state.partial or state.offset < candidate.stat().st_size:
                    self._missing.add(log_name)
                    return recovered, None
                self._reset_missing_state(log_name)
                self._missing.add(log_name)
                return recovered, None

            if state.partial or state.offset < state.size:
                error = (
                    f"{log_name} rotated before unread data could be drained"
                )
                self._missing.add(log_name)
                return [], error

        self._reset_missing_state(log_name)
        self._missing.add(log_name)
        if report_missing:
            return [], f"{log_name} is unavailable: file not found"
        return [], None

    def _read_path(
        self,
        log_name: str,
        path: Path,
        state: _FileState,
        batch: LiveIngestBatch,
    ) -> tuple[list[dict[str, Any]], str | None]:
        try:
            stat = path.stat()
            with path.open("rb") as log_file:
                log_file.seek(state.offset)
                data = log_file.read(self.chunk_size)
                while data:
                    state.partial += data
                    state.offset = log_file.tell()
                    data = log_file.read(self.chunk_size)
            state.modified_ns = stat.st_mtime_ns
            state.size = stat.st_size
            state.content_signature = _content_signature(path, stat.st_size)
        except OSError as exc:
            return [], f"{log_name} could not be read: {exc}"

        complete, state.partial = _split_complete_lines(state.partial)
        records: list[dict[str, Any]] = []
        line_offset = state.offset - len(state.partial) - sum(
            len(line) for line in complete
        )
        for line in complete:
            if not line.strip():
                line_offset += len(line)
                continue
            try:
                decoded = line.decode("utf-8")
                record = json.loads(decoded)
            except (UnicodeDecodeError, json.JSONDecodeError) as exc:
                batch.errors.append(
                    f"{log_name} record at byte {line_offset} is invalid: {exc}"
                )
                line_offset += len(line)
                continue
            if not isinstance(record, dict):
                batch.errors.append(
                    f"{log_name} record at byte {line_offset} is not a JSON object"
                )
                line_offset += len(line)
                continue

            state.records_seen += 1
            record["source_log"] = log_name
            record["record_offset"] = line_offset
            record["record_id"] = (
                f"{log_name}:{state.identity[0]}:{state.identity[1]}:"
                f"{line_offset}"
            )
            records.append(record)
            line_offset += len(line)
        return records, None

    def _drain_rotated_file(
        self,
        log_name: str,
        state: _FileState,
        batch: LiveIngestBatch,
    ) -> list[dict[str, Any]]:
        """Drain a renamed file when its rotated pathname is discoverable."""
        candidate = self._find_rotated_file(log_name, state)
        if candidate is not None:
            records, error = self._read_path(
                log_name, candidate, state, batch
            )
            if log_name == self.connection_log_name:
                batch.connections.extend(records)
            else:
                batch.dns_records.extend(records)
            if error:
                batch.errors.append(error)
            return records
        if state.partial or state.offset < state.size:
            batch.errors.append(
                f"{log_name} rotated before unread data could be drained"
            )
        return []

    def _find_rotated_file(
        self,
        log_name: str,
        state: _FileState,
    ) -> Path | None:
        if state.identity is None:
            return None
        for candidate in self.log_directory.glob(f"{log_name}.*"):
            try:
                if candidate.stat().st_ino == state.identity[1]:
                    return candidate
            except OSError:
                continue
        return None

    def _reset_missing_state(self, log_name: str) -> None:
        state = self._states[log_name]
        self._states[log_name] = _FileState()
        self._initialized.discard(log_name)
        if log_name == self.dns_log_name and state.identity is not None:
            self._dns_records_seen = False


def _split_complete_lines(data: bytes) -> tuple[list[bytes], bytes]:
    """Return newline-terminated lines and retain the trailing partial line."""
    lines = data.splitlines(keepends=True)
    if not lines or lines[-1].endswith((b"\n", b"\r")):
        return lines, b""
    return lines[:-1], lines[-1]


def _content_signature(path: Path, size: int) -> str:
    """Fingerprint stable file boundaries without reading the whole log."""
    sample_size = 4096
    with path.open("rb") as log_file:
        beginning = log_file.read(sample_size)
        if size > sample_size:
            log_file.seek(max(0, size - sample_size))
            ending = log_file.read(sample_size)
        else:
            ending = b""
    digest = hashlib.blake2b(digest_size=16)
    digest.update(str(size).encode("ascii"))
    digest.update(beginning)
    digest.update(ending)
    return digest.hexdigest()


__all__ = ["DnsStatus", "IncrementalZeekReader", "LiveIngestBatch"]
