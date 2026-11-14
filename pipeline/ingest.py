"""Read and correlate Zeek JSON logs."""

from __future__ import annotations

import gzip
import json
from pathlib import Path
from typing import Union

import pandas as pd


DEFAULT_LOG_DIRECTORY = Path("/opt/zeek/logs/current")
PathLike = Union[str, Path]


def _convert_timestamp_column(frame: pd.DataFrame) -> pd.DataFrame:
    """Convert Zeek's epoch-second ts column to UTC datetimes."""
    if "ts" not in frame.columns:
        return frame

    converted = pd.to_numeric(frame["ts"], errors="coerce")
    if converted.notna().all():
        frame["ts"] = pd.to_datetime(converted, unit="s", utc=True)
    else:
        frame["ts"] = pd.to_datetime(frame["ts"], errors="coerce", utc=True)

    return frame


def read_zeek_json(path: PathLike) -> pd.DataFrame:
    """Read plain or gzip-compressed newline-delimited Zeek JSON."""
    log_path = Path(path)

    if not log_path.is_file():
        raise FileNotFoundError(f"Zeek log file not found: {log_path}")

    try:
        if log_path.suffix == ".gz":
            records = []

            with gzip.open(log_path, "rt", encoding="utf-8") as stream:
                for line in stream:
                    # Zeek archive files may contain NUL padding.
                    line = line.replace("\x00", "").strip()

                    if not line:
                        continue

                    records.append(json.loads(line))

            frame = pd.DataFrame(records)
        else:
            frame = pd.read_json(log_path, lines=True)

    except (ValueError, OSError, EOFError, json.JSONDecodeError) as exc:
        raise ValueError(
            f"Could not parse Zeek JSON log: {log_path}"
        ) from exc

    return _convert_timestamp_column(frame)


def _merge_connection_dns(
    conn: pd.DataFrame,
    dns: pd.DataFrame | None,
    conn_path: Path,
    dns_path: Path,
) -> pd.DataFrame:
    if "uid" not in conn.columns:
        raise ValueError(f"Missing required 'uid' column in {conn_path}")

    if dns is None:
        return conn

    if "uid" not in dns.columns:
        raise ValueError(f"Missing required 'uid' column in {dns_path}")

    # Preserve connection fields and add DNS-only fields.
    dns_columns = [
        column for column in dns.columns
        if column not in conn.columns or column == "uid"
    ]

    return conn.merge(
        dns[dns_columns],
        on="uid",
        how="left",
        sort=False,
    )


def _add_http_provenance(frame: pd.DataFrame) -> pd.DataFrame:
    """Add stable provenance to batch HTTP records without changing fields."""
    if frame.empty:
        return frame
    enriched = frame.copy()
    enriched["source_log"] = "http.log"
    if "record_id" not in enriched.columns:
        enriched["record_id"] = [
            f"http.log:{index}" for index in range(len(enriched))
        ]
    return enriched


def read_http_logs(log_directory: PathLike = DEFAULT_LOG_DIRECTORY) -> pd.DataFrame:
    """Read optional HTTP records, returning an empty frame when unavailable."""
    path = Path(log_directory) / "http.log"
    if not path.is_file():
        return pd.DataFrame()
    return _add_http_provenance(read_zeek_json(path))


def read_http_logs_with_provenance(
    log_directory: PathLike = DEFAULT_LOG_DIRECTORY,
) -> pd.DataFrame:
    """Compatibility alias for callers that need explicit HTTP provenance."""
    return read_http_logs(log_directory)


def ingest_logs(
    log_directory: PathLike = DEFAULT_LOG_DIRECTORY,
    include_archives: bool = False,
) -> pd.DataFrame:
    """Load Zeek connection and DNS logs, optionally from gzip archives."""
    directory = Path(log_directory)

    if include_archives:
        conn_paths = sorted(directory.glob("conn.*.log.gz"))
        dns_paths = sorted(directory.glob("dns.*.log.gz"))

        if not conn_paths:
            raise FileNotFoundError(
                f"No conn.*.log.gz archives found in {directory}"
            )

        conn_frames = [read_zeek_json(path) for path in conn_paths]
        conn = pd.concat(conn_frames, ignore_index=True)

        if dns_paths:
            dns_frames = [read_zeek_json(path) for path in dns_paths]
            dns = pd.concat(dns_frames, ignore_index=True)
        else:
            print("Warning: no dns.*.log.gz archives found")
            dns = None

        return _merge_connection_dns(
            conn,
            dns,
            conn_paths[0],
            dns_paths[0] if dns_paths else directory / "dns.*.log.gz",
        )

    conn_path = directory / "conn.log"
    conn = read_zeek_json(conn_path)

    if not conn_path.is_file():
        raise FileNotFoundError(f"Zeek log file not found: {conn_path}")

    dns_path = directory / "dns.log"

    if not dns_path.is_file():
        print("Warning: dns.log not found, returning conn.log only")
        dns = None
    else:
        dns = read_zeek_json(dns_path)

    return _merge_connection_dns(conn, dns, conn_path, dns_path)


__all__ = [
    "DEFAULT_LOG_DIRECTORY",
    "ingest_logs",
    "read_http_logs",
    "read_http_logs_with_provenance",
    "read_zeek_json",
]


if __name__ == "__main__":
    print("Reading conn.log...")
    conn = read_zeek_json(DEFAULT_LOG_DIRECTORY / "conn.log")
    print(f"Loaded {len(conn)} connection records")
    print(f"Columns: {list(conn.columns)}")
    print(f"Time range: {conn['ts'].min()} to {conn['ts'].max()}")
    print("\nUnique source IPs:")
    print(conn["id.orig_h"].value_counts().to_string())
    print("\nFirst record:")
    print(conn.iloc[0].to_string())
