"""Read and correlate Zeek JSON logs."""

from __future__ import annotations

from pathlib import Path
from typing import Union

import pandas as pd


DEFAULT_LOG_DIRECTORY = Path("/opt/zeek/logs/current")
PathLike = Union[str, Path]


def _convert_timestamp_column(frame: pd.DataFrame) -> pd.DataFrame:
    """Convert Zeek's epoch-second ``ts`` column to UTC datetimes."""
    if "ts" not in frame.columns:
        return frame

    converted = pd.to_numeric(frame["ts"], errors="coerce")
    if converted.notna().all():
        frame["ts"] = pd.to_datetime(converted, unit="s", utc=True)
    else:
        frame["ts"] = pd.to_datetime(frame["ts"], errors="coerce", utc=True)
    return frame


def read_zeek_json(path: PathLike) -> pd.DataFrame:
    """Read one newline-delimited Zeek JSON log into a DataFrame.

    Zeek writes timestamps as Unix epoch seconds. The ``ts`` column, when
    present, is returned as a timezone-aware UTC datetime column.
    """
    log_path = Path(path)
    if not log_path.is_file():
        raise FileNotFoundError(f"Zeek log file not found: {log_path}")

    try:
        frame = pd.read_json(log_path, lines=True)
    except ValueError as exc:
        raise ValueError(f"Could not parse Zeek JSON log: {log_path}") from exc

    return _convert_timestamp_column(frame)


def ingest_logs(log_directory: PathLike = DEFAULT_LOG_DIRECTORY) -> pd.DataFrame:
    """Load ``conn.log`` and ``dns.log`` and correlate records by ``uid``.

    The connection log is the primary table, so connections without a
    matching DNS record are retained. If a DNS UID has multiple records,
    the corresponding connection appears once for each matching DNS record.
    """
    directory = Path(log_directory)
    conn = read_zeek_json(directory / "conn.log")

    if "uid" not in conn.columns:
        raise ValueError(f"Missing required 'uid' column in {directory / 'conn.log'}")

    dns_path = directory / "dns.log"
    if not dns_path.is_file():
        print("Warning: dns.log not found, returning conn.log only")
        return conn

    dns = read_zeek_json(dns_path)

    if "uid" not in dns.columns:
        raise ValueError(f"Missing required 'uid' column in {dns_path}")

    return conn.merge(
        dns,
        on="uid",
        how="left",
        suffixes=("_conn", "_dns"),
        sort=False,
    )


__all__ = ["DEFAULT_LOG_DIRECTORY", "ingest_logs", "read_zeek_json"]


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
