"""Read and correlate plain or archived Zeek JSON logs."""

from __future__ import annotations

import gzip
from io import StringIO
from pathlib import Path
from typing import Union

import pandas as pd

DEFAULT_LOG_DIRECTORY = Path("/opt/zeek/logs/current")
PathLike = Union[str, Path]


def _convert_timestamp_column(frame: pd.DataFrame) -> pd.DataFrame:
    """Convert Zeek's epoch-second ts column to timezone-aware UTC."""
    if "ts" not in frame.columns:
        return frame
    converted = pd.to_numeric(frame["ts"], errors="coerce")
    if converted.notna().all():
        frame["ts"] = pd.to_datetime(converted, unit="s", utc=True)
    else:
        frame["ts"] = pd.to_datetime(frame["ts"], errors="coerce", utc=True)
    return frame


def read_zeek_json(path: PathLike) -> pd.DataFrame:
    """Read a newline-delimited Zeek JSON log, optionally gzip-compressed."""
    log_path = Path(path)
    if not log_path.is_file():
        raise FileNotFoundError(f"Zeek log file not found: {log_path}")

    try:
        if log_path.name.endswith(".gz"):
            with gzip.open(log_path, "rt", encoding="utf-8") as stream:
                # Zeek archives can contain null-byte padding between records.
                # Skip only lines that contain padding and no actual data.
                cleaned_lines = [
                    line for line in stream
                    if line.strip("\x00 \t\r\n")
                ]
                cleaned_text = "".join(cleaned_lines)
                if not cleaned_text.strip():
                    frame = pd.DataFrame()
                else:
                    frame = pd.read_json(StringIO(cleaned_text), lines=True)
        else:
            frame = pd.read_json(log_path, lines=True)
    except (ValueError, OSError, EOFError) as exc:
        raise ValueError(f"Could not parse Zeek JSON log: {log_path}") from exc

    return _convert_timestamp_column(frame)


def _read_log_files(paths: list[Path], label: str) -> pd.DataFrame:
    """Read and concatenate a specific, explicitly selected set of logs."""
    frames = [read_zeek_json(path) for path in paths]
    if not frames:
        raise FileNotFoundError(f"No {label} Zeek log files found")
    return pd.concat(frames, ignore_index=True, sort=False)


def _require_uid(frame: pd.DataFrame, path_description: str) -> None:
    if "uid" not in frame.columns:
        raise ValueError(f"Missing required 'uid' column in {path_description}")


def ingest_logs(
    log_directory: PathLike = DEFAULT_LOG_DIRECTORY,
    *,
    include_archives: bool = False,
) -> pd.DataFrame:
    """Load Zeek connections and correlate DNS records by UID.

    Default mode reads conn.log and optional dns.log, preserving existing
    behavior. With include_archives=True, reads only conn.*.log.gz and
    dns.*.log.gz files directly inside the selected directory. It does not
    mix plain logs or recurse into other directories.
    """
    directory = Path(log_directory)

    if include_archives:
        conn_paths = sorted(directory.glob("conn.*.log.gz"))
        dns_paths = sorted(directory.glob("dns.*.log.gz"))
        if not conn_paths:
            raise FileNotFoundError(
                f"No conn.*.log.gz archives found in selected directory: {directory}"
            )
        conn = _read_log_files(conn_paths, "connection archive")
        _require_uid(conn, ", ".join(str(path) for path in conn_paths))
        if not dns_paths:
            print("Warning: no dns.*.log.gz archives found; returning connections only")
            return conn
        dns = _read_log_files(dns_paths, "DNS archive")
        _require_uid(dns, ", ".join(str(path) for path in dns_paths))
    else:
        conn_path = directory / "conn.log"
        conn = read_zeek_json(conn_path)
        _require_uid(conn, str(conn_path))

        dns_path = directory / "dns.log"
        if not dns_path.is_file():
            print("Warning: dns.log not found, returning conn.log only")
            return conn
        dns = read_zeek_json(dns_path)
        _require_uid(dns, str(dns_path))

    return conn.merge(
        dns,
        on="uid",
        how="left",
        suffixes=("_conn", "_dns"),
        sort=False,
    )


__all__ = [
    "DEFAULT_LOG_DIRECTORY",
    "ingest_logs",
    "read_zeek_json",
]


if __name__ == "__main__":
    print("Reading conn.log...")
    conn = read_zeek_json(DEFAULT_LOG_DIRECTORY / "conn.log")
    print(f"Loaded {len(conn)} connection records")
    print(f"Columns: {list(conn.columns)}")
    if "ts" in conn.columns:
        print(f"Time range: {conn['ts'].min()} to {conn['ts'].max()}")
    if "id.orig_h" in conn.columns:
        print("\nUnique source IPs:")
        print(conn["id.orig_h"].value_counts().to_string())
    if not conn.empty:
        print("\nFirst record:")
        print(conn.iloc[0].to_string())
