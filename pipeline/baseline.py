"""Build and persist host profiles from clean Zeek connection traffic."""

from __future__ import annotations

import ipaddress
import json
from pathlib import Path
from typing import Any, Mapping, Union

import pandas as pd


DEFAULT_BASELINE_PATH = Path("capture") / "baseline.json"
PathLike = Union[str, Path]


def is_internal(ip: object) -> bool:
    """Return whether ``ip`` belongs to the lab's 10.0.0.0/24 network."""
    if not isinstance(ip, str):
        return False
    try:
        return ipaddress.ip_address(ip).version == 4 and ipaddress.ip_address(
            ip
        ) in ipaddress.ip_network("10.0.0.0/24")
    except ValueError:
        return False


def _timestamp_column(data: pd.DataFrame) -> str | None:
    """Find the connection timestamp, including the ingest merge's suffix."""
    for name in ("ts_conn", "ts"):
        if name in data.columns:
            return name
    return None


def _average_connections_per_hour(host_data: pd.DataFrame) -> float:
    timestamp = _timestamp_column(host_data)
    if timestamp is None:
        return float(len(host_data))

    timestamps = pd.to_datetime(host_data[timestamp], errors="coerce", utc=True)
    timestamps = timestamps.dropna()
    if timestamps.empty:
        return float(len(host_data))

    hourly_counts = timestamps.dt.floor("h").value_counts()
    start = timestamps.min().floor("h")
    end = timestamps.max().floor("h")
    all_hours = pd.date_range(start, end, freq="h", tz="UTC")
    return float(hourly_counts.reindex(all_hours, fill_value=0).mean())


def _host_profile(host_data: pd.DataFrame) -> dict[str, Any]:
    protocol_column = "proto" if "proto" in host_data.columns else None
    if protocol_column is None:
        typical_protocols: list[str] = []
    else:
        protocols = host_data[protocol_column].dropna().astype(str)
        if protocols.empty:
            typical_protocols = []
        else:
            proportions = protocols.value_counts(normalize=True)
            typical_protocols = sorted(proportions[proportions > 0.10].index.tolist())

    bytes_values = pd.to_numeric(
        host_data["orig_bytes"], errors="coerce"
    ) if "orig_bytes" in host_data.columns else pd.Series(dtype="float64")
    avg_bytes = float(bytes_values.mean()) if bytes_values.notna().any() else 0.0

    destinations = host_data.get("id.resp_h", pd.Series(dtype="object"))
    known_internal_hosts = {
        str(destination) for destination in destinations if is_internal(destination)
    }

    return {
        "avg_connections_per_hour": _average_connections_per_hour(host_data),
        "typical_protocols": typical_protocols,
        "avg_bytes_per_session": avg_bytes,
        "known_internal_hosts": known_internal_hosts,
    }


def build_baseline(
    merged_data: pd.DataFrame,
    output_path: PathLike = DEFAULT_BASELINE_PATH,
) -> dict[str, dict[str, Any]]:
    """Build a profile for each internal source host from clean traffic.

    ``merged_data`` is expected to be the DataFrame returned by
    :func:`pipeline.ingest.ingest_logs`. Only rows whose ``id.orig_h`` is in
    10.0.0.0/24 are included. Empty or schema-incomplete input produces an
    empty profile and still writes a valid JSON object.
    """
    if merged_data.empty or "id.orig_h" not in merged_data.columns:
        profile: dict[str, dict[str, Any]] = {}
    else:
        clean_internal = merged_data[
            merged_data["id.orig_h"].map(is_internal)
        ].copy()
        profile = {
            str(host): _host_profile(host_data)
            for host, host_data in clean_internal.groupby("id.orig_h", sort=True)
        }

    save_baseline(profile, output_path)
    return profile


def save_baseline(
    profile: Mapping[str, Mapping[str, Any]],
    output_path: PathLike = DEFAULT_BASELINE_PATH,
) -> None:
    """Serialize a baseline profile as JSON, converting host sets to lists."""
    path = Path(output_path)
    path.parent.mkdir(parents=True, exist_ok=True)
    serializable = {
        str(host): {
            **dict(host_profile),
            "known_internal_hosts": sorted(
                str(ip) for ip in host_profile.get("known_internal_hosts", [])
            ),
        }
        for host, host_profile in profile.items()
    }
    path.write_text(json.dumps(serializable, indent=2, sort_keys=True) + "\n", encoding="utf-8")


def load_baseline(
    input_path: PathLike = DEFAULT_BASELINE_PATH,
) -> dict[str, dict[str, Any]]:
    """Load a baseline JSON file and restore known hosts as sets."""
    path = Path(input_path)
    if not path.is_file():
        raise FileNotFoundError(f"Baseline file not found: {path}")

    try:
        loaded = json.loads(path.read_text(encoding="utf-8"))
    except json.JSONDecodeError as exc:
        raise ValueError(f"Could not parse baseline JSON: {path}") from exc
    if not isinstance(loaded, dict):
        raise ValueError(f"Baseline JSON must contain an object: {path}")

    return {
        str(host): {
            **dict(host_profile),
            "known_internal_hosts": set(host_profile.get("known_internal_hosts", [])),
        }
        for host, host_profile in loaded.items()
        if isinstance(host_profile, dict)
    }


__all__ = [
    "DEFAULT_BASELINE_PATH",
    "build_baseline",
    "is_internal",
    "load_baseline",
    "save_baseline",
]


if __name__ == "__main__":
    import sys

    sys.path.insert(0, "/home/payal/Network-Forensic-Tool")

    from pipeline.ingest import ingest_logs

    data = ingest_logs()
    baseline_path = "/home/payal/Network-Forensic-Tool/capture/baseline.json"
    profile = build_baseline(data, baseline_path)

    if not profile:
        print("No internal hosts found in the loaded traffic.")
    else:
        for host, host_profile in profile.items():
            print(f"Host IP: {host}")
            print(
                "  avg_connections_per_hour: "
                f"{host_profile['avg_connections_per_hour']}"
            )
            print(f"  typical_protocols: {host_profile['typical_protocols']}")
            print(
                "  avg_bytes_per_session: "
                f"{host_profile['avg_bytes_per_session']}"
            )
            print(
                "  known_internal_hosts: "
                f"{host_profile['known_internal_hosts']}"
            )

    print("Baseline saved to capture/baseline.json")
